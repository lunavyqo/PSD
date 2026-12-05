#include "psd/binary_io.hpp"
#include "psd/disc_image.hpp"
#include "psd/iso9660.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <vector>

TEST_CASE("iso parser reads the synthetic xa volume and a sector-crossing directory") {
    const auto dir = psd::test::make_temp_dir("iso9660");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir));
    const auto image = psd::test::must(psd::DiscImage::open(disc.cue_path));
    const auto volume = psd::test::must(psd::parse_iso9660(image));
    CHECK(volume.volume_id == "PSDDISC");
    CHECK(volume.system_id == "PLAYSTATION");
    CHECK(volume.cd_xa);
    CHECK(volume.logical_block_size == 2048);
    CHECK(volume.volume_space_size == disc.data_sectors);
    CHECK(volume.creation_date.substr(0, 8) == "19960722");
    REQUIRE(volume.directories.size() >= 2);
    CHECK(volume.directories[0].path.empty());
    CHECK(volume.directories[1].path == "NESTED");
    bool crossed = false;
    bool saw_cnf = false;
    bool saw_music = false;
    for (const auto& record : volume.directories[1].records) {
        if (record.record_offset >= 2048 && !record.is_special_dot()) {
            crossed = true;
        }
    }
    for (const auto& record : volume.directories[0].records) {
        if (record.normalized_name() == "SYSTEM.CNF") {
            saw_cnf = true;
            CHECK(record.xa_present);
            CHECK(record.xa_attributes == 0x0D55);
        }
        if (record.normalized_name() == "MUSIC.XA") {
            saw_music = true;
            CHECK(record.xa_attributes == 0x1555);
            CHECK(record.data_length == 4096);
        }
    }
    CHECK(crossed);
    CHECK(saw_cnf);
    CHECK(saw_music);
    CHECK(volume.l_path_table.size() == 2048);
    CHECK(volume.m_path_table.size() == 2048);
}

TEST_CASE("xa attributes are big-endian and version dots are stripped") {
    psd::IsoDirectoryRecord named;
    named.file_identifier = "NAME.;1";
    CHECK(named.normalized_name() == "NAME");
    named.file_identifier = "README.TXT;1";
    CHECK(named.normalized_name() == "README.TXT");

    psd::BinaryWriter writer;
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u32_both(20);
    writer.write_u32_both(100);
    writer.write_zeros(7);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u16_both(1);
    const std::uint8_t name[] = {'N', 'A', 'M', 'E', '.', ';', '1'};
    writer.write_u8(static_cast<std::uint8_t>(sizeof(name)));
    writer.write_bytes(name);
    writer.write_u16_be(0x0001);
    writer.write_u16_be(0x0002);
    writer.write_u16_be(0x0D55);
    writer.write_u8(static_cast<std::uint8_t>('X'));
    writer.write_u8(static_cast<std::uint8_t>('A'));
    writer.write_u8(3);
    writer.write_zeros(5);
    auto bytes = writer.bytes();
    bytes[0] = static_cast<std::uint8_t>(bytes.size());
    const auto record = psd::test::must(psd::parse_directory_record(bytes));
    CHECK(record.xa_present);
    CHECK(record.xa_group == 0x0001);
    CHECK(record.xa_user == 0x0002);
    CHECK(record.xa_attributes == 0x0D55);
    CHECK(record.xa_file_number == 3);
    CHECK(record.normalized_name() == "NAME");
}
