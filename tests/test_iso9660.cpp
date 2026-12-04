#include "psd/disc_image.hpp"
#include "psd/iso9660.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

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
