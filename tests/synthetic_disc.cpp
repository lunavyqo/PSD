#include "synthetic_disc.hpp"

#include "psd/binary_io.hpp"
#include "psd/cdrom_sector.hpp"
#include "psd/util.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace psd::test {
namespace {

Result<std::vector<std::uint8_t>> directory_record(std::uint32_t lba,
                                                   std::uint32_t length,
                                                   std::uint8_t flags,
                                                   std::span<const std::uint8_t> identifier,
                                                   std::uint16_t attributes,
                                                   std::uint8_t file_number) {
    if (identifier.size() > 255) {
        return Error{"synthetic directory identifier is too long"};
    }
    BinaryWriter writer;
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u32_both(lba);
    writer.write_u32_both(length);
    writer.write_u8(96);
    writer.write_u8(7);
    writer.write_u8(22);
    writer.write_u8(13);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(flags);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u16_both(1);
    writer.write_u8(static_cast<std::uint8_t>(identifier.size()));
    writer.write_bytes(identifier);
    if ((identifier.size() % 2U) == 0U) {
        writer.write_u8(0);
    }
    writer.write_u16_be(0);
    writer.write_u16_be(0);
    writer.write_u16_be(attributes);
    writer.write_u8(static_cast<std::uint8_t>('X'));
    writer.write_u8(static_cast<std::uint8_t>('A'));
    writer.write_u8(file_number);
    writer.write_zeros(5);
    auto bytes = writer.bytes();
    if (bytes.size() > 255) {
        return Error{"synthetic directory record exceeds 255 bytes"};
    }
    bytes[0] = static_cast<std::uint8_t>(bytes.size());
    return bytes;
}

Result<void> add_record(std::vector<std::uint8_t>& directory, std::vector<std::uint8_t> record) {
    const auto offset = directory.size() % 2048U;
    if (offset != 0U && offset + record.size() > 2048U) {
        directory.resize(directory.size() + (2048U - offset), 0);
    }
    if ((directory.size() % 2048U) + record.size() > 2048U) {
        return Error{"synthetic directory record does not fit in a sector"};
    }
    directory.insert(directory.end(), record.begin(), record.end());
    return {};
}

void store_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

std::string cue_time(std::uint32_t sectors) {
    const auto minute = sectors / (60U * 75U);
    const auto second = (sectors / 75U) % 60U;
    const auto frame = sectors % 75U;
    char text[16] = {};
    std::snprintf(text, sizeof(text), "%02u:%02u:%02u", minute, second, frame);
    return text;
}

void put_sector(std::vector<std::uint8_t>& image, std::uint32_t lba, const std::array<std::uint8_t, kRawSectorSize>& sector) {
    const auto offset = static_cast<std::size_t>(lba) * kRawSectorSize;
    if (image.size() < offset + kRawSectorSize) {
        image.resize(offset + kRawSectorSize, 0);
    }
    std::memcpy(image.data() + offset, sector.data(), sector.size());
}

void place_form1(std::vector<std::uint8_t>& image,
                 std::uint32_t lba,
                 std::uint32_t sector_count,
                 std::span<const std::uint8_t> content,
                 std::uint8_t tail) {
    for (std::uint32_t index = 0; index < sector_count; ++index) {
        std::array<std::uint8_t, kUserDataForm1Size> user{};
        for (std::size_t byte = 0; byte < user.size(); ++byte) {
            const auto absolute = (static_cast<std::size_t>(index) * user.size()) + byte;
            if (absolute < content.size()) {
                user[byte] = content[absolute];
            } else if (tail != 0) {
                user[byte] = tail;
            }
        }
        const auto submode = index + 1U == sector_count ? static_cast<std::uint8_t>(0x89) : static_cast<std::uint8_t>(0x08);
        const XaSubheader subheader{0, 0, submode, 0};
        put_sector(image, lba + index, encode_mode2_form1_sector(lba + index, subheader, user));
    }
}

Result<std::array<std::uint8_t, kUserDataForm1Size>> primary_descriptor(std::uint32_t volume_space,
                                                                       std::uint32_t path_size,
                                                                       std::uint32_t root_lba,
                                                                       std::uint32_t root_size,
                                                                       std::uint32_t l_path,
                                                                       std::uint32_t m_path) {
    BinaryWriter writer;
    writer.write_u8(1);
    writer.write_bytes(std::array<std::uint8_t, 5>{'C', 'D', '0', '0', '1'});
    writer.write_u8(1);
    writer.write_u8(0);
    PSD_TRY(writer.write_padded_ascii("PLAYSTATION", 32));
    PSD_TRY(writer.write_padded_ascii("PSDDISC", 32));
    writer.write_zeros(8);
    writer.write_u32_both(volume_space);
    writer.write_zeros(32);
    writer.write_u16_both(1);
    writer.write_u16_both(1);
    writer.write_u16_both(2048);
    writer.write_u32_both(path_size);
    writer.write_u32_le(l_path);
    writer.write_u32_le(0);
    writer.write_u32_be(m_path);
    writer.write_u32_be(0);
    writer.write_u8(34);
    writer.write_u8(0);
    writer.write_u32_both(root_lba);
    writer.write_u32_both(root_size);
    writer.write_u8(96);
    writer.write_u8(7);
    writer.write_u8(22);
    writer.write_u8(13);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0x02);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u16_both(1);
    writer.write_u8(1);
    writer.write_u8(0);
    PSD_TRY(writer.write_padded_ascii("", 128));
    PSD_TRY(writer.write_padded_ascii("", 128));
    PSD_TRY(writer.write_padded_ascii("", 128));
    PSD_TRY(writer.write_padded_ascii("", 128));
    PSD_TRY(writer.write_padded_ascii("", 37));
    PSD_TRY(writer.write_padded_ascii("", 37));
    PSD_TRY(writer.write_padded_ascii("", 37));
    for (int date = 0; date < 4; ++date) {
        PSD_TRY(writer.write_padded_ascii("1996072213000000", 16));
        writer.write_u8(0);
    }
    writer.write_u8(1);
    if (writer.size() != 882) {
        return Error{"synthetic PVD offset drifted to " + std::to_string(writer.size())};
    }
    writer.write_u8(0);
    writer.write_zeros(512);
    writer.pad_to(2048);
    if (writer.size() != 2048) {
        return Error{"synthetic PVD is not 2048 bytes"};
    }
    std::array<std::uint8_t, kUserDataForm1Size> sector{};
    std::memcpy(sector.data(), writer.bytes().data(), sector.size());
    const char marker[] = {'C', 'D', '-', 'X', 'A', '0', '0', '1'};
    std::memcpy(sector.data() + 0x400, marker, sizeof(marker));
    return sector;
}

std::vector<std::uint8_t> path_table(bool big, std::uint32_t root_lba, std::uint32_t dir_lba) {
    BinaryWriter writer;
    const auto write_record = [&](std::uint8_t length, std::uint32_t extent, std::uint16_t parent,
                                  std::span<const std::uint8_t> name) {
        writer.write_u8(length);
        writer.write_u8(0);
        if (big) {
            writer.write_u32_be(extent);
            writer.write_u16_be(parent);
        } else {
            writer.write_u32_le(extent);
            writer.write_u16_le(parent);
        }
        writer.write_bytes(name);
        if ((length % 2U) == 1U) {
            writer.write_u8(0);
        }
    };
    const std::uint8_t root_name[] = {0x00};
    const std::uint8_t dir_name[] = {'N', 'E', 'S', 'T', 'E', 'D'};
    write_record(1, root_lba, 1, root_name);
    write_record(6, dir_lba, 1, dir_name);
    return writer.bytes();
}

}  // namespace

Result<SyntheticDisc> write_synthetic_disc(const std::filesystem::path& directory) {
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) {
        return Error{"failed to create synthetic disc directory"};
    }

    SyntheticDisc disc;
    disc.directory = directory;
    disc.cue_path = directory / "disc.cue";
    disc.bin_path = directory / "disc.bin";
    disc.iso_path = directory / "disc.iso";
    disc.readme_text = "alias-body\n";
    disc.cnf_text = "BOOT = cdrom:\\SLUS_009.99;1\nTCB = 4\nEVENT = 10\nSTACK = 801FFF00\n";
    disc.nested_lba = 21;

    const std::uint32_t lba_pvd = 16;
    const std::uint32_t lba_vdst = 17;
    const std::uint32_t lba_lpath = 18;
    const std::uint32_t lba_mpath = 19;
    const std::uint32_t lba_root = 20;
    const std::uint32_t lba_dir = 21;
    std::uint32_t cursor = 23;
    const auto take = [&](std::uint32_t count) {
        const auto lba = cursor;
        cursor += count;
        return lba;
    };
    const auto cnf_lba = take(1);
    disc.exe_lba = take(disc.exe_sectors);
    disc.readme_lba = take(1);
    disc.music_lba = take(disc.music_sectors);
    disc.movie_lba = take(disc.movie_sectors);
    std::vector<std::uint32_t> small_lbas;
    for (std::uint32_t index = 0; index < 40; ++index) {
        small_lbas.push_back(take(1));
    }
    disc.unreferenced_lba = take(1);
    disc.zero_gap_lba = take(disc.zero_gap_count);
    disc.data_sectors = cursor;

    const auto identifier = [](std::string_view text) {
        return std::vector<std::uint8_t>(text.begin(), text.end());
    };
    std::vector<std::uint8_t> root;
    std::vector<std::uint8_t> nested;
    const std::uint8_t dot[] = {0x00};
    const std::uint8_t dotdot[] = {0x01};
    PSD_TRY_ASSIGN(root_dot, directory_record(lba_root, 2048, 0x02, dot, 0x8D55, 0));
    PSD_TRY_ASSIGN(root_dotdot, directory_record(lba_root, 2048, 0x02, dotdot, 0x8D55, 0));
    PSD_TRY(add_record(root, root_dot));
    PSD_TRY(add_record(root, root_dotdot));
    const auto add_file = [&](std::vector<std::uint8_t>& directory, std::uint32_t lba, std::uint32_t length,
                              std::string_view name, std::uint16_t attributes, std::uint8_t file_number) -> Result<void> {
        PSD_TRY_ASSIGN(record, directory_record(lba, length, 0, identifier(name), attributes, file_number));
        return add_record(directory, std::move(record));
    };
    PSD_TRY(add_file(root, cnf_lba, static_cast<std::uint32_t>(disc.cnf_text.size()), "SYSTEM.CNF;1", 0x0D55, 0));
    PSD_TRY(add_file(root, disc.exe_lba, disc.exe_size, "SLUS_009.99;1", 0x0D55, 0));
    PSD_TRY(add_file(root, disc.readme_lba, static_cast<std::uint32_t>(disc.readme_text.size()), "README.TXT;1", 0x0D55, 0));
    PSD_TRY(add_file(root, disc.readme_lba, static_cast<std::uint32_t>(disc.readme_text.size()), "ALIAS.TXT;1", 0x0D55, 0));
    PSD_TRY(add_file(root, disc.music_lba, 4096, "MUSIC.XA;1", 0x1555, 1));
    PSD_TRY(add_file(root, disc.movie_lba, 6144, "MOVIE.STR;1", 0x1555, 2));
    PSD_TRY_ASSIGN(nested_record, directory_record(lba_dir, 4096, 0x02, identifier("NESTED;1"), 0x8D55, 0));
    PSD_TRY(add_record(root, std::move(nested_record)));
    if (root.size() > 2048) {
        return Error{"synthetic root directory is " + std::to_string(root.size()) + " bytes"};
    }
    root.resize(2048, 0);

    PSD_TRY_ASSIGN(dir_dot, directory_record(lba_dir, 4096, 0x02, dot, 0x8D55, 0));
    PSD_TRY_ASSIGN(dir_dotdot, directory_record(lba_root, 2048, 0x02, dotdot, 0x8D55, 0));
    PSD_TRY(add_record(nested, dir_dot));
    PSD_TRY(add_record(nested, dir_dotdot));
    for (std::uint32_t index = 0; index < small_lbas.size(); ++index) {
        char name[16] = {};
        std::snprintf(name, sizeof(name), "F%02u;1", index);
        PSD_TRY(add_file(nested, small_lbas[index], 3, name, 0x0D55, 0));
    }
    if (nested.size() <= 2048 || nested.size() > 4096 || nested[2048] == 0) {
        return Error{"synthetic nested directory did not cross a sector (size " + std::to_string(nested.size()) + ")"};
    }
    nested.resize(4096, 0);

    const auto l_path = path_table(false, lba_root, lba_dir);
    const auto m_path = path_table(true, lba_root, lba_dir);
    if (l_path.size() != m_path.size()) {
        return Error{"synthetic path tables differ in size"};
    }
    PSD_TRY_ASSIGN(pvd, primary_descriptor(disc.data_sectors, static_cast<std::uint32_t>(l_path.size()), lba_root, 2048,
                                           lba_lpath, lba_mpath));
    std::array<std::uint8_t, kUserDataForm1Size> terminator{};
    terminator[0] = 255;
    terminator[1] = 'C';
    terminator[2] = 'D';
    terminator[3] = '0';
    terminator[4] = '0';
    terminator[5] = '1';
    terminator[6] = 1;

    std::vector<std::uint8_t> image(static_cast<std::size_t>(disc.data_sectors) * kRawSectorSize, 0);
    const XaSubheader plain{0, 0, 0, 0};
    std::array<std::uint8_t, kUserDataForm1Size> zeros{};
    for (std::uint32_t lba = 0; lba < 16; ++lba) {
        put_sector(image, lba, encode_mode2_form1_sector(lba, plain, zeros));
    }
    put_sector(image, lba_pvd, encode_mode2_form1_sector(lba_pvd, XaSubheader{0, 0, 0x08, 0}, pvd));
    put_sector(image, lba_vdst, encode_mode2_form1_sector(lba_vdst, XaSubheader{0, 0, 0x08, 0}, terminator));
    auto padded_table = [](std::vector<std::uint8_t> table) {
        table.resize(2048, 0);
        std::array<std::uint8_t, kUserDataForm1Size> user{};
        std::memcpy(user.data(), table.data(), user.size());
        return user;
    };
    put_sector(image, lba_lpath,
               encode_mode2_form1_sector(lba_lpath, XaSubheader{0, 0, 0x08, 0}, padded_table(l_path)));
    put_sector(image, lba_mpath,
               encode_mode2_form1_sector(lba_mpath, XaSubheader{0, 0, 0x08, 0}, padded_table(m_path)));
    place_form1(image, lba_root, 1, root, 0);
    place_form1(image, lba_dir, 2, nested, 0);

    const auto cnf = std::vector<std::uint8_t>(disc.cnf_text.begin(), disc.cnf_text.end());
    const auto readme = std::vector<std::uint8_t>(disc.readme_text.begin(), disc.readme_text.end());
    place_form1(image, cnf_lba, 1, cnf, 0);
    std::vector<std::uint8_t> exe(disc.exe_size, 0x11);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(exe.data(), magic, sizeof(magic));
    store_u32(exe, 0x10, 0x80012340U);
    store_u32(exe, 0x14, 0);
    store_u32(exe, 0x18, 0x80010000U);
    store_u32(exe, 0x1C, 2500);
    store_u32(exe, 0x20, 0);
    store_u32(exe, 0x24, 0);
    store_u32(exe, 0x28, 0x80020000U);
    store_u32(exe, 0x2C, 0x1000);
    store_u32(exe, 0x30, 0x801FFF00U);
    store_u32(exe, 0x34, 0);
    const char region[] = "Sony Computer Entertainment Inc. for North America area";
    std::memcpy(exe.data() + 0x4C, region, sizeof(region) - 1);
    place_form1(image, disc.exe_lba, disc.exe_sectors, exe, 0xEE);
    place_form1(image, disc.readme_lba, 1, readme, 0);
    for (std::uint32_t index = 0; index < small_lbas.size(); ++index) {
        char name[16] = {};
        std::snprintf(name, sizeof(name), "F%02u;1", index);
        const auto bytes = std::vector<std::uint8_t>(name, name + 3);
        place_form1(image, small_lbas[index], 1, bytes, 0);
    }

    std::array<std::uint8_t, kUserDataForm2Size> music{};
    music.fill(static_cast<std::uint8_t>(0x5A));
    const XaSubheader music_sub{1, 7, 0x64, 0x80};
    for (std::uint32_t index = 0; index < disc.music_sectors; ++index) {
        put_sector(image, disc.music_lba + index,
                   encode_mode2_form2_sector(disc.music_lba + index, music_sub, music, true));
    }
    for (std::uint32_t index = 0; index < disc.movie_sectors; ++index) {
        if (index == 0) {
            std::array<std::uint8_t, kUserDataForm1Size> user{};
            user.fill(static_cast<std::uint8_t>(0x31));
            put_sector(image, disc.movie_lba, encode_mode2_form1_sector(disc.movie_lba, XaSubheader{2, 3, 0x08, 0}, user));
        } else {
            std::array<std::uint8_t, kUserDataForm2Size> user{};
            user.fill(index == 1 ? static_cast<std::uint8_t>(0x32) : static_cast<std::uint8_t>(0x33));
            const auto submode = index + 1U == disc.movie_sectors ? static_cast<std::uint8_t>(0xA2) : static_cast<std::uint8_t>(0x22);
            put_sector(image, disc.movie_lba + index,
                       encode_mode2_form2_sector(disc.movie_lba + index, XaSubheader{2, 3, submode, 0}, user, true));
        }
    }
    std::array<std::uint8_t, kUserDataForm2Size> hidden{};
    hidden.fill(static_cast<std::uint8_t>(0xAB));
    put_sector(image, disc.unreferenced_lba,
               encode_mode2_form2_sector(disc.unreferenced_lba, XaSubheader{0, 0, 0x20, 0}, hidden, true));
    std::array<std::uint8_t, kUserDataForm2Size> gap{};
    for (std::uint32_t index = 0; index < disc.zero_gap_count; ++index) {
        const auto lba = disc.zero_gap_lba + index;
        put_sector(image, lba, encode_mode2_form2_sector(lba, XaSubheader{0, 0, 0x20, 0}, gap, false));
    }

    std::vector<std::uint8_t> audio(static_cast<std::size_t>(disc.audio_sectors) * kRawSectorSize, disc.audio_body_byte);
    std::fill_n(audio.begin(), static_cast<std::size_t>(disc.audio_pregap_sectors) * kRawSectorSize, disc.audio_pregap_byte);
    std::vector<std::uint8_t> bin = image;
    bin.insert(bin.end(), audio.begin(), audio.end());
    PSD_TRY(write_binary_file(disc.bin_path, bin));

    std::vector<std::uint8_t> iso;
    iso.reserve(static_cast<std::size_t>(disc.data_sectors) * kUserDataForm1Size);
    for (std::uint32_t lba = 0; lba < disc.data_sectors; ++lba) {
        const auto* sector = image.data() + (static_cast<std::size_t>(lba) * kRawSectorSize);
        const auto user_at = sector[15] == 2 ? 24 : 16;
        iso.insert(iso.end(), sector + user_at, sector + user_at + 2048);
    }
    PSD_TRY(write_binary_file(disc.iso_path, iso));

    const auto track2 = disc.data_sectors;
    const auto cue = std::string("FILE \"disc.bin\" BINARY\n") + "  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n  TRACK 02 AUDIO\n    INDEX 00 " +
                     cue_time(track2) + "\n    INDEX 01 " + cue_time(track2 + disc.audio_pregap_sectors) + "\n";
    PSD_TRY(write_binary_file(disc.cue_path, std::vector<std::uint8_t>(cue.begin(), cue.end())));
    return disc;
}

}  // namespace psd::test
