#include "psd/binary_io.hpp"
#include "psd/builder.hpp"
#include "psd/cdrom_sector.hpp"
#include "psd/disc_image.hpp"
#include "psd/extractor.hpp"
#include "psd/iso9660.hpp"
#include "psd/manifest.hpp"
#include "psd/sha256.hpp"
#include "psd/util.hpp"
#include "psd/verifier.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

TEST_CASE("extractor preserves files, aliases, xa streams, gaps, and splat metadata") {
    const auto dir = psd::test::make_temp_dir("extract");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "disc"));
    const auto out = dir / "out";
    psd::ExtractOptions options;
    options.verify_ecc = true;
    options.strict = true;
    options.emit_splat = true;
    const auto summary = psd::test::must(psd::extract_disc(disc.cue_path, out, options));
    CHECK(summary.volume_id == "PSDDISC");
    CHECK(summary.boot_path == "SLUS_009.99");
    CHECK(summary.tcb == 4);
    CHECK(summary.event == 0x10);
    CHECK(summary.stack == 0x801FFF00U);
    CHECK(summary.has_exe);
    CHECK(summary.exe.load_addr == 0x80010000U);
    CHECK(summary.exe.initial_pc == 0x80012340U);
    CHECK(summary.exe.text_size == 2500);
    CHECK(summary.ecc_failures == 0);
    CHECK(summary.form1_files == 43);
    CHECK(summary.raw_files == 2);
    CHECK(std::filesystem::file_size(out / "system_area.bin") == 16U * 2352U);

    const auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    CHECK(std::string(readme.begin(), readme.end()) == disc.readme_text);
    CHECK(psd::sha256_bytes(readme) == psd::sha256_bytes(std::vector<std::uint8_t>(disc.readme_text.begin(), disc.readme_text.end())));
    CHECK_FALSE(std::filesystem::exists(out / "files" / "ALIAS.TXT"));
    const auto exe = psd::test::must(psd::read_binary_file(out / "files" / "SLUS_009.99"));
    CHECK(exe.size() == disc.exe_size);
    const auto music = psd::test::must(psd::read_binary_file(out / "files" / "MUSIC.XA"));
    CHECK(music.size() == static_cast<std::size_t>(disc.music_sectors) * 2352U);
    CHECK(music[24] == 0x5A);
    const auto movie = psd::test::must(psd::read_binary_file(out / "files" / "MOVIE.STR"));
    CHECK(movie.size() == static_cast<std::size_t>(disc.movie_sectors) * 2352U);
    CHECK(movie[18] == 0x08);
    CHECK(movie[2352 + 18] == 0x22);
    const auto nested = psd::test::must(psd::read_binary_file(out / "files" / "NESTED" / "F39"));
    CHECK(std::string(nested.begin(), nested.end()) == "F39");
    const auto hidden_name = "unreferenced/lba_" + std::to_string(disc.unreferenced_lba) + "_1.bin";
    const auto hidden = psd::test::must(psd::read_binary_file(out / hidden_name));
    CHECK(hidden[24] == 0xAB);
    const auto audio = psd::test::must(psd::read_binary_file(out / "tracks" / "track_02.bin"));
    CHECK(audio.size() == static_cast<std::size_t>(disc.audio_sectors) * 2352U);
    CHECK(audio.front() == disc.audio_pregap_byte);
    CHECK(audio.back() == disc.audio_body_byte);

    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool alias = false;
    bool tail = false;
    bool zero_gap = false;
    for (const auto& file : manifest.files) {
        if (file.iso_path == "ALIAS.TXT") {
            alias = file.alias_of == "files/README.TXT";
        }
        if (file.iso_path == "SLUS_009.99") {
            tail = !file.tail_hex.empty();
        }
    }
    for (const auto& gap : manifest.gaps) {
        if (gap.kind == "zero_form2_no_edc" && gap.count == disc.zero_gap_count) {
            zero_gap = true;
        }
    }
    CHECK(alias);
    CHECK(tail);
    CHECK(zero_gap);
    const auto splat = psd::test::must(psd::read_binary_file(out / "splat.yaml"));
    const auto yaml = std::string(splat.begin(), splat.end());
    CHECK(yaml.find("platform: psx") != std::string::npos);

    auto again = out / "disc-again.json";
    psd::test::must(psd::save_manifest(manifest, again));
    const auto first = psd::test::must(psd::read_binary_file(out / "disc.json"));
    const auto second = psd::test::must(psd::read_binary_file(again));
    CHECK(first == second);

    const auto corrupt_dir = dir / "corrupt";
    std::filesystem::create_directories(corrupt_dir);
    std::filesystem::copy(disc.cue_path, corrupt_dir / "disc.cue");
    auto broken = psd::test::must(psd::read_binary_file(disc.bin_path));
    broken[24] ^= 0xFF;
    psd::test::must(psd::write_binary_file(corrupt_dir / "disc.bin", broken));
    const auto rejected = psd::extract_disc(corrupt_dir / "disc.cue", dir / "rejected", options);
    CHECK_FALSE(rejected.ok());
    CHECK(rejected.message().find("strict") != std::string::npos);
}

std::vector<std::uint8_t> overlap_record(std::uint32_t lba) {
    psd::BinaryWriter writer;
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u32_both(lba);
    writer.write_u32_both(4);
    writer.write_u8(96);
    writer.write_u8(7);
    writer.write_u8(22);
    writer.write_u8(13);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u8(0);
    writer.write_u16_both(1);
    const std::uint8_t name[] = {'O', 'V', 'E', 'R', 'L', 'A', 'P', '.', ';', '1'};
    writer.write_u8(static_cast<std::uint8_t>(sizeof(name)));
    writer.write_bytes(name);
    writer.write_u16_be(0);
    writer.write_u16_be(0);
    writer.write_u16_be(0x0D55);
    writer.write_u8(static_cast<std::uint8_t>('X'));
    writer.write_u8(static_cast<std::uint8_t>('A'));
    writer.write_u8(2);
    writer.write_zeros(5);
    auto bytes = writer.bytes();
    bytes[0] = static_cast<std::uint8_t>(bytes.size());
    return bytes;
}

void insert_directory_record(std::vector<std::uint8_t>& directory, const std::vector<std::uint8_t>& record) {
    std::size_t end = 0;
    while (end < directory.size() && directory[end] != 0) {
        if (directory[end] < 34) {
            throw std::runtime_error("directory record is too short to splice");
        }
        end += directory[end];
    }
    if (end + record.size() > directory.size()) {
        throw std::runtime_error("directory sector has no room for an overlap record");
    }
    std::memcpy(directory.data() + end, record.data(), record.size());
}

std::string extraction_mode(const psd::DiscManifest& manifest, const std::string& name) {
    for (const auto& file : manifest.files) {
        if (file.iso_path == name) {
            return file.extraction_mode;
        }
    }
    throw std::runtime_error(name + " was not extracted");
}

TEST_CASE("overlapping files stay extractable on raw and cooked discs") {
    const auto dir = psd::test::make_temp_dir("overlap");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto opened = psd::test::must(psd::DiscImage::open(disc.cue_path));
    const auto volume = psd::test::must(psd::parse_iso9660(opened));
    REQUIRE_FALSE(volume.directories.empty());
    const auto root_lba = volume.directories.front().lba;
    const auto record = overlap_record(disc.readme_lba);

    const auto raw_dir = dir / "raw";
    std::filesystem::create_directories(raw_dir);
    std::filesystem::copy_file(disc.cue_path, raw_dir / disc.cue_path.filename());
    auto raw_bytes = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto sector_at = static_cast<std::size_t>(root_lba) * psd::kRawSectorSize;
    std::vector<std::uint8_t> directory(raw_bytes.begin() + static_cast<std::ptrdiff_t>(sector_at + 24),
                                        raw_bytes.begin() + static_cast<std::ptrdiff_t>(sector_at + 24 + 2048));
    insert_directory_record(directory, record);
    std::array<std::uint8_t, psd::kUserDataForm1Size> user{};
    std::memcpy(user.data(), directory.data(), user.size());
    const psd::XaSubheader xa{raw_bytes[sector_at + 16], raw_bytes[sector_at + 17], raw_bytes[sector_at + 18],
                              raw_bytes[sector_at + 19]};
    const auto encoded = psd::encode_mode2_form1_sector(root_lba, xa, user);
    std::memcpy(raw_bytes.data() + sector_at, encoded.data(), encoded.size());
    psd::test::must(psd::write_binary_file(raw_dir / disc.bin_path.filename(), raw_bytes));

    psd::ExtractOptions options;
    const auto raw_out = dir / "raw-out";
    psd::test::must(psd::extract_disc(raw_dir / disc.cue_path.filename(), raw_out, options));
    const auto raw_manifest = psd::test::must(psd::load_manifest(raw_out / "disc.json"));
    CHECK(extraction_mode(raw_manifest, "README.TXT") == "raw_2352");
    CHECK(extraction_mode(raw_manifest, "OVERLAP") == "raw_2352");
    const auto rebuilt = psd::test::must(psd::build_disc(raw_out / "disc.json", dir / "raw-rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(raw_dir / disc.cue_path.filename(), rebuilt, 10));
    CHECK(report.match);
    CHECK(report.differing_bytes == 0);

    auto iso_bytes = psd::test::must(psd::read_binary_file(disc.iso_path));
    const auto iso_at = static_cast<std::size_t>(root_lba) * 2048U;
    std::vector<std::uint8_t> iso_directory(iso_bytes.begin() + static_cast<std::ptrdiff_t>(iso_at),
                                            iso_bytes.begin() + static_cast<std::ptrdiff_t>(iso_at + 2048));
    insert_directory_record(iso_directory, record);
    std::memcpy(iso_bytes.data() + iso_at, iso_directory.data(), iso_directory.size());
    const auto iso_path = dir / "overlap.iso";
    psd::test::must(psd::write_binary_file(iso_path, iso_bytes));
    const auto iso_out = dir / "iso-out";
    psd::test::must(psd::extract_disc(iso_path, iso_out, options));
    const auto iso_manifest = psd::test::must(psd::load_manifest(iso_out / "disc.json"));
    CHECK(extraction_mode(iso_manifest, "README.TXT") == "data_2048");
    CHECK(extraction_mode(iso_manifest, "OVERLAP") == "data_2048");
    const auto overlap = psd::test::must(psd::read_binary_file(iso_out / "files" / "OVERLAP"));
    CHECK(overlap.size() == 4);
    auto readme = psd::test::must(psd::read_binary_file(iso_out / "files" / "README.TXT"));
    readme[0] = static_cast<std::uint8_t>('M');
    psd::test::must(psd::write_binary_file(iso_out / "files" / "README.TXT", readme));
    const auto conflict = psd::build_disc(iso_out / "disc.json", dir / "iso-rebuilt");
    CHECK_FALSE(conflict.ok());
    CHECK(conflict.message().find("disagree") != std::string::npos);
}

TEST_CASE("a video submode keeps the sector verbatim") {
    const auto dir = psd::test::make_temp_dir("video");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto bytes = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto sector_at = static_cast<std::size_t>(disc.readme_lba) * psd::kRawSectorSize;
    std::array<std::uint8_t, psd::kUserDataForm1Size> user{};
    std::memcpy(user.data(), bytes.data() + sector_at + 24, user.size());
    const psd::XaSubheader xa{bytes[sector_at + 16], bytes[sector_at + 17],
                              static_cast<std::uint8_t>(bytes[sector_at + 18] | psd::kSubmodeVideo), bytes[sector_at + 19]};
    const auto encoded = psd::encode_mode2_form1_sector(disc.readme_lba, xa, user);
    std::memcpy(bytes.data() + sector_at, encoded.data(), encoded.size());
    const auto flipped = dir / "flipped";
    std::filesystem::create_directories(flipped);
    std::filesystem::copy_file(disc.cue_path, flipped / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(flipped / disc.bin_path.filename(), bytes));

    psd::ExtractOptions options;
    options.verify_ecc = true;
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(flipped / disc.cue_path.filename(), out, options));
    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    CHECK(extraction_mode(manifest, "README.TXT") == "raw_2352");
    CHECK(extraction_mode(manifest, "SYSTEM.CNF") == "data_2048");
}

TEST_CASE("splat points at a flat executable when the boot file is raw") {
    const auto dir = psd::test::make_temp_dir("splat_raw");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto bytes = psd::test::must(psd::read_binary_file(disc.bin_path));
    bytes[(static_cast<std::size_t>(disc.exe_lba) * psd::kRawSectorSize) + 0x81CU] ^= 0x01U;
    const auto flipped = dir / "flipped";
    std::filesystem::create_directories(flipped);
    std::filesystem::copy_file(disc.cue_path, flipped / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(flipped / disc.bin_path.filename(), bytes));

    psd::ExtractOptions options;
    options.emit_splat = true;
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(flipped / disc.cue_path.filename(), out, options));
    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    CHECK(extraction_mode(manifest, "SLUS_009.99") == "raw_2352");
    CHECK(std::filesystem::file_size(out / "files" / "SLUS_009.99") == static_cast<std::uintmax_t>(disc.exe_sectors) * 2352U);

    const auto splat = psd::test::must(psd::read_binary_file(out / "splat.yaml"));
    const auto yaml = std::string(splat.begin(), splat.end());
    CHECK(yaml.find("target_path: meta/boot.exe") != std::string::npos);
    const auto flat = psd::test::must(psd::read_binary_file(out / "meta" / "boot.exe"));
    REQUIRE(flat.size() >= 8);
    CHECK(std::string(flat.begin(), flat.begin() + 8) == "PS-X EXE");
}
