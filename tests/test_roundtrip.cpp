#include "psd/builder.hpp"
#include "psd/cdrom_sector.hpp"
#include "psd/disc_image.hpp"
#include "psd/extractor.hpp"
#include "psd/iso9660.hpp"
#include "psd/manifest.hpp"
#include "psd/util.hpp"
#include "psd/verifier.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <filesystem>
#include <stdexcept>
#include <vector>

namespace {

void require_ecc(const std::filesystem::path& image) {
    const auto disc = psd::test::must(psd::DiscImage::open(image));
    std::array<std::uint8_t, psd::kRawSectorSize> sector{};
    for (std::uint32_t lba = 0; lba < disc.data_track_sector_count(); ++lba) {
        psd::test::must(disc.read_raw_sector(lba, sector));
        const auto verified = psd::verify_sector_edc_ecc(sector);
        if (!verified.sync_ok || !verified.edc_ok || (verified.ecc_applicable && !verified.ecc_ok)) {
            throw std::runtime_error("ECC failed at LBA " + std::to_string(lba));
        }
    }
}

std::uint32_t exe_length(const std::filesystem::path& image) {
    const auto disc = psd::test::must(psd::DiscImage::open(image));
    const auto volume = psd::test::must(psd::parse_iso9660(disc));
    for (const auto& directory : volume.directories) {
        for (const auto& record : directory.records) {
            if (record.normalized_name() == "SLUS_009.99") {
                return record.data_length;
            }
        }
    }
    throw std::runtime_error("SLUS_009.99 was not found");
}

}  // namespace

TEST_CASE("raw and cooked discs rebuild byte for byte") {
    const auto dir = psd::test::make_temp_dir("roundtrip");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    psd::ExtractOptions options;
    options.verify_ecc = true;
    options.strict = true;
    psd::test::must(psd::extract_disc(disc.cue_path, dir / "extract", options));
    const auto rebuilt = psd::test::must(psd::build_disc(dir / "extract" / "disc.json", dir / "rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(disc.cue_path, rebuilt, 10));
    CHECK(report.match);
    CHECK(report.differing_bytes == 0);
    CHECK(report.sha256_original == report.sha256_rebuilt);

    psd::test::must(psd::extract_disc(disc.iso_path, dir / "iso-extract", options));
    const auto iso = psd::test::must(psd::build_disc(dir / "iso-extract" / "disc.json", dir / "rebuilt-iso"));
    const auto iso_report = psd::test::must(psd::verify_discs(disc.iso_path, iso, 10));
    CHECK(iso_report.match);
    CHECK(iso_report.differing_bytes == 0);
}

TEST_CASE("a modified executable keeps its slot, tail, and ecc") {
    const auto dir = psd::test::make_temp_dir("modified_exe");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    psd::ExtractOptions options;
    options.verify_ecc = true;
    psd::test::must(psd::extract_disc(disc.cue_path, dir / "same", options));
    auto exe = psd::test::must(psd::read_binary_file(dir / "same" / "files" / "SLUS_009.99"));
    REQUIRE(exe.size() == disc.exe_size);
    exe[3000] ^= 0x5A;
    psd::test::must(psd::write_binary_file(dir / "same" / "files" / "SLUS_009.99", exe));
    const auto same = psd::test::must(psd::build_disc(dir / "same" / "disc.json", dir / "same-built"));
    require_ecc(same);
    CHECK(exe_length(same) == disc.exe_size);
    const auto image = psd::test::must(psd::DiscImage::open(same));
    std::array<std::uint8_t, psd::kUserDataForm1Size> user{};
    psd::test::must(image.read_user_data_2048(disc.exe_lba + 1, user));
    CHECK(user[3000 - 2048] == static_cast<std::uint8_t>(0x11 ^ 0x5A));
    psd::test::must(image.read_user_data_2048(disc.exe_lba + 2, user));
    CHECK(user[disc.exe_size % 2048U] == 0xEE);

    psd::test::must(psd::extract_disc(disc.cue_path, dir / "grown", options));
    auto grown = psd::test::must(psd::read_binary_file(dir / "grown" / "files" / "SLUS_009.99"));
    grown.resize(4600, 0xAB);
    psd::test::must(psd::write_binary_file(dir / "grown" / "files" / "SLUS_009.99", grown));
    const auto grown_image = psd::test::must(psd::build_disc(dir / "grown" / "disc.json", dir / "grown-built"));
    require_ecc(grown_image);
    CHECK(exe_length(grown_image) == 4600);
    const auto grown_disc = psd::test::must(psd::DiscImage::open(grown_image));
    psd::test::must(grown_disc.read_user_data_2048(disc.exe_lba + 2, user));
    CHECK(user[disc.exe_size % 2048U] == 0xAB);

    psd::test::must(psd::extract_disc(disc.cue_path, dir / "overflow", options));
    auto too_big = psd::test::must(psd::read_binary_file(dir / "overflow" / "files" / "SLUS_009.99"));
    too_big.resize((3U * 2048U) + 1U, 0);
    psd::test::must(psd::write_binary_file(dir / "overflow" / "files" / "SLUS_009.99", too_big));
    const auto overflow = psd::build_disc(dir / "overflow" / "disc.json", dir / "overflow-built");
    CHECK_FALSE(overflow.ok());
    CHECK(overflow.message().find("SLUS_009.99") != std::string::npos);
    CHECK(overflow.message().find("sectors") != std::string::npos);
}

TEST_CASE("a non-canonical form 1 sector is kept verbatim") {
    const auto dir = psd::test::make_temp_dir("quirky");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto flipped = dir / "flipped";
    std::filesystem::create_directories(flipped);
    std::filesystem::copy_file(disc.cue_path, flipped / disc.cue_path.filename());
    std::filesystem::copy_file(disc.bin_path, flipped / disc.bin_path.filename());
    auto bytes = psd::test::must(psd::read_binary_file(flipped / disc.bin_path.filename()));
    bytes[(static_cast<std::size_t>(disc.readme_lba) * psd::kRawSectorSize) + 0x81CU] ^= 0x01U;
    psd::test::must(psd::write_binary_file(flipped / disc.bin_path.filename(), bytes));

    psd::ExtractOptions options;
    psd::test::must(psd::extract_disc(flipped / disc.cue_path.filename(), dir / "out", options));
    const auto manifest = psd::test::must(psd::load_manifest(dir / "out" / "disc.json"));
    bool readme_raw = false;
    bool cnf_cooked = false;
    for (const auto& file : manifest.files) {
        if (file.iso_path == "README.TXT") {
            readme_raw = file.extraction_mode == "raw_2352";
        }
        if (file.iso_path == "SYSTEM.CNF") {
            cnf_cooked = file.extraction_mode == "data_2048";
        }
    }
    CHECK(readme_raw);
    CHECK(cnf_cooked);

    const auto rebuilt = psd::test::must(psd::build_disc(dir / "out" / "disc.json", dir / "rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(flipped / disc.cue_path.filename(), rebuilt, 10));
    CHECK(report.match);
    CHECK(report.differing_bytes == 0);
}

TEST_CASE("a size change is rebuilt when the directory was saved verbatim") {
    const auto dir = psd::test::make_temp_dir("verbatim_dir");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto opened = psd::test::must(psd::DiscImage::open(disc.cue_path));
    const auto volume = psd::test::must(psd::parse_iso9660(opened));
    REQUIRE_FALSE(volume.directories.empty());
    const auto root_lba = volume.directories.front().lba;

    const auto flipped = dir / "flipped";
    std::filesystem::create_directories(flipped);
    std::filesystem::copy_file(disc.cue_path, flipped / disc.cue_path.filename());
    auto bytes = psd::test::must(psd::read_binary_file(disc.bin_path));
    bytes[(static_cast<std::size_t>(root_lba) * psd::kRawSectorSize) + 0x81CU] ^= 0x01U;
    psd::test::must(psd::write_binary_file(flipped / disc.bin_path.filename(), bytes));

    psd::ExtractOptions options;
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(flipped / disc.cue_path.filename(), out, options));
    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool verbatim = false;
    for (const auto& directory : manifest.directories) {
        if (directory.lba == root_lba && !directory.verbatim_file.empty()) {
            verbatim = true;
        }
    }
    CHECK(verbatim);

    auto grown = psd::test::must(psd::read_binary_file(out / "files" / "SLUS_009.99"));
    grown.resize(4600, 0xAB);
    psd::test::must(psd::write_binary_file(out / "files" / "SLUS_009.99", grown));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    require_ecc(rebuilt);
    CHECK(exe_length(rebuilt) == 4600);
}
