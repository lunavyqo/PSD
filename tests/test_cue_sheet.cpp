#include "psd/cdrom_sector.hpp"
#include "psd/cue_sheet.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <string>
#include <vector>

TEST_CASE("cue indexes are file-relative and do not subtract the lead-in") {
    const auto dir = psd::test::make_temp_dir("cue_index");
    const auto bin = dir / "big.bin";
    std::vector<std::uint8_t> bytes(200U * psd::kRawSectorSize, 0);
    psd::test::must(psd::write_binary_file(bin, bytes));
    const auto cue = dir / "big.cue";
    const std::string text = "FILE \"big.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:02:00\n";
    psd::test::must(psd::write_binary_file(cue, std::vector<std::uint8_t>(text.begin(), text.end())));
    const auto sheet = psd::test::must(psd::load_cue_sheet(cue));
    REQUIRE(sheet.tracks.size() == 1);
    CHECK(sheet.tracks[0].index01_sectors == 150);
    CHECK(sheet.tracks[0].sector_count == 50);
    CHECK(sheet.tracks[0].pregap_sectors == 0);
}

TEST_CASE("cue parser accepts comments and rejects missing or mixed files") {
    const auto dir = psd::test::make_temp_dir("cue_errors");
    const auto tiny = dir / "tiny.bin";
    psd::test::must(psd::write_binary_file(tiny, std::vector<std::uint8_t>(psd::kRawSectorSize, 0)));
    const auto ignored = dir / "ignored.cue";
    const std::string preamble =
        "REM COMMENT\nFILE \"tiny.bin\" BINARY\n  TRACK 01 MODE2/2352\n    PREGAP 00:02:00\n    FLAGS DCP\n    INDEX 01 00:00:00\n";
    psd::test::must(psd::write_binary_file(ignored, std::vector<std::uint8_t>(preamble.begin(), preamble.end())));
    const auto parsed = psd::test::must(psd::load_cue_sheet(ignored));
    CHECK(parsed.tracks[0].pregap_sectors == 0);

    const auto mixed = dir / "mixed.cue";
    const std::string mixed_text =
        "FILE \"tiny.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n  TRACK 02 MODE1/2048\n    INDEX 01 00:00:01\n";
    psd::test::must(psd::write_binary_file(mixed, std::vector<std::uint8_t>(mixed_text.begin(), mixed_text.end())));
    const auto mixed_result = psd::load_cue_sheet(mixed);
    CHECK_FALSE(mixed_result.ok());
    CHECK(mixed_result.message().find("mixed") != std::string::npos);

    const auto missing = dir / "missing.cue";
    const std::string missing_text = "FILE \"nope.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n";
    psd::test::must(psd::write_binary_file(missing, std::vector<std::uint8_t>(missing_text.begin(), missing_text.end())));
    const auto missing_result = psd::load_cue_sheet(missing);
    CHECK_FALSE(missing_result.ok());
    CHECK(missing_result.message().find("missing") != std::string::npos);
}
