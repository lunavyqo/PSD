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
        "CATALOG 1234567890123\nREM COMMENT\nFILE \"tiny.bin\" BINARY\n  TRACK 01 MODE2/2352\n    PREGAP 00:02:00\n    FLAGS DCP\n    ISRC USABC2600001\n    INDEX 01 00:00:00\n    INDEX 02 00:00:12\n    POSTGAP 00:00:02\n";
    psd::test::must(psd::write_binary_file(ignored, std::vector<std::uint8_t>(preamble.begin(), preamble.end())));
    const auto parsed = psd::test::must(psd::load_cue_sheet(ignored));
    CHECK(parsed.tracks[0].pregap_sectors == 0);
    CHECK(parsed.tracks[0].pregap_command == "00:02:00");
    CHECK(parsed.tracks[0].postgap_command == "00:00:02");
    const auto rewritten = dir / "rewritten.cue";
    psd::test::must(psd::write_cue_sheet(parsed, rewritten));
    const auto rewritten_bytes = psd::test::must(psd::read_binary_file(rewritten));
    const std::string rewritten_text(rewritten_bytes.begin(), rewritten_bytes.end());
    CHECK(rewritten_text.find("FLAGS DCP") != std::string::npos);
    CHECK(rewritten_text.find("INDEX 02 00:00:12") != std::string::npos);
    CHECK(parsed.tracks[0].extra_indexes.size() == 1);
    CHECK(rewritten_text.find("PREGAP 00:02:00") != std::string::npos);
    CHECK(rewritten_text.find("POSTGAP 00:00:02") != std::string::npos);
    CHECK(parsed.tracks[0].flags == "DCP");
    CHECK(parsed.catalog == "1234567890123");
    CHECK(parsed.tracks[0].isrc == "USABC2600001");
    CHECK(rewritten_text.find("CATALOG 1234567890123") != std::string::npos);
    CHECK(rewritten_text.find("ISRC USABC2600001") != std::string::npos);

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

    std::string bom_text = "FILE \"tiny.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n";
    std::vector<std::uint8_t> bom{0xEF, 0xBB, 0xBF};
    bom.insert(bom.end(), bom_text.begin(), bom_text.end());
    const auto bom_cue = dir / "bom.cue";
    psd::test::must(psd::write_binary_file(bom_cue, bom));
    const auto bom_sheet = psd::test::must(psd::load_cue_sheet(bom_cue));
    CHECK(bom_sheet.tracks.size() == 1);

    const auto bad_number = dir / "number.cue";
    const std::string number_text = "FILE \"tiny.bin\" BINARY\n  TRACK 100 MODE2/2352\n    INDEX 01 00:00:00\n";
    psd::test::must(psd::write_binary_file(bad_number, std::vector<std::uint8_t>(number_text.begin(), number_text.end())));
    CHECK_FALSE(psd::load_cue_sheet(bad_number).ok());

    const auto bad_msf = dir / "msf.cue";
    const std::string msf_text = "FILE \"tiny.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 100:00:00\n";
    psd::test::must(psd::write_binary_file(bad_msf, std::vector<std::uint8_t>(msf_text.begin(), msf_text.end())));
    CHECK_FALSE(psd::load_cue_sheet(bad_msf).ok());

    const auto duplicate = dir / "duplicate.cue";
    const std::string duplicate_text =
        "FILE \"tiny.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n  TRACK 01 AUDIO\n    INDEX 01 00:00:00\n";
    psd::test::must(psd::write_binary_file(duplicate, std::vector<std::uint8_t>(duplicate_text.begin(), duplicate_text.end())));
    CHECK_FALSE(psd::load_cue_sheet(duplicate).ok());
}
