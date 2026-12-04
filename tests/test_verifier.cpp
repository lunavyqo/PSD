#include "psd/cdrom_sector.hpp"
#include "psd/util.hpp"
#include "psd/verifier.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

TEST_CASE("verifier matches identical images and names a flipped user byte") {
    const auto dir = psd::test::make_temp_dir("verify_diff");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto copy_dir = dir / "copy";
    std::filesystem::create_directories(copy_dir);
    std::filesystem::copy_file(disc.cue_path, copy_dir / "disc.cue");
    std::filesystem::copy_file(disc.bin_path, copy_dir / "disc.bin");

    const auto same = psd::test::must(psd::verify_discs(disc.cue_path, copy_dir / "disc.cue", 10));
    CHECK(same.match);
    CHECK(same.differing_bytes == 0);
    CHECK(same.sha256_original == same.sha256_rebuilt);

    auto bytes = psd::test::must(psd::read_binary_file(copy_dir / "disc.bin"));
    const auto flip = (static_cast<std::size_t>(disc.readme_lba) * psd::kRawSectorSize) + 24U;
    bytes[flip] ^= 0x01;
    psd::test::must(psd::write_binary_file(copy_dir / "disc.bin", bytes));
    const auto report = psd::test::must(psd::verify_discs(disc.cue_path, copy_dir / "disc.cue", 10));
    CHECK_FALSE(report.match);
    REQUIRE_FALSE(report.diffs.empty());
    CHECK(report.diffs.front().lba == disc.readme_lba);
    CHECK(report.diffs.front().region == "user_data");
}

TEST_CASE("verifier reports a sector-size mismatch instead of failing") {
    const auto dir = psd::test::make_temp_dir("verify_size");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir));
    const auto report = psd::test::must(psd::verify_discs(disc.cue_path, disc.iso_path, 10));
    CHECK_FALSE(report.match);
}
