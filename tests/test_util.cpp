#include "psd/util.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <filesystem>

namespace {

template <typename T>
T take(psd::Result<T> result) {
    REQUIRE(result.ok());
    return std::move(result.value());
}

}  // namespace

TEST_CASE("paths are sanitized and binary files round-trip") {
    CHECK(take(psd::sanitize_iso_path("SYSTEM.CNF")) == "files/SYSTEM.CNF");
    CHECK(take(psd::sanitize_iso_path("NESTED/F00")) == "files/NESTED/F00");
    CHECK_FALSE(psd::sanitize_iso_path("../SECRET.BIN").ok());
    CHECK_FALSE(psd::sanitize_iso_path("/ABS.BIN").ok());
    CHECK_FALSE(psd::sanitize_iso_path("C:/GAME.BIN").ok());
    CHECK_FALSE(psd::sanitize_iso_path("BAD:NAME.BIN").ok());
    CHECK_FALSE(psd::sanitize_iso_path("CON.BIN").ok());
    CHECK_FALSE(psd::sanitize_iso_path("TRAILING.TXT.").ok());
    CHECK(psd::check_manifest_relative_path("files/README.TXT").ok());
    CHECK_FALSE(psd::check_manifest_relative_path("../x").ok());
    CHECK_FALSE(psd::check_manifest_relative_path("/abs").ok());
    CHECK_FALSE(psd::check_manifest_relative_path("C:/x").ok());
    CHECK_FALSE(psd::check_manifest_relative_path("files/../../x").ok());

    const std::uint8_t sample[] = {0x0A, 0xB0};
    CHECK(psd::to_hex(sample) == "0ab0");
    const auto decoded = take(psd::from_hex("0ab0"));
    CHECK(decoded.size() == 2);
    CHECK(decoded[0] == 0x0A);
    CHECK(decoded[1] == 0xB0);
    CHECK_FALSE(psd::from_hex("abc").ok());

    const auto path = std::filesystem::temp_directory_path() / "psd_util_roundtrip.bin";
    REQUIRE(psd::write_binary_file(path, sample).ok());
    const auto read = take(psd::read_binary_file(path));
    CHECK(read.size() == 2);
    CHECK(read[0] == sample[0]);
    CHECK(read[1] == sample[1]);
    std::filesystem::remove(path);
}
