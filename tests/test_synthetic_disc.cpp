#include "psd/cdrom_sector.hpp"
#include "psd/util.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <string>

TEST_CASE("synthetic disc writes a two-track cue, bin, and iso") {
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(psd::test::make_temp_dir("synthetic")));
    CHECK(std::filesystem::file_size(disc.bin_path) ==
          static_cast<std::uintmax_t>(disc.data_sectors + disc.audio_sectors) * psd::kRawSectorSize);
    CHECK(std::filesystem::file_size(disc.iso_path) ==
          static_cast<std::uintmax_t>(disc.data_sectors) * psd::kUserDataForm1Size);
    const auto cue_bytes = psd::test::must(psd::read_binary_file(disc.cue_path));
    const auto cue = std::string(cue_bytes.begin(), cue_bytes.end());
    CHECK(cue.find("FILE \"disc.bin\" BINARY") != std::string::npos);
    CHECK(cue.find("TRACK 02 AUDIO") != std::string::npos);
    CHECK(disc.audio_pregap_sectors == 5);
    CHECK(disc.exe_size == 4548);
}
