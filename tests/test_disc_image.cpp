#include "psd/cue_sheet.hpp"
#include "psd/disc_image.hpp"
#include "psd/util.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <array>
#include <string>
#include <vector>

TEST_CASE("disc image opens cue, bin, iso, and multi-bin layouts") {
    const auto dir = psd::test::make_temp_dir("disc_image");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir));
    const auto cue = psd::test::must(psd::DiscImage::open(disc.cue_path));
    CHECK(cue.is_raw_2352());
    CHECK(cue.source_format() == "cue_bin_2352");
    CHECK(cue.tracks().size() == 2);
    CHECK(cue.data_track_sector_count() == disc.data_sectors);
    CHECK(cue.tracks()[1].cue.pregap_sectors == disc.audio_pregap_sectors);
    std::array<std::uint8_t, psd::kRawSectorSize> sector{};
    CHECK_FALSE(cue.read_raw_sector(cue.data_track_sector_count(), sector).ok());
    psd::test::must(cue.read_raw_sector(16, sector));
    CHECK(sector[15] == 2);

    const auto bin = psd::test::must(psd::DiscImage::open(disc.bin_path));
    CHECK(bin.is_raw_2352());
    CHECK(bin.source_format() == "bin_2352");
    CHECK(bin.tracks().size() == 1);

    const auto iso = psd::test::must(psd::DiscImage::open(disc.iso_path));
    CHECK_FALSE(iso.is_raw_2352());
    CHECK(iso.source_format() == "iso_2048");
    std::array<std::uint8_t, psd::kUserDataForm1Size> user{};
    psd::test::must(iso.read_user_data_2048(16, user));
    CHECK(user[1] == 'C');
    CHECK(user[2] == 'D');
    CHECK(user[3] == '0');
    CHECK(user[4] == '0');
    CHECK(user[5] == '1');

    const auto split = psd::test::make_temp_dir("disc_multibin");
    const auto whole = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto data_bytes = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    psd::test::must(psd::write_binary_file(split / "data.bin", std::span<const std::uint8_t>(whole.data(), data_bytes)));
    psd::test::must(psd::write_binary_file(
        split / "audio.bin", std::span<const std::uint8_t>(whole.data() + data_bytes, whole.size() - data_bytes)));
    const std::string multi =
        "FILE \"data.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n"
        "FILE \"audio.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 00 00:00:00\n    INDEX 01 00:00:05\n";
    psd::test::must(psd::write_binary_file(split / "multi.cue", std::vector<std::uint8_t>(multi.begin(), multi.end())));
    const auto multi_sheet = psd::test::must(psd::load_cue_sheet(split / "multi.cue"));
    CHECK(multi_sheet.files.size() == 2);
    CHECK(multi_sheet.tracks[1].index01_sectors == 5);
    CHECK(multi_sheet.tracks[1].pregap_sectors == 5);
    const auto opened = psd::test::must(psd::DiscImage::open(split / "multi.cue"));
    CHECK(opened.tracks().size() == 2);
    CHECK(opened.data_track_sector_count() == disc.data_sectors);
}
