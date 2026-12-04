#pragma once

#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <string>

namespace psd::test {

struct SyntheticDisc {
    std::filesystem::path directory;
    std::filesystem::path cue_path;
    std::filesystem::path bin_path;
    std::filesystem::path iso_path;
    std::uint32_t data_sectors = 0;
    std::uint32_t audio_sectors = 20;
    std::uint32_t audio_pregap_sectors = 5;
    std::uint8_t audio_pregap_byte = 0x11;
    std::uint8_t audio_body_byte = 0x22;
    std::uint32_t exe_lba = 0;
    std::uint32_t exe_sectors = 3;
    std::uint32_t exe_size = 4548;
    std::uint32_t readme_lba = 0;
    std::uint32_t music_lba = 0;
    std::uint32_t music_sectors = 2;
    std::uint32_t movie_lba = 0;
    std::uint32_t movie_sectors = 3;
    std::uint32_t unreferenced_lba = 0;
    std::uint32_t zero_gap_lba = 0;
    std::uint32_t zero_gap_count = 5;
    std::uint32_t nested_lba = 0;
    std::string readme_text;
    std::string cnf_text;
};

[[nodiscard]] psd::Result<SyntheticDisc> write_synthetic_disc(const std::filesystem::path& directory);

}  // namespace psd::test
