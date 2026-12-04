#pragma once

#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace psd {

struct CueFile {
    std::filesystem::path path;
    std::string type;
    std::uint64_t size_bytes = 0;
};

struct CueIndex {
    int number = 0;
    std::string msf;
    std::uint32_t sectors = 0;
};

struct CueTrack {
    int number = 0;
    std::string type;
    int file_index = 0;
    bool has_index00 = false;
    std::string index00_msf;
    std::string index01_msf;
    std::uint32_t index00_sectors = 0;
    std::uint32_t index01_sectors = 0;
    std::uint32_t sector_size = 0;
    std::uint32_t sector_count = 0;
    std::uint32_t pregap_sectors = 0;
    std::string pregap_command;
    std::string postgap_command;
    std::string flags;
    std::string isrc;
    std::vector<CueIndex> extra_indexes;
    std::uint64_t byte_offset = 0;
    std::uint64_t byte_length = 0;
};

struct CueSheet {
    std::string catalog;
    std::vector<CueFile> files;
    std::vector<CueTrack> tracks;
};

[[nodiscard]] Result<std::uint32_t> cue_msf_to_sectors(std::string_view text);
[[nodiscard]] Result<std::uint32_t> sector_size_for_track_type(std::string_view type);
[[nodiscard]] Result<CueSheet> load_cue_sheet(const std::filesystem::path& path);
[[nodiscard]] Result<void> write_cue_sheet(const CueSheet& sheet, const std::filesystem::path& path);

}  // namespace psd
