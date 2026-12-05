#pragma once

#include "psd/cdrom_sector.hpp"
#include "psd/cue_sheet.hpp"
#include "psd/result.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <vector>

namespace psd {

enum class DiscKind {
    CueBin2352,
    Cue2048,
    Bin2352,
    Iso2048,
};

struct LocatedSpan {
    std::uint32_t track_number = 0;
    std::uint32_t sector_offset = 0;
    std::uint32_t sector_size = 0;
    std::uint32_t sector_count = 0;
};

struct DiscTrack {
    CueTrack cue;
    bool data_track = false;
};

class DiscImage {
public:
    static Result<DiscImage> open(const std::filesystem::path& path);

    DiscImage(DiscImage&&) noexcept = default;
    DiscImage& operator=(DiscImage&&) = delete;
    DiscImage(const DiscImage&) = delete;
    DiscImage& operator=(const DiscImage&) = delete;

    [[nodiscard]] bool is_raw_2352() const noexcept { return raw_2352_; }
    [[nodiscard]] DiscKind kind() const noexcept { return kind_; }
    [[nodiscard]] std::uint32_t data_track_sector_count() const noexcept { return data_sectors_; }
    [[nodiscard]] const std::vector<DiscTrack>& tracks() const noexcept { return tracks_; }
    [[nodiscard]] const std::string& catalog() const noexcept { return catalog_; }
    [[nodiscard]] const std::filesystem::path& source_path() const noexcept { return source_; }
    [[nodiscard]] std::vector<std::filesystem::path> backing_paths() const {
        std::vector<std::filesystem::path> paths;
        paths.reserve(files_.size());
        for (const auto& file : files_) {
            paths.push_back(file.path);
        }
        return paths;
    }
    [[nodiscard]] std::string source_format() const;

    [[nodiscard]] Result<void> read_raw_sector(std::uint32_t lba, std::span<std::uint8_t, kRawSectorSize> out) const;
    [[nodiscard]] Result<void> read_user_data_2048(std::uint32_t lba,
                                                   std::span<std::uint8_t, kUserDataForm1Size> out) const;
    [[nodiscard]] Result<std::vector<std::uint8_t>> read_user_bytes(std::uint32_t lba, std::uint32_t byte_count) const;
    [[nodiscard]] Result<void> copy_track_bytes(std::uint32_t track_number, const std::filesystem::path& destination) const;
    [[nodiscard]] Result<std::string> hash_track(std::uint32_t track_number) const;
    [[nodiscard]] Result<std::string> hash_data_track() const;
    [[nodiscard]] Result<void> read_track_bytes(std::uint32_t track_number,
                                                std::uint64_t offset,
                                                std::span<std::uint8_t> out) const;
    [[nodiscard]] Result<void> read_backing_bytes(std::uint32_t track_number,
                                                  std::uint64_t file_offset,
                                                  std::span<std::uint8_t> out) const;
    [[nodiscard]] Result<LocatedSpan> locate_span(std::uint32_t lba, std::uint32_t byte_length) const;

private:
    struct OpenFile {
        std::filesystem::path path;
        mutable std::ifstream stream;
    };

    DiscImage() = default;
    [[nodiscard]] const DiscTrack* find_track(std::uint32_t number) const;
    [[nodiscard]] Result<void> read_file_bytes(int file_index,
                                               std::uint64_t offset,
                                               std::span<std::uint8_t> out) const;

    std::filesystem::path source_;
    std::string catalog_;
    DiscKind kind_ = DiscKind::Iso2048;
    bool raw_2352_ = false;
    std::uint32_t data_sectors_ = 0;
    int data_track_index_ = -1;
    std::vector<DiscTrack> tracks_;
    std::vector<OpenFile> files_;
};

}  // namespace psd
