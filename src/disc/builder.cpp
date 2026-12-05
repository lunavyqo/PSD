#include "psd/builder.hpp"

#include "psd/cdrom_sector.hpp"
#include "psd/cue_sheet.hpp"
#include "psd/manifest.hpp"
#include "psd/sha256.hpp"
#include "psd/util.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <string>
#include <span>
#include <map>
#include <utility>
#include <vector>

namespace psd {
namespace {

struct OpenBin {
    int group = 0;
    std::filesystem::path path;
    std::filesystem::path temp_path;
    std::uint32_t sector_size = 0;
    std::uint32_t sectors = 0;
    bool contains_data = false;
    std::fstream stream;
};

struct TemporaryOutputs {
    std::vector<std::filesystem::path> paths;
    ~TemporaryOutputs() {
        for (const auto& path : paths) {
            std::error_code error;
            std::filesystem::remove(path, error);
        }
    }
};

Result<std::filesystem::path> unused_temp(const std::filesystem::path& final_path) {
    return create_unused_file(final_path, ".psd-tmp", ".psd-tmp-");
}

Result<void> refuse_directory(const std::filesystem::path& path) {
    std::error_code error;
    if (std::filesystem::is_directory(path, error)) {
        return Error{"refusing to replace directory " + path_to_utf8(path)};
    }
    return {};
}

bool same_saved_lead(const ManifestTrack& track, const ManifestTrack& owner) {
    return track.file_lead_bytes != 0 && track.file_lead_bytes == owner.file_lead_bytes &&
           track.file_lead_file == owner.file_lead_file;
}

struct StagedOutput {
    std::filesystem::path temp;
    std::filesystem::path final_path;
};

Result<void> publish_outputs(const std::vector<StagedOutput>& staged) {
    struct Moved {
        std::filesystem::path final_path;
        std::filesystem::path backup;
        bool had_original = false;
    };
    struct PrivateBackups {
        std::filesystem::path path;
        bool release = true;
        ~PrivateBackups() {
            if (release && !path.empty()) {
                std::error_code error;
                std::filesystem::remove_all(path, error);
            }
        }
    };
    for (const auto& item : staged) {
        if (is_read_only_file(item.final_path)) {
            return Error{"refusing to replace read-only file " + path_to_utf8(item.final_path)};
        }
    }
    std::vector<Moved> done;
    PrivateBackups backups;
    bool needs_backup = false;
    std::vector<std::filesystem::path> destinations;
    destinations.reserve(staged.size());
    for (const auto& item : staged) {
        destinations.push_back(item.final_path);
        std::error_code error;
        if (std::filesystem::exists(item.final_path, error) && !error) {
            needs_backup = true;
        } else if (error) {
            return Error{"failed to replace " + path_to_utf8(item.final_path)};
        }
    }
    if (needs_backup) {
        auto parent = staged.front().final_path.parent_path();
        if (parent.empty()) {
            parent = std::filesystem::path(".");
        }
        PSD_TRY_ASSIGN(created, create_private_directory(parent, destinations));
        backups.path = std::move(created);
    }
    std::uint32_t backup_index = 0;
    auto rollback = [&]() -> bool {
        bool restored = true;
        for (auto it = done.rbegin(); it != done.rend(); ++it) {
            std::error_code error;
            std::filesystem::remove(it->final_path, error);
            if (it->had_original) {
                error.clear();
                std::filesystem::rename(it->backup, it->final_path, error);
                if (error) {
                    restored = false;
                }
            }
        }
        if (!restored) {
            backups.release = false;
        }
        return restored;
    };
    auto finish_error = [&](const std::string& message) -> Result<void> {
        rollback();
        if (!backups.release && !backups.path.empty()) {
            return Error{message + "; the previous file is in " + path_to_utf8(backups.path)};
        }
        return Error{message};
    };
    try {
        for (const auto& item : staged) {
            Moved moved;
            moved.final_path = item.final_path;
            std::error_code error;
            moved.had_original = std::filesystem::exists(item.final_path, error);
            if (error) {
                return finish_error("failed to replace " + path_to_utf8(item.final_path));
            }
            auto directory = refuse_directory(item.final_path);
            if (!directory.ok()) {
                return finish_error(directory.error().message);
            }
            if (moved.had_original) {
                if (backups.path.empty()) {
                    return finish_error("failed to replace " + path_to_utf8(item.final_path));
                }
                moved.backup = backups.path / std::to_string(backup_index++);
                std::filesystem::rename(item.final_path, moved.backup, error);
                if (error) {
                    return finish_error("failed to replace " + path_to_utf8(item.final_path));
                }
            }
            std::filesystem::rename(item.temp, item.final_path, error);
            if (error) {
                std::error_code restore;
                if (moved.had_original) {
                    std::filesystem::rename(moved.backup, item.final_path, restore);
                    if (restore) {
                        backups.release = false;
                    }
                }
                return finish_error("failed to publish " + path_to_utf8(item.final_path));
            }
            done.push_back(std::move(moved));
        }
    } catch (...) {
        return finish_error("failed to publish the rebuilt files");
    }
    return {};
}

Result<std::uint32_t> track_start_sectors(const ManifestTrack& track) {
    if (!track.index00.empty()) {
        return cue_msf_to_sectors(track.index00);
    }
    if (track.index01.empty()) {
        return Error{"track " + std::to_string(track.number) + " is missing INDEX 01"};
    }
    return cue_msf_to_sectors(track.index01);
}

Result<void> validate_file_layout(const DiscManifest& manifest, bool standalone_iso) {
    struct Piece {
        const ManifestTrack* track = nullptr;
        std::uint64_t start = 0;
        std::uint64_t end = 0;
    };
    std::map<int, std::vector<Piece>> groups;
    std::vector<std::uint32_t> seen_numbers;
    std::vector<int> opened_groups;
    for (const auto& track : manifest.tracks) {
        if (standalone_iso && !track.is_data) {
            continue;
        }
        if (track.number < 1U || track.number > 99U) {
            return Error{"invalid track number " + std::to_string(track.number)};
        }
        if (!track.pregap_command.empty()) {
            PSD_TRY(cue_msf_to_sectors(track.pregap_command));
        }
        if (!track.postgap_command.empty()) {
            PSD_TRY(cue_msf_to_sectors(track.postgap_command));
        }
        PSD_TRY_ASSIGN(declared_size, sector_size_for_track_type(track.type));
        if (declared_size != track.sector_size) {
            return Error{"mixed sector sizes inside one cue FILE are not supported"};
        }
        if (track.index01.empty()) {
            return Error{"track " + std::to_string(track.number) + " is missing INDEX 01"};
        }
        if (std::find(seen_numbers.begin(), seen_numbers.end(), track.number) != seen_numbers.end()) {
            return Error{"duplicate cue track number " + std::to_string(track.number)};
        }
        seen_numbers.push_back(track.number);
        if (opened_groups.empty() || opened_groups.back() != track.file_group) {
            if (std::find(opened_groups.begin(), opened_groups.end(), track.file_group) != opened_groups.end()) {
                return Error{"track " + std::to_string(track.number) + " reopens a file after another file"};
            }
            opened_groups.push_back(track.file_group);
        }
        if (track.sector_size == 0) {
            return Error{"track " + std::to_string(track.number) + " has no sector size"};
        }
        PSD_TRY_ASSIGN(start_sectors, track_start_sectors(track));
        const auto start = static_cast<std::uint64_t>(start_sectors);
        const auto end = start + static_cast<std::uint64_t>(track.sector_count);
        if (end > 0xFFFFFFFFULL) {
            return Error{"track " + std::to_string(track.number) + " extends past the end of a file"};
        }
        if (static_cast<std::uint64_t>(track.pregap_sectors) > static_cast<std::uint64_t>(track.sector_count)) {
            return Error{"cue indexes for track " + std::to_string(track.number) + " are inconsistent"};
        }
        PSD_TRY_ASSIGN(index01, cue_msf_to_sectors(track.index01));
        const auto index = static_cast<std::uint64_t>(index01);
        if (index < start || index > end) {
            return Error{"cue indexes for track " + std::to_string(track.number) + " are inconsistent"};
        }
        std::vector<std::uint32_t> extra_seen;
        for (const auto& extra : track.extra_indexes) {
            if (extra.number < 2U || extra.number > 99U ||
                std::find(extra_seen.begin(), extra_seen.end(), extra.number) != extra_seen.end()) {
                return Error{"invalid cue index number " + std::to_string(extra.number)};
            }
            extra_seen.push_back(extra.number);
            PSD_TRY_ASSIGN(extra_at, cue_msf_to_sectors(extra.msf));
            if (static_cast<std::uint64_t>(extra_at) < index || static_cast<std::uint64_t>(extra_at) >= end) {
                return Error{"cue indexes for track " + std::to_string(track.number) + " are inconsistent"};
            }
        }
        if (track.is_data && static_cast<std::uint64_t>(track.pregap_sectors) +
                                     static_cast<std::uint64_t>(manifest.total_data_sectors) !=
                                 static_cast<std::uint64_t>(track.sector_count)) {
            return Error{"track " + std::to_string(track.number) + " does not match the data track"};
        }
        groups[track.file_group].push_back(Piece{&track, start, end});
    }
    for (const auto& [group, pieces] : groups) {
        (void)group;
        if (pieces.empty() || pieces.front().track == nullptr) {
            continue;
        }
        const auto& first = *pieces.front().track;
        const auto prefix = pieces.front().start * static_cast<std::uint64_t>(first.sector_size);
        if (first.file_lead_bytes != prefix) {
            if (first.file_lead_bytes == 0) {
                return Error{"track " + std::to_string(first.number) +
                             " is missing the bytes before its first index; extract the disc again"};
            }
            return Error{"file lead does not match the bytes before track " + std::to_string(first.number)};
        }
        for (std::size_t index = 1; index < pieces.size(); ++index) {
            const auto& piece = pieces[index];
            const auto& previous = pieces[index - 1U];
            if (piece.track->sector_size != first.sector_size) {
                return Error{"a rebuilt FILE mixes sector sizes"};
            }
            if (piece.track->file_lead_bytes != 0 && !same_saved_lead(*piece.track, first)) {
                return Error{"file lead for track " + std::to_string(piece.track->number) + " overlaps track " +
                             std::to_string(first.number)};
            }
            if (piece.start < previous.end) {
                return Error{"track " + std::to_string(piece.track->number) + " overlaps track " +
                             std::to_string(previous.track->number)};
            }
            if (piece.start > previous.end) {
                return Error{"track " + std::to_string(piece.track->number) + " does not continue from track " +
                             std::to_string(previous.track->number)};
            }
        }
    }
    return {};
}

bool mode_track(std::string_view type) {
    constexpr char kMode[] = {'M', 'O', 'D', 'E'};
    if (type.size() < sizeof(kMode)) {
        return false;
    }
    for (std::size_t index = 0; index < sizeof(kMode); ++index) {
        const auto character = type[index];
        const auto upper = character >= 'a' && character <= 'z' ? static_cast<char>(character - 'a' + 'A') : character;
        if (upper != kMode[index]) {
            return false;
        }
    }
    return true;
}

Result<void> validate_gap_kinds(const DiscManifest& manifest) {
    for (const auto& gap : manifest.gaps) {
        const bool cooked_kind = gap.kind == "raw_blob" || gap.kind == "zero_2048";
        const bool raw_kind = gap.kind == "raw_blob" || gap.kind == "zero_form2_no_edc" || gap.kind == "zero_form2_edc" ||
                              gap.kind == "zero_form1" || gap.kind == "zero_mode1";
        if (manifest.raw_2352 ? raw_kind : cooked_kind) {
            continue;
        }
        return Error{"gap kind " + gap.kind + " is not valid for this image"};
    }
    return {};
}

Result<void> write_at(std::fstream& stream, std::uint64_t offset, std::span<const std::uint8_t> data) {
    stream.clear();
    stream.seekp(static_cast<std::streamoff>(offset));
    if (!stream) {
        return Error{"failed to seek in the rebuilt image"};
    }
    if (!data.empty()) {
        std::vector<char> raw(data.size());
        std::memcpy(raw.data(), data.data(), data.size());
        stream.write(raw.data(), static_cast<std::streamsize>(raw.size()));
        if (!stream) {
            return Error{"failed to write the rebuilt image"};
        }
    }
    return {};
}

Result<void> read_exact(std::ifstream& input, std::span<std::uint8_t> dest) {
    if (dest.empty()) {
        return {};
    }
    std::vector<char> raw(dest.size());
    input.read(raw.data(), static_cast<std::streamsize>(raw.size()));
    const auto got = input.gcount();
    if (got < 0 || static_cast<std::size_t>(got) != dest.size()) {
        return Error{"unexpected end of an extracted file"};
    }
    std::memcpy(dest.data(), raw.data(), dest.size());
    return {};
}

Result<void> patch_data_length(std::vector<std::uint8_t>& directory, std::uint32_t record_offset, std::uint32_t value) {
    if (static_cast<std::uint64_t>(record_offset) + 18U > directory.size()) {
        return Error{"directory record offset is outside the saved directory"};
    }
    if (directory[record_offset] < 34U) {
        return Error{"directory record offset does not point at a record"};
    }
    const auto at = static_cast<std::size_t>(record_offset) + 10U;
    directory[at + 0] = static_cast<std::uint8_t>(value & 0xFFU);
    directory[at + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    directory[at + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    directory[at + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
    directory[at + 4] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
    directory[at + 5] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    directory[at + 6] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    directory[at + 7] = static_cast<std::uint8_t>(value & 0xFFU);
    return {};
}

SubheaderSpec subheader_at(const ManifestFile& file, std::uint32_t sector_index, std::uint32_t logical_sectors) {
    SubheaderSpec subheader;
    bool replaced = false;
    for (const auto& override_entry : file.overrides) {
        if (override_entry.sector_index == sector_index) {
            subheader = override_entry.subheader;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        subheader.file_num = file.file_num;
        subheader.channel = file.channel;
        subheader.coding_info = file.coding_info;
        const auto last = logical_sectors == 0U ? 0U : logical_sectors - 1U;
        subheader.submode = sector_index == last ? file.submode_last : file.submode_body;
    }
    if (logical_sectors > 0U && sector_index + 1U == logical_sectors) {
        const auto end_marks = static_cast<std::uint8_t>(file.submode_last & (kSubmodeEor | kSubmodeEof));
        subheader.submode = static_cast<std::uint8_t>(subheader.submode | end_marks);
    }
    return subheader;
}

Result<void> write_encoded_sector(OpenBin& bin,
                                  std::uint64_t base,
                                  bool raw_2352,
                                  std::uint8_t sector_mode,
                                  std::uint32_t lba,
                                  std::span<const std::uint8_t, kUserDataForm1Size> user,
                                  SubheaderSpec subheader) {
    const auto offset = base + (static_cast<std::uint64_t>(lba) * bin.sector_size);
    if (!raw_2352) {
        return write_at(bin.stream, offset, user);
    }
    if (sector_mode == 1) {
        const auto sector = encode_mode1_sector(lba, user);
        return write_at(bin.stream, offset, sector);
    }
    const XaSubheader xa{subheader.file_num, subheader.channel, subheader.submode, subheader.coding_info};
    const auto sector = encode_mode2_form1_sector(lba, xa, user);
    return write_at(bin.stream, offset, sector);
}

Result<void> write_user_bytes(OpenBin& bin,
                              std::uint64_t base,
                              bool raw_2352,
                              std::uint8_t sector_mode,
                              std::uint32_t lba,
                              std::span<const std::uint8_t> bytes,
                              const std::vector<SubheaderSpec>& subheaders) {
    const auto sectors = div_ceil_u32(static_cast<std::uint32_t>(bytes.size()), 2048U);
    if (subheaders.size() != sectors) {
        return Error{"subheader count does not match the bytes at LBA " + std::to_string(lba)};
    }
    for (std::uint32_t index = 0; index < sectors; ++index) {
        std::array<std::uint8_t, kUserDataForm1Size> user{};
        const auto start = static_cast<std::size_t>(index) * kUserDataForm1Size;
        const auto count = std::min(kUserDataForm1Size, bytes.size() - start);
        if (count > 0) {
            std::memcpy(user.data(), bytes.data() + start, count);
        }
        PSD_TRY(write_encoded_sector(bin, base, raw_2352, sector_mode, lba + index, user, subheaders[index]));
    }
    return {};
}

Result<std::filesystem::path> manifest_file(const std::filesystem::path& root, const std::string& relative) {
    PSD_TRY(check_manifest_relative_path(relative));
    return root / path_from_utf8(relative);
}

Result<void> stream_file_at(std::fstream& stream,
                            std::uint64_t offset,
                            const std::filesystem::path& path,
                            std::uint64_t expected,
                            std::string_view problem) {
    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    if (error) {
        return Error{"failed to open " + path_to_utf8(path)};
    }
    if (static_cast<std::uintmax_t>(size) != expected) {
        return Error{std::string(problem)};
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return Error{"failed to open " + path_to_utf8(path)};
    }
    std::vector<std::uint8_t> buffer(64U * 1024U);
    std::uint64_t done = 0;
    while (done < expected) {
        const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), expected - done));
        PSD_TRY(read_exact(input, std::span<std::uint8_t>(buffer.data(), count)));
        PSD_TRY(write_at(stream, offset + done, std::span<const std::uint8_t>(buffer.data(), count)));
        done += static_cast<std::uint64_t>(count);
    }
    return {};
}

OpenBin* find_group(std::vector<OpenBin>& bins, int group) {
    for (auto& bin : bins) {
        if (bin.group == group) {
            return &bin;
        }
    }
    return nullptr;
}

}  // namespace

Result<std::filesystem::path> build_disc(const std::filesystem::path& manifest_path, const std::filesystem::path& output) {
    PSD_TRY_ASSIGN(manifest, load_manifest(manifest_path));
    const auto root = manifest_path.has_parent_path() ? manifest_path.parent_path() : std::filesystem::path(".");
    if (manifest.tracks.empty()) {
        return Error{"manifest does not contain a track"};
    }
    const ManifestTrack* data_track = nullptr;
    std::size_t data_tracks = 0;
    for (const auto& track : manifest.tracks) {
        if (!track.is_data) {
            continue;
        }
        ++data_tracks;
        if (data_track == nullptr) {
            data_track = &track;
        }
    }
    if (data_tracks == 0) {
        return Error{"manifest does not contain a data track"};
    }
    if (data_tracks != 1) {
        return Error{"manifest contains more than one data track"};
    }
    const ManifestTrack* first_mode = nullptr;
    for (const auto& track : manifest.tracks) {
        if (mode_track(track.type)) {
            first_mode = &track;
            break;
        }
    }
    if (first_mode == nullptr || !first_mode->is_data) {
        return Error{"manifest data track is not the first MODE track"};
    }
    if (manifest.raw_2352 && data_track->sector_size != kRawSectorSize) {
        return Error{"raw manifest data track is not 2352 bytes per sector"};
    }
    if (!manifest.raw_2352 && data_track->sector_size != kUserDataForm1Size) {
        return Error{"cooked manifest data track is not 2048 bytes per sector"};
    }

    std::map<std::string, std::uint64_t> host_sizes;
    for (const auto& file : manifest.files) {
        if (!file.alias_of.empty()) {
            continue;
        }
        PSD_TRY_ASSIGN(path, manifest_file(root, file.host_path));
        std::error_code error;
        const auto size = std::filesystem::file_size(path, error);
        if (error) {
            return Error{"missing extracted file " + path_to_utf8(path)};
        }
        host_sizes.emplace(file.host_path, static_cast<std::uint64_t>(size));
    }

    std::vector<std::vector<std::uint8_t>> directories;
    directories.reserve(manifest.directories.size());
    for (const auto& directory : manifest.directories) {
        PSD_TRY_ASSIGN(directory_path, manifest_file(root, directory.raw_file));
        PSD_TRY_ASSIGN(bytes, read_binary_file(directory_path));
        if (bytes.size() != directory.size) {
            return Error{"directory " + directory.path + " has the wrong size"};
        }
        directories.push_back(std::move(bytes));
    }
    std::vector<std::vector<std::uint8_t>> directory_dirty(directories.size());

    for (const auto& file : manifest.files) {
        const auto& key = file.alias_of.empty() ? file.host_path : file.alias_of;
        PSD_TRY(check_manifest_relative_path(key));
        const auto found = host_sizes.find(key);
        if (found == host_sizes.end()) {
            return Error{"missing extracted file for " + file.iso_path};
        }
        if (file.extraction_mode == "track_span") {
            const ManifestTrack* audio = nullptr;
            for (const auto& track : manifest.tracks) {
                if (track.number == file.span_track) {
                    audio = &track;
                }
            }
            if (audio == nullptr || audio->sector_size == 0) {
                return Error{file.iso_path + " does not match an audio track"};
            }
            const auto expected = static_cast<std::uint64_t>(file.sector_count) * audio->sector_size;
            if (found->second != expected ||
                static_cast<std::uint64_t>(file.span_offset) + file.sector_count > audio->sector_count) {
                return Error{file.iso_path + " does not match its audio track"};
            }
            continue;
        }
        if (file.extraction_mode != "raw_2352" && file.extraction_mode != "data_2048") {
            return Error{"unknown extraction mode for " + file.iso_path};
        }
        if (file.extents.empty() && found->second != 0) {
            return Error{file.iso_path + " has no extents"};
        }
        if (file.extraction_mode == "raw_2352") {
            std::uint64_t extent_sectors = 0;
            for (const auto& extent : file.extents) {
                extent_sectors += extent.sector_count;
            }
            const auto expected = static_cast<std::uint64_t>(file.sector_count) * kRawSectorSize;
            if (extent_sectors != file.sector_count || found->second != expected) {
                return Error{"raw file " + file.iso_path + " extents do not cover the saved sectors"};
            }
            continue;
        }
        if (found->second > 0xFFFFFFFFULL) {
            return Error{file.iso_path + " is larger than 4 GiB"};
        }
        const auto new_size = static_cast<std::uint32_t>(found->second);
        if (file.extents.size() != 1) {
            if (new_size != file.size) {
                return Error{"multi-extent file " + file.iso_path + " cannot change size"};
            }
            continue;
        }
        const auto& extent = file.extents.front();
        if (new_size == extent.data_length) {
            continue;
        }
        const auto needed = div_ceil_u32(new_size, 2048U);
        if (needed > extent.sector_count) {
            return Error{file.iso_path + " needs " + std::to_string(needed) + " sectors but only " +
                         std::to_string(extent.sector_count) + " are allocated"};
        }
        if (file.directory_index >= directories.size()) {
            return Error{"directory index is out of range for " + file.iso_path};
        }
        PSD_TRY(patch_data_length(directories[file.directory_index], file.record_offset, new_size));
        const auto dirty_sector = file.record_offset / 2048U;
        auto& dirty = directory_dirty[file.directory_index];
        if (dirty.size() <= dirty_sector) {
            dirty.resize(dirty_sector + 1U, 0);
        }
        dirty[dirty_sector] = 1;
    }

    bool extra_audio = false;
    for (const auto& track : manifest.tracks) {
        if (!track.is_data) {
            extra_audio = true;
        }
    }
    bool playback_metadata = !manifest.catalog.empty() || data_track->type != "MODE1/2048";
    for (const auto& track : manifest.tracks) {
        if (!track.flags.empty() || !track.isrc.empty() || !track.extra_indexes.empty()) {
            playback_metadata = true;
        }
    }
    const bool layout_needs_cue = extra_audio || playback_metadata || data_track->number != 1U || data_track->pregap_sectors > 0 ||
                                  !data_track->index00.empty() || data_track->file_lead_bytes > 0 ||
                                  !data_track->pregap_command.empty() || !data_track->postgap_command.empty();
    const bool standalone_iso = manifest.source_format == "iso_2048" && !layout_needs_cue;
    PSD_TRY(validate_file_layout(manifest, standalone_iso));
    PSD_TRY(validate_gap_kinds(manifest));
    std::filesystem::path prefix = output;
    std::filesystem::path cue_path;
    const auto image_extension = [](const std::filesystem::path& path, std::string_view extension) {
        return iequals(path_to_utf8(path.extension()), extension);
    };
    if (standalone_iso) {
        if (!image_extension(prefix, ".iso")) {
            prefix += ".iso";
        }
    } else if (image_extension(prefix, ".cue") || image_extension(prefix, ".bin") || image_extension(prefix, ".iso")) {
        prefix.replace_extension();
    }
    if (!standalone_iso) {
        cue_path = prefix;
        cue_path += ".cue";
    }
    if (prefix.has_parent_path()) {
        std::error_code error;
        std::filesystem::create_directories(standalone_iso ? prefix.parent_path() : cue_path.parent_path(), error);
        if (error) {
            return Error{"failed to create output directory"};
        }
    }

    std::vector<OpenBin> bins;
    for (const auto& track : manifest.tracks) {
        if (standalone_iso && !track.is_data) {
            continue;
        }
        PSD_TRY_ASSIGN(start, track_start_sectors(track));
        if (!track.index01.empty()) {
            PSD_TRY_ASSIGN(index01, cue_msf_to_sectors(track.index01));
            if (index01 < start || index01 - start != track.pregap_sectors) {
                return Error{"track " + std::to_string(track.number) + " indexes do not match its pregap"};
            }
        }
        const auto end = static_cast<std::uint64_t>(start) + track.sector_count;
        if (end > 0xFFFFFFFFULL) {
            return Error{"track " + std::to_string(track.number) + " extends past the end of a file"};
        }
        auto* existing = find_group(bins, track.file_group);
        if (existing == nullptr) {
            OpenBin created;
            created.group = track.file_group;
            created.sector_size = track.sector_size;
            created.sectors = static_cast<std::uint32_t>(end);
            created.contains_data = track.is_data;
            bins.push_back(std::move(created));
        } else {
            if (existing->sector_size != track.sector_size) {
                return Error{"a rebuilt FILE mixes sector sizes"};
            }
            if (end > existing->sectors) {
                existing->sectors = static_cast<std::uint32_t>(end);
            }
            existing->contains_data = existing->contains_data || track.is_data;
        }
    }

    const auto single_bin = bins.size() == 1;
    for (auto& bin : bins) {
        if (standalone_iso) {
            bin.path = prefix;
        } else if (single_bin || bin.contains_data) {
            bin.path = prefix;
            bin.path += ".bin";
        } else {
            std::uint32_t number = 0;
            for (const auto& track : manifest.tracks) {
                if (track.file_group == bin.group) {
                    number = track.number;
                    break;
                }
            }
            bin.path = prefix;
            bin.path += std::string("_track") + (number < 10U ? "0" : "") + std::to_string(number) + ".bin";
        }
    }
    for (std::size_t left = 0; left < bins.size(); ++left) {
        for (std::size_t right = left + 1U; right < bins.size(); ++right) {
            if (bins[left].path == bins[right].path) {
                return Error{"two rebuilt files would replace " + path_to_utf8(bins[left].path)};
            }
        }
    }
    for (auto& bin : bins) {
        if (bin.path.has_parent_path()) {
            std::error_code error;
            std::filesystem::create_directories(bin.path.parent_path(), error);
            if (error) {
                return Error{"failed to create " + path_to_utf8(bin.path.parent_path())};
            }
        }
    }

    auto require_input = [&](const std::string& relative) -> Result<void> {
        if (relative.empty()) {
            return {};
        }
        PSD_TRY_ASSIGN(path, manifest_file(root, relative));
        std::error_code error;
        if (!std::filesystem::exists(path, error) || error) {
            return Error{"missing extracted file " + path_to_utf8(path)};
        }
        auto conflicts = [&](const std::filesystem::path& destination) -> Result<void> {
            if (destination.empty() || !std::filesystem::exists(destination, error) || error) {
                return {};
            }
            if (std::filesystem::equivalent(destination, path, error) && !error) {
                return Error{"refusing to overwrite input " + path_to_utf8(path)};
            }
            return {};
        };
        for (const auto& bin : bins) {
            PSD_TRY(conflicts(bin.path));
        }
        PSD_TRY(conflicts(cue_path));
        return {};
    };
    PSD_TRY(require_input(manifest.system_area_file));
    PSD_TRY(require_input(manifest.volume_descriptors_file));
    PSD_TRY(require_input(manifest.volume_descriptors_raw_file));
    PSD_TRY(require_input(manifest.l_path_table_file));
    PSD_TRY(require_input(manifest.l_path_table_raw_file));
    PSD_TRY(require_input(manifest.m_path_table_file));
    PSD_TRY(require_input(manifest.m_path_table_raw_file));
    for (const auto& directory : manifest.directories) {
        PSD_TRY(require_input(directory.raw_file));
        PSD_TRY(require_input(directory.verbatim_file));
    }
    for (const auto& file : manifest.files) {
        if (file.alias_of.empty()) {
            PSD_TRY(require_input(file.host_path));
        }
    }
    for (const auto& gap : manifest.gaps) {
        PSD_TRY(require_input(gap.file));
    }
    for (const auto& track : manifest.tracks) {
        if (standalone_iso && !track.is_data) {
            continue;
        }
        PSD_TRY(require_input(track.host_file));
        PSD_TRY(require_input(track.pregap_file));
        PSD_TRY(require_input(track.file_lead_file));
    }
    {
        std::error_code error;
        if (std::filesystem::exists(manifest_path) ) {
            auto conflicts = [&](const std::filesystem::path& destination) -> Result<void> {
                if (!destination.empty() && std::filesystem::exists(destination, error) &&
                    std::filesystem::equivalent(destination, manifest_path, error) && !error) {
                    return Error{"refusing to overwrite the manifest"};
                }
                return {};
            };
            for (const auto& bin : bins) {
                PSD_TRY(conflicts(bin.path));
            }
            PSD_TRY(conflicts(cue_path));
        }
    }

    for (const auto& file : manifest.files) {
        if (file.alias_of.empty()) {
            continue;
        }
        const ManifestFile* primary = nullptr;
        for (const auto& other : manifest.files) {
            if (other.alias_of.empty() && other.host_path == file.alias_of) {
                primary = &other;
            }
        }
        if (primary == nullptr || primary->extents.size() != file.extents.size()) {
            return Error{file.iso_path + " alias does not match " + file.alias_of};
        }
        for (std::size_t index = 0; index < file.extents.size(); ++index) {
            const auto& alias_extent = file.extents[index];
            const auto& primary_extent = primary->extents[index];
            if (alias_extent.lba != primary_extent.lba || alias_extent.sector_count != primary_extent.sector_count ||
                alias_extent.data_length != primary_extent.data_length ||
                alias_extent.file_unit_size != primary_extent.file_unit_size ||
                alias_extent.interleave_gap != primary_extent.interleave_gap) {
                return Error{file.iso_path + " alias does not match " + file.alias_of};
            }
        }
    }

    std::vector<std::uint8_t> covered(manifest.total_data_sectors, 0);
    auto claim = [&](std::uint32_t lba, std::uint32_t count, std::uint8_t kind, const std::string& label) -> Result<void> {
        if (count == 0) {
            return {};
        }
        if (static_cast<std::uint64_t>(lba) + count > covered.size()) {
            return Error{label + " extends past the data track at LBA " + std::to_string(lba)};
        }
        for (std::uint32_t index = 0; index < count; ++index) {
            auto& cell = covered[lba + index];
            if (kind == 3 && cell != 0) {
                return Error{"gap overlaps another disc region at LBA " + std::to_string(lba + index)};
            }
            if (kind != 3 && cell == 1) {
                return Error{label + " overlaps another disc region at LBA " + std::to_string(lba + index)};
            }
            if (cell == 0) {
                cell = kind;
            }
        }
        return {};
    };
    PSD_TRY(claim(0, std::min<std::uint32_t>(16U, manifest.total_data_sectors), 1, "system area"));
    for (const auto lba : manifest.volume_descriptor_lbas) {
        PSD_TRY(claim(lba, 1, 1, "volume descriptor"));
    }
    if (manifest.l_path_table_size > 0) {
        PSD_TRY(claim(manifest.l_path_table_lba, div_ceil_u32(manifest.l_path_table_size, 2048U), 1, "L path table"));
    }
    if (manifest.m_path_table_size > 0 && manifest.m_path_table_lba != manifest.l_path_table_lba) {
        PSD_TRY(claim(manifest.m_path_table_lba, div_ceil_u32(manifest.m_path_table_size, 2048U), 1, "M path table"));
    }
    for (const auto& directory : manifest.directories) {
        PSD_TRY(claim(directory.lba, div_ceil_u32(directory.size, 2048U), 1, "directory " + directory.path));
    }
    for (const auto& file : manifest.files) {
        if (!file.alias_of.empty() || file.extraction_mode == "track_span") {
            continue;
        }
        for (const auto& extent : file.extents) {
            for (std::uint32_t index = 0; index < extent.sector_count; ++index) {
                const auto lba = file.extraction_mode == "data_2048"
                                     ? interleaved_lba(extent.lba, index, extent.file_unit_size, extent.interleave_gap)
                                     : extent.lba + index;
                PSD_TRY(claim(lba, 1, 2, file.iso_path));
            }
        }
    }
    for (const auto& gap : manifest.gaps) {
        PSD_TRY(claim(gap.start_lba, gap.count, 3, "gap"));
    }
    for (std::uint32_t lba = 0; lba < covered.size(); ++lba) {
        if (covered[lba] == 0) {
            return Error{"data sector " + std::to_string(lba) + " is missing from the manifest"};
        }
    }

    for (const auto& bin : bins) {
        PSD_TRY(refuse_directory(bin.path));
    }
    if (!standalone_iso) {
        PSD_TRY(refuse_directory(cue_path));
    }

    TemporaryOutputs temps;
    struct StreamGuard {
        std::vector<OpenBin>& bins;
        ~StreamGuard() {
            for (auto& bin : bins) {
                if (bin.stream.is_open()) {
                    bin.stream.close();
                }
            }
        }
    } streams{bins};
    for (auto& bin : bins) {
        PSD_TRY_ASSIGN(temp_path, unused_temp(bin.path));
        bin.temp_path = std::move(temp_path);
        temps.paths.push_back(bin.temp_path);
        bin.stream.open(bin.temp_path, std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
        if (!bin.stream) {
            return Error{"failed to create " + path_to_utf8(bin.temp_path)};
        }
        const auto bytes = static_cast<std::uint64_t>(bin.sectors) * bin.sector_size;
        if (bytes > 0) {
            bin.stream.seekp(static_cast<std::streamoff>(bytes - 1U));
            bin.stream.put('\0');
            if (!bin.stream) {
                return Error{"failed to size " + path_to_utf8(bin.temp_path)};
            }
        }
    }

    auto* data_bin = find_group(bins, data_track->file_group);
    if (data_bin == nullptr) {
        return Error{"data track output file is missing"};
    }
    PSD_TRY_ASSIGN(data_start, track_start_sectors(*data_track));
    const auto iso_start = data_start + data_track->pregap_sectors;
    if (static_cast<std::uint64_t>(iso_start) + manifest.total_data_sectors >
        static_cast<std::uint64_t>(data_start) + data_track->sector_count) {
        return Error{"data track is smaller than the ISO image"};
    }
    const auto iso_base = static_cast<std::uint64_t>(iso_start) * data_bin->sector_size;
    const auto sector_mode = manifest.sector_mode == 0 && manifest.raw_2352 ? static_cast<std::uint8_t>(2) : manifest.sector_mode;

    {
        PSD_TRY_ASSIGN(system_path, manifest_file(root, manifest.system_area_file));
        PSD_TRY_ASSIGN(system, read_binary_file(system_path));
        const auto system_count = std::min<std::uint32_t>(16U, manifest.total_data_sectors);
        const auto expected = static_cast<std::uint64_t>(system_count) * data_bin->sector_size;
        if (system.size() != expected) {
            return Error{"system_area.bin has a different size than the data track"};
        }
        PSD_TRY(write_at(data_bin->stream, iso_base, system));
    }
    {
        if (!manifest.volume_descriptors_raw_file.empty() && manifest.raw_2352) {
            PSD_TRY_ASSIGN(raw_path, manifest_file(root, manifest.volume_descriptors_raw_file));
            const auto expected = static_cast<std::uint64_t>(manifest.volume_descriptor_lbas.size()) * kRawSectorSize;
            std::error_code error;
            const auto size = std::filesystem::file_size(raw_path, error);
            if (error || static_cast<std::uintmax_t>(size) != expected) {
                return Error{"volume descriptor raw file has the wrong size"};
            }
            std::ifstream input(raw_path, std::ios::binary);
            if (!input) {
                return Error{"failed to open " + path_to_utf8(raw_path)};
            }
            for (const auto lba : manifest.volume_descriptor_lbas) {
                std::array<std::uint8_t, kRawSectorSize> sector{};
                PSD_TRY(read_exact(input, sector));
                const auto offset = iso_base + (static_cast<std::uint64_t>(lba) * data_bin->sector_size);
                PSD_TRY(write_at(data_bin->stream, offset, sector));
            }
        } else {
            PSD_TRY_ASSIGN(descriptor_path, manifest_file(root, manifest.volume_descriptors_file));
            PSD_TRY_ASSIGN(descriptors, read_binary_file(descriptor_path));
            if (descriptors.size() != manifest.volume_descriptor_lbas.size() * kUserDataForm1Size ||
                manifest.volume_descriptor_subheaders.size() != manifest.volume_descriptor_lbas.size()) {
                return Error{"volume descriptor bytes do not match the manifest"};
            }
            for (std::size_t index = 0; index < manifest.volume_descriptor_lbas.size(); ++index) {
                std::array<std::uint8_t, kUserDataForm1Size> user{};
                std::memcpy(user.data(), descriptors.data() + (index * kUserDataForm1Size), user.size());
                PSD_TRY(write_encoded_sector(*data_bin, iso_base, manifest.raw_2352, sector_mode,
                                             manifest.volume_descriptor_lbas[index], user,
                                             manifest.volume_descriptor_subheaders[index]));
            }
        }
    }
    if (!manifest.l_path_table_raw_file.empty() && manifest.raw_2352) {
        PSD_TRY_ASSIGN(raw_path, manifest_file(root, manifest.l_path_table_raw_file));
        const auto sectors = div_ceil_u32(manifest.l_path_table_size, 2048U);
        PSD_TRY(stream_file_at(data_bin->stream, iso_base + (static_cast<std::uint64_t>(manifest.l_path_table_lba) * data_bin->sector_size),
                               raw_path, static_cast<std::uint64_t>(sectors) * kRawSectorSize,
                               "L path table raw file has the wrong size"));
    } else if (manifest.l_path_table_size > 0) {
        PSD_TRY_ASSIGN(table_path, manifest_file(root, manifest.l_path_table_file));
        PSD_TRY_ASSIGN(table, read_binary_file(table_path));
        const auto l_padded = static_cast<std::uint64_t>(div_ceil_u32(manifest.l_path_table_size, 2048U)) * 2048U;
        if (table.size() != manifest.l_path_table_size && table.size() != l_padded) {
            return Error{"L path table has the wrong size"};
        }
        PSD_TRY(write_user_bytes(*data_bin, iso_base, manifest.raw_2352, sector_mode, manifest.l_path_table_lba, table,
                                 manifest.l_path_subheaders));
    }
    if (!manifest.m_path_table_raw_file.empty() && manifest.raw_2352) {
        PSD_TRY_ASSIGN(raw_path, manifest_file(root, manifest.m_path_table_raw_file));
        const auto sectors = div_ceil_u32(manifest.m_path_table_size, 2048U);
        PSD_TRY(stream_file_at(data_bin->stream, iso_base + (static_cast<std::uint64_t>(manifest.m_path_table_lba) * data_bin->sector_size),
                               raw_path, static_cast<std::uint64_t>(sectors) * kRawSectorSize,
                               "M path table raw file has the wrong size"));
    } else if (manifest.m_path_table_size > 0) {
        PSD_TRY_ASSIGN(table_path, manifest_file(root, manifest.m_path_table_file));
        PSD_TRY_ASSIGN(table, read_binary_file(table_path));
        const auto m_padded = static_cast<std::uint64_t>(div_ceil_u32(manifest.m_path_table_size, 2048U)) * 2048U;
        if (table.size() != manifest.m_path_table_size && table.size() != m_padded) {
            return Error{"M path table has the wrong size"};
        }
        PSD_TRY(write_user_bytes(*data_bin, iso_base, manifest.raw_2352, sector_mode, manifest.m_path_table_lba, table,
                                 manifest.m_path_subheaders));
    }
    for (std::size_t index = 0; index < manifest.directories.size(); ++index) {
        const auto& directory = manifest.directories[index];
        const auto sectors = div_ceil_u32(directory.size, 2048U);
        bool any_dirty = false;
        for (const auto flag : directory_dirty[index]) {
            if (flag != 0) {
                any_dirty = true;
            }
        }
        if (!directory.verbatim_file.empty() && manifest.raw_2352 && !any_dirty) {
            PSD_TRY_ASSIGN(raw_path, manifest_file(root, directory.verbatim_file));
            PSD_TRY(stream_file_at(data_bin->stream, iso_base + (static_cast<std::uint64_t>(directory.lba) * data_bin->sector_size),
                                   raw_path, static_cast<std::uint64_t>(sectors) * kRawSectorSize,
                                   "directory raw file has the wrong size"));
        } else if (!directory.verbatim_file.empty() && manifest.raw_2352) {
            PSD_TRY_ASSIGN(raw_path, manifest_file(root, directory.verbatim_file));
            std::ifstream verbatim(raw_path, std::ios::binary);
            if (!verbatim) {
                return Error{"failed to open " + path_to_utf8(raw_path)};
            }
            for (std::uint32_t sector = 0; sector < sectors; ++sector) {
                const auto dirty = sector < directory_dirty[index].size() && directory_dirty[index][sector] != 0;
                if (!dirty) {
                    std::array<std::uint8_t, kRawSectorSize> raw{};
                    PSD_TRY(read_exact(verbatim, raw));
                    const auto offset = iso_base + (static_cast<std::uint64_t>(directory.lba + sector) * data_bin->sector_size);
                    PSD_TRY(write_at(data_bin->stream, offset, raw));
                    continue;
                }
                verbatim.seekg(kRawSectorSize, std::ios::cur);
                std::array<std::uint8_t, kUserDataForm1Size> user{};
                const auto start = static_cast<std::size_t>(sector) * kUserDataForm1Size;
                if (start < directories[index].size()) {
                    const auto count = std::min(kUserDataForm1Size, directories[index].size() - start);
                    std::memcpy(user.data(), directories[index].data() + start, count);
                }
                if (sector >= directory.subheaders.size()) {
                    return Error{"directory is missing a subheader"};
                }
                PSD_TRY(write_encoded_sector(*data_bin, iso_base, true, sector_mode, directory.lba + sector, user,
                                             directory.subheaders[sector]));
            }
        } else {
            PSD_TRY(write_user_bytes(*data_bin, iso_base, manifest.raw_2352, sector_mode, directory.lba, directories[index],
                                     directory.subheaders));
        }
    }

    std::map<std::uint32_t, int> shared_uses;
    for (const auto& file : manifest.files) {
        if (!file.alias_of.empty() || file.extraction_mode == "track_span") {
            continue;
        }
        for (const auto& extent : file.extents) {
            for (std::uint32_t index = 0; index < extent.sector_count; ++index) {
                const auto lba = file.extraction_mode == "data_2048"
                                     ? interleaved_lba(extent.lba, index, extent.file_unit_size, extent.interleave_gap)
                                     : extent.lba + index;
                shared_uses[lba] += 1;
            }
        }
    }
    struct WrittenSector {
        std::string path;
        std::vector<std::uint8_t> bytes;
        std::vector<std::uint8_t> owned;
    };
    std::map<std::uint32_t, WrittenSector> agreed;

    for (const auto& file : manifest.files) {
        if (!file.alias_of.empty()) {
            continue;
        }
        const auto& key = file.host_path;
        PSD_TRY_ASSIGN(file_path, manifest_file(root, key));
        std::ifstream input(file_path, std::ios::binary);
        if (!input) {
            return Error{"failed to open " + path_to_utf8(file_path)};
        }
        const auto new_size = static_cast<std::uint32_t>(host_sizes.at(key));
        if (file.extraction_mode == "track_span") {
            const ManifestTrack* audio = nullptr;
            for (const auto& track : manifest.tracks) {
                if (track.number == file.span_track) {
                    audio = &track;
                }
            }
            if (audio == nullptr || audio->host_file.empty()) {
                return Error{file.iso_path + " does not match an audio track"};
            }
            PSD_TRY_ASSIGN(audio_path, manifest_file(root, audio->host_file));
            const auto slice = static_cast<std::uint64_t>(file.span_offset) * audio->sector_size;
            std::ifstream audio_input(audio_path, std::ios::binary);
            audio_input.seekg(static_cast<std::streamoff>(slice));
            if (!audio_input) {
                return Error{"failed to open " + path_to_utf8(audio_path)};
            }
            std::vector<std::uint8_t> host(new_size);
            std::vector<std::uint8_t> from_track(new_size);
            if (new_size > 0) {
                PSD_TRY(read_exact(input, host));
                PSD_TRY(read_exact(audio_input, from_track));
            }
            if (host != from_track) {
                PSD_TRY_ASSIGN(current_track, sha256_file(audio_path));
                if (current_track == audio->sha256) {
                    return Error{file.iso_path + " differs from " + audio->host_file + "; edit the track file"};
                }
            }
            continue;
        }
        const auto logical_sectors = file.extraction_mode == "data_2048" ? div_ceil_u32(new_size, 2048U) : file.sector_count;
        std::uint32_t sector_index = 0;
        for (const auto& extent : file.extents) {
            if (file.extraction_mode == "raw_2352") {
                for (std::uint32_t index = 0; index < extent.sector_count; ++index) {
                    std::array<std::uint8_t, kRawSectorSize> sector{};
                    PSD_TRY(read_exact(input, sector));
                    const auto lba = extent.lba + index;
                    if (lba >= manifest.total_data_sectors) {
                        return Error{file.iso_path + " writes outside the data track"};
                    }
                    const auto uses = shared_uses.find(lba);
                    if (uses != shared_uses.end() && uses->second > 1) {
                        const auto found = agreed.find(lba);
                        if (found == agreed.end()) {
                            agreed.emplace(lba, WrittenSector{file.iso_path, std::vector<std::uint8_t>(sector.begin(), sector.end()),
                                                              std::vector<std::uint8_t>(sector.size(), 1)});
                        } else if (found->second.bytes.size() != sector.size() ||
                                   std::memcmp(found->second.bytes.data(), sector.data(), sector.size()) != 0) {
                            return Error{file.iso_path + " and " + found->second.path + " disagree at LBA " + std::to_string(lba)};
                        }
                    }
                    const auto offset = iso_base + (static_cast<std::uint64_t>(lba) * data_bin->sector_size);
                    PSD_TRY(write_at(data_bin->stream, offset, sector));
                }
                sector_index += extent.sector_count;
                continue;
            }
            auto logical = extent.data_length;
            std::vector<std::uint8_t> tail;
            if (file.extents.size() == 1) {
                logical = new_size;
            }
            if (logical == extent.data_length && !extent.tail_hex.empty()) {
                PSD_TRY_ASSIGN(decoded, from_hex(extent.tail_hex));
                tail = std::move(decoded);
            }
            auto remaining = logical;
            std::size_t tail_at = 0;
            for (std::uint32_t index = 0; index < extent.sector_count; ++index) {
                std::array<std::uint8_t, kUserDataForm1Size> user{};
                std::uint32_t filled = 0;
                if (remaining > 0) {
                    const auto count = std::min<std::uint32_t>(remaining, static_cast<std::uint32_t>(user.size()));
                    PSD_TRY(read_exact(input, std::span<std::uint8_t>(user.data(), count)));
                    remaining -= count;
                    filled = count;
                }
                if (filled < user.size() && tail_at < tail.size()) {
                    const auto count = std::min(user.size() - filled, tail.size() - tail_at);
                    std::memcpy(user.data() + filled, tail.data() + tail_at, count);
                    tail_at += count;
                }
                const auto lba = interleaved_lba(extent.lba, index, extent.file_unit_size, extent.interleave_gap);
                if (lba >= manifest.total_data_sectors) {
                    return Error{file.iso_path + " writes outside the data track"};
                }
                const auto uses = shared_uses.find(lba);
                if (uses != shared_uses.end() && uses->second > 1) {
                    const auto found = agreed.find(lba);
                    if (found == agreed.end()) {
                        WrittenSector sector;
                        sector.path = file.iso_path;
                        sector.bytes.assign(user.begin(), user.end());
                        sector.owned.assign(user.size(), 0);
                        for (std::uint32_t byte = 0; byte < filled && byte < sector.owned.size(); ++byte) {
                            sector.owned[byte] = 1;
                        }
                        agreed.emplace(lba, std::move(sector));
                    } else {
                        auto& prior = found->second;
                        if (prior.bytes.size() != user.size() || prior.owned.size() != user.size()) {
                            return Error{file.iso_path + " and " + prior.path + " disagree at LBA " + std::to_string(lba)};
                        }
                        for (std::uint32_t byte = 0; byte < filled; ++byte) {
                            if (prior.owned[byte] != 0) {
                                if (prior.bytes[byte] != user[byte]) {
                                    return Error{file.iso_path + " and " + prior.path + " disagree at LBA " + std::to_string(lba)};
                                }
                            } else {
                                prior.bytes[byte] = user[byte];
                                prior.owned[byte] = 1;
                            }
                        }
                        std::memcpy(user.data(), prior.bytes.data(), user.size());
                    }
                }
                PSD_TRY(write_encoded_sector(*data_bin, iso_base, manifest.raw_2352, sector_mode, lba, user,
                                             subheader_at(file, sector_index, logical_sectors)));
                ++sector_index;
            }
            if (remaining != 0) {
                return Error{file.iso_path + " has more bytes than its extents"};
            }
        }
    }

    for (const auto& gap : manifest.gaps) {
        if (gap.kind == "raw_blob") {
            PSD_TRY_ASSIGN(blob_path, manifest_file(root, gap.file));
            const auto bytes_per = manifest.raw_2352 ? kRawSectorSize : kUserDataForm1Size;
            PSD_TRY(stream_file_at(data_bin->stream, iso_base + (static_cast<std::uint64_t>(gap.start_lba) * data_bin->sector_size),
                                   blob_path, static_cast<std::uint64_t>(gap.count) * bytes_per,
                                   "unreferenced blob " + gap.file + " has the wrong size"));
            continue;
        }
        for (std::uint32_t index = 0; index < gap.count; ++index) {
            const auto lba = gap.start_lba + index;
            const auto offset = iso_base + (static_cast<std::uint64_t>(lba) * data_bin->sector_size);
            if (!manifest.raw_2352 || gap.kind == "zero_2048") {
                std::array<std::uint8_t, kUserDataForm1Size> zeros{};
                PSD_TRY(write_at(data_bin->stream, offset, zeros));
                continue;
            }
            const XaSubheader xa{gap.subheader.file_num, gap.subheader.channel, gap.subheader.submode, gap.subheader.coding_info};
            if (gap.kind == "zero_form2_no_edc" || gap.kind == "zero_form2_edc") {
                std::array<std::uint8_t, kUserDataForm2Size> zeros{};
                const auto sector = encode_mode2_form2_sector(lba, xa, zeros, gap.kind == "zero_form2_edc");
                PSD_TRY(write_at(data_bin->stream, offset, sector));
            } else if (gap.kind == "zero_form1") {
                std::array<std::uint8_t, kUserDataForm1Size> zeros{};
                const auto sector = encode_mode2_form1_sector(lba, xa, zeros);
                PSD_TRY(write_at(data_bin->stream, offset, sector));
            } else if (gap.kind == "zero_mode1") {
                std::array<std::uint8_t, kUserDataForm1Size> zeros{};
                const auto sector = encode_mode1_sector(lba, zeros);
                PSD_TRY(write_at(data_bin->stream, offset, sector));
            } else {
                return Error{"unknown gap kind " + gap.kind};
            }
        }
    }

    for (const auto& track : manifest.tracks) {
        if (standalone_iso && !track.is_data) {
            continue;
        }
        auto* bin = find_group(bins, track.file_group);
        if (bin == nullptr) {
            return Error{"missing output file for track " + std::to_string(track.number)};
        }
        PSD_TRY_ASSIGN(start, track_start_sectors(track));
        if (track.file_lead_bytes > 0) {
            const ManifestTrack* owner = nullptr;
            for (const auto& candidate : manifest.tracks) {
                if (standalone_iso && !candidate.is_data) {
                    continue;
                }
                if (candidate.file_group == track.file_group) {
                    owner = &candidate;
                    break;
                }
            }
            const bool duplicate = owner != nullptr && owner != &track && same_saved_lead(track, *owner);
            if (owner != &track && !duplicate) {
                return Error{"file lead for track " + std::to_string(track.number) + " overlaps an earlier track"};
            }
            if (!duplicate) {
                PSD_TRY_ASSIGN(lead_path, manifest_file(root, track.file_lead_file));
                PSD_TRY(stream_file_at(bin->stream, 0, lead_path, track.file_lead_bytes, "file lead has the wrong size"));
            }
        }
        if (track.is_data) {
            if (track.pregap_sectors == 0) {
                continue;
            }
            PSD_TRY_ASSIGN(pregap_path, manifest_file(root, track.pregap_file));
            const auto expected = static_cast<std::uint64_t>(track.pregap_sectors) * track.sector_size;
            PSD_TRY(stream_file_at(bin->stream, static_cast<std::uint64_t>(start) * track.sector_size, pregap_path, expected,
                                   "data-track pregap file has the wrong size"));
            continue;
        }
        PSD_TRY_ASSIGN(track_path, manifest_file(root, track.host_file));
        const auto expected = static_cast<std::uint64_t>(track.sector_count) * track.sector_size;
        PSD_TRY(stream_file_at(bin->stream, static_cast<std::uint64_t>(start) * track.sector_size, track_path, expected,
                               "track file " + track.host_file + " has the wrong size"));
    }

    std::vector<StagedOutput> staged;
    for (auto& bin : bins) {
        bin.stream.flush();
        if (!bin.stream) {
            return Error{"failed to flush " + path_to_utf8(bin.path)};
        }
        bin.stream.close();
        staged.push_back(StagedOutput{bin.temp_path, bin.path});
    }
    if (standalone_iso) {
        PSD_TRY(publish_outputs(staged));
        return prefix;
    }

    CueSheet sheet;
    sheet.catalog = manifest.catalog;
    for (const auto& bin : bins) {
        CueFile file;
        file.path = bin.path;
        file.type = "BINARY";
        sheet.files.push_back(std::move(file));
    }
    for (const auto& track : manifest.tracks) {
        CueTrack cue;
        cue.number = static_cast<int>(track.number);
        cue.type = track.type;
        cue.has_index00 = !track.index00.empty();
        cue.index00_msf = track.index00;
        cue.index01_msf = track.index01;
        cue.pregap_command = track.pregap_command;
        cue.postgap_command = track.postgap_command;
        cue.flags = track.flags;
        cue.isrc = track.isrc;
        for (const auto& extra : track.extra_indexes) {
            CueIndex index;
            index.number = static_cast<int>(extra.number);
            index.msf = extra.msf;
            cue.extra_indexes.push_back(std::move(index));
        }
        bool found = false;
        for (std::size_t index = 0; index < bins.size(); ++index) {
            if (bins[index].group == track.file_group) {
                cue.file_index = static_cast<int>(index);
                found = true;
                break;
            }
        }
        if (!found) {
            return Error{"track " + std::to_string(track.number) + " has no output file"};
        }
        sheet.tracks.push_back(std::move(cue));
    }
    PSD_TRY_ASSIGN(cue_temp, unused_temp(cue_path));
    temps.paths.push_back(cue_temp);
    PSD_TRY(write_cue_sheet(sheet, cue_temp));
    staged.push_back(StagedOutput{cue_temp, cue_path});
    PSD_TRY(publish_outputs(staged));
    return cue_path;
}

}  // namespace psd
