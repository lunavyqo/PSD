#include "psd/builder.hpp"

#include "psd/cdrom_sector.hpp"
#include "psd/cue_sheet.hpp"
#include "psd/manifest.hpp"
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

std::filesystem::path unused_backup(const std::filesystem::path& final_path) {
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto candidate = final_path;
        candidate += attempt == 0U ? ".psd-newbak" : (".psd-newbak-" + std::to_string(attempt));
        std::error_code error;
        if (!std::filesystem::exists(candidate, error) && !error) {
            return candidate;
        }
    }
    auto candidate = final_path;
    candidate += ".psd-newbak-last";
    return candidate;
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
    std::vector<Moved> done;
    auto rollback = [&]() {
        for (auto it = done.rbegin(); it != done.rend(); ++it) {
            std::error_code error;
            std::filesystem::remove(it->final_path, error);
            if (it->had_original) {
                std::filesystem::rename(it->backup, it->final_path, error);
            }
        }
    };
    for (const auto& item : staged) {
        Moved moved;
        moved.final_path = item.final_path;
        std::error_code error;
        moved.had_original = std::filesystem::exists(item.final_path, error);
        if (error) {
            rollback();
            return Error{"failed to replace " + item.final_path.string()};
        }
        if (moved.had_original) {
            moved.backup = unused_backup(item.final_path);
            std::filesystem::rename(item.final_path, moved.backup, error);
            if (error) {
                rollback();
                return Error{"failed to replace " + item.final_path.string()};
            }
        }
        std::filesystem::rename(item.temp, item.final_path, error);
        if (error) {
            std::error_code restore;
            if (moved.had_original) {
                std::filesystem::rename(moved.backup, item.final_path, restore);
            }
            rollback();
            return Error{"failed to publish " + item.final_path.string()};
        }
        done.push_back(std::move(moved));
    }
    for (const auto& moved : done) {
        if (moved.had_original) {
            std::error_code error;
            std::filesystem::remove(moved.backup, error);
        }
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
    for (const auto& override_entry : file.overrides) {
        if (override_entry.sector_index == sector_index) {
            return override_entry.subheader;
        }
    }
    SubheaderSpec subheader;
    subheader.file_num = file.file_num;
    subheader.channel = file.channel;
    subheader.coding_info = file.coding_info;
    const auto last = logical_sectors == 0U ? 0U : logical_sectors - 1U;
    subheader.submode = sector_index == last ? file.submode_last : file.submode_body;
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
    return root / std::filesystem::path(relative);
}

Result<void> stream_file_at(std::fstream& stream,
                            std::uint64_t offset,
                            const std::filesystem::path& path,
                            std::uint64_t expected,
                            std::string_view problem) {
    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    if (error) {
        return Error{"failed to open " + path.string()};
    }
    if (static_cast<std::uintmax_t>(size) != expected) {
        return Error{std::string(problem)};
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return Error{"failed to open " + path.string()};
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
    for (const auto& track : manifest.tracks) {
        if (track.is_data) {
            data_track = &track;
            break;
        }
    }
    if (data_track == nullptr) {
        return Error{"manifest does not contain a data track"};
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
            return Error{"missing extracted file " + path.string()};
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

    std::vector<int> seen_groups;
    for (const auto& track : manifest.tracks) {
        if (std::find(seen_groups.begin(), seen_groups.end(), track.file_group) != seen_groups.end()) {
            continue;
        }
        seen_groups.push_back(track.file_group);
        PSD_TRY_ASSIGN(lead_start, track_start_sectors(track));
        if (lead_start > 0 && track.file_lead_bytes == 0) {
            return Error{"track " + std::to_string(track.number) +
                         " is missing the bytes before its first index; extract the disc again"};
        }
    }
    bool extra_audio = false;
    for (const auto& track : manifest.tracks) {
        if (!track.is_data) {
            extra_audio = true;
        }
    }
    const bool standalone_iso = manifest.source_format == "iso_2048" && !extra_audio;
    std::filesystem::path prefix = output;
    std::filesystem::path cue_path;
    if (standalone_iso) {
        if (prefix.extension() != ".iso") {
            prefix += ".iso";
        }
    } else if (prefix.extension() == ".cue" || prefix.extension() == ".bin" || prefix.extension() == ".iso") {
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
        const auto end = start + track.sector_count;
        auto* existing = find_group(bins, track.file_group);
        if (existing == nullptr) {
            OpenBin created;
            created.group = track.file_group;
            created.sector_size = track.sector_size;
            created.sectors = end;
            created.contains_data = track.is_data;
            bins.push_back(std::move(created));
        } else {
            if (existing->sector_size != track.sector_size) {
                return Error{"a rebuilt FILE mixes sector sizes"};
            }
            if (end > existing->sectors) {
                existing->sectors = end;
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
        if (bin.path.has_parent_path()) {
            std::error_code error;
            std::filesystem::create_directories(bin.path.parent_path(), error);
            if (error) {
                return Error{"failed to create " + bin.path.parent_path().string()};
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
            return Error{"missing extracted file " + path.string()};
        }
        for (const auto& bin : bins) {
            if (std::filesystem::exists(bin.path, error) && std::filesystem::equivalent(bin.path, path, error)) {
                return Error{"refusing to overwrite input " + path.string()};
            }
        }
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
            for (const auto& bin : bins) {
                if (std::filesystem::exists(bin.path, error) && std::filesystem::equivalent(bin.path, manifest_path, error)) {
                    return Error{"refusing to overwrite the manifest"};
                }
            }
        }
    }

    TemporaryOutputs temps;
    for (auto& bin : bins) {
        bin.temp_path = bin.path;
        bin.temp_path += ".psd-tmp";
        temps.paths.push_back(bin.temp_path);
        bin.stream.open(bin.temp_path, std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
        if (!bin.stream) {
            return Error{"failed to create " + bin.temp_path.string()};
        }
        const auto bytes = static_cast<std::uint64_t>(bin.sectors) * bin.sector_size;
        if (bytes > 0) {
            bin.stream.seekp(static_cast<std::streamoff>(bytes - 1U));
            bin.stream.put('\0');
            if (!bin.stream) {
                return Error{"failed to size " + bin.temp_path.string()};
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
                return Error{"failed to open " + raw_path.string()};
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
                return Error{"failed to open " + raw_path.string()};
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
            return Error{"failed to open " + file_path.string()};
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
                return Error{"failed to open " + audio_path.string()};
            }
            std::vector<std::uint8_t> host(new_size);
            std::vector<std::uint8_t> from_track(new_size);
            if (new_size > 0) {
                PSD_TRY(read_exact(input, host));
                PSD_TRY(read_exact(audio_input, from_track));
            }
            if (host != from_track) {
                return Error{file.iso_path + " differs from " + audio->host_file + "; edit the track file"};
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
                            agreed.emplace(lba, WrittenSector{file.iso_path, std::vector<std::uint8_t>(sector.begin(), sector.end())});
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
                        agreed.emplace(lba, WrittenSector{file.iso_path, std::vector<std::uint8_t>(user.begin(), user.end())});
                    } else if (found->second.bytes.size() != user.size() ||
                               std::memcmp(found->second.bytes.data(), user.data(), user.size()) != 0) {
                        return Error{file.iso_path + " and " + found->second.path + " disagree at LBA " + std::to_string(lba)};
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
            PSD_TRY_ASSIGN(lead_path, manifest_file(root, track.file_lead_file));
            PSD_TRY(stream_file_at(bin->stream, 0, lead_path, track.file_lead_bytes, "file lead has the wrong size"));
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
            return Error{"failed to flush " + bin.path.string()};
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
    auto cue_temp = cue_path;
    cue_temp += ".psd-tmp";
    temps.paths.push_back(cue_temp);
    PSD_TRY(write_cue_sheet(sheet, cue_temp));
    staged.push_back(StagedOutput{cue_temp, cue_path});
    PSD_TRY(publish_outputs(staged));
    return cue_path;
}

}  // namespace psd
