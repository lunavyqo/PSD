#include "psd/extractor.hpp"

#include "psd/iso9660.hpp"
#include "psd/psx_exe.hpp"
#include "psd/sha256.hpp"
#include "psd/util.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <set>
#include <span>
#include <string_view>

namespace psd {
namespace {

constexpr std::uint32_t kFileOwnerBase = 1000;

struct EccScan {
    std::size_t failures = 0;
    std::vector<std::uint32_t> bad_lbas;
    bool subheader_mismatch = false;
};

Result<void> write_out(std::ofstream& out, std::span<const std::uint8_t> data) {
    std::vector<char> raw(data.size());
    if (!data.empty()) {
        std::memcpy(raw.data(), data.data(), data.size());
        out.write(raw.data(), static_cast<std::streamsize>(raw.size()));
        if (!out) {
            return Error{"failed while writing extracted bytes"};
        }
    }
    return {};
}

std::filesystem::path with_relative(const std::filesystem::path& root, std::string_view relative) {
    return root / path_from_utf8(relative);
}

Result<std::ofstream> open_out(const std::filesystem::path& path) {
    if (path.has_parent_path()) {
        std::error_code error;
        std::filesystem::create_directories(path.parent_path(), error);
        if (error) {
            return Error{"failed to create " + path.parent_path().string()};
        }
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return Error{"failed to create " + path.string()};
    }
    return out;
}

std::uint32_t extent_sector_count(const DiscImage& disc, const IsoDirectoryRecord& record);

std::uint32_t occupied_sectors(const IsoDirectoryRecord& record) {
    const auto blocks = div_ceil_u32(record.data_length, 2048U);
    if (record.file_unit_size == 0 || blocks == 0) {
        return blocks;
    }
    const auto unit = static_cast<std::uint32_t>(record.file_unit_size);
    const auto units = div_ceil_u32(blocks, unit);
    auto last = blocks % unit;
    if (last == 0) {
        last = unit;
    }
    return ((units - 1U) * (unit + record.interleave_gap)) + last;
}

std::uint32_t extent_sector_count(const DiscImage& disc, const IsoDirectoryRecord& record) {
    if (!disc.is_raw_2352() || record.file_unit_size == 0) {
        return div_ceil_u32(record.data_length, 2048U);
    }
    return occupied_sectors(record);
}

Result<std::vector<SubheaderSpec>> read_subheaders(const DiscImage& disc, std::uint32_t lba, std::uint32_t count) {
    std::vector<SubheaderSpec> subheaders(count);
    if (!disc.is_raw_2352() || count == 0) {
        return subheaders;
    }
    for (std::uint32_t index = 0; index < count; ++index) {
        std::array<std::uint8_t, kRawSectorSize> sector{};
        PSD_TRY(disc.read_raw_sector(lba + index, sector));
        if (sector[15] == 2) {
            subheaders[index] = SubheaderSpec{sector[16], sector[17], sector[18], sector[19]};
        }
    }
    return subheaders;
}

Result<void> mark_range(std::vector<std::uint32_t>& owner,
                        std::uint32_t start,
                        std::uint32_t count,
                        std::uint32_t id,
                        std::string_view label) {
    if (count == 0) {
        return {};
    }
    if (static_cast<std::uint64_t>(start) + count > owner.size()) {
        return Error{std::string(label) + " extends past the data track at LBA " + std::to_string(start)};
    }
    for (std::uint32_t index = 0; index < count; ++index) {
        const auto current = owner[start + index];
        if (current != 0 && current != id) {
            return Error{std::string(label) + " overlaps another disc region at LBA " + std::to_string(start + index)};
        }
        owner[start + index] = id;
    }
    return {};
}

std::uint8_t effective_sector_mode(const DiscManifest& manifest) {
    if (manifest.sector_mode == 0 && manifest.raw_2352) {
        return 2;
    }
    return manifest.sector_mode;
}

bool sector_matches_user(std::uint32_t lba,
                         std::uint8_t sector_mode,
                         SubheaderSpec subheader,
                         std::span<const std::uint8_t, kUserDataForm1Size> user,
                         const std::array<std::uint8_t, kRawSectorSize>& actual) {
    if (sector_mode == 1) {
        return encode_mode1_sector(lba, user) == actual;
    }
    if (sector_mode == 2) {
        const XaSubheader xa{subheader.file_num, subheader.channel, subheader.submode, subheader.coding_info};
        return encode_mode2_form1_sector(lba, xa, user) == actual;
    }
    return false;
}

Result<bool> encoded_user_matches(const DiscImage& disc,
                                  std::uint32_t lba,
                                  std::uint8_t sector_mode,
                                  SubheaderSpec subheader,
                                  std::span<const std::uint8_t, kUserDataForm1Size> user) {
    std::array<std::uint8_t, kRawSectorSize> actual{};
    PSD_TRY(disc.read_raw_sector(lba, actual));
    return sector_matches_user(lba, sector_mode, subheader, user, actual);
}

Result<bool> rebuilt_region_matches(const DiscImage& disc,
                                    std::uint8_t sector_mode,
                                    std::uint32_t lba,
                                    std::span<const std::uint8_t> bytes,
                                    const std::vector<SubheaderSpec>& subheaders) {
    if (!disc.is_raw_2352() || bytes.empty()) {
        return true;
    }
    if (bytes.size() > static_cast<std::size_t>(0xFFFFFFFFU)) {
        return false;
    }
    const auto sectors = div_ceil_u32(static_cast<std::uint32_t>(bytes.size()), 2048U);
    if (subheaders.size() != sectors) {
        return false;
    }
    for (std::uint32_t index = 0; index < sectors; ++index) {
        std::array<std::uint8_t, kUserDataForm1Size> user{};
        const auto start = static_cast<std::size_t>(index) * kUserDataForm1Size;
        const auto count = std::min(kUserDataForm1Size, bytes.size() - start);
        if (count > 0) {
            std::memcpy(user.data(), bytes.data() + start, count);
        }
        PSD_TRY_ASSIGN(matches, encoded_user_matches(disc, lba + index, sector_mode, subheaders[index], user));
        if (!matches) {
            return false;
        }
    }
    return true;
}

Result<void> write_raw_lbas(const DiscImage& disc,
                            const std::filesystem::path* output,
                            std::string_view relative,
                            const std::vector<std::uint32_t>& lbas) {
    if (output == nullptr) {
        return {};
    }
    PSD_TRY_ASSIGN(stream, open_out(with_relative(*output, relative)));
    for (const auto lba : lbas) {
        std::array<std::uint8_t, kRawSectorSize> sector{};
        PSD_TRY(disc.read_raw_sector(lba, sector));
        PSD_TRY(write_out(stream, sector));
    }
    return {};
}

Result<std::vector<std::uint8_t>> read_logical_payload(const DiscImage& disc, const ManifestFile& file) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve(file.size);
    for (const auto& extent : file.extents) {
        std::uint32_t remaining = extent.data_length;
        for (std::uint32_t index = 0; index < extent.sector_count && remaining > 0; ++index) {
            std::array<std::uint8_t, kUserDataForm1Size> user{};
            const auto lba = interleaved_lba(extent.lba, index, extent.file_unit_size, extent.interleave_gap);
            PSD_TRY(disc.read_user_data_2048(lba, user));
            const auto count = std::min<std::uint32_t>(remaining, static_cast<std::uint32_t>(user.size()));
            bytes.insert(bytes.end(), user.begin(), user.begin() + static_cast<std::ptrdiff_t>(count));
            remaining -= count;
        }
        if (remaining != 0) {
            return Error{"file " + file.iso_path + " is shorter than its directory length"};
        }
    }
    return bytes;
}

Result<EccScan> scan_ecc(const DiscImage& disc, bool strict) {
    EccScan scan;
    if (!disc.is_raw_2352()) {
        return scan;
    }
    for (std::uint32_t lba = 0; lba < disc.data_track_sector_count(); ++lba) {
        std::array<std::uint8_t, kRawSectorSize> sector{};
        PSD_TRY(disc.read_raw_sector(lba, sector));
        const auto verified = verify_sector_edc_ecc(sector);
        const bool bad = !verified.sync_ok || !verified.edc_ok || (verified.ecc_applicable && !verified.ecc_ok) ||
                         (strict && verified.mode == 2 && !verified.subheader_consistent);
        if (strict && verified.mode == 2 && !verified.subheader_consistent) {
            scan.subheader_mismatch = true;
        }
        if (bad) {
            ++scan.failures;
            if (scan.bad_lbas.size() < 32) {
                scan.bad_lbas.push_back(lba);
            }
        }
    }
    return scan;
}

DiscSummary summary_from(const DiscManifest& manifest, const EccScan& scan) {
    DiscSummary summary;
    summary.volume_id = manifest.pvd.volume_id;
    summary.source_format = manifest.source_format;
    summary.data_sectors = manifest.total_data_sectors;
    summary.track_count = manifest.tracks.size();
    summary.boot_path = manifest.boot.boot_path;
    summary.has_tcb = manifest.boot.tcb.has_value();
    summary.has_event = manifest.boot.event.has_value();
    summary.has_stack = manifest.boot.stack.has_value();
    summary.tcb = manifest.boot.tcb.value_or(0);
    summary.event = manifest.boot.event.value_or(0);
    summary.stack = manifest.boot.stack.value_or(0);
    summary.has_exe = manifest.boot.has_exe;
    summary.exe = manifest.boot.exe;
    for (const auto& file : manifest.files) {
        if (!file.alias_of.empty()) {
            continue;
        }
        if (file.extraction_mode == "raw_2352" || file.extraction_mode == "track_span") {
            ++summary.raw_files;
        } else {
            ++summary.form1_files;
        }
    }
    summary.ecc_failures = scan.failures;
    summary.bad_lbas = scan.bad_lbas;
    return summary;
}

bool wants_raw(const IsoDirectoryRecord& record) {
    if (record.file_unit_size != 0 || record.interleave_gap != 0) {
        return true;
    }
    if (!record.xa_present) {
        return false;
    }
    const auto attributes = record.xa_attributes;
    return (attributes & (kXaAttributeForm2 | kXaAttributeInterleaved | kXaAttributeCdda)) != 0;
}

Result<DiscManifest> build_manifest(const DiscImage& disc, const IsoVolume& volume, const std::filesystem::path* output) {
    if (volume.volume_space_size > disc.data_track_sector_count()) {
        return Error{"ISO volume space size exceeds the data track"};
    }
    DiscManifest manifest;
    manifest.source_format = disc.source_format();
    manifest.total_data_sectors = disc.data_track_sector_count();
    manifest.raw_2352 = disc.is_raw_2352();
    manifest.sector_mode = disc.is_raw_2352() ? 2 : 0;
    manifest.system_area_file = "system_area.bin";
    manifest.volume_descriptors_file = "meta/volume_descriptors.bin";
    manifest.l_path_table_file = "meta/l_path_table.bin";
    manifest.m_path_table_file = "meta/m_path_table.bin";
    manifest.l_path_table_lba = volume.l_path_table_lba;
    manifest.m_path_table_lba = volume.m_path_table_lba;
    manifest.l_path_table_size = volume.path_table_size;
    manifest.m_path_table_size = volume.path_table_size;
    manifest.volume_descriptor_lbas = volume.volume_descriptor_lbas;
    manifest.pvd.system_id = volume.system_id;
    manifest.pvd.volume_id = volume.volume_id;
    manifest.pvd.volume_set_id = volume.volume_set_id;
    manifest.pvd.publisher_id = volume.publisher_id;
    manifest.pvd.preparer_id = volume.preparer_id;
    manifest.pvd.application_id = volume.application_id;
    manifest.pvd.copyright_file_id = volume.copyright_file_id;
    manifest.pvd.abstract_file_id = volume.abstract_file_id;
    manifest.pvd.bibliographic_file_id = volume.bibliographic_file_id;
    manifest.pvd.creation_date = volume.creation_date.size() > 16 ? volume.creation_date.substr(0, 16)
                                                                  : volume.creation_date;
    manifest.pvd.modification_date = volume.modification_date.size() > 16 ? volume.modification_date.substr(0, 16)
                                                                         : volume.modification_date;
    manifest.pvd.expiration_date = volume.expiration_date.size() > 16 ? volume.expiration_date.substr(0, 16)
                                                                     : volume.expiration_date;
    manifest.pvd.effective_date = volume.effective_date.size() > 16 ? volume.effective_date.substr(0, 16)
                                                                   : volume.effective_date;
    manifest.pvd.volume_space_size = volume.volume_space_size;
    manifest.pvd.volume_set_size = volume.volume_set_size;
    manifest.pvd.volume_sequence_number = volume.volume_sequence_number;
    manifest.pvd.logical_block_size = volume.logical_block_size;
    manifest.pvd.path_table_size = volume.path_table_size;
    manifest.pvd.l_path_table_lba = volume.l_path_table_lba;
    manifest.pvd.optional_l_path_table_lba = volume.optional_l_path_table_lba;
    manifest.pvd.m_path_table_lba = volume.m_path_table_lba;
    manifest.pvd.optional_m_path_table_lba = volume.optional_m_path_table_lba;
    manifest.pvd.file_structure_version = volume.file_structure_version;
    manifest.pvd.cd_xa = volume.cd_xa;
    manifest.pvd.pvd_lba = volume.pvd_lba;
    manifest.pvd.vdst_lba = volume.vdst_lba;
    if (disc.is_raw_2352()) {
        std::array<std::uint8_t, kRawSectorSize> pvd_sector{};
        PSD_TRY(disc.read_raw_sector(volume.pvd_lba, pvd_sector));
        manifest.sector_mode = pvd_sector[15];
    } else {
        manifest.sector_mode = 0;
    }
    PSD_TRY_ASSIGN(data_hash, disc.hash_data_track());
    manifest.original_disc_sha256 = data_hash;
    manifest.catalog = disc.catalog();

    for (const auto& track : disc.tracks()) {
        ManifestTrack out;
        out.number = static_cast<std::uint32_t>(track.cue.number);
        out.type = track.cue.type;
        out.sector_size = track.cue.sector_size;
        out.sector_count = track.cue.sector_count;
        out.pregap_sectors = track.cue.pregap_sectors;
        out.pregap_command = track.cue.pregap_command;
        out.postgap_command = track.cue.postgap_command;
        out.flags = track.cue.flags;
        out.isrc = track.cue.isrc;
        for (const auto& extra : track.cue.extra_indexes) {
            ManifestIndex index;
            index.number = static_cast<std::uint32_t>(extra.number);
            index.msf = extra.msf;
            out.extra_indexes.push_back(std::move(index));
        }
        out.index00 = track.cue.index00_msf;
        out.index01 = track.cue.index01_msf;
        out.file_group = track.cue.file_index;
        out.is_data = track.data_track;
        if (!track.data_track) {
            out.host_file = std::string("tracks/track_") + (out.number < 10U ? "0" : "") + std::to_string(out.number) + ".bin";
        } else if (track.cue.pregap_sectors > 0) {
            out.pregap_file =
                std::string("tracks/track_") + (out.number < 10U ? "0" : "") + std::to_string(out.number) + "_pregap.bin";
        }
        PSD_TRY_ASSIGN(hash, disc.hash_track(out.number));
        out.sha256 = hash;
        manifest.tracks.push_back(std::move(out));
    }
    for (std::size_t index = 0; index < disc.tracks().size(); ++index) {
        const auto& cue = disc.tracks()[index].cue;
        bool first = true;
        for (std::size_t earlier = 0; earlier < index; ++earlier) {
            if (disc.tracks()[earlier].cue.file_index == cue.file_index) {
                first = false;
                break;
            }
        }
        if (!first || cue.byte_offset == 0) {
            continue;
        }
        auto& lead = manifest.tracks[index];
        lead.file_lead_bytes = cue.byte_offset;
        lead.file_lead_file = "tracks/lead_" + std::to_string(cue.file_index) + ".bin";
        if (output != nullptr) {
            PSD_TRY_ASSIGN(stream, open_out(with_relative(*output, lead.file_lead_file)));
            std::uint64_t done = 0;
            std::vector<std::uint8_t> chunk(64U * 1024U);
            while (done < cue.byte_offset) {
                const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), cue.byte_offset - done));
                PSD_TRY(disc.read_backing_bytes(lead.number, done, std::span<std::uint8_t>(chunk.data(), count)));
                PSD_TRY(write_out(stream, std::span<const std::uint8_t>(chunk.data(), count)));
                done += count;
            }
        }
    }

    std::vector<SubheaderSpec> vd_subs;
    vd_subs.reserve(volume.volume_descriptor_lbas.size());
    for (const auto lba : volume.volume_descriptor_lbas) {
        PSD_TRY_ASSIGN(one, read_subheaders(disc, lba, 1));
        vd_subs.push_back(one.empty() ? SubheaderSpec{} : one.front());
    }
    manifest.volume_descriptor_subheaders = std::move(vd_subs);
    if (volume.path_table_size > 0) {
        PSD_TRY_ASSIGN(lsubs, read_subheaders(disc, volume.l_path_table_lba, div_ceil_u32(volume.path_table_size, 2048U)));
        PSD_TRY_ASSIGN(msubs, read_subheaders(disc, volume.m_path_table_lba, div_ceil_u32(volume.path_table_size, 2048U)));
        manifest.l_path_subheaders = std::move(lsubs);
        manifest.m_path_subheaders = std::move(msubs);
    }

    std::vector<std::uint32_t> owner(manifest.total_data_sectors, 0);
    const auto system_count = std::min<std::uint32_t>(16, manifest.total_data_sectors);
    PSD_TRY(mark_range(owner, 0, system_count, 1, "system area"));
    for (const auto lba : volume.volume_descriptor_lbas) {
        PSD_TRY(mark_range(owner, lba, 1, 2, "volume descriptor"));
    }
    if (volume.path_table_size > 0) {
        const auto path_sectors = div_ceil_u32(volume.path_table_size, 2048U);
        PSD_TRY(mark_range(owner, volume.l_path_table_lba, path_sectors, 3, "L path table"));
        if (volume.m_path_table_lba != volume.l_path_table_lba) {
            PSD_TRY(mark_range(owner, volume.m_path_table_lba, path_sectors, 3, "M path table"));
        }
    }

    for (std::size_t directory_index = 0; directory_index < volume.directories.size(); ++directory_index) {
        const auto& directory = volume.directories[directory_index];
        ManifestDirectory out;
        out.path = directory.path;
        out.lba = directory.lba;
        out.size = directory.data_length;
        out.raw_file = "meta/dir_" + std::to_string(directory_index) + ".bin";
        const auto sectors = div_ceil_u32(directory.data_length, 2048U);
        PSD_TRY(mark_range(owner, directory.lba, sectors, 4, "directory " + directory.path));
        PSD_TRY_ASSIGN(subs, read_subheaders(disc, directory.lba, sectors));
        out.subheaders = std::move(subs);
        for (const auto& record : directory.records) {
            ManifestDirEntry entry;
            entry.raw_identifier = record.file_identifier;
            entry.extent_lba = record.extent_lba;
            entry.data_length = record.data_length;
            entry.timestamp = record.timestamp;
            entry.flags = record.flags;
            entry.file_unit_size = record.file_unit_size;
            entry.interleave_gap = record.interleave_gap;
            entry.volume_sequence = record.volume_sequence;
            entry.ext_attr_length = record.ext_attr_length;
            entry.system_use_hex = to_hex(record.system_use);
            entry.record_offset = record.record_offset;
            entry.xa_present = record.xa_present;
            entry.xa_group = record.xa_group;
            entry.xa_user = record.xa_user;
            entry.xa_attributes = record.xa_attributes;
            entry.xa_file_number = record.xa_file_number;
            out.entries.push_back(std::move(entry));
        }
        if (disc.is_raw_2352() && !directory.raw_bytes.empty()) {
            PSD_TRY_ASSIGN(matches, rebuilt_region_matches(disc, effective_sector_mode(manifest), directory.lba, directory.raw_bytes,
                                                          out.subheaders));
            if (!matches) {
                out.verbatim_file = "meta/dir_" + std::to_string(directory_index) + ".2352";
                std::vector<std::uint32_t> lbas;
                lbas.reserve(sectors);
                for (std::uint32_t index = 0; index < sectors; ++index) {
                    lbas.push_back(directory.lba + index);
                }
                PSD_TRY(write_raw_lbas(disc, output, out.verbatim_file, lbas));
            }
        }
        manifest.directories.push_back(std::move(out));
    }

    if (disc.is_raw_2352()) {
        const auto mode = effective_sector_mode(manifest);
        bool descriptors_match = manifest.volume_descriptor_subheaders.size() == volume.volume_descriptors.size();
        for (std::size_t index = 0; descriptors_match && index < volume.volume_descriptors.size(); ++index) {
            const auto& descriptor = volume.volume_descriptors[index];
            if (descriptor.size() != kUserDataForm1Size) {
                descriptors_match = false;
                break;
            }
            std::array<std::uint8_t, kUserDataForm1Size> user{};
            std::memcpy(user.data(), descriptor.data(), user.size());
            PSD_TRY_ASSIGN(descriptor_matches,
                           encoded_user_matches(disc, volume.volume_descriptor_lbas[index], mode,
                                                manifest.volume_descriptor_subheaders[index], user));
            descriptors_match = descriptor_matches;
        }
        if (!descriptors_match && !volume.volume_descriptors.empty()) {
            manifest.volume_descriptors_raw_file = "meta/volume_descriptors.2352";
            PSD_TRY(write_raw_lbas(disc, output, manifest.volume_descriptors_raw_file, volume.volume_descriptor_lbas));
        }
        auto preserve_table = [&](std::uint32_t lba, const std::vector<std::uint8_t>& bytes,
                                  const std::vector<SubheaderSpec>& subheaders, const std::string& dest) -> Result<std::string> {
            if (bytes.empty()) {
                return std::string{};
            }
            PSD_TRY_ASSIGN(matches, rebuilt_region_matches(disc, mode, lba, bytes, subheaders));
            if (matches) {
                return std::string{};
            }
            if (bytes.size() > static_cast<std::size_t>(0xFFFFFFFFU)) {
                return Error{"preserved region is larger than 4 GiB"};
            }
            const auto table_sectors = div_ceil_u32(static_cast<std::uint32_t>(bytes.size()), 2048U);
            std::vector<std::uint32_t> lbas;
            lbas.reserve(table_sectors);
            for (std::uint32_t index = 0; index < table_sectors; ++index) {
                lbas.push_back(lba + index);
            }
            PSD_TRY(write_raw_lbas(disc, output, dest, lbas));
            return dest;
        };
        PSD_TRY_ASSIGN(l_raw, preserve_table(volume.l_path_table_lba, volume.l_path_table, manifest.l_path_subheaders,
                                             "meta/l_path_table.2352"));
        PSD_TRY_ASSIGN(m_raw, preserve_table(volume.m_path_table_lba, volume.m_path_table, manifest.m_path_subheaders,
                                             "meta/m_path_table.2352"));
        manifest.l_path_table_raw_file = std::move(l_raw);
        manifest.m_path_table_raw_file = std::move(m_raw);
    }

    std::set<std::string> used_hosts;
    for (std::size_t directory_index = 0; directory_index < volume.directories.size(); ++directory_index) {
        const auto& directory = volume.directories[directory_index];
        for (std::size_t record_index = 0; record_index < directory.records.size(); ++record_index) {
            const auto& record = directory.records[record_index];
            if (record.is_directory()) {
                if ((record.flags & 0x80U) != 0U) {
                    return Error{"multi-extent directories are not supported"};
                }
                continue;
            }
            std::vector<const IsoDirectoryRecord*> extents;
            extents.push_back(&record);
            while ((extents.back()->flags & 0x80U) != 0U) {
                ++record_index;
                if (record_index >= directory.records.size()) {
                    return Error{"multi-extent file " + record.normalized_name() + " is missing its final record"};
                }
                const auto& next = directory.records[record_index];
                if (next.file_identifier != extents.front()->file_identifier) {
                    return Error{"multi-extent file " + extents.front()->normalized_name() + " is followed by " +
                                 next.normalized_name()};
                }
                extents.push_back(&next);
            }
            const auto& primary = *extents.front();
            const auto name = primary.normalized_name();
            const auto iso_path = directory.path.empty() ? name : directory.path + "/" + name;
            const auto fold = [](std::string text) {
                for (char& character : text) {
                    if (character >= 'A' && character <= 'Z') {
                        character = static_cast<char>(character - 'A' + 'a');
                    }
                }
                return text;
            };
            const auto version_at = primary.file_identifier.rfind(';');
            const auto version = version_at == std::string::npos ? std::string{} : primary.file_identifier.substr(version_at);
            const bool associated = (primary.flags & 0x04U) != 0U;
            std::vector<std::string> suffixes{std::string{}};
            if (!version.empty()) {
                suffixes.push_back(version);
            }
            if (associated) {
                suffixes.emplace_back(".associated");
                if (!version.empty()) {
                    suffixes.push_back(version + ".associated");
                }
            }
            for (int extra = 2; extra < 100; ++extra) {
                suffixes.push_back(version + "." + std::to_string(extra));
            }
            std::string host_path;
            bool reserved = false;
            for (const auto& suffix : suffixes) {
                PSD_TRY_ASSIGN(candidate, sanitize_iso_path(iso_path + suffix));
                if (used_hosts.insert(fold(candidate)).second) {
                    host_path = std::move(candidate);
                    reserved = true;
                    break;
                }
            }
            if (!reserved) {
                return Error{"two files sanitize to the same host path " + iso_path};
            }
            ManifestFile file;
            file.iso_path = iso_path;
            file.raw_identifier = primary.file_identifier;
            file.host_path = host_path;
            file.lba = primary.extent_lba;
            file.flags = primary.flags;
            file.file_unit_size = primary.file_unit_size;
            file.interleave_gap = primary.interleave_gap;
            file.timestamp = primary.timestamp;
            file.xa_present = primary.xa_present;
            file.xa_group = primary.xa_group;
            file.xa_user = primary.xa_user;
            file.xa_attributes = primary.xa_attributes;
            file.xa_file_number = primary.xa_file_number;
            file.directory_index = static_cast<std::uint32_t>(directory_index);
            file.record_offset = primary.record_offset;
            file.sector_mode = manifest.sector_mode;
            file.lba = primary.extent_lba + primary.ext_attr_length;
            if (file.lba < primary.extent_lba) {
                return Error{iso_path + " has an extended attribute length that overflows"};
            }
            bool raw = disc.is_raw_2352() && wants_raw(primary);
            std::uint32_t logical = 0;
            std::uint32_t sectors = 0;
            for (const auto* extent : extents) {
                ManifestExtent stored;
                stored.lba = extent->extent_lba + extent->ext_attr_length;
                if (stored.lba < extent->extent_lba) {
                    return Error{iso_path + " has an extended attribute length that overflows"};
                }
                stored.data_length = extent->data_length;
                stored.sector_count = extent_sector_count(disc, *extent);
                stored.file_unit_size = extent->file_unit_size;
                stored.interleave_gap = extent->interleave_gap;
                stored.directory_index = static_cast<std::uint32_t>(directory_index);
                stored.record_offset = extent->record_offset;
                logical += extent->data_length;
                sectors += stored.sector_count;
                if (disc.is_raw_2352() && wants_raw(*extent)) {
                    raw = true;
                }
                file.extents.push_back(std::move(stored));
            }
            file.size = logical;
            file.sector_count = sectors;
            const bool outside_audio =
                (file.xa_attributes & kXaAttributeCdda) != 0 && file.lba >= manifest.total_data_sectors;
            if (outside_audio) {
                if (file.extents.size() != 1) {
                    return Error{iso_path + " is a CD-DA file with multiple extents"};
                }
                PSD_TRY_ASSIGN(span, disc.locate_span(file.lba, file.extents.front().data_length));
                file.span_track = span.track_number;
                file.span_offset = span.sector_offset;
                file.sector_count = span.sector_count;
                file.extents.front().sector_count = span.sector_count;
                raw = false;
            }
            if (!outside_audio && disc.is_raw_2352()) {
                std::vector<SubheaderSpec> subs;
                for (const auto& extent : file.extents) {
                    PSD_TRY_ASSIGN(extent_subs, read_subheaders(disc, extent.lba, extent.sector_count));
                    for (const auto& sub : extent_subs) {
                        if ((sub.submode & (kSubmodeForm2 | kSubmodeAudio | kSubmodeVideo)) != 0) {
                            raw = true;
                        }
                        subs.push_back(sub);
                    }
                }
                if (!subs.empty()) {
                    file.file_num = subs.front().file_num;
                    file.channel = subs.front().channel;
                    file.coding_info = subs.front().coding_info;
                    file.submode_body = subs.front().submode;
                    file.submode_last = subs.back().submode;
                    for (std::uint32_t index = 0; index < subs.size(); ++index) {
                        const auto expected = index + 1U == subs.size() ? file.submode_last : file.submode_body;
                        const auto& sub = subs[index];
                        if (sub.file_num != file.file_num || sub.channel != file.channel || sub.coding_info != file.coding_info ||
                            sub.submode != expected) {
                            file.has_nonstandard_subheaders = true;
                            file.overrides.push_back(SubheaderOverride{index, sub});
                        }
                    }
                }
            }
            if (!outside_audio && !raw && disc.is_raw_2352()) {
                const auto mode = effective_sector_mode(manifest);
                for (const auto& extent : file.extents) {
                    for (std::uint32_t index = 0; index < extent.sector_count; ++index) {
                        std::array<std::uint8_t, kRawSectorSize> sector{};
                        PSD_TRY(disc.read_raw_sector(extent.lba + index, sector));
                        std::array<std::uint8_t, kUserDataForm1Size> user{};
                        const auto user_at = mode == 1 ? static_cast<std::size_t>(16) : static_cast<std::size_t>(24);
                        std::memcpy(user.data(), sector.data() + user_at, user.size());
                        const SubheaderSpec subheader = mode == 2 ? SubheaderSpec{sector[16], sector[17], sector[18], sector[19]}
                                                                  : SubheaderSpec{};
                        if (!sector_matches_user(extent.lba + index, mode, subheader, user, sector)) {
                            raw = true;
                            break;
                        }
                    }
                    if (raw) {
                        break;
                    }
                }
            }
            file.extraction_mode = outside_audio ? "track_span" : (raw ? "raw_2352" : "data_2048");
            bool alias = false;
            if (!file.extents.empty()) {
                for (const auto& prior : manifest.files) {
                    if (!prior.alias_of.empty() || prior.extents.size() != file.extents.size()) {
                        continue;
                    }
                    bool same = true;
                    for (std::size_t index = 0; index < file.extents.size(); ++index) {
                        if (prior.extents[index].lba != file.extents[index].lba ||
                            prior.extents[index].sector_count != file.extents[index].sector_count ||
                            prior.extents[index].data_length != file.extents[index].data_length ||
                            prior.extents[index].file_unit_size != file.extents[index].file_unit_size ||
                            prior.extents[index].interleave_gap != file.extents[index].interleave_gap) {
                            same = false;
                        }
                    }
                    if (!same) {
                        continue;
                    }
                    alias = true;
                    file.alias_of = prior.host_path;
                    file.sha256 = prior.sha256;
                    file.extraction_mode = prior.extraction_mode;
                    file.tail_hex = prior.tail_hex;
                    break;
                }
            }
            if (!alias && file.extraction_mode != "track_span") {
                const auto id = kFileOwnerBase + static_cast<std::uint32_t>(manifest.files.size());
                bool overlapped = false;
                for (const auto& extent : file.extents) {
                    if (static_cast<std::uint64_t>(extent.lba) + extent.sector_count > owner.size()) {
                        return Error{iso_path + " extends past the data track at LBA " + std::to_string(extent.lba)};
                    }
                    for (std::uint32_t index = 0; index < extent.sector_count; ++index) {
                        const auto at = file.extraction_mode == "raw_2352"
                                            ? extent.lba + index
                                            : interleaved_lba(extent.lba, index, extent.file_unit_size, extent.interleave_gap);
                        if (at >= owner.size()) {
                            return Error{iso_path + " extends past the data track at LBA " + std::to_string(at)};
                        }
                        const auto current = owner[at];
                        if (current == 0 || current == id) {
                            owner[at] = id;
                            continue;
                        }
                        if (current >= kFileOwnerBase) {
                            const auto prior = current - kFileOwnerBase;
                            if (prior >= manifest.files.size()) {
                                return Error{iso_path + " overlaps an unknown file at LBA " + std::to_string(at)};
                            }
                            overlapped = true;
                            if (disc.is_raw_2352()) {
                                manifest.files[prior].extraction_mode = "raw_2352";
                                for (auto& other : manifest.files) {
                                    if (other.alias_of == manifest.files[prior].host_path) {
                                        other.extraction_mode = "raw_2352";
                                    }
                                }
                            }
                            continue;
                        }
                        return Error{iso_path + " overlaps another disc region at LBA " + std::to_string(at)};
                    }
                }
                if (overlapped && disc.is_raw_2352()) {
                    file.extraction_mode = "raw_2352";
                }
            }
            manifest.files.push_back(std::move(file));
        }
    }

    if (output != nullptr) {
        for (std::size_t index = 0; index < manifest.files.size(); ++index) {
            auto& file = manifest.files[index];
            if (!file.alias_of.empty()) {
                continue;
            }
            const auto destination = with_relative(*output, file.host_path);
            PSD_TRY_ASSIGN(stream, open_out(destination));
            Sha256Stream hasher;
            for (auto& extent : file.extents) {
                if (file.extraction_mode == "track_span") {
                    const DiscTrack* source = nullptr;
                    for (const auto& track : disc.tracks()) {
                        if (static_cast<std::uint32_t>(track.cue.number) == file.span_track) {
                            source = &track;
                        }
                    }
                    if (source == nullptr) {
                        return Error{file.iso_path + " does not match an audio track"};
                    }
                    const auto start = source->cue.byte_offset + (static_cast<std::uint64_t>(file.span_offset) * source->cue.sector_size);
                    std::uint64_t done = 0;
                    std::vector<std::uint8_t> chunk(64U * 1024U);
                    while (done < static_cast<std::uint64_t>(extent.sector_count) * source->cue.sector_size) {
                        const auto count = static_cast<std::size_t>(
                            std::min<std::uint64_t>(chunk.size(), (static_cast<std::uint64_t>(extent.sector_count) * source->cue.sector_size) - done));
                        PSD_TRY(disc.read_backing_bytes(file.span_track, start + done, std::span<std::uint8_t>(chunk.data(), count)));
                        PSD_TRY(write_out(stream, std::span<const std::uint8_t>(chunk.data(), count)));
                        hasher.update(std::span<const std::uint8_t>(chunk.data(), count));
                        done += count;
                    }
                    continue;
                }
                if (file.extraction_mode == "raw_2352") {
                    for (std::uint32_t sector_index = 0; sector_index < extent.sector_count; ++sector_index) {
                        std::array<std::uint8_t, kRawSectorSize> sector{};
                        PSD_TRY(disc.read_raw_sector(extent.lba + sector_index, sector));
                        PSD_TRY(write_out(stream, sector));
                        hasher.update(sector);
                    }
                } else if (extent.sector_count > 0) {
                    std::uint32_t logical_left = extent.data_length;
                    std::vector<std::uint8_t> tail;
                    for (std::uint32_t sector_index = 0; sector_index < extent.sector_count; ++sector_index) {
                        std::array<std::uint8_t, kUserDataForm1Size> user{};
                        const auto lba = interleaved_lba(extent.lba, sector_index, extent.file_unit_size, extent.interleave_gap);
                        PSD_TRY(disc.read_user_data_2048(lba, user));
                        const auto logical_here = std::min<std::uint32_t>(logical_left, static_cast<std::uint32_t>(user.size()));
                        if (logical_here > 0) {
                            const auto logical = std::span<const std::uint8_t>(user.data(), logical_here);
                            PSD_TRY(write_out(stream, logical));
                            hasher.update(logical);
                            logical_left -= logical_here;
                        }
                        if (logical_here < user.size()) {
                            tail.insert(tail.end(), user.begin() + static_cast<std::ptrdiff_t>(logical_here), user.end());
                        }
                    }
                    if (logical_left != 0) {
                        return Error{"file " + file.iso_path + " is shorter than its directory length"};
                    }
                    const auto nonzero = std::any_of(tail.begin(), tail.end(), [](std::uint8_t byte) { return byte != 0; });
                    if (nonzero) {
                        extent.tail_hex = to_hex(tail);
                        if (file.extents.size() == 1) {
                            file.tail_hex = extent.tail_hex;
                        }
                    }
                }
            }
            file.sha256 = hasher.finish();
        }
        for (auto& file : manifest.files) {
            if (file.alias_of.empty()) {
                continue;
            }
            for (const auto& primary : manifest.files) {
                if (primary.alias_of.empty() && primary.host_path == file.alias_of) {
                    file.sha256 = primary.sha256;
                    file.tail_hex = primary.tail_hex;
                    file.extraction_mode = primary.extraction_mode;
                    break;
                }
            }
        }

        {
            std::vector<std::uint8_t> system;
            if (disc.is_raw_2352()) {
                system.resize(static_cast<std::size_t>(system_count) * kRawSectorSize);
                for (std::uint32_t lba = 0; lba < system_count; ++lba) {
                    std::array<std::uint8_t, kRawSectorSize> sector{};
                    PSD_TRY(disc.read_raw_sector(lba, sector));
                    std::memcpy(system.data() + (static_cast<std::size_t>(lba) * kRawSectorSize), sector.data(), sector.size());
                }
            } else {
                PSD_TRY_ASSIGN(bytes, disc.read_user_bytes(0, system_count * 2048U));
                system = std::move(bytes);
            }
            PSD_TRY(write_binary_file(with_relative(*output, manifest.system_area_file), system));
        }
        {
            std::vector<std::uint8_t> descriptors;
            for (const auto& descriptor : volume.volume_descriptors) {
                descriptors.insert(descriptors.end(), descriptor.begin(), descriptor.end());
            }
            PSD_TRY(write_binary_file(with_relative(*output, manifest.volume_descriptors_file), descriptors));
            PSD_TRY(write_binary_file(with_relative(*output, manifest.l_path_table_file), volume.l_path_table));
            PSD_TRY(write_binary_file(with_relative(*output, manifest.m_path_table_file), volume.m_path_table));
        }
        for (std::size_t index = 0; index < manifest.directories.size(); ++index) {
            PSD_TRY(write_binary_file(with_relative(*output, manifest.directories[index].raw_file), volume.directories[index].raw_bytes));
        }
        for (const auto& track : manifest.tracks) {
            if (!track.host_file.empty()) {
                PSD_TRY(disc.copy_track_bytes(track.number, with_relative(*output, track.host_file)));
            }
            if (!track.pregap_file.empty()) {
                const auto bytes = static_cast<std::size_t>(track.pregap_sectors) * track.sector_size;
                std::vector<std::uint8_t> pregap(bytes);
                PSD_TRY(disc.read_track_bytes(track.number, 0, pregap));
                PSD_TRY(write_binary_file(with_relative(*output, track.pregap_file), pregap));
            }
        }
    }

    std::uint32_t cursor = 0;
    while (cursor < owner.size()) {
        if (owner[cursor] != 0) {
            ++cursor;
            continue;
        }
        const auto start = cursor;
        while (cursor < owner.size() && owner[cursor] == 0) {
            ++cursor;
        }
        std::uint32_t run = start;
        while (run < cursor) {
            std::string kind = "raw_blob";
            SubheaderSpec subheader;
            std::uint8_t mode = manifest.sector_mode == 0 ? 0 : 2;
            if (disc.is_raw_2352()) {
                std::array<std::uint8_t, kRawSectorSize> sector{};
                PSD_TRY(disc.read_raw_sector(run, sector));
                mode = sector[15];
                if (mode == 2) {
                    subheader = SubheaderSpec{sector[16], sector[17], sector[18], sector[19]};
                    std::array<std::uint8_t, kUserDataForm2Size> zeros2{};
                    const XaSubheader xa{subheader.file_num, subheader.channel, subheader.submode, subheader.coding_info};
                    if (encode_mode2_form2_sector(run, xa, zeros2, false) == sector) {
                        kind = "zero_form2_no_edc";
                    } else if (encode_mode2_form2_sector(run, xa, zeros2, true) == sector) {
                        kind = "zero_form2_edc";
                    } else {
                        std::array<std::uint8_t, kUserDataForm1Size> zeros1{};
                        if (encode_mode2_form1_sector(run, xa, zeros1) == sector) {
                            kind = "zero_form1";
                        }
                    }
                } else if (mode == 1) {
                    std::array<std::uint8_t, kUserDataForm1Size> zeros{};
                    if (encode_mode1_sector(run, zeros) == sector) {
                        kind = "zero_mode1";
                    }
                }
            } else {
                PSD_TRY_ASSIGN(bytes, disc.read_user_bytes(run, 2048));
                if (std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t byte) { return byte == 0; })) {
                    kind = "zero_2048";
                }
            }
            std::uint32_t end = run + 1;
            while (end < cursor) {
                SubheaderSpec next_sub;
                std::uint8_t next_mode = mode;
                if (disc.is_raw_2352()) {
                    std::array<std::uint8_t, kRawSectorSize> sector{};
                    PSD_TRY(disc.read_raw_sector(end, sector));
                    next_mode = sector[15];
                    if (next_mode == 2) {
                        next_sub = SubheaderSpec{sector[16], sector[17], sector[18], sector[19]};
                    }
                    if (kind == "zero_form2_no_edc" || kind == "zero_form2_edc" || kind == "zero_form1" || kind == "zero_mode1") {
                        std::array<std::uint8_t, kRawSectorSize> expected{};
                        if (kind == "zero_form2_no_edc" || kind == "zero_form2_edc") {
                            std::array<std::uint8_t, kUserDataForm2Size> zeros{};
                            const XaSubheader xa{subheader.file_num, subheader.channel, subheader.submode, subheader.coding_info};
                            expected = encode_mode2_form2_sector(end, xa, zeros, kind == "zero_form2_edc");
                        } else if (kind == "zero_form1") {
                            std::array<std::uint8_t, kUserDataForm1Size> zeros{};
                            const XaSubheader xa{subheader.file_num, subheader.channel, subheader.submode, subheader.coding_info};
                            expected = encode_mode2_form1_sector(end, xa, zeros);
                        } else {
                            std::array<std::uint8_t, kUserDataForm1Size> zeros{};
                            expected = encode_mode1_sector(end, zeros);
                        }
                        if (expected == sector && next_sub == subheader && next_mode == mode) {
                            ++end;
                            continue;
                        }
                    } else if (kind == "raw_blob" && next_mode == mode) {
                        bool patterned = false;
                        if (next_mode == 2) {
                            std::array<std::uint8_t, kUserDataForm2Size> zeros2{};
                            const XaSubheader xa{next_sub.file_num, next_sub.channel, next_sub.submode, next_sub.coding_info};
                            patterned = encode_mode2_form2_sector(end, xa, zeros2, false) == sector ||
                                        encode_mode2_form2_sector(end, xa, zeros2, true) == sector;
                            std::array<std::uint8_t, kUserDataForm1Size> zeros1{};
                            patterned = patterned || encode_mode2_form1_sector(end, xa, zeros1) == sector;
                        }
                        if (!patterned) {
                            ++end;
                            continue;
                        }
                    }
                } else if (kind == "zero_2048") {
                    PSD_TRY_ASSIGN(bytes, disc.read_user_bytes(end, 2048));
                    if (std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t byte) { return byte == 0; })) {
                        ++end;
                        continue;
                    }
                } else if (kind == "raw_blob") {
                    PSD_TRY_ASSIGN(bytes, disc.read_user_bytes(end, 2048));
                    if (!std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t byte) { return byte == 0; })) {
                        ++end;
                        continue;
                    }
                }
                break;
            }
            ManifestGap gap;
            gap.start_lba = run;
            gap.count = end - run;
            gap.kind = kind;
            gap.subheader = subheader;
            gap.sector_mode = mode;
            if (kind == "raw_blob") {
                gap.file = "unreferenced/lba_" + std::to_string(gap.start_lba) + "_" + std::to_string(gap.count) + ".bin";
                if (output != nullptr) {
                    PSD_TRY_ASSIGN(stream, open_out(with_relative(*output, gap.file)));
                    for (std::uint32_t index = 0; index < gap.count; ++index) {
                        if (disc.is_raw_2352()) {
                            std::array<std::uint8_t, kRawSectorSize> sector{};
                            PSD_TRY(disc.read_raw_sector(gap.start_lba + index, sector));
                            PSD_TRY(write_out(stream, sector));
                        } else {
                            PSD_TRY_ASSIGN(bytes, disc.read_user_bytes(gap.start_lba + index, 2048));
                            PSD_TRY(write_out(stream, bytes));
                        }
                    }
                }
            }
            manifest.gaps.push_back(std::move(gap));
            run = end;
        }
    }
    std::uint64_t gap_sectors = 0;
    for (const auto& gap : manifest.gaps) {
        gap_sectors += gap.count;
    }
    std::uint32_t owned = 0;
    for (const auto id : owner) {
        if (id != 0) {
            ++owned;
        }
    }
    if (owned + gap_sectors != owner.size()) {
        return Error{"extracted regions do not cover every data sector"};
    }
    return manifest;
}

std::string identifier_version(std::string_view text) {
    const auto semi = text.rfind(';');
    if (semi == std::string_view::npos) {
        return {};
    }
    std::string version(text.substr(semi));
    const auto end = version.find_first_of(" \t\r\n");
    if (end != std::string::npos) {
        version.resize(end);
    }
    return version;
}

const ManifestFile* boot_file(const DiscManifest& manifest) {
    if (manifest.boot.boot_path.empty()) {
        return nullptr;
    }
    const auto wanted = identifier_version(manifest.boot.boot_raw);
    const ManifestFile* fallback = nullptr;
    for (const auto& file : manifest.files) {
        if (!iequals(file.iso_path, manifest.boot.boot_path)) {
            continue;
        }
        if ((file.flags & 0x04U) != 0U) {
            continue;
        }
        const auto have = identifier_version(file.raw_identifier);
        if (!wanted.empty()) {
            if (iequals(have, wanted)) {
                return &file;
            }
        } else if (have.empty() || iequals(have, ";1")) {
            return &file;
        }
        if (fallback == nullptr) {
            fallback = &file;
        }
    }
    return wanted.empty() ? fallback : nullptr;
}

Result<std::vector<std::uint8_t>> read_record_payload(const DiscImage& disc, const IsoDirectoryRecord& record) {
    const auto start = record.extent_lba + record.ext_attr_length;
    if (start < record.extent_lba) {
        return Error{"SYSTEM.CNF has an extended attribute length that overflows"};
    }
    std::vector<std::uint8_t> bytes;
    auto remaining = record.data_length;
    const auto logical = remaining == 0U ? 0U : div_ceil_u32(remaining, 2048U);
    for (std::uint32_t index = 0; index < logical; ++index) {
        std::array<std::uint8_t, kUserDataForm1Size> user{};
        const auto lba = interleaved_lba(start, index, record.file_unit_size, record.interleave_gap);
        PSD_TRY(disc.read_user_data_2048(lba, user));
        const auto count = std::min<std::uint32_t>(remaining, static_cast<std::uint32_t>(user.size()));
        bytes.insert(bytes.end(), user.begin(), user.begin() + static_cast<std::ptrdiff_t>(count));
        remaining -= count;
    }
    return bytes;
}

Result<std::optional<SystemCnf>> preflight_system_cnf(const DiscImage& disc, const IsoVolume& volume) {
    struct Candidate {
        std::vector<const IsoDirectoryRecord*> extents;
        std::string version;
    };
    std::vector<Candidate> candidates;
    for (const auto& directory : volume.directories) {
        if (!directory.path.empty()) {
            continue;
        }
        for (std::size_t index = 0; index < directory.records.size(); ++index) {
            const auto& record = directory.records[index];
            if (record.is_directory() || (record.flags & 0x04U) != 0U || !iequals(record.normalized_name(), "SYSTEM.CNF")) {
                continue;
            }
            Candidate candidate;
            candidate.version = identifier_version(record.file_identifier);
            candidate.extents.push_back(&record);
            while ((candidate.extents.back()->flags & 0x80U) != 0U) {
                ++index;
                if (index >= directory.records.size()) {
                    return Error{"multi-extent file SYSTEM.CNF is missing its final record"};
                }
                candidate.extents.push_back(&directory.records[index]);
            }
            candidates.push_back(std::move(candidate));
        }
    }
    const Candidate* chosen = nullptr;
    for (const auto& candidate : candidates) {
        if (candidate.version.empty() || iequals(candidate.version, ";1")) {
            chosen = &candidate;
            break;
        }
        if (chosen == nullptr) {
            chosen = &candidate;
        }
    }
    if (chosen == nullptr) {
        return std::optional<SystemCnf>{};
    }
    std::vector<std::uint8_t> bytes;
    for (const auto* extent : chosen->extents) {
        PSD_TRY_ASSIGN(payload, read_record_payload(disc, *extent));
        bytes.insert(bytes.end(), payload.begin(), payload.end());
    }
    const std::string text(bytes.begin(), bytes.end());
    PSD_TRY_ASSIGN(cnf, parse_system_cnf(text));
    return std::optional<SystemCnf>{std::move(cnf)};
}

void apply_boot_config(DiscManifest& manifest, const SystemCnf& config) {
    manifest.boot.boot_raw = config.boot_raw;
    manifest.boot.boot_path = config.boot_path;
    manifest.boot.tcb = config.tcb;
    manifest.boot.event = config.event;
    manifest.boot.stack = config.stack;
    manifest.boot.extra = config.extra;
}

struct DeletePath {
    std::filesystem::path path;
    ~DeletePath() {
        std::error_code error;
        std::filesystem::remove(path, error);
    }
};

struct DeleteTree {
    std::filesystem::path path;
    ~DeleteTree() {
        if (!path.empty()) {
            std::error_code error;
            std::filesystem::remove_all(path, error);
        }
    }
};

Result<std::filesystem::path> create_staging_directory(const std::filesystem::path& output) {
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto name = std::string(".psd-stage");
        if (attempt > 0U) {
            name += "-";
            name += std::to_string(attempt);
        }
        const auto candidate = output / name;
        std::error_code error;
        if (std::filesystem::create_directory(candidate, error)) {
            return candidate;
        }
        std::error_code exists_error;
        if (error && error != std::errc::file_exists && !std::filesystem::exists(candidate, exists_error)) {
            return Error{"could not reserve a temporary name for " + output.string()};
        }
    }
    return Error{"could not reserve a temporary name for " + output.string()};
}

Result<void> publish_extracted_files(const std::filesystem::path& staging, const std::filesystem::path& output) {
    struct Pending {
        std::filesystem::path relative;
        std::filesystem::path source;
        std::filesystem::path destination;
    };
    std::vector<Pending> pending;
    std::error_code error;
    std::filesystem::recursive_directory_iterator cursor(staging, std::filesystem::directory_options::skip_permission_denied, error);
    const std::filesystem::recursive_directory_iterator end;
    if (error) {
        return Error{"failed to publish " + staging.string()};
    }
    while (cursor != end) {
        const auto regular = cursor->is_regular_file(error);
        if (!error && regular) {
            const auto relative = std::filesystem::relative(cursor->path(), staging, error);
            bool escapes = error || relative.empty() || relative.has_root_path();
            for (const auto& part : relative) {
                if (part == "..") {
                    escapes = true;
                }
            }
            if (escapes) {
                return Error{"failed to publish " + cursor->path().string()};
            }
            pending.push_back(Pending{relative, cursor->path(), output / relative});
        }
        error.clear();
        cursor.increment(error);
        if (error) {
            return Error{"failed to publish " + staging.string()};
        }
    }
    std::sort(pending.begin(), pending.end(), [](const Pending& left, const Pending& right) {
        const auto left_manifest = left.relative == std::filesystem::path("disc.json");
        const auto right_manifest = right.relative == std::filesystem::path("disc.json");
        if (left_manifest != right_manifest) {
            return !left_manifest;
        }
        return path_to_utf8(left.relative) < path_to_utf8(right.relative);
    });

    for (const auto& item : pending) {
        if (is_read_only_file(item.destination)) {
            return Error{"refusing to replace read-only file " + path_to_utf8(item.destination)};
        }
    }

    struct Moved {
        std::filesystem::path destination;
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
    std::vector<Moved> done;
    std::vector<std::filesystem::path> created_directories;
    PrivateBackups backups;
    bool needs_backup = false;
    std::vector<std::filesystem::path> destinations;
    destinations.reserve(pending.size());
    for (const auto& item : pending) {
        destinations.push_back(item.destination);
        std::error_code exists_error;
        if (std::filesystem::exists(item.destination, exists_error) && !exists_error) {
            needs_backup = true;
        } else if (exists_error) {
            return Error{"failed to replace " + path_to_utf8(item.destination)};
        }
    }
    if (needs_backup) {
        PSD_TRY_ASSIGN(created, create_private_directory(output, destinations));
        backups.path = std::move(created);
    }
    std::uint32_t backup_index = 0;
    auto rollback = [&]() -> bool {
        bool restored = true;
        for (auto item = done.rbegin(); item != done.rend(); ++item) {
            std::error_code restore;
            std::filesystem::remove(item->destination, restore);
            if (item->had_original) {
                restore.clear();
                std::filesystem::rename(item->backup, item->destination, restore);
                if (restore) {
                    restored = false;
                }
            }
        }
        std::sort(created_directories.begin(), created_directories.end(), [](const auto& left, const auto& right) {
            return path_to_utf8(left).size() > path_to_utf8(right).size();
        });
        for (const auto& directory : created_directories) {
            std::error_code restore;
            std::filesystem::remove(directory, restore);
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
    auto ensure_parent = [&](const std::filesystem::path& destination) -> Result<void> {
        std::vector<std::filesystem::path> missing;
        auto cursor_path = destination.parent_path();
        while (!cursor_path.empty() && cursor_path != output) {
            std::error_code parent_error;
            if (std::filesystem::exists(cursor_path, parent_error)) {
                if (parent_error || !std::filesystem::is_directory(cursor_path, parent_error) || parent_error) {
                    return finish_error("failed to create " + path_to_utf8(cursor_path));
                }
                break;
            }
            if (parent_error) {
                return finish_error("failed to create " + path_to_utf8(cursor_path));
            }
            missing.push_back(cursor_path);
            if (!cursor_path.has_parent_path() || cursor_path.parent_path() == cursor_path) {
                break;
            }
            cursor_path = cursor_path.parent_path();
        }
        for (auto directory = missing.rbegin(); directory != missing.rend(); ++directory) {
            std::error_code parent_error;
            if (!std::filesystem::create_directory(*directory, parent_error) || parent_error) {
                return finish_error("failed to create " + path_to_utf8(*directory));
            }
            created_directories.push_back(*directory);
        }
        return {};
    };

    try {
    for (const auto& item : pending) {
        std::error_code item_error;
        if (std::filesystem::is_directory(item.destination, item_error) && !item_error) {
            return finish_error("refusing to replace directory " + path_to_utf8(item.destination));
        }
        auto parent = ensure_parent(item.destination);
        if (!parent.ok()) {
            return parent.error();
        }
        Moved moved;
        moved.destination = item.destination;
        moved.had_original = std::filesystem::exists(item.destination, item_error);
        if (item_error) {
            return finish_error("failed to replace " + path_to_utf8(item.destination));
        }
        if (moved.had_original) {
            if (backups.path.empty()) {
                return finish_error("failed to replace " + path_to_utf8(item.destination));
            }
            moved.backup = backups.path / std::to_string(backup_index++);
            std::filesystem::rename(item.destination, moved.backup, item_error);
            if (item_error) {
                return finish_error("failed to replace " + path_to_utf8(item.destination));
            }
        }
        std::filesystem::rename(item.source, item.destination, item_error);
        if (item_error) {
            std::error_code restore;
            if (moved.had_original) {
                std::filesystem::rename(moved.backup, item.destination, restore);
                if (restore) {
                    backups.release = false;
                }
            }
            return finish_error("failed to publish " + path_to_utf8(item.destination));
        }
        done.push_back(std::move(moved));
    }
    } catch (...) {
        return finish_error("failed to publish the extracted files");
    }
    return {};
}

void remember_output(std::vector<std::string>& paths, const std::string& relative) {
    if (!relative.empty()) {
        paths.push_back(relative);
    }
}

Result<void> refuse_overwriting_inputs(const DiscImage& disc,
                                       const DiscManifest& manifest,
                                       const std::filesystem::path& output,
                                       bool emit_splat) {
    std::vector<std::string> relative;
    remember_output(relative, manifest.system_area_file);
    remember_output(relative, manifest.volume_descriptors_file);
    remember_output(relative, manifest.volume_descriptors_raw_file);
    remember_output(relative, manifest.l_path_table_file);
    remember_output(relative, manifest.l_path_table_raw_file);
    remember_output(relative, manifest.m_path_table_file);
    remember_output(relative, manifest.m_path_table_raw_file);
    for (const auto& directory : manifest.directories) {
        remember_output(relative, directory.raw_file);
        remember_output(relative, directory.verbatim_file);
    }
    for (const auto& file : manifest.files) {
        if (file.alias_of.empty()) {
            remember_output(relative, file.host_path);
        }
    }
    for (const auto& gap : manifest.gaps) {
        remember_output(relative, gap.file);
    }
    for (const auto& track : manifest.tracks) {
        remember_output(relative, track.host_file);
        remember_output(relative, track.pregap_file);
        remember_output(relative, track.file_lead_file);
    }
    relative.emplace_back("disc.json");
    if (emit_splat) {
        relative.emplace_back("splat.yaml");
        relative.emplace_back("meta/boot.exe");
    }
    for (const auto& name : relative) {
        const auto destination = with_relative(output, name);
        std::error_code error;
        if (!std::filesystem::exists(destination, error) || error) {
            continue;
        }
        auto clashes = [&](const std::filesystem::path& input) {
            std::error_code equivalent_error;
            return !input.empty() && std::filesystem::equivalent(destination, input, equivalent_error) && !equivalent_error;
        };
        if (clashes(disc.source_path())) {
            return Error{"refusing to overwrite input " + path_to_utf8(disc.source_path())};
        }
        for (const auto& input : disc.backing_paths()) {
            if (clashes(input)) {
                return Error{"refusing to overwrite input " + path_to_utf8(input)};
            }
        }
    }
    return {};
}

void use_psx_exe_fallback(DiscManifest& manifest) {
    for (const auto& file : manifest.files) {
        if ((file.flags & 0x04U) != 0U || !iequals(file.iso_path, "PSX.EXE")) {
            continue;
        }
        manifest.boot.boot_path = file.iso_path;
        manifest.boot.boot_raw.clear();
        return;
    }
}

}  // namespace

Result<DiscSummary> inspect_disc(const std::filesystem::path& input, bool verify_ecc) {
    PSD_TRY_ASSIGN(disc, DiscImage::open(input));
    EccScan scan;
    if (verify_ecc) {
        PSD_TRY_ASSIGN(found, scan_ecc(disc, false));
        scan = std::move(found);
    }
    PSD_TRY_ASSIGN(volume, parse_iso9660(disc));
    PSD_TRY_ASSIGN(preflight, preflight_system_cnf(disc, volume));
    PSD_TRY_ASSIGN(manifest, build_manifest(disc, volume, nullptr));
    if (preflight) {
        apply_boot_config(manifest, *preflight);
    } else {
        use_psx_exe_fallback(manifest);
    }
    if (const auto* file = boot_file(manifest)) {
        auto bytes = read_logical_payload(disc, *file);
        if (bytes) {
            auto parsed = parse_psx_exe_header(bytes.value());
            if (parsed) {
                manifest.boot.has_exe = true;
                manifest.boot.exe = std::move(parsed.value());
                manifest.boot.exe_sha256 = sha256_bytes(bytes.value());
                manifest.boot.exe_iso_path = file->iso_path;
            }
        }
    }
    return summary_from(manifest, scan);
}

Result<DiscSummary> extract_disc(const std::filesystem::path& input,
                                 const std::filesystem::path& output,
                                 const ExtractOptions& options) {
    PSD_TRY_ASSIGN(disc, DiscImage::open(input));
    EccScan scan;
    if (options.verify_ecc || options.strict) {
        PSD_TRY_ASSIGN(found, scan_ecc(disc, options.strict));
        scan = std::move(found);
        if (options.strict && (scan.failures > 0 || scan.subheader_mismatch)) {
            return Error{"strict ECC verification failed on " + std::to_string(scan.failures) + " sector(s)"};
        }
    }
    PSD_TRY_ASSIGN(volume, parse_iso9660(disc));
    const auto manifest_path = output / "disc.json";
    std::error_code error;
    if (std::filesystem::is_directory(manifest_path, error)) {
        return Error{"refusing to replace directory " + manifest_path.string()};
    }
    PSD_TRY_ASSIGN(preflight, preflight_system_cnf(disc, volume));
    PSD_TRY_ASSIGN(preview, build_manifest(disc, volume, nullptr));
    PSD_TRY(refuse_overwriting_inputs(disc, preview, output, options.emit_splat));
    std::filesystem::create_directories(output, error);
    if (error) {
        return Error{"failed to create " + output.string()};
    }
    DeletePath reserved_temp;
    {
        PSD_TRY_ASSIGN(reserved, create_unused_file(manifest_path, ".psd-tmp", ".psd-tmp-"));
        reserved_temp.path = std::move(reserved);
    }
    if (!std::filesystem::exists(manifest_path, error) && error) {
        return Error{"failed to replace " + manifest_path.string()};
    }
    DeleteTree staging_tree;
    {
        PSD_TRY_ASSIGN(staging, create_staging_directory(output));
        staging_tree.path = std::move(staging);
    }
    PSD_TRY_ASSIGN(manifest, build_manifest(disc, volume, &staging_tree.path));
    if (preflight) {
        apply_boot_config(manifest, *preflight);
    } else {
        use_psx_exe_fallback(manifest);
    }
    if (const auto* file = boot_file(manifest)) {
        const auto host = file->alias_of.empty() ? file->host_path : file->alias_of;
        auto bytes = read_logical_payload(disc, *file);
        auto parsed = bytes ? parse_psx_exe_header(bytes.value()) : Result<PsxExeInfo>{Error{"boot file is not readable"}};
        if (bytes && parsed) {
            manifest.boot.has_exe = true;
            manifest.boot.exe = std::move(parsed.value());
            manifest.boot.exe_sha256 = sha256_bytes(bytes.value());
            manifest.boot.exe_iso_path = file->iso_path;
            if (options.emit_splat) {
                std::string splat_target(host);
                if (file->extraction_mode == "raw_2352") {
                    splat_target = "meta/boot.exe";
                    PSD_TRY(write_binary_file(with_relative(staging_tree.path, splat_target), bytes.value()));
                }
                const auto yaml = format_splat_starter_yaml(manifest.boot.exe, splat_target, manifest.boot.exe_sha256);
                std::vector<std::uint8_t> yaml_bytes(yaml.begin(), yaml.end());
                PSD_TRY(write_binary_file(staging_tree.path / "splat.yaml", yaml_bytes));
            }
        }
    }
    PSD_TRY(save_manifest(manifest, staging_tree.path / "disc.json"));
    PSD_TRY(publish_extracted_files(staging_tree.path, output));
    return summary_from(manifest, scan);
}

}  // namespace psd
