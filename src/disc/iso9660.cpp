#include "psd/iso9660.hpp"

#include "psd/binary_io.hpp"
#include "psd/util.hpp"

#include <cstring>
#include <set>

namespace psd {
namespace {

std::string fixed_text(std::string_view raw) { return trim_trailing_spaces(raw); }

Result<void> read_record_fields(BinaryReader& reader, IsoDirectoryRecord& record) {
    PSD_TRY_ASSIGN(length, reader.read_u8());
    record.record_length = length;
    PSD_TRY_ASSIGN(ext, reader.read_u8());
    record.ext_attr_length = ext;
    PSD_TRY_ASSIGN(extent, reader.read_u32_both());
    record.extent_lba = extent;
    PSD_TRY_ASSIGN(data_length, reader.read_u32_both());
    record.data_length = data_length;
    PSD_TRY_ASSIGN(stamp, reader.read_bytes(7));
    for (std::size_t i = 0; i < stamp.size(); ++i) {
        record.timestamp[i] = stamp[i];
    }
    PSD_TRY_ASSIGN(flags, reader.read_u8());
    record.flags = flags;
    PSD_TRY_ASSIGN(unit, reader.read_u8());
    record.file_unit_size = unit;
    PSD_TRY_ASSIGN(gap, reader.read_u8());
    record.interleave_gap = gap;
    PSD_TRY_ASSIGN(sequence, reader.read_u16_both());
    record.volume_sequence = sequence;
    PSD_TRY_ASSIGN(id_length, reader.read_u8());
    PSD_TRY_ASSIGN(identifier, reader.read_bytes(id_length));
    record.file_identifier.assign(identifier.begin(), identifier.end());
    if ((id_length % 2U) == 0U) {
        PSD_TRY(reader.skip(1));
    }
    if (reader.remaining() > 0) {
        PSD_TRY_ASSIGN(system_use, reader.read_bytes(reader.remaining()));
        record.system_use = std::move(system_use);
    }
    if (record.system_use.size() >= 14 && record.system_use[6] == 'X' && record.system_use[7] == 'A') {
        record.xa_present = true;
        // CD-ROM XA stores the 16-bit system-use fields big-endian.
        const auto read_be16 = [&](std::size_t index) {
            return static_cast<std::uint16_t>((static_cast<std::uint16_t>(record.system_use[index]) << 8U) |
                                              record.system_use[index + 1]);
        };
        record.xa_group = read_be16(0);
        record.xa_user = read_be16(2);
        record.xa_attributes = read_be16(4);
        record.xa_file_number = record.system_use[8];
    }
    return {};
}

Result<IsoDirectory> parse_directory_bytes(std::vector<std::uint8_t> raw, std::string path, std::uint32_t lba) {
    IsoDirectory directory;
    directory.path = std::move(path);
    directory.lba = lba;
    directory.data_length = static_cast<std::uint32_t>(raw.size());
    std::size_t offset = 0;
    while (offset < raw.size()) {
        if (raw[offset] == 0) {
            offset = ((offset / 2048U) + 1U) * 2048U;
            continue;
        }
        const auto record_length = static_cast<std::size_t>(raw[offset]);
        if (record_length < 34 || offset + record_length > raw.size()) {
            return Error{"directory record at LBA " + std::to_string(lba) + " is truncated"};
        }
        PSD_TRY_ASSIGN(record, parse_directory_record(std::span<const std::uint8_t>(raw.data() + offset, record_length)));
        record.record_offset = static_cast<std::uint32_t>(offset);
        directory.records.push_back(std::move(record));
        offset += record_length;
    }
    directory.raw_bytes = std::move(raw);
    return directory;
}

Result<void> walk_directory(const DiscImage& disc,
                            IsoVolume& volume,
                            std::uint32_t lba,
                            std::uint32_t data_length,
                            std::string path,
                            int depth,
                            std::set<std::uint32_t>& seen) {
    if (depth > 32) {
        return Error{"ISO 9660 directory nesting is deeper than 32 levels"};
    }
    if (!seen.insert(lba).second) {
        return Error{"ISO 9660 directory loop at LBA " + std::to_string(lba)};
    }
    PSD_TRY_ASSIGN(raw, disc.read_user_bytes(lba, data_length));
    PSD_TRY_ASSIGN(directory, parse_directory_bytes(std::move(raw), path, lba));
    std::vector<IsoDirectoryRecord> children;
    for (const auto& record : directory.records) {
        if (record.is_directory() && !record.is_special_dot()) {
            children.push_back(record);
        }
    }
    volume.directories.push_back(std::move(directory));
    for (const auto& child : children) {
        const auto child_path = path.empty() ? child.normalized_name() : path + "/" + child.normalized_name();
        const auto child_lba = child.extent_lba + child.ext_attr_length;
        if (child_lba < child.extent_lba) {
            return Error{"directory extended attribute length overflows"};
        }
        PSD_TRY(walk_directory(disc, volume, child_lba, child.data_length, child_path, depth + 1, seen));
    }
    return {};
}

}  // namespace

bool IsoDirectoryRecord::is_special_dot() const noexcept {
    if (file_identifier.size() == 1 && (file_identifier[0] == '\0' || file_identifier[0] == '\x01')) {
        return true;
    }
    return file_identifier == "." || file_identifier == "..";
}

std::string IsoDirectoryRecord::normalized_name() const {
    if (is_special_dot()) {
        return file_identifier.size() == 1 && file_identifier[0] == '\x01' ? ".." : ".";
    }
    auto name = file_identifier;
    const auto version = name.find(';');
    if (version != std::string::npos) {
        name.erase(version);
    }
    if (name.size() > 1 && name.back() == '.') {
        name.pop_back();
    }
    return name;
}

Result<IsoDirectoryRecord> parse_directory_record(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < 34) {
        return Error{"directory record is shorter than 34 bytes"};
    }
    BinaryReader reader(bytes);
    IsoDirectoryRecord record;
    PSD_TRY(read_record_fields(reader, record));
    return record;
}

Result<IsoVolume> parse_iso9660(const DiscImage& disc) {
    if (disc.data_track_sector_count() < 17) {
        return Error{"disc image is too small to contain an ISO 9660 volume descriptor"};
    }
    IsoVolume volume;
    bool saw_pvd = false;
    bool saw_terminator = false;
    for (std::uint32_t index = 0; index < 32; ++index) {
        const auto lba = 16U + index;
        if (lba >= disc.data_track_sector_count()) {
            break;
        }
        PSD_TRY_ASSIGN(sector, disc.read_user_bytes(lba, 2048));
        if (sector.size() < 6 || std::memcmp(sector.data() + 1, "CD001", 5) != 0) {
            return Error{"volume descriptor at LBA " + std::to_string(lba) + " is not an ISO 9660 descriptor"};
        }
        volume.volume_descriptor_lbas.push_back(lba);
        const auto type = sector[0];
        if (type == 1 && !saw_pvd) {
            saw_pvd = true;
            volume.pvd_lba = lba;
            BinaryReader reader(sector);
            PSD_TRY(reader.skip(8));
            PSD_TRY_ASSIGN(system_id, reader.read_fixed_string(32));
            PSD_TRY_ASSIGN(volume_id, reader.read_fixed_string(32));
            PSD_TRY(reader.skip(8));
            PSD_TRY_ASSIGN(space, reader.read_u32_both());
            PSD_TRY(reader.skip(32));
            PSD_TRY_ASSIGN(set_size, reader.read_u16_both());
            PSD_TRY_ASSIGN(sequence, reader.read_u16_both());
            PSD_TRY_ASSIGN(block, reader.read_u16_both());
            PSD_TRY_ASSIGN(path_size, reader.read_u32_both());
            PSD_TRY_ASSIGN(l_path, reader.read_u32_le());
            PSD_TRY_ASSIGN(optional_l, reader.read_u32_le());
            PSD_TRY_ASSIGN(m_path, reader.read_u32_be());
            PSD_TRY_ASSIGN(optional_m, reader.read_u32_be());
            PSD_TRY_ASSIGN(root_bytes, reader.read_bytes(34));
            volume.system_id = fixed_text(system_id);
            volume.volume_id = fixed_text(volume_id);
            volume.volume_space_size = space;
            volume.volume_set_size = set_size;
            volume.volume_sequence_number = sequence;
            volume.logical_block_size = block;
            volume.path_table_size = path_size;
            volume.l_path_table_lba = l_path;
            volume.optional_l_path_table_lba = optional_l;
            volume.m_path_table_lba = m_path;
            volume.optional_m_path_table_lba = optional_m;
            PSD_TRY_ASSIGN(root, parse_directory_record(root_bytes));
            PSD_TRY_ASSIGN(volume_set, reader.read_fixed_string(128));
            PSD_TRY_ASSIGN(publisher, reader.read_fixed_string(128));
            PSD_TRY_ASSIGN(preparer, reader.read_fixed_string(128));
            PSD_TRY_ASSIGN(application, reader.read_fixed_string(128));
            PSD_TRY_ASSIGN(copyright, reader.read_fixed_string(37));
            PSD_TRY_ASSIGN(abstract_file, reader.read_fixed_string(37));
            PSD_TRY_ASSIGN(bibliographic, reader.read_fixed_string(37));
            PSD_TRY_ASSIGN(created, reader.read_fixed_string(17));
            PSD_TRY_ASSIGN(modified, reader.read_fixed_string(17));
            PSD_TRY_ASSIGN(expires, reader.read_fixed_string(17));
            PSD_TRY_ASSIGN(effective, reader.read_fixed_string(17));
            PSD_TRY_ASSIGN(structure, reader.read_u8());
            volume.volume_set_id = fixed_text(volume_set);
            volume.publisher_id = fixed_text(publisher);
            volume.preparer_id = fixed_text(preparer);
            volume.application_id = fixed_text(application);
            volume.copyright_file_id = fixed_text(copyright);
            volume.abstract_file_id = fixed_text(abstract_file);
            volume.bibliographic_file_id = fixed_text(bibliographic);
            volume.creation_date = created;
            volume.modification_date = modified;
            volume.expiration_date = expires;
            volume.effective_date = effective;
            volume.file_structure_version = structure;
            if (sector.size() >= 883U + 512U) {
                volume.application_use.assign(sector.begin() + 883, sector.begin() + 883 + 512);
            }
            volume.cd_xa = sector.size() >= 0x408 && std::memcmp(sector.data() + 0x400, "CD-XA001", 8) == 0;
            if (block != 2048) {
                return Error{"ISO logical block size is " + std::to_string(block) + ", expected 2048"};
            }
            volume.volume_descriptors.push_back(std::move(sector));
            std::set<std::uint32_t> seen;
            const auto root_lba = root.extent_lba + root.ext_attr_length;
            if (root_lba < root.extent_lba) {
                return Error{"root directory extended attribute length overflows"};
            }
            PSD_TRY(walk_directory(disc, volume, root_lba, root.data_length, "", 0, seen));
            continue;
        }
        if (type == 255) {
            saw_terminator = true;
            volume.vdst_lba = lba;
            volume.volume_descriptors.push_back(std::move(sector));
            break;
        }
        volume.volume_descriptors.push_back(std::move(sector));
    }
    if (!saw_pvd) {
        return Error{"ISO 9660 primary volume descriptor was not found"};
    }
    if (!saw_terminator) {
        return Error{"ISO 9660 volume descriptor set terminator was not found"};
    }
    auto read_table = [&](std::uint32_t lba, std::uint32_t size, std::vector<std::uint8_t>& out) -> Result<void> {
        if (size == 0) {
            return {};
        }
        const auto sectors = div_ceil_u32(size, 2048U);
        PSD_TRY_ASSIGN(bytes, disc.read_user_bytes(lba, sectors * 2048U));
        out = std::move(bytes);
        return {};
    };
    PSD_TRY(read_table(volume.l_path_table_lba, volume.path_table_size, volume.l_path_table));
    PSD_TRY(read_table(volume.m_path_table_lba, volume.path_table_size, volume.m_path_table));
    return volume;
}

}  // namespace psd
