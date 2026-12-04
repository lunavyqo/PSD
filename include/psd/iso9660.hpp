#pragma once

#include "psd/disc_image.hpp"
#include "psd/result.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace psd {

inline constexpr std::uint16_t kXaAttributeForm1 = 0x0800;
inline constexpr std::uint16_t kXaAttributeForm2 = 0x1000;
inline constexpr std::uint16_t kXaAttributeInterleaved = 0x2000;
inline constexpr std::uint16_t kXaAttributeCdda = 0x4000;
inline constexpr std::uint16_t kXaAttributeDirectory = 0x8000;

struct IsoDirectoryRecord {
    std::uint8_t record_length = 0;
    std::uint8_t ext_attr_length = 0;
    std::uint32_t extent_lba = 0;
    std::uint32_t data_length = 0;
    std::array<std::uint8_t, 7> timestamp{};
    std::uint8_t flags = 0;
    std::uint8_t file_unit_size = 0;
    std::uint8_t interleave_gap = 0;
    std::uint16_t volume_sequence = 1;
    std::string file_identifier;
    std::vector<std::uint8_t> system_use;
    std::uint32_t record_offset = 0;
    bool xa_present = false;
    std::uint16_t xa_group = 0;
    std::uint16_t xa_user = 0;
    std::uint16_t xa_attributes = 0;
    std::uint8_t xa_file_number = 0;

    [[nodiscard]] bool is_directory() const noexcept { return (flags & 0x02U) != 0U; }
    [[nodiscard]] bool is_special_dot() const noexcept;
    [[nodiscard]] std::string normalized_name() const;
};

struct IsoDirectory {
    std::string path;
    std::uint32_t lba = 0;
    std::uint32_t data_length = 0;
    std::vector<std::uint8_t> raw_bytes;
    std::vector<IsoDirectoryRecord> records;
};

struct IsoVolume {
    std::string system_id;
    std::string volume_id;
    std::string volume_set_id;
    std::string publisher_id;
    std::string preparer_id;
    std::string application_id;
    std::string copyright_file_id;
    std::string abstract_file_id;
    std::string bibliographic_file_id;
    std::string creation_date;
    std::string modification_date;
    std::string expiration_date;
    std::string effective_date;
    std::uint32_t volume_space_size = 0;
    std::uint16_t volume_set_size = 0;
    std::uint16_t volume_sequence_number = 0;
    std::uint16_t logical_block_size = 0;
    std::uint32_t path_table_size = 0;
    std::uint32_t l_path_table_lba = 0;
    std::uint32_t optional_l_path_table_lba = 0;
    std::uint32_t m_path_table_lba = 0;
    std::uint32_t optional_m_path_table_lba = 0;
    std::uint8_t file_structure_version = 0;
    std::vector<std::uint8_t> application_use;
    bool cd_xa = false;
    std::uint32_t pvd_lba = 16;
    std::uint32_t vdst_lba = 0;
    std::vector<std::uint32_t> volume_descriptor_lbas;
    std::vector<std::vector<std::uint8_t>> volume_descriptors;
    std::vector<std::uint8_t> l_path_table;
    std::vector<std::uint8_t> m_path_table;
    std::vector<IsoDirectory> directories;
};

[[nodiscard]] Result<IsoDirectoryRecord> parse_directory_record(std::span<const std::uint8_t> bytes);
[[nodiscard]] Result<IsoVolume> parse_iso9660(const DiscImage& disc);

}  // namespace psd
