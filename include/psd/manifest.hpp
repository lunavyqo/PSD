#pragma once

#include "psd/cdrom_sector.hpp"
#include "psd/psx_exe.hpp"
#include "psd/result.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace psd {

struct SubheaderSpec {
    std::uint8_t file_num = 0;
    std::uint8_t channel = 0;
    std::uint8_t submode = 0;
    std::uint8_t coding_info = 0;

    [[nodiscard]] bool operator==(const SubheaderSpec& other) const noexcept {
        return file_num == other.file_num && channel == other.channel && submode == other.submode &&
               coding_info == other.coding_info;
    }
};

struct SubheaderOverride {
    std::uint32_t sector_index = 0;
    SubheaderSpec subheader;
};

struct ManifestIndex {
    std::uint32_t number = 0;
    std::string msf;
};

struct ManifestTrack {
    std::uint32_t number = 0;
    std::string type;
    std::uint32_t sector_size = 0;
    std::uint32_t sector_count = 0;
    std::uint32_t pregap_sectors = 0;
    std::string index00;
    std::string index01;
    int file_group = 0;
    std::string host_file;
    std::string pregap_file;
    std::string pregap_command;
    std::string postgap_command;
    std::string flags;
    std::string isrc;
    std::vector<ManifestIndex> extra_indexes;
    std::uint64_t file_lead_bytes = 0;
    std::string file_lead_file;
    std::string sha256;
    bool is_data = false;
};

[[nodiscard]] inline std::uint32_t interleaved_lba(std::uint32_t start,
                                                   std::uint32_t index,
                                                   std::uint8_t file_unit,
                                                   std::uint8_t gap) noexcept {
    if (file_unit == 0) {
        return start + index;
    }
    const auto unit = static_cast<std::uint32_t>(file_unit);
    return start + ((index / unit) * (unit + gap)) + (index % unit);
}

struct ManifestPvd {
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
    std::uint16_t logical_block_size = 2048;
    std::uint32_t path_table_size = 0;
    std::uint32_t l_path_table_lba = 0;
    std::uint32_t optional_l_path_table_lba = 0;
    std::uint32_t m_path_table_lba = 0;
    std::uint32_t optional_m_path_table_lba = 0;
    std::uint8_t file_structure_version = 1;
    bool cd_xa = false;
    std::uint32_t pvd_lba = 16;
    std::uint32_t vdst_lba = 0;
};

struct ManifestBoot {
    std::string boot_raw;
    std::string boot_path;
    std::optional<std::uint32_t> tcb;
    std::optional<std::uint32_t> event;
    std::optional<std::uint32_t> stack;
    std::vector<std::pair<std::string, std::string>> extra;
    bool has_exe = false;
    PsxExeInfo exe;
    std::string exe_sha256;
    std::string exe_iso_path;
};

struct ManifestDirEntry {
    std::string raw_identifier;
    std::uint32_t extent_lba = 0;
    std::uint32_t data_length = 0;
    std::array<std::uint8_t, 7> timestamp{};
    std::uint8_t flags = 0;
    std::uint8_t file_unit_size = 0;
    std::uint8_t interleave_gap = 0;
    std::uint16_t volume_sequence = 1;
    std::uint8_t ext_attr_length = 0;
    std::string system_use_hex;
    std::uint32_t record_offset = 0;
    bool xa_present = false;
    std::uint16_t xa_group = 0;
    std::uint16_t xa_user = 0;
    std::uint16_t xa_attributes = 0;
    std::uint8_t xa_file_number = 0;
};

struct ManifestDirectory {
    std::string path;
    std::uint32_t lba = 0;
    std::uint32_t size = 0;
    std::string raw_file;
    std::string verbatim_file;
    std::vector<SubheaderSpec> subheaders;
    std::vector<ManifestDirEntry> entries;
};

struct ManifestExtent {
    std::uint32_t lba = 0;
    std::uint32_t sector_count = 0;
    std::uint32_t data_length = 0;
    std::uint32_t directory_index = 0;
    std::uint32_t record_offset = 0;
    std::uint8_t file_unit_size = 0;
    std::uint8_t interleave_gap = 0;
    std::string tail_hex;
};

struct ManifestFile {
    std::string iso_path;
    std::string raw_identifier;
    std::string host_path;
    std::uint32_t lba = 0;
    std::uint32_t size = 0;
    std::uint32_t sector_count = 0;
    std::string extraction_mode;
    std::string sha256;
    std::array<std::uint8_t, 7> timestamp{};
    std::uint8_t flags = 0;
    std::uint8_t file_unit_size = 0;
    std::uint8_t interleave_gap = 0;
    bool xa_present = false;
    std::uint16_t xa_group = 0;
    std::uint16_t xa_user = 0;
    std::uint16_t xa_attributes = 0;
    std::uint8_t xa_file_number = 0;
    std::uint8_t submode_body = 0;
    std::uint8_t submode_last = 0;
    std::uint8_t file_num = 0;
    std::uint8_t channel = 0;
    std::uint8_t coding_info = 0;
    bool has_nonstandard_subheaders = false;
    std::vector<SubheaderOverride> overrides;
    std::string tail_hex;
    std::string alias_of;
    std::uint32_t directory_index = 0;
    std::uint32_t record_offset = 0;
    std::uint8_t sector_mode = 2;
    std::uint32_t span_track = 0;
    std::uint32_t span_offset = 0;
    std::vector<ManifestExtent> extents;
};

struct ManifestGap {
    std::uint32_t start_lba = 0;
    std::uint32_t count = 0;
    std::string kind;
    std::string file;
    SubheaderSpec subheader;
    std::uint8_t sector_mode = 2;
};

struct DiscManifest {
    int schema_version = 1;
    std::string source_format;
    std::string catalog;
    std::uint32_t total_data_sectors = 0;
    std::string original_disc_sha256;
    std::uint8_t sector_mode = 2;
    bool raw_2352 = false;
    std::string system_area_file;
    std::string volume_descriptors_file;
    std::string l_path_table_file;
    std::string m_path_table_file;
    std::string volume_descriptors_raw_file;
    std::string l_path_table_raw_file;
    std::string m_path_table_raw_file;
    std::uint32_t l_path_table_lba = 0;
    std::uint32_t m_path_table_lba = 0;
    std::uint32_t l_path_table_size = 0;
    std::uint32_t m_path_table_size = 0;
    std::vector<std::uint32_t> volume_descriptor_lbas;
    std::vector<SubheaderSpec> volume_descriptor_subheaders;
    std::vector<SubheaderSpec> l_path_subheaders;
    std::vector<SubheaderSpec> m_path_subheaders;
    std::vector<ManifestTrack> tracks;
    ManifestPvd pvd;
    ManifestBoot boot;
    std::vector<ManifestDirectory> directories;
    std::vector<ManifestFile> files;
    std::vector<ManifestGap> gaps;
};

[[nodiscard]] Result<void> save_manifest(const DiscManifest& manifest,
                                       const std::filesystem::path& path,
                                       const std::optional<std::filesystem::path>& reserved_temp = std::nullopt,
                                       const std::optional<std::filesystem::path>& reserved_backup = std::nullopt);
[[nodiscard]] Result<DiscManifest> load_manifest(const std::filesystem::path& path);

}  // namespace psd
