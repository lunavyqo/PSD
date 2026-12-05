#include "psd/manifest.hpp"

#include "psd/util.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <span>
#include <stdexcept>
#include <string_view>

namespace psd {
namespace {

using Json = nlohmann::ordered_json;

Json subheader_json(const SubheaderSpec& subheader) {
    Json json = Json::object();
    json["file_num"] = subheader.file_num;
    json["channel"] = subheader.channel;
    json["submode"] = subheader.submode;
    json["coding_info"] = subheader.coding_info;
    return json;
}

Json timestamp_json(const std::array<std::uint8_t, 7>& timestamp) {
    Json json = Json::array();
    for (const auto byte : timestamp) {
        json.push_back(byte);
    }
    return json;
}

Json subheaders_json(const std::vector<SubheaderSpec>& subheaders) {
    Json json = Json::array();
    for (const auto& subheader : subheaders) {
        json.push_back(subheader_json(subheader));
    }
    return json;
}

SubheaderSpec subheader_from(const Json& json) {
    SubheaderSpec subheader;
    subheader.file_num = json.at("file_num").get<std::uint8_t>();
    subheader.channel = json.at("channel").get<std::uint8_t>();
    subheader.submode = json.at("submode").get<std::uint8_t>();
    subheader.coding_info = json.at("coding_info").get<std::uint8_t>();
    return subheader;
}

std::array<std::uint8_t, 7> timestamp_from(const Json& json) {
    std::array<std::uint8_t, 7> timestamp{};
    if (!json.is_array() || json.size() != 7) {
        throw std::runtime_error("timestamp must contain 7 bytes");
    }
    for (std::size_t i = 0; i < 7; ++i) {
        timestamp[i] = json.at(i).get<std::uint8_t>();
    }
    return timestamp;
}

std::vector<SubheaderSpec> subheaders_from(const Json& json) {
    std::vector<SubheaderSpec> subheaders;
    for (const auto& item : json) {
        subheaders.push_back(subheader_from(item));
    }
    return subheaders;
}

std::string json_ascii(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char character : text) {
        const auto value = static_cast<unsigned char>(character);
        if (value == 0) {
            break;
        }
        out.push_back(value >= 0x20 && value <= 0x7E ? static_cast<char>(value) : ' ');
    }
    return out;
}

std::string json_string(const Json& json, const char* key) {
    if (!json.contains(key) || json.at(key).is_null()) {
        return {};
    }
    return json.at(key).get<std::string>();
}

std::uint64_t json_u64(const Json& json, const char* key) {
    if (!json.contains(key) || json.at(key).is_null()) {
        return 0;
    }
    return json.at(key).get<std::uint64_t>();
}

std::uint32_t json_u32(const Json& json, const char* key) {
    if (!json.contains(key) || json.at(key).is_null()) {
        return 0;
    }
    return json.at(key).get<std::uint32_t>();
}

std::uint8_t json_u8(const Json& json, const char* key) {
    if (!json.contains(key) || json.at(key).is_null()) {
        return 0;
    }
    return json.at(key).get<std::uint8_t>();
}

std::optional<std::uint32_t> optional_u32(const Json& json, const char* key) {
    if (!json.contains(key) || json.at(key).is_null()) {
        return std::nullopt;
    }
    return json.at(key).get<std::uint32_t>();
}

bool utf8_text(std::string_view text) {
    const auto* bytes = reinterpret_cast<const unsigned char*>(text.data());
    std::size_t index = 0;
    while (index < text.size()) {
        const auto lead = bytes[index];
        std::size_t extra = 0;
        if (lead <= 0x7FU) {
            ++index;
            continue;
        }
        if ((lead & 0xE0U) == 0xC0U) {
            extra = 1;
            if (lead < 0xC2U) {
                return false;
            }
        } else if ((lead & 0xF0U) == 0xE0U) {
            extra = 2;
        } else if ((lead & 0xF8U) == 0xF0U && lead <= 0xF4U) {
            extra = 3;
        } else {
            return false;
        }
        if (index + extra >= text.size()) {
            return false;
        }
        for (std::size_t mark = 1; mark <= extra; ++mark) {
            if ((bytes[index + mark] & 0xC0U) != 0x80U) {
                return false;
            }
        }
        const auto second = bytes[index + 1U];
        if (extra == 2 && ((lead == 0xE0U && second < 0xA0U) || (lead == 0xEDU && second >= 0xA0U))) {
            return false;
        }
        if (extra == 3 && ((lead == 0xF0U && second < 0x90U) || (lead == 0xF4U && second >= 0x90U))) {
            return false;
        }
        index += extra + 1U;
    }
    return true;
}

void put_text_or_hex(Json& item, const char* text_key, const char* hex_key, std::string_view text) {
    if (utf8_text(text)) {
        item[text_key] = std::string(text);
        return;
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(text.data());
    item[hex_key] = to_hex(std::span<const std::uint8_t>(bytes, text.size()));
}

std::string take_text_or_hex(const Json& item, const char* text_key, const char* hex_key) {
    if (item.contains(hex_key) && !item.at(hex_key).is_null()) {
        const auto decoded = from_hex(item.at(hex_key).get<std::string>());
        if (!decoded.ok()) {
            throw std::runtime_error(decoded.message());
        }
        return std::string(decoded.value().begin(), decoded.value().end());
    }
    if (item.contains(text_key) && !item.at(text_key).is_null()) {
        return item.at(text_key).get<std::string>();
    }
    throw std::runtime_error(std::string(text_key) + " is missing");
}

}  // namespace

Result<void> save_manifest(const DiscManifest& manifest, const std::filesystem::path& path,
                           const std::optional<std::filesystem::path>& reserved_temp,
                           const std::optional<std::filesystem::path>& reserved_backup) {
    try {
        Json root = Json::object();
        root["schema_version"] = manifest.schema_version;
        root["source_format"] = manifest.source_format;
        root["catalog"] = manifest.catalog;
        root["total_data_sectors"] = manifest.total_data_sectors;
        root["original_disc_sha256"] = manifest.original_disc_sha256;
        root["sector_mode"] = manifest.sector_mode;
        root["raw_2352"] = manifest.raw_2352;
        root["system_area_file"] = manifest.system_area_file;
        root["volume_descriptors_file"] = manifest.volume_descriptors_file;
        root["l_path_table_file"] = manifest.l_path_table_file;
        root["m_path_table_file"] = manifest.m_path_table_file;
        root["l_path_table_lba"] = manifest.l_path_table_lba;
        root["m_path_table_lba"] = manifest.m_path_table_lba;
        root["l_path_table_size"] = manifest.l_path_table_size;
        root["m_path_table_size"] = manifest.m_path_table_size;
        root["volume_descriptor_lbas"] = manifest.volume_descriptor_lbas;
        root["volume_descriptor_subheaders"] = subheaders_json(manifest.volume_descriptor_subheaders);
        root["l_path_subheaders"] = subheaders_json(manifest.l_path_subheaders);
        root["m_path_subheaders"] = subheaders_json(manifest.m_path_subheaders);
        root["volume_descriptors_raw_file"] = manifest.volume_descriptors_raw_file;
        root["l_path_table_raw_file"] = manifest.l_path_table_raw_file;
        root["m_path_table_raw_file"] = manifest.m_path_table_raw_file;

        Json tracks = Json::array();
        for (const auto& track : manifest.tracks) {
            Json json = Json::object();
            json["number"] = track.number;
            json["type"] = track.type;
            json["sector_size"] = track.sector_size;
            json["sector_count"] = track.sector_count;
            json["pregap_sectors"] = track.pregap_sectors;
            json["index00"] = track.index00.empty() ? Json(nullptr) : Json(track.index00);
            json["index01"] = track.index01;
            json["file_group"] = track.file_group;
            json["host_file"] = track.host_file;
            json["pregap_file"] = track.pregap_file;
            json["pregap_command"] = track.pregap_command;
            json["postgap_command"] = track.postgap_command;
            json["flags"] = track.flags;
            json["isrc"] = track.isrc;
            Json indexes = Json::array();
            for (const auto& extra : track.extra_indexes) {
                Json item = Json::object();
                item["number"] = extra.number;
                item["msf"] = extra.msf;
                indexes.push_back(std::move(item));
            }
            json["extra_indexes"] = std::move(indexes);
            json["file_lead_bytes"] = track.file_lead_bytes;
            json["file_lead_file"] = track.file_lead_file;
            json["sha256"] = track.sha256;
            json["is_data"] = track.is_data;
            tracks.push_back(std::move(json));
        }
        root["tracks"] = std::move(tracks);

        Json pvd = Json::object();
        pvd["system_id"] = json_ascii(manifest.pvd.system_id);
        pvd["volume_id"] = json_ascii(manifest.pvd.volume_id);
        pvd["volume_set_id"] = json_ascii(manifest.pvd.volume_set_id);
        pvd["publisher_id"] = json_ascii(manifest.pvd.publisher_id);
        pvd["preparer_id"] = json_ascii(manifest.pvd.preparer_id);
        pvd["application_id"] = json_ascii(manifest.pvd.application_id);
        pvd["copyright_file_id"] = json_ascii(manifest.pvd.copyright_file_id);
        pvd["abstract_file_id"] = json_ascii(manifest.pvd.abstract_file_id);
        pvd["bibliographic_file_id"] = json_ascii(manifest.pvd.bibliographic_file_id);
        pvd["creation_date"] = json_ascii(manifest.pvd.creation_date);
        pvd["modification_date"] = json_ascii(manifest.pvd.modification_date);
        pvd["expiration_date"] = json_ascii(manifest.pvd.expiration_date);
        pvd["effective_date"] = json_ascii(manifest.pvd.effective_date);
        pvd["volume_space_size"] = manifest.pvd.volume_space_size;
        pvd["volume_set_size"] = manifest.pvd.volume_set_size;
        pvd["volume_sequence_number"] = manifest.pvd.volume_sequence_number;
        pvd["logical_block_size"] = manifest.pvd.logical_block_size;
        pvd["path_table_size"] = manifest.pvd.path_table_size;
        pvd["l_path_table_lba"] = manifest.pvd.l_path_table_lba;
        pvd["optional_l_path_table_lba"] = manifest.pvd.optional_l_path_table_lba;
        pvd["m_path_table_lba"] = manifest.pvd.m_path_table_lba;
        pvd["optional_m_path_table_lba"] = manifest.pvd.optional_m_path_table_lba;
        pvd["file_structure_version"] = manifest.pvd.file_structure_version;
        pvd["cd_xa"] = manifest.pvd.cd_xa;
        pvd["pvd_lba"] = manifest.pvd.pvd_lba;
        pvd["vdst_lba"] = manifest.pvd.vdst_lba;
        root["pvd"] = std::move(pvd);

        Json boot = Json::object();
        boot["boot_raw"] = manifest.boot.boot_raw;
        boot["boot_path"] = manifest.boot.boot_path;
        boot["tcb"] = manifest.boot.tcb ? Json(*manifest.boot.tcb) : Json(nullptr);
        boot["event"] = manifest.boot.event ? Json(*manifest.boot.event) : Json(nullptr);
        boot["stack"] = manifest.boot.stack ? Json(*manifest.boot.stack) : Json(nullptr);
        Json extra = Json::array();
        for (const auto& [key, value] : manifest.boot.extra) {
            Json item = Json::object();
            put_text_or_hex(item, "key", "key_hex", key);
            put_text_or_hex(item, "value", "value_hex", value);
            extra.push_back(std::move(item));
        }
        boot["extra"] = std::move(extra);
        boot["has_exe"] = manifest.boot.has_exe;
        boot["exe_sha256"] = manifest.boot.exe_sha256;
        boot["exe_iso_path"] = manifest.boot.exe_iso_path;
        boot["initial_pc"] = manifest.boot.exe.initial_pc;
        boot["initial_gp"] = manifest.boot.exe.initial_gp;
        boot["load_addr"] = manifest.boot.exe.load_addr;
        boot["text_size"] = manifest.boot.exe.text_size;
        boot["data_addr"] = manifest.boot.exe.data_addr;
        boot["data_size"] = manifest.boot.exe.data_size;
        boot["bss_addr"] = manifest.boot.exe.bss_addr;
        boot["bss_size"] = manifest.boot.exe.bss_size;
        boot["sp_base"] = manifest.boot.exe.sp_base;
        boot["sp_offset"] = manifest.boot.exe.sp_offset;
        boot["region_marker"] = json_ascii(manifest.boot.exe.region_marker);
        boot["file_size"] = manifest.boot.exe.file_size;
        boot["trailing_bytes"] = manifest.boot.exe.trailing_bytes;
        root["boot"] = std::move(boot);

        Json directories = Json::array();
        for (const auto& directory : manifest.directories) {
            Json json = Json::object();
            json["path"] = directory.path;
            json["lba"] = directory.lba;
            json["size"] = directory.size;
            json["raw_file"] = directory.raw_file;
            json["verbatim_file"] = directory.verbatim_file;
            json["subheaders"] = subheaders_json(directory.subheaders);
            Json entries = Json::array();
            for (const auto& entry : directory.entries) {
                Json item = Json::object();
                item["raw_identifier"] = entry.raw_identifier;
                item["extent_lba"] = entry.extent_lba;
                item["data_length"] = entry.data_length;
                item["timestamp"] = timestamp_json(entry.timestamp);
                item["flags"] = entry.flags;
                item["file_unit_size"] = entry.file_unit_size;
                item["interleave_gap"] = entry.interleave_gap;
                item["volume_sequence"] = entry.volume_sequence;
                item["ext_attr_length"] = entry.ext_attr_length;
                item["system_use_hex"] = entry.system_use_hex;
                item["record_offset"] = entry.record_offset;
                item["xa_present"] = entry.xa_present;
                item["xa_group"] = entry.xa_group;
                item["xa_user"] = entry.xa_user;
                item["xa_attributes"] = entry.xa_attributes;
                item["xa_file_number"] = entry.xa_file_number;
                entries.push_back(std::move(item));
            }
            json["entries"] = std::move(entries);
            directories.push_back(std::move(json));
        }
        root["directories"] = std::move(directories);

        Json files = Json::array();
        for (const auto& file : manifest.files) {
            Json json = Json::object();
            json["iso_path"] = file.iso_path;
            json["raw_identifier"] = file.raw_identifier;
            json["host_path"] = file.host_path;
            json["lba"] = file.lba;
            json["size"] = file.size;
            json["sector_count"] = file.sector_count;
            json["extraction_mode"] = file.extraction_mode;
            json["sha256"] = file.sha256;
            json["timestamp"] = timestamp_json(file.timestamp);
            json["flags"] = file.flags;
            json["file_unit_size"] = file.file_unit_size;
            json["interleave_gap"] = file.interleave_gap;
            json["xa_present"] = file.xa_present;
            json["xa_group"] = file.xa_group;
            json["xa_user"] = file.xa_user;
            json["xa_attributes"] = file.xa_attributes;
            json["xa_file_number"] = file.xa_file_number;
            json["submode_body"] = file.submode_body;
            json["submode_last"] = file.submode_last;
            json["file_num"] = file.file_num;
            json["channel"] = file.channel;
            json["coding_info"] = file.coding_info;
            json["has_nonstandard_subheaders"] = file.has_nonstandard_subheaders;
            Json overrides = Json::array();
            for (const auto& override_entry : file.overrides) {
                Json item = Json::object();
                item["sector_index"] = override_entry.sector_index;
                item["subheader"] = subheader_json(override_entry.subheader);
                overrides.push_back(std::move(item));
            }
            json["overrides"] = std::move(overrides);
            json["tail_hex"] = file.tail_hex;
            json["alias_of"] = file.alias_of.empty() ? Json(nullptr) : Json(file.alias_of);
            json["directory_index"] = file.directory_index;
            json["record_offset"] = file.record_offset;
            json["sector_mode"] = file.sector_mode;
            json["span_track"] = file.span_track;
            json["span_offset"] = file.span_offset;
            Json extents = Json::array();
            for (const auto& extent : file.extents) {
                Json item = Json::object();
                item["lba"] = extent.lba;
                item["sector_count"] = extent.sector_count;
                item["data_length"] = extent.data_length;
                item["directory_index"] = extent.directory_index;
                item["record_offset"] = extent.record_offset;
                item["file_unit_size"] = extent.file_unit_size;
                item["interleave_gap"] = extent.interleave_gap;
                item["tail_hex"] = extent.tail_hex;
                extents.push_back(std::move(item));
            }
            json["extents"] = std::move(extents);
            files.push_back(std::move(json));
        }
        root["files"] = std::move(files);

        Json gaps = Json::array();
        for (const auto& gap : manifest.gaps) {
            Json json = Json::object();
            json["start_lba"] = gap.start_lba;
            json["count"] = gap.count;
            json["kind"] = gap.kind;
            json["file"] = gap.file;
            json["subheader"] = subheader_json(gap.subheader);
            json["sector_mode"] = gap.sector_mode;
            gaps.push_back(std::move(json));
        }
        root["gaps"] = std::move(gaps);

        const auto text = root.dump(2) + "\n";
        {
            std::error_code error;
            if (std::filesystem::is_directory(path, error)) {
                return Error{"refusing to replace directory " + path.string()};
            }
            if (is_read_only_file(path)) {
                return Error{"refusing to replace read-only file " + path.string()};
            }
        }
        if (path.has_parent_path()) {
            std::error_code error;
            std::filesystem::create_directories(path.parent_path(), error);
            if (error) {
                return Error{"failed to create " + path.parent_path().string()};
            }
        }
        std::filesystem::path temp;
        if (reserved_temp) {
            temp = *reserved_temp;
        } else {
            PSD_TRY_ASSIGN(created, create_unused_file(path, ".psd-tmp", ".psd-tmp-"));
            temp = std::move(created);
        }
        {
            std::ofstream out(temp, std::ios::binary | std::ios::trunc);
            if (!out) {
                std::error_code remove_error;
                std::filesystem::remove(temp, remove_error);
                return Error{"failed to write " + temp.string()};
            }
            out << text;
            out.flush();
            if (!out) {
                std::error_code remove_error;
                std::filesystem::remove(temp, remove_error);
                return Error{"failed while writing " + temp.string()};
            }
        }
        std::error_code error;
        bool existed = false;
        std::filesystem::path backup;
        if (reserved_backup) {
            if (!reserved_backup->empty()) {
                if (std::filesystem::exists(*reserved_backup, error) && !error) {
                    std::filesystem::remove(temp, error);
                    return Error{"could not reserve a temporary name for " + path.string()};
                }
                existed = true;
                backup = *reserved_backup;
            }
        } else {
            existed = std::filesystem::exists(path, error);
            if (error) {
                std::filesystem::remove(temp, error);
                return Error{"failed to replace " + path.string()};
            }
            if (existed) {
                auto found = find_unused_name(path, ".psd-newbak", ".psd-newbak-");
                if (!found.ok()) {
                    std::filesystem::remove(temp, error);
                    return found.error();
                }
                backup = std::move(found.value());
            }
        }
        if (existed) {
            std::filesystem::rename(path, backup, error);
            if (error) {
                std::filesystem::remove(temp, error);
                return Error{"failed to replace " + path.string()};
            }
        }
        std::filesystem::rename(temp, path, error);
        if (error) {
            std::error_code restore;
            if (existed) {
                std::filesystem::rename(backup, path, restore);
            }
            std::filesystem::remove(temp, restore);
            return Error{"failed to publish " + path.string()};
        }
        if (existed) {
            std::filesystem::remove(backup, error);
        }
        return {};
    } catch (const std::exception& exception) {
        return Error{std::string("failed to save manifest: ") + exception.what()};
    }
}

Result<DiscManifest> load_manifest(const std::filesystem::path& path) {
    try {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            return Error{"failed to open manifest " + path.string()};
        }
        Json root;
        in >> root;
        DiscManifest manifest;
        const auto& schema = root.at("schema_version");
        if (!schema.is_number_integer()) {
            return Error{"schema_version must be an integer"};
        }
        manifest.schema_version = schema.get<int>();
        if (manifest.schema_version != 1) {
            return Error{"unsupported disc.json schema version"};
        }
        manifest.source_format = root.at("source_format").get<std::string>();
        manifest.catalog = json_string(root, "catalog");
        manifest.total_data_sectors = root.at("total_data_sectors").get<std::uint32_t>();
        manifest.original_disc_sha256 = root.at("original_disc_sha256").get<std::string>();
        manifest.sector_mode = root.at("sector_mode").get<std::uint8_t>();
        manifest.raw_2352 = root.at("raw_2352").get<bool>();
        manifest.system_area_file = root.at("system_area_file").get<std::string>();
        manifest.volume_descriptors_file = root.at("volume_descriptors_file").get<std::string>();
        manifest.l_path_table_file = root.at("l_path_table_file").get<std::string>();
        manifest.m_path_table_file = root.at("m_path_table_file").get<std::string>();
        manifest.l_path_table_lba = root.at("l_path_table_lba").get<std::uint32_t>();
        manifest.m_path_table_lba = root.at("m_path_table_lba").get<std::uint32_t>();
        manifest.l_path_table_size = root.at("l_path_table_size").get<std::uint32_t>();
        manifest.m_path_table_size = root.at("m_path_table_size").get<std::uint32_t>();
        manifest.volume_descriptor_lbas = root.at("volume_descriptor_lbas").get<std::vector<std::uint32_t>>();
        manifest.volume_descriptor_subheaders = subheaders_from(root.at("volume_descriptor_subheaders"));
        manifest.l_path_subheaders = subheaders_from(root.at("l_path_subheaders"));
        manifest.m_path_subheaders = subheaders_from(root.at("m_path_subheaders"));
        manifest.volume_descriptors_raw_file = json_string(root, "volume_descriptors_raw_file");
        manifest.l_path_table_raw_file = json_string(root, "l_path_table_raw_file");
        manifest.m_path_table_raw_file = json_string(root, "m_path_table_raw_file");

        for (const auto& json : root.at("tracks")) {
            ManifestTrack track;
            track.number = json.at("number").get<std::uint32_t>();
            track.type = json.at("type").get<std::string>();
            track.sector_size = json.at("sector_size").get<std::uint32_t>();
            track.sector_count = json.at("sector_count").get<std::uint32_t>();
            track.pregap_sectors = json.at("pregap_sectors").get<std::uint32_t>();
            if (!json.at("index00").is_null()) {
                track.index00 = json.at("index00").get<std::string>();
            }
            track.index01 = json.at("index01").get<std::string>();
            track.file_group = json.at("file_group").get<int>();
            track.host_file = json.at("host_file").get<std::string>();
            track.pregap_file = json.at("pregap_file").get<std::string>();
            track.pregap_command = json_string(json, "pregap_command");
            track.postgap_command = json_string(json, "postgap_command");
            track.flags = json_string(json, "flags");
            track.isrc = json_string(json, "isrc");
            if (json.contains("extra_indexes") && json.at("extra_indexes").is_array()) {
                for (const auto& item : json.at("extra_indexes")) {
                    ManifestIndex extra;
                    extra.number = item.at("number").get<std::uint32_t>();
                    extra.msf = item.at("msf").get<std::string>();
                    track.extra_indexes.push_back(std::move(extra));
                }
            }
            track.file_lead_bytes = json_u64(json, "file_lead_bytes");
            track.file_lead_file = json_string(json, "file_lead_file");
            track.sha256 = json.at("sha256").get<std::string>();
            track.is_data = json.at("is_data").get<bool>();
            manifest.tracks.push_back(std::move(track));
        }

        const auto& pvd = root.at("pvd");
        manifest.pvd.system_id = pvd.at("system_id").get<std::string>();
        manifest.pvd.volume_id = pvd.at("volume_id").get<std::string>();
        manifest.pvd.volume_set_id = pvd.at("volume_set_id").get<std::string>();
        manifest.pvd.publisher_id = pvd.at("publisher_id").get<std::string>();
        manifest.pvd.preparer_id = pvd.at("preparer_id").get<std::string>();
        manifest.pvd.application_id = pvd.at("application_id").get<std::string>();
        manifest.pvd.copyright_file_id = pvd.at("copyright_file_id").get<std::string>();
        manifest.pvd.abstract_file_id = pvd.at("abstract_file_id").get<std::string>();
        manifest.pvd.bibliographic_file_id = pvd.at("bibliographic_file_id").get<std::string>();
        manifest.pvd.creation_date = pvd.at("creation_date").get<std::string>();
        manifest.pvd.modification_date = pvd.at("modification_date").get<std::string>();
        manifest.pvd.expiration_date = pvd.at("expiration_date").get<std::string>();
        manifest.pvd.effective_date = pvd.at("effective_date").get<std::string>();
        manifest.pvd.volume_space_size = pvd.at("volume_space_size").get<std::uint32_t>();
        manifest.pvd.volume_set_size = pvd.at("volume_set_size").get<std::uint16_t>();
        manifest.pvd.volume_sequence_number = pvd.at("volume_sequence_number").get<std::uint16_t>();
        manifest.pvd.logical_block_size = pvd.at("logical_block_size").get<std::uint16_t>();
        manifest.pvd.path_table_size = pvd.at("path_table_size").get<std::uint32_t>();
        manifest.pvd.l_path_table_lba = pvd.at("l_path_table_lba").get<std::uint32_t>();
        manifest.pvd.optional_l_path_table_lba = pvd.at("optional_l_path_table_lba").get<std::uint32_t>();
        manifest.pvd.m_path_table_lba = pvd.at("m_path_table_lba").get<std::uint32_t>();
        manifest.pvd.optional_m_path_table_lba = pvd.at("optional_m_path_table_lba").get<std::uint32_t>();
        manifest.pvd.file_structure_version = pvd.at("file_structure_version").get<std::uint8_t>();
        manifest.pvd.cd_xa = pvd.at("cd_xa").get<bool>();
        manifest.pvd.pvd_lba = pvd.at("pvd_lba").get<std::uint32_t>();
        manifest.pvd.vdst_lba = pvd.at("vdst_lba").get<std::uint32_t>();

        const auto& boot = root.at("boot");
        manifest.boot.boot_raw = boot.at("boot_raw").get<std::string>();
        manifest.boot.boot_path = boot.at("boot_path").get<std::string>();
        manifest.boot.tcb = optional_u32(boot, "tcb");
        manifest.boot.event = optional_u32(boot, "event");
        manifest.boot.stack = optional_u32(boot, "stack");
        for (const auto& item : boot.at("extra")) {
            manifest.boot.extra.emplace_back(take_text_or_hex(item, "key", "key_hex"), take_text_or_hex(item, "value", "value_hex"));
        }
        manifest.boot.has_exe = boot.at("has_exe").get<bool>();
        manifest.boot.exe_sha256 = boot.at("exe_sha256").get<std::string>();
        manifest.boot.exe_iso_path = boot.at("exe_iso_path").get<std::string>();
        manifest.boot.exe.initial_pc = boot.at("initial_pc").get<std::uint32_t>();
        manifest.boot.exe.initial_gp = boot.at("initial_gp").get<std::uint32_t>();
        manifest.boot.exe.load_addr = boot.at("load_addr").get<std::uint32_t>();
        manifest.boot.exe.text_size = boot.at("text_size").get<std::uint32_t>();
        manifest.boot.exe.data_addr = boot.at("data_addr").get<std::uint32_t>();
        manifest.boot.exe.data_size = boot.at("data_size").get<std::uint32_t>();
        manifest.boot.exe.bss_addr = boot.at("bss_addr").get<std::uint32_t>();
        manifest.boot.exe.bss_size = boot.at("bss_size").get<std::uint32_t>();
        manifest.boot.exe.sp_base = boot.at("sp_base").get<std::uint32_t>();
        manifest.boot.exe.sp_offset = boot.at("sp_offset").get<std::uint32_t>();
        manifest.boot.exe.region_marker = boot.at("region_marker").get<std::string>();
        manifest.boot.exe.file_size = json_u32(boot, "file_size");
        manifest.boot.exe.trailing_bytes = json_u32(boot, "trailing_bytes");

        for (const auto& json : root.at("directories")) {
            ManifestDirectory directory;
            directory.path = json.at("path").get<std::string>();
            directory.lba = json.at("lba").get<std::uint32_t>();
            directory.size = json.at("size").get<std::uint32_t>();
            directory.raw_file = json.at("raw_file").get<std::string>();
            directory.verbatim_file = json_string(json, "verbatim_file");
            directory.subheaders = subheaders_from(json.at("subheaders"));
            for (const auto& item : json.at("entries")) {
                ManifestDirEntry entry;
                entry.raw_identifier = item.at("raw_identifier").get<std::string>();
                entry.extent_lba = item.at("extent_lba").get<std::uint32_t>();
                entry.data_length = item.at("data_length").get<std::uint32_t>();
                entry.timestamp = timestamp_from(item.at("timestamp"));
                entry.flags = item.at("flags").get<std::uint8_t>();
                entry.file_unit_size = item.at("file_unit_size").get<std::uint8_t>();
                entry.interleave_gap = item.at("interleave_gap").get<std::uint8_t>();
                entry.volume_sequence = item.at("volume_sequence").get<std::uint16_t>();
                entry.ext_attr_length = item.at("ext_attr_length").get<std::uint8_t>();
                entry.system_use_hex = item.at("system_use_hex").get<std::string>();
                entry.record_offset = item.at("record_offset").get<std::uint32_t>();
                entry.xa_present = item.at("xa_present").get<bool>();
                entry.xa_group = item.at("xa_group").get<std::uint16_t>();
                entry.xa_user = item.at("xa_user").get<std::uint16_t>();
                entry.xa_attributes = item.at("xa_attributes").get<std::uint16_t>();
                entry.xa_file_number = item.at("xa_file_number").get<std::uint8_t>();
                directory.entries.push_back(std::move(entry));
            }
            manifest.directories.push_back(std::move(directory));
        }

        if (!root.at("files").is_array()) {
            return Error{"files must be an array"};
        }
        for (const auto& json : root.at("files")) {
            ManifestFile file;
            file.iso_path = json.at("iso_path").get<std::string>();
            file.raw_identifier = json.at("raw_identifier").get<std::string>();
            file.host_path = json.at("host_path").get<std::string>();
            file.lba = json.at("lba").get<std::uint32_t>();
            file.size = json.at("size").get<std::uint32_t>();
            file.sector_count = json.at("sector_count").get<std::uint32_t>();
            file.extraction_mode = json.at("extraction_mode").get<std::string>();
            file.sha256 = json.at("sha256").get<std::string>();
            file.timestamp = timestamp_from(json.at("timestamp"));
            file.flags = json.at("flags").get<std::uint8_t>();
            file.file_unit_size = json.at("file_unit_size").get<std::uint8_t>();
            file.interleave_gap = json.at("interleave_gap").get<std::uint8_t>();
            file.xa_present = json.at("xa_present").get<bool>();
            file.xa_group = json.at("xa_group").get<std::uint16_t>();
            file.xa_user = json.at("xa_user").get<std::uint16_t>();
            file.xa_attributes = json.at("xa_attributes").get<std::uint16_t>();
            file.xa_file_number = json.at("xa_file_number").get<std::uint8_t>();
            file.submode_body = json.at("submode_body").get<std::uint8_t>();
            file.submode_last = json.at("submode_last").get<std::uint8_t>();
            file.file_num = json.at("file_num").get<std::uint8_t>();
            file.channel = json.at("channel").get<std::uint8_t>();
            file.coding_info = json.at("coding_info").get<std::uint8_t>();
            file.has_nonstandard_subheaders = json.at("has_nonstandard_subheaders").get<bool>();
            for (const auto& item : json.at("overrides")) {
                SubheaderOverride override_entry;
                override_entry.sector_index = item.at("sector_index").get<std::uint32_t>();
                override_entry.subheader = subheader_from(item.at("subheader"));
                file.overrides.push_back(override_entry);
            }
            file.tail_hex = json.at("tail_hex").get<std::string>();
            if (!json.at("alias_of").is_null()) {
                file.alias_of = json.at("alias_of").get<std::string>();
            }
            file.directory_index = json.at("directory_index").get<std::uint32_t>();
            file.record_offset = json.at("record_offset").get<std::uint32_t>();
            file.sector_mode = json.at("sector_mode").get<std::uint8_t>();
            file.span_track = json_u32(json, "span_track");
            file.span_offset = json_u32(json, "span_offset");
            for (const auto& item : json.at("extents")) {
                ManifestExtent extent;
                extent.lba = item.at("lba").get<std::uint32_t>();
                extent.sector_count = item.at("sector_count").get<std::uint32_t>();
                extent.data_length = item.at("data_length").get<std::uint32_t>();
                extent.directory_index = item.at("directory_index").get<std::uint32_t>();
                extent.record_offset = item.at("record_offset").get<std::uint32_t>();
                extent.file_unit_size = json_u8(item, "file_unit_size");
                extent.interleave_gap = json_u8(item, "interleave_gap");
                extent.tail_hex = item.at("tail_hex").get<std::string>();
                file.extents.push_back(std::move(extent));
            }
            manifest.files.push_back(std::move(file));
        }

        for (const auto& json : root.at("gaps")) {
            ManifestGap gap;
            gap.start_lba = json.at("start_lba").get<std::uint32_t>();
            gap.count = json.at("count").get<std::uint32_t>();
            gap.kind = json.at("kind").get<std::string>();
            gap.file = json.at("file").get<std::string>();
            gap.subheader = subheader_from(json.at("subheader"));
            gap.sector_mode = json.at("sector_mode").get<std::uint8_t>();
            manifest.gaps.push_back(std::move(gap));
        }
        return manifest;
    } catch (const std::exception& exception) {
        return Error{std::string("failed to load manifest: ") + exception.what()};
    }
}

}  // namespace psd
