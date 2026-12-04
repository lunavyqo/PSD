#include "psd/cue_sheet.hpp"

#include "psd/util.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace psd {
namespace {

std::string trim(std::string_view text) { return trim_copy(text); }

std::string upper_copy(std::string_view text) {
    std::string out(text);
    for (char& character : out) {
        if (character >= 'a' && character <= 'z') {
            character = static_cast<char>(character - 'a' + 'A');
        }
    }
    return out;
}

Result<std::string> read_text_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Error{"failed to open cue sheet " + path_to_utf8(path)};
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    if (in.bad()) {
        return Error{"failed to read cue sheet " + path_to_utf8(path)};
    }
    return buffer.str();
}

}  // namespace

Result<std::uint32_t> cue_msf_to_sectors(std::string_view text) {
    const auto trimmed = trim(text);
    std::uint32_t fields[3] = {};
    std::size_t field = 0;
    std::uint32_t current = 0;
    bool any = false;
    for (const char character : trimmed) {
        if (character == ':') {
            if (!any || field >= 2) {
                return Error{"invalid cue MSF '" + trimmed + "'"};
            }
            fields[field++] = current;
            current = 0;
            any = false;
            continue;
        }
        if (character < '0' || character > '9') {
            return Error{"invalid cue MSF '" + trimmed + "'"};
        }
        any = true;
        if (current > 999U) {
            return Error{"cue MSF is out of range '" + trimmed + "'"};
        }
        current = (current * 10U) + static_cast<std::uint32_t>(character - '0');
    }
    if (!any || field != 2) {
        return Error{"invalid cue MSF '" + trimmed + "'"};
    }
    fields[2] = current;
    if (fields[0] > 99U || fields[1] >= 60U || fields[2] >= 75U) {
        return Error{"cue MSF is out of range '" + trimmed + "'"};
    }
    return ((fields[0] * 60U) + fields[1]) * 75U + fields[2];
}

Result<std::uint32_t> sector_size_for_track_type(std::string_view type) {
    const auto upper = upper_copy(type);
    if (upper == "AUDIO" || upper == "MODE1/2352" || upper == "MODE2/2352") {
        return 2352U;
    }
    if (upper == "MODE1/2048" || upper == "MODE2/2048") {
        return 2048U;
    }
    return Error{"unsupported cue track type " + std::string(type)};
}

Result<CueSheet> parse_cue_text(std::string_view text, const std::filesystem::path& cue_directory) {
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF && static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.remove_prefix(3);
    }
    CueSheet sheet;
    int current_file = -1;
    int current_track = -1;
    std::uint32_t file_sector_size = 0;
    std::size_t line_number = 0;
    std::size_t cursor = 0;
    while (cursor <= text.size()) {
        const auto end = text.find('\n', cursor);
        auto line = text.substr(cursor, end == std::string_view::npos ? std::string_view::npos : end - cursor);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        cursor = end == std::string_view::npos ? text.size() + 1 : end + 1;
        ++line_number;
        const auto body = trim(line);
        if (body.empty()) {
            continue;
        }
        const auto space = body.find_first_of(" \t");
        const auto command = upper_copy(space == std::string::npos ? body : body.substr(0, space));
        const auto rest = space == std::string::npos ? std::string_view{} : std::string_view(body).substr(space);
        const auto argument = trim(rest);
        if (command == "REM" || command == "CDTEXTFILE" || command == "PERFORMER" || command == "SONGWRITER" ||
            command == "TITLE") {
            continue;
        }
        if (command == "CATALOG") {
            sheet.catalog = argument;
            continue;
        }
        if (command == "ISRC") {
            if (current_track < 0) {
                return Error{"ISRC appears before TRACK"};
            }
            sheet.tracks[static_cast<std::size_t>(current_track)].isrc = argument;
            continue;
        }
        if (command == "FLAGS") {
            if (current_track < 0) {
                return Error{"FLAGS appears before TRACK"};
            }
            sheet.tracks[static_cast<std::size_t>(current_track)].flags = argument;
            continue;
        }
        if (command == "PREGAP" || command == "POSTGAP") {
            if (current_track < 0) {
                return Error{command + " appears before TRACK"};
            }
            PSD_TRY(cue_msf_to_sectors(argument));
            auto& track = sheet.tracks[static_cast<std::size_t>(current_track)];
            if (command == "PREGAP") {
                track.pregap_command = argument;
            } else {
                track.postgap_command = argument;
            }
            continue;
        }
        if (command == "FILE") {
            std::string file_name;
            std::string file_type;
            if (!argument.empty() && argument.front() == '"') {
                const auto close = argument.find('"', 1);
                if (close == std::string::npos) {
                    return Error{"cue line " + std::to_string(line_number) + " has an unterminated filename"};
                }
                file_name = argument.substr(1, close - 1);
                file_type = upper_copy(trim(argument.substr(close + 1)));
            } else {
                const auto type_at = argument.find_last_of(" \t");
                if (type_at == std::string::npos) {
                    return Error{"cue line " + std::to_string(line_number) + " is missing a file type"};
                }
                file_name = std::string(trim(argument.substr(0, type_at)));
                file_type = upper_copy(trim(argument.substr(type_at + 1)));
            }
            if (file_type != "BINARY") {
                return Error{"only BINARY cue files are supported (" + file_name + ")"};
            }
            CueFile file;
            file.path = cue_directory / path_from_utf8(file_name);
            file.type = file_type;
            std::error_code error;
            const auto size = std::filesystem::file_size(file.path, error);
            if (error) {
                return Error{"cue data file is missing: " + path_to_utf8(file.path)};
            }
            file.size_bytes = static_cast<std::uint64_t>(size);
            sheet.files.push_back(std::move(file));
            current_file = static_cast<int>(sheet.files.size()) - 1;
            current_track = -1;
            file_sector_size = 0;
            continue;
        }
        if (command == "TRACK") {
            if (current_file < 0) {
                return Error{"TRACK appears before FILE"};
            }
            const auto split = argument.find_first_of(" \t");
            if (split == std::string::npos) {
                return Error{"cue line " + std::to_string(line_number) + " has a malformed TRACK"};
            }
            const auto number_text = trim(argument.substr(0, split));
            const auto type = upper_copy(trim(argument.substr(split + 1)));
            if (number_text.empty()) {
                return Error{"invalid track number " + number_text};
            }
            int number = 0;
            for (const char character : number_text) {
                if (character < '0' || character > '9' || number > 9) {
                    return Error{"invalid track number " + number_text};
                }
                number = (number * 10) + (character - '0');
            }
            if (number < 1 || number > 99) {
                return Error{"invalid track number " + number_text};
            }
            PSD_TRY_ASSIGN(sector_size, sector_size_for_track_type(type));
            if (file_sector_size == 0) {
                file_sector_size = sector_size;
            } else if (file_sector_size != sector_size) {
                return Error{"mixed sector sizes inside one cue FILE are not supported"};
            }
            CueTrack track;
            track.number = number;
            track.type = type;
            track.file_index = current_file;
            track.sector_size = sector_size;
            sheet.tracks.push_back(std::move(track));
            current_track = static_cast<int>(sheet.tracks.size()) - 1;
            continue;
        }
        if (command == "INDEX") {
            if (current_track < 0) {
                return Error{"INDEX appears before TRACK"};
            }
            const auto split = argument.find_first_of(" \t");
            if (split == std::string::npos) {
                return Error{"cue line " + std::to_string(line_number) + " has a malformed INDEX"};
            }
            const auto index_text = trim(argument.substr(0, split));
            const auto msf = std::string(trim(argument.substr(split + 1)));
            PSD_TRY_ASSIGN(sectors, cue_msf_to_sectors(msf));
            auto& track = sheet.tracks[static_cast<std::size_t>(current_track)];
            if (index_text == "00") {
                track.has_index00 = true;
                track.index00_msf = msf;
                track.index00_sectors = sectors;
            } else if (index_text == "01") {
                track.index01_msf = msf;
                track.index01_sectors = sectors;
            } else {
                int index_number = 0;
                if (index_text.empty()) {
                    return Error{"invalid cue index number"};
                }
                for (const char character : index_text) {
                    if (character < '0' || character > '9' || index_number > 9) {
                        return Error{"invalid cue index number " + index_text};
                    }
                    index_number = (index_number * 10) + (character - '0');
                }
                if (index_number < 2 || index_number > 99) {
                    return Error{"invalid cue index number " + index_text};
                }
                CueIndex extra;
                extra.number = index_number;
                extra.msf = msf;
                extra.sectors = sectors;
                track.extra_indexes.push_back(extra);
            }
            continue;
        }
        return Error{"unsupported cue command '" + command + "' on line " + std::to_string(line_number)};
    }

    if (sheet.tracks.empty()) {
        return Error{"cue sheet does not contain a track"};
    }
    std::vector<int> seen_numbers;
    for (const auto& track : sheet.tracks) {
        if (track.index01_msf.empty()) {
            return Error{"track " + std::to_string(track.number) + " is missing INDEX 01"};
        }
        if (std::find(seen_numbers.begin(), seen_numbers.end(), track.number) != seen_numbers.end()) {
            return Error{"duplicate cue track number " + std::to_string(track.number)};
        }
        seen_numbers.push_back(track.number);
    }

    for (std::size_t file_index = 0; file_index < sheet.files.size(); ++file_index) {
        std::vector<std::size_t> members;
        std::uint32_t sector_size = 0;
        for (std::size_t i = 0; i < sheet.tracks.size(); ++i) {
            if (sheet.tracks[i].file_index == static_cast<int>(file_index)) {
                members.push_back(i);
                sector_size = sheet.tracks[i].sector_size;
            }
        }
        if (members.empty()) {
            continue;
        }
        if (sector_size == 0 || (sheet.files[file_index].size_bytes % sector_size) != 0U) {
            return Error{"cue data file size is not a multiple of its sector size: " +
                         path_to_utf8(sheet.files[file_index].path)};
        }
        const auto file_sectors =
            static_cast<std::uint32_t>(sheet.files[file_index].size_bytes / sector_size);
        for (std::size_t member = 0; member < members.size(); ++member) {
            auto& track = sheet.tracks[members[member]];
            const auto start = track.has_index00 ? track.index00_sectors : track.index01_sectors;
            std::uint32_t end = file_sectors;
            if (member + 1U < members.size()) {
                const auto& next = sheet.tracks[members[member + 1U]];
                end = next.has_index00 ? next.index00_sectors : next.index01_sectors;
            }
            if (track.index01_sectors < start || end < track.index01_sectors) {
                return Error{"cue indexes for track " + std::to_string(track.number) + " are inconsistent"};
            }
            track.pregap_sectors = track.index01_sectors - start;
            track.sector_count = end - start;
            track.byte_offset = static_cast<std::uint64_t>(start) * sector_size;
            track.byte_length = static_cast<std::uint64_t>(track.sector_count) * sector_size;
        }
    }
    return sheet;
}

Result<CueSheet> load_cue_sheet(const std::filesystem::path& path) {
    PSD_TRY_ASSIGN(text, read_text_file(path));
    const auto directory = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
    return parse_cue_text(text, directory);
}

Result<void> write_cue_sheet(const CueSheet& sheet, const std::filesystem::path& path) {
    std::ostringstream out;
    if (!sheet.catalog.empty()) {
        out << "CATALOG " << sheet.catalog << '\n';
    }
    int current_file = -1;
    for (const auto& track : sheet.tracks) {
        if (track.file_index != current_file) {
            current_file = track.file_index;
            if (track.file_index < 0 || static_cast<std::size_t>(track.file_index) >= sheet.files.size()) {
                return Error{"cue track references a missing FILE"};
            }
            const auto name = path_to_utf8(sheet.files[static_cast<std::size_t>(track.file_index)].path.filename());
            out << "FILE \"" << name << "\" BINARY\n";
        }
        out << "  TRACK " << (track.number < 10 ? "0" : "") << track.number << ' ' << track.type << '\n';
        if (!track.flags.empty()) {
            out << "    FLAGS " << track.flags << '\n';
        }
        if (!track.isrc.empty()) {
            out << "    ISRC " << track.isrc << '\n';
        }
        if (!track.pregap_command.empty()) {
            out << "    PREGAP " << track.pregap_command << '\n';
        }
        if (track.has_index00) {
            out << "    INDEX 00 " << track.index00_msf << '\n';
        }
        out << "    INDEX 01 " << track.index01_msf << '\n';
        for (const auto& extra : track.extra_indexes) {
            out << "    INDEX " << (extra.number < 10 ? "0" : "") << extra.number << ' ' << extra.msf << '\n';
        }
        if (!track.postgap_command.empty()) {
            out << "    POSTGAP " << track.postgap_command << '\n';
        }
    }
    const auto text = out.str();
    std::vector<std::uint8_t> bytes(text.begin(), text.end());
    return write_binary_file(path, bytes);
}

}  // namespace psd
