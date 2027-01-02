#include "psd/psx_check.hpp"

#include "psd/psx_exe.hpp"
#include "psd/util.hpp"

#include <nlohmann/json.hpp>

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <process.h>
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <unistd.h>
#else
#include <unistd.h>
#endif

namespace psd {
namespace {

std::string shell_quote(std::string_view text) {
    std::string quoted = "'";
    for (const char character : text) {
        if (character == '\'') {
            quoted += "'\\''";
        } else {
            quoted.push_back(character);
        }
    }
    quoted.push_back('\'');
    return quoted;
}

std::string command_quote(std::string_view text) {
#ifdef _WIN32
    std::string quoted = "\"";
    for (const char character : text) {
        if (character == '"') {
            quoted += "\\\"";
        } else {
            quoted.push_back(character);
        }
    }
    quoted.push_back('"');
    return quoted;
#else
    return shell_quote(text);
#endif
}

struct WorkDir {
    std::filesystem::path path;
    ~WorkDir() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
};

#ifndef _WIN32
bool is_mz(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    char magic[2] = {};
    input.read(magic, 2);
    return input.gcount() == 2 && magic[0] == 'M' && magic[1] == 'Z';
}
#endif

struct ToolConfig {
    std::string toolchain;
    std::filesystem::path psyq;
    std::filesystem::path psyq40;
    std::filesystem::path dosbox;
    std::filesystem::path gnu;
};

enum class Toolchain { Gnu, PsyqDos, Psyq40 };

Result<std::filesystem::path> executable_path() {
#ifdef _WIN32
    std::wstring buffer(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= static_cast<DWORD>(buffer.size())) {
        return Error{"could not locate the psd executable"};
    }
    buffer.resize(length);
    return std::filesystem::path(buffer);
#elif defined(__APPLE__)
    std::uint32_t size = 1024;
    std::string buffer(size, '\0');
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
        buffer.assign(size, '\0');
        if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
            return Error{"could not locate the psd executable"};
        }
    }
    return std::filesystem::path(buffer.c_str());
#else
    std::string buffer(4096, '\0');
    for (;;) {
        const auto length = ::readlink("/proc/self/exe", buffer.data(), buffer.size());
        if (length < 0) {
            return Error{"could not locate the psd executable"};
        }
        if (static_cast<std::size_t>(length) < buffer.size()) {
            buffer.resize(static_cast<std::size_t>(length));
            return std::filesystem::path(buffer);
        }
        buffer.resize(buffer.size() * 2U);
    }
#endif
}

Result<std::filesystem::path> directory_field(const nlohmann::json& json, const char* key) {
    if (!json.contains(key)) {
        return std::filesystem::path{};
    }
    if (!json.at(key).is_string() || json.at(key).get<std::string>().empty()) {
        return Error{std::string(key) + " in psd.json must be a path"};
    }
    return path_from_utf8(json.at(key).get<std::string>());
}

Result<ToolConfig> load_tool_config() {
    const auto exe = executable_path();
    if (!exe) {
        return exe.error();
    }
    const auto path = exe.value().parent_path() / "psd.json";
    std::error_code error;
    if (!std::filesystem::is_regular_file(path, error)) {
        return Error{"psd.json was not found next to " + path_to_utf8(exe.value())};
    }
    const auto bytes = read_binary_file(path);
    if (!bytes) {
        return bytes.error();
    }
    std::string text(bytes.value().begin(), bytes.value().end());
    if (text.size() >= 3U && static_cast<unsigned char>(text[0]) == 0xEFU &&
        static_cast<unsigned char>(text[1]) == 0xBBU && static_cast<unsigned char>(text[2]) == 0xBFU) {
        text.erase(0, 3);
    }
    nlohmann::json json;
    try {
        json = nlohmann::json::parse(text);
    } catch (const std::exception& parse_error) {
        return Error{path_to_utf8(path) + " is not valid JSON: " + parse_error.what()};
    }
    if (!json.is_object()) {
        return Error{path_to_utf8(path) + " must be a JSON object"};
    }
    ToolConfig config;
    if (json.contains("toolchain")) {
        if (!json.at("toolchain").is_string()) {
            return Error{"toolchain in psd.json must be a string"};
        }
        config.toolchain = json.at("toolchain").get<std::string>();
        if (config.toolchain != "psyq" && config.toolchain != "psyq40" && config.toolchain != "gnu") {
            return Error{"toolchain in psd.json must be psyq, psyq40, or gnu"};
        }
    }
    const auto psyq = directory_field(json, "psyq");
    if (!psyq) {
        return psyq.error();
    }
    const auto psyq40 = directory_field(json, "psyq40");
    if (!psyq40) {
        return psyq40.error();
    }
    const auto dosbox = directory_field(json, "dosbox");
    if (!dosbox) {
        return dosbox.error();
    }
    const auto gnu = directory_field(json, "gnu");
    if (!gnu) {
        return gnu.error();
    }
    config.psyq = psyq.value();
    config.psyq40 = psyq40.value();
    config.dosbox = dosbox.value();
    config.gnu = gnu.value();
    return config;
}

Result<Toolchain> selected_toolchain(const ToolConfig& config) {
    if (config.toolchain == "gnu") {
        return Toolchain::Gnu;
    }
    if (config.toolchain == "psyq") {
        return Toolchain::PsyqDos;
    }
    if (config.toolchain == "psyq40") {
        return Toolchain::Psyq40;
    }
    const int chosen = (config.psyq.empty() ? 0 : 1) + (config.psyq40.empty() ? 0 : 1) + (config.gnu.empty() ? 0 : 1);
    if (chosen > 1) {
        return Error{"toolchain in psd.json must be psyq, psyq40, or gnu"};
    }
    if (!config.psyq.empty()) {
        return Toolchain::PsyqDos;
    }
    if (!config.psyq40.empty()) {
        return Toolchain::Psyq40;
    }
    if (!config.gnu.empty()) {
        return Toolchain::Gnu;
    }
    return Error{"an assembler was not found. Set psyq, psyq40, or gnu in psd.json."};
}

Result<std::filesystem::path> psyq_directory() {
    const auto config = load_tool_config();
    if (!config) {
        return config.error();
    }
    const auto which = selected_toolchain(config.value());
    if (!which) {
        return which.error();
    }
    if (which.value() == Toolchain::Psyq40) {
        if (config.value().psyq40.empty()) {
            return Error{"psyq40"};
        }
        return config.value().psyq40;
    }
    if (which.value() == Toolchain::PsyqDos) {
        if (config.value().psyq.empty()) {
            return Error{"psyq"};
        }
        return config.value().psyq;
    }
    return Error{"psyq"};
}

Result<std::filesystem::path> find_psyq_tool(const char* const* relatives, const char* display) {
    const auto root_result = psyq_directory();
    if (!root_result) {
        if (root_result.message() == "psyq" || root_result.message() == "psyq40") {
            return Error{std::string(display) + " was not found. Set " + root_result.message() +
                         " in psd.json to the directory that contains it."};
        }
        return root_result.error();
    }
    const auto root = root_result.value();
    std::error_code error;
    for (const char* const* relative = relatives; *relative != nullptr; ++relative) {
        const auto candidate = root / *relative;
        if (std::filesystem::is_regular_file(candidate, error)) {
            return candidate;
        }
    }
    const char* key = "psyq";
    const auto config = load_tool_config();
    if (config) {
        const auto which = selected_toolchain(config.value());
        if (which && which.value() == Toolchain::Psyq40) {
            key = "psyq40";
        }
    }
    return Error{std::string(display) + " was not found in " + path_to_utf8(root) + ". Set " + key +
                 " in psd.json to the directory that contains it."};
}

Result<std::filesystem::path> find_psylink() {
    static const char* relatives[] = {"PSYLINK.EXE", "psylink.exe", "bin/PSYLINK.EXE", "bin/psylink.exe", nullptr};
    return find_psyq_tool(relatives, "PSYLINK.EXE");
}

Result<std::filesystem::path> find_aspsx() {
    static const char* relatives[] = {"ASPSX.EXE", "aspsx.exe", "bin/ASPSX.EXE", "bin/aspsx.exe", nullptr};
    return find_psyq_tool(relatives, "ASPSX.EXE");
}

std::optional<std::uint32_t> parse_hex_token(std::string_view text) {
    if (text.empty() || text.size() > 8U) {
        return std::nullopt;
    }
    std::uint32_t value = 0;
    for (const char character : text) {
        value <<= 4U;
        if (character >= '0' && character <= '9') {
            value |= static_cast<std::uint32_t>(character - '0');
        } else if (character >= 'a' && character <= 'f') {
            value |= static_cast<std::uint32_t>(character - 'a' + 10);
        } else if (character >= 'A' && character <= 'F') {
            value |= static_cast<std::uint32_t>(character - 'A' + 10);
        } else {
            return std::nullopt;
        }
    }
    return value;
}

std::uint32_t read_le32(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3]) << 24U);
}

struct CpeChunk {
    std::uint32_t address = 0;
    std::uint32_t length = 0;
    std::size_t offset = 0;
};

Result<std::vector<CpeChunk>> read_cpe_chunks(const std::vector<std::uint8_t>& binary) {
    if (binary.size() < 4U || binary[0] != static_cast<std::uint8_t>('C') || binary[1] != static_cast<std::uint8_t>('P') ||
        binary[2] != static_cast<std::uint8_t>('E') || binary[3] != 1U) {
        return Error{"PSYLINK output is not a CPE file"};
    }
    std::vector<CpeChunk> chunks;
    std::size_t cursor = 4;
    bool ended = false;
    while (cursor < binary.size()) {
        const auto kind = binary[cursor];
        cursor += 1U;
        if (kind == 0U) {
            if (cursor != binary.size()) {
                return Error{"PSYLINK CPE has data after the end record"};
            }
            ended = true;
            break;
        }
        if (kind == 1U) {
            if (cursor + 8U > binary.size()) {
                return Error{"PSYLINK CPE data record is truncated"};
            }
            const auto address = read_le32(binary, cursor);
            const auto length = read_le32(binary, cursor + 4U);
            cursor += 8U;
            if (static_cast<std::uint64_t>(length) > binary.size() - cursor) {
                return Error{"PSYLINK CPE data record is truncated"};
            }
            if (length != 0U) {
                chunks.push_back(CpeChunk{address, length, cursor});
            }
            cursor += length;
        } else if (kind == 2U) {
            if (cursor + 4U > binary.size()) {
                return Error{"PSYLINK CPE run address is truncated"};
            }
            cursor += 4U;
        } else if (kind == 8U) {
            if (cursor >= binary.size()) {
                return Error{"PSYLINK CPE unit record is truncated"};
            }
            cursor += 1U;
        } else {
            return Error{"PSYLINK CPE has an unsupported record"};
        }
    }
    if (!ended) {
        return Error{"PSYLINK CPE is truncated"};
    }
    return chunks;
}

Result<std::vector<std::uint8_t>> expand_cpe_image(const std::vector<std::uint8_t>& binary, std::string_view map) {
    struct Piece {
        std::uint32_t start = 0;
        std::uint32_t length = 0;
    };
    std::vector<Piece> pieces;
    std::size_t cursor = 0;
    while (cursor < map.size()) {
        auto end = map.find('\n', cursor);
        if (end == std::string_view::npos) {
            end = map.size();
        }
        auto line = map.substr(cursor, end - cursor);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        cursor = end < map.size() ? end + 1U : end;
        std::vector<std::string> tokens;
        std::string token;
        for (const char character : line) {
            if (character == ' ' || character == '\t') {
                if (!token.empty()) {
                    tokens.push_back(std::move(token));
                    token.clear();
                }
            } else {
                token.push_back(character);
            }
        }
        if (!token.empty()) {
            tokens.push_back(std::move(token));
        }
        if (tokens.size() < 3U) {
            continue;
        }
        const auto start = parse_hex_token(tokens[0]);
        const auto stop = parse_hex_token(tokens[1]);
        const auto length = parse_hex_token(tokens[2]);
        if (!start || !stop || !length) {
            continue;
        }
        if (length.value() != 0U) {
            const auto end_address = static_cast<std::uint64_t>(start.value()) + length.value();
            if (end_address == 0U || end_address - 1U != stop.value()) {
                return Error{"PSYLINK map length does not match its start and stop"};
            }
        }
        pieces.push_back(Piece{start.value(), length.value()});
    }

    const auto parsed = read_cpe_chunks(binary);
    if (!parsed) {
        return parsed.error();
    }
    const auto& chunks = parsed.value();

    bool any = false;
    std::uint64_t min_start = 0;
    std::uint64_t max_end = 0;
    const auto include = [&](std::uint64_t start, std::uint64_t end) {
        if (!any || start < min_start) {
            min_start = start;
        }
        if (!any || end > max_end) {
            max_end = end;
        }
        any = true;
    };
    for (const auto& piece : pieces) {
        include(piece.start, static_cast<std::uint64_t>(piece.start) + piece.length);
    }
    if (!any) {
        for (const auto& chunk : chunks) {
            include(chunk.address, static_cast<std::uint64_t>(chunk.address) + chunk.length);
        }
    }
    if (!any) {
        return std::vector<std::uint8_t>{};
    }
    if (max_end < min_start) {
        return Error{"PSYLINK output covers too wide an address range"};
    }
    const auto span = max_end - min_start;
    if (span > 32ULL * 1024ULL * 1024ULL) {
        return Error{"PSYLINK output covers too wide an address range"};
    }
    std::vector<std::uint8_t> image(static_cast<std::size_t>(span), 0);
    std::vector<char> occupied(image.size(), 0);
    for (const auto& chunk : chunks) {
        const auto chunk_start = static_cast<std::uint64_t>(chunk.address);
        const auto chunk_end = chunk_start + chunk.length;
        if (chunk_start < min_start || chunk_end > max_end) {
            return Error{"PSYLINK output falls outside the map"};
        }
        const auto dest = static_cast<std::size_t>(chunk_start - min_start);
        for (std::uint32_t index = 0; index < chunk.length; ++index) {
            if (occupied[dest + index] != 0) {
                return Error{"PSYLINK CPE places two chunks at the same address"};
            }
            occupied[dest + index] = 1;
            image[dest + index] = binary[chunk.offset + index];
        }
    }
    return image;
}

struct RegName {
    const char* name;
    const char* number;
};

constexpr RegName kRegisters[] = {
    {"zero", "0"}, {"at", "1"},  {"v0", "2"},  {"v1", "3"},  {"a0", "4"},  {"a1", "5"},  {"a2", "6"},  {"a3", "7"},
    {"t0", "8"},   {"t1", "9"},  {"t2", "10"}, {"t3", "11"}, {"t4", "12"}, {"t5", "13"}, {"t6", "14"}, {"t7", "15"},
    {"s0", "16"},  {"s1", "17"}, {"s2", "18"}, {"s3", "19"}, {"s4", "20"}, {"s5", "21"}, {"s6", "22"}, {"s7", "23"},
    {"t8", "24"},  {"t9", "25"}, {"k0", "26"}, {"k1", "27"}, {"gp", "28"}, {"sp", "29"}, {"fp", "30"}, {"ra", "31"},
};

bool identifier_character(char character) {
    return (character >= '0' && character <= '9') || (character >= 'A' && character <= 'Z') ||
           (character >= 'a' && character <= 'z') || character == '_';
}

bool name_at(std::string_view text, std::size_t index, std::string_view name) {
    if (index + name.size() > text.size() || text.substr(index, name.size()) != name) {
        return false;
    }
    const auto after = index + name.size();
    return after >= text.size() || !identifier_character(text[after]);
}

std::string rename_registers(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (text[index] == '$') {
            bool replaced = false;
            for (const auto& entry : kRegisters) {
                const auto length = std::char_traits<char>::length(entry.name);
                if (name_at(text, index + 1U, entry.name)) {
                    out.push_back('$');
                    out += entry.number;
                    index += length;
                    replaced = true;
                    break;
                }
            }
            if (replaced) {
                continue;
            }
        }
        out.push_back(text[index]);
    }
    return out;
}

std::string strip_block_comments(std::string_view source) {
    std::string out;
    out.reserve(source.size());
    for (std::size_t index = 0; index < source.size(); ++index) {
        if (index + 1U < source.size() && source[index] == '/' && source[index + 1U] == '*') {
            const auto end = source.find("*/", index + 2U);
            if (end == std::string_view::npos) {
                break;
            }
            index = end + 1U;
            continue;
        }
        out.push_back(source[index]);
    }
    return out;
}

std::string_view trim_view(std::string_view text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) {
        text.remove_suffix(1);
    }
    return text;
}

bool is_mnemonic(std::string_view text, std::string_view name) {
    if (text.size() < name.size() || text.substr(0, name.size()) != name) {
        return false;
    }
    return text.size() == name.size() || text[name.size()] == ' ' || text[name.size()] == '\t';
}

std::vector<std::string> split_arguments(std::string_view text) {
    std::vector<std::string> parts;
    std::string current;
    for (const char character : text) {
        if (character == ',') {
            parts.push_back(std::string(trim_view(current)));
            current.clear();
        } else {
            current.push_back(character);
        }
    }
    if (!current.empty() || !parts.empty()) {
        parts.push_back(std::string(trim_view(current)));
    }
    return parts;
}

std::optional<std::uint32_t> parse_decimal(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }
    std::uint64_t value = 0;
    for (const char character : text) {
        if (character < '0' || character > '9') {
            return std::nullopt;
        }
        value = value * 10U + static_cast<std::uint64_t>(character - '0');
        if (value > 0xFFFFFFFFULL) {
            return std::nullopt;
        }
    }
    return static_cast<std::uint32_t>(value);
}

std::optional<std::string> rewrite_instruction(std::string_view text) {
    const auto arithmetic = is_mnemonic(text, "divu") ? "divu" : is_mnemonic(text, "div") ? "div" : nullptr;
    if (arithmetic != nullptr) {
        const auto parts = split_arguments(trim_view(text.substr(std::char_traits<char>::length(arithmetic))));
        if (parts.size() == 3U && parts[0] == "$0") {
            return std::string(arithmetic) + " " + parts[1] + ", " + parts[2];
        }
        return std::nullopt;
    }
    const auto code = is_mnemonic(text, "break") ? "break" : is_mnemonic(text, "syscall") ? "syscall" : nullptr;
    if (code == nullptr) {
        return std::nullopt;
    }
    auto parts = split_arguments(trim_view(text.substr(std::char_traits<char>::length(code))));
    if (parts.size() == 1U && parts[0].empty()) {
        parts.clear();
    }
    std::uint64_t encoded = 0;
    if (parts.empty()) {
        encoded = 0;
    } else if (parts.size() == 1U) {
        const auto high = parse_decimal(parts[0]);
        if (!high) {
            return std::nullopt;
        }
        encoded = static_cast<std::uint64_t>(high.value()) << 10U;
    } else if (parts.size() == 2U) {
        const auto high = parse_decimal(parts[0]);
        const auto low = parse_decimal(parts[1]);
        if (!high || !low) {
            return std::nullopt;
        }
        encoded = (static_cast<std::uint64_t>(high.value()) << 10U) | low.value();
    } else {
        return std::nullopt;
    }
    if (encoded > 0xFFFFFFFFULL) {
        return std::nullopt;
    }
    return std::string(code) + " " + std::to_string(static_cast<std::uint32_t>(encoded));
}

std::optional<std::uint32_t> comment_word(std::string_view line) {
    const auto start = line.find("/*");
    if (start == std::string_view::npos) {
        return std::nullopt;
    }
    const auto end = line.find("*/", start + 2U);
    if (end == std::string_view::npos) {
        return std::nullopt;
    }
    const auto body = trim_view(line.substr(start + 2U, end - (start + 2U)));
    std::uint32_t fields[3] = {};
    int count = 0;
    std::size_t index = 0;
    while (count < 3 && index < body.size()) {
        while (index < body.size() && body[index] == ' ') {
            ++index;
        }
        const auto field = index;
        while (index < body.size() && body[index] != ' ') {
            ++index;
        }
        if (field == index) {
            break;
        }
        const auto value = parse_hex_token(body.substr(field, index - field));
        if (!value) {
            return std::nullopt;
        }
        fields[count] = value.value();
        ++count;
    }
    if (count != 3) {
        return std::nullopt;
    }
    return fields[2];
}

std::string word_directive(std::uint32_t word) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string text = ".word 0x";
    for (int shift = 28; shift >= 0; shift -= 4) {
        text.push_back(digits[(word >> static_cast<unsigned>(shift)) & 0xFU]);
    }
    return text;
}

bool control_transfer(std::string_view text) {
    const auto trimmed = trim_view(text);
    const auto space = trimmed.find_first_of(" \t");
    const auto operation = space == std::string_view::npos ? trimmed : trimmed.substr(0, space);
    static constexpr const char* names[] = {"beq",    "bne",   "blez",  "bgtz", "bltzal", "bgezal", "bltz", "bgez", "bc0f",
                                            "bc0t",   "bc1f",  "bc1t",  "bc2f", "bc2t",   "jalr",   "jal",  "jr",   "j"};
    for (const char* name : names) {
        if (operation == name) {
            return true;
        }
    }
    return false;
}

bool keeps_delay_slot(std::string_view text) {
    const auto trimmed = trim_view(text);
    return trimmed.empty() || trimmed.back() == ':' || trimmed.front() == '.';
}

std::optional<std::string> cop_load_destination(std::string_view text) {
    const auto trimmed = trim_view(text);
    const auto space = trimmed.find_first_of(" \t");
    if (space == std::string_view::npos) {
        return std::nullopt;
    }
    const auto operation = trimmed.substr(0, space);
    if (operation != "mfc0" && operation != "cfc0" && operation != "mfc1" && operation != "cfc1" && operation != "mfc2" &&
        operation != "cfc2" && operation != "mfc3" && operation != "cfc3") {
        return std::nullopt;
    }
    const auto parts = split_arguments(trim_view(trimmed.substr(space)));
    if (parts.size() < 2U || parts[0].empty() || parts[0][0] != '$') {
        return std::nullopt;
    }
    return parts[0];
}

std::optional<std::string> cop_mem_register(std::string_view text) {
    const auto trimmed = trim_view(text);
    const auto space = trimmed.find_first_of(" \t");
    if (space == std::string_view::npos) {
        return std::nullopt;
    }
    const auto operation = trimmed.substr(0, space);
    if (operation != "swc0" && operation != "lwc0" && operation != "swc1" && operation != "lwc1" && operation != "swc2" &&
        operation != "lwc2" && operation != "swc3" && operation != "lwc3") {
        return std::nullopt;
    }
    const auto parts = split_arguments(trim_view(trimmed.substr(space)));
    if (parts.size() < 2U || parts[0].empty() || parts[0][0] != '$') {
        return std::nullopt;
    }
    return parts[0];
}

std::string aspsx_source(std::string_view source) {
    struct Line {
        std::string text;
        std::optional<std::uint32_t> word;
    };
    std::vector<Line> lines;
    std::size_t cursor = 0;
    while (cursor <= source.size()) {
        auto end = source.find('\n', cursor);
        if (end == std::string_view::npos) {
            end = source.size();
        }
        const auto raw = source.substr(cursor, end - cursor);
        auto text = rename_registers(strip_block_comments(raw));
        if (!text.empty() && text.back() == '\r') {
            text.pop_back();
        }
        if (const auto rewritten = rewrite_instruction(trim_view(text))) {
            text = rewritten.value();
        }
        lines.push_back({std::move(text), comment_word(raw)});
        if (end == source.size()) {
            break;
        }
        cursor = end + 1U;
    }

    std::string out;
    bool delay_slot = false;
    for (std::size_t index = 0; index < lines.size(); ++index) {
        auto& line = lines[index];
        const auto transfer = control_transfer(line.text);
        bool cop_hazard = false;
        if (const auto load_reg = cop_load_destination(line.text)) {
            for (std::size_t next = index + 1U; next < lines.size(); ++next) {
                if (keeps_delay_slot(lines[next].text)) {
                    if (is_mnemonic(trim_view(lines[next].text), ".word")) {
                        break;
                    }
                    continue;
                }
                const auto mem_reg = cop_mem_register(lines[next].text);
                cop_hazard = mem_reg && mem_reg.value() == load_reg.value();
                break;
            }
        }
        if (((delay_slot && transfer) || cop_hazard) && line.word) {
            line.text = word_directive(line.word.value());
        }
        out += line.text;
        out += "\r\n";
        if (!keeps_delay_slot(line.text)) {
            delay_slot = control_transfer(line.text);
        }
    }
    return out;
}

Result<void> skip_expression(const std::vector<std::uint8_t>& binary, std::size_t& cursor) {
    while (cursor < binary.size()) {
        const auto kind = binary[cursor];
        if (kind == 0x00) {
            if (cursor + 5U > binary.size()) {
                return Error{"ASPSX relocation is truncated"};
            }
            cursor += 5U;
            return {};
        }
        if (kind == 0x02) {
            if (cursor + 3U > binary.size()) {
                return Error{"ASPSX relocation is truncated"};
            }
            const auto index = static_cast<unsigned>(binary[cursor + 1U]) | (static_cast<unsigned>(binary[cursor + 2U]) << 8U);
            if (index == 0U) {
                if (cursor + 7U > binary.size()) {
                    return Error{"ASPSX relocation is truncated"};
                }
                cursor += 7U;
                continue;
            }
            cursor += 3U;
            return {};
        }
        if (kind == 0x2C || kind == 0x2E || kind == 0x32) {
            if (cursor + 2U > binary.size()) {
                return Error{"ASPSX relocation is truncated"};
            }
            const auto sub = binary[cursor + 1U];
            if (sub == 0x00) {
                if (cursor + 6U > binary.size()) {
                    return Error{"ASPSX relocation is truncated"};
                }
                cursor += 6U;
                continue;
            }
            if (kind == 0x2E && sub == 0x2C) {
                if (cursor + 3U > binary.size()) {
                    return Error{"ASPSX relocation is truncated"};
                }
                cursor += 3U;
                continue;
            }
            if (sub == 0x04) {
                if (cursor + 9U > binary.size()) {
                    return Error{"ASPSX relocation is truncated"};
                }
                cursor += 9U;
                continue;
            }
        }
        return Error{"ASPSX relocation is not recognized"};
    }
    return Error{"ASPSX relocation is truncated"};
}

struct ObjectContent {
    std::string section;
    std::uint32_t size = 0;
};

Result<ObjectContent> object_content(const std::vector<std::uint8_t>& binary) {
    if (binary.size() < 6U || binary[0] != static_cast<std::uint8_t>('L') || binary[1] != static_cast<std::uint8_t>('N') ||
        binary[2] != static_cast<std::uint8_t>('K')) {
        return Error{"ASPSX output is not a PSYQ object"};
    }
    std::vector<std::string> names;
    std::size_t cursor = 6;
    while (cursor < binary.size() && binary[cursor] == 0x10) {
        if (cursor + 7U > binary.size()) {
            return Error{"ASPSX object section dictionary is truncated"};
        }
        const auto ident = read_le32(binary, cursor + 1U);
        const auto length = binary[cursor + 6U];
        if (ident > 255U || cursor + 7U + length > binary.size()) {
            return Error{"ASPSX object section dictionary is truncated"};
        }
        if (names.size() <= ident) {
            names.resize(static_cast<std::size_t>(ident) + 1U);
        }
        names[static_cast<std::size_t>(ident)] =
            std::string(reinterpret_cast<const char*>(binary.data() + cursor + 7U), length);
        cursor += 7U + length;
    }
    std::vector<std::uint64_t> sizes(names.size(), 0);
    int selected = -1;
    bool ended = false;
    while (cursor < binary.size()) {
        const auto kind = binary[cursor];
        cursor += 1U;
        if (kind == 0x00) {
            if (cursor != binary.size()) {
                return Error{"ASPSX object has data after the end record"};
            }
            ended = true;
            break;
        }
        if (kind == 0x06) {
            if (cursor + 2U > binary.size()) {
                return Error{"ASPSX object is truncated"};
            }
            selected = static_cast<int>(binary[cursor]);
            cursor += 2U;
            if (static_cast<std::size_t>(selected) >= sizes.size()) {
                return Error{"ASPSX object selects an unknown section"};
            }
            continue;
        }
        if (kind == 0x02 || kind == 0x08) {
            if (selected < 0) {
                return Error{"ASPSX object has bytes outside a section"};
            }
            std::uint32_t length = 0;
            if (kind == 0x02) {
                if (cursor + 2U > binary.size()) {
                    return Error{"ASPSX object is truncated"};
                }
                length = static_cast<std::uint32_t>(binary[cursor]) | (static_cast<std::uint32_t>(binary[cursor + 1U]) << 8U);
                cursor += 2U;
                if (static_cast<std::uint64_t>(length) > binary.size() - cursor) {
                    return Error{"ASPSX object is truncated"};
                }
                cursor += length;
            } else {
                if (cursor + 4U > binary.size()) {
                    return Error{"ASPSX object is truncated"};
                }
                length = read_le32(binary, cursor);
                cursor += 4U;
            }
            sizes[static_cast<std::size_t>(selected)] += length;
            continue;
        }
        if (kind == 0x0A) {
            if (cursor + 3U > binary.size()) {
                return Error{"ASPSX relocation is truncated"};
            }
            cursor += 3U;
            const auto skipped = skip_expression(binary, cursor);
            if (!skipped) {
                return skipped.error();
            }
            continue;
        }
        if (kind == 0x0C) {
            if (cursor + 9U > binary.size()) {
                return Error{"ASPSX object is truncated"};
            }
            const auto length = binary[cursor + 8U];
            if (cursor + 9U + length > binary.size()) {
                return Error{"ASPSX object is truncated"};
            }
            cursor += 9U + length;
            continue;
        }
        if (kind == 0x0E) {
            if (cursor + 3U > binary.size()) {
                return Error{"ASPSX object is truncated"};
            }
            const auto length = binary[cursor + 2U];
            if (cursor + 3U + length > binary.size()) {
                return Error{"ASPSX object is truncated"};
            }
            cursor += 3U + length;
            continue;
        }
        return Error{"ASPSX object has an unknown record"};
    }
    if (!ended) {
        return Error{"ASPSX object is truncated"};
    }
    ObjectContent content;
    for (std::size_t index = 0; index < sizes.size(); ++index) {
        if (sizes[index] == 0U) {
            continue;
        }
        if (!content.section.empty()) {
            return Error{"ASPSX object has bytes in more than one section"};
        }
        if (sizes[index] > 32ULL * 1024ULL * 1024ULL) {
            return Error{"ASPSX section is too large"};
        }
        content.section = names[index];
        content.size = static_cast<std::uint32_t>(sizes[index]);
    }
    return content;
}

std::string dollar_hex(std::uint32_t value) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string text = "$";
    for (int shift = 28; shift >= 0; shift -= 4) {
        text.push_back(digits[(value >> static_cast<unsigned>(shift)) & 0xFU]);
    }
    return text;
}

std::string with_log(std::string_view failure, const std::filesystem::path& log_path) {
    std::string detail(failure);
    const auto logged = read_binary_file(log_path);
    if (logged.ok() && !logged.value().empty()) {
        const auto& bytes = logged.value();
        constexpr std::size_t limit = 8000;
        const auto begin = bytes.size() > limit ? bytes.size() - limit : 0U;
        detail.push_back('\n');
        detail.append(reinterpret_cast<const char*>(bytes.data() + begin), bytes.size() - begin);
    }
    return detail;
}

Result<void> run_dos_psyq(const ToolConfig& config, const std::filesystem::path& exe, const std::filesystem::path& directory,
                          std::string_view arguments, const std::filesystem::path& log_path, std::string_view failure) {
    std::error_code error;
    if (config.dosbox.empty() || !std::filesystem::is_regular_file(config.dosbox, error)) {
        return Error{"dosbox was not found. Set dosbox in psd.json to the DOS emulator executable."};
    }
    const auto bat_path = directory / "psdrun.bat";
    const auto conf_path = directory / "psdrun.conf";
    const auto err_path = directory / "psd.err";
    std::filesystem::remove(log_path, error);
    std::filesystem::remove(err_path, error);
    {
        std::ofstream bat(bat_path, std::ios::binary);
        if (!bat) {
            return Error{"could not write the DOS batch file"};
        }
        bat << "@echo off\r\n"
            << "if exist psd.err del psd.err\r\n"
            << "p:\\" << exe.filename().string() << ' ' << arguments << " > " << log_path.filename().string() << "\r\n"
            << "if errorlevel 1 goto fail\r\n"
            << "goto done\r\n"
            << ":fail\r\n"
            << "echo fail> psd.err\r\n"
            << ":done\r\n";
    }
    {
        std::ofstream conf(conf_path, std::ios::binary);
        if (!conf) {
            return Error{"could not write the DOS emulator config"};
        }
        conf << "[sdl]\r\nfullscreen=false\r\nautolock=false\r\noutput=surface\r\n\r\n"
             << "[dosbox]\r\nstartup_verbosity=quiet\r\nfastbioslogo=true\r\n\r\n"
             << "[cpu]\r\ncore=dynamic\r\ncycles=max\r\n\r\n"
             << "[mixer]\r\nnosound=true\r\n\r\n"
             << "[midi]\r\nmpu401=none\r\nmididevice=none\r\n\r\n"
             << "[sblaster]\r\nsbtype=none\r\n\r\n"
             << "[gus]\r\ngus=false\r\n\r\n"
             << "[speaker]\r\npcspeaker=false\r\n\r\n"
             << "[joystick]\r\njoysticktype=none\r\n\r\n"
             << "[dos]\r\nver=7.1\r\nlfn=true\r\n\r\n"
             << "[autoexec]\r\n"
             << "mount c \"" << directory.string() << "\"\r\n"
             << "mount p \"" << exe.parent_path().string() << "\"\r\n"
             << "c:\r\n"
             << "call psdrun.bat\r\n"
             << "exit\r\n";
    }
    auto dosbox_name = config.dosbox.filename().string();
    for (auto& ch : dosbox_name) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    const bool is_dosbox_x = dosbox_name.find("dosbox-x") != std::string::npos;
    const std::string extra_flags = is_dosbox_x ? " -fastlaunch -nogui" : "";
    auto command = std::string(
#ifdef _WIN32
                       "set SDL_VIDEODRIVER=dummy&& set SDL_AUDIODRIVER=dummy&& cd /d "
#else
                       "SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy cd "
#endif
                       ) +
                   command_quote(directory.string()) + " && " + command_quote(config.dosbox.string()) +
                   " -noconfig -conf " + command_quote(conf_path.filename().string()) + extra_flags + " > " +
                   command_quote("dosbox.log") + " 2>&1";
    const auto dosbox_log = directory / "dosbox.log";
    if (std::system(command.c_str()) != 0) {
        return Error{with_log(failure, dosbox_log) + "\nthe DOS emulator failed"};
    }
    const auto failed = std::filesystem::is_regular_file(err_path, error);
    if (!std::filesystem::is_regular_file(log_path, error)) {
        auto message = std::string(failure) + "\nthe DOS emulator produced no output";
        if (failed) {
            message += with_log("", err_path);
        }
        return Error{std::move(message)};
    }
    const auto logged = read_binary_file(log_path);
    const auto text = logged.ok() ? std::string(logged.value().begin(), logged.value().end()) : std::string{};
    const auto clean = text.find("\n0 error(s)") != std::string::npos || text.rfind("0 error(s)", 0) == 0;
    if (failed || !clean || text.find("completed") == std::string::npos) {
        auto message = with_log(failure, log_path);
        if (failed) {
            message += with_log("", err_path);
        }
        return Error{std::move(message)};
    }
    return {};
}

Result<void> run_psyq(const std::filesystem::path& exe, const std::filesystem::path& directory, std::string_view arguments,
                      const std::filesystem::path& log_path, std::string_view failure) {
    const auto config = load_tool_config();
    if (!config) {
        return config.error();
    }
    const auto which = selected_toolchain(config.value());
    if (!which) {
        return which.error();
    }
    if (which.value() == Toolchain::PsyqDos) {
        return run_dos_psyq(config.value(), exe, directory, arguments, log_path, failure);
    }
    std::error_code error;
    std::filesystem::remove(log_path, error);
    std::string prefix;
#ifndef _WIN32
    if (is_mz(exe)) {
        prefix = "wine ";
    }
#endif
    const auto command = std::string("cd ") +
#ifdef _WIN32
                         "/d " +
#endif
                         command_quote(directory.string()) + " && " + prefix + command_quote(exe.string()) + " " +
                         std::string(arguments) + " > " + command_quote(log_path.filename().string()) + " 2>&1";
    if (std::system(command.c_str()) != 0) {
        return Error{with_log(failure, log_path)};
    }
    return {};
}

Result<std::vector<std::uint8_t>> slice_cpe(const std::vector<std::uint8_t>& binary, const std::vector<CpeChunk>& chunks,
                                           std::uint32_t address, std::uint32_t size) {
    std::vector<std::uint8_t> out(size, 0);
    std::vector<char> occupied(size, 0);
    const auto begin = static_cast<std::uint64_t>(address);
    const auto end = begin + size;
    for (const auto& chunk : chunks) {
        const auto chunk_begin = static_cast<std::uint64_t>(chunk.address);
        const auto chunk_end = chunk_begin + chunk.length;
        const auto lower = chunk_begin > begin ? chunk_begin : begin;
        const auto upper = chunk_end < end ? chunk_end : end;
        if (lower >= upper) {
            continue;
        }
        for (auto at = lower; at < upper; ++at) {
            const auto dest = static_cast<std::size_t>(at - begin);
            if (occupied[dest] != 0) {
                return Error{"PSYLINK CPE places two chunks at the same address"};
            }
            occupied[dest] = 1;
            out[dest] = binary[chunk.offset + static_cast<std::size_t>(at - chunk_begin)];
        }
    }
    return out;
}

std::string to_wsl(const std::filesystem::path& path) {
    const auto text = path.generic_string();
    if (text.size() < 2 || text[1] != ':') {
        return text;
    }
    const auto drive = static_cast<char>(std::tolower(static_cast<unsigned char>(text[0])));
    return std::string("/mnt/") + drive + text.substr(2);
}

#ifdef _WIN32
bool is_elf(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    char magic[4] = {};
    input.read(magic, 4);
    return input.gcount() == 4 && static_cast<unsigned char>(magic[0]) == 0x7F && magic[1] == 'E' && magic[2] == 'L' &&
           magic[3] == 'F';
}
#endif

struct Assembler {
    std::filesystem::path prefix;
    bool via_wsl = false;
};

Result<Assembler> find_assembler() {
    const auto config = load_tool_config();
    if (!config) {
        return config.error();
    }
    const auto prefix = config.value().gnu;
    const auto as = prefix / "bin" / "mipsel-linux-gnu-as";
    std::error_code error;
    if (prefix.empty() || !std::filesystem::is_regular_file(as, error)) {
        return Error{"mipsel-linux-gnu-as was not found. Set gnu in psd.json to the usr directory of binutils-mipsel-linux-gnu."};
    }
    Assembler tools;
    tools.prefix = prefix;
    tools.via_wsl = false;
#ifdef _WIN32
    tools.via_wsl = is_elf(as);
    if (!tools.via_wsl) {
        return Error{"mipsel-linux-gnu-as is not a program this system can run"};
    }
#endif
    return tools;
}

std::string tool_path(const Assembler& tools, const char* name) {
    const auto path = tools.prefix / "bin" / name;
    if (tools.via_wsl) {
        return to_wsl(path);
    }
    return path.generic_string();
}

std::string source_path(const Assembler& tools, const std::filesystem::path& path) {
    if (tools.via_wsl) {
        return to_wsl(path);
    }
    return path.generic_string();
}

}  // namespace

Result<std::uint32_t> script_payload_address(const std::filesystem::path& assembly) {
    const auto bytes = read_binary_file(assembly / "executable.ld");
    if (!bytes) {
        return bytes.error();
    }
    const std::string text(reinterpret_cast<const char*>(bytes.value().data()), bytes.value().size());
    const auto marker = std::string(".payload 0x");
    const auto at = text.find(marker);
    if (at == std::string::npos) {
        return Error{"executable.ld does not name a payload address"};
    }
    const auto start = at + marker.size();
    if (start + 8U > text.size()) {
        return Error{"executable.ld payload address is truncated"};
    }
    std::uint32_t value = 0;
    for (std::size_t index = 0; index < 8U; ++index) {
        const auto character = text[start + index];
        int digit = -1;
        if (character >= '0' && character <= '9') {
            digit = character - '0';
        } else if (character >= 'a' && character <= 'f') {
            digit = character - 'a' + 10;
        } else if (character >= 'A' && character <= 'F') {
            digit = character - 'A' + 10;
        }
        if (digit < 0) {
            return Error{"executable.ld payload address is not hex"};
        }
        value = (value << 4U) | static_cast<std::uint32_t>(digit);
    }
    return value;
}

bool section_emits_bytes(std::string_view text) {
    std::size_t cursor = 0;
    while (cursor <= text.size()) {
        auto end = text.find('\n', cursor);
        if (end == std::string_view::npos) {
            end = text.size();
        }
        auto line = text.substr(cursor, end - cursor);
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\r')) {
            line.remove_prefix(1);
        }
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r')) {
            line.remove_suffix(1);
        }
        const auto directive = line.starts_with(".word") || line.starts_with(".byte") || line.starts_with(".half") ||
                               line.starts_with(".ascii") || line.starts_with(".asciz");
        const auto instruction = !line.empty() && line.back() != ':' && !line.starts_with('.') && !line.starts_with('#');
        if (directive || instruction) {
            return true;
        }
        if (end == text.size()) {
            break;
        }
        cursor = end + 1U;
    }
    return false;
}

Result<PsxCheck> check_with_psyq(const std::filesystem::path& assembly, std::span<const std::uint8_t> executable) {
    struct Part {
        const char* source;
        const char* object;
        std::string section;
        std::uint32_t size = 0;
        std::uint32_t org = 0;
    };
    Part parts[] = {
        {"header.s", "header.obj", {}, 0, 0},
        {"rodata.s", "rodata.obj", {}, 0, 0},
        {"text.s", "text.obj", {}, 0, 0},
        {"data.s", "data.obj", {}, 0, 0},
    };
    for (const auto& part : parts) {
        std::error_code error;
        if (!std::filesystem::is_regular_file(assembly / part.source, error)) {
            return Error{std::string(part.source) + " is missing from " + path_to_utf8(assembly)};
        }
    }
    const auto assembler_result = find_aspsx();
    if (!assembler_result) {
        return assembler_result.error();
    }
    const auto linker_result = find_psylink();
    if (!linker_result) {
        return linker_result.error();
    }
    const auto header = parse_psx_exe_header(executable);
    std::uint32_t load_addr = 0;
    std::uint32_t header_size = 0x800U;
    if (header) {
        load_addr = header.value().load_addr;
    } else {
        const auto scripted = script_payload_address(assembly);
        if (!scripted) {
            return scripted.error();
        }
        load_addr = scripted.value();
        header_size = 0;
    }

    static std::atomic<unsigned> next_work{0};
    const auto work_name = std::to_string(
#ifdef _WIN32
                               _getpid()
#else
                               getpid()
#endif
                               ) +
                           "-" + std::to_string(next_work.fetch_add(1));
    WorkDir work;
    work.path = std::filesystem::temp_directory_path() / ("psd-check-" + work_name);
    std::error_code error;
    std::filesystem::remove_all(work.path, error);
    std::filesystem::create_directories(work.path, error);
    if (error) {
        return Error{"could not create a directory for the assembler"};
    }

    for (auto& part : parts) {
        const auto source = read_binary_file(assembly / part.source);
        if (!source) {
            return source.error();
        }
        const auto& source_bytes = source.value();
        const auto text = aspsx_source(source_bytes.empty()
                                           ? std::string_view{}
                                           : std::string_view(reinterpret_cast<const char*>(source_bytes.data()), source_bytes.size()));
        if (!section_emits_bytes(text)) {
            part.size = 0;
            continue;
        }
        {
            std::ofstream out(work.path / part.source, std::ios::binary);
            if (!out) {
                return Error{"could not write " + std::string(part.source)};
            }
            out << text;
        }
        const auto assembled = run_psyq(assembler_result.value(), work.path,
                                        std::string("-o ") + part.object + " " + part.source, work.path / "as.log",
                                        "the PSYQ assembler failed");
        if (!assembled) {
            return assembled.error();
        }
        const auto object = read_binary_file(work.path / part.object);
        if (!object) {
            return object.error();
        }
        const auto content = object_content(object.value());
        if (!content) {
            return content.error();
        }
        part.section = content.value().section;
        part.size = content.value().size;
    }

    std::uint64_t file_offset = 0;
    for (std::size_t index = 0; index < 4U; ++index) {
        auto& part = parts[index];
        if (index == 0U) {
            part.org = 0;
        } else {
            if (file_offset < header_size) {
                return Error{"assembly header is shorter than a PS-X EXE header"};
            }
            const auto org = static_cast<std::uint64_t>(load_addr) + (file_offset - header_size);
            if (org > 0xFFFFFFFFULL || (part.size != 0U && org < parts[0].size)) {
                return Error{"PS-X load address overlaps the assembled header"};
            }
            part.org = static_cast<std::uint32_t>(org);
        }
        file_offset += part.size;
    }

    std::string script;
    std::size_t group = 0;
    for (const auto& part : parts) {
        if (part.size == 0U) {
            continue;
        }
        const auto name = "s" + std::to_string(group);
        script += name;
        script += " group org(";
        script += dollar_hex(part.org);
        script += ")\r\n section ";
        script += part.section;
        script += ',';
        script += name;
        script += "\r\n";
        ++group;
    }
    for (const auto& part : parts) {
        if (part.size == 0U) {
            continue;
        }
        script += " include ";
        script += part.object;
        script += "\r\n";
    }
    {
        std::ofstream out(work.path / "check.lnk", std::ios::binary);
        if (!out) {
            return Error{"could not write the linker command file"};
        }
        out << script;
    }
    const auto linked = run_psyq(linker_result.value(), work.path, "/c @check.lnk,linked.cpe,,linked.map", work.path / "link.log",
                                 "the PSYQ linker failed");
    if (!linked) {
        return linked.error();
    }
    const auto binary = read_binary_file(work.path / "linked.cpe");
    if (!binary) {
        return binary.error();
    }
    const auto chunks = read_cpe_chunks(binary.value());
    if (!chunks) {
        return chunks.error();
    }
    std::vector<std::uint8_t> bytes;
    for (const auto& part : parts) {
        if (part.size == 0U) {
            continue;
        }
        const auto slice = slice_cpe(binary.value(), chunks.value(), part.org, part.size);
        if (!slice) {
            return slice.error();
        }
        bytes.insert(bytes.end(), slice.value().begin(), slice.value().end());
    }

    PsxCheck check;
    const auto count = bytes.size() < executable.size() ? bytes.size() : executable.size();
    for (std::size_t index = 0; index < count; ++index) {
        if (bytes[index] != executable[index]) {
            check.mismatch_at = index;
            return check;
        }
    }
    if (bytes.size() != executable.size()) {
        check.mismatch_at = count;
        return check;
    }
    check.match = true;
    return check;
}

namespace {

// PSYLINK 2.37 defaults to /n256 and accepts two objects fewer than /n.
constexpr std::size_t kPsylinkDefaultObjects = 254;
constexpr std::size_t kPsylinkMaxLimit = 32768;

std::string psylink_options_for(std::size_t objects) {
    if (objects <= kPsylinkDefaultObjects) {
        return "/c";
    }
    std::size_t limit = 512;
    while (limit < objects + 16U && limit < kPsylinkMaxLimit) {
        limit *= 2U;
    }
    return "/c /n" + std::to_string(limit);
}

}  // namespace

std::string psylink_options(std::string_view script) {
    std::size_t objects = 0;
    std::size_t cursor = 0;
    while (cursor < script.size()) {
        auto end = script.find('\n', cursor);
        if (end == std::string_view::npos) {
            end = script.size();
        }
        auto line = script.substr(cursor, end - cursor);
        cursor = end + 1U;
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string_view::npos) {
            continue;
        }
        line.remove_prefix(first);
        const auto word = line.substr(0, line.find_first_of(" \t\r"));
        if (iequals(word, "include")) {
            ++objects;
        }
    }
    return psylink_options_for(objects);
}

Result<std::vector<std::uint8_t>> link_psyq_script(const std::filesystem::path& script) {
    std::error_code error;
    if (!std::filesystem::is_regular_file(script, error)) {
        return Error{"linker command file " + path_to_utf8(script) + " is missing"};
    }
    const auto linker_result = find_psylink();
    if (!linker_result) {
        return linker_result.error();
    }
    const auto& linker = linker_result.value();
    const auto directory = script.parent_path();
    const auto script_name = script.filename().string();
    const auto log_path = directory / "link.log";
    const auto bin_path = directory / "linked.cpe";
    const auto map_path = directory / "linked.map";
    std::filesystem::remove(bin_path, error);
    std::filesystem::remove(map_path, error);
    const auto text = read_binary_file(script);
    if (!text) {
        return text.error();
    }
    const auto files = " @" + script_name + ",linked.cpe,,linked.map";
    auto options = psylink_options(std::string_view(reinterpret_cast<const char*>(text.value().data()), text.value().size()));
    auto ran = run_psyq(linker, directory, options + files, log_path, "the PSYQ linker failed");
    // Libraries and nested command files add objects the include count misses.
    if (!ran && ran.message().find("Too many modules") != std::string::npos) {
        options = psylink_options_for(kPsylinkMaxLimit);
        ran = run_psyq(linker, directory, options + files, log_path, "the PSYQ linker failed");
    }
    if (!ran) {
        return ran.error();
    }
    const auto binary = read_binary_file(bin_path);
    if (!binary) {
        return binary.error();
    }
    const auto map = read_binary_file(map_path);
    if (!map) {
        return map.error();
    }
    const auto map_text = std::string(reinterpret_cast<const char*>(map.value().data()), map.value().size());
    return expand_cpe_image(binary.value(), map_text);
}

Result<PsxCheck> check_with_gnu(const std::filesystem::path& assembly, std::span<const std::uint8_t> executable) {
    for (const char* name : {"header.s", "rodata.s", "text.s", "data.s", "executable.ld"}) {
        std::error_code error;
        if (!std::filesystem::is_regular_file(assembly / name, error)) {
            return Error{std::string(name) + " is missing from " + path_to_utf8(assembly)};
        }
    }
    const auto tools_result = find_assembler();
    if (!tools_result) {
        return tools_result.error();
    }
    const auto& tools = tools_result.value();

    static std::atomic<unsigned> next_work{0};
    const auto work_name = std::to_string(
#ifdef _WIN32
                               _getpid()
#else
                               getpid()
#endif
                               ) +
                           "-" + std::to_string(next_work.fetch_add(1));
    WorkDir work;
    work.path = std::filesystem::temp_directory_path() / ("psd-check-" + work_name);
    std::error_code error;
    std::filesystem::remove_all(work.path, error);
    std::filesystem::create_directories(work.path / "obj", error);
    if (error) {
        return Error{"could not create a directory for the assembler"};
    }

    const auto obj = source_path(tools, work.path / "obj");
    const auto header = source_path(tools, assembly / "header.s");
    const auto rodata = source_path(tools, assembly / "rodata.s");
    const auto text = source_path(tools, assembly / "text.s");
    const auto data = source_path(tools, assembly / "data.s");
    const auto script_path = source_path(tools, assembly / "executable.ld");
    const auto built_path = work.path / "obj" / "exe.bin";
    const auto as = tool_path(tools, "mipsel-linux-gnu-as");
    const auto ld = tool_path(tools, "mipsel-linux-gnu-ld");
    const auto objcopy = tool_path(tools, "mipsel-linux-gnu-objcopy");
    const auto library = source_path(tools, tools.prefix / "lib" / "x86_64-linux-gnu");

    const auto script_file = work.path / "assemble.sh";
    {
        std::ofstream out(script_file, std::ios::binary);
        if (!out) {
            return Error{"could not write the assembler script"};
        }
        out << "#!/bin/bash\nset -eu\nexport LD_LIBRARY_PATH=" << shell_quote(library) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/header.o") << ' ' << shell_quote(header) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/rodata.o") << ' ' << shell_quote(rodata) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/text.o") << ' ' << shell_quote(text) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/data.o") << ' ' << shell_quote(data) << "\n"
            << shell_quote(ld) << " -EL -T " << shell_quote(script_path) << " --no-check-sections -o "
            << shell_quote(obj + "/exe.elf") << ' ' << shell_quote(obj + "/header.o") << ' '
            << shell_quote(obj + "/rodata.o") << ' ' << shell_quote(obj + "/text.o") << ' '
            << shell_quote(obj + "/data.o") << "\n"
            << shell_quote(objcopy) << " -O binary " << shell_quote(obj + "/exe.elf") << ' '
            << shell_quote(source_path(tools, built_path)) << "\n";
    }

    const auto script_arg = tools.via_wsl ? to_wsl(script_file) : script_file.generic_string();
    const auto command = std::string(tools.via_wsl ? "wsl -e bash " : "bash ") + command_quote(script_arg);
    if (std::system(command.c_str()) != 0) {
        return Error{"the MIPS assembler failed"};
    }

    const auto built = read_binary_file(built_path);
    if (!built) {
        return built.error();
    }
    PsxCheck check;
    const auto& bytes = built.value();
    const auto count = bytes.size() < executable.size() ? bytes.size() : executable.size();
    for (std::size_t index = 0; index < count; ++index) {
        if (bytes[index] != executable[index]) {
            check.mismatch_at = index;
            return check;
        }
    }
    if (bytes.size() != executable.size()) {
        check.mismatch_at = count;
        return check;
    }
    check.match = true;
    return check;
}

std::string format_aspsx_source(std::string_view source) {
    return aspsx_source(source);
}

Result<PsxCheck> check_psx_assembly(const std::filesystem::path& assembly, std::span<const std::uint8_t> executable) {
    const auto config = load_tool_config();
    if (!config) {
        return config.error();
    }
    const auto which = selected_toolchain(config.value());
    if (!which) {
        return which.error();
    }
    if (which.value() == Toolchain::Gnu) {
        return check_with_gnu(assembly, executable);
    }
    return check_with_psyq(assembly, executable);
}

}  // namespace psd
