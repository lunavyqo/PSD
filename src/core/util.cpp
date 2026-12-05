#include "psd/util.hpp"

#include <cstring>
#include <fstream>
#include <string>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace psd {
namespace {

constexpr char kHex[] = "0123456789abcdef";

int hex_value(char character) {
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    return -1;
}

std::filesystem::path sibling_path(const std::filesystem::path& path,
                                  std::string_view first,
                                  std::string_view numbered,
                                  unsigned attempt) {
    auto candidate = path;
    candidate += attempt == 0U ? std::string(first) : (std::string(numbered) + std::to_string(attempt));
    return candidate;
}

bool is_reserved_component(std::string_view component) {
    auto stem = component;
    const auto dot = stem.find('.');
    if (dot != std::string_view::npos) {
        stem = stem.substr(0, dot);
    }
    static constexpr std::string_view kReserved[] = {
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"};
    for (const auto reserved : kReserved) {
        if (iequals(stem, reserved)) {
            return true;
        }
    }
    return false;
}

Result<bool> try_create_new_file(const std::filesystem::path& path) {
#ifdef _WIN32
    const HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        const auto code = GetLastError();
        if (code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS) {
            return false;
        }
        return Error{"could not create " + path_to_utf8(path)};
    }
    CloseHandle(handle);
    return true;
#else
    const int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (fd < 0) {
        if (errno == EEXIST) {
            return false;
        }
        return Error{"could not create " + path_to_utf8(path)};
    }
    ::close(fd);
    return true;
#endif
}

}  // namespace

std::string to_hex(std::span<const std::uint8_t> data) {
    std::string out(data.size() * 2U, '0');
    for (std::size_t i = 0; i < data.size(); ++i) {
        out[(i * 2U)] = kHex[data[i] >> 4U];
        out[(i * 2U) + 1U] = kHex[data[i] & 0x0FU];
    }
    return out;
}

Result<std::vector<std::uint8_t>> from_hex(std::string_view text) {
    if ((text.size() % 2U) != 0U) {
        return Error{"hex string has an odd length"};
    }
    std::vector<std::uint8_t> out(text.size() / 2U);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto hi = hex_value(text[i * 2U]);
        const auto lo = hex_value(text[(i * 2U) + 1U]);
        if (hi < 0 || lo < 0) {
            return Error{"hex string contains a non-hex digit"};
        }
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

Result<std::vector<std::uint8_t>> read_binary_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Error{"failed to open " + path.string()};
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end < 0) {
        return Error{"failed to size " + path.string()};
    }
    in.seekg(0);
    const auto size = static_cast<std::size_t>(end);
    std::vector<char> raw(size);
    if (size > 0) {
        in.read(raw.data(), static_cast<std::streamsize>(size));
        if (static_cast<std::size_t>(in.gcount()) != size) {
            return Error{"short read of " + path.string()};
        }
    }
    std::vector<std::uint8_t> out(size);
    if (size > 0) {
        std::memcpy(out.data(), raw.data(), size);
    }
    return out;
}

Result<void> write_bytes_to(std::ofstream& out, std::span<const std::uint8_t> data) {
    constexpr std::size_t kChunk = 64U * 1024U;
    std::vector<char> raw(std::min(kChunk, std::max<std::size_t>(data.size(), 1U)));
    std::size_t offset = 0;
    while (offset < data.size()) {
        const auto count = std::min(raw.size(), data.size() - offset);
        std::memcpy(raw.data(), data.data() + offset, count);
        out.write(raw.data(), static_cast<std::streamsize>(count));
        if (!out) {
            return Error{"failed while writing output"};
        }
        offset += count;
    }
    return {};
}

Result<void> write_binary_file(const std::filesystem::path& path, std::span<const std::uint8_t> data) {
    if (path.has_parent_path()) {
        std::error_code error;
        std::filesystem::create_directories(path.parent_path(), error);
        if (error) {
            return Error{"failed to create directory " + path.parent_path().string()};
        }
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return Error{"failed to create " + path.string()};
    }
    PSD_TRY(write_bytes_to(out, data));
    out.flush();
    if (!out) {
        return Error{"failed while writing output"};
    }
    return {};
}

Result<void> append_binary_file(const std::filesystem::path& path, std::span<const std::uint8_t> data) {
    if (path.has_parent_path()) {
        std::error_code error;
        std::filesystem::create_directories(path.parent_path(), error);
        if (error) {
            return Error{"failed to create directory " + path.parent_path().string()};
        }
    }
    std::ofstream out(path, std::ios::binary | std::ios::app);
    if (!out) {
        return Error{"failed to append " + path.string()};
    }
    PSD_TRY(write_bytes_to(out, data));
    out.flush();
    if (!out) {
        return Error{"failed while writing output"};
    }
    return {};
}

std::filesystem::path path_from_utf8(std::string_view text) {
#ifdef _WIN32
    if (text.empty()) {
        return {};
    }
    const auto needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) {
        return std::filesystem::path(std::string(text));
    }
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), needed);
    return std::filesystem::path(wide);
#else
    return std::filesystem::path(std::string(text));
#endif
}

std::string path_to_utf8(const std::filesystem::path& path) {
#ifdef _WIN32
    const auto wide = path.wstring();
    if (wide.empty()) {
        return {};
    }
    const auto needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string text(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), text.data(), needed, nullptr, nullptr);
    return text;
#else
    return path.string();
#endif
}

std::string trim_copy(std::string_view text) {
    std::size_t begin = 0;
    while (begin < text.size() && (text[begin] == ' ' || text[begin] == '\t' || text[begin] == '\r')) {
        ++begin;
    }
    std::size_t end = text.size();
    while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' || text[end - 1] == '\r')) {
        --end;
    }
    return std::string(text.substr(begin, end - begin));
}

std::string trim_trailing_spaces(std::string_view text) {
    std::size_t end = text.size();
    while (end > 0 && (text[end - 1] == ' ' || text[end - 1] == '\0')) {
        --end;
    }
    return std::string(text.substr(0, end));
}

bool iequals(std::string_view lhs, std::string_view rhs) {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        const auto a = (lhs[i] >= 'A' && lhs[i] <= 'Z') ? static_cast<char>(lhs[i] - 'A' + 'a') : lhs[i];
        const auto b = (rhs[i] >= 'A' && rhs[i] <= 'Z') ? static_cast<char>(rhs[i] - 'A' + 'a') : rhs[i];
        if (a != b) {
            return false;
        }
    }
    return true;
}

Result<std::string> sanitize_iso_path(std::string_view iso_path) {
    if (iso_path.empty()) {
        return Error{"refusing an empty ISO path"};
    }
    if (iso_path.front() == '/' || iso_path.front() == '\\') {
        return Error{"refusing an absolute ISO path"};
    }
    std::string out = "files";
    std::string component;
    auto flush = [&]() -> Result<void> {
        if (component.empty() || component == "." || component == "..") {
            return Error{"refusing an unsafe path component in " + std::string(iso_path)};
        }
        if (component.size() >= 2 && component[1] == ':') {
            return Error{"refusing a drive-letter path in " + std::string(iso_path)};
        }
        if (!component.empty() && (component.back() == '.' || component.back() == ' ')) {
            return Error{"refusing a trailing dot or space in " + std::string(iso_path)};
        }
        for (const char character : component) {
            const auto value = static_cast<unsigned char>(character);
            if (value < 0x20U || value == '<' || value == '>' || value == ':' || value == '"' || value == '|' ||
                value == '?' || value == '*' || value == '\\' || value == '/') {
                return Error{"refusing an invalid filename character in " + std::string(iso_path)};
            }
        }
        if (is_reserved_component(component)) {
            return Error{"refusing a reserved Windows filename in " + std::string(iso_path)};
        }
        out.push_back('/');
        out += component;
        component.clear();
        return {};
    };
    for (const char character : iso_path) {
        if (character == '/' || character == '\\') {
            PSD_TRY(flush());
        } else {
            component.push_back(character);
        }
    }
    PSD_TRY(flush());
    return out;
}

Result<void> check_manifest_relative_path(std::string_view relative) {
    if (relative.empty()) {
        return Error{"refusing an empty manifest path"};
    }
    if (relative.front() == '/' || relative.front() == '\\') {
        return Error{"refusing an absolute manifest path"};
    }
    std::string component;
    auto flush = [&]() -> Result<void> {
        if (component.empty() || component == "." || component == "..") {
            return Error{"refusing an unsafe manifest path"};
        }
        if (component.find(':') != std::string::npos) {
            return Error{"refusing a drive-letter manifest path"};
        }
        component.clear();
        return {};
    };
    for (const char character : relative) {
        if (character == '/' || character == '\\') {
            PSD_TRY(flush());
        } else {
            component.push_back(character);
        }
    }
    return flush();
}

Result<std::filesystem::path> create_unused_file(const std::filesystem::path& path,
                                                std::string_view first_suffix,
                                                std::string_view numbered_suffix) {
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        const auto candidate = sibling_path(path, first_suffix, numbered_suffix, attempt);
        PSD_TRY_ASSIGN(created, try_create_new_file(candidate));
        if (created) {
            return candidate;
        }
    }
    return Error{"could not reserve a temporary name for " + path.string()};
}

Result<std::filesystem::path> find_unused_name(const std::filesystem::path& path,
                                              std::string_view first_suffix,
                                              std::string_view numbered_suffix) {
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        const auto candidate = sibling_path(path, first_suffix, numbered_suffix, attempt);
        std::error_code error;
        if (!std::filesystem::exists(candidate, error) && !error) {
            return candidate;
        }
    }
    return Error{"could not reserve a temporary name for " + path.string()};
}

namespace {

bool same_or_nested(const std::filesystem::path& path, const std::filesystem::path& root) {
    if (path.empty() || root.empty()) {
        return false;
    }
    const auto normal = path.lexically_normal();
    const auto base = root.lexically_normal();
    auto cursor = normal.begin();
    for (auto base_cursor = base.begin(); base_cursor != base.end(); ++base_cursor, ++cursor) {
        if (cursor == normal.end() || *cursor != *base_cursor) {
            return false;
        }
    }
    return true;
}

}  // namespace

bool is_read_only_file(const std::filesystem::path& path) {
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_READONLY) != 0) {
        return true;
    }
#endif
    std::error_code error;
    const auto status = std::filesystem::status(path, error);
    if (error || !std::filesystem::exists(status) || std::filesystem::is_directory(status)) {
        return false;
    }
    const auto perms = status.permissions();
    if (perms == std::filesystem::perms::unknown) {
        return false;
    }
    return (perms & std::filesystem::perms::owner_write) == std::filesystem::perms::none;
}

Result<std::filesystem::path> create_private_directory(const std::filesystem::path& parent,
                                                      const std::vector<std::filesystem::path>& avoid) {
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto name = std::string(".psd-backup");
        if (attempt > 0U) {
            name += "-";
            name += std::to_string(attempt);
        }
        const auto candidate = parent / name;
        bool blocked = false;
        for (const auto& path : avoid) {
            if (same_or_nested(candidate, path) || same_or_nested(path, candidate)) {
                blocked = true;
                break;
            }
        }
        if (blocked) {
            continue;
        }
        std::error_code error;
        if (std::filesystem::create_directory(candidate, error)) {
            return candidate;
        }
        std::error_code exists_error;
        if (error && error != std::errc::file_exists && !std::filesystem::exists(candidate, exists_error)) {
            return Error{"could not reserve a temporary name for " + parent.string()};
        }
    }
    return Error{"could not reserve a temporary name for " + parent.string()};
}

std::uint32_t div_ceil_u32(std::uint32_t value, std::uint32_t divisor) {
    if (value == 0) {
        return 0;
    }
    return ((value - 1U) / divisor) + 1U;
}

}  // namespace psd
