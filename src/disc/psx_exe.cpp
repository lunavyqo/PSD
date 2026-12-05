#include "psd/psx_exe.hpp"

#include "psd/binary_io.hpp"
#include "psd/util.hpp"

#include <fmt/format.h>

#include <cstring>

namespace psd {
namespace {

Result<std::uint32_t> parse_hex_u32(std::string_view text) {
    const auto trimmed = trim_copy(text);
    if (trimmed.empty()) {
        return Error{"expected a hexadecimal value"};
    }
    std::uint32_t value = 0;
    for (const char character : trimmed) {
        int digit = -1;
        if (character >= '0' && character <= '9') {
            digit = character - '0';
        } else if (character >= 'a' && character <= 'f') {
            digit = character - 'a' + 10;
        } else if (character >= 'A' && character <= 'F') {
            digit = character - 'A' + 10;
        }
        if (digit < 0) {
            return Error{"invalid hexadecimal value '" + trimmed + "'"};
        }
        if (value > 0x0FFFFFFFU) {
            return Error{"hexadecimal value overflows 32 bits"};
        }
        value = (value << 4U) | static_cast<std::uint32_t>(digit);
    }
    return value;
}

std::string normalize_boot_path(std::string_view raw) {
    auto text = trim_copy(raw);
    constexpr std::string_view kPrefix = "cdrom:";
    if (text.size() >= kPrefix.size() && iequals(text.substr(0, kPrefix.size()), kPrefix)) {
        text.erase(0, kPrefix.size());
    }
    while (!text.empty() && (text.front() == '\\' || text.front() == '/')) {
        text.erase(text.begin());
    }
    const auto version = text.find(';');
    if (version != std::string::npos) {
        text.erase(version);
    }
    if (text.size() > 1 && text.back() == '.') {
        text.pop_back();
    }
    for (char& character : text) {
        if (character == '\\') {
            character = '/';
        }
    }
    return text;
}

std::string yaml_name(std::string_view path) {
    const auto slash = path.find_last_of("/\\");
    auto name = std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
    const auto version = name.find(';');
    if (version != std::string::npos) {
        name.erase(version);
    }
    return name.empty() ? "main" : name;
}

}  // namespace

Result<SystemCnf> parse_system_cnf(std::string_view text) {
    const auto nul = text.find('\0');
    const auto end_of_file = text.find('\x1A');
    auto terminator = nul;
    if (end_of_file != std::string_view::npos && (terminator == std::string_view::npos || end_of_file < terminator)) {
        terminator = end_of_file;
    }
    if (terminator != std::string_view::npos) {
        text = text.substr(0, terminator);
    }
    SystemCnf config;
    std::size_t cursor = 0;
    while (cursor < text.size()) {
        auto end = text.find('\n', cursor);
        if (end == std::string_view::npos) {
            end = text.size();
        }
        auto line = text.substr(cursor, end - cursor);
        cursor = end < text.size() ? end + 1 : text.size();
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        const auto body = trim_copy(line);
        if (body.empty()) {
            continue;
        }
        const auto equal = body.find('=');
        if (equal == std::string::npos) {
            return Error{"SYSTEM.CNF line is missing '=': " + body};
        }
        const auto key = trim_copy(body.substr(0, equal));
        const auto value = trim_copy(body.substr(equal + 1));
        if (iequals(key, "BOOT")) {
            config.boot_raw = value;
            config.boot_path = normalize_boot_path(value);
        } else if (iequals(key, "TCB")) {
            PSD_TRY_ASSIGN(parsed, parse_hex_u32(value));
            config.tcb = parsed;
        } else if (iequals(key, "EVENT")) {
            PSD_TRY_ASSIGN(parsed, parse_hex_u32(value));
            config.event = parsed;
        } else if (iequals(key, "STACK")) {
            PSD_TRY_ASSIGN(parsed, parse_hex_u32(value));
            config.stack = parsed;
        } else {
            config.extra.emplace_back(key, value);
        }
    }
    if (config.boot_path.empty()) {
        return Error{"SYSTEM.CNF does not contain BOOT"};
    }
    return config;
}

Result<PsxExeInfo> parse_psx_exe_header(std::span<const std::uint8_t> exe_bytes) {
    if (exe_bytes.size() < 2048) {
        return Error{"PS-X EXE is smaller than its 2048-byte header"};
    }
    static constexpr std::uint8_t kMagic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    if (std::memcmp(exe_bytes.data(), kMagic, sizeof(kMagic)) != 0) {
        return Error{"PS-X EXE magic is missing"};
    }
    BinaryReader reader(exe_bytes);
    PSD_TRY(reader.seek(0x10));
    PsxExeInfo info;
    PSD_TRY_ASSIGN(pc, reader.read_u32_le());
    PSD_TRY_ASSIGN(gp, reader.read_u32_le());
    PSD_TRY_ASSIGN(load, reader.read_u32_le());
    PSD_TRY_ASSIGN(text, reader.read_u32_le());
    PSD_TRY_ASSIGN(data_addr, reader.read_u32_le());
    PSD_TRY_ASSIGN(data_size, reader.read_u32_le());
    PSD_TRY_ASSIGN(bss_addr, reader.read_u32_le());
    PSD_TRY_ASSIGN(bss_size, reader.read_u32_le());
    PSD_TRY_ASSIGN(sp_base, reader.read_u32_le());
    PSD_TRY_ASSIGN(sp_offset, reader.read_u32_le());
    info.initial_pc = pc;
    info.initial_gp = gp;
    info.load_addr = load;
    info.text_size = text;
    info.data_addr = data_addr;
    info.data_size = data_size;
    info.bss_addr = bss_addr;
    info.bss_size = bss_size;
    info.sp_base = sp_base;
    info.sp_offset = sp_offset;
    info.file_size = static_cast<std::uint32_t>(std::min<std::size_t>(exe_bytes.size(), 0xFFFFFFFFU));
    const auto marker = exe_bytes.subspan(0x4C, 0x800 - 0x4C);
    std::string marker_text(marker.size(), '\0');
    std::memcpy(marker_text.data(), marker.data(), marker.size());
    const auto nul = marker_text.find('\0');
    if (nul != std::string::npos) {
        marker_text.resize(nul);
    }
    info.region_marker = trim_trailing_spaces(marker_text);
    const auto required = 2048ULL + static_cast<std::uint64_t>(info.text_size);
    if (required > exe_bytes.size()) {
        return Error{"PS-X EXE text_size extends past the end of the file"};
    }
    info.trailing_bytes = static_cast<std::uint32_t>(exe_bytes.size() - required);
    return info;
}

std::string format_splat_starter_yaml(const PsxExeInfo& exe,
                                      std::string_view exe_rel_path,
                                      std::string_view exe_sha256) {
    const auto name = yaml_name(exe_rel_path);
    const auto code_end = 0x800U + exe.text_size;
    return fmt::format(
        "options:\n"
        "  platform: psx\n"
        "  basename: {name}\n"
        "  base_path: .\n"
        "  target_path: {path}\n"
        "  asm_path: asm\n"
        "  src_path: src\n"
        "  build_path: build\n"
        "  ld_script_path: build/{name}.ld\n"
        "  compiler: GCC\n"
        "  symbol_addrs_path: symbol_addrs.txt\n"
        "  undefined_funcs_auto_path: undefined_funcs_auto.txt\n"
        "  undefined_syms_auto_path: undefined_syms_auto.txt\n"
        "  find_file_boundaries: yes\n"
        "  use_legacy_include_asm: no\n"
        "  migrate_rodata_to_functions: no\n"
        "  # sha256: {sha}\n"
        "  # initial_pc: 0x{pc:08X}\n"
        "  # initial_gp: 0x{gp:08X}\n"
        "  # bss_addr: 0x{bss_addr:08X}\n"
        "  # bss_size: 0x{bss_size:X}\n"
        "segments:\n"
        "  - name: header\n"
        "    type: header\n"
        "    start: 0x0\n"
        "    size: 0x800\n"
        "    vram: 0x00000000\n"
        "  - name: {name}\n"
        "    type: code\n"
        "    start: 0x800\n"
        "    vram: 0x{vram:08X}\n"
        "    bss_size: 0x{bss_size:X}\n"
        "    subsegments:\n"
        "      - [0x800, c, main]\n"
        "      - [0x{code_end:X}]\n",
        fmt::arg("name", name),
        fmt::arg("path", exe_rel_path),
        fmt::arg("sha", exe_sha256),
        fmt::arg("pc", exe.initial_pc),
        fmt::arg("gp", exe.initial_gp),
        fmt::arg("bss_addr", exe.bss_addr),
        fmt::arg("bss_size", exe.bss_size),
        fmt::arg("vram", exe.load_addr),
        fmt::arg("code_end", code_end));
}

}  // namespace psd
