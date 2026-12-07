#include "psd/psx_disasm.hpp"

#include "psd/mips.hpp"
#include "psd/psx_exe.hpp"

#include <fmt/format.h>

#include <fstream>
#include <string>

namespace psd {
namespace {

constexpr std::uint32_t kHeaderSize = 0x800;
constexpr int kOpcodeChanges = 32;
constexpr int kGpScan = 50;

std::uint32_t read_word(std::span<const std::uint8_t> bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3]) << 24U);
}

std::uint32_t payload_address(std::uint32_t load_addr, std::size_t file_offset) {
    return load_addr + static_cast<std::uint32_t>(file_offset - kHeaderSize);
}

struct TextSpan {
    bool found = false;
    std::uint32_t begin = 0;
    std::uint32_t end = 0;
};

TextSpan find_text_span(std::span<const std::uint8_t> bytes) {
    TextSpan span;
    if (bytes.size() < static_cast<std::size_t>(kHeaderSize) + 4U) {
        return span;
    }
    const auto count = (bytes.size() - kHeaderSize) / 4U;
    int changes = 0;
    int valid = 0;
    bool in_text = false;
    std::string previous;
    for (std::size_t index = 0; index < count; ++index) {
        const auto offset = kHeaderSize + static_cast<std::uint32_t>(index * 4U);
        const auto decoded = disassemble_mips(read_word(bytes, offset), 0);
        if (in_text) {
            if (!decoded.text_like) {
                span.end = offset;
                break;
            }
            continue;
        }
        if (decoded.text_like) {
            ++valid;
            if (previous != decoded.opcode && decoded.opcode != "nop") {
                ++changes;
            }
        } else {
            changes = 0;
            valid = 0;
        }
        if (changes > kOpcodeChanges) {
            in_text = true;
            const auto start_index = index + 1U - static_cast<std::size_t>(valid);
            span.begin = kHeaderSize + static_cast<std::uint32_t>(start_index * 4U);
        }
        previous = decoded.opcode;
    }
    if (!in_text) {
        return span;
    }
    if (span.end == 0) {
        span.end = kHeaderSize + static_cast<std::uint32_t>(count * 4U);
    }
    span.found = span.end > span.begin;
    return span;
}

std::uint32_t find_gp(std::span<const std::uint8_t> bytes, std::uint32_t file_offset) {
    std::uint32_t gp = 0;
    for (int index = 0; index <= kGpScan; ++index) {
        const auto offset = static_cast<std::size_t>(file_offset) + static_cast<std::size_t>(index) * 4U;
        if (offset + 4U > bytes.size()) {
            break;
        }
        const auto word = read_word(bytes, offset);
        const auto op = word >> 26U;
        const auto rt = (word >> 16U) & 31U;
        if (op == 0x0FU && rt == 28U) {
            gp = (word & 0xFFFFU) << 16U;
        } else if (op == 0x09U && rt == 28U) {
            const auto imm = static_cast<std::int32_t>(static_cast<std::int16_t>(word & 0xFFFFU));
            gp = static_cast<std::uint32_t>(static_cast<std::int64_t>(gp) + imm);
            break;
        }
    }
    return gp;
}

void write_words(std::ostream& out,
                 std::span<const std::uint8_t> bytes,
                 std::size_t begin,
                 std::size_t end,
                 std::uint32_t load_addr,
                 bool in_payload) {
    auto offset = begin;
    while (offset + 4U <= end) {
        const auto word = read_word(bytes, offset);
        const auto address = in_payload ? payload_address(load_addr, offset) : static_cast<std::uint32_t>(offset);
        out << fmt::format("    /* {:X} {:08X} {:08X} */  .word 0x{:08X}\n", offset, address, word, word);
        offset += 4U;
    }
    while (offset < end) {
        out << fmt::format("    .byte 0x{:02X}\n", bytes[offset]);
        ++offset;
    }
}

Result<void> open_text(std::ofstream& out, const std::filesystem::path& path) {
    out.open(path, std::ios::binary);
    if (!out) {
        return Error{"could not write " + path.string()};
    }
    return {};
}

}  // namespace

Result<PsxCodeLayout> inspect_psx_code(std::span<const std::uint8_t> exe) {
    const auto header = parse_psx_exe_header(exe);
    if (!header) {
        return header.error();
    }
    PsxCodeLayout layout;
    layout.load_addr = header.value().load_addr;
    layout.entry = header.value().initial_pc;
    const auto span = find_text_span(exe);
    layout.found_text = span.found;
    layout.text_begin = span.begin;
    layout.text_end = span.end;
    if (span.found && layout.entry >= layout.load_addr) {
        const auto delta = layout.entry - layout.load_addr;
        const auto file_offset = kHeaderSize + delta;
        if (delta % 4U == 0 && static_cast<std::size_t>(file_offset) + 4U <= exe.size()) {
            layout.gp = find_gp(exe, file_offset);
        }
    }
    return layout;
}

Result<PsxCodeLayout> write_psx_disassembly(const std::filesystem::path& directory, std::span<const std::uint8_t> exe) {
    const auto layout_result = inspect_psx_code(exe);
    if (!layout_result) {
        return layout_result.error();
    }
    const auto& layout = layout_result.value();
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) {
        return Error{"could not create " + directory.string()};
    }

    const auto text_begin = layout.found_text ? layout.text_begin : static_cast<std::uint32_t>(exe.size());
    const auto text_end = layout.found_text ? layout.text_end : text_begin;
    const auto payload_end = exe.size();

    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "header.s"); !opened) {
            return opened.error();
        }
        out << ".section .header, \"a\"\n\n";
        write_words(out, exe, 0, kHeaderSize, layout.load_addr, false);
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "rodata.s"); !opened) {
            return opened.error();
        }
        out << ".section .rodata, \"a\"\n\n";
        write_words(out, exe, kHeaderSize, text_begin, layout.load_addr, true);
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "text.s"); !opened) {
            return opened.error();
        }
        out << ".set noreorder\n.set nomacro\n.set noat\n.section .text, \"ax\"\n\n";
        for (std::size_t offset = text_begin; offset + 4U <= text_end; offset += 4U) {
            const auto address = payload_address(layout.load_addr, offset);
            const auto word = read_word(exe, offset);
            if (address == layout.entry) {
                out << fmt::format("entry_{:08X}:\n", address);
            }
            const auto decoded = disassemble_mips(word, address);
            out << fmt::format("    /* {:X} {:08X} {:08X} */  {}\n", offset, address, word, decoded.text);
        }
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "data.s"); !opened) {
            return opened.error();
        }
        out << ".section .data, \"wa\"\n\n";
        write_words(out, exe, text_end, payload_end, layout.load_addr, true);
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "executable.ld"); !opened) {
            return opened.error();
        }
        out << fmt::format(
            "SECTIONS\n"
            "{{\n"
            "    .header : AT(0) SUBALIGN(2)\n"
            "    {{\n"
            "        *(.header)\n"
            "    }}\n"
            "    .payload 0x{load:08X} : AT(SIZEOF(.header)) SUBALIGN(2)\n"
            "    {{\n"
            "        *(.rodata)\n"
            "        *(.text)\n"
            "        *(.data)\n"
            "    }}\n"
            "    /DISCARD/ :\n"
            "    {{\n"
            "        *(*)\n"
            "    }}\n"
            "}}\n",
            fmt::arg("load", layout.load_addr));
    }
    return layout;
}

}  // namespace psd
