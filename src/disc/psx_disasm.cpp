#include "psd/psx_disasm.hpp"

#include "psd/mips.hpp"
#include "psd/psx_exe.hpp"

#include <fmt/format.h>

#include <cstdint>
#include <fstream>
#include <set>
#include <string>
#include <vector>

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

std::uint32_t opcode(std::uint32_t word) { return word >> 26U; }

std::uint32_t register_s(std::uint32_t word) { return (word >> 21U) & 31U; }

std::uint32_t register_t(std::uint32_t word) { return (word >> 16U) & 31U; }

bool has_delay_slot(std::uint32_t word) {
    const auto operation = opcode(word);
    if (operation == 0x02U || operation == 0x03U || operation == 0x04U || operation == 0x05U) {
        return true;
    }
    if ((operation == 0x06U || operation == 0x07U) && register_t(word) == 0) {
        return true;
    }
    if (operation == 0x01U) {
        const auto kind = register_t(word);
        return kind == 0x00U || kind == 0x01U || kind == 0x10U || kind == 0x11U;
    }
    if (operation == 0x00U) {
        const auto funct = word & 63U;
        const auto rt = register_t(word);
        const auto rd = (word >> 11U) & 31U;
        const auto sa = (word >> 6U) & 31U;
        return (funct == 0x08U && rt == 0 && rd == 0 && sa == 0) || (funct == 0x09U && rt == 0 && sa == 0);
    }
    if (operation == 0x10U && ((word >> 25U) & 1U) != 0) {
        return false;
    }
    if (operation == 0x10U || operation == 0x11U || operation == 0x12U) {
        return register_s(word) == 8U && (register_t(word) == 0 || register_t(word) == 1U);
    }
    return false;
}

bool is_return(std::uint32_t word) {
    return opcode(word) == 0 && (word & 63U) == 0x08U && register_s(word) == 31U && register_t(word) == 0 &&
           ((word >> 11U) & 31U) == 0 && ((word >> 6U) & 31U) == 0;
}

bool is_prologue(std::uint32_t word) {
    const auto immediate = static_cast<std::int32_t>(static_cast<std::int16_t>(word & 0xFFFFU));
    return opcode(word) == 0x09U && register_s(word) == 29U && register_t(word) == 29U && immediate < 0;
}

bool is_zero_base_memory(std::uint32_t word) {
    if (register_s(word) != 0) {
        return false;
    }
    switch (opcode(word)) {
    case 0x20:
    case 0x21:
    case 0x22:
    case 0x23:
    case 0x24:
    case 0x25:
    case 0x26:
    case 0x28:
    case 0x29:
    case 0x2A:
    case 0x2B:
    case 0x2E:
        return true;
    default:
        return false;
    }
}

struct CodeWord {
    std::uint32_t address = 0;
    std::uint32_t word = 0;
    bool delay_slot = false;
};

std::uint32_t call_target(const CodeWord& code) {
    const auto operation = opcode(code.word);
    if (operation == 0x03U) {
        return ((code.address + 4U) & 0xF0000000U) | ((code.word & 0x03FFFFFFU) << 2U);
    }
    if (operation == 0x01U && (register_t(code.word) == 0x10U || register_t(code.word) == 0x11U)) {
        const auto immediate = static_cast<std::int32_t>(static_cast<std::int16_t>(code.word & 0xFFFFU));
        return static_cast<std::uint32_t>(static_cast<std::int64_t>(code.address) + 4 +
                                          (static_cast<std::int64_t>(immediate) << 2));
    }
    return 0;
}

std::size_t word_index(std::uint32_t text_address, std::uint32_t address) {
    return (static_cast<std::size_t>(address) - text_address) / 4U;
}

std::uint32_t function_limit(const std::vector<CodeWord>& words, std::size_t from, std::size_t until, std::uint32_t limit) {
    std::uint32_t last_return = 0;
    bool found = false;
    for (std::size_t index = from; index < until; ++index) {
        if (!words[index].delay_slot && is_return(words[index].word)) {
            last_return = words[index].address + 8U;
            found = true;
        }
    }
    if (!found || last_return > limit) {
        return limit;
    }
    return last_return;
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

Result<std::vector<PsxFunction>> find_psx_functions(std::span<const std::uint8_t> exe) {
    const auto layout_result = inspect_psx_code(exe);
    if (!layout_result) {
        return layout_result.error();
    }
    const auto& layout = layout_result.value();
    std::vector<PsxFunction> functions;
    if (!layout.found_text) {
        return functions;
    }
    const auto text_address = payload_address(layout.load_addr, layout.text_begin);
    const auto text_limit = payload_address(layout.load_addr, layout.text_end);
    std::vector<CodeWord> words;
    words.reserve((layout.text_end - layout.text_begin) / 4U);
    for (std::size_t offset = layout.text_begin; offset + 4U <= layout.text_end; offset += 4U) {
        CodeWord code;
        code.address = payload_address(layout.load_addr, offset);
        code.word = read_word(exe, offset);
        words.push_back(code);
    }
    if (words.empty()) {
        return functions;
    }
    for (std::size_t index = 0; index + 1U < words.size(); ++index) {
        if (has_delay_slot(words[index].word)) {
            words[index + 1U].delay_slot = true;
        }
    }

    const auto in_text = [&](std::uint32_t address) {
        return address >= text_address && address < text_limit && ((address - text_address) % 4U) == 0;
    };
    std::set<std::uint32_t> starts;
    if (in_text(layout.entry)) {
        starts.insert(layout.entry);
    }
    for (const auto& code : words) {
        if (!code.delay_slot && is_prologue(code.word)) {
            starts.insert(code.address);
        }
        const auto target = call_target(code);
        if (target != 0 && in_text(target)) {
            starts.insert(target);
        }
    }

    bool grew = true;
    while (grew) {
        grew = false;
        const std::vector<std::uint32_t> ordered(starts.begin(), starts.end());
        for (std::size_t index = 0; index < ordered.size(); ++index) {
            const auto limit = index + 1U < ordered.size() ? ordered[index + 1U] : text_limit;
            const auto from = word_index(text_address, ordered[index]);
            const auto until = word_index(text_address, limit);
            const auto end = function_limit(words, from, until, limit);
            if (end >= limit) {
                continue;
            }
            bool returns = false;
            std::uint32_t candidate = 0;
            bool found_candidate = false;
            for (std::size_t word_at = word_index(text_address, end); word_at < until; ++word_at) {
                if (!words[word_at].delay_slot && is_return(words[word_at].word)) {
                    returns = true;
                }
                if (!found_candidate && words[word_at].word != 0 && !words[word_at].delay_slot &&
                    !is_zero_base_memory(words[word_at].word)) {
                    candidate = words[word_at].address;
                    found_candidate = true;
                }
            }
            if (found_candidate && returns && candidate < limit && !starts.contains(candidate)) {
                bool returns_after = false;
                for (std::size_t word_at = word_index(text_address, candidate); word_at < until; ++word_at) {
                    if (!words[word_at].delay_slot && is_return(words[word_at].word)) {
                        returns_after = true;
                        break;
                    }
                }
                if (returns_after) {
                    starts.insert(candidate);
                    grew = true;
                    break;
                }
            }
        }
    }

    const std::vector<std::uint32_t> ordered(starts.begin(), starts.end());
    functions.reserve(ordered.size());
    for (std::size_t index = 0; index < ordered.size(); ++index) {
        const auto address = ordered[index];
        const auto limit = index + 1U < ordered.size() ? ordered[index + 1U] : text_limit;
        const auto end = function_limit(words, word_index(text_address, address), word_index(text_address, limit), limit);
        if (end <= address) {
            continue;
        }
        PsxFunction function;
        function.address = address;
        function.size = end - address;
        if (address == layout.entry) {
            function.name = fmt::format("entry_{:08X}", address);
        } else {
            function.name = fmt::format("func_{:08X}", address);
        }
        functions.push_back(std::move(function));
    }
    return functions;
}

Result<PsxCodeLayout> write_psx_disassembly(const std::filesystem::path& directory, std::span<const std::uint8_t> exe) {
    const auto layout_result = inspect_psx_code(exe);
    if (!layout_result) {
        return layout_result.error();
    }
    auto layout = layout_result.value();
    const auto functions_result = find_psx_functions(exe);
    if (!functions_result) {
        return functions_result.error();
    }
    const auto& functions = functions_result.value();
    layout.function_count = static_cast<std::uint32_t>(functions.size());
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
        std::size_t function_at = 0;
        for (std::size_t offset = text_begin; offset + 4U <= text_end; offset += 4U) {
            const auto address = payload_address(layout.load_addr, offset);
            const auto word = read_word(exe, offset);
            while (function_at < functions.size() && functions[function_at].address < address) {
                ++function_at;
            }
            if (function_at < functions.size() && functions[function_at].address == address) {
                out << functions[function_at].name << ":\n";
            }
            const auto decoded = disassemble_mips(word, address);
            out << fmt::format("    /* {:X} {:08X} {:08X} */  {}\n", offset, address, word, decoded.text);
        }
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "functions.txt"); !opened) {
            return opened.error();
        }
        for (const auto& function : functions) {
            out << fmt::format("{:08X} {:08X} {}\n", function.address, function.size, function.name);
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
