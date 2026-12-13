#include "psd/psx_disasm.hpp"

#include "psd/mips.hpp"
#include "psd/psx_exe.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <fstream>
#include <optional>
#include <set>
#include <string>
#include <utility>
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

std::uint32_t payload_address(std::uint32_t load_addr, std::size_t file_offset, std::uint32_t header_size) {
    return load_addr + static_cast<std::uint32_t>(file_offset - header_size);
}

struct TextSpan {
    bool found = false;
    std::uint32_t begin = 0;
    std::uint32_t end = 0;
};

TextSpan find_text_span(std::span<const std::uint8_t> bytes, std::uint32_t header_size) {
    TextSpan span;
    if (bytes.size() < static_cast<std::size_t>(header_size) + 4U) {
        return span;
    }
    const auto count = (bytes.size() - header_size) / 4U;
    int changes = 0;
    int valid = 0;
    bool in_text = false;
    std::string previous;
    for (std::size_t index = 0; index < count; ++index) {
        const auto offset = header_size + static_cast<std::uint32_t>(index * 4U);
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
            span.begin = header_size + static_cast<std::uint32_t>(start_index * 4U);
        }
        previous = decoded.opcode;
    }
    if (!in_text) {
        return span;
    }
    if (span.end == 0) {
        span.end = header_size + static_cast<std::uint32_t>(count * 4U);
    }
    span.found = span.end > span.begin;
    return span;
}

TextSpan find_longest_text_span(std::span<const std::uint8_t> bytes, std::uint32_t header_size) {
    TextSpan best;
    if (bytes.size() < static_cast<std::size_t>(header_size) + 4U) {
        return best;
    }
    const auto count = (bytes.size() - header_size) / 4U;
    int changes = 0;
    int valid = 0;
    bool in_text = false;
    std::uint32_t run_begin = 0;
    std::string previous;
    const auto close_run = [&](std::uint32_t run_end) {
        if (run_end > run_begin && (!best.found || run_end - run_begin > best.end - best.begin)) {
            best.begin = run_begin;
            best.end = run_end;
            best.found = true;
        }
        in_text = false;
        changes = 0;
        valid = 0;
        previous.clear();
    };
    for (std::size_t index = 0; index < count; ++index) {
        const auto offset = header_size + static_cast<std::uint32_t>(index * 4U);
        const auto decoded = disassemble_mips(read_word(bytes, offset), 0);
        if (in_text) {
            if (!decoded.text_like) {
                close_run(offset);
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
            run_begin = header_size + static_cast<std::uint32_t>(start_index * 4U);
        }
        previous = decoded.opcode;
    }
    if (in_text) {
        close_run(header_size + static_cast<std::uint32_t>(count * 4U));
    }
    return best;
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

bool is_jump_register(std::uint32_t word) {
    return opcode(word) == 0 && (word & 63U) == 0x08U && register_t(word) == 0 && ((word >> 11U) & 31U) == 0 &&
           ((word >> 6U) & 31U) == 0;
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

bool is_conditional_branch(std::uint32_t word) {
    const auto operation = opcode(word);
    if (operation == 0x04U || operation == 0x05U) {
        return true;
    }
    if ((operation == 0x06U || operation == 0x07U) && register_t(word) == 0) {
        return true;
    }
    if (operation == 0x01U) {
        const auto kind = register_t(word);
        return kind == 0x00U || kind == 0x01U;
    }
    return false;
}

std::uint32_t branch_target_address(const CodeWord& code) {
    if (!is_conditional_branch(code.word)) {
        return 0;
    }
    const auto immediate = static_cast<std::int32_t>(static_cast<std::int16_t>(code.word & 0xFFFFU));
    return static_cast<std::uint32_t>(static_cast<std::int64_t>(code.address) + 4 + (static_cast<std::int64_t>(immediate) << 2));
}

std::int32_t sign_extend_16(std::uint32_t word) {
    return static_cast<std::int32_t>(static_cast<std::int16_t>(word & 0xFFFFU));
}

bool read_mapped_word(std::span<const std::uint8_t> exe,
                      std::uint32_t load_addr,
                      std::uint32_t address,
                      std::uint32_t& value,
                      std::uint32_t header_size) {
    if (address < load_addr) {
        return false;
    }
    const auto offset = static_cast<std::uint64_t>(address - load_addr) + header_size;
    if (offset + 4U > exe.size()) {
        return false;
    }
    value = read_word(exe, static_cast<std::size_t>(offset));
    return true;
}

struct RegValue {
    bool known = false;
    std::uint32_t value = 0;
};

void clear_caller_saved(RegValue regs[32]) {
    for (int index = 1; index <= 15; ++index) {
        regs[index].known = false;
    }
    regs[24].known = false;
    regs[25].known = false;
    regs[31].known = false;
}

void clear_registers(RegValue regs[32]) {
    for (int index = 1; index < 32; ++index) {
        regs[index].known = false;
    }
}

void write_register(RegValue regs[32], std::uint32_t index, bool known, std::uint32_t value) {
    if (index == 0 || index >= 32U) {
        return;
    }
    regs[index].known = known;
    regs[index].value = value;
}

void track_register(RegValue regs[32],
                    std::uint32_t word,
                    std::span<const std::uint8_t> exe,
                    std::uint32_t load_addr,
                    std::uint32_t header_size) {
    const auto operation = opcode(word);
    const auto source = register_s(word);
    const auto target = register_t(word);
    const auto immediate = static_cast<std::uint32_t>(sign_extend_16(word));
    if (operation == 0x0FU && source == 0) {
        write_register(regs, target, true, (word & 0xFFFFU) << 16U);
        return;
    }
    if (operation == 0x09U || operation == 0x08U) {
        if (source == 0) {
            write_register(regs, target, true, immediate);
        } else if (regs[source].known) {
            write_register(regs, target, true, regs[source].value + immediate);
        } else {
            write_register(regs, target, false, 0);
        }
        return;
    }
    if (operation == 0x0DU || operation == 0x0CU || operation == 0x0EU) {
        const auto mask = word & 0xFFFFU;
        if (source == 0) {
            write_register(regs, target, true, operation == 0x0CU ? 0 : mask);
        } else if (regs[source].known) {
            std::uint32_t value = regs[source].value;
            if (operation == 0x0CU) {
                value &= mask;
            } else if (operation == 0x0DU) {
                value |= mask;
            } else {
                value ^= mask;
            }
            write_register(regs, target, true, value);
        } else {
            write_register(regs, target, false, 0);
        }
        return;
    }
    if (operation == 0x23U) {
        std::uint32_t loaded = 0;
        const auto address = (source == 0 ? 0 : regs[source].value) + immediate;
        if ((source == 0 || regs[source].known) && read_mapped_word(exe, load_addr, address, loaded, header_size)) {
            write_register(regs, target, true, loaded);
        } else {
            write_register(regs, target, false, 0);
        }
        return;
    }
    if (operation >= 0x20U && operation <= 0x26U) {
        write_register(regs, target, false, 0);
        return;
    }
    if (operation == 0x00U) {
        const auto funct = word & 63U;
        const auto dest = (word >> 11U) & 31U;
        if (funct == 0x21U || funct == 0x20U || funct == 0x25U || funct == 0x24U) {
            if (regs[source].known && regs[target].known) {
                std::uint32_t value = 0;
                if (funct == 0x21U || funct == 0x20U) {
                    value = regs[source].value + regs[target].value;
                } else if (funct == 0x25U) {
                    value = regs[source].value | regs[target].value;
                } else {
                    value = regs[source].value & regs[target].value;
                }
                write_register(regs, dest, true, value);
            } else if ((funct == 0x25U || funct == 0x24U) && (source == 0 || target == 0)) {
                const auto known_source = source == 0 ? target : source;
                write_register(regs, dest, regs[known_source].known, regs[known_source].value);
            } else {
                write_register(regs, dest, false, 0);
            }
            return;
        }
        if (funct == 0x08U || funct == 0x18U || funct == 0x19U || funct == 0x1AU || funct == 0x1BU || funct == 0x0CU || funct == 0x0DU) {
            return;
        }
        if (dest != 0) {
            write_register(regs, dest, false, 0);
        }
        return;
    }
    if (operation == 0x02U || operation == 0x03U || is_conditional_branch(word) || operation == 0x06U || operation == 0x07U ||
        operation == 0x01U) {
        return;
    }
    if (word != 0) {
        clear_caller_saved(regs);
    }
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
                 bool in_payload,
                 std::uint32_t header_size) {
    auto offset = begin;
    while (offset + 4U <= end) {
        const auto word = read_word(bytes, offset);
        const auto address = in_payload ? payload_address(load_addr, offset, header_size) : static_cast<std::uint32_t>(offset);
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

struct SymbolLabel {
    std::uint32_t address = 0;
    std::string name;
};

bool covered_by_function(std::span<const PsxFunction> functions, std::uint32_t address) {
    const auto it = std::upper_bound(functions.begin(), functions.end(), address,
                                      [](std::uint32_t value, const PsxFunction& function) { return value < function.address; });
    if (it == functions.begin()) {
        return false;
    }
    const auto& function = *std::prev(it);
    return address >= function.address && address < function.address + function.size;
}

std::uint32_t string_extent(std::span<const std::uint8_t> exe,
                          std::uint32_t load_addr,
                          std::uint32_t address,
                          std::uint32_t image_end,
                          std::uint32_t header_size) {
    if (address < load_addr || address >= image_end) {
        return 0;
    }
    const auto origin = static_cast<std::size_t>(header_size) + (address - load_addr);
    std::uint32_t chars = 0;
    std::uint32_t count = 0;
    while (address + count < image_end) {
        const auto byte = exe[origin + count];
        if (byte == 0) {
            if (chars < 4U) {
                return 0;
            }
            ++count;
            while (address + count < image_end && ((address + count) % 4U) != 0 && exe[origin + count] == 0) {
                ++count;
            }
            return count;
        }
        const auto printable = byte >= 0x20U && byte <= 0x7EU;
        const auto whitespace = byte == '\n' || byte == '\r' || byte == '\t';
        if (!printable && !whitespace) {
            return 0;
        }
        if (printable) {
            ++chars;
        }
        ++count;
    }
    return 0;
}

bool pointer_word(std::span<const std::uint8_t> exe,
                  std::uint32_t load_addr,
                  std::uint32_t image_end,
                  std::uint32_t address,
                  std::uint32_t header_size) {
    if ((address % 4U) != 0 || address < load_addr || static_cast<std::uint64_t>(address) + 4U > image_end) {
        return false;
    }
    const auto word = read_word(exe, static_cast<std::size_t>(header_size) + (address - load_addr));
    return word >= load_addr && word < image_end && (word % 4U) == 0;
}

bool writes_register(std::uint32_t word, std::uint32_t index) {
    const auto operation = opcode(word);
    if (operation == 0x0FU || operation == 0x08U || operation == 0x09U || operation == 0x0CU || operation == 0x0DU || operation == 0x0EU ||
        (operation >= 0x20U && operation <= 0x26U)) {
        return register_t(word) == index;
    }
    if (operation == 0x00U) {
        const auto funct = word & 63U;
        if (funct == 0x08U || funct == 0x0CU || funct == 0x0DU) {
            return false;
        }
        return ((word >> 11U) & 31U) == index && index != 0;
    }
    return false;
}

void write_labeled(std::ostream& out,
                   std::span<const std::uint8_t> bytes,
                   std::size_t begin,
                   std::size_t end,
                   std::uint32_t load_addr,
                   const std::vector<SymbolLabel>& labels,
                   std::size_t& label_at,
                   bool disassemble,
                   std::uint32_t header_size) {
    auto offset = begin;
    while (offset < end) {
        const auto address = payload_address(load_addr, offset, header_size);
        while (label_at < labels.size() && labels[label_at].address < address) {
            ++label_at;
        }
        while (label_at < labels.size() && labels[label_at].address == address) {
            out << labels[label_at].name << ":\n";
            ++label_at;
        }
        auto word_ok = offset + 4U <= end && (address % 4U) == 0;
        if (word_ok) {
            for (std::size_t index = label_at; index < labels.size() && labels[index].address < address + 4U; ++index) {
                if (labels[index].address > address) {
                    word_ok = false;
                }
            }
        }
        if (word_ok) {
            const auto word = read_word(bytes, offset);
            if (disassemble) {
                const auto decoded = disassemble_mips(word, address);
                out << fmt::format("    /* {:X} {:08X} {:08X} */  {}\n", offset, address, word, decoded.text);
            } else {
                out << fmt::format("    /* {:X} {:08X} {:08X} */  .word 0x{:08X}\n", offset, address, word, word);
            }
            offset += 4U;
            continue;
        }
        out << fmt::format("    .byte 0x{:02X}\n", bytes[offset]);
        ++offset;
    }
}

}  // namespace

Result<PsxCodeLayout> inspect_psx_code(std::span<const std::uint8_t> exe, std::optional<std::uint32_t> raw_load) {
    PsxCodeLayout layout;
    if (raw_load) {
        layout.header_size = 0;
        layout.load_addr = raw_load.value();
        layout.entry = 0;
    } else {
        const auto header = parse_psx_exe_header(exe);
        if (!header) {
            return header.error();
        }
        layout.header_size = kHeaderSize;
        layout.load_addr = header.value().load_addr;
        layout.entry = header.value().initial_pc;
    }
    const auto span = layout.header_size == 0 ? find_longest_text_span(exe, layout.header_size)
                                              : find_text_span(exe, layout.header_size);
    layout.found_text = span.found;
    layout.text_begin = span.begin;
    layout.text_end = span.end;
    if (span.found && layout.entry >= layout.load_addr) {
        const auto delta = layout.entry - layout.load_addr;
        const auto file_offset = layout.header_size + delta;
        if (delta % 4U == 0 && static_cast<std::size_t>(file_offset) + 4U <= exe.size()) {
            layout.gp = find_gp(exe, file_offset);
        }
    }
    return layout;
}

Result<std::vector<PsxFunction>> find_psx_functions(std::span<const std::uint8_t> exe, std::optional<std::uint32_t> raw_load) {
    const auto layout_result = inspect_psx_code(exe, raw_load);
    if (!layout_result) {
        return layout_result.error();
    }
    const auto& layout = layout_result.value();
    std::vector<PsxFunction> functions;
    if (!layout.found_text) {
        return functions;
    }
    const auto text_address = payload_address(layout.load_addr, layout.text_begin, layout.header_size);
    const auto text_limit = payload_address(layout.load_addr, layout.text_end, layout.header_size);
    std::vector<CodeWord> words;
    words.reserve((layout.text_end - layout.text_begin) / 4U);
    for (std::size_t offset = layout.text_begin; offset + 4U <= layout.text_end; offset += 4U) {
        CodeWord code;
        code.address = payload_address(layout.load_addr, offset, layout.header_size);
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
    std::vector<int> covered(words.size(), 0);
    for (std::size_t index = 0; index < words.size(); ++index) {
        const auto target = branch_target_address(words[index]);
        if (target <= words[index].address || !in_text(target)) {
            continue;
        }
        const auto begin = index + 1U;
        const auto end = word_index(text_address, target);
        if (begin <= end && end < words.size()) {
            ++covered[begin];
            if (end + 1U < covered.size()) {
                --covered[end + 1U];
            }
        }
    }
    for (std::size_t index = 1; index < covered.size(); ++index) {
        covered[index] += covered[index - 1U];
    }

    std::vector<bool> boundary(words.size(), false);
    bool next_boundary = true;
    bool prefix = true;
    bool return_delay = false;
    for (std::size_t index = 0; index < words.size(); ++index) {
        const auto word = words[index].word;
        const auto operation = opcode(word);
        const auto coprocessor = operation == 0x10U || operation == 0x11U || operation == 0x12U;
        const auto decoded = disassemble_mips(word, words[index].address);
        const auto data_word = word != 0 && !coprocessor && decoded.text.starts_with(".word");
        const auto padding = word == 0 || is_zero_base_memory(word) || data_word;
        if (prefix && padding) {
            continue;
        }
        if (prefix) {
            boundary[index] = true;
            prefix = false;
            next_boundary = false;
        } else if (next_boundary && !padding) {
            boundary[index] = true;
            next_boundary = false;
        } else if (next_boundary && padding) {
            continue;
        }
        if (data_word) {
            next_boundary = true;
            continue;
        }
        if (return_delay) {
            return_delay = false;
            next_boundary = true;
        } else if (!words[index].delay_slot && is_return(word)) {
            return_delay = true;
        }
    }

    RegValue registers[32];
    registers[0].known = true;
    std::set<std::uint32_t> call_targets;
    std::set<std::uint32_t> direct_calls;
    for (std::size_t index = 0; index < words.size(); ++index) {
        const auto& code = words[index];
        if (!code.delay_slot) {
            const auto direct = call_target(code);
            if (direct != 0 && in_text(direct)) {
                call_targets.insert(direct);
                direct_calls.insert(direct);
            }
            if (opcode(code.word) == 0x02U) {
                const auto target = ((code.address + 4U) & 0xF0000000U) | ((code.word & 0x03FFFFFFU) << 2U);
                if (in_text(target)) {
                    call_targets.insert(target);
                }
            }
            if (opcode(code.word) == 0 && (code.word & 63U) == 0x09U && register_t(code.word) == 0 &&
                ((code.word >> 6U) & 31U) == 0) {
                const auto source = register_s(code.word);
                if (registers[source].known && in_text(registers[source].value)) {
                    call_targets.insert(registers[source].value);
                    direct_calls.insert(registers[source].value);
                }
            }
        }
        track_register(registers, code.word, exe, layout.load_addr, layout.header_size);
        if (code.delay_slot) {
            continue;
        }
        if (opcode(code.word) == 0x03U || (opcode(code.word) == 0 && (code.word & 63U) == 0x09U)) {
            clear_caller_saved(registers);
        } else if (is_return(code.word) || opcode(code.word) == 0x02U) {
            clear_registers(registers);
        } else if (is_conditional_branch(code.word)) {
            clear_caller_saved(registers);
        }
    }

    std::vector<std::size_t> cuts;
    for (std::size_t index = 0; index < words.size(); ++index) {
        if (boundary[index] && covered[index] == 0) {
            cuts.push_back(index);
        }
    }
    std::set<std::uint32_t> starts;
    if (in_text(layout.entry)) {
        starts.insert(layout.entry);
    }
    for (std::size_t cut = 0; cut < cuts.size(); ++cut) {
        const auto index = cuts[cut];
        const auto address = words[index].address;
        const auto until = cut + 1U < cuts.size() ? cuts[cut + 1U] : words.size();
        if (call_targets.contains(address) || address == layout.entry) {
            starts.insert(address);
            continue;
        }
        bool body = false;
        const auto window = cut == 0 && until - index > 12U ? index + 12U : until;
        for (std::size_t word_at = index; word_at < window; ++word_at) {
            if (is_prologue(words[word_at].word) || (!words[word_at].delay_slot && is_return(words[word_at].word))) {
                body = true;
                break;
            }
        }
        if (body) {
            starts.insert(address);
        }
    }
    for (const auto target : direct_calls) {
        if (!in_text(target)) {
            continue;
        }
        const auto index = word_index(text_address, target);
        if (index >= words.size() || covered[index] != 0 || words[index].delay_slot) {
            continue;
        }
        auto cursor = index;
        auto skipped = 0;
        while (cursor > 0 && words[cursor - 1U].word == 0 && skipped < 4) {
            --cursor;
            ++skipped;
        }
        const auto after_jump = (cursor > 0 && is_jump_register(words[cursor - 1U].word)) ||
                                (cursor > 1U && words[cursor - 1U].delay_slot && is_jump_register(words[cursor - 2U].word));
        if (boundary[index] || after_jump) {
            starts.insert(target);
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

Result<std::vector<PsxData>> find_psx_data(std::span<const std::uint8_t> exe,
                                            std::span<const PsxFunction> functions,
                                            std::optional<std::uint32_t> raw_load) {
    const auto layout_result = inspect_psx_code(exe, raw_load);
    if (!layout_result) {
        return layout_result.error();
    }
    std::vector<PsxData> data;
    const auto header_size = layout_result.value().header_size;
    if (exe.size() <= header_size) {
        return data;
    }
    const auto load_addr = layout_result.value().load_addr;
    const auto image_end = load_addr + static_cast<std::uint32_t>(exe.size() - header_size);
    std::vector<PsxFunction> ordered(functions.begin(), functions.end());
    std::sort(ordered.begin(), ordered.end(), [](const PsxFunction& left, const PsxFunction& right) { return left.address < right.address; });
    const auto inside = [&](std::uint32_t address) { return covered_by_function(ordered, address); };

    std::set<std::uint32_t> bounds;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> strings;
    for (std::uint32_t address = load_addr; address < image_end;) {
        if (inside(address)) {
            ++address;
            continue;
        }
        const auto extent = string_extent(exe, load_addr, address, image_end, header_size);
        if (extent >= 5U && !inside(address)) {
            auto clipped = address + extent;
            for (const auto& function : ordered) {
                if (function.address > address && function.address < clipped) {
                    clipped = function.address;
                }
            }
            if (clipped > address) {
                strings.emplace_back(address, clipped);
                bounds.insert(address);
                address = clipped;
                continue;
            }
        }
        ++address;
    }
    const auto in_string = [&](std::uint32_t address) {
        const auto it = std::upper_bound(strings.begin(), strings.end(), address,
                                          [](std::uint32_t value, const std::pair<std::uint32_t, std::uint32_t>& range) {
                                              return value < range.first;
                                          });
        if (it == strings.begin()) {
            return false;
        }
        const auto& range = *std::prev(it);
        return address >= range.first && address < range.second;
    };
    for (std::uint32_t address = load_addr; address + 4U <= image_end; address += 4U) {
        if (inside(address) || in_string(address) || !pointer_word(exe, load_addr, image_end, address, header_size)) {
            continue;
        }
        const auto previous = address - 4U;
        if (address > load_addr && !inside(previous) && pointer_word(exe, load_addr, image_end, previous, header_size)) {
            continue;
        }
        bounds.insert(address);
    }
    if (layout_result.value().found_text) {
        const auto text_address = payload_address(load_addr, layout_result.value().text_begin, header_size);
        const auto text_limit = payload_address(load_addr, layout_result.value().text_end, header_size);
        if (text_address > load_addr && text_address < image_end && !inside(text_address)) {
            bounds.insert(text_address);
        }
        if (text_limit > load_addr && text_limit < image_end && !inside(text_limit)) {
            bounds.insert(text_limit);
        }
        const auto count = (layout_result.value().text_end - layout_result.value().text_begin) / 4U;
        std::vector<std::uint32_t> words(count);
        std::vector<std::uint32_t> addresses(count);
        for (std::uint32_t index = 0; index < count; ++index) {
            const auto offset = layout_result.value().text_begin + index * 4U;
            words[index] = read_word(exe, offset);
            addresses[index] = payload_address(load_addr, offset, header_size);
        }
        const auto add_ref = [&](std::uint32_t address) {
            if (address >= load_addr && address < image_end && !inside(address)) {
                bounds.insert(address);
            }
        };
        const auto gp = layout_result.value().gp;
        for (std::uint32_t index = 0; index < count; ++index) {
            const auto word = words[index];
            const auto operation = opcode(word);
            if (gp != 0 && register_s(word) == 28U &&
                (operation == 0x08U || operation == 0x09U || (operation >= 0x20U && operation <= 0x2BU))) {
                add_ref(static_cast<std::uint32_t>(static_cast<std::int64_t>(gp) + sign_extend_16(word)));
            }
            if (operation != 0x0FU || register_s(word) != 0) {
                continue;
            }
            const auto target = register_t(word);
            const auto high = (word & 0xFFFFU) << 16U;
            const auto last = std::min(index + 8U, count - 1U);
            for (std::uint32_t follow = index + 1U; follow <= last; ++follow) {
                const auto next = words[follow];
                const auto next_op = opcode(next);
                const auto used = register_s(next) == target &&
                                  (next_op == 0x08U || next_op == 0x09U || next_op == 0x0DU || (next_op >= 0x20U && next_op <= 0x2BU));
                if (used) {
                    add_ref(static_cast<std::uint32_t>(static_cast<std::int64_t>(high) + sign_extend_16(next)));
                    break;
                }
                if (writes_register(next, target)) {
                    break;
                }
            }
        }
    }

    std::uint32_t address = load_addr;
    std::size_t function_at = 0;
    while (address < image_end) {
        while (function_at < ordered.size() && ordered[function_at].address + ordered[function_at].size <= address) {
            ++function_at;
        }
        if (function_at < ordered.size() && address >= ordered[function_at].address &&
            address < ordered[function_at].address + ordered[function_at].size) {
            address = ordered[function_at].address + ordered[function_at].size;
            continue;
        }
        auto limit = image_end;
        if (function_at < ordered.size() && ordered[function_at].address > address && ordered[function_at].address < limit) {
            limit = ordered[function_at].address;
        }
        const auto bound = bounds.upper_bound(address);
        if (bound != bounds.end() && *bound < limit) {
            limit = *bound;
        }
        const auto extent = string_extent(exe, load_addr, address, image_end, header_size);
        const auto is_string = extent >= 5U;
        std::uint32_t symbol_end = limit;
        if (is_string) {
            symbol_end = std::min(address + extent, limit);
        } else if (pointer_word(exe, load_addr, image_end, address, header_size)) {
            symbol_end = address;
            while (symbol_end + 4U <= limit && pointer_word(exe, load_addr, image_end, symbol_end, header_size)) {
                if (symbol_end != address && bounds.contains(symbol_end)) {
                    break;
                }
                symbol_end += 4U;
            }
            if (symbol_end + 4U <= limit && !bounds.contains(symbol_end)) {
                const auto word = read_word(exe, static_cast<std::size_t>(header_size) + (symbol_end - load_addr));
                if (word == 0) {
                    symbol_end += 4U;
                }
            }
        }
        if (symbol_end <= address) {
            symbol_end = std::min(address + 1U, image_end);
        }
        PsxData symbol;
        symbol.address = address;
        symbol.size = symbol_end - address;
        if (is_string) {
            symbol.name = fmt::format("str_{:08X}", address);
        } else {
            symbol.name = fmt::format("data_{:08X}", address);
        }
        data.push_back(std::move(symbol));
        address = symbol_end;
    }
    return data;
}

Result<PsxCodeLayout> write_psx_disassembly(const std::filesystem::path& directory,
                                           std::span<const std::uint8_t> exe,
                                           std::optional<std::uint32_t> raw_load) {
    const auto layout_result = inspect_psx_code(exe, raw_load);
    if (!layout_result) {
        return layout_result.error();
    }
    auto layout = layout_result.value();
    const auto functions_result = find_psx_functions(exe, raw_load);
    if (!functions_result) {
        return functions_result.error();
    }
    const auto& functions = functions_result.value();
    const auto data_result = find_psx_data(exe, functions, raw_load);
    if (!data_result) {
        return data_result.error();
    }
    const auto& data = data_result.value();
    layout.function_count = static_cast<std::uint32_t>(functions.size());
    layout.data_count = static_cast<std::uint32_t>(data.size());
    std::vector<SymbolLabel> labels;
    labels.reserve(functions.size() + data.size());
    for (const auto& function : functions) {
        labels.push_back(SymbolLabel{function.address, function.name});
    }
    for (const auto& symbol : data) {
        labels.push_back(SymbolLabel{symbol.address, symbol.name});
    }
    std::sort(labels.begin(), labels.end(), [](const SymbolLabel& left, const SymbolLabel& right) {
        return left.address < right.address || (left.address == right.address && left.name < right.name);
    });
    std::size_t label_at = 0;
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
        write_words(out, exe, 0, layout.header_size, layout.load_addr, false, layout.header_size);
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "rodata.s"); !opened) {
            return opened.error();
        }
        out << ".section .rodata, \"a\"\n\n";
        write_labeled(out, exe, layout.header_size, text_begin, layout.load_addr, labels, label_at, false, layout.header_size);
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "text.s"); !opened) {
            return opened.error();
        }
        out << ".set noreorder\n.set nomacro\n.set noat\n.section .text, \"ax\"\n\n";
        write_labeled(out, exe, text_begin, text_end, layout.load_addr, labels, label_at, true, layout.header_size);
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
        if (auto opened = open_text(out, directory / "data.txt"); !opened) {
            return opened.error();
        }
        for (const auto& symbol : data) {
            out << fmt::format("{:08X} {:08X} {}\n", symbol.address, symbol.size, symbol.name);
        }
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "data.s"); !opened) {
            return opened.error();
        }
        out << ".section .data, \"wa\"\n\n";
        write_labeled(out, exe, text_end, payload_end, layout.load_addr, labels, label_at, false, layout.header_size);
    }
    {
        std::ofstream out;
        if (auto opened = open_text(out, directory / "executable.ld"); !opened) {
            return opened.error();
        }
        if (layout.header_size == 0) {
            out << fmt::format(
                "SECTIONS\n"
                "{{\n"
                "    .payload 0x{load:08X} : AT(0) SUBALIGN(2)\n"
                "    {{\n"
                "        *(.header)\n"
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
        } else {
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
    }
    return layout;
}

}  // namespace psd
