#include "psd/exe_diff.hpp"

#include "psd/mips.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cmath>
#include <optional>
#include <utility>

namespace psd {
namespace {

struct NormalizedReloc {
    PsyqRelocKind kind = PsyqRelocKind::Other;
    std::uint8_t type = 0;
    bool local_section = false;
    std::string target;
    std::int64_t offset = 0;
};

struct Insn {
    std::uint32_t offset = 0;
    std::uint32_t word = 0;
    bool tail = false;
    std::vector<std::uint8_t> tail_bytes;
    std::string opcode;
    std::string text;
    std::vector<PsyqRelocation> relocs;
    std::vector<NormalizedReloc> norm_relocs;
};

enum class EditKind { Equal, Delete, Insert };

struct Edit {
    EditKind kind = EditKind::Equal;
    std::size_t left = 0;
    std::size_t right = 0;
};

bool same_relocs(const Insn& left, const Insn& right) {
    if (left.norm_relocs.size() != right.norm_relocs.size()) {
        return false;
    }
    for (std::size_t index = 0; index < left.norm_relocs.size(); ++index) {
        const auto& a = left.norm_relocs[index];
        const auto& b = right.norm_relocs[index];
        if (a.kind != b.kind || a.type != b.type || a.local_section != b.local_section || a.target != b.target ||
            a.offset != b.offset) {
            return false;
        }
    }
    return true;
}

void narrow_mask(std::uint32_t& mask, const Insn& insn);

bool insn_equal(const Insn& left, const Insn& right) {
    if (left.tail != right.tail || !same_relocs(left, right)) {
        return false;
    }
    if (left.tail) {
        return left.tail_bytes == right.tail_bytes;
    }
    if (left.relocs.empty()) {
        return left.word == right.word;
    }
    std::uint32_t mask = 0xFFFFFFFFU;
    narrow_mask(mask, left);
    narrow_mask(mask, right);
    return (left.word & mask) == (right.word & mask);
}

bool has_word_reloc(const Insn& insn) {
    for (const auto& reloc : insn.relocs) {
        if (reloc.kind == PsyqRelocKind::Word) {
            return true;
        }
    }
    return false;
}

void narrow_mask(std::uint32_t& mask, const Insn& insn) {
    for (const auto& reloc : insn.relocs) {
        if (reloc.kind == PsyqRelocKind::Jump) {
            mask &= 0xFC000000U;
        } else if (reloc.kind == PsyqRelocKind::Word) {
            mask = 0U;
        } else {
            mask &= 0xFFFF0000U;
        }
    }
}

bool same_operation(const Insn& left, const Insn& right) {
    if (left.tail || right.tail) {
        return left.tail && right.tail && left.opcode == right.opcode && left.tail_bytes.size() == right.tail_bytes.size();
    }
    if (left.opcode != right.opcode && !(has_word_reloc(left) && has_word_reloc(right))) {
        return false;
    }
    std::uint32_t mask = 0xFFFFFFFFU;
    narrow_mask(mask, left);
    narrow_mask(mask, right);
    return (left.word & mask) == (right.word & mask);
}

ObjDiffKind classify(const Insn& left, const Insn& right) {
    if (insn_equal(left, right)) {
        return ObjDiffKind::Equal;
    }
    if (same_operation(left, right) && !same_relocs(left, right)) {
        return ObjDiffKind::Reloc;
    }
    return ObjDiffKind::Instruction;
}

std::uint32_t read_word(const std::vector<std::uint8_t>& bytes, std::uint32_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

std::vector<PsyqRelocation> relocs_covering(const PsyqSection& section, std::uint32_t begin, std::uint32_t end) {
    std::vector<PsyqRelocation> found;
    for (const auto& reloc : section.relocs) {
        if (reloc.offset >= begin && reloc.offset < end) {
            found.push_back(reloc);
        }
    }
    std::sort(found.begin(), found.end(), [](const PsyqRelocation& left, const PsyqRelocation& right) {
        if (left.offset != right.offset) {
            return left.offset < right.offset;
        }
        if (left.type != right.type) {
            return left.type < right.type;
        }
        if (left.symbol != right.symbol) {
            return left.symbol < right.symbol;
        }
        return left.addend < right.addend;
    });
    return found;
}

void add_space(std::vector<Insn>& insns, std::uint32_t offset, std::uint32_t size) {
    if (size == 0U) {
        return;
    }
    Insn insn;
    insn.offset = offset;
    insn.word = size;
    insn.opcode = ".space";
    insn.text = fmt::format(".space 0x{:X}", size);
    insns.push_back(std::move(insn));
}

NormalizedReloc normalize_reloc(const PsyqObject& object, const PsyqSection& current_section, std::uint32_t span_begin,
                                const PsyqRelocation& reloc) {
    NormalizedReloc out;
    out.kind = reloc.kind;
    out.type = reloc.type;
    const auto current_sec_name = canonical_section_name(current_section.name);

    const PsyqSymbol* defined_match = nullptr;
    for (const auto& sym : object.symbols) {
        if (!sym.defined || sym.name != reloc.symbol) {
            continue;
        }
        if (defined_match == nullptr || (defined_match->local && !sym.local)) {
            defined_match = &sym;
        }
    }
    if (defined_match != nullptr) {
        for (const auto& sec : object.sections) {
            if (sec.id == defined_match->section_id) {
                out.local_section = true;
                out.target = canonical_section_name(sec.name);
                out.offset = static_cast<std::int64_t>(defined_match->value) + reloc.addend;
                if (out.target == current_sec_name) {
                    out.offset -= static_cast<std::int64_t>(span_begin);
                }
                return out;
            }
        }
    }
    for (const auto& sec : object.sections) {
        if (sec.name == reloc.symbol || canonical_section_name(sec.name) == reloc.symbol) {
            out.local_section = true;
            out.target = canonical_section_name(sec.name);
            out.offset = reloc.addend;
            if (out.target == current_sec_name) {
                out.offset -= static_cast<std::int64_t>(span_begin);
            }
            return out;
        }
    }
    out.local_section = false;
    out.target = reloc.symbol;
    out.offset = reloc.addend;
    return out;
}

std::vector<Insn> insns_between(const PsyqObject& object, const PsyqSection& section, std::uint32_t begin, std::uint32_t end) {
    std::vector<Insn> insns;
    const auto bytes = static_cast<std::uint32_t>(std::min<std::size_t>(section.bytes.size(), 0xFFFFFFFFU));
    if (begin >= end) {
        return insns;
    }
    if (begin >= bytes) {
        add_space(insns, begin, end - begin);
        return insns;
    }
    const auto stop = std::min(end, bytes);
    auto cursor = begin;
    while (cursor + 4U <= stop) {
        Insn insn;
        insn.offset = cursor;
        insn.word = read_word(section.bytes, cursor);
        const auto decoded = disassemble_mips(insn.word, cursor);
        insn.opcode = decoded.opcode;
        insn.text = decoded.text;
        insn.relocs = relocs_covering(section, cursor, cursor + 4U);
        insn.norm_relocs.reserve(insn.relocs.size());
        for (const auto& reloc : insn.relocs) {
            insn.norm_relocs.push_back(normalize_reloc(object, section, begin, reloc));
        }
        insns.push_back(std::move(insn));
        cursor += 4U;
    }
    if (cursor < stop) {
        Insn insn;
        insn.offset = cursor;
        insn.tail = true;
        insn.opcode = ".byte";
        insn.tail_bytes.assign(section.bytes.begin() + static_cast<std::ptrdiff_t>(cursor),
                               section.bytes.begin() + static_cast<std::ptrdiff_t>(stop));
        insn.text = ".byte";
        for (const auto byte : insn.tail_bytes) {
            insn.text += fmt::format(" 0x{:02X}", byte);
            insn.word = (insn.word << 8U) | byte;
        }
        insn.relocs = relocs_covering(section, cursor, stop);
        insn.norm_relocs.reserve(insn.relocs.size());
        for (const auto& reloc : insn.relocs) {
            insn.norm_relocs.push_back(normalize_reloc(object, section, begin, reloc));
        }
        insns.push_back(std::move(insn));
    }
    if (end > bytes) {
        add_space(insns, bytes, end - bytes);
    }
    return insns;
}

std::vector<Edit> sequential_diff(const std::vector<Insn>& left, const std::vector<Insn>& right) {
    std::vector<Edit> edits;
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < left.size() && j < right.size()) {
        if (insn_equal(left[i], right[j])) {
            edits.push_back(Edit{EditKind::Equal, i, j});
        } else {
            edits.push_back(Edit{EditKind::Delete, i, 0});
            edits.push_back(Edit{EditKind::Insert, 0, j});
        }
        ++i;
        ++j;
    }
    while (i < left.size()) {
        edits.push_back(Edit{EditKind::Delete, i, 0});
        ++i;
    }
    while (j < right.size()) {
        edits.push_back(Edit{EditKind::Insert, 0, j});
        ++j;
    }
    return edits;
}

bool read_v(const std::vector<int>& row, int index, int& value) {
    if (index < 0 || static_cast<std::size_t>(index) >= row.size()) {
        return false;
    }
    value = row[static_cast<std::size_t>(index)];
    return true;
}

std::optional<std::vector<Edit>> myers_diff(const std::vector<Insn>& left, const std::vector<Insn>& right) {
    const int n = static_cast<int>(left.size());
    const int m = static_cast<int>(right.size());
    if (n == 0 && m == 0) {
        return std::vector<Edit>{};
    }
    const int max = n + m;
    const int offset = max;
    std::vector<int> frontier(static_cast<std::size_t>(2 * max + 3), 0);
    std::vector<std::vector<int>> trace;
    trace.reserve(static_cast<std::size_t>(max + 1));
    for (int depth = 0; depth <= max; ++depth) {
        trace.push_back(frontier);
        for (int diagonal = -depth; diagonal <= depth; diagonal += 2) {
            int x = 0;
            const bool take_down = diagonal == -depth;
            int down = 0;
            int right_x = 0;
            if (!take_down) {
                if (!read_v(frontier, diagonal - 1 + offset, right_x)) {
                    return std::nullopt;
                }
            }
            if (diagonal != depth) {
                if (!read_v(frontier, diagonal + 1 + offset, down)) {
                    return std::nullopt;
                }
            }
            if (take_down || (diagonal != depth && right_x < down)) {
                x = down;
            } else {
                x = right_x + 1;
            }
            int y = x - diagonal;
            while (x < n && y >= 0 && y < m &&
                   insn_equal(left[static_cast<std::size_t>(x)], right[static_cast<std::size_t>(y)])) {
                ++x;
                ++y;
            }
            const int slot = diagonal + offset;
            if (!read_v(frontier, slot, down) && slot >= 0 && static_cast<std::size_t>(slot) < frontier.size()) {
                frontier[static_cast<std::size_t>(slot)] = x;
            } else if (slot >= 0 && static_cast<std::size_t>(slot) < frontier.size()) {
                frontier[static_cast<std::size_t>(slot)] = x;
            } else {
                return std::nullopt;
            }
            if (x >= n && y >= m) {
                std::vector<Edit> edits;
                int back_x = n;
                int back_y = m;
                for (int back = static_cast<int>(trace.size()) - 1; back >= 0; --back) {
                    const auto& row = trace[static_cast<std::size_t>(back)];
                    const int k = back_x - back_y;
                    int previous = 0;
                    int previous_down = 0;
                    int previous_right = 0;
                    const bool from_down = k == -back;
                    if (!from_down && !read_v(row, k - 1 + offset, previous_right)) {
                        return std::nullopt;
                    }
                    if (k != back && !read_v(row, k + 1 + offset, previous_down)) {
                        return std::nullopt;
                    }
                    if (from_down || (k != back && previous_right < previous_down)) {
                        previous = k + 1;
                    } else {
                        previous = k - 1;
                    }
                    int previous_x = 0;
                    if (!read_v(row, previous + offset, previous_x)) {
                        return std::nullopt;
                    }
                    const int previous_y = previous_x - previous;
                    while (back_x > previous_x && back_y > previous_y) {
                        --back_x;
                        --back_y;
                        if (back_x < 0 || back_y < 0) {
                            return std::nullopt;
                        }
                        edits.push_back(Edit{EditKind::Equal, static_cast<std::size_t>(back_x), static_cast<std::size_t>(back_y)});
                    }
                    if (back > 0) {
                        if (back_x == previous_x) {
                            --back_y;
                            if (back_y < 0) {
                                return std::nullopt;
                            }
                            edits.push_back(Edit{EditKind::Insert, 0, static_cast<std::size_t>(back_y)});
                        } else {
                            --back_x;
                            if (back_x < 0) {
                                return std::nullopt;
                            }
                            edits.push_back(Edit{EditKind::Delete, static_cast<std::size_t>(back_x), 0});
                        }
                    }
                }
                std::reverse(edits.begin(), edits.end());
                return edits;
            }
        }
    }
    return std::nullopt;
}

std::vector<Edit> align_insns(const std::vector<Insn>& left, const std::vector<Insn>& right) {
    const auto count_left = left.size();
    const auto count_right = right.size();
    std::size_t head = 0;
    while (head < count_left && head < count_right && insn_equal(left[head], right[head])) {
        ++head;
    }
    std::size_t tail = 0;
    while (tail + head < count_left && tail + head < count_right &&
           insn_equal(left[count_left - 1U - tail], right[count_right - 1U - tail])) {
        ++tail;
    }
    std::vector<Edit> edits;
    for (std::size_t index = 0; index < head; ++index) {
        edits.push_back(Edit{EditKind::Equal, index, index});
    }
    const auto mid_left = count_left - head - tail;
    const auto mid_right = count_right - head - tail;
    if (mid_left != 0U || mid_right != 0U) {
        std::vector<Insn> left_mid(left.begin() + static_cast<std::ptrdiff_t>(head),
                                   left.begin() + static_cast<std::ptrdiff_t>(head + mid_left));
        std::vector<Insn> right_mid(right.begin() + static_cast<std::ptrdiff_t>(head),
                                    right.begin() + static_cast<std::ptrdiff_t>(head + mid_right));
        std::vector<Edit> middle;
        if (mid_left > 8000U || mid_right > 8000U) {
            middle = sequential_diff(left_mid, right_mid);
        } else {
            auto aligned = myers_diff(left_mid, right_mid);
            middle = aligned ? std::move(aligned.value()) : sequential_diff(left_mid, right_mid);
        }
        for (auto& edit : middle) {
            edit.left += head;
            edit.right += head;
            edits.push_back(edit);
        }
    }
    for (std::size_t index = 0; index < tail; ++index) {
        edits.push_back(Edit{EditKind::Equal, count_left - tail + index, count_right - tail + index});
    }
    return edits;
}

ObjDiffSide side_from(const Insn& insn) {
    ObjDiffSide side;
    side.present = true;
    side.offset = insn.offset;
    side.word = insn.word;
    side.opcode = insn.opcode;
    side.text = insn.text;
    side.relocs = insn.relocs;
    return side;
}

std::vector<ObjDiffInsn> pair_edits(const std::vector<Insn>& left, const std::vector<Insn>& right, const std::vector<Edit>& edits) {
    std::vector<ObjDiffInsn> paired;
    std::size_t cursor = 0;
    while (cursor < edits.size()) {
        if (edits[cursor].kind == EditKind::Equal) {
            ObjDiffInsn insn;
            insn.kind = ObjDiffKind::Equal;
            insn.target = side_from(left[edits[cursor].left]);
            insn.compiled = side_from(right[edits[cursor].right]);
            paired.push_back(std::move(insn));
            ++cursor;
            continue;
        }
        std::vector<std::size_t> deleted;
        std::vector<std::size_t> inserted;
        while (cursor < edits.size() && edits[cursor].kind != EditKind::Equal) {
            if (edits[cursor].kind == EditKind::Delete) {
                deleted.push_back(edits[cursor].left);
            } else {
                inserted.push_back(edits[cursor].right);
            }
            ++cursor;
        }
        const auto shared = std::min(deleted.size(), inserted.size());
        for (std::size_t index = 0; index < shared; ++index) {
            const auto& from = left[deleted[index]];
            const auto& to = right[inserted[index]];
            ObjDiffInsn insn;
            insn.kind = classify(from, to);
            insn.target = side_from(from);
            insn.compiled = side_from(to);
            paired.push_back(std::move(insn));
        }
        for (std::size_t index = shared; index < deleted.size(); ++index) {
            ObjDiffInsn insn;
            insn.kind = ObjDiffKind::Delete;
            insn.target = side_from(left[deleted[index]]);
            paired.push_back(std::move(insn));
        }
        for (std::size_t index = shared; index < inserted.size(); ++index) {
            ObjDiffInsn insn;
            insn.kind = ObjDiffKind::Insert;
            insn.compiled = side_from(right[inserted[index]]);
            paired.push_back(std::move(insn));
        }
    }
    return paired;
}

void count_section(ObjDiffSection& section) {
    section.matched = 0;
    section.total = section.instructions.size();
    for (const auto& insn : section.instructions) {
        if (insn.kind == ObjDiffKind::Equal) {
            ++section.matched;
        }
    }
}

const PsyqSection* section_by_id(const PsyqObject& object, int id) {
    for (const auto& section : object.sections) {
        if (section.id == id) {
            return &section;
        }
    }
    return nullptr;
}

Result<const PsyqSymbol*> require_symbol(const PsyqObject& object, std::string_view name, std::string_view file) {
    const PsyqSymbol* found = nullptr;
    int count = 0;
    for (const auto& symbol : object.symbols) {
        if (symbol.name != name) {
            continue;
        }
        found = &symbol;
        ++count;
    }
    if (count == 0) {
        return Error{fmt::format("symbol '{}' is missing from {}", name, file)};
    }
    if (count != 1) {
        return Error{fmt::format("symbol '{}' is defined more than once in {}", name, file)};
    }
    if (!found->defined) {
        return Error{fmt::format("symbol '{}' is not defined in {}", name, file)};
    }
    return found;
}

Result<std::pair<std::uint32_t, std::uint32_t>> symbol_span(const PsyqObject& object, const PsyqSymbol& symbol,
                                                           std::string_view file) {
    const auto* section = section_by_id(object, symbol.section_id);
    if (section == nullptr) {
        return Error{fmt::format("symbol '{}' is not in a section of {}", symbol.name, file)};
    }
    if ((symbol.value & 3U) != 0U) {
        return Error{fmt::format("symbol '{}' is not word aligned in {}", symbol.name, file)};
    }
    auto limit = section->size;
    if (section->bytes.size() > limit) {
        if (section->bytes.size() > 0xFFFFFFFFU) {
            return Error{"PSYQ section is too large"};
        }
        limit = static_cast<std::uint32_t>(section->bytes.size());
    }
    if (symbol.value > limit) {
        return Error{fmt::format("symbol '{}' is outside its section in {}", symbol.name, file)};
    }
    auto end = limit;
    for (const auto& other : object.symbols) {
        if (!other.defined || other.section_id != symbol.section_id || other.value <= symbol.value || other.value >= end) {
            continue;
        }
        // A global function continues through ASPSX local labels ($L2, LM2).
        // The next global symbol, or a local symbol's own range, still ends here.
        if (other.local && !symbol.local) {
            continue;
        }
        end = other.value;
    }
    return std::pair<std::uint32_t, std::uint32_t>{symbol.value, end};
}

ObjDiffSection diff_ranges(std::string name, std::string symbol, const PsyqObject& target_obj, const PsyqSection* target,
                           std::uint32_t target_begin, std::uint32_t target_end, const PsyqObject& compiled_obj,
                           const PsyqSection* compiled, std::uint32_t compiled_begin, std::uint32_t compiled_end,
                           bool one_sided) {
    std::vector<Insn> left;
    std::vector<Insn> right;
    if (target != nullptr) {
        left = insns_between(target_obj, *target, target_begin, target_end);
    }
    if (compiled != nullptr) {
        right = insns_between(compiled_obj, *compiled, compiled_begin, compiled_end);
    }
    ObjDiffSection section;
    section.name = std::move(name);
    section.symbol = std::move(symbol);
    section.one_sided = one_sided;
    section.instructions = pair_edits(left, right, align_insns(left, right));
    count_section(section);
    return section;
}

std::uint32_t section_limit(const PsyqSection& section) {
    if (section.bytes.size() > section.size && section.bytes.size() <= 0xFFFFFFFFU) {
        return static_cast<std::uint32_t>(section.bytes.size());
    }
    return section.size;
}

nlohmann::json reloc_json(const PsyqRelocation& reloc) {
    nlohmann::json value;
    value["kind"] = reloc.kind == PsyqRelocKind::Other ? fmt::format("type {:02X}", reloc.type) : psyq_reloc_kind_name(reloc.kind);
    value["symbol"] = reloc.symbol;
    value["addend"] = reloc.addend;
    value["type"] = reloc.type;
    return value;
}

nlohmann::json side_json(const ObjDiffSide& side) {
    if (!side.present) {
        return nullptr;
    }
    nlohmann::json value;
    value["offset"] = side.offset;
    value["word"] = fmt::format("{:08x}", side.word);
    value["opcode"] = side.opcode;
    value["text"] = side.text;
    if (side.relocs.empty()) {
        value["reloc"] = nullptr;
    } else {
        value["reloc"] = nlohmann::json::array();
        for (const auto& reloc : side.relocs) {
            value["reloc"].push_back(reloc_json(reloc));
        }
    }
    return value;
}

const char* kind_name(ObjDiffKind kind) {
    switch (kind) {
    case ObjDiffKind::Equal:
        return "equal";
    case ObjDiffKind::Instruction:
        return "instruction";
    case ObjDiffKind::Reloc:
        return "reloc";
    case ObjDiffKind::Delete:
        return "delete";
    case ObjDiffKind::Insert:
        return "insert";
    }
    return "instruction";
}

std::string render_line(char marker, const ObjDiffSide& side, std::string_view tag) {
    std::string line = fmt::format("{}{:08x} {:08x}  {}", marker, side.offset, side.word, side.text);
    if (!side.relocs.empty()) {
        line += "  ";
        for (std::size_t index = 0; index < side.relocs.size(); ++index) {
            if (index != 0U) {
                line += ", ";
            }
            line += format_psyq_reloc(side.relocs[index]);
        }
    }
    if (!tag.empty()) {
        line += " ; ";
        line += tag;
    }
    line.push_back('\n');
    return line;
}

bool single_reloc(const Insn& insn) {
    return insn.relocs.empty() || (insn.relocs.size() == 1U && insn.relocs.front().offset == insn.offset &&
                                   insn.relocs.front().kind != PsyqRelocKind::Other);
}

bool reloc_difference(const Insn& left, const Insn& right) {
    if (left.tail || right.tail || left.opcode == ".space" || right.opcode == ".space") {
        return false;
    }
    if ((left.relocs.empty() && right.relocs.empty()) || !single_reloc(left) || !single_reloc(right)) {
        return false;
    }
    std::uint32_t mask = 0xFFFFFFFFU;
    narrow_mask(mask, left);
    narrow_mask(mask, right);
    return (left.word & mask) == (right.word & mask);
}

// Section size without the space counted for common symbols.
std::uint32_t own_limit(const PsyqObject& object, const PsyqSection& section) {
    for (const auto& common : object.commons) {
        if (common.section_id == section.id) {
            return common.section_size;
        }
    }
    return section_limit(section);
}

bool pair_by_position(ObjDiffSection& section, const std::vector<Insn>& left, const std::vector<Insn>& right) {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t index = 0; index < left.size(); ++index) {
        ObjDiffInsn insn;
        if (!insn_equal(left[index], right[index])) {
            if (!reloc_difference(left[index], right[index])) {
                return false;
            }
            insn.kind = ObjDiffKind::Reloc;
        }
        insn.target = side_from(left[index]);
        insn.compiled = side_from(right[index]);
        section.instructions.push_back(std::move(insn));
    }
    count_section(section);
    return true;
}

}  // namespace

std::optional<ObjDiff> diff_relocs_only(const PsyqObject& target, const PsyqObject& compiled,
                                        const ObjDiffOptions& options) {
    ObjDiff diff;
    diff.target_name = options.target_name.empty() ? std::string("target") : options.target_name;
    diff.compiled_name = options.compiled_name.empty() ? std::string("compiled") : options.compiled_name;

    if (!options.symbol.empty()) {
        const auto target_symbol = require_symbol(target, options.symbol, diff.target_name);
        const auto compiled_symbol = require_symbol(compiled, options.symbol, diff.compiled_name);
        if (!target_symbol || !compiled_symbol) {
            return std::nullopt;
        }
        const auto* target_section = section_by_id(target, target_symbol.value()->section_id);
        const auto* compiled_section = section_by_id(compiled, compiled_symbol.value()->section_id);
        if (target_section == nullptr || compiled_section == nullptr ||
            canonical_section_name(target_section->name) != canonical_section_name(compiled_section->name)) {
            return std::nullopt;
        }
        const auto target_span = symbol_span(target, *target_symbol.value(), diff.target_name);
        const auto compiled_span = symbol_span(compiled, *compiled_symbol.value(), diff.compiled_name);
        // Linked bytes can only be compared where the symbol keeps its place.
        if (!target_span || !compiled_span || target_span.value() != compiled_span.value()) {
            return std::nullopt;
        }
        const auto [begin, end] = target_span.value();
        ObjDiffSection section;
        section.name = target_section->name;
        section.symbol = options.symbol;
        if (!pair_by_position(section, insns_between(target, *target_section, begin, end),
                              insns_between(compiled, *compiled_section, begin, end))) {
            return std::nullopt;
        }
        diff.sections.push_back(std::move(section));
    } else {
        for (const auto& section : target.sections) {
            const PsyqSection* other = nullptr;
            for (const auto& candidate : compiled.sections) {
                if (canonical_section_name(candidate.name) == canonical_section_name(section.name)) {
                    other = &candidate;
                    break;
                }
            }
            if (other == nullptr || own_limit(target, section) != own_limit(compiled, *other) ||
                section.bytes.size() != other->bytes.size()) {
                return std::nullopt;
            }
            ObjDiffSection paired;
            paired.name = section.name;
            if (!pair_by_position(paired, insns_between(target, section, 0, own_limit(target, section)),
                                  insns_between(compiled, *other, 0, own_limit(compiled, *other)))) {
                return std::nullopt;
            }
            diff.sections.push_back(std::move(paired));
        }
        for (const auto& section : compiled.sections) {
            const bool shared = std::any_of(target.sections.begin(), target.sections.end(), [&](const PsyqSection& s) {
                return canonical_section_name(s.name) == canonical_section_name(section.name);
            });
            const bool commons = std::any_of(compiled.commons.begin(), compiled.commons.end(),
                                             [&](const PsyqCommon& c) { return c.section_id == section.id; });
            if (!shared && !(commons && own_limit(compiled, section) == 0U)) {
                return std::nullopt;
            }
        }
    }
    for (const auto& section : diff.sections) {
        diff.matched += section.matched;
        diff.total += section.total;
    }
    return diff;
}

void accept_obj_diff(ObjDiff& diff) {
    diff.match = true;
    diff.matched = 0;
    diff.total = 0;
    for (auto& section : diff.sections) {
        for (auto& insn : section.instructions) {
            insn.kind = ObjDiffKind::Equal;
        }
        count_section(section);
        diff.matched += section.matched;
        diff.total += section.total;
    }
}

double obj_diff_percent(std::size_t matched, std::size_t total) {
    if (total == 0U) {
        return 100.0;
    }
    const auto scaled = (static_cast<double>(matched) * 1000.0) / static_cast<double>(total);
    return std::round(scaled) / 10.0;
}

Result<ObjDiff> diff_psyq_objects(const PsyqObject& target, const PsyqObject& compiled, const ObjDiffOptions& options) {
    const auto target_name = options.target_name.empty() ? std::string("target") : options.target_name;
    const auto compiled_name = options.compiled_name.empty() ? std::string("compiled") : options.compiled_name;
    ObjDiff diff;
    diff.target_name = target_name;
    diff.compiled_name = compiled_name;

    if (!options.symbol.empty()) {
        auto target_symbol = require_symbol(target, options.symbol, target_name);
        if (!target_symbol) {
            return target_symbol.error();
        }
        auto compiled_symbol = require_symbol(compiled, options.symbol, compiled_name);
        if (!compiled_symbol) {
            return compiled_symbol.error();
        }
        const auto* target_section = section_by_id(target, target_symbol.value()->section_id);
        const auto* compiled_section = section_by_id(compiled, compiled_symbol.value()->section_id);
        if (target_section == nullptr || compiled_section == nullptr) {
            return Error{fmt::format("symbol '{}' is not in a section", options.symbol)};
        }
        if (!options.section.empty()) {
            const auto wanted = canonical_section_name(options.section);
            if (canonical_section_name(target_section->name) != wanted || canonical_section_name(compiled_section->name) != wanted) {
                return Error{fmt::format("symbol '{}' is not in section '{}'", options.symbol, options.section)};
            }
        }
        auto target_span = symbol_span(target, *target_symbol.value(), target_name);
        if (!target_span) {
            return target_span.error();
        }
        auto compiled_span = symbol_span(compiled, *compiled_symbol.value(), compiled_name);
        if (!compiled_span) {
            return compiled_span.error();
        }
        diff.sections.push_back(diff_ranges(target_section->name, options.symbol, target, target_section, target_span.value().first,
                                            target_span.value().second, compiled, compiled_section, compiled_span.value().first,
                                            compiled_span.value().second, false));
    } else {
        std::vector<const PsyqSection*> compiled_used(compiled.sections.size(), nullptr);
        for (const auto& section : target.sections) {
            if (!options.section.empty() && canonical_section_name(section.name) != canonical_section_name(options.section) &&
                section.name != options.section) {
                continue;
            }
            const PsyqSection* other = nullptr;
            for (std::size_t index = 0; index < compiled.sections.size(); ++index) {
                if (canonical_section_name(compiled.sections[index].name) == canonical_section_name(section.name)) {
                    other = &compiled.sections[index];
                    compiled_used[index] = other;
                    break;
                }
            }
            if (other == nullptr) {
                diff.sections.push_back(diff_ranges(section.name, {}, target, &section, 0, section_limit(section), compiled, nullptr, 0, 0, true));
                continue;
            }
            diff.sections.push_back(diff_ranges(section.name, {}, target, &section, 0, section_limit(section), compiled, other, 0,
                                                section_limit(*other), false));
        }
        for (std::size_t index = 0; index < compiled.sections.size(); ++index) {
            if (compiled_used[index] != nullptr) {
                continue;
            }
            const auto& section = compiled.sections[index];
            if (!options.section.empty() && canonical_section_name(section.name) != canonical_section_name(options.section) &&
                section.name != options.section) {
                continue;
            }
            diff.sections.push_back(
                diff_ranges(section.name, {}, target, nullptr, 0, 0, compiled, &section, 0, section_limit(section), true));
        }
        if (!options.section.empty() && diff.sections.empty()) {
            return Error{fmt::format("section '{}' is missing from {} and {}", options.section, target_name, compiled_name)};
        }
        if (!options.section.empty()) {
            bool in_target = false;
            bool in_compiled = false;
            for (const auto& section : diff.sections) {
                if (!section.one_sided) {
                    in_target = true;
                    in_compiled = true;
                } else if (!section.instructions.empty() && section.instructions.front().kind == ObjDiffKind::Delete) {
                    in_target = true;
                } else if (!section.instructions.empty() && section.instructions.front().kind == ObjDiffKind::Insert) {
                    in_compiled = true;
                }
            }
            if (!in_target) {
                return Error{fmt::format("section '{}' is missing from {}", options.section, target_name)};
            }
            if (!in_compiled) {
                return Error{fmt::format("section '{}' is missing from {}", options.section, compiled_name)};
            }
        }
    }

    diff.match = true;
    for (const auto& section : diff.sections) {
        diff.matched += section.matched;
        diff.total += section.total;
        if (section.one_sided || section.matched != section.total) {
            diff.match = false;
        }
    }
    return diff;
}

std::string format_obj_diff(const ObjDiff& diff, int context) {
    if (context < 0) {
        context = 0;
    }
    std::string out;
    out += "--- ";
    out += diff.target_name;
    out += '\n';
    out += "+++ ";
    out += diff.compiled_name;
    out += '\n';
    for (const auto& section : diff.sections) {
        std::string label = section.name;
        if (!section.symbol.empty()) {
            label.push_back(' ');
            label += section.symbol;
        }
        if (section.one_sided) {
            const bool removed = section.instructions.empty() || section.instructions.front().kind == ObjDiffKind::Delete;
            label += removed ? " only in target" : " only in compiled";
        }
        out += fmt::format("{}: {}/{} instructions match ({:.1f}%)\n", label, section.matched, section.total,
                           obj_diff_percent(section.matched, section.total));
        if (section.matched == section.total && !section.one_sided) {
            continue;
        }
        const auto window = static_cast<std::size_t>(context);
        std::vector<char> show(section.instructions.size(), 0);
        for (std::size_t index = 0; index < section.instructions.size(); ++index) {
            if (section.instructions[index].kind == ObjDiffKind::Equal) {
                continue;
            }
            const auto begin = index > window ? index - window : 0U;
            const auto end = std::min(section.instructions.size(), index + window + 1U);
            for (std::size_t mark = begin; mark < end; ++mark) {
                show[mark] = 1;
            }
        }
        bool in_hunk = false;
        for (std::size_t index = 0; index < section.instructions.size(); ++index) {
            if (show[index] == 0) {
                in_hunk = false;
                continue;
            }
            if (!in_hunk) {
                out += "@@\n";
                in_hunk = true;
            }
            const auto& insn = section.instructions[index];
            if (insn.kind == ObjDiffKind::Equal) {
                out += render_line(' ', insn.target, {});
            } else if (insn.kind == ObjDiffKind::Delete) {
                out += render_line('-', insn.target, "delete");
            } else if (insn.kind == ObjDiffKind::Insert) {
                out += render_line('+', insn.compiled, "insert");
            } else {
                out += render_line('-', insn.target, {});
                out += render_line('+', insn.compiled, insn.kind == ObjDiffKind::Reloc ? "reloc" : "instruction");
            }
        }
    }
    out += fmt::format("{}/{} instructions match ({:.1f}%)\n", diff.matched, diff.total, obj_diff_percent(diff.matched, diff.total));
    if (!diff.link_note.empty()) {
        out += "[link] " + diff.link_note + "\n";
    }
    if (diff.match) {
        out += "exact match\n";
    }
    return out;
}

std::string format_obj_diff_json(const ObjDiff& diff) {
    nlohmann::json root;
    root["match"] = diff.match;
    root["target"] = diff.target_name;
    root["compiled"] = diff.compiled_name;
    root["matched"] = diff.matched;
    root["total"] = diff.total;
    root["percent"] = obj_diff_percent(diff.matched, diff.total);
    root["sections"] = nlohmann::json::array();
    for (const auto& section : diff.sections) {
        nlohmann::json item;
        item["name"] = section.name;
        item["symbol"] = section.symbol;
        item["one_sided"] = section.one_sided;
        item["matched"] = section.matched;
        item["total"] = section.total;
        item["instructions"] = nlohmann::json::array();
        for (const auto& insn : section.instructions) {
            nlohmann::json line;
            line["kind"] = kind_name(insn.kind);
            line["target"] = side_json(insn.target);
            line["compiled"] = side_json(insn.compiled);
            item["instructions"].push_back(std::move(line));
        }
        root["sections"].push_back(std::move(item));
    }
    if (!diff.link_note.empty()) {
        root["link"] = diff.link_note;
    }
    return root.dump();
}

}  // namespace psd
