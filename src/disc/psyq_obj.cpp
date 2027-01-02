#include "psd/psyq_obj.hpp"

#include <fmt/format.h>

#include <map>
#include <utility>

namespace psd {
namespace {

Result<void> need(std::size_t size, std::size_t cursor, std::size_t count) {
    if (cursor > size || count > size - cursor) {
        return Error{"PSYQ object is truncated"};
    }
    return {};
}

std::uint16_t read_u16(std::span<const std::uint8_t> bytes, std::size_t offset) {
    return static_cast<std::uint16_t>(bytes[offset] | (static_cast<std::uint16_t>(bytes[offset + 1U]) << 8U));
}

std::uint32_t read_u32(std::span<const std::uint8_t> bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

// A relocation expression is a prefix tree. The first child is stored first.
// Subtraction means (second child - first child), which is how both ASPSX and
// the delink writer encode "symbol - constant" and "(symbol - section) / 4".
enum class ExprOp { Constant, Symbol, Section, Add, Sub, Div, Other };

struct Expr {
    ExprOp op = ExprOp::Other;
    std::uint32_t imm = 0;
    int left = -1;
    int right = -1;
};

struct ParsedExpression {
    std::uint32_t symbol_index = 0;
    bool has_symbol = false;
    bool has_section = false;
    int section_id = -1;
    std::int64_t addend = 0;
    bool branch = false;
};

struct Folded {
    bool has_symbol = false;
    std::uint32_t symbol_index = 0;
    bool has_section = false;
    int section_id = -1;
    std::int64_t addend = 0;
    bool pure = false;
    bool branch = false;
};

bool is_binary_expr(std::uint8_t op) {
    return op >= 0x20 && op <= 0x4A && (op % 2U) == 0U;
}

bool is_leaf_expr(std::uint8_t op) {
    return op == 0x02 || op == 0x04 || op == 0x06 || op == 0x08 || op == 0x0A || op == 0x0C || op == 0x0E || op == 0x10 ||
           op == 0x12 || op == 0x14 || op == 0x16;
}

Result<int> parse_expr_node(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::vector<Expr>& nodes, int depth) {
    if (depth > 32) {
        return Error{"PSYQ relocation expression is not recognized"};
    }
    if (const auto fit = need(bytes.size(), cursor, 1U); !fit) {
        return fit.error();
    }
    const auto op = bytes[cursor];
    ++cursor;
    Expr node;
    if (op == 0x00) {
        if (const auto fit = need(bytes.size(), cursor, 4U); !fit) {
            return fit.error();
        }
        node.op = ExprOp::Constant;
        node.imm = read_u32(bytes, cursor);
        cursor += 4U;
    } else if (is_leaf_expr(op)) {
        if (const auto fit = need(bytes.size(), cursor, 2U); !fit) {
            return fit.error();
        }
        const auto value = read_u16(bytes, cursor);
        cursor += 2U;
        if (op == 0x02) {
            node.op = ExprOp::Symbol;
            node.imm = value;
        } else if (op == 0x04 || op == 0x0C || op == 0x16) {
            node.op = ExprOp::Section;
            node.imm = value;
        } else {
            node.op = ExprOp::Other;
            node.imm = value;
        }
    } else if (is_binary_expr(op)) {
        auto right = parse_expr_node(bytes, cursor, nodes, depth + 1);
        if (!right) {
            return right.error();
        }
        auto left = parse_expr_node(bytes, cursor, nodes, depth + 1);
        if (!left) {
            return left.error();
        }
        if (op == 0x2C) {
            node.op = ExprOp::Add;
        } else if (op == 0x2E) {
            node.op = ExprOp::Sub;
        } else if (op == 0x32) {
            node.op = ExprOp::Div;
        } else {
            node.op = ExprOp::Other;
        }
        node.right = right.value();
        node.left = left.value();
    } else {
        return Error{"PSYQ relocation expression is not recognized"};
    }
    nodes.push_back(node);
    return static_cast<int>(nodes.size() - 1U);
}

Result<Folded> fold_expr(const std::vector<Expr>& nodes, int index, std::uint8_t type, int depth);

Result<Folded> fold_binary(const std::vector<Expr>& nodes, const Expr& expr, std::uint8_t type, int depth) {
    auto subtrahend = fold_expr(nodes, expr.right, type, depth + 1);
    if (!subtrahend) {
        return subtrahend.error();
    }
    auto minuend = fold_expr(nodes, expr.left, type, depth + 1);
    if (!minuend) {
        return minuend.error();
    }
    const auto& right = subtrahend.value();
    auto left = minuend.value();
    if (expr.op == ExprOp::Div && right.pure && right.addend == 4 && (left.has_symbol || left.has_section)) {
        left.branch = true;
        left.pure = false;
        return left;
    }
    if (expr.op == ExprOp::Sub && left.has_symbol && right.has_section && !right.has_symbol && !left.has_section) {
        return left;
    }
    if (expr.op == ExprOp::Sub && type == 0x1E && !left.branch && right.pure && (left.has_symbol || left.has_section)) {
        return left;
    }
    if (expr.op == ExprOp::Add || expr.op == ExprOp::Sub || expr.op == ExprOp::Other) {
        if (left.has_symbol && right.has_symbol && left.symbol_index != right.symbol_index) {
            return Error{"PSYQ relocation expression is not recognized"};
        }
        if (!left.has_symbol && right.has_symbol) {
            left.has_symbol = true;
            left.symbol_index = right.symbol_index;
        }
        if (!left.has_section && right.has_section) {
            left.has_section = true;
            left.section_id = right.section_id;
        } else if (left.has_section && right.has_section && left.section_id != right.section_id && expr.op != ExprOp::Sub) {
            return Error{"PSYQ relocation expression is not recognized"};
        }
        if (expr.op == ExprOp::Sub) {
            left.addend -= right.addend;
        } else if (expr.op == ExprOp::Add) {
            left.addend += right.addend;
        }
        left.pure = left.pure && right.pure && !left.has_symbol && !left.has_section;
        left.branch = left.branch || right.branch;
        return left;
    }
    return Error{"PSYQ relocation expression is not recognized"};
}

Result<Folded> fold_expr(const std::vector<Expr>& nodes, int index, std::uint8_t type, int depth) {
    if (depth > 32 || index < 0 || static_cast<std::size_t>(index) >= nodes.size()) {
        return Error{"PSYQ relocation expression is not recognized"};
    }
    const auto& expr = nodes[static_cast<std::size_t>(index)];
    Folded folded;
    switch (expr.op) {
    case ExprOp::Constant:
        folded.addend = static_cast<std::int64_t>(expr.imm);
        folded.pure = true;
        return folded;
    case ExprOp::Symbol:
        folded.has_symbol = true;
        folded.symbol_index = expr.imm;
        return folded;
    case ExprOp::Section:
        folded.has_section = true;
        folded.section_id = static_cast<int>(expr.imm);
        return folded;
    case ExprOp::Add:
    case ExprOp::Sub:
    case ExprOp::Div:
        return fold_binary(nodes, expr, type, depth);
    case ExprOp::Other:
        if (expr.left < 0) {
            return folded;
        }
        return fold_binary(nodes, expr, type, depth);
    }
    return Error{"PSYQ relocation expression is not recognized"};
}

Result<ParsedExpression> parse_expression(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::uint8_t type) {
    std::vector<Expr> nodes;
    auto root = parse_expr_node(bytes, cursor, nodes, 0);
    if (!root) {
        return root.error();
    }
    auto folded = fold_expr(nodes, root.value(), type, 0);
    if (!folded) {
        return folded.error();
    }
    ParsedExpression parsed;
    parsed.has_symbol = folded.value().has_symbol;
    parsed.symbol_index = folded.value().symbol_index;
    parsed.has_section = folded.value().has_section;
    parsed.section_id = folded.value().section_id;
    parsed.addend = folded.value().addend;
    parsed.branch = folded.value().branch;
    return parsed;
}

PsyqRelocKind reloc_kind(std::uint8_t type, const ParsedExpression& parsed) {
    switch (type) {
    case 0x4A:
        return PsyqRelocKind::Jump;
    case 0x52:
        return PsyqRelocKind::Hi;
    case 0x54:
        return PsyqRelocKind::Lo;
    case 0x10:
        return PsyqRelocKind::Word;
    case 0x1E:
        return parsed.branch ? PsyqRelocKind::Branch : PsyqRelocKind::GpRel;
    default:
        return PsyqRelocKind::Other;
    }
}

PsyqSection* take_section(PsyqObject& object, const std::vector<std::string>& names, int id) {
    for (auto& section : object.sections) {
        if (section.id == id) {
            return &section;
        }
    }
    if (id <= 0 || static_cast<std::size_t>(id) >= names.size() || names[static_cast<std::size_t>(id)].empty()) {
        return nullptr;
    }
    PsyqSection section;
    section.name = names[static_cast<std::size_t>(id)];
    section.id = id;
    object.sections.push_back(std::move(section));
    return &object.sections.back();
}

void resolve_symbols(PsyqObject& object) {
    std::map<std::uint32_t, std::string> names;
    for (const auto& symbol : object.symbols) {
        names.emplace(symbol.index, symbol.name);
    }
    for (auto& section : object.sections) {
        for (auto& reloc : section.relocs) {
            if (reloc.symbol_index == 0xFFFFFFFFU) {
                continue;
            }
            const auto found = names.find(reloc.symbol_index);
            if (found != names.end()) {
                reloc.symbol = found->second;
            } else if (reloc.symbol.empty()) {
                reloc.symbol = "#" + std::to_string(reloc.symbol_index);
            }
        }
    }
}

Result<std::string> read_pstring(std::span<const std::uint8_t> bytes, std::size_t& cursor) {
    if (const auto fit = need(bytes.size(), cursor, 1U); !fit) {
        return fit.error();
    }
    const auto length = bytes[cursor];
    if (const auto fit = need(bytes.size(), cursor + 1U, length); !fit) {
        return fit.error();
    }
    std::string name(reinterpret_cast<const char*>(bytes.data() + cursor + 1U), length);
    cursor += 1U + length;
    return name;
}

Result<void> skip_count(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::size_t count) {
    if (const auto fit = need(bytes.size(), cursor, count); !fit) {
        return fit.error();
    }
    cursor += count;
    return {};
}

Result<void> read_section_record(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::vector<std::string>& names) {
    if (const auto fit = need(bytes.size(), cursor, 7U); !fit) {
        return fit.error();
    }
    const auto word = read_u32(bytes, cursor + 1U);
    const auto id = word & 0xFFFFU;
    const auto length = bytes[cursor + 6U];
    if (id == 0U) {
        return Error{"PSYQ section id is out of range"};
    }
    if (const auto fit = need(bytes.size(), cursor + 7U, length); !fit) {
        return fit.error();
    }
    if (names.size() <= id) {
        names.resize(static_cast<std::size_t>(id) + 1U);
    }
    names[id] = std::string(reinterpret_cast<const char*>(bytes.data() + cursor + 7U), length);
    cursor += 7U + length;
    return {};
}

std::string section_label(const std::vector<std::string>& names, int id) {
    if (id > 0 && static_cast<std::size_t>(id) < names.size() && !names[static_cast<std::size_t>(id)].empty()) {
        return names[static_cast<std::size_t>(id)];
    }
    return "#" + std::to_string(id);
}

}  // namespace

std::string canonical_section_name(std::string_view name) {
    if (name == ".rodata" || name == ".rdata") {
        return ".rdata";
    }
    return std::string(name);
}

const PsyqSection* find_psyq_section(const PsyqObject& object, std::string_view name) {
    const PsyqSection* alias = nullptr;
    const auto wanted = canonical_section_name(name);
    for (const auto& section : object.sections) {
        if (section.name == name) {
            return &section;
        }
        if (canonical_section_name(section.name) == wanted) {
            alias = &section;
        }
    }
    return alias;
}

std::string psyq_reloc_kind_name(PsyqRelocKind kind) {
    switch (kind) {
    case PsyqRelocKind::Jump:
        return "jump";
    case PsyqRelocKind::Branch:
        return "branch";
    case PsyqRelocKind::Hi:
        return "hi";
    case PsyqRelocKind::Lo:
        return "lo";
    case PsyqRelocKind::GpRel:
        return "gprel";
    case PsyqRelocKind::Word:
        return "word";
    case PsyqRelocKind::Other:
        return "reloc";
    }
    return "reloc";
}

std::string format_psyq_addend(std::int64_t addend) {
    if (addend < 0) {
        const auto magnitude = static_cast<std::uint64_t>(-(addend + 1)) + 1ULL;
        return fmt::format("-0x{:X}", magnitude);
    }
    return fmt::format("+0x{:X}", static_cast<std::uint64_t>(addend));
}

std::string format_psyq_reloc(const PsyqRelocation& reloc) {
    const auto kind = reloc.kind == PsyqRelocKind::Other ? fmt::format("type {:02X}", reloc.type) : psyq_reloc_kind_name(reloc.kind);
    if (reloc.symbol.empty()) {
        return kind + format_psyq_addend(reloc.addend);
    }
    return kind + " " + reloc.symbol + format_psyq_addend(reloc.addend);
}

Result<PsyqObject> parse_psyq_object(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < 6U || bytes[0] != static_cast<std::uint8_t>('L') || bytes[1] != static_cast<std::uint8_t>('N') ||
        bytes[2] != static_cast<std::uint8_t>('K') || bytes[3] != 0x02) {
        return Error{"file is not a PSYQ LNK version 2 object"};
    }
    std::vector<std::string> names;
    std::size_t cursor = 6U;
    while (cursor < bytes.size() && bytes[cursor] == 0x10) {
        const auto read = read_section_record(bytes, cursor, names);
        if (!read) {
            return read.error();
        }
    }

    PsyqObject object;
    int selected = 0;
    bool have_chunk = false;
    std::uint32_t chunk_base = 0;
    std::map<int, std::uint32_t> bss_extra;
    bool ended = false;
    while (cursor < bytes.size()) {
        const auto op = bytes[cursor];
        if (op == 0x00) {
            ++cursor;
            if (cursor != bytes.size()) {
                return Error{"PSYQ object has data after the end record"};
            }
            ended = true;
            break;
        }
        if (op == 0x10) {
            const auto read = read_section_record(bytes, cursor, names);
            if (!read) {
                return read.error();
            }
            continue;
        }
        if (op == 0x06) {
            if (const auto fit = need(bytes.size(), cursor, 3U); !fit) {
                return fit.error();
            }
            selected = static_cast<int>(read_u16(bytes, cursor + 1U));
            have_chunk = false;
            cursor += 3U;
            continue;
        }
        if (op == 0x02) {
            if (const auto fit = need(bytes.size(), cursor, 3U); !fit) {
                return fit.error();
            }
            const auto count = read_u16(bytes, cursor + 1U);
            if (const auto fit = need(bytes.size(), cursor + 3U, count); !fit) {
                return fit.error();
            }
            auto* section = take_section(object, names, selected);
            if (section == nullptr) {
                return Error{"PSYQ object selects an unknown section"};
            }
            chunk_base = static_cast<std::uint32_t>(section->bytes.size());
            section->bytes.insert(section->bytes.end(), bytes.begin() + static_cast<std::ptrdiff_t>(cursor + 3U),
                                  bytes.begin() + static_cast<std::ptrdiff_t>(cursor + 3U + count));
            const auto extra = bss_extra[selected];
            if (section->bytes.size() > 0xFFFFFFFFU - extra) {
                return Error{"PSYQ section is too large"};
            }
            section->size = static_cast<std::uint32_t>(section->bytes.size()) + extra;
            have_chunk = true;
            cursor += 3U + count;
            continue;
        }
        if (op == 0x08) {
            if (const auto fit = need(bytes.size(), cursor, 5U); !fit) {
                return fit.error();
            }
            auto* section = take_section(object, names, selected);
            if (section == nullptr) {
                return Error{"PSYQ object selects an unknown section"};
            }
            const auto count = read_u32(bytes, cursor + 1U);
            auto& extra = bss_extra[selected];
            if (extra > 0xFFFFFFFFU - count || section->bytes.size() > 0xFFFFFFFFU - (static_cast<std::uint64_t>(extra) + count)) {
                return Error{"PSYQ section is too large"};
            }
            extra += count;
            section->size = static_cast<std::uint32_t>(section->bytes.size()) + extra;
            cursor += 5U;
            continue;
        }
        if (op == 0x0A) {
            if (const auto fit = need(bytes.size(), cursor, 4U); !fit) {
                return fit.error();
            }
            if (!have_chunk) {
                return Error{"PSYQ relocation is not attached to section bytes"};
            }
            const auto type = bytes[cursor + 1U];
            const auto offset = read_u16(bytes, cursor + 2U);
            cursor += 4U;
            auto parsed = parse_expression(bytes, cursor, type);
            if (!parsed) {
                return parsed.error();
            }
            auto* section = take_section(object, names, selected);
            if (section == nullptr) {
                return Error{"PSYQ object selects an unknown section"};
            }
            PsyqRelocation reloc;
            reloc.offset = chunk_base + offset;
            reloc.type = type;
            reloc.kind = reloc_kind(type, parsed.value());
            reloc.addend = parsed.value().addend;
            if (parsed.value().has_symbol) {
                reloc.symbol_index = parsed.value().symbol_index;
            } else {
                reloc.symbol_index = 0xFFFFFFFFU;
                if (parsed.value().has_section) {
                    reloc.symbol = section_label(names, parsed.value().section_id);
                }
            }
            section->relocs.push_back(std::move(reloc));
            continue;
        }
        if (op == 0x0C) {
            if (const auto fit = need(bytes.size(), cursor, 10U); !fit) {
                return fit.error();
            }
            const auto index = read_u16(bytes, cursor + 1U);
            const auto section_id = static_cast<int>(read_u16(bytes, cursor + 3U));
            const auto value = read_u32(bytes, cursor + 5U);
            const auto length = bytes[cursor + 9U];
            if (const auto fit = need(bytes.size(), cursor + 10U, length); !fit) {
                return fit.error();
            }
            PsyqSymbol symbol;
            symbol.name = std::string(reinterpret_cast<const char*>(bytes.data() + cursor + 10U), length);
            symbol.index = index;
            symbol.value = value;
            symbol.section_id = section_id;
            symbol.defined = true;
            object.symbols.push_back(std::move(symbol));
            cursor += 10U + length;
            continue;
        }
        if (op == 0x0E) {
            if (const auto fit = need(bytes.size(), cursor, 4U); !fit) {
                return fit.error();
            }
            const auto index = read_u16(bytes, cursor + 1U);
            const auto length = bytes[cursor + 3U];
            if (const auto fit = need(bytes.size(), cursor + 4U, length); !fit) {
                return fit.error();
            }
            PsyqSymbol symbol;
            symbol.name = std::string(reinterpret_cast<const char*>(bytes.data() + cursor + 4U), length);
            symbol.index = index;
            symbol.defined = false;
            object.symbols.push_back(std::move(symbol));
            cursor += 4U + length;
            continue;
        }
        if (op == 0x12 || op == 0x28) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 6U); !fit) {
                return fit.error();
            }
            const auto section_id = static_cast<int>(read_u16(bytes, cursor - 6U));
            const auto value = read_u32(bytes, cursor - 4U);
            auto name = read_pstring(bytes, cursor);
            if (!name) {
                return name.error();
            }
            PsyqSymbol symbol;
            symbol.name = std::move(name.value());
            symbol.index = 0x10000U + static_cast<std::uint32_t>(object.symbols.size());
            symbol.value = value;
            symbol.section_id = section_id;
            symbol.defined = true;
            symbol.local = true;
            object.symbols.push_back(std::move(symbol));
            continue;
        }
        if (op == 0x14) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 3U); !fit) {
                return fit.error();
            }
            auto name = read_pstring(bytes, cursor);
            if (!name) {
                return name.error();
            }
            continue;
        }
        if (op == 0x1C) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 2U); !fit) {
                return fit.error();
            }
            auto name = read_pstring(bytes, cursor);
            if (!name) {
                return name.error();
            }
            continue;
        }
        if (op == 0x30) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 8U); !fit) {
                return fit.error();
            }
            const auto index = read_u16(bytes, cursor - 8U);
            const auto section_id = static_cast<int>(read_u16(bytes, cursor - 6U));
            const auto size = read_u32(bytes, cursor - 4U);
            auto name = read_pstring(bytes, cursor);
            if (!name) {
                return name.error();
            }
            PsyqSymbol symbol;
            symbol.name = std::move(name.value());
            symbol.index = index;
            symbol.value = 0;
            symbol.section_id = section_id;
            symbol.defined = true;
            PsyqCommon common;
            common.name = symbol.name;
            common.section_id = section_id;
            common.size = size;
            object.commons.push_back(std::move(common));
            object.symbols.push_back(std::move(symbol));
            if (auto* section = take_section(object, names, section_id); section != nullptr && size > section->size) {
                section->size = size;
            }
            continue;
        }
        if (op == 0x4A) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 28U); !fit) {
                return fit.error();
            }
            auto name = read_pstring(bytes, cursor);
            if (!name) {
                return name.error();
            }
            continue;
        }
        if (op == 0x4C || op == 0x4E || op == 0x50) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 10U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x04) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 4U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x16 || op == 0x18 || op == 0x1A || op == 0x2A || op == 0x3C || op == 0x46) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 2U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x1E) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 6U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x20 || op == 0x26 || op == 0x2E || op == 0x3E || op == 0x40 || op == 0x42 || op == 0x48) {
            const auto extra = op == 0x2E ? 1U : 4U;
            if (const auto fit = skip_count(bytes, cursor, 1U + extra); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x22) {
            if (const auto fit = skip_count(bytes, cursor, 1U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x24) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 1U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x2C || op == 0x34 || op == 0x44) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 3U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x32) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 2U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x36 || op == 0x38) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 6U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x3A) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 8U); !fit) {
                return fit.error();
            }
            continue;
        }
        if (op == 0x52) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 14U); !fit) {
                return fit.error();
            }
            auto name = read_pstring(bytes, cursor);
            if (!name) {
                return name.error();
            }
            continue;
        }
        if (op == 0x54) {
            if (const auto fit = skip_count(bytes, cursor, 1U + 16U); !fit) {
                return fit.error();
            }
            if (const auto fit = need(bytes.size(), cursor - 2U, 2U); !fit) {
                return fit.error();
            }
            const auto dim = read_u16(bytes, cursor - 2U);
            if (dim == 1U) {
                if (const auto fit = skip_count(bytes, cursor, 4U); !fit) {
                    return fit.error();
                }
            } else if (dim != 0U) {
                return Error{"PSYQ object has an unknown record 54"};
            }
            auto tag = read_pstring(bytes, cursor);
            if (!tag) {
                return tag.error();
            }
            auto name = read_pstring(bytes, cursor);
            if (!name) {
                return name.error();
            }
            continue;
        }
        return Error{fmt::format("PSYQ object has an unknown record {:02X}", op)};
    }
    if (!ended) {
        return Error{"PSYQ object is truncated"};
    }
    for (auto& common : object.commons) {
        for (const auto& section : object.sections) {
            if (section.id == common.section_id) {
                common.section_size = static_cast<std::uint32_t>(section.bytes.size()) + bss_extra[section.id];
            }
        }
    }
    resolve_symbols(object);
    return object;
}

}  // namespace psd
