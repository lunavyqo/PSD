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

struct ParsedExpression {
    std::uint32_t symbol_index = 0;
    bool has_symbol = false;
    std::int64_t addend = 0;
    bool branch = false;
    bool gprel = false;
};

Result<ParsedExpression> parse_expression(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::uint8_t type) {
    ParsedExpression parsed;
    bool saw_gp = false;
    while (cursor < bytes.size()) {
        const auto here = cursor;
        const auto op = bytes[cursor];
        if (op == 0x2E && cursor + 2U < bytes.size() && bytes[cursor + 1U] == 0x2C && bytes[cursor + 2U] == 0x04) {
            // (section + offset) subtracted as part of a branch expression.
            // Ten bytes: 2E 2C 04 <section> 00 00 <u32>.
            if (const auto fit = need(bytes.size(), cursor, 10U); !fit) {
                return fit.error();
            }
            parsed.branch = true;
            cursor += 10U;
        } else if (op == 0x2C || op == 0x2E || op == 0x32) {
            if (const auto fit = need(bytes.size(), cursor, 2U); !fit) {
                return fit.error();
            }
            const auto sub = bytes[cursor + 1U];
            if (sub == 0x00) {
                if (const auto fit = need(bytes.size(), cursor, 6U); !fit) {
                    return fit.error();
                }
                const auto immediate = read_u32(bytes, cursor + 2U);
                cursor += 6U;
                if (op == 0x32) {
                    if (immediate == 4U) {
                        parsed.branch = true;
                    }
                } else if (op == 0x2E && type == 0x1E && !parsed.branch && !saw_gp) {
                    saw_gp = true;
                    parsed.gprel = true;
                } else if (op == 0x2E) {
                    parsed.addend -= static_cast<std::int64_t>(immediate);
                } else {
                    parsed.addend += static_cast<std::int64_t>(immediate);
                }
            } else if (sub == 0x04) {
                if (const auto fit = need(bytes.size(), cursor, 9U); !fit) {
                    return fit.error();
                }
                if (op == 0x2E || op == 0x32) {
                    parsed.branch = true;
                }
                cursor += 9U;
            } else {
                return Error{"PSYQ relocation expression is not recognized"};
            }
        } else if (op == 0x02) {
            if (const auto fit = need(bytes.size(), cursor, 3U); !fit) {
                return fit.error();
            }
            const auto index = read_u16(bytes, cursor + 1U);
            if (index == 0U) {
                if (const auto fit = need(bytes.size(), cursor, 7U); !fit) {
                    return fit.error();
                }
                cursor += 7U;
            } else {
                parsed.symbol_index = index;
                parsed.has_symbol = true;
                cursor += 3U;
                if (cursor < bytes.size()) {
                    const auto next = bytes[cursor];
                    if (next == 0x2C || next == 0x2E || next == 0x32 || next == 0x02) {
                        continue;
                    }
                }
                break;
            }
        } else {
            break;
        }
        if (cursor == here) {
            return Error{"PSYQ relocation expression is not recognized"};
        }
    }
    if (!parsed.has_symbol) {
        return Error{"PSYQ relocation is missing a symbol"};
    }
    if (type == 0x1E && !parsed.branch) {
        parsed.gprel = true;
    }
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
            const auto found = names.find(reloc.symbol_index);
            if (found != names.end()) {
                reloc.symbol = found->second;
            } else {
                reloc.symbol = "#" + std::to_string(reloc.symbol_index);
            }
        }
    }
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
        if (const auto fit = need(bytes.size(), cursor, 7U); !fit) {
            return fit.error();
        }
        const auto id = read_u32(bytes, cursor + 1U);
        const auto length = bytes[cursor + 6U];
        if (id > 4096U) {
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
        if (op == 0x06) {
            if (const auto fit = need(bytes.size(), cursor, 3U); !fit) {
                return fit.error();
            }
            selected = static_cast<int>(bytes[cursor + 1U]);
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
            reloc.symbol_index = parsed.value().symbol_index;
            reloc.addend = parsed.value().addend;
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
        return Error{fmt::format("PSYQ object has an unknown record {:02X}", op)};
    }
    if (!ended) {
        return Error{"PSYQ object is truncated"};
    }
    resolve_symbols(object);
    return object;
}

}  // namespace psd
