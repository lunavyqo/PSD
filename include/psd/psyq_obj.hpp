#pragma once

#include "psd/result.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace psd {

enum class PsyqRelocKind { Jump, Branch, Hi, Lo, GpRel, Word, Other };

struct PsyqRelocation {
    std::uint32_t offset = 0;
    std::uint8_t type = 0;
    PsyqRelocKind kind = PsyqRelocKind::Other;
    std::uint32_t symbol_index = 0;
    std::string symbol;
    std::int64_t addend = 0;
};

struct PsyqSymbol {
    std::string name;
    std::uint32_t index = 0;
    std::uint32_t value = 0;
    int section_id = -1;
    bool defined = false;
    // ASPSX 0x12 / 0x28 names, including internal branch labels such as $L2.
    bool local = false;
};

struct PsyqSection {
    std::string name;
    int id = 0;
    std::vector<std::uint8_t> bytes;
    // Initialized bytes plus any uninitialized span recorded after them.
    std::uint32_t size = 0;
    std::vector<PsyqRelocation> relocs;
};

// A common (xbss) symbol. The linker places it, or binds it to a definition
// of the same name in another object.
struct PsyqCommon {
    std::string name;
    int section_id = -1;
    std::uint32_t size = 0;
    // Size of the section without the space counted for common symbols.
    std::uint32_t section_size = 0;
};

struct PsyqObject {
    std::vector<PsyqSection> sections;
    std::vector<PsyqSymbol> symbols;
    std::vector<PsyqCommon> commons;
};

// Read a PsyQ LNK version 2 object: section dictionary, section bytes, symbol
// definitions, external symbols, and relocation expressions.
[[nodiscard]] Result<PsyqObject> parse_psyq_object(std::span<const std::uint8_t> bytes);

[[nodiscard]] std::string canonical_section_name(std::string_view name);
[[nodiscard]] const PsyqSection* find_psyq_section(const PsyqObject& object, std::string_view name);
[[nodiscard]] std::string psyq_reloc_kind_name(PsyqRelocKind kind);
[[nodiscard]] std::string format_psyq_addend(std::int64_t addend);
[[nodiscard]] std::string format_psyq_reloc(const PsyqRelocation& reloc);

}  // namespace psd
