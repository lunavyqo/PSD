#pragma once

#include "psd/psyq_obj.hpp"
#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace psd {

enum class ObjDiffKind { Equal, Instruction, Reloc, Delete, Insert };

struct ObjDiffSide {
    bool present = false;
    std::uint32_t offset = 0;
    std::uint32_t word = 0;
    std::string opcode;
    std::string text;
    std::vector<PsyqRelocation> relocs;
};

struct ObjDiffInsn {
    ObjDiffKind kind = ObjDiffKind::Equal;
    ObjDiffSide target;
    ObjDiffSide compiled;
};

struct ObjDiffSection {
    std::string name;
    std::string symbol;
    bool one_sided = false;
    std::vector<ObjDiffInsn> instructions;
    std::size_t matched = 0;
    std::size_t total = 0;
};

struct ObjDiff {
    bool match = false;
    std::string target_name;
    std::string compiled_name;
    std::vector<ObjDiffSection> sections;
    std::size_t matched = 0;
    std::size_t total = 0;
    // Outcome of checking relocation differences against linked addresses.
    // Empty when that check did not run.
    std::string link_note;
};

struct ObjDiffOptions {
    std::string target_name;
    std::string compiled_name;
    std::string symbol;
    std::string section;
    int context = 3;
};

// Instruction diff of two PsyQ objects. Equality is the raw word plus the
// relocation type, symbol, and addend. Inserted and deleted instructions are
// aligned with Myers' algorithm so a single insertion does not mark the rest
// of the function as different.
[[nodiscard]] Result<ObjDiff> diff_psyq_objects(const PsyqObject& target, const PsyqObject& compiled,
                                                const ObjDiffOptions& options);

// Pair instructions by position when every difference lies in a relocation.
// Each difference is marked Reloc. Space counted only for common symbols is
// left out. Returns nothing when sizes or instructions differ.
[[nodiscard]] std::optional<ObjDiff> diff_relocs_only(const PsyqObject& target, const PsyqObject& compiled,
                                                      const ObjDiffOptions& options);

// Mark every instruction of a diff as equal.
void accept_obj_diff(ObjDiff& diff);

[[nodiscard]] std::string format_obj_diff(const ObjDiff& diff, int context);
[[nodiscard]] std::string format_obj_diff_json(const ObjDiff& diff);
[[nodiscard]] double obj_diff_percent(std::size_t matched, std::size_t total);

}  // namespace psd
