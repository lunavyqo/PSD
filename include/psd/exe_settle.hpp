#pragma once

#include "psd/exe_diff.hpp"
#include "psd/exe_link.hpp"
#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace psd {

struct RelocCheck {
    std::vector<DelinkModuleSpec> modules;
    std::string module;
    // The source file's name in delinks.txt and the compiled object.
    std::string file;
    std::filesystem::path compiled;
    // Directory holding the delinked objects and <module>.lnk.
    std::filesystem::path prepared;
    ObjDiffOptions options;
    // Replaces PSYLINK. Returns the linked module in its file format.
    std::function<Result<std::vector<std::uint8_t>>(const LinkOverride&, const LinkImports&)> link;
};

// When `diff` fails only over relocations, link the compiled object into the
// module and compare the bytes. A match turns `diff` into an exact match.
// Code that uses a raw address where the target names a symbol is refused.
// Other diffs are left alone.
void settle_reloc_diffs(const RelocCheck& check, const PsyqObject& target, const PsyqObject& compiled, ObjDiff& diff);

// Link one module with a single object replaced and return the result.
[[nodiscard]] Result<std::vector<std::uint8_t>> link_with_override(const DelinkModuleSpec& spec,
                                                                   const std::filesystem::path& prepared,
                                                                   const LinkOverride& override,
                                                                   const LinkImports& imports);

// Symbols of other modules that the compiled objects use and relocs.txt does
// not list.
[[nodiscard]] LinkImports find_link_imports(const std::vector<DelinkModuleSpec>& modules, const std::string& module,
                                            const std::vector<LinkOverride>& overrides);

}  // namespace psd
