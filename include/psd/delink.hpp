#pragma once

#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace psd {

// One linked image. A PS-X EXE supplies its load address and gp from the
// header. A raw overlay sets base, and gp when the image uses gp-relative
// relocations.
struct DelinkModuleSpec {
    std::string name;
    std::filesystem::path binary;
    std::optional<std::uint32_t> base;
    std::optional<std::uint32_t> gp;
    std::filesystem::path delinks;
    std::filesystem::path symbols;
    std::filesystem::path relocs;
    // List of address ranges no source file may own. When empty,
    // do-not-touch-ranges.txt beside the delinks file is used if it exists.
    std::filesystem::path protected_ranges;
};

struct DelinkOptions {
    std::filesystem::path output;
    std::vector<DelinkModuleSpec> modules;
};

struct DelinkedObject {
    std::string module;
    std::filesystem::path path;
    bool gap = false;
};

struct DelinkReport {
    std::vector<DelinkedObject> objects;
    // One <name>.lnk per module, in module order. The command file places
    // that module's objects at the addresses in delinks.txt.
    std::vector<std::filesystem::path> scripts;
};

struct DelinkModuleCheck {
    std::string module;
    bool match = false;
    // Offset from the module load address of the first byte that differs.
    std::size_t mismatch_at = 0;
    std::size_t image_size = 0;
};

// Addresses [start, end) of one module that no source file may own.
struct ProtectedRange {
    std::uint32_t start = 0;
    std::uint32_t end = 0;
    // File and line that list the range.
    std::string origin;
};

// Read the protected ranges of one module. Each line of the list is
// "module start size", where module is the module name or its binary's file
// name. '#' starts a comment.
[[nodiscard]] Result<std::vector<ProtectedRange>> load_protected_ranges(const DelinkModuleSpec& spec);

// The first protected range that overlaps [start, end), or nullptr.
[[nodiscard]] const ProtectedRange* find_protected_range(const std::vector<ProtectedRange>& ranges, std::uint32_t start,
                                                         std::uint32_t end);

// Fail when [start, end) overlaps a protected range.
[[nodiscard]] Result<void> check_protected_span(const std::vector<ProtectedRange>& ranges, std::string_view owner,
                                                std::uint32_t start, std::uint32_t end);

// Fail when any source file in the module's delinks.txt overlaps a protected
// range. Symbols and relocations that point into one are allowed.
[[nodiscard]] Result<void> check_protected_ranges(const DelinkModuleSpec& spec);

// One code range a source file owns in delinks.txt.
struct DelinkCodeRange {
    std::string file;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
};

// Read the code ranges each source file owns in delinks.txt. Files that own
// only data are left out.
[[nodiscard]] Result<std::vector<DelinkCodeRange>> load_delink_code_ranges(const std::filesystem::path& path);

struct DelinkSpan {
    // Section name as PSYQ objects spell it.
    std::string section;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
};

// Where one module's sections and symbols live once linked.
struct DelinkLayout {
    std::uint32_t base = 0;
    std::optional<std::uint32_t> gp;
    std::vector<std::uint8_t> image;
    // Bytes before the image in the module's file.
    std::size_t header = 0;
    std::vector<DelinkSpan> sections;
    // Spans owned by the requested file.
    std::vector<DelinkSpan> file;
    // Global symbols inside the module's sections.
    std::map<std::string, std::uint32_t> symbols;
    // Global symbols of other modules that this module's relocations use.
    std::map<std::string, std::uint32_t> imports;
    // Further symbols of the modules this one links against, which a compiled
    // object may use although no relocation in relocs.txt does.
    std::map<std::string, std::uint32_t> available;
    // Final address of each relocation inside the requested file.
    std::map<std::uint32_t, std::uint32_t> targets;
};

// Read the layout of one module. `file` names a source file in delinks.txt
// and may be empty.
[[nodiscard]] Result<DelinkLayout> load_delink_layout(const std::vector<DelinkModuleSpec>& modules,
                                                      std::string_view module, std::string_view file);

// Split linked images into relocatable PSYQ object files. delinks.txt names
// the module sections and the source file that owns each range. symbols.txt
// names the symbols. relocs.txt names the instructions and pointers that the
// linker must fill in. Bytes no source file claims are written to a _psd_gap
// object so the image can be linked back together. Each module also gets
// <name>.lnk in the output directory.
[[nodiscard]] Result<DelinkReport> delink(const DelinkOptions& options);

// Link each module with the script delink writes and compare the result to
// that module's load image. Objects are written to a temporary directory;
// options.output is not used. A PS-X EXE is compared without its header.
// Bytes the link adds past the payload, such as bss, must be zero.
[[nodiscard]] Result<std::vector<DelinkModuleCheck>> check_delink(const DelinkOptions& options);

// Read a JSON config. Paths in the file are relative to the config's directory.
// The file has "modules", and may set "output".
[[nodiscard]] Result<DelinkOptions> load_delink_config(const std::filesystem::path& path);

}  // namespace psd
