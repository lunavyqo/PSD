#pragma once

#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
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

// One code range a source file owns in delinks.txt.
struct DelinkCodeRange {
    std::string file;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
};

// Read the code ranges each source file owns in delinks.txt. Files that own
// only data are left out.
[[nodiscard]] Result<std::vector<DelinkCodeRange>> load_delink_code_ranges(const std::filesystem::path& path);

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
