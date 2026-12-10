#pragma once

#include "psd/result.hpp"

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
};

// Split linked images into relocatable little-endian MIPS ELF objects.
// delinks.txt names the module sections and the source file that owns each
// range. symbols.txt names the symbols. relocs.txt names the instructions and
// pointers that the linker must fill in. Bytes no source file claims are
// written to a _psd_gap object so the image can be linked back together.
[[nodiscard]] Result<DelinkReport> delink(const DelinkOptions& options);

// Read a JSON config. Paths in the file are relative to the config's directory.
// The file has "modules", and may set "output".
[[nodiscard]] Result<DelinkOptions> load_delink_config(const std::filesystem::path& path);

}  // namespace psd
