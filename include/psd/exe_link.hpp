#pragma once

#include "psd/delink.hpp"
#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace psd {

struct CpeImage {
    std::uint32_t base = 0;
    std::vector<std::uint8_t> bytes;
};

struct BinaryMismatch {
    bool match = true;
    std::size_t offset = 0;
    std::uint32_t address = 0;
    std::uint8_t expected = 0;
    std::uint8_t actual = 0;
};

struct LinkOverride {
    std::string name;
    std::string object;
};

using LinkImports = std::map<std::string, std::uint32_t>;

struct AppliedOverride {
    std::string original;
    std::string written;
    std::string source;
};

struct LinkScript {
    std::string text;
    std::vector<AppliedOverride> applied;
};

struct ExeLinkRequest {
    std::vector<DelinkModuleSpec> modules;
    std::filesystem::path script;
    std::filesystem::path output;
    std::vector<LinkOverride> overrides;
    std::filesystem::path override_dir;
    std::filesystem::path verify;
    // Directory of an earlier delink. Each module's <name>.lnk is linked from
    // here, so a build does not delink the same modules a second time.
    std::filesystem::path prepared;
    // Extra absolute symbols per module, added to that module's linker script.
    std::map<std::string, LinkImports> imports;
    bool force_raw = false;
    std::optional<std::uint32_t> raw_base;
    int jobs = 0;
};

struct ExeLinkResult {
    std::string name;
    std::filesystem::path output;
    bool raw = false;
    bool verified = false;
    BinaryMismatch compare;
};

// Place each CPE record in the address window from the map. An empty map uses
// the records themselves. Gaps are zero.
[[nodiscard]] Result<CpeImage> expand_cpe(std::span<const std::uint8_t> cpe, std::string_view map);

// Copy the reference PS-X EXE header, check load_address against it, and append
// the load image padded to a multiple of 0x800 bytes. text_size is kept when the
// linked image fits in the reference payload and any extra bytes are zero.
[[nodiscard]] Result<std::vector<std::uint8_t>> pack_psx_exe(std::span<const std::uint8_t> reference,
                                                             std::uint32_t load_address,
                                                             std::span<const std::uint8_t> image);

// Raw overlay bytes. A reference size trims a zero tail so a linked bss does
// not extend the file past the original overlay.
[[nodiscard]] std::vector<std::uint8_t> pack_overlay(std::span<const std::uint8_t> image,
                                                     std::optional<std::size_t> reference_size);

[[nodiscard]] BinaryMismatch compare_load_binary(std::span<const std::uint8_t> produced,
                                                 std::span<const std::uint8_t> reference, std::uint32_t address_base,
                                                 std::size_t header_bytes);

[[nodiscard]] std::string format_binary_mismatch(const BinaryMismatch& mismatch);

// Rewrite `include` lines. A name matches the include path, the path without its
// extension, or a bare file name. A directory replaces an include when that
// relative path exists under the directory. Named overrides that match nothing
// are an error.
[[nodiscard]] Result<LinkScript> apply_link_overrides(std::string_view script, const std::vector<LinkOverride>& overrides,
                                                      const std::filesystem::path& override_dir);

// Delink unless a script is given, substitute overrides, link with PSYLINK, and
// write a PS-X EXE or a raw overlay.
[[nodiscard]] Result<std::vector<ExeLinkResult>> link_exe_modules(const ExeLinkRequest& request);

}  // namespace psd
