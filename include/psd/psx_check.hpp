#pragma once

#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>

namespace psd {

struct PsxCheck {
    bool match = false;
    std::size_t mismatch_at = 0;
};

// Assemble header.s, rodata.s, text.s, and data.s with a little-endian MIPS
// assembler and compare the bytes to the executable. The assembler is an
// external program named by MIPSEL_PREFIX.
[[nodiscard]] Result<PsxCheck> check_psx_assembly(const std::filesystem::path& assembly,
                                                  std::span<const std::uint8_t> executable);

}  // namespace psd
