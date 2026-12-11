#pragma once

#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <vector>

namespace psd {

struct PsxCheck {
    bool match = false;
    std::size_t mismatch_at = 0;
};

// Assemble header.s, rodata.s, text.s, and data.s and compare the bytes to the
// executable. The listing is not tied to one assembler. psd.json, in the same
// directory as the executable, names the tools. toolchain is psyq or gnu. psyq
// is the directory that contains ASPSX.EXE and PSYLINK.EXE. gnu is the usr
// directory of binutils-mipsel-linux-gnu. On Windows a PsyQ program runs
// directly, and an ELF GNU tool runs through WSL. On Linux and macOS a PsyQ
// executable is run with Wine.
[[nodiscard]] Result<PsxCheck> check_psx_assembly(const std::filesystem::path& assembly,
                                                  std::span<const std::uint8_t> executable);

// Link a PSYLINK command file and return a flat image. Paths in the file are
// relative to the file's directory. psd.json, next to the executable, names the
// directory that contains PSYLINK.EXE. The linker writes a CPE file; each
// record is placed at its address and the gaps are filled with zeros. The map
// supplies the address window, including a trailing bss section.
[[nodiscard]] Result<std::vector<std::uint8_t>> link_psyq_script(const std::filesystem::path& script);

}  // namespace psd
