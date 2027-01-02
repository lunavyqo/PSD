#pragma once

#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace psd {

struct PsxCheck {
    bool match = false;
    std::size_t mismatch_at = 0;
};

[[nodiscard]] std::string format_aspsx_source(std::string_view source);

// Assemble header.s, rodata.s, text.s, and data.s and compare the bytes to the
// executable. The listing is not tied to one assembler. psd.json, in the same
// directory as the executable, names the tools. toolchain is psyq, psyq40, or
// gnu. psyq is a directory of DOS ASPSX and PSYLINK, run through the dosbox
// emulator. psyq40 is PsyQ 4.0 or later, whose programs are Windows executables
// and run directly. gnu is the usr directory of binutils-mipsel-linux-gnu. On
// Linux and macOS a PsyQ 4.0 program is run with Wine, and an ELF GNU tool on
// Windows runs through WSL.
[[nodiscard]] Result<PsxCheck> check_psx_assembly(const std::filesystem::path& assembly,
                                                  std::span<const std::uint8_t> executable);

// The PSYLINK options for a command file. A file that includes more objects
// than PSYLINK accepts by default gets a /n limit sized to fit them.
[[nodiscard]] std::string psylink_options(std::string_view script);

// Link a PSYLINK command file and return a flat image. Paths in the file are
// relative to the file's directory. psd.json, next to the executable, names the
// DOS or PsyQ 4.0 directory that contains PSYLINK.EXE. The linker writes a CPE
// file; each record is placed at its address and the gaps are filled with
// zeros. The map supplies the address window, including a trailing bss section.
[[nodiscard]] Result<std::vector<std::uint8_t>> link_psyq_script(const std::filesystem::path& script);

}  // namespace psd
