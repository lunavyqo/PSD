#pragma once

#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace psd {

struct PsxCodeLayout {
    std::uint32_t load_addr = 0;
    std::uint32_t entry = 0;
    std::uint32_t text_begin = 0;
    std::uint32_t text_end = 0;
    std::uint32_t gp = 0;
    std::uint32_t function_count = 0;
    bool found_text = false;
};

struct PsxFunction {
    std::uint32_t address = 0;
    std::uint32_t size = 0;
    std::string name;
};

// The text range is the same kind of scan splat uses for a PS-X EXE: the first
// run of MIPS words with more than 32 opcode changes, through the first word
// that is not a MIPS I or COP2 encoding. That rule comes from splat, which is
// MIT, Copyright (c) 2021 Ethan Roseman and contributors.
[[nodiscard]] Result<PsxCodeLayout> inspect_psx_code(std::span<const std::uint8_t> exe);

// A function starts where control cannot fall in from the previous instruction:
// after jr $ra and its delay slot, after a non-instruction word that is not a
// coprocessor operation, at the entry point, or at the first real instruction
// after leading pointer words. A conditional branch that jumps over that point
// keeps it in the earlier function. jal and jalr also start a function when the
// target is the instruction after any jr and its delay slot, which keeps a BIOS
// stub separate. j adds a target only when that address is already a boundary.
// A jalr target is recovered when its register holds a constant address or a
// word loaded from one. The name is entry_XXXXXXXX or func_XXXXXXXX.
[[nodiscard]] Result<std::vector<PsxFunction>> find_psx_functions(std::span<const std::uint8_t> exe);

// Write header.s, rodata.s, text.s, data.s, executable.ld, and functions.txt.
// Assembling the assembly with a little-endian MIPS assembler reproduces the
// executable bytes. functions.txt lists each function as address, size, name.
[[nodiscard]] Result<PsxCodeLayout> write_psx_disassembly(const std::filesystem::path& directory,
                                                         std::span<const std::uint8_t> exe);

}  // namespace psd
