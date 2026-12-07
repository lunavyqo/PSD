#pragma once

#include <cstdint>
#include <string>

namespace psd {

struct MipsStatement {
    std::uint32_t word = 0;
    std::string text;
    std::string opcode;
    // True when this word can sit inside a PlayStation code run: a MIPS I
    // instruction, or any SPECIAL / COP2 encoding (including GTE commands).
    bool text_like = false;
};

// pc is the address of this word. Branch text uses a PC-relative ".+N" target
// and jumps use an absolute address, so the line assembles back to the same
// word without a relocation.
[[nodiscard]] MipsStatement disassemble_mips(std::uint32_t word, std::uint32_t pc);

}  // namespace psd
