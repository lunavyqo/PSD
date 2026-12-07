#include "psd/mips.hpp"

#include <doctest/doctest.h>

namespace {

std::uint32_t special(unsigned rs, unsigned rt, unsigned rd, unsigned sa, unsigned funct) {
    return (rs << 21U) | (rt << 16U) | (rd << 11U) | (sa << 6U) | funct;
}

}  // namespace

TEST_CASE("mips disassembly uses one assembler instruction per word") {
    CHECK(psd::disassemble_mips(0x00000000U, 0).text == "nop");
    CHECK(psd::disassemble_mips(0x03E00008U, 0).text == "jr $ra");
    CHECK(psd::disassemble_mips(0x0007000DU, 0).text == "break 7");
    CHECK(psd::disassemble_mips(0x0000004DU, 0).text == "break 0, 1");
    CHECK(psd::disassemble_mips(0x24020001U, 0).text == "addiu $v0, $zero, 0x1");
    CHECK(psd::disassemble_mips(0x2402FFFFU, 0).text == "addiu $v0, $zero, -0x1");
    CHECK(psd::disassemble_mips(0x3C04801FU, 0).text == "lui $a0, 0x801F");
    CHECK(psd::disassemble_mips(0x8C820010U, 0).text == "lw $v0, 0x10($a0)");
    CHECK(psd::disassemble_mips(0xAC82FFF8U, 0).text == "sw $v0, -0x8($a0)");
    CHECK(psd::disassemble_mips(0x10850001U, 0x80011220U).text == "beq $a0, $a1, .+8");
    CHECK(psd::disassemble_mips(0x0C010607U, 0x80011220U).text == "jal 0x8004181C");
    CHECK(psd::disassemble_mips(0x48C8E800U, 0).text == "ctc2 $t0, $29");
    CHECK(psd::disassemble_mips(0x40026000U, 0).text == "mfc0 $v0, $12");
    CHECK(psd::disassemble_mips(0x4884F000U, 0).text == "mtc2 $a0, $30");
    CHECK(psd::disassemble_mips(0xE8CB0010U, 0).text == "swc2 $11, 0x10($a2)");
    CHECK(psd::disassemble_mips(0x4A180001U, 0).text == ".word 0x4A180001");
    CHECK(psd::disassemble_mips(0x4A180001U, 0).text_like);
    CHECK_FALSE(psd::disassemble_mips(0xFFFFFFFFU, 0).text_like);

    const auto jalr = psd::disassemble_mips(special(4, 0, 2, 0, 0x09), 0);
    CHECK(jalr.text == "jalr $v0, $a0");
    CHECK(jalr.text_like);

    const auto shifted = psd::disassemble_mips(special(0, 9, 8, 2, 0x00), 0);
    CHECK(shifted.text == "sll $t0, $t1, 2");
}
