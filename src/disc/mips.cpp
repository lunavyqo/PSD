#include "psd/mips.hpp"

#include <fmt/format.h>

namespace psd {
namespace {

constexpr const char* kRegisterNames[32] = {
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$t0", "$t1", "$t2",
    "$t3",   "$t4", "$t5", "$t6", "$t7", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5",
    "$s6",   "$s7", "$t8", "$t9", "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
};

std::uint32_t bits(std::uint32_t word, int shift, int width) {
    return (word >> static_cast<unsigned>(shift)) & ((1U << static_cast<unsigned>(width)) - 1U);
}

const char* reg(std::uint32_t index) { return kRegisterNames[index & 31U]; }

std::string cop_reg(std::uint32_t index) { return fmt::format("${}", index & 31U); }

std::string signed_imm(std::uint32_t raw) {
    const auto value = static_cast<std::int32_t>(static_cast<std::int16_t>(raw & 0xFFFFU));
    if (value < 0) {
        return fmt::format("-0x{:X}", static_cast<std::uint32_t>(-value));
    }
    return fmt::format("0x{:X}", static_cast<std::uint32_t>(value));
}

std::string unsigned_imm(std::uint32_t raw) { return fmt::format("0x{:X}", raw & 0xFFFFU); }

std::string relative_target(std::int32_t delta) {
    if (delta < 0) {
        return fmt::format(".-{}", static_cast<std::uint32_t>(-delta));
    }
    return fmt::format(".+{}", static_cast<std::uint32_t>(delta));
}

std::int32_t branch_delta(std::uint32_t raw_imm) {
    const auto imm = static_cast<std::int32_t>(static_cast<std::int16_t>(raw_imm & 0xFFFFU));
    return 4 + (imm << 2);
}

MipsStatement statement(std::uint32_t word, std::string opcode, std::string text, bool text_like) {
    MipsStatement result;
    result.word = word;
    result.opcode = std::move(opcode);
    result.text = std::move(text);
    result.text_like = text_like;
    return result;
}

MipsStatement raw_word(std::uint32_t word, std::string opcode, bool text_like) {
    return statement(word, std::move(opcode), fmt::format(".word 0x{:08X}", word), text_like);
}

MipsStatement disassemble_special(std::uint32_t word) {
    const auto rs = bits(word, 21, 5);
    const auto rt = bits(word, 16, 5);
    const auto rd = bits(word, 11, 5);
    const auto sa = bits(word, 6, 5);
    const auto funct = bits(word, 0, 6);
    const auto canonical_shift = rs == 0;
    const auto canonical_var = sa == 0;
    const auto canonical_alu = sa == 0;
    const auto canonical_hi_lo = rs == 0 && rt == 0 && sa == 0;

    switch (funct) {
    case 0x00:
        if (word == 0) {
            return statement(word, "nop", "nop", true);
        }
        if (canonical_shift) {
            return statement(word, "sll", fmt::format("sll {}, {}, {}", reg(rd), reg(rt), sa), true);
        }
        break;
    case 0x02:
        if (canonical_shift) {
            return statement(word, "srl", fmt::format("srl {}, {}, {}", reg(rd), reg(rt), sa), true);
        }
        break;
    case 0x03:
        if (canonical_shift) {
            return statement(word, "sra", fmt::format("sra {}, {}, {}", reg(rd), reg(rt), sa), true);
        }
        break;
    case 0x04:
        if (canonical_var) {
            return statement(word, "sllv", fmt::format("sllv {}, {}, {}", reg(rd), reg(rt), reg(rs)), true);
        }
        break;
    case 0x06:
        if (canonical_var) {
            return statement(word, "srlv", fmt::format("srlv {}, {}, {}", reg(rd), reg(rt), reg(rs)), true);
        }
        break;
    case 0x07:
        if (canonical_var) {
            return statement(word, "srav", fmt::format("srav {}, {}, {}", reg(rd), reg(rt), reg(rs)), true);
        }
        break;
    case 0x08:
        if (rt == 0 && rd == 0 && sa == 0) {
            return statement(word, "jr", fmt::format("jr {}", reg(rs)), true);
        }
        break;
    case 0x09:
        if (rt == 0 && sa == 0) {
            return statement(word, "jalr", fmt::format("jalr {}, {}", reg(rd), reg(rs)), true);
        }
        break;
    case 0x0C:
    case 0x0D: {
        // gas takes the 20-bit code as two 10-bit fields: bits 16-25, then bits 6-15.
        const auto high = (word >> 16U) & 0x3FFU;
        const auto low = (word >> 6U) & 0x3FFU;
        const auto opcode = funct == 0x0CU ? "syscall" : "break";
        std::string text(opcode);
        if (high != 0 && low == 0) {
            text = fmt::format("{} {}", opcode, high);
        } else if (low != 0) {
            text = fmt::format("{} {}, {}", opcode, high, low);
        }
        return statement(word, opcode, text, true);
    }
    case 0x10:
        if (canonical_hi_lo) {
            return statement(word, "mfhi", fmt::format("mfhi {}", reg(rd)), true);
        }
        break;
    case 0x11:
        if (rt == 0 && rd == 0 && sa == 0) {
            return statement(word, "mthi", fmt::format("mthi {}", reg(rs)), true);
        }
        break;
    case 0x12:
        if (canonical_hi_lo) {
            return statement(word, "mflo", fmt::format("mflo {}", reg(rd)), true);
        }
        break;
    case 0x13:
        if (rt == 0 && rd == 0 && sa == 0) {
            return statement(word, "mtlo", fmt::format("mtlo {}", reg(rs)), true);
        }
        break;
    case 0x18:
        if (rd == 0 && sa == 0) {
            return statement(word, "mult", fmt::format("mult {}, {}", reg(rs), reg(rt)), true);
        }
        break;
    case 0x19:
        if (rd == 0 && sa == 0) {
            return statement(word, "multu", fmt::format("multu {}, {}", reg(rs), reg(rt)), true);
        }
        break;
    case 0x1A:
        if (rd == 0 && sa == 0) {
            // Two-operand div is a gas macro. The destination $zero keeps the one-word instruction.
            return statement(word, "div", fmt::format("div $zero, {}, {}", reg(rs), reg(rt)), true);
        }
        break;
    case 0x1B:
        if (rd == 0 && sa == 0) {
            return statement(word, "divu", fmt::format("divu $zero, {}, {}", reg(rs), reg(rt)), true);
        }
        break;
    case 0x20:
        if (canonical_alu) {
            return statement(word, "add", fmt::format("add {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x21:
        if (canonical_alu) {
            return statement(word, "addu", fmt::format("addu {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x22:
        if (canonical_alu) {
            return statement(word, "sub", fmt::format("sub {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x23:
        if (canonical_alu) {
            return statement(word, "subu", fmt::format("subu {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x24:
        if (canonical_alu) {
            return statement(word, "and", fmt::format("and {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x25:
        if (canonical_alu) {
            return statement(word, "or", fmt::format("or {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x26:
        if (canonical_alu) {
            return statement(word, "xor", fmt::format("xor {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x27:
        if (canonical_alu) {
            return statement(word, "nor", fmt::format("nor {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x2A:
        if (canonical_alu) {
            return statement(word, "slt", fmt::format("slt {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    case 0x2B:
        if (canonical_alu) {
            return statement(word, "sltu", fmt::format("sltu {}, {}, {}", reg(rd), reg(rs), reg(rt)), true);
        }
        break;
    default:
        break;
    }
    // A valid movz/movn/sync/trap is a later-MIPS instruction and is not R3000 code.
    // The same funct with a field that makes it an illegal form still belongs to
    // a code run, which is how the text scan treats an unrecognized SPECIAL word.
    const auto valid_mov = (funct == 0x0AU || funct == 0x0BU) && sa == 0;
    const auto valid_sync = funct == 0x0FU && rs == 0 && rt == 0 && rd == 0 && sa == 0;
    const auto trap = funct == 0x30U || funct == 0x31U || funct == 0x32U || funct == 0x33U || funct == 0x34U || funct == 0x36U;
    return raw_word(word, fmt::format("special{:02X}", funct), !(valid_mov || valid_sync || trap));
}

MipsStatement disassemble_regimm(std::uint32_t word) {
    const auto rs = bits(word, 21, 5);
    const auto kind = bits(word, 16, 5);
    const auto delta = branch_delta(word);
    const char* opcode = nullptr;
    switch (kind) {
    case 0x00:
        opcode = "bltz";
        break;
    case 0x01:
        opcode = "bgez";
        break;
    case 0x10:
        opcode = "bltzal";
        break;
    case 0x11:
        opcode = "bgezal";
        break;
    default:
        break;
    }
    if (opcode == nullptr) {
        return raw_word(word, "regimm", false);
    }
    return statement(word, opcode, fmt::format("{} {}, {}", opcode, reg(rs), relative_target(delta)), true);
}

MipsStatement disassemble_cop(std::uint32_t word, const char* move_prefix, bool text_like) {
    const auto rs = bits(word, 21, 5);
    const auto rt = bits(word, 16, 5);
    const auto rd = bits(word, 11, 5);
    const auto delta = branch_delta(word);
    if ((rs == 0 || rs == 2 || rs == 4 || rs == 6) && bits(word, 0, 11) == 0) {
        const char* opcode = "mfc";
        switch (rs) {
        case 0:
            opcode = "mfc";
            break;
        case 2:
            opcode = "cfc";
            break;
        case 4:
            opcode = "mtc";
            break;
        case 6:
            opcode = "ctc";
            break;
        default:
            break;
        }
        const auto name = fmt::format("{}{}", opcode, move_prefix);
        return statement(word, name, fmt::format("{} {}, {}", name, reg(rt), cop_reg(rd)), text_like);
    }
    if (rs == 8 && (rt == 0 || rt == 1)) {
        const auto name = fmt::format("bc{}{}", move_prefix, rt == 0 ? "f" : "t");
        return statement(word, name, fmt::format("{} {}", name, relative_target(delta)), text_like);
    }
    return raw_word(word, fmt::format("cop{}", move_prefix), text_like);
}

MipsStatement disassemble_cop0(std::uint32_t word) {
    if (bits(word, 25, 1) != 0) {
        const auto funct = bits(word, 0, 6);
        if (bits(word, 6, 19) == 0) {
            const char* opcode = nullptr;
            switch (funct) {
            case 0x01:
                opcode = "tlbr";
                break;
            case 0x02:
                opcode = "tlbwi";
                break;
            case 0x04:
                opcode = "tlbwr";
                break;
            case 0x08:
                opcode = "tlbp";
                break;
            case 0x10:
                opcode = "rfe";
                break;
            default:
                break;
            }
            if (opcode != nullptr) {
                return statement(word, opcode, opcode, true);
            }
        }
        return raw_word(word, "cop0", true);
    }
    return disassemble_cop(word, "0", true);
}

std::string memory_operand(std::uint32_t word) {
    return fmt::format("{}, {}({})", reg(bits(word, 16, 5)), signed_imm(word), reg(bits(word, 21, 5)));
}

}  // namespace

MipsStatement disassemble_mips(std::uint32_t word, std::uint32_t pc) {
    const auto op = bits(word, 26, 6);
    switch (op) {
    case 0x00:
        return disassemble_special(word);
    case 0x01:
        return disassemble_regimm(word);
    case 0x02:
    case 0x03: {
        const auto index = word & 0x03FFFFFFU;
        const auto target = ((pc + 4U) & 0xF0000000U) | (index << 2U);
        const char* opcode = op == 0x02 ? "j" : "jal";
        return statement(word, opcode, fmt::format("{} 0x{:08X}", opcode, target), true);
    }
    case 0x04:
        return statement(word, "beq",
                         fmt::format("beq {}, {}, {}", reg(bits(word, 21, 5)), reg(bits(word, 16, 5)),
                                     relative_target(branch_delta(word))),
                         true);
    case 0x05:
        return statement(word, "bne",
                         fmt::format("bne {}, {}, {}", reg(bits(word, 21, 5)), reg(bits(word, 16, 5)),
                                     relative_target(branch_delta(word))),
                         true);
    case 0x06:
        if (bits(word, 16, 5) == 0) {
            return statement(word, "blez",
                             fmt::format("blez {}, {}", reg(bits(word, 21, 5)), relative_target(branch_delta(word))),
                             true);
        }
        return raw_word(word, "blez", false);
    case 0x07:
        if (bits(word, 16, 5) == 0) {
            return statement(word, "bgtz",
                             fmt::format("bgtz {}, {}", reg(bits(word, 21, 5)), relative_target(branch_delta(word))),
                             true);
        }
        return raw_word(word, "bgtz", false);
    case 0x08:
        return statement(word, "addi",
                         fmt::format("addi {}, {}, {}", reg(bits(word, 16, 5)), reg(bits(word, 21, 5)), signed_imm(word)),
                         true);
    case 0x09:
        return statement(word, "addiu",
                         fmt::format("addiu {}, {}, {}", reg(bits(word, 16, 5)), reg(bits(word, 21, 5)), signed_imm(word)),
                         true);
    case 0x0A:
        return statement(word, "slti",
                         fmt::format("slti {}, {}, {}", reg(bits(word, 16, 5)), reg(bits(word, 21, 5)), signed_imm(word)),
                         true);
    case 0x0B:
        return statement(word, "sltiu",
                         fmt::format("sltiu {}, {}, {}", reg(bits(word, 16, 5)), reg(bits(word, 21, 5)), signed_imm(word)),
                         true);
    case 0x0C:
        return statement(word, "andi",
                         fmt::format("andi {}, {}, {}", reg(bits(word, 16, 5)), reg(bits(word, 21, 5)), unsigned_imm(word)),
                         true);
    case 0x0D:
        return statement(word, "ori",
                         fmt::format("ori {}, {}, {}", reg(bits(word, 16, 5)), reg(bits(word, 21, 5)), unsigned_imm(word)),
                         true);
    case 0x0E:
        return statement(word, "xori",
                         fmt::format("xori {}, {}, {}", reg(bits(word, 16, 5)), reg(bits(word, 21, 5)), unsigned_imm(word)),
                         true);
    case 0x0F:
        if (bits(word, 21, 5) != 0) {
            return raw_word(word, "lui", false);
        }
        return statement(word, "lui", fmt::format("lui {}, {}", reg(bits(word, 16, 5)), unsigned_imm(word)), true);
    case 0x10:
        return disassemble_cop0(word);
    case 0x11:
        return disassemble_cop(word, "1", false);
    case 0x12:
        return disassemble_cop(word, "2", true);
    case 0x20:
        return statement(word, "lb", fmt::format("lb {}", memory_operand(word)), true);
    case 0x21:
        return statement(word, "lh", fmt::format("lh {}", memory_operand(word)), true);
    case 0x22:
        return statement(word, "lwl", fmt::format("lwl {}", memory_operand(word)), true);
    case 0x23:
        return statement(word, "lw", fmt::format("lw {}", memory_operand(word)), true);
    case 0x24:
        return statement(word, "lbu", fmt::format("lbu {}", memory_operand(word)), true);
    case 0x25:
        return statement(word, "lhu", fmt::format("lhu {}", memory_operand(word)), true);
    case 0x26:
        return statement(word, "lwr", fmt::format("lwr {}", memory_operand(word)), true);
    case 0x28:
        return statement(word, "sb", fmt::format("sb {}", memory_operand(word)), true);
    case 0x29:
        return statement(word, "sh", fmt::format("sh {}", memory_operand(word)), true);
    case 0x2A:
        return statement(word, "swl", fmt::format("swl {}", memory_operand(word)), true);
    case 0x2B:
        return statement(word, "sw", fmt::format("sw {}", memory_operand(word)), true);
    case 0x2E:
        return statement(word, "swr", fmt::format("swr {}", memory_operand(word)), true);
    case 0x30:
        return statement(word, "lwc0", fmt::format("lwc0 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         true);
    case 0x31:
        return statement(word, "lwc1", fmt::format("lwc1 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         false);
    case 0x32:
        return statement(word, "lwc2", fmt::format("lwc2 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         true);
    case 0x33:
        return statement(word, "lwc3", fmt::format("lwc3 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         false);
    case 0x38:
        return statement(word, "swc0", fmt::format("swc0 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         true);
    case 0x39:
        return statement(word, "swc1", fmt::format("swc1 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         false);
    case 0x3A:
        return statement(word, "swc2", fmt::format("swc2 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         true);
    case 0x3B:
        return statement(word, "swc3", fmt::format("swc3 {}, {}({})", cop_reg(bits(word, 16, 5)), signed_imm(word),
                                                   reg(bits(word, 21, 5))),
                         false);
    default:
        return raw_word(word, "word", false);
    }
}

}  // namespace psd
