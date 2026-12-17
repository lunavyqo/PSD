#include "cli_runner.hpp"
#include "psd/delink.hpp"
#include "psd/exe_diff.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
}

void append_name(std::vector<std::uint8_t>& out, std::string_view name) {
    out.push_back(static_cast<std::uint8_t>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
}

void append_section(std::vector<std::uint8_t>& out, std::uint32_t id, std::string_view name) {
    out.push_back(0x10);
    append_u32(out, id);
    out.push_back(0x08);
    append_name(out, name);
}

struct EncodedReloc {
    std::uint32_t offset = 0;
    std::uint8_t type = 0;
    std::uint16_t symbol = 0;
    std::int64_t addend = 0;
    bool branch = false;
    int section_id = 2;
};

struct EncodedSymbol {
    std::uint16_t index = 0;
    std::string name;
    std::uint32_t value = 0;
    int section = 2;
    bool defined = true;
    bool local = false;
};

void append_addend(std::vector<std::uint8_t>& out, std::int64_t addend) {
    if (addend == 0) {
        return;
    }
    const bool negative = addend < 0;
    const auto magnitude = negative ? static_cast<std::uint32_t>(-addend) : static_cast<std::uint32_t>(addend);
    out.push_back(negative ? 0x2E : 0x2C);
    out.push_back(0x00);
    append_u32(out, magnitude);
}

void append_expression(std::vector<std::uint8_t>& out, const EncodedReloc& reloc) {
    if (reloc.branch) {
        out.push_back(0x32);
        out.push_back(0x00);
        append_u32(out, 4U);
        out.push_back(0x2E);
        out.push_back(0x2C);
        out.push_back(0x04);
        out.push_back(static_cast<std::uint8_t>(reloc.section_id));
        out.push_back(0x00);
        out.push_back(0x00);
        append_u32(out, reloc.offset + 4U);
    } else if (reloc.type == 0x1E) {
        out.push_back(0x2E);
        out.push_back(0x00);
        append_u32(out, 0x80018000U);
    }
    append_addend(out, reloc.addend);
    out.push_back(0x02);
    append_u16(out, reloc.symbol);
}

struct EncodedSection {
    std::string name;
    int id = 0;
    std::vector<std::uint32_t> words;
    std::vector<EncodedReloc> relocs;
};

std::vector<std::uint8_t> encode_object(const std::vector<EncodedSection>& sections, const std::vector<EncodedSymbol>& symbols) {
    std::vector<std::uint8_t> out = {'L', 'N', 'K', 0x02, 0x2E, 0x07};
    for (const auto& section : sections) {
        append_section(out, static_cast<std::uint32_t>(section.id), section.name);
    }
    for (const auto& section : sections) {
        out.push_back(0x06);
        out.push_back(static_cast<std::uint8_t>(section.id));
        out.push_back(0x00);
        out.push_back(0x02);
        append_u16(out, static_cast<std::uint16_t>(section.words.size() * 4U));
        for (const auto word : section.words) {
            append_u32(out, word);
        }
        for (const auto& reloc : section.relocs) {
            out.push_back(0x0A);
            out.push_back(reloc.type);
            append_u16(out, static_cast<std::uint16_t>(reloc.offset));
            append_expression(out, reloc);
        }
    }
    for (const auto& symbol : symbols) {
        if (!symbol.defined) {
            out.push_back(0x0E);
            append_u16(out, symbol.index);
            append_name(out, symbol.name);
            continue;
        }
        if (symbol.local) {
            out.push_back(0x12);
            append_u16(out, static_cast<std::uint16_t>(symbol.section));
            append_u32(out, symbol.value);
            append_name(out, symbol.name);
            continue;
        }
        out.push_back(0x0C);
        append_u16(out, symbol.index);
        append_u16(out, static_cast<std::uint16_t>(symbol.section));
        append_u32(out, symbol.value);
        append_name(out, symbol.name);
    }
    out.push_back(0x00);
    return out;
}

EncodedSection text_section(std::vector<std::uint32_t> words, std::vector<EncodedReloc> relocs = {}) {
    EncodedSection section;
    section.name = ".text";
    section.id = 2;
    section.words = std::move(words);
    section.relocs = std::move(relocs);
    return section;
}

psd::ObjDiff diff_objects(const std::vector<std::uint8_t>& target, const std::vector<std::uint8_t>& compiled, std::string symbol = {},
                          std::string section = {}) {
    psd::ObjDiffOptions options;
    options.target_name = "target.obj";
    options.compiled_name = "compiled.obj";
    options.symbol = std::move(symbol);
    options.section = std::move(section);
    return psd::test::must(psd::diff_psyq_objects(psd::test::must(psd::parse_psyq_object(target)),
                                                  psd::test::must(psd::parse_psyq_object(compiled)), options));
}

void write_text(const std::filesystem::path& path, std::string_view text) {
    psd::test::must(psd::write_binary_file(
        path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size())));
}

void store_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2U] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3U] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

std::vector<std::uint8_t> make_exe(const std::vector<std::uint32_t>& words, std::uint32_t load) {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    store_u32(bytes, 0x10, load);
    store_u32(bytes, 0x14, 0);
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(words.size() * 4U));
    for (const auto word : words) {
        const auto offset = bytes.size();
        bytes.resize(offset + 4U);
        store_u32(bytes, offset, word);
    }
    return bytes;
}

const psd::PsyqRelocation* find_kind(const psd::PsyqSection& section, psd::PsyqRelocKind kind) {
    for (const auto& reloc : section.relocs) {
        if (reloc.kind == kind) {
            return &reloc;
        }
    }
    return nullptr;
}

}  // namespace

TEST_CASE("psyq object parser keeps branch symbols when the section id is 2") {
    EncodedReloc branch;
    branch.offset = 4;
    branch.type = 0x1E;
    branch.symbol = 10;
    branch.addend = 8;
    branch.branch = true;
    branch.section_id = 2;
    EncodedReloc gprel;
    gprel.offset = 8;
    gprel.type = 0x1E;
    gprel.symbol = 11;
    EncodedSymbol target;
    target.index = 10;
    target.name = "target";
    target.value = 0;
    EncodedSymbol global;
    global.index = 11;
    global.name = "global_data";
    global.defined = false;
    const auto bytes = encode_object({text_section({0x10000000U, 0x8C420000U, 0x00000000U}, {branch, gprel})}, {target, global});
    const auto object = psd::test::must(psd::parse_psyq_object(bytes));
    const auto* text = psd::find_psyq_section(object, ".text");
    REQUIRE(text != nullptr);
    REQUIRE(text->relocs.size() == 2);
    CHECK(text->relocs[0].kind == psd::PsyqRelocKind::Branch);
    CHECK(text->relocs[0].symbol == "target");
    CHECK(text->relocs[0].addend == 8);
    CHECK(text->relocs[0].offset == 4);
    CHECK(text->relocs[1].kind == psd::PsyqRelocKind::GpRel);
    CHECK(text->relocs[1].symbol == "global_data");
    CHECK(text->relocs[1].addend == 0);
    CHECK(psd::find_psyq_section(object, ".rodata") == nullptr);
}

TEST_CASE("psyq parser accepts ASPSX section relocations and debug records") {
    std::vector<std::uint8_t> bytes = {'L', 'N', 'K', 0x02, 0x2E, 0x07};
    append_section(bytes, 0x2801U, ".rdata");
    append_section(bytes, 0x2802U, ".text");
    bytes.push_back(0x1C);
    append_u16(bytes, 1U);
    append_name(bytes, "FUNC.C");
    bytes.push_back(0x06);
    append_u16(bytes, 0x2802U);
    bytes.push_back(0x02);
    append_u16(bytes, 8U);
    append_u32(bytes, 0x3C020000U);
    append_u32(bytes, 0x00000000U);
    bytes.push_back(0x0A);
    bytes.push_back(0x52);
    append_u16(bytes, 0U);
    bytes.push_back(0x2C);
    bytes.push_back(0x04);
    append_u16(bytes, 0x2801U);
    bytes.push_back(0x00);
    append_u32(bytes, 0x10U);
    bytes.push_back(0x0A);
    bytes.push_back(0x10);
    append_u16(bytes, 4U);
    bytes.push_back(0x04);
    append_u16(bytes, 0x2801U);
    bytes.push_back(0x12);
    append_u16(bytes, 0x2802U);
    append_u32(bytes, 0U);
    append_name(bytes, "static_func");
    bytes.push_back(0x30);
    append_u16(bytes, 7U);
    append_u16(bytes, 0x2801U);
    append_u32(bytes, 4U);
    append_name(bytes, "common_sym");
    bytes.push_back(0x4A);
    append_u16(bytes, 0x2802U);
    append_u32(bytes, 0U);
    append_u16(bytes, 1U);
    append_u32(bytes, 1U);
    append_u16(bytes, 30U);
    append_u32(bytes, 0U);
    append_u16(bytes, 31U);
    append_u32(bytes, 0U);
    append_u32(bytes, 0U);
    append_name(bytes, "static_func");
    bytes.push_back(0x4C);
    append_u16(bytes, 0x2802U);
    append_u32(bytes, 4U);
    append_u32(bytes, 10U);
    bytes.push_back(0x38);
    append_u16(bytes, 0U);
    append_u32(bytes, 3U);
    bytes.push_back(0x00);

    const auto object = psd::test::must(psd::parse_psyq_object(bytes));
    const auto* text = psd::find_psyq_section(object, ".text");
    REQUIRE(text != nullptr);
    REQUIRE(text->relocs.size() == 2);
    CHECK(text->relocs[0].kind == psd::PsyqRelocKind::Hi);
    CHECK(text->relocs[0].symbol == ".rdata");
    CHECK(text->relocs[0].addend == 0x10);
    CHECK(text->relocs[1].kind == psd::PsyqRelocKind::Word);
    CHECK(text->relocs[1].symbol == ".rdata");
    CHECK(text->relocs[1].addend == 0);
    bool found_local = false;
    bool found_common = false;
    for (const auto& symbol : object.symbols) {
        if (symbol.name == "static_func" && symbol.defined && symbol.local && symbol.value == 0U) {
            found_local = true;
        }
        if (symbol.name == "common_sym" && symbol.defined && !symbol.local) {
            found_common = true;
        }
    }
    CHECK(found_local);
    CHECK(found_common);
    const auto same = diff_objects(bytes, bytes);
    CHECK(same.match);

    bytes.back() = 0xFF;
    const auto unknown = psd::parse_psyq_object(bytes);
    REQUIRE_FALSE(unknown.ok());
    CHECK(unknown.message().find("FF") != std::string::npos);
}

TEST_CASE("symbol diff continues through an internal branch label") {
    EncodedSymbol func;
    func.index = 1;
    func.name = "func";
    func.value = 0;
    EncodedSymbol first;
    first.name = "$L2";
    first.value = 4;
    first.local = true;
    EncodedSymbol second;
    second.name = "LM2";
    second.value = 8;
    second.local = true;
    EncodedSymbol next;
    next.index = 2;
    next.name = "next";
    next.value = 12;
    const auto bytes = encode_object({text_section({0x00000000U, 0x10000001U, 0x00000000U, 0x03E00008U})},
                                      {func, first, second, next});
    const auto scoped = diff_objects(bytes, bytes, "func");
    CHECK(scoped.match);
    CHECK(scoped.total == 3);
    const auto whole = diff_objects(bytes, bytes);
    CHECK(whole.match);
    CHECK(whole.total == 4);
}

TEST_CASE("object diff reports exact matches, edits, and relocation-only changes") {
    const std::vector<std::uint32_t> program = {0x00000000U, 0x24020001U, 0x03E00008U};
    const auto matched = encode_object({text_section(program)}, {});
    const auto same = diff_objects(matched, matched);
    CHECK(same.match);
    CHECK(same.matched == 3);
    CHECK(same.total == 3);
    const auto same_text = psd::format_obj_diff(same, 3);
    CHECK(same_text.find("exact match") != std::string::npos);
    CHECK(same_text.find("3/3 instructions match (100.0%)") != std::string::npos);
    CHECK(same_text.find("@@") == std::string::npos);

    const auto registers = encode_object({text_section({0x00000000U, 0x24030001U, 0x03E00008U})}, {});
    const auto register_diff = diff_objects(matched, registers);
    CHECK_FALSE(register_diff.match);
    REQUIRE(register_diff.sections.size() == 1);
    REQUIRE(register_diff.sections[0].instructions.size() == 3);
    CHECK(register_diff.sections[0].instructions[0].kind == psd::ObjDiffKind::Equal);
    CHECK(register_diff.sections[0].instructions[1].kind == psd::ObjDiffKind::Instruction);
    CHECK(register_diff.sections[0].instructions[2].kind == psd::ObjDiffKind::Equal);
    const auto register_text = psd::format_obj_diff(register_diff, 0);
    CHECK(register_text.find("; instruction") != std::string::npos);
    CHECK(register_text.find("addiu $v0, $zero, 0x1") != std::string::npos);
    CHECK(register_text.find("addiu $v1, $zero, 0x1") != std::string::npos);
    CHECK(register_text.find(" nop") == std::string::npos);

    const auto inserted = encode_object({text_section({0x00000000U, 0x03E00008U})}, {});
    const auto insert_diff = diff_objects(matched, inserted);
    CHECK_FALSE(insert_diff.match);
    CHECK(insert_diff.matched == 2);
    CHECK(insert_diff.total == 3);
    REQUIRE(insert_diff.sections[0].instructions.size() == 3);
    CHECK(insert_diff.sections[0].instructions[0].kind == psd::ObjDiffKind::Equal);
    CHECK(insert_diff.sections[0].instructions[1].kind == psd::ObjDiffKind::Delete);
    CHECK(insert_diff.sections[0].instructions[2].kind == psd::ObjDiffKind::Equal);
    CHECK(insert_diff.sections[0].instructions[2].target.text == "jr $ra");
    CHECK(psd::format_obj_diff(insert_diff, 3).find("; delete") != std::string::npos);

    EncodedReloc left_hi;
    left_hi.type = 0x52;
    left_hi.symbol = 10;
    EncodedReloc right_hi = left_hi;
    right_hi.symbol = 11;
    EncodedReloc right_addend = left_hi;
    right_addend.addend = 8;
    EncodedSymbol alpha;
    alpha.index = 10;
    alpha.name = "alpha";
    alpha.defined = false;
    EncodedSymbol beta;
    beta.index = 11;
    beta.name = "beta";
    beta.defined = false;
    const auto lui = std::vector<std::uint32_t>{0x3C020000U};
    const auto reloc_target = diff_objects(encode_object({text_section(lui, {left_hi})}, {alpha}),
                                           encode_object({text_section(lui, {right_hi})}, {alpha, beta}));
    CHECK_FALSE(reloc_target.match);
    CHECK(reloc_target.sections[0].instructions[0].kind == psd::ObjDiffKind::Reloc);
    CHECK(psd::format_obj_diff(reloc_target, 3).find("; reloc") != std::string::npos);
    const auto reloc_addend = diff_objects(encode_object({text_section(lui, {left_hi})}, {alpha}),
                                           encode_object({text_section(lui, {right_addend})}, {alpha}));
    CHECK(reloc_addend.sections[0].instructions[0].kind == psd::ObjDiffKind::Reloc);
    CHECK(psd::format_obj_diff(reloc_addend, 3).find("alpha+0x8") != std::string::npos);

    EncodedSymbol func;
    func.index = 10;
    func.name = "func";
    func.value = 0;
    EncodedSymbol other;
    other.index = 11;
    other.name = "other";
    other.value = 8;
    const std::vector<std::uint32_t> two = {0x00000000U, 0x00000000U, 0x24020001U, 0x03E00008U};
    const std::vector<std::uint32_t> two_changed = {0x00000000U, 0x00000000U, 0x24030001U, 0x03E00008U};
    const auto left_two = encode_object({text_section(two)}, {func, other});
    const auto right_two = encode_object({text_section(two_changed)}, {func, other});
    const auto only_func = diff_objects(left_two, right_two, "func");
    CHECK(only_func.match);
    CHECK(only_func.matched == 2);
    CHECK(only_func.sections[0].symbol == "func");
    CHECK_FALSE(diff_objects(left_two, right_two).match);
    const auto missing = psd::diff_psyq_objects(psd::test::must(psd::parse_psyq_object(left_two)),
                                                psd::test::must(psd::parse_psyq_object(right_two)),
                                                psd::ObjDiffOptions{"target.obj", "compiled.obj", "absent", {}, 3});
    REQUIRE_FALSE(missing.ok());
    CHECK(missing.message().find("absent") != std::string::npos);
    CHECK(missing.message().find("missing") != std::string::npos);

    EncodedSection data;
    data.name = ".rdata";
    data.id = 1;
    data.words = {0x00000001U};
    const auto with_data = encode_object({text_section(program), data}, {});
    EncodedSection data_changed = data;
    data_changed.words = {0x00000002U};
    const auto data_diff = encode_object({text_section(program), data_changed}, {});
    CHECK(diff_objects(with_data, data_diff, {}, ".text").match);
    CHECK_FALSE(diff_objects(with_data, data_diff).match);
    const auto parsed_data = psd::test::must(psd::parse_psyq_object(with_data));
    CHECK(psd::find_psyq_section(parsed_data, ".rodata") != nullptr);

    const auto json = nlohmann::json::parse(psd::format_obj_diff_json(register_diff));
    CHECK(json.at("match") == false);
    CHECK(json.at("matched") == 2);
    CHECK(json.at("total") == 3);
    CHECK(json.at("sections").at(0).at("instructions").at(1).at("kind") == "instruction");
    CHECK(json.at("sections").at(0).at("instructions").at(1).at("target").at("text") == "addiu $v0, $zero, 0x1");
}

TEST_CASE("delinked branch relocations keep the local symbol") {
    const auto dir = psd::test::make_temp_dir("diff-delink-branch");
    const std::uint32_t load = 0x80010000U;
    const std::vector<std::uint32_t> words = {0x00000000U, 0x10000001U, 0x00000000U, 0x00000000U};
    psd::test::must(psd::write_binary_file(dir / "main.exe", make_exe(words, load)));
    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010010 kind:code align:4\n"
               "categories: text\n"
               "src/a.cpp:\n"
               "    .text start:0x80010000 end:0x80010010\n"
               "    complete\n");
    write_text(dir / "symbols.txt",
               "func kind:function(size=0x10,mips) addr:0x80010000\n"
               "local_label kind:label addr:0x8001000C local\n");
    write_text(dir / "relocs.txt", "from:0x80010004 kind:branch to:0x8001000C module:main\n");
    psd::DelinkOptions options;
    options.output = dir / "out";
    psd::DelinkModuleSpec spec;
    spec.name = "main";
    spec.binary = dir / "main.exe";
    spec.delinks = dir / "delinks.txt";
    spec.symbols = dir / "symbols.txt";
    spec.relocs = dir / "relocs.txt";
    options.modules.push_back(std::move(spec));
    const auto report = psd::delink(options);
    if (!report.ok()) {
        FAIL(report.message());
    }
    REQUIRE(report.value().objects.size() == 1);
    const auto bytes = psd::test::must(psd::read_binary_file(report.value().objects[0].path));
    const auto object = psd::test::must(psd::parse_psyq_object(bytes));
    const auto* text = psd::find_psyq_section(object, ".text");
    REQUIRE(text != nullptr);
    const auto* branch = find_kind(*text, psd::PsyqRelocKind::Branch);
    REQUIRE(branch != nullptr);
    CHECK(branch->offset == 4U);
    CHECK(branch->addend == 0);
    CHECK(branch->symbol.find("local_label") != std::string::npos);
}

TEST_CASE("exe diff command exits 0, 1, and 2") {
    const auto dir = psd::test::make_temp_dir("diff-cli");
    const auto same = encode_object({text_section({0x00000000U, 0x03E00008U})}, {});
    const auto changed = encode_object({text_section({0x24020001U, 0x03E00008U})}, {});
    const auto target = dir / "target.obj";
    const auto compiled = dir / "compiled.obj";
    psd::test::must(psd::write_binary_file(target, same));
    psd::test::must(psd::write_binary_file(compiled, same));
    const auto match = psd::test::run_psd({L"exe", L"diff", target.wstring(), compiled.wstring()});
    CHECK(match.code == 0);
    CHECK(match.output.find("exact match") != std::string::npos);

    psd::test::must(psd::write_binary_file(compiled, changed));
    const auto mismatch = psd::test::run_psd({L"exe", L"diff", target.wstring(), compiled.wstring(), L"--json"});
    CHECK(mismatch.code == 1);
    CHECK(mismatch.output.find("instructions match") == std::string::npos);
    const auto json = nlohmann::json::parse(mismatch.output);
    CHECK(json.at("match") == false);

    const auto missing = psd::test::run_psd({L"exe", L"diff", target.wstring(), compiled.wstring(), L"--symbol", L"absent"});
    CHECK(missing.code == 2);
    CHECK(missing.output.find("missing") != std::string::npos);

    const auto usage = psd::test::run_psd({L"exe", L"diff"});
    CHECK(usage.code == 2);
    const auto help = psd::test::run_psd({L"exe", L"diff", L"--help"});
    CHECK(help.code == 0);
    CHECK(help.output.find("--symbol") != std::string::npos);
    CHECK(help.output.find("--json") != std::string::npos);
}

TEST_CASE("exe diff normalizes same-object section and symbol relocations") {
    psd::PsyqObject target;
    psd::PsyqSection target_text;
    target_text.id = 2;
    target_text.name = ".text";
    // jal 0x00000000 (placeholder), nop, jr $ra, nop
    const std::vector<std::uint32_t> target_words = {0x0C000000U, 0x00000000U, 0x03E00008U, 0x00000000U};
    for (const auto w : target_words) {
        const auto pos = target_text.bytes.size();
        target_text.bytes.resize(pos + 4U);
        store_u32(target_text.bytes, pos, w);
    }
    psd::PsyqRelocation t_reloc;
    t_reloc.offset = 0;
    t_reloc.type = 0x4A;
    t_reloc.kind = psd::PsyqRelocKind::Jump;
    t_reloc.symbol = "helper";
    t_reloc.addend = 0;
    target_text.relocs.push_back(t_reloc);
    target.sections.push_back(target_text);
    target.symbols.push_back(psd::PsyqSymbol{"caller", 1, 0, 2, true, false});
    target.symbols.push_back(psd::PsyqSymbol{"helper", 2, 8, 2, true, false});

    psd::PsyqObject compiled;
    psd::PsyqSection compiled_text;
    compiled_text.id = 2;
    compiled_text.name = ".text";
    // ASPSX may emit non-zero word bits (e.g., 0x0C000002) with .text + 0x8
    const std::vector<std::uint32_t> compiled_words = {0x0C000002U, 0x00000000U, 0x03E00008U, 0x00000000U};
    for (const auto w : compiled_words) {
        const auto pos = compiled_text.bytes.size();
        compiled_text.bytes.resize(pos + 4U);
        store_u32(compiled_text.bytes, pos, w);
    }
    psd::PsyqRelocation c_reloc;
    c_reloc.offset = 0;
    c_reloc.type = 0x4A;
    c_reloc.kind = psd::PsyqRelocKind::Jump;
    c_reloc.symbol = ".text";
    c_reloc.addend = 8;
    compiled_text.relocs.push_back(c_reloc);
    compiled.sections.push_back(compiled_text);
    compiled.symbols.push_back(psd::PsyqSymbol{"caller", 1, 0, 2, true, false});
    compiled.symbols.push_back(psd::PsyqSymbol{"helper", 2, 8, 2, true, false});

    const auto full = psd::test::must(psd::diff_psyq_objects(target, compiled, {}));
    CHECK(full.match);
    CHECK(full.matched == full.total);

    psd::ObjDiffOptions sym_opts;
    sym_opts.symbol = "caller";
    const auto by_sym = psd::test::must(psd::diff_psyq_objects(target, compiled, sym_opts));
    CHECK(by_sym.match);

    // Mismatched section target offset must still report a reloc diff
    compiled.sections[0].relocs[0].addend = 12;
    const auto mismatch = psd::test::must(psd::diff_psyq_objects(target, compiled, {}));
    CHECK(!mismatch.match);
}
