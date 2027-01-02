#include "cli_runner.hpp"
#include "psd/exe_tools.hpp"

#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

void write_text(const std::filesystem::path& path, std::string_view text) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary);
    REQUIRE(out.good());
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

void write_u32(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t value) {
    buf[off] = static_cast<std::uint8_t>(value & 0xFFU);
    buf[off + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    buf[off + 2U] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    buf[off + 3U] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

std::string read_text(const std::filesystem::path& path) {
    const auto bytes = psd::test::must(psd::read_binary_file(path));
    return std::string(bytes.begin(), bytes.end());
}

bool has(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }

std::uint32_t jump_to(std::uint32_t addr) { return 0x08000000U | ((addr >> 2U) & 0x03FFFFFFU); }

// Four 0x40-byte functions at 0x80010100. The first three switch on a
// five-entry table at the given .rodata offsets.
void stage_switches(const std::filesystem::path& dir, const std::vector<std::uint32_t>& tables) {
    std::vector<std::uint8_t> bin(0x300, 0);
    std::string functions;
    const char* names[] = {"80010100", "80010140", "80010180", "800101C0"};
    for (std::uint32_t i = 0; i < 4U; ++i) {
        const std::uint32_t f = 0x80010100U + i * 0x40U;
        const std::size_t at = 0x100U + i * 0x40U;
        functions += std::string(names[i]) + " 00000040 func_" + names[i] + "\n";
        std::vector<std::uint32_t> code(16, 0U);
        if (i < tables.size()) {
            code = {0x2C820005U, 0x1040000AU, 0x00041080U, 0x3C018001U, 0x00220821U, 0x8C220000U | tables[i],
                    0U,          0x00400008U, 0U,          jump_to(f + 0x30U), 0U, 0U, 0U, 0U, 0U, 0U};
            for (std::uint32_t k = 0; k < 5U; ++k) {
                write_u32(bin, tables[i] + k * 4U, f + (k < 2U ? 0x24U : 0x30U));
            }
        } else {
            code[0] = 0x3C028002U;  // lui $v0, 0x8002
            code[1] = 0x8C428000U;  // lw $v0, -0x8000($v0): between .text and .bss
            code[2] = jump_to(f + 0x30U);
        }
        code[12] = 0x03E00008U;
        for (std::size_t k = 0; k < code.size(); ++k) {
            write_u32(bin, at + k * 4U, code[k]);
        }
    }
    psd::test::must(psd::write_binary_file(dir / "mod.bin", bin));
    write_text(dir / "asm" / "mod.bin" / "functions.txt", functions);
    write_text(dir / "delinks.txt",
               ".rodata start:0x80010000 end:0x80010100 kind:rodata align:4\n"
               ".text start:0x80010100 end:0x80010300 kind:code align:4\n"
               ".bss start:0x80020000 end:0x80020010 kind:bss align:4\n");
    write_text(dir / "symbols.txt", "");
    write_text(dir / "relocs.txt", "");
    write_text(dir / "build.json", R"({
  "output": "build",
  "modules": [
    {
      "name": "mod",
      "object": "mod.bin",
      "delinks": "delinks.txt",
      "symbols": "symbols.txt",
      "relocs": "relocs.txt",
      "base": "0x80010000",
      "sources": []
    }
  ]
}
)");
}

psd::ScaffoldSliceReport slice_one(const std::filesystem::path& dir, std::uint32_t start, bool no_extend = false) {
    psd::ScaffoldSliceRequest req;
    req.manifest = dir / "build.json";
    req.module = "mod";
    req.start = start;
    req.count = 1;
    req.no_extend = no_extend;
    return psd::test::must(psd::scaffold_slice(req));
}

void delink_all(const std::filesystem::path& dir) {
    auto options = psd::test::must(psd::load_delink_config(dir / "build.json"));
    options.output = dir / "out";
    psd::test::must(psd::delink(options));
}

}  // namespace

TEST_CASE("exe slice relocates jumps inside a function and skips fixed RAM") {
    const auto dir = psd::test::make_temp_dir("exe-slice-jumps");
    stage_switches(dir, {});
    write_text(dir / "include" / "types.h", "");
    write_text(dir / "include" / "mod.h", "");
    const auto rep = slice_one(dir, 0x80010100U);
    CHECK(rep.added_relocs ==
          std::vector<std::string>{"from:0x80010108 kind:jump to:0x80010100 add:0x30 module:mod"});
    CHECK(rep.added_symbols.size() == 1U);
    CHECK(rep.rodata_section.empty());
    CHECK(read_text(dir / "src" / "mod" / "mod_80010100.c").rfind("#include \"types.h\"\n#include \"mod.h\"\n\n", 0) == 0U);
    delink_all(dir);

    write_text(dir / "include" / "common.h", "");
    write_text(dir / "include" / "ram.h", "#define WORK_RAM ((int *)0x80018000)\n");
    slice_one(dir, 0x80010180U);
    CHECK(read_text(dir / "src" / "mod" / "mod_80010180.c").rfind("#include \"common.h\"\n", 0) == 0U);

    psd::FunctionContextRequest context;
    context.manifest = dir / "build.json";
    context.module = "mod";
    context.start = 0x80010100U;
    const auto text = psd::test::must(psd::build_function_context(context)).markdown;
    CHECK(has(text, "WORK_RAM"));
    CHECK_FALSE(has(text, "0x80010130"));
}

TEST_CASE("exe slice sets up jump tables and joins them across neighbors") {
    const auto dir = psd::test::make_temp_dir("exe-slice-tables");
    stage_switches(dir, {0x00U, 0x18U, 0x2CU});

    auto rep = slice_one(dir, 0x80010140U);
    CHECK(rep.rodata_section == ".rodata");
    CHECK(rep.rodata_start == 0x80010018U);
    CHECK(rep.rodata_end == 0x8001002CU);
    CHECK(rep.jump_tables == std::vector<std::string>{"0x80010018 (5 entries)"});
    CHECK(rep.notes.empty());
    CHECK(has(read_text(dir / "delinks.txt"),
              "src/mod/mod_80010140.c:\n    .rodata start:0x80010018 end:0x8001002C\n"
              "    .text start:0x80010140 end:0x80010180\n"));
    CHECK(has(read_text(dir / "symbols.txt"), "D_80010018 kind:data(word[5]) addr:0x80010018\n"));
    const auto relocs = read_text(dir / "relocs.txt");
    CHECK(has(relocs, "from:0x80010018 kind:word to:0x80010140 add:0x24 module:mod\n"));
    CHECK(has(relocs, "from:0x80010028 kind:word to:0x80010140 add:0x30 module:mod\n"));
    CHECK(has(relocs, "from:0x8001014C kind:hi to:0x80010018 module:mod\n"));
    CHECK(has(relocs, "from:0x80010154 kind:lo to:0x80010018 module:mod\n"));

    // The table before it fits once alignment padding is included.
    rep = slice_one(dir, 0x80010100U);
    CHECK(rep.extended_existing);
    CHECK(rep.rodata_start == 0x80010000U);
    CHECK(rep.rodata_end == 0x8001002CU);
    CHECK(has(read_text(dir / "delinks.txt"), "    .rodata start:0x80010000 end:0x8001002C\n"));

    // The table after it is not aligned for this file.
    psd::ScaffoldSliceRequest named;
    named.manifest = dir / "build.json";
    named.module = "mod";
    named.start = 0x80010180U;
    named.count = 1;
    named.source_file = "src/mod/mod_80010140.c";
    named.dry_run = true;
    rep = psd::test::must(psd::scaffold_slice(named));
    CHECK(rep.extended_existing);
    CHECK(rep.rodata_section.empty());
    REQUIRE(rep.notes.size() == 1U);
    CHECK(has(rep.notes[0], "jump tables not set up"));

    rep = slice_one(dir, 0x80010180U);
    CHECK_FALSE(rep.extended_existing);
    CHECK(rep.rodata_start == 0x8001002CU);
    REQUIRE(rep.notes.size() == 1U);
    CHECK(has(rep.notes[0], "kept separate from src/mod/mod_80010140.c"));
    delink_all(dir);

    psd::FunctionContextRequest context;
    context.manifest = dir / "build.json";
    context.module = "mod";
    context.start = 0x80010100U;
    const auto text = psd::test::must(psd::build_function_context(context)).markdown;
    CHECK(has(text, "`0x80010000`, 5 entries, used by the jump at `0x8001011C`: [0-1] 80010124 [2-4] 80010130\n"));
    CHECK_FALSE(has(text, "Referenced Symbols"));
}

TEST_CASE("exe slice and merge respect other owners of .rodata") {
    const auto dir = psd::test::make_temp_dir("exe-slice-tables-merge");
    stage_switches(dir, {0x00U, 0x18U, 0x2CU});
    slice_one(dir, 0x80010100U, true);
    slice_one(dir, 0x80010140U, true);
    slice_one(dir, 0x80010180U, true);
    slice_one(dir, 0x800101C0U, true);
    psd::MergeSlicesRequest merge;
    merge.manifest = dir / "build.json";
    const auto runs = psd::test::must(psd::merge_slices(merge)).modules[0].runs;
    REQUIRE(runs.size() == 2U);
    CHECK(runs[0].absorbed_files == std::vector<std::string>{"src/mod/mod_80010140.c"});
    CHECK(runs[1].absorbed_files == std::vector<std::string>{"src/mod/mod_800101C0.c"});

    const auto other = psd::test::make_temp_dir("exe-slice-tables-taken");
    stage_switches(other, {0x00U, 0x18U});
    write_text(other / "delinks.txt", read_text(other / "delinks.txt") +
                                          "src/mod/data.c:\n    .rodata start:0x80010000 end:0x80010010\n");
    auto rep = slice_one(other, 0x80010100U);
    CHECK(rep.rodata_section.empty());
    REQUIRE(rep.notes.size() == 1U);
    CHECK(has(rep.notes[0], "overlap .rodata of src/mod/data.c"));

    write_text(other / "do-not-touch-ranges.txt", "mod 0x80010018 0x14\n");
    rep = slice_one(other, 0x80010140U);
    CHECK(rep.rodata_section.empty());
    CHECK_FALSE(has(read_text(other / "relocs.txt"), "kind:word"));
}

TEST_CASE("exe slice scans MIPS relocs and scaffolds sorted delinks, symbols, relocs, and stub") {
    const auto dir = psd::test::make_temp_dir("exe-slice");
    // Raw overlay at 0x80065A84 with 16 bytes:
    // 0x80065A84: lui $v0, 0x8007       (0x3C028007)
    // 0x80065A88: lw  $v0, 0x1000($v0)  (0x8C421000) -> 0x80071000 (in .data)
    // 0x80065A8C: jr  $ra               (0x03E00008)
    // 0x80065A90: nop                   (0x00000000)
    std::vector<std::uint8_t> bin(0x100, 0);
    write_u32(bin, 0x0, 0x3C028007U);
    write_u32(bin, 0x4, 0x8C421000U);
    write_u32(bin, 0x8, 0x03E00008U);
    write_u32(bin, 0xC, 0x00000000U);
    psd::test::must(psd::write_binary_file(dir / "mod.bin", bin));

    write_text(dir / "config" / "mod.delinks.txt",
               ".text start:0x80065A84 end:0x80066000 kind:code align:4\n"
               ".data start:0x80070000 end:0x80072000 kind:data align:4\n");
    write_text(dir / "config" / "mod.symbols.txt", "");
    write_text(dir / "config" / "mod.relocs.txt", "");
    write_text(dir / "asm" / "mod.bin" / "functions.txt", "80065A84 00000010 func_80065A84\n");
    write_text(dir / "build.json",
               "{\n"
               "  \"output\": \"build\",\n"
               "  \"modules\": [\n"
               "    {\n"
               "      \"name\": \"mod\",\n"
               "      \"object\": \"mod.bin\",\n"
               "      \"delinks\": \"config/mod.delinks.txt\",\n"
               "      \"symbols\": \"config/mod.symbols.txt\",\n"
               "      \"relocs\": \"config/mod.relocs.txt\",\n"
               "      \"base\": \"0x80065A84\",\n"
               "      \"sources\": []\n"
               "    }\n"
               "  ]\n"
               "}\n");

    psd::ScaffoldSliceRequest req;
    req.manifest = dir / "build.json";
    req.module = "mod";
    req.start = 0x80065A84U;
    req.count = 1;
    const auto rep = psd::test::must(psd::scaffold_slice(req));
    CHECK(rep.start == 0x80065A84U);
    CHECK(rep.end == 0x80065A94U);
    CHECK(rep.function_count == 1U);
    CHECK(rep.added_symbols.size() == 2U);
    CHECK(rep.added_relocs.size() == 2U);
    CHECK(rep.wrote_stub);
    CHECK(std::filesystem::is_regular_file(dir / "src" / "mod" / "mod_80065A84.c"));

    // Overlap must be rejected on a second attempt
    const auto dup = psd::scaffold_slice(req);
    CHECK(!dup.ok());
    CHECK(dup.message().find("overlaps") != std::string::npos);
}

TEST_CASE("exe merge detects adjacent slice runs and static collisions") {
    const auto dir = psd::test::make_temp_dir("exe-merge");
    std::vector<std::uint8_t> bin(0x40, 0);
    psd::test::must(psd::write_binary_file(dir / "mod.bin", bin));
    write_text(dir / "src" / "mod" / "a.c", "#include \"common.h\"\nstatic int helper(void) { return 1; }\nvoid f1(void) {}\n");
    write_text(dir / "src" / "mod" / "b.c", "#include \"common.h\"\nstatic int helper(void) { return 2; }\nvoid f2(void) {}\n");
    write_text(dir / "src" / "mod" / "c.c", "#include \"common.h\"\nvoid f3(void) {}\n");
    write_text(dir / "config" / "mod.delinks.txt",
               ".text start:0x80065A84 end:0x80065B00 kind:code align:4\n"
               "src/mod/a.c:\n"
               "    .text start:0x80065A84 end:0x80065A94\n"
               "src/mod/b.c:\n"
               "    .text start:0x80065A94 end:0x80065AA4\n"
               "src/mod/c.c:\n"
               "    .text start:0x80065AA4 end:0x80065AB4\n");
    write_text(dir / "config" / "mod.symbols.txt", "");
    write_text(dir / "config" / "mod.relocs.txt", "");
    write_text(dir / "build.json",
               "{\n"
               "  \"output\": \"build\",\n"
               "  \"modules\": [\n"
               "    {\n"
               "      \"name\": \"mod\",\n"
               "      \"object\": \"mod.bin\",\n"
               "      \"delinks\": \"config/mod.delinks.txt\",\n"
               "      \"symbols\": \"config/mod.symbols.txt\",\n"
               "      \"relocs\": \"config/mod.relocs.txt\",\n"
               "      \"base\": \"0x80065A84\",\n"
               "      \"sources\": [\"src/mod/a.c\", \"src/mod/b.c\", \"src/mod/c.c\"]\n"
               "    }\n"
               "  ]\n"
               "}\n");

    psd::MergeSlicesRequest req;
    req.manifest = dir / "build.json";
    req.apply = false;
    const auto rep = psd::test::must(psd::merge_slices(req));
    REQUIRE(rep.modules.size() == 1U);
    REQUIRE(rep.modules[0].runs.size() == 1U);
    CHECK(rep.modules[0].runs[0].keep_file == "src/mod/a.c");
    CHECK(rep.modules[0].runs[0].absorbed_files.size() == 2U);
    CHECK(rep.modules[0].runs[0].static_collisions.size() == 1U);

    // CLI help checks for all four new subcommands
    CHECK(psd::test::run_psd({L"exe", L"unit", L"--help"}).code == 0);
    CHECK(psd::test::run_psd({L"exe", L"slice", L"--help"}).code == 0);
    CHECK(psd::test::run_psd({L"exe", L"merge", L"--help"}).code == 0);
    CHECK(psd::test::run_psd({L"exe", L"context", L"--help"}).code == 0);
}

TEST_CASE("exe slice extends adjacent slices without duplicates, sorts configs, and preserves build.json formatting") {
    const auto dir = psd::test::make_temp_dir("exe-slice-clean");
    std::vector<std::uint8_t> bin(0x100, 0);
    // Function 1 @ 0x80065A84 (0x10B): lui $v0, 0x8007; lw $v0, 0x1004($v0); jr $ra; nop
    write_u32(bin, 0x00, 0x3C028007U);
    write_u32(bin, 0x04, 0x8C421004U);
    write_u32(bin, 0x08, 0x03E00008U);
    write_u32(bin, 0x0C, 0x00000000U);
    // Function 2 @ 0x80065A94 (0x10B): lui $v0, 0x8007; lw $v0, 0x1008($v0); jr $ra; nop
    write_u32(bin, 0x10, 0x3C028007U);
    write_u32(bin, 0x14, 0x8C421008U);
    write_u32(bin, 0x18, 0x03E00008U);
    write_u32(bin, 0x1C, 0x00000000U);
    // Function 3 @ 0x80065AB4 (0x10B, non-adjacent): jr $ra; nop; nop; nop
    write_u32(bin, 0x30, 0x03E00008U);
    psd::test::must(psd::write_binary_file(dir / "mod.bin", bin));

    write_text(dir / "config" / "mod.delinks.txt",
               ".text start:0x80065A84 end:0x80066000 kind:code align:4\n"
               ".data start:0x80070000 end:0x80072000 kind:data align:4\n"
               "src/mod/mod_80065A84.c:\n"
               "    .text start:0x80065A84 end:0x80065A94\n");
    write_text(dir / "config" / "mod.symbols.txt",
               "func_80065A84 kind:function(size=0x10) addr:0x80065A84\n"
               "D_80071000 kind:data addr:0x80071000\n"
               "D_80071020 kind:data addr:0x80071020\n");
    write_text(dir / "config" / "mod.relocs.txt",
               "from:0x80065A84 kind:hi to:0x80071004 module:mod\n"
               "from:0x80065AF0 kind:hi to:0x80071020 module:mod\n");
    write_text(dir / "asm" / "mod.bin" / "functions.txt",
               "80065A84 00000010 func_80065A84\n"
               "80065A94 00000010 func_80065A94\n"
               "80065AB4 00000010 func_80065AB4\n");
    write_text(dir / "src" / "mod" / "mod_80065A84.c", "#include \"common.h\"\nvoid func_80065A84(void) {}\n");
    const std::string original_manifest =
        "{\n"
        "    \"output\": \"build\",\n"
        "    \"modules\": [\n"
        "        {\n"
        "            \"name\": \"mod\",\n"
        "            \"object\": \"mod.bin\",\n"
        "            \"delinks\": \"config/mod.delinks.txt\",\n"
        "            \"symbols\": \"config/mod.symbols.txt\",\n"
        "            \"relocs\": \"config/mod.relocs.txt\",\n"
        "            \"base\": \"0x80065A84\",\n"
        "            \"sources\": [\n"
        "                \"src/mod/mod_80065A84.c\"\n"
        "            ]\n"
        "        }\n"
        "    ]\n"
        "}\n";
    write_text(dir / "build.json", original_manifest);

    // 1. Slicing adjacent function 2 extends src/mod/mod_80065A84.c in place (no duplicate block, build.json untouched)
    psd::ScaffoldSliceRequest ext_req;
    ext_req.manifest = dir / "build.json";
    ext_req.module = "mod";
    ext_req.start = 0x80065A94U;
    ext_req.count = 1;
    const auto ext_rep = psd::test::must(psd::scaffold_slice(ext_req));
    CHECK(ext_rep.extended_existing);
    CHECK(ext_rep.source_file == "src/mod/mod_80065A84.c");
    const auto delinks_after = psd::test::must(psd::read_binary_file(dir / "config" / "mod.delinks.txt"));
    const std::string delinks_str(delinks_after.begin(), delinks_after.end());
    CHECK(delinks_str.find("start:0x80065A84 end:0x80065AA4") != std::string::npos);
    CHECK(delinks_str.find("src/mod/mod_80065A84.c:") == delinks_str.rfind("src/mod/mod_80065A84.c:"));

    // Verify symbols and relocs were inserted in sorted address order
    const auto syms_after = psd::test::must(psd::read_binary_file(dir / "config" / "mod.symbols.txt"));
    const std::string syms_str(syms_after.begin(), syms_after.end());
    CHECK(syms_str.find("D_80071000") < syms_str.find("D_80071008"));
    CHECK(syms_str.find("D_80071008") < syms_str.find("D_80071020"));

    const auto rels_after = psd::test::must(psd::read_binary_file(dir / "config" / "mod.relocs.txt"));
    const std::string rels_str(rels_after.begin(), rels_after.end());
    CHECK(rels_str.find("from:0x80065A84") < rels_str.find("from:0x80065A94"));
    CHECK(rels_str.find("from:0x80065A94") < rels_str.find("from:0x80065AF0"));

    // build.json untouched for extension
    const auto m1 = psd::test::must(psd::read_binary_file(dir / "build.json"));
    CHECK(std::string(m1.begin(), m1.end()) == original_manifest);

    // 2. Slicing non-adjacent function 3 inserts 1 surgical line preserving 4-space indentation
    psd::ScaffoldSliceRequest new_req;
    new_req.manifest = dir / "build.json";
    new_req.module = "mod";
    new_req.start = 0x80065AB4U;
    new_req.count = 1;
    const auto new_rep = psd::test::must(psd::scaffold_slice(new_req));
    CHECK(!new_rep.extended_existing);
    CHECK(new_rep.source_file == "src/mod/mod_80065AB4.c");
    const auto m2 = psd::test::must(psd::read_binary_file(dir / "build.json"));
    const std::string m2_str(m2.begin(), m2.end());
    CHECK(m2_str.find("                \"src/mod/mod_80065A84.c\",\n                \"src/mod/mod_80065AB4.c\"\n") != std::string::npos);
    CHECK(m2_str.find("    \"output\": \"build\",") != std::string::npos);
}

TEST_CASE("exe context bundles disasm, Hex-Rays, interior offsets, transitive structs, callee call sites, and rodata") {
    const auto dir = psd::test::make_temp_dir("exe-context");
    std::vector<std::uint8_t> bin(0x200, 0);
    // 0x80065A84: lui $v0, 0x8006; lw $v0, 0x5B88($v0) -> 0x80065B88 (interior +0x04 of D_80065B84)
    // 0x80065A8C: lui $at, 0x8006; addu $at, $at, $a3; lhu $a0, 0x5BC0($at) -> 0x80065BC0 (indexed array -> rodata string "hello!")
    // 0x80065A98: jal 0x80065AC0 (untyped callee)
    // 0x80065A9C: nop
    // 0x80065AA0: jr $ra; nop
    write_u32(bin, 0x00, 0x3C028006U);
    write_u32(bin, 0x04, 0x8C425B88U);
    write_u32(bin, 0x08, 0x3C018006U);  // lui $at, 0x8006
    write_u32(bin, 0x0C, 0x00270821U);  // addu $at, $at, $a3
    write_u32(bin, 0x10, 0x94245BC0U);  // lhu $a0, 0x5BC0($at)
    write_u32(bin, 0x14, 0x0C0196B0U);  // jal 0x80065AC0
    write_u32(bin, 0x18, 0x00000000U);
    write_u32(bin, 0x1C, 0x03E00008U);
    write_u32(bin, 0x20, 0x00000000U);
    const char msg[] = "hello!";
    for (std::size_t i = 0; i < sizeof(msg); ++i) {
        bin[0x13C + i] = static_cast<std::uint8_t>(msg[i]);  // 0x80065A84 + 0x13C = 0x80065BC0
    }
    psd::test::must(psd::write_binary_file(dir / "mod.bin", bin));

    write_text(dir / "config" / "mod.delinks.txt",
               ".text start:0x80065A84 end:0x80065B80 kind:code align:4\n"
               ".rodata start:0x80065B84 end:0x80065C84 kind:rodata align:4\n");
    write_text(dir / "config" / "mod.symbols.txt",
               "func_80065A84 kind:function(size=0x20) addr:0x80065A84\n"
               "func_80065AC0 kind:function(size=0x10) addr:0x80065AC0\n"
               "D_80065B84 kind:data addr:0x80065B84\n");
    write_text(dir / "config" / "mod.relocs.txt", "");
    write_text(dir / "asm" / "mod.bin" / "functions.txt",
               "80065A84 00000024 func_80065A84\n"
               "80065AC0 00000010 func_80065AC0\n");
    write_text(dir / "asm" / "mod.bin" / "text.s",
               "func_80065A84:\n"
               "    /* 0000 80065A84 3C028006 */  lui $v0, 0x8006 # comment\n"
               "    /* 0004 80065A88 8C425B88 */  lw $v0, 0x5B88($v0)\n");
    write_text(dir / "build" / "ida" / "decompiled" / "mod" / "func_80065A84.c",
               "void func_80065A84(void) { func_80065AC0(\"hello!\"); }\n");
    write_text(dir / "include" / "mod.h",
               "typedef struct InnerRec {\n"
               "    short x;\n"
               "} InnerRec;\n\n"
               "typedef struct OuterRec {\n"
               "    InnerRec inner;\n"
               "    int flags;\n"
               "} OuterRec;\n\n"
               "extern OuterRec D_80065B84;\n");
    write_text(dir / "src" / "mod" / "caller.c",
               "void test_caller(void) {\n"
               "    func_80065AC0(\"sample\");\n"
               "}\n");
    write_text(dir / "build.json",
               "{\n"
               "  \"output\": \"build\",\n"
               "  \"modules\": [\n"
               "    {\n"
               "      \"name\": \"mod\",\n"
               "      \"object\": \"mod.bin\",\n"
               "      \"delinks\": \"config/mod.delinks.txt\",\n"
               "      \"symbols\": \"config/mod.symbols.txt\",\n"
               "      \"relocs\": \"config/mod.relocs.txt\",\n"
               "      \"base\": \"0x80065A84\",\n"
               "      \"sources\": []\n"
               "    }\n"
               "  ]\n"
               "}\n");

    psd::FunctionContextRequest req;
    req.manifest = dir / "build.json";
    req.module = "mod.bin";  // verifies binary-filename matching too
    req.start = 0x80065A84U;
    const auto rep = psd::test::must(psd::build_function_context(req));
    CHECK(rep.module_name == "mod");
    CHECK(rep.function_count == 1U);
    CHECK(rep.markdown.find("80065A84: lui $v0, 0x8006") != std::string::npos);
    CHECK(rep.markdown.find("Hex-Rays") != std::string::npos);
    CHECK(rep.markdown.find("D_80065B84 + 0x4") != std::string::npos);
    CHECK(rep.markdown.find("extern OuterRec D_80065B84;") != std::string::npos);
    CHECK(rep.markdown.find("typedef struct OuterRec") != std::string::npos);
    CHECK(rep.markdown.find("typedef struct InnerRec") != std::string::npos);
    CHECK(rep.markdown.find("func_80065AC0(\"sample\")") != std::string::npos);
    CHECK(rep.markdown.find("str \"hello!\"") != std::string::npos);
}

TEST_CASE("exe slice, merge, and context respect compiler ranges") {
    const auto dir = psd::test::make_temp_dir("exe-ranges");
    std::vector<std::uint8_t> bin(0x100, 0);
    std::string functions;
    for (std::uint32_t i = 0; i < 8U; ++i) {
        write_u32(bin, i * 0x10U + 8U, 0x03E00008U);
        const char* hex[] = {"80010000", "80010010", "80010020", "80010030", "80010040", "80010050", "80010060", "80010070"};
        functions += std::string(hex[i]) + " 00000010 func_" + hex[i] + "\n";
    }
    psd::test::must(psd::write_binary_file(dir / "mod.bin", bin));
    write_text(dir / "asm" / "mod.bin" / "functions.txt", functions);
    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010100 kind:code align:4\n"
               "src/mod/a.c:\n"
               "    .text start:0x80010000 end:0x80010010\n"
               "src/mod/b.c:\n"
               "    .text start:0x80010010 end:0x80010020\n"
               "src/mod/c.c:\n"
               "    .text start:0x80010020 end:0x80010030\n"
               "src/mod/d.c:\n"
               "    .text start:0x80010040 end:0x80010050\n"
               "src/mod/e.c:\n"
               "    .text start:0x80010050 end:0x80010060\n");
    write_text(dir / "symbols.txt", "");
    write_text(dir / "relocs.txt", "");
    for (const char* name : {"a", "b", "c", "d", "e"}) {
        write_text(dir / "src" / "mod" / (std::string(name) + ".c"), std::string("void ") + name + "(void) {}\n");
    }
    const auto manifest = [](const char* auto_merge) {
        return std::string(R"({
  "output": "build",
  "optimize": "O2",
  "small_data": "G8",
  "modules": [
    {
      "name": "mod",
      "object": "mod.bin",
      "delinks": "delinks.txt",
      "symbols": "symbols.txt",
      "relocs": "relocs.txt",
      "base": "0x80010000",
      "compiler_ranges": [
        { "start": "0x80010020", "end": "0x80010080", "compiler": "old", "optimize": "O3", "small_data": "G0", "note": "Library code.", "auto_merge": )") +
               auto_merge + R"( }
      ],
      "sources": [
        "src/mod/a.c",
        "src/mod/b.c",
        "src/mod/c.c",
        "src/mod/d.c",
        "src/mod/e.c"
      ]
    }
  ]
}
)";
    };

    psd::MergeSlicesRequest merge;
    merge.manifest = dir / "build.json";
    psd::ScaffoldSliceRequest slice;
    slice.manifest = dir / "build.json";
    slice.module = "mod";
    slice.start = 0x80010030U;
    slice.count = 1;
    slice.dry_run = true;
    psd::FunctionContextRequest context;
    context.manifest = dir / "build.json";
    context.module = "mod";
    context.start = 0x80010030U;

    write_text(dir / "build.json", manifest("true"));
    auto runs = psd::test::must(psd::merge_slices(merge)).modules[0].runs;
    REQUIRE(runs.size() == 2U);
    CHECK(runs[0].keep_file == "src/mod/a.c");
    CHECK(runs[0].absorbed_files == std::vector<std::string>{"src/mod/b.c"});
    CHECK(runs[1].keep_file == "src/mod/d.c");
    auto report = psd::test::must(psd::scaffold_slice(slice));
    CHECK(report.extended_existing);
    CHECK(report.settings == "old -O3 -G0");

    auto across = slice;
    across.start = 0x80010060U;
    across.end = 0x80010090U;
    across.count = 0;
    CHECK_FALSE(psd::scaffold_slice(across).ok());

    write_text(dir / "build.json", manifest("false"));
    runs = psd::test::must(psd::merge_slices(merge)).modules[0].runs;
    REQUIRE(runs.size() == 1U);
    CHECK(runs[0].keep_file == "src/mod/a.c");

    auto text = psd::test::must(psd::build_function_context(context)).markdown;
    CHECK(text.find("new slice `src/mod/mod_80010030.c`, next to `src/mod/c.c`") != std::string::npos);
    CHECK(text.find("`old -O3 -G0` from compiler range [0x80010020, 0x80010080)") != std::string::npos);
    CHECK(text.find("**Inlining:**") != std::string::npos);
    CHECK(text.find("**Note:** Library code.") != std::string::npos);

    context.start = 0x80010000U;
    text = psd::test::must(psd::build_function_context(context)).markdown;
    CHECK(text.find("**Compiler:** `default -O2 -G8`\n") != std::string::npos);
    CHECK(text.find("**Note:**") == std::string::npos);

    auto chosen = slice;
    chosen.source_file = "src/mod/c.c";
    CHECK(psd::test::must(psd::scaffold_slice(chosen)).extended_existing);

    slice.dry_run = false;
    report = psd::test::must(psd::scaffold_slice(slice));
    CHECK_FALSE(report.extended_existing);
    CHECK(report.source_file == "src/mod/mod_80010030.c");
    const auto written = psd::test::must(psd::read_binary_file(dir / "build.json"));
    const std::string after(written.begin(), written.end());
    CHECK(after.find("        \"src/mod/c.c\",\n        \"src/mod/mod_80010030.c\",\n") != std::string::npos);
}
