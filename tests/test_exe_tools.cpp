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

}  // namespace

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

    // CLI help checks for all three new subcommands
    CHECK(psd::test::run_psd({L"exe", L"unit", L"--help"}).code == 0);
    CHECK(psd::test::run_psd({L"exe", L"slice", L"--help"}).code == 0);
    CHECK(psd::test::run_psd({L"exe", L"merge", L"--help"}).code == 0);
}
