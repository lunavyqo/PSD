#include "psd/delink.hpp"
#include "psd/exe_build.hpp"
#include "psd/exe_link.hpp"
#include "psd/exe_tools.hpp"
#include "psd/psx_check.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

void write_text(const std::filesystem::path& path, std::string_view text) {
    psd::test::must(psd::write_binary_file(
        path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size())));
}

void write_u32(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t value) {
    for (std::size_t i = 0; i < 4U; ++i) {
        buf[off + i] = static_cast<std::uint8_t>((value >> (8U * i)) & 0xFFU);
    }
}

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

const std::string kSections =
    ".text start:0x80010000 end:0x80010040 kind:code align:4\n"
    ".data start:0x80010040 end:0x80010100 kind:data align:4\n";

const std::string kOwned =
    "src/mod/a.c:\n"
    "    .text start:0x80010000 end:0x80010010\n"
    "    .data start:0x80010040 end:0x80010080\n"
    "src/mod/b.c:\n"
    "    .data start:0x800100C0 end:0x80010100\n";

std::string manifest(std::string_view extra) {
    return std::string("{\n  \"output\": \"build\",\n") + std::string(extra) + R"(  "modules": [
    {
      "name": "mod",
      "object": "MOD.BIN",
      "delinks": "config/mod.delinks.txt",
      "symbols": "config/mod.symbols.txt",
      "relocs": "config/mod.relocs.txt",
      "base": "0x80010000",
      "sources": [
        "src/mod/a.c"
      ]
    }
  ]
}
)";
}

// A raw module with code at 0x80010000 and data from 0x80010040.
// The function at 0x80010010 loads the addresses 0x80010080 and 0x80010078.
psd::DelinkModuleSpec stage(const std::filesystem::path& dir) {
    std::vector<std::uint8_t> bin(0x100, 0);
    write_u32(bin, 0x08, 0x03E00008U);
    write_u32(bin, 0x10, 0x3C028001U);  // lui   $v0, 0x8001
    write_u32(bin, 0x14, 0x24420080U);  // addiu $v0, $v0, 0x80
    write_u32(bin, 0x18, 0x3C038001U);  // lui   $v1, 0x8001
    write_u32(bin, 0x1C, 0x24630078U);  // addiu $v1, $v1, 0x78
    write_u32(bin, 0x20, 0x03E00008U);
    write_u32(bin, 0x40, 0x80010080U);
    write_u32(bin, 0x78, 0x11111111U);
    write_u32(bin, 0x7C, 0x22222222U);
    write_u32(bin, 0x80, 0xDEADBEEFU);
    write_u32(bin, 0x84, 0xCAFEF00DU);
    psd::test::must(psd::write_binary_file(dir / "MOD.BIN", bin));
    write_text(dir / "asm" / "MOD.BIN" / "functions.txt",
               "80010000 00000010 func_80010000\n80010010 00000018 func_80010010\n80010028 00000018 func_80010028\n");
    write_text(dir / "config" / "mod.delinks.txt", kSections + kOwned);
    write_text(dir / "config" / "mod.symbols.txt", "D_80010080 kind:data addr:0x80010080\n");
    write_text(dir / "config" / "mod.relocs.txt", "from:0x80010040 kind:word to:0x80010080 module:mod\n");
    write_text(dir / "src" / "mod" / "a.c", "void a(void) {}\n");
    write_text(dir / "build.json", manifest(""));

    psd::DelinkModuleSpec spec;
    spec.name = "mod";
    spec.binary = dir / "MOD.BIN";
    spec.base = 0x80010000U;
    spec.delinks = dir / "config" / "mod.delinks.txt";
    spec.symbols = dir / "config" / "mod.symbols.txt";
    spec.relocs = dir / "config" / "mod.relocs.txt";
    return spec;
}

}  // namespace

TEST_CASE("protected ranges are read for one module and reject malformed lines") {
    const auto dir = psd::test::make_temp_dir("protected-parse");
    auto spec = stage(dir);
    CHECK(psd::test::must(psd::load_protected_ranges(spec)).empty());

    const auto list = dir / "config" / "do-not-touch-ranges.txt";
    write_text(list, "# module start size\r\n\r\nmod.bin 0x80010080 0x40  # image\r\nOTHER.BIN 0x80010000 0x10\r\nmod 0x80010030 8\r\n");
    const auto ranges = psd::test::must(psd::load_protected_ranges(spec));
    REQUIRE(ranges.size() == 2U);
    CHECK(ranges[0].start == 0x80010080U);
    CHECK(ranges[0].end == 0x800100C0U);
    CHECK(has(ranges[0].origin, "do-not-touch-ranges.txt:3"));
    CHECK(ranges[1].end == 0x80010038U);
    CHECK(psd::find_protected_range(ranges, 0x80010070U, 0x80010080U) == nullptr);
    CHECK(psd::find_protected_range(ranges, 0x800100C0U, 0x800100D0U) == nullptr);
    CHECK(psd::find_protected_range(ranges, 0x800100BFU, 0x800100C0U) == &ranges[0]);

    for (const char* bad : {"MOD.BIN 0x80010080\n", "MOD.BIN 0x80010080 0x40 extra\n", "MOD.BIN start 0x40\n",
                            "OTHER.BIN 0x80010080 0xZZ\n", "MOD.BIN 0x80010080 0\n", "MOD.BIN 0xFFFFFFF0 0x20\n"}) {
        write_text(list, bad);
        CHECK_FALSE(psd::load_protected_ranges(spec).ok());
    }

    write_text(list, "MOD.BIN 0x90000000 0x10\n");
    const auto outside = psd::check_protected_ranges(spec);
    REQUIRE_FALSE(outside.ok());
    CHECK(has(outside.message(), "outside every section"));

    spec.protected_ranges = dir / "missing.txt";
    CHECK_FALSE(psd::check_protected_ranges(spec).ok());
}

TEST_CASE("delink, link, build, unit, and merge refuse source files in protected ranges") {
    const auto dir = psd::test::make_temp_dir("protected-enforce");
    const auto spec = stage(dir);
    write_text(dir / "config" / "do-not-touch-ranges.txt", "MOD.BIN 0x80010080 0x40\n");

    // Neighbors on both sides and a reference into the range are fine.
    psd::DelinkOptions options;
    options.output = dir / "build" / "delink";
    options.modules = {spec};
    psd::test::must(psd::delink(options));

    write_text(spec.delinks, kSections + "src/mod/a.c:\n    .text start:0x80010000 end:0x80010010\n"
                                         "    .data start:0x80010040 end:0x80010084\n");
    const auto refused = [](const std::string& message) {
        CHECK(has(message, "src/mod/a.c .data 0x80010040..0x80010084 overlaps protected range 0x80010080..0x800100C0"));
    };
    const auto delinked = psd::delink(options);
    REQUIRE_FALSE(delinked.ok());
    refused(delinked.message());

    psd::ExeLinkRequest link;
    link.modules = {spec};
    link.prepared = options.output;
    link.output = dir / "out.bin";
    const auto linked = psd::link_exe_modules(link);
    REQUIRE_FALSE(linked.ok());
    refused(linked.message());

    psd::BuildRequest build;
    build.manifest = psd::test::must(psd::load_build_manifest(dir / "build.json"));
    const auto built = psd::build_modules(build);
    REQUIRE_FALSE(built.ok());
    refused(built.message());

    psd::CheckUnitRequest unit;
    unit.manifest = dir / "build.json";
    unit.source = dir / "src" / "mod" / "a.c";
    const auto checked = psd::check_unit(unit);
    REQUIRE_FALSE(checked.ok());
    refused(checked.message());

    psd::MergeSlicesRequest merge;
    merge.manifest = dir / "build.json";
    const auto merged = psd::merge_slices(merge);
    REQUIRE_FALSE(merged.ok());
    refused(merged.message());

    // A list named in the config replaces the default one.
    write_text(dir / "lists" / "keep.txt", "mod 0x80010080 0x40\n");
    write_text(dir / "config" / "do-not-touch-ranges.txt", "");
    write_text(dir / "build.json", manifest("  \"protected_ranges\": \"lists/keep.txt\",\n"));
    build.manifest = psd::test::must(psd::load_build_manifest(dir / "build.json"));
    const auto named = psd::build_modules(build);
    REQUIRE_FALSE(named.ok());
    refused(named.message());
    auto config = psd::test::must(psd::load_delink_config(dir / "build.json"));
    config.output = dir / "again";
    const auto configured = psd::delink(config);
    REQUIRE_FALSE(configured.ok());
    refused(configured.message());

    CHECK_FALSE(psd::parse_build_manifest(manifest("  \"protected_ranges\": 3,\n"), dir).ok());
}

TEST_CASE("exe slice and context stay out of protected ranges and hide their bytes") {
    const auto dir = psd::test::make_temp_dir("protected-tools");
    stage(dir);
    const auto list = dir / "config" / "do-not-touch-ranges.txt";
    write_text(list, "MOD.BIN 0x80010080 0x40\nMOD.BIN 0x80010030 0x10\n");

    psd::ScaffoldSliceRequest slice;
    slice.manifest = dir / "build.json";
    slice.module = "mod";
    slice.start = 0x80010028U;
    slice.count = 1;
    auto sliced = psd::scaffold_slice(slice);
    REQUIRE_FALSE(sliced.ok());
    CHECK(has(sliced.message(), "overlaps protected range 0x80010030..0x80010040"));
    CHECK_FALSE(std::filesystem::exists(dir / "src" / "mod" / "mod_80010028.c"));

    slice.start = 0x80010080U;
    slice.count = 0;
    slice.end = 0x800100C0U;
    sliced = psd::scaffold_slice(slice);
    REQUIRE_FALSE(sliced.ok());
    CHECK(has(sliced.message(), "overlaps protected range"));

    psd::FunctionContextRequest context;
    context.manifest = dir / "build.json";
    context.module = "mod";
    context.start = 0x80010028U;
    CHECK_FALSE(psd::build_function_context(context).ok());

    context.start = 0x80010010U;
    auto text = psd::test::must(psd::build_function_context(context)).markdown;
    CHECK(has(text, "protected [0x80010080, 0x800100C0): reference it as extern only"));
    CHECK(has(text, "words: 0x11111111 0x22222222\n"));
    CHECK_FALSE(has(text, "DEADBEEF"));
    CHECK_FALSE(has(text, "CAFEF00D"));

    std::filesystem::remove(list);
    text = psd::test::must(psd::build_function_context(context)).markdown;
    CHECK(has(text, "0xDEADBEEF"));
}

TEST_CASE("psylink gets a larger object limit only when a script needs one") {
    const auto script = [](int count) {
        std::string text = "s0 group org($80010000)\r\n section .text,s0\r\ninclude_me equ $80010000\r\n";
        for (int i = 0; i < count; ++i) {
            text += (i % 2 == 0 ? " include a" : "\tINCLUDE a") + std::to_string(i) + ".obj\r\n";
        }
        return text;
    };
    CHECK(psd::psylink_options("") == "/c");
    CHECK(psd::psylink_options(script(254)) == "/c");
    CHECK(psd::psylink_options(script(255)) == "/c /n512");
    CHECK(psd::psylink_options(script(600)) == "/c /n1024");
    CHECK(psd::psylink_options(script(40000)) == "/c /n32768");
}
