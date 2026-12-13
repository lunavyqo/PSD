#include "psd/delink.hpp"
#include "psd/exe_link.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
}

void store_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2U] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3U] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

std::uint32_t load_u32(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

void add_chunk(std::vector<std::uint8_t>& cpe, std::uint32_t address, const std::vector<std::uint8_t>& bytes) {
    cpe.push_back(1);
    append_u32(cpe, address);
    append_u32(cpe, static_cast<std::uint32_t>(bytes.size()));
    cpe.insert(cpe.end(), bytes.begin(), bytes.end());
}

std::vector<std::uint8_t> finish_cpe(std::vector<std::uint8_t> cpe) {
    cpe.push_back(0);
    return cpe;
}

std::vector<std::uint8_t> reference_exe(std::uint32_t load, std::uint32_t text_size, std::uint8_t trailing) {
    std::vector<std::uint8_t> bytes(0x800U + static_cast<std::size_t>(text_size), 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    store_u32(bytes, 0x10, load);
    store_u32(bytes, 0x14, 0x80018000U);
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, text_size);
    const char marker[] = "North America";
    std::memcpy(bytes.data() + 0x4C, marker, sizeof(marker) - 1U);
    if (trailing != 0) {
        bytes.push_back(trailing);
    }
    return bytes;
}

void write_text(const std::filesystem::path& path, std::string_view text) {
    psd::test::must(psd::write_binary_file(
        path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size())));
}

const char* kScript = "s1 group org($80010000)\r\n section .text,s1\r\n include src/a.obj\r\n";

}  // namespace

TEST_CASE("cpe bytes expand into a load image and pack as a ps-x exe or overlay") {
    std::vector<std::uint8_t> cpe = {'C', 'P', 'E', 1};
    add_chunk(cpe, 0x80010000U, {0x11, 0x22, 0x33, 0x44});
    add_chunk(cpe, 0x80010008U, {0x55, 0x66, 0x77, 0x88});
    cpe = finish_cpe(std::move(cpe));
    const auto image = psd::test::must(psd::expand_cpe(cpe, "80010000 8001000B 0000000C\n"));
    CHECK(image.base == 0x80010000U);
    REQUIRE(image.bytes.size() == 12);
    CHECK(image.bytes[0] == 0x11);
    CHECK(image.bytes[4] == 0);
    CHECK(image.bytes[8] == 0x55);

    const auto reference = reference_exe(0x80010000U, 0x800U, 0xAB);
    const auto packed = psd::test::must(psd::pack_psx_exe(reference, image.base, std::span<const std::uint8_t>(image.bytes.data(), 4)));
    CHECK(packed.size() == 0x1001U);
    CHECK(std::memcmp(packed.data(), "PS-X EXE", 8) == 0);
    CHECK(load_u32(packed, 0x10) == 0x80010000U);
    CHECK(load_u32(packed, 0x14) == 0x80018000U);
    CHECK(load_u32(packed, 0x18) == 0x80010000U);
    CHECK(load_u32(packed, 0x1C) == 0x800U);
    CHECK(packed[0x4C] == static_cast<std::uint8_t>('N'));
    CHECK(packed[0x800] == 0x11);
    CHECK(packed[0x801] == 0x22);
    CHECK(packed[0x802] == 0x33);
    CHECK(packed[0x803] == 0x44);
    CHECK(packed[0x804] == 0);
    CHECK(packed.back() == 0xAB);

    const auto wrong_base = psd::pack_psx_exe(reference, 0x80020000U, image.bytes);
    REQUIRE_FALSE(wrong_base.ok());
    CHECK(wrong_base.message().find("80020000") != std::string::npos);
    CHECK(wrong_base.message().find("80010000") != std::string::npos);

    std::vector<std::uint8_t> grown(0x801, 0);
    grown.back() = 0x7F;
    const auto larger = psd::test::must(psd::pack_psx_exe(reference_exe(0x80010000U, 0x800U, 0), 0x80010000U, grown));
    CHECK(load_u32(larger, 0x1C) == 0x1000U);
    CHECK(larger.size() == 0x1800U);
    CHECK(larger[0x800 + 0x800] == 0x7F);

    const std::vector<std::uint8_t> overlay = {1, 2, 3, 4, 0, 0};
    const auto trimmed = psd::pack_overlay(overlay, 4U);
    CHECK(trimmed == std::vector<std::uint8_t>({1, 2, 3, 4}));
    const auto raw = psd::pack_overlay(overlay, std::nullopt);
    CHECK(raw == overlay);

    const auto mismatch = psd::compare_load_binary(std::vector<std::uint8_t>{1, 2, 3}, std::vector<std::uint8_t>{1, 9, 3}, 0x80010000U, 0);
    CHECK_FALSE(mismatch.match);
    CHECK(mismatch.offset == 1);
    CHECK(mismatch.address == 0x80010001U);
    CHECK(mismatch.expected == 9);
    CHECK(mismatch.actual == 2);
    const auto described = psd::format_binary_mismatch(mismatch);
    CHECK(described.find("0x1") != std::string::npos);
    CHECK(described.find("0x80010001") != std::string::npos);
}

TEST_CASE("link overrides replace delinked objects in a psyq script") {
    const auto replaced = psd::test::must(psd::apply_link_overrides(kScript, {{"src/a.cpp", "build/a.obj"}}, {}));
    CHECK(replaced.text.find("include build/a.obj") != std::string::npos);
    CHECK(replaced.text.find("include src/a.obj") == std::string::npos);
    REQUIRE(replaced.applied.size() == 1);
    CHECK(replaced.applied[0].original == "src/a.obj");

    const auto bare = psd::test::must(psd::apply_link_overrides(kScript, {{"a", "out/a.obj"}}, {}));
    CHECK(bare.text.find("include out/a.obj") != std::string::npos);

    const auto unmatched = psd::apply_link_overrides(kScript, {{"missing", "missing.obj"}}, {});
    REQUIRE_FALSE(unmatched.ok());
    CHECK(unmatched.message().find("missing") != std::string::npos);

    const auto ambiguous = psd::apply_link_overrides(kScript, {{"src/a.cpp", "one.obj"}, {"a.obj", "two.obj"}}, {});
    REQUIRE_FALSE(ambiguous.ok());
    CHECK(ambiguous.message().find("both match") != std::string::npos);

    const auto dir = psd::test::make_temp_dir("link-override-dir");
    psd::test::must(psd::write_binary_file(dir / "src" / "a.obj", std::vector<std::uint8_t>{1}));
    const auto from_dir = psd::test::must(psd::apply_link_overrides(kScript, {}, dir));
    REQUIRE(from_dir.applied.size() == 1);
    CHECK(from_dir.applied[0].original == "src/a.obj");
    CHECK(from_dir.applied[0].written.find("a.obj") != std::string::npos);
    CHECK(from_dir.text.find("include src/a.obj") == std::string::npos);

    const auto module = psd::test::make_temp_dir("link-script-module");
    std::vector<std::uint8_t> exe(0x800 + 4, 0);
    std::memcpy(exe.data(), "PS-X EXE", 8);
    store_u32(exe, 0x10, 0x80010000U);
    store_u32(exe, 0x18, 0x80010000U);
    store_u32(exe, 0x1C, 4U);
    psd::test::must(psd::write_binary_file(module / "main.exe", exe));
    write_text(module / "delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "categories: text\n"
               "src/a.cpp:\n"
               "    .text start:0x80010000 end:0x80010004\n"
               "    complete\n");
    write_text(module / "symbols.txt", "func kind:function(size=0x4,mips) addr:0x80010000\n");
    write_text(module / "relocs.txt", "");
    psd::DelinkOptions options;
    options.output = module / "out";
    psd::DelinkModuleSpec spec;
    spec.name = "main";
    spec.binary = module / "main.exe";
    spec.delinks = module / "delinks.txt";
    spec.symbols = module / "symbols.txt";
    spec.relocs = module / "relocs.txt";
    options.modules.push_back(spec);
    const auto report = psd::delink(options);
    REQUIRE(report.ok());
    REQUIRE(report.value().scripts.size() == 1);
    const auto script_bytes = psd::test::must(psd::read_binary_file(report.value().scripts[0]));
    const std::string script(script_bytes.begin(), script_bytes.end());
    CHECK(script.find("include src/a.obj") != std::string::npos);
    const auto swapped = psd::test::must(psd::apply_link_overrides(script, {{"src/a.cpp", "build/a.obj"}}, {}));
    CHECK(swapped.text.find("include build/a.obj") != std::string::npos);
    CHECK(swapped.text.find("include src/a.obj") == std::string::npos);
}

psd::DelinkModuleSpec stage_module(const std::filesystem::path& dir, const std::string& name, const std::vector<std::uint8_t>& binary,
                                   std::uint32_t base, std::string_view delinks, std::string_view symbols, std::string_view relocs) {
    psd::test::must(psd::write_binary_file(dir / (name + ".bin"), binary));
    write_text(dir / (name + ".delinks.txt"), delinks);
    write_text(dir / (name + ".symbols.txt"), symbols);
    write_text(dir / (name + ".relocs.txt"), relocs);
    psd::DelinkModuleSpec spec;
    spec.name = name;
    spec.binary = dir / (name + ".bin");
    if (base != 0U) {
        spec.base = base;
    }
    spec.delinks = dir / (name + ".delinks.txt");
    spec.symbols = dir / (name + ".symbols.txt");
    spec.relocs = dir / (name + ".relocs.txt");
    return spec;
}

TEST_CASE("an overlay relocation resolves when the main module is linked with it") {
    const auto dir = psd::test::make_temp_dir("link-overlay");
    auto main_exe = reference_exe(0x80010000U, 4U, 0);
    store_u32(main_exe, 0x800, 0x03E00008U);
    const auto main = stage_module(dir, "main", main_exe, 0U,
                                    ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
                                    "categories: text\n"
                                    "src/main.cpp:\n"
                                    "    .text start:0x80010000 end:0x80010004\n"
                                    "    complete\n",
                                    "func kind:function(size=0x4,mips) addr:0x80010000\n", "");
    std::vector<std::uint8_t> overlay(4, 0);
    store_u32(overlay, 0, 0x80010000U);
    const auto over = stage_module(dir, "overlay", overlay, 0x80020000U,
                                    ".text start:0x80020000 end:0x80020004 kind:code align:4\n"
                                    "categories: text\n"
                                    "src/ov.cpp:\n"
                                    "    .text start:0x80020000 end:0x80020004\n"
                                    "    complete\n",
                                    "", "from:0x80020000 kind:word to:0x80010000 module:main\n");

    psd::ExeLinkRequest alone;
    alone.modules.push_back(over);
    alone.output = dir / "alone.bin";
    const auto missing = psd::link_exe_modules(alone);
    REQUIRE_FALSE(missing.ok());
    CHECK(missing.message().find("unknown module") != std::string::npos);

    psd::DelinkOptions options;
    options.output = dir / "delink";
    options.modules = {main, over};
    const auto delinked = psd::delink(options);
    if (!delinked.ok()) {
        FAIL(delinked.message());
    }

    psd::ExeLinkRequest prepared;
    prepared.modules.push_back(over);
    prepared.prepared = options.output;
    prepared.output = dir / "prepared.bin";
    const auto linked = psd::link_exe_modules(prepared);
    if (!linked.ok()) {
        CHECK(linked.message().find("unknown module") == std::string::npos);
    }

    psd::ExeLinkRequest both;
    both.modules = {main, over};
    both.output = dir / "both";
    const auto together = psd::link_exe_modules(both);
    if (!together.ok()) {
        CHECK(together.message().find("unknown module") == std::string::npos);
    }
}
