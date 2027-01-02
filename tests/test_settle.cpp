#include "psd/delink.hpp"
#include "psd/exe_diff.hpp"
#include "psd/exe_settle.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstring>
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

void put(std::vector<std::uint8_t>& bytes, std::size_t at, std::uint32_t value) {
    for (std::size_t i = 0; i < 4U; ++i) {
        bytes[at + i] = static_cast<std::uint8_t>((value >> (8U * i)) & 0xFFU);
    }
}

bool has(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }

psd::DelinkModuleSpec stage(const std::filesystem::path& dir, const std::string& name,
                            const std::vector<std::uint8_t>& binary, std::uint32_t base, std::string_view delinks,
                            std::string_view symbols, std::string_view relocs) {
    std::filesystem::create_directories(dir);
    psd::DelinkModuleSpec spec;
    spec.name = name;
    spec.binary = dir / (name + ".bin");
    if (base != 0U) {
        spec.base = base;
    }
    spec.delinks = dir / (name + ".delinks.txt");
    spec.symbols = dir / (name + ".symbols.txt");
    spec.relocs = dir / (name + ".relocs.txt");
    psd::test::must(psd::write_binary_file(spec.binary, binary));
    write_text(spec.delinks, delinks);
    write_text(spec.symbols, symbols);
    write_text(spec.relocs, relocs);
    return spec;
}

const char* kDelinks =
    ".text start:0x80020000 end:0x80020020 kind:code align:4\n"
    ".data start:0x80020020 end:0x80020040 kind:data align:4\n"
    "a.c:\n"
    "    .text start:0x80020000 end:0x80020020\n";
const char* kSymbols =
    "first kind:function(size=0x10) addr:0x80020000\n"
    "second kind:function(size=0x10) addr:0x80020010\n"
    "table kind:data addr:0x80020020\n"
    "field kind:data addr:0x80020024\n";
const char* kGuessed =
    "from:0x80020000 kind:hi to:0x80020024 module:ov\n"
    "from:0x80020004 kind:lo to:0x80020024 module:ov\n";
const char* kWritten =
    "from:0x80020000 kind:hi to:0x80020020 add:0x4 module:ov\n"
    "from:0x80020004 kind:lo to:0x80020020 add:0x4 module:ov\n"
    "from:0x80020008 kind:jump to:0x80020010 module:ov\n";

std::vector<std::uint8_t> overlay() {
    std::vector<std::uint8_t> bin(0x40, 0);
    put(bin, 0x00, 0x3C028002U);  // lui $v0, 0x8002
    put(bin, 0x04, 0x8C420024U);  // lw $v0, 0x24($v0)
    put(bin, 0x08, 0x08008004U);  // j 0x80020010
    put(bin, 0x10, 0x03E00008U);  // jr $ra
    return bin;
}

std::filesystem::path delink_to(const std::filesystem::path& out, const std::vector<psd::DelinkModuleSpec>& modules) {
    psd::DelinkOptions options;
    options.output = out;
    options.modules = modules;
    psd::test::must(psd::delink(options));
    return out / "a.obj";
}

psd::PsyqObject load(const std::filesystem::path& path) {
    return psd::test::must(psd::parse_psyq_object(psd::test::must(psd::read_binary_file(path))));
}

struct Fixture {
    std::filesystem::path dir;
    psd::RelocCheck check;
    psd::PsyqObject target;
    psd::PsyqObject compiled;
    std::vector<std::uint8_t> linked = overlay();
    psd::LinkImports imports;
    int links = 0;

    explicit Fixture(const std::string& name) : dir(psd::test::make_temp_dir(name)) {
        check.modules = {stage(dir, "ov", overlay(), 0x80020000U, kDelinks, kSymbols, kGuessed)};
        check.module = "ov";
        check.file = "a.c";
        check.prepared = dir / "target";
        target = load(delink_to(check.prepared, check.modules));
        check.compiled =
            delink_to(dir / "compiled", {stage(dir / "c", "ov", overlay(), 0x80020000U, kDelinks, kSymbols, kWritten)});
        compiled = load(check.compiled);
        check.link = [this](const psd::LinkOverride&, const psd::LinkImports& wanted) -> psd::Result<std::vector<std::uint8_t>> {
            ++links;
            imports = wanted;
            return linked;
        };
    }

    psd::ObjDiff run() {
        auto diff = psd::test::must(psd::diff_psyq_objects(target, compiled, check.options));
        REQUIRE_FALSE(diff.match);
        psd::settle_reloc_diffs(check, target, compiled, diff);
        return diff;
    }

    psd::PsyqRelocation& reloc(std::uint32_t offset) {
        for (auto& r : compiled.sections.front().relocs) {
            if (r.offset == offset) {
                return r;
            }
        }
        FAIL("no relocation");
        return compiled.sections.front().relocs.front();
    }
};

}  // namespace

TEST_CASE("relocation differences pass when the linked bytes match") {
    Fixture f("settle-pass");
    const auto diff = f.run();
    CHECK(f.links == 1);
    CHECK(diff.match);
    CHECK(diff.matched == diff.total);
    CHECK(has(diff.link_note, "3 relocation differences"));
    CHECK(has(psd::format_obj_diff(diff, 3), "exact match"));
    const auto json = nlohmann::json::parse(psd::format_obj_diff_json(diff));
    CHECK(json["match"] == true);
    CHECK(json.contains("link"));

    f.check.link = nullptr;
    auto real = psd::test::must(psd::diff_psyq_objects(f.target, f.compiled, f.check.options));
    psd::settle_reloc_diffs(f.check, f.target, f.compiled, real);
    if (!has(real.link_note, "was not found")) {
        INFO(real.link_note);
        CHECK(real.match);
    }
}

TEST_CASE("relocation differences fail when linked bytes or addresses differ") {
    Fixture f("settle-fail");
    f.linked[0x14] = 1;
    auto diff = f.run();
    CHECK_FALSE(diff.match);
    CHECK(has(diff.link_note, "linked bytes differ"));

    // A single symbol is judged on its own bytes.
    f.check.options.symbol = "first";
    CHECK(f.run().match);
    f.check.options.symbol.clear();

    f.links = 0;
    f.reloc(0).addend = 8;
    f.reloc(4).addend = 8;
    diff = f.run();
    CHECK_FALSE(diff.match);
    CHECK(f.links == 0);
    CHECK(has(diff.link_note, "table+0x8 points to 0x80020028, expected field (0x80020024)"));

    f.reloc(0).addend = 4;
    f.reloc(4).addend = 4;
    f.check.link = [](const psd::LinkOverride&, const psd::LinkImports&) -> psd::Result<std::vector<std::uint8_t>> {
        return psd::Error{"linker broke"};
    };
    diff = f.run();
    CHECK_FALSE(diff.match);
    CHECK(has(diff.link_note, "linker broke"));
}

TEST_CASE("raw addresses and changed instructions are not accepted") {
    Fixture f("settle-raw");
    put(f.compiled.sections.front().bytes, 0x14, 0x24020001U);
    auto diff = f.run();
    CHECK_FALSE(diff.match);
    CHECK(diff.link_note.empty());
    put(f.compiled.sections.front().bytes, 0x14, 0U);

    std::erase_if(f.compiled.sections.front().relocs, [](const psd::PsyqRelocation& r) { return r.offset < 8U; });
    put(f.compiled.sections.front().bytes, 0x0, 0x3C028002U);
    put(f.compiled.sections.front().bytes, 0x4, 0x8C420024U);
    diff = f.run();
    CHECK_FALSE(diff.match);
    CHECK(f.links == 0);
    CHECK(has(diff.link_note, "raw address"));
    CHECK(has(diff.link_note, "expected a reference to field"));
}

TEST_CASE("common symbols are left to the linker") {
    Fixture f("settle-common");
    auto& object = f.compiled;
    for (auto& symbol : object.symbols) {
        if (symbol.name == "table") {
            symbol.name = "field";
            symbol.defined = true;
            symbol.section_id = 5;
        }
    }
    for (auto& r : object.sections.front().relocs) {
        if (r.symbol == "table") {
            r.symbol = "field";
            r.addend = 0;
        }
    }
    psd::PsyqSection bss;
    bss.name = ".sbss";
    bss.id = 5;
    bss.size = 4;
    object.sections.push_back(bss);
    CHECK_FALSE(psd::diff_relocs_only(f.target, object, {}).has_value());
    object.commons.push_back(psd::PsyqCommon{"field", 5, 4, 0});
    CHECK(f.run().match);
}

TEST_CASE("symbols of the main executable are imported for an overlay") {
    const auto dir = psd::test::make_temp_dir("settle-import");
    std::vector<std::uint8_t> exe(0x800 + 0x10, 0);
    std::memcpy(exe.data(), "PS-X EXE", 8);
    put(exe, 0x10, 0x80010000U);
    put(exe, 0x18, 0x80010000U);
    put(exe, 0x1C, 0x10U);
    const auto main_mod = stage(dir, "main", exe, 0U, ".data start:0x80010000 end:0x80010010 kind:data align:4\n",
                                "shared kind:data addr:0x80010000\n", "");
    auto bin = overlay();
    put(bin, 0x00, 0x3C028001U);
    put(bin, 0x04, 0x8C420004U);
    const auto ov = stage(dir, "ov", bin, 0x80020000U, kDelinks, kSymbols, "");
    const auto written = stage(dir / "c", "ov", bin, 0x80020000U, kDelinks, kSymbols,
                               "from:0x80020000 kind:hi to:0x80010000 add:0x4 module:main\n"
                               "from:0x80020004 kind:lo to:0x80010000 add:0x4 module:main\n");

    psd::RelocCheck check;
    check.modules = {main_mod, ov};
    check.module = "ov";
    check.file = "a.c";
    check.prepared = dir / "target";
    const auto target = load(delink_to(check.prepared, check.modules));
    check.compiled = delink_to(dir / "compiled", {main_mod, written});
    const auto compiled = load(check.compiled);

    const psd::LinkImports expected{{"shared", 0x80010000U}};
    CHECK(psd::find_link_imports(check.modules, "ov", {{"a.c", psd::path_to_utf8(check.compiled)}}) == expected);

    psd::LinkImports seen;
    check.link = [&](const psd::LinkOverride&, const psd::LinkImports& wanted) -> psd::Result<std::vector<std::uint8_t>> {
        seen = wanted;
        return bin;
    };
    auto diff = psd::test::must(psd::diff_psyq_objects(target, compiled, {}));
    psd::settle_reloc_diffs(check, target, compiled, diff);
    CHECK(diff.match);
    CHECK(seen == expected);
}
