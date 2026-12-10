#include "psd/delink.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

void store_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

void write_text(const std::filesystem::path& path, std::string_view text) {
    psd::test::must(psd::write_binary_file(
        path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size())));
}

std::vector<std::uint8_t> make_exe(const std::vector<std::uint32_t>& words, std::uint32_t load, std::uint32_t gp) {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    store_u32(bytes, 0x10, load);
    store_u32(bytes, 0x14, gp);
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(words.size() * 4U));
    for (const auto word : words) {
        const auto offset = bytes.size();
        bytes.resize(offset + 4U);
        store_u32(bytes, offset, word);
    }
    return bytes;
}

std::vector<std::uint8_t> words_to_bytes(const std::vector<std::uint32_t>& words) {
    std::vector<std::uint8_t> bytes;
    for (const auto word : words) {
        const auto offset = bytes.size();
        bytes.resize(offset + 4U);
        store_u32(bytes, offset, word);
    }
    return bytes;
}

std::uint16_t read_u16(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    return static_cast<std::uint16_t>(bytes[offset] | (static_cast<std::uint16_t>(bytes[offset + 1U]) << 8U));
}

std::uint32_t read_u32(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

struct ElfSection {
    std::string name;
    std::uint32_t type = 0;
    std::uint32_t flags = 0;
    std::uint32_t offset = 0;
    std::uint32_t size = 0;
    std::uint32_t link = 0;
    std::uint32_t info = 0;
    std::uint32_t index = 0;
};

struct ElfView {
    std::vector<ElfSection> sections;
};

ElfView read_elf(const std::vector<std::uint8_t>& bytes) {
    if (bytes.size() < 52 || bytes[0] != 0x7F || bytes[1] != 'E' || bytes[2] != 'L' || bytes[3] != 'F') {
        throw std::runtime_error("delink object is not an ELF file");
    }
    const auto shoff = read_u32(bytes, 32);
    const auto shentsize = read_u16(bytes, 46);
    const auto shnum = read_u16(bytes, 48);
    const auto shstrndx = read_u16(bytes, 50);
    if (shentsize < 40 || static_cast<std::size_t>(shoff) + static_cast<std::size_t>(shnum) * shentsize > bytes.size()) {
        throw std::runtime_error("delink object has a truncated section table");
    }
    const auto str_header = static_cast<std::size_t>(shoff) + static_cast<std::size_t>(shstrndx) * shentsize;
    const auto str_off = read_u32(bytes, str_header + 16U);
    ElfView view;
    view.sections.resize(shnum);
    for (std::uint16_t index = 0; index < shnum; ++index) {
        const auto header = static_cast<std::size_t>(shoff) + static_cast<std::size_t>(index) * shentsize;
        const auto name_off = read_u32(bytes, header);
        std::string name;
        for (std::size_t cursor = static_cast<std::size_t>(str_off) + name_off; cursor < bytes.size() && bytes[cursor] != 0; ++cursor) {
            name.push_back(static_cast<char>(bytes[cursor]));
        }
        view.sections[index].name = std::move(name);
        view.sections[index].type = read_u32(bytes, header + 4U);
        view.sections[index].flags = read_u32(bytes, header + 8U);
        view.sections[index].offset = read_u32(bytes, header + 16U);
        view.sections[index].size = read_u32(bytes, header + 20U);
        view.sections[index].link = read_u32(bytes, header + 24U);
        view.sections[index].info = read_u32(bytes, header + 28U);
        view.sections[index].index = index;
    }
    return view;
}

const ElfSection* find_section(const ElfView& view, std::string_view name) {
    for (const auto& section : view.sections) {
        if (section.name == name) {
            return &section;
        }
    }
    return nullptr;
}

std::vector<std::uint32_t> section_words(const std::vector<std::uint8_t>& bytes, const ElfSection& section) {
    if (section.size % 4U != 0U || static_cast<std::size_t>(section.offset) + section.size > bytes.size()) {
        throw std::runtime_error("section " + section.name + " is not a sequence of words");
    }
    std::vector<std::uint32_t> words;
    for (std::uint32_t offset = 0; offset < section.size; offset += 4U) {
        words.push_back(read_u32(bytes, static_cast<std::size_t>(section.offset) + offset));
    }
    return words;
}

struct ElfRel {
    std::uint32_t offset = 0;
    std::uint32_t symbol = 0;
    std::uint32_t type = 0;
};

std::vector<ElfRel> section_relocs(const std::vector<std::uint8_t>& bytes, const ElfSection& section) {
    if (section.size % 8U != 0U || static_cast<std::size_t>(section.offset) + section.size > bytes.size()) {
        throw std::runtime_error("relocation section " + section.name + " is truncated");
    }
    std::vector<ElfRel> relocs;
    for (std::uint32_t offset = 0; offset < section.size; offset += 8U) {
        const auto at = static_cast<std::size_t>(section.offset) + offset;
        const auto info = read_u32(bytes, at + 4U);
        relocs.push_back(ElfRel{read_u32(bytes, at), info >> 8U, info & 0xFFU});
    }
    return relocs;
}

struct ElfSym {
    std::string name;
    std::uint32_t value = 0;
    std::uint32_t size = 0;
    std::uint8_t info = 0;
    std::uint16_t shndx = 0;
};

std::vector<ElfSym> read_symbols(const std::vector<std::uint8_t>& bytes, const ElfView& view) {
    const auto* symtab = find_section(view, ".symtab");
    const auto* strtab = find_section(view, ".strtab");
    if (symtab == nullptr || strtab == nullptr || symtab->size % 16U != 0U) {
        throw std::runtime_error("delink object has no symbol table");
    }
    std::vector<ElfSym> symbols;
    for (std::uint32_t offset = 0; offset < symtab->size; offset += 16U) {
        const auto at = static_cast<std::size_t>(symtab->offset) + offset;
        const auto name_off = read_u32(bytes, at);
        std::string name;
        for (std::size_t cursor = static_cast<std::size_t>(strtab->offset) + name_off;
             cursor < bytes.size() && bytes[cursor] != 0; ++cursor) {
            name.push_back(static_cast<char>(bytes[cursor]));
        }
        ElfSym symbol;
        symbol.name = std::move(name);
        symbol.value = read_u32(bytes, at + 4U);
        symbol.size = read_u32(bytes, at + 8U);
        symbol.info = bytes[at + 12U];
        symbol.shndx = read_u16(bytes, at + 14U);
        symbols.push_back(std::move(symbol));
    }
    return symbols;
}

const ElfSym* find_symbol(const std::vector<ElfSym>& symbols, std::string_view name) {
    for (const auto& symbol : symbols) {
        if (symbol.name == name) {
            return &symbol;
        }
    }
    return nullptr;
}

std::string hex8(std::uint32_t value) {
    char text[16];
    std::snprintf(text, sizeof(text), "0x%08X", value);
    return text;
}

std::uint32_t branch_field(std::uint32_t pc, std::uint32_t target) {
    const auto delta = static_cast<std::int32_t>(target - (pc + 4U));
    return static_cast<std::uint32_t>(delta >> 2) & 0xFFFFU;
}

std::uint32_t jump_field(std::uint32_t target) { return (target >> 2U) & 0x03FFFFFFU; }

std::uint32_t hi_half(std::uint32_t address) { return (address + 0x8000U) >> 16U; }

void expect_error(const psd::DelinkOptions& options, std::string_view fragment) {
    const auto report = psd::delink(options);
    REQUIRE_FALSE(report.ok());
    INFO(report.message());
    CHECK(report.message().find(fragment) != std::string::npos);
}

psd::DelinkOptions one_module(const std::filesystem::path& dir, const std::filesystem::path& binary) {
    psd::DelinkOptions options;
    options.output = dir / "out";
    psd::DelinkModuleSpec spec;
    spec.name = "main";
    spec.binary = binary;
    spec.delinks = dir / "delinks.txt";
    spec.symbols = dir / "symbols.txt";
    spec.relocs = dir / "relocs.txt";
    options.modules.push_back(std::move(spec));
    return options;
}

std::string shell_quote(std::string_view text) {
    std::string quoted = "'";
    for (const char character : text) {
        if (character == '\'') {
            quoted += "'\\''";
        } else {
            quoted.push_back(character);
        }
    }
    quoted.push_back('\'');
    return quoted;
}

std::string command_quote(std::string_view text) {
#ifdef _WIN32
    std::string quoted = "\"";
    for (const char character : text) {
        if (character == '"') {
            quoted += "\\\"";
        } else {
            quoted.push_back(character);
        }
    }
    quoted.push_back('"');
    return quoted;
#else
    return shell_quote(text);
#endif
}

std::string to_wsl(const std::filesystem::path& path) {
    const auto text = path.generic_string();
    if (text.size() < 2 || text[1] != ':') {
        return text;
    }
    const auto drive = static_cast<char>(std::tolower(static_cast<unsigned char>(text[0])));
    return std::string("/mnt/") + drive + text.substr(2);
}

bool is_elf_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    char magic[4] = {};
    input.read(magic, 4);
    return input.gcount() == 4 && static_cast<unsigned char>(magic[0]) == 0x7F && magic[1] == 'E' && magic[2] == 'L' &&
           magic[3] == 'F';
}

struct LinkTools {
    std::filesystem::path prefix;
    bool via_wsl = false;
};

std::optional<LinkTools> find_link_tools() {
    std::filesystem::path prefix;
    if (const char* env = std::getenv("MIPSEL_PREFIX")) {
        if (env[0] != '\0') {
            prefix = psd::path_from_utf8(env);
        }
    }
#ifdef _WIN32
    if (prefix.empty()) {
        prefix = std::filesystem::temp_directory_path() / "mipsel-tools" / "usr";
    }
#endif
    std::error_code error;
    const auto as = prefix / "bin" / "mipsel-linux-gnu-as";
    if (prefix.empty() || !std::filesystem::is_regular_file(as, error)) {
        return std::nullopt;
    }
    LinkTools tools;
    tools.prefix = prefix;
#ifdef _WIN32
    tools.via_wsl = is_elf_file(as);
    if (!tools.via_wsl) {
        return std::nullopt;
    }
#endif
    return tools;
}

std::string tool_for(const LinkTools& tools, const char* name) {
    const auto path = tools.prefix / "bin" / name;
    return tools.via_wsl ? to_wsl(path) : path.generic_string();
}

std::string path_for(const LinkTools& tools, const std::filesystem::path& path) {
    return tools.via_wsl ? to_wsl(path) : path.generic_string();
}

std::vector<std::uint8_t> link_objects(const LinkTools& tools, const std::filesystem::path& dir, std::string_view script,
                                       const std::vector<std::filesystem::path>& objects) {
    const auto script_path = dir / "link.ld";
    const auto log_path = dir / "link.log";
    const auto elf_path = dir / "linked.elf";
    const auto bin_path = dir / "linked.bin";
    write_text(script_path, script);
    const auto library = path_for(tools, tools.prefix / "lib" / "x86_64-linux-gnu");
    std::string body = "#!/bin/bash\nset -eu\nexec > " + shell_quote(path_for(tools, log_path)) + " 2>&1\nexport LD_LIBRARY_PATH=" +
                       shell_quote(library) + "\n" + shell_quote(tool_for(tools, "mipsel-linux-gnu-ld")) +
                       " -EL -G0 -T " + shell_quote(path_for(tools, script_path)) + " --no-check-sections -o " +
                       shell_quote(path_for(tools, elf_path));
    for (const auto& object : objects) {
        body += " ";
        body += shell_quote(path_for(tools, object));
    }
    body += "\n";
    body += shell_quote(tool_for(tools, "mipsel-linux-gnu-objcopy"));
    body += " -O binary ";
    body += shell_quote(path_for(tools, elf_path));
    body += " ";
    body += shell_quote(path_for(tools, bin_path));
    body += "\n";
    const auto script_file = dir / "link.sh";
    write_text(script_file, body);
    const auto script_arg = tools.via_wsl ? to_wsl(script_file) : script_file.generic_string();
    const auto command = std::string(tools.via_wsl ? "wsl -e bash " : "bash ") + command_quote(script_arg);
    if (std::system(command.c_str()) != 0) {
        const auto log = psd::read_binary_file(log_path);
        std::string detail = "the MIPS linker failed";
        if (log.ok()) {
            detail.append("\n");
            detail.append(reinterpret_cast<const char*>(log.value().data()), log.value().size());
        }
        throw std::runtime_error(detail);
    }
    return psd::test::must(psd::read_binary_file(bin_path));
}

void check_error(const psd::DelinkOptions& options, std::string_view fragment) {
    const auto report = psd::delink(options);
    if (report.ok()) {
        const std::string expected = std::string("expected an error containing ") + std::string(fragment);
        INFO(expected);
        CHECK(false);
        return;
    }
    const auto message = report.message();
    INFO(message);
    CHECK(message.find(fragment) != std::string::npos);
}

psd::DelinkOptions stage_module(const std::filesystem::path& dir, const std::vector<std::uint32_t>& words, std::string_view delinks,
                                std::string_view symbols, std::string_view relocs, std::uint32_t load = 0x80010000U,
                                std::uint32_t gp = 0) {
    psd::test::must(psd::write_binary_file(dir / "main.exe", make_exe(words, load, gp)));
    write_text(dir / "delinks.txt", delinks);
    write_text(dir / "symbols.txt", symbols);
    write_text(dir / "relocs.txt", relocs);
    return one_module(dir, dir / "main.exe");
}

void check_case(const std::filesystem::path& root, const char* name, const std::vector<std::uint32_t>& words, std::string_view delinks,
                std::string_view symbols, std::string_view relocs, std::string_view fragment, std::uint32_t load = 0x80010000U,
                std::uint32_t gp = 0) {
    INFO(name);
    check_error(stage_module(root / name, words, delinks, symbols, relocs, load, gp), fragment);
}

psd::DelinkReport must_delink(const psd::DelinkOptions& options) {
    auto report = psd::delink(options);
    if (!report.ok()) {
        throw std::runtime_error(report.message());
    }
    return std::move(report.value());
}

const psd::DelinkedObject* object_named(const psd::DelinkReport& report, std::string_view name) {
    for (const auto& object : report.objects) {
        if (object.path.filename() == name) {
            return &object;
        }
    }
    return nullptr;
}

void require_same_prefix(const std::vector<std::uint8_t>& linked, const std::vector<std::uint8_t>& image) {
    REQUIRE(linked.size() >= image.size());
    for (std::size_t index = 0; index < image.size(); ++index) {
        if (linked[index] != image[index]) {
            FAIL("linked image differs at 0x" << std::hex << index);
        }
    }
    for (std::size_t index = image.size(); index < linked.size(); ++index) {
        if (linked[index] != 0) {
            FAIL("linked padding differs at 0x" << std::hex << index);
        }
    }
}

void link_if_present(const std::filesystem::path& dir, std::string_view script, const std::vector<std::filesystem::path>& objects,
                     const std::vector<std::uint8_t>& image) {
    const auto tools = find_link_tools();
    if (!tools) {
        return;
    }
    require_same_prefix(link_objects(tools.value(), dir, script, objects), image);
}

}  // namespace

TEST_CASE("delink rewrites MIPS relocations and links back to the executable") {
    const auto dir = psd::test::make_temp_dir("delink-roundtrip");
    const std::uint32_t load = 0x80010000U;
    const auto address = [&](unsigned index) { return load + index * 4U; };
    const std::vector<std::uint32_t> words = {
        0x27BDFFF0U, 0x8FB30000U, 0x3C028001U, 0x0C00400BU, 0x24420034U, 0x10000001U, 0, 0x03E00008U, 0,
        0x80010000U, 0,           0x03E00008U, 0,           0x80010000U, 0x80010030U, 0x00004948U, 0x12345678U,
    };
    const auto image = words_to_bytes(words);
    const auto gp = address(16);
    psd::test::must(psd::write_binary_file(dir / "main.exe", make_exe(words, load, gp)));
    write_text(dir / "delinks.txt",
               "// ranges\n"
               ".text start:0x80010000 end:0x80010034 kind:code align:4\n"
               ".rodata start:0x80010034 end:0x80010040 kind:rodata align:4\n"
               ".data start:0x80010040 end:0x80010044 kind:data align:4\n"
               ".bss start:0x80010044 end:0x80010054 kind:bss align:4\n"
               "categories: text\n"
               "src/b.cpp:\n"
               "    .text start:0x8001002C end:0x80010034\n"
               "    .data start:0x80010040 end:0x80010044\n"
               "    .bss start:0x80010044 end:0x80010054\n"
               "    complete\n"
               "src/a.cpp:\n"
               "    .text start:0x80010000 end:0x80010024\n"
               "    .rodata start:0x80010034 end:0x8001003C\n");
    write_text(dir / "symbols.txt",
               "func_a kind:function(size=0x24,mips) addr:0x80010000 ambiguous\n"
               "local_label kind:label addr:0x8001001C local\n"
               "func_b kind:function(size=0x8) addr:0x8001002C\n"
               "table kind:data(word[2]) addr:0x80010034\n"
               "counter kind:data(word) addr:0x80010040\n"
               "bss_buf kind:bss(size=0x10) addr:0x80010044\n");
    write_text(dir / "relocs.txt",
               "from:0x80010004 kind:gprel to:0x80010040 module:main\n"
               "from:0x80010008 kind:hi to:0x80010034 module:main\n"
               "from:0x8001000C kind:jump to:0x8001002C module:main\n"
               "from:0x80010010 kind:lo to:0x80010034 module:main\n"
               "from:0x80010014 kind:branch to:0x8001001C module:main\n"
               "from:0x80010024 kind:word to:0x80010000 module:main\n"
               "from:0x80010034 kind:word to:0x80010000 module:main\n"
               "from:0x80010038 kind:word to:0x8001002C module:main add:4\n");

    const auto report = psd::delink(one_module(dir, dir / "main.exe"));
    if (!report.ok()) {
        FAIL(report.message());
    }
    REQUIRE(report.value().objects.size() == 4);
    CHECK(report.value().objects[0].path.filename() == "a.o");
    CHECK(report.value().objects[0].path.parent_path().filename() == "src");
    CHECK_FALSE(report.value().objects[0].gap);
    CHECK(report.value().objects[1].path.filename() == "_psd_gap@main_0.o");
    CHECK(report.value().objects[1].gap);
    CHECK(report.value().objects[2].path.filename() == "b.o");
    CHECK(report.value().objects[3].path.filename() == "_psd_gap@main_1.o");
    CHECK(report.value().objects[3].gap);
    CHECK(report.value().objects[0].module == "main");

    const auto object = psd::test::must(psd::read_binary_file(report.value().objects[0].path));
    CHECK(read_u16(object, 16) == 1);
    CHECK(read_u16(object, 18) == 8);
    CHECK(read_u32(object, 36) == 0x1001U);
    const auto view = read_elf(object);
    const auto* text = find_section(view, ".text");
    REQUIRE(text != nullptr);
    const auto text_words = section_words(object, *text);
    REQUIRE(text_words.size() == 9);
    CHECK(text_words[0] == 0x27BDFFF0U);
    CHECK(text_words[1] == 0x8FB30000U);
    CHECK(text_words[2] == 0x3C020000U);
    CHECK(text_words[3] == 0x0C000000U);
    CHECK(text_words[4] == 0x24420000U);
    CHECK(text_words[5] == 0x1000FFFFU);
    CHECK(text_words[7] == 0x03E00008U);
    const auto* rodata = find_section(view, ".rodata");
    REQUIRE(rodata != nullptr);
    const auto rodata_words = section_words(object, *rodata);
    REQUIRE(rodata_words.size() == 2);
    CHECK(rodata_words[0] == 0U);
    CHECK(rodata_words[1] == 4U);
    const auto* rel_text = find_section(view, ".rel.text");
    REQUIRE(rel_text != nullptr);
    const auto relocs = section_relocs(object, *rel_text);
    REQUIRE(relocs.size() == 5);
    CHECK(relocs[0].type == 7U);
    CHECK(relocs[0].offset == 4U);
    CHECK(relocs[1].type == 4U);
    CHECK(relocs[1].offset == 0xCU);
    CHECK(relocs[2].type == 5U);
    CHECK(relocs[2].offset == 8U);
    CHECK(relocs[3].type == 6U);
    CHECK(relocs[3].offset == 0x10U);
    CHECK(relocs[2].symbol == relocs[3].symbol);
    CHECK(relocs[4].type == 10U);
    CHECK(relocs[4].offset == 0x14U);

    const auto gap = psd::test::must(psd::read_binary_file(report.value().objects[3].path));
    const auto gap_view = read_elf(gap);
    const auto* gap_rodata = find_section(gap_view, ".rodata");
    REQUIRE(gap_rodata != nullptr);
    const auto gap_words = section_words(gap, *gap_rodata);
    REQUIRE(gap_words.size() == 1);
    CHECK(gap_words[0] == 0x00004948U);

    const auto tools = find_link_tools();
    if (!tools) {
        return;
    }
    std::vector<std::filesystem::path> objects;
    for (const auto& item : report.value().objects) {
        objects.push_back(item.path);
    }
    const auto linked = link_objects(
        tools.value(), dir,
        "SECTIONS {\n"
        "  .text 0x80010000 : { *(.text) }\n"
        "  .rodata 0x80010034 : { *(.rodata) }\n"
        "  .data 0x80010040 : { *(.data) }\n"
        "  .bss 0x80010044 : { *(.bss) }\n"
        "  _gp = 0x80010040;\n"
        "}\n",
        objects);
    REQUIRE(linked.size() >= image.size());
    for (std::size_t index = 0; index < image.size(); ++index) {
        if (linked[index] != image[index]) {
            FAIL("linked image differs at 0x" << std::hex << index);
        }
    }
    for (std::size_t index = image.size(); index < linked.size(); ++index) {
        CHECK(linked[index] == 0);
    }
}

TEST_CASE("delink reports overlap, cycles, and bad relocations") {
    const auto dir = psd::test::make_temp_dir("delink-errors");
    const auto exe = dir / "main.exe";
    psd::test::must(psd::write_binary_file(exe, make_exe({0, 0, 0, 0, 0, 0}, 0x80010000U, 0)));
    write_text(dir / "symbols.txt", "func_a kind:function(size=4) addr:0x80010000\n");
    write_text(dir / "relocs.txt", "");

    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n"
               "    .text start:0x80010000 end:0x80010008\n"
               "b.cpp:\n"
               "    .text start:0x80010000 end:0x80010008\n");
    expect_error(one_module(dir, exe), "overlaps");

    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010010 kind:code align:4\n"
               ".data start:0x80010010 end:0x80010018 kind:data align:4\n"
               "a.cpp:\n"
               "    .text start:0x80010000 end:0x80010008\n"
               "    .data start:0x80010014 end:0x80010018\n"
               "b.cpp:\n"
               "    .text start:0x80010008 end:0x80010010\n"
               "    .data start:0x80010010 end:0x80010014\n");
    expect_error(one_module(dir, exe), "link-order cycle");

    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n"
               "    .text start:0x80010000 end:0x80010004\n"
               "b.cpp:\n"
               "    .text start:0x80010004 end:0x80010008\n");
    write_text(dir / "symbols.txt", "secret kind:function(size=4) addr:0x80010000 local\n");
    write_text(dir / "relocs.txt", "from:0x80010004 kind:jump to:0x80010000 module:main\n");
    auto bytes = make_exe({0x03E00008U, 0x0C004000U}, 0x80010000U, 0);
    psd::test::must(psd::write_binary_file(exe, bytes));
    expect_error(one_module(dir, exe), "is local");

    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n"
               "    .text start:0x80010000 end:0x80010008\n");
    write_text(dir / "symbols.txt", "func_a kind:function(size=4) addr:0x80010000\n");
    write_text(dir / "relocs.txt", "from:0x80010004 kind:word to:0x80010004 module:main\n");
    psd::test::must(psd::write_binary_file(exe, make_exe({0, 0x80010004U}, 0x80010000U, 0)));
    expect_error(one_module(dir, exe), "nearest lower symbol");

    write_text(dir / "symbols.txt", "dest kind:function(size=4) addr:0x80010000\n");
    write_text(dir / "relocs.txt", "from:0x80010000 kind:hi to:0x80010000 module:main\n");
    psd::test::must(psd::write_binary_file(exe, make_exe({0x3C028001U}, 0x80010000U, 0)));
    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n"
               "    .text start:0x80010000 end:0x80010004\n");
    expect_error(one_module(dir, exe), "has no lo");

    write_text(dir / "relocs.txt", "from:0x80010000 kind:jump to:0x80010000 module:main\n");
    psd::test::must(psd::write_binary_file(exe, make_exe({0x0C000000U}, 0x80010000U, 0)));
    expect_error(one_module(dir, exe), "does not match");

    write_text(dir / "symbols.txt", "both kind:label addr:0x80010000 local weak\n");
    expect_error(one_module(dir, exe), "both local and weak");

    write_text(dir / "symbols.txt", "arm_fn kind:function(size=4,arm) addr:0x80010000\n");
    expect_error(one_module(dir, exe), "not used for MIPS");

    write_text(dir / "symbols.txt", "");
    write_text(dir / "relocs.txt",
               "from:0x80010000 kind:word to:0x80010000 module:main\n"
               "from:0x80010000 kind:word to:0x80010000 module:main\n");
    expect_error(one_module(dir, exe), "listed twice");

    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "src/a.cpp:\n"
               "    .text start:0x80010000 end:0x80010004\n"
               "src/a.c:\n"
               "    .text start:0x80010004 end:0x80010008\n");
    write_text(dir / "relocs.txt", "");
    write_text(dir / "symbols.txt", "");
    psd::test::must(psd::write_binary_file(exe, make_exe({0, 0}, 0x80010000U, 0)));
    expect_error(one_module(dir, exe), "two delink files write");

    std::vector<std::uint8_t> raw{0, 0, 0, 0};
    psd::test::must(psd::write_binary_file(dir / "raw.bin", raw));
    auto raw_options = one_module(dir, dir / "raw.bin");
    expect_error(raw_options, "is not a PS-X EXE");

    raw_options.modules[0].base = 0x80010000U;
    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n"
               "    .text start:0x80010000 end:0x80010004\n");
    write_text(dir / "symbols.txt", "slot kind:data(word) addr:0x80010000\n");
    write_text(dir / "relocs.txt", "from:0x80010000 kind:gprel to:0x80010000 module:main\n");
    psd::test::must(psd::write_binary_file(dir / "raw.bin", words_to_bytes({0x8FB30000U})));
    expect_error(raw_options, "needs a gp");
}

TEST_CASE("delink config links a call from the executable into an overlay") {
    const auto dir = psd::test::make_temp_dir("delink-config");
    const auto bad = psd::load_delink_config(dir / "missing.json");
    REQUIRE_FALSE(bad.ok());
    write_text(dir / "bad.json", "{\"modules\":[]}\n");
    const auto empty = psd::load_delink_config(dir / "bad.json");
    REQUIRE_FALSE(empty.ok());
    CHECK(empty.message().find("modules") != std::string::npos);

    psd::test::must(psd::write_binary_file(dir / "main.exe", make_exe({0x0C008000U, 0}, 0x80010000U, 0)));
    psd::test::must(psd::write_binary_file(dir / "ovl.bin", words_to_bytes({0x03E00008U, 0})));
    write_text(dir / "main_delinks.txt",
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "src/main.cpp:\n"
               "    .text start:0x80010000 end:0x80010008\n");
    write_text(dir / "main_symbols.txt", "");
    write_text(dir / "main_relocs.txt", "from:0x80010000 kind:jal to:0x80020000 module:ovl,other add:0\n");
    write_text(dir / "ovl_delinks.txt",
               ".text start:0x80020000 end:0x80020008 kind:code align:4\n"
               "src/ovl.cpp:\n"
               "    .text start:0x80020000 end:0x80020008\n");
    write_text(dir / "ovl_symbols.txt", "ovl_func kind:function(size=8) addr:0x80020000\n");
    write_text(dir / "ovl_relocs.txt", "");
    write_text(dir / "config.json",
               "{\n"
               "  \"output\": \"out\",\n"
               "  \"modules\": [\n"
               "    {\"name\": \"main\", \"object\": \"main.exe\", \"delinks\": \"main_delinks.txt\",\n"
               "     \"symbols\": \"main_symbols.txt\", \"relocs\": \"main_relocs.txt\"},\n"
               "    {\"name\": \"ovl\", \"object\": \"ovl.bin\", \"base\": \"0x80020000\",\n"
               "     \"delinks\": \"ovl_delinks.txt\", \"symbols\": \"ovl_symbols.txt\", \"relocs\": \"ovl_relocs.txt\"}\n"
               "  ]\n"
               "}\n");
    const auto loaded = psd::load_delink_config(dir / "config.json");
    if (!loaded.ok()) {
        FAIL(loaded.message());
    }
    CHECK(loaded.value().output == dir / "out");
    REQUIRE(loaded.value().modules.size() == 2);
    CHECK(loaded.value().modules[1].base == 0x80020000U);
    const auto report = psd::delink(loaded.value());
    if (!report.ok()) {
        FAIL(report.message());
    }
    REQUIRE(report.value().objects.size() == 2);
    CHECK(report.value().objects[0].module == "main");
    CHECK(report.value().objects[1].module == "ovl");
    CHECK(report.value().objects[0].path.filename() == "main.o");
    CHECK(report.value().objects[1].path.filename() == "ovl.o");

    const auto tools = find_link_tools();
    if (!tools) {
        return;
    }
    const auto linked = link_objects(tools.value(), dir,
                                     "SECTIONS {\n"
                                     "  .text 0x80010000 : { *src/main.o(.text) }\n"
                                     "  .ovl 0x80020000 : { *src/ovl.o(.text) }\n"
                                     "}\n",
                                     {report.value().objects[0].path, report.value().objects[1].path});
    REQUIRE(linked.size() >= 0x10008U);
    CHECK(read_u32(linked, 0) == 0x0C008000U);
    CHECK(read_u32(linked, 4) == 0U);
    CHECK(read_u32(linked, 0x10000U) == 0x03E00008U);
    CHECK(read_u32(linked, 0x10004U) == 0U);
}

TEST_CASE("synthetic program round-trips every relocation form") {
    constexpr std::uint32_t kBase = 0x80017F00U;
    constexpr std::uint32_t kEarly = 0x80017F00U;
    constexpr std::uint32_t kGapSmall = 0x80017F10U;
    constexpr std::uint32_t kMid = 0x80017F14U;
    constexpr std::uint32_t kTextEnd = 0x80018000U;
    constexpr std::uint32_t kBanner = 0x80018000U;
    constexpr std::uint32_t kAnchor = 0x80018008U;
    constexpr std::uint32_t kGpNeg = 0x80018010U;
    constexpr std::uint32_t kTiny = 0x80018014U;
    constexpr std::uint32_t kShorts = 0x80018018U;
    constexpr std::uint32_t kRest = 0x8001801CU;
    constexpr std::uint32_t kWeakPtr = 0x80018020U;
    constexpr std::uint32_t kRoEnd = 0x80018030U;
    constexpr std::uint32_t kCounter = 0x80018030U;
    constexpr std::uint32_t kGpPos = 0x80018034U;
    constexpr std::uint32_t kDataEnd = 0x80018038U;
    constexpr std::uint32_t kBss = 0x80018038U;
    constexpr std::uint32_t kBssEnd = 0x80018048U;
    constexpr std::uint32_t kGp = kCounter;

    std::uint32_t pc = kMid;
    const auto take = [&pc]() {
        const auto here = pc;
        pc += 4U;
        return here;
    };
    const auto lui_at = take();
    const auto jal_at = take();
    const auto lo_at = take();
    const auto gp_neg_at = take();
    const auto gp_pos_at = take();
    const auto beq_at = take();
    take();
    const auto j_at = take();
    take();
    const auto lui2_at = take();
    const auto lui3_at = take();
    const auto lo2_at = take();
    const auto bne_at = take();
    const auto bltz_at = take();
    const auto bgez_at = take();
    const auto blez_at = take();
    const auto bgtz_at = take();
    const auto bc1f_at = take();
    const auto bc1t_at = take();
    const auto local_skip = take();
    take();
    const auto skip_land = take();
    const auto branch_add_at = take();
    const auto unpaired_at = take();
    const auto mid_end = pc;
    REQUIRE(skip_land == local_skip + 8U);
    const auto late = mid_end;
    const auto late_nop = late + 4U;
    const auto weak = late + 8U;
    const auto late_end = weak + 8U;
    REQUIRE(late_end < kTextEnd);

    std::vector<std::uint32_t> words((kDataEnd - kBase) / 4U, 0U);
    const auto put = [&](std::uint32_t address, std::uint32_t word) { words[(address - kBase) / 4U] = word; };
    put(kEarly, 0x24020007U);
    put(kEarly + 4U, 0x03E00008U);
    put(kGapSmall, 0xA5A5A5A5U);
    put(lui_at, 0x3C020000U | hi_half(kBanner));
    put(jal_at, 0x0C000000U | jump_field(late_nop));
    put(lo_at, 0x24420000U | (kBanner & 0xFFFFU));
    put(gp_neg_at, 0x8F820000U | ((kGpNeg - kGp) & 0xFFFFU));
    put(gp_pos_at, 0x8FB30000U | ((kGpPos - kGp) & 0xFFFFU));
    put(beq_at, 0x10000000U | branch_field(beq_at, kEarly));
    put(j_at, 0x08000000U | jump_field(kEarly));
    put(lui2_at, 0x3C020000U | hi_half(kBanner));
    put(lui3_at, 0x3C030000U | hi_half(kBanner));
    put(lo2_at, 0x24420000U | (kBanner & 0xFFFFU));
    put(bne_at, 0x14000000U | branch_field(bne_at, local_skip));
    put(bltz_at, 0x04000000U | branch_field(bltz_at, local_skip));
    put(bgez_at, 0x04010000U | branch_field(bgez_at, local_skip));
    put(blez_at, 0x18000000U | branch_field(blez_at, local_skip));
    put(bgtz_at, 0x1C000000U | branch_field(bgtz_at, local_skip));
    put(bc1f_at, 0x45000000U | branch_field(bc1f_at, local_skip));
    put(bc1t_at, 0x45010000U | branch_field(bc1t_at, local_skip));
    put(branch_add_at, 0x10000000U | branch_field(branch_add_at, skip_land));
    put(unpaired_at, 0x24630000U | (kBanner & 0xFFFFU));
    put(late, 0x03E00008U);
    put(weak, 0x03E00008U);
    for (std::uint32_t address = late_end; address < kTextEnd; address += 4U) {
        put(address, 0x01020304U);
    }
    put(late_end, kEarly);
    put(kBanner, 0x4C4C4548U);
    put(kBanner + 4U, 0x0021214FU);
    put(kAnchor, kEarly);
    put(kAnchor + 4U, late - 4U);
    put(kGpNeg, 0x22222222U);
    put(kTiny, 0x00CCBBAAU);
    put(kShorts, 0x22221111U);
    put(kRest, 0x33333333U);
    put(kWeakPtr, weak);
    put(kWeakPtr + 4U, 0x44444444U);
    put(kWeakPtr + 8U, 0x55555555U);
    put(kWeakPtr + 12U, 0x66666666U);
    put(kCounter, 0x12345678U);
    put(kGpPos, 0x13579BDFU);

    const auto dir = psd::test::make_temp_dir("delink-synthetic");
    const std::string delinks = std::string(".text start:") + hex8(kBase) + " end:" + hex8(kTextEnd) +
                                " kind:code align:4\n.rodata start:" + hex8(kBanner) + " end:" + hex8(kRoEnd) +
                                " kind:rodata align:4\n.data start:" + hex8(kCounter) + " end:" + hex8(kDataEnd) +
                                " kind:data align:4\n.bss start:" + hex8(kBss) + " end:" + hex8(kBssEnd) +
                                " kind:bss align:4\n// scrambled on purpose\nsrc/data.cpp:\n    .rodata start:" + hex8(kBanner) +
                                " end:" + hex8(kRoEnd) + "\n    .data start:" + hex8(kCounter) + " end:" + hex8(kDataEnd) +
                                "\n    .bss start:" + hex8(kBss) + " end:" + hex8(kBssEnd) + "\nsrc/late.cpp:\n    .text start:" +
                                hex8(late) + " end:" + hex8(late_end) + "\nsrc/early.cpp:\n    .text start:" + hex8(kEarly) +
                                " end:" + hex8(kGapSmall) + "\nsrc/mid.cpp:\n    .text start:" + hex8(kMid) + " end:" + hex8(mid_end) +
                                "\n";
    const std::string symbols = std::string("func_early kind:function(size=0x10) addr:") + hex8(kEarly) +
                                "\nfunc_mid kind:function(size=" + hex8(mid_end - kMid) + ") addr:" + hex8(kMid) +
                                "\nlocal_skip kind:label addr:" + hex8(local_skip) + " local\nfunc_late kind:function(size=8) addr:" +
                                hex8(late) + "\nweak_fn kind:function(size=8) addr:" + hex8(weak) +
                                " weak\nbanner kind:data addr:" + hex8(kBanner) + "\nanchor kind:label addr:" + hex8(kAnchor) +
                                "\ngp_neg kind:data(word) addr:" + hex8(kGpNeg) + "\ntiny kind:data(byte[3]) addr:" + hex8(kTiny) +
                                "\nshorts kind:data(short[2]) addr:" + hex8(kShorts) + "\nrest kind:data addr:" + hex8(kRest) +
                                "\ncounter kind:data(word) addr:" + hex8(kCounter) + "\ngp_pos kind:data(word) addr:" + hex8(kGpPos) +
                                "\nbuf kind:bss(size=0x10) addr:" + hex8(kBss) + "\n";
    std::string relocs;
    const auto add_reloc = [&](std::uint32_t from, const char* kind, std::uint32_t to, const char* extra) {
        relocs += "from:" + hex8(from) + " kind:" + kind + " to:" + hex8(to) + " module:main";
        if (extra[0] != '\0') {
            relocs += " ";
            relocs += extra;
        }
        relocs += "\n";
    };
    add_reloc(lui_at, "hi", kBanner, "");
    add_reloc(jal_at, "jal", late, "add:4");
    add_reloc(lo_at, "lo", kBanner, "");
    add_reloc(gp_neg_at, "gprel", kGpNeg, "");
    add_reloc(gp_pos_at, "gp", kGpPos, "");
    add_reloc(beq_at, "b", kEarly, "");
    add_reloc(j_at, "j", kEarly, "");
    add_reloc(lui2_at, "hi", kBanner, "");
    add_reloc(lui3_at, "hi", kBanner, "");
    add_reloc(lo2_at, "lo", kBanner, "");
    add_reloc(bne_at, "branch", local_skip, "");
    add_reloc(bltz_at, "branch", local_skip, "");
    add_reloc(bgez_at, "branch", local_skip, "");
    add_reloc(blez_at, "branch", local_skip, "");
    add_reloc(bgtz_at, "branch", local_skip, "");
    add_reloc(bc1f_at, "branch", local_skip, "");
    add_reloc(bc1t_at, "branch", local_skip, "");
    add_reloc(branch_add_at, "branch", local_skip, "add:8");
    add_reloc(unpaired_at, "lo", kBanner, "");
    add_reloc(late_end, "word", kEarly, "");
    add_reloc(kAnchor, "load", kEarly, "");
    add_reloc(kAnchor + 4U, "word", late, "add:-4");
    add_reloc(kWeakPtr, "word", weak, "");

    const auto report = must_delink(stage_module(dir, words, delinks, symbols, relocs, kBase, kGp));
    REQUIRE(report.objects.size() == 6);
    CHECK(report.objects[0].path.filename() == "data.o");
    CHECK(report.objects[1].path.filename() == "early.o");
    CHECK(report.objects[3].path.filename() == "mid.o");
    CHECK(report.objects[4].path.filename() == "late.o");
    int gaps = 0;
    for (const auto& object : report.objects) {
        if (object.gap) {
            ++gaps;
        }
    }
    CHECK(gaps == 2);

    const auto mid_bytes = psd::test::must(psd::read_binary_file(object_named(report, "mid.o")->path));
    const auto mid_view = read_elf(mid_bytes);
    const auto* mid_text = find_section(mid_view, ".text");
    REQUIRE(mid_text != nullptr);
    CHECK(mid_text->flags == 6U);
    const auto mid_words = section_words(mid_bytes, *mid_text);
    const auto word_at = [&](std::uint32_t address) { return mid_words[(address - kMid) / 4U]; };
    CHECK(word_at(lui_at) == 0x3C020000U);
    CHECK(word_at(jal_at) == 0x0C000001U);
    CHECK(word_at(lo_at) == 0x24420000U);
    CHECK(word_at(gp_neg_at) == 0x8F820000U);
    CHECK(word_at(gp_pos_at) == 0x8FB30000U);
    CHECK(word_at(beq_at) == 0x1000FFFFU);
    CHECK(word_at(j_at) == 0x08000000U);
    CHECK(word_at(lui2_at) == 0x3C020000U);
    CHECK(word_at(lui3_at) == 0x3C030000U);
    CHECK(word_at(lo2_at) == 0x24420000U);
    CHECK(word_at(bne_at) == 0x1400FFFFU);
    CHECK(word_at(bltz_at) == 0x0400FFFFU);
    CHECK(word_at(bgez_at) == 0x0401FFFFU);
    CHECK(word_at(blez_at) == 0x1800FFFFU);
    CHECK(word_at(bgtz_at) == 0x1C00FFFFU);
    CHECK(word_at(bc1f_at) == 0x4500FFFFU);
    CHECK(word_at(bc1t_at) == 0x4501FFFFU);
    CHECK(word_at(branch_add_at) == 0x10000001U);
    CHECK(word_at(unpaired_at) == 0x24630000U);
    const auto mid_rel = section_relocs(mid_bytes, *find_section(mid_view, ".rel.text"));
    REQUIRE(mid_rel.size() == 19);
    const std::uint32_t mid_types[] = {4, 5, 6, 7, 7, 10, 4, 5, 5, 6, 10, 10, 10, 10, 10, 10, 10, 10, 6};
    for (std::size_t index = 0; index < mid_rel.size(); ++index) {
        CHECK(mid_rel[index].type == mid_types[index]);
    }
    CHECK(mid_rel[1].symbol == mid_rel[2].symbol);
    CHECK(mid_rel[7].symbol == mid_rel[8].symbol);
    CHECK(mid_rel[8].symbol == mid_rel[9].symbol);
    CHECK(mid_rel[5].symbol == mid_rel[6].symbol);
    const auto mid_symbols = read_symbols(mid_bytes, mid_view);
    const auto* mid_symtab = find_section(mid_view, ".symtab");
    const auto* local_symbol = find_symbol(mid_symbols, "local_skip");
    const auto* mid_function = find_symbol(mid_symbols, "func_mid");
    const auto* early_import = find_symbol(mid_symbols, "func_early");
    REQUIRE(local_symbol != nullptr);
    REQUIRE(mid_function != nullptr);
    REQUIRE(early_import != nullptr);
    CHECK((local_symbol->info >> 4U) == 0U);
    CHECK((mid_function->info & 0x0FU) == 2U);
    CHECK(mid_function->size == mid_end - kMid);
    CHECK(early_import->shndx == 0U);
    CHECK(static_cast<std::uint32_t>(mid_function - mid_symbols.data()) == mid_symtab->info);
    CHECK(static_cast<std::uint32_t>(local_symbol - mid_symbols.data()) < mid_symtab->info);
    CHECK(mid_rel[6].symbol == static_cast<std::uint32_t>(early_import - mid_symbols.data()));

    const auto data_bytes = psd::test::must(psd::read_binary_file(object_named(report, "data.o")->path));
    const auto data_view = read_elf(data_bytes);
    const auto* rodata = find_section(data_view, ".rodata");
    const auto* data = find_section(data_view, ".data");
    const auto* bss = find_section(data_view, ".bss");
    REQUIRE(rodata != nullptr);
    REQUIRE(data != nullptr);
    REQUIRE(bss != nullptr);
    CHECK(rodata->flags == 2U);
    CHECK(data->flags == 3U);
    CHECK(bss->type == 8U);
    CHECK(bss->flags == 3U);
    CHECK(bss->size == 0x10U);
    const auto ro_words = section_words(data_bytes, *rodata);
    CHECK(ro_words[0] == 0x4C4C4548U);
    CHECK(ro_words[2] == 0U);
    CHECK(ro_words[3] == 0xFFFFFFFCU);
    CHECK(ro_words[(kWeakPtr - kBanner) / 4U] == 0U);
    const auto data_symbols = read_symbols(data_bytes, data_view);
    const auto* banner = find_symbol(data_symbols, "banner");
    const auto* tiny = find_symbol(data_symbols, "tiny");
    const auto* shorts = find_symbol(data_symbols, "shorts");
    const auto* rest = find_symbol(data_symbols, "rest");
    const auto* buffer = find_symbol(data_symbols, "buf");
    const auto* weak_import = find_symbol(data_symbols, "weak_fn");
    REQUIRE(banner != nullptr);
    REQUIRE(tiny != nullptr);
    REQUIRE(shorts != nullptr);
    REQUIRE(rest != nullptr);
    REQUIRE(buffer != nullptr);
    REQUIRE(weak_import != nullptr);
    CHECK(banner->size == 8U);
    CHECK(tiny->size == 3U);
    CHECK(shorts->size == 4U);
    CHECK(rest->size == 0x14U);
    CHECK(buffer->size == 0x10U);
    CHECK(buffer->shndx == bss->index);
    CHECK(weak_import->shndx == 0U);
    CHECK((weak_import->info >> 4U) == 2U);

    bool saw_sentinel = false;
    bool saw_pointer_gap = false;
    for (const auto& object : report.objects) {
        if (!object.gap) {
            continue;
        }
        const auto bytes = psd::test::must(psd::read_binary_file(object.path));
        const auto view = read_elf(bytes);
        const auto* text = find_section(view, ".text");
        REQUIRE(text != nullptr);
        const auto text_words = section_words(bytes, *text);
        if (text->size == 4U) {
            CHECK(text_words[0] == 0xA5A5A5A5U);
            saw_sentinel = true;
        } else {
            CHECK(text_words[0] == 0U);
            CHECK(text_words[1] == 0x01020304U);
            const auto* relocations = find_section(view, ".rel.text");
            REQUIRE(relocations != nullptr);
            CHECK(section_relocs(bytes, *relocations)[0].type == 2U);
            saw_pointer_gap = true;
        }
    }
    CHECK(saw_sentinel);
    CHECK(saw_pointer_gap);

    std::vector<std::filesystem::path> objects;
    for (const auto& object : report.objects) {
        objects.push_back(object.path);
    }
    link_if_present(dir,
                    "SECTIONS {\n"
                    "  .text 0x80017F00 : { *(.text) }\n"
                    "  .rodata 0x80018000 : { *(.rodata) }\n"
                    "  .data 0x80018030 : { *(.data) }\n"
                    "  .bss 0x80018038 : { *(.bss) }\n"
                    "  _gp = 0x80018030;\n"
                    "}\n",
                    objects, words_to_bytes(words));
}

TEST_CASE("synthetic gaps merge when link order puts them together") {
    const auto dir = psd::test::make_temp_dir("delink-gap-merge");
    const std::vector<std::uint32_t> words = {0x11111111U, 0x22222222U, 0x33333333U, 0x44444444U,
                                              0x55555555U, 0x66666666U, 0x77777777U, 0x88888888U};
    const auto report = must_delink(stage_module(
        dir, words,
        ".text start:0x80040000 end:0x80040010 kind:code align:4\n"
        ".rodata start:0x80040010 end:0x80040020 kind:rodata align:4\n"
        "src/owned.cpp:\n"
        "    .text start:0x80040000 end:0x80040008\n"
        "    .rodata start:0x80040010 end:0x80040018\n",
        "", "", 0x80040000U, 0));
    REQUIRE(report.objects.size() == 2);
    CHECK_FALSE(report.objects[0].gap);
    CHECK(report.objects[1].gap);
    CHECK(report.objects[1].path.filename() == "_psd_gap@main_0.o");
    const auto gap = psd::test::must(psd::read_binary_file(report.objects[1].path));
    const auto view = read_elf(gap);
    const auto text = section_words(gap, *find_section(view, ".text"));
    const auto rodata = section_words(gap, *find_section(view, ".rodata"));
    REQUIRE(text.size() == 2);
    REQUIRE(rodata.size() == 2);
    CHECK(text[0] == 0x33333333U);
    CHECK(rodata[1] == 0x88888888U);
    link_if_present(dir,
                    "SECTIONS {\n"
                    "  .text 0x80040000 : { *(.text) }\n"
                    "  .rodata 0x80040010 : { *(.rodata) }\n"
                    "}\n",
                    {report.objects[0].path, report.objects[1].path}, words_to_bytes(words));
}

TEST_CASE("synthetic files link in address order") {
    const auto dir = psd::test::make_temp_dir("delink-order");
    const std::vector<std::uint32_t> words = {0x11111111U, 0x22222222U, 0x33333333U};
    const auto report = must_delink(stage_module(dir, words,
                                                 ".text start:0x80010000 end:0x8001000C kind:code align:4\n"
                                                 "src/c.cpp:\n"
                                                 "    .text start:0x80010008 end:0x8001000C\n"
                                                 "src/b.cpp:\n"
                                                 "    .text start:0x80010004 end:0x80010008\n"
                                                 "src/a.cpp:\n"
                                                 "    .text start:0x80010000 end:0x80010004\n",
                                                 "", "", 0x80010000U, 0));
    REQUIRE(report.objects.size() == 3);
    CHECK(report.objects[0].path.filename() == "a.o");
    CHECK(report.objects[1].path.filename() == "b.o");
    CHECK(report.objects[2].path.filename() == "c.o");
    link_if_present(dir, "SECTIONS { .text 0x80010000 : { *(.text) } }\n",
                    {report.objects[0].path, report.objects[1].path, report.objects[2].path}, words_to_bytes(words));
}

TEST_CASE("synthetic full-range addend survives a link") {
    const auto dir = psd::test::make_temp_dir("delink-addend-max");
    const std::vector<std::uint32_t> words = {0x03E00008U, 0x8000FFFFU};
    const auto report = must_delink(stage_module(dir, words,
                                                 ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
                                                 ".data start:0x80010004 end:0x80010008 kind:data align:4\n"
                                                 "src/a.cpp:\n"
                                                 "    .text start:0x80010000 end:0x80010004\n"
                                                 "    .data start:0x80010004 end:0x80010008\n",
                                                 "func kind:function(size=4) addr:0x80010000\n",
                                                 "from:0x80010004 kind:word to:0x80010000 module:main add:4294967295\n"));
    const auto bytes = psd::test::must(psd::read_binary_file(report.objects[0].path));
    const auto view = read_elf(bytes);
    CHECK(section_words(bytes, *find_section(view, ".data"))[0] == 0xFFFFFFFFU);
    link_if_present(dir,
                    "SECTIONS {\n"
                    "  .text 0x80010000 : { *(.text) }\n"
                    "  .data 0x80010004 : { *(.data) }\n"
                    "}\n",
                    {report.objects[0].path}, words_to_bytes(words));
}

TEST_CASE("synthetic base and gp overrides replace the executable header") {
    const auto dir = psd::test::make_temp_dir("delink-override");
    auto shifted = stage_module(dir / "base", {0x11223344U},
                                ".text start:0x80020000 end:0x80020004 kind:code align:4\n"
                                "a.cpp:\n"
                                "    .text start:0x80020000 end:0x80020004\n",
                                "", "");
    shifted.modules[0].base = 0x80020000U;
    const auto moved = must_delink(shifted);
    const auto moved_bytes = psd::test::must(psd::read_binary_file(moved.objects[0].path));
    CHECK(section_words(moved_bytes, *find_section(read_elf(moved_bytes), ".text"))[0] == 0x11223344U);

    auto too_low = shifted;
    too_low.output = dir / "low";
    write_text(dir / "base" / "delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n"
               "    .text start:0x80010000 end:0x80010004\n");
    check_error(too_low, "starts before the load address");

    auto matched = stage_module(dir / "gp", {0x8F82FFF0U},
                                ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
                                "a.cpp:\n"
                                "    .text start:0x80010000 end:0x80010004\n",
                                "slot kind:data(word) addr:0x80010000\n",
                                "from:0x80010000 kind:gprel to:0x80010000 module:main\n");
    check_error(matched, "out of range of gp");
    matched.modules[0].gp = 0x80010010U;
    const auto patched = must_delink(matched);
    const auto patched_bytes = psd::test::must(psd::read_binary_file(patched.objects[0].path));
    CHECK(section_words(patched_bytes, *find_section(read_elf(patched_bytes), ".text"))[0] == 0x8F820000U);
}

TEST_CASE("synthetic text rejects malformed modules and relocations") {
    const auto root = psd::test::make_temp_dir("delink-synthetic-errors");
    const std::vector<std::uint32_t> one = {0};
    const std::vector<std::uint32_t> two = {0, 0};
    check_case(root, "outside", two,
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x8001000C\n",
               "", "", "outside the module section");
    check_case(root, "unaligned", two,
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010001 end:0x80010005\n",
               "", "", "4-byte aligned");
    check_case(root, "kind-on-file", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004 kind:code\n",
               "", "", "kind and align belong");
    check_case(root, "complete", one,
               "complete\n.text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "", "", "complete is a file option");
    check_case(root, "align", one, ".data start:0x80010000 end:0x80010004 kind:data align:3\n", "", "", "not a power of two");
    check_case(root, "overlap", two,
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               ".data start:0x80010004 end:0x8001000C kind:data align:4\n",
               "", "", "overlaps");
    check_case(root, "twice", two,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               ".text start:0x80010004 end:0x80010008 kind:code align:4\n",
               "", "", "listed twice");
    check_case(root, "file-twice", two,
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n    .text start:0x80010004 end:0x80010008\n",
               "", "", "lists .text twice");
    check_case(root, "unknown-section", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .foo start:0x80010000 end:0x80010004\n",
               "", "", "is not a module section");
    check_case(root, "empty-file", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\nb.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "", "", "a.cpp has no sections");
    check_case(root, "no-sections", one, "// nothing\n", "", "", "module has no sections");
    check_case(root, "repeated", one, ".text start:0x80010000 start:0x80010000 end:0x80010004 kind:code align:4\n", "", "",
               "is repeated");
    check_case(root, "unknown-attr", one, ".text start:0x80010000 end:0x80010004 kind:code align:4 foo:1\n", "", "",
               "unknown section attribute");
    check_case(root, "backwards", one, ".text start:0x80010004 end:0x80010000 kind:code align:4\n", "", "",
               "ends at or before its start");
    check_case(root, "code-align", one, ".text start:0x80010000 end:0x80010004 kind:code align:2\n", "", "",
               "must be 4-byte aligned");
    check_case(root, "extends", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=0x10) addr:0x80010000\n", "", "extends past");
    check_case(root, "duplicate-global", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "foo kind:label addr:0x80010000\nfoo kind:label addr:0x80010000\n", "", "listed more than once");
    check_case(root, "bss", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               ".bss start:0x80010004 end:0x80010008 kind:bss align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n"
               "b.cpp:\n    .bss start:0x80010004 end:0x80010008\n",
               "func kind:function(size=4) addr:0x80010000\n",
               "from:0x80010004 kind:word to:0x80010000 module:main\n", "is in bss");
    check_case(root, "odd-from", two,
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010008\n",
               "func kind:function(size=4) addr:0x80010000\n", "from:0x80010001 kind:word to:0x80010000 module:main\n",
               "not a 4-byte word");
    check_case(root, "outside-reloc", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4) addr:0x80010000\n", "from:0x80020000 kind:word to:0x80010000 module:main\n",
               "outside every section");
    check_case(root, "unknown-module", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4) addr:0x80010000\n", "from:0x80010000 kind:word to:0x80010000 module:missing\n",
               "unknown module");
    check_case(root, "symbol-outside", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x70000000\n", "from:0x80010000 kind:word to:0x70000000 module:main\n",
               "outside every section of module");
    check_case(root, "needs-size", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function addr:0x80010000\n", "", "requires size");
    check_case(root, "label-options", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label(size=1) addr:0x80010000\n", "", "does not take options");
    check_case(root, "bad-data", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:data(float) addr:0x80010000\n", "", "not any, byte, short, or word");
    check_case(root, "missing-bracket", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:data(word[2) addr:0x80010000\n", "", "missing ']'");
    check_case(root, "data-overflow", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:data(word[0x40000000]) addr:0x80010000\n", "", "overflows");
    check_case(root, "thumb", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4,thumb) addr:0x80010000\n", "", "not used for MIPS");
    check_case(root, "bad-kind", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4) addr:0x80010000\n", "from:0x80010000 kind:arm to:0x80010000 module:main\n",
               "not jump");
    check_case(root, "missing-reloc-fields", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4) addr:0x80010000\n", "from:0x80010000 kind:word\n", "needs from, kind, to, and module");
    check_case(root, "addend-range", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4) addr:0x80010000\n",
               "from:0x80010000 kind:word to:0x80010000 module:main add:4294967296\n", "does not fit in 32 bits");
    check_case(root, "line-number", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4) addr:0x80010000\n",
               "// comment\n\nfrom:0x80010000 kind:bogus to:0x80010000 module:main\n", ":3:");
    check_case(root, "not-jal", {0},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:function(size=4) addr:0x80010000\n", "from:0x80010000 kind:jump to:0x80010000 module:main\n",
               "is not a j or jal");
    check_case(root, "not-branch", {0x10000000U},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x80010000\n", "from:0x80010000 kind:branch to:0x80010000 module:main add:2\n",
               "does not land");
    check_case(root, "branch-opcode", {0},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x80010000\n", "from:0x80010000 kind:branch to:0x80010000 module:main\n",
               "is not a branch");
    check_case(root, "jump-addend", {0x0C000000U},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x80010000\n", "from:0x80010000 kind:jump to:0x80010000 module:main add:2\n",
               "does not fit in the instruction");
    check_case(root, "word-mismatch", {0, 0},
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010008\n",
               "func kind:label addr:0x80010004\n", "from:0x80010000 kind:word to:0x80010004 module:main\n", "not 0x80010004");
    check_case(root, "hi-mismatch", {0x3C020001U},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x80010000\n", "from:0x80010000 kind:hi to:0x80010000 module:main\n", "does not match");
    check_case(root, "lo-mismatch", {0x24420001U},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x80010000\n", "from:0x80010000 kind:lo to:0x80010000 module:main\n", "does not match");
    check_case(root, "gprel-mismatch", {0x8F820001U},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x80010000\n", "from:0x80010000 kind:gprel to:0x80010000 module:main\n", "does not match",
               0x80010000U, 0x80010000U);
    check_case(root, "gprel-addend", {0x8F820000U},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "func kind:label addr:0x80010000\n", "from:0x80010000 kind:gprel to:0x80010000 module:main add:40000\n",
               "gprel addend", 0x80010000U, 0x80019C40U);
    check_case(root, "hi-lo-pair", {0x3C028001U, 0x24420014U, 0, 0, 0},
               ".text start:0x80010000 end:0x80010014 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010014\n",
               "dest kind:label addr:0x80010010\n",
               "from:0x80010000 kind:hi to:0x80010010 module:main\n"
               "from:0x80010004 kind:lo to:0x80010010 module:main add:4\n",
               "not the same symbol and addend");
    check_case(root, "lo-needs-hi", {0x24420000U},
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "dest kind:label addr:0x80010000\n", "from:0x80010000 kind:lo to:0x80010000 module:main add:0x10000\n",
               "needs a hi");
    check_case(root, "past-image", one,
               ".text start:0x80010000 end:0x80010010 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010010\n",
               "", "", "extends past the load image");
    check_case(root, "before-load", one,
               ".text start:0x80000000 end:0x80000004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80000000 end:0x80000004\n",
               "", "", "starts before the load address");
    check_case(root, "unsafe", one,
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "../evil.cpp:\n    .text start:0x80010000 end:0x80010004\n",
               "", "", "not a safe output path");
    check_case(root, "local-name", {0x0C004001U, 0},
               ".text start:0x80010000 end:0x80010008 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n"
               "b.cpp:\n    .text start:0x80010004 end:0x80010008\n",
               "foo kind:label addr:0x80010000 local\nfoo kind:label addr:0x80010004\n",
               "from:0x80010000 kind:jump to:0x80010004 module:main\n", "has a local symbol named");

    psd::DelinkOptions blank;
    check_error(blank, "output directory is missing");
    blank.output = root / "unused";
    check_error(blank, "at least one module");
    auto bad_name = stage_module(root / "name", one,
                                 ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
                                 "a.cpp:\n    .text start:0x80010000 end:0x80010004\n",
                                 "", "");
    bad_name.modules[0].name = "no-dash";
    check_error(bad_name, "not usable");
    bad_name.modules.push_back(bad_name.modules[0]);
    bad_name.modules[0].name = "main";
    bad_name.modules[1].name = "main";
    check_error(bad_name, "listed twice");

    write_text(root / "not.json", "[1]\n");
    const auto not_object = psd::load_delink_config(root / "not.json");
    REQUIRE_FALSE(not_object.ok());
    CHECK(not_object.message().find("must be a JSON object") != std::string::npos);
}

TEST_CASE("synthetic config accepts integer addresses and writes nothing after a later failure") {
    const auto dir = psd::test::make_temp_dir("delink-synthetic-config");
    psd::test::must(psd::write_binary_file(dir / "raw.bin", words_to_bytes({0})));
    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "a.cpp:\n    .text start:0x80010000 end:0x80010004\n");
    write_text(dir / "symbols.txt", "");
    write_text(dir / "relocs.txt", "");
    write_text(dir / "config.json",
               "{\n"
               "  \"output\": \"out\",\n"
               "  \"modules\": [{\n"
               "    \"name\": \"main\", \"object\": \"raw.bin\", \"base\": 2147549184, \"gp\": 16,\n"
               "    \"delinks\": \"delinks.txt\", \"symbols\": \"symbols.txt\", \"relocs\": \"relocs.txt\"\n"
               "  }]\n"
               "}\n");
    const auto loaded = psd::load_delink_config(dir / "config.json");
    if (!loaded.ok()) {
        FAIL(loaded.message());
    }
    CHECK(loaded.value().modules[0].base == 0x80010000U);
    CHECK(loaded.value().modules[0].gp == 16U);
    const auto report = must_delink(loaded.value());
    CHECK(report.objects.size() == 1);

    write_text(dir / "negative.json",
               "{\"modules\":[{\"name\":\"main\",\"object\":\"raw.bin\",\"base\":-1,\"delinks\":\"delinks.txt\","
               "\"symbols\":\"symbols.txt\",\"relocs\":\"relocs.txt\"}]}\n");
    const auto negative = psd::load_delink_config(dir / "negative.json");
    REQUIRE_FALSE(negative.ok());
    CHECK(negative.message().find("unsigned") != std::string::npos);
    write_text(dir / "float.json",
               "{\"modules\":[{\"name\":\"main\",\"object\":\"raw.bin\",\"base\":1.5,\"delinks\":\"delinks.txt\","
               "\"symbols\":\"symbols.txt\",\"relocs\":\"relocs.txt\"}]}\n");
    const auto fractional = psd::load_delink_config(dir / "float.json");
    REQUIRE_FALSE(fractional.ok());
    CHECK(fractional.message().find("integer") != std::string::npos);

    psd::test::must(psd::write_binary_file(dir / "main.exe", make_exe({0x0C008000U}, 0x80010000U, 0)));
    psd::test::must(psd::write_binary_file(dir / "ovl.bin", words_to_bytes({0x03E00008U})));
    write_text(dir / "main_delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "src/main.cpp:\n    .text start:0x80010000 end:0x80010004\n");
    write_text(dir / "main_symbols.txt", "foo kind:function(size=4) addr:0x80010000\n");
    write_text(dir / "main_relocs.txt", "from:0x80010000 kind:jal to:0x80020000 module:ovl\n");
    write_text(dir / "ovl_delinks.txt",
               ".text start:0x80020000 end:0x80020004 kind:code align:4\n"
               "src/ovl.cpp:\n    .text start:0x80020000 end:0x80020004\n");
    write_text(dir / "ovl_symbols.txt", "foo kind:function(size=4) addr:0x80020000\n");
    write_text(dir / "ovl_relocs.txt", "");
    psd::DelinkOptions options;
    options.output = dir / "out";
    psd::DelinkModuleSpec main_module;
    main_module.name = "main";
    main_module.binary = dir / "main.exe";
    main_module.delinks = dir / "main_delinks.txt";
    main_module.symbols = dir / "main_symbols.txt";
    main_module.relocs = dir / "main_relocs.txt";
    psd::DelinkModuleSpec other_module;
    other_module.name = "ovl";
    other_module.binary = dir / "ovl.bin";
    other_module.base = 0x80020000U;
    other_module.delinks = dir / "ovl_delinks.txt";
    other_module.symbols = dir / "ovl_symbols.txt";
    other_module.relocs = dir / "ovl_relocs.txt";
    options.modules.push_back(std::move(main_module));
    options.modules.push_back(std::move(other_module));
    check_error(options, "defines foo");
    CHECK_FALSE(std::filesystem::exists(dir / "out" / "src" / "main.o"));

    options.modules[0].symbols = dir / "no-foo.txt";
    write_text(dir / "no-foo.txt", "");
    write_text(dir / "far_symbols.txt", "far kind:function(size=4) addr:0x90000000\n");
    write_text(dir / "far_delinks.txt",
               ".text start:0x90000000 end:0x90000004 kind:code align:4\n"
               "src/far.cpp:\n    .text start:0x90000000 end:0x90000004\n");
    write_text(dir / "far_relocs.txt", "");
    psd::test::must(psd::write_binary_file(dir / "far.bin", words_to_bytes({0x03E00008U})));
    write_text(dir / "main_relocs.txt", "from:0x80010000 kind:jal to:0x90000000 module:far\n");
    options.modules[1].name = "far";
    options.modules[1].binary = dir / "far.bin";
    options.modules[1].base = 0x90000000U;
    options.modules[1].delinks = dir / "far_delinks.txt";
    options.modules[1].symbols = dir / "far_symbols.txt";
    options.modules[1].relocs = dir / "far_relocs.txt";
    check_error(options, "256MB");

    write_text(dir / "near_symbols.txt", "far kind:function(size=4) addr:0x80030004\n");
    write_text(dir / "near_delinks.txt",
               ".text start:0x80030000 end:0x80030008 kind:code align:4\n"
               "src/near.cpp:\n    .text start:0x80030000 end:0x80030008\n");
    psd::test::must(psd::write_binary_file(dir / "near.bin", words_to_bytes({0, 0})));
    psd::test::must(psd::write_binary_file(dir / "branch.exe", make_exe({0x10000000U}, 0x80010000U, 0)));
    write_text(dir / "branch_delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "src/branch.cpp:\n    .text start:0x80010000 end:0x80010004\n");
    write_text(dir / "branch_relocs.txt", "from:0x80010000 kind:branch to:0x80030004 module:near\n");
    options.modules[0].binary = dir / "branch.exe";
    options.modules[0].delinks = dir / "branch_delinks.txt";
    options.modules[0].symbols = dir / "symbols.txt";
    options.modules[0].relocs = dir / "branch_relocs.txt";
    options.modules[1].name = "near";
    options.modules[1].binary = dir / "near.bin";
    options.modules[1].base = 0x80030000U;
    options.modules[1].delinks = dir / "near_delinks.txt";
    options.modules[1].symbols = dir / "near_symbols.txt";
    options.modules[1].relocs = dir / "relocs.txt";
    check_error(options, "out of range");

    write_text(dir / "gp_symbols.txt", "far kind:label addr:0x80018000\n");
    write_text(dir / "gp_delinks.txt",
               ".text start:0x80018000 end:0x80018004 kind:code align:4\n"
               "src/gp.cpp:\n    .text start:0x80018000 end:0x80018004\n");
    psd::test::must(psd::write_binary_file(dir / "gp.bin", words_to_bytes({0})));
    psd::test::must(psd::write_binary_file(dir / "gp.exe", make_exe({0}, 0x80010000U, 0x80010000U)));
    write_text(dir / "gp_main_delinks.txt",
               ".text start:0x80010000 end:0x80010004 kind:code align:4\n"
               "src/use.cpp:\n    .text start:0x80010000 end:0x80010004\n");
    write_text(dir / "gp_main_relocs.txt", "from:0x80010000 kind:gprel to:0x80018000 module:slot\n");
    options.modules[0].binary = dir / "gp.exe";
    options.modules[0].delinks = dir / "gp_main_delinks.txt";
    options.modules[0].relocs = dir / "gp_main_relocs.txt";
    options.modules[1].name = "slot";
    options.modules[1].binary = dir / "gp.bin";
    options.modules[1].base = 0x80018000U;
    options.modules[1].delinks = dir / "gp_delinks.txt";
    options.modules[1].symbols = dir / "gp_symbols.txt";
    check_error(options, "out of range of gp");
}
