#include "psd/psx_disasm.hpp"
#include "psd/util.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace {

void store_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

void append_u32(std::vector<std::uint8_t>& bytes, std::uint32_t value) {
    const auto offset = bytes.size();
    bytes.resize(offset + 4U);
    store_u32(bytes, offset, value);
}

std::vector<std::uint8_t> executable_with_code() {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const char region[] = "Sony Computer Entertainment Inc. for North America area";
    std::memcpy(bytes.data() + 0x4C, region, sizeof(region) - 1);
    for (int word = 0; word < 8; ++word) {
        append_u32(bytes, 0xFFFFFFFFU);
    }
    const std::uint32_t code[] = {
        0x3C1C8005U, 0x279CFFF0U, 0x24020001U, 0x8C820010U, 0xAC820004U, 0x0C010607U, 0x00851020U, 0x00851025U,
        0x00851024U, 0x0085102AU, 0x10850001U, 0x14850001U, 0x03E00008U, 0x80820000U, 0xA0820000U, 0x348200FFU,
        0x308200FFU, 0x00851022U, 0x00851026U, 0x00094080U, 0x00094082U, 0x00094083U, 0x00850018U, 0x0085001AU,
        0x00001010U, 0x00001012U, 0x28820001U, 0x2C820001U, 0x388200FFU, 0x20820001U, 0x84820000U, 0xA4820000U,
        0x90820000U, 0x94820000U, 0x18800001U, 0x1C800001U, 0x04800001U, 0x04810001U, 0x08004000U, 0x00801009U,
        0x40026000U, 0xC8820000U, 0xE8CB0010U, 0x48C8E800U, 0x00851021U, 0x00851023U, 0x00851027U, 0x0085102BU,
        0x0085001BU, 0x00850019U,
    };
    const auto code_file = static_cast<std::uint32_t>(bytes.size());
    for (const auto word : code) {
        append_u32(bytes, word);
    }
    append_u32(bytes, 0xFFFFFFFFU);
    append_u32(bytes, 0x11223344U);
    store_u32(bytes, 0x10, 0x80010000U + (code_file - 0x800U));
    store_u32(bytes, 0x18, 0x80010000U);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));
    return bytes;
}

std::string to_wsl(const std::filesystem::path& path) {
    const auto text = path.generic_string();
    const auto drive = static_cast<char>(std::tolower(static_cast<unsigned char>(text[0])));
    return std::string("/mnt/") + drive + text.substr(2);
}

bool exists_file(const std::filesystem::path& path) {
    std::error_code error;
    return std::filesystem::is_regular_file(path, error);
}

struct Assembler {
    std::string as;
    std::string ld;
    std::string objcopy;
    std::string library;
};

std::optional<Assembler> find_assembler() {
    std::filesystem::path prefix;
    if (const char* env = std::getenv("MIPSEL_PREFIX")) {
        prefix = psd::path_from_utf8(env);
    } else {
        prefix = std::filesystem::temp_directory_path() / "mipsel-tools" / "usr";
    }
    const auto as = prefix / "bin" / "mipsel-linux-gnu-as";
    if (!exists_file(as)) {
        return std::nullopt;
    }
    Assembler tools;
    const auto bin = prefix / "bin";
    tools.as = to_wsl(bin / "mipsel-linux-gnu-as");
    tools.ld = to_wsl(bin / "mipsel-linux-gnu-ld");
    tools.objcopy = to_wsl(bin / "mipsel-linux-gnu-objcopy");
    tools.library = to_wsl(prefix / "lib" / "x86_64-linux-gnu");
    return tools;
}

std::string quote_sh(const std::string& text) {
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

}  // namespace

TEST_CASE("ps-x disassembly finds the code run and the gp assignment") {
    const auto exe = executable_with_code();
    const auto layout = psd::inspect_psx_code(exe);
    REQUIRE(layout.ok());
    CHECK(layout.value().found_text);
    CHECK(layout.value().text_begin == 0x820);
    CHECK(layout.value().text_end == 0x820 + 50U * 4U);
    CHECK(layout.value().gp == 0x8004FFF0U);
    CHECK(layout.value().load_addr == 0x80010000U);
}

TEST_CASE("ps-x disassembly assembles back to the executable") {
    const auto assembler = find_assembler();
    if (!assembler) {
        return;
    }
    const auto exe = executable_with_code();
    const auto directory = std::filesystem::temp_directory_path() / "psd-gas-synthetic";
    const auto written = psd::write_psx_disassembly(directory, exe);
    REQUIRE(written.ok());

    const auto script = directory / "assemble.sh";
    {
        std::ofstream out(script, std::ios::binary);
        const auto root = to_wsl(directory);
        out << "#!/bin/bash\nset -eu\nexport LD_LIBRARY_PATH=" << quote_sh(assembler->library) << "\ncd "
            << quote_sh(root) << "\nmkdir -p obj\n"
            << "ASFLAGS='-EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections'\n"
            << quote_sh(assembler->as) << " $ASFLAGS -o obj/header.o header.s\n"
            << quote_sh(assembler->as) << " $ASFLAGS -o obj/rodata.o rodata.s\n"
            << quote_sh(assembler->as) << " $ASFLAGS -o obj/text.o text.s\n"
            << quote_sh(assembler->as) << " $ASFLAGS -o obj/data.o data.s\n"
            << quote_sh(assembler->ld)
            << " -EL -T executable.ld --no-check-sections -o obj/exe.elf obj/header.o obj/rodata.o obj/text.o "
               "obj/data.o\n"
            << quote_sh(assembler->objcopy) << " -O binary obj/exe.elf obj/exe.bin\n";
    }
    const auto command = std::string("wsl -e bash ") + to_wsl(script);
    REQUIRE(std::system(command.c_str()) == 0);

    const auto built = psd::read_binary_file(directory / "obj" / "exe.bin");
    REQUIRE(built.ok());
    REQUIRE(built.value().size() == exe.size());
    const auto mismatch = std::mismatch(exe.begin(), exe.end(), built.value().begin());
    if (mismatch.first != exe.end()) {
        const auto offset = static_cast<std::size_t>(mismatch.first - exe.begin());
        FAIL("first mismatch at 0x" << std::hex << offset);
    }
}
