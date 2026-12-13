#include "psd/psx_check.hpp"
#include "psd/psx_disasm.hpp"
#include "psd/util.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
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

std::vector<std::uint8_t> executable_with_functions() {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const auto load = 0x80010000U;
    for (int index = 0; index < 40; ++index) {
        append_u32(bytes, index % 2 == 0 ? 0x3C020000U : 0x34420000U);
    }
    const auto address_of = [&](std::size_t file_offset) {
        return load + static_cast<std::uint32_t>(file_offset - 0x800U);
    };
    const auto function_a = bytes.size();
    append_u32(bytes, 0x27BDFFF0U);
    append_u32(bytes, 0xAFBF000CU);
    const auto function_b = function_a + 7U * 4U;
    const auto target_b = address_of(function_b);
    append_u32(bytes, 0x0C000000U | ((target_b >> 2U) & 0x03FFFFFFU));
    append_u32(bytes, 0);
    append_u32(bytes, 0x8FBF000CU);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0x27BD0010U);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0);
    append_u32(bytes, 0);
    append_u32(bytes, 0);
    append_u32(bytes, 0x27BDFFF0U);
    append_u32(bytes, 0x10800003U);
    append_u32(bytes, 0);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0x27BD0010U);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0x27BD0010U);
    append_u32(bytes, 0xFFFFFFFFU);
    store_u32(bytes, 0x10, address_of(function_a));
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));
    return bytes;
}

TEST_CASE("ps-x functions keep an early return inside the same function") {
    const auto exe = executable_with_functions();
    const auto functions = psd::find_psx_functions(exe);
    REQUIRE(functions.ok());
    REQUIRE(functions.value().size() == 3);
    CHECK(functions.value()[0].address == 0x800100A0U);
    CHECK(functions.value()[0].size == 0x1CU);
    CHECK(functions.value()[0].name == "entry_800100A0");
    CHECK(functions.value()[1].address == 0x800100BCU);
    CHECK(functions.value()[1].size == 0x08U);
    CHECK(functions.value()[1].name == "func_800100BC");
    CHECK(functions.value()[2].address == 0x800100CCU);
    CHECK(functions.value()[2].size == 0x1CU);
    CHECK(functions.value()[2].name == "func_800100CC");

    const auto directory = std::filesystem::temp_directory_path() / "psd-functions-synthetic";
    const auto written = psd::write_psx_disassembly(directory, exe);
    REQUIRE(written.ok());
    CHECK(written.value().function_count == 3);
    const auto text = psd::read_binary_file(directory / "text.s");
    REQUIRE(text.ok());
    const auto listing = std::string(text.value().begin(), text.value().end());
    CHECK(listing.find("entry_800100A0:\n") != std::string::npos);
    CHECK(listing.find("func_800100BC:\n") != std::string::npos);
    CHECK(listing.find("func_800100CC:\n") != std::string::npos);
    const auto list = psd::read_binary_file(directory / "functions.txt");
    REQUIRE(list.ok());
    const auto lines = std::string(list.value().begin(), list.value().end());
    CHECK(lines == "800100A0 0000001C entry_800100A0\n800100BC 00000008 func_800100BC\n800100CC 0000001C func_800100CC\n");
}

TEST_CASE("raw image disassembly counts bytes from the start of the file") {
    const auto exe = executable_with_functions();
    const std::vector<std::uint8_t> image(exe.begin() + 0x800, exe.end());
    const auto functions = psd::find_psx_functions(image, 0x80010000U);
    REQUIRE(functions.ok());
    CHECK(functions.value().size() >= 1);
    const auto directory = std::filesystem::temp_directory_path() / "psd-raw-synthetic";
    const auto written = psd::write_psx_disassembly(directory, image, 0x80010000U);
    REQUIRE(written.ok());
    CHECK(written.value().header_size == 0);
    CHECK(written.value().load_addr == 0x80010000U);
    const auto text = psd::read_binary_file(directory / "text.s");
    REQUIRE(text.ok());
    const auto listing = std::string(text.value().begin(), text.value().end());
    CHECK(listing.find("/* A0 800100A0 ") != std::string::npos);
    const auto header = psd::read_binary_file(directory / "header.s");
    REQUIRE(header.ok());
    const auto header_text = std::string(header.value().begin(), header.value().end());
    CHECK(header_text.find(".word") == std::string::npos);
}

TEST_CASE("a jump or prologue inside a function does not start another one") {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const auto load = 0x80010000U;
    for (int index = 0; index < 40; ++index) {
        append_u32(bytes, index % 2 == 0 ? 0x3C020000U : 0x34420000U);
    }
    const auto address_of = [&](std::size_t file_offset) {
        return load + static_cast<std::uint32_t>(file_offset - 0x800U);
    };
    const auto entry = bytes.size();
    append_u32(bytes, 0x27BDFFE0U);
    append_u32(bytes, 0xAFBF001CU);
    const auto middle = entry + 4U * 4U;
    append_u32(bytes, 0x0C000000U | ((address_of(middle) >> 2U) & 0x03FFFFFFU));
    append_u32(bytes, 0);
    append_u32(bytes, 0x27BDFFF8U);
    append_u32(bytes, 0);
    const auto ahead = entry + 8U * 4U;
    append_u32(bytes, 0x08000000U | ((address_of(ahead) >> 2U) & 0x03FFFFFFU));
    append_u32(bytes, 0);
    append_u32(bytes, 0x8FBF001CU);
    const auto leaf = entry + 15U * 4U;
    append_u32(bytes, 0x3C020001U);
    append_u32(bytes, 0x24420000U | (address_of(leaf) & 0xFFFFU));
    append_u32(bytes, 0x0040F809U);
    append_u32(bytes, 0);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0x27BD0020U);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0);
    append_u32(bytes, 0xFFFFFFFFU);
    store_u32(bytes, 0x10, address_of(entry));
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));

    const auto functions = psd::find_psx_functions(bytes);
    REQUIRE(functions.ok());
    REQUIRE(functions.value().size() == 2);
    CHECK(functions.value()[0].address == address_of(entry));
    CHECK(functions.value()[0].name == "entry_800100A0");
    CHECK(functions.value()[0].size == address_of(leaf) - address_of(entry));
    CHECK(functions.value()[1].address == address_of(leaf));
    CHECK(functions.value()[1].size == 8);
    CHECK(functions.value()[1].name == "func_800100DC");
}

TEST_CASE("a prologue in a branch delay slot starts at the earlier instruction") {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const auto load = 0x80010000U;
    for (int index = 0; index < 40; ++index) {
        append_u32(bytes, index % 2 == 0 ? 0x3C020000U : 0x34420000U);
    }
    const auto address_of = [&](std::size_t file_offset) {
        return load + static_cast<std::uint32_t>(file_offset - 0x800U);
    };
    const auto leaf = bytes.size();
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0);
    const auto body = bytes.size();
    append_u32(bytes, 0x30420001U);
    append_u32(bytes, 0x14820003U);
    append_u32(bytes, 0x27BDFFF0U);
    append_u32(bytes, 0xAFBF000CU);
    append_u32(bytes, 0x8FBF000CU);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0x27BD0010U);
    append_u32(bytes, 0xFFFFFFFFU);
    store_u32(bytes, 0x10, address_of(body));
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));

    const auto functions = psd::find_psx_functions(bytes);
    REQUIRE(functions.ok());
    REQUIRE(functions.value().size() == 1);
    CHECK(functions.value()[0].address == address_of(body));
    CHECK(functions.value()[0].name == "entry_800100A8");
    CHECK(functions.value()[0].size == 0x1C);
    const auto prologue = address_of(body) + 8U;
    CHECK(std::none_of(functions.value().begin(), functions.value().end(), [&](const psd::PsxFunction& function) {
        return function.address == prologue || function.address == address_of(leaf);
    }));
}

TEST_CASE("a called stub after jr stays its own function") {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const auto load = 0x80010000U;
    for (int index = 0; index < 40; ++index) {
        append_u32(bytes, index % 2 == 0 ? 0x3C020000U : 0x34420000U);
    }
    const auto address_of = [&](std::size_t file_offset) {
        return load + static_cast<std::uint32_t>(file_offset - 0x800U);
    };
    const auto entry = bytes.size();
    const auto first = entry + 9U * 4U;
    const auto second = entry + 13U * 4U;
    append_u32(bytes, 0x27BDFFF0U);
    append_u32(bytes, 0xAFBF000CU);
    append_u32(bytes, 0x0C000000U | ((address_of(first) >> 2U) & 0x03FFFFFFU));
    append_u32(bytes, 0);
    append_u32(bytes, 0x0C000000U | ((address_of(second) >> 2U) & 0x03FFFFFFU));
    append_u32(bytes, 0);
    append_u32(bytes, 0x8FBF000CU);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0x27BD0010U);
    append_u32(bytes, 0x240A00A0U);
    append_u32(bytes, 0x01400008U);
    append_u32(bytes, 0x24090001U);
    append_u32(bytes, 0);
    append_u32(bytes, 0x240A00A0U);
    append_u32(bytes, 0x01400008U);
    append_u32(bytes, 0x24090002U);
    append_u32(bytes, 0);
    append_u32(bytes, 0xFFFFFFFFU);
    store_u32(bytes, 0x10, address_of(entry));
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));

    const auto functions = psd::find_psx_functions(bytes);
    REQUIRE(functions.ok());
    REQUIRE(functions.value().size() == 3);
    CHECK(functions.value()[0].address == address_of(entry));
    CHECK(functions.value()[0].size == address_of(first) - address_of(entry));
    CHECK(functions.value()[1].address == address_of(first));
    CHECK(functions.value()[1].size == 0x10);
    CHECK(functions.value()[2].address == address_of(second));
    CHECK(functions.value()[2].size == 0x10);
}

TEST_CASE("code after a data word starts a new function") {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const auto load = 0x80010000U;
    for (int index = 0; index < 40; ++index) {
        append_u32(bytes, index % 2 == 0 ? 0x3C020000U : 0x34420000U);
    }
    const auto address_of = [&](std::size_t file_offset) {
        return load + static_cast<std::uint32_t>(file_offset - 0x800U);
    };
    const auto entry = bytes.size();
    append_u32(bytes, 0x24020004U);
    append_u32(bytes, 0x0000004DU);
    append_u32(bytes, 0x00200000U);
    append_u32(bytes, 0x00200000U);
    append_u32(bytes, 0x00200000U);
    append_u32(bytes, 0x00200000U);
    const auto body = bytes.size();
    append_u32(bytes, 0x27BDFFF0U);
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0x27BD0010U);
    append_u32(bytes, 0xFFFFFFFFU);
    store_u32(bytes, 0x10, address_of(entry));
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));

    const auto functions = psd::find_psx_functions(bytes);
    REQUIRE(functions.ok());
    REQUIRE(functions.value().size() == 2);
    CHECK(functions.value()[0].address == address_of(entry));
    CHECK(functions.value()[0].name == "entry_800100A0");
    CHECK(functions.value()[0].size == address_of(body) - address_of(entry));
    CHECK(functions.value()[1].address == address_of(body));
    CHECK(functions.value()[1].size == 0x0C);
}

TEST_CASE("bytes outside a function are named data") {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const auto load = 0x80010000U;
    for (int index = 0; index < 40; ++index) {
        append_u32(bytes, index % 2 == 0 ? 0x3C020000U : 0x34420000U);
    }
    const auto address_of = [&](std::size_t file_offset) {
        return load + static_cast<std::uint32_t>(file_offset - 0x800U);
    };
    const auto entry = bytes.size();
    const auto literal = entry + 5U * 4U;
    append_u32(bytes, 0x3C048001U);
    append_u32(bytes, 0x24840000U | (address_of(literal) & 0xFFFFU));
    append_u32(bytes, 0x03E00008U);
    append_u32(bytes, 0);
    append_u32(bytes, 0xFFFFFFFFU);
    const char text[] = {'P', 'A', 'T', 'H', '\0', '\0', '\0', '\0'};
    bytes.insert(bytes.end(), text, text + sizeof(text));
    store_u32(bytes, 0x10, address_of(entry));
    store_u32(bytes, 0x18, load);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));

    const auto functions = psd::find_psx_functions(bytes);
    REQUIRE(functions.ok());
    const auto data = psd::find_psx_data(bytes, functions.value());
    REQUIRE(data.ok());
    const auto string = std::find_if(data.value().begin(), data.value().end(), [&](const psd::PsxData& symbol) {
        return symbol.address == address_of(literal);
    });
    REQUIRE(string != data.value().end());
    CHECK(string->name == "str_800100B4");
    CHECK(string->size == 8);
    std::uint32_t covered = 0;
    for (const auto& function : functions.value()) {
        covered += function.size;
        for (const auto& symbol : data.value()) {
            const auto function_end = function.address + function.size;
            const auto symbol_end = symbol.address + symbol.size;
            CHECK((symbol_end <= function.address || symbol.address >= function_end));
        }
    }
    for (const auto& symbol : data.value()) {
        covered += symbol.size;
    }
    CHECK(covered == static_cast<std::uint32_t>(bytes.size() - 0x800U));
}

TEST_CASE("ps-x disassembly assembles back to the executable") {
    const auto exe = executable_with_code();
    const auto directory = std::filesystem::temp_directory_path() / "psd-gas-synthetic";
    const auto written = psd::write_psx_disassembly(directory, exe);
    REQUIRE(written.ok());
    const auto checked = psd::check_psx_assembly(directory, exe);
    if (!checked.ok() && checked.message().find("was not found") != std::string::npos) {
        return;
    }
    REQUIRE(checked.ok());
    if (!checked.value().match) {
        FAIL("first mismatch at 0x" << std::hex << checked.value().mismatch_at);
    }
}

TEST_CASE("aspsx source emits raw word when cfc2/mfc2 precedes cop2 store/load with same register number") {
    const std::string listing =
        "    /* 1B024 8002A824 4848F800 */  cfc2 $t0, $31\n"
        "    /* 1B028 8002A828 E9280000 */  swc2 $8, 0x0($t1)\n"
        "    /* 1B02C 8002A82C 01034025 */  or $t0, $t0, $v1\n"
        "    /* 1B030 8002A830 4848F800 */  cfc2 $t0, $31\n"
        "    /* 1B034 8002A834 E92C0000 */  swc2 $12, 0x0($t1)\n"
        "    /* 1B038 8002A838 480E3800 */  mfc2 $t6, $7\n"
        "    /* 1B03C 8002A83C E8CE0014 */  swc2 $14, 0x14($a2)\n"
        "    /* 1B040 8002A840 4848F800 */  cfc2 $t0, $31\n"
        "    /* 1B044 8002A844 C9280000 */  lwc2 $8, 0x0($t1)\n";
    const auto formatted = psd::format_aspsx_source(listing);
    CHECK(formatted.find(".word 0x4848F800\r\n      swc2 $8, 0x0($9)\r\n      or $8, $8, $3\r\n") != std::string::npos);
    CHECK(formatted.find("cfc2 $8, $31\r\n      swc2 $12, 0x0($9)\r\n") != std::string::npos);
    CHECK(formatted.find(".word 0x480E3800\r\n      swc2 $14, 0x14($6)\r\n") != std::string::npos);
    CHECK(formatted.find(".word 0x4848F800\r\n      lwc2 $8, 0x0($9)\r\n") != std::string::npos);
}

TEST_CASE("cfc2 followed by swc2 with matching register number round-trips without an inserted nop") {
    std::vector<std::uint8_t> bytes(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    const char region[] = "Sony Computer Entertainment Inc. for North America area";
    std::memcpy(bytes.data() + 0x4C, region, sizeof(region) - 1);
    for (int word = 0; word < 8; ++word) {
        append_u32(bytes, 0xFFFFFFFFU);
    }
    const auto code_file = static_cast<std::uint32_t>(bytes.size());
    const std::uint32_t code[] = {
        0x3C1C8005U, 0x279CFFF0U, 0x24020001U, 0x8C820010U, 0xAC820004U, 0x0C010607U, 0x00851020U, 0x00851025U,
        0x00851024U, 0x0085102AU, 0x10850001U, 0x14850001U, 0x03E00008U, 0x80820000U, 0xA0820000U, 0x348200FFU,
        0x308200FFU, 0x00851022U, 0x00851026U, 0x00094080U, 0x00094082U, 0x00094083U, 0x00850018U, 0x0085001AU,
        0x00001010U, 0x00001012U, 0x28820001U, 0x2C820001U, 0x388200FFU, 0x20820001U, 0x84820000U, 0xA4820000U,
        0x4848F800U,  // cfc2 $t0, $31
        0xE9280000U,  // swc2 $8, 0x0($t1)
        0x01034025U,  // or $t0, $t0, $v1
        0x480E3800U,  // mfc2 $t6, $7
        0xE8CE0014U,  // swc2 $14, 0x14($a2)
        0x01C37025U,  // or $t6, $t6, $v1
        0x4848F800U,  // cfc2 $t0, $31
        0xC9280000U,  // lwc2 $8, 0x0($t1)
        0x01034025U,  // or $t0, $t0, $v1
        0x03E00008U,  // jr $ra
        0x00000000U,  // nop
    };
    for (const auto word : code) {
        append_u32(bytes, word);
    }
    append_u32(bytes, 0xFFFFFFFFU);
    store_u32(bytes, 0x10, 0x80010000U + (code_file - 0x800U));
    store_u32(bytes, 0x18, 0x80010000U);
    store_u32(bytes, 0x1C, static_cast<std::uint32_t>(bytes.size() - 0x800U));

    const auto directory = std::filesystem::temp_directory_path() / "psd-cop2-delay-synthetic";
    const auto written = psd::write_psx_disassembly(directory, bytes);
    REQUIRE(written.ok());
    const auto text_bytes = psd::read_binary_file(directory / "text.s");
    REQUIRE(text_bytes.ok());
    const std::string text(text_bytes.value().begin(), text_bytes.value().end());
    REQUIRE(text.find("cfc2 $t0, $31") != std::string::npos);
    REQUIRE(text.find("swc2 $8, 0x0($t1)") != std::string::npos);
    const auto checked = psd::check_psx_assembly(directory, bytes);
    if (!checked.ok() && checked.message().find("was not found") != std::string::npos) {
        return;
    }
    REQUIRE(checked.ok());
    if (!checked.value().match) {
        FAIL("first mismatch at 0x" << std::hex << checked.value().mismatch_at);
    }
}
