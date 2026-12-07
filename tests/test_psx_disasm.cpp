#include "psd/psx_check.hpp"
#include "psd/psx_disasm.hpp"
#include "psd/util.hpp"

#include <doctest/doctest.h>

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
