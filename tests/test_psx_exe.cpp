#include "psd/psx_exe.hpp"

#include <doctest/doctest.h>

#include <cstring>
#include <string>
#include <vector>

namespace {

void store_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

std::vector<std::uint8_t> sample_exe() {
    std::vector<std::uint8_t> bytes(2048U + 2500U, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(bytes.data(), magic, sizeof(magic));
    store_u32(bytes, 0x10, 0x80012340U);
    store_u32(bytes, 0x18, 0x80010000U);
    store_u32(bytes, 0x1C, 2500);
    store_u32(bytes, 0x28, 0x80020000U);
    store_u32(bytes, 0x2C, 0x1000);
    store_u32(bytes, 0x30, 0x801FFF00U);
    const char region[] = "Sony Computer Entertainment Inc. for North America area";
    std::memcpy(bytes.data() + 0x4C, region, sizeof(region) - 1);
    return bytes;
}

}  // namespace

TEST_CASE("system.cnf accepts region and subdirectory boot paths") {
    const auto america = psd::parse_system_cnf("BOOT=cdrom:\\SLUS_003.39;1\r\nTCB = 4\r\nEVENT = 10\r\nSTACK = 801FFF00\r\n");
    REQUIRE(america.ok());
    CHECK(america.value().boot_path == "SLUS_003.39");
    CHECK(america.value().tcb == 4);
    CHECK(america.value().event == 0x10);
    CHECK(america.value().stack == 0x801FFF00U);

    const auto japan = psd::parse_system_cnf("boot = cdrom:/SLPS_005.00;1\n");
    REQUIRE(japan.ok());
    CHECK(japan.value().boot_path == "SLPS_005.00");

    const auto nested = psd::parse_system_cnf("BOOT = cdrom:\\BIN\\MAIN.EXE;1\nEXTRA = keep me\n");
    REQUIRE(nested.ok());
    CHECK(nested.value().boot_path == "BIN/MAIN.EXE");
    REQUIRE(nested.value().extra.size() == 1);
    CHECK(nested.value().extra[0].first == "EXTRA");
    CHECK_FALSE(psd::parse_system_cnf("TCB = 1\n").ok());

    const auto eof = psd::parse_system_cnf("BOOT = cdrom:\\SLUS_003.39;1\r\nTCB = 4\r\nEVENT = 16\r\nSTACK = 801fff00\r\n\x1a");
    REQUIRE(eof.ok());
    CHECK(eof.value().boot_path == "SLUS_003.39");
    CHECK(eof.value().tcb == 4);
    CHECK(eof.value().event == 0x16);
    CHECK(eof.value().stack == 0x801FFF00U);
}

TEST_CASE("ps-x exe header and splat starter") {
    const auto bytes = sample_exe();
    const auto exe = psd::parse_psx_exe_header(bytes);
    REQUIRE(exe.ok());
    CHECK(exe.value().initial_pc == 0x80012340U);
    CHECK(exe.value().load_addr == 0x80010000U);
    CHECK(exe.value().text_size == 2500);
    CHECK(exe.value().bss_size == 0x1000);
    CHECK(exe.value().sp_base == 0x801FFF00U);
    CHECK(exe.value().trailing_bytes == 0);
    CHECK(exe.value().region_marker.find("North America") != std::string::npos);

    const auto yaml = psd::format_splat_starter_yaml(exe.value(), "files/SLUS_009.99", "abc");
    CHECK(yaml.find("platform: psx") != std::string::npos);
    CHECK(yaml.find("type: header") != std::string::npos);
    CHECK(yaml.find("start: 0x800") != std::string::npos);
    CHECK(yaml.find("vram: 0x80010000") != std::string::npos);
    CHECK(yaml.find("[0x800, c, main]") != std::string::npos);
    CHECK(yaml.find("# sha256: abc") != std::string::npos);
    const auto subsegments = yaml.find("subsegments:");
    const auto code_end = yaml.find("- [0x11C4]");
    CHECK(subsegments != std::string::npos);
    CHECK(code_end != std::string::npos);
    CHECK(subsegments < code_end);

    auto junked = bytes;
    junked[0x4C + sizeof("Sony Computer Entertainment Inc. for North America area")] = 0xFF;
    const auto junked_exe = psd::parse_psx_exe_header(junked);
    REQUIRE(junked_exe.ok());
    CHECK(junked_exe.value().region_marker.find("North America") != std::string::npos);
    CHECK(junked_exe.value().region_marker.find(static_cast<char>(0xFF)) == std::string::npos);

    auto broken = bytes;
    broken[0] = 'X';
    CHECK_FALSE(psd::parse_psx_exe_header(broken).ok());
    CHECK_FALSE(psd::parse_psx_exe_header(std::span<const std::uint8_t>(bytes.data(), 100)).ok());
    auto oversized = bytes;
    store_u32(oversized, 0x1C, 999999);
    CHECK_FALSE(psd::parse_psx_exe_header(oversized).ok());
}
