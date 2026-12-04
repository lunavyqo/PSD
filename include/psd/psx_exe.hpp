#pragma once

#include "psd/result.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace psd {

struct SystemCnf {
    std::string boot_raw;
    std::string boot_path;
    std::optional<std::uint32_t> tcb;
    std::optional<std::uint32_t> event;
    std::optional<std::uint32_t> stack;
    std::vector<std::pair<std::string, std::string>> extra;
};

struct PsxExeInfo {
    std::uint32_t initial_pc = 0;
    std::uint32_t initial_gp = 0;
    std::uint32_t load_addr = 0;
    std::uint32_t text_size = 0;
    std::uint32_t data_addr = 0;
    std::uint32_t data_size = 0;
    std::uint32_t bss_addr = 0;
    std::uint32_t bss_size = 0;
    std::uint32_t sp_base = 0;
    std::uint32_t sp_offset = 0;
    std::string region_marker;
    std::uint32_t file_size = 0;
    std::uint32_t trailing_bytes = 0;
};

[[nodiscard]] Result<SystemCnf> parse_system_cnf(std::string_view text);
[[nodiscard]] Result<PsxExeInfo> parse_psx_exe_header(std::span<const std::uint8_t> exe_bytes);
[[nodiscard]] std::string format_splat_starter_yaml(const PsxExeInfo& exe,
                                                    std::string_view exe_rel_path,
                                                    std::string_view exe_sha256);

}  // namespace psd
