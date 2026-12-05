#pragma once

#include "psd/manifest.hpp"
#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace psd {

struct ExtractOptions {
    bool verify_ecc = false;
    bool strict = false;
    bool emit_splat = false;
};

struct DiscSummary {
    std::string volume_id;
    std::string source_format;
    std::uint32_t data_sectors = 0;
    std::size_t track_count = 0;
    std::string boot_path;
    bool has_tcb = false;
    bool has_event = false;
    bool has_stack = false;
    std::uint32_t tcb = 0;
    std::uint32_t event = 0;
    std::uint32_t stack = 0;
    bool has_exe = false;
    PsxExeInfo exe{};
    std::size_t form1_files = 0;
    std::size_t raw_files = 0;
    std::size_t ecc_failures = 0;
    std::vector<std::uint32_t> bad_lbas;
};

[[nodiscard]] Result<DiscSummary> inspect_disc(const std::filesystem::path& input, bool verify_ecc);
[[nodiscard]] Result<DiscSummary> extract_disc(const std::filesystem::path& input,
                                               const std::filesystem::path& output,
                                               const ExtractOptions& options);

}  // namespace psd
