#pragma once

#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace psd {

[[nodiscard]] std::string to_hex(std::span<const std::uint8_t> data);
[[nodiscard]] Result<std::vector<std::uint8_t>> from_hex(std::string_view text);

[[nodiscard]] Result<std::vector<std::uint8_t>> read_binary_file(const std::filesystem::path& path);
[[nodiscard]] Result<void> write_binary_file(const std::filesystem::path& path, std::span<const std::uint8_t> data);
[[nodiscard]] std::filesystem::path path_from_utf8(std::string_view text);
[[nodiscard]] std::string path_to_utf8(const std::filesystem::path& path);
[[nodiscard]] Result<std::filesystem::path> create_unused_file(const std::filesystem::path& path,
                                                              std::string_view first_suffix,
                                                              std::string_view numbered_suffix);
[[nodiscard]] Result<std::filesystem::path> find_unused_name(const std::filesystem::path& path,
                                                            std::string_view first_suffix,
                                                            std::string_view numbered_suffix);
[[nodiscard]] bool is_read_only_file(const std::filesystem::path& path);
[[nodiscard]] Result<std::filesystem::path> create_private_directory(const std::filesystem::path& parent,
                                                                    const std::vector<std::filesystem::path>& avoid);
[[nodiscard]] Result<void> append_binary_file(const std::filesystem::path& path, std::span<const std::uint8_t> data);

[[nodiscard]] std::string trim_copy(std::string_view text);
[[nodiscard]] std::string trim_trailing_spaces(std::string_view text);
[[nodiscard]] bool iequals(std::string_view lhs, std::string_view rhs);

[[nodiscard]] Result<std::string> sanitize_iso_path(std::string_view iso_path);
[[nodiscard]] Result<void> check_manifest_relative_path(std::string_view relative);

[[nodiscard]] std::uint32_t div_ceil_u32(std::uint32_t value, std::uint32_t divisor);

}  // namespace psd
