#pragma once

#include "psd/result.hpp"

#include <filesystem>

namespace psd {

[[nodiscard]] Result<std::filesystem::path> build_disc(const std::filesystem::path& manifest_path,
                                                       const std::filesystem::path& output);

}  // namespace psd
