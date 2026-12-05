#pragma once

#include "psd/result.hpp"

#include <filesystem>
#include <stdexcept>
#include <string>
#include <utility>

namespace psd::test {

template <typename T>
T must(psd::Result<T> result) {
    if (!result.ok()) {
        throw std::runtime_error(result.message());
    }
    return std::move(result.value());
}

inline void must(psd::Result<void> result) {
    if (!result.ok()) {
        throw std::runtime_error(result.message());
    }
}

inline std::filesystem::path make_temp_dir(const std::string& name) {
    const auto dir = std::filesystem::temp_directory_path() / "psd_tests" / name;
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir;
}

}  // namespace psd::test
