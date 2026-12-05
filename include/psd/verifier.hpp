#pragma once

#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace psd {

struct SectorDiff {
    std::uint32_t track = 0;
    std::uint32_t lba = 0;
    std::string region;
    std::size_t byte_offset = 0;
    std::uint8_t expected = 0;
    std::uint8_t actual = 0;
};

struct VerifyReport {
    bool match = false;
    std::string sha256_original;
    std::string sha256_rebuilt;
    std::size_t differing_sectors = 0;
    std::uint64_t differing_bytes = 0;
    std::vector<SectorDiff> diffs;
};

[[nodiscard]] Result<VerifyReport> verify_discs(const std::filesystem::path& original,
                                                const std::filesystem::path& rebuilt,
                                                int max_diffs);

}  // namespace psd
