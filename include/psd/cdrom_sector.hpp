#pragma once

#include "psd/result.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace psd {

inline constexpr std::size_t kRawSectorSize = 2352;
inline constexpr std::size_t kUserDataForm1Size = 2048;
inline constexpr std::size_t kUserDataForm2Size = 2324;
inline constexpr std::uint32_t kPregapSectors = 150;

inline constexpr std::uint8_t kSubmodeEor = 0x01;
inline constexpr std::uint8_t kSubmodeVideo = 0x02;
inline constexpr std::uint8_t kSubmodeAudio = 0x04;
inline constexpr std::uint8_t kSubmodeData = 0x08;
inline constexpr std::uint8_t kSubmodeTrigger = 0x10;
inline constexpr std::uint8_t kSubmodeForm2 = 0x20;
inline constexpr std::uint8_t kSubmodeRealTime = 0x40;
inline constexpr std::uint8_t kSubmodeEof = 0x80;

inline constexpr std::array<std::uint8_t, 12> kSyncPattern = {
    0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};

struct Msf {
    std::uint8_t minute = 0;
    std::uint8_t second = 0;
    std::uint8_t frame = 0;
};

struct XaSubheader {
    std::uint8_t file_num = 0;
    std::uint8_t channel = 0;
    std::uint8_t submode = 0;
    std::uint8_t coding_info = 0;

    [[nodiscard]] bool operator==(const XaSubheader& other) const noexcept {
        return file_num == other.file_num && channel == other.channel && submode == other.submode &&
               coding_info == other.coding_info;
    }
};

struct SectorVerificationResult {
    bool sync_ok = false;
    bool subheader_consistent = false;
    bool edc_ok = false;
    bool edc_omitted = false;
    bool ecc_ok = false;
    bool ecc_applicable = false;
    std::uint8_t mode = 0;
    bool form2 = false;
    std::string detail;
};

[[nodiscard]] Result<std::uint8_t> to_bcd(std::uint8_t value);
[[nodiscard]] Result<std::uint8_t> from_bcd(std::uint8_t value);
[[nodiscard]] Result<Msf> lba_to_msf(std::uint32_t lba);
[[nodiscard]] Result<std::uint32_t> msf_to_lba(Msf msf);

[[nodiscard]] std::uint32_t edc_compute(std::span<const std::uint8_t> data);

[[nodiscard]] std::array<std::uint8_t, kRawSectorSize> encode_mode1_sector(
    std::uint32_t lba,
    std::span<const std::uint8_t, kUserDataForm1Size> data);

[[nodiscard]] std::array<std::uint8_t, kRawSectorSize> encode_mode2_form1_sector(
    std::uint32_t lba,
    XaSubheader subheader,
    std::span<const std::uint8_t, kUserDataForm1Size> data);

[[nodiscard]] std::array<std::uint8_t, kRawSectorSize> encode_mode2_form2_sector(
    std::uint32_t lba,
    XaSubheader subheader,
    std::span<const std::uint8_t, kUserDataForm2Size> data,
    bool write_edc);

[[nodiscard]] SectorVerificationResult verify_sector_edc_ecc(std::span<const std::uint8_t, kRawSectorSize> sector);

[[nodiscard]] bool rspc_syndromes_clear(std::span<const std::uint8_t, kRawSectorSize> sector);

}  // namespace psd
