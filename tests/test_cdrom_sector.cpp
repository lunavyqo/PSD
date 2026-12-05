#include "psd/cdrom_sector.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

namespace {

std::uint8_t gf_mul(std::uint8_t lhs, std::uint8_t rhs) {
    std::uint8_t result = 0;
    for (int bit = 0; bit < 8; ++bit) {
        if ((rhs & 1U) != 0U) {
            result = static_cast<std::uint8_t>(result ^ lhs);
        }
        const auto carry = (lhs & 0x80U) != 0U;
        lhs = static_cast<std::uint8_t>(lhs << 1U);
        if (carry) {
            lhs = static_cast<std::uint8_t>(lhs ^ 0x1DU);
        }
        rhs = static_cast<std::uint8_t>(rhs >> 1U);
    }
    return result;
}

std::uint8_t gf_pow(std::uint8_t power) {
    std::uint8_t value = 1;
    for (std::uint8_t index = 0; index < power; ++index) {
        value = gf_mul(value, 2);
    }
    return value;
}

std::uint8_t word_byte(const std::array<std::uint8_t, psd::kRawSectorSize>& sector, int word, bool msb) {
    return sector[static_cast<std::size_t>(12 + (2 * word) + (msb ? 1 : 0))];
}

bool independent_syndromes_clear(std::array<std::uint8_t, psd::kRawSectorSize> sector, bool zero_header) {
    if (zero_header) {
        sector[12] = 0;
        sector[13] = 0;
        sector[14] = 0;
        sector[15] = 0;
    }
    for (int stream = 0; stream < 2; ++stream) {
        const auto msb = stream == 1;
        for (int column = 0; column < 43; ++column) {
            std::uint8_t plain = 0;
            std::uint8_t weighted = 0;
            for (int row = 0; row < 26; ++row) {
                const auto byte = word_byte(sector, (43 * row) + column, msb);
                plain = static_cast<std::uint8_t>(plain ^ byte);
                weighted = static_cast<std::uint8_t>(weighted ^ gf_mul(byte, gf_pow(static_cast<std::uint8_t>(25 - row))));
            }
            if (plain != 0 || weighted != 0) {
                return false;
            }
        }
        for (int diagonal = 0; diagonal < 26; ++diagonal) {
            std::uint8_t plain = 0;
            std::uint8_t weighted = 0;
            for (int step = 0; step < 43; ++step) {
                const auto word = ((44 * step) + (43 * diagonal)) % 1118;
                const auto byte = word_byte(sector, word, msb);
                plain = static_cast<std::uint8_t>(plain ^ byte);
                weighted = static_cast<std::uint8_t>(weighted ^ gf_mul(byte, gf_pow(static_cast<std::uint8_t>(44 - step))));
            }
            const auto q0 = word_byte(sector, 1118 + diagonal, msb);
            const auto q1 = word_byte(sector, 1144 + diagonal, msb);
            plain = static_cast<std::uint8_t>(plain ^ q0 ^ q1);
            weighted = static_cast<std::uint8_t>(weighted ^ gf_mul(q0, 2) ^ q1);
            if (plain != 0 || weighted != 0) {
                return false;
            }
        }
    }
    return true;
}

std::uint32_t edc_bits(std::span<const std::uint8_t> data) {
    std::uint32_t crc = 0;
    for (const auto byte : data) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 1U) != 0U) {
                crc = (crc >> 1U) ^ 0xD8018001U;
            } else {
                crc >>= 1U;
            }
        }
    }
    return crc;
}

}  // namespace

TEST_CASE("MSF and BCD conversions match CD lead-in boundaries") {
    const auto zero = psd::lba_to_msf(0);
    REQUIRE(zero.ok());
    CHECK(zero.value().minute == 0);
    CHECK(zero.value().second == 2);
    CHECK(zero.value().frame == 0);
    const auto before = psd::lba_to_msf(4499);
    REQUIRE(before.ok());
    CHECK(before.value().minute == 1);
    CHECK(before.value().second == 1);
    CHECK(before.value().frame == 74);
    const auto after = psd::lba_to_msf(4500);
    REQUIRE(after.ok());
    CHECK(after.value().minute == 1);
    CHECK(after.value().second == 2);
    CHECK(after.value().frame == 0);
    CHECK(psd::msf_to_lba(after.value()).value() == 4500);
    CHECK_FALSE(psd::msf_to_lba(psd::Msf{0, 0, 0}).ok());
    CHECK(psd::to_bcd(10).value() == 0x10);
    CHECK(psd::to_bcd(99).value() == 0x99);
    CHECK_FALSE(psd::to_bcd(100).ok());
    CHECK(psd::from_bcd(0x10).value() == 10);
    CHECK_FALSE(psd::from_bcd(0x0A).ok());
    CHECK_FALSE(psd::from_bcd(0xA0).ok());
}

TEST_CASE("EDC table matches an independent bit loop") {
    std::vector<std::uint8_t> data(300);
    for (std::size_t index = 0; index < data.size(); ++index) {
        data[index] = static_cast<std::uint8_t>(index * 17U);
    }
    CHECK(psd::edc_compute(data) == edc_bits(data));
    CHECK(psd::edc_compute({}) == 0);
}

TEST_CASE("mode 2 form 1 parity follows the ECMA-130 matrix and ignores MSF") {
    std::array<std::uint8_t, psd::kUserDataForm1Size> payload{};
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] = static_cast<std::uint8_t>(index & 0xFFU);
    }
    const psd::XaSubheader subheader{4, 2, psd::kSubmodeData, 0};
    const auto first = psd::encode_mode2_form1_sector(0, subheader, payload);
    const auto second = psd::encode_mode2_form1_sector(4500, subheader, payload);
    CHECK(std::equal(first.begin() + 0x81C, first.end(), second.begin() + 0x81C));
    const auto headers_differ = first[12] != second[12] || first[14] != second[14];
    CHECK(headers_differ);
    CHECK(independent_syndromes_clear(first, true));
    CHECK(psd::verify_sector_edc_ecc(first).ecc_ok);
    CHECK(psd::verify_sector_edc_ecc(first).edc_ok);

    const auto mode1 = psd::encode_mode1_sector(10, payload);
    CHECK(independent_syndromes_clear(mode1, false));
    for (std::size_t index = 0x814; index < 0x81C; ++index) {
        CHECK(mode1[index] == 0);
    }
    CHECK(psd::edc_compute(std::span<const std::uint8_t>(mode1.data(), 2064)) ==
          (static_cast<std::uint32_t>(mode1[0x810]) | (static_cast<std::uint32_t>(mode1[0x811]) << 8) |
           (static_cast<std::uint32_t>(mode1[0x812]) << 16) | (static_cast<std::uint32_t>(mode1[0x813]) << 24)));
}

TEST_CASE("sector corruption is reported by region") {
    std::array<std::uint8_t, psd::kUserDataForm1Size> payload{};
    payload[0] = 0x5A;
    const auto clean = psd::encode_mode2_form1_sector(3, psd::XaSubheader{0, 0, psd::kSubmodeData, 0}, payload);
    auto sync = clean;
    sync[0] ^= 0xFF;
    const auto sync_result = psd::verify_sector_edc_ecc(sync);
    CHECK_FALSE(sync_result.sync_ok);
    CHECK(sync_result.edc_ok);
    CHECK(sync_result.ecc_ok);

    auto subheader = clean;
    subheader[16] ^= 0x01;
    const auto sub_result = psd::verify_sector_edc_ecc(subheader);
    CHECK_FALSE(sub_result.edc_ok);
    CHECK_FALSE(sub_result.ecc_ok);

    auto user = clean;
    user[24] ^= 0x01;
    const auto user_result = psd::verify_sector_edc_ecc(user);
    CHECK_FALSE(user_result.edc_ok);
    CHECK_FALSE(user_result.ecc_ok);

    auto edc = clean;
    edc[0x818] ^= 0x01;
    const auto edc_result = psd::verify_sector_edc_ecc(edc);
    CHECK_FALSE(edc_result.edc_ok);
    CHECK_FALSE(edc_result.ecc_ok);

    auto parity_p = clean;
    parity_p[0x81C] ^= 0x01;
    const auto p_result = psd::verify_sector_edc_ecc(parity_p);
    CHECK(p_result.edc_ok);
    CHECK_FALSE(p_result.ecc_ok);

    auto parity_q = clean;
    parity_q[0x8C8] ^= 0x01;
    const auto q_result = psd::verify_sector_edc_ecc(parity_q);
    CHECK(q_result.edc_ok);
    CHECK_FALSE(q_result.ecc_ok);
}

TEST_CASE("form 2 can omit EDC and still validates when it is present") {
    std::array<std::uint8_t, psd::kUserDataForm2Size> payload{};
    payload[0] = 1;
    const psd::XaSubheader subheader{1, 2, psd::kSubmodeForm2, 0};
    const auto omitted = psd::encode_mode2_form2_sector(1, subheader, payload, false);
    const auto omitted_result = psd::verify_sector_edc_ecc(omitted);
    CHECK(omitted_result.edc_ok);
    CHECK(omitted_result.edc_omitted);
    CHECK_FALSE(omitted_result.ecc_applicable);

    const auto present = psd::encode_mode2_form2_sector(1, subheader, payload, true);
    const auto present_result = psd::verify_sector_edc_ecc(present);
    CHECK(present_result.edc_ok);
    CHECK_FALSE(present_result.edc_omitted);
}
