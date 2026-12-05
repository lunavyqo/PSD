#include "psd/binary_io.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <vector>

namespace {

template <typename T>
T take(psd::Result<T> result) {
    REQUIRE(result.ok());
    return std::move(result.value());
}

}  // namespace

TEST_CASE("binary reader and writer round-trip") {
    psd::BinaryWriter writer;
    writer.write_u8(0x7F);
    writer.write_u16_le(0xBEEF);
    writer.write_u16_be(0x1234);
    writer.write_u32_le(0x89ABCDEFU);
    writer.write_u32_be(0x10203040U);
    writer.write_u16_both(0x55AA);
    writer.write_u32_both(0x11223344U);
    REQUIRE(writer.write_padded_ascii("PSX", 8).ok());
    writer.write_zeros(3);

    psd::BinaryReader reader(writer.bytes());
    CHECK(take(reader.read_u8()) == 0x7F);
    CHECK(take(reader.read_u16_le()) == 0xBEEF);
    CHECK(take(reader.read_u16_be()) == 0x1234);
    CHECK(take(reader.read_u32_le()) == 0x89ABCDEFU);
    CHECK(take(reader.read_u32_be()) == 0x10203040U);
    CHECK(take(reader.read_u16_both()) == 0x55AA);
    CHECK(take(reader.read_u32_both()) == 0x11223344U);
    CHECK(take(reader.read_fixed_string(8)) == "PSX     ");
    CHECK(take(reader.read_bytes(3)).size() == 3);
    CHECK_FALSE(reader.read_u8().ok());
}

TEST_CASE("binary fields reject mismatch and truncated input") {
    const std::uint8_t mismatch[] = {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02};
    psd::BinaryReader bad(mismatch);
    CHECK_FALSE(bad.read_u32_both().ok());
    CHECK_FALSE(bad.seek(9).ok());
    CHECK(bad.seek(8).ok());
    CHECK_FALSE(bad.skip(1).ok());
    CHECK_FALSE(psd::BinaryWriter{}.write_padded_ascii("too-long", 3).ok());
}
