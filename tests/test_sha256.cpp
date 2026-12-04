#include "psd/sha256.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <vector>

namespace {

template <typename T>
T take(psd::Result<T> result) {
    REQUIRE(result.ok());
    return std::move(result.value());
}

}  // namespace

TEST_CASE("sha256 matches FIPS 180-4 vectors") {
    CHECK(psd::sha256_bytes({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const std::uint8_t abc[] = {'a', 'b', 'c'};
    CHECK(psd::sha256_bytes(abc) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const char message[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    const std::vector<std::uint8_t> bytes(message, message + sizeof(message) - 1);
    CHECK(psd::sha256_bytes(bytes) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    const auto path = std::filesystem::temp_directory_path() / "psd_sha256_abc.bin";
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        REQUIRE(out);
        const char text[] = {'a', 'b', 'c'};
        out.write(text, 3);
        REQUIRE(out);
    }
    CHECK(take(psd::sha256_file(path)) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    std::filesystem::remove(path);
}
