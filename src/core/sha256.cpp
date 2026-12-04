#include "psd/sha256.hpp"

#include <picosha2.h>

#include <cstring>
#include <fstream>
#include <vector>

namespace psd {
namespace {

constexpr std::size_t kChunk = 64U * 1024U;

std::string hex_from_hasher(picosha2::hash256_one_by_one& hasher) {
    hasher.finish();
    return picosha2::get_hash_hex_string(hasher);
}

}  // namespace

struct Sha256Stream::State {
    picosha2::hash256_one_by_one hasher;
};

Sha256Stream::Sha256Stream() : state_(std::make_unique<State>()) {}

Sha256Stream::~Sha256Stream() = default;
Sha256Stream::Sha256Stream(Sha256Stream&&) noexcept = default;
Sha256Stream& Sha256Stream::operator=(Sha256Stream&&) noexcept = default;

void Sha256Stream::update(std::span<const std::uint8_t> data) {
    if (!data.empty()) {
        state_->hasher.process(data.begin(), data.end());
    }
}

std::string Sha256Stream::finish() { return hex_from_hasher(state_->hasher); }

std::string sha256_bytes(std::span<const std::uint8_t> data) {
    picosha2::hash256_one_by_one hasher;
    if (!data.empty()) {
        hasher.process(data.begin(), data.end());
    }
    return hex_from_hasher(hasher);
}

Result<std::string> sha256_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Error{"failed to open file for hashing: " + path.string()};
    }
    picosha2::hash256_one_by_one hasher;
    std::vector<char> raw(kChunk);
    std::vector<std::uint8_t> buffer(kChunk);
    while (in) {
        in.read(raw.data(), static_cast<std::streamsize>(raw.size()));
        const auto got = in.gcount();
        if (got > 0) {
            const auto count = static_cast<std::size_t>(got);
            std::memcpy(buffer.data(), raw.data(), count);
            hasher.process(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
        }
    }
    if (in.bad()) {
        return Error{"failed while hashing file: " + path.string()};
    }
    return hex_from_hasher(hasher);
}

Result<std::string> sha256_file_range(const std::filesystem::path& path,
                                      std::uint64_t offset,
                                      std::uint64_t length) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Error{"failed to open file for hashing: " + path.string()};
    }
    in.seekg(static_cast<std::streamoff>(offset));
    if (!in) {
        return Error{"failed to seek while hashing: " + path.string()};
    }
    picosha2::hash256_one_by_one hasher;
    std::vector<char> raw(kChunk);
    std::vector<std::uint8_t> buffer(kChunk);
    std::uint64_t left = length;
    while (left > 0 && in) {
        const auto chunk = left < kChunk ? static_cast<std::size_t>(left) : kChunk;
        in.read(raw.data(), static_cast<std::streamsize>(chunk));
        const auto got = in.gcount();
        if (got > 0) {
            const auto count = static_cast<std::size_t>(got);
            std::memcpy(buffer.data(), raw.data(), count);
            hasher.process(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
            left -= static_cast<std::uint64_t>(count);
        }
        if (got == 0) {
            break;
        }
    }
    if (left != 0) {
        return Error{"short read while hashing: " + path.string()};
    }
    return hex_from_hasher(hasher);
}

}  // namespace psd
