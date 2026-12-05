#pragma once

#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace psd {

class BinaryReader {
public:
    explicit BinaryReader(std::span<const std::uint8_t> data) : data_(data) {}

    [[nodiscard]] std::size_t offset() const noexcept { return offset_; }
    [[nodiscard]] std::size_t remaining() const noexcept { return data_.size() - offset_; }
    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }

    [[nodiscard]] Result<void> seek(std::size_t offset) {
        if (offset > data_.size()) {
            return Error{"seek past end of buffer"};
        }
        offset_ = offset;
        return {};
    }

    [[nodiscard]] Result<void> skip(std::size_t count) {
        if (count > remaining()) {
            return Error{"skip past end of buffer"};
        }
        offset_ += count;
        return {};
    }

    [[nodiscard]] Result<std::uint8_t> read_u8() {
        if (remaining() < 1) {
            return Error{"unexpected end of buffer reading u8"};
        }
        return data_[offset_++];
    }

    [[nodiscard]] Result<std::uint16_t> read_u16_le() {
        PSD_TRY_ASSIGN(bytes, read_bytes(2));
        return static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(bytes[0]) |
            static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[1]) << 8));
    }

    [[nodiscard]] Result<std::uint16_t> read_u16_be() {
        PSD_TRY_ASSIGN(bytes, read_bytes(2));
        return static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[0]) << 8) |
            static_cast<std::uint16_t>(bytes[1]));
    }

    [[nodiscard]] Result<std::uint32_t> read_u32_le() {
        PSD_TRY_ASSIGN(bytes, read_bytes(4));
        return (static_cast<std::uint32_t>(bytes[0])) |
               (static_cast<std::uint32_t>(bytes[1]) << 8) |
               (static_cast<std::uint32_t>(bytes[2]) << 16) |
               (static_cast<std::uint32_t>(bytes[3]) << 24);
    }

    [[nodiscard]] Result<std::uint32_t> read_u32_be() {
        PSD_TRY_ASSIGN(bytes, read_bytes(4));
        return (static_cast<std::uint32_t>(bytes[0]) << 24) |
               (static_cast<std::uint32_t>(bytes[1]) << 16) |
               (static_cast<std::uint32_t>(bytes[2]) << 8) |
               (static_cast<std::uint32_t>(bytes[3]));
    }

    [[nodiscard]] Result<std::uint16_t> read_u16_both() {
        PSD_TRY_ASSIGN(le, read_u16_le());
        PSD_TRY_ASSIGN(be, read_u16_be());
        if (le != be) {
            return Error{"both-endian u16 mismatch"};
        }
        return le;
    }

    [[nodiscard]] Result<std::uint32_t> read_u32_both() {
        PSD_TRY_ASSIGN(le, read_u32_le());
        PSD_TRY_ASSIGN(be, read_u32_be());
        if (le != be) {
            return Error{"both-endian u32 mismatch"};
        }
        return le;
    }

    [[nodiscard]] Result<std::vector<std::uint8_t>> read_bytes(std::size_t count) {
        if (count > remaining()) {
            return Error{"unexpected end of buffer reading bytes"};
        }
        std::vector<std::uint8_t> out(data_.begin() + static_cast<std::ptrdiff_t>(offset_),
                                      data_.begin() + static_cast<std::ptrdiff_t>(offset_ + count));
        offset_ += count;
        return out;
    }

    [[nodiscard]] Result<std::string> read_fixed_string(std::size_t count) {
        PSD_TRY_ASSIGN(bytes, read_bytes(count));
        return std::string(bytes.begin(), bytes.end());
    }

    [[nodiscard]] std::span<const std::uint8_t> unread() const { return data_.subspan(offset_); }

private:
    std::span<const std::uint8_t> data_{};
    std::size_t offset_ = 0;
};

class BinaryWriter {
public:
    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const noexcept { return data_; }
    [[nodiscard]] std::vector<std::uint8_t>& bytes() noexcept { return data_; }

    void write_u8(std::uint8_t value) { data_.push_back(value); }

    void write_u16_le(std::uint16_t value) {
        data_.push_back(static_cast<std::uint8_t>(value & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
    }

    void write_u16_be(std::uint16_t value) {
        data_.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>(value & 0xFFu));
    }

    void write_u32_le(std::uint32_t value) {
        data_.push_back(static_cast<std::uint8_t>(value & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFFu));
    }

    void write_u32_be(std::uint32_t value) {
        data_.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
        data_.push_back(static_cast<std::uint8_t>(value & 0xFFu));
    }

    void write_u16_both(std::uint16_t value) {
        write_u16_le(value);
        write_u16_be(value);
    }

    void write_u32_both(std::uint32_t value) {
        write_u32_le(value);
        write_u32_be(value);
    }

    void write_bytes(std::span<const std::uint8_t> bytes) {
        data_.insert(data_.end(), bytes.begin(), bytes.end());
    }

    void write_zeros(std::size_t count) { data_.insert(data_.end(), count, static_cast<std::uint8_t>(0)); }

    [[nodiscard]] Result<void> write_padded_ascii(std::string_view text, std::size_t width, char pad = ' ') {
        if (text.size() > width) {
            return Error{"ascii field exceeds its allocated width"};
        }
        data_.insert(data_.end(), text.begin(), text.end());
        data_.insert(data_.end(), width - text.size(), static_cast<std::uint8_t>(pad));
        return {};
    }

    void pad_to(std::size_t size, std::uint8_t fill = 0) {
        if (data_.size() < size) {
            data_.resize(size, fill);
        }
    }

private:
    std::vector<std::uint8_t> data_;
};

}  // namespace psd
