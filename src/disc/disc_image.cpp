#include "psd/disc_image.hpp"

#include "psd/sha256.hpp"
#include "psd/util.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

namespace psd {
namespace {

std::string lower_extension(const std::filesystem::path& path) {
    auto extension = path.extension().string();
    for (char& character : extension) {
        if (character >= 'A' && character <= 'Z') {
            character = static_cast<char>(character - 'A' + 'a');
        }
    }
    return extension;
}

bool read_exact(std::ifstream& stream, std::uint64_t offset, std::span<std::uint8_t> out) {
    stream.clear();
    stream.seekg(static_cast<std::streamoff>(offset));
    if (!stream) {
        return false;
    }
    std::vector<char> raw(out.size());
    if (!out.empty()) {
        stream.read(raw.data(), static_cast<std::streamsize>(raw.size()));
        if (static_cast<std::size_t>(stream.gcount()) != out.size()) {
            return false;
        }
        std::memcpy(out.data(), raw.data(), out.size());
    }
    return true;
}

Result<bool> file_has_sync(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Error{"failed to open " + path.string()};
    }
    std::array<std::uint8_t, 12> sync{};
    if (!read_exact(in, 0, sync)) {
        return false;
    }
    return std::memcmp(sync.data(), kSyncPattern.data(), sync.size()) == 0;
}

Result<bool> file_has_iso_marker(const std::filesystem::path& path, std::uint64_t size) {
    if (size < (17ULL * 2048ULL) || (size % 2048ULL) != 0ULL) {
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Error{"failed to open " + path.string()};
    }
    std::array<std::uint8_t, 6> marker{};
    if (!read_exact(in, 16ULL * 2048ULL, marker)) {
        return false;
    }
    return marker[1] == 'C' && marker[2] == 'D' && marker[3] == '0' && marker[4] == '0' && marker[5] == '1';
}

DiscTrack make_single_track(std::uint32_t sector_size, std::uint64_t file_size, std::string type) {
    DiscTrack track;
    track.data_track = true;
    track.cue.number = 1;
    track.cue.type = std::move(type);
    track.cue.file_index = 0;
    track.cue.index01_msf = "00:00:00";
    track.cue.sector_size = sector_size;
    track.cue.sector_count = static_cast<std::uint32_t>(file_size / sector_size);
    track.cue.byte_length = file_size;
    return track;
}

}  // namespace

std::string DiscImage::source_format() const {
    switch (kind_) {
        case DiscKind::CueBin2352:
            return "cue_bin_2352";
        case DiscKind::Cue2048:
            return "cue_2048";
        case DiscKind::Bin2352:
            return "bin_2352";
        case DiscKind::Iso2048:
            return "iso_2048";
    }
    return "iso_2048";
}

const DiscTrack* DiscImage::find_track(std::uint32_t number) const {
    for (const auto& track : tracks_) {
        if (static_cast<std::uint32_t>(track.cue.number) == number) {
            return &track;
        }
    }
    return nullptr;
}

Result<void> DiscImage::read_file_bytes(int file_index, std::uint64_t offset, std::span<std::uint8_t> out) const {
    if (file_index < 0 || static_cast<std::size_t>(file_index) >= files_.size()) {
        return Error{"disc track does not have a backing file"};
    }
    if (!read_exact(files_[static_cast<std::size_t>(file_index)].stream, offset, out)) {
        return Error{"failed to read disc bytes from " + files_[static_cast<std::size_t>(file_index)].path.string()};
    }
    return {};
}

Result<DiscImage> DiscImage::open(const std::filesystem::path& path) {
    const auto extension = lower_extension(path);
    DiscImage image;
    image.source_ = path;
    if (extension == ".cue") {
        PSD_TRY_ASSIGN(sheet, load_cue_sheet(path));
        image.catalog_ = sheet.catalog;
        image.kind_ = DiscKind::CueBin2352;
        image.files_.reserve(sheet.files.size());
        for (const auto& file : sheet.files) {
            OpenFile opened;
            opened.path = file.path;
            opened.stream.open(file.path, std::ios::binary);
            if (!opened.stream) {
                return Error{"failed to open cue data file " + file.path.string()};
            }
            image.files_.push_back(std::move(opened));
        }
        bool saw_data = false;
        for (const auto& cue : sheet.tracks) {
            DiscTrack track;
            track.cue = cue;
            const bool data = cue.type.rfind("MODE", 0) == 0;
            if (data && !saw_data) {
                track.data_track = true;
                saw_data = true;
                image.data_track_index_ = static_cast<int>(image.tracks_.size());
                image.data_sectors_ = cue.sector_count - cue.pregap_sectors;
                image.raw_2352_ = cue.sector_size == kRawSectorSize;
                if (!image.raw_2352_) {
                    image.kind_ = DiscKind::Cue2048;
                }
            }
            image.tracks_.push_back(std::move(track));
        }
        if (!saw_data) {
            return Error{"cue sheet does not contain a data track"};
        }
        return image;
    }

    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    if (error) {
        return Error{"failed to open disc image " + path.string()};
    }
    PSD_TRY_ASSIGN(sync, file_has_sync(path));
    const bool size_is_raw = size > 0 && (size % kRawSectorSize) == 0ULL;
    if (sync && size_is_raw && extension != ".iso") {
        std::ifstream header(path, std::ios::binary);
        std::array<std::uint8_t, 16> mode_bytes{};
        const auto mode_ok = header && read_exact(header, 0, mode_bytes);
        const auto mode = mode_ok && mode_bytes[15] == 1 ? "MODE1/2352" : "MODE2/2352";
        image.kind_ = DiscKind::Bin2352;
        image.raw_2352_ = true;
        image.data_sectors_ = static_cast<std::uint32_t>(size / kRawSectorSize);
        image.data_track_index_ = 0;
        image.tracks_.push_back(make_single_track(static_cast<std::uint32_t>(kRawSectorSize), size, mode));
    } else {
        PSD_TRY_ASSIGN(iso, file_has_iso_marker(path, size));
        if (!iso) {
            return Error{"unrecognized disc image (expected .cue, raw 2352, or ISO 9660): " + path.string()};
        }
        image.kind_ = DiscKind::Iso2048;
        image.raw_2352_ = false;
        image.data_sectors_ = static_cast<std::uint32_t>(size / 2048ULL);
        image.data_track_index_ = 0;
        image.tracks_.push_back(make_single_track(2048, size, "MODE1/2048"));
    }
    OpenFile opened;
    opened.path = path;
    opened.stream.open(path, std::ios::binary);
    if (!opened.stream) {
        return Error{"failed to open disc image " + path.string()};
    }
    image.files_.push_back(std::move(opened));
    return image;
}

Result<void> DiscImage::read_raw_sector(std::uint32_t lba, std::span<std::uint8_t, kRawSectorSize> out) const {
    if (!raw_2352_) {
        return Error{"disc image does not contain 2352-byte sectors"};
    }
    if (data_track_index_ < 0) {
        return Error{"disc image has no data track"};
    }
    if (lba >= data_sectors_) {
        return Error{"LBA " + std::to_string(lba) + " is outside the data track"};
    }
    const auto& track = tracks_[static_cast<std::size_t>(data_track_index_)];
    const auto offset = track.cue.byte_offset +
                        (static_cast<std::uint64_t>(track.cue.pregap_sectors) + lba) * kRawSectorSize;
    return read_file_bytes(track.cue.file_index, offset, out);
}

Result<void> DiscImage::read_user_data_2048(std::uint32_t lba,
                                            std::span<std::uint8_t, kUserDataForm1Size> out) const {
    if (lba >= data_sectors_) {
        return Error{"LBA " + std::to_string(lba) + " is outside the data track"};
    }
    if (!raw_2352_) {
        const auto& track = tracks_[static_cast<std::size_t>(data_track_index_)];
        const auto offset = track.cue.byte_offset +
                            (static_cast<std::uint64_t>(track.cue.pregap_sectors) + lba) * 2048ULL;
        return read_file_bytes(track.cue.file_index, offset, out);
    }
    std::array<std::uint8_t, kRawSectorSize> sector{};
    PSD_TRY(read_raw_sector(lba, sector));
    const auto user_offset = sector[15] == 2 ? 24 : 16;
    std::memcpy(out.data(), sector.data() + user_offset, out.size());
    return {};
}

Result<std::vector<std::uint8_t>> DiscImage::read_user_bytes(std::uint32_t lba, std::uint32_t byte_count) const {
    std::vector<std::uint8_t> out(byte_count);
    std::uint32_t done = 0;
    auto sector = lba;
    while (done < byte_count) {
        std::array<std::uint8_t, kUserDataForm1Size> block{};
        PSD_TRY(read_user_data_2048(sector, block));
        const auto count = std::min<std::uint32_t>(byte_count - done, static_cast<std::uint32_t>(block.size()));
        std::memcpy(out.data() + done, block.data(), count);
        done += count;
        ++sector;
    }
    return out;
}

Result<void> DiscImage::read_track_bytes(std::uint32_t track_number,
                                         std::uint64_t offset,
                                         std::span<std::uint8_t> out) const {
    const auto* track = find_track(track_number);
    if (track == nullptr) {
        return Error{"disc has no track " + std::to_string(track_number)};
    }
    if (offset + out.size() > track->cue.byte_length) {
        return Error{"track read exceeds track " + std::to_string(track_number)};
    }
    return read_file_bytes(track->cue.file_index, track->cue.byte_offset + offset, out);
}

Result<void> DiscImage::copy_track_bytes(std::uint32_t track_number, const std::filesystem::path& destination) const {
    const auto* track = find_track(track_number);
    if (track == nullptr) {
        return Error{"disc has no track " + std::to_string(track_number)};
    }
    if (destination.has_parent_path()) {
        std::error_code error;
        std::filesystem::create_directories(destination.parent_path(), error);
        if (error) {
            return Error{"failed to create " + destination.parent_path().string()};
        }
    }
    std::ofstream out(destination, std::ios::binary | std::ios::trunc);
    if (!out) {
        return Error{"failed to create " + destination.string()};
    }
    constexpr std::size_t kChunk = 64U * 1024U;
    std::vector<std::uint8_t> buffer(kChunk);
    std::uint64_t remaining = track->cue.byte_length;
    std::uint64_t offset = 0;
    while (remaining > 0) {
        const auto count = remaining < kChunk ? static_cast<std::size_t>(remaining) : kChunk;
        PSD_TRY(read_track_bytes(track_number, offset, std::span<std::uint8_t>(buffer.data(), count)));
        std::vector<char> raw(count);
        std::memcpy(raw.data(), buffer.data(), count);
        out.write(raw.data(), static_cast<std::streamsize>(count));
        if (!out) {
            return Error{"failed while copying track " + std::to_string(track_number)};
        }
        offset += count;
        remaining -= count;
    }
    return {};
}

Result<std::string> DiscImage::hash_track(std::uint32_t track_number) const {
    const auto* track = find_track(track_number);
    if (track == nullptr) {
        return Error{"disc has no track " + std::to_string(track_number)};
    }
    if (track->cue.file_index < 0 || static_cast<std::size_t>(track->cue.file_index) >= files_.size()) {
        return Error{"track is missing its backing file"};
    }
    return sha256_file_range(files_[static_cast<std::size_t>(track->cue.file_index)].path,
                             track->cue.byte_offset,
                             track->cue.byte_length);
}

Result<void> DiscImage::read_backing_bytes(std::uint32_t track_number,
                                            std::uint64_t file_offset,
                                            std::span<std::uint8_t> out) const {
    const auto* track = find_track(track_number);
    if (track == nullptr) {
        return Error{"disc has no track " + std::to_string(track_number)};
    }
    if (track->cue.file_index < 0 || static_cast<std::size_t>(track->cue.file_index) >= files_.size()) {
        return Error{"track is missing its backing file"};
    }
    const auto& file = files_[static_cast<std::size_t>(track->cue.file_index)];
    std::error_code error;
    const auto size = std::filesystem::file_size(file.path, error);
    if (error) {
        return Error{"failed to size " + file.path.string()};
    }
    if (file_offset + out.size() > static_cast<std::uint64_t>(size)) {
        return Error{"read extends past " + file.path.string()};
    }
    return read_file_bytes(track->cue.file_index, file_offset, out);
}

Result<LocatedSpan> DiscImage::locate_span(std::uint32_t lba, std::uint32_t byte_length) const {
    std::uint64_t cursor = data_sectors_;
    bool saw_data = false;
    for (const auto& track : tracks_) {
        std::uint32_t generated = 0;
        if (!track.cue.pregap_command.empty()) {
            PSD_TRY_ASSIGN(parsed, cue_msf_to_sectors(track.cue.pregap_command));
            generated = parsed;
        }
        std::uint32_t post = 0;
        if (!track.cue.postgap_command.empty()) {
            PSD_TRY_ASSIGN(parsed_post, cue_msf_to_sectors(track.cue.postgap_command));
            post = parsed_post;
        }
        if (!saw_data) {
            if (!track.data_track) {
                continue;
            }
            saw_data = true;
            cursor += post;
            continue;
        }
        const auto stored_start = cursor + generated;
        const auto stored_end = stored_start + track.cue.sector_count;
        if (lba >= stored_start && lba < stored_end) {
            if (track.cue.sector_size == 0 || (byte_length % track.cue.sector_size) != 0) {
                return Error{"CD-DA file length is not a whole number of sectors"};
            }
            const auto local = static_cast<std::uint32_t>(lba - stored_start);
            const auto count = byte_length / track.cue.sector_size;
            if (static_cast<std::uint64_t>(local) + count > track.cue.sector_count) {
                return Error{"CD-DA file extends past its audio track"};
            }
            LocatedSpan span;
            span.track_number = static_cast<std::uint32_t>(track.cue.number);
            span.sector_offset = local;
            span.sector_size = track.cue.sector_size;
            span.sector_count = count;
            return span;
        }
        cursor = stored_end + post;
    }
    return Error{"LBA " + std::to_string(lba) + " is outside the disc tracks"};
}

Result<std::string> DiscImage::hash_data_track() const {
    if (data_track_index_ < 0) {
        return Error{"disc image has no data track"};
    }
    const auto& track = tracks_[static_cast<std::size_t>(data_track_index_)];
    const auto offset = track.cue.byte_offset +
                        static_cast<std::uint64_t>(track.cue.pregap_sectors) * track.cue.sector_size;
    const auto length = static_cast<std::uint64_t>(data_sectors_) * track.cue.sector_size;
    return sha256_file_range(files_[static_cast<std::size_t>(track.cue.file_index)].path, offset, length);
}

}  // namespace psd
