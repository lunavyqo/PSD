#include "psd/verifier.hpp"

#include "psd/disc_image.hpp"
#include "psd/sha256.hpp"

#include <algorithm>
#include <cstring>
#include <utility>
#include <vector>

namespace psd {
namespace {

const DiscTrack* find_track(const DiscImage& image, std::uint32_t number) {
    for (const auto& track : image.tracks()) {
        if (static_cast<std::uint32_t>(track.cue.number) == number) {
            return &track;
        }
    }
    return nullptr;
}

std::string region_name(std::span<const std::uint8_t> sector, std::size_t offset, bool audio, bool pregap) {
    if (pregap) {
        return "pregap";
    }
    if (audio || sector.size() != kRawSectorSize) {
        return audio ? "audio" : "user_data";
    }
    if (offset < 12) {
        return "sync";
    }
    if (offset < 16) {
        return "msf_header";
    }
    const auto mode = sector.size() > 15 ? sector[15] : static_cast<std::uint8_t>(0);
    if (mode == 2) {
        if (offset < 24) {
            return "subheader";
        }
        const auto form2 = sector.size() > 18 && (sector[18] & kSubmodeForm2) != 0;
        if (form2) {
            if (offset < 0x92C) {
                return "user_data";
            }
            if (offset < 0x930) {
                return "edc";
            }
            return "user_data";
        }
        if (offset < 0x818) {
            return "user_data";
        }
        if (offset < 0x81C) {
            return "edc";
        }
        if (offset < 0x8C8) {
            return "ecc_p";
        }
        if (offset < 0x930) {
            return "ecc_q";
        }
        return "user_data";
    }
    if (mode == 1) {
        if (offset < 0x810) {
            return "user_data";
        }
        if (offset < 0x814) {
            return "edc";
        }
        if (offset < 0x81C) {
            return "intermediate";
        }
        if (offset < 0x8C8) {
            return "ecc_p";
        }
        if (offset < 0x930) {
            return "ecc_q";
        }
    }
    return "user_data";
}

struct Playback {
    std::string type;
    std::string flags;
    std::string isrc;
    bool has_index00 = false;
    std::uint32_t generated_pregap = 0;
    std::uint32_t generated_postgap = 0;
    std::int64_t index00 = 0;
    std::int64_t index01 = 0;
    std::vector<std::pair<int, std::int64_t>> extras;
};

Result<std::uint32_t> command_sectors(const std::string& command) {
    if (command.empty()) {
        return 0U;
    }
    return cue_msf_to_sectors(command);
}

Result<std::vector<Playback>> playback_points(const DiscImage& image) {
    std::vector<Playback> points;
    points.reserve(image.tracks().size());
    std::int64_t cursor = 0;
    bool placed_data = false;
    for (const auto& track : image.tracks()) {
        PSD_TRY_ASSIGN(generated, command_sectors(track.cue.pregap_command));
        PSD_TRY_ASSIGN(post, command_sectors(track.cue.postgap_command));
        std::int64_t stored_start = 0;
        if (track.data_track && !placed_data) {
            stored_start = -static_cast<std::int64_t>(track.cue.pregap_sectors);
            placed_data = true;
        } else {
            stored_start = cursor + static_cast<std::int64_t>(generated);
        }
        const auto file_start = track.cue.has_index00 ? track.cue.index00_sectors : track.cue.index01_sectors;
        Playback point;
        point.type = track.cue.type;
        point.flags = track.cue.flags;
        point.isrc = track.cue.isrc;
        point.has_index00 = track.cue.has_index00;
        point.generated_pregap = generated;
        point.generated_postgap = post;
        point.index00 = stored_start;
        point.index01 = stored_start + static_cast<std::int64_t>(track.cue.pregap_sectors);
        for (const auto& extra : track.cue.extra_indexes) {
            point.extras.emplace_back(extra.number, stored_start + static_cast<std::int64_t>(extra.sectors) - file_start);
        }
        cursor = stored_start + static_cast<std::int64_t>(track.cue.sector_count) + static_cast<std::int64_t>(post);
        points.push_back(std::move(point));
    }
    return points;
}

const Playback* playback_for(const DiscImage& image, const std::vector<Playback>& points, std::uint32_t number) {
    for (std::size_t index = 0; index < image.tracks().size() && index < points.size(); ++index) {
        if (static_cast<std::uint32_t>(image.tracks()[index].cue.number) == number) {
            return &points[index];
        }
    }
    return nullptr;
}

std::vector<std::string> flag_tokens(const std::string& text) {
    std::vector<std::string> tokens;
    std::string current;
    for (const char character : text) {
        if (character == ' ' || character == '\t') {
            if (!current.empty()) {
                tokens.push_back(current);
                current.clear();
            }
            continue;
        }
        current.push_back(character);
    }
    if (!current.empty()) {
        tokens.push_back(current);
    }
    std::sort(tokens.begin(), tokens.end());
    tokens.erase(std::unique(tokens.begin(), tokens.end()), tokens.end());
    return tokens;
}

bool playback_differs(const Playback& left, const Playback& right) {
    if (left.type != right.type || flag_tokens(left.flags) != flag_tokens(right.flags) || left.isrc != right.isrc ||
        left.has_index00 != right.has_index00 || left.generated_pregap != right.generated_pregap ||
        left.generated_postgap != right.generated_postgap || left.index01 != right.index01 ||
        left.extras.size() != right.extras.size()) {
        return true;
    }
    if (left.has_index00 && left.index00 != right.index00) {
        return true;
    }
    for (std::size_t index = 0; index < left.extras.size(); ++index) {
        if (left.extras[index].first != right.extras[index].first || left.extras[index].second != right.extras[index].second) {
            return true;
        }
    }
    return false;
}

}  // namespace

Result<VerifyReport> verify_discs(const std::filesystem::path& original,
                                  const std::filesystem::path& rebuilt,
                                  int max_diffs) {
    PSD_TRY_ASSIGN(left_image, DiscImage::open(original));
    PSD_TRY_ASSIGN(right_image, DiscImage::open(rebuilt));
    VerifyReport report;
    report.match = left_image.tracks().size() == right_image.tracks().size();
    std::vector<std::uint32_t> numbers;
    for (const auto& track : left_image.tracks()) {
        numbers.push_back(static_cast<std::uint32_t>(track.cue.number));
    }
    for (const auto& track : right_image.tracks()) {
        const auto number = static_cast<std::uint32_t>(track.cue.number);
        if (std::find(numbers.begin(), numbers.end(), number) == numbers.end()) {
            numbers.push_back(number);
        }
    }
    std::sort(numbers.begin(), numbers.end());
    const auto limit = max_diffs < 0 ? 0 : static_cast<std::size_t>(max_diffs);
    Sha256Stream left_hash;
    Sha256Stream right_hash;

    auto prefix_length = [](const DiscImage& image, const DiscTrack& track) -> std::uint64_t {
        for (const auto& other : image.tracks()) {
            if (other.cue.file_index != track.cue.file_index) {
                continue;
            }
            return &other == &track ? track.cue.byte_offset : 0;
        }
        return track.cue.byte_offset;
    };
    auto hash_range = [](const DiscImage& image, std::uint32_t number, std::uint64_t offset, std::uint64_t size,
                         Sha256Stream& hasher) -> Result<void> {
        std::vector<std::uint8_t> chunk(64U * 1024U);
        std::uint64_t done = 0;
        while (done < size) {
            const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), size - done));
            PSD_TRY(image.read_backing_bytes(number, offset + done, std::span<std::uint8_t>(chunk.data(), count)));
            hasher.update(std::span<const std::uint8_t>(chunk.data(), count));
            done += count;
        }
        return {};
    };
    PSD_TRY_ASSIGN(left_playback, playback_points(left_image));
    PSD_TRY_ASSIGN(right_playback, playback_points(right_image));
    if (left_image.catalog() != right_image.catalog()) {
        report.match = false;
        ++report.differing_sectors;
        if (report.diffs.size() < limit) {
            SectorDiff diff;
            diff.track = left_image.tracks().empty() ? 0U : static_cast<std::uint32_t>(left_image.tracks().front().cue.number);
            diff.region = "cue";
            report.diffs.push_back(diff);
        }
    }

    for (const auto number : numbers) {
        const auto* left = find_track(left_image, number);
        const auto* right = find_track(right_image, number);
        if (left == nullptr || right == nullptr) {
            report.match = false;
            const auto* present = left != nullptr ? left : right;
            auto& hasher = left != nullptr ? left_hash : right_hash;
            const auto& image = left != nullptr ? left_image : right_image;
            const auto lead = prefix_length(image, *present);
            if (lead > 0) {
                PSD_TRY(hash_range(image, number, 0, lead, hasher));
                report.differing_bytes += lead;
                report.differing_sectors += static_cast<std::size_t>((lead + present->cue.sector_size - 1) / present->cue.sector_size);
            }
            if (present->cue.byte_length > 0 && present->cue.sector_size > 0) {
                PSD_TRY(hash_range(image, number, present->cue.byte_offset, present->cue.byte_length, hasher));
                report.differing_sectors += static_cast<std::size_t>(present->cue.byte_length / present->cue.sector_size);
                report.differing_bytes += present->cue.byte_length;
            }
            continue;
        }
        const auto* left_point = playback_for(left_image, left_playback, number);
        const auto* right_point = playback_for(right_image, right_playback, number);
        if (left_point != nullptr && right_point != nullptr && playback_differs(*left_point, *right_point)) {
            report.match = false;
            ++report.differing_sectors;
            if (report.diffs.size() < limit) {
                SectorDiff diff;
                diff.track = number;
                diff.region = "cue";
                report.diffs.push_back(diff);
            }
        }
        const auto left_lead = prefix_length(left_image, *left);
        const auto right_lead = prefix_length(right_image, *right);
        if (left_lead > 0) {
            PSD_TRY(hash_range(left_image, number, 0, left_lead, left_hash));
        }
        if (right_lead > 0) {
            PSD_TRY(hash_range(right_image, number, 0, right_lead, right_hash));
        }
        bool lead_differs = left_lead != right_lead;
        const auto shared_lead = std::min(left_lead, right_lead);
        const auto lead_sector_size = std::max(left->cue.sector_size, right->cue.sector_size);
        std::uint64_t lead_sectors = 0;
        std::int64_t previous_sector = -1;
        bool saw_lead_byte = false;
        std::uint64_t first_lead_offset = 0;
        std::uint8_t lead_expected = 0;
        std::uint8_t lead_actual = 0;
        auto note_lead = [&](std::uint64_t offset, std::uint8_t expected_byte, std::uint8_t actual_byte) {
            lead_differs = true;
            ++report.differing_bytes;
            if (!saw_lead_byte) {
                saw_lead_byte = true;
                first_lead_offset = offset;
                lead_expected = expected_byte;
                lead_actual = actual_byte;
            }
            if (lead_sector_size == 0) {
                return;
            }
            const auto sector = static_cast<std::int64_t>(offset / lead_sector_size);
            if (sector != previous_sector) {
                ++lead_sectors;
                previous_sector = sector;
            }
        };
        std::vector<std::uint8_t> left_lead_bytes(64U * 1024U);
        std::vector<std::uint8_t> right_lead_bytes(64U * 1024U);
        std::uint64_t done = 0;
        while (done < shared_lead) {
            const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(left_lead_bytes.size(), shared_lead - done));
            PSD_TRY(left_image.read_backing_bytes(number, done, std::span<std::uint8_t>(left_lead_bytes.data(), count)));
            PSD_TRY(right_image.read_backing_bytes(number, done, std::span<std::uint8_t>(right_lead_bytes.data(), count)));
            if (std::memcmp(left_lead_bytes.data(), right_lead_bytes.data(), count) != 0) {
                for (std::size_t byte = 0; byte < count; ++byte) {
                    if (left_lead_bytes[byte] != right_lead_bytes[byte]) {
                        note_lead(done + byte, left_lead_bytes[byte], right_lead_bytes[byte]);
                    }
                }
            }
            done += count;
        }
        if (left_lead != right_lead) {
            const auto longer = std::max(left_lead, right_lead);
            report.differing_bytes += longer - shared_lead;
            lead_differs = true;
            if (lead_sector_size > 0) {
                const auto first = static_cast<std::int64_t>(shared_lead / lead_sector_size);
                const auto last = static_cast<std::int64_t>((longer - 1U) / lead_sector_size);
                for (auto sector = first; sector <= last; ++sector) {
                    if (sector != previous_sector) {
                        ++lead_sectors;
                        previous_sector = sector;
                    }
                }
            }
            if (!saw_lead_byte) {
                saw_lead_byte = true;
                first_lead_offset = shared_lead;
                std::uint8_t sample = 0;
                const auto& longer_image = left_lead > right_lead ? left_image : right_image;
                if (longer_image.read_backing_bytes(number, shared_lead, std::span<std::uint8_t>(&sample, 1))) {
                    if (left_lead > right_lead) {
                        lead_expected = sample;
                    } else {
                        lead_actual = sample;
                    }
                }
            }
        }
        if (lead_differs) {
            report.match = false;
            report.differing_sectors += static_cast<std::size_t>(lead_sectors);
            if (saw_lead_byte && report.diffs.size() < limit) {
                SectorDiff diff;
                diff.track = number;
                diff.lba = lead_sector_size == 0 ? 0U : static_cast<std::uint32_t>(first_lead_offset / lead_sector_size);
                diff.region = "file_prefix";
                diff.byte_offset = static_cast<std::size_t>(first_lead_offset);
                diff.expected = lead_expected;
                diff.actual = lead_actual;
                report.diffs.push_back(diff);
            }
        }
        if (left->cue.sector_size == 0 || right->cue.sector_size == 0 ||
            (left->cue.byte_length % left->cue.sector_size) != 0 ||
            (right->cue.byte_length % right->cue.sector_size) != 0) {
            return Error{"track " + std::to_string(number) + " is not a whole number of sectors"};
        }
        if (left->cue.sector_size != right->cue.sector_size) {
            report.match = false;
            auto hash_side = [&](const DiscImage& image, const DiscTrack& track, Sha256Stream& hasher) -> Result<void> {
                std::vector<std::uint8_t> sector(track.cue.sector_size);
                const auto count = static_cast<std::uint32_t>(track.cue.byte_length / track.cue.sector_size);
                for (std::uint32_t index = 0; index < count; ++index) {
                    PSD_TRY(image.read_track_bytes(number, static_cast<std::uint64_t>(index) * track.cue.sector_size, sector));
                    hasher.update(sector);
                }
                return {};
            };
            PSD_TRY(hash_side(left_image, *left, left_hash));
            PSD_TRY(hash_side(right_image, *right, right_hash));
            const auto left_count = static_cast<std::uint32_t>(left->cue.byte_length / left->cue.sector_size);
            const auto right_count = static_cast<std::uint32_t>(right->cue.byte_length / right->cue.sector_size);
            const auto shared_count = std::min(left_count, right_count);
            const auto prefix = std::min(left->cue.sector_size, right->cue.sector_size);
            std::vector<std::uint8_t> left_prefix(prefix);
            std::vector<std::uint8_t> right_prefix(prefix);
            for (std::uint32_t index = 0; index < shared_count; ++index) {
                PSD_TRY(left_image.read_track_bytes(number, static_cast<std::uint64_t>(index) * left->cue.sector_size, left_prefix));
                PSD_TRY(right_image.read_track_bytes(number, static_cast<std::uint64_t>(index) * right->cue.sector_size, right_prefix));
                bool recorded = false;
                bool differ = false;
                for (std::size_t byte = 0; byte < prefix; ++byte) {
                    if (left_prefix[byte] == right_prefix[byte]) {
                        continue;
                    }
                    differ = true;
                    ++report.differing_bytes;
                    if (!recorded && report.diffs.size() < limit) {
                        SectorDiff diff;
                        diff.track = number;
                        diff.lba = index;
                        diff.region = "sector_size";
                        diff.byte_offset = byte;
                        diff.expected = left_prefix[byte];
                        diff.actual = right_prefix[byte];
                        report.diffs.push_back(diff);
                        recorded = true;
                    }
                }
                const auto tail = static_cast<std::uint64_t>(std::max(left->cue.sector_size, right->cue.sector_size) - prefix);
                report.differing_bytes += tail;
                if (differ || tail != 0) {
                    ++report.differing_sectors;
                }
            }
            if (left_count > shared_count) {
                report.differing_sectors += static_cast<std::size_t>(left_count - shared_count);
                report.differing_bytes += static_cast<std::uint64_t>(left_count - shared_count) * left->cue.sector_size;
            }
            if (right_count > shared_count) {
                report.differing_sectors += static_cast<std::size_t>(right_count - shared_count);
                report.differing_bytes += static_cast<std::uint64_t>(right_count - shared_count) * right->cue.sector_size;
            }
            continue;
        }
        if (left->cue.byte_length != right->cue.byte_length) {
            report.match = false;
        }
        const auto sector_size = left->cue.sector_size;
        const auto left_sectors = static_cast<std::uint32_t>(left->cue.byte_length / left->cue.sector_size);
        const auto right_sectors = static_cast<std::uint32_t>(right->cue.byte_length / right->cue.sector_size);
        const auto shared = std::min(left_sectors, right_sectors);
        std::vector<std::uint8_t> left_sector(sector_size);
        std::vector<std::uint8_t> right_sector(sector_size);
        for (std::uint32_t index = 0; index < shared; ++index) {
            const auto offset = static_cast<std::uint64_t>(index) * sector_size;
            PSD_TRY(left_image.read_track_bytes(number, offset, left_sector));
            PSD_TRY(right_image.read_track_bytes(number, offset, right_sector));
            left_hash.update(left_sector);
            right_hash.update(right_sector);
            if (std::memcmp(left_sector.data(), right_sector.data(), sector_size) == 0) {
                continue;
            }
            report.match = false;
            ++report.differing_sectors;
            bool recorded = false;
            for (std::size_t byte = 0; byte < sector_size; ++byte) {
                if (left_sector[byte] == right_sector[byte]) {
                    continue;
                }
                ++report.differing_bytes;
                if (!recorded && report.diffs.size() < limit) {
                    SectorDiff diff;
                    diff.track = number;
                    diff.lba = left->data_track && index >= left->cue.pregap_sectors ? index - left->cue.pregap_sectors : index;
                    diff.region = region_name(left_sector, byte, !left->data_track,
                                              left->data_track && index < left->cue.pregap_sectors);
                    diff.byte_offset = byte;
                    diff.expected = left_sector[byte];
                    diff.actual = right_sector[byte];
                    report.diffs.push_back(diff);
                    recorded = true;
                }
            }
        }
        auto hash_rest = [&](const DiscImage& image, Sha256Stream& hasher, std::uint32_t begin,
                             std::uint32_t end) -> Result<void> {
            std::vector<std::uint8_t> sector(sector_size);
            for (std::uint32_t index = begin; index < end; ++index) {
                PSD_TRY(image.read_track_bytes(number, static_cast<std::uint64_t>(index) * sector_size, sector));
                hasher.update(sector);
                report.match = false;
                ++report.differing_sectors;
                report.differing_bytes += sector_size;
            }
            return {};
        };
        if (left_sectors > shared) {
            PSD_TRY(hash_rest(left_image, left_hash, shared, left_sectors));
        }
        if (right_sectors > shared) {
            PSD_TRY(hash_rest(right_image, right_hash, shared, right_sectors));
        }
    }

    report.sha256_original = left_hash.finish();
    report.sha256_rebuilt = right_hash.finish();
    if (report.sha256_original != report.sha256_rebuilt) {
        report.match = false;
    }
    return report;
}

}  // namespace psd
