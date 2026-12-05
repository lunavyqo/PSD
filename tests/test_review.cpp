#include "psd/builder.hpp"
#include "psd/cdrom_sector.hpp"
#include "psd/disc_image.hpp"
#include "psd/extractor.hpp"
#include "psd/manifest.hpp"
#include "psd/sha256.hpp"
#include "psd/util.hpp"
#include "psd/verifier.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

std::string msf(std::uint32_t sectors) {
    const auto minutes = sectors / (75U * 60U);
    const auto seconds = (sectors / 75U) % 60U;
    const auto frames = sectors % 75U;
    char text[16] = {};
    std::snprintf(text, sizeof(text), "%02u:%02u:%02u", minutes, seconds, frames);
    return text;
}

void store_both(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset + 0] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
    bytes[offset + 4] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
    bytes[offset + 5] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 6] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 7] = static_cast<std::uint8_t>(value & 0xFFU);
}

std::size_t find_record(const std::vector<std::uint8_t>& bytes, const std::string& name) {
    for (std::size_t index = 32; index + 1 + name.size() < bytes.size(); ++index) {
        if (bytes[index] == name.size() && std::memcmp(bytes.data() + index + 1, name.data(), name.size()) == 0) {
            return index - 32;
        }
    }
    throw std::runtime_error("missing directory record " + name);
}

std::vector<std::vector<std::uint8_t>> directory_records(const std::vector<std::uint8_t>& iso, std::uint32_t lba) {
    std::vector<std::vector<std::uint8_t>> records;
    std::size_t at = static_cast<std::size_t>(lba) * 2048U;
    const auto end = at + 2048U;
    while (at < end && iso[at] != 0) {
        records.emplace_back(iso.begin() + static_cast<std::ptrdiff_t>(at), iso.begin() + static_cast<std::ptrdiff_t>(at + iso[at]));
        at += iso[at];
    }
    return records;
}

void write_records(std::vector<std::uint8_t>& iso, std::uint32_t lba, const std::vector<std::vector<std::uint8_t>>& records) {
    std::vector<std::uint8_t> bytes;
    for (const auto& record : records) {
        bytes.insert(bytes.end(), record.begin(), record.end());
    }
    REQUIRE(bytes.size() <= 2048U);
    const auto start = static_cast<std::size_t>(lba) * 2048U;
    std::fill(iso.begin() + static_cast<std::ptrdiff_t>(start), iso.begin() + static_cast<std::ptrdiff_t>(start + 2048U), 0);
    std::copy(bytes.begin(), bytes.end(), iso.begin() + static_cast<std::ptrdiff_t>(start));
}

std::vector<std::uint8_t> renamed_record(const std::vector<std::uint8_t>& record, const std::string& name) {
    const auto name_length = record[32];
    const auto pad = name_length % 2U == 0U ? 1U : 0U;
    const auto system = record.begin() + static_cast<std::ptrdiff_t>(33U + name_length + pad);
    std::vector<std::uint8_t> out(record.begin(), record.begin() + 33);
    out.insert(out.end(), name.begin(), name.end());
    if (name.size() % 2U == 0U) {
        out.push_back(0);
    }
    out.insert(out.end(), system, record.end());
    out[0] = static_cast<std::uint8_t>(out.size());
    out[32] = static_cast<std::uint8_t>(name.size());
    return out;
}

void refresh_mode2(std::vector<std::uint8_t>& image, std::uint32_t lba) {
    const auto at = static_cast<std::size_t>(lba) * psd::kRawSectorSize;
    std::array<std::uint8_t, psd::kUserDataForm1Size> user{};
    std::memcpy(user.data(), image.data() + at + 24, user.size());
    const psd::XaSubheader xa{image[at + 16], image[at + 17], image[at + 18], image[at + 19]};
    const auto sector = psd::encode_mode2_form1_sector(lba, xa, user);
    std::memcpy(image.data() + at, sector.data(), sector.size());
}

}  // namespace

TEST_CASE("bytes before the first cue index survive a rebuild") {
    const auto dir = psd::test::make_temp_dir("prefix");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto original = psd::test::must(psd::read_binary_file(disc.bin_path));
    std::vector<std::uint8_t> prefixed(psd::kRawSectorSize, static_cast<std::uint8_t>('X'));
    prefixed.insert(prefixed.end(), original.begin(), original.end());
    const auto bin = dir / "prefix.bin";
    psd::test::must(psd::write_binary_file(bin, prefixed));
    const auto data_at = msf(1);
    const auto audio_index = msf(disc.data_sectors + 1);
    const auto audio_body = msf(disc.data_sectors + 1 + disc.audio_pregap_sectors);
    const std::string cue_text = "FILE \"prefix.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 " + data_at +
                                 "\n  TRACK 02 AUDIO\n    INDEX 00 " + audio_index + "\n    INDEX 01 " + audio_body + "\n";
    const auto cue = dir / "prefix.cue";
    psd::test::must(psd::write_binary_file(cue, std::vector<std::uint8_t>(cue_text.begin(), cue_text.end())));

    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(cue, out, {}));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    const auto original_hash = psd::test::must(psd::sha256_file(bin));
    const auto rebuilt_bin = rebuilt.parent_path() / "rebuilt.bin";
    CHECK(psd::test::must(psd::sha256_file(rebuilt_bin)) == original_hash);
    const auto report = psd::test::must(psd::verify_discs(cue, rebuilt, 4));
    CHECK(report.match);
    CHECK(report.differing_bytes == 0);

    auto changed = prefixed;
    changed[0] = static_cast<std::uint8_t>('Y');
    const auto changed_bin = dir / "changed.bin";
    psd::test::must(psd::write_binary_file(changed_bin, changed));
    const std::string changed_text = "FILE \"changed.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 " + data_at +
                                     "\n  TRACK 02 AUDIO\n    INDEX 00 " + audio_index + "\n    INDEX 01 " + audio_body + "\n";
    const auto changed_cue = dir / "changed.cue";
    psd::test::must(psd::write_binary_file(changed_cue, std::vector<std::uint8_t>(changed_text.begin(), changed_text.end())));
    const auto mismatch = psd::test::must(psd::verify_discs(cue, changed_cue, 4));
    CHECK_FALSE(mismatch.match);
    CHECK(mismatch.differing_bytes > 0);
    CHECK(mismatch.sha256_original != mismatch.sha256_rebuilt);
}

TEST_CASE("a failed rebuild leaves the previous image in place") {
    const auto dir = psd::test::make_temp_dir("preserve");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const auto built = psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto kept_bin = built.parent_path() / "kept.bin";
    const auto before = psd::test::must(psd::sha256_file(kept_bin));
    std::filesystem::rename(out / "tracks" / "track_02.bin", out / "tracks" / "track_02.missing");
    const auto failed = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(failed.ok());
    CHECK(psd::test::must(psd::sha256_file(kept_bin)) == before);
    std::filesystem::rename(out / "tracks" / "track_02.missing", out / "tracks" / "track_02.bin");

    const auto neighbor = dir / "kept.bin.psd-bak";
    psd::test::must(psd::write_binary_file(neighbor, std::vector<std::uint8_t>{'k', 'e', 'p', 't'}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto saved = psd::test::must(psd::read_binary_file(neighbor));
    CHECK(std::string(saved.begin(), saved.end()) == "kept");
    const auto stable = psd::test::must(psd::sha256_file(kept_bin));

#ifdef _WIN32
    const auto cue = built.parent_path() / "kept.cue";
    const auto locked = CreateFileW(cue.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(locked != INVALID_HANDLE_VALUE);
    auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    readme[0] = static_cast<std::uint8_t>('M');
    psd::test::must(psd::write_binary_file(out / "files" / "README.TXT", readme));
    const auto blocked = psd::build_disc(out / "disc.json", dir / "kept");
    CloseHandle(locked);
    CHECK_FALSE(blocked.ok());
    CHECK(psd::test::must(psd::sha256_file(kept_bin)) == stable);
#endif
}

TEST_CASE("a cooked cue keeps its audio track") {
    const auto dir = psd::test::make_temp_dir("cooked_cue");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto bin = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto audio_at = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    std::vector<std::uint8_t> audio(bin.begin() + static_cast<std::ptrdiff_t>(audio_at), bin.end());
    psd::test::must(psd::write_binary_file(dir / "audio.bin", audio));
    std::filesystem::copy_file(disc.iso_path, dir / "data.iso");
    const std::string cue_text = "FILE \"data.iso\" BINARY\n  TRACK 01 MODE1/2048\n    INDEX 01 00:00:00\n"
                                 "FILE \"audio.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 00 00:00:00\n    INDEX 01 " +
                                 msf(disc.audio_pregap_sectors) + "\n";
    const auto cue = dir / "cooked.cue";
    psd::test::must(psd::write_binary_file(cue, std::vector<std::uint8_t>(cue_text.begin(), cue_text.end())));
    const auto opened = psd::test::must(psd::DiscImage::open(cue));
    CHECK(opened.source_format() == "cue_2048");
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(cue, out, {}));
    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    CHECK(manifest.source_format == "cue_2048");
    CHECK(manifest.tracks.size() == 2);
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    CHECK(rebuilt.extension() == ".cue");
    const auto report = psd::test::must(psd::verify_discs(cue, rebuilt, 4));
    CHECK(report.match);
    CHECK(report.differing_bytes == 0);
    const auto rebuilt_audio = psd::test::must(psd::read_binary_file(dir / "rebuilt_track02.bin"));
    CHECK(rebuilt_audio.back() == disc.audio_body_byte);

    auto legacy = psd::test::must(psd::load_manifest(out / "disc.json"));
    legacy.source_format = "iso_2048";
    psd::test::must(psd::save_manifest(legacy, out / "disc.json"));
    const auto recovered = psd::test::must(psd::build_disc(out / "disc.json", dir / "legacy"));
    CHECK(recovered.extension() == ".cue");
    const auto recovered_audio = psd::test::must(psd::read_binary_file(dir / "legacy_track02.bin"));
    CHECK(recovered_audio.back() == disc.audio_body_byte);
}

TEST_CASE("a legacy extract without its file prefix is rejected") {
    const auto dir = psd::test::make_temp_dir("legacy_lead");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto original = psd::test::must(psd::read_binary_file(disc.bin_path));
    std::vector<std::uint8_t> prefixed(psd::kRawSectorSize, static_cast<std::uint8_t>('O'));
    prefixed.insert(prefixed.end(), original.begin(), original.end());
    psd::test::must(psd::write_binary_file(dir / "prefix.bin", prefixed));
    const std::string cue_text = "FILE \"prefix.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 " + msf(1) +
                                 "\n  TRACK 02 AUDIO\n    INDEX 00 " + msf(disc.data_sectors + 1) + "\n    INDEX 01 " +
                                 msf(disc.data_sectors + 1 + disc.audio_pregap_sectors) + "\n";
    psd::test::must(psd::write_binary_file(dir / "prefix.cue", std::vector<std::uint8_t>(cue_text.begin(), cue_text.end())));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(dir / "prefix.cue", out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    REQUIRE_FALSE(manifest.tracks.empty());
    manifest.tracks.front().file_lead_bytes = 0;
    manifest.tracks.front().file_lead_file.clear();
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto kept = dir / "kept.bin";
    psd::test::must(psd::write_binary_file(kept, std::vector<std::uint8_t>{'o', 'k'}));
    const auto failed = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(failed.ok());
    CHECK(psd::test::must(psd::read_binary_file(kept)).size() == 2);
}

TEST_CASE("moving a playback index is not a match") {
    const auto dir = psd::test::make_temp_dir("index_move");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto text_bytes = psd::test::must(psd::read_binary_file(disc.cue_path));
    std::string text(text_bytes.begin(), text_bytes.end());
    const auto index = text.rfind("INDEX 01 ");
    REQUIRE(index != std::string::npos);
    text.replace(index, std::string("INDEX 01 00:00:00").size(), "INDEX 01 " + msf(disc.data_sectors + 8));
    const auto moved = disc.cue_path.parent_path() / "moved.cue";
    psd::test::must(psd::write_binary_file(moved, std::vector<std::uint8_t>(text.begin(), text.end())));
    const auto report = psd::test::must(psd::verify_discs(disc.cue_path, moved, 4));
    CHECK_FALSE(report.match);
    CHECK(report.differing_sectors > 0);
    REQUIRE_FALSE(report.diffs.empty());
    CHECK(report.diffs.front().region == "cue");
}

TEST_CASE("equivalent cue text and a split file describe the same disc") {
    const auto dir = psd::test::make_temp_dir("cue_equiv");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto text_bytes = psd::test::must(psd::read_binary_file(disc.cue_path));
    std::string text(text_bytes.begin(), text_bytes.end());
    std::string formatted;
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (index + 3 < text.size() && text[index] == ' ' && text[index + 1] == '0' && text[index + 2] == '0' && text[index + 3] == ':') {
            formatted.push_back(' ');
            formatted.push_back('0');
            formatted.push_back(':');
            index += 3;
            continue;
        }
        formatted.push_back(text[index]);
    }
    const auto formatted_cue = disc.cue_path.parent_path() / "formatted.cue";
    psd::test::must(psd::write_binary_file(formatted_cue, std::vector<std::uint8_t>(formatted.begin(), formatted.end())));
    const auto format_report = psd::test::must(psd::verify_discs(disc.cue_path, formatted_cue, 4));
    CHECK(format_report.match);
    CHECK(format_report.differing_sectors == 0);
    CHECK(format_report.differing_bytes == 0);
    CHECK(format_report.sha256_original == format_report.sha256_rebuilt);

    const auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto data_bytes = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    const auto split = dir / "split";
    std::filesystem::create_directories(split);
    psd::test::must(psd::write_binary_file(split / "data.bin", std::vector<std::uint8_t>(image.begin(), image.begin() + static_cast<std::ptrdiff_t>(data_bytes))));
    psd::test::must(psd::write_binary_file(split / "audio.bin", std::vector<std::uint8_t>(image.begin() + static_cast<std::ptrdiff_t>(data_bytes), image.end())));
    const std::string split_text = "FILE \"data.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n"
                                   "FILE \"audio.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 00 00:00:00\n    INDEX 01 " +
                                   msf(disc.audio_pregap_sectors) + "\n";
    psd::test::must(psd::write_binary_file(split / "split.cue", std::vector<std::uint8_t>(split_text.begin(), split_text.end())));
    const auto split_report = psd::test::must(psd::verify_discs(disc.cue_path, split / "split.cue", 4));
    CHECK(split_report.match);
    CHECK(split_report.differing_bytes == 0);
    CHECK(split_report.sha256_original == split_report.sha256_rebuilt);

    auto coded = text;
    const auto index = coded.find("INDEX 01");
    REQUIRE(index != std::string::npos);
    coded.insert(index, "ISRC USABC2600001\n    ");
    const auto coded_cue = disc.cue_path.parent_path() / "isrc.cue";
    psd::test::must(psd::write_binary_file(coded_cue, std::vector<std::uint8_t>(coded.begin(), coded.end())));
    const auto isrc_report = psd::test::must(psd::verify_discs(disc.cue_path, coded_cue, 4));
    CHECK_FALSE(isrc_report.match);
    CHECK(isrc_report.differing_bytes == 0);
    CHECK(isrc_report.sha256_original == isrc_report.sha256_rebuilt);
    REQUIRE_FALSE(isrc_report.diffs.empty());
    CHECK(isrc_report.diffs.front().region == "cue");

    const auto out = dir / "isrc-out";
    psd::test::must(psd::extract_disc(coded_cue, out, {}));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "isrc-rebuilt"));
    const auto round = psd::test::must(psd::verify_discs(coded_cue, rebuilt, 4));
    CHECK(round.match);
    const auto rebuilt_cue = psd::test::must(psd::read_binary_file(rebuilt));
    const std::string rebuilt_text(rebuilt_cue.begin(), rebuilt_cue.end());
    CHECK(rebuilt_text.find("ISRC USABC2600001") != std::string::npos);
}

TEST_CASE("a one byte file prefix names that byte") {
    const auto dir = psd::test::make_temp_dir("prefix_byte");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto original = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto lead_sectors = 150U;
    std::vector<std::uint8_t> prefixed(static_cast<std::size_t>(lead_sectors) * psd::kRawSectorSize, static_cast<std::uint8_t>('O'));
    prefixed.insert(prefixed.end(), original.begin(), original.end());
    auto changed = prefixed;
    changed[0] = static_cast<std::uint8_t>('N');
    psd::test::must(psd::write_binary_file(dir / "left.bin", prefixed));
    psd::test::must(psd::write_binary_file(dir / "right.bin", changed));
    const auto data_at = msf(lead_sectors);
    const auto audio_index = msf(disc.data_sectors + lead_sectors);
    const auto audio_body = msf(disc.data_sectors + lead_sectors + disc.audio_pregap_sectors);
    const std::string left_text = "FILE \"left.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 " + data_at +
                                  "\n  TRACK 02 AUDIO\n    INDEX 00 " + audio_index + "\n    INDEX 01 " + audio_body + "\n";
    std::string right_text = left_text;
    const auto name = right_text.find("left.bin");
    REQUIRE(name != std::string::npos);
    right_text.replace(name, std::string("left.bin").size(), "right.bin");
    psd::test::must(psd::write_binary_file(dir / "left.cue", std::vector<std::uint8_t>(left_text.begin(), left_text.end())));
    psd::test::must(psd::write_binary_file(dir / "right.cue", std::vector<std::uint8_t>(right_text.begin(), right_text.end())));
    const auto report = psd::test::must(psd::verify_discs(dir / "left.cue", dir / "right.cue", 4));
    CHECK_FALSE(report.match);
    CHECK(report.differing_sectors == 1);
    CHECK(report.differing_bytes == 1);
    CHECK(report.sha256_original != report.sha256_rebuilt);
    REQUIRE_FALSE(report.diffs.empty());
    CHECK(report.diffs.front().region == "file_prefix");
    CHECK(report.diffs.front().byte_offset == 0);
    CHECK(report.diffs.front().expected == static_cast<std::uint8_t>('O'));
    CHECK(report.diffs.front().actual == static_cast<std::uint8_t>('N'));
}

TEST_CASE("an empty extent list does not wipe a rebuilt executable") {
    const auto dir = psd::test::make_temp_dir("empty_extent");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const auto built = psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto kept = built.parent_path() / "kept.bin";
    const auto before = psd::test::must(psd::sha256_file(kept));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool cleared = false;
    for (auto& file : manifest.files) {
        if (file.iso_path == "SLUS_009.99") {
            file.extents.clear();
            cleared = true;
        }
    }
    CHECK(cleared);
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto failed = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(failed.ok());
    CHECK(failed.message().find("no extents") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(kept)) == before);
}

TEST_CASE("system cnf stops at the first padding nul") {
    const auto dir = psd::test::make_temp_dir("cnf_nul");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto record = find_record(image, "SYSTEM.CNF;1");
    const auto lba = static_cast<std::uint32_t>(record / psd::kRawSectorSize);
    store_both(image, record + 10, static_cast<std::uint32_t>(disc.cnf_text.size() + 1));
    refresh_mode2(image, lba);
    const auto patched = dir / "patched";
    std::filesystem::create_directories(patched);
    std::filesystem::copy_file(disc.cue_path, patched / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(patched / disc.bin_path.filename(), image));
    const auto summary = psd::test::must(psd::extract_disc(patched / disc.cue_path.filename(), dir / "out", {}));
    CHECK(summary.boot_path == "SLUS_009.99");

    auto broken = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto boot = std::string(broken.begin(), broken.end()).find("BOOT =");
    REQUIRE(boot != std::string::npos);
    broken[boot] = static_cast<std::uint8_t>('X');
    const auto bad = dir / "bad";
    std::filesystem::create_directories(bad);
    std::filesystem::copy_file(disc.cue_path, bad / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(bad / disc.bin_path.filename(), broken));
    const auto rejected = psd::extract_disc(bad / disc.cue_path.filename(), dir / "rejected", {});
    CHECK_FALSE(rejected.ok());
    CHECK(rejected.message().find("BOOT") != std::string::npos);
    CHECK_FALSE(std::filesystem::exists(dir / "rejected" / "disc.json"));
}

TEST_CASE("extended attributes are not exported as the file") {
    const auto dir = psd::test::make_temp_dir("ext_attr");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    const auto record = find_record(iso, "F00;1");
    const auto lba = static_cast<std::uint32_t>(iso.size() / 2048U);
    iso[record + 1] = 1;
    store_both(iso, record + 2, lba);
    store_both(iso, record + 10, 3);
    iso.insert(iso.end(), 2048, static_cast<std::uint8_t>('X'));
    iso.insert(iso.end(), {'P', 'A', 'Y'});
    iso.resize(iso.size() + (2048U - 3U), 0);
    const auto path = dir / "attr.iso";
    psd::test::must(psd::write_binary_file(path, iso));
    psd::test::must(psd::extract_disc(path, dir / "out", {}));
    const auto file = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "NESTED" / "F00"));
    CHECK(std::string(file.begin(), file.end()) == "PAY");
}

TEST_CASE("an interleaved file exports its logical sectors") {
    const auto dir = psd::test::make_temp_dir("interleave");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    const auto record = find_record(iso, "F00;1");
    const auto lba = static_cast<std::uint32_t>(iso.size() / 2048U);
    store_both(iso, record + 2, lba);
    store_both(iso, record + 10, 4096);
    iso[record + 26] = 1;
    iso[record + 27] = 1;
    iso.insert(iso.end(), 2048, static_cast<std::uint8_t>('A'));
    iso.insert(iso.end(), 2048, static_cast<std::uint8_t>('B'));
    iso.insert(iso.end(), 2048, static_cast<std::uint8_t>('C'));
    const auto path = dir / "interleaved.iso";
    psd::test::must(psd::write_binary_file(path, iso));
    psd::test::must(psd::extract_disc(path, dir / "out", {}));
    const auto file = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "NESTED" / "F00"));
    REQUIRE(file.size() == 4096);
    CHECK(file[0] == static_cast<std::uint8_t>('A'));
    CHECK(file[2048] == static_cast<std::uint8_t>('C'));
    const auto rebuilt = psd::test::must(psd::build_disc(dir / "out" / "disc.json", dir / "rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(path, rebuilt, 4));
    CHECK(report.match);
}

TEST_CASE("a cd-da file past the data track is copied from the audio track") {
    const auto dir = psd::test::make_temp_dir("cdda");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto record = find_record(image, "MUSIC.XA;1");
    const auto directory_lba = static_cast<std::uint32_t>(record / psd::kRawSectorSize);
    const auto target = disc.data_sectors + disc.audio_pregap_sectors;
    store_both(image, record + 2, target);
    store_both(image, record + 10, psd::kRawSectorSize);
    const auto name_at = record + 33;
    const std::string name = "TRACK.DA;1";
    std::memcpy(image.data() + name_at, name.data(), name.size());
    image[record + 48] = 0x45;
    image[record + 49] = 0x55;
    refresh_mode2(image, directory_lba);
    const auto patched = dir / "patched";
    std::filesystem::create_directories(patched);
    std::filesystem::copy_file(disc.cue_path, patched / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(patched / disc.bin_path.filename(), image));
    const auto summary = psd::test::must(psd::inspect_disc(patched / disc.cue_path.filename(), false));
    CHECK(summary.volume_id == "PSDDISC");
    CHECK(summary.raw_files == 2);
    psd::test::must(psd::extract_disc(patched / disc.cue_path.filename(), dir / "out", {}));
    const auto file = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "TRACK.DA"));
    REQUIRE(file.size() == psd::kRawSectorSize);
    CHECK(file[0] == disc.audio_body_byte);
    const auto rebuilt = psd::test::must(psd::build_disc(dir / "out" / "disc.json", dir / "rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(patched / disc.cue_path.filename(), rebuilt, 8));
    CHECK(report.match);
    CHECK(report.differing_bytes == 0);
}

TEST_CASE("only a dirty directory sector is re-encoded") {
    const auto dir = psd::test::make_temp_dir("dirty_dir");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    const std::uint32_t flipped[] = {16, 17, 18, 19, 21};
    for (const auto lba : flipped) {
        image[(static_cast<std::size_t>(lba) * psd::kRawSectorSize) + 0x81CU] ^= 0x01U;
    }
    const auto patched = dir / "patched";
    std::filesystem::create_directories(patched);
    std::filesystem::copy_file(disc.cue_path, patched / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(patched / disc.bin_path.filename(), image));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(patched / disc.cue_path.filename(), out, {}));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    CHECK(psd::test::must(psd::sha256_file(patched / disc.bin_path.filename())) ==
          psd::test::must(psd::sha256_file(rebuilt.parent_path() / "rebuilt.bin")));

    psd::test::must(psd::write_binary_file(out / "files" / "NESTED" / "F39", std::vector<std::uint8_t>{'l', 'o', 'n', 'g', 'e', 'r'}));
    const auto grown = psd::test::must(psd::build_disc(out / "disc.json", dir / "grown"));
    const auto grown_bytes = psd::test::must(psd::read_binary_file(grown.parent_path() / "grown.bin"));
    const auto kept_at = static_cast<std::size_t>(disc.nested_lba) * psd::kRawSectorSize;
    const auto edited_at = static_cast<std::size_t>(disc.nested_lba + 1) * psd::kRawSectorSize;
    CHECK(std::memcmp(grown_bytes.data() + kept_at, image.data() + kept_at, psd::kRawSectorSize) == 0);
    CHECK(std::memcmp(grown_bytes.data() + edited_at, image.data() + edited_at, psd::kRawSectorSize) != 0);
}

TEST_CASE("a raw bin is labeled from its mode byte and a fractional schema is rejected") {
    const auto dir = psd::test::make_temp_dir("mode_schema");
    std::array<std::uint8_t, psd::kUserDataForm1Size> user{};
    const auto sector = psd::encode_mode1_sector(0, user);
    const auto bin = dir / "mode1.bin";
    psd::test::must(psd::write_binary_file(bin, std::vector<std::uint8_t>(sector.begin(), sector.end())));
    const auto opened = psd::test::must(psd::DiscImage::open(bin));
    REQUIRE(opened.tracks().size() == 1);
    CHECK(opened.tracks().front().cue.type == "MODE1/2352");

    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.iso_path, out, {}));
    auto json = psd::test::must(psd::read_binary_file(out / "disc.json"));
    std::string text(json.begin(), json.end());
    const auto version = text.find("\"schema_version\": 1");
    REQUIRE(version != std::string::npos);
    text.replace(version, std::string("\"schema_version\": 1").size(), "\"schema_version\": 1.5");
    psd::test::must(psd::write_binary_file(out / "disc.json", std::vector<std::uint8_t>(text.begin(), text.end())));
    const auto rejected = psd::load_manifest(out / "disc.json");
    CHECK_FALSE(rejected.ok());
}

TEST_CASE("different interleave maps are separate files") {
    const auto dir = psd::test::make_temp_dir("interleave_alias");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    const auto nested = find_record(iso, "F00;1");
    const auto record_size = iso[nested];
    REQUIRE(record_size >= 34);
    const auto lba = static_cast<std::uint32_t>(iso.size() / 2048U);
    std::vector<std::uint8_t> clone(iso.begin() + static_cast<std::ptrdiff_t>(nested),
                                    iso.begin() + static_cast<std::ptrdiff_t>(nested + record_size));
    clone[35] = static_cast<std::uint8_t>('1');
    store_both(clone, 2, lba);
    store_both(clone, 10, 4096);
    store_both(iso, nested + 2, lba);
    store_both(iso, nested + 10, 4096);
    iso[nested + 26] = 1;
    iso[nested + 27] = 1;
    const auto root = static_cast<std::size_t>(20) * 2048U;
    std::size_t at = root;
    while (at < root + 2048U && iso[at] != 0) {
        at += iso[at];
    }
    REQUIRE(at + record_size <= root + 2048U);
    for (std::size_t index = 0; index < record_size; ++index) {
        REQUIRE(iso[at + index] == 0);
    }
    std::memcpy(iso.data() + at, clone.data(), record_size);
    iso.insert(iso.end(), 2048, static_cast<std::uint8_t>('A'));
    iso.insert(iso.end(), 2048, static_cast<std::uint8_t>('B'));
    iso.insert(iso.end(), 2048, static_cast<std::uint8_t>('C'));
    store_both(iso, 16U * 2048U + 80U, static_cast<std::uint32_t>(iso.size() / 2048U));
    const auto path = dir / "shared.iso";
    psd::test::must(psd::write_binary_file(path, iso));
    psd::test::must(psd::extract_disc(path, dir / "out", {}));
    const auto contiguous = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "F01"));
    const auto interleaved = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "NESTED" / "F00"));
    REQUIRE(contiguous.size() == 4096);
    REQUIRE(interleaved.size() == 4096);
    CHECK(contiguous[0] == static_cast<std::uint8_t>('A'));
    CHECK(contiguous[2048] == static_cast<std::uint8_t>('B'));
    CHECK(interleaved[0] == static_cast<std::uint8_t>('A'));
    CHECK(interleaved[2048] == static_cast<std::uint8_t>('C'));
}

TEST_CASE("a generated pregap stays outside the audio file") {
    const auto dir = psd::test::make_temp_dir("generated_pregap");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto record = find_record(image, "MUSIC.XA;1");
    const auto directory_lba = static_cast<std::uint32_t>(record / psd::kRawSectorSize);
    store_both(image, record + 2, disc.data_sectors + 5);
    store_both(image, record + 10, psd::kRawSectorSize);
    const std::string name = "TRACK.DA;1";
    std::memcpy(image.data() + record + 33, name.data(), name.size());
    image[record + 48] = 0x45;
    image[record + 49] = 0x55;
    refresh_mode2(image, directory_lba);
    const auto layout = dir / "layout";
    std::filesystem::create_directories(layout);
    const auto data_bytes = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    psd::test::must(psd::write_binary_file(
        layout / "data.bin", std::vector<std::uint8_t>(image.begin(), image.begin() + static_cast<std::ptrdiff_t>(data_bytes))));
    std::vector<std::uint8_t> audio(20U * psd::kRawSectorSize);
    for (std::uint32_t sector = 0; sector < 20U; ++sector) {
        const auto fill = static_cast<std::uint8_t>(0x40U + sector);
        for (std::size_t index = 0; index < psd::kRawSectorSize; ++index) {
            audio[(static_cast<std::size_t>(sector) * psd::kRawSectorSize) + index] = fill;
        }
    }
    psd::test::must(psd::write_binary_file(layout / "audio.bin", audio));
    const std::string cue =
        "FILE \"data.bin\" BINARY\n"
        "  TRACK 01 MODE2/2352\n"
        "    INDEX 01 00:00:00\n"
        "FILE \"audio.bin\" BINARY\n"
        "  TRACK 02 AUDIO\n"
        "    PREGAP 00:00:05\n"
        "    INDEX 01 00:00:00\n";
    psd::test::must(psd::write_binary_file(layout / "disc.cue", std::vector<std::uint8_t>(cue.begin(), cue.end())));
    psd::test::must(psd::extract_disc(layout / "disc.cue", dir / "out", {}));
    const auto file = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "TRACK.DA"));
    REQUIRE(file.size() == psd::kRawSectorSize);
    CHECK(file[0] == 0x40);
    const auto rebuilt = psd::test::must(psd::build_disc(dir / "out" / "disc.json", dir / "rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(layout / "disc.cue", rebuilt, 4));
    CHECK(report.match);
}

TEST_CASE("a short audio span or a short raw extent is rejected") {
    const auto dir = psd::test::make_temp_dir("short_span");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto record = find_record(image, "MUSIC.XA;1");
    const auto directory_lba = static_cast<std::uint32_t>(record / psd::kRawSectorSize);
    store_both(image, record + 2, disc.data_sectors + disc.audio_pregap_sectors);
    store_both(image, record + 10, psd::kRawSectorSize);
    const std::string name = "TRACK.DA;1";
    std::memcpy(image.data() + record + 33, name.data(), name.size());
    image[record + 48] = 0x45;
    image[record + 49] = 0x55;
    refresh_mode2(image, directory_lba);
    const auto patched = dir / "patched";
    std::filesystem::create_directories(patched);
    std::filesystem::copy_file(disc.cue_path, patched / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(patched / disc.bin_path.filename(), image));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(patched / disc.cue_path.filename(), out, {}));
    const auto span = psd::test::must(psd::read_binary_file(out / "files" / "TRACK.DA"));
    psd::test::must(psd::write_binary_file(out / "files" / "TRACK.DA", {}));
    const auto kept = dir / "kept.bin";
    psd::test::must(psd::write_binary_file(kept, std::vector<std::uint8_t>{'o', 'k'}));
    const auto truncated = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(truncated.ok());
    CHECK(psd::test::must(psd::read_binary_file(kept)).size() == 2);
    psd::test::must(psd::write_binary_file(out / "files" / "TRACK.DA", span));

    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool movie = false;
    for (auto& file : manifest.files) {
        if (file.iso_path.find("MOVIE.STR") != std::string::npos && !file.extents.empty()) {
            file.extents.front().sector_count -= 1;
            movie = true;
        }
    }
    REQUIRE(movie);
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto stale = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(stale.ok());
    CHECK(psd::test::must(psd::read_binary_file(kept)).size() == 2);

    manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    for (auto& file : manifest.files) {
        if (file.iso_path.find("MOVIE.STR") != std::string::npos && !file.extents.empty()) {
            file.extents.front().sector_count += 1;
        }
    }
    manifest.total_data_sectors += 1;
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto bound = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(bound.ok());
    CHECK(psd::test::must(psd::read_binary_file(kept)).size() == 2);
}

TEST_CASE("the boot file is the version named by system cnf") {
    const auto dir = psd::test::make_temp_dir("boot_version");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    const auto root = static_cast<std::size_t>(20) * 2048U;
    std::size_t record = root;
    const std::string name = "SLUS_009.99;1";
    while (record < root + 2048U && iso[record] != 0) {
        const auto length = iso[record + 32];
        if (std::string(iso.begin() + static_cast<std::ptrdiff_t>(record + 33),
                        iso.begin() + static_cast<std::ptrdiff_t>(record + 33 + length)) == name) {
            break;
        }
        record += iso[record];
    }
    REQUIRE(record + iso[record] <= root + 2048U);
    const auto size = iso[record];
    REQUIRE(size >= 34);
    for (std::size_t index = root + 2048U - size; index < root + 2048U; ++index) {
        REQUIRE(iso[index] == 0);
    }
    iso.insert(iso.begin() + static_cast<std::ptrdiff_t>(record + size), iso.begin() + static_cast<std::ptrdiff_t>(record),
               iso.begin() + static_cast<std::ptrdiff_t>(record + size));
    iso.erase(iso.begin() + static_cast<std::ptrdiff_t>(root + 2048U),
              iso.begin() + static_cast<std::ptrdiff_t>(root + 2048U + size));
    iso[record + 33 + std::string("SLUS_009.99;").size()] = static_cast<std::uint8_t>('2');
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    store_both(iso, record + 2, extent);
    const auto kept = record + size;
    const auto old_lba = static_cast<std::uint32_t>(iso[kept + 2]) | (static_cast<std::uint32_t>(iso[kept + 3]) << 8) |
                         (static_cast<std::uint32_t>(iso[kept + 4]) << 16) | (static_cast<std::uint32_t>(iso[kept + 5]) << 24);
    const auto data_length = static_cast<std::uint32_t>(iso[kept + 10]) | (static_cast<std::uint32_t>(iso[kept + 11]) << 8) |
                             (static_cast<std::uint32_t>(iso[kept + 12]) << 16) | (static_cast<std::uint32_t>(iso[kept + 13]) << 24);
    auto clone = std::vector<std::uint8_t>(iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048,
                                           iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048 + data_length);
    clone[0x10] = 0x00;
    clone[0x11] = 0x01;
    clone[0x12] = 0x01;
    clone[0x13] = 0x80;
    const auto padded = ((clone.size() + 2047U) / 2048U) * 2048U;
    clone.resize(padded);
    iso.insert(iso.end(), clone.begin(), clone.end());
    store_both(iso, 16U * 2048U + 80U, static_cast<std::uint32_t>(iso.size() / 2048U));
    const auto patched = dir / "versions.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.exe.initial_pc == 0x80012340U);

    psd::ExtractOptions options;
    options.emit_splat = true;
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(patched, out, options));
    const auto yaml = psd::test::must(psd::read_binary_file(out / "splat.yaml"));
    const std::string text(yaml.begin(), yaml.end());
    const auto target = text.find("target_path:");
    REQUIRE(target != std::string::npos);
    const auto line_end = text.find('\n', target);
    const auto line = text.substr(target, line_end - target);
    CHECK(line.find("SLUS_009.99;1") != std::string::npos);
    const auto host = psd::test::must(psd::read_binary_file(out / "files" / "SLUS_009.99;1"));
    CHECK(host[0x10] == 0x40);
    CHECK(host[0x13] == 0x80);
}

std::uint32_t little_endian(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1]) << 8) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 16) | (static_cast<std::uint32_t>(bytes[offset + 3]) << 24);
}

bool record_named(const std::vector<std::uint8_t>& record, const std::string& name) {
    return record.size() >= 33U + name.size() && record[32] == name.size() &&
           std::memcmp(record.data() + 33, name.data(), name.size()) == 0;
}

std::vector<std::uint8_t> audio_sectors(std::uint32_t count, std::uint8_t first) {
    std::vector<std::uint8_t> audio(static_cast<std::size_t>(count) * psd::kRawSectorSize);
    for (std::uint32_t sector = 0; sector < count; ++sector) {
        const auto fill = static_cast<std::uint8_t>(first + sector);
        const auto at = static_cast<std::ptrdiff_t>(static_cast<std::size_t>(sector) * psd::kRawSectorSize);
        std::fill(audio.begin() + at, audio.begin() + at + static_cast<std::ptrdiff_t>(psd::kRawSectorSize), fill);
    }
    return audio;
}

void retarget_music(std::vector<std::uint8_t>& image, std::uint32_t lba) {
    const auto record = find_record(image, "MUSIC.XA;1");
    const auto directory_lba = static_cast<std::uint32_t>(record / psd::kRawSectorSize);
    store_both(image, record + 2, lba);
    store_both(image, record + 10, psd::kRawSectorSize);
    const std::string name = "TRACK.DA;1";
    std::memcpy(image.data() + record + 33, name.data(), name.size());
    image[record + 48] = 0x45;
    image[record + 49] = 0x55;
    refresh_mode2(image, directory_lba);
}

TEST_CASE("a data-track postgap is not stored in the following audio file") {
    const auto dir = psd::test::make_temp_dir("data_postgap");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    retarget_music(image, disc.data_sectors + 5);
    const auto layout = dir / "layout";
    std::filesystem::create_directories(layout);
    const auto data_bytes = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    psd::test::must(psd::write_binary_file(
        layout / "data.bin", std::vector<std::uint8_t>(image.begin(), image.begin() + static_cast<std::ptrdiff_t>(data_bytes))));
    psd::test::must(psd::write_binary_file(layout / "audio.bin", audio_sectors(20, 0x40)));
    const std::string cue =
        "FILE \"data.bin\" BINARY\n"
        "  TRACK 01 MODE2/2352\n"
        "    INDEX 01 00:00:00\n"
        "    POSTGAP 00:00:05\n"
        "FILE \"audio.bin\" BINARY\n"
        "  TRACK 02 AUDIO\n"
        "    INDEX 01 00:00:00\n";
    psd::test::must(psd::write_binary_file(layout / "disc.cue", std::vector<std::uint8_t>(cue.begin(), cue.end())));
    psd::test::must(psd::extract_disc(layout / "disc.cue", dir / "out", {}));
    const auto file = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "TRACK.DA"));
    REQUIRE(file.size() == psd::kRawSectorSize);
    CHECK(file[0] == 0x40);
    const auto manifest = psd::test::must(psd::load_manifest(dir / "out" / "disc.json"));
    bool found = false;
    for (const auto& entry : manifest.files) {
        if (entry.iso_path.find("TRACK.DA") != std::string::npos) {
            CHECK(entry.span_offset == 0);
            found = true;
        }
    }
    CHECK(found);
    const auto rebuilt = psd::test::must(psd::build_disc(dir / "out" / "disc.json", dir / "rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(layout / "disc.cue", rebuilt, 4));
    CHECK(report.match);
}

TEST_CASE("audio listed before the data track does not steal a later file") {
    const auto dir = psd::test::make_temp_dir("leading_audio");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    retarget_music(image, disc.data_sectors + 5);
    const auto layout = dir / "layout";
    std::filesystem::create_directories(layout);
    const auto data_bytes = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    psd::test::must(psd::write_binary_file(
        layout / "data.bin", std::vector<std::uint8_t>(image.begin(), image.begin() + static_cast<std::ptrdiff_t>(data_bytes))));
    psd::test::must(psd::write_binary_file(layout / "lead.bin", audio_sectors(7, 0x99)));
    psd::test::must(psd::write_binary_file(layout / "audio.bin", audio_sectors(20, 0x40)));
    const std::string cue =
        "FILE \"lead.bin\" BINARY\n"
        "  TRACK 01 AUDIO\n"
        "    INDEX 01 00:00:00\n"
        "FILE \"data.bin\" BINARY\n"
        "  TRACK 02 MODE2/2352\n"
        "    INDEX 01 00:00:00\n"
        "FILE \"audio.bin\" BINARY\n"
        "  TRACK 03 AUDIO\n"
        "    PREGAP 00:00:05\n"
        "    INDEX 01 00:00:00\n";
    psd::test::must(psd::write_binary_file(layout / "disc.cue", std::vector<std::uint8_t>(cue.begin(), cue.end())));
    psd::test::must(psd::extract_disc(layout / "disc.cue", dir / "out", {}));
    const auto file = psd::test::must(psd::read_binary_file(dir / "out" / "files" / "TRACK.DA"));
    REQUIRE(file.size() == psd::kRawSectorSize);
    CHECK(file[0] == 0x40);
    const auto manifest = psd::test::must(psd::load_manifest(dir / "out" / "disc.json"));
    bool found = false;
    for (const auto& entry : manifest.files) {
        if (entry.iso_path.find("TRACK.DA") != std::string::npos) {
            CHECK(entry.span_track == 3);
            found = true;
        }
    }
    CHECK(found);
}

TEST_CASE("cue flags match by token rather than source order") {
    const auto dir = psd::test::make_temp_dir("flag_order");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto cue_bytes = psd::test::must(psd::read_binary_file(disc.cue_path));
    std::string text(cue_bytes.begin(), cue_bytes.end());
    const auto track = text.find("TRACK 02");
    REQUIRE(track != std::string::npos);
    const auto line = text.find('\n', track);
    REQUIRE(line != std::string::npos);
    auto first = text;
    first.insert(line + 1, "    FLAGS DCP PRE\n");
    auto second = text;
    second.insert(line + 1, "    FLAGS PRE DCP\n");
    auto third = text;
    third.insert(line + 1, "    FLAGS DCP\n");
    const auto parent = disc.cue_path.parent_path();
    psd::test::must(psd::write_binary_file(parent / "first.cue", std::vector<std::uint8_t>(first.begin(), first.end())));
    psd::test::must(psd::write_binary_file(parent / "second.cue", std::vector<std::uint8_t>(second.begin(), second.end())));
    psd::test::must(psd::write_binary_file(parent / "third.cue", std::vector<std::uint8_t>(third.begin(), third.end())));
    const auto same = psd::test::must(psd::verify_discs(parent / "first.cue", parent / "second.cue", 4));
    CHECK(same.match);
    CHECK(same.differing_bytes == 0);
    CHECK(same.sha256_original == same.sha256_rebuilt);
    const auto different = psd::test::must(psd::verify_discs(parent / "first.cue", parent / "third.cue", 4));
    CHECK_FALSE(different.match);
    auto repeated = text;
    repeated.insert(line + 1, "    FLAGS DCP DCP PRE\n");
    psd::test::must(psd::write_binary_file(parent / "repeated.cue", std::vector<std::uint8_t>(repeated.begin(), repeated.end())));
    const auto redundant = psd::test::must(psd::verify_discs(parent / "first.cue", parent / "repeated.cue", 4));
    CHECK(redundant.match);
    CHECK(redundant.differing_bytes == 0);
}

std::uint32_t root_lba(const std::vector<std::uint8_t>& iso) {
    return little_endian(iso, 16U * 2048U + 156U + 2U);
}

void append_sectors(std::vector<std::uint8_t>& iso, std::vector<std::uint8_t> payload) {
    const auto padded = ((payload.size() + 2047U) / 2048U) * 2048U;
    payload.resize(padded);
    iso.insert(iso.end(), payload.begin(), payload.end());
    store_both(iso, 16U * 2048U + 80U, static_cast<std::uint32_t>(iso.size() / 2048U));
}

std::string target_from_splat(const std::filesystem::path& yaml_path) {
    const auto yaml = psd::test::must(psd::read_binary_file(yaml_path));
    const std::string text(yaml.begin(), yaml.end());
    const std::string marker = "target_path: ";
    const auto at = text.find(marker);
    REQUIRE(at != std::string::npos);
    auto end = text.find('\n', at);
    if (end == std::string::npos) {
        end = text.size();
    }
    auto path = text.substr(at + marker.size(), end - (at + marker.size()));
    if (!path.empty() && path.back() == '\r') {
        path.pop_back();
    }
    return path;
}

TEST_CASE("a missing SYSTEM.CNF prefers version 1 over an earlier copy") {
    const auto dir = psd::test::make_temp_dir("psx_fallback");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t slus = records.size();
    std::size_t cnf = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SLUS_009.99;1")) {
            slus = index;
        }
        if (record_named(records[index], "SYSTEM.CNF;1")) {
            cnf = index;
        }
    }
    REQUIRE(slus < records.size());
    REQUIRE(cnf < records.size());
    const auto old_lba = little_endian(records[slus], 2);
    const auto length = little_endian(records[slus], 10);
    auto payload = std::vector<std::uint8_t>(iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048,
                                             iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048 + length);
    payload[0x10] = 0x00;
    payload[0x11] = 0x01;
    payload[0x12] = 0x01;
    payload[0x13] = 0x80;
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    append_sectors(iso, payload);
    records.erase(records.begin() + static_cast<std::ptrdiff_t>(cnf));
    if (cnf < slus) {
        --slus;
    }
    records[slus] = renamed_record(records[slus], "PSX.EXE;1");
    auto early = renamed_record(records[slus], "PSX.EXE;2");
    store_both(early, 2, extent);
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(slus), std::move(early));
    write_records(iso, root_lba(iso), records);
    const auto patched = dir / "fallback.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.exe.initial_pc == 0x80012340U);

    psd::ExtractOptions options;
    options.emit_splat = true;
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(patched, out, options));
    const auto relative = target_from_splat(out / "splat.yaml");
    const auto host = psd::test::must(psd::read_binary_file(out / relative));
    CHECK(host[0x10] == 0x40);
    CHECK(host[0x13] == 0x80);
}

TEST_CASE("an associated file does not replace the boot executable") {
    const auto dir = psd::test::make_temp_dir("associated_boot");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t slus = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SLUS_009.99;1")) {
            slus = index;
        }
    }
    REQUIRE(slus < records.size());
    const auto old_lba = little_endian(records[slus], 2);
    const auto length = little_endian(records[slus], 10);
    auto payload = std::vector<std::uint8_t>(iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048,
                                             iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048 + length);
    payload[0x10] = 0x00;
    payload[0x11] = 0x01;
    payload[0x12] = 0x01;
    payload[0x13] = 0x80;
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    append_sectors(iso, payload);
    auto early = records[slus];
    early[25] = static_cast<std::uint8_t>(early[25] | 0x04U);
    store_both(early, 2, extent);
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(slus), std::move(early));
    write_records(iso, root_lba(iso), records);
    const auto patched = dir / "associated.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.exe.initial_pc == 0x80012340U);

    psd::ExtractOptions options;
    options.emit_splat = true;
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(patched, out, options));
    const auto host = psd::test::must(psd::read_binary_file(out / target_from_splat(out / "splat.yaml")));
    CHECK(host[0x10] == 0x40);
    CHECK(host[0x13] == 0x80);
}

TEST_CASE("the whole root SYSTEM.CNF is read before an extract writes files") {
    const auto dir = psd::test::make_temp_dir("cnf_extents");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t cnf = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SYSTEM.CNF;1")) {
            cnf = index;
        }
    }
    REQUIRE(cnf < records.size());
    const auto old_lba = little_endian(records[cnf], 2);
    const auto length = little_endian(records[cnf], 10);
    const std::string text(iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048,
                           iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048 + length);
    const auto first_lba = static_cast<std::uint32_t>(iso.size() / 2048U);
    records[cnf][25] = static_cast<std::uint8_t>(records[cnf][25] | 0x80U);
    store_both(records[cnf], 2, first_lba);
    store_both(records[cnf], 10, 2048);
    auto second = records[cnf];
    second[25] = static_cast<std::uint8_t>(second[25] & ~0x80U);
    store_both(second, 2, first_lba + 1U);
    store_both(second, 10, static_cast<std::uint32_t>(text.size()));
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(cnf + 1U), second);
    write_records(iso, root_lba(iso), records);
    std::vector<std::uint8_t> blank(2048, static_cast<std::uint8_t>(' '));
    blank.back() = static_cast<std::uint8_t>('\n');
    append_sectors(iso, blank);
    append_sectors(iso, std::vector<std::uint8_t>(text.begin(), text.end()));
    const auto patched = dir / "split.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.has_exe);
    CHECK(summary.exe.initial_pc == 0x80012340U);
    psd::test::must(psd::extract_disc(patched, dir / "out", {}));
    const auto manifest = psd::test::must(psd::load_manifest(dir / "out" / "disc.json"));
    CHECK(manifest.boot.exe.initial_pc == 0x80012340U);
}

TEST_CASE("a bad later SYSTEM.CNF extent does not replace existing files") {
    const auto dir = psd::test::make_temp_dir("cnf_late");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t cnf = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SYSTEM.CNF;1")) {
            cnf = index;
        }
    }
    REQUIRE(cnf < records.size());
    records[cnf][25] = static_cast<std::uint8_t>(records[cnf][25] | 0x80U);
    auto second = records[cnf];
    second[25] = static_cast<std::uint8_t>(second[25] & ~0x80U);
    const std::string bad = "TCB = zz\n";
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    store_both(second, 2, extent);
    store_both(second, 10, static_cast<std::uint32_t>(bad.size()));
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(cnf + 1U), second);
    write_records(iso, root_lba(iso), records);
    append_sectors(iso, std::vector<std::uint8_t>(bad.begin(), bad.end()));
    const auto patched = dir / "late.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto out = dir / "out";
    std::filesystem::create_directories(out / "files");
    const std::vector<std::uint8_t> marker{'k', 'e', 'e', 'p'};
    psd::test::must(psd::write_binary_file(out / "files" / "README.TXT", marker));
    const auto extracted = psd::extract_disc(patched, out, {});
    CHECK_FALSE(extracted.ok());
    CHECK(psd::test::must(psd::read_binary_file(out / "files" / "README.TXT")) == marker);
    CHECK_FALSE(std::filesystem::exists(out / "disc.json"));
}

TEST_CASE("a nested SYSTEM.CNF does not replace the root executable") {
    const auto dir = psd::test::make_temp_dir("nested_cnf");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    bool renamed_boot = false;
    bool renamed_config = false;
    for (auto& record : records) {
        if (record_named(record, "SLUS_009.99;1")) {
            record = renamed_record(record, "PSX.EXE;1");
            renamed_boot = true;
        } else if (record_named(record, "SYSTEM.CNF;1")) {
            record = renamed_record(record, "NOTE;1");
            renamed_config = true;
        }
    }
    REQUIRE(renamed_boot);
    REQUIRE(renamed_config);
    write_records(iso, root_lba(iso), records);
    const auto nested = find_record(iso, "F00;1");
    const auto sector = static_cast<std::uint32_t>(nested / 2048U);
    auto nested_records = directory_records(iso, sector);
    bool renamed_nested = false;
    for (auto& record : nested_records) {
        if (record_named(record, "F00;1")) {
            record = renamed_record(record, "SYSTEM.CNF;1");
            renamed_nested = true;
        }
    }
    REQUIRE(renamed_nested);
    write_records(iso, sector, nested_records);
    const auto patched = dir / "nested.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.boot_path == "PSX.EXE");
    CHECK(summary.has_exe);
    CHECK(summary.exe.initial_pc == 0x80012340U);
    psd::test::must(psd::extract_disc(patched, dir / "out", {}));
}

TEST_CASE("an existing temporary neighbor is not reused") {
    const auto dir = psd::test::make_temp_dir("temp_neighbor");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.iso_path, out, {}));
    const std::vector<std::uint8_t> marker{'t', 'e', 'm', 'p'};
    psd::test::must(psd::write_binary_file(out / "disc.json.psd-tmp", marker));
    psd::test::must(psd::extract_disc(disc.iso_path, out, {}));
    CHECK(psd::test::must(psd::read_binary_file(out / "disc.json.psd-tmp")) == marker);

    const std::vector<std::uint8_t> bin_marker{'b', 'i', 'n'};
    const std::vector<std::uint8_t> cue_marker{'c', 'u', 'e'};
    psd::test::must(psd::write_binary_file(dir / "kept.bin.psd-tmp", bin_marker));
    psd::test::must(psd::write_binary_file(dir / "kept.cue.psd-tmp", cue_marker));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    CHECK(psd::test::must(psd::read_binary_file(dir / "kept.bin.psd-tmp")) == bin_marker);
    CHECK(psd::test::must(psd::read_binary_file(dir / "kept.cue.psd-tmp")) == cue_marker);
}

TEST_CASE("a directory is not replaced by a rebuilt image") {
    const auto dir = psd::test::make_temp_dir("directory_dest");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    std::filesystem::create_directories(dir / "blocked.cue");
    const std::vector<std::uint8_t> marker{'s', 't', 'a', 'y'};
    psd::test::must(psd::write_binary_file(dir / "blocked.cue" / "keep.txt", marker));
    const auto built = psd::build_disc(out / "disc.json", dir / "blocked");
    CHECK_FALSE(built.ok());
    CHECK(std::filesystem::is_directory(dir / "blocked.cue"));
    CHECK(psd::test::must(psd::read_binary_file(dir / "blocked.cue" / "keep.txt")) == marker);
}

TEST_CASE("a missing data sector is rejected before an image is replaced") {
    const auto dir = psd::test::make_temp_dir("missing_sector");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool removed = false;
    for (auto gap = manifest.gaps.begin(); gap != manifest.gaps.end(); ++gap) {
        if (gap->kind == "raw_blob") {
            manifest.gaps.erase(gap);
            removed = true;
            break;
        }
    }
    REQUIRE(removed);
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const std::vector<std::uint8_t> marker{'o', 'k'};
    psd::test::must(psd::write_binary_file(dir / "kept.bin", marker));
    const auto built = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(built.ok());
    CHECK(psd::test::must(psd::read_binary_file(dir / "kept.bin")) == marker);
}

TEST_CASE("a one-track cooked image with a stored pregap stays a cue") {
    const auto dir = psd::test::make_temp_dir("legacy_pregap");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    std::vector<std::uint8_t> cooked(5U * 2048U, 0);
    cooked.insert(cooked.end(), iso.begin(), iso.end());
    const auto layout = dir / "layout";
    std::filesystem::create_directories(layout);
    psd::test::must(psd::write_binary_file(layout / "data.bin", cooked));
    const std::string cue =
        "FILE \"data.bin\" BINARY\n"
        "  TRACK 01 MODE1/2048\n"
        "    INDEX 00 00:00:00\n"
        "    INDEX 01 00:00:05\n";
    psd::test::must(psd::write_binary_file(layout / "disc.cue", std::vector<std::uint8_t>(cue.begin(), cue.end())));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(layout / "disc.cue", out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    manifest.source_format = "iso_2048";
    manifest.catalog.clear();
    for (auto& track : manifest.tracks) {
        track.file_lead_bytes = 0;
        track.file_lead_file.clear();
        track.flags.clear();
        track.isrc.clear();
        track.extra_indexes.clear();
    }
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    CHECK(rebuilt.extension() == ".cue");
    const auto summary = psd::test::must(psd::inspect_disc(rebuilt, false));
    CHECK(summary.volume_id == "PSDDISC");
}

TEST_CASE("a rebuild does not replace an extracted file with its cue") {
    const auto dir = psd::test::make_temp_dir("cue_input");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    std::string previous;
    for (auto& file : manifest.files) {
        if (file.iso_path == "README.TXT") {
            previous = file.host_path;
            file.host_path = "files/SCORE.cue";
        }
    }
    REQUIRE_FALSE(previous.empty());
    for (auto& file : manifest.files) {
        if (file.alias_of == previous) {
            file.alias_of = "files/SCORE.cue";
        }
    }
    std::filesystem::rename(out / previous, out / "files" / "SCORE.cue");
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto marker = psd::test::must(psd::read_binary_file(out / "files" / "SCORE.cue"));
    const auto built = psd::build_disc(out / "disc.json", out / "files" / "SCORE");
    CHECK_FALSE(built.ok());
    CHECK(psd::test::must(psd::read_binary_file(out / "files" / "SCORE.cue")) == marker);
}

TEST_CASE("a gap cannot overwrite a file and an alias must match its file") {
    const auto dir = psd::test::make_temp_dir("consistent_write");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    std::uint32_t exe_lba = 0;
    for (const auto& file : manifest.files) {
        if (file.iso_path.find("SLUS") != std::string::npos) {
            exe_lba = file.lba;
        }
    }
    REQUIRE(exe_lba != 0);
    auto overlapped = manifest;
    overlapped.gaps.push_back(overlapped.gaps.front());
    overlapped.gaps.back().start_lba = exe_lba;
    overlapped.gaps.back().count = 1;
    overlapped.gaps.back().file.clear();
    psd::test::must(psd::save_manifest(overlapped, out / "overlap.json"));
    const std::vector<std::uint8_t> marker{'o', 'k'};
    psd::test::must(psd::write_binary_file(dir / "kept.bin", marker));
    CHECK_FALSE(psd::build_disc(out / "overlap.json", dir / "kept").ok());
    CHECK(psd::test::must(psd::read_binary_file(dir / "kept.bin")) == marker);

    auto aliased = manifest;
    bool moved = false;
    std::uint32_t gap_lba = 0;
    for (auto gap = aliased.gaps.begin(); gap != aliased.gaps.end(); ++gap) {
        if (gap->kind == "raw_blob") {
            gap_lba = gap->start_lba;
            aliased.gaps.erase(gap);
            moved = true;
            break;
        }
    }
    REQUIRE(moved);
    for (auto& file : aliased.files) {
        if (!file.alias_of.empty() && !file.extents.empty()) {
            file.extents.front().lba = gap_lba;
            file.lba = gap_lba;
        }
    }
    psd::test::must(psd::save_manifest(aliased, out / "alias.json"));
    CHECK_FALSE(psd::build_disc(out / "alias.json", dir / "kept").ok());
    CHECK(psd::test::must(psd::read_binary_file(dir / "kept.bin")) == marker);
}

TEST_CASE("the root SYSTEM.CNF version 1 is preferred") {
    const auto dir = psd::test::make_temp_dir("cnf_version");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t cnf = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SYSTEM.CNF;1")) {
            cnf = index;
        }
    }
    REQUIRE(cnf < records.size());
    auto alternate = renamed_record(records[cnf], "SYSTEM.CNF;2");
    const std::string text = "BOOT = cdrom:\\README.TXT;1\n";
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    store_both(alternate, 2, extent);
    store_both(alternate, 10, static_cast<std::uint32_t>(text.size()));
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(cnf), alternate);
    write_records(iso, root_lba(iso), records);
    append_sectors(iso, std::vector<std::uint8_t>(text.begin(), text.end()));
    const auto patched = dir / "configs.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.boot_path == "SLUS_009.99");
    CHECK(summary.has_exe);
    CHECK(summary.exe.initial_pc == 0x80012340U);
}

TEST_CASE("an associated file can share a version with the ordinary executable") {
    const auto dir = psd::test::make_temp_dir("associated_version");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t slus = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SLUS_009.99;1")) {
            slus = index;
        }
    }
    REQUIRE(slus < records.size());
    const auto old_lba = little_endian(records[slus], 2);
    const auto length = little_endian(records[slus], 10);
    auto payload = std::vector<std::uint8_t>(iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048,
                                             iso.begin() + static_cast<std::ptrdiff_t>(old_lba) * 2048 + length);
    payload[0x10] = 0x00;
    payload[0x11] = 0x01;
    payload[0x12] = 0x01;
    payload[0x13] = 0x80;
    auto early = renamed_record(records[slus], "SLUS_009.99;2");
    store_both(early, 2, static_cast<std::uint32_t>(iso.size() / 2048U));
    append_sectors(iso, payload);
    const std::string associated_text = "associated resource";
    auto associated = records[slus];
    associated[25] = static_cast<std::uint8_t>(associated[25] | 0x04U);
    store_both(associated, 2, static_cast<std::uint32_t>(iso.size() / 2048U));
    store_both(associated, 10, static_cast<std::uint32_t>(associated_text.size()));
    append_sectors(iso, std::vector<std::uint8_t>(associated_text.begin(), associated_text.end()));
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(slus), associated);
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(slus), std::move(early));
    write_records(iso, root_lba(iso), records);
    const auto patched = dir / "shared.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.exe.initial_pc == 0x80012340U);
    psd::ExtractOptions options;
    options.emit_splat = true;
    const auto extracted = dir / "out";
    psd::test::must(psd::extract_disc(patched, extracted, options));
    const auto host = psd::test::must(psd::read_binary_file(extracted / target_from_splat(extracted / "splat.yaml")));
    CHECK(host[0x10] == 0x40);
    CHECK(host[0x13] == 0x80);
}

TEST_CASE("a manifest directory is left untouched") {
    const auto dir = psd::test::make_temp_dir("manifest_directory");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto manifest_dir = dir / "out" / "disc.json";
    std::filesystem::create_directories(manifest_dir);
    const std::vector<std::uint8_t> marker{'k', 'e', 'e', 'p'};
    psd::test::must(psd::write_binary_file(manifest_dir / "notes.txt", marker));
    const auto extracted = psd::extract_disc(disc.cue_path, dir / "out", {});
    CHECK_FALSE(extracted.ok());
    CHECK(std::filesystem::is_directory(manifest_dir));
    CHECK(psd::test::must(psd::read_binary_file(manifest_dir / "notes.txt")) == marker);
}

TEST_CASE("a failed rebuild removes its temporary image") {
    const auto dir = psd::test::make_temp_dir("temp_cleanup");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const auto system = out / "system_area.bin";
    auto bytes = psd::test::must(psd::read_binary_file(system));
    REQUIRE_FALSE(bytes.empty());
    bytes.pop_back();
    psd::test::must(psd::write_binary_file(system, bytes));
    CHECK_FALSE(psd::build_disc(out / "disc.json", dir / "retry").ok());
    CHECK_FALSE(psd::build_disc(out / "disc.json", dir / "retry").ok());
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        CHECK(entry.path().filename().string().find("psd-tmp") == std::string::npos);
    }
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto occupied = dir / "full.bin";
        occupied += attempt == 0U ? ".psd-tmp" : (".psd-tmp-" + std::to_string(attempt));
        psd::test::must(psd::write_binary_file(occupied, std::vector<std::uint8_t>{'k'}));
    }
    const auto sentinel = dir / "full.bin.psd-tmp-last";
    psd::test::must(psd::write_binary_file(sentinel, std::vector<std::uint8_t>{'Z'}));
    CHECK_FALSE(psd::build_disc(out / "disc.json", dir / "full").ok());
    CHECK(psd::test::must(psd::read_binary_file(sentinel)) == std::vector<std::uint8_t>{'Z'});
    CHECK(psd::test::must(psd::read_binary_file(dir / "full.bin.psd-tmp")) == std::vector<std::uint8_t>{'k'});
}

TEST_CASE("extract does not overwrite the image it is reading") {
    const auto dir = psd::test::make_temp_dir("source_guard");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto source_hash = psd::test::must(psd::sha256_file(disc.bin_path));
    const auto source_size = std::filesystem::file_size(disc.bin_path);
    const auto copied = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto same = dir / "same";
    std::filesystem::create_directories(same);
    const auto image = same / "system_area.bin";
    psd::test::must(psd::write_binary_file(image, copied));
    auto cue_bytes = psd::test::must(psd::read_binary_file(disc.cue_path));
    std::string cue_text(cue_bytes.begin(), cue_bytes.end());
    const auto name_at = cue_text.find("disc.bin");
    REQUIRE(name_at != std::string::npos);
    cue_text.replace(name_at, std::string("disc.bin").size(), "system_area.bin");
    psd::test::must(psd::write_binary_file(same / "disc.cue", std::vector<std::uint8_t>(cue_text.begin(), cue_text.end())));
    const auto before_hash = psd::test::must(psd::sha256_file(image));
    const auto before_size = std::filesystem::file_size(image);
    const auto extracted = psd::extract_disc(same / "disc.cue", same, {});
    CHECK_FALSE(extracted.ok());
    CHECK(extracted.message().find("refusing to overwrite input") != std::string::npos);
    CHECK(std::filesystem::file_size(image) == before_size);
    CHECK(psd::test::must(psd::sha256_file(image)) == before_hash);
    CHECK_FALSE(std::filesystem::exists(same / "disc.json"));
    CHECK_FALSE(std::filesystem::exists(same / "files"));

    psd::test::must(psd::extract_disc(disc.cue_path, dir / "out", {}));
    CHECK(std::filesystem::file_size(disc.bin_path) == source_size);
    CHECK(psd::test::must(psd::sha256_file(disc.bin_path)) == source_hash);
}

TEST_CASE("a failed extract keeps the previous files") {
    const auto dir = psd::test::make_temp_dir("extract_reserve");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const std::string edited = "pending edit\n";
    psd::test::must(psd::write_binary_file(out / "files" / "README.TXT", std::vector<std::uint8_t>(edited.begin(), edited.end())));
    const auto manifest_hash = psd::test::must(psd::sha256_file(out / "disc.json"));
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto occupied = out / "disc.json";
        occupied += attempt == 0U ? std::string(".psd-tmp") : (std::string(".psd-tmp-") + std::to_string(attempt));
        psd::test::must(psd::write_binary_file(occupied, std::vector<std::uint8_t>{'k'}));
    }
    const auto blocked = psd::extract_disc(disc.cue_path, out, {});
    CHECK_FALSE(blocked.ok());
    const auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    CHECK(std::string(readme.begin(), readme.end()) == edited);
    CHECK(psd::test::must(psd::sha256_file(out / "disc.json")) == manifest_hash);

    std::filesystem::remove(out / "disc.json.psd-tmp");
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto occupied = out / (attempt == 0U ? std::string(".psd-backup") : (std::string(".psd-backup-") + std::to_string(attempt)));
        psd::test::must(psd::write_binary_file(occupied, std::vector<std::uint8_t>{'b'}));
    }
    const auto backups_full = psd::extract_disc(disc.cue_path, out, {});
    CHECK_FALSE(backups_full.ok());
    const auto still = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    CHECK(std::string(still.begin(), still.end()) == edited);
    CHECK(psd::test::must(psd::sha256_file(out / "disc.json")) == manifest_hash);
    CHECK(psd::test::must(psd::read_binary_file(out / ".psd-backup")) == std::vector<std::uint8_t>{'b'});
}

TEST_CASE("a failed publish restores every output it replaced") {
    const auto dir = psd::test::make_temp_dir("publish_rollback");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "release"));
    const auto bin = dir / "release.bin";
    const auto cue = dir / "release.cue";
    const auto before_bin = psd::test::must(psd::sha256_file(bin));
    const auto before_cue = psd::test::must(psd::read_binary_file(cue));
    auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    readme[0] = static_cast<std::uint8_t>('Q');
    psd::test::must(psd::write_binary_file(out / "files" / "README.TXT", readme));
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto occupied = dir / (attempt == 0U ? std::string(".psd-backup") : (std::string(".psd-backup-") + std::to_string(attempt)));
        psd::test::must(psd::write_binary_file(occupied, std::vector<std::uint8_t>{'k'}));
    }
    const auto failed = psd::build_disc(out / "disc.json", dir / "release");
    CHECK_FALSE(failed.ok());
    CHECK(psd::test::must(psd::sha256_file(bin)) == before_bin);
    CHECK(psd::test::must(psd::read_binary_file(cue)) == before_cue);
    CHECK_FALSE(std::filesystem::exists(bin.string() + ".psd-newbak"));
    CHECK(psd::test::must(psd::read_binary_file(dir / ".psd-backup")) == std::vector<std::uint8_t>{'k'});
#ifdef _WIN32
    for (unsigned attempt = 0; attempt < 1000U; ++attempt) {
        auto occupied = dir / (attempt == 0U ? std::string(".psd-backup") : (std::string(".psd-backup-") + std::to_string(attempt)));
        std::filesystem::remove(occupied);
    }
    const auto locked = CreateFileW(cue.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(locked != INVALID_HANDLE_VALUE);
    const auto locked_failed = psd::build_disc(out / "disc.json", dir / "release");
    CloseHandle(locked);
    CHECK_FALSE(locked_failed.ok());
    CHECK(psd::test::must(psd::sha256_file(bin)) == before_bin);
    CHECK(psd::test::must(psd::read_binary_file(cue)) == before_cue);
    CHECK_FALSE(std::filesystem::exists(dir / ".psd-backup"));
    CHECK_FALSE(std::filesystem::exists(bin.string() + ".psd-newbak"));
#endif
}

TEST_CASE("an overlapping audio track is rejected before the image is replaced") {
    const auto dir = psd::test::make_temp_dir("track_overlap");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool shifted = false;
    for (auto& track : manifest.tracks) {
        if (track.is_data) {
            continue;
        }
        REQUIRE(disc.data_sectors > 0U);
        track.index00 = msf(disc.data_sectors - 1U);
        track.index01 = msf(disc.data_sectors - 1U + track.pregap_sectors);
        shifted = true;
    }
    REQUIRE(shifted);
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const std::vector<std::uint8_t> marker{'o', 'k'};
    psd::test::must(psd::write_binary_file(dir / "kept.bin", marker));
    const auto built = psd::build_disc(out / "disc.json", dir / "kept");
    CHECK_FALSE(built.ok());
    CHECK(built.message().find("overlaps") != std::string::npos);
    CHECK(psd::test::must(psd::read_binary_file(dir / "kept.bin")) == marker);
}

TEST_CASE("a SYSTEM.CNF without BOOT does not hide version 1") {
    const auto dir = psd::test::make_temp_dir("cnf_unparsed");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t cnf = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SYSTEM.CNF;1")) {
            cnf = index;
        }
    }
    REQUIRE(cnf < records.size());
    auto alternate = renamed_record(records[cnf], "SYSTEM.CNF;2");
    const std::string text = "NOTE=unused alternative\n";
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    store_both(alternate, 2, extent);
    store_both(alternate, 10, static_cast<std::uint32_t>(text.size()));
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(cnf), alternate);
    write_records(iso, root_lba(iso), records);
    append_sectors(iso, std::vector<std::uint8_t>(text.begin(), text.end()));
    const auto patched = dir / "configs.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::test::must(psd::inspect_disc(patched, false));
    CHECK(summary.boot_path == "SLUS_009.99");
    CHECK(summary.has_exe);
    CHECK(summary.exe.initial_pc == 0x80012340U);
    psd::test::must(psd::extract_disc(patched, dir / "out", {}));
    CHECK(std::filesystem::exists(dir / "out" / "disc.json"));
}

TEST_CASE("a broken primary SYSTEM.CNF is rejected before extraction") {
    const auto dir = psd::test::make_temp_dir("cnf_primary");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t cnf = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "SYSTEM.CNF;1")) {
            cnf = index;
        }
    }
    REQUIRE(cnf < records.size());
    const auto lba = little_endian(records[cnf], 2);
    const auto length = little_endian(records[cnf], 10);
    const std::string bad = "NOTE=unused alternative\n";
    REQUIRE(bad.size() <= length);
    const auto at = static_cast<std::size_t>(lba) * 2048U;
    REQUIRE(at < iso.size());
    REQUIRE(static_cast<std::size_t>(length) <= iso.size() - at);
    std::fill(iso.begin() + static_cast<std::ptrdiff_t>(at),
              iso.begin() + static_cast<std::ptrdiff_t>(at + length), static_cast<std::uint8_t>(0));
    std::copy(bad.begin(), bad.end(), iso.begin() + static_cast<std::ptrdiff_t>(at));
    store_both(records[cnf], 10, static_cast<std::uint32_t>(bad.size()));
    auto alternate = renamed_record(records[cnf], "SYSTEM.CNF;2");
    const std::string text = "BOOT = cdrom:\\SLUS_009.99;1\n";
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    store_both(alternate, 2, extent);
    store_both(alternate, 10, static_cast<std::uint32_t>(text.size()));
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(cnf + 1U), std::move(alternate));
    write_records(iso, root_lba(iso), records);
    append_sectors(iso, std::vector<std::uint8_t>(text.begin(), text.end()));
    const auto patched = dir / "broken.iso";
    psd::test::must(psd::write_binary_file(patched, iso));
    const auto summary = psd::inspect_disc(patched, false);
    CHECK_FALSE(summary.ok());
    CHECK(summary.message().find("BOOT") != std::string::npos);
    const auto extracted_dir = dir / "out";
    const auto extracted = psd::extract_disc(patched, extracted_dir, {});
    CHECK_FALSE(extracted.ok());
    CHECK(extracted.message().find("BOOT") != std::string::npos);
    CHECK_FALSE(std::filesystem::exists(extracted_dir));
}

TEST_CASE("a late extract failure restores every file it replaced") {
    const auto dir = psd::test::make_temp_dir("extract_rollback");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const std::string edited = "pending edit\n";
    const auto readme_path = out / "files" / "README.TXT";
    const auto manifest_path = out / "disc.json";
    const auto kept_path = out / "keep.txt";
    psd::test::must(psd::write_binary_file(readme_path, std::vector<std::uint8_t>(edited.begin(), edited.end())));
    const std::string kept = "leave this note\n";
    psd::test::must(psd::write_binary_file(kept_path, std::vector<std::uint8_t>(kept.begin(), kept.end())));
    const auto manifest_hash = psd::test::must(psd::sha256_file(manifest_path));
    auto expect_unchanged = [&]() {
        const auto readme = psd::test::must(psd::read_binary_file(readme_path));
        CHECK(std::string(readme.begin(), readme.end()) == edited);
        CHECK(psd::test::must(psd::sha256_file(manifest_path)) == manifest_hash);
        const auto note = psd::test::must(psd::read_binary_file(kept_path));
        CHECK(std::string(note.begin(), note.end()) == kept);
        CHECK_FALSE(std::filesystem::exists(readme_path.string() + ".psd-newbak"));
        CHECK_FALSE(std::filesystem::exists(manifest_path.string() + ".psd-newbak"));
        for (const auto& entry : std::filesystem::directory_iterator(out)) {
            CHECK(entry.path().filename().string().find(".psd-stage") == std::string::npos);
        }
    };

    const auto blocked_payload = out / "meta" / "dir_0.bin";
    std::filesystem::remove(blocked_payload);
    std::filesystem::create_directory(blocked_payload);
    const std::vector<std::uint8_t> marker{'m', 'a', 'r', 'k'};
    psd::test::must(psd::write_binary_file(blocked_payload / "keep.txt", marker));
    const auto payload_failed = psd::extract_disc(disc.cue_path, out, {});
    CHECK_FALSE(payload_failed.ok());
    CHECK(payload_failed.message().find("directory") != std::string::npos);
    expect_unchanged();
    CHECK(psd::test::must(psd::read_binary_file(blocked_payload / "keep.txt")) == marker);
    std::filesystem::remove_all(blocked_payload);

    std::filesystem::create_directory(out / "splat.yaml");
    psd::test::must(psd::write_binary_file(out / "splat.yaml" / "keep.txt", marker));
    psd::ExtractOptions splat;
    splat.emit_splat = true;
    const auto splat_failed = psd::extract_disc(disc.cue_path, out, splat);
    CHECK_FALSE(splat_failed.ok());
    CHECK(splat_failed.message().find("directory") != std::string::npos);
    expect_unchanged();
    CHECK(psd::test::must(psd::read_binary_file(out / "splat.yaml" / "keep.txt")) == marker);
    std::filesystem::remove_all(out / "splat.yaml");

#ifdef _WIN32
    const auto locked = CreateFileW(manifest_path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(locked != INVALID_HANDLE_VALUE);
    const auto locked_failed = psd::extract_disc(disc.cue_path, out, {});
    CloseHandle(locked);
    CHECK_FALSE(locked_failed.ok());
    CHECK(locked_failed.message().find("disc.json") != std::string::npos);
    expect_unchanged();
#endif

    psd::test::must(psd::extract_disc(disc.cue_path, out, splat));
    const auto replaced = psd::test::must(psd::read_binary_file(readme_path));
    CHECK(std::string(replaced.begin(), replaced.end()) == "alias-body\n");
    CHECK(std::filesystem::is_regular_file(manifest_path));
    CHECK(std::filesystem::is_regular_file(out / "splat.yaml"));
    CHECK(std::filesystem::is_regular_file(blocked_payload));
    const auto note = psd::test::must(psd::read_binary_file(kept_path));
    CHECK(std::string(note.begin(), note.end()) == kept);
}

struct ReadOnlyFile {
    std::filesystem::path path;
    explicit ReadOnlyFile(std::filesystem::path file) : path(std::move(file)) {
        std::error_code error;
        std::filesystem::permissions(path, std::filesystem::perms::owner_write, std::filesystem::perm_options::remove, error);
#ifdef _WIN32
        const auto attrs = GetFileAttributesW(path.c_str());
        REQUIRE(attrs != INVALID_FILE_ATTRIBUTES);
        REQUIRE(SetFileAttributesW(path.c_str(), attrs | static_cast<DWORD>(FILE_ATTRIBUTE_READONLY)) != 0);
#else
        REQUIRE_FALSE(error);
#endif
    }
    ~ReadOnlyFile() { clear(); }
    void clear() const {
        std::error_code error;
        std::filesystem::permissions(path, std::filesystem::perms::owner_write, std::filesystem::perm_options::add, error);
#ifdef _WIN32
        const auto attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            SetFileAttributesW(path.c_str(), attrs & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY));
        }
#endif
    }
    [[nodiscard]] bool active() const {
#ifdef _WIN32
        const auto attrs = GetFileAttributesW(path.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0;
#else
        std::error_code error;
        const auto status = std::filesystem::status(path, error);
        return !error && (status.permissions() & std::filesystem::perms::owner_write) == std::filesystem::perms::none;
#endif
    }
};

bool reserved_name_left(const std::filesystem::path& directory) {
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
        const auto name = entry.path().filename().string();
        if (name.find(".psd-backup") != std::string::npos || name.find(".psd-stage") != std::string::npos ||
            name.find(".psd-newbak") != std::string::npos) {
            return true;
        }
    }
    return false;
}

TEST_CASE("a read-only extract destination is left untouched") {
    const auto dir = psd::test::make_temp_dir("readonly_extract");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const auto readme_path = out / "files" / "README.TXT";
    const auto system_path = out / "files" / "SYSTEM.CNF";
    const std::string edited = "pending edit\n";
    psd::test::must(psd::write_binary_file(readme_path, std::vector<std::uint8_t>(edited.begin(), edited.end())));
    const std::string kept = "leave this note\n";
    const auto kept_path = out / "keep.txt";
    psd::test::must(psd::write_binary_file(kept_path, std::vector<std::uint8_t>(kept.begin(), kept.end())));
    const auto manifest_hash = psd::test::must(psd::sha256_file(out / "disc.json"));
    const auto system_hash = psd::test::must(psd::sha256_file(system_path));
    {
        ReadOnlyFile read_only(readme_path);
        REQUIRE(read_only.active());
        const auto failed = psd::extract_disc(disc.cue_path, out, {});
        CHECK_FALSE(failed.ok());
        CHECK(failed.message().find("read-only") != std::string::npos);
        CHECK(read_only.active());
        const auto readme = psd::test::must(psd::read_binary_file(readme_path));
        CHECK(std::string(readme.begin(), readme.end()) == edited);
        CHECK(psd::test::must(psd::sha256_file(out / "disc.json")) == manifest_hash);
        CHECK(psd::test::must(psd::sha256_file(system_path)) == system_hash);
        const auto note = psd::test::must(psd::read_binary_file(kept_path));
        CHECK(std::string(note.begin(), note.end()) == kept);
        CHECK_FALSE(reserved_name_left(out));
        CHECK_FALSE(std::filesystem::exists(readme_path.string() + ".psd-newbak"));
        read_only.clear();
        REQUIRE_FALSE(read_only.active());
    }
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const auto replaced = psd::test::must(psd::read_binary_file(readme_path));
    CHECK(std::string(replaced.begin(), replaced.end()) == "alias-body\n");
    const auto note = psd::test::must(psd::read_binary_file(kept_path));
    CHECK(std::string(note.begin(), note.end()) == kept);
    CHECK_FALSE(reserved_name_left(out));
#ifdef _WIN32
    const auto attrs = GetFileAttributesW(readme_path.c_str());
    CHECK(attrs != INVALID_FILE_ATTRIBUTES);
    CHECK((attrs & FILE_ATTRIBUTE_READONLY) == 0);
#endif
}

TEST_CASE("a read-only rebuilt image is left untouched") {
    const auto dir = psd::test::make_temp_dir("readonly_build");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto bin = dir / "kept.bin";
    const auto cue = dir / "kept.cue";
    const auto before_bin = psd::test::must(psd::sha256_file(bin));
    const auto before_cue = psd::test::must(psd::sha256_file(cue));
    auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    readme[0] = static_cast<std::uint8_t>('Q');
    psd::test::must(psd::write_binary_file(out / "files" / "README.TXT", readme));
    {
        ReadOnlyFile read_only(bin);
        REQUIRE(read_only.active());
        const auto failed = psd::build_disc(out / "disc.json", dir / "kept");
        CHECK_FALSE(failed.ok());
        CHECK(failed.message().find("read-only") != std::string::npos);
        CHECK(read_only.active());
        CHECK(psd::test::must(psd::sha256_file(bin)) == before_bin);
        CHECK(psd::test::must(psd::sha256_file(cue)) == before_cue);
        CHECK_FALSE(std::filesystem::exists(dir / ".psd-backup"));
        CHECK_FALSE(std::filesystem::exists(bin.string() + ".psd-newbak"));
        read_only.clear();
        REQUIRE_FALSE(read_only.active());
    }
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    CHECK(psd::test::must(psd::sha256_file(bin)) != before_bin);
    CHECK(std::filesystem::is_regular_file(cue));
#ifdef _WIN32
    const auto attrs = GetFileAttributesW(bin.c_str());
    CHECK(attrs != INVALID_FILE_ATTRIBUTES);
    CHECK((attrs & FILE_ATTRIBUTE_READONLY) == 0);
#endif
}

TEST_CASE("a published file is not removed with an earlier backup") {
    const auto dir = psd::test::make_temp_dir("backup_name");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t readme_index = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "README.TXT;1")) {
            readme_index = index;
        }
    }
    REQUIRE(readme_index < records.size());
    const std::string payload = "payload-kept\n";
    auto extra = renamed_record(records[readme_index], "README.TXT.psd-newbak;1");
    const auto extent = static_cast<std::uint32_t>(iso.size() / 2048U);
    store_both(extra, 2, extent);
    store_both(extra, 10, static_cast<std::uint32_t>(payload.size()));
    records.push_back(std::move(extra));
    write_records(iso, root_lba(iso), records);
    append_sectors(iso, std::vector<std::uint8_t>(payload.begin(), payload.end()));
    const auto image = dir / "named.iso";
    psd::test::must(psd::write_binary_file(image, iso));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(image, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    std::string host;
    for (const auto& file : manifest.files) {
        if (file.iso_path.find("psd-newbak") != std::string::npos) {
            host = file.host_path;
        }
    }
    REQUIRE_FALSE(host.empty());
    const auto payload_path = out / std::filesystem::path(host);
    CHECK(psd::test::must(psd::read_binary_file(payload_path)) == std::vector<std::uint8_t>(payload.begin(), payload.end()));
    std::filesystem::remove(payload_path);
    const std::string edited = "pending edit\n";
    psd::test::must(psd::write_binary_file(out / "files" / "README.TXT", std::vector<std::uint8_t>(edited.begin(), edited.end())));
    const std::string kept = "leave this note\n";
    psd::test::must(psd::write_binary_file(out / "keep.txt", std::vector<std::uint8_t>(kept.begin(), kept.end())));
    psd::test::must(psd::extract_disc(image, out, {}));
    CHECK(psd::test::must(psd::read_binary_file(payload_path)) == std::vector<std::uint8_t>(payload.begin(), payload.end()));
    const auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    CHECK(std::string(readme.begin(), readme.end()) == "alias-body\n");
    const auto note = psd::test::must(psd::read_binary_file(out / "keep.txt"));
    CHECK(std::string(note.begin(), note.end()) == kept);
    CHECK_FALSE(std::filesystem::exists(payload_path.string() + "-0"));
    CHECK_FALSE(reserved_name_left(out));
}

TEST_CASE("a read-only manifest is left untouched") {
    const auto dir = psd::test::make_temp_dir("readonly_manifest");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const auto manifest_path = out / "disc.json";
    const auto before = psd::test::must(psd::read_binary_file(manifest_path));
    auto edited = psd::test::must(psd::load_manifest(manifest_path));
    edited.catalog = "2109876543210";
    {
        ReadOnlyFile read_only(manifest_path);
        REQUIRE(read_only.active());
        const auto failed = psd::save_manifest(edited, manifest_path);
        CHECK_FALSE(failed.ok());
        CHECK(failed.message().find("read-only") != std::string::npos);
        CHECK(read_only.active());
        CHECK(psd::test::must(psd::read_binary_file(manifest_path)) == before);
        CHECK_FALSE(std::filesystem::exists(manifest_path.string() + ".psd-newbak"));
        read_only.clear();
        REQUIRE_FALSE(read_only.active());
    }
    psd::test::must(psd::save_manifest(edited, manifest_path));
    const auto loaded = psd::test::must(psd::load_manifest(manifest_path));
    CHECK(loaded.catalog == "2109876543210");
    CHECK(psd::test::must(psd::read_binary_file(manifest_path)) != before);
    CHECK_FALSE(std::filesystem::exists(manifest_path.string() + ".psd-newbak"));
#ifdef _WIN32
    const auto attrs = GetFileAttributesW(manifest_path.c_str());
    CHECK(attrs != INVALID_FILE_ATTRIBUTES);
    CHECK((attrs & FILE_ATTRIBUTE_READONLY) == 0);
#endif
}

#ifdef _WIN32
TEST_CASE("a locked unicode output restores the previous files") {
    const auto dir = psd::test::make_temp_dir("unicode_rollback");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto root = dir / L"\u62BD\u51FA";
    std::filesystem::create_directories(root);
    const auto out = root / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", root / "release"));
    const auto bin = root / "release.bin";
    const auto cue = root / "release.cue";
    const auto before_bin = psd::test::must(psd::sha256_file(bin));
    const auto before_cue = psd::test::must(psd::sha256_file(cue));
    auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    readme[0] = static_cast<std::uint8_t>('Q');
    psd::test::must(psd::write_binary_file(out / "files" / "README.TXT", readme));
    const auto locked = CreateFileW(cue.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(locked != INVALID_HANDLE_VALUE);
    const auto failed = psd::build_disc(out / "disc.json", root / "release");
    CloseHandle(locked);
    CHECK_FALSE(failed.ok());
    CHECK(psd::test::must(psd::sha256_file(bin)) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(cue)) == before_cue);
    CHECK_FALSE(std::filesystem::exists(root / ".psd-backup"));

    const auto manifest_path = out / "disc.json";
    const auto manifest_hash = psd::test::must(psd::sha256_file(manifest_path));
    const auto kept = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    const auto manifest_lock = CreateFileW(manifest_path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(manifest_lock != INVALID_HANDLE_VALUE);
    const auto extract_failed = psd::extract_disc(disc.cue_path, out, {});
    CloseHandle(manifest_lock);
    CHECK_FALSE(extract_failed.ok());
    CHECK(psd::test::must(psd::sha256_file(manifest_path)) == manifest_hash);
    CHECK(psd::test::must(psd::read_binary_file(out / "files" / "README.TXT")) == kept);
    CHECK_FALSE(std::filesystem::exists(out / ".psd-backup"));
}
#endif

TEST_CASE("a file lead on a later track is rejected before the image is replaced") {
    const auto dir = psd::test::make_temp_dir("later_lead");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool armed = false;
    for (auto& track : manifest.tracks) {
        if (track.is_data) {
            continue;
        }
        const auto bytes = static_cast<std::size_t>(17U) * track.sector_size;
        track.file_lead_bytes = bytes;
        track.file_lead_file = "tracks/saved-prefix.bin";
        psd::test::must(psd::write_binary_file(out / "tracks" / "saved-prefix.bin", std::vector<std::uint8_t>(bytes, static_cast<std::uint8_t>('L'))));
        armed = true;
    }
    REQUIRE(armed);
    psd::test::must(psd::save_manifest(manifest, out / "lead.json"));
    const auto built = psd::build_disc(out / "lead.json", dir / "kept");
    CHECK_FALSE(built.ok());
    CHECK(built.message().find("overlaps") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
}

TEST_CASE("a gap between stored tracks is rejected before the image is replaced") {
    const auto dir = psd::test::make_temp_dir("track_hole");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool shifted = false;
    for (auto& track : manifest.tracks) {
        if (track.is_data) {
            continue;
        }
        const auto start = disc.data_sectors + 1U;
        track.index00 = msf(start);
        track.index01 = msf(start + track.pregap_sectors);
        shifted = true;
    }
    REQUIRE(shifted);
    psd::test::must(psd::save_manifest(manifest, out / "hole.json"));
    const auto built = psd::build_disc(out / "hole.json", dir / "kept");
    CHECK_FALSE(built.ok());
    CHECK(built.message().find("does not continue") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
}

TEST_CASE("a lengthened data track is rejected before the image is replaced") {
    const auto dir = psd::test::make_temp_dir("long_data");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    std::uint32_t data_end = 0;
    for (auto& track : manifest.tracks) {
        if (!track.is_data) {
            continue;
        }
        track.sector_count += 1U;
        data_end = track.sector_count;
    }
    REQUIRE(data_end > 0U);
    for (auto& track : manifest.tracks) {
        if (track.is_data) {
            continue;
        }
        track.index00 = msf(data_end);
        track.index01 = msf(data_end + track.pregap_sectors);
    }
    psd::test::must(psd::save_manifest(manifest, out / "long.json"));
    const auto built = psd::build_disc(out / "long.json", dir / "kept");
    CHECK_FALSE(built.ok());
    CHECK(built.message().find("does not match the data track") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
}

TEST_CASE("an index past the end of its track is rejected before the image is replaced") {
    const auto dir = psd::test::make_temp_dir("index_past_end");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool armed = false;
    for (auto& track : manifest.tracks) {
        if (track.is_data) {
            continue;
        }
        track.pregap_sectors = track.sector_count + 1U;
        track.index00 = msf(disc.data_sectors);
        track.index01 = msf(disc.data_sectors + track.pregap_sectors);
        armed = true;
    }
    REQUIRE(armed);
    psd::test::must(psd::save_manifest(manifest, out / "index.json"));
    const auto built = psd::build_disc(out / "index.json", dir / "kept");
    CHECK_FALSE(built.ok());
    CHECK(built.message().find("inconsistent") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
}

TEST_CASE("a file group that resumes is rejected before the image is replaced") {
    const auto dir = psd::test::make_temp_dir("reopen_group");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto raw = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto data_bytes = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    REQUIRE(raw.size() > data_bytes);
    const auto audio = std::vector<std::uint8_t>(raw.begin() + static_cast<std::ptrdiff_t>(data_bytes), raw.end());
    auto music = audio;
    music.insert(music.end(), audio.begin(), audio.end());
    const auto layout = dir / "layout";
    std::filesystem::create_directories(layout);
    psd::test::must(psd::write_binary_file(layout / "data.bin", std::vector<std::uint8_t>(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(data_bytes))));
    psd::test::must(psd::write_binary_file(layout / "music.bin", music));
    const std::string cue_text = "FILE \"data.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n"
                                 "FILE \"music.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 00 00:00:00\n    INDEX 01 " +
                                 msf(disc.audio_pregap_sectors) + "\n  TRACK 03 AUDIO\n    INDEX 01 " + msf(disc.audio_sectors) + "\n";
    const auto cue = layout / "disc.cue";
    psd::test::must(psd::write_binary_file(cue, std::vector<std::uint8_t>(cue_text.begin(), cue_text.end())));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(cue, out, {}));
    const auto kept = psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto report = psd::test::must(psd::verify_discs(cue, kept, 4));
    CHECK(report.match);
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    REQUIRE(manifest.tracks.size() == 3);
    manifest.tracks[2].file_group = manifest.tracks[0].file_group;
    manifest.tracks[2].index00.clear();
    manifest.tracks[2].index01 = msf(disc.data_sectors);
    psd::test::must(psd::save_manifest(manifest, out / "reopen.json"));
    const auto built = psd::build_disc(out / "reopen.json", dir / "kept");
    CHECK_FALSE(built.ok());
    CHECK(built.message().find("reopens a file") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
}

TEST_CASE("a cue the reader would reject is not published") {
    const auto dir = psd::test::make_temp_dir("cue_reader");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto missing_index = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool cleared = false;
    for (auto& track : missing_index.tracks) {
        if (track.is_data || track.index00.empty()) {
            continue;
        }
        track.index01.clear();
        cleared = true;
    }
    REQUIRE(cleared);
    psd::test::must(psd::save_manifest(missing_index, out / "missing-index.json"));
    const auto missing = psd::build_disc(out / "missing-index.json", dir / "kept");
    CHECK_FALSE(missing.ok());
    CHECK(missing.message().find("missing INDEX 01") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);

    auto duplicated = psd::test::must(psd::load_manifest(out / "disc.json"));
    REQUIRE(duplicated.tracks.size() >= 2);
    duplicated.tracks[1].number = duplicated.tracks[0].number;
    psd::test::must(psd::save_manifest(duplicated, out / "duplicate.json"));
    const auto duplicate = psd::build_disc(out / "duplicate.json", dir / "kept");
    CHECK_FALSE(duplicate.ok());
    CHECK(duplicate.message().find("duplicate cue track number") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);

    auto numbered = psd::test::must(psd::load_manifest(out / "disc.json"));
    numbered.tracks.back().number = 100;
    psd::test::must(psd::save_manifest(numbered, out / "number.json"));
    const auto number = psd::build_disc(out / "number.json", dir / "kept");
    CHECK_FALSE(number.ok());
    CHECK(number.message().find("invalid track number 100") != std::string::npos);

    auto postgap = psd::test::must(psd::load_manifest(out / "disc.json"));
    postgap.tracks.front().postgap_command = "00:60:00";
    psd::test::must(psd::save_manifest(postgap, out / "postgap.json"));
    const auto late = psd::build_disc(out / "postgap.json", dir / "kept");
    CHECK_FALSE(late.ok());
    CHECK(late.message().find("cue MSF is out of range '00:60:00'") != std::string::npos);

    auto extra = psd::test::must(psd::load_manifest(out / "disc.json"));
    extra.tracks.front().extra_indexes.push_back(psd::ManifestIndex{1, "00:00:05"});
    psd::test::must(psd::save_manifest(extra, out / "extra-index.json"));
    const auto extra_index = psd::build_disc(out / "extra-index.json", dir / "kept");
    CHECK_FALSE(extra_index.ok());
    CHECK(extra_index.message().find("invalid cue index number 1") != std::string::npos);

    auto width = psd::test::must(psd::load_manifest(out / "disc.json"));
    width.tracks.front().type = "MODE1/2048";
    psd::test::must(psd::save_manifest(width, out / "width.json"));
    const auto mixed = psd::build_disc(out / "width.json", dir / "kept");
    CHECK_FALSE(mixed.ok());
    CHECK(mixed.message().find("mixed sector sizes inside one cue FILE are not supported") != std::string::npos);

    auto owners = psd::test::must(psd::load_manifest(out / "disc.json"));
    auto second = owners.tracks.front();
    second.number = 9;
    second.file_group = 9;
    second.is_data = true;
    owners.tracks.push_back(second);
    psd::test::must(psd::save_manifest(owners, out / "owners.json"));
    const auto many = psd::build_disc(out / "owners.json", dir / "kept");
    CHECK_FALSE(many.ok());
    CHECK(many.message().find("more than one data track") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
}


TEST_CASE("a Shift-JIS system config value survives extraction") {
    const auto dir = psd::test::make_temp_dir("sjis_cnf");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const std::string sjis("\x93\x8c\x8e\x96", 4);
    const std::pair<const char*, std::string> samples[] = {{"ascii", "Tokyo"}, {"sjis", sjis}};
    for (const auto& [label, value] : samples) {
        auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
        const auto records = directory_records(iso, root_lba(iso));
        const std::vector<std::uint8_t>* config = nullptr;
        for (const auto& record : records) {
            if (record_named(record, "SYSTEM.CNF;1")) {
                config = &record;
            }
        }
        REQUIRE(config != nullptr);
        const auto lba = little_endian(*config, 2);
        const auto length = little_endian(*config, 10);
        std::string payload = "BOOT = cdrom:\\SLUS_009.99;1\nTITLE=" + value + "\n";
        REQUIRE(payload.size() <= length);
        const auto at = static_cast<std::size_t>(lba) * 2048U;
        std::fill(iso.begin() + static_cast<std::ptrdiff_t>(at),
                  iso.begin() + static_cast<std::ptrdiff_t>(at + length), static_cast<std::uint8_t>(0));
        std::copy(payload.begin(), payload.end(), iso.begin() + static_cast<std::ptrdiff_t>(at));
        const auto image = dir / (std::string(label) + ".iso");
        psd::test::must(psd::write_binary_file(image, iso));
        const auto summary = psd::test::must(psd::inspect_disc(image, false));
        CHECK(summary.has_exe);
        CHECK(summary.boot_path == "SLUS_009.99");
        const auto extracted = dir / (std::string("out-") + label);
        psd::test::must(psd::extract_disc(image, extracted, {}));
        const auto manifest = psd::test::must(psd::load_manifest(extracted / "disc.json"));
        bool found = false;
        for (const auto& [key, stored] : manifest.boot.extra) {
            if (key == "TITLE") {
                CHECK(stored == value);
                found = true;
            }
        }
        CHECK(found);
        const auto json = psd::test::must(psd::read_binary_file(extracted / "disc.json"));
        CHECK(std::find(json.begin(), json.end(), static_cast<std::uint8_t>(0x93)) == json.end());
        const auto rebuilt = psd::test::must(psd::build_disc(extracted / "disc.json", dir / (std::string("rebuilt-") + label)));
        CHECK(psd::test::must(psd::read_binary_file(rebuilt)) == iso);
    }
}

TEST_CASE("a shrunk xa file keeps the end marker on its new last sector") {
    const auto dir = psd::test::make_temp_dir("xa_eof");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    psd::ManifestFile* executable = nullptr;
    for (auto& file : manifest.files) {
        if (file.iso_path == "SLUS_009.99") {
            executable = &file;
        }
    }
    REQUIRE(executable != nullptr);
    REQUIRE(executable->sector_count >= 2);
    auto host = psd::test::must(psd::read_binary_file(out / executable->host_path));
    REQUIRE(host.size() > 4096U);
    host.resize(4096U);
    psd::test::must(psd::write_binary_file(out / executable->host_path, host));
    executable->submode_body = 0x08;
    executable->submode_last = 0x89;
    executable->overrides.clear();
    executable->overrides.push_back(psd::SubheaderOverride{0, psd::SubheaderSpec{0, 0, 0x08, 0}});
    executable->overrides.push_back(psd::SubheaderOverride{1, psd::SubheaderSpec{0, 0, 0x09, 0}});
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    const auto image = psd::test::must(psd::read_binary_file(std::filesystem::path(rebuilt).replace_extension(".bin")));
    const auto first = static_cast<std::size_t>(executable->lba) * psd::kRawSectorSize;
    const auto last = first + psd::kRawSectorSize;
    CHECK(image[first + 18] == 0x08);
    CHECK(image[first + 22] == 0x08);
    CHECK(image[last + 18] == 0x89);
    CHECK(image[last + 22] == 0x89);
}

TEST_CASE("cooked files can share a sector outside their common bytes") {
    const auto dir = psd::test::make_temp_dir("cooked_overlap");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    psd::ManifestFile* readme = nullptr;
    for (auto& file : manifest.files) {
        if (file.iso_path == "README.TXT") {
            readme = &file;
        }
    }
    REQUIRE(readme != nullptr);
    REQUIRE(readme->extents.size() == 1);
    auto longer = *readme;
    longer.iso_path = "LONG.BIN";
    longer.raw_identifier = "LONG.BIN;1";
    longer.host_path = "files/LONG.BIN";
    longer.alias_of.clear();
    longer.size = 80;
    longer.extents.front().data_length = 80;
    auto body = psd::test::must(psd::read_binary_file(out / readme->host_path));
    body.resize(80, 0);
    body[20] = static_cast<std::uint8_t>('Z');
    psd::test::must(psd::write_binary_file(out / longer.host_path, body));
    manifest.files.push_back(longer);
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    const auto image = psd::test::must(psd::read_binary_file(std::filesystem::path(rebuilt).replace_extension(".bin")));
    const auto at = static_cast<std::size_t>(readme->lba) * psd::kRawSectorSize + 24U;
    CHECK(image[at + 20] == static_cast<std::uint8_t>('Z'));
    CHECK(image[at] == body[0]);

    body[0] = static_cast<std::uint8_t>('Q');
    psd::test::must(psd::write_binary_file(out / longer.host_path, body));
    const auto conflict = psd::build_disc(out / "disc.json", dir / "rebuilt");
    CHECK_FALSE(conflict.ok());
    CHECK(conflict.message().find("disagree") != std::string::npos);
}

TEST_CASE("an alias does not depend on which shared file is listed first") {
    const auto dir = psd::test::make_temp_dir("alias_order");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t readme = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "README.TXT;1")) {
            readme = index;
        }
    }
    REQUIRE(readme < records.size());
    auto short_record = renamed_record(records[readme], "S.BIN;1");
    store_both(short_record, 10, 4);
    auto first_long = renamed_record(records[readme], "A.BIN;1");
    auto second_long = renamed_record(records[readme], "B.BIN;1");
    records[readme] = short_record;
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(readme) + 1, first_long);
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(readme) + 2, second_long);
    write_records(iso, root_lba(iso), records);
    const auto image = dir / "alias.iso";
    psd::test::must(psd::write_binary_file(image, iso));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(image, out, {}));
    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    const psd::ManifestFile* primary = nullptr;
    const psd::ManifestFile* alias = nullptr;
    for (const auto& file : manifest.files) {
        if (file.iso_path == "A.BIN") {
            primary = &file;
        }
        if (file.iso_path == "B.BIN") {
            alias = &file;
        }
    }
    REQUIRE(primary != nullptr);
    REQUIRE(alias != nullptr);
    CHECK(alias->alias_of == primary->host_path);
    auto host = psd::test::must(psd::read_binary_file(out / primary->host_path));
    REQUIRE(host.size() > 4U);
    host[4] = static_cast<std::uint8_t>('Q');
    psd::test::must(psd::write_binary_file(out / primary->host_path, host));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
}

TEST_CASE("a multi-extent chain cannot continue under another name") {
    const auto dir = psd::test::make_temp_dir("bad_chain");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
    auto records = directory_records(iso, root_lba(iso));
    std::size_t readme = records.size();
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (record_named(records[index], "README.TXT;1")) {
            readme = index;
        }
    }
    REQUIRE(readme < records.size());
    records[readme][25] = static_cast<std::uint8_t>(records[readme][25] | 0x80U);
    auto other = renamed_record(records[readme], "Z.BIN;1");
    other[25] = static_cast<std::uint8_t>(other[25] & static_cast<std::uint8_t>(~0x80U));
    records.insert(records.begin() + static_cast<std::ptrdiff_t>(readme) + 1, other);
    write_records(iso, root_lba(iso), records);
    const auto image = dir / "broken.iso";
    psd::test::must(psd::write_binary_file(image, iso));
    const auto out = dir / "out";
    std::filesystem::create_directories(out);
    const std::vector<std::uint8_t> marker{'k'};
    psd::test::must(psd::write_binary_file(out / "keep.txt", marker));
    const auto extracted = psd::extract_disc(image, out, {});
    CHECK_FALSE(extracted.ok());
    CHECK(psd::test::must(psd::read_binary_file(out / "keep.txt")) == marker);
}

TEST_CASE("manifest paths and output extensions keep their identity") {
    const auto dir = psd::test::make_temp_dir("path_identity");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.iso_path, out, {}));
    const std::string relative = std::string("files/") + "\xE8\xAA\xAC\xE6\x98\x8E.txt";
    const auto renamed = out / psd::path_from_utf8(relative);
    std::filesystem::rename(out / "files" / "README.TXT", renamed);
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool renamed_file = false;
    for (auto& file : manifest.files) {
        if (file.host_path == "files/README.TXT") {
            file.host_path = relative;
            renamed_file = true;
        }
        if (file.alias_of == "files/README.TXT") {
            file.alias_of = relative;
        }
    }
    REQUIRE(renamed_file);
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "album.ISO"));
    CHECK_FALSE(std::filesystem::exists(dir / "album.ISO.iso"));
    const auto image = psd::test::must(psd::read_binary_file(dir / "album.iso"));
    CHECK(image == psd::test::must(psd::read_binary_file(disc.iso_path)));

    const auto cue_out = dir / "cue-out";
    psd::test::must(psd::extract_disc(disc.cue_path, cue_out, {}));
    const std::vector<std::uint8_t> marker{'o', 'l', 'd'};
    psd::test::must(psd::write_binary_file(dir / "album.CUE", marker));
    psd::test::must(psd::build_disc(cue_out / "disc.json", dir / "album.CUE"));
    CHECK_FALSE(std::filesystem::exists(dir / "album.CUE.cue"));
    const auto cue = psd::test::must(psd::read_binary_file(dir / "album.cue"));
    CHECK(cue != marker);
    const std::string cue_text(cue.begin(), cue.end());
    CHECK(cue_text.find("TRACK") != std::string::npos);

    const auto missing_host = std::string("files/") + "\xE8\xAA\xAC\xE6\x98\x8E-missing.txt";
    for (auto& file : manifest.files) {
        if (file.host_path == relative) {
            file.host_path = missing_host;
        }
        if (file.alias_of == relative) {
            file.alias_of = missing_host;
        }
    }
    psd::test::must(psd::save_manifest(manifest, out / "missing.json"));
    const auto before = psd::test::must(psd::sha256_file(dir / "album.iso"));
    const auto missing = psd::build_disc(out / "missing.json", dir / "album.ISO");
    CHECK_FALSE(missing.ok());
    CHECK(psd::test::must(psd::sha256_file(dir / "album.iso")) == before);
}

TEST_CASE("playback metadata keeps a cooked image in a cue") {
    const auto dir = psd::test::make_temp_dir("cooked_cue");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.iso_path, out, {}));
    const auto iso_hash = psd::test::must(psd::sha256_file(disc.iso_path));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    manifest.catalog = "4006381333931";
    REQUIRE_FALSE(manifest.tracks.empty());
    manifest.tracks.front().flags = "DCP";
    manifest.tracks.front().extra_indexes.push_back(psd::ManifestIndex{2, "00:00:02"});
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "album"));
    CHECK(rebuilt.extension() == ".cue");
    const auto cue = psd::test::must(psd::read_binary_file(rebuilt));
    const std::string text(cue.begin(), cue.end());
    CHECK(text.find("CATALOG 4006381333931") != std::string::npos);
    CHECK(text.find("FLAGS DCP") != std::string::npos);
    CHECK(text.find("INDEX 02 00:00:02") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(std::filesystem::path(rebuilt).replace_extension(".bin"))) == iso_hash);

    manifest.catalog.clear();
    manifest.tracks.front().flags.clear();
    manifest.tracks.front().extra_indexes.clear();
    manifest.tracks.front().type = "MODE2/2048";
    psd::test::must(psd::save_manifest(manifest, out / "mode.json"));
    const auto mode = psd::test::must(psd::build_disc(out / "mode.json", dir / "mode"));
    CHECK(mode.extension() == ".cue");
    const auto mode_cue = psd::test::must(psd::read_binary_file(mode));
    const std::string mode_text(mode_cue.begin(), mode_cue.end());
    CHECK(mode_text.find("MODE2/2048") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(std::filesystem::path(mode).replace_extension(".bin"))) == iso_hash);
}

TEST_CASE("an edited audio track wins and a pcm boot target is not an executable") {
    const auto dir = psd::test::make_temp_dir("audio_owner");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    auto image = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto record = find_record(image, "MUSIC.XA;1");
    const auto directory_lba = static_cast<std::uint32_t>(record / psd::kRawSectorSize);
    const auto target = disc.data_sectors + disc.audio_pregap_sectors;
    store_both(image, record + 2, target);
    store_both(image, record + 10, psd::kRawSectorSize);
    const std::string name = "TRACK.DA;1";
    std::memcpy(image.data() + record + 33, name.data(), name.size());
    image[record + 48] = 0x45;
    image[record + 49] = 0x55;
    refresh_mode2(image, directory_lba);
    const auto cnf = find_record(image, "SYSTEM.CNF;1");
    const auto cnf_lba = little_endian(image, cnf + 2);
    const std::string boot = "BOOT = cdrom:\\TRACK.DA;1\n";
    const auto cnf_at = static_cast<std::size_t>(cnf_lba) * psd::kRawSectorSize + 24U;
    REQUIRE(boot.size() < 2048U);
    std::fill(image.begin() + static_cast<std::ptrdiff_t>(cnf_at),
              image.begin() + static_cast<std::ptrdiff_t>(cnf_at + 2048U), 0);
    std::copy(boot.begin(), boot.end(), image.begin() + static_cast<std::ptrdiff_t>(cnf_at));
    refresh_mode2(image, cnf_lba);
    const auto patched = dir / "patched";
    std::filesystem::create_directories(patched);
    std::filesystem::copy_file(disc.cue_path, patched / disc.cue_path.filename());
    psd::test::must(psd::write_binary_file(patched / disc.bin_path.filename(), image));
    const auto summary = psd::test::must(psd::inspect_disc(patched / disc.cue_path.filename(), false));
    CHECK_FALSE(summary.has_exe);
    const auto out = dir / "out";
    const auto extracted = psd::test::must(psd::extract_disc(patched / disc.cue_path.filename(), out, {}));
    CHECK_FALSE(extracted.has_exe);
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    std::string track_host;
    for (const auto& track : manifest.tracks) {
        if (!track.is_data) {
            track_host = track.host_file;
        }
    }
    REQUIRE_FALSE(track_host.empty());
    auto track = psd::test::must(psd::read_binary_file(out / track_host));
    REQUIRE_FALSE(track.empty());
    track[0] = static_cast<std::uint8_t>(track[0] ^ 0x5AU);
    psd::test::must(psd::write_binary_file(out / track_host, track));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    const auto rebuilt_image = psd::test::must(psd::read_binary_file(std::filesystem::path(rebuilt).replace_extension(".bin")));
    const auto audio_at = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    CHECK(rebuilt_image[audio_at] == track[0]);

    track[0] = static_cast<std::uint8_t>(track[0] ^ 0x5AU);
    psd::test::must(psd::write_binary_file(out / track_host, track));
    auto span = psd::test::must(psd::read_binary_file(out / "files" / "TRACK.DA"));
    REQUIRE_FALSE(span.empty());
    span[0] = static_cast<std::uint8_t>(span[0] ^ 0x5AU);
    psd::test::must(psd::write_binary_file(out / "files" / "TRACK.DA", span));
    const auto span_only = psd::build_disc(out / "disc.json", dir / "rebuilt");
    CHECK_FALSE(span_only.ok());
    CHECK(span_only.message().find("edit the track file") != std::string::npos);
}

TEST_CASE("an extracted executable keeps its file length") {
    const auto dir = psd::test::make_temp_dir("exe_length");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    CHECK(manifest.boot.has_exe);
    CHECK(manifest.boot.exe.file_size == disc.exe_size);
    CHECK(manifest.boot.exe.file_size == 2048U + manifest.boot.exe.text_size + manifest.boot.exe.trailing_bytes);
    const auto copy = dir / "copy.json";
    psd::test::must(psd::save_manifest(manifest, copy));
    const auto loaded = psd::test::must(psd::load_manifest(copy));
    CHECK(loaded.boot.exe.file_size == manifest.boot.exe.file_size);
    CHECK(loaded.boot.exe.trailing_bytes == manifest.boot.exe.trailing_bytes);
}

TEST_CASE("tracks that share a file offset keep one prefix") {
    const auto dir = psd::test::make_temp_dir("shared_offset");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto raw = psd::test::must(psd::read_binary_file(disc.bin_path));
    const auto data_bytes = static_cast<std::size_t>(disc.data_sectors) * psd::kRawSectorSize;
    REQUIRE(raw.size() > data_bytes);
    const auto layout = dir / "layout";
    std::filesystem::create_directories(layout);
    psd::test::must(psd::write_binary_file(layout / "data.bin", std::vector<std::uint8_t>(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(data_bytes))));
    psd::test::must(psd::write_binary_file(layout / "music.bin", std::vector<std::uint8_t>(raw.begin() + static_cast<std::ptrdiff_t>(data_bytes), raw.end())));
    const std::string cue_text = "FILE \"data.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n"
                                 "FILE \"music.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 01 00:00:01\n"
                                 "  TRACK 03 AUDIO\n    INDEX 01 00:00:01\n";
    const auto cue = layout / "disc.cue";
    psd::test::must(psd::write_binary_file(cue, std::vector<std::uint8_t>(cue_text.begin(), cue_text.end())));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(cue, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    REQUIRE(manifest.tracks.size() == 3);
    CHECK(manifest.tracks[1].sector_count == 0);
    CHECK(manifest.tracks[1].file_lead_bytes == psd::kRawSectorSize);
    CHECK(manifest.tracks[2].file_lead_bytes == 0);
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "rebuilt"));
    const auto report = psd::test::must(psd::verify_discs(cue, rebuilt, 4));
    CHECK(report.match);

    manifest.tracks[2].file_lead_bytes = manifest.tracks[1].file_lead_bytes;
    manifest.tracks[2].file_lead_file = manifest.tracks[1].file_lead_file;
    psd::test::must(psd::save_manifest(manifest, out / "duplicate-lead.json"));
    const auto duplicated = psd::test::must(psd::build_disc(out / "duplicate-lead.json", dir / "duplicate"));
    const auto duplicate_report = psd::test::must(psd::verify_discs(cue, duplicated, 4));
    CHECK(duplicate_report.match);

    const auto before_bin = psd::test::must(psd::sha256_file(dir / "rebuilt.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "rebuilt.cue"));
    manifest.tracks[2].file_lead_file = "tracks/other-lead.bin";
    psd::test::must(psd::write_binary_file(out / "tracks" / "other-lead.bin", std::vector<std::uint8_t>(psd::kRawSectorSize, static_cast<std::uint8_t>('L'))));
    psd::test::must(psd::save_manifest(manifest, out / "conflict-lead.json"));
    const auto conflict = psd::build_disc(out / "conflict-lead.json", dir / "rebuilt");
    CHECK_FALSE(conflict.ok());
    CHECK(conflict.message().find("overlaps") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "rebuilt.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "rebuilt.cue")) == before_cue);

    auto flipped = psd::test::must(psd::read_binary_file(layout / "music.bin"));
    REQUIRE(flipped.size() > 7);
    flipped[7] = static_cast<std::uint8_t>(flipped[7] ^ 0xFFU);
    psd::test::must(psd::write_binary_file(layout / "flipped.bin", flipped));
    std::string flipped_text = cue_text;
    const auto music_name = flipped_text.find("music.bin");
    REQUIRE(music_name != std::string::npos);
    flipped_text.replace(music_name, std::string("music.bin").size(), "flipped.bin");
    const auto flipped_cue = layout / "flipped.cue";
    psd::test::must(psd::write_binary_file(flipped_cue, std::vector<std::uint8_t>(flipped_text.begin(), flipped_text.end())));
    const auto one_byte = psd::test::must(psd::verify_discs(cue, flipped_cue, 4));
    CHECK(one_byte.differing_bytes == 1);
    CHECK(one_byte.differing_sectors == 1);
    CHECK(one_byte.sha256_original != one_byte.sha256_rebuilt);
}

TEST_CASE("a utf-8 directory name is the file that is extracted") {
    const auto dir = psd::test::make_temp_dir("utf8_host");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const std::string names[] = {
        "PUBLIC.TXT;1",
        std::string("CAF\xC3\x89X.TXT;1", 12),
        std::string("\xE5\x8F\xB0\xE6\x9C\xAC.TXT;1", 12),
    };
    for (const auto& name : names) {
        auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
        auto records = directory_records(iso, root_lba(iso));
        bool replaced = false;
        for (auto& record : records) {
            if (record_named(record, "README.TXT;1")) {
                record = renamed_record(record, name);
                replaced = true;
            }
        }
        REQUIRE(replaced);
        write_records(iso, root_lba(iso), records);
        const auto image = dir / "named.iso";
        psd::test::must(psd::write_binary_file(image, iso));
        const auto out = dir / "out";
        std::filesystem::remove_all(out);
        psd::test::must(psd::extract_disc(image, out, {}));
        const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
        const std::string* host = nullptr;
        for (const auto& file : manifest.files) {
            if (file.alias_of.empty() && file.raw_identifier == name) {
                host = &file.host_path;
            }
        }
        REQUIRE(host != nullptr);
        std::error_code error;
        CHECK(std::filesystem::is_regular_file(out / psd::path_from_utf8(*host), error));
        const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "round"));
        CHECK(psd::test::must(psd::read_binary_file(rebuilt)) == iso);
        std::filesystem::remove_all(dir / "round.iso");
    }
}

TEST_CASE("the data track must be the first mode track") {
    const auto dir = psd::test::make_temp_dir("mode_owner");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto audio_owner = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool changed = false;
    for (auto& track : audio_owner.tracks) {
        if (track.is_data) {
            track.type = "AUDIO";
            changed = true;
        }
    }
    REQUIRE(changed);
    psd::test::must(psd::save_manifest(audio_owner, out / "audio-owner.json"));
    const auto rejected = psd::build_disc(out / "audio-owner.json", dir / "kept");
    CHECK_FALSE(rejected.ok());
    CHECK(rejected.message().find("first MODE track") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);

    auto moved = psd::test::must(psd::load_manifest(out / "disc.json"));
    REQUIRE(moved.tracks.size() >= 2U);
    moved.tracks[0].type = "AUDIO";
    moved.tracks[1].type = "MODE2/2352";
    psd::test::must(psd::save_manifest(moved, out / "moved-mode.json"));
    const auto moved_build = psd::build_disc(out / "moved-mode.json", dir / "kept");
    CHECK_FALSE(moved_build.ok());
    CHECK(moved_build.message().find("first MODE track") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);

    auto secondary = psd::test::must(psd::load_manifest(out / "disc.json"));
    secondary.tracks[1].type = "MODE2/2352";
    psd::test::must(psd::save_manifest(secondary, out / "secondary.json"));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "secondary.json", dir / "secondary"));
    CHECK(psd::test::must(psd::inspect_disc(rebuilt, false)).track_count >= 2U);
}

TEST_CASE("a nondefault track number stays in the rebuilt cue") {
    const auto dir = psd::test::make_temp_dir("track_number");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.iso_path, out, {}));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    REQUIRE(manifest.tracks.size() == 1U);
    manifest.tracks[0].number = 7;
    psd::test::must(psd::save_manifest(manifest, out / "disc.json"));
    const auto rebuilt = psd::test::must(psd::build_disc(out / "disc.json", dir / "seven"));
    CHECK(rebuilt.extension() == ".cue");
    const auto cue = psd::test::must(psd::read_binary_file(rebuilt));
    const std::string text(cue.begin(), cue.end());
    CHECK(text.find("TRACK 07 MODE1/2048") != std::string::npos);
    const auto again = dir / "again";
    psd::test::must(psd::extract_disc(rebuilt, again, {}));
    const auto reloaded = psd::test::must(psd::load_manifest(again / "disc.json"));
    REQUIRE(reloaded.tracks.size() == 1U);
    CHECK(reloaded.tracks[0].number == 7U);
    CHECK(psd::test::must(psd::read_binary_file(std::filesystem::path(rebuilt).replace_extension(".bin"))) ==
          psd::test::must(psd::read_binary_file(disc.iso_path)));
}

TEST_CASE("an extra index must stay inside its track") {
    const auto dir = psd::test::make_temp_dir("index_bound");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto out = dir / "out";
    psd::test::must(psd::extract_disc(disc.cue_path, out, {}));
    psd::test::must(psd::build_disc(out / "disc.json", dir / "kept"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept.cue"));
    auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    std::uint32_t end = 0;
    for (const auto& track : manifest.tracks) {
        if (track.is_data) {
            end = track.sector_count;
        }
    }
    REQUIRE(end > 1U);
    manifest.tracks[0].extra_indexes = {psd::ManifestIndex{2, msf(end)}};
    psd::test::must(psd::save_manifest(manifest, out / "boundary.json"));
    const auto boundary = psd::build_disc(out / "boundary.json", dir / "kept");
    CHECK_FALSE(boundary.ok());
    CHECK(boundary.message().find("inconsistent") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
    manifest.tracks[0].extra_indexes = {psd::ManifestIndex{2, msf(end + 1U)}};
    psd::test::must(psd::save_manifest(manifest, out / "past.json"));
    const auto past = psd::build_disc(out / "past.json", dir / "kept");
    CHECK_FALSE(past.ok());
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept.cue")) == before_cue);
    manifest.tracks[0].extra_indexes = {psd::ManifestIndex{2, msf(end - 1U)}};
    psd::test::must(psd::save_manifest(manifest, out / "inside.json"));
    const auto inside = psd::test::must(psd::build_disc(out / "inside.json", dir / "inside"));
    const auto cue = psd::test::must(psd::read_binary_file(inside));
    const std::string text(cue.begin(), cue.end());
    CHECK(text.find("INDEX 02 " + msf(end - 1U)) != std::string::npos);
}

TEST_CASE("an invalid gap kind is rejected before the image is replaced") {
    const auto dir = psd::test::make_temp_dir("gap_kind");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto cooked = dir / "cooked";
    psd::test::must(psd::extract_disc(disc.iso_path, cooked, {}));
    psd::test::must(psd::build_disc(cooked / "disc.json", dir / "kept-iso"));
    const auto before_iso = psd::test::must(psd::sha256_file(dir / "kept-iso.iso"));
    auto cooked_manifest = psd::test::must(psd::load_manifest(cooked / "disc.json"));
    bool cooked_gap = false;
    for (auto& gap : cooked_manifest.gaps) {
        if (gap.kind == "raw_blob") {
            gap.kind = "raw_blbo";
            cooked_gap = true;
        }
    }
    REQUIRE(cooked_gap);
    psd::test::must(psd::save_manifest(cooked_manifest, cooked / "typo.json"));
    const auto cooked_build = psd::build_disc(cooked / "typo.json", dir / "kept-iso");
    CHECK_FALSE(cooked_build.ok());
    CHECK(cooked_build.message().find("not valid for this image") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept-iso.iso")) == before_iso);

    const auto raw = dir / "raw";
    psd::test::must(psd::extract_disc(disc.cue_path, raw, {}));
    psd::test::must(psd::build_disc(raw / "disc.json", dir / "kept-raw"));
    const auto before_bin = psd::test::must(psd::sha256_file(dir / "kept-raw.bin"));
    const auto before_cue = psd::test::must(psd::sha256_file(dir / "kept-raw.cue"));
    auto raw_manifest = psd::test::must(psd::load_manifest(raw / "disc.json"));
    bool raw_gap = false;
    for (auto& gap : raw_manifest.gaps) {
        if (gap.kind == "zero_form2_no_edc") {
            gap.kind = "zero_2048";
            raw_gap = true;
        }
    }
    REQUIRE(raw_gap);
    psd::test::must(psd::save_manifest(raw_manifest, raw / "cooked-kind.json"));
    const auto raw_build = psd::build_disc(raw / "cooked-kind.json", dir / "kept-raw");
    CHECK_FALSE(raw_build.ok());
    CHECK(raw_build.message().find("not valid for this image") != std::string::npos);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept-raw.bin")) == before_bin);
    CHECK(psd::test::must(psd::sha256_file(dir / "kept-raw.cue")) == before_cue);
}
