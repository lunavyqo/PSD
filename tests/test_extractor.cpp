#include "psd/extractor.hpp"
#include "psd/manifest.hpp"
#include "psd/sha256.hpp"
#include "psd/util.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <fstream>
#include <string>

TEST_CASE("extractor preserves files, aliases, xa streams, gaps, and splat metadata") {
    const auto dir = psd::test::make_temp_dir("extract");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "disc"));
    const auto out = dir / "out";
    psd::ExtractOptions options;
    options.verify_ecc = true;
    options.strict = true;
    options.emit_splat = true;
    const auto summary = psd::test::must(psd::extract_disc(disc.cue_path, out, options));
    CHECK(summary.volume_id == "PSDDISC");
    CHECK(summary.boot_path == "SLUS_009.99");
    CHECK(summary.tcb == 4);
    CHECK(summary.event == 0x10);
    CHECK(summary.stack == 0x801FFF00U);
    CHECK(summary.has_exe);
    CHECK(summary.exe.load_addr == 0x80010000U);
    CHECK(summary.exe.initial_pc == 0x80012340U);
    CHECK(summary.exe.text_size == 2500);
    CHECK(summary.ecc_failures == 0);
    CHECK(summary.form1_files == 43);
    CHECK(summary.raw_files == 2);
    CHECK(std::filesystem::file_size(out / "system_area.bin") == 16U * 2352U);

    const auto readme = psd::test::must(psd::read_binary_file(out / "files" / "README.TXT"));
    CHECK(std::string(readme.begin(), readme.end()) == disc.readme_text);
    CHECK(psd::sha256_bytes(readme) == psd::sha256_bytes(std::vector<std::uint8_t>(disc.readme_text.begin(), disc.readme_text.end())));
    CHECK_FALSE(std::filesystem::exists(out / "files" / "ALIAS.TXT"));
    const auto exe = psd::test::must(psd::read_binary_file(out / "files" / "SLUS_009.99"));
    CHECK(exe.size() == disc.exe_size);
    const auto music = psd::test::must(psd::read_binary_file(out / "files" / "MUSIC.XA"));
    CHECK(music.size() == static_cast<std::size_t>(disc.music_sectors) * 2352U);
    CHECK(music[24] == 0x5A);
    const auto movie = psd::test::must(psd::read_binary_file(out / "files" / "MOVIE.STR"));
    CHECK(movie.size() == static_cast<std::size_t>(disc.movie_sectors) * 2352U);
    CHECK(movie[18] == 0x08);
    CHECK(movie[2352 + 18] == 0x22);
    const auto nested = psd::test::must(psd::read_binary_file(out / "files" / "NESTED" / "F39"));
    CHECK(std::string(nested.begin(), nested.end()) == "F39");
    const auto hidden_name = "unreferenced/lba_" + std::to_string(disc.unreferenced_lba) + "_1.bin";
    const auto hidden = psd::test::must(psd::read_binary_file(out / hidden_name));
    CHECK(hidden[24] == 0xAB);
    const auto audio = psd::test::must(psd::read_binary_file(out / "tracks" / "track_02.bin"));
    CHECK(audio.size() == static_cast<std::size_t>(disc.audio_sectors) * 2352U);
    CHECK(audio.front() == disc.audio_pregap_byte);
    CHECK(audio.back() == disc.audio_body_byte);

    const auto manifest = psd::test::must(psd::load_manifest(out / "disc.json"));
    bool alias = false;
    bool tail = false;
    bool zero_gap = false;
    for (const auto& file : manifest.files) {
        if (file.iso_path == "ALIAS.TXT") {
            alias = file.alias_of == "files/README.TXT";
        }
        if (file.iso_path == "SLUS_009.99") {
            tail = !file.tail_hex.empty();
        }
    }
    for (const auto& gap : manifest.gaps) {
        if (gap.kind == "zero_form2_no_edc" && gap.count == disc.zero_gap_count) {
            zero_gap = true;
        }
    }
    CHECK(alias);
    CHECK(tail);
    CHECK(zero_gap);
    const auto splat = psd::test::must(psd::read_binary_file(out / "splat.yaml"));
    const auto yaml = std::string(splat.begin(), splat.end());
    CHECK(yaml.find("platform: psx") != std::string::npos);

    auto again = out / "disc-again.json";
    psd::test::must(psd::save_manifest(manifest, again));
    const auto first = psd::test::must(psd::read_binary_file(out / "disc.json"));
    const auto second = psd::test::must(psd::read_binary_file(again));
    CHECK(first == second);

    const auto corrupt_dir = dir / "corrupt";
    std::filesystem::create_directories(corrupt_dir);
    std::filesystem::copy(disc.cue_path, corrupt_dir / "disc.cue");
    auto broken = psd::test::must(psd::read_binary_file(disc.bin_path));
    broken[24] ^= 0xFF;
    psd::test::must(psd::write_binary_file(corrupt_dir / "disc.bin", broken));
    const auto rejected = psd::extract_disc(corrupt_dir / "disc.cue", dir / "rejected", options);
    CHECK_FALSE(rejected.ok());
    CHECK(rejected.message().find("strict") != std::string::npos);
}
