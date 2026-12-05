#include "psd/manifest.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <fstream>
#include <string>

TEST_CASE("manifest save and load preserve the disc description") {
    psd::DiscManifest manifest;
    manifest.source_format = "cue_bin_2352";
    manifest.total_data_sectors = 79;
    manifest.original_disc_sha256 = "abc";
    manifest.raw_2352 = true;
    manifest.system_area_file = "system_area.bin";
    manifest.volume_descriptors_file = "meta/volume_descriptors.bin";
    manifest.l_path_table_file = "meta/l_path_table.bin";
    manifest.m_path_table_file = "meta/m_path_table.bin";
    manifest.l_path_table_lba = 18;
    manifest.m_path_table_lba = 19;
    manifest.l_path_table_size = 24;
    manifest.m_path_table_size = 24;
    manifest.volume_descriptor_lbas = {16, 17};
    manifest.volume_descriptor_subheaders.push_back(psd::SubheaderSpec{1, 2, 0x08, 0});
    manifest.pvd.system_id = "PLAYSTATION";
    manifest.pvd.volume_id = "PSDDISC";
    manifest.pvd.volume_space_size = 79;
    manifest.pvd.cd_xa = true;
    manifest.boot.boot_raw = "cdrom:\\SLUS_009.99;1";
    manifest.boot.boot_path = "SLUS_009.99";
    manifest.boot.tcb = 4;
    manifest.boot.event = 0x10;
    manifest.boot.stack = 0x801FFF00U;
    manifest.boot.extra.emplace_back("REGION", "NTSC");
    const std::string title("\x93\x8c\x8e\x96", 4);
    manifest.boot.extra.emplace_back("TITLE", title);
    manifest.boot.has_exe = true;
    manifest.boot.exe_iso_path = "SLUS_009.99";
    manifest.boot.exe.load_addr = 0x80010000U;
    manifest.boot.exe.initial_pc = 0x80012340U;
    manifest.boot.exe.text_size = 2500;
    manifest.boot.exe.file_size = 4224;
    manifest.boot.exe.trailing_bytes = 128;
    manifest.boot.exe.region_marker = "Sony Computer Entertainment Inc. for North America area";

    psd::ManifestTrack track;
    track.number = 2;
    track.type = "AUDIO";
    track.sector_size = 2352;
    track.sector_count = 20;
    track.pregap_sectors = 5;
    track.index00 = "00:01:04";
    track.index01 = "00:01:09";
    track.sha256 = "track";
    manifest.tracks.push_back(track);

    psd::ManifestDirectory directory;
    directory.path = "";
    directory.lba = 20;
    directory.size = 2048;
    directory.raw_file = "meta/dir_0.bin";
    directory.subheaders.push_back(psd::SubheaderSpec{0, 0, 0x89, 0});
    psd::ManifestDirEntry dot;
    dot.raw_identifier.assign(1, '\0');
    dot.extent_lba = 20;
    dot.data_length = 2048;
    dot.timestamp = {96, 7, 22, 13, 0, 0, 0};
    dot.flags = 0x02;
    dot.xa_present = true;
    dot.xa_attributes = 0x8D55;
    directory.entries.push_back(dot);
    manifest.directories.push_back(directory);

    psd::ManifestFile readme;
    readme.iso_path = "README.TXT";
    readme.raw_identifier = "README.TXT;1";
    readme.host_path = "files/README.TXT";
    readme.lba = 27;
    readme.size = 12;
    readme.sector_count = 1;
    readme.extraction_mode = "data_2048";
    readme.timestamp = {96, 7, 22, 13, 0, 0, 0};
    readme.tail_hex = "ee";
    psd::ManifestExtent extent;
    extent.lba = 27;
    extent.sector_count = 1;
    extent.data_length = 12;
    extent.tail_hex = "ee";
    readme.extents.push_back(extent);
    psd::SubheaderOverride override_entry;
    override_entry.sector_index = 0;
    override_entry.subheader.submode = 0x89;
    readme.overrides.push_back(override_entry);
    manifest.files.push_back(readme);

    psd::ManifestFile alias;
    alias.iso_path = "ALIAS.TXT";
    alias.raw_identifier = "ALIAS.TXT;1";
    alias.timestamp = {96, 7, 22, 13, 0, 0, 0};
    alias.alias_of = "files/README.TXT";
    alias.extraction_mode = "data_2048";
    manifest.files.push_back(alias);

    psd::ManifestGap gap;
    gap.start_lba = 70;
    gap.count = 5;
    gap.kind = "zero_form2_no_edc";
    gap.subheader.submode = 0x20;
    manifest.gaps.push_back(gap);

    const auto dir = psd::test::make_temp_dir("manifest");
    const auto path = dir / "disc.json";
    psd::test::must(psd::save_manifest(manifest, path));
    const auto loaded = psd::test::must(psd::load_manifest(path));
    CHECK(loaded.source_format == "cue_bin_2352");
    CHECK(loaded.total_data_sectors == 79);
    CHECK(loaded.raw_2352);
    CHECK(loaded.pvd.volume_id == "PSDDISC");
    CHECK(loaded.pvd.cd_xa);
    CHECK(loaded.boot.boot_path == "SLUS_009.99");
    REQUIRE(loaded.boot.tcb.has_value());
    CHECK(*loaded.boot.tcb == 4);
    CHECK(loaded.boot.extra.size() == 2);
    CHECK(loaded.boot.extra[0].first == "REGION");
    CHECK(loaded.boot.extra[0].second == "NTSC");
    CHECK(loaded.boot.extra[1].first == "TITLE");
    CHECK(loaded.boot.extra[1].second == title);
    CHECK(loaded.boot.exe.load_addr == 0x80010000U);
    CHECK(loaded.boot.exe.text_size == 2500);
    CHECK(loaded.boot.exe.file_size == 4224);
    CHECK(loaded.boot.exe.trailing_bytes == 128);
    REQUIRE(loaded.tracks.size() == 1);
    CHECK(loaded.tracks[0].index00 == "00:01:04");
    CHECK(loaded.tracks[0].pregap_sectors == 5);
    REQUIRE(loaded.directories.size() == 1);
    CHECK(loaded.directories[0].entries[0].raw_identifier.size() == 1);
    CHECK(loaded.directories[0].entries[0].raw_identifier[0] == '\0');
    CHECK(loaded.directories[0].entries[0].xa_attributes == 0x8D55);
    REQUIRE(loaded.files.size() == 2);
    CHECK(loaded.files[0].tail_hex == "ee");
    CHECK(loaded.files[0].extents[0].data_length == 12);
    CHECK(loaded.files[0].overrides[0].subheader.submode == 0x89);
    CHECK(loaded.files[1].alias_of == "files/README.TXT");
    REQUIRE(loaded.gaps.size() == 1);
    CHECK(loaded.gaps[0].kind == "zero_form2_no_edc");
    CHECK(loaded.gaps[0].count == 5);

    const auto again = dir / "disc-again.json";
    psd::test::must(psd::save_manifest(loaded, again));
    CHECK(psd::test::must(psd::read_binary_file(path)) == psd::test::must(psd::read_binary_file(again)));
    const auto saved = psd::test::must(psd::read_binary_file(path));
    const std::string json(saved.begin(), saved.end());
    CHECK(json.find('\x93') == std::string::npos);
    CHECK(json.find("938c8e96") != std::string::npos);
}

TEST_CASE("manifest load rejects an unknown schema") {
    const auto path = psd::test::make_temp_dir("manifest_schema") / "disc.json";
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    REQUIRE(out);
    out << "{\"schema_version\":2}\n";
    out.close();
    const auto loaded = psd::load_manifest(path);
    CHECK_FALSE(loaded.ok());
    CHECK(loaded.message().find("schema") != std::string::npos);
}
