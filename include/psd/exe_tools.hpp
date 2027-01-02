#pragma once

#include "psd/exe_build.hpp"
#include "psd/exe_diff.hpp"
#include "psd/result.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace psd {

struct CheckUnitRequest {
    std::filesystem::path manifest;
    std::filesystem::path source;
    std::filesystem::path config;
    std::string symbol;
    std::string optimize;
    std::string small_data;
    std::string compiler;
    std::size_t context = 3;
    bool force_delink = false;
    bool probe = false;
    bool verify = false;
    bool json = false;
};

struct ProbeRow {
    std::string compiler;
    std::string optimize;
    std::string small_data;
    bool ok = false;
    bool match = false;
    std::size_t matched = 0;
    std::size_t total = 0;
    double percent = 0.0;
    double seconds = 0.0;
    std::string error;
};

struct CheckUnitReport {
    std::string module_name;
    std::string source_key;
    std::string compiler;
    std::string optimize;
    std::string small_data;
    bool delinked = false;
    double delink_seconds = 0.0;
    double compile_seconds = 0.0;
    bool match = false;
    ObjDiff diff;
    std::vector<ProbeRow> probe_rows;
    bool verified = false;
    bool verify_match = false;
    double verify_seconds = 0.0;
    std::string verify_detail;
};

Result<CheckUnitReport> check_unit(const CheckUnitRequest& request);

struct ScaffoldSliceRequest {
    std::filesystem::path manifest;
    std::string module;
    std::uint32_t start = 0;
    std::optional<std::uint32_t> end;
    std::size_t count = 0;
    std::filesystem::path functions_file;
    std::string source_file;
    std::string optimize;
    std::string small_data;
    bool dry_run = false;
    bool no_extend = false;
};

struct ScaffoldSliceReport {
    std::string module_name;
    std::string source_file;
    // Effective compiler settings, filled when the module has compiler ranges.
    std::string settings;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
    std::size_t existing_slices = 0;
    std::size_t function_count = 0;
    std::vector<std::string> added_symbols;
    std::vector<std::string> added_cross_symbols;
    std::vector<std::string> added_relocs;
    // The .rodata range the file owns after jump tables were added to it.
    std::string rodata_section;
    std::uint32_t rodata_start = 0;
    std::uint32_t rodata_end = 0;
    // One line per jump table set up, such as "0x80066020 (7 entries)".
    std::vector<std::string> jump_tables;
    // Setup that was left out or may need a manual change.
    std::vector<std::string> notes;
    bool wrote_stub = false;
    bool extended_existing = false;
};

Result<ScaffoldSliceReport> scaffold_slice(const ScaffoldSliceRequest& request);

struct FunctionContextRequest {
    std::filesystem::path manifest;
    std::string module;
    std::uint32_t start = 0;
    std::optional<std::uint32_t> end;
    std::size_t count = 0;
    std::filesystem::path functions_file;
    std::size_t max_structs = 12;
    bool include_hexrays = true;
};

struct FunctionContextReport {
    std::string module_name;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
    std::size_t function_count = 0;
    std::string markdown;
};

Result<FunctionContextReport> build_function_context(const FunctionContextRequest& request);

struct MergeSlicesRequest {
    std::filesystem::path manifest;
    std::filesystem::path config;
    std::string module;
    bool apply = false;
};

struct MergeRun {
    std::string module_name;
    std::string keep_file;
    std::vector<std::string> absorbed_files;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
    std::vector<std::string> static_collisions;
    bool merged = false;
    std::string error;
};

struct MergeModuleSummary {
    std::string module_name;
    std::size_t slice_count = 0;
    std::vector<MergeRun> runs;
};

struct MergeSlicesReport {
    std::vector<MergeModuleSummary> modules;
    std::size_t merged_slices = 0;
};

Result<MergeSlicesReport> merge_slices(const MergeSlicesRequest& request);

}  // namespace psd
