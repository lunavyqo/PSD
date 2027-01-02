#pragma once

#include "psd/exe_link.hpp"
#include "psd/result.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace psd {

enum class CompilerHost { Dos, Native };

struct CompilerProfileConfig {
    std::string name;
    std::string toolchain;
    std::filesystem::path psyq;
    std::filesystem::path psyq40;
    std::filesystem::path dosbox;
    std::string preprocessor;
    std::string compiler;
    std::string assembler;
};

struct PsdConfig {
    std::string toolchain;
    std::filesystem::path psyq;
    std::filesystem::path psyq40;
    std::filesystem::path dosbox;
    std::filesystem::path gnu;
    std::vector<CompilerProfileConfig> compilers;
};

struct ResolvedCompiler {
    std::string name;
    CompilerHost host = CompilerHost::Dos;
    std::filesystem::path root;
    std::filesystem::path dosbox;
    std::filesystem::path preprocessor;
    std::filesystem::path compiler;
    std::filesystem::path assembler;
};

struct CompileInput {
    std::filesystem::path source;
    std::filesystem::path output;
    std::vector<std::filesystem::path> includes;
    std::vector<std::string> defines;
    std::string optimize;
    std::string small_data;
};

struct CompileStep {
    std::string name;
    std::filesystem::path program;
    std::string arguments;
};

struct CompilePlan {
    CompilerHost host = CompilerHost::Dos;
    std::filesystem::path dosbox;
    std::filesystem::path tools;
    std::vector<std::filesystem::path> mounts;
    std::vector<CompileStep> steps;
};

struct BuildSource {
    std::filesystem::path file;
    std::string delink;
    std::string compiler;
    std::string optimize;
    std::string small_data;
    std::vector<std::filesystem::path> includes;
    std::vector<std::string> defines;
};

// Compiler settings for sources whose code lies in [start, end).
struct CompilerRange {
    std::uint32_t start = 0;
    std::uint32_t end = 0;
    std::string compiler;
    std::string optimize;
    std::string small_data;
    // When false, exe slice and exe merge leave adjacent files separate.
    bool auto_merge = true;
    // Shown by exe context for functions in this range.
    std::string note;
};

struct BuildModule {
    DelinkModuleSpec spec;
    std::string compiler;
    std::string optimize;
    std::string small_data;
    std::vector<std::filesystem::path> includes;
    std::vector<std::string> defines;
    std::vector<CompilerRange> compiler_ranges;
    std::vector<BuildSource> sources;
};

struct BuildManifest {
    std::filesystem::path output;
    std::string compiler;
    std::string optimize;
    std::string small_data;
    std::vector<std::filesystem::path> includes;
    std::vector<std::string> defines;
    std::vector<BuildModule> modules;
};

struct CacheDep {
    std::string path;
    std::int64_t mtime = 0;
    std::string hash;
};

struct CacheRecord {
    std::string source;
    std::string compiler;
    std::string flags;
    std::string output;
    std::int64_t mtime = 0;
    std::string hash;
    std::vector<CacheDep> deps;
};

struct CacheObservation {
    CacheRecord record;
    bool output_exists = false;
};

enum class CacheAction { Fresh, UpdateTime, Rebuild };

struct CompileCacheQuery {
    std::filesystem::path source;
    std::vector<std::filesystem::path> includes;
    std::string compiler;
    std::string flags;
    std::filesystem::path output;
};

struct BuiltUnit {
    std::string source;
    std::filesystem::path delinked;
    std::filesystem::path compiled;
};

struct BuiltModule {
    std::string name;
    int compiled = 0;
    int cached = 0;
    bool verified = false;
    bool match = false;
    BinaryMismatch compare;
    std::filesystem::path output;
    std::vector<BuiltUnit> units;
    std::string diff;
    std::vector<std::string> suggestions;
};

struct BuildReport {
    std::vector<BuiltModule> modules;
};

struct BuildRequest {
    BuildManifest manifest;
    std::filesystem::path config;
    std::filesystem::path output;
    bool show_diff = false;
    std::vector<std::string> modules;
    int jobs = 0;
};

[[nodiscard]] Result<std::string> canonical_optimize(std::string_view text);
[[nodiscard]] Result<std::string> canonical_small_data(std::string_view text);

[[nodiscard]] Result<PsdConfig> parse_psd_config(std::string_view text, const std::filesystem::path& base);
[[nodiscard]] Result<PsdConfig> load_psd_config(const std::filesystem::path& path);
[[nodiscard]] Result<PsdConfig> load_default_psd_config();

[[nodiscard]] Result<ResolvedCompiler> resolve_compiler(const PsdConfig& config, std::string_view profile);
[[nodiscard]] Result<CompilePlan> plan_compile(const ResolvedCompiler& compiler, const CompileInput& input);
[[nodiscard]] Result<void> compile_c_source(const PsdConfig& config, std::string_view profile, const CompileInput& input);

[[nodiscard]] Result<BuildManifest> parse_build_manifest(std::string_view text, const std::filesystem::path& base);
[[nodiscard]] Result<BuildManifest> load_build_manifest(const std::filesystem::path& path);

// The compiler range that holds [start, end), or nullptr when none does.
// Code that crosses the edge of a range is an error.
[[nodiscard]] Result<const CompilerRange*> find_compiler_range(const BuildModule& module, std::uint32_t start,
                                                               std::uint32_t end);

// Fill each source's unset compiler, optimize, and small_data from the
// compiler range that holds its code in delinks.txt.
[[nodiscard]] Result<void> apply_compiler_ranges(BuildModule& module);

[[nodiscard]] std::string compile_cache_flags(const CompileInput& input);
[[nodiscard]] CacheAction judge_cache(const CacheRecord* saved, const CacheObservation& now);
[[nodiscard]] Result<CacheObservation> observe_compile_cache(const CompileCacheQuery& query);
[[nodiscard]] Result<std::vector<CacheRecord>> load_build_cache(const std::filesystem::path& path);
[[nodiscard]] Result<void> save_build_cache(const std::filesystem::path& path, const std::vector<CacheRecord>& records);

[[nodiscard]] Result<BuildReport> build_modules(const BuildRequest& request);

}  // namespace psd
