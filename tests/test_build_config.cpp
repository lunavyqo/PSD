#include "cli_runner.hpp"
#include "psd/exe_build.hpp"
#include "psd/util.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <chrono>
#include <string>
#include <string_view>

namespace {

void write_text(const std::filesystem::path& path, std::string_view text) {
    psd::test::must(psd::write_binary_file(
        path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size())));
}

bool contains_arg(const psd::CompilePlan& plan, std::string_view text) {
    for (const auto& step : plan.steps) {
        if (step.arguments.find(text) != std::string::npos || psd::path_to_utf8(step.program).find(text) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::filesystem::path write_fake_dosbox(const std::filesystem::path& dir) {
#ifdef _WIN32
    const auto dosbox = dir / "dosbox.cmd";
    write_text(dosbox,
               "@echo off\r\n"
               "copy /Y psdrun.bat \"%~dp0captured.bat\" >nul\r\n"
               "if errorlevel 1 exit /b 1\r\n"
               "copy /Y cpp.rsp \"%~dp0captured.rsp\" >nul\r\n"
               "if errorlevel 1 exit /b 1\r\n"
               ">src.obj echo obj\r\n"
               ">step2.log echo 0 error(s)\r\n"
               ">>step2.log echo completed\r\n"
               "exit /b 0\r\n");
    return dosbox;
#else
    const auto dosbox = dir / "dosbox.sh";
    write_text(dosbox,
               "#!/bin/sh\n"
               "here=$(dirname \"$0\")\n"
               "cp -f psdrun.bat \"$here/captured.bat\" || exit 1\n"
               "cp -f cpp.rsp \"$here/captured.rsp\" || exit 1\n"
               "printf 'obj\\n' > src.obj\n"
               "printf '0 error(s)\\n' > step2.log\n"
               "printf 'completed\\n' >> step2.log\n"
               "exit 0\n");
    std::filesystem::permissions(dosbox, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                                              std::filesystem::perms::owner_exec);
    return dosbox;
#endif
}

}  // namespace

TEST_CASE("psd.json stores named psyq compiler profiles") {
    const auto dir = psd::test::make_temp_dir("compiler-profiles");
    const char* text = R"({
      "toolchain": "psyq",
      "psyq": "tools/psyq36",
      "dosbox": "tools/dosbox.exe",
      "compilers": {
        "psyq35": {"toolchain": "psyq", "psyq": "tools/psyq35"},
        "psyq36": {"toolchain": "psyq40", "psyq40": "tools/psyq40"}
      }
    })";
    const auto config = psd::test::must(psd::parse_psd_config(text, dir));
    CHECK(config.compilers.size() == 2);
    const auto psyq35 = psd::test::must(psd::resolve_compiler(config, "psyq35"));
    CHECK(psyq35.host == psd::CompilerHost::Dos);
    CHECK(psyq35.root.filename() == "psyq35");
    CHECK(psyq35.dosbox.filename() == "dosbox.exe");
    CHECK(psyq35.preprocessor.filename() == "CPPPSX.EXE");
    CHECK(psyq35.compiler.filename() == "CC1PSX.EXE");
    CHECK(psyq35.assembler.filename() == "ASPSX.EXE");
    const auto psyq36 = psd::test::must(psd::resolve_compiler(config, "psyq36"));
    CHECK(psyq36.host == psd::CompilerHost::Native);
    CHECK(psyq36.root.filename() == "psyq40");

    const auto bad_type = psd::parse_psd_config("{\"psyq\": 1}", dir);
    REQUIRE_FALSE(bad_type.ok());
    CHECK(bad_type.message().find("psyq") != std::string::npos);
    const auto bad_profile = psd::parse_psd_config("{\"compilers\": {\"old\": {\"toolchain\": \"gnu\"}}}", dir);
    REQUIRE_FALSE(bad_profile.ok());
    CHECK(bad_profile.message().find("psyq") != std::string::npos);

    const auto missing = psd::resolve_compiler(config, "nope");
    REQUIRE_FALSE(missing.ok());
    CHECK(missing.message().find("nope") != std::string::npos);
    CHECK(missing.message().find("not in psd.json") != std::string::npos);

    psd::CompileInput input;
    input.source = dir / "src" / "main.c";
    input.output = dir / "main.obj";
    input.defines = {"USER=1"};
    input.optimize = "O2";
    input.small_data = "G8";
    input.includes = {dir / "include"};
    const auto plan = psd::test::must(psd::plan_compile(psyq35, input));
    CHECK(plan.host == psd::CompilerHost::Dos);
    CHECK(contains_arg(plan, "-DUSER=1"));
    CHECK(contains_arg(plan, "-O2"));
    CHECK(contains_arg(plan, "-G8"));
    CHECK(contains_arg(plan, "CPPPSX.EXE"));
    CHECK(contains_arg(plan, "CC1PSX.EXE"));
    CHECK(contains_arg(plan, "ASPSX.EXE"));
    CHECK(contains_arg(plan, "src.c"));
    CHECK_FALSE(contains_arg(plan, "main.c"));
    input.source = dir / "func_8002C43C.c";
    const auto long_name = psd::test::must(psd::plan_compile(psyq35, input));
    CHECK(contains_arg(long_name, "src.c"));
    CHECK_FALSE(contains_arg(long_name, "func_8002C43C.c"));
    REQUIRE(plan.steps.size() == 3);
    CHECK(plan.steps[0].name == "preprocess");
    CHECK(plan.steps[0].arguments.find("-o") == std::string::npos);
    CHECK(plan.steps[0].arguments.find("src.c src.i") != std::string::npos);
    CHECK(plan.steps[0].arguments.find("-ID:/") != std::string::npos);
    CHECK(plan.steps[0].arguments.find(":\\") == std::string::npos);
    CHECK(plan.steps[1].arguments.find("-o src.s src.i") != std::string::npos);
    const auto native = psd::test::must(psd::plan_compile(psyq36, input));
    CHECK(native.host == psd::CompilerHost::Native);
    CHECK(native.steps[0].arguments.find("-o src.i ") != std::string::npos);
}

TEST_CASE("dos compile feeds CPPPSX from a response file and captures DJGPP diagnostics") {
    const auto dir = psd::test::make_temp_dir("dos-cpp-rsp");
    write_text(dir / "main.c", "int probe(void) { return 1; }\n");
    std::filesystem::create_directories(dir / "include");
    const auto tools = dir / "psyq";
    std::filesystem::create_directories(tools);
    write_text(tools / "CPPPSX.EXE", "");
    write_text(tools / "CC1PSX.EXE", "");
    write_text(tools / "ASPSX.EXE", "");
    const auto dosbox = write_fake_dosbox(dir);

    psd::PsdConfig config;
    config.toolchain = "psyq";
    config.psyq = tools;
    config.dosbox = dosbox;
    psd::CompileInput input;
    input.source = dir / "main.c";
    input.output = dir / "main.obj";
    input.includes = {dir / "include"};
    input.defines = {"USER=1"};
    input.optimize = "O2";
    input.small_data = "G8";
    psd::test::must(psd::compile_c_source(config, "", input));

    const auto bat_bytes = psd::test::must(psd::read_binary_file(dir / "captured.bat"));
    const auto rsp_bytes = psd::test::must(psd::read_binary_file(dir / "captured.rsp"));
    const std::string bat(bat_bytes.begin(), bat_bytes.end());
    const std::string rsp(rsp_bytes.begin(), rsp_bytes.end());
    CHECK(bat.find("set GO32=2r1\r\n") != std::string::npos);
    CHECK(bat.find("p:\\CPPPSX.EXE @cpp.rsp > step0.log\r\n") != std::string::npos);
    CHECK(bat.find("p:\\CC1PSX.EXE -quiet -O2 -G8 -o src.s src.i > step1.log\r\n") != std::string::npos);
    CHECK(bat.find("-o src.i src.c") == std::string::npos);
    CHECK(rsp.find("-DUSER=1\r\n") != std::string::npos);
    CHECK(rsp.find("-ID:/\r\n") != std::string::npos);
    CHECK(rsp.find("-IE:/\r\n") != std::string::npos);
    CHECK(rsp.find(":\\") == std::string::npos);
    CHECK(rsp.find("-o\r\n") == std::string::npos);
    const auto src_c = rsp.find("src.c\r\n");
    const auto src_i = rsp.find("src.i\r\n");
    CHECK(src_c != std::string::npos);
    CHECK(src_i != std::string::npos);
    CHECK(src_c < src_i);
}

TEST_CASE("build manifests reject unknown optimization and remember source names") {
    const auto dir = psd::test::make_temp_dir("build-manifest");
    const auto bad = psd::parse_build_manifest(R"({
      "output": "out",
      "optimize": "O9",
      "modules": [{
        "name": "main",
        "object": "main.exe",
        "delinks": "delinks.txt",
        "symbols": "symbols.txt",
        "relocs": "relocs.txt",
        "sources": [{"file": "src/main.c"}]
      }]
    })",
                                               dir);
    REQUIRE_FALSE(bad.ok());
    CHECK(bad.message().find("O1") != std::string::npos);

    const auto manifest = psd::test::must(psd::parse_build_manifest(R"({
      "output": "out",
      "compiler": "psyq36",
      "includes": ["include"],
      "defines": ["GAME=1"],
      "optimize": "O2",
      "small_data": "G8",
      "modules": [{
        "name": "main",
        "object": "main.exe",
        "delinks": "delinks.txt",
        "symbols": "symbols.txt",
        "relocs": "relocs.txt",
        "sources": [{"file": "src/main.c", "optimize": "O1", "small_data": "G0"}]
      }]
    })",
                                                                   dir));
    CHECK(manifest.optimize == "-O2");
    CHECK(manifest.small_data == "-G8");
    CHECK(manifest.output.filename() == "out");
    REQUIRE(manifest.modules.size() == 1);
    REQUIRE(manifest.modules[0].sources.size() == 1);
    CHECK(manifest.modules[0].sources[0].delink == "src/main.c");
    CHECK(manifest.modules[0].sources[0].file.filename() == "main.c");
    CHECK(manifest.modules[0].sources[0].optimize == "-O1");
    CHECK(manifest.modules[0].sources[0].small_data == "-G0");
    CHECK(manifest.modules[0].sources[0].includes.empty());
    CHECK(manifest.includes.size() == 1);

    const auto cpp = psd::parse_build_manifest(R"({
      "modules": [{
        "name": "main",
        "object": "main.exe",
        "delinks": "delinks.txt",
        "symbols": "symbols.txt",
        "relocs": "relocs.txt",
        "sources": ["src/main.cpp"]
      }]
    })",
                                               dir);
    REQUIRE_FALSE(cpp.ok());
    CHECK(cpp.message().find(".c") != std::string::npos);

    CHECK(psd::test::must(psd::canonical_optimize("-O1")) == "-O1");
    CHECK(psd::test::must(psd::canonical_small_data("0")) == "-G0");
}

TEST_CASE("compiler ranges supply settings for the code inside them") {
    const auto dir = psd::test::make_temp_dir("compiler-ranges");
    write_text(dir / "delinks.txt",
               ".text start:0x80010000 end:0x80020000 kind:code align:4\n"
               ".data start:0x80020000 end:0x80030000 kind:data align:4\n"
               "src/game.c:\n"
               "    .text start:0x80010000 end:0x80018000\n"
               "src/lib.c:\n"
               "    .data start:0x80020000 end:0x80020010\n"
               "    .text start:0x80018000 end:0x80018040\n"
               "src/own.c:\n"
               "    .text start:0x80018040 end:0x80018080\n"
               "src/table.c:\n"
               "    .data start:0x80020010 end:0x80020020\n"
               "src/cross.c:\n"
               "    .text start:0x8001F000 end:0x80020000\n");
    const auto parse = [&](const std::string& ranges, const std::string& sources) {
        return psd::parse_build_manifest(R"({"optimize": "O2", "small_data": "G8", "modules": [{
          "name": "main", "object": "main.exe", "delinks": "delinks.txt",
          "symbols": "symbols.txt", "relocs": "relocs.txt",
          "compiler_ranges": )" + ranges + R"(, "sources": )" + sources + "}]}",
                                         dir);
    };
    const std::string lib = R"([{"start": "0x80018000", "end": "0x8001F800", "compiler": "old",
                                 "optimize": "O3", "small_data": "G0", "auto_merge": false, "note": "library"}])";

    auto manifest = psd::test::must(parse(lib, R"(["src/game.c", "src/lib.c",
        {"file": "src/renamed.c", "delink": "own", "optimize": "O1"}, "src/table.c"])"));
    auto& module = manifest.modules[0];
    REQUIRE(module.compiler_ranges.size() == 1);
    CHECK(module.compiler_ranges[0].start == 0x80018000U);
    CHECK(module.compiler_ranges[0].end == 0x8001F800U);
    CHECK_FALSE(module.compiler_ranges[0].auto_merge);
    CHECK(module.compiler_ranges[0].note == "library");

    psd::test::must(psd::apply_compiler_ranges(module));
    CHECK(module.sources[0].compiler.empty());
    CHECK(module.sources[0].optimize.empty());
    CHECK(module.sources[1].compiler == "old");
    CHECK(module.sources[1].optimize == "-O3");
    CHECK(module.sources[1].small_data == "-G0");
    CHECK(module.sources[2].compiler == "old");
    CHECK(module.sources[2].optimize == "-O1");
    CHECK(module.sources[3].compiler.empty());

    auto crossing = psd::test::must(parse(lib, R"(["src/cross.c"])"));
    const auto crossed = psd::apply_compiler_ranges(crossing.modules[0]);
    REQUIRE_FALSE(crossed.ok());
    CHECK(crossed.message().find("src/cross.c") != std::string::npos);

    CHECK_FALSE(parse("{}", "[]").ok());
    CHECK_FALSE(parse(R"([{"start": "0x80018000"}])", "[]").ok());
    CHECK_FALSE(parse(R"([{"start": "0x80018000", "end": "0x80018000"}])", "[]").ok());
    CHECK_FALSE(parse(R"([{"start": "0x80018000", "end": "0x80019000", "optimize": "O9"}])", "[]").ok());
    CHECK_FALSE(parse(R"([{"start": "0x80018000", "end": "0x80019000", "optimise": "O3"}])", "[]").ok());
    CHECK_FALSE(parse(R"([{"start": "0x80018000", "end": "0x80019000", "auto_merge": "no"}])", "[]").ok());
    const auto overlap = parse(R"([{"start": "0x80018000", "end": "0x80019000"},
                                   {"start": "0x80018FFC", "end": "0x8001A000"}])",
                               "[]");
    REQUIRE_FALSE(overlap.ok());
    CHECK(overlap.message().find("overlap") != std::string::npos);
    CHECK(parse(R"([{"start": "0x80018000", "end": "0x80019000"}, {"start": "0x80019000", "end": "0x8001A000"}])", "[]").ok());
}

TEST_CASE("compile cache rebuilds when content changes and skips a timestamp touch") {
    psd::CacheObservation now;
    now.output_exists = true;
    now.record.source = "src/main.c";
    now.record.compiler = "psyq35";
    now.record.flags = "-O2";
    now.record.output = "build/main.obj";
    now.record.mtime = 10;
    now.record.hash = "aaaa";
    psd::CacheDep header;
    header.path = "include/used.h";
    header.mtime = 4;
    header.hash = "bbbb";
    now.record.deps.push_back(header);
    auto saved = now.record;
    CHECK(psd::judge_cache(&saved, now) == psd::CacheAction::Fresh);
    saved.mtime = 11;
    saved.deps[0].mtime = 5;
    CHECK(psd::judge_cache(&saved, now) == psd::CacheAction::UpdateTime);
    saved.hash = "cccc";
    CHECK(psd::judge_cache(&saved, now) == psd::CacheAction::Rebuild);
    saved = now.record;
    saved.flags = "-O1";
    CHECK(psd::judge_cache(&saved, now) == psd::CacheAction::Rebuild);
    saved = now.record;
    saved.compiler = "psyq36";
    CHECK(psd::judge_cache(&saved, now) == psd::CacheAction::Rebuild);
    now.output_exists = false;
    CHECK(psd::judge_cache(&now.record, now) == psd::CacheAction::Rebuild);
    CHECK(psd::judge_cache(nullptr, now) == psd::CacheAction::Rebuild);
    saved = now.record;
    saved.hash.clear();
    saved.deps[0].hash.clear();
    now.output_exists = true;
    CHECK(psd::judge_cache(&saved, now) == psd::CacheAction::Fresh);
    saved.mtime = 99;
    CHECK(psd::judge_cache(&saved, now) == psd::CacheAction::Rebuild);

    const auto dir = psd::test::make_temp_dir("compile-cache");
    write_text(dir / "used.h", "extern int used;\n");
    write_text(dir / "inner.h", "extern int inner;\n");
    write_text(dir / "nested.h", "#include \"inner.h\"\n");
    write_text(dir / "main.c",
               "#include \"used.h\"\n"
               "#include <missing_system.h>\n"
               "// #include \"nope.h\"\n"
               "/* #include \"nope2.h\" */\n"
               "const char* text = \"#include \\\"nope3.h\\\"\";\n"
               "#if 0\n"
               "#include \"missing_if0.h\"\n"
               "#endif\n"
               "#ifdef NOT_A_DEFINE\n"
               "#include \"missing_ifdef.h\"\n"
               "#else\n"
               "#include \"nested.h\"\n"
               "#endif\n");
    const auto output = dir / "main.obj";
    write_text(output, "obj");
    psd::CompileCacheQuery query;
    query.source = dir / "main.c";
    query.output = output;
    query.compiler = "psyq35";
    query.flags = "-O2\n-G8\n";
    auto observed = psd::test::must(psd::observe_compile_cache(query));
    REQUIRE(observed.record.deps.size() == 3);
    CHECK(observed.record.deps[0].path.find("used.h") != std::string::npos);
    CHECK(observed.record.deps[1].path.find("nested.h") != std::string::npos);
    CHECK(observed.record.deps[2].path.find("inner.h") != std::string::npos);
    CHECK(observed.output_exists);
    auto stored = observed.record;
    CHECK(psd::judge_cache(&stored, observed) == psd::CacheAction::Fresh);

    const auto stamp = std::filesystem::last_write_time(query.source);
    std::filesystem::last_write_time(query.source, stamp + std::chrono::seconds(45));
    auto touched = psd::test::must(psd::observe_compile_cache(query));
    CHECK(touched.record.hash == observed.record.hash);
    CHECK(psd::judge_cache(&stored, touched) == psd::CacheAction::UpdateTime);

    write_text(dir / "main.c",
               "#include \"used.h\"\n"
               "#include <missing_system.h>\n"
               "#include \"nested.h\"\n"
               "int changed;\n");
    auto edited = psd::test::must(psd::observe_compile_cache(query));
    CHECK(psd::judge_cache(&stored, edited) == psd::CacheAction::Rebuild);

    write_text(dir / "inner.h", "extern int inner_changed;\n");
    auto header_changed = psd::test::must(psd::observe_compile_cache(query));
    CHECK(psd::judge_cache(&edited.record, header_changed) == psd::CacheAction::Rebuild);

    std::filesystem::remove(output);
    auto missing_output = psd::test::must(psd::observe_compile_cache(query));
    CHECK(psd::judge_cache(&header_changed.record, missing_output) == psd::CacheAction::Rebuild);

    query.flags = "-O1\n-G0\n";
    write_text(output, "obj");
    auto flags = psd::test::must(psd::observe_compile_cache(query));
    CHECK(psd::judge_cache(&stored, flags) == psd::CacheAction::Rebuild);
    query.compiler = "psyq36";
    query.flags = "-O2\n-G8\n";
    auto compiler = psd::test::must(psd::observe_compile_cache(query));
    CHECK(psd::judge_cache(&stored, compiler) == psd::CacheAction::Rebuild);

    write_text(dir / "bad.c", "#include \"missing.h\"\n");
    psd::CompileCacheQuery bad_query = query;
    bad_query.source = dir / "bad.c";
    const auto bad = psd::observe_compile_cache(bad_query);
    REQUIRE_FALSE(bad.ok());
    CHECK(bad.message().find("missing.h") != std::string::npos);

    const auto cache_path = dir / "cache.json";
    psd::test::must(psd::save_build_cache(cache_path, {observed.record}));
    const auto loaded = psd::test::must(psd::load_build_cache(cache_path));
    REQUIRE(loaded.size() == 1);
    CHECK(loaded[0].hash == observed.record.hash);
    CHECK(loaded[0].deps.size() == observed.record.deps.size());
}

TEST_CASE("compile and build commands validate arguments before running tools") {
    const auto help = psd::test::run_psd({L"--help"});
    CHECK(help.code == 0);
    CHECK(help.output.find("exe diff") != std::string::npos);
    CHECK(help.output.find("exe link") != std::string::npos);
    CHECK(help.output.find("exe compile") != std::string::npos);
    CHECK(help.output.find("exe build") != std::string::npos);
    CHECK(help.output.find("exe delink") != std::string::npos);
    CHECK(help.output.find("compilers") != std::string::npos);

    CHECK(psd::test::run_psd({L"exe", L"compile"}).code == 2);
    CHECK(psd::test::run_psd({L"exe", L"build"}).code == 2);
    CHECK(psd::test::run_psd({L"exe", L"link"}).code == 2);
    const auto optimize = psd::test::run_psd({L"exe", L"compile", L"src.c", L"-o", L"out.obj", L"--optimize", L"O9"});
    CHECK(optimize.code == 2);
    CHECK(optimize.output.find("O1") != std::string::npos);

    const auto dir = psd::test::make_temp_dir("compile-cli");
    write_text(dir / "main.c", "int main(void) { return 0; }\n");
    write_text(dir / "psd.json",
               "{\n"
               "  \"toolchain\": \"psyq\",\n"
               "  \"psyq\": \"tools/psyq\",\n"
               "  \"dosbox\": \"tools/dosbox.exe\",\n"
               "  \"compilers\": {\"psyq36\": {\"toolchain\": \"psyq\"}}\n"
               "}\n");
    const auto unknown = psd::test::run_psd({L"exe", L"compile", (dir / "main.c").wstring(), L"-o", (dir / "main.obj").wstring(),
                                             L"--compiler", L"nope", L"--config", (dir / "psd.json").wstring()});
    CHECK(unknown.code == 1);
    CHECK(unknown.output.find("nope") != std::string::npos);
    CHECK(unknown.output.find("not in psd.json") != std::string::npos);

    const auto tools = dir / "tools";
    std::filesystem::create_directories(tools);
    auto tools_path = psd::path_to_utf8(tools);
    for (char& character : tools_path) {
        if (character == '\\') {
            character = '/';
        }
    }
    write_text(dir / "empty.json", std::string("{\n  \"toolchain\": \"psyq\",\n  \"psyq\": \"") + tools_path +
                                       "\",\n  \"dosbox\": \"dosbox.exe\"\n}\n");
    const auto missing_tool = psd::test::run_psd({L"exe", L"compile", (dir / "main.c").wstring(), L"-o", (dir / "main.obj").wstring(),
                                                  L"-O2", L"-G8", L"--config", (dir / "empty.json").wstring()});
    CHECK(missing_tool.code == 1);
    CHECK(missing_tool.output.find("CPPPSX") != std::string::npos);

    CHECK(psd::test::must(psd::canonical_optimize("O0")) == "-O0");
    CHECK(psd::test::must(psd::canonical_optimize("-O0")) == "-O0");
    CHECK(psd::test::must(psd::canonical_optimize("0")) == "-O0");
    CHECK(psd::test::must(psd::canonical_optimize("none")) == "-O0");

    psd::ResolvedCompiler comp;
    comp.host = psd::CompilerHost::Dos;
    comp.preprocessor = "CPPPSX.EXE";
    comp.compiler = "CC1PSX.EXE";
    comp.assembler = "ASPSX.EXE";
    psd::CompileInput o0_input;
    o0_input.source = dir / "main.c";
    o0_input.output = dir / "main.obj";
    o0_input.optimize = "-O0";
    o0_input.small_data = "-G8";
    const auto o0_plan = psd::test::must(psd::plan_compile(comp, o0_input));
    CHECK(o0_plan.steps[0].arguments.find("-D__OPTIMIZE__") == std::string::npos);
    CHECK(o0_plan.steps[1].arguments.find("-O0") != std::string::npos);
    CHECK(o0_plan.steps[1].arguments.find("-G8") != std::string::npos);

    const auto o0_cli = psd::test::run_psd({L"exe", L"compile", (dir / "main.c").wstring(), L"-o", (dir / "main.obj").wstring(),
                                            L"-O0", L"-G8", L"--config", (dir / "empty.json").wstring()});
    CHECK(o0_cli.code == 1);
    CHECK(o0_cli.output.find("CPPPSX") != std::string::npos);

    CHECK(psd::test::must(psd::canonical_optimize("O3")) == "-O3");
    auto o3_input = o0_input;
    o3_input.optimize = "-O3";
    const auto o3_plan = psd::test::must(psd::plan_compile(comp, o3_input));
    CHECK(o3_plan.steps[0].arguments.find("-D__OPTIMIZE__") != std::string::npos);
    CHECK(o3_plan.steps[1].arguments.find("-O3") != std::string::npos);
    const auto o3_cli = psd::test::run_psd({L"exe", L"compile", (dir / "main.c").wstring(), L"-o", (dir / "main.obj").wstring(),
                                            L"-O3", L"-G0", L"--config", (dir / "empty.json").wstring()});
    CHECK(o3_cli.code == 1);
    CHECK(o3_cli.output.find("CPPPSX") != std::string::npos);

    const auto build_help = psd::test::run_psd({L"exe", L"build", L"--help"});
    CHECK(build_help.code == 0);
    CHECK(build_help.output.find("--module") != std::string::npos);
    CHECK(build_help.output.find("--jobs") != std::string::npos);
}
