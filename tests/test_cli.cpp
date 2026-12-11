#include "psd/util.hpp"
#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <cstdint>
#include <mach-o/dyld.h>
#endif
#endif

namespace {

struct CommandResult {
    int code = 1;
    std::string output;
};

#if defined(_WIN32)

std::filesystem::path psd_executable() {
    std::wstring buffer(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0) {
        throw std::runtime_error("failed to locate the test executable");
    }
    buffer.resize(length);
    return std::filesystem::path(buffer).parent_path() / "psd.exe";
}

CommandResult run_psd(const std::vector<std::wstring>& args) {
    const auto exe = psd_executable();
    std::wstring command = L"\"" + exe.wstring() + L"\"";
    for (const auto& arg : args) {
        command += L" \"" + arg + L"\"";
    }
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE read_pipe = nullptr;
    HANDLE write_pipe = nullptr;
    if (CreatePipe(&read_pipe, &write_pipe, &security, 0) == 0) {
        throw std::runtime_error("failed to create a pipe");
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = write_pipe;
    startup.hStdError = write_pipe;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION process{};
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    if (CreateProcessW(exe.wstring().c_str(), mutable_command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr,
                       &startup, &process) == 0) {
        CloseHandle(read_pipe);
        CloseHandle(write_pipe);
        throw std::runtime_error("failed to start psd");
    }
    CloseHandle(write_pipe);
    CommandResult result;
    char chunk[4096];
    DWORD read = 0;
    while (ReadFile(read_pipe, chunk, sizeof(chunk), &read, nullptr) != 0 && read > 0) {
        result.output.append(chunk, chunk + read);
    }
    CloseHandle(read_pipe);
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    result.code = static_cast<int>(code);
    return result;
}

#else

std::filesystem::path psd_executable() {
#if defined(__linux__)
    std::string buffer(4096, '\0');
    const auto length = ::readlink("/proc/self/exe", buffer.data(), buffer.size() - 1);
    if (length < 0) {
        throw std::runtime_error("failed to locate the test executable");
    }
    buffer.resize(static_cast<std::size_t>(length));
    return std::filesystem::path(buffer).parent_path() / "psd";
#elif defined(__APPLE__)
    char buffer[4096];
    std::uint32_t size = sizeof(buffer);
    if (_NSGetExecutablePath(buffer, &size) != 0) {
        throw std::runtime_error("failed to locate the test executable");
    }
    return std::filesystem::path(buffer).parent_path() / "psd";
#else
    throw std::runtime_error("failed to locate the test executable");
#endif
}

std::string narrow(const std::wstring& value) { return std::filesystem::path(value).string(); }

CommandResult run_psd(const std::vector<std::wstring>& args) {
    int pipes[2];
    if (::pipe(pipes) != 0) {
        throw std::runtime_error("failed to create a pipe");
    }
    const auto pid = ::fork();
    if (pid < 0) {
        ::close(pipes[0]);
        ::close(pipes[1]);
        throw std::runtime_error("failed to start psd");
    }
    const auto exe = psd_executable();
    if (pid == 0) {
        ::dup2(pipes[1], STDOUT_FILENO);
        ::dup2(pipes[1], STDERR_FILENO);
        ::close(pipes[0]);
        ::close(pipes[1]);
        std::vector<std::string> storage;
        storage.push_back(exe.string());
        for (const auto& arg : args) {
            storage.push_back(narrow(arg));
        }
        std::vector<char*> argv;
        argv.reserve(storage.size() + 1);
        for (auto& stored : storage) {
            argv.push_back(stored.data());
        }
        argv.push_back(nullptr);
        ::execv(storage[0].c_str(), argv.data());
        _exit(127);
    }
    ::close(pipes[1]);
    CommandResult result;
    char chunk[4096];
    while (true) {
        const auto count = ::read(pipes[0], chunk, sizeof(chunk));
        if (count <= 0) {
            break;
        }
        result.output.append(chunk, chunk + count);
    }
    ::close(pipes[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    result.code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    return result;
}

#endif

}  // namespace

TEST_CASE("psd cli extracts, inspects, rebuilds, and verifies") {
    const auto dir = psd::test::make_temp_dir("cli");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto extracted = run_psd({L"rom", L"extract", disc.cue_path.wstring(), L"-o", (dir / "out").wstring(), L"--emit-splat",
                                    L"--verify-ecc"});
    if (extracted.code != 0) {
        throw std::runtime_error(extracted.output);
    }
    CHECK(std::filesystem::exists(dir / "out" / "splat.yaml"));
    CHECK(extracted.output.find("PSDDISC") != std::string::npos);

    const auto inspected = run_psd({L"disc", L"inspect", disc.cue_path.wstring(), L"--json"});
    if (inspected.code != 0) {
        throw std::runtime_error(inspected.output);
    }
    CHECK(inspected.output.find("\"volume_id\":\"PSDDISC\"") != std::string::npos);

    const auto built = run_psd({L"disc", L"build", (dir / "out" / "disc.json").wstring(), L"-o", (dir / "rebuilt").wstring()});
    if (built.code != 0) {
        throw std::runtime_error(built.output);
    }
    const auto verified = run_psd({L"disc", L"verify", disc.cue_path.wstring(), (dir / "rebuilt.cue").wstring()});
    if (verified.code != 0) {
        throw std::runtime_error(verified.output);
    }
    CHECK(verified.output.find("Differing bytes: 0") != std::string::npos);

    const auto iso_out = dir / "iso-out";
    const auto iso_extract = run_psd({L"disc", L"extract", disc.iso_path.wstring(), L"-o", iso_out.wstring()});
    if (iso_extract.code != 0) {
        throw std::runtime_error(iso_extract.output);
    }
    const auto iso_build = run_psd({L"disc", L"build", (iso_out / "disc.json").wstring(), L"-o", (dir / "rebuilt-iso").wstring()});
    if (iso_build.code != 0) {
        throw std::runtime_error(iso_build.output);
    }
    const auto iso_verify = run_psd({L"disc", L"verify", disc.iso_path.wstring(), (dir / "rebuilt-iso.iso").wstring()});
    if (iso_verify.code != 0) {
        throw std::runtime_error(iso_verify.output);
    }
    CHECK(iso_verify.output.find("Differing bytes: 0") != std::string::npos);

    const auto help = run_psd({L"--help"});
    CHECK(help.code == 0);
    CHECK(help.output.find("exe disasm") != std::string::npos);
    CHECK(help.output.find("exe check") != std::string::npos);
    CHECK(help.output.find("exe delink") != std::string::npos);
    const auto usage = run_psd({L"disc"});
    CHECK(usage.code == 2);
}

TEST_CASE("psd exe disasm writes assembly for a PS-X EXE") {
    const auto dir = psd::test::make_temp_dir("disasm");
    std::vector<std::uint8_t> exe(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(exe.data(), magic, sizeof(magic));
    exe[0x1B] = 0;
    const auto exe_path = dir / "MAIN.EXE";
    const auto wrote = psd::write_binary_file(exe_path, exe);
    REQUIRE(wrote.ok());
    const auto result = run_psd({L"exe", L"disasm", exe_path.wstring(), L"-o", (dir / "asm").wstring()});
    if (result.code != 0) {
        throw std::runtime_error(result.output);
    }
    CHECK(result.output.find("text none") != std::string::npos);
    CHECK(result.output.find("functions 0") != std::string::npos);
    CHECK(result.output.find("data 0") != std::string::npos);
    CHECK(std::filesystem::exists(dir / "asm" / "text.s"));
    CHECK(std::filesystem::exists(dir / "asm" / "functions.txt"));
    CHECK(std::filesystem::exists(dir / "asm" / "data.txt"));
    CHECK(std::filesystem::exists(dir / "asm" / "executable.ld"));

    const auto other_path = dir / "OTHER.EXE";
    const auto other = psd::write_binary_file(other_path, exe);
    REQUIRE(other.ok());
    const auto many = run_psd({L"exe", L"disasm", L"-o", (dir / "all").wstring(), exe_path.wstring(), other_path.wstring()});
    if (many.code != 0) {
        throw std::runtime_error(many.output);
    }
    CHECK(std::filesystem::exists(dir / "all" / "MAIN.EXE" / "text.s"));
    CHECK(std::filesystem::exists(dir / "all" / "OTHER.EXE" / "executable.ld"));
    CHECK_FALSE(std::filesystem::exists(dir / "all" / "text.s"));
}

#if defined(_WIN32)
TEST_CASE("a unicode disc path is not narrowed before it is opened") {
    const auto dir = psd::test::make_temp_dir("unicode");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto named = dir / L"映像.iso";
    std::filesystem::copy_file(disc.iso_path, named);
    const auto inspected = run_psd({L"disc", L"inspect", named.wstring()});
    if (inspected.code != 0) {
        throw std::runtime_error(inspected.output);
    }
    CHECK(inspected.output.find("PSDDISC") != std::string::npos);
}

TEST_CASE("a unicode output path and cue file name round-trip") {
    const auto dir = psd::test::make_temp_dir("unicode_out");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto extracted = run_psd({L"rom", L"extract", disc.cue_path.wstring(), L"-o", (dir / "out").wstring()});
    if (extracted.code != 0) {
        throw std::runtime_error(extracted.output);
    }
    const auto prefix = dir / L"映像";
    const auto built = run_psd({L"disc", L"build", (dir / "out" / "disc.json").wstring(), L"-o", prefix.wstring()});
    if (built.code != 0) {
        throw std::runtime_error(built.output);
    }
    CHECK(std::filesystem::exists(prefix.wstring() + L".cue"));
    CHECK(std::filesystem::exists(prefix.wstring() + L".bin"));
    CHECK(built.output.find("Illegal byte sequence") == std::string::npos);
    const auto reopened = run_psd({L"disc", L"inspect", prefix.wstring() + L".cue"});
    if (reopened.code != 0) {
        throw std::runtime_error(reopened.output);
    }
    CHECK(reopened.output.find("PSDDISC") != std::string::npos);

    const auto iso_out = dir / "iso-out";
    const auto iso_extracted = run_psd({L"disc", L"extract", disc.iso_path.wstring(), L"-o", iso_out.wstring()});
    if (iso_extracted.code != 0) {
        throw std::runtime_error(iso_extracted.output);
    }
    const auto iso_prefix = dir / L"音楽";
    const auto iso_built = run_psd({L"disc", L"build", (iso_out / "disc.json").wstring(), L"-o", iso_prefix.wstring()});
    if (iso_built.code != 0) {
        throw std::runtime_error(iso_built.output);
    }
    CHECK(std::filesystem::exists(iso_prefix.wstring() + L".iso"));
    CHECK(iso_built.output.find("Illegal byte sequence") == std::string::npos);

    const auto named = dir / L"音楽.bin";
    std::filesystem::copy_file(disc.bin_path, named);
    const std::wstring cue_wide = L"FILE \"音楽.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n";
    const auto needed = WideCharToMultiByte(CP_UTF8, 0, cue_wide.data(), static_cast<int>(cue_wide.size()), nullptr, 0, nullptr, nullptr);
    REQUIRE(needed > 0);
    std::string cue_utf8(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, cue_wide.data(), static_cast<int>(cue_wide.size()), cue_utf8.data(), needed, nullptr, nullptr);
    const auto cue_path = dir / "music.cue";
    psd::test::must(psd::write_binary_file(cue_path, std::vector<std::uint8_t>(cue_utf8.begin(), cue_utf8.end())));
    const auto named_cue = run_psd({L"disc", L"inspect", cue_path.wstring()});
    if (named_cue.code != 0) {
        throw std::runtime_error(named_cue.output);
    }
    CHECK(named_cue.output.find("PSDDISC") != std::string::npos);
}
#endif

TEST_CASE("json inspection escapes controls and invalid bytes") {
    const auto dir = psd::test::make_temp_dir("json_escape");
    const auto disc = psd::test::must(psd::test::write_synthetic_disc(dir / "src"));
    const auto inspect_marker = [&](const std::string& name, const std::string& marker) {
        auto iso = psd::test::must(psd::read_binary_file(disc.iso_path));
        const auto at = static_cast<std::size_t>(disc.exe_lba) * 2048U + 0x4CU;
        REQUIRE(at + marker.size() < iso.size());
        std::fill(iso.begin() + static_cast<std::ptrdiff_t>(at), iso.begin() + static_cast<std::ptrdiff_t>(at + 32U), 0);
        std::copy(marker.begin(), marker.end(), iso.begin() + static_cast<std::ptrdiff_t>(at));
        const auto image = dir / (name + ".iso");
        psd::test::must(psd::write_binary_file(image, iso));
        return run_psd({L"disc", L"inspect", image.wstring(), L"--json"});
    };
    const auto controls = inspect_marker("controls", "\r\nBUILD\tLAB");
    CHECK(controls.code == 0);
    CHECK(controls.output.find("\\r\\nBUILD\\tLAB") != std::string::npos);
    const auto tokyo = inspect_marker("tokyo", "\xE6\x9D\xB1\xE4\xBA\xAC");
    CHECK(tokyo.code == 0);
    CHECK(tokyo.output.find("\xE6\x9D\xB1\xE4\xBA\xAC") != std::string::npos);
    const auto invalid = inspect_marker("cp932", std::string("\x93\x8c\x8b\x9e", 4));
    CHECK(invalid.code == 0);
    CHECK(invalid.output.find("\\u0093\\u008c\\u008b\\u009e") != std::string::npos);
    CHECK(invalid.output.find('\x93') == std::string::npos);
    const auto smallest_three = inspect_marker("u0800", "\xE0\xA0\x80");
    CHECK(smallest_three.code == 0);
    CHECK(smallest_three.output.find("\xE0\xA0\x80") != std::string::npos);
    const std::pair<const char*, std::string> illegal[] = {
        {"overlong3", std::string("\xE0\x80\x80", 3)},
        {"surrogate", std::string("\xED\xA0\x80", 3)},
        {"overlong4", std::string("\xF0\x80\x80\x80", 4)},
        {"above", std::string("\xF4\x90\x80\x80", 4)},
    };
    for (const auto& [label, marker] : illegal) {
        const auto inspected = inspect_marker(label, marker);
        CHECK(inspected.code == 0);
        CHECK(inspected.output.find(marker) == std::string::npos);
        for (const char character : marker) {
            char escaped[8] = {};
            std::snprintf(escaped, sizeof(escaped), "\\u00%02x", static_cast<unsigned char>(character));
            CHECK(inspected.output.find(escaped) != std::string::npos);
        }
    }
}

TEST_CASE("psd exe delink writes one object and rejects a mixed command") {
    const auto dir = psd::test::make_temp_dir("cli-delink");
    std::vector<std::uint8_t> exe(0x800, 0);
    const char magic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    std::memcpy(exe.data(), magic, sizeof(magic));
    exe[0x10] = 0x00;
    exe[0x11] = 0x00;
    exe[0x12] = 0x01;
    exe[0x13] = 0x80;
    exe[0x18] = 0x00;
    exe[0x19] = 0x00;
    exe[0x1A] = 0x01;
    exe[0x1B] = 0x80;
    exe[0x1C] = 4;
    exe.push_back(0);
    exe.push_back(0);
    exe.push_back(0);
    exe.push_back(0);
    const auto exe_path = dir / "MAIN.EXE";
    psd::test::must(psd::write_binary_file(exe_path, exe));
    const auto delinks = dir / "delinks.txt";
    const auto symbols = dir / "symbols.txt";
    const auto relocs = dir / "relocs.txt";
    const std::string delinks_text = ".text start:0x80010000 end:0x80010004 kind:code align:4\nsrc/nop.cpp:\n.text start:0x80010000 end:0x80010004\n";
    psd::test::must(psd::write_binary_file(
        delinks, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(delinks_text.data()), delinks_text.size())));
    psd::test::must(psd::write_binary_file(symbols, std::span<const std::uint8_t>{}));
    psd::test::must(psd::write_binary_file(relocs, std::span<const std::uint8_t>{}));

    const auto result = run_psd({L"exe", L"delink", exe_path.wstring(), L"-o", (dir / "out").wstring(), L"--delinks", delinks.wstring(),
                                 L"--symbols", symbols.wstring(), L"--relocs", relocs.wstring()});
    if (result.code != 0) {
        throw std::runtime_error(result.output);
    }
    CHECK(result.output.find("main: 1 object(s)") != std::string::npos);
    CHECK(std::filesystem::exists(dir / "out" / "src" / "nop.obj"));
    CHECK(std::filesystem::exists(dir / "out" / "main.lnk"));
    CHECK(result.output.find("main.lnk") != std::string::npos);

    const auto checked = run_psd({L"exe", L"check", exe_path.wstring(), L"--delinks", delinks.wstring(), L"--symbols",
                                  symbols.wstring(), L"--relocs", relocs.wstring()});
    if (checked.output.find("was not found") != std::string::npos) {
        CHECK(checked.code == 1);
    } else {
        if (checked.code != 0) {
            throw std::runtime_error(checked.output);
        }
        CHECK(checked.output.find("match main 4") != std::string::npos);
    }
    const auto mixed_check = run_psd({L"exe", L"check", L"-a", (dir / "asm").wstring(), L"--delinks", delinks.wstring()});
    CHECK(mixed_check.code == 2);
    const auto bare_check = run_psd({L"exe", L"check"});
    CHECK(bare_check.code == 2);

    const auto mixed = run_psd({L"exe", L"delink", L"-c", (dir / "missing.json").wstring(), L"--name", L"main"});
    CHECK(mixed.code == 2);
    const auto bare = run_psd({L"exe", L"delink"});
    CHECK(bare.code == 2);
}

TEST_CASE("psd exe delink accepts a raw image and a config output override") {
    const auto dir = psd::test::make_temp_dir("cli-delink-raw");
    const std::uint32_t word = 0x8F820000U;
    std::vector<std::uint8_t> raw(4, 0);
    raw[0] = static_cast<std::uint8_t>(word & 0xFFU);
    raw[1] = static_cast<std::uint8_t>((word >> 8U) & 0xFFU);
    raw[2] = static_cast<std::uint8_t>((word >> 16U) & 0xFFU);
    raw[3] = static_cast<std::uint8_t>((word >> 24U) & 0xFFU);
    const auto raw_path = dir / "ovl.bin";
    psd::test::must(psd::write_binary_file(raw_path, raw));
    const std::string delinks = ".text start:0x80010000 end:0x80010004 kind:code align:4\nsrc/ovl.cpp:\n.text start:0x80010000 end:0x80010004\n";
    const std::string symbols = "slot kind:data(word) addr:0x80010000\n";
    const std::string relocs = "from:0x80010000 kind:gprel to:0x80010000 module:ovl\n";
    const auto delinks_path = dir / "delinks.txt";
    const auto symbols_path = dir / "symbols.txt";
    const auto relocs_path = dir / "relocs.txt";
    psd::test::must(psd::write_binary_file(
        delinks_path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(delinks.data()), delinks.size())));
    psd::test::must(psd::write_binary_file(
        symbols_path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(symbols.data()), symbols.size())));
    psd::test::must(psd::write_binary_file(
        relocs_path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(relocs.data()), relocs.size())));

    const auto result = run_psd({L"exe", L"delink", raw_path.wstring(), L"-o", (dir / "out").wstring(), L"--name", L"ovl", L"--base",
                                 L"0x80010000", L"--gp", L"0x80010000", L"--delinks", delinks_path.wstring(), L"--symbols",
                                 symbols_path.wstring(), L"--relocs", relocs_path.wstring()});
    if (result.code != 0) {
        throw std::runtime_error(result.output);
    }
    CHECK(result.output.find("ovl: 1 object(s)") != std::string::npos);
    CHECK(std::filesystem::exists(dir / "out" / "src" / "ovl.obj"));

    const auto bad_base = run_psd({L"exe", L"delink", raw_path.wstring(), L"-o", (dir / "out").wstring(), L"--base", L"zz",
                                   L"--delinks", delinks_path.wstring(), L"--symbols", symbols_path.wstring(), L"--relocs",
                                   relocs_path.wstring()});
    CHECK(bad_base.code == 2);

    const std::string config = std::string("{\"output\":\"inside\",\"modules\":[{\"name\":\"main\",\"object\":\"") +
                               raw_path.generic_string() +
                               "\",\"base\":\"0x80010000\",\"delinks\":\"delinks.txt\",\"symbols\":\"symbols.txt\",\"relocs\":\"empty.txt\"}]}";
    psd::test::must(psd::write_binary_file(dir / "empty.txt", std::span<const std::uint8_t>{}));
    psd::test::must(psd::write_binary_file(
        dir / "config.json", std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(config.data()), config.size())));
    const auto overridden = run_psd({L"exe", L"delink", L"-c", (dir / "config.json").wstring(), L"-o", (dir / "override").wstring()});
    if (overridden.code != 0) {
        throw std::runtime_error(overridden.output);
    }
    CHECK(std::filesystem::exists(dir / "override" / "src" / "ovl.obj"));
    CHECK(std::filesystem::exists(dir / "override" / "main.lnk"));
    CHECK_FALSE(std::filesystem::exists(dir / "inside" / "src" / "ovl.obj"));

    const auto checked = run_psd({L"exe", L"check", L"-c", (dir / "config.json").wstring()});
    if (checked.output.find("was not found") != std::string::npos) {
        CHECK(checked.code == 1);
    } else {
        if (checked.code != 0) {
            throw std::runtime_error(checked.output);
        }
        CHECK(checked.output.find("match main 4") != std::string::npos);
    }
    CHECK_FALSE(std::filesystem::exists(dir / "inside" / "src" / "ovl.obj"));
}
