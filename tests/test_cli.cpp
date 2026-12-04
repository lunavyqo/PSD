#include "synthetic_disc.hpp"
#include "test_support.hpp"

#include <doctest/doctest.h>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <string>
#include <vector>

namespace {

std::filesystem::path psd_executable() {
    std::wstring buffer(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0) {
        throw std::runtime_error("failed to locate the test executable");
    }
    buffer.resize(length);
    return std::filesystem::path(buffer).parent_path() / "psd.exe";
}

struct CommandResult {
    int code = 1;
    std::string output;
};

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
    const auto usage = run_psd({L"disc"});
    CHECK(usage.code == 2);
}
