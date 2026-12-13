#pragma once

#include <filesystem>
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

namespace psd::test {

struct CommandResult {
    int code = 1;
    std::string output;
};

#if defined(_WIN32)

inline std::filesystem::path psd_executable() {
    std::wstring buffer(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0) {
        throw std::runtime_error("failed to locate the test executable");
    }
    buffer.resize(length);
    return std::filesystem::path(buffer).parent_path() / "psd.exe";
}

inline CommandResult run_psd(const std::vector<std::wstring>& args) {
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

inline std::filesystem::path psd_executable() {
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

inline std::string narrow_arg(const std::wstring& value) { return std::filesystem::path(value).string(); }

inline CommandResult run_psd(const std::vector<std::wstring>& args) {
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
            storage.push_back(narrow_arg(arg));
        }
        std::vector<char*> argv;
        argv.reserve(storage.size() + 1U);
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
        result.output.append(chunk, chunk + static_cast<std::size_t>(count));
    }
    ::close(pipes[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    result.code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    return result;
}

#endif

}  // namespace psd::test
