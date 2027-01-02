#include "psd/exe_build.hpp"

#include "psd/exe_diff.hpp"
#include "psd/exe_settle.hpp"
#include "psd/psx_exe.hpp"
#include "psd/sha256.hpp"
#include "psd/util.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <thread>
#include <unordered_map>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <process.h>
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <unistd.h>
#else
#include <unistd.h>
#endif

namespace psd {
namespace {

using Json = nlohmann::json;

std::string command_quote(std::string_view text) {
#ifdef _WIN32
    std::string quoted = "\"";
    for (const char character : text) {
        if (character == '"') {
            quoted += "\\\"";
        } else {
            quoted.push_back(character);
        }
    }
    quoted.push_back('"');
    return quoted;
#else
    std::string quoted = "'";
    for (const char character : text) {
        if (character == '\'') {
            quoted += "'\\''";
        } else {
            quoted.push_back(character);
        }
    }
    quoted.push_back('\'');
    return quoted;
#endif
}

std::string shell_token(std::string_view text) {
    if (text.find(' ') == std::string_view::npos && text.find('"') == std::string_view::npos &&
        text.find('\'') == std::string_view::npos) {
        return std::string(text);
    }
    return command_quote(text);
}

void strip_bom(std::string& text) {
    if (text.size() >= 3U && static_cast<unsigned char>(text[0]) == 0xEFU && static_cast<unsigned char>(text[1]) == 0xBBU &&
        static_cast<unsigned char>(text[2]) == 0xBFU) {
        text.erase(0, 3);
    }
}

Result<std::string> read_text_file(const std::filesystem::path& path) {
    const auto bytes = read_binary_file(path);
    if (!bytes) {
        return bytes.error();
    }
    std::string text(bytes.value().begin(), bytes.value().end());
    strip_bom(text);
    return text;
}

Result<Json> parse_json(std::string_view text, const std::string& where) {
    try {
        auto json = Json::parse(text);
        if (!json.is_object()) {
            return Error{where + " must be a JSON object"};
        }
        return json;
    } catch (const std::exception& error) {
        return Error{where + " is not valid JSON: " + error.what()};
    }
}

Result<std::filesystem::path> path_field(const Json& json, const char* key, const std::filesystem::path& base, bool required) {
    if (!json.contains(key)) {
        if (required) {
            return Error{std::string(key) + " in psd.json must be a path"};
        }
        return std::filesystem::path{};
    }
    if (!json.at(key).is_string() || json.at(key).get<std::string>().empty()) {
        return Error{std::string(key) + " in psd.json must be a path"};
    }
    auto path = path_from_utf8(json.at(key).get<std::string>());
    if (path.is_relative()) {
        path = base / path;
    }
    return path;
}

Result<std::string> string_field(const Json& json, const char* key) {
    if (!json.contains(key)) {
        return std::string{};
    }
    if (!json.at(key).is_string()) {
        return Error{std::string(key) + " in psd.json must be a string"};
    }
    return json.at(key).get<std::string>();
}

std::filesystem::path resolve_against(const std::filesystem::path& base, const std::string& text) {
    auto path = path_from_utf8(text);
    if (path.is_relative()) {
        path = base / path;
    }
    return path;
}

Result<std::optional<std::uint32_t>> json_address(const Json& object, const char* key, const std::string& where) {
    if (!object.contains(key) || object.at(key).is_null()) {
        return std::optional<std::uint32_t>{};
    }
    const auto& value = object.at(key);
    if (value.is_string()) {
        auto text = value.get<std::string>();
        if (text.size() > 2U && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
            text.erase(0, 2);
        }
        if (text.empty() || text.size() > 8U) {
            return Error{where + " " + key + " is not a number"};
        }
        std::uint32_t parsed = 0;
        for (const char character : text) {
            parsed <<= 4U;
            if (character >= '0' && character <= '9') {
                parsed |= static_cast<std::uint32_t>(character - '0');
            } else if (character >= 'a' && character <= 'f') {
                parsed |= static_cast<std::uint32_t>(character - 'a' + 10);
            } else if (character >= 'A' && character <= 'F') {
                parsed |= static_cast<std::uint32_t>(character - 'A' + 10);
            } else {
                return Error{where + " " + key + " is not a number"};
            }
        }
        return std::optional<std::uint32_t>{parsed};
    }
    if (value.is_number_unsigned()) {
        const auto number = value.get<std::uint64_t>();
        if (number > 0xFFFFFFFFULL) {
            return Error{where + " " + key + " overflows 32 bits"};
        }
        return std::optional<std::uint32_t>{static_cast<std::uint32_t>(number)};
    }
    if (value.is_number_integer()) {
        const auto number = value.get<std::int64_t>();
        if (number < 0 || static_cast<std::uint64_t>(number) > 0xFFFFFFFFULL) {
            return Error{where + " " + key + " must be a hex string or an unsigned integer"};
        }
        return std::optional<std::uint32_t>{static_cast<std::uint32_t>(number)};
    }
    return Error{where + " " + key + " must be a hex string or an integer"};
}

Result<std::vector<std::string>> string_list(const Json& object, const char* key, const std::string& where) {
    std::vector<std::string> values;
    if (!object.contains(key)) {
        return values;
    }
    if (!object.at(key).is_array()) {
        return Error{where + " " + key + " must be an array of strings"};
    }
    for (const auto& entry : object.at(key)) {
        if (!entry.is_string()) {
            return Error{where + " " + key + " must be an array of strings"};
        }
        values.push_back(entry.get<std::string>());
    }
    return values;
}

Result<std::vector<std::filesystem::path>> path_list(const Json& object, const char* key, const std::filesystem::path& base,
                                                     const std::string& where) {
    auto texts = string_list(object, key, where);
    if (!texts) {
        return texts.error();
    }
    std::vector<std::filesystem::path> paths;
    for (const auto& text : texts.value()) {
        paths.push_back(resolve_against(base, text));
    }
    return paths;
}

std::string lower_copy(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char character : text) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(character))));
    }
    return out;
}

bool is_c_source(const std::filesystem::path& path) { return iequals(path.extension().string(), ".c"); }

std::string inherit_string(const std::string& local, const std::string& parent, const std::string& top) {
    if (!local.empty()) {
        return local;
    }
    if (!parent.empty()) {
        return parent;
    }
    return top;
}

std::string forward_slashes(std::string text) {
    for (char& character : text) {
        if (character == '\\') {
            character = '/';
        }
    }
    return text;
}

Result<std::string> object_relative_key(std::string key) {
    key = forward_slashes(std::move(key));
    const auto as_path = path_from_utf8(key);
    if (as_path.is_absolute()) {
        key = path_to_utf8(as_path.filename());
    }
    const auto slash = key.find_last_of('/');
    const auto dot = key.find_last_of('.');
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
        key.resize(dot);
    }
    key += ".obj";
    const auto safe = check_manifest_relative_path(key);
    if (!safe) {
        return Error{key + " is not a safe output path"};
    }
    return key;
}

std::filesystem::path join_relative(const std::filesystem::path& root, std::string_view relative) {
    auto out = root;
    std::string component;
    auto flush = [&]() {
        if (!component.empty()) {
            out /= component;
            component.clear();
        }
    };
    for (const char character : relative) {
        if (character == '/' || character == '\\') {
            flush();
        } else {
            component.push_back(character);
        }
    }
    flush();
    return out;
}

Result<std::filesystem::path> executable_path() {
#ifdef _WIN32
    std::wstring buffer(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= static_cast<DWORD>(buffer.size())) {
        return Error{"could not locate the psd executable"};
    }
    buffer.resize(length);
    return std::filesystem::path(buffer);
#elif defined(__APPLE__)
    std::uint32_t size = 1024;
    std::string buffer(size, '\0');
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
        buffer.assign(size, '\0');
        if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
            return Error{"could not locate the psd executable"};
        }
    }
    return std::filesystem::path(buffer.c_str());
#else
    std::string buffer(4096, '\0');
    for (;;) {
        const auto length = ::readlink("/proc/self/exe", buffer.data(), buffer.size());
        if (length < 0) {
            return Error{"could not locate the psd executable"};
        }
        if (static_cast<std::size_t>(length) < buffer.size()) {
            buffer.resize(static_cast<std::size_t>(length));
            return std::filesystem::path(buffer);
        }
        buffer.resize(buffer.size() * 2U);
    }
#endif
}

#ifndef _WIN32
bool is_mz(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    char magic[2] = {};
    input.read(magic, 2);
    return input.gcount() == 2 && magic[0] == 'M' && magic[1] == 'Z';
}
#endif

bool is_psx_exe(std::span<const std::uint8_t> bytes) {
    static constexpr std::uint8_t kMagic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    return bytes.size() >= sizeof(kMagic) && std::memcmp(bytes.data(), kMagic, sizeof(kMagic)) == 0;
}

Result<std::int64_t> file_mtime(const std::filesystem::path& path) {
    std::error_code error;
    const auto stamp = std::filesystem::last_write_time(path, error);
    if (error) {
        return Error{"could not read the modification time of " + path_to_utf8(path)};
    }
    const auto count = stamp.time_since_epoch().count();
    return static_cast<std::int64_t>(count);
}

Result<char> dos_letter(std::size_t index) {
    char letter = 'D';
    for (std::size_t step = 0; step < index; ++step) {
        if (letter >= 'Z') {
            return Error{"too many include directories to mount for the DOS compiler"};
        }
        ++letter;
        if (letter == 'P') {
            if (letter >= 'Z') {
                return Error{"too many include directories to mount for the DOS compiler"};
            }
            ++letter;
        }
    }
    return letter;
}

bool same_directory(const std::filesystem::path& left, const std::filesystem::path& right) {
    std::error_code error;
    if (std::filesystem::exists(left, error) && std::filesystem::exists(right, error) &&
        std::filesystem::equivalent(left, right, error)) {
        return !error;
    }
    return path_to_utf8(left.lexically_normal()) == path_to_utf8(right.lexically_normal());
}

std::filesystem::path make_absolute(const std::filesystem::path& path) {
    std::error_code error;
    auto absolute = std::filesystem::absolute(path, error);
    if (error) {
        return path;
    }
    return absolute;
}

std::string define_flag(std::string_view text) {
    if (text.size() >= 2U && text[0] == '-' && text[1] == 'D') {
        return std::string(text);
    }
    return "-D" + std::string(text);
}

std::string join_args(const std::vector<std::string>& args) {
    std::string out;
    for (const auto& arg : args) {
        if (!out.empty()) {
            out.push_back(' ');
        }
        out += shell_token(arg);
    }
    return out;
}

struct WorkDir {
    std::filesystem::path path;
    WorkDir() = default;
    WorkDir(const WorkDir&) = delete;
    WorkDir& operator=(const WorkDir&) = delete;
    WorkDir(WorkDir&& other) noexcept : path(std::move(other.path)) { other.path.clear(); }
    WorkDir& operator=(WorkDir&& other) noexcept {
        if (this != &other) {
            cleanup();
            path = std::move(other.path);
            other.path.clear();
        }
        return *this;
    }
    ~WorkDir() { cleanup(); }
    void cleanup() {
        if (path.empty()) {
            return;
        }
        std::error_code error;
        std::filesystem::remove_all(path, error);
        path.clear();
    }
};

WorkDir make_work_dir(const char* prefix) {
    static std::atomic<unsigned> next_work{0};
    const auto name = std::to_string(
#ifdef _WIN32
                          _getpid()
#else
                          getpid()
#endif
                          ) +
                      "-" + std::to_string(next_work.fetch_add(1U));
    WorkDir work;
    work.path = std::filesystem::temp_directory_path() / (std::string(prefix) + name);
    std::error_code error;
    std::filesystem::remove_all(work.path, error);
    std::filesystem::create_directories(work.path, error);
    return work;
}

std::string log_tail(const std::filesystem::path& path) {
    const auto logged = read_binary_file(path);
    if (!logged.ok() || logged.value().empty()) {
        return {};
    }
    const auto& bytes = logged.value();
    constexpr std::size_t limit = 8000;
    const auto begin = bytes.size() > limit ? bytes.size() - limit : 0U;
    std::string detail = "\n";
    detail.append(reinterpret_cast<const char*>(bytes.data() + begin), bytes.size() - begin);
    return detail;
}

bool assembler_log_ok(std::string_view text) {
    const auto clean = text.find("\n0 error(s)") != std::string_view::npos || text.rfind("0 error(s)", 0) == 0;
    return clean && text.find("completed") != std::string_view::npos;
}

Result<std::filesystem::path> find_tool(const std::filesystem::path& root, const std::filesystem::path& configured) {
    std::error_code error;
    if (!configured.empty() && configured.is_absolute() && std::filesystem::is_regular_file(configured, error)) {
        return configured;
    }
    if (!configured.empty() && configured.has_parent_path() && std::filesystem::is_regular_file(configured, error)) {
        return configured;
    }
    const auto name = configured.empty() ? std::filesystem::path{} : configured.filename();
    const auto lower = lower_copy(path_to_utf8(name));
    const std::filesystem::path candidates[] = {
        root / name,
        root / "bin" / name,
        root / path_from_utf8(lower),
        root / "bin" / path_from_utf8(lower),
    };
    for (const auto& candidate : candidates) {
        if (std::filesystem::is_regular_file(candidate, error)) {
            return candidate;
        }
    }
    const auto label = name.empty() ? std::string("compiler tool") : path_to_utf8(name);
    return Error{label + " was not found"};
}

Result<void> run_native_step(const std::filesystem::path& program, const std::filesystem::path& directory, std::string_view arguments,
                             const std::filesystem::path& log_path, std::string_view failure) {
    std::error_code error;
    std::filesystem::remove(log_path, error);
    std::string prefix;
#ifndef _WIN32
    if (is_mz(program)) {
        prefix = "wine ";
    }
#endif
    const auto command = std::string("cd ") +
#ifdef _WIN32
                         "/d " +
#endif
                         command_quote(directory.string()) + " && " + prefix + command_quote(program.string()) + " " +
                         std::string(arguments) + " > " + command_quote(log_path.filename().string()) + " 2>&1";
    if (std::system(command.c_str()) != 0) {
        return Error{std::string(failure) + log_tail(log_path)};
    }
    return {};
}

// PsyQ 3.5 CPPPSX reads DJGPP @files. The real flags exceed the DOS 127-byte
// command tail, so they go in the file, one argument per line.
Result<void> write_response_file(const std::filesystem::path& path, std::string_view arguments) {
    std::ofstream out(path, std::ios::binary);
    if (!out) {
        return Error{"could not write the preprocessor response file"};
    }
    std::size_t index = 0;
    while (index < arguments.size()) {
        while (index < arguments.size() && arguments[index] == ' ') {
            ++index;
        }
        if (index >= arguments.size()) {
            break;
        }
        const auto begin = index;
        if (arguments[index] == '"') {
            ++index;
            while (index < arguments.size()) {
                if (arguments[index] == '\\' && index + 1 < arguments.size()) {
                    index += 2;
                    continue;
                }
                if (arguments[index] == '"') {
                    ++index;
                    break;
                }
                ++index;
            }
        } else {
            while (index < arguments.size() && arguments[index] != ' ') {
                ++index;
            }
        }
        const auto token = arguments.substr(begin, index - begin);
        out.write(token.data(), static_cast<std::streamsize>(token.size()));
        out << "\r\n";
    }
    if (!out) {
        return Error{"could not write the preprocessor response file"};
    }
    return {};
}

bool is_dosbox_x_path(const std::filesystem::path& dosbox) {
    return lower_copy(path_to_utf8(dosbox.filename())).find("dosbox-x") != std::string::npos;
}

bool can_batch_dosbox(const std::filesystem::path& dosbox) {
    const auto ext = lower_copy(path_to_utf8(dosbox.extension()));
    return ext != ".cmd" && ext != ".bat" && ext != ".sh";
}

void write_dosbox_header(std::ostream& conf) {
    conf << "[sdl]\r\nfullscreen=false\r\nautolock=false\r\noutput=surface\r\n\r\n"
         << "[dosbox]\r\nstartup_verbosity=quiet\r\nfastbioslogo=true\r\n\r\n"
         << "[cpu]\r\ncore=dynamic\r\ncycles=max\r\n\r\n"
         << "[mixer]\r\nnosound=true\r\n\r\n"
         << "[midi]\r\nmpu401=none\r\nmididevice=none\r\n\r\n"
         << "[sblaster]\r\nsbtype=none\r\n\r\n"
         << "[gus]\r\ngus=false\r\n\r\n"
         << "[speaker]\r\npcspeaker=false\r\n\r\n"
         << "[joystick]\r\njoysticktype=none\r\n\r\n"
         << "[dos]\r\nver=7.1\r\nlfn=true\r\n\r\n";
}

std::string build_dosbox_command(const std::filesystem::path& dosbox, const std::filesystem::path& directory,
                                 const std::string& conf_filename) {
    const bool dosbox_x = is_dosbox_x_path(dosbox);
    const std::string extra_flags = dosbox_x ? " -fastlaunch -nogui" : "";
    std::string prefix;
    if (dosbox_x) {
#ifdef _WIN32
        prefix = "set SDL_VIDEODRIVER=dummy&& set SDL_AUDIODRIVER=dummy&& ";
#else
        prefix = "SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy ";
#endif
    }
    return prefix + std::string("cd ") +
#ifdef _WIN32
           "/d " +
#endif
           command_quote(directory.string()) + " && " + command_quote(dosbox.string()) + " -noconfig -conf " +
           command_quote(conf_filename) + extra_flags + " > " + command_quote("dosbox.log") + " 2>&1";
}

Result<void> run_dos_compile(const std::filesystem::path& dosbox, const std::filesystem::path& tools,
                             const std::filesystem::path& directory, const std::vector<std::filesystem::path>& mounts,
                             const std::vector<CompileStep>& steps) {
    std::error_code error;
    if (dosbox.empty() || !std::filesystem::is_regular_file(dosbox, error)) {
        return Error{"dosbox was not found. Set dosbox in psd.json to the DOS emulator executable."};
    }
    const auto bat_path = directory / "psdrun.bat";
    const auto conf_path = directory / "psdrun.conf";
    const auto err_path = directory / "psd.err";
    std::filesystem::remove(err_path, error);
    {
        std::ofstream bat(bat_path, std::ios::binary);
        if (!bat) {
            return Error{"could not write the DOS batch file"};
        }
        bat << "@echo off\r\n";
        bat << "set PATH=p:\\;%PATH%\r\n";
        // Without this, DJGPP writes CPPPSX and CC1PSX diagnostics to stderr,
        // which DOS redirection does not capture.
        bat << "set GO32=2r1\r\n";
        for (std::size_t index = 0; index < steps.size(); ++index) {
            const auto log = "step" + std::to_string(index) + ".log";
            std::string arguments = steps[index].arguments;
            if (steps[index].name == "preprocess") {
                const auto wrote = write_response_file(directory / "cpp.rsp", arguments);
                if (!wrote) {
                    return wrote.error();
                }
                arguments = "@cpp.rsp";
            }
            bat << "p:\\" << steps[index].program.filename().string() << ' ' << arguments << " > " << log << "\r\n";
            bat << "if errorlevel 1 goto fail\r\n";
        }
        bat << "goto done\r\n:fail\r\necho fail> psd.err\r\n:done\r\n";
    }
    {
        std::ofstream conf(conf_path, std::ios::binary);
        if (!conf) {
            return Error{"could not write the DOS emulator config"};
        }
        write_dosbox_header(conf);
        conf << "[autoexec]\r\n"
             << "mount c \"" << directory.string() << "\"\r\n"
             << "mount p \"" << tools.string() << "\"\r\n";
        for (std::size_t index = 0; index < mounts.size(); ++index) {
            const auto letter = dos_letter(index);
            if (!letter) {
                return letter.error();
            }
            conf << "mount " << letter.value() << " \"" << mounts[index].string() << "\"\r\n";
        }
        conf << "c:\r\ncall psdrun.bat\r\nexit\r\n";
    }
    const auto command = build_dosbox_command(dosbox, directory, conf_path.filename().string());
    if (std::system(command.c_str()) != 0) {
        return Error{std::string("the DOS emulator failed") + log_tail(directory / "dosbox.log")};
    }
    if (std::filesystem::is_regular_file(err_path, error)) {
        std::string detail = "PsyQ compile failed";
        for (std::size_t index = 0; index < steps.size(); ++index) {
            detail += log_tail(directory / ("step" + std::to_string(index) + ".log"));
        }
        return Error{detail};
    }
    return {};
}

struct DosBatchItem {
    std::filesystem::path source;
    std::filesystem::path output;
    std::vector<CompileStep> steps;
};

std::string replace_all_token(std::string text, std::string_view from, std::string_view to) {
    std::size_t pos = 0;
    while ((pos = text.find(from, pos)) != std::string::npos) {
        text.replace(pos, from.size(), to);
        pos += to.size();
    }
    return text;
}

struct DosBatchResult {
    std::vector<std::size_t> succeeded;
    std::optional<Error> error;
};

DosBatchResult run_dos_compile_batch(const std::filesystem::path& dosbox, const std::filesystem::path& tools,
                                     const std::vector<std::filesystem::path>& mounts, const std::vector<DosBatchItem>& items) {
    DosBatchResult out;
    std::error_code error;
    if (dosbox.empty() || !std::filesystem::is_regular_file(dosbox, error)) {
        out.error = Error{"dosbox was not found. Set dosbox in psd.json to the DOS emulator executable."};
        return out;
    }
    auto work = make_work_dir("psd-ccb-");
    if (!std::filesystem::is_directory(work.path, error)) {
        out.error = Error{"could not create a directory for the compiler"};
        return out;
    }
    const auto bat_path = work.path / "psdrun.bat";
    const auto conf_path = work.path / "psdrun.conf";
    const auto err_path = work.path / "psd.err";
    {
        std::ofstream bat(bat_path, std::ios::binary);
        if (!bat) {
            out.error = Error{"could not write the DOS batch file"};
            return out;
        }
        bat << "@echo off\r\n";
        bat << "set PATH=p:\\;%PATH%\r\n";
        bat << "set GO32=2r1\r\n";
        for (std::size_t item_idx = 0; item_idx < items.size(); ++item_idx) {
            const auto& item = items[item_idx];
            const auto stem = "s" + std::to_string(item_idx);
            std::filesystem::copy_file(item.source, work.path / (stem + ".c"),
                                       std::filesystem::copy_options::overwrite_existing, error);
            if (error) {
                out.error = Error{"could not stage " + path_to_utf8(item.source)};
                return out;
            }
            for (std::size_t step_idx = 0; step_idx < item.steps.size(); ++step_idx) {
                const auto log = "u" + std::to_string(item_idx) + "_" + std::to_string(step_idx) + ".log";
                std::string arguments = item.steps[step_idx].arguments;
                arguments = replace_all_token(std::move(arguments), "src.c", stem + ".c");
                arguments = replace_all_token(std::move(arguments), "src.i", stem + ".i");
                arguments = replace_all_token(std::move(arguments), "src.s", stem + ".s");
                arguments = replace_all_token(std::move(arguments), "src.obj", stem + ".obj");
                if (item.steps[step_idx].name == "preprocess") {
                    const auto rsp_name = "c" + std::to_string(item_idx) + ".rsp";
                    const auto wrote = write_response_file(work.path / rsp_name, arguments);
                    if (!wrote) {
                        out.error = wrote.error();
                        return out;
                    }
                    arguments = "@" + rsp_name;
                }
                bat << "p:\\" << item.steps[step_idx].program.filename().string() << ' ' << arguments << " > " << log
                    << "\r\n";
                bat << "if errorlevel 1 goto f" << item_idx << "\r\n";
            }
        }
        bat << "goto done\r\n";
        for (std::size_t item_idx = 0; item_idx < items.size(); ++item_idx) {
            bat << ":f" << item_idx << "\r\necho " << item_idx << "> psd.err\r\ngoto done\r\n";
        }
        bat << ":done\r\n";
    }
    {
        std::ofstream conf(conf_path, std::ios::binary);
        if (!conf) {
            out.error = Error{"could not write the DOS emulator config"};
            return out;
        }
        write_dosbox_header(conf);
        conf << "[autoexec]\r\n"
             << "mount c \"" << work.path.string() << "\"\r\n"
             << "mount p \"" << tools.string() << "\"\r\n";
        for (std::size_t index = 0; index < mounts.size(); ++index) {
            const auto letter = dos_letter(index);
            if (!letter) {
                out.error = letter.error();
                return out;
            }
            conf << "mount " << letter.value() << " \"" << mounts[index].string() << "\"\r\n";
        }
        conf << "c:\r\ncall psdrun.bat\r\nexit\r\n";
    }
    const auto command = build_dosbox_command(dosbox, work.path, conf_path.filename().string());
    if (std::system(command.c_str()) != 0) {
        out.error = Error{std::string("the DOS emulator failed") + log_tail(work.path / "dosbox.log")};
        return out;
    }

    std::size_t stop_at = items.size();
    std::optional<std::size_t> failed_idx;
    if (std::filesystem::is_regular_file(err_path, error)) {
        const auto err_text = read_text_file(err_path);
        if (err_text) {
            try {
                failed_idx = static_cast<std::size_t>(std::stoul(err_text.value()));
                if (failed_idx.value() < items.size()) {
                    stop_at = failed_idx.value();
                }
            } catch (...) {
                stop_at = 0;
            }
        } else {
            stop_at = 0;
        }
    }

    for (std::size_t item_idx = 0; item_idx < stop_at; ++item_idx) {
        const auto stem = "s" + std::to_string(item_idx);
        const auto produced = work.path / (stem + ".obj");
        const auto asm_log = work.path / ("u" + std::to_string(item_idx) + "_2.log");
        if (!std::filesystem::is_regular_file(produced, error)) {
            out.error = Error{path_to_utf8(items[item_idx].source) + ": ASPSX did not write an object file" + log_tail(asm_log)};
            return out;
        }
        const auto logged = read_binary_file(asm_log);
        const auto text = logged.ok() ? std::string(logged.value().begin(), logged.value().end()) : std::string{};
        if (!assembler_log_ok(text)) {
            out.error = Error{path_to_utf8(items[item_idx].source) + ": ASPSX failed" + log_tail(asm_log)};
            return out;
        }
        const auto object = read_binary_file(produced);
        if (!object) {
            out.error = object.error();
            return out;
        }
        const auto written = write_binary_file(items[item_idx].output, object.value());
        if (!written) {
            out.error = written.error();
            return out;
        }
        out.succeeded.push_back(item_idx);
    }

    if (std::filesystem::is_regular_file(err_path, error)) {
        const std::size_t idx = (failed_idx && failed_idx.value() < items.size()) ? failed_idx.value() : 0U;
        std::string detail = "PsyQ compile failed for " + path_to_utf8(items[idx].source);
        for (std::size_t step_idx = 0; step_idx < items[idx].steps.size(); ++step_idx) {
            detail += log_tail(work.path / ("u" + std::to_string(idx) + "_" + std::to_string(step_idx) + ".log"));
        }
        out.error = Error{detail};
    }
    return out;
}

enum class ScanState { Code, Line, Block, String, Char };

bool scan_space(unsigned char character) {
    return character == ' ' || character == '\t' || character == '\r' || character == '\v' || character == '\f';
}

struct IncludeHit {
    bool quoted = false;
    std::string name;
};

struct CondFrame {
    bool active = true;
    bool taken = false;
};

bool region_active(const std::vector<CondFrame>& frames) {
    for (const auto& frame : frames) {
        if (!frame.active) {
            return false;
        }
    }
    return true;
}

std::string_view trim_directive(std::string_view text) {
    while (!text.empty() && scan_space(static_cast<unsigned char>(text.front()))) {
        text.remove_prefix(1);
    }
    const auto comment = text.find("//");
    if (comment != std::string_view::npos) {
        text = text.substr(0, comment);
    }
    while (!text.empty() && scan_space(static_cast<unsigned char>(text.back()))) {
        text.remove_suffix(1);
    }
    return text;
}

bool identifier_char(unsigned char character, bool first) {
    const auto letter = (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') || character == '_';
    return letter || (!first && character >= '0' && character <= '9');
}

std::string_view read_identifier(std::string_view& text) {
    text = trim_directive(text);
    std::size_t length = 0;
    while (length < text.size() && identifier_char(static_cast<unsigned char>(text[length]), length == 0U)) {
        ++length;
    }
    const auto name = text.substr(0, length);
    text.remove_prefix(length);
    return name;
}

bool macro_defined(const std::set<std::string>& defines, std::string_view text) {
    const auto name = read_identifier(text);
    return !name.empty() && defines.find(std::string(name)) != defines.end();
}

bool defined_operator(const std::set<std::string>& defines, std::string_view text) {
    text = trim_directive(text);
    constexpr std::string_view kDefined = "defined";
    if (text.size() < kDefined.size() || text.substr(0, kDefined.size()) != kDefined) {
        return false;
    }
    if (text.size() > kDefined.size() && identifier_char(static_cast<unsigned char>(text[kDefined.size()]), false)) {
        return false;
    }
    text.remove_prefix(kDefined.size());
    text = trim_directive(text);
    if (!text.empty() && text.front() == '(') {
        text.remove_prefix(1);
        text = trim_directive(text);
    }
    return macro_defined(defines, text);
}

bool if_condition(const std::set<std::string>& defines, std::string_view text) {
    text = trim_directive(text);
    if (text == "0") {
        return false;
    }
    if (text == "1") {
        return true;
    }
    bool negated = false;
    if (!text.empty() && text.front() == '!') {
        negated = true;
        text.remove_prefix(1);
        text = trim_directive(text);
    }
    if (text.size() >= 7U && text.substr(0, 7) == "defined") {
        const auto held = defined_operator(defines, text);
        return negated ? !held : held;
    }
    if (!negated) {
        const auto name = read_identifier(text);
        if (!name.empty() && trim_directive(text).empty()) {
            return defines.find(std::string(name)) != defines.end();
        }
    }
    return true;
}

std::set<std::string> defines_from_flags(std::string_view flags) {
    std::set<std::string> defines = {"__GNUC__", "psx", "__psx__", "mips", "__mips__", "_MIPSEL", "__CHAR_UNSIGNED__", "LANGUAGE_C"};
    std::size_t cursor = 0;
    while (cursor < flags.size()) {
        auto end = flags.find('\n', cursor);
        if (end == std::string_view::npos) {
            end = flags.size();
        }
        const auto line = flags.substr(cursor, end - cursor);
        if (line == "-O1" || line == "-O2" || line == "-O3") {
            defines.insert("__OPTIMIZE__");
        } else if (line.size() > 2U && line[0] == '-' && line[1] == 'D') {
            const auto body = line.substr(2);
            const auto equal = body.find('=');
            defines.insert(std::string(equal == std::string_view::npos ? body : body.substr(0, equal)));
        }
        cursor = end + (end < flags.size() ? 1U : 0U);
    }
    return defines;
}

std::vector<IncludeHit> scan_includes(std::string_view text, const std::set<std::string>& defines) {
    std::vector<IncludeHit> hits;
    std::vector<CondFrame> frames;
    ScanState state = ScanState::Code;
    bool line_start = true;
    for (std::size_t index = 0; index < text.size();) {
        const auto character = static_cast<unsigned char>(text[index]);
        if (state == ScanState::Line) {
            if (character == '\n') {
                state = ScanState::Code;
                line_start = true;
            }
            ++index;
            continue;
        }
        if (state == ScanState::Block) {
            if (character == '*' && index + 1U < text.size() && text[index + 1U] == '/') {
                state = ScanState::Code;
                index += 2U;
                continue;
            }
            if (character == '\n') {
                line_start = true;
            } else if (!scan_space(character)) {
                line_start = false;
            }
            ++index;
            continue;
        }
        if (state == ScanState::String || state == ScanState::Char) {
            if (character == '\\' && index + 1U < text.size()) {
                index += 2U;
                line_start = false;
                continue;
            }
            const auto end = state == ScanState::String ? '"' : '\'';
            if (character == static_cast<unsigned char>(end)) {
                state = ScanState::Code;
            }
            if (character == '\n') {
                state = ScanState::Code;
                line_start = true;
            }
            ++index;
            continue;
        }
        if (character == '\n') {
            line_start = true;
            ++index;
            continue;
        }
        if (scan_space(character)) {
            ++index;
            continue;
        }
        if (character == '/' && index + 1U < text.size() && text[index + 1U] == '/') {
            state = ScanState::Line;
            index += 2U;
            line_start = false;
            continue;
        }
        if (character == '/' && index + 1U < text.size() && text[index + 1U] == '*') {
            state = ScanState::Block;
            index += 2U;
            line_start = false;
            continue;
        }
        if (character == '"') {
            state = ScanState::String;
            ++index;
            line_start = false;
            continue;
        }
        if (character == '\'') {
            state = ScanState::Char;
            ++index;
            line_start = false;
            continue;
        }
        if (character == '#' && line_start) {
            auto cursor = index + 1U;
            while (cursor < text.size() && scan_space(static_cast<unsigned char>(text[cursor]))) {
                ++cursor;
            }
            const auto name_begin = cursor;
            while (cursor < text.size() && identifier_char(static_cast<unsigned char>(text[cursor]), cursor == name_begin)) {
                ++cursor;
            }
            const auto directive = text.substr(name_begin, cursor - name_begin);
            auto line_end = text.find('\n', cursor);
            if (line_end == std::string_view::npos) {
                line_end = text.size();
            }
            const auto rest = text.substr(cursor, line_end - cursor);
            if (directive == "include") {
                if (region_active(frames)) {
                    while (cursor < text.size() && scan_space(static_cast<unsigned char>(text[cursor]))) {
                        ++cursor;
                    }
                    if (cursor < text.size() && (text[cursor] == '"' || text[cursor] == '<')) {
                        const auto quoted = text[cursor] == '"';
                        const auto end = quoted ? '"' : '>';
                        ++cursor;
                        const auto begin = cursor;
                        while (cursor < text.size() && text[cursor] != end && text[cursor] != '\n') {
                            ++cursor;
                        }
                        if (cursor < text.size() && text[cursor] == end) {
                            IncludeHit hit;
                            hit.quoted = quoted;
                            hit.name = std::string(text.substr(begin, cursor - begin));
                            hits.push_back(std::move(hit));
                            index = cursor + 1U;
                            line_start = false;
                            continue;
                        }
                    }
                }
                index = line_end;
                line_start = false;
                continue;
            }
            if (directive == "ifdef") {
                CondFrame frame;
                frame.active = macro_defined(defines, rest);
                frame.taken = frame.active;
                frames.push_back(frame);
            } else if (directive == "ifndef") {
                CondFrame frame;
                frame.active = !macro_defined(defines, rest);
                frame.taken = frame.active;
                frames.push_back(frame);
            } else if (directive == "if") {
                CondFrame frame;
                frame.active = if_condition(defines, rest);
                frame.taken = frame.active;
                frames.push_back(frame);
            } else if (directive == "elif" && !frames.empty()) {
                auto& frame = frames.back();
                if (frame.taken) {
                    frame.active = false;
                } else if (if_condition(defines, rest)) {
                    frame.active = true;
                    frame.taken = true;
                } else {
                    frame.active = false;
                }
            } else if (directive == "else" && !frames.empty()) {
                auto& frame = frames.back();
                frame.active = !frame.taken;
                frame.taken = true;
            } else if (directive == "endif" && !frames.empty()) {
                frames.pop_back();
            }
            index = line_end;
            line_start = false;
            continue;
        }
        line_start = false;
        ++index;
    }
    return hits;
}

Result<std::optional<std::filesystem::path>> locate_include(const IncludeHit& hit, const std::filesystem::path& current,
                                                            const std::vector<std::filesystem::path>& includes) {
    std::error_code error;
    if (hit.quoted) {
        const auto local = current.parent_path() / path_from_utf8(hit.name);
        if (std::filesystem::is_regular_file(local, error)) {
            return std::optional<std::filesystem::path>{local};
        }
    }
    for (const auto& directory : includes) {
        const auto candidate = directory / path_from_utf8(hit.name);
        if (std::filesystem::is_regular_file(candidate, error)) {
            return std::optional<std::filesystem::path>{candidate};
        }
    }
    if (hit.quoted) {
        return Error{"included file " + hit.name + " was not found"};
    }
    return std::optional<std::filesystem::path>{};
}

std::string canonical_key(const std::filesystem::path& path) {
    std::error_code error;
    auto canonical = std::filesystem::weakly_canonical(path, error);
    if (error) {
        canonical = make_absolute(path);
    }
    return path_to_utf8(canonical.lexically_normal());
}

Result<void> collect_deps(const std::filesystem::path& file, const std::vector<std::filesystem::path>& includes,
                          const std::set<std::string>& defines, std::set<std::string>& seen, std::vector<std::filesystem::path>& deps) {
    const auto key = canonical_key(file);
    if (!seen.insert(key).second) {
        return {};
    }
    const auto text = read_text_file(file);
    if (!text) {
        return text.error();
    }
    for (const auto& hit : scan_includes(text.value(), defines)) {
        auto located = locate_include(hit, file, includes);
        if (!located) {
            return located.error();
        }
        if (!located.value().has_value()) {
            continue;
        }
        const auto& header = located.value().value();
        const auto header_key = canonical_key(header);
        if (seen.find(header_key) != seen.end()) {
            continue;
        }
        deps.push_back(header);
        const auto nested = collect_deps(header, includes, defines, seen, deps);
        if (!nested) {
            return nested.error();
        }
    }
    return {};
}

bool hashes_conflict(const std::string& saved, const std::string& current) {
    return !saved.empty() && !current.empty() && saved != current;
}

bool fully_hashed(const CacheRecord& saved, const CacheRecord& current) {
    if (saved.hash.empty() || current.hash.empty() || saved.hash != current.hash) {
        return false;
    }
    if (saved.deps.size() != current.deps.size()) {
        return false;
    }
    for (std::size_t index = 0; index < saved.deps.size(); ++index) {
        if (saved.deps[index].hash.empty() || current.deps[index].hash.empty() || saved.deps[index].hash != current.deps[index].hash) {
            return false;
        }
    }
    return true;
}

const CacheRecord* find_cache(const std::vector<CacheRecord>& records, const std::string& source) {
    for (const auto& record : records) {
        if (record.source == source) {
            return &record;
        }
    }
    return nullptr;
}

void store_cache(std::vector<CacheRecord>& records, CacheRecord record) {
    for (auto& existing : records) {
        if (existing.source == record.source) {
            existing = std::move(record);
            return;
        }
    }
    records.push_back(std::move(record));
}

Result<CacheDep> observe_dep(const std::filesystem::path& path) {
    const auto bytes = read_binary_file(path);
    if (!bytes) {
        return bytes.error();
    }
    const auto mtime = file_mtime(path);
    if (!mtime) {
        return mtime.error();
    }
    CacheDep dep;
    dep.path = path_to_utf8(path);
    dep.mtime = mtime.value();
    dep.hash = sha256_bytes(bytes.value());
    return dep;
}

Result<BinaryMismatch> compare_built(const ExeLinkResult& result, const DelinkModuleSpec& spec) {
    const auto produced = read_binary_file(result.output);
    if (!produced) {
        return produced.error();
    }
    const auto reference = read_binary_file(spec.binary);
    if (!reference) {
        return reference.error();
    }
    std::uint32_t base = 0;
    std::size_t header = 0;
    if (result.raw) {
        if (spec.base.has_value()) {
            base = spec.base.value();
        }
    } else {
        const auto info = parse_psx_exe_header(produced.value());
        if (!info) {
            return info.error();
        }
        base = info.value().load_addr;
        header = 0x800U;
    }
    return compare_load_binary(produced.value(), reference.value(), base, header);
}

std::string diff_suggestion(const std::filesystem::path& target, const std::filesystem::path& compiled) {
    return "psd exe diff " + path_to_utf8(target) + " " + path_to_utf8(compiled);
}

Result<std::string> diff_objects(const std::filesystem::path& target, const std::filesystem::path& compiled) {
    const auto target_bytes = read_binary_file(target);
    if (!target_bytes) {
        return target_bytes.error();
    }
    const auto compiled_bytes = read_binary_file(compiled);
    if (!compiled_bytes) {
        return compiled_bytes.error();
    }
    auto target_object = parse_psyq_object(target_bytes.value());
    if (!target_object) {
        return target_object.error();
    }
    auto compiled_object = parse_psyq_object(compiled_bytes.value());
    if (!compiled_object) {
        return compiled_object.error();
    }
    ObjDiffOptions options;
    options.target_name = path_to_utf8(target.filename());
    options.compiled_name = path_to_utf8(compiled.filename());
    auto diff = diff_psyq_objects(target_object.value(), compiled_object.value(), options);
    if (!diff) {
        return diff.error();
    }
    if (diff.value().match) {
        return std::string{};
    }
    return format_obj_diff(diff.value(), 3);
}

}  // namespace

Result<std::string> canonical_optimize(std::string_view text) {
    if (text.empty()) {
        return std::string{};
    }
    const auto lower = lower_copy(text);
    if (lower == "o0" || lower == "-o0" || lower == "0" || lower == "none") {
        return std::string("-O0");
    }
    if (lower == "o1" || lower == "-o1" || lower == "1") {
        return std::string("-O1");
    }
    if (lower == "o2" || lower == "-o2" || lower == "2") {
        return std::string("-O2");
    }
    if (lower == "o3" || lower == "-o3" || lower == "3") {
        return std::string("-O3");
    }
    return Error{"optimize must be O0, O1, O2, or O3"};
}

Result<std::string> canonical_small_data(std::string_view text) {
    if (text.empty()) {
        return std::string{};
    }
    const auto lower = lower_copy(text);
    if (lower == "g0" || lower == "-g0" || lower == "0") {
        return std::string("-G0");
    }
    if (lower == "g8" || lower == "-g8" || lower == "8") {
        return std::string("-G8");
    }
    return Error{"small data must be G0 or G8"};
}

Result<PsdConfig> parse_psd_config(std::string_view text, const std::filesystem::path& base) {
    auto json = parse_json(text, "psd.json");
    if (!json) {
        return json.error();
    }
    PsdConfig config;
    const auto toolchain = string_field(json.value(), "toolchain");
    if (!toolchain) {
        return toolchain.error();
    }
    config.toolchain = toolchain.value();
    if (!config.toolchain.empty() && config.toolchain != "psyq" && config.toolchain != "psyq40" && config.toolchain != "gnu") {
        return Error{"toolchain in psd.json must be psyq, psyq40, or gnu"};
    }
    auto take = [&](const char* key) -> Result<std::filesystem::path> { return path_field(json.value(), key, base, false); };
    auto psyq = take("psyq");
    if (!psyq) {
        return psyq.error();
    }
    auto psyq40 = take("psyq40");
    if (!psyq40) {
        return psyq40.error();
    }
    auto dosbox = take("dosbox");
    if (!dosbox) {
        return dosbox.error();
    }
    auto gnu = take("gnu");
    if (!gnu) {
        return gnu.error();
    }
    config.psyq = std::move(psyq.value());
    config.psyq40 = std::move(psyq40.value());
    config.dosbox = std::move(dosbox.value());
    config.gnu = std::move(gnu.value());
    if (!json.value().contains("compilers")) {
        return config;
    }
    if (!json.value().at("compilers").is_object()) {
        return Error{"compilers in psd.json must be an object"};
    }
    for (auto it = json.value().at("compilers").begin(); it != json.value().at("compilers").end(); ++it) {
        if (!it.value().is_object()) {
            return Error{"compiler profile '" + it.key() + "' must be an object"};
        }
        CompilerProfileConfig profile;
        profile.name = it.key();
        const auto profile_toolchain = string_field(it.value(), "toolchain");
        if (!profile_toolchain) {
            return profile_toolchain.error();
        }
        profile.toolchain = profile_toolchain.value();
        if (!profile.toolchain.empty() && profile.toolchain != "psyq" && profile.toolchain != "psyq40") {
            return Error{"compiler profile '" + profile.name + "' toolchain must be psyq or psyq40"};
        }
        auto profile_psyq = path_field(it.value(), "psyq", base, false);
        if (!profile_psyq) {
            return profile_psyq.error();
        }
        auto profile_psyq40 = path_field(it.value(), "psyq40", base, false);
        if (!profile_psyq40) {
            return profile_psyq40.error();
        }
        auto profile_dosbox = path_field(it.value(), "dosbox", base, false);
        if (!profile_dosbox) {
            return profile_dosbox.error();
        }
        auto preprocessor = string_field(it.value(), "preprocessor");
        if (!preprocessor) {
            return preprocessor.error();
        }
        auto compiler = string_field(it.value(), "compiler");
        if (!compiler) {
            return compiler.error();
        }
        auto assembler = string_field(it.value(), "assembler");
        if (!assembler) {
            return assembler.error();
        }
        profile.psyq = std::move(profile_psyq.value());
        profile.psyq40 = std::move(profile_psyq40.value());
        profile.dosbox = std::move(profile_dosbox.value());
        profile.preprocessor = std::move(preprocessor.value());
        profile.compiler = std::move(compiler.value());
        profile.assembler = std::move(assembler.value());
        config.compilers.push_back(std::move(profile));
    }
    return config;
}

Result<PsdConfig> load_psd_config(const std::filesystem::path& path) {
    auto text = read_text_file(path);
    if (!text) {
        return text.error();
    }
    return parse_psd_config(text.value(), path.parent_path());
}

Result<PsdConfig> load_default_psd_config() {
    const auto exe = executable_path();
    if (!exe) {
        return exe.error();
    }
    const auto path = exe.value().parent_path() / "psd.json";
    std::error_code error;
    if (!std::filesystem::is_regular_file(path, error)) {
        return Error{"psd.json was not found next to " + path_to_utf8(exe.value())};
    }
    return load_psd_config(path);
}

Result<ResolvedCompiler> resolve_compiler(const PsdConfig& config, std::string_view profile) {
    CompilerProfileConfig selected;
    if (profile.empty()) {
        selected.toolchain = config.toolchain;
        selected.psyq = config.psyq;
        selected.psyq40 = config.psyq40;
        selected.dosbox = config.dosbox;
    } else {
        const CompilerProfileConfig* found = nullptr;
        for (const auto& candidate : config.compilers) {
            if (candidate.name == profile) {
                found = &candidate;
            }
        }
        if (found == nullptr) {
            return Error{fmt::format("compiler profile '{}' is not in psd.json", profile)};
        }
        selected = *found;
        if (selected.toolchain.empty()) {
            selected.toolchain = config.toolchain;
        }
        if (selected.psyq.empty()) {
            selected.psyq = config.psyq;
        }
        if (selected.psyq40.empty()) {
            selected.psyq40 = config.psyq40;
        }
        if (selected.dosbox.empty()) {
            selected.dosbox = config.dosbox;
        }
    }
    if (selected.preprocessor.empty()) {
        selected.preprocessor = "CPPPSX.EXE";
    }
    if (selected.compiler.empty()) {
        selected.compiler = "CC1PSX.EXE";
    }
    if (selected.assembler.empty()) {
        selected.assembler = "ASPSX.EXE";
    }
    auto toolchain = selected.toolchain;
    if (toolchain.empty()) {
        const int chosen = (selected.psyq.empty() ? 0 : 1) + (selected.psyq40.empty() ? 0 : 1);
        if (chosen > 1) {
            return Error{"toolchain in psd.json must be psyq or psyq40"};
        }
        if (!selected.psyq.empty()) {
            toolchain = "psyq";
        } else if (!selected.psyq40.empty()) {
            toolchain = "psyq40";
        } else {
            return Error{"compiler profile is missing a PsyQ directory"};
        }
    }
    if (toolchain == "gnu") {
        return Error{"the C compiler needs toolchain psyq or psyq40"};
    }
    if (toolchain != "psyq" && toolchain != "psyq40") {
        return Error{"toolchain in psd.json must be psyq or psyq40"};
    }
    ResolvedCompiler resolved;
    resolved.name = profile.empty() ? toolchain : std::string(profile);
    resolved.host = toolchain == "psyq" ? CompilerHost::Dos : CompilerHost::Native;
    resolved.root = toolchain == "psyq" ? selected.psyq : selected.psyq40;
    if (resolved.root.empty()) {
        return Error{toolchain == "psyq" ? std::string("psyq in psd.json must be a path")
                                         : std::string("psyq40 in psd.json must be a path")};
    }
    resolved.dosbox = selected.dosbox;
    resolved.preprocessor = path_from_utf8(selected.preprocessor);
    resolved.compiler = path_from_utf8(selected.compiler);
    resolved.assembler = path_from_utf8(selected.assembler);
    return resolved;
}

Result<CompilePlan> plan_compile(const ResolvedCompiler& compiler, const CompileInput& input) {
    const auto optimize = canonical_optimize(input.optimize);
    if (!optimize) {
        return optimize.error();
    }
    const auto small_data = canonical_small_data(input.small_data);
    if (!small_data) {
        return small_data.error();
    }
    CompilePlan plan;
    plan.host = compiler.host;
    plan.dosbox = compiler.dosbox;
    plan.tools = compiler.root;
    std::vector<std::string> defines = {"-D__GNUC__=2", "-Dpsx",        "-D__psx__", "-Dmips",
                                        "-D__mips__",   "-D_MIPSEL",    "-D__CHAR_UNSIGNED__", "-DLANGUAGE_C"};
    if (optimize.value() == "-O1" || optimize.value() == "-O2" || optimize.value() == "-O3") {
        defines.emplace_back("-D__OPTIMIZE__");
    }
    for (const auto& define : input.defines) {
        defines.push_back(define_flag(define));
    }
    std::vector<std::string> preprocess = defines;
    std::string source_argument = path_to_utf8(make_absolute(input.source));
    if (compiler.host == CompilerHost::Dos) {
        const auto source = make_absolute(input.source);
        auto source_dir = source.parent_path();
        if (source_dir.empty()) {
            source_dir = std::filesystem::path(".");
        }
        std::vector<std::filesystem::path> mounts;
        auto add_mount = [&](const std::filesystem::path& directory) -> Result<char> {
            const auto absolute = make_absolute(directory);
            for (std::size_t index = 0; index < mounts.size(); ++index) {
                if (same_directory(mounts[index], absolute)) {
                    return dos_letter(index);
                }
            }
            const auto letter = dos_letter(mounts.size());
            if (!letter) {
                return letter.error();
            }
            mounts.push_back(absolute);
            return letter.value();
        };
        const auto source_letter = add_mount(source_dir);
        if (!source_letter) {
            return source_letter.error();
        }
        // Forward slashes: CPPPSX is DJGPP, and -Id:\ makes the backslash escape
        // the following delimiter.
        preprocess.push_back(std::string("-I") + source_letter.value() + ":/");
        for (const auto& include : input.includes) {
            const auto letter = add_mount(include);
            if (!letter) {
                return letter.error();
            }
            preprocess.push_back(std::string("-I") + letter.value() + ":/");
        }
        // CPPPSX is a 1994 DOS program and only opens 8.3 names. The real source
        // is copied to src.c in the work directory before the compiler runs.
        // PsyQ 3.5 takes positional input then output; it rejects -o.
        source_argument = "src.c";
        plan.mounts = std::move(mounts);
        preprocess.push_back(source_argument);
        preprocess.push_back("src.i");
    } else {
        for (const auto& include : input.includes) {
            preprocess.push_back("-I" + path_to_utf8(make_absolute(include)));
        }
        preprocess.push_back("-o");
        preprocess.push_back("src.i");
        preprocess.push_back(source_argument);
    }
    std::vector<std::string> cc1 = {"-quiet"};
    if (!optimize.value().empty()) {
        cc1.push_back(optimize.value());
    }
    if (!small_data.value().empty()) {
        cc1.push_back(small_data.value());
    }
    cc1.push_back("-o");
    cc1.push_back("src.s");
    cc1.push_back("src.i");
    const std::vector<std::string> assemble = {"-o", "src.obj", "src.s"};
    plan.steps.push_back(CompileStep{"preprocess", compiler.preprocessor, join_args(preprocess)});
    plan.steps.push_back(CompileStep{"compile", compiler.compiler, join_args(cc1)});
    plan.steps.push_back(CompileStep{"assemble", compiler.assembler, join_args(assemble)});
    return plan;
}

Result<void> compile_c_source(const PsdConfig& config, std::string_view profile, const CompileInput& input) {
    if (input.source.empty() || input.output.empty()) {
        return Error{"compile needs a source file and an output object"};
    }
    if (!is_c_source(input.source)) {
        return Error{path_to_utf8(input.source) + " is not a .c file"};
    }
    std::error_code error;
    if (!std::filesystem::is_regular_file(input.source, error)) {
        return Error{"failed to open " + path_to_utf8(input.source)};
    }
    const auto compiler = resolve_compiler(config, profile);
    if (!compiler) {
        return compiler.error();
    }
    auto plan = plan_compile(compiler.value(), input);
    if (!plan) {
        return plan.error();
    }
    const auto preprocessor = find_tool(compiler.value().root, compiler.value().preprocessor);
    if (!preprocessor) {
        return preprocessor.error();
    }
    const auto cc1 = find_tool(compiler.value().root, compiler.value().compiler);
    if (!cc1) {
        return cc1.error();
    }
    const auto assembler = find_tool(compiler.value().root, compiler.value().assembler);
    if (!assembler) {
        return assembler.error();
    }
    if (preprocessor.value().parent_path() != cc1.value().parent_path() ||
        preprocessor.value().parent_path() != assembler.value().parent_path()) {
        return Error{"CPPPSX.EXE, CC1PSX.EXE, and ASPSX.EXE must be in the same directory"};
    }
    auto work = make_work_dir("psd-cc-");
    if (!std::filesystem::is_directory(work.path, error)) {
        return Error{"could not create a directory for the compiler"};
    }
    std::vector<CompileStep> steps = plan.value().steps;
    steps[0].program = preprocessor.value();
    steps[1].program = cc1.value();
    steps[2].program = assembler.value();
    if (plan.value().host == CompilerHost::Dos) {
        std::filesystem::copy_file(input.source, work.path / "src.c", std::filesystem::copy_options::overwrite_existing, error);
        if (error) {
            return Error{"could not stage " + path_to_utf8(input.source)};
        }
        const auto ran = run_dos_compile(compiler.value().dosbox, preprocessor.value().parent_path(), work.path, plan.value().mounts, steps);
        if (!ran) {
            return ran.error();
        }
    } else {
        const char* failures[] = {"preprocessor failed", "CC1PSX failed", "ASPSX failed"};
        for (std::size_t index = 0; index < steps.size(); ++index) {
            const auto log = work.path / ("step" + std::to_string(index) + ".log");
            const auto ran = run_native_step(steps[index].program, work.path, steps[index].arguments, log, failures[index]);
            if (!ran) {
                return ran.error();
            }
        }
    }
    const auto produced = work.path / "src.obj";
    if (!std::filesystem::is_regular_file(produced, error)) {
        return Error{"ASPSX did not write an object file"};
    }
    const auto object = read_binary_file(produced);
    if (!object) {
        return object.error();
    }
    if (plan.value().host == CompilerHost::Dos) {
        const auto logged = read_binary_file(work.path / "step2.log");
        const auto text = logged.ok() ? std::string(logged.value().begin(), logged.value().end()) : std::string{};
        if (!assembler_log_ok(text)) {
            return Error{std::string("ASPSX failed") + log_tail(work.path / "step2.log")};
        }
    }
    return write_binary_file(input.output, object.value());
}

Result<BuildSource> parse_source(const Json& entry, const std::filesystem::path& base, const std::string& where) {
    BuildSource source;
    std::string written;
    const Json* object = &entry;
    Json wrapped;
    if (entry.is_string()) {
        written = entry.get<std::string>();
        wrapped = Json::object();
        object = &wrapped;
    } else if (entry.is_object()) {
        if (!entry.contains("file") || !entry.at("file").is_string() || entry.at("file").get<std::string>().empty()) {
            return Error{where + " source is missing \"file\""};
        }
        written = entry.at("file").get<std::string>();
    } else {
        return Error{where + " sources must be paths or objects"};
    }
    source.file = resolve_against(base, written);
    if (!is_c_source(source.file)) {
        return Error{where + " source " + written + " is not a .c file"};
    }
    if (object->contains("delink")) {
        if (!object->at("delink").is_string() || object->at("delink").get<std::string>().empty()) {
            return Error{where + " delink must be a string"};
        }
        source.delink = object->at("delink").get<std::string>();
    } else {
        source.delink = written;
    }
    if (object->contains("compiler")) {
        if (!object->at("compiler").is_string()) {
            return Error{where + " compiler must be a string"};
        }
        source.compiler = object->at("compiler").get<std::string>();
    }
    if (object->contains("optimize")) {
        if (!object->at("optimize").is_string()) {
            return Error{where + " optimize must be a string"};
        }
        auto optimize = canonical_optimize(object->at("optimize").get<std::string>());
        if (!optimize) {
            return optimize.error();
        }
        source.optimize = std::move(optimize.value());
    }
    if (object->contains("small_data")) {
        if (!object->at("small_data").is_string()) {
            return Error{where + " small_data must be a string"};
        }
        auto small = canonical_small_data(object->at("small_data").get<std::string>());
        if (!small) {
            return small.error();
        }
        source.small_data = std::move(small.value());
    }
    auto includes = path_list(*object, "includes", base, where);
    if (!includes) {
        return includes.error();
    }
    auto defines = string_list(*object, "defines", where);
    if (!defines) {
        return defines.error();
    }
    source.includes = std::move(includes.value());
    source.defines = std::move(defines.value());
    return source;
}

Result<CompilerRange> parse_compiler_range(const Json& entry, const std::string& module) {
    const auto where = module + " compiler range";
    if (!entry.is_object()) {
        return Error{where + " entries must be objects"};
    }
    static const std::set<std::string> known = {"start", "end", "compiler", "optimize", "small_data", "auto_merge", "note"};
    for (const auto& item : entry.items()) {
        if (known.count(item.key()) == 0U) {
            return Error{where + " has unknown key \"" + item.key() + "\""};
        }
    }
    CompilerRange range;
    auto start = json_address(entry, "start", where);
    if (!start) {
        return start.error();
    }
    auto end = json_address(entry, "end", where);
    if (!end) {
        return end.error();
    }
    if (!start.value() || !end.value()) {
        return Error{where + " needs \"start\" and \"end\""};
    }
    range.start = *start.value();
    range.end = *end.value();
    if (range.end <= range.start) {
        return Error{fmt::format("{} [0x{:08X}, 0x{:08X}) ends at or before its start", where, range.start, range.end)};
    }
    const std::pair<const char*, std::string*> strings[] = {{"compiler", &range.compiler},
                                                            {"optimize", &range.optimize},
                                                            {"small_data", &range.small_data},
                                                            {"note", &range.note}};
    for (const auto& [key, target] : strings) {
        if (!entry.contains(key)) {
            continue;
        }
        if (!entry.at(key).is_string()) {
            return Error{where + " " + key + " must be a string"};
        }
        *target = entry.at(key).get<std::string>();
    }
    auto optimize = canonical_optimize(range.optimize);
    if (!optimize) {
        return optimize.error();
    }
    range.optimize = std::move(optimize.value());
    auto small = canonical_small_data(range.small_data);
    if (!small) {
        return small.error();
    }
    range.small_data = std::move(small.value());
    if (entry.contains("auto_merge")) {
        if (!entry.at("auto_merge").is_boolean()) {
            return Error{where + " auto_merge must be true or false"};
        }
        range.auto_merge = entry.at("auto_merge").get<bool>();
    }
    return range;
}

Result<BuildManifest> parse_build_manifest(std::string_view text, const std::filesystem::path& base) {
    auto json = parse_json(text, "build manifest");
    if (!json) {
        return json.error();
    }
    const auto where = path_to_utf8(base);
    BuildManifest manifest;
    if (json.value().contains("output")) {
        if (!json.value().at("output").is_string()) {
            return Error{where + " output must be a string"};
        }
        manifest.output = resolve_against(base, json.value().at("output").get<std::string>());
    }
    if (json.value().contains("compiler")) {
        if (!json.value().at("compiler").is_string()) {
            return Error{where + " compiler must be a string"};
        }
        manifest.compiler = json.value().at("compiler").get<std::string>();
    }
    if (json.value().contains("optimize")) {
        if (!json.value().at("optimize").is_string()) {
            return Error{where + " optimize must be a string"};
        }
        auto optimize = canonical_optimize(json.value().at("optimize").get<std::string>());
        if (!optimize) {
            return optimize.error();
        }
        manifest.optimize = std::move(optimize.value());
    }
    if (json.value().contains("small_data")) {
        if (!json.value().at("small_data").is_string()) {
            return Error{where + " small_data must be a string"};
        }
        auto small = canonical_small_data(json.value().at("small_data").get<std::string>());
        if (!small) {
            return small.error();
        }
        manifest.small_data = std::move(small.value());
    }
    auto includes = path_list(json.value(), "includes", base, where);
    if (!includes) {
        return includes.error();
    }
    auto defines = string_list(json.value(), "defines", where);
    if (!defines) {
        return defines.error();
    }
    manifest.includes = std::move(includes.value());
    manifest.defines = std::move(defines.value());
    if (!json.value().contains("modules") || !json.value().at("modules").is_array() || json.value().at("modules").empty()) {
        return Error{where + " needs a non-empty modules array"};
    }
    std::filesystem::path protected_ranges;
    if (json.value().contains("protected_ranges")) {
        const auto& value = json.value().at("protected_ranges");
        if (!value.is_string() || value.get<std::string>().empty()) {
            return Error{where + " protected_ranges must be a path"};
        }
        protected_ranges = resolve_against(base, value.get<std::string>());
    }
    std::set<std::string> names;
    for (const auto& entry : json.value().at("modules")) {
        if (!entry.is_object()) {
            return Error{where + " module entries must be objects"};
        }
        auto require = [&](const char* key) -> Result<std::string> {
            if (!entry.contains(key) || !entry.at(key).is_string() || entry.at(key).get<std::string>().empty()) {
                return Error{where + " module is missing \"" + std::string(key) + "\""};
            }
            return entry.at(key).get<std::string>();
        };
        auto name = require("name");
        if (!name) {
            return name.error();
        }
        if (!names.insert(name.value()).second) {
            return Error{where + ": module " + name.value() + " is listed twice"};
        }
        auto object = require("object");
        if (!object) {
            return object.error();
        }
        auto delinks = require("delinks");
        if (!delinks) {
            return delinks.error();
        }
        auto symbols = require("symbols");
        if (!symbols) {
            return symbols.error();
        }
        auto relocs = require("relocs");
        if (!relocs) {
            return relocs.error();
        }
        auto base_address = json_address(entry, "base", name.value());
        if (!base_address) {
            return base_address.error();
        }
        auto gp = json_address(entry, "gp", name.value());
        if (!gp) {
            return gp.error();
        }
        BuildModule module;
        module.spec.name = name.value();
        module.spec.binary = resolve_against(base, object.value());
        module.spec.delinks = resolve_against(base, delinks.value());
        module.spec.symbols = resolve_against(base, symbols.value());
        module.spec.relocs = resolve_against(base, relocs.value());
        module.spec.base = base_address.value();
        module.spec.gp = gp.value();
        module.spec.protected_ranges = protected_ranges;
        if (entry.contains("compiler")) {
            if (!entry.at("compiler").is_string()) {
                return Error{name.value() + " compiler must be a string"};
            }
            module.compiler = entry.at("compiler").get<std::string>();
        }
        if (entry.contains("optimize")) {
            if (!entry.at("optimize").is_string()) {
                return Error{name.value() + " optimize must be a string"};
            }
            auto optimize = canonical_optimize(entry.at("optimize").get<std::string>());
            if (!optimize) {
                return optimize.error();
            }
            module.optimize = std::move(optimize.value());
        }
        if (entry.contains("small_data")) {
            if (!entry.at("small_data").is_string()) {
                return Error{name.value() + " small_data must be a string"};
            }
            auto small = canonical_small_data(entry.at("small_data").get<std::string>());
            if (!small) {
                return small.error();
            }
            module.small_data = std::move(small.value());
        }
        auto module_includes = path_list(entry, "includes", base, name.value());
        if (!module_includes) {
            return module_includes.error();
        }
        auto module_defines = string_list(entry, "defines", name.value());
        if (!module_defines) {
            return module_defines.error();
        }
        module.includes = std::move(module_includes.value());
        module.defines = std::move(module_defines.value());
        if (entry.contains("compiler_ranges")) {
            if (!entry.at("compiler_ranges").is_array()) {
                return Error{name.value() + " compiler_ranges must be an array"};
            }
            for (const auto& range_entry : entry.at("compiler_ranges")) {
                auto range = parse_compiler_range(range_entry, name.value());
                if (!range) {
                    return range.error();
                }
                for (const auto& other : module.compiler_ranges) {
                    if (range.value().start < other.end && other.start < range.value().end) {
                        return Error{fmt::format("{} compiler ranges [0x{:08X}, 0x{:08X}) and [0x{:08X}, 0x{:08X}) overlap",
                                                 name.value(), other.start, other.end, range.value().start, range.value().end)};
                    }
                }
                module.compiler_ranges.push_back(std::move(range.value()));
            }
        }
        if (entry.contains("sources")) {
            if (!entry.at("sources").is_array()) {
                return Error{name.value() + " sources must be an array"};
            }
            for (const auto& source_entry : entry.at("sources")) {
                auto source = parse_source(source_entry, base, name.value());
                if (!source) {
                    return source.error();
                }
                module.sources.push_back(std::move(source.value()));
            }
        }
        manifest.modules.push_back(std::move(module));
    }
    return manifest;
}

Result<BuildManifest> load_build_manifest(const std::filesystem::path& path) {
    auto text = read_text_file(path);
    if (!text) {
        return text.error();
    }
    return parse_build_manifest(text.value(), path.parent_path());
}

Result<const CompilerRange*> find_compiler_range(const BuildModule& module, std::uint32_t start, std::uint32_t end) {
    for (const auto& range : module.compiler_ranges) {
        if (start >= range.end || end <= range.start) {
            continue;
        }
        if (start < range.start || end > range.end) {
            return Error{fmt::format("{} code [0x{:08X}, 0x{:08X}) crosses the edge of compiler range [0x{:08X}, 0x{:08X})",
                                     module.spec.name, start, end, range.start, range.end)};
        }
        return &range;
    }
    return static_cast<const CompilerRange*>(nullptr);
}

Result<void> apply_compiler_ranges(BuildModule& module) {
    if (module.compiler_ranges.empty() || module.sources.empty()) {
        return {};
    }
    const auto code = load_delink_code_ranges(module.spec.delinks);
    if (!code) {
        return code.error();
    }
    // Same matching the linker uses for overrides: path with or without its
    // extension, or a bare file name.
    const auto stem = [](std::string key) {
        key = forward_slashes(std::move(key));
        while (key.rfind("./", 0) == 0) {
            key.erase(0, 2);
        }
        const auto slash = key.find_last_of('/');
        const auto dot = key.find_last_of('.');
        if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
            key.resize(dot);
        }
        return key;
    };
    std::vector<std::string> stems;
    stems.reserve(code.value().size());
    for (const auto& owned : code.value()) {
        stems.push_back(stem(owned.file));
    }
    for (auto& source : module.sources) {
        const auto wanted = stem(source.delink);
        const bool bare = wanted.find('/') == std::string::npos;
        const CompilerRange* found = nullptr;
        bool seen = false;
        for (std::size_t index = 0; index < stems.size(); ++index) {
            const auto& candidate = stems[index];
            if (candidate != wanted) {
                const auto slash = candidate.find_last_of('/');
                if (!bare || slash == std::string::npos || candidate.compare(slash + 1U, std::string::npos, wanted) != 0) {
                    continue;
                }
            }
            const auto& owned = code.value()[index];
            const auto range = find_compiler_range(module, owned.start, owned.end);
            if (!range) {
                return Error{source.delink + ": " + range.message()};
            }
            if (seen && range.value() != found) {
                return Error{source.delink + " owns code in more than one compiler range"};
            }
            found = range.value();
            seen = true;
        }
        if (found != nullptr) {
            source.compiler = inherit_string(source.compiler, found->compiler, {});
            source.optimize = inherit_string(source.optimize, found->optimize, {});
            source.small_data = inherit_string(source.small_data, found->small_data, {});
        }
    }
    return {};
}

std::string compile_cache_flags(const CompileInput& input) {
    std::string flags = input.optimize;
    flags.push_back('\n');
    flags += input.small_data;
    flags.push_back('\n');
    for (const auto& define : input.defines) {
        flags += define_flag(define);
        flags.push_back('\n');
    }
    flags.push_back('\n');
    for (const auto& include : input.includes) {
        flags += path_to_utf8(include);
        flags.push_back('\n');
    }
    return flags;
}

CacheAction judge_cache(const CacheRecord* saved, const CacheObservation& now) {
    if (saved == nullptr || !now.output_exists) {
        return CacheAction::Rebuild;
    }
    const auto& current = now.record;
    if (saved->source != current.source || saved->compiler != current.compiler || saved->flags != current.flags ||
        saved->output != current.output || saved->deps.size() != current.deps.size()) {
        return CacheAction::Rebuild;
    }
    for (std::size_t index = 0; index < saved->deps.size(); ++index) {
        if (saved->deps[index].path != current.deps[index].path) {
            return CacheAction::Rebuild;
        }
    }
    if (hashes_conflict(saved->hash, current.hash)) {
        return CacheAction::Rebuild;
    }
    for (std::size_t index = 0; index < saved->deps.size(); ++index) {
        if (hashes_conflict(saved->deps[index].hash, current.deps[index].hash)) {
            return CacheAction::Rebuild;
        }
    }
    bool same_time = saved->mtime == current.mtime;
    for (std::size_t index = 0; index < saved->deps.size() && same_time; ++index) {
        same_time = saved->deps[index].mtime == current.deps[index].mtime;
    }
    if (same_time) {
        return CacheAction::Fresh;
    }
    if (fully_hashed(*saved, current)) {
        return CacheAction::UpdateTime;
    }
    return CacheAction::Rebuild;
}

Result<CacheObservation> observe_compile_cache_memo(const CompileCacheQuery& query,
                                                    std::unordered_map<std::string, CacheDep>* dep_memo) {
    const auto bytes = read_binary_file(query.source);
    if (!bytes) {
        return bytes.error();
    }
    const auto mtime = file_mtime(query.source);
    if (!mtime) {
        return mtime.error();
    }
    CacheObservation observation;
    observation.record.source = path_to_utf8(query.source);
    observation.record.compiler = query.compiler;
    observation.record.flags = query.flags;
    observation.record.output = path_to_utf8(query.output);
    observation.record.mtime = mtime.value();
    observation.record.hash = sha256_bytes(bytes.value());
    std::error_code error;
    observation.output_exists = std::filesystem::is_regular_file(query.output, error);
    std::set<std::string> seen;
    std::vector<std::filesystem::path> deps;
    const auto defines = defines_from_flags(query.flags);
    const auto collected = collect_deps(query.source, query.includes, defines, seen, deps);
    if (!collected) {
        return collected.error();
    }
    for (const auto& dep : deps) {
        const auto dep_key = path_to_utf8(dep);
        if (dep_memo != nullptr) {
            const auto found = dep_memo->find(dep_key);
            if (found != dep_memo->end()) {
                observation.record.deps.push_back(found->second);
                continue;
            }
        }
        auto observed = observe_dep(dep);
        if (!observed) {
            return observed.error();
        }
        if (dep_memo != nullptr) {
            dep_memo->emplace(dep_key, observed.value());
        }
        observation.record.deps.push_back(std::move(observed.value()));
    }
    return observation;
}

Result<CacheObservation> observe_compile_cache(const CompileCacheQuery& query) {
    return observe_compile_cache_memo(query, nullptr);
}

struct BuildCacheState {
    std::vector<CacheRecord> sources;
    std::map<std::string, std::string> links;
};

Result<BuildCacheState> load_build_cache_state(const std::filesystem::path& path) {
    std::error_code error;
    if (!std::filesystem::is_regular_file(path, error)) {
        return BuildCacheState{};
    }
    auto text = read_text_file(path);
    if (!text) {
        return text.error();
    }
    Json json;
    try {
        json = Json::parse(text.value());
    } catch (const std::exception& parse_error) {
        return Error{path_to_utf8(path) + " is not valid JSON: " + parse_error.what()};
    }
    if (!json.is_object() || !json.contains("sources") || !json.at("sources").is_object()) {
        return Error{path_to_utf8(path) + " is not a build cache"};
    }
    BuildCacheState state;
    for (auto it = json.at("sources").begin(); it != json.at("sources").end(); ++it) {
        if (!it.value().is_object()) {
            return Error{path_to_utf8(path) + " is not a build cache"};
        }
        const auto& item = it.value();
        CacheRecord record;
        record.source = item.contains("source") && item.at("source").is_string() ? item.at("source").get<std::string>() : it.key();
        if (item.contains("compiler") && item.at("compiler").is_string()) {
            record.compiler = item.at("compiler").get<std::string>();
        }
        if (item.contains("flags") && item.at("flags").is_string()) {
            record.flags = item.at("flags").get<std::string>();
        }
        if (item.contains("output") && item.at("output").is_string()) {
            record.output = item.at("output").get<std::string>();
        }
        if (item.contains("mtime") && item.at("mtime").is_number_integer()) {
            record.mtime = item.at("mtime").get<std::int64_t>();
        }
        if (item.contains("hash") && item.at("hash").is_string()) {
            record.hash = item.at("hash").get<std::string>();
        }
        if (item.contains("deps") && item.at("deps").is_array()) {
            for (const auto& dep_json : item.at("deps")) {
                if (!dep_json.is_object() || !dep_json.contains("path") || !dep_json.at("path").is_string()) {
                    return Error{path_to_utf8(path) + " is not a build cache"};
                }
                CacheDep dep;
                dep.path = dep_json.at("path").get<std::string>();
                if (dep_json.contains("mtime") && dep_json.at("mtime").is_number_integer()) {
                    dep.mtime = dep_json.at("mtime").get<std::int64_t>();
                }
                if (dep_json.contains("hash") && dep_json.at("hash").is_string()) {
                    dep.hash = dep_json.at("hash").get<std::string>();
                }
                record.deps.push_back(std::move(dep));
            }
        }
        state.sources.push_back(std::move(record));
    }
    if (json.contains("links") && json.at("links").is_object()) {
        for (auto it = json.at("links").begin(); it != json.at("links").end(); ++it) {
            if (it.value().is_string()) {
                state.links[it.key()] = it.value().get<std::string>();
            }
        }
    }
    return state;
}

Result<void> save_build_cache_state(const std::filesystem::path& path, const BuildCacheState& state) {
    Json json;
    json["version"] = 1;
    json["sources"] = Json::object();
    for (const auto& record : state.sources) {
        Json item;
        item["source"] = record.source;
        item["compiler"] = record.compiler;
        item["flags"] = record.flags;
        item["output"] = record.output;
        item["mtime"] = record.mtime;
        item["hash"] = record.hash;
        item["deps"] = Json::array();
        for (const auto& dep : record.deps) {
            Json dep_json;
            dep_json["path"] = dep.path;
            dep_json["mtime"] = dep.mtime;
            dep_json["hash"] = dep.hash;
            item["deps"].push_back(std::move(dep_json));
        }
        json["sources"][record.source] = std::move(item);
    }
    if (!state.links.empty()) {
        json["links"] = Json::object();
        for (const auto& [name, hash] : state.links) {
            json["links"][name] = hash;
        }
    }
    const auto text = json.dump(2);
    return write_binary_file(path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

Result<std::vector<CacheRecord>> load_build_cache(const std::filesystem::path& path) {
    auto state = load_build_cache_state(path);
    if (!state) {
        return state.error();
    }
    return std::move(state.value().sources);
}

Result<void> save_build_cache(const std::filesystem::path& path, const std::vector<CacheRecord>& records) {
    BuildCacheState state;
    state.sources = records;
    return save_build_cache_state(path, state);
}

Result<std::string> compute_module_link_signature(const std::filesystem::path& delink_dir, const BuildModule& module,
                                                  bool raw, const std::vector<LinkOverride>& overrides,
                                                  const LinkImports& imports) {
    const auto script_path = delink_dir / (module.spec.name + ".lnk");
    const auto script_bytes = read_binary_file(script_path);
    if (!script_bytes) {
        return script_bytes.error();
    }
    const auto ref_bytes = read_binary_file(module.spec.binary);
    if (!ref_bytes) {
        return ref_bytes.error();
    }
    std::string digest_input;
    digest_input += "lnk:";
    digest_input += sha256_bytes(script_bytes.value());
    digest_input += "\nref:";
    digest_input += sha256_bytes(ref_bytes.value());
    digest_input += fmt::format("\nraw:{}\nhas_base:{}\nbase:{:08x}\n", raw ? 1 : 0, module.spec.base.has_value() ? 1 : 0,
                                module.spec.base.value_or(0U));

    const std::string script_text(script_bytes.value().begin(), script_bytes.value().end());
    std::size_t cursor = 0;
    while (cursor < script_text.size()) {
        auto end = script_text.find('\n', cursor);
        if (end == std::string::npos) {
            end = script_text.size();
        }
        std::string_view line(script_text.data() + cursor, end - cursor);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1U);
        }
        std::size_t first = 0;
        while (first < line.size() && (line[first] == ' ' || line[first] == '\t')) {
            ++first;
        }
        std::size_t word_end = first;
        while (word_end < line.size() && line[word_end] != ' ' && line[word_end] != '\t') {
            ++word_end;
        }
        if (lower_copy(line.substr(first, word_end - first)) == "include") {
            std::size_t arg_start = word_end;
            while (arg_start < line.size() && (line[arg_start] == ' ' || line[arg_start] == '\t')) {
                ++arg_start;
            }
            std::size_t arg_end = arg_start;
            while (arg_end < line.size() && line[arg_end] != ' ' && line[arg_end] != '\t') {
                ++arg_end;
            }
            if (arg_end > arg_start) {
                auto inc = line.substr(arg_start, arg_end - arg_start);
                if (inc.size() >= 2U && inc.front() == '"' && inc.back() == '"') {
                    inc = inc.substr(1U, inc.size() - 2U);
                }
                const auto obj_path = delink_dir / path_from_utf8(inc);
                const auto obj_bytes = read_binary_file(obj_path);
                if (!obj_bytes) {
                    return obj_bytes.error();
                }
                digest_input += "inc:";
                digest_input.append(inc.data(), inc.size());
                digest_input += ':';
                digest_input += sha256_bytes(obj_bytes.value());
                digest_input.push_back('\n');
            }
        }
        cursor = end < script_text.size() ? end + 1U : script_text.size();
    }

    for (const auto& ov : overrides) {
        const auto obj_bytes = read_binary_file(path_from_utf8(ov.object));
        if (!obj_bytes) {
            return obj_bytes.error();
        }
        digest_input += "ovr:";
        digest_input += ov.name;
        digest_input += ':';
        digest_input += sha256_bytes(obj_bytes.value());
        digest_input.push_back('\n');
    }
    for (const auto& [name, address] : imports) {
        digest_input += fmt::format("imp:{}={:08x}\n", name, address);
    }

    return sha256_bytes(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(digest_input.data()),
                                                      digest_input.size()));
}

Result<BuildReport> build_modules(const BuildRequest& request) {
    for (const auto& module : request.manifest.modules) {
        PSD_TRY(check_protected_ranges(module.spec));
    }
    auto config = request.config.empty() ? load_default_psd_config() : load_psd_config(request.config);
    if (!config) {
        return config.error();
    }
    auto output = request.output.empty() ? request.manifest.output : request.output;
    if (output.empty()) {
        return Error{"build needs an output directory"};
    }
    std::set<std::string> selected_modules;
    if (!request.modules.empty()) {
        for (const auto& requested : request.modules) {
            std::string matched_name;
            for (const auto& module : request.manifest.modules) {
                if (module.spec.name == requested) {
                    matched_name = module.spec.name;
                    break;
                }
            }
            if (matched_name.empty()) {
                const auto req_lower = lower_copy(requested);
                for (const auto& module : request.manifest.modules) {
                    if (lower_copy(module.spec.name) == req_lower) {
                        matched_name = module.spec.name;
                        break;
                    }
                }
            }
            if (matched_name.empty()) {
                return Error{"unknown module '" + requested + "'"};
            }
            selected_modules.insert(std::move(matched_name));
        }
    }

    std::error_code error;
    std::filesystem::create_directories(output, error);
    if (error) {
        return Error{"could not create " + path_to_utf8(output)};
    }
    const auto cache_path = output / "cache.json";
    auto cache = load_build_cache_state(cache_path);
    if (!cache) {
        return cache.error();
    }
    auto cache_state = std::move(cache.value());
    auto& records = cache_state.sources;

    DelinkOptions delink_options;
    delink_options.output = output / "delink";
    for (const auto& module : request.manifest.modules) {
        delink_options.modules.push_back(module.spec);
    }
    const auto delinked = delink(delink_options);
    if (!delinked) {
        return delinked.error();
    }

    struct PreparedModule {
        BuildModule module;
        std::filesystem::path output;
        bool raw = false;
        std::vector<LinkOverride> overrides;
        LinkImports imports;
        BuiltModule built;
        std::string link_signature;
        bool link_cached = false;
    };
    struct PendingCompile {
        std::size_t module_index = 0;
        std::string profile;
        CompileInput input;
        CacheRecord record;
        ResolvedCompiler compiler;
        CompilePlan plan;
        std::vector<CompileStep> resolved_steps;
        std::filesystem::path tools_dir;
    };

    std::vector<PreparedModule> prepared;
    std::vector<PendingCompile> pending;
    std::unordered_map<std::string, CacheDep> dep_memo;

    for (auto module : request.manifest.modules) {
        if (!selected_modules.empty() && selected_modules.find(module.spec.name) == selected_modules.end()) {
            continue;
        }
        if (const auto applied = apply_compiler_ranges(module); !applied) {
            return applied.error();
        }
        const auto binary = read_binary_file(module.spec.binary);
        if (!binary) {
            return binary.error();
        }
        PreparedModule item;
        item.module = module;
        item.raw = !is_psx_exe(binary.value());
        item.output = output / (module.spec.name + (item.raw ? ".bin" : ".exe"));
        item.built.name = module.spec.name;
        item.built.output = item.output;
        const auto module_optimize = inherit_string(module.optimize, request.manifest.optimize, {});
        const auto module_small = inherit_string(module.small_data, request.manifest.small_data, {});
        const auto module_compiler = inherit_string(module.compiler, request.manifest.compiler, {});
        const auto module_index = prepared.size();

        for (const auto& source : module.sources) {
            CompileInput input;
            input.source = source.file;
            const auto relative = object_relative_key(source.delink);
            if (!relative) {
                return relative.error();
            }
            input.output = join_relative(output / "obj" / module.spec.name, relative.value());
            input.optimize = inherit_string(source.optimize, module_optimize, {});
            input.small_data = inherit_string(source.small_data, module_small, {});
            input.includes = request.manifest.includes;
            input.includes.insert(input.includes.end(), module.includes.begin(), module.includes.end());
            input.includes.insert(input.includes.end(), source.includes.begin(), source.includes.end());
            input.defines = request.manifest.defines;
            input.defines.insert(input.defines.end(), module.defines.begin(), module.defines.end());
            input.defines.insert(input.defines.end(), source.defines.begin(), source.defines.end());
            const auto profile = inherit_string(source.compiler, module_compiler, {});
            const auto resolved = resolve_compiler(config.value(), profile);
            if (!resolved) {
                return resolved.error();
            }
            CompileCacheQuery query;
            query.source = input.source;
            query.includes = input.includes;
            query.compiler = profile.empty() ? resolved.value().name : profile;
            query.flags = compile_cache_flags(input);
            query.output = input.output;
            auto observation = observe_compile_cache_memo(query, &dep_memo);
            if (!observation) {
                return observation.error();
            }
            const auto* saved = find_cache(records, observation.value().record.source);
            const auto action = judge_cache(saved, observation.value());
            if (action == CacheAction::Rebuild) {
                auto plan = plan_compile(resolved.value(), input);
                if (!plan) {
                    return plan.error();
                }
                const auto preprocessor = find_tool(resolved.value().root, resolved.value().preprocessor);
                if (!preprocessor) {
                    return preprocessor.error();
                }
                const auto cc1 = find_tool(resolved.value().root, resolved.value().compiler);
                if (!cc1) {
                    return cc1.error();
                }
                const auto assembler = find_tool(resolved.value().root, resolved.value().assembler);
                if (!assembler) {
                    return assembler.error();
                }
                if (preprocessor.value().parent_path() != cc1.value().parent_path() ||
                    preprocessor.value().parent_path() != assembler.value().parent_path()) {
                    return Error{"CPPPSX.EXE, CC1PSX.EXE, and ASPSX.EXE must be in the same directory"};
                }
                PendingCompile job;
                job.module_index = module_index;
                job.profile = profile;
                job.input = input;
                job.record = std::move(observation.value().record);
                job.compiler = resolved.value();
                job.plan = std::move(plan.value());
                job.resolved_steps = job.plan.steps;
                job.resolved_steps[0].program = preprocessor.value();
                job.resolved_steps[1].program = cc1.value();
                job.resolved_steps[2].program = assembler.value();
                job.tools_dir = preprocessor.value().parent_path();
                pending.push_back(std::move(job));
            } else {
                ++item.built.cached;
                store_cache(records, observation.value().record);
            }
            LinkOverride override;
            override.name = source.delink;
            override.object = path_to_utf8(input.output);
            item.overrides.push_back(std::move(override));
            BuiltUnit unit;
            unit.source = path_to_utf8(source.file);
            unit.compiled = input.output;
            unit.delinked = join_relative(delink_options.output, relative.value());
            item.built.units.push_back(std::move(unit));
        }
        prepared.push_back(std::move(item));
    }

    const auto default_workers = std::min<int>(4, std::max<int>(1, static_cast<int>(std::thread::hardware_concurrency())));
    const int worker_count = request.jobs > 0 ? request.jobs : default_workers;

    if (!pending.empty()) {
        struct CompileTask {
            bool dos_batch = false;
            std::filesystem::path dosbox;
            std::filesystem::path tools_dir;
            std::vector<std::filesystem::path> mounts;
            std::vector<std::size_t> pending_indices;
        };

        std::vector<CompileTask> tasks;
        std::map<std::string, std::vector<std::size_t>> dos_groups;
        constexpr std::size_t kMaxDosBatch = 16U;

        for (std::size_t idx = 0; idx < pending.size(); ++idx) {
            const auto& job = pending[idx];
            if (job.plan.host == CompilerHost::Dos && can_batch_dosbox(job.compiler.dosbox)) {
                std::string key = path_to_utf8(job.compiler.dosbox) + "|" + path_to_utf8(job.tools_dir);
                for (const auto& mount : job.plan.mounts) {
                    key.push_back('|');
                    key += path_to_utf8(mount);
                }
                dos_groups[key].push_back(idx);
            } else {
                CompileTask task;
                task.dos_batch = false;
                task.pending_indices.push_back(idx);
                tasks.push_back(std::move(task));
            }
        }
        for (const auto& [key, group] : dos_groups) {
            (void)key;
            // Split large groups across workers while keeping each DOSBox batch <= kMaxDosBatch.
            const std::size_t target_chunk =
                std::min<std::size_t>(kMaxDosBatch, std::max<std::size_t>(1U, (group.size() + static_cast<std::size_t>(worker_count) - 1U) /
                                                                                  static_cast<std::size_t>(worker_count)));
            for (std::size_t start = 0; start < group.size(); start += target_chunk) {
                const auto stop = std::min(group.size(), start + target_chunk);
                CompileTask task;
                const auto& first = pending[group[start]];
                task.dos_batch = (stop - start) > 1U;
                task.dosbox = first.compiler.dosbox;
                task.tools_dir = first.tools_dir;
                task.mounts = first.plan.mounts;
                for (std::size_t pos = start; pos < stop; ++pos) {
                    task.pending_indices.push_back(group[pos]);
                }
                tasks.push_back(std::move(task));
            }
        }

        auto run_task = [&](const CompileTask& task) -> DosBatchResult {
            if (!task.dos_batch) {
                DosBatchResult res;
                const auto idx = task.pending_indices.front();
                const auto compiled = compile_c_source(config.value(), pending[idx].profile, pending[idx].input);
                if (!compiled) {
                    res.error = compiled.error();
                } else {
                    res.succeeded.push_back(0U);
                }
                return res;
            }
            std::vector<DosBatchItem> items;
            items.reserve(task.pending_indices.size());
            for (const auto idx : task.pending_indices) {
                DosBatchItem item;
                item.source = pending[idx].input.source;
                item.output = pending[idx].input.output;
                item.steps = pending[idx].resolved_steps;
                items.push_back(std::move(item));
            }
            return run_dos_compile_batch(task.dosbox, task.tools_dir, task.mounts, items);
        };

        std::vector<DosBatchResult> task_results(tasks.size());
        const int compile_workers = std::min<int>(worker_count, static_cast<int>(tasks.size()));
        if (compile_workers <= 1) {
            for (std::size_t t = 0; t < tasks.size(); ++t) {
                task_results[t] = run_task(tasks[t]);
                if (task_results[t].error) {
                    break;
                }
            }
        } else {
            std::atomic<std::size_t> next_task{0};
            std::atomic<bool> failed{false};
            std::vector<std::thread> threads;
            threads.reserve(static_cast<std::size_t>(compile_workers));
            for (int w = 0; w < compile_workers; ++w) {
                threads.emplace_back([&]() {
                    while (!failed.load()) {
                        const auto t = next_task.fetch_add(1U);
                        if (t >= tasks.size()) {
                            break;
                        }
                        task_results[t] = run_task(tasks[t]);
                        if (task_results[t].error) {
                            failed.store(true);
                        }
                    }
                });
            }
            for (auto& thread : threads) {
                thread.join();
            }
        }

        std::optional<Error> first_error;
        for (std::size_t t = 0; t < tasks.size(); ++t) {
            for (const auto local_idx : task_results[t].succeeded) {
                const auto pending_idx = tasks[t].pending_indices[local_idx];
                store_cache(records, pending[pending_idx].record);
                ++prepared[pending[pending_idx].module_index].built.compiled;
            }
            if (!first_error && task_results[t].error) {
                first_error = task_results[t].error;
            }
        }
        if (first_error) {
            const auto saved_cache = save_build_cache_state(cache_path, cache_state);
            if (!saved_cache) {
                return saved_cache.error();
            }
            return first_error.value();
        }
    }

    std::vector<std::size_t> link_needed;
    for (std::size_t idx = 0; idx < prepared.size(); ++idx) {
        auto& item = prepared[idx];
        item.imports = find_link_imports(delink_options.modules, item.module.spec.name, item.overrides);
        auto sig = compute_module_link_signature(delink_options.output, item.module, item.raw, item.overrides,
                                                 item.imports);
        if (!sig) {
            return sig.error();
        }
        item.link_signature = std::move(sig.value());
        const auto saved_link = cache_state.links.find(item.module.spec.name);
        if (saved_link != cache_state.links.end() && saved_link->second == item.link_signature &&
            std::filesystem::is_regular_file(item.output, error)) {
            ExeLinkResult existing;
            existing.name = item.module.spec.name;
            existing.output = item.output;
            existing.raw = item.raw;
            auto compared = compare_built(existing, item.module.spec);
            if (compared && compared.value().match) {
                item.link_cached = true;
                item.built.verified = true;
                item.built.match = true;
                item.built.compare = compared.value();
                continue;
            }
        }
        link_needed.push_back(idx);
    }

    std::vector<ExeLinkResult> linked_results;
    if (!link_needed.empty()) {
        ExeLinkRequest link;
        link.prepared = delink_options.output;
        link.jobs = worker_count;
        if (link_needed.size() == 1U) {
            link.output = prepared[link_needed.front()].output;
        } else {
            link.output = output;
        }
        for (const auto idx : link_needed) {
            const auto& item = prepared[idx];
            link.modules.push_back(item.module.spec);
            link.overrides.insert(link.overrides.end(), item.overrides.begin(), item.overrides.end());
            if (!item.imports.empty()) {
                link.imports[item.module.spec.name] = item.imports;
            }
        }
        auto linked = link_exe_modules(link);
        if (!linked) {
            const auto saved_cache = save_build_cache_state(cache_path, cache_state);
            if (!saved_cache) {
                return saved_cache.error();
            }
            return linked.error();
        }
        linked_results = std::move(linked.value());
    }

    BuildReport report;
    for (auto& item : prepared) {
        if (!item.link_cached) {
            const ExeLinkResult* result = nullptr;
            for (const auto& candidate : linked_results) {
                if (candidate.name == item.module.spec.name) {
                    result = &candidate;
                }
            }
            if (result == nullptr) {
                return Error{"internal build error: link did not write " + item.module.spec.name};
            }
            auto compared = compare_built(*result, item.module.spec);
            if (!compared) {
                return compared.error();
            }
            item.built.verified = true;
            item.built.match = compared.value().match;
            item.built.compare = compared.value();
            item.built.output = result->output;
            if (item.built.match) {
                cache_state.links[item.module.spec.name] = item.link_signature;
            } else {
                cache_state.links.erase(item.module.spec.name);
            }
        }
        if (!item.built.match) {
            for (const auto& unit : item.built.units) {
                item.built.suggestions.push_back(diff_suggestion(unit.delinked, unit.compiled));
            }
            if (request.show_diff) {
                bool any = false;
                for (const auto& unit : item.built.units) {
                    auto text = diff_objects(unit.delinked, unit.compiled);
                    if (!text) {
                        item.built.diff += text.message();
                        item.built.diff.push_back('\n');
                        continue;
                    }
                    if (!text.value().empty()) {
                        item.built.diff += text.value();
                        any = true;
                    }
                }
                if (!any) {
                    item.built.diff += "compiled objects match; the linked image still differs\n";
                }
            }
        }
        report.modules.push_back(std::move(item.built));
    }

    const auto saved_cache = save_build_cache_state(cache_path, cache_state);
    if (!saved_cache) {
        return saved_cache.error();
    }
    return report;
}

}  // namespace psd
