#include "psd/psx_check.hpp"

#include "psd/util.hpp"

#include <atomic>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace psd {
namespace {

std::string shell_quote(std::string_view text) {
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
}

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
    return shell_quote(text);
#endif
}

std::string to_wsl(const std::filesystem::path& path) {
    const auto text = path.generic_string();
    if (text.size() < 2 || text[1] != ':') {
        return text;
    }
    const auto drive = static_cast<char>(std::tolower(static_cast<unsigned char>(text[0])));
    return std::string("/mnt/") + drive + text.substr(2);
}

bool is_elf(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    char magic[4] = {};
    input.read(magic, 4);
    return input.gcount() == 4 && static_cast<unsigned char>(magic[0]) == 0x7F && magic[1] == 'E' && magic[2] == 'L' &&
           magic[3] == 'F';
}

struct Assembler {
    std::filesystem::path prefix;
    bool via_wsl = false;
};

Result<Assembler> find_assembler() {
    std::filesystem::path prefix;
    if (const char* env = std::getenv("MIPSEL_PREFIX")) {
        if (env[0] != '\0') {
            prefix = path_from_utf8(env);
        }
    }
#ifdef _WIN32
    if (prefix.empty()) {
        prefix = std::filesystem::temp_directory_path() / "mipsel-tools" / "usr";
    }
#endif
    const auto as = prefix / "bin" / "mipsel-linux-gnu-as";
    std::error_code error;
    if (prefix.empty() || !std::filesystem::is_regular_file(as, error)) {
        return Error{"mipsel-linux-gnu-as was not found. Install the Debian or Ubuntu package binutils-mipsel-linux-gnu and set MIPSEL_PREFIX to its usr directory."};
    }
    Assembler tools;
    tools.prefix = prefix;
    tools.via_wsl = false;
#ifdef _WIN32
    tools.via_wsl = is_elf(as);
    if (!tools.via_wsl) {
        return Error{"mipsel-linux-gnu-as is not a program this system can run"};
    }
#endif
    return tools;
}

std::string tool_path(const Assembler& tools, const char* name) {
    const auto path = tools.prefix / "bin" / name;
    if (tools.via_wsl) {
        return to_wsl(path);
    }
    return path.generic_string();
}

std::string source_path(const Assembler& tools, const std::filesystem::path& path) {
    if (tools.via_wsl) {
        return to_wsl(path);
    }
    return path.generic_string();
}

struct WorkDir {
    std::filesystem::path path;
    ~WorkDir() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
};

}  // namespace

Result<PsxCheck> check_psx_assembly(const std::filesystem::path& assembly, std::span<const std::uint8_t> executable) {
    for (const char* name : {"header.s", "rodata.s", "text.s", "data.s", "executable.ld"}) {
        std::error_code error;
        if (!std::filesystem::is_regular_file(assembly / name, error)) {
            return Error{std::string(name) + " is missing from " + path_to_utf8(assembly)};
        }
    }
    const auto tools_result = find_assembler();
    if (!tools_result) {
        return tools_result.error();
    }
    const auto& tools = tools_result.value();

    static std::atomic<unsigned> next_work{0};
    const auto work_name = std::to_string(
#ifdef _WIN32
                               _getpid()
#else
                               getpid()
#endif
                               ) +
                           "-" + std::to_string(next_work.fetch_add(1));
    WorkDir work;
    work.path = std::filesystem::temp_directory_path() / ("psd-check-" + work_name);
    std::error_code error;
    std::filesystem::remove_all(work.path, error);
    std::filesystem::create_directories(work.path / "obj", error);
    if (error) {
        return Error{"could not create a directory for the assembler"};
    }

    const auto obj = source_path(tools, work.path / "obj");
    const auto header = source_path(tools, assembly / "header.s");
    const auto rodata = source_path(tools, assembly / "rodata.s");
    const auto text = source_path(tools, assembly / "text.s");
    const auto data = source_path(tools, assembly / "data.s");
    const auto script_path = source_path(tools, assembly / "executable.ld");
    const auto built_path = work.path / "obj" / "exe.bin";
    const auto as = tool_path(tools, "mipsel-linux-gnu-as");
    const auto ld = tool_path(tools, "mipsel-linux-gnu-ld");
    const auto objcopy = tool_path(tools, "mipsel-linux-gnu-objcopy");
    const auto library = source_path(tools, tools.prefix / "lib" / "x86_64-linux-gnu");

    const auto script_file = work.path / "assemble.sh";
    {
        std::ofstream out(script_file, std::ios::binary);
        if (!out) {
            return Error{"could not write the assembler script"};
        }
        out << "#!/bin/bash\nset -eu\nexport LD_LIBRARY_PATH=" << shell_quote(library) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/header.o") << ' ' << shell_quote(header) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/rodata.o") << ' ' << shell_quote(rodata) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/text.o") << ' ' << shell_quote(text) << "\n"
            << shell_quote(as) << " -EL -march=r3000 -mtune=r3000 -mabi=32 -G0 -no-pad-sections -o "
            << shell_quote(obj + "/data.o") << ' ' << shell_quote(data) << "\n"
            << shell_quote(ld) << " -EL -T " << shell_quote(script_path) << " --no-check-sections -o "
            << shell_quote(obj + "/exe.elf") << ' ' << shell_quote(obj + "/header.o") << ' '
            << shell_quote(obj + "/rodata.o") << ' ' << shell_quote(obj + "/text.o") << ' '
            << shell_quote(obj + "/data.o") << "\n"
            << shell_quote(objcopy) << " -O binary " << shell_quote(obj + "/exe.elf") << ' '
            << shell_quote(source_path(tools, built_path)) << "\n";
    }

    const auto script_arg = tools.via_wsl ? to_wsl(script_file) : script_file.generic_string();
    const auto command = std::string(tools.via_wsl ? "wsl -e bash " : "bash ") + command_quote(script_arg);
    if (std::system(command.c_str()) != 0) {
        return Error{"the MIPS assembler failed"};
    }

    const auto built = read_binary_file(built_path);
    if (!built) {
        return built.error();
    }
    PsxCheck check;
    const auto& bytes = built.value();
    const auto count = bytes.size() < executable.size() ? bytes.size() : executable.size();
    for (std::size_t index = 0; index < count; ++index) {
        if (bytes[index] != executable[index]) {
            check.mismatch_at = index;
            return check;
        }
    }
    if (bytes.size() != executable.size()) {
        check.mismatch_at = count;
        return check;
    }
    check.match = true;
    return check;
}

}  // namespace psd
