#include "psd/builder.hpp"
#include "psd/delink.hpp"
#include "psd/extractor.hpp"
#include "psd/psx_check.hpp"
#include "psd/psx_disasm.hpp"
#include "psd/util.hpp"
#include "psd/verifier.hpp"

#include <CLI/CLI.hpp>
#include <fmt/core.h>

#include <cstdint>
#include <exception>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <shellapi.h>
#include <windows.h>
#endif

namespace {

std::string json_escape(std::string_view text) {
    std::string out;
    auto append_byte = [&out](unsigned char value) {
        constexpr char digits[] = "0123456789abcdef";
        out += "\\u00";
        out.push_back(digits[value >> 4U]);
        out.push_back(digits[value & 0x0FU]);
    };
    for (std::size_t index = 0; index < text.size();) {
        const auto value = static_cast<unsigned char>(text[index]);
        if (value == '\\' || value == '"') {
            out.push_back('\\');
            out.push_back(static_cast<char>(value));
            ++index;
            continue;
        }
        if (value == '\b') {
            out += "\\b";
            ++index;
            continue;
        }
        if (value == '\f') {
            out += "\\f";
            ++index;
            continue;
        }
        if (value == '\n') {
            out += "\\n";
            ++index;
            continue;
        }
        if (value == '\r') {
            out += "\\r";
            ++index;
            continue;
        }
        if (value == '\t') {
            out += "\\t";
            ++index;
            continue;
        }
        if (value < 0x20 || value == 0x7F) {
            append_byte(value);
            ++index;
            continue;
        }
        const auto continuation = [&text](std::size_t at) {
            return at < text.size() && (static_cast<unsigned char>(text[at]) & 0xC0U) == 0x80U;
        };
        std::size_t width = 1;
        bool utf8 = value < 0x80U;
        if (value >= 0xC2U && value <= 0xDFU) {
            width = 2;
            utf8 = continuation(index + 1U);
        } else if (value >= 0xE0U && value <= 0xEFU) {
            width = 3;
            const auto second = index + 1U < text.size() ? static_cast<unsigned char>(text[index + 1U]) : static_cast<unsigned char>(0);
            utf8 = continuation(index + 1U) && continuation(index + 2U);
            if (utf8 && ((value == 0xE0U && second < 0xA0U) || (value == 0xEDU && second >= 0xA0U))) {
                utf8 = false;
            }
        } else if (value >= 0xF0U && value <= 0xF4U) {
            width = 4;
            const auto second = index + 1U < text.size() ? static_cast<unsigned char>(text[index + 1U]) : static_cast<unsigned char>(0);
            utf8 = continuation(index + 1U) && continuation(index + 2U) && continuation(index + 3U);
            if (utf8 && ((value == 0xF0U && second < 0x90U) || (value == 0xF4U && second >= 0x90U))) {
                utf8 = false;
            }
        }
        if (utf8) {
            out.append(text.substr(index, width));
            index += width;
            continue;
        }
        append_byte(value);
        ++index;
    }
    return out;
}

void print_summary(const psd::DiscSummary& summary) {
    fmt::print("Volume ID: {}\n", summary.volume_id);
    fmt::print("Format: {}\n", summary.source_format);
    fmt::print("Data sectors: {}\n", summary.data_sectors);
    fmt::print("Tracks: {}\n", summary.track_count);
    fmt::print("Boot: {}\n", summary.boot_path.empty() ? "(none)" : summary.boot_path);
    if (summary.has_tcb) {
        fmt::print("TCB: {:X}\n", summary.tcb);
    }
    if (summary.has_event) {
        fmt::print("EVENT: {:X}\n", summary.event);
    }
    if (summary.has_stack) {
        fmt::print("STACK: {:08X}\n", summary.stack);
    }
    if (summary.has_exe) {
        fmt::print("EXE load: {:08X} pc: {:08X} gp: {:08X} text: {:X}\n", summary.exe.load_addr, summary.exe.initial_pc,
                   summary.exe.initial_gp, summary.exe.text_size);
        fmt::print("Region: {}\n", summary.exe.region_marker);
    }
    fmt::print("Files: {} form1, {} raw\n", summary.form1_files, summary.raw_files);
    fmt::print("ECC failures: {}\n", summary.ecc_failures);
}

void print_summary_json(const psd::DiscSummary& summary) {
    fmt::print(
        "{{\"volume_id\":\"{}\",\"source_format\":\"{}\",\"data_sectors\":{},\"tracks\":{},"
        "\"boot_path\":\"{}\",\"tcb\":{},\"event\":{},\"stack\":{},\"has_exe\":{},"
        "\"load_addr\":{},\"initial_pc\":{},\"initial_gp\":{},\"text_size\":{},"
        "\"region\":\"{}\",\"form1_files\":{},\"raw_files\":{},\"ecc_failures\":{}}}\n",
        json_escape(summary.volume_id), json_escape(summary.source_format), summary.data_sectors, summary.track_count,
        json_escape(summary.boot_path), summary.has_tcb ? summary.tcb : 0, summary.has_event ? summary.event : 0,
        summary.has_stack ? summary.stack : 0, summary.has_exe, summary.exe.load_addr, summary.exe.initial_pc,
        summary.exe.initial_gp, summary.exe.text_size, json_escape(summary.exe.region_marker), summary.form1_files,
        summary.raw_files, summary.ecc_failures);
}

psd::Result<std::uint32_t> parse_cli_u32(std::string_view text) {
    if (text.empty()) {
        return psd::Error{"expected a number"};
    }
    int base = 10;
    if (text.size() > 2U && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        text.remove_prefix(2);
    }
    if (text.empty()) {
        return psd::Error{"expected a number"};
    }
    std::uint64_t value = 0;
    for (const char character : text) {
        int digit = -1;
        if (character >= '0' && character <= '9') {
            digit = character - '0';
        } else if (character >= 'a' && character <= 'f') {
            digit = character - 'a' + 10;
        } else if (character >= 'A' && character <= 'F') {
            digit = character - 'A' + 10;
        }
        if (digit < 0 || digit >= base) {
            return psd::Error{"'" + std::string(text) + "' is not a number"};
        }
        if (value > (static_cast<std::uint64_t>(-1) - static_cast<std::uint32_t>(digit)) / static_cast<std::uint32_t>(base)) {
            return psd::Error{"'" + std::string(text) + "' overflows"};
        }
        value = value * static_cast<std::uint32_t>(base) + static_cast<std::uint32_t>(digit);
    }
    if (value > 0xFFFFFFFFULL) {
        return psd::Error{"'" + std::string(text) + "' overflows 32 bits"};
    }
    return static_cast<std::uint32_t>(value);
}

int load_cli_delink(psd::DelinkOptions& options, bool require_output, const char* command, const std::string& config,
                    const std::string& executable, const std::string& output, const std::string& delinks,
                    const std::string& symbols, const std::string& relocs, const std::string& name,
                    const std::string& base_text, const std::string& gp_text) {
    const bool direct = !executable.empty() || !delinks.empty() || !symbols.empty() || !relocs.empty() || !name.empty() ||
                        !base_text.empty() || !gp_text.empty();
    if (!config.empty()) {
        if (direct) {
            fmt::print(stderr, "{} accepts either -c or the executable and text files, not both\n", command);
            return 2;
        }
        const auto loaded = psd::load_delink_config(psd::path_from_utf8(config));
        if (!loaded) {
            fmt::print(stderr, "{}\n", loaded.message());
            return 1;
        }
        options = loaded.value();
        if (!output.empty()) {
            options.output = psd::path_from_utf8(output);
        }
        if (require_output && options.output.empty()) {
            fmt::print(stderr, "{} needs -o or an output directory in the config\n", command);
            return 2;
        }
        return 0;
    }
    if (executable.empty() || delinks.empty() || symbols.empty() || relocs.empty() || (require_output && output.empty())) {
        if (require_output) {
            fmt::print(stderr, "{} needs an executable, -o, --delinks, --symbols, and --relocs\n", command);
        } else {
            fmt::print(stderr, "{} needs an executable, --delinks, --symbols, and --relocs\n", command);
        }
        return 2;
    }
    psd::DelinkModuleSpec spec;
    spec.name = name.empty() ? "main" : name;
    spec.binary = psd::path_from_utf8(executable);
    spec.delinks = psd::path_from_utf8(delinks);
    spec.symbols = psd::path_from_utf8(symbols);
    spec.relocs = psd::path_from_utf8(relocs);
    if (!base_text.empty()) {
        const auto parsed = parse_cli_u32(base_text);
        if (!parsed) {
            fmt::print(stderr, "--base {}\n", parsed.message());
            return 2;
        }
        spec.base = parsed.value();
    }
    if (!gp_text.empty()) {
        const auto parsed = parse_cli_u32(gp_text);
        if (!parsed) {
            fmt::print(stderr, "--gp {}\n", parsed.message());
            return 2;
        }
        spec.gp = parsed.value();
    }
    if (!output.empty()) {
        options.output = psd::path_from_utf8(output);
    }
    options.modules.push_back(std::move(spec));
    return 0;
}

}  // namespace

#ifdef _WIN32
std::vector<std::string> utf8_command_line() {
    int count = 0;
    wchar_t** wide = CommandLineToArgvW(GetCommandLineW(), &count);
    std::vector<std::string> args;
    if (wide == nullptr) {
        return args;
    }
    for (int index = 0; index < count; ++index) {
        const auto needed = WideCharToMultiByte(CP_UTF8, 0, wide[index], -1, nullptr, 0, nullptr, nullptr);
        if (needed <= 1) {
            args.emplace_back();
            continue;
        }
        std::string text(static_cast<std::size_t>(needed), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide[index], -1, text.data(), needed, nullptr, nullptr);
        text.resize(static_cast<std::size_t>(needed - 1));
        args.push_back(std::move(text));
    }
    LocalFree(wide);
    return args;
}
#endif

int main(int argc, char** argv) {
    CLI::App app{"psd: PlayStation 1 disc and executable tools"};
    app.require_subcommand(1);
    app.set_version_flag("--version", "0.1.0");
    app.footer(
        "Examples:\n"
        "  psd rom extract game.cue -o extracted --verify-ecc --emit-splat\n"
        "  psd disc inspect game.cue --verify-ecc\n"
        "  psd disc build extracted/disc.json -o rebuilt\n"
        "  psd disc verify game.cue rebuilt.cue\n"
        "  psd exe disasm SLUS_003.39 -o asm\n"
        "  psd exe check -a asm SLUS_003.39\n"
        "  psd exe check SLUS_003.39 --delinks delinks.txt --symbols symbols.txt --relocs relocs.txt\n"
        "  psd exe delink SLUS_003.39 -o build/delinks --delinks delinks.txt --symbols symbols.txt --relocs relocs.txt");

    auto* disc = app.add_subcommand("disc", "Read, extract, rebuild, or verify a disc image");
    disc->alias("rom");
    disc->require_subcommand(1);

    std::string input;
    std::vector<std::string> exe_inputs;
    std::string output;
    std::string asm_root;
    std::string manifest;
    std::string original;
    std::string rebuilt;
    bool verify_ecc = false;
    bool strict = false;
    bool emit_splat = false;
    bool quiet = false;
    bool json = false;
    int max_diffs = 10;

    auto* extract = disc->add_subcommand("extract", "Extract files and a rebuild manifest");
    extract->add_option("input", input, "Input .cue, .bin, .img, or .iso")->required();
    extract->add_option("-o,--output", output, "Output directory")->required();
    extract->add_flag("--verify-ecc", verify_ecc, "Check EDC/ECC while extracting");
    extract->add_flag("--strict", strict, "Fail before writing if ECC verification fails");
    extract->add_flag("--emit-splat", emit_splat, "Write a starter splat.yaml");
    extract->add_flag("--quiet", quiet, "Suppress the summary");

    auto* inspect = disc->add_subcommand("inspect", "Print disc and executable metadata");
    inspect->add_option("input", input, "Input disc image")->required();
    inspect->add_flag("--verify-ecc", verify_ecc, "Check EDC/ECC on the data track");
    inspect->add_flag("--json", json, "Print the summary as one JSON object");

    auto* build = disc->add_subcommand("build", "Rebuild a disc from an extraction directory");
    build->add_option("manifest", manifest, "Path to disc.json")->required();
    build->add_option("-o,--output", output, "Output path prefix")->required();

    auto* verify = disc->add_subcommand("verify", "Compare two disc images sector by sector");
    verify->add_option("original", original, "Original disc image")->required();
    verify->add_option("rebuilt", rebuilt, "Rebuilt disc image")->required();
    verify->add_option("--max-diffs", max_diffs, "Maximum differing sectors to describe")->default_val(10);

    auto* exe = app.add_subcommand("exe", "Disassemble, check, or delink a PS-X EXE");
    exe->require_subcommand(1);
    auto* disasm = exe->add_subcommand("disasm", "Write MIPS assembly. The listing does not target one assembler");
    disasm->add_option("inputs", exe_inputs, "PS-X EXE files")->required()->expected(-1);
    disasm->add_option("-o,--output", output, "Directory for the assembly")->required();
    auto* check = exe->add_subcommand("check", "Assemble a disassembly, or link a delink, and compare it to the executable");
    check->add_option("inputs", exe_inputs, "PS-X EXE files, or one image when linking a delink")->expected(-1);
    check->add_option("-a,--asm", asm_root, "Directory of the disassembly");

    std::string delink_config;
    std::string delinks_path;
    std::string symbols_path;
    std::string relocs_path;
    std::string module_name;
    std::string base_text;
    std::string gp_text;
    std::string delink_exe;
    auto* delink_cmd = exe->add_subcommand("delink", "Split a PS-X EXE into relocatable PSYQ objects");
    delink_cmd->add_option("-c,--config", delink_config, "JSON file naming the modules");
    delink_cmd->add_option("-o,--output", output, "Directory for the PSYQ objects");
    delink_cmd->add_option("--delinks", delinks_path, "delinks.txt for one executable");
    delink_cmd->add_option("--symbols", symbols_path, "symbols.txt for one executable");
    delink_cmd->add_option("--relocs", relocs_path, "relocs.txt for one executable");
    delink_cmd->add_option("--name", module_name, "Module name for one executable");
    delink_cmd->add_option("--base", base_text, "Load address for a raw image");
    delink_cmd->add_option("--gp", gp_text, "gp value for a raw image");
    delink_cmd->add_option("executable", delink_exe, "PS-X EXE, or a raw image with --base");
    check->add_option("-c,--config", delink_config, "JSON file naming the modules");
    check->add_option("--delinks", delinks_path, "delinks.txt for one executable");
    check->add_option("--symbols", symbols_path, "symbols.txt for one executable");
    check->add_option("--relocs", relocs_path, "relocs.txt for one executable");
    check->add_option("--name", module_name, "Module name for one executable");
    check->add_option("--base", base_text, "Load address for a raw image");
    check->add_option("--gp", gp_text, "gp value for a raw image");

    try {
#ifdef _WIN32
        (void)argc;
        (void)argv;
        auto args = utf8_command_line();
        std::vector<char*> pointers;
        pointers.reserve(args.size());
        for (auto& arg : args) {
            pointers.push_back(arg.data());
        }
        app.parse(static_cast<int>(pointers.size()), pointers.data());
#else
        app.parse(argc, argv);
#endif
    } catch (const CLI::ParseError& error) {
        const auto code = app.exit(error);
        return code == 0 ? 0 : 2;
    }

    try {
        if (extract->parsed()) {
            psd::ExtractOptions options;
            options.verify_ecc = verify_ecc;
            options.strict = strict;
            options.emit_splat = emit_splat;
            const auto summary = psd::extract_disc(psd::path_from_utf8(input), psd::path_from_utf8(output), options);
            if (!summary) {
                fmt::print(stderr, "{}\n", summary.message());
                return 1;
            }
            if (!quiet) {
                print_summary(summary.value());
            }
            return 0;
        }
        if (inspect->parsed()) {
            const auto summary = psd::inspect_disc(psd::path_from_utf8(input), verify_ecc);
            if (!summary) {
                fmt::print(stderr, "{}\n", summary.message());
                return 1;
            }
            if (json) {
                print_summary_json(summary.value());
            } else {
                print_summary(summary.value());
            }
            return 0;
        }
        if (build->parsed()) {
            const auto built = psd::build_disc(psd::path_from_utf8(manifest), psd::path_from_utf8(output));
            if (!built) {
                fmt::print(stderr, "{}\n", built.message());
                return 1;
            }
            fmt::print("Wrote {}\n", psd::path_to_utf8(built.value()));
            return 0;
        }
        if (verify->parsed()) {
            const auto report = psd::verify_discs(psd::path_from_utf8(original), psd::path_from_utf8(rebuilt), max_diffs);
            if (!report) {
                fmt::print(stderr, "{}\n", report.message());
                return 1;
            }
            const auto& value = report.value();
            fmt::print("Match: {}\n", value.match ? "yes" : "no");
            fmt::print("Original SHA-256: {}\n", value.sha256_original);
            fmt::print("Rebuilt SHA-256:  {}\n", value.sha256_rebuilt);
            fmt::print("Differing sectors: {}\n", value.differing_sectors);
            fmt::print("Differing bytes: {}\n", value.differing_bytes);
            for (const auto& diff : value.diffs) {
                fmt::print("track {} LBA {} {} offset {} expected {:02X} actual {:02X}\n", diff.track, diff.lba, diff.region,
                           diff.byte_offset, diff.expected, diff.actual);
            }
            return value.match ? 0 : 1;
        }
        if (disasm->parsed()) {
            const bool separate = exe_inputs.size() > 1;
            for (const auto& exe_input : exe_inputs) {
                const auto exe_path = psd::path_from_utf8(exe_input);
                const auto bytes = psd::read_binary_file(exe_path);
                if (!bytes) {
                    fmt::print(stderr, "{}\n", bytes.message());
                    return 1;
                }
                auto destination = psd::path_from_utf8(output);
                if (separate) {
                    destination /= exe_path.filename();
                }
                const auto layout = psd::write_psx_disassembly(destination, bytes.value());
                if (!layout) {
                    fmt::print(stderr, "{}\n", layout.message());
                    return 1;
                }
                const auto& value = layout.value();
                fmt::print("load {:08X}\nentry {:08X}\n", value.load_addr, value.entry);
                if (value.found_text) {
                    fmt::print("text {:X}-{:X}\n", value.text_begin, value.text_end);
                } else {
                    fmt::print("text none\n");
                }
                fmt::print("gp {:08X}\nfunctions {}\ndata {}\nwrote {}\n", value.gp, value.function_count, value.data_count,
                           psd::path_to_utf8(destination));
            }
            return 0;
        }
        if (check->parsed()) {
            const bool delink_flags = !delink_config.empty() || !delinks_path.empty() || !symbols_path.empty() ||
                                      !relocs_path.empty() || !module_name.empty() || !base_text.empty() || !gp_text.empty();
            const bool assembly = !asm_root.empty();
            if (assembly && delink_flags) {
                fmt::print(stderr, "exe check accepts either -a or a delink, not both\n");
                return 2;
            }
            if (!assembly && !delink_flags) {
                fmt::print(stderr,
                           "exe check needs -a and an executable, or an executable, --delinks, --symbols, and --relocs\n");
                return 2;
            }
            if (assembly) {
                if (exe_inputs.empty()) {
                    fmt::print(stderr, "exe check needs an executable\n");
                    return 2;
                }
                const bool separate = exe_inputs.size() > 1;
                bool matched = true;
                for (const auto& exe_input : exe_inputs) {
                    const auto exe_path = psd::path_from_utf8(exe_input);
                    auto directory = psd::path_from_utf8(asm_root);
                    if (separate) {
                        directory /= exe_path.filename();
                    }
                    const auto bytes = psd::read_binary_file(exe_path);
                    if (!bytes) {
                        fmt::print(stderr, "{}\n", bytes.message());
                        return 1;
                    }
                    const auto result = psd::check_psx_assembly(directory, bytes.value());
                    if (!result) {
                        fmt::print(stderr, "{}\n", result.message());
                        return 1;
                    }
                    const auto name = psd::path_to_utf8(exe_path.filename());
                    if (!result.value().match) {
                        fmt::print(stderr, "mismatch {} at {:X}\n", name, result.value().mismatch_at);
                        matched = false;
                        continue;
                    }
                    fmt::print("match {} {}\n", name, bytes.value().size());
                }
                return matched ? 0 : 1;
            }
            std::string executable;
            if (delink_config.empty()) {
                if (exe_inputs.size() != 1) {
                    fmt::print(stderr, "exe check needs one executable to link\n");
                    return 2;
                }
                executable = exe_inputs[0];
            } else if (!exe_inputs.empty()) {
                fmt::print(stderr, "exe check accepts either -c or the executable and text files, not both\n");
                return 2;
            }
            psd::DelinkOptions linked_options;
            const auto usage = load_cli_delink(linked_options, false, "exe check", delink_config, executable, output, delinks_path,
                                               symbols_path, relocs_path, module_name, base_text, gp_text);
            if (usage != 0) {
                return usage;
            }
            const auto linked = psd::check_delink(linked_options);
            if (!linked) {
                fmt::print(stderr, "{}\n", linked.message());
                return 1;
            }
            bool matched = true;
            for (const auto& module : linked.value()) {
                if (!module.match) {
                    fmt::print(stderr, "mismatch {} at {:X}\n", module.module, module.mismatch_at);
                    matched = false;
                    continue;
                }
                fmt::print("match {} {}\n", module.module, module.image_size);
            }
            return matched ? 0 : 1;
        }
        if (delink_cmd->parsed()) {
            psd::DelinkOptions options;
            const auto usage = load_cli_delink(options, true, "exe delink", delink_config, delink_exe, output, delinks_path,
                                               symbols_path, relocs_path, module_name, base_text, gp_text);
            if (usage != 0) {
                return usage;
            }
            const auto report = psd::delink(options);
            if (!report) {
                fmt::print(stderr, "{}\n", report.message());
                return 1;
            }
            std::size_t index = 0;
            const auto& objects = report.value().objects;
            while (index < objects.size()) {
                const auto& name = objects[index].module;
                std::size_t count = 0;
                while (index + count < objects.size() && objects[index + count].module == name) {
                    ++count;
                }
                fmt::print("{}: {} object(s)\n", name, count);
                index += count;
            }
            for (const auto& object : objects) {
                fmt::print("wrote {}\n", psd::path_to_utf8(object.path));
            }
            for (const auto& script : report.value().scripts) {
                fmt::print("wrote {}\n", psd::path_to_utf8(script));
            }
            return 0;
        }
    } catch (const std::exception& exception) {
        fmt::print(stderr, "{}\n", exception.what());
        return 1;
    }
    return 2;
}
