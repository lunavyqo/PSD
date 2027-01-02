#include "psd/exe_settle.hpp"

#include "psd/util.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <initializer_list>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <utility>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace psd {
namespace {

constexpr std::size_t kMaxListed = 5;

std::uint32_t read_word(std::span<const std::uint8_t> bytes, std::size_t at) {
    return static_cast<std::uint32_t>(bytes[at]) | (static_cast<std::uint32_t>(bytes[at + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[at + 2U]) << 16U) | (static_cast<std::uint32_t>(bytes[at + 3U]) << 24U);
}

std::string describe(const PsyqRelocation& reloc) {
    return reloc.addend == 0 ? reloc.symbol : reloc.symbol + format_psyq_addend(reloc.addend);
}

bool is_common(const PsyqObject& object, std::string_view name) {
    return std::any_of(object.commons.begin(), object.commons.end(),
                       [&](const PsyqCommon& common) { return common.name == name; });
}

const DelinkSpan* find_span(const DelinkLayout& layout, std::string_view section) {
    const auto wanted = canonical_section_name(section);
    for (const auto& span : layout.file) {
        if (span.section == wanted) {
            return &span;
        }
    }
    return nullptr;
}

template <typename Key>
std::optional<std::uint32_t> lookup(const std::map<Key, std::uint32_t>& table, const Key& name) {
    const auto found = table.find(name);
    if (found == table.end()) {
        return std::nullopt;
    }
    return found->second;
}

std::optional<std::uint32_t> external_address(const DelinkLayout& layout, const std::string& name) {
    for (const auto* table : {&layout.symbols, &layout.imports, &layout.available}) {
        if (const auto address = lookup(*table, name)) {
            return address;
        }
    }
    return std::nullopt;
}

struct Resolved {
    std::optional<std::uint32_t> address;
    // No object in the link defines this name.
    bool undefined = false;
};

Resolved resolve(const DelinkLayout& layout, const PsyqObject& object, const PsyqRelocation& reloc) {
    Resolved out;
    const auto addend = static_cast<std::uint32_t>(static_cast<std::uint64_t>(reloc.addend));
    const PsyqSymbol* symbol = nullptr;
    for (const auto& candidate : object.symbols) {
        if (candidate.name == reloc.symbol && (symbol == nullptr || candidate.index == reloc.symbol_index)) {
            symbol = &candidate;
        }
    }
    if (symbol == nullptr) {
        if (const auto* span = find_span(layout, reloc.symbol)) {
            out.address = span->start + addend;
        }
        return out;
    }
    if (symbol->defined && !is_common(object, symbol->name)) {
        for (const auto& section : object.sections) {
            if (section.id == symbol->section_id) {
                if (const auto* span = find_span(layout, section.name)) {
                    out.address = span->start + symbol->value + addend;
                }
            }
        }
        return out;
    }
    const auto address = external_address(layout, symbol->name);
    if (!address) {
        out.undefined = !symbol->defined && symbol->name != "_gp";
        return out;
    }
    // A name this file owned in the target is gone once the object is replaced.
    for (const auto& span : layout.file) {
        if (*address >= span.start && *address < span.end) {
            out.undefined = !symbol->defined;
            return out;
        }
    }
    out.address = *address + addend;
    return out;
}

// The word PSYLINK writes for a relocation, or nothing when unsure.
std::optional<std::uint32_t> encode(PsyqRelocKind kind, std::uint32_t word, std::uint32_t address,
                                    std::optional<std::uint32_t> gp) {
    const auto low = [&](std::uint32_t value) { return (word & 0xFFFF0000U) | (value & 0xFFFFU); };
    switch (kind) {
    case PsyqRelocKind::Jump:
        return (word & 0xFC000000U) | ((address >> 2U) & 0x03FFFFFFU);
    case PsyqRelocKind::Hi:
        return low((address + 0x8000U) >> 16U);
    case PsyqRelocKind::Lo:
        return low(address);
    case PsyqRelocKind::Word:
        return address;
    case PsyqRelocKind::GpRel:
        if (gp) {
            return low(address - *gp);
        }
        return std::nullopt;
    case PsyqRelocKind::Branch:
    case PsyqRelocKind::Other:
        return std::nullopt;
    }
    return std::nullopt;
}

std::string list_lines(const std::string& heading, const std::vector<std::string>& lines) {
    std::string out = heading;
    for (std::size_t index = 0; index < lines.size() && index < kMaxListed; ++index) {
        out += "\n  " + lines[index];
    }
    if (lines.size() > kMaxListed) {
        out += fmt::format("\n  and {} more", lines.size() - kMaxListed);
    }
    return out;
}

std::map<std::string, std::uint32_t> needed_imports(const DelinkLayout& layout, const PsyqObject& object) {
    std::map<std::string, std::uint32_t> out;
    for (const auto& symbol : object.symbols) {
        if (symbol.defined && !is_common(object, symbol.name)) {
            continue;
        }
        if (const auto address = lookup(layout.available, symbol.name)) {
            out.emplace(symbol.name, *address);
        }
    }
    return out;
}

}  // namespace

Result<std::vector<std::uint8_t>> link_with_override(const DelinkModuleSpec& spec,
                                                     const std::filesystem::path& prepared,
                                                     const LinkOverride& override, const LinkImports& imports) {
    static std::atomic<unsigned> counter{0};
#ifdef _WIN32
    const auto pid = static_cast<unsigned>(_getpid());
#else
    const auto pid = static_cast<unsigned>(getpid());
#endif
    std::error_code error;
    const auto dir = std::filesystem::temp_directory_path(error) /
                     fmt::format("psd-relocs-{}-{}", pid, counter.fetch_add(1U));
    std::filesystem::create_directories(dir, error);
    if (error) {
        return Error{"could not create " + path_to_utf8(dir)};
    }
    ExeLinkRequest request;
    request.modules = {spec};
    request.prepared = prepared;
    request.overrides = {override};
    if (!imports.empty()) {
        request.imports[spec.name] = imports;
    }
    request.output = dir / "linked.bin";
    Result<std::vector<std::uint8_t>> bytes = std::vector<std::uint8_t>{};
    const auto linked = link_exe_modules(request);
    if (!linked) {
        bytes = linked.error();
    } else if (linked.value().empty()) {
        bytes = Error{"the linker wrote nothing"};
    } else {
        bytes = read_binary_file(linked.value().front().output);
    }
    std::filesystem::remove_all(dir, error);
    return bytes;
}

LinkImports find_link_imports(const std::vector<DelinkModuleSpec>& modules, const std::string& module,
                              const std::vector<LinkOverride>& overrides) {
    LinkImports imports;
    if (modules.size() < 2U || overrides.empty()) {
        return imports;
    }
    const auto layout = load_delink_layout(modules, module, {});
    if (!layout || layout.value().available.empty()) {
        return imports;
    }
    std::set<std::string> defined;
    for (const auto& override : overrides) {
        const auto bytes = read_binary_file(path_from_utf8(override.object));
        if (!bytes) {
            continue;
        }
        const auto object = parse_psyq_object(bytes.value());
        if (!object) {
            continue;
        }
        for (const auto& symbol : object.value().symbols) {
            if (symbol.defined && !symbol.local && !is_common(object.value(), symbol.name)) {
                defined.insert(symbol.name);
            }
        }
        imports.merge(needed_imports(layout.value(), object.value()));
    }
    std::erase_if(imports, [&](const auto& entry) { return defined.contains(entry.first); });
    return imports;
}

void settle_reloc_diffs(const RelocCheck& check, const PsyqObject& target, const PsyqObject& compiled, ObjDiff& diff) {
    if (diff.match) {
        return;
    }
    auto paired = diff_relocs_only(target, compiled, check.options);
    if (!paired) {
        return;
    }
    const auto spec = std::find_if(check.modules.begin(), check.modules.end(),
                                   [&](const DelinkModuleSpec& m) { return m.name == check.module; });
    if (spec == check.modules.end()) {
        return;
    }
    const auto loaded = load_delink_layout(check.modules, check.module, check.file);
    if (!loaded) {
        return;
    }
    const auto& layout = loaded.value();
    const auto differences = paired->total - paired->matched;

    std::vector<std::string> raw;
    std::vector<std::string> wrong;
    std::set<std::string> seen;
    for (const auto& section : paired->sections) {
        const auto* span = find_span(layout, section.name);
        if (span == nullptr) {
            return;
        }
        for (const auto& insn : section.instructions) {
            if (insn.kind == ObjDiffKind::Equal) {
                continue;
            }
            const auto at = span->start + insn.target.offset;
            const auto expected = lookup(layout.targets, at);
            const auto wanted = insn.target.relocs.empty() ? std::string("the original address")
                                                           : describe(insn.target.relocs.front());
            if (insn.compiled.relocs.empty()) {
                // The assembler fills in branches inside a file by itself.
                if (insn.target.relocs.front().kind != PsyqRelocKind::Branch && seen.insert(wanted).second) {
                    raw.push_back(fmt::format("0x{:08X}: expected a reference to {}", at, wanted));
                }
                continue;
            }
            const auto& reloc = insn.compiled.relocs.front();
            const auto resolved = resolve(layout, compiled, reloc);
            if (resolved.undefined) {
                if (seen.insert(reloc.symbol).second) {
                    wrong.push_back(fmt::format("0x{:08X}: {} is not a symbol in this module's config", at, reloc.symbol));
                }
                continue;
            }
            if (!resolved.address || at < layout.base ||
                static_cast<std::uint64_t>(at - layout.base) + 4U > layout.image.size()) {
                continue;
            }
            const auto original = read_word(layout.image, at - layout.base);
            const auto encoded = encode(reloc.kind, insn.compiled.word, *resolved.address, layout.gp);
            if (!encoded || *encoded == original || !seen.insert(describe(reloc) + " " + wanted).second) {
                continue;
            }
            auto line = fmt::format("0x{:08X}: {} points to 0x{:08X}, expected ", at, describe(reloc), *resolved.address);
            if (expected) {
                line += fmt::format("{} (0x{:08X})", wanted, *expected);
            } else if (reloc.kind == PsyqRelocKind::Jump) {
                line += fmt::format("0x{:08X}", (at & 0xF0000000U) | ((original & 0x03FFFFFFU) << 2U));
            } else if (reloc.kind == PsyqRelocKind::Word) {
                line += fmt::format("0x{:08X}", original);
            } else {
                line += fmt::format("the original {} half 0x{:04X}", psyq_reloc_kind_name(reloc.kind), original & 0xFFFFU);
            }
            wrong.push_back(std::move(line));
        }
    }
    if (!raw.empty()) {
        diff.link_note = list_lines("not accepted, the code uses a raw address where the original uses a symbol:", raw);
        return;
    }
    if (!wrong.empty()) {
        diff.link_note = list_lines("relocations point to different addresses:", wrong);
        return;
    }

    LinkOverride override;
    override.name = check.file;
    override.object = path_to_utf8(check.compiled);
    const auto imports = needed_imports(layout, compiled);
    const auto started = std::chrono::steady_clock::now();
    const auto linked =
        check.link ? check.link(override, imports) : link_with_override(*spec, check.prepared, override, imports);
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    if (!linked) {
        diff.link_note = "could not link to check relocation differences: " + trim_copy(linked.message());
        return;
    }
    const auto reference = read_binary_file(spec->binary);
    if (!reference) {
        return;
    }
    BinaryMismatch compare;
    if (check.options.symbol.empty()) {
        compare = compare_load_binary(linked.value(), reference.value(), layout.base, layout.header);
    } else {
        const auto& section = paired->sections.front();
        const auto* span = find_span(layout, section.name);
        if (section.instructions.empty() || span->start < layout.base) {
            return;
        }
        const auto begin = static_cast<std::size_t>(span->start - layout.base + section.instructions.front().target.offset);
        const auto length = section.instructions.size() * 4U;
        const auto from = layout.header + begin;
        if (from + length > linked.value().size() || from + length > reference.value().size()) {
            return;
        }
        compare = compare_load_binary(std::span<const std::uint8_t>(linked.value()).subspan(from, length),
                                      std::span<const std::uint8_t>(reference.value()).subspan(from, length),
                                      layout.base + static_cast<std::uint32_t>(begin), 0);
        compare.offset += from;
    }
    if (!compare.match) {
        diff.link_note = "linked bytes differ: " + format_binary_mismatch(compare);
        return;
    }
    accept_obj_diff(*paired);
    paired->link_note = fmt::format("linked bytes match in {:.2f}s", seconds);
    if (differences == 1U) {
        paired->link_note = "1 relocation difference resolves to the same address; " + paired->link_note;
    } else if (differences > 1U) {
        paired->link_note =
            fmt::format("{} relocation differences resolve to the same addresses; ", differences) + paired->link_note;
    }
    diff = std::move(*paired);
}

}  // namespace psd
