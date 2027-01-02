#include "psd/delink.hpp"

#include "psd/psx_check.hpp"
#include "psd/psx_exe.hpp"
#include "psd/util.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace psd {
namespace {

constexpr std::uint8_t kStbLocal = 0;
constexpr std::uint8_t kStbGlobal = 1;
constexpr std::uint8_t kStbWeak = 2;
constexpr std::uint8_t kSttNotype = 0;
constexpr std::uint8_t kSttObject = 1;
constexpr std::uint8_t kSttFunc = 2;
// ASPSX splits a section into chunks of this size. A relocation offset is
// relative to the chunk recorded just before it.
constexpr std::uint32_t kPsyqChunkSize = 0x7E00U;
constexpr std::uint32_t kRMips32 = 2;
constexpr std::uint32_t kRMips26 = 4;
constexpr std::uint32_t kRMipsHi16 = 5;
constexpr std::uint32_t kRMipsLo16 = 6;
constexpr std::uint32_t kRMipsGprel16 = 7;
constexpr std::uint32_t kRMipsPc16 = 10;
constexpr std::int64_t kAddendMin = -2147483648LL;
constexpr std::int64_t kAddendMax = 4294967295LL;

enum class SectionKind { Code, Rodata, Data, Bss };

enum class SymKind { Function, Label, Data, Bss };

enum class RelocKind { Jump, Branch, Hi, Lo, GpRel, Word };

struct Section {
    std::string name;
    SectionKind kind = SectionKind::Code;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
    std::uint32_t alignment = 1;
};

struct DelinkFile {
    std::string name;
    std::vector<Section> sections;
    std::optional<std::size_t> gap_id;
};

struct DelinkSet {
    std::vector<Section> sections;
    std::vector<DelinkFile> files;
};

struct Symbol {
    std::string name;
    SymKind kind = SymKind::Label;
    std::uint32_t address = 0;
    std::optional<std::uint32_t> explicit_size;
    bool local = false;
    bool weak = false;
    int line = 0;
};

struct Relocation {
    std::uint32_t from = 0;
    std::uint32_t to = 0;
    std::int64_t addend = 0;
    RelocKind kind = RelocKind::Word;
    std::string module;
    int line = 0;
};

struct LoadImage {
    std::uint32_t base = 0;
    std::uint32_t gp = 0;
    bool gp_known = false;
    std::vector<std::uint8_t> bytes;
};

struct SourceLine {
    int number = 0;
    std::string text;
};

struct Topo {
    std::vector<std::size_t> order;
    std::vector<std::size_t> cycle;
};

struct ElfSymbol {
    std::string name;
    std::uint32_t value = 0;
    std::uint32_t size = 0;
    std::uint8_t bind = kStbGlobal;
    std::uint8_t type = kSttNotype;
    int section = -1;
};

struct ElfReloc {
    std::uint32_t offset = 0;
    std::uint32_t symbol = 0;
    std::uint32_t type = 0;
    std::int64_t addend = 0;
};

struct ElfSection {
    std::string name;
    SectionKind kind = SectionKind::Code;
    std::vector<std::uint8_t> bytes;
    std::uint32_t bss_size = 0;
    std::vector<ElfReloc> relocs;
};

struct PendingObject {
    DelinkedObject report;
    std::vector<std::uint8_t> bytes;
};

std::string loc(const std::filesystem::path& path, int line) {
    return path_to_utf8(path) + ":" + std::to_string(line);
}

std::string hex_addr(std::uint32_t value) { return fmt::format("0x{:08X}", value); }

std::string hex_addend(std::int64_t value) {
    if (value < 0) {
        const auto magnitude = static_cast<std::uint64_t>(-(value + 1)) + 1ULL;
        return fmt::format("-0x{:X}", magnitude);
    }
    return fmt::format("0x{:X}", static_cast<std::uint64_t>(value));
}

Result<std::string> read_text(const std::filesystem::path& path) {
    const auto bytes = read_binary_file(path);
    if (!bytes) {
        return bytes.error();
    }
    std::string text(bytes.value().begin(), bytes.value().end());
    if (text.size() >= 3U && static_cast<unsigned char>(text[0]) == 0xEFU &&
        static_cast<unsigned char>(text[1]) == 0xBBU && static_cast<unsigned char>(text[2]) == 0xBFU) {
        text.erase(0, 3);
    }
    return text;
}

std::string_view strip_comment(std::string_view line) {
    const auto mark = line.find("//");
    if (mark == std::string_view::npos) {
        return line;
    }
    return line.substr(0, mark);
}

Result<std::vector<SourceLine>> source_lines(const std::filesystem::path& path) {
    const auto text_result = read_text(path);
    if (!text_result) {
        return text_result.error();
    }
    const auto& text = text_result.value();
    std::vector<SourceLine> lines;
    int number = 1;
    std::size_t cursor = 0;
    while (cursor <= text.size()) {
        auto end = text.find('\n', cursor);
        if (end == std::string::npos) {
            end = text.size();
        }
        std::string_view line(text.data() + cursor, end - cursor);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        auto trimmed = trim_copy(strip_comment(line));
        if (!trimmed.empty()) {
            lines.push_back(SourceLine{number, std::move(trimmed)});
        }
        if (end == text.size()) {
            break;
        }
        cursor = end + 1U;
        ++number;
    }
    return lines;
}

std::vector<std::string> split_tokens(std::string_view line) {
    std::vector<std::string> tokens;
    std::string current;
    for (const char character : line) {
        if (character == ' ' || character == '\t') {
            if (!current.empty()) {
                tokens.push_back(std::move(current));
                current.clear();
            }
        } else {
            current.push_back(character);
        }
    }
    if (!current.empty()) {
        tokens.push_back(std::move(current));
    }
    return tokens;
}

Result<std::int64_t> parse_number(std::string_view text, bool allow_negative) {
    if (text.empty()) {
        return Error{"expected a number"};
    }
    bool negative = false;
    if (text.front() == '-') {
        if (!allow_negative) {
            return Error{"'" + std::string(text) + "' is not an unsigned number"};
        }
        negative = true;
        text.remove_prefix(1);
    }
    int base = 10;
    if (text.size() > 2U && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        text.remove_prefix(2);
    }
    if (text.empty()) {
        return Error{"expected a number"};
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
            return Error{"'" + std::string(text) + "' is not a number"};
        }
        if (value > (static_cast<std::uint64_t>(-1) - static_cast<std::uint32_t>(digit)) / static_cast<std::uint32_t>(base)) {
            return Error{"'" + std::string(text) + "' overflows"};
        }
        value = value * static_cast<std::uint32_t>(base) + static_cast<std::uint32_t>(digit);
    }
    if (!negative) {
        if (value > static_cast<std::uint64_t>(9223372036854775807LL)) {
            return Error{"'" + std::string(text) + "' overflows"};
        }
        return static_cast<std::int64_t>(value);
    }
    if (value > static_cast<std::uint64_t>(9223372036854775807LL) + 1ULL) {
        return Error{"'-" + std::string(text) + "' overflows"};
    }
    if (value == static_cast<std::uint64_t>(9223372036854775807LL) + 1ULL) {
        return static_cast<std::int64_t>(-9223372036854775807LL - 1LL);
    }
    return -static_cast<std::int64_t>(value);
}

Result<std::uint32_t> parse_u32(std::string_view text) {
    const auto parsed = parse_number(text, false);
    if (!parsed) {
        return parsed.error();
    }
    if (parsed.value() > 0xFFFFFFFFLL) {
        return Error{"'" + std::string(text) + "' overflows 32 bits"};
    }
    return static_cast<std::uint32_t>(parsed.value());
}

Result<std::pair<std::string, std::string>> key_value(const std::string& token) {
    const auto colon = token.find(':');
    if (colon == std::string::npos || colon == 0U || colon + 1U >= token.size()) {
        return Error{"expected key:value, got '" + token + "'"};
    }
    return std::make_pair(token.substr(0, colon), token.substr(colon + 1U));
}

bool module_name_ok(std::string_view name) {
    if (name.empty() || name.size() > 64U) {
        return false;
    }
    for (const char character : name) {
        const auto ascii = static_cast<unsigned char>(character);
        const bool digit = ascii >= '0' && ascii <= '9';
        const bool letter = (ascii >= 'A' && ascii <= 'Z') || (ascii >= 'a' && ascii <= 'z');
        if (!digit && !letter && character != '_') {
            return false;
        }
    }
    return true;
}

bool symbol_name_ok(std::string_view name) {
    if (name.empty() || name.front() == '.') {
        return false;
    }
    for (const char character : name) {
        const auto ascii = static_cast<unsigned char>(character);
        if (ascii < 0x20U || character == ':' || character == '/' || character == '\\') {
            return false;
        }
    }
    return true;
}

Result<SectionKind> parse_section_kind(std::string_view text) {
    if (text == "code") {
        return SectionKind::Code;
    }
    if (text == "rodata") {
        return SectionKind::Rodata;
    }
    if (text == "data") {
        return SectionKind::Data;
    }
    if (text == "bss") {
        return SectionKind::Bss;
    }
    return Error{"section kind '" + std::string(text) + "' is not code, rodata, data, or bss"};
}

Result<std::map<std::string, std::string>> attributes(const std::vector<std::string>& tokens, std::size_t first,
                                                     const std::string& where) {
    std::map<std::string, std::string> values;
    for (std::size_t index = first; index < tokens.size(); ++index) {
        const auto pair_result = key_value(tokens[index]);
        if (!pair_result) {
            return Error{where + ": " + pair_result.message()};
        }
        const auto& pair = pair_result.value();
        if (!values.emplace(pair.first, pair.second).second) {
            return Error{where + ": '" + pair.first + "' is repeated"};
        }
    }
    return values;
}

Result<std::uint32_t> required_address(const std::map<std::string, std::string>& values, const char* key,
                                       const std::string& where) {
    const auto found = values.find(key);
    if (found == values.end()) {
        return Error{where + ": missing " + key};
    }
    const auto parsed = parse_u32(found->second);
    if (!parsed) {
        return Error{where + ": " + parsed.message()};
    }
    return parsed.value();
}

bool ranges_overlap(std::uint32_t start, std::uint32_t end, std::uint32_t other_start, std::uint32_t other_end) {
    return start < other_end && other_start < end;
}

Result<Section> parse_module_section(const std::vector<std::string>& tokens, const std::string& where) {
    const auto attrs = attributes(tokens, 1, where);
    if (!attrs) {
        return attrs.error();
    }
    const auto start = required_address(attrs.value(), "start", where);
    if (!start) {
        return start.error();
    }
    const auto end = required_address(attrs.value(), "end", where);
    if (!end) {
        return end.error();
    }
    const auto kind_text = attrs.value().find("kind");
    if (kind_text == attrs.value().end()) {
        return Error{where + ": missing kind"};
    }
    const auto kind = parse_section_kind(kind_text->second);
    if (!kind) {
        return Error{where + ": " + kind.message()};
    }
    const auto align_text = attrs.value().find("align");
    if (align_text == attrs.value().end()) {
        return Error{where + ": missing align"};
    }
    const auto align = parse_u32(align_text->second);
    if (!align) {
        return Error{where + ": " + align.message()};
    }
    for (const auto& [key, value] : attrs.value()) {
        (void)value;
        if (key != "start" && key != "end" && key != "kind" && key != "align") {
            return Error{where + ": unknown section attribute '" + key + "'"};
        }
    }
    if (end.value() <= start.value()) {
        return Error{where + ": " + tokens[0] + " ends at or before its start"};
    }
    if (align.value() == 0U || (align.value() & (align.value() - 1U)) != 0U) {
        return Error{where + ": alignment " + align_text->second + " is not a power of two"};
    }
    if ((start.value() & (align.value() - 1U)) != 0U) {
        return Error{where + ": " + tokens[0] + " starts at " + hex_addr(start.value()) + ", which is not aligned to " +
                     std::to_string(align.value())};
    }
    if (kind.value() == SectionKind::Code && (align.value() < 4U || (end.value() & 3U) != 0U)) {
        return Error{where + ": a code section must be 4-byte aligned"};
    }
    Section section;
    section.name = tokens[0];
    section.kind = kind.value();
    section.start = start.value();
    section.end = end.value();
    section.alignment = align.value();
    return section;
}

Result<DelinkSet> parse_delinks(const std::filesystem::path& path) {
    const auto lines = source_lines(path);
    if (!lines) {
        return lines.error();
    }
    DelinkSet set;
    DelinkFile* current = nullptr;
    bool saw_file = false;
    for (const auto& line : lines.value()) {
        const auto where = loc(path, line.number);
        if (line.text == "complete" || line.text.rfind("categories:", 0) == 0U) {
            if (line.text == "complete") {
                if (current == nullptr) {
                    return Error{where + ": complete is a file option"};
                }
            }
            continue;
        }
        if (!line.text.empty() && line.text.back() == ':') {
            auto name = trim_copy(std::string_view(line.text).substr(0, line.text.size() - 1U));
            if (name.empty()) {
                return Error{where + ": missing file path"};
            }
            saw_file = true;
            set.files.push_back(DelinkFile{});
            current = &set.files.back();
            current->name = std::move(name);
            continue;
        }
        const auto tokens = split_tokens(line.text);
        if (tokens.empty() || tokens[0].empty() || tokens[0].front() != '.') {
            return Error{where + ": expected a section or a file path"};
        }
        if (!saw_file) {
            auto section = parse_module_section(tokens, where);
            if (!section) {
                return section.error();
            }
            for (const auto& existing : set.sections) {
                if (existing.name == section.value().name) {
                    return Error{where + ": " + existing.name + " is listed twice"};
                }
                if (ranges_overlap(existing.start, existing.end, section.value().start, section.value().end)) {
                    return Error{where + ": " + section.value().name + " overlaps " + existing.name};
                }
            }
            set.sections.push_back(std::move(section.value()));
            continue;
        }
        if (current == nullptr) {
            return Error{where + ": section is outside a file"};
        }
        const auto attrs = attributes(tokens, 1, where);
        if (!attrs) {
            return attrs.error();
        }
        if (attrs.value().find("kind") != attrs.value().end() || attrs.value().find("align") != attrs.value().end()) {
            return Error{where + ": kind and align belong on the module section"};
        }
        const auto start = required_address(attrs.value(), "start", where);
        if (!start) {
            return start.error();
        }
        const auto end = required_address(attrs.value(), "end", where);
        if (!end) {
            return end.error();
        }
        for (const auto& [key, value] : attrs.value()) {
            (void)value;
            if (key != "start" && key != "end") {
                return Error{where + ": unknown section attribute '" + key + "'"};
            }
        }
        const Section* module_section = nullptr;
        for (const auto& candidate : set.sections) {
            if (candidate.name == tokens[0]) {
                module_section = &candidate;
            }
        }
        if (module_section == nullptr) {
            return Error{where + ": " + tokens[0] + " is not a module section"};
        }
        if (end.value() <= start.value()) {
            return Error{where + ": " + tokens[0] + " ends at or before its start"};
        }
        if (module_section->kind == SectionKind::Code && ((start.value() & 3U) != 0U || (end.value() & 3U) != 0U)) {
            return Error{where + ": a code range must be 4-byte aligned"};
        }
        for (const auto& existing : current->sections) {
            if (existing.name == tokens[0]) {
                return Error{where + ": " + current->name + " lists " + tokens[0] + " twice"};
            }
        }
        Section section = *module_section;
        section.start = start.value();
        section.end = end.value();
        current->sections.push_back(std::move(section));
    }
    if (set.sections.empty()) {
        return Error{path_to_utf8(path) + ": module has no sections"};
    }
    for (const auto& file : set.files) {
        if (file.sections.empty()) {
            return Error{path_to_utf8(path) + ": " + file.name + " has no sections"};
        }
    }
    return set;
}

std::vector<std::string> split_commas(std::string_view text) {
    std::vector<std::string> parts;
    std::string current;
    for (const char character : text) {
        if (character == ',') {
            auto trimmed = trim_copy(current);
            if (!trimmed.empty()) {
                parts.push_back(std::move(trimmed));
            }
            current.clear();
        } else {
            current.push_back(character);
        }
    }
    auto trimmed = trim_copy(current);
    if (!trimmed.empty()) {
        parts.push_back(std::move(trimmed));
    }
    return parts;
}

Result<std::optional<std::uint32_t>> parse_data_size(std::string_view options, const std::string& where) {
    if (options.empty() || options == "any") {
        return std::optional<std::uint32_t>{};
    }
    std::string base(options);
    bool unbounded = false;
    std::optional<std::uint32_t> count;
    const auto bracket = base.find('[');
    if (bracket != std::string::npos) {
        if (base.back() != ']') {
            return Error{where + ": data type '" + std::string(options) + "' is missing ']'"};
        }
        const auto inside = base.substr(bracket + 1U, base.size() - bracket - 2U);
        base.resize(bracket);
        if (inside.empty()) {
            unbounded = true;
        } else {
            const auto parsed = parse_u32(inside);
            if (!parsed) {
                return Error{where + ": " + parsed.message()};
            }
            count = parsed.value();
        }
    }
    std::uint32_t element = 1;
    if (base == "byte") {
        element = 1;
    } else if (base == "short") {
        element = 2;
    } else if (base == "word") {
        element = 4;
    } else if (base == "any") {
        return std::optional<std::uint32_t>{};
    } else {
        return Error{where + ": data type '" + std::string(options) + "' is not any, byte, short, or word"};
    }
    if (unbounded || !count) {
        if (unbounded) {
            return std::optional<std::uint32_t>{};
        }
        return std::optional<std::uint32_t>{element};
    }
    if (count.value() > 0xFFFFFFFFU / element) {
        return Error{where + ": data size overflows 32 bits"};
    }
    return std::optional<std::uint32_t>{count.value() * element};
}

Result<Symbol> parse_symbol(const SourceLine& line, const std::filesystem::path& path) {
    const auto where = loc(path, line.number);
    const auto tokens = split_tokens(line.text);
    if (tokens.empty() || tokens[0].find(':') != std::string::npos) {
        return Error{where + ": symbol line is missing a name"};
    }
    if (!symbol_name_ok(tokens[0])) {
        return Error{where + ": symbol name '" + tokens[0] + "' is not usable"};
    }
    Symbol symbol;
    symbol.name = tokens[0];
    symbol.line = line.number;
    bool saw_kind = false;
    bool saw_addr = false;
    for (std::size_t index = 1; index < tokens.size(); ++index) {
        const auto token = tokens[index];
        if (token == "local" || token == "weak" || token == "ambiguous") {
            if (token == "local") {
                symbol.local = true;
            } else if (token == "weak") {
                symbol.weak = true;
            }
            continue;
        }
        const auto pair = key_value(token);
        if (!pair) {
            return Error{where + ": " + pair.message()};
        }
        if (pair.value().first == "kind") {
            if (saw_kind) {
                return Error{where + ": kind is repeated"};
            }
            saw_kind = true;
            const auto& spec = pair.value().second;
            const auto paren = spec.find('(');
            std::string kind = spec;
            std::string options;
            if (paren != std::string::npos) {
                if (spec.back() != ')') {
                    return Error{where + ": kind '" + spec + "' is missing ')'"};
                }
                kind = spec.substr(0, paren);
                options = spec.substr(paren + 1U, spec.size() - paren - 2U);
            }
            if (kind == "function") {
                symbol.kind = SymKind::Function;
                bool saw_size = false;
                for (const auto& part : split_commas(options)) {
                    const auto equal = part.find('=');
                    if (equal == std::string::npos) {
                    if (part == "unknown" || part == "mips") {
                        continue;
                    }
                    if (part == "arm" || part == "thumb") {
                        return Error{where + ": function option '" + part + "' is not used for MIPS"};
                    }
                    return Error{where + ": function option '" + part + "' is not size"};
                    }
                    if (part.substr(0, equal) != "size") {
                        return Error{where + ": function option '" + part.substr(0, equal) + "' is not size"};
                    }
                    const auto size = parse_u32(part.substr(equal + 1U));
                    if (!size) {
                        return Error{where + ": " + size.message()};
                    }
                    symbol.explicit_size = size.value();
                    saw_size = true;
                }
                if (!saw_size) {
                    return Error{where + ": function requires size"};
                }
            } else if (kind == "label") {
                if (!options.empty()) {
                    return Error{where + ": label does not take options"};
                }
                symbol.kind = SymKind::Label;
            } else if (kind == "data") {
                symbol.kind = SymKind::Data;
                const auto size = parse_data_size(options, where);
                if (!size) {
                    return size.error();
                }
                symbol.explicit_size = size.value();
            } else if (kind == "bss") {
                symbol.kind = SymKind::Bss;
                if (!options.empty()) {
                    for (const auto& part : split_commas(options)) {
                        const auto equal = part.find('=');
                        if (equal == std::string::npos || part.substr(0, equal) != "size") {
                            return Error{where + ": bss option must be size"};
                        }
                        const auto size = parse_u32(part.substr(equal + 1U));
                        if (!size) {
                            return Error{where + ": " + size.message()};
                        }
                        symbol.explicit_size = size.value();
                    }
                }
            } else {
                return Error{where + ": symbol kind '" + kind + "' is not function, label, data, or bss"};
            }
        } else if (pair.value().first == "addr") {
            if (saw_addr) {
                return Error{where + ": addr is repeated"};
            }
            saw_addr = true;
            const auto address = parse_u32(pair.value().second);
            if (!address) {
                return Error{where + ": " + address.message()};
            }
            symbol.address = address.value();
        } else {
            return Error{where + ": unknown symbol attribute '" + pair.value().first + "'"};
        }
    }
    if (!saw_kind) {
        return Error{where + ": missing kind"};
    }
    if (!saw_addr) {
        return Error{where + ": missing addr"};
    }
    if (symbol.local && symbol.weak) {
        return Error{where + ": a symbol cannot be both local and weak"};
    }
    return symbol;
}

Result<std::vector<Symbol>> parse_symbols(const std::filesystem::path& path) {
    const auto lines = source_lines(path);
    if (!lines) {
        return lines.error();
    }
    std::vector<Symbol> symbols;
    std::map<std::string, std::uint32_t> globals;
    for (const auto& line : lines.value()) {
        auto symbol = parse_symbol(line, path);
        if (!symbol) {
            return symbol.error();
        }
        if (!symbol.value().local && !symbol.value().weak) {
            const auto [placed, inserted] = globals.emplace(symbol.value().name, symbol.value().address);
            (void)placed;
            if (!inserted) {
                return Error{loc(path, line.number) + ": global symbol " + symbol.value().name + " is listed more than once"};
            }
        }
        symbols.push_back(std::move(symbol.value()));
    }
    return symbols;
}

Result<RelocKind> parse_reloc_kind(std::string_view text) {
    if (text == "jump" || text == "jal" || text == "j") {
        return RelocKind::Jump;
    }
    if (text == "branch" || text == "b") {
        return RelocKind::Branch;
    }
    if (text == "hi") {
        return RelocKind::Hi;
    }
    if (text == "lo") {
        return RelocKind::Lo;
    }
    if (text == "gprel" || text == "gp") {
        return RelocKind::GpRel;
    }
    if (text == "word" || text == "load") {
        return RelocKind::Word;
    }
    return Error{"relocation kind '" + std::string(text) + "' is not jump, branch, hi, lo, gprel, or word"};
}

Result<Relocation> parse_reloc(const SourceLine& line, const std::filesystem::path& path) {
    const auto where = loc(path, line.number);
    const auto tokens = split_tokens(line.text);
    Relocation reloc;
    reloc.line = line.number;
    bool saw_from = false;
    bool saw_to = false;
    bool saw_kind = false;
    bool saw_module = false;
    bool saw_add = false;
    for (const auto& token : tokens) {
        const auto pair = key_value(token);
        if (!pair) {
            return Error{where + ": " + pair.message()};
        }
        const auto& key = pair.value().first;
        const auto& value = pair.value().second;
        if (key == "from") {
            if (saw_from) {
                return Error{where + ": from is repeated"};
            }
            const auto parsed = parse_u32(value);
            if (!parsed) {
                return Error{where + ": " + parsed.message()};
            }
            reloc.from = parsed.value();
            saw_from = true;
        } else if (key == "to") {
            if (saw_to) {
                return Error{where + ": to is repeated"};
            }
            const auto parsed = parse_u32(value);
            if (!parsed) {
                return Error{where + ": " + parsed.message()};
            }
            reloc.to = parsed.value();
            saw_to = true;
        } else if (key == "add") {
            if (saw_add) {
                return Error{where + ": add is repeated"};
            }
            const auto parsed = parse_number(value, true);
            if (!parsed) {
                return Error{where + ": " + parsed.message()};
            }
            if (parsed.value() < kAddendMin || parsed.value() > kAddendMax) {
                return Error{where + ": addend " + value + " does not fit in 32 bits"};
            }
            reloc.addend = parsed.value();
            saw_add = true;
        } else if (key == "kind") {
            if (saw_kind) {
                return Error{where + ": kind is repeated"};
            }
            const auto parsed = parse_reloc_kind(value);
            if (!parsed) {
                return Error{where + ": " + parsed.message()};
            }
            reloc.kind = parsed.value();
            saw_kind = true;
        } else if (key == "module") {
            if (saw_module) {
                return Error{where + ": module is repeated"};
            }
            const auto names = split_commas(value);
            if (names.empty()) {
                return Error{where + ": module is empty"};
            }
            if (!module_name_ok(names[0])) {
                return Error{where + ": module name '" + names[0] + "' is not usable"};
            }
            reloc.module = names[0];
            saw_module = true;
        } else {
            return Error{where + ": unknown relocation attribute '" + key + "'"};
        }
    }
    if (!saw_from || !saw_to || !saw_kind || !saw_module) {
        return Error{where + ": a relocation needs from, kind, to, and module"};
    }
    return reloc;
}

Result<std::vector<Relocation>> parse_relocs(const std::filesystem::path& path) {
    const auto lines = source_lines(path);
    if (!lines) {
        return lines.error();
    }
    std::vector<Relocation> relocs;
    std::map<std::uint32_t, int> seen;
    for (const auto& line : lines.value()) {
        auto reloc = parse_reloc(line, path);
        if (!reloc) {
            return reloc.error();
        }
        if (!seen.emplace(reloc.value().from, line.number).second) {
            return Error{loc(path, line.number) + ": relocation from " + hex_addr(reloc.value().from) + " is listed twice"};
        }
        relocs.push_back(std::move(reloc.value()));
    }
    std::sort(relocs.begin(), relocs.end(), [](const Relocation& left, const Relocation& right) {
        return left.from < right.from;
    });
    return relocs;
}

Section* find_section(DelinkFile& file, const std::string& name) {
    for (auto& section : file.sections) {
        if (section.name == name) {
            return &section;
        }
    }
    return nullptr;
}

const Section* find_section(const DelinkFile& file, const std::string& name) {
    for (const auto& section : file.sections) {
        if (section.name == name) {
            return &section;
        }
    }
    return nullptr;
}

Topo toposort(const std::vector<std::vector<std::size_t>>& graph) {
    const auto count = graph.size();
    enum class State { Unvisited, Active, Finished };
    struct Frame {
        std::size_t edge = 0;
        std::size_t parent = 0;
    };
    std::vector<State> state(count + 1U, State::Unvisited);
    std::vector<Frame> frame(count + 1U);
    const auto root = count;
    state[root] = State::Active;
    std::vector<std::size_t> order;
    auto current = root;
    while (true) {
        const auto edge = frame[current].edge;
        std::size_t next = 0;
        if (current == root) {
            if (edge == count) {
                break;
            }
            next = edge;
        } else if (edge == graph[current].size()) {
            state[current] = State::Finished;
            order.push_back(current);
            current = frame[current].parent;
            continue;
        } else {
            next = graph[current][edge];
        }
        frame[current].edge = edge + 1U;
        if (state[next] == State::Unvisited) {
            state[next] = State::Active;
            frame[next].edge = 0;
            frame[next].parent = current;
            current = next;
        } else if (state[next] == State::Active) {
            std::vector<std::size_t> cycle;
            while (current != next) {
                cycle.push_back(current);
                current = frame[current].parent;
            }
            cycle.push_back(current);
            std::reverse(cycle.begin(), cycle.end());
            return {{}, cycle};
        }
    }
    std::reverse(order.begin(), order.end());
    return {order, {}};
}

Result<void> sort_files(DelinkSet& set) {
    std::map<std::string, std::vector<std::size_t>> by_section;
    for (std::size_t index = 0; index < set.files.size(); ++index) {
        for (const auto& section : set.files[index].sections) {
            by_section[section.name].push_back(index);
        }
    }
    for (auto& [name, indices] : by_section) {
        std::sort(indices.begin(), indices.end(), [&](std::size_t left, std::size_t right) {
            const auto left_section = find_section(set.files[left], name);
            const auto right_section = find_section(set.files[right], name);
            if (left_section->start != right_section->start) {
                return left_section->start < right_section->start;
            }
            return left < right;
        });
    }
    std::vector<std::vector<std::size_t>> graph(set.files.size());
    for (const auto& [name, indices] : by_section) {
        (void)name;
        for (std::size_t index = 1; index < indices.size(); ++index) {
            graph[indices[index - 1U]].push_back(indices[index]);
        }
    }
    const auto sorted = toposort(graph);
    if (!sorted.cycle.empty()) {
        std::string message = "delink files have a link-order cycle: ";
        for (std::size_t index = 0; index < sorted.cycle.size(); ++index) {
            if (index != 0U) {
                message += " -> ";
            }
            message += set.files[sorted.cycle[index]].name;
        }
        message += " -> ";
        message += set.files[sorted.cycle[0]].name;
        return Error{message};
    }
    std::vector<DelinkFile> files;
    files.reserve(sorted.order.size());
    for (const auto index : sorted.order) {
        files.push_back(std::move(set.files[index]));
    }
    set.files = std::move(files);
    std::size_t next_gap = 0;
    for (auto& file : set.files) {
        if (file.gap_id) {
            file.gap_id = next_gap;
            ++next_gap;
        }
    }
    return {};
}

Result<void> validate_files(const DelinkSet& set) {
    for (const auto& module_section : set.sections) {
        std::uint32_t previous_start = module_section.start;
        std::uint32_t previous_end = module_section.start;
        std::string previous_name;
        bool any = false;
        for (const auto& file : set.files) {
            const auto* section = find_section(file, module_section.name);
            if (section == nullptr) {
                continue;
            }
            if (section->start < module_section.start || section->end > module_section.end) {
                return Error{file.name + " " + section->name + " " + hex_addr(section->start) + ".." +
                             hex_addr(section->end) + " is outside the module section " + hex_addr(module_section.start) +
                             ".." + hex_addr(module_section.end)};
            }
            if (section->start < previous_end) {
                if (any && section->end > previous_start) {
                    return Error{file.name + " " + section->name + " " + hex_addr(section->start) + ".." +
                                 hex_addr(section->end) + " overlaps " + previous_name + " " + hex_addr(previous_start) +
                                 ".." + hex_addr(previous_end)};
                }
                return Error{file.name + " " + section->name + " is out of order with " + previous_name};
            }
            previous_name = file.name;
            previous_start = section->start;
            previous_end = section->end;
            any = true;
        }
    }
    return {};
}

DelinkFile make_gap(const std::string& module, const Section& module_section, std::uint32_t start, std::uint32_t end,
                    std::size_t id) {
    DelinkFile file;
    file.name = "_psd_gap@" + module;
    file.gap_id = id;
    Section hole = module_section;
    hole.start = start;
    hole.end = end;
    file.sections.push_back(std::move(hole));
    return file;
}

Result<void> prepare_files(DelinkSet& set, const std::string& module) {
    const auto sorted = sort_files(set);
    if (!sorted) {
        return sorted.error();
    }
    const auto valid = validate_files(set);
    if (!valid) {
        return valid.error();
    }
    std::map<std::string, std::uint32_t> cursor;
    for (const auto& section : set.sections) {
        cursor[section.name] = section.start;
    }
    std::vector<DelinkFile> gaps;
    for (const auto& file : set.files) {
        for (const auto& module_section : set.sections) {
            const auto* file_section = find_section(file, module_section.name);
            if (file_section == nullptr) {
                continue;
            }
            auto& at = cursor[module_section.name];
            if (at < file_section->start) {
                gaps.push_back(make_gap(module, module_section, at, file_section->start, gaps.size()));
            }
            at = file_section->end;
        }
    }
    for (const auto& module_section : set.sections) {
        const auto at = cursor[module_section.name];
        if (at < module_section.end) {
            gaps.push_back(make_gap(module, module_section, at, module_section.end, gaps.size()));
        }
    }
    set.files.insert(set.files.end(), std::make_move_iterator(gaps.begin()), std::make_move_iterator(gaps.end()));
    const auto resorted = sort_files(set);
    if (!resorted) {
        return resorted.error();
    }
    for (std::size_t index = set.files.size(); index-- > 1U;) {
        if (!set.files[index].gap_id || !set.files[index - 1U].gap_id) {
            continue;
        }
        auto extra = std::move(set.files[index]);
        set.files.erase(set.files.begin() + static_cast<std::ptrdiff_t>(index));
        auto& into = set.files[index - 1U];
        for (auto& section : extra.sections) {
            if (find_section(into, section.name) != nullptr) {
                return Error{"gap files both contain " + section.name};
            }
            into.sections.push_back(std::move(section));
        }
    }
    return validate_files(set);
}

Result<void> check_protected_files(const DelinkSet& set, const std::vector<ProtectedRange>& ranges,
                                   const std::string& module) {
    for (const auto& range : ranges) {
        const bool inside = std::any_of(set.sections.begin(), set.sections.end(), [&](const Section& section) {
            return ranges_overlap(section.start, section.end, range.start, range.end);
        });
        if (!inside) {
            return Error{range.origin + ": protected range " + hex_addr(range.start) + ".." + hex_addr(range.end) +
                         " is outside every section of module " + module};
        }
    }
    for (const auto& file : set.files) {
        for (const auto& section : file.sections) {
            PSD_TRY(check_protected_span(ranges, module + ": " + file.name + " " + section.name, section.start, section.end));
        }
    }
    return {};
}

Result<LoadImage> load_image(const DelinkModuleSpec& spec) {
    const auto file = read_binary_file(spec.binary);
    if (!file) {
        return file.error();
    }
    const auto& bytes = file.value();
    static constexpr std::uint8_t kMagic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    const bool exe = bytes.size() >= sizeof(kMagic) && std::memcmp(bytes.data(), kMagic, sizeof(kMagic)) == 0;
    LoadImage image;
    if (exe) {
        const auto info = parse_psx_exe_header(bytes);
        if (!info) {
            return info.error();
        }
        image.base = spec.base.value_or(info.value().load_addr);
        image.gp = spec.gp.value_or(info.value().initial_gp);
        image.gp_known = true;
        const auto start = bytes.begin() + static_cast<std::ptrdiff_t>(0x800);
        image.bytes.assign(start, start + static_cast<std::ptrdiff_t>(info.value().text_size));
        return image;
    }
    if (!spec.base) {
        return Error{path_to_utf8(spec.binary) + " is not a PS-X EXE; set base to its load address"};
    }
    image.base = spec.base.value();
    if (spec.gp) {
        image.gp = spec.gp.value();
        image.gp_known = true;
    }
    image.bytes = bytes;
    return image;
}

std::uint32_t addend_bits(std::int64_t addend) {
    return static_cast<std::uint32_t>(static_cast<std::uint64_t>(addend));
}

std::uint32_t absolute_address(std::uint32_t target, std::int64_t addend) {
    return target + addend_bits(addend);
}

std::uint32_t hi_immediate(std::uint32_t bits) { return (bits + 0x8000U) >> 16U; }

std::uint32_t read_u32_at(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

void write_u32_at(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2U] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3U] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

bool is_branch_opcode(std::uint32_t word) {
    const auto opcode = word >> 26U;
    if (opcode == 1U || (opcode >= 4U && opcode <= 7U)) {
        return true;
    }
    return opcode == 0x11U && ((word >> 21U) & 0x1FU) == 8U;
}

// The instruction bytes keep the addend where a reader can see it. PSYLINK
// replaces the field from the relocation record, so that record carries the
// addend as well. A jump stores it in the target field. A branch stores
// (addend - 4) / 4, so addend 0 is the field -1. hi and lo store the usual
// %hi/%lo split of the addend.
Result<void> patch_relocation(std::vector<std::uint8_t>& bytes, std::size_t offset, const Relocation& reloc,
                              std::uint32_t absolute, const LoadImage& image, const std::filesystem::path& relocs_path) {
    const auto where = loc(relocs_path, reloc.line);
    auto word = read_u32_at(bytes, offset);
    switch (reloc.kind) {
    case RelocKind::Jump: {
        const auto opcode = word >> 26U;
        if (opcode != 2U && opcode != 3U) {
            return Error{where + ": jump relocation at " + hex_addr(reloc.from) + " is not a j or jal instruction"};
        }
        if ((absolute >> 28U) != (reloc.from >> 28U)) {
            return Error{where + ": jump at " + hex_addr(reloc.from) + " targets " + hex_addr(absolute) +
                         ", which is outside this instruction's 256MB region"};
        }
        if (reloc.addend < 0 || (addend_bits(reloc.addend) & 3U) != 0U || reloc.addend > 0x0FFFFFFFLL) {
            return Error{where + ": jump addend " + hex_addend(reloc.addend) + " does not fit in the instruction"};
        }
        const auto found = word & 0x03FFFFFFU;
        const auto expected = (absolute >> 2U) & 0x03FFFFFFU;
        if (found != expected) {
            return Error{where + ": jump at " + hex_addr(reloc.from) + " does not match its target " +
                         hex_addr(absolute)};
        }
        word = (word & 0xFC000000U) | ((addend_bits(reloc.addend) >> 2U) & 0x03FFFFFFU);
        break;
    }
    case RelocKind::Branch: {
        if (!is_branch_opcode(word)) {
            return Error{where + ": branch relocation at " + hex_addr(reloc.from) + " is not a branch instruction"};
        }
        if (reloc.from > 0xFFFFFFFBU) {
            return Error{where + ": branch at " + hex_addr(reloc.from) + " is too close to the end of the address space"};
        }
        const auto delta = static_cast<std::int32_t>(absolute - (reloc.from + 4U));
        if ((delta & 3) != 0) {
            return Error{where + ": branch at " + hex_addr(reloc.from) + " does not land on an instruction"};
        }
        const auto field = delta >> 2;
        if (field < -32768 || field > 32767) {
            return Error{where + ": branch at " + hex_addr(reloc.from) + " to " + hex_addr(absolute) + " is out of range"};
        }
        if ((word & 0xFFFFU) != (static_cast<std::uint32_t>(field) & 0xFFFFU)) {
            return Error{where + ": branch at " + hex_addr(reloc.from) + " does not match its target " +
                         hex_addr(absolute)};
        }
        const auto encoded_bytes = reloc.addend - 4;
        if ((encoded_bytes & 3LL) != 0LL) {
            return Error{where + ": branch addend " + hex_addend(reloc.addend) + " is not a multiple of 4"};
        }
        const auto encoded = encoded_bytes >> 2;
        if (encoded < -32768 || encoded > 32767) {
            return Error{where + ": branch addend " + hex_addend(reloc.addend) + " does not fit in 16 bits"};
        }
        word = (word & 0xFFFF0000U) | (static_cast<std::uint32_t>(encoded) & 0xFFFFU);
        break;
    }
    case RelocKind::Hi: {
        const auto expected = hi_immediate(absolute);
        if ((word & 0xFFFFU) != expected) {
            return Error{where + ": hi at " + hex_addr(reloc.from) + " does not match its target " + hex_addr(absolute)};
        }
        word = (word & 0xFFFF0000U) | hi_immediate(addend_bits(reloc.addend));
        break;
    }
    case RelocKind::Lo: {
        if ((word & 0xFFFFU) != (absolute & 0xFFFFU)) {
            return Error{where + ": lo at " + hex_addr(reloc.from) + " does not match its target " + hex_addr(absolute)};
        }
        word = (word & 0xFFFF0000U) | (addend_bits(reloc.addend) & 0xFFFFU);
        break;
    }
    case RelocKind::GpRel: {
        if (!image.gp_known) {
            return Error{where + ": gprel relocation at " + hex_addr(reloc.from) + " needs a gp value"};
        }
        const auto diff = static_cast<std::int32_t>(absolute - image.gp);
        if (diff < -32768 || diff > 32767) {
            return Error{where + ": gprel at " + hex_addr(reloc.from) + " to " + hex_addr(absolute) +
                         " is out of range of gp"};
        }
        if ((word & 0xFFFFU) != (static_cast<std::uint32_t>(diff) & 0xFFFFU)) {
            return Error{where + ": gprel at " + hex_addr(reloc.from) + " does not match its target " +
                         hex_addr(absolute)};
        }
        if (reloc.addend < -32768 || reloc.addend > 32767) {
            return Error{where + ": gprel addend " + hex_addend(reloc.addend) + " does not fit in 16 bits"};
        }
        word = (word & 0xFFFF0000U) | (addend_bits(reloc.addend) & 0xFFFFU);
        break;
    }
    case RelocKind::Word:
        if (word != absolute) {
            return Error{where + ": word at " + hex_addr(reloc.from) + " is " + hex_addr(word) + ", not " +
                         hex_addr(absolute)};
        }
        word = addend_bits(reloc.addend);
        break;
    }
    write_u32_at(bytes, offset, word);
    return {};
}

Result<std::vector<std::uint8_t>> section_bytes(const Section& section, const LoadImage& image, const std::string& file) {
    if (section.kind == SectionKind::Bss) {
        return std::vector<std::uint8_t>{};
    }
    if (section.start < image.base) {
        return Error{file + " " + section.name + " starts before the load address " + hex_addr(image.base)};
    }
    const auto offset = static_cast<std::uint64_t>(section.start - image.base);
    const auto size = static_cast<std::uint64_t>(section.end - section.start);
    if (offset > image.bytes.size() || size > image.bytes.size() - offset) {
        return Error{file + " " + section.name + " " + hex_addr(section.start) + ".." + hex_addr(section.end) +
                     " extends past the load image"};
    }
    const auto begin = image.bytes.begin() + static_cast<std::ptrdiff_t>(offset);
    return std::vector<std::uint8_t>(begin, begin + static_cast<std::ptrdiff_t>(size));
}

std::uint32_t symbol_size(const Symbol& symbol, std::uint32_t next) {
    const auto span = next - symbol.address;
    switch (symbol.kind) {
    case SymKind::Function:
        return symbol.explicit_size.value_or(0U);
    case SymKind::Label:
        return 0;
    case SymKind::Data:
    case SymKind::Bss:
        return symbol.explicit_size.value_or(span);
    }
    return 0;
}

std::uint8_t symbol_type(SymKind kind) {
    switch (kind) {
    case SymKind::Function:
        return kSttFunc;
    case SymKind::Data:
    case SymKind::Bss:
        return kSttObject;
    case SymKind::Label:
        return kSttNotype;
    }
    return kSttNotype;
}

bool address_in_sections(const std::vector<Section>& sections, std::uint32_t address) {
    for (const auto& section : sections) {
        if (address >= section.start && address < section.end) {
            return true;
        }
    }
    return false;
}

const Symbol* symbol_at(const std::vector<Symbol>& symbols, const std::map<std::uint32_t, std::vector<std::size_t>>& by_address,
                        std::uint32_t address) {
    const auto found = by_address.find(address);
    if (found == by_address.end()) {
        return nullptr;
    }
    const Symbol* fallback = nullptr;
    for (const auto index : found->second) {
        const auto& symbol = symbols[index];
        if (!symbol.local) {
            return &symbol;
        }
        if (fallback == nullptr) {
            fallback = &symbol;
        }
    }
    return fallback;
}

std::string object_relative(const DelinkFile& file) {
    std::string name = file.name;
    if (file.gap_id) {
        name += "_";
        name += std::to_string(file.gap_id.value());
    } else {
        const auto slash = name.find_last_of("/\\");
        const auto dot = name.find_last_of('.');
        if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
            name.resize(dot);
        }
    }
    name += ".obj";
    return name;
}

std::string psyq_section_name(std::string_view name) {
    if (name == ".rodata") {
        return ".rdata";
    }
    return std::string(name);
}

std::string psyq_dollar(std::uint32_t value) { return fmt::format("${:08X}", value); }

// Locals are published so a relocation in this file can name them. The file
// name keeps two objects from defining the same local.
std::string psyq_local_name(std::string_view file, std::string_view symbol) {
    std::string name;
    name.reserve(file.size() + symbol.size() + 1U);
    for (const char character : file) {
        if (character == '/' || character == '\\') {
            name.push_back('.');
            continue;
        }
        const auto ascii = static_cast<unsigned char>(character);
        const bool digit = ascii >= '0' && ascii <= '9';
        const bool letter = (ascii >= 'A' && ascii <= 'Z') || (ascii >= 'a' && ascii <= 'z');
        if (digit || letter || character == '_' || character == '.') {
            name.push_back(character);
        } else {
            name.push_back('_');
        }
    }
    name.push_back('.');
    name.append(symbol);
    return name;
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

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
}

Result<void> append_psyq_addend(std::vector<std::uint8_t>& out, std::int64_t addend) {
    if (addend == 0) {
        return {};
    }
    const bool negative = addend < 0;
    std::uint64_t magnitude = 0;
    if (negative) {
        magnitude = static_cast<std::uint64_t>(-(addend + 1)) + 1ULL;
    } else {
        magnitude = static_cast<std::uint64_t>(addend);
    }
    if (magnitude > 0xFFFFFFFFULL) {
        return Error{"relocation addend does not fit in a PSYQ object"};
    }
    out.push_back(negative ? 0x2E : 0x2C);
    out.push_back(0x00);
    append_u32(out, static_cast<std::uint32_t>(magnitude));
    return {};
}

Result<void> append_psyq_reloc(std::vector<std::uint8_t>& out, const ElfReloc& reloc, std::uint32_t chunk_offset,
                               std::uint32_t symbol_index, std::optional<std::uint32_t> gp, int section_id) {
    if (chunk_offset > 0xFFFFU || symbol_index > 0xFFFFU) {
        return Error{"relocation does not fit in a PSYQ object"};
    }
    std::uint8_t type = 0;
    bool branch = false;
    bool gprel = false;
    switch (reloc.type) {
    case kRMips26:
        type = 0x4A;
        break;
    case kRMipsHi16:
        type = 0x52;
        break;
    case kRMipsLo16:
        type = 0x54;
        break;
    case kRMips32:
        type = 0x10;
        break;
    case kRMipsPc16:
        type = 0x1E;
        branch = true;
        break;
    case kRMipsGprel16:
        type = 0x1E;
        gprel = true;
        break;
    default:
        return Error{"internal delink error: relocation type is not a PSYQ relocation"};
    }
    out.push_back(0x0A);
    out.push_back(type);
    append_u16(out, static_cast<std::uint16_t>(chunk_offset));
    if (branch) {
        if (reloc.offset > 0xFFFFFFFB) {
            return Error{"branch relocation is too close to the end of its section"};
        }
        // Low 16 of (symbol + addend - (section address + offset + 4)) / 4.
        // The section id is the section that contains the branch. .text is 2;
        // a custom section is not.
        if (section_id < 1 || section_id > 255) {
            return Error{"internal delink error: branch relocation has no section"};
        }
        out.push_back(0x32);
        out.push_back(0x00);
        append_u32(out, 4U);
        out.push_back(0x2E);
        out.push_back(0x2C);
        out.push_back(0x04);
        out.push_back(static_cast<std::uint8_t>(section_id));
        out.push_back(0x00);
        out.push_back(0x00);
        append_u32(out, reloc.offset + 4U);
    } else if (gprel) {
        if (!gp.has_value()) {
            return Error{"internal delink error: gprel relocation has no gp"};
        }
        out.push_back(0x2E);
        out.push_back(0x00);
        append_u32(out, gp.value());
    }
    const auto addend = append_psyq_addend(out, reloc.addend);
    if (!addend) {
        return addend.error();
    }
    out.push_back(0x02);
    append_u16(out, static_cast<std::uint16_t>(symbol_index));
    return {};
}

Result<void> append_psyq_name(std::vector<std::uint8_t>& out, std::string_view name) {
    if (name.size() > 255U) {
        return Error{"symbol " + std::string(name) + " is too long for a PSYQ object"};
    }
    out.push_back(static_cast<std::uint8_t>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
    return {};
}

Result<std::vector<std::uint8_t>> build_psyq(const std::vector<ElfSection>& sections, const std::vector<ElfSymbol>& symbols,
                                             std::optional<std::uint32_t> gp, std::string_view file_name) {
    struct NamedId {
        std::string name;
        int id = 0;
    };
    std::vector<NamedId> dictionary = {{".rdata", 1}, {".text", 2}, {".data", 3}, {".sdata", 4},
                                       {".sbss", 5},  {".bss", 6},  {".ctors", 7}, {".dtors", 8}};
    std::map<std::string, int> ids;
    for (const auto& entry : dictionary) {
        ids.emplace(entry.name, entry.id);
    }
    std::vector<int> section_ids(sections.size(), 0);
    int next_id = 9;
    for (std::size_t index = 0; index < sections.size(); ++index) {
        const auto name = psyq_section_name(sections[index].name);
        const auto found = ids.find(name);
        if (found == ids.end()) {
            if (next_id > 255) {
                return Error{"too many sections to encode a PSYQ object"};
            }
            ids.emplace(name, next_id);
            dictionary.push_back(NamedId{name, next_id});
            section_ids[index] = next_id;
            ++next_id;
        } else {
            section_ids[index] = found->second;
        }
    }
    const auto first_symbol = static_cast<std::uint32_t>(dictionary.size()) + 1U;
    if (symbols.size() > 0x10000U ||
        (!symbols.empty() && first_symbol > 0x10000U - static_cast<std::uint32_t>(symbols.size()))) {
        return Error{"too many symbols to encode a PSYQ object"};
    }

    std::vector<std::uint8_t> out;
    out.push_back('L');
    out.push_back('N');
    out.push_back('K');
    out.push_back(0x02);
    out.push_back(0x2E);
    out.push_back(0x07);
    for (const auto& entry : dictionary) {
        if (entry.name.size() > 255U) {
            return Error{"section " + entry.name + " is too long for a PSYQ object"};
        }
        out.push_back(0x10);
        append_u32(out, static_cast<std::uint32_t>(entry.id));
        out.push_back(0x08);
        out.push_back(static_cast<std::uint8_t>(entry.name.size()));
        out.insert(out.end(), entry.name.begin(), entry.name.end());
    }

    out.push_back(0x06);
    out.push_back(0x02);
    out.push_back(0x00);
    for (std::size_t index = 0; index < sections.size(); ++index) {
        const auto& section = sections[index];
        const auto id = section_ids[index];
        if (id < 1 || id > 255) {
            return Error{"internal delink error: PSYQ section id is out of range"};
        }
        out.push_back(0x06);
        out.push_back(static_cast<std::uint8_t>(id));
        out.push_back(0x00);
        if (section.kind == SectionKind::Bss) {
            if (!section.relocs.empty()) {
                return Error{"internal delink error: bss has a relocation"};
            }
            if (section.bss_size != 0U) {
                out.push_back(0x08);
                append_u32(out, section.bss_size);
            }
            continue;
        }
        if (section.bytes.size() > 0xFFFFFFFFU) {
            return Error{section.name + " is too large for a PSYQ object"};
        }
        const auto byte_size = static_cast<std::uint32_t>(section.bytes.size());
        const auto chunk_count = byte_size == 0U ? 0U : (byte_size + kPsyqChunkSize - 1U) / kPsyqChunkSize;
        std::vector<std::vector<const ElfReloc*>> grouped(chunk_count);
        for (const auto& reloc : section.relocs) {
            if (reloc.offset >= byte_size) {
                return Error{"internal delink error: relocation offset is outside " + section.name};
            }
            grouped[reloc.offset / kPsyqChunkSize].push_back(&reloc);
        }
        for (std::uint32_t chunk = 0; chunk < chunk_count; ++chunk) {
            const auto begin = chunk * kPsyqChunkSize;
            const auto count = std::min(kPsyqChunkSize, byte_size - begin);
            out.push_back(0x02);
            append_u16(out, static_cast<std::uint16_t>(count));
            const auto start = section.bytes.begin() + static_cast<std::ptrdiff_t>(begin);
            out.insert(out.end(), start, start + static_cast<std::ptrdiff_t>(count));
            for (const auto* reloc : grouped[chunk]) {
                if (reloc->symbol >= symbols.size()) {
                    return Error{"internal delink error: relocation symbol is out of range"};
                }
                const auto symbol_index = first_symbol + reloc->symbol;
                const auto written = append_psyq_reloc(out, *reloc, reloc->offset - begin, symbol_index, gp, id);
                if (!written) {
                    return written.error();
                }
            }
        }
    }

    out.push_back(0x06);
    out.push_back(0x02);
    out.push_back(0x00);
    for (std::size_t index = 0; index < symbols.size(); ++index) {
        const auto& symbol = symbols[index];
        const auto symbol_index = static_cast<std::uint16_t>(first_symbol + static_cast<std::uint32_t>(index));
        const auto published = symbol.bind == kStbLocal ? psyq_local_name(file_name, symbol.name) : symbol.name;
        if (symbol.section < 0) {
            out.push_back(0x0E);
            append_u16(out, symbol_index);
            const auto named = append_psyq_name(out, published);
            if (!named) {
                return named.error();
            }
            continue;
        }
        if (symbol.section >= static_cast<int>(sections.size())) {
            return Error{"internal delink error: symbol section is out of range"};
        }
        out.push_back(0x0C);
        append_u16(out, symbol_index);
        append_u16(out, static_cast<std::uint16_t>(section_ids[static_cast<std::size_t>(symbol.section)]));
        append_u32(out, symbol.value);
        const auto named = append_psyq_name(out, published);
        if (!named) {
            return named.error();
        }
    }
    out.push_back(0x00);
    return out;
}


struct Module {
    DelinkModuleSpec spec;
    LoadImage image;
    DelinkSet delinks;
    std::vector<Symbol> symbols;
    std::map<std::uint32_t, std::vector<std::size_t>> symbols_at;
    std::vector<Relocation> relocs;
};

Result<PendingObject> build_object(const Module& module, const std::vector<Module>& modules, const DelinkFile& file) {
    std::vector<ElfSection> sections;
    std::vector<ElfSymbol> locals;
    std::vector<ElfSymbol> globals;
    std::map<std::uint32_t, std::uint32_t> reloc_target;
    std::map<std::string, std::uint32_t> global_names;
    std::set<std::string> local_names;
    std::vector<bool> local_choice;

    for (const auto& section : file.sections) {
        auto bytes = section_bytes(section, module.image, file.name);
        if (!bytes) {
            return bytes.error();
        }
        std::vector<const Symbol*> inside;
        for (const auto& symbol : module.symbols) {
            if (symbol.address >= section.start && symbol.address < section.end) {
                inside.push_back(&symbol);
            }
        }
        std::sort(inside.begin(), inside.end(), [](const Symbol* left, const Symbol* right) {
            if (left->address != right->address) {
                return left->address < right->address;
            }
            return left->line < right->line;
        });
        for (std::size_t index = 0; index < inside.size(); ++index) {
            const auto* symbol = inside[index];
            const auto next = index + 1U < inside.size() ? inside[index + 1U]->address : section.end;
            const auto size = symbol_size(*symbol, next);
            if (size > section.end - symbol->address) {
                return Error{file.name + " symbol " + symbol->name + " at " + hex_addr(symbol->address) +
                             " extends past " + section.name + " ending " + hex_addr(section.end)};
            }
        }
        ElfSection out;
        out.name = section.name;
        out.kind = section.kind;
        if (section.kind == SectionKind::Bss) {
            out.bss_size = section.end - section.start;
        } else {
            out.bytes = std::move(bytes.value());
        }
        sections.push_back(std::move(out));
    }

    for (std::size_t section_index = 0; section_index < file.sections.size(); ++section_index) {
        const auto& section = file.sections[section_index];
        std::vector<const Symbol*> inside;
        for (const auto& symbol : module.symbols) {
            if (symbol.address >= section.start && symbol.address < section.end) {
                inside.push_back(&symbol);
            }
        }
        std::sort(inside.begin(), inside.end(), [](const Symbol* left, const Symbol* right) {
            if (left->address != right->address) {
                return left->address < right->address;
            }
            return left->line < right->line;
        });
        for (std::size_t index = 0; index < inside.size(); ++index) {
            const auto* symbol = inside[index];
            const auto next = index + 1U < inside.size() ? inside[index + 1U]->address : section.end;
            ElfSymbol elf;
            elf.name = symbol->name;
            elf.value = symbol->address - section.start;
            elf.size = symbol_size(*symbol, next);
            elf.type = symbol_type(symbol->kind);
            elf.section = static_cast<int>(section_index);
            elf.bind = symbol->local ? kStbLocal : (symbol->weak ? kStbWeak : kStbGlobal);
            auto& bucket = elf.bind == kStbLocal ? locals : globals;
            bucket.push_back(std::move(elf));
        }
    }

    std::vector<ElfSymbol> symbols = locals;
    symbols.insert(symbols.end(), globals.begin(), globals.end());
    local_choice.assign(symbols.size(), false);
    for (std::size_t index = 0; index < symbols.size(); ++index) {
        local_choice[index] = symbols[index].bind == kStbLocal;
        if (symbols[index].bind == kStbLocal) {
            local_names.insert(symbols[index].name);
        } else if (!global_names.emplace(symbols[index].name, static_cast<std::uint32_t>(index)).second) {
            return Error{file.name + " defines global symbol " + symbols[index].name + " more than once"};
        }
    }
    for (std::size_t index = 0; index < symbols.size(); ++index) {
        std::uint32_t address = 0;
        bool found_address = false;
        if (symbols[index].section >= 0) {
            address = file.sections[static_cast<std::size_t>(symbols[index].section)].start + symbols[index].value;
            found_address = true;
        }
        if (!found_address) {
            continue;
        }
        const auto existing = reloc_target.find(address);
        if (existing == reloc_target.end() || (local_choice[existing->second] && !local_choice[index])) {
            reloc_target[address] = static_cast<std::uint32_t>(index);
        }
    }

    std::map<std::string, std::uint32_t> undefined;
    for (std::size_t section_index = 0; section_index < file.sections.size(); ++section_index) {
        const auto& section = file.sections[section_index];
        struct PendingHi {
            ElfReloc reloc;
            std::uint32_t symbol = 0;
            std::int64_t addend = 0;
            std::uint32_t from = 0;
            int line = 0;
        };
        std::vector<PendingHi> pending;
        std::vector<ElfReloc> emitted;
        for (const auto& reloc : module.relocs) {
            if (reloc.from < section.start || reloc.from >= section.end) {
                continue;
            }
            const auto where = loc(module.spec.relocs, reloc.line);
            if (section.kind == SectionKind::Bss) {
                return Error{where + ": relocation at " + hex_addr(reloc.from) + " is in bss"};
            }
            if ((reloc.from & 3U) != 0U || static_cast<std::uint64_t>(reloc.from) + 4U > section.end) {
                return Error{where + ": relocation at " + hex_addr(reloc.from) + " is not a 4-byte word in " + section.name};
            }
            const Module* destination = nullptr;
            for (const auto& candidate : modules) {
                if (candidate.spec.name == reloc.module) {
                    destination = &candidate;
                }
            }
            if (destination == nullptr) {
                return Error{where + ": relocation at " + hex_addr(reloc.from) + " names unknown module " + reloc.module};
            }
            const auto* target = symbol_at(destination->symbols, destination->symbols_at, reloc.to);
            if (target == nullptr) {
                std::string message = where + ": no symbol at " + hex_addr(reloc.to) + " for the relocation from " +
                                      hex_addr(reloc.from);
                const auto lower = destination->symbols_at.lower_bound(reloc.to);
                if (lower != destination->symbols_at.begin()) {
                    auto previous = lower;
                    --previous;
                    const auto* near = symbol_at(destination->symbols, destination->symbols_at, previous->first);
                    if (near != nullptr) {
                        const auto extra = static_cast<std::int64_t>(reloc.to - near->address) + reloc.addend;
                        message += ". The nearest lower symbol is " + near->name + " at " + hex_addr(near->address) +
                                   "; write to:" + hex_addr(near->address) + " add:" + hex_addend(extra);
                    }
                }
                return Error{message};
            }
            if (!address_in_sections(destination->delinks.sections, target->address)) {
                return Error{where + ": symbol " + target->name + " at " + hex_addr(target->address) +
                             " is outside every section of module " + destination->spec.name};
            }
            const auto absolute = absolute_address(reloc.to, reloc.addend);
            const auto offset = static_cast<std::size_t>(reloc.from - section.start);
            const auto patched = patch_relocation(sections[section_index].bytes, offset, reloc, absolute, module.image,
                                                   module.spec.relocs);
            if (!patched) {
                return patched.error();
            }
            std::uint32_t symbol_index = 0;
            const auto defined = reloc_target.find(reloc.to);
            const bool in_this_file = &module == destination && defined != reloc_target.end();
            if (in_this_file) {
                symbol_index = defined->second;
            } else if (target->local) {
                return Error{where + ": symbol " + target->name + " at " + hex_addr(target->address) +
                             " is local, so " + file.name + " cannot relocate to it from " + hex_addr(reloc.from)};
            } else {
                if (local_names.find(target->name) != local_names.end()) {
                    return Error{where + ": " + file.name + " has a local symbol named " + target->name +
                                 " and also relocates to " + target->name};
                }
                const auto global = global_names.find(target->name);
                if (global != global_names.end()) {
                    return Error{where + ": " + file.name + " defines " + target->name +
                                 " and also relocates to a different " + target->name};
                }
                const auto existing = undefined.find(target->name);
                if (existing != undefined.end()) {
                    symbol_index = existing->second;
                } else {
                    ElfSymbol elf;
                    elf.name = target->name;
                    elf.bind = target->weak ? kStbWeak : kStbGlobal;
                    elf.type = symbol_type(target->kind);
                    elf.section = -1;
                    symbol_index = static_cast<std::uint32_t>(symbols.size());
                    symbols.push_back(std::move(elf));
                    undefined.emplace(target->name, symbol_index);
                }
            }
            ElfReloc elf_reloc;
            elf_reloc.offset = reloc.from - section.start;
            elf_reloc.symbol = symbol_index;
            elf_reloc.addend = reloc.addend;
            switch (reloc.kind) {
            case RelocKind::Jump:
                elf_reloc.type = kRMips26;
                break;
            case RelocKind::Branch:
                elf_reloc.type = kRMipsPc16;
                break;
            case RelocKind::Hi:
                elf_reloc.type = kRMipsHi16;
                break;
            case RelocKind::Lo:
                elf_reloc.type = kRMipsLo16;
                break;
            case RelocKind::GpRel:
                elf_reloc.type = kRMipsGprel16;
                break;
            case RelocKind::Word:
                elf_reloc.type = kRMips32;
                break;
            }
            if (reloc.kind == RelocKind::Hi) {
                pending.push_back(PendingHi{elf_reloc, symbol_index, reloc.addend, reloc.from, reloc.line});
            } else if (reloc.kind == RelocKind::Lo) {
                if (!pending.empty()) {
                    for (const auto& hi : pending) {
                        if (hi.symbol != symbol_index || hi.addend != reloc.addend) {
                            return Error{where + ": hi at " + hex_addr(hi.from) + " and lo at " + hex_addr(reloc.from) +
                                         " are not the same symbol and addend"};
                        }
                        emitted.push_back(hi.reloc);
                    }
                    pending.clear();
                } else if (reloc.addend < -32768 || reloc.addend > 32767) {
                    return Error{where + ": lo at " + hex_addr(reloc.from) + " needs a hi relocation to hold addend " +
                                 hex_addend(reloc.addend)};
                }
                emitted.push_back(elf_reloc);
            } else {
                emitted.push_back(elf_reloc);
            }
        }
        if (!pending.empty()) {
            return Error{loc(module.spec.relocs, pending.front().line) + ": hi relocation at " +
                         hex_addr(pending.front().from) + " has no lo relocation"};
        }
        sections[section_index].relocs = std::move(emitted);
    }

    std::optional<std::uint32_t> gp;
    if (module.image.gp_known) {
        gp = module.image.gp;
    }
    const auto object = build_psyq(sections, symbols, gp, file.name);
    if (!object) {
        return object.error();
    }
    const auto relative = object_relative(file);
    const auto relative_check = check_manifest_relative_path(relative);
    if (!relative_check) {
        return Error{file.name + " is not a safe output path"};
    }
    PendingObject pending;
    pending.report.module = module.spec.name;
    pending.report.gap = file.gap_id.has_value();
    pending.report.path = join_relative(std::filesystem::path{}, relative);
    pending.bytes = std::move(object.value());
    return pending;
}

Result<std::vector<PendingObject>> build_module(const Module& module, const std::vector<Module>& modules) {
    std::vector<PendingObject> objects;
    std::set<std::string> names;
    for (const auto& file : module.delinks.files) {
        auto object = build_object(module, modules, file);
        if (!object) {
            return object.error();
        }
        const auto relative = path_to_utf8(object.value().report.path);
        if (!names.insert(relative).second) {
            return Error{"two delink files write " + relative};
        }
        objects.push_back(std::move(object.value()));
    }
    std::vector<bool> covered(module.relocs.size(), false);
    for (std::size_t reloc_index = 0; reloc_index < module.relocs.size(); ++reloc_index) {
        const auto& reloc = module.relocs[reloc_index];
        for (const auto& file : module.delinks.files) {
            for (const auto& section : file.sections) {
                if (reloc.from >= section.start && reloc.from < section.end) {
                    covered[reloc_index] = true;
                }
            }
        }
        if (!covered[reloc_index]) {
            return Error{loc(module.spec.relocs, reloc.line) + ": relocation at " + hex_addr(reloc.from) +
                         " is outside every section"};
        }
    }
    return objects;
}

using Json = nlohmann::ordered_json;

Result<std::optional<std::uint32_t>> json_address(const Json& object, const char* key, const std::string& where) {
    if (!object.contains(key) || object.at(key).is_null()) {
        return std::optional<std::uint32_t>{};
    }
    const auto& value = object.at(key);
    if (value.is_string()) {
        const auto parsed = parse_u32(value.get<std::string>());
        if (!parsed) {
            return Error{where + " " + key + ": " + parsed.message()};
        }
        return std::optional<std::uint32_t>{parsed.value()};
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
        if (number < 0) {
            return Error{where + " " + key + " must be a hex string or an unsigned integer"};
        }
        if (static_cast<std::uint64_t>(number) > 0xFFFFFFFFULL) {
            return Error{where + " " + key + " overflows 32 bits"};
        }
        return std::optional<std::uint32_t>{static_cast<std::uint32_t>(number)};
    }
    return Error{where + " " + key + " must be a hex string or an integer"};
}

std::filesystem::path resolve_path(const std::filesystem::path& base, const std::string& text) {
    auto path = path_from_utf8(text);
    if (path.is_relative()) {
        path = base / path;
    }
    return path;
}

std::string object_script_path(const DelinkFile& file) {
    auto text = object_relative(file);
    for (char& character : text) {
        if (character == '\\') {
            character = '/';
        }
    }
    return text;
}

Result<std::string> module_linker_script(const Module& module, const std::vector<Module>& modules) {
    std::set<std::string> defined;
    for (const auto& symbol : module.symbols) {
        if (!symbol.local) {
            defined.insert(symbol.name);
        }
    }
    std::map<std::string, std::uint32_t> absolutes;
    for (const auto& reloc : module.relocs) {
        if (reloc.module == module.spec.name) {
            continue;
        }
        const Module* destination = nullptr;
        for (const auto& candidate : modules) {
            if (candidate.spec.name == reloc.module) {
                destination = &candidate;
            }
        }
        if (destination == nullptr) {
            return Error{"relocation names unknown module " + reloc.module};
        }
        const auto* target = symbol_at(destination->symbols, destination->symbols_at, reloc.to);
        if (target == nullptr) {
            return Error{"no symbol at " + hex_addr(reloc.to) + " in module " + reloc.module};
        }
        if (defined.find(target->name) != defined.end()) {
            continue;
        }
        const auto [existing, inserted] = absolutes.emplace(target->name, target->address);
        if (!inserted && existing->second != target->address) {
            return Error{"symbol " + target->name + " is at " + hex_addr(target->address) + " and at " +
                         hex_addr(existing->second)};
        }
    }
    if (module.image.gp_known && defined.find("_gp") == defined.end()) {
        const auto [existing, inserted] = absolutes.emplace("_gp", module.image.gp);
        if (!inserted && existing->second != module.image.gp) {
            return Error{"symbol _gp is at " + hex_addr(existing->second) + " and gp is " + hex_addr(module.image.gp)};
        }
    }

    auto ordered = module.delinks.sections;
    std::sort(ordered.begin(), ordered.end(), [](const Section& left, const Section& right) {
        if (left.start != right.start) {
            return left.start < right.start;
        }
        return left.name < right.name;
    });
    std::string script;
    std::set<std::string> used_sections;
    for (std::size_t index = 0; index < ordered.size(); ++index) {
        const auto& section = ordered[index];
        const auto name = psyq_section_name(section.name);
        if (!used_sections.insert(name).second) {
            return Error{"section " + section.name + " and another section both use the PSYQ section " + name};
        }
        const auto group = "s" + std::to_string(index);
        script += group;
        script += " group org(";
        script += psyq_dollar(section.start);
        script += ")\r\n section ";
        script += name;
        script += ',';
        script += group;
        script += "\r\n";
    }
    for (const auto& file : module.delinks.files) {
        if (file.sections.empty()) {
            continue;
        }
        script += " include ";
        script += object_script_path(file);
        script += "\r\n";
    }
    for (const auto& [name, address] : absolutes) {
        script += name;
        script += " equ ";
        script += psyq_dollar(address);
        script += "\r\n";
    }
    return script;
}

DelinkModuleCheck compare_linked(const std::string& name, const std::vector<std::uint8_t>& linked, const LoadImage& image,
                                 const DelinkSet& set) {
    DelinkModuleCheck check;
    check.module = name;
    check.image_size = image.bytes.size();
    if (set.sections.empty()) {
        return check;
    }
    std::uint32_t origin = set.sections[0].start;
    for (const auto& section : set.sections) {
        if (section.start < origin) {
            origin = section.start;
        }
    }
    const auto fail = [&](std::size_t at) {
        check.mismatch_at = at;
        return check;
    };
    const auto base = static_cast<std::uint64_t>(image.base);
    const auto start = static_cast<std::uint64_t>(origin);
    for (std::size_t offset = 0; offset < image.bytes.size(); ++offset) {
        const auto address = base + static_cast<std::uint64_t>(offset);
        if (address < start) {
            return fail(offset);
        }
        const auto index = address - start;
        if (index >= linked.size() || linked[static_cast<std::size_t>(index)] != image.bytes[offset]) {
            return fail(offset);
        }
    }
    for (std::size_t index = 0; index < linked.size(); ++index) {
        const auto address = start + static_cast<std::uint64_t>(index);
        if (address < base) {
            if (linked[index] != 0) {
                return fail(0);
            }
            continue;
        }
        const auto offset = static_cast<std::size_t>(address - base);
        if (offset >= image.bytes.size() && linked[index] != 0) {
            return fail(offset);
        }
    }
    check.match = true;
    return check;
}

}  // namespace

Result<std::vector<ProtectedRange>> load_protected_ranges(const DelinkModuleSpec& spec) {
    std::vector<ProtectedRange> ranges;
    auto path = spec.protected_ranges;
    std::error_code error;
    if (path.empty()) {
        if (spec.delinks.empty()) {
            return ranges;
        }
        path = spec.delinks.parent_path() / "do-not-touch-ranges.txt";
        if (!std::filesystem::exists(path, error) && !error) {
            return ranges;
        }
    } else if (!std::filesystem::is_regular_file(path, error)) {
        return Error{"protected ranges file " + path_to_utf8(path) + " was not found"};
    }
    const auto lines = source_lines(path);
    if (!lines) {
        return lines.error();
    }
    const auto binary = path_to_utf8(spec.binary.filename());
    for (const auto& line : lines.value()) {
        const auto tokens = split_tokens(std::string_view(line.text).substr(0, line.text.find('#')));
        if (tokens.empty()) {
            continue;
        }
        const auto where = loc(path, line.number);
        if (tokens.size() != 3U) {
            return Error{where + ": expected 'module start size'"};
        }
        const auto start = parse_u32(tokens[1]);
        if (!start) {
            return Error{where + ": " + start.message()};
        }
        const auto size = parse_u32(tokens[2]);
        if (!size) {
            return Error{where + ": " + size.message()};
        }
        if (size.value() == 0U) {
            return Error{where + ": protected range is empty"};
        }
        if (size.value() > 0xFFFFFFFFU - start.value()) {
            return Error{where + ": protected range overflows 32 bits"};
        }
        if (iequals(tokens[0], spec.name) || iequals(tokens[0], binary)) {
            ranges.push_back(ProtectedRange{start.value(), start.value() + size.value(), where});
        }
    }
    return ranges;
}

const ProtectedRange* find_protected_range(const std::vector<ProtectedRange>& ranges, std::uint32_t start,
                                           std::uint32_t end) {
    for (const auto& range : ranges) {
        if (ranges_overlap(start, end, range.start, range.end)) {
            return &range;
        }
    }
    return nullptr;
}

Result<void> check_protected_span(const std::vector<ProtectedRange>& ranges, std::string_view owner, std::uint32_t start,
                                  std::uint32_t end) {
    const auto* range = find_protected_range(ranges, start, end);
    if (range == nullptr) {
        return {};
    }
    return Error{std::string(owner) + " " + hex_addr(start) + ".." + hex_addr(end) + " overlaps protected range " +
                 hex_addr(range->start) + ".." + hex_addr(range->end) + " (" + range->origin +
                 "). No source file may contain these bytes."};
}

Result<void> check_protected_ranges(const DelinkModuleSpec& spec) {
    const auto ranges = load_protected_ranges(spec);
    if (!ranges) {
        return ranges.error();
    }
    if (ranges.value().empty()) {
        return {};
    }
    const auto delinks = parse_delinks(spec.delinks);
    if (!delinks) {
        return delinks.error();
    }
    return check_protected_files(delinks.value(), ranges.value(), spec.name);
}

Result<std::vector<DelinkCodeRange>> load_delink_code_ranges(const std::filesystem::path& path) {
    const auto delinks = parse_delinks(path);
    if (!delinks) {
        return delinks.error();
    }
    std::vector<DelinkCodeRange> ranges;
    for (const auto& file : delinks.value().files) {
        for (const auto& section : file.sections) {
            if (section.kind == SectionKind::Code) {
                ranges.push_back(DelinkCodeRange{file.name, section.start, section.end});
            }
        }
    }
    return ranges;
}

Result<DelinkLayout> load_delink_layout(const std::vector<DelinkModuleSpec>& modules, std::string_view name,
                                        std::string_view file) {
    const auto key = [](std::string_view path) {
        DelinkFile entry;
        entry.name = std::string(path);
        auto out = object_script_path(entry);
        while (out.rfind("./", 0) == 0) {
            out.erase(0, 2U);
        }
        return out;
    };
    const DelinkModuleSpec* spec = nullptr;
    for (const auto& candidate : modules) {
        if (candidate.name == name) {
            spec = &candidate;
        }
    }
    if (spec == nullptr) {
        return Error{"unknown module " + std::string(name)};
    }
    PSD_TRY_ASSIGN(image, load_image(*spec));
    PSD_TRY_ASSIGN(delinks, parse_delinks(spec->delinks));
    PSD_TRY_ASSIGN(symbols, parse_symbols(spec->symbols));
    PSD_TRY_ASSIGN(relocs, parse_relocs(spec->relocs));
    PSD_TRY_ASSIGN(raw, read_binary_file(spec->binary));

    DelinkLayout layout;
    layout.base = image.base;
    if (image.gp_known) {
        layout.gp = image.gp;
    }
    layout.image = std::move(image.bytes);
    const auto is_exe = [](const std::vector<std::uint8_t>& bytes) {
        return bytes.size() >= 8U && std::memcmp(bytes.data(), "PS-X EXE", 8U) == 0;
    };
    const bool exe = is_exe(raw);
    layout.header = exe ? 0x800U : 0U;
    for (const auto& section : delinks.sections) {
        layout.sections.push_back(DelinkSpan{psyq_section_name(section.name), section.start, section.end});
    }
    if (!file.empty()) {
        const auto wanted = key(file);
        for (const auto& entry : delinks.files) {
            if (key(entry.name) == wanted) {
                for (const auto& section : entry.sections) {
                    layout.file.push_back(DelinkSpan{psyq_section_name(section.name), section.start, section.end});
                }
            }
        }
        if (layout.file.empty()) {
            return Error{std::string(file) + " is not listed in " + path_to_utf8(spec->delinks)};
        }
    }
    std::set<std::string> defined;
    for (const auto& symbol : symbols) {
        if (symbol.local) {
            continue;
        }
        defined.insert(symbol.name);
        if (address_in_sections(delinks.sections, symbol.address)) {
            layout.symbols.emplace(symbol.name, symbol.address);
        }
    }

    std::set<std::string> used;
    for (const auto& reloc : relocs) {
        if (reloc.module != spec->name) {
            used.insert(reloc.module);
        }
        for (const auto& span : layout.file) {
            if (reloc.from >= span.start && reloc.from < span.end) {
                layout.targets[reloc.from] = absolute_address(reloc.to, reloc.addend);
            }
        }
    }

    std::set<std::string> ambiguous;
    for (const auto& other : modules) {
        if (other.name == spec->name) {
            continue;
        }
        const bool referenced = used.find(other.name) != used.end();
        // An overlay that lists no cross-module relocation may still call
        // into the executable it is loaded beside.
        if (!referenced && (exe || !used.empty())) {
            continue;
        }
        if (!referenced) {
            PSD_TRY_ASSIGN(other_raw, read_binary_file(other.binary));
            if (!is_exe(other_raw)) {
                continue;
            }
        }
        PSD_TRY_ASSIGN(other_delinks, parse_delinks(other.delinks));
        bool overlap = false;
        for (const auto& a : delinks.sections) {
            for (const auto& b : other_delinks.sections) {
                overlap = overlap || ranges_overlap(a.start, a.end, b.start, b.end);
            }
        }
        if (!referenced && overlap) {
            continue;
        }
        PSD_TRY_ASSIGN(other_symbols, parse_symbols(other.symbols));
        std::map<std::uint32_t, std::vector<std::size_t>> other_at;
        for (std::size_t index = 0; index < other_symbols.size(); ++index) {
            other_at[other_symbols[index].address].push_back(index);
        }
        for (const auto& reloc : relocs) {
            if (reloc.module != other.name) {
                continue;
            }
            const auto* target = symbol_at(other_symbols, other_at, reloc.to);
            if (target != nullptr && defined.find(target->name) == defined.end()) {
                layout.imports.emplace(target->name, target->address);
            }
        }
        for (const auto& symbol : other_symbols) {
            if (symbol.local || defined.find(symbol.name) != defined.end() ||
                !address_in_sections(other_delinks.sections, symbol.address)) {
                continue;
            }
            const auto [placed, inserted] = layout.available.emplace(symbol.name, symbol.address);
            if (!inserted && placed->second != symbol.address) {
                ambiguous.insert(symbol.name);
            }
        }
    }
    for (const auto& symbol : ambiguous) {
        layout.available.erase(symbol);
    }
    for (const auto& [symbol, address] : layout.imports) {
        (void)address;
        layout.available.erase(symbol);
    }
    return layout;
}

Result<DelinkOptions> load_delink_config(const std::filesystem::path& path) {
    const auto text = read_text(path);
    if (!text) {
        return text.error();
    }
    Json json;
    try {
        json = Json::parse(text.value());
    } catch (const std::exception& error) {
        return Error{path_to_utf8(path) + " is not valid JSON: " + error.what()};
    }
    if (!json.is_object()) {
        return Error{path_to_utf8(path) + " must be a JSON object"};
    }
    if (!json.contains("modules") || !json.at("modules").is_array() || json.at("modules").empty()) {
        return Error{path_to_utf8(path) + " needs a non-empty modules array"};
    }
    const auto parent = path.parent_path();
    DelinkOptions options;
    if (json.contains("output")) {
        if (!json.at("output").is_string()) {
            return Error{path_to_utf8(path) + " output must be a string"};
        }
        options.output = resolve_path(parent, json.at("output").get<std::string>());
    }
    std::filesystem::path protected_ranges;
    if (json.contains("protected_ranges")) {
        if (!json.at("protected_ranges").is_string() || json.at("protected_ranges").get<std::string>().empty()) {
            return Error{path_to_utf8(path) + " protected_ranges must be a path"};
        }
        protected_ranges = resolve_path(parent, json.at("protected_ranges").get<std::string>());
    }
    std::set<std::string> names;
    for (const auto& entry : json.at("modules")) {
        if (!entry.is_object()) {
            return Error{path_to_utf8(path) + " module entries must be objects"};
        }
        auto require = [&](const char* key) -> Result<std::string> {
            if (!entry.contains(key) || !entry.at(key).is_string() || entry.at(key).get<std::string>().empty()) {
                return Error{path_to_utf8(path) + " module is missing \"" + std::string(key) + "\""};
            }
            return entry.at(key).get<std::string>();
        };
        const auto name = require("name");
        if (!name) {
            return name.error();
        }
        if (!module_name_ok(name.value())) {
            return Error{path_to_utf8(path) + ": module name '" + name.value() + "' is not usable"};
        }
        if (!names.insert(name.value()).second) {
            return Error{path_to_utf8(path) + ": module " + name.value() + " is listed twice"};
        }
        const auto object = require("object");
        if (!object) {
            return object.error();
        }
        const auto delinks = require("delinks");
        if (!delinks) {
            return delinks.error();
        }
        const auto symbols = require("symbols");
        if (!symbols) {
            return symbols.error();
        }
        const auto relocs = require("relocs");
        if (!relocs) {
            return relocs.error();
        }
        const auto base = json_address(entry, "base", name.value());
        if (!base) {
            return base.error();
        }
        const auto gp = json_address(entry, "gp", name.value());
        if (!gp) {
            return gp.error();
        }
        DelinkModuleSpec spec;
        spec.name = name.value();
        spec.binary = resolve_path(parent, object.value());
        spec.base = base.value();
        spec.gp = gp.value();
        spec.delinks = resolve_path(parent, delinks.value());
        spec.symbols = resolve_path(parent, symbols.value());
        spec.relocs = resolve_path(parent, relocs.value());
        spec.protected_ranges = protected_ranges;
        options.modules.push_back(std::move(spec));
    }
    return options;
}

Result<DelinkReport> delink(const DelinkOptions& options) {
    if (options.output.empty()) {
        return Error{"delink output directory is missing"};
    }
    if (options.modules.empty()) {
        return Error{"delink needs at least one module"};
    }
    std::set<std::string> names;
    for (const auto& module : options.modules) {
        if (!module_name_ok(module.name)) {
            return Error{"module name '" + module.name + "' is not usable"};
        }
        if (!names.insert(module.name).second) {
            return Error{"module " + module.name + " is listed twice"};
        }
    }
    std::vector<Module> modules;
    modules.reserve(options.modules.size());
    for (const auto& spec : options.modules) {
        Module module;
        module.spec = spec;
        auto image = load_image(spec);
        if (!image) {
            return image.error();
        }
        auto delinks = parse_delinks(spec.delinks);
        if (!delinks) {
            return delinks.error();
        }
        const auto guarded = load_protected_ranges(spec);
        if (!guarded) {
            return guarded.error();
        }
        PSD_TRY(check_protected_files(delinks.value(), guarded.value(), spec.name));
        auto prepared = prepare_files(delinks.value(), spec.name);
        if (!prepared) {
            return prepared.error();
        }
        auto symbols = parse_symbols(spec.symbols);
        if (!symbols) {
            return symbols.error();
        }
        auto relocs = parse_relocs(spec.relocs);
        if (!relocs) {
            return relocs.error();
        }
        module.image = std::move(image.value());
        module.delinks = std::move(delinks.value());
        module.symbols = std::move(symbols.value());
        module.relocs = std::move(relocs.value());
        for (std::size_t index = 0; index < module.symbols.size(); ++index) {
            module.symbols_at[module.symbols[index].address].push_back(index);
        }
        modules.push_back(std::move(module));
    }

    std::vector<PendingObject> pending;
    for (const auto& module : modules) {
        auto objects = build_module(module, modules);
        if (!objects) {
            return objects.error();
        }
        for (auto& object : objects.value()) {
            object.report.path = join_relative(options.output, path_to_utf8(object.report.path));
            pending.push_back(std::move(object));
        }
    }
    std::vector<std::string> script_text;
    script_text.reserve(modules.size());
    for (const auto& module : modules) {
        auto script = module_linker_script(module, modules);
        if (!script) {
            return script.error();
        }
        script_text.push_back(std::move(script.value()));
    }
    DelinkReport report;
    for (const auto& object : pending) {
        const auto written = write_binary_file(object.report.path, object.bytes);
        if (!written) {
            return written.error();
        }
        report.objects.push_back(object.report);
    }
    for (std::size_t index = 0; index < modules.size(); ++index) {
        const auto path = options.output / (modules[index].spec.name + ".lnk");
        const auto& text = script_text[index];
        const auto written = write_binary_file(
            path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
        if (!written) {
            return written.error();
        }
        report.scripts.push_back(path);
    }
    return report;
}

Result<std::vector<DelinkModuleCheck>> check_delink(const DelinkOptions& options) {
    struct WorkDir {
        std::filesystem::path path;
        ~WorkDir() {
            std::error_code error;
            std::filesystem::remove_all(path, error);
        }
    };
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
    work.path = std::filesystem::temp_directory_path() / ("psd-delink-check-" + work_name);
    std::error_code error;
    std::filesystem::remove_all(work.path, error);
    std::filesystem::create_directories(work.path, error);
    if (error) {
        return Error{"could not create a directory for the linker"};
    }

    auto staged = options;
    staged.output = work.path;
    const auto report = delink(staged);
    if (!report) {
        return report.error();
    }

    std::vector<DelinkModuleCheck> checks;
    checks.reserve(staged.modules.size());
    for (const auto& spec : staged.modules) {
        auto image = load_image(spec);
        if (!image) {
            return image.error();
        }
        auto sections = parse_delinks(spec.delinks);
        if (!sections) {
            return sections.error();
        }
        auto linked = link_psyq_script(work.path / (spec.name + ".lnk"));
        if (!linked) {
            if (linked.message().find("was not found") != std::string::npos) {
                return linked.error();
            }
            return Error{spec.name + ": " + linked.message()};
        }
        checks.push_back(compare_linked(spec.name, linked.value(), image.value(), sections.value()));
    }
    return checks;
}

}  // namespace psd
