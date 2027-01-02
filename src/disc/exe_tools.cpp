#include "psd/exe_tools.hpp"

#include "psd/exe_settle.hpp"
#include "psd/psx_exe.hpp"
#include "psd/psyq_obj.hpp"
#include "psd/util.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace psd {
namespace {

using Json = nlohmann::json;

std::string lower_copy(std::string_view text) {
    std::string out(text);
    for (auto& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

std::string forward_slashes(std::string text) {
    for (auto& ch : text) {
        if (ch == '\\') {
            ch = '/';
        }
    }
    return text;
}

Result<std::string> read_text(const std::filesystem::path& path) {
    auto bytes = read_binary_file(path);
    if (!bytes) {
        return bytes.error();
    }
    return std::string(bytes.value().begin(), bytes.value().end());
}

Result<void> write_text(const std::filesystem::path& path, std::string_view text) {
    return write_binary_file(
        path, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos < text.size()) {
        auto end = text.find('\n', pos);
        if (end == std::string_view::npos) {
            end = text.size();
        }
        auto line = text.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1U);
        }
        lines.emplace_back(line);
        pos = end < text.size() ? end + 1U : text.size();
    }
    return lines;
}

std::string join_lines(const std::vector<std::string>& lines) {
    std::string out;
    for (const auto& line : lines) {
        out += line;
        out.push_back('\n');
    }
    return out;
}

std::filesystem::path make_absolute_clean(const std::filesystem::path& path) {
    std::error_code ec;
    const auto abs = std::filesystem::weakly_canonical(path, ec);
    if (!ec) {
        return abs;
    }
    const auto fallback = std::filesystem::absolute(path, ec);
    return ec ? path : fallback;
}

std::string object_rel_key(std::string_view delink) {
    auto key = forward_slashes(std::string(delink));
    while (key.rfind("./", 0) == 0) {
        key.erase(0, 2U);
    }
    const auto lower = lower_copy(key);
    if (lower.size() >= 4U && lower.substr(lower.size() - 4U) == ".obj") {
        return key;
    }
    if (lower.size() >= 2U && lower.substr(lower.size() - 2U) == ".c") {
        return key.substr(0, key.size() - 2U) + ".obj";
    }
    return key + ".obj";
}

std::filesystem::path join_relative(const std::filesystem::path& base, std::string_view relative) {
    auto out = base;
    std::size_t pos = 0;
    while (pos < relative.size()) {
        auto slash = relative.find('/', pos);
        if (slash == std::string_view::npos) {
            slash = relative.size();
        }
        if (slash > pos) {
            out /= path_from_utf8(relative.substr(pos, slash - pos));
        }
        pos = slash < relative.size() ? slash + 1U : relative.size();
    }
    return out;
}

std::string inherit_str(const std::string& a, const std::string& b, const std::string& c) {
    if (!a.empty()) {
        return a;
    }
    if (!b.empty()) {
        return b;
    }
    return c;
}

struct TempDir {
    std::filesystem::path path;
    TempDir() = default;
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    TempDir(TempDir&& other) noexcept : path(std::move(other.path)) { other.path.clear(); }
    TempDir& operator=(TempDir&& other) noexcept {
        if (this != &other) {
            cleanup();
            path = std::move(other.path);
            other.path.clear();
        }
        return *this;
    }
    ~TempDir() { cleanup(); }
    void cleanup() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
};

TempDir make_temp_dir(const char* prefix) {
    static std::atomic<unsigned> counter{0};
    std::error_code ec;
    const auto base = std::filesystem::temp_directory_path(ec);
    const auto root = ec ? std::filesystem::current_path() : base;
#ifdef _WIN32
    const auto pid = static_cast<unsigned>(_getpid());
#else
    const auto pid = static_cast<unsigned>(getpid());
#endif
    TempDir dir;
    for (int attempt = 0; attempt < 100; ++attempt) {
        const auto id = counter.fetch_add(1U);
        const auto candidate = root / (std::string(prefix) + std::to_string(pid) + "-" + std::to_string(id));
        if (std::filesystem::create_directory(candidate, ec) && !ec) {
            dir.path = candidate;
            return dir;
        }
    }
    return dir;
}

bool newer_than(const std::filesystem::path& path, const std::filesystem::file_time_type& ref) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
        return false;
    }
    const auto mtime = std::filesystem::last_write_time(path, ec);
    return !ec && mtime > ref;
}

bool needs_delink(const BuildManifest& manifest, const std::filesystem::path& manifest_path,
                  const std::filesystem::path& delink_obj) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(delink_obj, ec)) {
        return true;
    }
    const auto obj_time = std::filesystem::last_write_time(delink_obj, ec);
    if (ec) {
        return true;
    }
    if (newer_than(manifest_path, obj_time)) {
        return true;
    }
    for (const auto& mod : manifest.modules) {
        if (newer_than(mod.spec.delinks, obj_time) || newer_than(mod.spec.symbols, obj_time) ||
            newer_than(mod.spec.relocs, obj_time)) {
            return true;
        }
    }
    return false;
}

std::string relative_source_display(const std::filesystem::path& base, const std::filesystem::path& path) {
    std::error_code ec;
    const auto rel = std::filesystem::relative(path, base, ec);
    if (!ec && !rel.empty()) {
        return forward_slashes(path_to_utf8(rel));
    }
    return forward_slashes(path_to_utf8(path));
}

struct FunctionEntry {
    std::uint32_t addr = 0;
    std::uint32_t size = 0;
    std::string name;
};

Result<std::vector<FunctionEntry>> load_functions_file(const std::filesystem::path& path) {
    const auto text = read_text(path);
    if (!text) {
        return text.error();
    }
    std::vector<FunctionEntry> out;
    for (const auto& line : split_lines(text.value())) {
        std::istringstream iss(line);
        std::string addr_s;
        std::string size_s;
        std::string name;
        if (!(iss >> addr_s >> size_s >> name)) {
            continue;
        }
        try {
            FunctionEntry entry;
            entry.addr = static_cast<std::uint32_t>(std::stoul(addr_s, nullptr, 16));
            entry.size = static_cast<std::uint32_t>(std::stoul(size_s, nullptr, 16));
            entry.name = std::move(name);
            out.push_back(std::move(entry));
        } catch (...) {
            continue;
        }
    }
    std::sort(out.begin(), out.end(), [](const FunctionEntry& a, const FunctionEntry& b) { return a.addr < b.addr; });
    return out;
}

struct SectionSpan {
    std::string name;
    std::uint32_t start = 0;
    std::uint32_t end = 0;
    std::string raw_line;
};

struct DelinkSlice {
    std::string name;
    std::vector<SectionSpan> secs;
    std::uint32_t text_start = 0xFFFFFFFFU;
    std::uint32_t text_end = 0U;
    bool has_text = false;
};

struct ParsedDelinks {
    std::vector<std::string> header;
    std::map<std::string, std::pair<std::uint32_t, std::uint32_t>> sections;
    std::vector<DelinkSlice> slices;
};

Result<ParsedDelinks> parse_delinks_file(const std::filesystem::path& path) {
    const auto text = read_text(path);
    if (!text) {
        return text.error();
    }
    static const std::regex sec_re(R"(^(\.\w+)\s+start:0x([0-9A-Fa-f]+)\s+end:0x([0-9A-Fa-f]+)\b)");
    static const std::regex hdr_re(R"(^(\S+):\s*$)");
    static const std::regex sub_re(R"(^\s+(\.\w+)\s+start:0x([0-9A-Fa-f]+)\s+end:0x([0-9A-Fa-f]+)\b)");

    ParsedDelinks out;
    const auto lines = split_lines(text.value());
    std::size_t i = 0;
    while (i < lines.size()) {
        std::smatch m;
        if (out.slices.empty() && std::regex_search(lines[i], m, sec_re)) {
            out.header.push_back(lines[i]);
            const auto start = static_cast<std::uint32_t>(std::stoul(m[2].str(), nullptr, 16));
            const auto end = static_cast<std::uint32_t>(std::stoul(m[3].str(), nullptr, 16));
            out.sections[m[1].str()] = {start, end};
            ++i;
            continue;
        }
        if (std::regex_match(lines[i], m, hdr_re)) {
            DelinkSlice sl;
            sl.name = m[1].str();
            ++i;
            while (i < lines.size() && (!lines[i].empty() && (lines[i][0] == ' ' || lines[i][0] == '\t'))) {
                SectionSpan sp;
                sp.raw_line = lines[i];
                std::smatch ms;
                if (std::regex_search(lines[i], ms, sub_re)) {
                    sp.name = ms[1].str();
                    sp.start = static_cast<std::uint32_t>(std::stoul(ms[2].str(), nullptr, 16));
                    sp.end = static_cast<std::uint32_t>(std::stoul(ms[3].str(), nullptr, 16));
                    if (sp.name == ".text") {
                        sl.has_text = true;
                        sl.text_start = std::min(sl.text_start, sp.start);
                        sl.text_end = std::max(sl.text_end, sp.end);
                    }
                }
                sl.secs.push_back(std::move(sp));
                ++i;
            }
            out.slices.push_back(std::move(sl));
            continue;
        }
        if (out.slices.empty()) {
            out.header.push_back(lines[i]);
        }
        ++i;
    }
    return out;
}

std::string render_delinks(const ParsedDelinks& parsed) {
    std::vector<std::string> lines = parsed.header;
    for (const auto& sl : parsed.slices) {
        lines.push_back(sl.name + ":");
        for (const auto& sec : sl.secs) {
            lines.push_back(sec.raw_line);
        }
    }
    return join_lines(lines);
}

std::optional<std::uint32_t> extract_line_addr(std::string_view line, bool is_reloc);

std::map<std::uint32_t, std::string> parse_symbol_addrs(const std::filesystem::path& path) {
    std::map<std::uint32_t, std::string> out;
    const auto text = read_text(path);
    if (!text) {
        return out;
    }
    for (const auto& line : split_lines(text.value())) {
        const auto trimmed = trim_copy(line);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }
        const auto sp = trimmed.find_first_of(" \t");
        if (sp == std::string::npos) {
            continue;
        }
        const auto addr = extract_line_addr(trimmed, false);
        if (addr) {
            out[*addr] = trimmed.substr(0, sp);
        }
    }
    return out;
}

std::set<std::uint32_t> parse_reloc_froms(const std::filesystem::path& path) {
    std::set<std::uint32_t> out;
    const auto text = read_text(path);
    if (!text) {
        return out;
    }
    for (const auto& line : split_lines(text.value())) {
        const auto trimmed = trim_copy(line);
        if (trimmed.rfind("from:0x", 0) == 0) {
            if (const auto addr = extract_line_addr(trimmed, true)) {
                out.insert(*addr);
            }
        }
    }
    return out;
}

std::int32_t sign_extend_16(std::uint32_t imm) {
    const auto v = static_cast<std::uint16_t>(imm & 0xFFFFU);
    return static_cast<std::int32_t>(static_cast<std::int16_t>(v));
}

struct ScannedReloc {
    std::uint32_t from = 0;
    std::string kind;
    std::uint32_t to = 0;
    std::string module;
    std::uint32_t addend = 0;
};

std::string reloc_line(const ScannedReloc& r) {
    const auto add = r.addend != 0U ? fmt::format(" add:0x{:X}", r.addend) : std::string{};
    return fmt::format("from:0x{:08X} kind:{} to:0x{:08X}{} module:{}", r.from, r.kind, r.to, add, r.module);
}

std::uint32_t add_signed(std::uint32_t base, std::uint32_t imm) {
    return base + static_cast<std::uint32_t>(sign_extend_16(imm));
}

struct LoadedModuleImage {
    std::uint32_t base = 0;
    std::vector<std::uint8_t> bytes;
    std::optional<std::uint32_t> gp;
    bool is_overlay = false;

    bool has_word(std::uint32_t addr) const {
        return addr >= base && static_cast<std::uint64_t>(addr - base) + 4U <= bytes.size();
    }
    std::uint32_t word(std::uint32_t addr) const {
        const auto off = static_cast<std::size_t>(addr - base);
        return static_cast<std::uint32_t>(bytes[off]) | (static_cast<std::uint32_t>(bytes[off + 1U]) << 8U) |
               (static_cast<std::uint32_t>(bytes[off + 2U]) << 16U) |
               (static_cast<std::uint32_t>(bytes[off + 3U]) << 24U);
    }
};

using SectionMap = std::map<std::string, std::pair<std::uint32_t, std::uint32_t>>;

bool in_sections(const SectionMap& secs, std::uint32_t addr) {
    return std::any_of(secs.begin(), secs.end(),
                       [addr](const auto& s) { return addr >= s.second.first && addr < s.second.second; });
}

Result<LoadedModuleImage> load_module_image(const DelinkModuleSpec& spec) {
    const auto raw = read_binary_file(spec.binary);
    if (!raw) {
        return raw.error();
    }
    LoadedModuleImage out;
    out.gp = spec.gp;
    if (raw.value().size() >= 8U && std::memcmp(raw.value().data(), "PS-X EXE", 8U) == 0) {
        const auto hdr = parse_psx_exe_header(raw.value());
        if (!hdr) {
            return hdr.error();
        }
        out.base = spec.base.value_or(hdr.value().load_addr);
        if (!out.gp && hdr.value().initial_gp != 0U) {
            out.gp = hdr.value().initial_gp;
        }
        const auto start = raw.value().begin() + static_cast<std::ptrdiff_t>(0x800U);
        out.bytes.assign(start, start + static_cast<std::ptrdiff_t>(hdr.value().text_size));
        out.is_overlay = false;
        return out;
    }
    if (!spec.base) {
        return Error{"raw module '" + spec.name + "' is missing base address in manifest"};
    }
    out.base = spec.base.value();
    out.bytes = raw.value();
    out.is_overlay = true;
    return out;
}

void scan_mips_relocs(const LoadedModuleImage& image, std::uint32_t start, std::uint32_t end, const std::string& mod_name,
                      const std::map<std::string, std::pair<std::uint32_t, std::uint32_t>>& mod_sections,
                      const std::map<std::string, std::pair<std::uint32_t, std::uint32_t>>& slus_sections,
                      const std::string& slus_name, std::vector<ScannedReloc>& out_relocs,
                      std::set<std::pair<std::uint32_t, std::string>>& out_targets,
                      std::set<std::uint32_t>* out_fixed = nullptr) {
    auto span_bounds = [](const std::map<std::string, std::pair<std::uint32_t, std::uint32_t>>& secs) {
        std::uint32_t lo = 0xFFFFFFFFU;
        std::uint32_t hi = 0U;
        for (const auto& [name, range] : secs) {
            (void)name;
            lo = std::min(lo, range.first);
            hi = std::max(hi, range.second);
        }
        return std::pair<std::uint32_t, std::uint32_t>{lo, hi};
    };
    const auto [mod_lo, mod_hi] = span_bounds(mod_sections);
    const auto [slus_lo, slus_hi] = span_bounds(slus_sections);

    // Addresses between two sections are fixed RAM, which no symbol can name.
    auto classify = [&](std::uint32_t addr) -> std::string {
        if (in_sections(mod_sections, addr)) {
            return mod_name;
        }
        const bool cross = image.is_overlay && !slus_name.empty();
        if (cross && in_sections(slus_sections, addr)) {
            return slus_name;
        }
        if (out_fixed != nullptr &&
            ((addr >= mod_lo && addr < mod_hi) || (cross && addr >= slus_lo && addr < slus_hi))) {
            out_fixed->insert(addr);
        }
        return {};
    };

    std::map<std::uint32_t, std::pair<std::uint32_t, std::uint32_t>> pending_lui;
    std::set<std::pair<std::uint32_t, std::string>> seen;
    auto push_reloc = [&](std::uint32_t from, std::string kind, std::uint32_t to, const std::string& tmod) {
        if (seen.insert({from, kind}).second) {
            out_relocs.push_back(ScannedReloc{from, std::move(kind), to, tmod, 0U});
        }
    };

    for (std::uint32_t pc = start; pc + 4U <= end; pc += 4U) {
        if (pc < image.base) {
            continue;
        }
        const auto off = static_cast<std::size_t>(pc - image.base);
        if (off + 4U > image.bytes.size()) {
            continue;
        }
        const auto word = static_cast<std::uint32_t>(image.bytes[off]) |
                          (static_cast<std::uint32_t>(image.bytes[off + 1U]) << 8U) |
                          (static_cast<std::uint32_t>(image.bytes[off + 2U]) << 16U) |
                          (static_cast<std::uint32_t>(image.bytes[off + 3U]) << 24U);
        const auto op = (word >> 26U) & 0x3FU;
        const auto rs = (word >> 21U) & 0x1FU;
        const auto rt = (word >> 16U) & 0x1FU;
        const auto rd = (word >> 11U) & 0x1FU;
        const auto imm = word & 0xFFFFU;

        if (op == 2U || op == 3U) {
            const auto target = (pc & 0xF0000000U) | ((word & 0x03FFFFFFU) << 2U);
            const auto tmod = classify(target);
            if (!tmod.empty()) {
                // The assembler relocates every j, including jumps inside one function.
                push_reloc(pc, "jump", target, tmod);
                if (!(op == 2U && target >= start && target < end)) {
                    out_targets.insert({target, tmod});
                }
            }
            pending_lui.clear();
            continue;
        }
        if (op == 15U) {
            pending_lui[rt] = {pc, imm};
            continue;
        }
        const bool is_mem_or_addiu = (op == 9U) || (op >= 32U && op <= 37U) || (op >= 40U && op <= 43U);
        if (rs == 28U && image.gp.has_value() && is_mem_or_addiu) {
            const auto target = static_cast<std::uint32_t>(static_cast<std::int64_t>(image.gp.value()) + sign_extend_16(imm));
            const auto tmod = classify(target);
            if (!tmod.empty()) {
                push_reloc(pc, "gprel", target, tmod);
                out_targets.insert({target, tmod});
            }
        }
        const auto found = pending_lui.find(rs);
        if (found != pending_lui.end() && is_mem_or_addiu) {
            const auto [hi_pc, hi_imm] = found->second;
            const auto target = static_cast<std::uint32_t>(static_cast<std::int64_t>(hi_imm << 16U) + sign_extend_16(imm));
            const auto tmod = classify(target);
            if (!tmod.empty()) {
                push_reloc(hi_pc, "hi", target, tmod);
                push_reloc(pc, "lo", target, tmod);
                out_targets.insert({target, tmod});
            }
            if (op == 9U && rt == rs) {
                pending_lui.erase(rs);
            } else if (op != 9U) {
                pending_lui.erase(rt);
            }
            continue;
        }
        if (op == 0U) {
            const auto funct = word & 0x3FU;
            if ((funct == 0x20U || funct == 0x21U) && rd != 0U) {
                // Preserve pending lui across indexed global array addressing: lui $at, hi; addu $at, $at, $idx; lw $v0, lo($at)
                const auto it_rs = pending_lui.find(rs);
                const auto it_rt = pending_lui.find(rt);
                if (it_rs != pending_lui.end() && it_rt == pending_lui.end()) {
                    pending_lui[rd] = it_rs->second;
                } else if (it_rt != pending_lui.end() && it_rs == pending_lui.end()) {
                    pending_lui[rd] = it_rt->second;
                } else {
                    pending_lui.erase(rd);
                }
            } else if (rd != 0U) {
                pending_lui.erase(rd);
            }
            if (funct == 8U || funct == 9U) {
                pending_lui.clear();
            }
        } else if (op == 1U || (op >= 4U && op <= 7U)) {
            pending_lui.clear();
        } else if (!(op == 40U || op == 41U || op == 42U || op == 43U || op == 46U)) {
            if (rt != 0U) {
                pending_lui.erase(rt);
            }
        }
    }
}

std::uint32_t op_of(std::uint32_t w) { return w >> 26U; }
std::uint32_t rs_of(std::uint32_t w) { return (w >> 21U) & 0x1FU; }
std::uint32_t rt_of(std::uint32_t w) { return (w >> 16U) & 0x1FU; }
std::uint32_t rd_of(std::uint32_t w) { return (w >> 11U) & 0x1FU; }
bool is_special(std::uint32_t w, std::uint32_t funct) { return op_of(w) == 0U && (w & 0x3FU) == funct; }

// The register an instruction writes, or 0.
std::uint32_t written_reg(std::uint32_t w) {
    const auto op = op_of(w);
    if (op == 0U) {
        switch (w & 0x3FU) {
        case 0x08U: case 0x0CU: case 0x0DU: case 0x11U: case 0x13U:
        case 0x18U: case 0x19U: case 0x1AU: case 0x1BU:
            return 0U;
        default:
            return rd_of(w);
        }
    }
    if (op == 3U) {
        return 31U;
    }
    if (op <= 7U || (op >= 0x28U && op <= 0x2EU) || op >= 0x30U) {
        return 0U;
    }
    if (op >= 0x10U && op <= 0x13U) {
        return rs_of(w) == 0U || rs_of(w) == 2U ? rt_of(w) : 0U;
    }
    return rt_of(w);
}

struct JumpTable {
    std::uint32_t func = 0;
    std::uint32_t jump = 0;
    std::uint32_t base = 0;
    std::uint32_t hi = 0;
    std::uint32_t lo = 0;
    // False when no bounds check gave the size; entries then run as far as they fit.
    bool bounded = false;
    std::vector<std::uint32_t> entries;

    std::uint32_t end() const { return base + static_cast<std::uint32_t>(entries.size()) * 4U; }
};

constexpr std::size_t kNoInsn = static_cast<std::size_t>(-1);

// Finds the switch tables GCC emits: sltiu, beq, sll by 2, lui, addu, lw, jr.
// The table address may also be loaded into a saved register before a loop.
std::vector<JumpTable> find_jump_tables(const LoadedModuleImage& image, const FunctionEntry& f,
                                        const std::vector<ProtectedRange>& guarded) {
    std::vector<JumpTable> out;
    const std::uint32_t fend = f.addr + f.size;
    std::vector<std::uint32_t> ws;
    for (std::uint32_t pc = f.addr; pc + 4U <= fend && image.has_word(pc); pc += 4U) {
        ws.push_back(image.word(pc));
    }
    const auto pc_of = [&](std::size_t i) { return f.addr + static_cast<std::uint32_t>(i) * 4U; };
    constexpr std::size_t kNear = 48U;

    const auto def_of = [&](std::size_t i, std::uint32_t reg) -> std::size_t {
        if (reg == 0U) {
            return kNoInsn;
        }
        const bool saved = (reg >= 16U && reg <= 23U) || reg == 30U;
        for (std::size_t j = i; j-- > 0U;) {
            if (!saved && i - j > kNear) {
                break;
            }
            if (written_reg(ws[j]) == reg) {
                return j;
            }
        }
        return kNoInsn;
    };

    struct Address {
        std::uint32_t value = 0;
        std::size_t hi = kNoInsn;
        std::size_t lo = kNoInsn;
        std::size_t add = kNoInsn;
        std::uint32_t index = 0;
    };
    const auto resolve = [&](const auto& self, std::size_t i, std::uint32_t reg, int depth) -> std::optional<Address> {
        const auto j = def_of(i, reg);
        if (j == kNoInsn || depth > 6) {
            return std::nullopt;
        }
        const auto w = ws[j];
        if (op_of(w) == 15U) {
            Address a;
            a.value = (w & 0xFFFFU) << 16U;
            a.hi = j;
            return a;
        }
        if (op_of(w) == 9U) {
            auto a = self(self, j, rs_of(w), depth + 1);
            if (!a || a->lo != kNoInsn) {
                return std::nullopt;
            }
            a->value = add_signed(a->value, w);
            a->lo = j;
            return a;
        }
        if (is_special(w, 0x21U)) {
            auto left = self(self, j, rs_of(w), depth + 1);
            auto right = self(self, j, rt_of(w), depth + 1);
            if (left.has_value() == right.has_value()) {
                return std::nullopt;
            }
            Address a = left ? *left : *right;
            const auto other = left ? rt_of(w) : rs_of(w);
            if (other != 0U) {
                if (a.add != kNoInsn) {
                    return std::nullopt;
                }
                a.add = j;
                a.index = other;
            }
            return a;
        }
        return std::nullopt;
    };

    const auto entry_at = [&](std::uint32_t addr) -> std::optional<std::uint32_t> {
        if (!image.has_word(addr) || find_protected_range(guarded, addr, addr + 4U) != nullptr) {
            return std::nullopt;
        }
        const auto w = image.word(addr);
        if ((w & 3U) != 0U || w < f.addr || w >= fend) {
            return std::nullopt;
        }
        return w;
    };

    for (std::size_t i = 0; i < ws.size(); ++i) {
        if (!is_special(ws[i], 8U) || rs_of(ws[i]) == 31U) {
            continue;
        }
        const auto load = def_of(i, rs_of(ws[i]));
        if (load == kNoInsn || op_of(ws[load]) != 0x23U) {
            continue;
        }
        auto a = resolve(resolve, load, rs_of(ws[load]), 0);
        if (!a || a->add == kNoInsn) {
            continue;
        }
        if (a->lo == kNoInsn) {
            a->value = add_signed(a->value, ws[load]);
            a->lo = load;
        } else if ((ws[load] & 0xFFFFU) != 0U) {
            continue;
        }
        if ((a->value & 3U) != 0U || !entry_at(a->value)) {
            continue;
        }

        std::uint32_t source = 0;
        const auto shift = def_of(a->add, a->index);
        if (shift != kNoInsn && is_special(ws[shift], 0U) && ((ws[shift] >> 6U) & 0x1FU) == 2U) {
            source = rt_of(ws[shift]);
        }
        std::uint32_t count = 0;
        for (const bool exact : {true, false}) {
            for (std::size_t j = i; j-- > 0U && i - j <= kNear;) {
                if (op_of(ws[j]) == 11U && (!exact || (source != 0U && rs_of(ws[j]) == source))) {
                    count = ws[j] & 0xFFFFU;
                    break;
                }
            }
            if (count != 0U) {
                break;
            }
        }

        JumpTable t;
        t.func = f.addr;
        t.jump = pc_of(i);
        t.base = a->value;
        t.hi = pc_of(a->hi);
        t.lo = pc_of(a->lo);
        t.bounded = count != 0U;
        const std::uint32_t limit = t.bounded ? count : 1024U;
        for (std::uint32_t k = 0; k < limit; ++k) {
            const auto e = entry_at(t.base + k * 4U);
            if (!e) {
                break;
            }
            t.entries.push_back(*e);
        }
        if (t.bounded ? t.entries.size() != count : t.entries.size() < 3U) {
            continue;
        }
        const bool seen = std::any_of(out.begin(), out.end(), [&](const JumpTable& o) { return o.base == t.base; });
        if (!seen) {
            out.push_back(std::move(t));
        }
    }
    return out;
}

// GCC aligns each jump table to 8 bytes from the start of the file's .rodata.
std::uint32_t next_table_addr(std::uint32_t start, std::uint32_t end) {
    return start + ((end - start + 7U) & ~7U);
}

bool zero_filled(const LoadedModuleImage& image, std::uint32_t start, std::uint32_t end) {
    for (std::uint32_t a = start; a < end; a += 4U) {
        if (!image.has_word(a) || image.word(a) != 0U) {
            return false;
        }
    }
    return true;
}

// Whether tables laid out one after another fit a .rodata range starting at `start`.
bool tables_follow(const LoadedModuleImage& image, std::uint32_t start, std::uint32_t end,
                   const std::vector<JumpTable>& tables) {
    for (const auto& t : tables) {
        if (end < start || t.base != next_table_addr(start, end) || !zero_filled(image, end, t.base)) {
            return false;
        }
        end = t.end();
    }
    return true;
}

// The name of the module's read-only data section, or empty.
std::string rodata_name(const ParsedDelinks& parsed) {
    for (const auto& line : parsed.header) {
        std::istringstream iss(line);
        std::string name;
        iss >> name;
        for (std::string tok; iss >> tok;) {
            if (tok == "kind:rodata" && parsed.sections.count(name) != 0U) {
                return name;
            }
        }
    }
    return {};
}

const SectionSpan* find_span(const DelinkSlice& sl, const std::string& name) {
    for (const auto& sp : sl.secs) {
        if (!name.empty() && sp.name == name) {
            return &sp;
        }
    }
    return nullptr;
}

void set_rodata_span(DelinkSlice& sl, const std::string& name, std::uint32_t start, std::uint32_t end) {
    SectionSpan span{name, start, end, fmt::format("    {} start:0x{:08X} end:0x{:08X}", name, start, end)};
    for (auto& sp : sl.secs) {
        if (sp.name == name) {
            sp = std::move(span);
            return;
        }
    }
    sl.secs.insert(sl.secs.begin(), std::move(span));
}

// Joins two .rodata ranges of one file. `later` holds the tables inside the
// second range, which must stay aligned when measured from the first.
std::optional<std::pair<std::uint32_t, std::uint32_t>> join_rodata(const LoadedModuleImage& image,
                                                                   std::pair<std::uint32_t, std::uint32_t> first,
                                                                   std::pair<std::uint32_t, std::uint32_t> second,
                                                                   const std::vector<JumpTable>& later) {
    if (second.first < first.second) {
        return std::nullopt;
    }
    const bool leads = !later.empty() && later.front().base == second.first;
    const auto want = leads ? next_table_addr(first.first, first.second) : first.second;
    if (second.first != want || !zero_filled(image, first.second, second.first)) {
        return std::nullopt;
    }
    for (const auto& t : later) {
        if (((t.base - first.first) & 7U) != 0U) {
            return std::nullopt;
        }
    }
    return std::pair<std::uint32_t, std::uint32_t>{first.first, second.second};
}

// Explicit sizes of data symbols, from kind:data(word[N]) and similar.
std::map<std::uint32_t, std::uint32_t> parse_data_sizes(const std::filesystem::path& path) {
    std::map<std::uint32_t, std::uint32_t> out;
    const auto text = read_text(path);
    if (!text) {
        return out;
    }
    static const std::regex re(R"(kind:data\((byte|short|word)(?:\[(0[xX][0-9A-Fa-f]+|[0-9]+)\])?\))");
    for (const auto& line : split_lines(text.value())) {
        std::smatch m;
        if (line.find("kind:data(") == std::string::npos || !std::regex_search(line, m, re)) {
            continue;
        }
        const auto addr = extract_line_addr(line, false);
        if (!addr) {
            continue;
        }
        const std::uint32_t unit = m[1] == "word" ? 4U : m[1] == "short" ? 2U : 1U;
        try {
            const auto count = m[2].matched ? static_cast<std::uint32_t>(std::stoul(m[2].str(), nullptr, 0)) : 1U;
            out[*addr] = std::max(out[*addr], unit * count);
        } catch (...) {
        }
    }
    return out;
}

bool module_matches(const BuildModule& m, std::string_view query) {
    if (iequals(m.spec.name, query)) {
        return true;
    }
    const auto bin_name = path_to_utf8(m.spec.binary.filename());
    return iequals(bin_name, query);
}

std::optional<std::uint32_t> extract_line_addr(std::string_view line, bool is_reloc) {
    const std::string_view tag = is_reloc ? "from:0x" : "addr:0x";
    const auto pos = line.find(tag);
    if (pos == std::string_view::npos) {
        return std::nullopt;
    }
    const auto hex_start = pos + tag.size();
    std::size_t hex_end = hex_start;
    while (hex_end < line.size() && std::isxdigit(static_cast<unsigned char>(line[hex_end])) != 0) {
        ++hex_end;
    }
    if (hex_end == hex_start) {
        return std::nullopt;
    }
    try {
        return static_cast<std::uint32_t>(std::stoul(std::string(line.substr(hex_start, hex_end - hex_start)), nullptr, 16));
    } catch (...) {
        return std::nullopt;
    }
}

Result<void> insert_sorted_lines_by_addr(const std::filesystem::path& path, const std::vector<std::string>& new_lines,
                                         bool is_reloc) {
    if (new_lines.empty()) {
        return {};
    }
    std::vector<std::string> lines;
    std::error_code ec;
    if (std::filesystem::is_regular_file(path, ec)) {
        const auto existing = read_text(path);
        if (!existing) {
            return existing.error();
        }
        lines = split_lines(existing.value());
    }

    std::set<std::uint32_t> existing_addrs;
    for (const auto& l : lines) {
        if (const auto a = extract_line_addr(l, is_reloc)) {
            existing_addrs.insert(*a);
        }
    }

    std::vector<std::pair<std::uint32_t, std::string>> to_insert;
    for (const auto& l : new_lines) {
        const auto a = extract_line_addr(l, is_reloc);
        if (a) {
            if (!existing_addrs.insert(*a).second) {
                continue;
            }
            to_insert.emplace_back(*a, l);
        } else {
            to_insert.emplace_back(0xFFFFFFFFU, l);
        }
    }
    if (to_insert.empty()) {
        return {};
    }
    std::stable_sort(to_insert.begin(), to_insert.end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });

    for (const auto& [addr, line] : to_insert) {
        std::size_t insert_at = lines.size();
        bool found_greater = false;
        std::size_t last_addressed = lines.size();
        for (std::size_t i = 0; i < lines.size(); ++i) {
            if (const auto cur = extract_line_addr(lines[i], is_reloc)) {
                last_addressed = i;
                if (*cur > addr) {
                    insert_at = i;
                    found_greater = true;
                    break;
                }
            }
        }
        if (!found_greater && last_addressed < lines.size()) {
            insert_at = last_addressed + 1U;
        }
        lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(insert_at), line);
    }

    return write_text(path, join_lines(lines));
}

std::optional<std::uint32_t> extract_source_addr_hint(std::string_view src_path, const ParsedDelinks& delinks) {
    const auto wanted = lower_copy(forward_slashes(std::string(src_path)));
    for (const auto& sl : delinks.slices) {
        if (sl.has_text && lower_copy(forward_slashes(sl.name)) == wanted) {
            return sl.text_start;
        }
    }
    static const std::regex addr_re(R"(_([0-9A-Fa-f]{8})\.c$)");
    std::smatch m;
    const std::string s(src_path);
    if (std::regex_search(s, m, addr_re)) {
        try {
            return static_cast<std::uint32_t>(std::stoul(m[1].str(), nullptr, 16));
        } catch (...) {
        }
    }
    return std::nullopt;
}

std::optional<std::string> insert_source_into_manifest_text(std::string_view manifest_text, std::string_view module_name,
                                                            std::string_view source_file, std::string_view optimize,
                                                            std::string_view small_data, std::uint32_t slice_start,
                                                            const ParsedDelinks& delinks) {
    const bool has_crlf = manifest_text.find("\r\n") != std::string_view::npos;
    auto lines = split_lines(manifest_text);

    // Find the module object matching "name": "<module_name>"
    const std::string name_needle = "\"" + lower_copy(module_name) + "\"";
    std::size_t mod_line = lines.size();
    for (std::size_t i = 0; i < lines.size(); ++i) {
        const auto low = lower_copy(lines[i]);
        if (low.find("\"name\"") != std::string::npos && low.find(name_needle) != std::string::npos) {
            mod_line = i;
            break;
        }
    }
    if (mod_line == lines.size()) {
        return std::nullopt;
    }

    // Locate "sources": [ ... ] inside that module before the next module's "name"
    std::size_t sources_open = lines.size();
    for (std::size_t i = mod_line + 1U; i < lines.size(); ++i) {
        const auto low = lower_copy(lines[i]);
        if (low.find("\"name\"") != std::string::npos) {
            break;
        }
        if (low.find("\"sources\"") != std::string::npos && lines[i].find('[') != std::string::npos) {
            sources_open = i;
            break;
        }
    }
    if (sources_open == lines.size()) {
        return std::nullopt;
    }

    auto leading_spaces = [](std::string_view s) {
        std::size_t n = 0;
        while (n < s.size() && (s[n] == ' ' || s[n] == '\t')) {
            ++n;
        }
        return std::string(s.substr(0, n));
    };

    const std::string src_indent = leading_spaces(lines[sources_open]);
    const std::string unit_indent = src_indent.size() >= 2U ? std::string(src_indent.size() / 2U, ' ') : std::string("  ");
    const bool use_inline_empty = lines[sources_open].find(']') != std::string::npos;

    auto format_entry = [&](const std::string& indent) -> std::vector<std::string> {
        if (optimize.empty() && small_data.empty()) {
            return {indent + "\"" + std::string(source_file) + "\""};
        }
        std::vector<std::string> out;
        out.push_back(indent + "{");
        const std::string inner = indent + unit_indent;
        out.push_back(inner + "\"file\": \"" + std::string(source_file) + "\",");
        if (!optimize.empty()) {
            out.push_back(inner + "\"optimize\": \"" + std::string(optimize) + "\"" + (small_data.empty() ? "" : ","));
        }
        if (!small_data.empty()) {
            out.push_back(inner + "\"small_data\": \"" + std::string(small_data) + "\"");
        }
        out.push_back(indent + "}");
        return out;
    };

    auto join_preserved = [&](const std::vector<std::string>& out_lines) {
        const std::string eol = has_crlf ? "\r\n" : "\n";
        std::string out;
        for (const auto& l : out_lines) {
            out += l;
            out += eol;
        }
        return out;
    };

    if (use_inline_empty) {
        // Handle single-line "sources": [] or "sources": ["a.c"]
        const auto lbrack = lines[sources_open].find('[');
        const auto rbrack = lines[sources_open].rfind(']');
        if (lbrack == std::string::npos || rbrack == std::string::npos || rbrack <= lbrack) {
            return std::nullopt;
        }
        const auto inside = trim_copy(lines[sources_open].substr(lbrack + 1U, rbrack - lbrack - 1U));
        if (!inside.empty()) {
            return std::nullopt;
        }
        const auto trailing = lines[sources_open].substr(rbrack + 1U);
        const std::string entry_indent = src_indent + (src_indent.size() >= 4U ? "    " : "  ");
        std::vector<std::string> replacement;
        replacement.push_back(lines[sources_open].substr(0, lbrack + 1U));
        for (auto& el : format_entry(entry_indent)) {
            replacement.push_back(std::move(el));
        }
        replacement.push_back(src_indent + "]" + trailing);
        lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(sources_open));
        lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(sources_open), replacement.begin(), replacement.end());
        return join_preserved(lines);
    }

    // Multi-line sources array: find matching closing ']' and parse top-level items
    struct ArrayItem {
        std::size_t start_line = 0;
        std::size_t end_line = 0;
        std::string path;
        std::optional<std::uint32_t> addr;
    };
    std::vector<ArrayItem> items;
    std::size_t sources_close = lines.size();
    int brace_depth = 0;
    std::string entry_indent;
    static const std::regex str_item_re(R"(^\s*\"([^\"]+)\"\s*,?\s*$)");
    static const std::regex obj_file_re(R"(\"file\"\s*:\s*\"([^\"]+)\")");

    std::size_t i = sources_open + 1U;
    while (i < lines.size()) {
        const auto trimmed = trim_copy(lines[i]);
        if (brace_depth == 0 && !trimmed.empty() && trimmed[0] == ']') {
            sources_close = i;
            break;
        }
        if (brace_depth == 0) {
            std::smatch m;
            if (std::regex_match(lines[i], m, str_item_re)) {
                if (entry_indent.empty()) {
                    entry_indent = leading_spaces(lines[i]);
                }
                ArrayItem item;
                item.start_line = i;
                item.end_line = i;
                item.path = m[1].str();
                item.addr = extract_source_addr_hint(item.path, delinks);
                items.push_back(std::move(item));
                ++i;
                continue;
            }
            if (!trimmed.empty() && trimmed[0] == '{') {
                if (entry_indent.empty()) {
                    entry_indent = leading_spaces(lines[i]);
                }
                ArrayItem item;
                item.start_line = i;
                int d = 0;
                for (; i < lines.size(); ++i) {
                    for (char ch : lines[i]) {
                        if (ch == '{') {
                            ++d;
                        } else if (ch == '}') {
                            --d;
                        }
                    }
                    std::smatch mf;
                    if (item.path.empty() && std::regex_search(lines[i], mf, obj_file_re)) {
                        item.path = mf[1].str();
                    }
                    if (d <= 0) {
                        item.end_line = i;
                        break;
                    }
                }
                item.addr = extract_source_addr_hint(item.path, delinks);
                items.push_back(std::move(item));
                ++i;
                continue;
            }
        }
        ++i;
    }
    if (sources_close == lines.size()) {
        return std::nullopt;
    }
    if (entry_indent.empty()) {
        entry_indent = src_indent + (src_indent.size() >= 4U ? "    " : "  ");
    }

    const auto wanted_lower = lower_copy(forward_slashes(std::string(source_file)));
    for (const auto& item : items) {
        if (lower_copy(forward_slashes(item.path)) == wanted_lower) {
            return std::string(manifest_text);
        }
    }

    std::size_t insert_idx = items.size();
    for (std::size_t k = 0; k < items.size(); ++k) {
        if (items[k].addr.has_value() && *items[k].addr > slice_start) {
            insert_idx = k;
            break;
        }
    }

    auto entry_lines = format_entry(entry_indent);
    const bool inserting_at_end = (insert_idx == items.size());
    if (!inserting_at_end) {
        entry_lines.back().push_back(',');
        const std::size_t insert_line = items[insert_idx].start_line;
        lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(insert_line), entry_lines.begin(), entry_lines.end());
    } else {
        if (!items.empty()) {
            auto& prev_end = lines[items.back().end_line];
            auto trimmed_end = trim_copy(prev_end);
            if (!trimmed_end.empty() && trimmed_end.back() != ',') {
                prev_end.push_back(',');
            }
        }
        lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(sources_close), entry_lines.begin(), entry_lines.end());
    }
    return join_preserved(lines);
}

using SourceFlagsKey = std::tuple<bool, std::string, std::string, std::string, std::vector<std::string>, std::vector<std::string>>;

SourceFlagsKey find_source_flags(const BuildModule& mod, const std::filesystem::path& manifest_dir, const std::string& slice_name) {
    const auto wanted = lower_copy(forward_slashes(slice_name));
    for (const auto& src : mod.sources) {
        const auto rel = lower_copy(relative_source_display(manifest_dir, src.file));
        const auto delink = lower_copy(forward_slashes(src.delink));
        if (rel == wanted || delink == wanted) {
            std::vector<std::string> incs;
            incs.reserve(src.includes.size());
            for (const auto& inc : src.includes) {
                incs.push_back(path_to_utf8(inc));
            }
            return SourceFlagsKey{true, src.optimize, src.small_data, src.compiler, std::move(incs), src.defines};
        }
    }
    return SourceFlagsKey{false, {}, {}, {}, {}, {}};
}

// Whether adjacent code may be joined automatically into one file.
bool may_auto_merge(const BuildModule& mod, const DelinkSlice& sl, std::uint32_t start, std::uint32_t end) {
    const auto range = find_compiler_range(mod, std::min(sl.text_start, start), std::max(sl.text_end, end));
    return range.ok() && (range.value() == nullptr || range.value()->auto_merge);
}

struct EffectiveSettings {
    std::string compiler;
    std::string optimize;
    std::string small_data;

    std::string text() const {
        return (compiler.empty() ? std::string("default") : compiler) + " " + optimize + " " + small_data;
    }
};

EffectiveSettings effective_settings(const BuildManifest& manifest, const BuildModule& mod, const CompilerRange* range,
                                     const BuildSource& local) {
    const CompilerRange none;
    const auto& r = range != nullptr ? *range : none;
    EffectiveSettings out;
    out.compiler = inherit_str(local.compiler, r.compiler, inherit_str(mod.compiler, manifest.compiler, {}));
    out.optimize = inherit_str(local.optimize, r.optimize, inherit_str(mod.optimize, manifest.optimize, "-O2"));
    out.small_data = inherit_str(local.small_data, r.small_data, inherit_str(mod.small_data, manifest.small_data, "-G8"));
    return out;
}

BuildSource find_source(const BuildModule& mod, const std::filesystem::path& manifest_dir, const std::string& slice_name) {
    const auto wanted = lower_copy(forward_slashes(slice_name));
    for (const auto& src : mod.sources) {
        if (lower_copy(forward_slashes(src.delink)) == wanted ||
            lower_copy(relative_source_display(manifest_dir, src.file)) == wanted) {
            return src;
        }
    }
    return {};
}

// A file merge can join: code, plus at most one .rodata range.
bool is_mergeable_slice(const DelinkSlice& sl, const std::string& ro_name) {
    if (find_span(sl, ".text") == nullptr) {
        return false;
    }
    return sl.secs.size() == 1U || (sl.secs.size() == 2U && find_span(sl, ro_name) != nullptr);
}

// Runs of word relocations inside a .rodata range, which mark its jump tables.
std::vector<JumpTable> configured_tables(const std::set<std::uint32_t>& words, const SectionSpan& span) {
    std::vector<JumpTable> out;
    for (auto it = words.lower_bound(span.start); it != words.end() && *it < span.end; ++it) {
        if (out.empty() || out.back().end() != *it) {
            JumpTable t;
            t.base = *it;
            out.push_back(std::move(t));
        }
        out.back().entries.push_back(0U);
    }
    return out;
}

std::set<std::uint32_t> parse_word_relocs(const std::filesystem::path& path) {
    std::set<std::uint32_t> out;
    const auto text = read_text(path);
    if (!text) {
        return out;
    }
    for (const auto& line : split_lines(text.value())) {
        if (line.find("kind:word") != std::string::npos) {
            if (const auto addr = extract_line_addr(line, true)) {
                out.insert(*addr);
            }
        }
    }
    return out;
}

std::vector<std::string> find_static_collisions(const std::vector<std::filesystem::path>& paths) {
    static const std::regex static_re(R"(^\s*static\s+[^;()]+?\b([A-Za-z_]\w*)\s*(?:\(|=|\[|;))");
    std::map<std::string, std::string> seen;
    std::vector<std::string> collisions;
    for (const auto& p : paths) {
        const auto text = read_text(p);
        if (!text) {
            continue;
        }
        for (const auto& line : split_lines(text.value())) {
            std::smatch m;
            if (std::regex_search(line, m, static_re)) {
                const auto sym = m[1].str();
                const auto fname = path_to_utf8(p.filename());
                const auto it = seen.find(sym);
                if (it != seen.end() && it->second != fname) {
                    collisions.push_back(sym + " (" + it->second + " vs " + fname + ")");
                } else {
                    seen[sym] = fname;
                }
            }
        }
    }
    return collisions;
}

Result<std::string> merge_c_sources(const std::vector<std::filesystem::path>& paths) {
    static const std::regex include_re(R"(^\s*#\s*include\s+[<"][^>"]+[>"]\s*$)");
    std::vector<std::string> includes;
    std::set<std::string> seen_inc;
    std::vector<std::string> bodies;

    for (const auto& p : paths) {
        const auto text = read_text(p);
        if (!text) {
            return text.error();
        }
        const auto lines = split_lines(text.value());
        std::size_t idx = 0;
        while (idx < lines.size()) {
            const auto trimmed = trim_copy(lines[idx]);
            if (trimmed.empty()) {
                ++idx;
                continue;
            }
            if (std::regex_match(lines[idx], include_re)) {
                if (seen_inc.insert(trimmed).second) {
                    includes.push_back(trimmed);
                }
                ++idx;
                continue;
            }
            break;
        }
        std::string body;
        for (std::size_t j = idx; j < lines.size(); ++j) {
            if (!body.empty()) {
                body.push_back('\n');
            }
            body += lines[j];
        }
        const auto trimmed_body = trim_copy(body);
        if (!trimmed_body.empty()) {
            bodies.push_back(trimmed_body);
        }
    }

    std::string out;
    if (!includes.empty()) {
        for (std::size_t i = 0; i < includes.size(); ++i) {
            if (i != 0U) {
                out.push_back('\n');
            }
            out += includes[i];
        }
    }
    for (const auto& body : bodies) {
        if (!out.empty()) {
            out += "\n\n";
        }
        out += body;
    }
    out.push_back('\n');
    return out;
}

}  // namespace

Result<CheckUnitReport> check_unit(const CheckUnitRequest& request) {
    if (request.manifest.empty() || request.source.empty()) {
        return Error{"exe check needs a build manifest and a C source file"};
    }
    auto manifest = load_build_manifest(request.manifest);
    if (!manifest) {
        return manifest.error();
    }
    for (const auto& mod : manifest.value().modules) {
        PSD_TRY(check_protected_ranges(mod.spec));
    }
    auto config = request.config.empty() ? load_default_psd_config() : load_psd_config(request.config);
    if (!config) {
        return config.error();
    }

    const auto wanted_abs = make_absolute_clean(request.source);
    const auto wanted_rel = lower_copy(forward_slashes(path_to_utf8(request.source)));
    const BuildModule* matched_mod = nullptr;
    const BuildSource* matched_src = nullptr;

    for (const auto& mod : manifest.value().modules) {
        for (const auto& src : mod.sources) {
            if (make_absolute_clean(src.file) == wanted_abs ||
                lower_copy(forward_slashes(path_to_utf8(src.file))) == wanted_rel ||
                lower_copy(forward_slashes(src.delink)) == wanted_rel) {
                matched_mod = &mod;
                matched_src = &src;
                break;
            }
        }
        if (matched_src != nullptr) {
            break;
        }
    }
    if (matched_mod == nullptr || matched_src == nullptr) {
        return Error{"'" + path_to_utf8(request.source) + "' is not listed in " + path_to_utf8(request.manifest)};
    }

    std::error_code ec;
    if (!std::filesystem::is_regular_file(matched_src->file, ec)) {
        return Error{"source file not found: " + path_to_utf8(matched_src->file)};
    }

    const auto output_root = manifest.value().output.empty() ? std::filesystem::path("build") : manifest.value().output;
    const auto delink_dir = output_root / "delink";
    const auto rel_key = object_rel_key(matched_src->delink);
    const auto delink_obj = join_relative(delink_dir, rel_key);
    const auto compiled_obj = join_relative(output_root / "obj" / matched_mod->spec.name, rel_key);

    CheckUnitReport report;
    report.module_name = matched_mod->spec.name;
    report.source_key = relative_source_display(request.manifest.parent_path(), matched_src->file);

    if (request.force_delink || needs_delink(manifest.value(), request.manifest, delink_obj)) {
        const auto t0 = std::chrono::steady_clock::now();
        DelinkOptions dl_opts;
        dl_opts.output = delink_dir;
        for (const auto& mod : manifest.value().modules) {
            dl_opts.modules.push_back(mod.spec);
        }
        const auto dl = delink(dl_opts);
        if (!dl) {
            return dl.error();
        }
        report.delinked = true;
        report.delink_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    }

    BuildModule ranged;
    ranged.spec = matched_mod->spec;
    ranged.compiler_ranges = matched_mod->compiler_ranges;
    ranged.sources = {*matched_src};
    if (const auto applied = apply_compiler_ranges(ranged); !applied) {
        return applied.error();
    }
    BuildSource local = ranged.sources.front();
    local.optimize = inherit_str(request.optimize, local.optimize, {});
    local.small_data = inherit_str(request.small_data, local.small_data, {});
    local.compiler = inherit_str(request.compiler, local.compiler, {});
    const auto settings = effective_settings(manifest.value(), *matched_mod, nullptr, local);

    CompileInput input;
    input.source = matched_src->file;
    input.output = compiled_obj;
    input.optimize = settings.optimize;
    input.small_data = settings.small_data;
    input.includes = manifest.value().includes;
    input.includes.insert(input.includes.end(), matched_mod->includes.begin(), matched_mod->includes.end());
    input.includes.insert(input.includes.end(), matched_src->includes.begin(), matched_src->includes.end());
    input.defines = manifest.value().defines;
    input.defines.insert(input.defines.end(), matched_mod->defines.begin(), matched_mod->defines.end());
    input.defines.insert(input.defines.end(), matched_src->defines.begin(), matched_src->defines.end());
    const auto& profile = settings.compiler;

    report.compiler = profile;
    report.optimize = input.optimize;
    report.small_data = input.small_data;

    const auto target_bytes = read_binary_file(delink_obj);
    if (!target_bytes) {
        return target_bytes.error();
    }
    const auto target_obj = parse_psyq_object(target_bytes.value());
    if (!target_obj) {
        return target_obj.error();
    }

    ObjDiffOptions diff_opts;
    diff_opts.symbol = request.symbol;
    diff_opts.target_name = path_to_utf8(delink_obj.filename());
    diff_opts.compiled_name = path_to_utf8(compiled_obj.filename());

    RelocCheck reloc_check;
    for (const auto& mod : manifest.value().modules) {
        reloc_check.modules.push_back(mod.spec);
    }
    reloc_check.module = matched_mod->spec.name;
    reloc_check.file = matched_src->delink;
    reloc_check.compiled = compiled_obj;
    reloc_check.prepared = delink_dir;
    reloc_check.options = diff_opts;

    if (request.probe) {
        std::vector<std::string> profiles = {""};
        for (const auto& prof : config.value().compilers) {
            profiles.push_back(prof.name);
        }
        const std::vector<std::string> opts = {"-O2", "-O3", "-O1", "-O0"};
        auto tmp = make_temp_dir("psd-probe-");
        if (tmp.path.empty()) {
            return Error{"could not create temporary probe directory"};
        }
        std::size_t idx = 0;
        for (const auto& prof : profiles) {
            for (const auto& opt : opts) {
                ProbeRow row;
                row.compiler = prof.empty() ? "default" : prof;
                row.optimize = opt;
                row.small_data = input.small_data;
                CompileInput probe_in = input;
                probe_in.optimize = opt;
                probe_in.output = tmp.path / ("probe_" + std::to_string(idx++) + ".obj");
                const auto t0 = std::chrono::steady_clock::now();
                const auto comp = compile_c_source(config.value(), prof, probe_in);
                row.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                if (!comp) {
                    row.error = comp.message();
                    report.probe_rows.push_back(std::move(row));
                    continue;
                }
                const auto obj_bytes = read_binary_file(probe_in.output);
                if (!obj_bytes) {
                    row.error = obj_bytes.message();
                    report.probe_rows.push_back(std::move(row));
                    continue;
                }
                const auto parsed = parse_psyq_object(obj_bytes.value());
                if (!parsed) {
                    row.error = parsed.message();
                    report.probe_rows.push_back(std::move(row));
                    continue;
                }
                auto d = diff_psyq_objects(target_obj.value(), parsed.value(), diff_opts);
                if (!d) {
                    row.error = d.message();
                    report.probe_rows.push_back(std::move(row));
                    continue;
                }
                reloc_check.compiled = probe_in.output;
                settle_reloc_diffs(reloc_check, target_obj.value(), parsed.value(), d.value());
                row.ok = true;
                row.match = d.value().match;
                row.matched = d.value().matched;
                row.total = d.value().total;
                row.percent = obj_diff_percent(row.matched, row.total);
                if (row.match) {
                    report.match = true;
                }
                report.probe_rows.push_back(std::move(row));
            }
        }
        return report;
    }

    const auto t_comp = std::chrono::steady_clock::now();
    const auto compiled = compile_c_source(config.value(), profile, input);
    report.compile_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_comp).count();
    if (!compiled) {
        return compiled.error();
    }

    const auto comp_bytes = read_binary_file(compiled_obj);
    if (!comp_bytes) {
        return comp_bytes.error();
    }
    const auto comp_obj = parse_psyq_object(comp_bytes.value());
    if (!comp_obj) {
        return comp_obj.error();
    }
    auto diff = diff_psyq_objects(target_obj.value(), comp_obj.value(), diff_opts);
    if (!diff) {
        return diff.error();
    }
    BuildRequest breq;
    breq.manifest = manifest.value();
    breq.config = request.config;
    breq.show_diff = true;
    breq.modules = {matched_mod->spec.name};

    // With --verify the module build can serve as the link, so it runs once.
    std::optional<BuildReport> early_build;
    double early_seconds = 0.0;
    if (request.verify && request.symbol.empty() && request.optimize.empty() && request.small_data.empty() &&
        request.compiler.empty()) {
        reloc_check.link = [&](const LinkOverride& only, const LinkImports& imports) -> Result<std::vector<std::uint8_t>> {
            const auto t0 = std::chrono::steady_clock::now();
            auto built = build_modules(breq);
            if (built && !built.value().modules.empty() && built.value().modules.front().match) {
                early_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                early_build = std::move(built.value());
                return read_binary_file(early_build->modules.front().output);
            }
            // Another file may be at fault, so judge this one alone.
            return link_with_override(matched_mod->spec, delink_dir, only, imports);
        };
    }
    settle_reloc_diffs(reloc_check, target_obj.value(), comp_obj.value(), diff.value());
    report.match = diff.value().match;
    report.diff = std::move(diff.value());

    if (request.verify && report.match) {
        const auto t_ver = std::chrono::steady_clock::now();
        auto built = early_build ? Result<BuildReport>(std::move(*early_build)) : build_modules(breq);
        report.verify_seconds =
            early_seconds + std::chrono::duration<double>(std::chrono::steady_clock::now() - t_ver).count();
        if (!built) {
            return built.error();
        }
        report.verified = true;
        report.verify_match = !built.value().modules.empty() && built.value().modules.front().match;
        if (!report.verify_match && !built.value().modules.empty()) {
            const auto& bm = built.value().modules.front();
            report.verify_detail = format_binary_mismatch(bm.compare);
            if (!bm.diff.empty()) {
                report.verify_detail += "\n" + bm.diff;
            }
        }
    }

    return report;
}

Result<ScaffoldSliceReport> scaffold_slice(const ScaffoldSliceRequest& request) {
    if (request.manifest.empty() || request.module.empty()) {
        return Error{"exe slice needs a build manifest and --module"};
    }
    if (request.end.has_value() == (request.count > 0U)) {
        return Error{"exe slice requires exactly one of --end or --count"};
    }
    const auto manifest_text = read_text(request.manifest);
    if (!manifest_text) {
        return manifest_text.error();
    }
    Json manifest_json;
    try {
        manifest_json = Json::parse(manifest_text.value());
    } catch (const std::exception& exc) {
        return Error{"invalid manifest JSON: " + std::string(exc.what())};
    }
    auto manifest = load_build_manifest(request.manifest);
    if (!manifest) {
        return manifest.error();
    }

    const BuildModule* mod = nullptr;
    const BuildModule* slus_mod = nullptr;
    std::size_t mod_json_index = 0;
    for (std::size_t i = 0; i < manifest.value().modules.size(); ++i) {
        const auto& m = manifest.value().modules[i];
        if (module_matches(m, request.module)) {
            mod = &m;
            mod_json_index = i;
        }
        if (iequals(m.spec.name, "slus")) {
            slus_mod = &m;
        }
    }
    if (mod == nullptr) {
        return Error{"unknown module '" + request.module + "'"};
    }

    const auto guarded = load_protected_ranges(mod->spec);
    if (!guarded) {
        return guarded.error();
    }
    const auto owner = mod->spec.name + " range";
    PSD_TRY(check_protected_span(guarded.value(), owner, request.start,
                                 request.end && *request.end > request.start ? *request.end : request.start + 1U));

    const auto root = request.manifest.parent_path().empty() ? std::filesystem::path(".") : request.manifest.parent_path();
    auto fn_path = request.functions_file;
    if (fn_path.empty()) {
        fn_path = root / "asm" / mod->spec.binary.filename() / "functions.txt";
    }
    const auto funcs = load_functions_file(fn_path);
    if (!funcs) {
        return funcs.error();
    }

    std::vector<FunctionEntry> chosen;
    std::uint32_t end_addr = 0;
    if (request.count > 0U) {
        std::optional<std::size_t> start_idx;
        for (std::size_t i = 0; i < funcs.value().size(); ++i) {
            if (funcs.value()[i].addr == request.start) {
                start_idx = i;
                break;
            }
        }
        if (!start_idx) {
            return Error{fmt::format("0x{:08X} is not a function start in {}", request.start, path_to_utf8(fn_path))};
        }
        const auto stop = std::min(funcs.value().size(), start_idx.value() + request.count);
        for (std::size_t i = start_idx.value(); i < stop; ++i) {
            chosen.push_back(funcs.value()[i]);
        }
        if (chosen.empty()) {
            return Error{"no functions selected"};
        }
        end_addr = chosen.back().addr + chosen.back().size;
    } else {
        end_addr = request.end.value();
        if (end_addr <= request.start) {
            return Error{"--end must be greater than --start"};
        }
        for (const auto& f : funcs.value()) {
            if (f.addr >= request.start && f.addr + f.size <= end_addr) {
                chosen.push_back(f);
            }
        }
        if (chosen.empty()) {
            return Error{fmt::format("no functions found inside [0x{:08X}, 0x{:08X})", request.start, end_addr)};
        }
    }

    PSD_TRY(check_protected_span(guarded.value(), owner, request.start, end_addr));
    const auto range = find_compiler_range(*mod, request.start, end_addr);
    if (!range) {
        return range.error();
    }

    auto parsed_delinks = parse_delinks_file(mod->spec.delinks);
    if (!parsed_delinks) {
        return parsed_delinks.error();
    }
    for (const auto& sl : parsed_delinks.value().slices) {
        if (sl.has_text && std::max(sl.text_start, request.start) < std::min(sl.text_end, end_addr)) {
            return Error{fmt::format("[0x{:08X}, 0x{:08X}) overlaps existing slice {} [0x{:08X}, 0x{:08X})",
                                     request.start, end_addr, sl.name, sl.text_start, sl.text_end)};
        }
    }

    std::map<std::string, std::pair<std::uint32_t, std::uint32_t>> slus_sections;
    if (slus_mod != nullptr && slus_mod != mod) {
        const auto slus_dl = parse_delinks_file(slus_mod->spec.delinks);
        if (slus_dl) {
            slus_sections = slus_dl.value().sections;
        }
    }

    auto image = load_module_image(mod->spec);
    if (!image) {
        return image.error();
    }

    std::vector<ScannedReloc> scanned_relocs;
    std::set<std::pair<std::uint32_t, std::string>> scanned_targets;
    scan_mips_relocs(image.value(), request.start, end_addr, mod->spec.name, parsed_delinks.value().sections,
                     slus_sections, slus_mod != nullptr ? slus_mod->spec.name : std::string{}, scanned_relocs,
                     scanned_targets);

    auto existing_syms = parse_symbol_addrs(mod->spec.symbols);
    auto slus_syms = (slus_mod != nullptr && slus_mod != mod) ? parse_symbol_addrs(slus_mod->spec.symbols)
                                                              : std::map<std::uint32_t, std::string>{};
    const auto existing_relocs = parse_reloc_froms(mod->spec.relocs);

    std::map<std::uint32_t, FunctionEntry> fn_by_addr;
    for (const auto& f : funcs.value()) {
        fn_by_addr[f.addr] = f;
    }
    std::map<std::uint32_t, FunctionEntry> slus_fn_by_addr;
    if (image.value().is_overlay && slus_mod != nullptr) {
        const auto slus_fns = load_functions_file(root / "asm" / slus_mod->spec.binary.filename() / "functions.txt");
        if (slus_fns) {
            for (const auto& f : slus_fns.value()) {
                slus_fn_by_addr[f.addr] = f;
            }
        }
    }

    ScaffoldSliceReport report;
    report.module_name = mod->spec.name;
    report.start = request.start;
    report.end = end_addr;
    report.existing_slices = parsed_delinks.value().slices.size();
    report.function_count = chosen.size();

    // Work out the .rodata range that holds this code's jump tables.
    using Span = std::pair<std::uint32_t, std::uint32_t>;
    const auto& delinks = parsed_delinks.value();
    const auto ro_name = rodata_name(delinks);
    const Span ro_bounds = ro_name.empty() ? Span{} : delinks.sections.at(ro_name);
    std::vector<JumpTable> tables;
    for (const auto& f : chosen) {
        auto found = find_jump_tables(image.value(), f, guarded.value());
        tables.insert(tables.end(), found.begin(), found.end());
    }
    std::optional<Span> table_span;
    std::string table_problem;
    if (!tables.empty()) {
        const Span span{tables.front().base, tables.back().end()};
        for (const auto& t : tables) {
            if (!t.bounded) {
                table_problem = fmt::format("the size of the jump table at 0x{:08X} is unknown", t.base);
            } else if (ro_name.empty() || t.base < ro_bounds.first || t.end() > ro_bounds.second) {
                table_problem = fmt::format("the jump table [0x{:08X}, 0x{:08X}) is outside the module's .rodata section",
                                            t.base, t.end());
                const auto code = delinks.sections.find(".text");
                if (!ro_name.empty() && code != delinks.sections.end() && code->second.first == ro_bounds.second &&
                    t.base >= code->second.first && span.second <= funcs.value().front().addr) {
                    table_problem += fmt::format("; the {}/.text boundary in {} should be 0x{:08X}", ro_name,
                                                 relative_source_display(root, mod->spec.delinks),
                                                 funcs.value().front().addr);
                }
            }
            if (!table_problem.empty()) {
                break;
            }
        }
        if (table_problem.empty() && !tables_follow(image.value(), span.first, span.first, tables)) {
            table_problem = "the jump tables are not laid out as one file would place them";
        }
        if (table_problem.empty() && find_protected_range(guarded.value(), span.first, span.second) != nullptr) {
            table_problem = "the jump tables overlap a protected range";
        }
        for (const auto& sl : delinks.slices) {
            const auto* other = find_span(sl, ro_name);
            if (!table_problem.empty() || other == nullptr) {
                continue;
            }
            if (other->start < span.second && span.first < other->end) {
                table_problem = fmt::format("the jump tables overlap {} of {}", ro_name, sl.name);
            } else if (sl.has_text && (sl.text_start < request.start) != (other->start < span.first)) {
                table_problem = fmt::format("the jump tables are out of link order with {}", sl.name);
            }
        }
        if (table_problem.empty()) {
            for (const auto& [addr, size] : parse_data_sizes(mod->spec.symbols)) {
                const auto sym_end = static_cast<std::uint64_t>(addr) + size;
                if ((addr < span.first && sym_end > span.first) || (addr < span.second && sym_end > span.second)) {
                    table_problem = fmt::format("the jump tables cut through the symbol at 0x{:08X}", addr);
                    break;
                }
            }
        }
        if (table_problem.empty()) {
            table_span = span;
        } else {
            report.notes.push_back("jump tables not set up: " + table_problem);
        }
    }

    // The .rodata range of `sl` once this code joins it.
    const auto joined_rodata = [&](const DelinkSlice& sl) -> std::optional<Span> {
        const auto* have = find_span(sl, ro_name);
        if (!table_span || have == nullptr) {
            return table_span;
        }
        const Span old{have->start, have->end};
        if (sl.text_end == request.start) {
            return join_rodata(image.value(), old, *table_span, tables);
        }
        std::vector<JumpTable> later;
        for (const auto& f : funcs.value()) {
            if (f.addr >= sl.text_start && f.addr + f.size <= sl.text_end) {
                for (auto& t : find_jump_tables(image.value(), f, guarded.value())) {
                    if (t.base >= old.first && t.end() <= old.second) {
                        later.push_back(std::move(t));
                    }
                }
            }
        }
        return join_rodata(image.value(), *table_span, old, later);
    };
    const auto may_extend = [&](const DelinkSlice& sl) {
        if (!may_auto_merge(*mod, sl, request.start, end_addr)) {
            return false;
        }
        if (table_span && !joined_rodata(sl)) {
            report.notes.push_back(fmt::format("kept separate from {} because the jump tables do not line up in one file",
                                               sl.name));
            return false;
        }
        return true;
    };

    // Detect if extending an adjacent existing slice (either explicitly requested via --file or auto-detected)
    std::optional<std::size_t> extend_slice_idx;
    if (!request.source_file.empty()) {
        const auto wanted = lower_copy(forward_slashes(request.source_file));
        for (std::size_t i = 0; i < parsed_delinks.value().slices.size(); ++i) {
            const auto& sl = parsed_delinks.value().slices[i];
            if (lower_copy(forward_slashes(sl.name)) == wanted) {
                if (sl.has_text && (sl.text_end == request.start || sl.text_start == end_addr)) {
                    const auto joined = find_compiler_range(*mod, std::min(sl.text_start, request.start),
                                                            std::max(sl.text_end, end_addr));
                    if (!joined) {
                        return joined.error();
                    }
                    extend_slice_idx = i;
                    break;
                }
                return Error{fmt::format("existing slice {} [0x{:08X}, 0x{:08X}) is not contiguous with [0x{:08X}, 0x{:08X})",
                                         sl.name, sl.text_start, sl.text_end, request.start, end_addr)};
            }
        }
        report.source_file = forward_slashes(request.source_file);
    } else {
        if (!request.no_extend && request.optimize.empty() && request.small_data.empty()) {
            // Prefer extending the preceding adjacent slice (sl.text_end == request.start), then following (sl.text_start == end_addr)
            for (std::size_t i = 0; i < parsed_delinks.value().slices.size(); ++i) {
                const auto& sl = parsed_delinks.value().slices[i];
                if (sl.has_text && sl.text_end == request.start && may_extend(sl)) {
                    extend_slice_idx = i;
                    break;
                }
            }
            if (!extend_slice_idx) {
                for (std::size_t i = 0; i < parsed_delinks.value().slices.size(); ++i) {
                    const auto& sl = parsed_delinks.value().slices[i];
                    if (sl.has_text && sl.text_start == end_addr && may_extend(sl)) {
                        extend_slice_idx = i;
                        break;
                    }
                }
            }
        }
        if (extend_slice_idx) {
            report.source_file = parsed_delinks.value().slices[*extend_slice_idx].name;
        } else if (!image.value().is_overlay && !iequals(mod->spec.name, "slus")) {
            report.source_file = fmt::format("src/exe/{}/{}_{:08X}.c", mod->spec.name, mod->spec.name, request.start);
        } else {
            report.source_file = fmt::format("src/{}/{}_{:08X}.c", mod->spec.name, mod->spec.name, request.start);
        }
    }
    report.extended_existing = extend_slice_idx.has_value();

    std::optional<Span> rodata_span = table_span;
    if (extend_slice_idx && table_span) {
        rodata_span = joined_rodata(delinks.slices[*extend_slice_idx]);
        if (!rodata_span) {
            report.notes.push_back(fmt::format(
                "jump tables not set up: [0x{:08X}, 0x{:08X}) does not line up with the {} {} already owns",
                table_span->first, table_span->second, ro_name, report.source_file));
        }
    }
    if (rodata_span) {
        report.rodata_section = ro_name;
        report.rodata_start = rodata_span->first;
        report.rodata_end = rodata_span->second;
    }
    if (!mod->compiler_ranges.empty()) {
        BuildSource local = find_source(*mod, root, report.source_file);
        if (!extend_slice_idx) {
            const auto optimize = canonical_optimize(request.optimize);
            const auto small_data = canonical_small_data(request.small_data);
            local.optimize = inherit_str(local.optimize, optimize ? optimize.value() : request.optimize, {});
            local.small_data = inherit_str(local.small_data, small_data ? small_data.value() : request.small_data, {});
        }
        report.settings = effective_settings(manifest.value(), *mod, range.value(), local).text();
    }

    for (const auto& f : chosen) {
        if (existing_syms.find(f.addr) == existing_syms.end()) {
            report.added_symbols.push_back(fmt::format("{} kind:function(size=0x{:X}) addr:0x{:08X}", f.name, f.size, f.addr));
            existing_syms[f.addr] = f.name;
        }
    }

    // Point references into this code at the function that holds them.
    const auto anchor = [&](ScannedReloc& r) {
        if (r.module != mod->spec.name || r.to < request.start || r.to >= end_addr) {
            return;
        }
        for (const auto& f : chosen) {
            if (r.to > f.addr && r.to - f.addr < f.size) {
                r.addend = r.to - f.addr;
                r.to = f.addr;
                return;
            }
        }
    };
    for (auto& r : scanned_relocs) {
        if (r.kind == "jump") {
            anchor(r);
            scanned_targets.insert({r.to, r.module});
        }
    }

    if (rodata_span) {
        const auto& name = mod->spec.name;
        for (const auto& t : tables) {
            report.jump_tables.push_back(fmt::format("0x{:08X} ({} entries)", t.base, t.entries.size()));
            if (existing_syms.find(t.base) == existing_syms.end()) {
                const auto dname = fmt::format("D_{:08X}", t.base);
                report.added_symbols.push_back(
                    fmt::format("{} kind:data(word[{}]) addr:0x{:08X}", dname, t.entries.size(), t.base));
                existing_syms[t.base] = dname;
            }
            const auto has = [&](std::uint32_t from) {
                return existing_relocs.count(from) != 0U ||
                       std::any_of(scanned_relocs.begin(), scanned_relocs.end(),
                                   [from](const ScannedReloc& r) { return r.from == from; });
            };
            // delink pairs each hi with the next lo, so only fill in a pair that stands alone.
            const bool crossed = std::any_of(scanned_relocs.begin(), scanned_relocs.end(), [&](const ScannedReloc& r) {
                return (r.kind == "hi" || r.kind == "lo") && r.from > t.hi && r.from < t.lo;
            });
            if (!has(t.hi) && !has(t.lo) && !crossed) {
                scanned_relocs.push_back(ScannedReloc{t.hi, "hi", t.base, name, 0U});
                scanned_relocs.push_back(ScannedReloc{t.lo, "lo", t.base, name, 0U});
            }
            std::uint32_t at = t.base;
            for (const auto entry : t.entries) {
                scanned_relocs.push_back(ScannedReloc{at, "word", t.func, name, entry - t.func});
                at += 4U;
            }
        }
        std::stable_sort(scanned_relocs.begin(), scanned_relocs.end(),
                         [](const ScannedReloc& a, const ScannedReloc& b) { return a.from < b.from; });

        std::vector<std::uint32_t> outside;
        for (const auto& [taddr, tmod] : scanned_targets) {
            if (tmod == name && taddr >= ro_bounds.first && taddr < ro_bounds.second &&
                (taddr < rodata_span->first || taddr >= rodata_span->second) &&
                find_protected_range(guarded.value(), taddr, taddr + 1U) == nullptr) {
                outside.push_back(taddr);
            }
        }
        if (!outside.empty()) {
            report.notes.push_back(fmt::format(
                "this code also reads {} at 0x{:08X}{}. Reference it as extern, or widen the file's {} range to "
                "define it here",
                ro_name, outside.front(),
                outside.size() > 1U ? fmt::format(" and {} more place{}", outside.size() - 1U,
                                                  outside.size() == 2U ? "" : "s")
                                    : std::string{},
                ro_name));
        }
    }

    const auto text_it = parsed_delinks.value().sections.find(".text");
    const std::uint32_t text_lo = text_it != parsed_delinks.value().sections.end() ? text_it->second.first : 0U;
    const std::uint32_t text_hi = text_it != parsed_delinks.value().sections.end() ? text_it->second.second : 0U;

    for (const auto& [taddr, tmod] : scanned_targets) {
        if (tmod == mod->spec.name) {
            if (existing_syms.find(taddr) != existing_syms.end()) {
                continue;
            }
            const auto fit = fn_by_addr.find(taddr);
            if (fit != fn_by_addr.end()) {
                report.added_symbols.push_back(
                    fmt::format("{} kind:function(size=0x{:X}) addr:0x{:08X}", fit->second.name, fit->second.size, fit->second.addr));
                existing_syms[taddr] = fit->second.name;
            } else if (taddr >= text_lo && taddr < text_hi) {
                const auto lname = fmt::format("func_{:08X}", taddr);
                report.added_symbols.push_back(fmt::format("{} kind:label addr:0x{:08X}", lname, taddr));
                existing_syms[taddr] = lname;
            } else {
                const auto dname = fmt::format("D_{:08X}", taddr);
                report.added_symbols.push_back(fmt::format("{} kind:data addr:0x{:08X}", dname, taddr));
                existing_syms[taddr] = dname;
            }
        } else if (slus_mod != nullptr && tmod == slus_mod->spec.name) {
            if (slus_syms.find(taddr) != slus_syms.end()) {
                continue;
            }
            const auto fit = slus_fn_by_addr.find(taddr);
            if (fit != slus_fn_by_addr.end()) {
                report.added_cross_symbols.push_back(
                    fmt::format("{} kind:function(size=0x{:X}) addr:0x{:08X}", fit->second.name, fit->second.size, fit->second.addr));
                slus_syms[taddr] = fit->second.name;
            } else {
                const auto dname = fmt::format("D_{:08X}", taddr);
                report.added_cross_symbols.push_back(fmt::format("{} kind:data addr:0x{:08X}", dname, taddr));
                slus_syms[taddr] = dname;
            }
        }
    }

    for (const auto& r : scanned_relocs) {
        if (existing_relocs.find(r.from) == existing_relocs.end()) {
            report.added_relocs.push_back(reloc_line(r));
        }
    }

    if (request.dry_run) {
        return report;
    }

    if (extend_slice_idx) {
        auto& sl = parsed_delinks.value().slices[*extend_slice_idx];
        sl.text_start = std::min(sl.text_start, request.start);
        sl.text_end = std::max(sl.text_end, end_addr);
        bool updated_span = false;
        for (auto& sp : sl.secs) {
            if (sp.name == ".text") {
                sp.start = sl.text_start;
                sp.end = sl.text_end;
                sp.raw_line = fmt::format("    .text start:0x{:08X} end:0x{:08X}", sp.start, sp.end);
                updated_span = true;
                break;
            }
        }
        if (!updated_span) {
            sl.secs.push_back(SectionSpan{".text", sl.text_start, sl.text_end,
                                          fmt::format("    .text start:0x{:08X} end:0x{:08X}", sl.text_start, sl.text_end)});
        }
        if (rodata_span) {
            set_rodata_span(sl, ro_name, rodata_span->first, rodata_span->second);
        }
    } else {
        DelinkSlice added;
        added.name = report.source_file;
        added.has_text = true;
        added.text_start = request.start;
        added.text_end = end_addr;
        added.secs.push_back(SectionSpan{".text", request.start, end_addr,
                                         fmt::format("    .text start:0x{:08X} end:0x{:08X}", request.start, end_addr)});
        if (rodata_span) {
            set_rodata_span(added, ro_name, rodata_span->first, rodata_span->second);
        }
        parsed_delinks.value().slices.push_back(std::move(added));
    }
    std::stable_sort(parsed_delinks.value().slices.begin(), parsed_delinks.value().slices.end(),
                     [](const DelinkSlice& a, const DelinkSlice& b) { return a.text_start < b.text_start; });

    if (const auto r = write_text(mod->spec.delinks, render_delinks(parsed_delinks.value())); !r) {
        return r.error();
    }
    if (const auto r = insert_sorted_lines_by_addr(mod->spec.symbols, report.added_symbols, false); !r) {
        return r.error();
    }
    if (slus_mod != nullptr && !report.added_cross_symbols.empty()) {
        if (const auto r = insert_sorted_lines_by_addr(slus_mod->spec.symbols, report.added_cross_symbols, false); !r) {
            return r.error();
        }
    }
    if (const auto r = insert_sorted_lines_by_addr(mod->spec.relocs, report.added_relocs, true); !r) {
        return r.error();
    }

    // Update build.json sources surgically (preserving original formatting & key order)
    auto& sources_json = manifest_json.at("modules").at(mod_json_index)["sources"];
    if (!sources_json.is_array()) {
        sources_json = Json::array();
    }
    bool already = false;
    const auto wanted_lower = lower_copy(report.source_file);
    for (const auto& entry : sources_json) {
        const auto existing_path = entry.is_string() ? entry.get<std::string>() : entry.value("file", std::string{});
        if (lower_copy(forward_slashes(existing_path)) == wanted_lower) {
            already = true;
            break;
        }
    }
    if (!already) {
        if (const auto surgical = insert_source_into_manifest_text(
                manifest_text.value(), mod->spec.name, report.source_file, request.optimize, request.small_data,
                request.start, parsed_delinks.value())) {
            if (const auto r = write_text(request.manifest, surgical.value()); !r) {
                return r.error();
            }
        } else {
            if (!request.optimize.empty() || !request.small_data.empty()) {
                Json obj = Json::object();
                obj["file"] = report.source_file;
                if (!request.optimize.empty()) {
                    obj["optimize"] = request.optimize;
                }
                if (!request.small_data.empty()) {
                    obj["small_data"] = request.small_data;
                }
                sources_json.push_back(std::move(obj));
            } else {
                sources_json.push_back(report.source_file);
            }
            if (const auto r = write_text(request.manifest, manifest_json.dump(2) + "\n"); !r) {
                return r.error();
            }
        }
    }

    // Create stub .c file if missing
    const auto c_path = root / path_from_utf8(report.source_file);
    std::error_code ec;
    if (!std::filesystem::exists(c_path, ec)) {
        std::filesystem::create_directories(c_path.parent_path(), ec);
        std::vector<std::filesystem::path> inc_dirs = manifest.value().includes;
        inc_dirs.insert(inc_dirs.end(), mod->includes.begin(), mod->includes.end());
        inc_dirs.push_back(root / "include");
        const auto has_header = [&](const std::string& header) {
            return std::any_of(inc_dirs.begin(), inc_dirs.end(), [&](const std::filesystem::path& dir) {
                return std::filesystem::is_regular_file(dir / path_from_utf8(header), ec);
            });
        };
        std::vector<std::string> lines;
        for (const char* shared : {"common.h", "types.h"}) {
            if (has_header(shared)) {
                lines.push_back(fmt::format("#include \"{}\"", shared));
                break;
            }
        }
        const auto mod_hdr = mod->spec.name + ".h";
        if (has_header(mod_hdr)) {
            lines.push_back("#include \"" + mod_hdr + "\"");
        }
        if (!lines.empty()) {
            lines.emplace_back();
        }
        for (const auto& f : chosen) {
            const auto sym = existing_syms.count(f.addr) != 0U ? existing_syms[f.addr] : f.name;
            lines.push_back("void " + sym + "(void) {");
            lines.push_back("}");
            lines.emplace_back();
        }
        if (const auto r = write_text(c_path, join_lines(lines)); !r) {
            return r.error();
        }
        report.wrote_stub = true;
    }

    return report;
}

Result<MergeSlicesReport> merge_slices(const MergeSlicesRequest& request) {
    if (request.manifest.empty()) {
        return Error{"exe merge needs a build manifest"};
    }
    auto manifest = load_build_manifest(request.manifest);
    if (!manifest) {
        return manifest.error();
    }
    const auto root = request.manifest.parent_path().empty() ? std::filesystem::path(".") : request.manifest.parent_path();

    std::vector<std::size_t> mod_indices;
    if (request.module.empty()) {
        for (std::size_t i = 0; i < manifest.value().modules.size(); ++i) {
            mod_indices.push_back(i);
        }
    } else {
        for (std::size_t i = 0; i < manifest.value().modules.size(); ++i) {
            if (iequals(manifest.value().modules[i].spec.name, request.module)) {
                mod_indices.push_back(i);
                break;
            }
        }
        if (mod_indices.empty()) {
            return Error{"unknown module '" + request.module + "'"};
        }
    }

    MergeSlicesReport report;
    for (const auto mod_idx : mod_indices) {
        const auto& mod = manifest.value().modules[mod_idx];
        PSD_TRY(check_protected_ranges(mod.spec));
        auto parsed = parse_delinks_file(mod.spec.delinks);
        if (!parsed) {
            return parsed.error();
        }
        MergeModuleSummary summary;
        summary.module_name = mod.spec.name;
        summary.slice_count = parsed.value().slices.size();

        std::vector<std::vector<std::size_t>> run_indices;
        const auto& slices = parsed.value().slices;
        const auto ro_name = rodata_name(parsed.value());
        using Span = std::pair<std::uint32_t, std::uint32_t>;
        std::map<std::string, Span> run_rodata;
        std::optional<LoadedModuleImage> image;
        std::set<std::uint32_t> word_relocs;
        const auto span_of = [&](const DelinkSlice& sl) -> std::optional<Span> {
            const auto* sp = find_span(sl, ro_name);
            return sp != nullptr ? std::optional<Span>(Span{sp->start, sp->end}) : std::nullopt;
        };
        std::size_t i = 0;
        while (i < slices.size()) {
            if (!is_mergeable_slice(slices[i], ro_name) ||
                !may_auto_merge(mod, slices[i], slices[i].text_start, slices[i].text_end)) {
                ++i;
                continue;
            }
            const auto base_flags = find_source_flags(mod, root, slices[i].name);
            if (!std::get<0>(base_flags)) {
                ++i;
                continue;
            }
            std::vector<std::size_t> run = {i};
            auto rodata = span_of(slices[i]);
            while (i + 1U < slices.size() && is_mergeable_slice(slices[i + 1U], ro_name)) {
                const auto nxt_flags = find_source_flags(mod, root, slices[i + 1U].name);
                if (slices[i].text_end == slices[i + 1U].text_start && base_flags == nxt_flags &&
                    may_auto_merge(mod, slices[i], slices[i + 1U].text_start, slices[i + 1U].text_end)) {
                    if (const auto next = span_of(slices[i + 1U])) {
                        if (rodata) {
                            if (!image) {
                                auto loaded = load_module_image(mod.spec);
                                if (!loaded) {
                                    return loaded.error();
                                }
                                image = std::move(loaded.value());
                                word_relocs = parse_word_relocs(mod.spec.relocs);
                            }
                            const auto joined = join_rodata(
                                *image, *rodata, *next,
                                configured_tables(word_relocs, *find_span(slices[i + 1U], ro_name)));
                            if (!joined) {
                                break;
                            }
                            rodata = joined;
                        } else {
                            rodata = next;
                        }
                    }
                    run.push_back(i + 1U);
                    ++i;
                } else {
                    break;
                }
            }
            if (run.size() > 1U) {
                if (rodata) {
                    run_rodata[slices[run.front()].name] = *rodata;
                }
                run_indices.push_back(std::move(run));
            }
            ++i;
        }

        for (const auto& run : run_indices) {
            MergeRun mr;
            mr.module_name = mod.spec.name;
            mr.keep_file = slices[run.front()].name;
            mr.start = slices[run.front()].text_start;
            mr.end = slices[run.back()].text_end;
            std::vector<std::filesystem::path> paths;
            paths.push_back(root / path_from_utf8(mr.keep_file));
            for (std::size_t k = 1U; k < run.size(); ++k) {
                mr.absorbed_files.push_back(slices[run[k]].name);
                paths.push_back(root / path_from_utf8(slices[run[k]].name));
            }
            mr.static_collisions = find_static_collisions(paths);
            summary.runs.push_back(std::move(mr));
        }

        if (request.apply && !summary.runs.empty()) {
            for (auto it = summary.runs.rbegin(); it != summary.runs.rend(); ++it) {
                auto& mr = *it;
                if (!mr.static_collisions.empty()) {
                    continue;
                }
                const auto snap_manifest = read_text(request.manifest);
                const auto snap_delinks = read_text(mod.spec.delinks);
                if (!snap_manifest || !snap_delinks) {
                    return snap_manifest ? snap_delinks.error() : snap_manifest.error();
                }

                std::vector<std::filesystem::path> paths;
                paths.push_back(root / path_from_utf8(mr.keep_file));
                for (const auto& drop : mr.absorbed_files) {
                    paths.push_back(root / path_from_utf8(drop));
                }
                std::map<std::filesystem::path, std::string> snap_files;
                for (const auto& p : paths) {
                    const auto content = read_text(p);
                    if (!content) {
                        return content.error();
                    }
                    snap_files[p] = content.value();
                }

                auto rollback = [&]() {
                    (void)write_text(request.manifest, snap_manifest.value());
                    (void)write_text(mod.spec.delinks, snap_delinks.value());
                    for (const auto& [p, content] : snap_files) {
                        (void)write_text(p, content);
                    }
                };

                const auto merged_src = merge_c_sources(paths);
                if (!merged_src) {
                    mr.error = merged_src.message();
                    continue;
                }
                if (const auto w = write_text(paths.front(), merged_src.value()); !w) {
                    rollback();
                    mr.error = w.message();
                    continue;
                }
                std::error_code ec;
                for (std::size_t k = 1U; k < paths.size(); ++k) {
                    std::filesystem::remove(paths[k], ec);
                }

                // Rewrite delinks.txt
                auto cur_delinks = parse_delinks_file(mod.spec.delinks);
                if (!cur_delinks) {
                    rollback();
                    mr.error = cur_delinks.message();
                    continue;
                }
                std::set<std::string> drop_lower;
                for (const auto& d : mr.absorbed_files) {
                    drop_lower.insert(lower_copy(forward_slashes(d)));
                }
                const auto keep_lower = lower_copy(forward_slashes(mr.keep_file));
                std::vector<DelinkSlice> updated_slices;
                for (auto& sl : cur_delinks.value().slices) {
                    const auto sl_low = lower_copy(forward_slashes(sl.name));
                    if (drop_lower.count(sl_low) != 0U) {
                        continue;
                    }
                    if (sl_low == keep_lower) {
                        sl.text_start = mr.start;
                        sl.text_end = mr.end;
                        sl.secs = {SectionSpan{".text", mr.start, mr.end,
                                               fmt::format("    .text start:0x{:08X} end:0x{:08X}", mr.start, mr.end)}};
                        if (const auto ro = run_rodata.find(mr.keep_file); ro != run_rodata.end()) {
                            set_rodata_span(sl, ro_name, ro->second.first, ro->second.second);
                        }
                    }
                    updated_slices.push_back(std::move(sl));
                }
                cur_delinks.value().slices = std::move(updated_slices);
                if (const auto w = write_text(mod.spec.delinks, render_delinks(cur_delinks.value())); !w) {
                    rollback();
                    mr.error = w.message();
                    continue;
                }

                // Rewrite build.json
                Json mjson = Json::parse(snap_manifest.value());
                auto& srcs = mjson.at("modules").at(mod_idx).at("sources");
                Json filtered = Json::array();
                for (const auto& entry : srcs) {
                    const auto f = entry.is_string() ? entry.get<std::string>() : entry.value("file", std::string{});
                    if (drop_lower.count(lower_copy(forward_slashes(f))) == 0U) {
                        filtered.push_back(entry);
                    }
                }
                srcs = std::move(filtered);
                if (const auto w = write_text(request.manifest, mjson.dump(2) + "\n"); !w) {
                    rollback();
                    mr.error = w.message();
                    continue;
                }

                // Verify module byte-exact via build_modules
                auto reloaded = load_build_manifest(request.manifest);
                if (!reloaded) {
                    rollback();
                    mr.error = reloaded.message();
                    continue;
                }
                BuildRequest breq;
                breq.manifest = std::move(reloaded.value());
                breq.config = request.config;
                breq.modules = {mod.spec.name};
                auto built = build_modules(breq);
                if (!built || built.value().modules.empty() || !built.value().modules.front().match) {
                    rollback();
                    mr.error = !built ? built.message() : "linked binary mismatch after merge";
                    continue;
                }

                mr.merged = true;
                report.merged_slices += mr.absorbed_files.size();
            }
        }

        report.modules.push_back(std::move(summary));
    }

    return report;
}

namespace {

bool is_ident_start(char ch) {
    const auto c = static_cast<unsigned char>(ch);
    return std::isalpha(c) != 0 || ch == '_';
}

bool is_ident_char(char ch) {
    const auto c = static_cast<unsigned char>(ch);
    return std::isalnum(c) != 0 || ch == '_';
}

bool contains_whole_ident(std::string_view text, std::string_view ident) {
    if (ident.empty() || text.size() < ident.size()) {
        return false;
    }
    std::size_t pos = 0;
    while ((pos = text.find(ident, pos)) != std::string_view::npos) {
        const bool left_ok = pos == 0 || !is_ident_char(text[pos - 1U]);
        const bool right_ok = pos + ident.size() >= text.size() || !is_ident_char(text[pos + ident.size()]);
        if (left_ok && right_ok) {
            return true;
        }
        pos += ident.size();
    }
    return false;
}

std::vector<std::string> extract_compact_disasm(const std::filesystem::path& text_s_path, std::uint32_t start,
                                                std::uint32_t end) {
    std::vector<std::string> out;
    const auto text = read_text(text_s_path);
    if (!text) {
        return out;
    }
    std::string pending_label;
    for (const auto& line : split_lines(text.value())) {
        const auto trimmed = trim_copy(line);
        if (trimmed.empty()) {
            continue;
        }
        // Label line like "func_80066E18:" or ".L80066E40:"
        if (trimmed.back() == ':' && trimmed.find(' ') == std::string::npos && trimmed.find('\t') == std::string::npos) {
            pending_label = trimmed;
            continue;
        }
        // Instruction line: "/* <off> <vaddr> <word> */  <insn>"
        const auto c_start = line.find("/*");
        const auto c_end = c_start != std::string::npos ? line.find("*/", c_start + 2U) : std::string::npos;
        if (c_start != std::string::npos && c_end != std::string::npos) {
            std::istringstream iss(line.substr(c_start + 2U, c_end - c_start - 2U));
            std::string off_tok;
            std::string addr_tok;
            if (iss >> off_tok >> addr_tok) {
                try {
                    const auto vaddr = static_cast<std::uint32_t>(std::stoul(addr_tok, nullptr, 16));
                    if (vaddr >= end && !out.empty()) {
                        break;
                    }
                    if (vaddr >= start && vaddr < end) {
                        if (!pending_label.empty()) {
                            out.push_back(pending_label);
                            pending_label.clear();
                        }
                        auto insn = trim_copy(line.substr(c_end + 2U));
                        const auto hash_pos = insn.find('#');
                        if (hash_pos != std::string::npos) {
                            insn = trim_copy(insn.substr(0, hash_pos));
                        }
                        out.push_back(fmt::format("{:08X}: {}", vaddr, insn));
                    } else {
                        pending_label.clear();
                    }
                } catch (...) {
                }
            }
        }
    }
    return out;
}

std::optional<std::string> load_hexrays_for_function(const std::filesystem::path& root, const std::string& mod_name,
                                                     const FunctionEntry& fn, const std::string& resolved_name) {
    const auto dir = root / "build" / "ida" / "decompiled" / path_from_utf8(lower_copy(mod_name));
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) {
        return std::nullopt;
    }
    std::vector<std::filesystem::path> candidates;
    if (!resolved_name.empty()) {
        candidates.push_back(dir / path_from_utf8(resolved_name + ".c"));
    }
    if (!fn.name.empty() && fn.name != resolved_name) {
        candidates.push_back(dir / path_from_utf8(fn.name + ".c"));
    }
    candidates.push_back(dir / path_from_utf8(fmt::format("func_{:08X}.c", fn.addr)));
    candidates.push_back(dir / path_from_utf8(fmt::format("sub_{:08X}.c", fn.addr)));
    candidates.push_back(dir / path_from_utf8(fmt::format("0x{:08x}.c", fn.addr)));
    auto normalize_lf = [](std::string s) {
        s.erase(std::remove(s.begin(), s.end(), '\r'), s.end());
        return trim_copy(s);
    };
    for (const auto& p : candidates) {
        if (std::filesystem::is_regular_file(p, ec)) {
            if (const auto txt = read_text(p)) {
                return normalize_lf(txt.value());
            }
        }
    }
    // Fall back to xrefs.json address lookup if symbol was renamed in IDA
    const auto xrefs_path = dir / "xrefs.json";
    if (std::filesystem::is_regular_file(xrefs_path, ec)) {
        if (const auto raw = read_text(xrefs_path)) {
            try {
                const auto j = Json::parse(raw.value());
                const auto addr_key_hi = fmt::format("0x{:08X}", fn.addr);
                const auto addr_key_lo = fmt::format("0x{:08x}", fn.addr);
                auto lookup_obj = [&](const Json& container) -> std::optional<std::string> {
                    if (!container.is_object()) {
                        return std::nullopt;
                    }
                    for (const auto& [k, v] : container.items()) {
                        if (!v.is_object()) {
                            continue;
                        }
                        const auto a = v.value("addr", std::string{});
                        if (iequals(a, addr_key_hi) || iequals(a, addr_key_lo) ||
                            (v.contains("addr") && v["addr"].is_number_unsigned() && v["addr"].get<std::uint32_t>() == fn.addr)) {
                            const auto p = dir / path_from_utf8(k + ".c");
                            if (std::filesystem::is_regular_file(p, ec)) {
                                if (const auto txt = read_text(p)) {
                                    return trim_copy(txt.value());
                                }
                            }
                        }
                    }
                    return std::nullopt;
                };
                if (j.contains("functions")) {
                    if (const auto hit = lookup_obj(j["functions"])) {
                        return hit;
                    }
                } else if (const auto hit = lookup_obj(j)) {
                    return hit;
                }
            } catch (...) {
            }
        }
    }
    return std::nullopt;
}

std::vector<std::pair<std::string, std::string>> load_project_headers(const std::filesystem::path& root,
                                                                      const std::string& mod_name) {
    std::vector<std::filesystem::path> paths;
    const auto inc_dir = root / "include";
    std::error_code ec;
    if (!std::filesystem::is_directory(inc_dir, ec)) {
        return {};
    }
    auto add_priority = [&](const std::string& rel) {
        const auto p = inc_dir / path_from_utf8(rel);
        if (std::filesystem::is_regular_file(p, ec)) {
            paths.push_back(p);
        }
    };
    add_priority(lower_copy(mod_name) + ".h");
    add_priority("common.h");
    add_priority("slus.h");
    add_priority("ram.h");

    std::vector<std::filesystem::path> rest;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(inc_dir, ec)) {
        if (ec || !entry.is_regular_file(ec)) {
            continue;
        }
        if (lower_copy(path_to_utf8(entry.path().extension())) != ".h") {
            continue;
        }
        if (std::find(paths.begin(), paths.end(), entry.path()) == paths.end()) {
            rest.push_back(entry.path());
        }
    }
    std::sort(rest.begin(), rest.end());
    paths.insert(paths.end(), rest.begin(), rest.end());

    std::vector<std::pair<std::string, std::string>> out;
    out.reserve(paths.size());
    for (const auto& p : paths) {
        if (const auto txt = read_text(p)) {
            out.emplace_back(relative_source_display(root, p), std::move(txt.value()));
        }
    }
    return out;
}

std::set<std::string> extract_candidate_type_names(std::string_view code) {
    static const std::set<std::string_view> ignored = {
        "void",     "char",    "short",   "int",      "long",     "signed",   "unsigned", "float",  "double",
        "const",    "volatile","extern",  "static",   "register", "auto",     "typedef",  "struct", "union",
        "enum",     "return",  "sizeof",  "u_char",   "u_short",  "u_int",    "u_long",   "s8",     "u8",
        "s16",      "u16",     "s32",     "u32",      "NULL",     "int8_t",   "uint8_t",  "int16_t","uint16_t",
        "int32_t",  "uint32_t","size_t",
    };
    std::set<std::string> types;
    std::size_t i = 0;
    while (i < code.size()) {
        // Skip comments
        if (i + 1U < code.size() && code[i] == '/' && code[i + 1U] == '*') {
            const auto end = code.find("*/", i + 2U);
            i = end == std::string_view::npos ? code.size() : end + 2U;
            continue;
        }
        if (i + 1U < code.size() && code[i] == '/' && code[i + 1U] == '/') {
            const auto end = code.find('\n', i + 2U);
            i = end == std::string_view::npos ? code.size() : end + 1U;
            continue;
        }
        if (!is_ident_start(code[i])) {
            ++i;
            continue;
        }
        const std::size_t start = i;
        while (i < code.size() && is_ident_char(code[i])) {
            ++i;
        }
        const std::string_view tok = code.substr(start, i - start);
        if (tok.size() < 2U || ignored.count(tok) != 0U) {
            continue;
        }
        // Heuristic: type identifiers in declarations are typically PascalCase, end in _t, or follow struct/enum/union
        const bool pascal = std::isupper(static_cast<unsigned char>(tok[0])) != 0 &&
                            std::any_of(tok.begin() + 1, tok.end(), [](char c) { return std::islower(static_cast<unsigned char>(c)) != 0; });
        const bool is_t = tok.size() > 2U && tok.substr(tok.size() - 2U) == "_t";
        if (pascal || is_t) {
            types.emplace(tok);
        }
    }
    return types;
}

std::optional<std::string> find_type_definition_in_headers(const std::vector<std::pair<std::string, std::string>>& headers,
                                                           const std::string& type_name, std::string& out_header) {
    for (const auto& [hpath, content] : headers) {
        if (!contains_whole_ident(content, type_name)) {
            continue;
        }
        const auto lines = split_lines(content);
        for (std::size_t i = 0; i < lines.size(); ++i) {
            const auto trimmed = trim_copy(lines[i]);
            const bool is_typedef_block = trimmed.rfind("typedef struct", 0) == 0 || trimmed.rfind("typedef enum", 0) == 0 ||
                                          trimmed.rfind("typedef union", 0) == 0;
            const bool is_named_block =
                (trimmed.rfind("struct ", 0) == 0 || trimmed.rfind("enum ", 0) == 0 || trimmed.rfind("union ", 0) == 0) &&
                contains_whole_ident(trimmed, type_name) && trimmed.find('{') != std::string::npos;
            const bool is_simple_typedef =
                trimmed.rfind("typedef ", 0) == 0 && !is_typedef_block && contains_whole_ident(trimmed, type_name) &&
                trimmed.find(';') != std::string::npos;

            if (is_simple_typedef) {
                out_header = hpath;
                return trimmed;
            }
            if (!is_typedef_block && !is_named_block) {
                continue;
            }
            // Collect brace-balanced block up to closing ';'
            int depth = 0;
            bool saw_brace = false;
            std::size_t end_line = i;
            for (std::size_t j = i; j < lines.size() && j < i + 160U; ++j) {
                for (char ch : lines[j]) {
                    if (ch == '{') {
                        ++depth;
                        saw_brace = true;
                    } else if (ch == '}') {
                        --depth;
                    }
                }
                end_line = j;
                if (saw_brace && depth <= 0 && lines[j].find(';') != std::string::npos) {
                    break;
                }
                if (!saw_brace && lines[j].find(';') != std::string::npos) {
                    break;
                }
            }
            if (!saw_brace || depth > 0) {
                continue;
            }
            const bool match_head = contains_whole_ident(lines[i], type_name);
            const bool match_tail = contains_whole_ident(lines[end_line], type_name);
            if (!match_head && !match_tail) {
                continue;
            }
            std::vector<std::string> block(lines.begin() + static_cast<std::ptrdiff_t>(i),
                                           lines.begin() + static_cast<std::ptrdiff_t>(end_line + 1U));
            out_header = hpath;
            return join_lines(block);
        }
    }
    return std::nullopt;
}

std::string decode_binary_data_snippet(const LoadedModuleImage& image,
                                       const std::map<std::string, std::pair<std::uint32_t, std::uint32_t>>& sections,
                                       std::uint32_t addr, const std::vector<ProtectedRange>& guarded) {
    if (addr < image.base) {
        return {};
    }
    const auto off = static_cast<std::size_t>(addr - image.base);
    // Stop before the next protected range.
    auto limit = image.bytes.size();
    for (const auto& range : guarded) {
        if (range.start > addr) {
            limit = std::min(limit, static_cast<std::size_t>(range.start - image.base));
        }
    }
    if (off >= limit) {
        return {};
    }
    auto in_section = [&](const char* name) {
        const auto it = sections.find(name);
        return it != sections.end() && addr >= it->second.first && addr < it->second.second;
    };
    if (!in_section(".rodata") && !in_section(".data") && !in_section(".sdata")) {
        return {};
    }

    auto read_u32_le = [&](std::size_t o) -> std::uint32_t {
        return static_cast<std::uint32_t>(image.bytes[o]) | (static_cast<std::uint32_t>(image.bytes[o + 1U]) << 8U) |
               (static_cast<std::uint32_t>(image.bytes[o + 2U]) << 16U) |
               (static_cast<std::uint32_t>(image.bytes[o + 3U]) << 24U);
    };

    // Detect jump table: 3+ consecutive 4-byte aligned pointers into .text
    const auto text_it = sections.find(".text");
    if ((addr & 3U) == 0U && text_it != sections.end() && off + 12U <= limit) {
        std::vector<std::uint32_t> targets;
        for (std::size_t k = 0; k < 24U && off + (k + 1U) * 4U <= limit; ++k) {
            const auto w = read_u32_le(off + k * 4U);
            if ((w & 3U) == 0U && w >= text_it->second.first && w < text_it->second.second) {
                targets.push_back(w);
            } else {
                break;
            }
        }
        if (targets.size() >= 3U) {
            std::string s = fmt::format("jump table ({}+ entries): ", targets.size());
            for (std::size_t k = 0; k < std::min<std::size_t>(targets.size(), 8U); ++k) {
                if (k > 0U) {
                    s += ", ";
                }
                s += fmt::format("0x{:08X}", targets[k]);
            }
            if (targets.size() > 8U) {
                s += ", ...";
            }
            return s;
        }
    }

    // Detect printable ASCII C string (>= 3 chars before NUL)
    std::string str;
    bool terminated = false;
    for (std::size_t k = 0; k < 64U && off + k < limit; ++k) {
        const auto b = image.bytes[off + k];
        if (b == 0U) {
            terminated = true;
            break;
        }
        if (b == '\n') {
            str += "\\n";
        } else if (b == '\r') {
            str += "\\r";
        } else if (b == '\t') {
            str += "\\t";
        } else if (b >= 0x20U && b <= 0x7EU) {
            str.push_back(static_cast<char>(b));
        } else {
            str.clear();
            break;
        }
    }
    if (terminated && str.size() >= 3U) {
        return "str \"" + str + "\"";
    }

    // Otherwise emit up to 4 raw 32-bit hex words (skip all-zero buffers)
    if ((addr & 3U) == 0U && off + 4U <= limit) {
        std::vector<std::uint32_t> words;
        bool any_nonzero = false;
        for (std::size_t k = 0; k < 4U && off + (k + 1U) * 4U <= limit; ++k) {
            const auto w = read_u32_le(off + k * 4U);
            if (w != 0U) {
                any_nonzero = true;
            }
            words.push_back(w);
        }
        if (any_nonzero) {
            std::string s = "words:";
            for (const auto w : words) {
                s += fmt::format(" 0x{:08X}", w);
            }
            return s;
        }
    }
    return {};
}

std::map<std::string, std::vector<std::string>> find_callee_callsites(const std::filesystem::path& root,
                                                                      const std::string& mod_name,
                                                                      const std::set<std::string>& untyped_callees) {
    std::map<std::string, std::vector<std::string>> out;
    if (untyped_callees.empty()) {
        return out;
    }
    const auto src_dir = root / "src";
    std::error_code ec;
    if (!std::filesystem::is_directory(src_dir, ec)) {
        return out;
    }
    std::vector<std::filesystem::path> files;
    const auto mod_src = src_dir / path_from_utf8(lower_copy(mod_name));
    if (std::filesystem::is_directory(mod_src, ec)) {
        for (const auto& entry : std::filesystem::recursive_directory_iterator(mod_src, ec)) {
            if (!ec && entry.is_regular_file(ec) && lower_copy(path_to_utf8(entry.path().extension())) == ".c") {
                files.push_back(entry.path());
            }
        }
    }
    for (const auto& entry : std::filesystem::recursive_directory_iterator(src_dir, ec)) {
        if (!ec && entry.is_regular_file(ec) && lower_copy(path_to_utf8(entry.path().extension())) == ".c") {
            if (std::find(files.begin(), files.end(), entry.path()) == files.end()) {
                files.push_back(entry.path());
            }
        }
    }

    std::set<std::string> remaining = untyped_callees;
    for (const auto& p : files) {
        if (remaining.empty()) {
            break;
        }
        const auto txt = read_text(p);
        if (!txt) {
            continue;
        }
        std::vector<std::string> hits;
        for (const auto& name : remaining) {
            if (txt.value().find(name + "(") != std::string::npos) {
                hits.push_back(name);
            }
        }
        if (hits.empty()) {
            continue;
        }
        const auto rel = relative_source_display(root, p);
        const auto lines = split_lines(txt.value());
        for (std::size_t idx = 0; idx < lines.size(); ++idx) {
            for (const auto& name : hits) {
                auto& bucket = out[name];
                if (bucket.size() >= 2U) {
                    continue;
                }
                const auto pos = lines[idx].find(name + "(");
                if (pos != std::string::npos && (pos == 0U || !is_ident_char(lines[idx][pos - 1U]))) {
                    bucket.push_back(fmt::format("{}:{}: {}", rel, idx + 1U, trim_copy(lines[idx])));
                    if (bucket.size() >= 2U) {
                        remaining.erase(name);
                    }
                }
            }
        }
    }
    return out;
}

}  // namespace

Result<FunctionContextReport> build_function_context(const FunctionContextRequest& request) {
    if (request.manifest.empty() || request.module.empty()) {
        return Error{"exe context needs a build manifest and --module"};
    }
    auto manifest = load_build_manifest(request.manifest);
    if (!manifest) {
        return manifest.error();
    }

    const BuildModule* mod = nullptr;
    const BuildModule* slus_mod = nullptr;
    for (const auto& m : manifest.value().modules) {
        if (module_matches(m, request.module)) {
            mod = &m;
        }
        if (iequals(m.spec.name, "slus")) {
            slus_mod = &m;
        }
    }
    if (mod == nullptr) {
        return Error{"unknown module '" + request.module + "'"};
    }

    const auto guarded = load_protected_ranges(mod->spec);
    if (!guarded) {
        return guarded.error();
    }
    const auto owner = mod->spec.name + " range";
    PSD_TRY(check_protected_span(guarded.value(), owner, request.start,
                                 request.end && *request.end > request.start ? *request.end : request.start + 1U));

    const auto root = request.manifest.parent_path().empty() ? std::filesystem::path(".") : request.manifest.parent_path();
    auto fn_path = request.functions_file;
    if (fn_path.empty()) {
        fn_path = root / "asm" / mod->spec.binary.filename() / "functions.txt";
    }
    const auto funcs = load_functions_file(fn_path);
    if (!funcs) {
        return funcs.error();
    }

    std::vector<FunctionEntry> chosen;
    std::uint32_t end_addr = 0;
    const std::size_t effective_count = (!request.end.has_value() && request.count == 0U) ? 1U : request.count;
    if (effective_count > 0U) {
        std::optional<std::size_t> start_idx;
        for (std::size_t i = 0; i < funcs.value().size(); ++i) {
            if (funcs.value()[i].addr == request.start) {
                start_idx = i;
                break;
            }
        }
        if (!start_idx) {
            return Error{fmt::format("0x{:08X} is not a function start in {}", request.start, path_to_utf8(fn_path))};
        }
        const auto stop = std::min(funcs.value().size(), start_idx.value() + effective_count);
        for (std::size_t i = start_idx.value(); i < stop; ++i) {
            chosen.push_back(funcs.value()[i]);
        }
        end_addr = chosen.back().addr + chosen.back().size;
    } else {
        end_addr = request.end.value();
        if (end_addr <= request.start) {
            return Error{"--end must be greater than --start"};
        }
        for (const auto& f : funcs.value()) {
            if (f.addr >= request.start && f.addr + f.size <= end_addr) {
                chosen.push_back(f);
            }
        }
        if (chosen.empty()) {
            return Error{fmt::format("no functions found inside [0x{:08X}, 0x{:08X})", request.start, end_addr)};
        }
    }

    PSD_TRY(check_protected_span(guarded.value(), owner, request.start, end_addr));
    std::vector<ProtectedRange> slus_guarded;
    if (slus_mod != nullptr && slus_mod != mod) {
        auto loaded = load_protected_ranges(slus_mod->spec);
        if (!loaded) {
            return loaded.error();
        }
        slus_guarded = std::move(loaded.value());
    }

    auto parsed_delinks = parse_delinks_file(mod->spec.delinks);
    if (!parsed_delinks) {
        return parsed_delinks.error();
    }
    std::map<std::string, std::pair<std::uint32_t, std::uint32_t>> slus_sections;
    if (slus_mod != nullptr && slus_mod != mod) {
        if (const auto slus_dl = parse_delinks_file(slus_mod->spec.delinks)) {
            slus_sections = slus_dl.value().sections;
        }
    }

    auto image = load_module_image(mod->spec);
    if (!image) {
        return image.error();
    }

    const auto mod_syms = parse_symbol_addrs(mod->spec.symbols);
    const auto slus_syms = (slus_mod != nullptr && slus_mod != mod) ? parse_symbol_addrs(slus_mod->spec.symbols)
                                                                    : std::map<std::uint32_t, std::string>{};

    std::map<std::uint32_t, std::string> all_syms = slus_syms;
    for (const auto& [addr, name] : mod_syms) {
        all_syms[addr] = name;
    }

    std::map<std::uint32_t, FunctionEntry> fn_by_addr;
    for (const auto& f : funcs.value()) {
        fn_by_addr[f.addr] = f;
    }
    std::map<std::uint32_t, FunctionEntry> slus_fn_by_addr;
    if (image.value().is_overlay && slus_mod != nullptr) {
        if (const auto slus_fns = load_functions_file(root / "asm" / slus_mod->spec.binary.filename() / "functions.txt")) {
            for (const auto& f : slus_fns.value()) {
                slus_fn_by_addr[f.addr] = f;
            }
        }
    }

    std::vector<ScannedReloc> scanned_relocs;
    std::set<std::pair<std::uint32_t, std::string>> scanned_targets;
    // Hardware/fixed RAM addresses (0x1F80xxxx, 0x801Fxxxx, and gaps between sections)
    std::set<std::uint32_t> extra_ram_addrs;
    scan_mips_relocs(image.value(), request.start, end_addr, mod->spec.name, parsed_delinks.value().sections,
                     slus_sections, slus_mod != nullptr ? slus_mod->spec.name : std::string{}, scanned_relocs,
                     scanned_targets, &extra_ram_addrs);

    std::map<std::uint32_t, JumpTable> tables;
    for (const auto& f : chosen) {
        for (auto& t : find_jump_tables(image.value(), f, guarded.value())) {
            if (t.bounded) {
                scanned_targets.erase({t.base, mod->spec.name});
                tables.emplace(t.base, std::move(t));
            }
        }
    }
    {
        std::map<std::uint32_t, std::uint32_t> lui_hi;
        for (std::uint32_t pc = request.start; pc + 4U <= end_addr; pc += 4U) {
            if (pc < image.value().base) {
                continue;
            }
            const auto off = static_cast<std::size_t>(pc - image.value().base);
            if (off + 4U > image.value().bytes.size()) {
                continue;
            }
            const auto word = static_cast<std::uint32_t>(image.value().bytes[off]) |
                              (static_cast<std::uint32_t>(image.value().bytes[off + 1U]) << 8U) |
                              (static_cast<std::uint32_t>(image.value().bytes[off + 2U]) << 16U) |
                              (static_cast<std::uint32_t>(image.value().bytes[off + 3U]) << 24U);
            const auto op = (word >> 26U) & 0x3FU;
            const auto rs = (word >> 21U) & 0x1FU;
            const auto rt = (word >> 16U) & 0x1FU;
            const auto imm = word & 0xFFFFU;
            if (op == 15U) {
                lui_hi[rt] = imm;
                continue;
            }
            const bool is_mem_addiu = (op == 9U) || (op >= 32U && op <= 37U) || (op >= 40U && op <= 43U);
            const bool is_ori = (op == 13U);
            if ((is_mem_addiu || is_ori) && lui_hi.count(rs) != 0U) {
                const auto hi = lui_hi[rs] << 16U;
                const auto target = is_ori ? (hi | imm) : static_cast<std::uint32_t>(static_cast<std::int64_t>(hi) + sign_extend_16(imm));
                if ((target >= 0x1F800000U && target < 0x1F810000U) || (target >= 0x801F0000U && target < 0x80200000U)) {
                    extra_ram_addrs.insert(target);
                }
            }
        }
    }

    // Check slice status & target file
    std::string target_c_file;
    std::string slice_status;
    for (const auto& sl : parsed_delinks.value().slices) {
        if (!sl.has_text) {
            continue;
        }
        if (request.start >= sl.text_start && end_addr <= sl.text_end) {
            target_c_file = sl.name;
            slice_status = fmt::format("already sliced in `{}` [0x{:08X}, 0x{:08X})", sl.name, sl.text_start, sl.text_end);
            break;
        }
        if ((sl.text_end == request.start || sl.text_start == end_addr) &&
            may_auto_merge(*mod, sl, request.start, end_addr)) {
            target_c_file = sl.name;
            slice_status = fmt::format("adjacent to `{}` [0x{:08X}, 0x{:08X}) (extend via `psd exe slice`)", sl.name,
                                       sl.text_start, sl.text_end);
        }
    }
    const auto range = find_compiler_range(*mod, request.start, end_addr);
    if (slice_status.empty()) {
        const auto expected = (!image.value().is_overlay && !iequals(mod->spec.name, "slus"))
                                  ? fmt::format("src/exe/{}/{}_{:08X}.c", mod->spec.name, mod->spec.name, request.start)
                                  : fmt::format("src/{}/{}_{:08X}.c", mod->spec.name, mod->spec.name, request.start);
        slice_status = fmt::format("new slice `{}`", expected);
        if (range && range.value() != nullptr) {
            for (const auto& sl : parsed_delinks.value().slices) {
                if (sl.has_text && (sl.text_end == request.start || sl.text_start == end_addr) &&
                    find_compiler_range(*mod, std::min(sl.text_start, request.start), std::max(sl.text_end, end_addr))) {
                    slice_status += fmt::format(", next to `{}` [0x{:08X}, 0x{:08X})", sl.name, sl.text_start, sl.text_end);
                }
            }
        }
    }

    std::ostringstream md;
    md << fmt::format("## Context: {} [0x{:08X}, 0x{:08X}) ({} bytes, {} func{})\n\n", mod->spec.name, request.start,
                      end_addr, end_addr - request.start, chosen.size(), chosen.size() == 1U ? "" : "s");
    md << "- **Slice:** " << slice_status << "\n";
    if (!range) {
        md << "- **Compiler:** " << range.message() << "\n";
    } else if (!mod->compiler_ranges.empty()) {
        const auto local = target_c_file.empty() ? BuildSource{} : find_source(*mod, root, target_c_file);
        const auto settings = effective_settings(manifest.value(), *mod, range.value(), local);
        md << "- **Compiler:** `" << settings.text() << "`";
        if (range.value() != nullptr) {
            md << fmt::format(" from compiler range [0x{:08X}, 0x{:08X})", range.value()->start, range.value()->end);
        }
        md << "\n";
        if (settings.optimize == "-O3") {
            md << "- **Inlining:** `-O3` copies small functions into later callers in the same file, so keep a helper "
                  "and its callers together in one file.\n";
        }
        if (range.value() != nullptr && !range.value()->note.empty()) {
            md << "- **Note:** " << range.value()->note << "\n";
        }
    }
    md << "- **Functions:** ";
    for (std::size_t i = 0; i < chosen.size(); ++i) {
        if (i > 0U) {
            md << ", ";
        }
        const auto sym = all_syms.count(chosen[i].addr) != 0U ? all_syms[chosen[i].addr] : chosen[i].name;
        md << fmt::format("`{}` (0x{:08X}, 0x{:X}B)", sym, chosen[i].addr, chosen[i].size);
    }
    md << "\n";

    // Existing file snippet if already sliced or adjacent
    if (!target_c_file.empty()) {
        const auto c_path = root / path_from_utf8(target_c_file);
        if (const auto txt = read_text(c_path)) {
            const auto lines = split_lines(txt.value());
            if (!lines.empty()) {
                md << "\n### Existing `" << target_c_file << "` (" << lines.size() << " lines)\n```c\n";
                if (lines.size() <= 45U) {
                    md << join_lines(lines);
                } else {
                    for (std::size_t i = 0; i < 20U; ++i) {
                        md << lines[i] << "\n";
                    }
                    md << fmt::format("/* ... {} lines omitted ... */\n", lines.size() - 40U);
                    for (std::size_t i = lines.size() - 20U; i < lines.size(); ++i) {
                        md << lines[i] << "\n";
                    }
                }
                md << "```\n";
            }
        }
    }

    // Compact MIPS disassembly
    const auto text_s_path = root / "asm" / mod->spec.binary.filename() / "text.s";
    const auto disasm_lines = extract_compact_disasm(text_s_path, request.start, end_addr);
    if (!disasm_lines.empty()) {
        md << "\n### MIPS Disassembly\n```asm\n";
        md << join_lines(disasm_lines);
        md << "```\n";
    }

    // Offline Hex-Rays C
    if (request.include_hexrays) {
        for (const auto& f : chosen) {
            const auto sym = all_syms.count(f.addr) != 0U ? all_syms[f.addr] : f.name;
            if (const auto hr = load_hexrays_for_function(root, mod->spec.name, f, sym)) {
                md << fmt::format("\n### Hex-Rays ({} @ 0x{:08X})\n```c\n{}\n```\n", sym, f.addr, *hr);
            }
        }
    }

    // Resolve referenced symbols, interior offsets, headers, structs, callees, and data snippets
    const auto text_it = parsed_delinks.value().sections.find(".text");
    const std::uint32_t mod_text_lo = text_it != parsed_delinks.value().sections.end() ? text_it->second.first : 0U;
    const std::uint32_t mod_text_hi = text_it != parsed_delinks.value().sections.end() ? text_it->second.second : 0U;
    const auto slus_text_it = slus_sections.find(".text");
    const std::uint32_t slus_text_lo = slus_text_it != slus_sections.end() ? slus_text_it->second.first : 0U;
    const std::uint32_t slus_text_hi = slus_text_it != slus_sections.end() ? slus_text_it->second.second : 0U;

    std::set<std::string> wanted_symbols;
    std::set<std::string> referenced_callees;
    std::vector<std::string> ref_rows;
    std::vector<std::string> data_rows;

    for (const auto& f : chosen) {
        const auto sym = all_syms.count(f.addr) != 0U ? all_syms[f.addr] : f.name;
        wanted_symbols.insert(sym);
    }

    auto resolve_symbol_or_interior = [&](std::uint32_t addr, const std::string& tmod) -> std::pair<std::string, std::string> {
        const auto& sym_map = (slus_mod != nullptr && tmod == slus_mod->spec.name) ? slus_syms : mod_syms;
        if (const auto it = sym_map.find(addr); it != sym_map.end()) {
            return {it->second, it->second};
        }
        const auto& f_map = (slus_mod != nullptr && tmod == slus_mod->spec.name) ? slus_fn_by_addr : fn_by_addr;
        if (const auto fit = f_map.find(addr); fit != f_map.end()) {
            return {fit->second.name, fit->second.name};
        }
        // Interior data/bss offset lookup: nearest preceding non-text symbol within 0x1000 bytes
        const bool is_text = (tmod == mod->spec.name && addr >= mod_text_lo && addr < mod_text_hi) ||
                             (slus_mod != nullptr && tmod == slus_mod->spec.name && addr >= slus_text_lo && addr < slus_text_hi);
        if (!is_text && !sym_map.empty()) {
            auto ub = sym_map.upper_bound(addr);
            if (ub != sym_map.begin()) {
                --ub;
                if (addr > ub->first && (addr - ub->first) < 0x1000U) {
                    return {ub->second, fmt::format("{} + 0x{:X}", ub->second, addr - ub->first)};
                }
            }
        }
        const std::string fallback = is_text ? fmt::format("func_{:08X}", addr) : fmt::format("D_{:08X}", addr);
        return {fallback, fallback};
    };

    for (const auto& [taddr, tmod] : scanned_targets) {
        const auto [base_sym, display_sym] = resolve_symbol_or_interior(taddr, tmod);
        wanted_symbols.insert(base_sym);
        const bool is_fn = fn_by_addr.count(taddr) != 0U || slus_fn_by_addr.count(taddr) != 0U ||
                           (tmod == mod->spec.name && taddr >= mod_text_lo && taddr < mod_text_hi) ||
                           (slus_mod != nullptr && tmod == slus_mod->spec.name && taddr >= slus_text_lo && taddr < slus_text_hi);
        if (is_fn && !(taddr >= request.start && taddr < end_addr)) {
            referenced_callees.insert(base_sym);
        }
        std::string extra;
        const auto* hidden = find_protected_range(tmod == mod->spec.name ? guarded.value() : slus_guarded, taddr, taddr + 1U);
        if (hidden != nullptr) {
            extra = fmt::format(", protected [0x{:08X}, 0x{:08X}): reference it as extern only", hidden->start, hidden->end);
        } else if (tmod == mod->spec.name && !is_fn) {
            const auto snippet =
                decode_binary_data_snippet(image.value(), parsed_delinks.value().sections, taddr, guarded.value());
            if (!snippet.empty()) {
                data_rows.push_back(fmt::format("- `0x{:08X}` (`{}`): {}", taddr, display_sym, snippet));
            }
        }
        ref_rows.push_back(
            fmt::format("- `0x{:08X}` → `{}` ({}{}{})", taddr, display_sym, tmod, is_fn ? ", fn" : ", data", extra));
    }

    // Load headers & match declarations, fixed RAM macros, and transitive structs
    const auto headers = load_project_headers(root, mod->spec.name);
    std::vector<std::string> matched_decls;
    std::set<std::string> decl_dedup;
    std::set<std::string> prototyped_callees;

    for (const auto& [hpath, content] : headers) {
        const auto lines = split_lines(content);
        for (const auto& line : lines) {
            const auto trimmed = trim_copy(line);
            if (trimmed.empty() || trimmed[0] == '/' || trimmed[0] == '*') {
                continue;
            }
            // Fixed RAM macros from ram.h
            if (!extra_ram_addrs.empty() && trimmed.rfind("#define ", 0) == 0) {
                for (const auto raddr : extra_ram_addrs) {
                    const auto hex_hi = fmt::format("0x{:08X}", raddr);
                    const auto hex_lo = fmt::format("0x{:08x}", raddr);
                    if (trimmed.find(hex_hi) != std::string::npos || trimmed.find(hex_lo) != std::string::npos) {
                        const auto entry = fmt::format("{}  /* {} */", trimmed, hpath);
                        if (decl_dedup.insert(trimmed).second) {
                            matched_decls.push_back(entry);
                        }
                    }
                }
                continue;
            }
            if (trimmed[0] == '#') {
                continue;
            }
            const bool looks_decl = trimmed.rfind("extern ", 0) == 0 ||
                                    (trimmed.find('(') != std::string::npos && trimmed.find(';') != std::string::npos);
            if (!looks_decl) {
                continue;
            }
            for (const auto& sym : wanted_symbols) {
                if (contains_whole_ident(trimmed, sym)) {
                    if (referenced_callees.count(sym) != 0U && trimmed.find(sym + "(") != std::string::npos) {
                        prototyped_callees.insert(sym);
                    }
                    if (decl_dedup.insert(trimmed).second) {
                        matched_decls.push_back(fmt::format("{}  /* {} */", trimmed, hpath));
                    }
                }
            }
        }
    }

    if (!ref_rows.empty()) {
        md << "\n### Referenced Symbols\n";
        for (const auto& r : ref_rows) {
            md << r << "\n";
        }
    }

    if (!matched_decls.empty()) {
        md << "\n### Header Declarations\n```c\n";
        for (const auto& d : matched_decls) {
            md << d << "\n";
        }
        md << "```\n";
    }

    // Transitive struct/enum extraction from matched header declarations
    if (!matched_decls.empty() && request.max_structs > 0U) {
        std::set<std::string> visited_types;
        std::vector<std::string> frontier;
        for (const auto& d : matched_decls) {
            for (const auto& t : extract_candidate_type_names(d)) {
                if (visited_types.insert(t).second) {
                    frontier.push_back(t);
                }
            }
        }
        std::vector<std::pair<std::string, std::string>> resolved_types;
        for (int depth = 0; depth < 3 && !frontier.empty() && resolved_types.size() < request.max_structs; ++depth) {
            std::vector<std::string> next_frontier;
            for (const auto& tname : frontier) {
                if (resolved_types.size() >= request.max_structs) {
                    break;
                }
                std::string hpath;
                if (const auto def = find_type_definition_in_headers(headers, tname, hpath)) {
                    resolved_types.emplace_back(hpath, *def);
                    for (const auto& nested : extract_candidate_type_names(*def)) {
                        if (visited_types.insert(nested).second) {
                            next_frontier.push_back(nested);
                        }
                    }
                }
            }
            frontier = std::move(next_frontier);
        }
        if (!resolved_types.empty()) {
            md << "\n### Referenced Types\n```c\n";
            for (const auto& [hpath, def] : resolved_types) {
                md << "/* " << hpath << " */\n" << def;
                if (!def.empty() && def.back() != '\n') {
                    md << "\n";
                }
            }
            md << "```\n";
        }
    }

    // Existing call-site snippets for callees lacking a header prototype
    std::set<std::string> untyped_callees;
    for (const auto& c : referenced_callees) {
        if (prototyped_callees.count(c) == 0U) {
            untyped_callees.insert(c);
        }
    }
    const auto callsites = find_callee_callsites(root, mod->spec.name, untyped_callees);
    if (!callsites.empty()) {
        md << "\n### Untyped Callee Call Sites\n";
        for (const auto& [callee, lines] : callsites) {
            for (const auto& l : lines) {
                md << "- `" << callee << "` → `" << l << "`\n";
            }
        }
    }

    if (!tables.empty()) {
        md << "\n### Jump Tables\n";
        for (const auto& [base, t] : tables) {
            md << fmt::format("- `0x{:08X}`, {} entries, used by the jump at `0x{:08X}`:", base, t.entries.size(), t.jump);
            for (std::size_t k = 0; k < t.entries.size();) {
                auto last = k;
                while (last + 1U < t.entries.size() && t.entries[last + 1U] == t.entries[k]) {
                    ++last;
                }
                const auto index = last == k ? fmt::format("{}", k) : fmt::format("{}-{}", k, last);
                md << fmt::format(" [{}] {:08X}", index, t.entries[k]);
                k = last + 1U;
            }
            md << "\n";
        }
    }

    if (!data_rows.empty()) {
        md << "\n### Referenced Data / Rodata\n";
        for (const auto& r : data_rows) {
            md << r << "\n";
        }
    }

    FunctionContextReport report;
    report.module_name = mod->spec.name;
    report.start = request.start;
    report.end = end_addr;
    report.function_count = chosen.size();
    report.markdown = md.str();
    return report;
}

}  // namespace psd
