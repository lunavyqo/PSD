#include "psd/exe_tools.hpp"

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

std::map<std::uint32_t, std::string> parse_symbol_addrs(const std::filesystem::path& path) {
    std::map<std::uint32_t, std::string> out;
    const auto text = read_text(path);
    if (!text) {
        return out;
    }
    static const std::regex sym_re(R"(^(\S+)\s+kind:\S+\s+addr:0x([0-9A-Fa-f]+)\b)");
    for (const auto& line : split_lines(text.value())) {
        std::smatch m;
        const auto trimmed = trim_copy(line);
        if (std::regex_search(trimmed, m, sym_re)) {
            const auto addr = static_cast<std::uint32_t>(std::stoul(m[2].str(), nullptr, 16));
            out[addr] = m[1].str();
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
    static const std::regex rel_re(R"(^from:0x([0-9A-Fa-f]+)\b)");
    for (const auto& line : split_lines(text.value())) {
        std::smatch m;
        const auto trimmed = trim_copy(line);
        if (std::regex_search(trimmed, m, rel_re)) {
            out.insert(static_cast<std::uint32_t>(std::stoul(m[1].str(), nullptr, 16)));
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
};

struct LoadedModuleImage {
    std::uint32_t base = 0;
    std::vector<std::uint8_t> bytes;
    std::optional<std::uint32_t> gp;
    bool is_overlay = false;
};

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
                      std::set<std::pair<std::uint32_t, std::string>>& out_targets) {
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

    auto classify = [&](std::uint32_t addr) -> std::string {
        if (mod_lo < mod_hi && addr >= mod_lo && addr < mod_hi) {
            return mod_name;
        }
        if (image.is_overlay && !slus_name.empty() && slus_lo < slus_hi && addr >= slus_lo && addr < slus_hi) {
            return slus_name;
        }
        return {};
    };

    std::map<std::uint32_t, std::pair<std::uint32_t, std::uint32_t>> pending_lui;
    std::set<std::pair<std::uint32_t, std::string>> seen;
    auto push_reloc = [&](std::uint32_t from, std::string kind, std::uint32_t to, const std::string& tmod) {
        if (seen.insert({from, kind}).second) {
            out_relocs.push_back(ScannedReloc{from, std::move(kind), to, tmod});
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
            if (!tmod.empty() && !(op == 2U && target >= start && target < end)) {
                push_reloc(pc, "jump", target, tmod);
                out_targets.insert({target, tmod});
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
            if (rd != 0U) {
                pending_lui.erase(rd);
            }
            const auto funct = word & 0x3FU;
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

Result<void> append_lines_to_file(const std::filesystem::path& path, const std::vector<std::string>& lines) {
    if (lines.empty()) {
        return {};
    }
    std::string content;
    std::error_code ec;
    if (std::filesystem::is_regular_file(path, ec)) {
        const auto existing = read_text(path);
        if (!existing) {
            return existing.error();
        }
        content = existing.value();
        if (!content.empty() && content.back() != '\n') {
            content.push_back('\n');
        }
    }
    content += join_lines(lines);
    return write_text(path, content);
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

bool is_simple_text_slice(const DelinkSlice& sl) {
    return sl.secs.size() == 1U && sl.secs[0].name == ".text";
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

    const auto mod_opt = inherit_str(matched_mod->optimize, manifest.value().optimize, "-O2");
    const auto mod_sd = inherit_str(matched_mod->small_data, manifest.value().small_data, "-G8");
    const auto mod_comp = inherit_str(matched_mod->compiler, manifest.value().compiler, {});

    CompileInput input;
    input.source = matched_src->file;
    input.output = compiled_obj;
    input.optimize = inherit_str(request.optimize, matched_src->optimize, mod_opt);
    input.small_data = inherit_str(request.small_data, matched_src->small_data, mod_sd);
    input.includes = manifest.value().includes;
    input.includes.insert(input.includes.end(), matched_mod->includes.begin(), matched_mod->includes.end());
    input.includes.insert(input.includes.end(), matched_src->includes.begin(), matched_src->includes.end());
    input.defines = manifest.value().defines;
    input.defines.insert(input.defines.end(), matched_mod->defines.begin(), matched_mod->defines.end());
    input.defines.insert(input.defines.end(), matched_src->defines.begin(), matched_src->defines.end());
    const auto profile = !request.compiler.empty() ? request.compiler : inherit_str(matched_src->compiler, mod_comp, {});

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

    if (request.probe) {
        std::vector<std::string> profiles = {""};
        for (const auto& prof : config.value().compilers) {
            profiles.push_back(prof.name);
        }
        const std::vector<std::string> opts = {"-O2", "-O1", "-O0"};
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
                const auto d = diff_psyq_objects(target_obj.value(), parsed.value(), diff_opts);
                if (!d) {
                    row.error = d.message();
                    report.probe_rows.push_back(std::move(row));
                    continue;
                }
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
    report.match = diff.value().match;
    report.diff = std::move(diff.value());

    if (request.verify && report.match) {
        const auto t_ver = std::chrono::steady_clock::now();
        BuildRequest breq;
        breq.manifest = manifest.value();
        breq.config = request.config;
        breq.show_diff = true;
        breq.modules = {matched_mod->spec.name};
        auto built = build_modules(breq);
        report.verify_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_ver).count();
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
        if (iequals(m.spec.name, request.module)) {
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

    if (!request.source_file.empty()) {
        report.source_file = forward_slashes(request.source_file);
    } else if (!image.value().is_overlay && !iequals(mod->spec.name, "slus")) {
        report.source_file = fmt::format("src/exe/{}/{}_{:08X}.c", mod->spec.name, mod->spec.name, request.start);
    } else {
        report.source_file = fmt::format("src/{}/{}_{:08X}.c", mod->spec.name, mod->spec.name, request.start);
    }

    for (const auto& f : chosen) {
        if (existing_syms.find(f.addr) == existing_syms.end()) {
            report.added_symbols.push_back(fmt::format("{} kind:function(size=0x{:X}) addr:0x{:08X}", f.name, f.size, f.addr));
            existing_syms[f.addr] = f.name;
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
            report.added_relocs.push_back(
                fmt::format("from:0x{:08X} kind:{} to:0x{:08X} module:{}", r.from, r.kind, r.to, r.module));
        }
    }

    if (request.dry_run) {
        return report;
    }

    DelinkSlice added;
    added.name = report.source_file;
    added.has_text = true;
    added.text_start = request.start;
    added.text_end = end_addr;
    added.secs.push_back(SectionSpan{".text", request.start, end_addr,
                                     fmt::format("    .text start:0x{:08X} end:0x{:08X}", request.start, end_addr)});
    parsed_delinks.value().slices.push_back(std::move(added));
    std::stable_sort(parsed_delinks.value().slices.begin(), parsed_delinks.value().slices.end(),
                     [](const DelinkSlice& a, const DelinkSlice& b) { return a.text_start < b.text_start; });

    if (const auto r = write_text(mod->spec.delinks, render_delinks(parsed_delinks.value())); !r) {
        return r.error();
    }
    if (const auto r = append_lines_to_file(mod->spec.symbols, report.added_symbols); !r) {
        return r.error();
    }
    if (slus_mod != nullptr && !report.added_cross_symbols.empty()) {
        if (const auto r = append_lines_to_file(slus_mod->spec.symbols, report.added_cross_symbols); !r) {
            return r.error();
        }
    }
    if (const auto r = append_lines_to_file(mod->spec.relocs, report.added_relocs); !r) {
        return r.error();
    }

    // Update build.json sources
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

    // Create stub .c file if missing
    const auto c_path = root / path_from_utf8(report.source_file);
    std::error_code ec;
    if (!std::filesystem::exists(c_path, ec)) {
        std::filesystem::create_directories(c_path.parent_path(), ec);
        std::vector<std::string> lines = {"#include \"common.h\""};
        const auto mod_hdr = mod->spec.name + ".h";
        if (std::filesystem::is_regular_file(root / "include" / mod_hdr, ec)) {
            lines.push_back("#include \"" + mod_hdr + "\"");
        }
        lines.emplace_back();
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
        auto parsed = parse_delinks_file(mod.spec.delinks);
        if (!parsed) {
            return parsed.error();
        }
        MergeModuleSummary summary;
        summary.module_name = mod.spec.name;
        summary.slice_count = parsed.value().slices.size();

        std::vector<std::vector<std::size_t>> run_indices;
        const auto& slices = parsed.value().slices;
        std::size_t i = 0;
        while (i < slices.size()) {
            if (!is_simple_text_slice(slices[i])) {
                ++i;
                continue;
            }
            const auto base_flags = find_source_flags(mod, root, slices[i].name);
            if (!std::get<0>(base_flags)) {
                ++i;
                continue;
            }
            std::vector<std::size_t> run = {i};
            while (i + 1U < slices.size() && is_simple_text_slice(slices[i + 1U])) {
                const auto nxt_flags = find_source_flags(mod, root, slices[i + 1U].name);
                if (slices[i].text_end == slices[i + 1U].text_start && base_flags == nxt_flags) {
                    run.push_back(i + 1U);
                    ++i;
                } else {
                    break;
                }
            }
            if (run.size() > 1U) {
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

}  // namespace psd
