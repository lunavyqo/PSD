#include "psd/exe_link.hpp"

#include "psd/psx_check.hpp"
#include "psd/psx_exe.hpp"
#include "psd/util.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <optional>
#include <thread>
#include <utility>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace psd {
namespace {

void write_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2U] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3U] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

std::optional<std::uint32_t> parse_hex_token(std::string_view text) {
    if (text.empty() || text.size() > 8U) {
        return std::nullopt;
    }
    std::uint32_t value = 0;
    for (const char character : text) {
        value <<= 4U;
        if (character >= '0' && character <= '9') {
            value |= static_cast<std::uint32_t>(character - '0');
        } else if (character >= 'a' && character <= 'f') {
            value |= static_cast<std::uint32_t>(character - 'a' + 10);
        } else if (character >= 'A' && character <= 'F') {
            value |= static_cast<std::uint32_t>(character - 'A' + 10);
        } else {
            return std::nullopt;
        }
    }
    return value;
}

bool zeros_from(std::span<const std::uint8_t> bytes, std::size_t at) {
    for (std::size_t index = at; index < bytes.size(); ++index) {
        if (bytes[index] != 0) {
            return false;
        }
    }
    return true;
}

bool is_psx_exe(std::span<const std::uint8_t> bytes) {
    static constexpr std::uint8_t kMagic[] = {'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'};
    return bytes.size() >= sizeof(kMagic) && std::memcmp(bytes.data(), kMagic, sizeof(kMagic)) == 0;
}

std::string forward_slashes(std::string text) {
    for (char& character : text) {
        if (character == '\\') {
            character = '/';
        }
    }
    return text;
}

std::string normalize_key(std::string_view text) {
    auto out = forward_slashes(std::string(text));
    while (out.size() >= 2U && out[0] == '.' && out[1] == '/') {
        out.erase(0, 2);
    }
    return out;
}

std::string drop_extension(std::string text) {
    const auto slash = text.find_last_of('/');
    const auto dot = text.find_last_of('.');
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
        text.resize(dot);
    }
    return text;
}

bool override_matches(std::string_view key, std::string_view include) {
    const auto left = normalize_key(key);
    const auto right = normalize_key(include);
    if (left.empty() || right.empty()) {
        return false;
    }
    if (left == right) {
        return true;
    }
    if (drop_extension(left) == drop_extension(right)) {
        return true;
    }
    if (left.find('/') == std::string::npos) {
        const auto slash = right.find_last_of('/');
        const auto base = slash == std::string::npos ? right : right.substr(slash + 1U);
        if (drop_extension(left) == drop_extension(std::string(base))) {
            return true;
        }
    }
    return false;
}

struct ScriptLine {
    std::string text;
    std::string newline;
    bool include = false;
    std::size_t path_begin = 0;
    std::size_t path_end = 0;
    std::string path;
};

std::vector<ScriptLine> split_script(std::string_view script) {
    std::vector<ScriptLine> lines;
    std::size_t cursor = 0;
    while (cursor < script.size()) {
        auto end = script.find('\n', cursor);
        const bool has_newline = end != std::string_view::npos;
        if (!has_newline) {
            end = script.size();
        }
        auto body = script.substr(cursor, end - cursor);
        ScriptLine line;
        if (!body.empty() && body.back() == '\r') {
            body.remove_suffix(1);
            line.newline = has_newline ? "\r\n" : "";
        } else {
            line.newline = has_newline ? "\n" : "";
        }
        line.text = std::string(body);
        std::size_t index = 0;
        while (index < line.text.size() && (line.text[index] == ' ' || line.text[index] == '\t')) {
            ++index;
        }
        constexpr std::string_view kInclude = "include";
        if (index + kInclude.size() <= line.text.size() && line.text.compare(index, kInclude.size(), kInclude) == 0) {
            auto after = index + kInclude.size();
            if (after >= line.text.size() || line.text[after] == ' ' || line.text[after] == '\t') {
                while (after < line.text.size() && (line.text[after] == ' ' || line.text[after] == '\t')) {
                    ++after;
                }
                auto stop = after;
                while (stop < line.text.size() && line.text[stop] != ' ' && line.text[stop] != '\t') {
                    ++stop;
                }
                if (stop > after) {
                    auto path = line.text.substr(after, stop - after);
                    if (path.size() >= 2U && path.front() == '"' && path.back() == '"') {
                        path = path.substr(1, path.size() - 2U);
                        after += 1U;
                        stop -= 1U;
                    }
                    line.include = true;
                    line.path_begin = after;
                    line.path_end = stop;
                    line.path = normalize_key(path);
                }
            }
        }
        lines.push_back(std::move(line));
        cursor = has_newline ? end + 1U : script.size();
    }
    return lines;
}

std::string join_script(const std::vector<ScriptLine>& lines) {
    std::string out;
    for (const auto& line : lines) {
        out += line.text;
        out += line.newline;
    }
    return out;
}

struct OverridePlan {
    std::string text;
    std::vector<AppliedOverride> applied;
    std::vector<std::size_t> unmatched;
};

Result<OverridePlan> plan_overrides(std::string_view script, const std::vector<LinkOverride>& overrides,
                                    const std::filesystem::path& override_dir) {
    for (const auto& override : overrides) {
        if (override.name.empty() || override.object.empty()) {
            return Error{"an override needs a name and an object path"};
        }
    }
    auto lines = split_script(script);
    std::vector<int> chosen(lines.size(), -1);
    std::vector<char> used(overrides.size(), 0);
    std::vector<AppliedOverride> directory_applied;
    for (std::size_t line_index = 0; line_index < lines.size(); ++line_index) {
        if (!lines[line_index].include) {
            continue;
        }
        int match = -1;
        for (std::size_t override_index = 0; override_index < overrides.size(); ++override_index) {
            if (!override_matches(overrides[override_index].name, lines[line_index].path)) {
                continue;
            }
            if (match >= 0) {
                return Error{"override '" + overrides[static_cast<std::size_t>(match)].name + "' and '" +
                             overrides[override_index].name + "' both match " + lines[line_index].path};
            }
            match = static_cast<int>(override_index);
        }
        if (match >= 0) {
            chosen[line_index] = match;
            used[static_cast<std::size_t>(match)] = 1;
        }
    }
    if (!override_dir.empty()) {
        std::error_code error;
        if (!std::filesystem::is_directory(override_dir, error)) {
            return Error{"override directory " + path_to_utf8(override_dir) + " was not found"};
        }
        for (std::size_t line_index = 0; line_index < lines.size(); ++line_index) {
            if (!lines[line_index].include || chosen[line_index] >= 0) {
                continue;
            }
            const auto candidate = override_dir / path_from_utf8(lines[line_index].path);
            if (!std::filesystem::is_regular_file(candidate, error)) {
                continue;
            }
            const auto written = forward_slashes(path_to_utf8(candidate));
            lines[line_index].text.replace(lines[line_index].path_begin, lines[line_index].path_end - lines[line_index].path_begin,
                                           written);
            AppliedOverride applied;
            applied.original = lines[line_index].path;
            applied.written = written;
            applied.source = written;
            lines[line_index].path = written;
            chosen[line_index] = -2;
            directory_applied.push_back(std::move(applied));
        }
    }
    OverridePlan plan;
    for (std::size_t line_index = 0; line_index < lines.size(); ++line_index) {
        if (chosen[line_index] < 0) {
            continue;
        }
        const auto override_index = static_cast<std::size_t>(chosen[line_index]);
        const auto written = forward_slashes(overrides[override_index].object);
        lines[line_index].text.replace(lines[line_index].path_begin, lines[line_index].path_end - lines[line_index].path_begin, written);
        AppliedOverride applied;
        applied.original = lines[line_index].path;
        applied.written = written;
        applied.source = overrides[override_index].object;
        plan.applied.push_back(std::move(applied));
    }
    plan.applied.insert(plan.applied.end(), directory_applied.begin(), directory_applied.end());
    plan.text = join_script(lines);
    for (std::size_t index = 0; index < overrides.size(); ++index) {
        if (used[index] == 0) {
            plan.unmatched.push_back(index);
        }
    }
    return plan;
}

Result<void> materialize_overrides(const std::filesystem::path& script_path, OverridePlan& plan) {
    auto directory = script_path.parent_path();
    for (std::size_t index = 0; index < plan.applied.size(); ++index) {
        auto& applied = plan.applied[index];
        const auto source = path_from_utf8(applied.source);
        std::error_code error;
        if (!std::filesystem::is_regular_file(source, error)) {
            return Error{"override object " + applied.source + " was not found"};
        }
        auto written = applied.written;
        if (path_from_utf8(written).is_absolute()) {
            const auto relative = "override/" + std::to_string(index) + "_" + path_to_utf8(source.filename());
            const auto at = plan.text.find(written);
            if (at == std::string::npos) {
                return Error{"internal link error: override path was not written into the linker script"};
            }
            plan.text.replace(at, written.size(), relative);
            written = relative;
            applied.written = relative;
        }
        const auto destination = directory / path_from_utf8(written);
        std::filesystem::create_directories(destination.parent_path(), error);
        if (error) {
            return Error{"could not create " + path_to_utf8(destination.parent_path())};
        }
        std::filesystem::copy_file(source, destination, std::filesystem::copy_options::overwrite_existing, error);
        if (error) {
            return Error{"could not copy " + applied.source + " into the link"};
        }
    }
    const auto bytes = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(plan.text.data()), plan.text.size());
    return write_binary_file(script_path, bytes);
}

Result<void> import_script(const std::filesystem::path& source, const std::filesystem::path& directory) {
    const auto bytes = read_binary_file(source);
    if (!bytes) {
        return bytes.error();
    }
    const std::string text(bytes.value().begin(), bytes.value().end());
    for (const auto& line : split_script(text)) {
        if (!line.include || path_from_utf8(line.path).is_absolute()) {
            continue;
        }
        const auto from = source.parent_path() / path_from_utf8(line.path);
        std::error_code error;
        if (!std::filesystem::is_regular_file(from, error)) {
            continue;
        }
        const auto destination = directory / path_from_utf8(line.path);
        std::filesystem::create_directories(destination.parent_path(), error);
        if (error) {
            return Error{"could not create " + path_to_utf8(destination.parent_path())};
        }
        std::filesystem::copy_file(from, destination, std::filesystem::copy_options::overwrite_existing, error);
        if (error) {
            return Error{"could not copy " + path_to_utf8(from)};
        }
    }
    return write_binary_file(directory / source.filename(), bytes.value());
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

WorkDir make_work_dir() {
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
    work.path = std::filesystem::temp_directory_path() / ("psd-link-" + name);
    std::error_code error;
    std::filesystem::remove_all(work.path, error);
    std::filesystem::create_directories(work.path, error);
    return work;
}

Result<std::uint32_t> payload_size(std::span<const std::uint8_t> image, std::uint32_t reference_text) {
    const auto align = [](std::uint64_t value) -> Result<std::uint32_t> {
        const auto up = (value + 0x7FFULL) & ~0x7FFULL;
        if (up > 0xFFFFFFFFULL) {
            return Error{"PS-X EXE text is too large"};
        }
        return static_cast<std::uint32_t>(up);
    };
    if ((reference_text % 0x800U) == 0U && (image.size() <= reference_text || zeros_from(image, reference_text))) {
        return reference_text;
    }
    return align(image.size());
}

std::uint32_t address_of(std::size_t offset, std::uint32_t address_base, std::size_t header_bytes) {
    if (offset < header_bytes) {
        return static_cast<std::uint32_t>(offset);
    }
    const auto delta = offset - header_bytes;
    if (delta > 0xFFFFFFFFULL - address_base) {
        return 0xFFFFFFFFU;
    }
    return address_base + static_cast<std::uint32_t>(delta);
}

}  // namespace

Result<CpeImage> expand_cpe(std::span<const std::uint8_t> cpe, std::string_view map) {
    if (cpe.size() < 4U || cpe[0] != static_cast<std::uint8_t>('C') || cpe[1] != static_cast<std::uint8_t>('P') ||
        cpe[2] != static_cast<std::uint8_t>('E') || cpe[3] != 1U) {
        return Error{"PSYLINK output is not a CPE file"};
    }
    struct Chunk {
        std::uint32_t address = 0;
        std::uint32_t length = 0;
        std::size_t offset = 0;
    };
    std::vector<Chunk> chunks;
    std::size_t cursor = 4U;
    bool ended = false;
    while (cursor < cpe.size()) {
        const auto kind = cpe[cursor];
        ++cursor;
        if (kind == 0U) {
            if (cursor != cpe.size()) {
                return Error{"PSYLINK CPE has data after the end record"};
            }
            ended = true;
            break;
        }
        if (kind == 1U) {
            if (cursor + 8U > cpe.size()) {
                return Error{"PSYLINK CPE data record is truncated"};
            }
            const auto address = static_cast<std::uint32_t>(cpe[cursor]) | (static_cast<std::uint32_t>(cpe[cursor + 1U]) << 8U) |
                                 (static_cast<std::uint32_t>(cpe[cursor + 2U]) << 16U) |
                                 (static_cast<std::uint32_t>(cpe[cursor + 3U]) << 24U);
            const auto length = static_cast<std::uint32_t>(cpe[cursor + 4U]) | (static_cast<std::uint32_t>(cpe[cursor + 5U]) << 8U) |
                                (static_cast<std::uint32_t>(cpe[cursor + 6U]) << 16U) |
                                (static_cast<std::uint32_t>(cpe[cursor + 7U]) << 24U);
            cursor += 8U;
            if (static_cast<std::uint64_t>(length) > cpe.size() - cursor) {
                return Error{"PSYLINK CPE data record is truncated"};
            }
            if (length != 0U) {
                chunks.push_back(Chunk{address, length, cursor});
            }
            cursor += length;
        } else if (kind == 2U) {
            if (cursor + 4U > cpe.size()) {
                return Error{"PSYLINK CPE run address is truncated"};
            }
            cursor += 4U;
        } else if (kind == 8U) {
            if (cursor >= cpe.size()) {
                return Error{"PSYLINK CPE unit record is truncated"};
            }
            ++cursor;
        } else {
            return Error{"PSYLINK CPE has an unsupported record"};
        }
    }
    if (!ended) {
        return Error{"PSYLINK CPE is truncated"};
    }

    struct Piece {
        std::uint32_t start = 0;
        std::uint32_t length = 0;
    };
    std::vector<Piece> pieces;
    std::size_t map_cursor = 0;
    while (map_cursor < map.size()) {
        auto end = map.find('\n', map_cursor);
        if (end == std::string_view::npos) {
            end = map.size();
        }
        auto line = map.substr(map_cursor, end - map_cursor);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        map_cursor = end < map.size() ? end + 1U : end;
        std::vector<std::string> tokens;
        std::string token;
        for (const char character : line) {
            if (character == ' ' || character == '\t') {
                if (!token.empty()) {
                    tokens.push_back(std::move(token));
                    token.clear();
                }
            } else {
                token.push_back(character);
            }
        }
        if (!token.empty()) {
            tokens.push_back(std::move(token));
        }
        if (tokens.size() < 3U) {
            continue;
        }
        const auto start = parse_hex_token(tokens[0]);
        const auto stop = parse_hex_token(tokens[1]);
        const auto length = parse_hex_token(tokens[2]);
        if (!start || !stop || !length) {
            continue;
        }
        if (length.value() != 0U) {
            const auto end_address = static_cast<std::uint64_t>(start.value()) + length.value();
            if (end_address == 0U || end_address - 1U != stop.value()) {
                return Error{"PSYLINK map length does not match its start and stop"};
            }
        }
        pieces.push_back(Piece{start.value(), length.value()});
    }

    bool any = false;
    std::uint64_t min_start = 0;
    std::uint64_t max_end = 0;
    const auto include = [&](std::uint64_t start, std::uint64_t end) {
        if (!any || start < min_start) {
            min_start = start;
        }
        if (!any || end > max_end) {
            max_end = end;
        }
        any = true;
    };
    for (const auto& piece : pieces) {
        include(piece.start, static_cast<std::uint64_t>(piece.start) + piece.length);
    }
    if (!any) {
        for (const auto& chunk : chunks) {
            include(chunk.address, static_cast<std::uint64_t>(chunk.address) + chunk.length);
        }
    }
    if (!any) {
        return CpeImage{};
    }
    if (max_end < min_start) {
        return Error{"PSYLINK output covers too wide an address range"};
    }
    const auto span = max_end - min_start;
    if (span > 32ULL * 1024ULL * 1024ULL) {
        return Error{"PSYLINK output covers too wide an address range"};
    }
    CpeImage image;
    image.base = static_cast<std::uint32_t>(min_start);
    image.bytes.assign(static_cast<std::size_t>(span), 0);
    std::vector<char> occupied(image.bytes.size(), 0);
    for (const auto& chunk : chunks) {
        const auto chunk_start = static_cast<std::uint64_t>(chunk.address);
        const auto chunk_end = chunk_start + chunk.length;
        if (chunk_start < min_start || chunk_end > max_end) {
            return Error{"PSYLINK output falls outside the map"};
        }
        const auto dest = static_cast<std::size_t>(chunk_start - min_start);
        for (std::uint32_t index = 0; index < chunk.length; ++index) {
            if (occupied[dest + index] != 0) {
                return Error{"PSYLINK CPE places two chunks at the same address"};
            }
            occupied[dest + index] = 1;
            image.bytes[dest + index] = cpe[chunk.offset + index];
        }
    }
    return image;
}

Result<std::vector<std::uint8_t>> pack_psx_exe(std::span<const std::uint8_t> reference, std::uint32_t load_address,
                                               std::span<const std::uint8_t> image) {
    const auto info = parse_psx_exe_header(reference);
    if (!info) {
        return info.error();
    }
    if (load_address != info.value().load_addr) {
        return Error{fmt::format("linked image load address 0x{:08X} does not match the PS-X EXE header 0x{:08X}", load_address,
                                 info.value().load_addr)};
    }
    const auto payload = payload_size(image, info.value().text_size);
    if (!payload) {
        return payload.error();
    }
    const auto bytes = 0x800U + static_cast<std::uint64_t>(payload.value());
    if (bytes > 0xFFFFFFFFULL) {
        return Error{"PS-X EXE text is too large"};
    }
    std::vector<std::uint8_t> out(static_cast<std::size_t>(bytes), 0);
    const auto header = std::min<std::size_t>(reference.size(), 0x800U);
    std::memcpy(out.data(), reference.data(), header);
    write_u32(out, 0x1C, payload.value());
    const auto copy = std::min(image.size(), static_cast<std::size_t>(payload.value()));
    if (copy != 0U) {
        std::memcpy(out.data() + 0x800, image.data(), copy);
    }
    const auto covered = 0x800ULL + static_cast<std::uint64_t>(info.value().text_size);
    if (payload.value() == info.value().text_size && static_cast<std::uint64_t>(reference.size()) > covered) {
        for (std::size_t index = static_cast<std::size_t>(covered); index < reference.size(); ++index) {
            out.push_back(reference[index]);
        }
    }
    return out;
}

std::vector<std::uint8_t> pack_overlay(std::span<const std::uint8_t> image, std::optional<std::size_t> reference_size) {
    std::vector<std::uint8_t> out(image.begin(), image.end());
    if (reference_size && out.size() > reference_size.value() && zeros_from(out, reference_size.value())) {
        out.resize(reference_size.value());
    }
    return out;
}

BinaryMismatch compare_load_binary(std::span<const std::uint8_t> produced, std::span<const std::uint8_t> reference,
                                   std::uint32_t address_base, std::size_t header_bytes) {
    BinaryMismatch result;
    const auto count = std::min(produced.size(), reference.size());
    for (std::size_t index = 0; index < count; ++index) {
        if (produced[index] == reference[index]) {
            continue;
        }
        result.match = false;
        result.offset = index;
        result.expected = reference[index];
        result.actual = produced[index];
        result.address = address_of(index, address_base, header_bytes);
        return result;
    }
    if (produced.size() == reference.size()) {
        return result;
    }
    result.match = false;
    result.offset = count;
    result.expected = count < reference.size() ? reference[count] : static_cast<std::uint8_t>(0);
    result.actual = count < produced.size() ? produced[count] : static_cast<std::uint8_t>(0);
    result.address = address_of(count, address_base, header_bytes);
    return result;
}

std::string format_binary_mismatch(const BinaryMismatch& mismatch) {
    return fmt::format("mismatch at file offset 0x{:X} address 0x{:08X} expected {:02X} actual {:02X}", mismatch.offset,
                       mismatch.address, mismatch.expected, mismatch.actual);
}

Result<LinkScript> apply_link_overrides(std::string_view script, const std::vector<LinkOverride>& overrides,
                                        const std::filesystem::path& override_dir) {
    auto plan = plan_overrides(script, overrides, override_dir);
    if (!plan) {
        return plan.error();
    }
    if (!plan.value().unmatched.empty()) {
        const auto index = plan.value().unmatched.front();
        return Error{"override '" + overrides[index].name + "' does not match an object in the linker script"};
    }
    LinkScript out;
    out.text = std::move(plan.value().text);
    out.applied = std::move(plan.value().applied);
    return out;
}

Result<std::vector<ExeLinkResult>> link_exe_modules(const ExeLinkRequest& request) {
    if (request.output.empty()) {
        return Error{"link output path is missing"};
    }
    if (request.script.empty() && request.modules.empty()) {
        return Error{"link needs a delink or a linker script"};
    }
    if (!request.script.empty() && !request.modules.empty()) {
        return Error{"link accepts either a linker script or a delink, not both"};
    }
    auto work = make_work_dir();
    if (!std::filesystem::is_directory(work.path)) {
        return Error{"could not create a directory for the linker"};
    }

    struct Job {
        std::string name;
        std::filesystem::path script;
        std::filesystem::path reference;
        bool raw = false;
        std::optional<std::uint32_t> expected_base;
        std::filesystem::path output;
    };
    std::vector<Job> jobs;
    if (!request.script.empty()) {
        const auto imported = import_script(request.script, work.path);
        if (!imported) {
            return imported.error();
        }
        Job job;
        job.name = path_to_utf8(request.script.stem());
        job.script = work.path / request.script.filename();
        job.raw = true;
        job.expected_base = request.raw_base;
        if (!request.verify.empty()) {
            job.reference = request.verify;
        }
        if (!request.force_raw && !request.raw_base.has_value() && !request.verify.empty()) {
            const auto header = read_binary_file(request.verify);
            if (!header) {
                return header.error();
            }
            if (is_psx_exe(header.value())) {
                job.raw = false;
                job.expected_base.reset();
            }
        }
        job.output = request.output;
        jobs.push_back(std::move(job));
    } else {
        const bool single = request.modules.size() == 1U;
        const auto default_workers = std::min<int>(4, std::max<int>(1, static_cast<int>(std::thread::hardware_concurrency())));
        const int worker_count =
            std::min<int>(static_cast<int>(request.modules.size()), request.jobs > 0 ? request.jobs : default_workers);
        const bool isolate_jobs = !single && worker_count > 1;
        if (request.prepared.empty()) {
            DelinkOptions options;
            options.output = isolate_jobs ? (work.path / "delink") : work.path;
            options.modules = request.modules;
            const auto report = delink(options);
            if (!report) {
                return report.error();
            }
            if (isolate_jobs) {
                for (std::size_t index = 0; index < request.modules.size(); ++index) {
                    const auto job_dir = work.path / ("mod_" + std::to_string(index));
                    const auto imported = import_script(options.output / (request.modules[index].name + ".lnk"), job_dir);
                    if (!imported) {
                        return imported.error();
                    }
                }
            }
        } else {
            for (std::size_t index = 0; index < request.modules.size(); ++index) {
                const auto& spec = request.modules[index];
                PSD_TRY(check_protected_ranges(spec));
                const auto target_dir = isolate_jobs ? (work.path / ("mod_" + std::to_string(index))) : work.path;
                const auto imported = import_script(request.prepared / (spec.name + ".lnk"), target_dir);
                if (!imported) {
                    return imported.error();
                }
            }
        }
        if (!single) {
            std::error_code error;
            if (std::filesystem::is_regular_file(request.output, error)) {
                return Error{"link output for more than one module must be a directory"};
            }
            std::filesystem::create_directories(request.output, error);
            if (error) {
                return Error{"could not create " + path_to_utf8(request.output)};
            }
        }
        for (std::size_t index = 0; index < request.modules.size(); ++index) {
            const auto& spec = request.modules[index];
            const auto binary = read_binary_file(spec.binary);
            if (!binary) {
                return binary.error();
            }
            Job job;
            job.name = spec.name;
            const auto job_dir = isolate_jobs ? (work.path / ("mod_" + std::to_string(index))) : work.path;
            job.script = job_dir / (spec.name + ".lnk");
            job.reference = spec.binary;
            job.raw = request.force_raw || !is_psx_exe(binary.value());
            if (job.raw) {
                job.expected_base = spec.base;
            }
            if (single) {
                job.output = request.output;
            } else {
                job.output = request.output / (spec.name + (job.raw ? ".bin" : ".exe"));
            }
            jobs.push_back(std::move(job));
        }
    }

    std::vector<char> override_used(request.overrides.size(), 0);
    for (const auto& job : jobs) {
        const auto script_bytes = read_binary_file(job.script);
        if (!script_bytes) {
            return script_bytes.error();
        }
        const std::string script_text(script_bytes.value().begin(), script_bytes.value().end());
        auto plan = plan_overrides(script_text, request.overrides, request.override_dir);
        if (!plan) {
            return Error{job.name + ": " + plan.message()};
        }
        if (const auto imports = request.imports.find(job.name); imports != request.imports.end()) {
            auto& text = plan.value().text;
            if (!text.empty() && text.back() != '\n') {
                text += "\r\n";
            }
            for (const auto& [name, address] : imports->second) {
                text += fmt::format("{} equ ${:08X}\r\n", name, address);
            }
        }
        for (std::size_t index = 0; index < request.overrides.size(); ++index) {
            bool unmatched = false;
            for (const auto missed : plan.value().unmatched) {
                if (missed == index) {
                    unmatched = true;
                }
            }
            if (!unmatched) {
                override_used[index] = 1;
            }
        }
        const auto staged = materialize_overrides(job.script, plan.value());
        if (!staged) {
            return Error{job.name + ": " + staged.message()};
        }
    }
    for (std::size_t index = 0; index < request.overrides.size(); ++index) {
        if (override_used[index] == 0) {
            return Error{"override '" + request.overrides[index].name + "' does not match an object in the linker script"};
        }
    }

    auto run_one = [&](const Job& job) -> Result<ExeLinkResult> {
        auto linked = link_psyq_script(job.script);
        if (!linked) {
            return Error{job.name + ": " + linked.message()};
        }
        const auto directory = job.script.parent_path();
        const auto cpe = read_binary_file(directory / "linked.cpe");
        if (!cpe) {
            return cpe.error();
        }
        const auto map = read_binary_file(directory / "linked.map");
        if (!map) {
            return map.error();
        }
        const std::string map_text(map.value().begin(), map.value().end());
        auto image = expand_cpe(cpe.value(), map_text);
        if (!image) {
            return Error{job.name + ": " + image.message()};
        }
        if (job.expected_base && image.value().base != job.expected_base.value()) {
            return Error{fmt::format("{}: linked image starts at 0x{:08X}, expected 0x{:08X}", job.name, image.value().base,
                                     job.expected_base.value())};
        }
        std::vector<std::uint8_t> packed;
        std::uint32_t address_base = image.value().base;
        std::size_t header_bytes = 0;
        if (job.raw) {
            std::optional<std::size_t> reference_size;
            if (!job.reference.empty()) {
                const auto reference = read_binary_file(job.reference);
                if (!reference) {
                    return reference.error();
                }
                reference_size = reference.value().size();
            }
            packed = pack_overlay(image.value().bytes, reference_size);
        } else {
            const auto reference = read_binary_file(job.reference);
            if (!reference) {
                return reference.error();
            }
            auto exe = pack_psx_exe(reference.value(), image.value().base, image.value().bytes);
            if (!exe) {
                return Error{job.name + ": " + exe.message()};
            }
            packed = std::move(exe.value());
            const auto info = parse_psx_exe_header(packed);
            if (!info) {
                return info.error();
            }
            address_base = info.value().load_addr;
            header_bytes = 0x800U;
        }
        const auto written = write_binary_file(job.output, packed);
        if (!written) {
            return written.error();
        }
        ExeLinkResult result;
        result.name = job.name;
        result.output = job.output;
        result.raw = job.raw;
        if (!request.verify.empty()) {
            if (jobs.size() != 1U) {
                return Error{"--verify compares one linked binary"};
            }
            const auto expected = read_binary_file(request.verify);
            if (!expected) {
                return expected.error();
            }
            result.verified = true;
            result.compare = compare_load_binary(packed, expected.value(), address_base, header_bytes);
        }
        return result;
    };

    const auto default_workers = std::min<int>(4, std::max<int>(1, static_cast<int>(std::thread::hardware_concurrency())));
    const int worker_count =
        std::min<int>(static_cast<int>(jobs.size()), request.jobs > 0 ? request.jobs : default_workers);

    std::vector<ExeLinkResult> results;
    results.reserve(jobs.size());
    if (worker_count <= 1 || jobs.size() <= 1U) {
        for (const auto& job : jobs) {
            auto result = run_one(job);
            if (!result) {
                return result.error();
            }
            results.push_back(std::move(result.value()));
        }
        return results;
    }

    std::vector<std::optional<Result<ExeLinkResult>>> per_job(jobs.size());
    std::atomic<std::size_t> next_index{0};
    std::vector<std::thread> workers;
    workers.reserve(static_cast<std::size_t>(worker_count));
    for (int worker = 0; worker < worker_count; ++worker) {
        workers.emplace_back([&]() {
            while (true) {
                const auto index = next_index.fetch_add(1U);
                if (index >= jobs.size()) {
                    break;
                }
                per_job[index] = run_one(jobs[index]);
            }
        });
    }
    for (auto& worker : workers) {
        worker.join();
    }
    for (std::size_t index = 0; index < jobs.size(); ++index) {
        if (!per_job[index] || !per_job[index].value()) {
            return per_job[index] ? per_job[index].value().error() : Error{"internal link worker error"};
        }
        results.push_back(std::move(per_job[index].value().value()));
    }
    return results;
}

}  // namespace psd
