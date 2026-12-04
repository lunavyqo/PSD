#include <doctest/doctest.h>
#include <fmt/format.h>
#include <nlohmann/json.hpp>

TEST_CASE("ordered json and fmt keep their contracts") {
    nlohmann::ordered_json json;
    json["b"] = 1;
    json["a"] = 2;
    CHECK(json.dump() == "{\"b\":1,\"a\":2}");
    CHECK(fmt::format("{}", 3) == "3");
}
