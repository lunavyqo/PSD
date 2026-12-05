#include "psd/result.hpp"

#include <doctest/doctest.h>

namespace {

psd::Result<int> parse_positive(int value) {
    if (value <= 0) {
        return psd::Error{"not positive"};
    }
    return value;
}

psd::Result<int> double_positive(int value) {
    PSD_TRY_ASSIGN(parsed, parse_positive(value));
    return parsed * 2;
}

}  // namespace

TEST_CASE("result carries a value or an error") {
    const psd::Result<int> ok = 7;
    CHECK(ok.ok());
    CHECK(ok.value() == 7);

    const auto bad = psd::Result<int>::failure("missing");
    CHECK_FALSE(bad.ok());
    CHECK(bad.message() == "missing");

    const auto done = psd::Result<void>::success();
    CHECK(done.ok());
    const auto failed = psd::Result<void>::failure("nope");
    CHECK_FALSE(failed.ok());
    CHECK(failed.message() == "nope");

    const auto doubled = double_positive(3);
    CHECK(doubled.ok());
    CHECK(doubled.value() == 6);
    const auto rejected = double_positive(0);
    CHECK_FALSE(rejected.ok());
    CHECK(rejected.message() == "not positive");
}
