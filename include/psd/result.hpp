#pragma once

#include <string>
#include <utility>
#include <variant>

namespace psd {

struct Error {
    std::string message;
};

template <typename T>
class Result {
public:
    Result(T value) : storage_(std::move(value)) {}
    Result(Error error) : storage_(std::move(error)) {}

    static Result success(T value) { return Result(std::move(value)); }
    static Result failure(std::string message) { return Result(Error{std::move(message)}); }

    [[nodiscard]] bool ok() const noexcept { return std::holds_alternative<T>(storage_); }
    [[nodiscard]] explicit operator bool() const noexcept { return ok(); }

    [[nodiscard]] T& value() & { return std::get<T>(storage_); }
    [[nodiscard]] const T& value() const& { return std::get<T>(storage_); }
    [[nodiscard]] T&& value() && { return std::get<T>(std::move(storage_)); }

    [[nodiscard]] const Error& error() const { return std::get<Error>(storage_); }
    [[nodiscard]] const std::string& message() const { return std::get<Error>(storage_).message; }

private:
    std::variant<T, Error> storage_;
};

template <>
class Result<void> {
public:
    Result() : ok_(true) {}
    Result(Error error) : ok_(false), error_(std::move(error)) {}

    static Result success() { return Result(); }
    static Result failure(std::string message) { return Result(Error{std::move(message)}); }

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ok_; }
    [[nodiscard]] const Error& error() const { return error_; }
    [[nodiscard]] const std::string& message() const { return error_.message; }

private:
    bool ok_ = false;
    Error error_{};
};

}  // namespace psd

#define PSD_TRY(expr)                                     \
    do {                                                  \
        auto _psd_try_result = (expr);                    \
        if (!_psd_try_result.ok()) {                      \
            return ::psd::Error{_psd_try_result.message()}; \
        }                                                 \
    } while (false)

#define PSD_TRY_ASSIGN(name, expr)                            \
    auto name##_psd_result_ = (expr);                         \
    if (!name##_psd_result_.ok()) {                           \
        return ::psd::Error{name##_psd_result_.message()};    \
    }                                                         \
    auto name = std::move(name##_psd_result_.value())
