#ifndef PACKET_ANALYZER_OPTIONAL_COMPAT_H
#define PACKET_ANALYZER_OPTIONAL_COMPAT_H

// Use the standard implementation whenever the compiler provides it.
#if defined(__has_include)
#  if __has_include(<optional>)
#    include <optional>
#  else
#    define PACKET_ANALYZER_OPTIONAL_FALLBACK 1
#  endif
#else
#  define PACKET_ANALYZER_OPTIONAL_FALLBACK 1
#endif

#if defined(PACKET_ANALYZER_OPTIONAL_FALLBACK)
#include <utility>

namespace std {

struct nullopt_t {
    explicit constexpr nullopt_t(int) {}
};

constexpr nullopt_t nullopt(0);

template <typename T>
class optional {
public:
    optional() : engaged_(false) {}
    optional(nullopt_t) : engaged_(false) {}
    optional(const T& value) : value_(value), engaged_(true) {}
    optional(T&& value) : value_(std::move(value)), engaged_(true) {}

    explicit operator bool() const { return engaged_; }
    T& operator*() { return value_; }
    const T& operator*() const { return value_; }
    T* operator->() { return &value_; }
    const T* operator->() const { return &value_; }

private:
    T value_{};
    bool engaged_;
};

} // namespace std
#endif

#endif // PACKET_ANALYZER_OPTIONAL_COMPAT_H
