// SPDX-License-Identifier: BSD-2-Clause
// Lightweight, zero-dependency C++26 test harness for sub-second host iteration.
#pragma once

#include <cstdio>
#include <cstdlib>
#include <source_location>

namespace qtest {

struct Registry {
  struct Case {
    const char* name;
    void (*fn)();
  };

  static constexpr int kMaxCases = 512;
  Case cases[kMaxCases]{};
  int count{0};
  int failures{0};

  static Registry& instance() noexcept {
    static Registry reg;
    return reg;
  }

  void add(const char* name, void (*fn)()) noexcept {
    if (count < kMaxCases) {
      cases[count++] = Case{name, fn};
    }
  }

  int run_all(const char* suite_name) noexcept {
    int passed = 0;
    for (int i = 0; i < count; ++i) {
      const int before = failures;
      cases[i].fn();
      if (failures == before) {
        ++passed;
      } else {
        std::fprintf(stderr, "  FAIL: %s::%s\n", suite_name, cases[i].name);
      }
    }
    std::fprintf(stdout, "[%s] %d/%d tests passed\n", suite_name, passed, count);
    return failures == 0 ? 0 : 1;
  }
};

struct Registrar {
  Registrar(const char* name, void (*fn)()) noexcept { Registry::instance().add(name, fn); }
};

inline void expect(bool cond, const char* expr,
                   std::source_location loc = std::source_location::current()) noexcept {
  if (!cond) {
    ++Registry::instance().failures;
    std::fprintf(stderr, "  expectation failed at %s:%u: %s\n", loc.file_name(), loc.line(), expr);
  }
}

}  // namespace qtest

#define QTEST(name)                                                         \
  static void qtest_fn_##name();                                            \
  static ::qtest::Registrar qtest_reg_##name{#name, &qtest_fn_##name};      \
  static void qtest_fn_##name()

#define QEXPECT(...) ::qtest::expect(static_cast<bool>(__VA_ARGS__), #__VA_ARGS__)

#define QTEST_MAIN(suite_name) \
  int main() { return ::qtest::Registry::instance().run_all(suite_name); }
