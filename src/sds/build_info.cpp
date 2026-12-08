/**
 * @file src/sds/build_info.cpp
 * @brief Compiled and sanitized build provenance metadata for paired `/serverinfo`.
 */

// standard includes
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#ifndef _WIN32
  #include <fcntl.h>
  #include <sys/stat.h>
  #include <unistd.h>
#else
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
#endif

#ifdef __APPLE__
  #include <mach-o/dyld.h>
#elif defined(__FreeBSD__)
  // sys/types.h must come before sys/sysctl.h on FreeBSD
  // clang-format off
  #include <sys/types.h>
  #include <sys/sysctl.h>
// clang-format on
#endif

// local includes
#include "build_info.h"

#ifdef SDS_GENERATED_BUILD_INFO_HEADER
  #include "sds_build_info.h"
#elif defined(__has_include)
  #if __has_include("sds_build_info.h")
    #include "sds_build_info.h"
  #endif
#endif

#ifndef SDS_BUILD_COMMIT
  #define SDS_BUILD_COMMIT ""
#endif

#ifndef SDS_BUILD_VERSION
  #define SDS_BUILD_VERSION ""
#endif

namespace sds {
  namespace {
    namespace fs = std::filesystem;

    constexpr std::size_t MAX_BUILD_INFO_FILE_BYTES = 4096;

    std::string_view trim_ascii(std::string_view sv) {
      while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
      }
      while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
      }
      return sv;
    }

    std::optional<fs::path> current_executable_dir() {
#ifdef _WIN32
      std::wstring buf(MAX_PATH, L'\0');
      for (;;) {
        const DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) {
          return std::nullopt;
        }
        if (n < buf.size()) {
          buf.resize(n);
          const auto parent = fs::path(buf).parent_path();
          if (parent.empty()) {
            return std::nullopt;
          }
          return parent;
        }
        if (buf.size() >= 32768) {
          return std::nullopt;
        }
        buf.resize(buf.size() * 2);
      }
#elif defined(__APPLE__)
      std::uint32_t size = 0;
      _NSGetExecutablePath(nullptr, &size);
      if (size == 0 || size > 32768) {
        return std::nullopt;
      }
      std::string buf(size, '\0');
      if (_NSGetExecutablePath(buf.data(), &size) != 0) {
        return std::nullopt;
      }
      std::error_code ec;
      const auto canonical = fs::weakly_canonical(fs::path(buf.c_str()), ec);
      if (ec) {
        return std::nullopt;
      }
      const auto parent = canonical.parent_path();
      if (parent.empty()) {
        return std::nullopt;
      }
      return parent;
#elif defined(__FreeBSD__)
      int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1};
      std::array<char, 4096> buf {};
      std::size_t size = buf.size();
      if (::sysctl(mib, 4, buf.data(), &size, nullptr, 0) != 0 || size == 0 || size > buf.size() || buf[0] != '/') {
        return std::nullopt;
      }
      buf[size - 1] = '\0';
      const auto parent = fs::path(buf.data()).parent_path();
      if (parent.empty()) {
        return std::nullopt;
      }
      return parent;
#else
      std::array<char, 4096> buf {};
      const ssize_t n = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1);
      if (n <= 0 || static_cast<std::size_t>(n) >= buf.size() - 1) {
        return std::nullopt;
      }
      buf[static_cast<std::size_t>(n)] = '\0';
      const auto parent = fs::path(buf.data()).parent_path();
      if (parent.empty()) {
        return std::nullopt;
      }
      return parent;
#endif
    }

    std::string read_small_regular_file_no_symlinks(const fs::path &path) {
#ifndef _WIN32
      int fd = -1;
      do {
        fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
      } while (fd < 0 && errno == EINTR);
      if (fd < 0) {
        return {};
      }
      struct stat st {};
      if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || static_cast<std::uintmax_t>(st.st_size) > MAX_BUILD_INFO_FILE_BYTES) {
        ::close(fd);
        return {};
      }
      std::string out(static_cast<std::size_t>(st.st_size), '\0');
      std::size_t offset = 0;
      while (offset < out.size()) {
        const ssize_t got = ::read(fd, out.data() + offset, out.size() - offset);
        if (got < 0) {
          if (errno == EINTR) {
            continue;
          }
          ::close(fd);
          return {};
        }
        if (got == 0) {
          break;
        }
        offset += static_cast<std::size_t>(got);
      }
      ::close(fd);
      out.resize(offset);
      return out;
#else
      const HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
      );
      if (h == INVALID_HANDLE_VALUE) {
        return {};
      }
      BY_HANDLE_FILE_INFORMATION info {};
      if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 || info.nFileSizeHigh != 0 || info.nFileSizeLow == 0 || info.nFileSizeLow > MAX_BUILD_INFO_FILE_BYTES) {
        CloseHandle(h);
        return {};
      }
      std::string out(info.nFileSizeLow, '\0');
      DWORD read_bytes = 0;
      const BOOL ok = ReadFile(h, out.data(), info.nFileSizeLow, &read_bytes, nullptr);
      CloseHandle(h);
      if (!ok) {
        return {};
      }
      out.resize(read_bytes);
      return out;
#endif
    }

    build_info_t resolve_runtime_build_info() {
      build_info_t info {
        sanitize_build_commit(SDS_BUILD_COMMIT),
        sanitize_build_version(SDS_BUILD_VERSION),
      };
      if (!info.commit.empty() && !info.version.empty()) {
        return info;
      }

      if (const auto dir = current_executable_dir()) {
        const auto parsed = read_build_info_from_dir(*dir);
        const bool can_adopt_version = info.version.empty() &&
                                       !parsed.version.empty() &&
                                       (info.commit.empty() || parsed.commit.empty() || parsed.commit == info.commit);
        if (info.commit.empty() && !parsed.commit.empty()) {
          info.commit = parsed.commit;
        }
        if (can_adopt_version) {
          info.version = parsed.version;
        }
      }
      return info;
    }

#ifdef SUNSHINE_TESTS
    struct test_override_state_t {
      std::mutex mutex;  ///< Synchronizes test override access.
      std::optional<build_info_t> value;  ///< Optional override for unit tests.
    };

    test_override_state_t &test_override_state() {
      static test_override_state_t state;
      return state;
    }
#endif
  }  // namespace

  std::string sanitize_build_commit(const std::string_view raw) {
    const auto trimmed = trim_ascii(raw);
    if (trimmed.size() < 7 || trimmed.size() > 64) {
      return {};
    }
    std::string out;
    out.reserve(trimmed.size());
    for (const unsigned char ch : trimmed) {
      if (ch >= '0' && ch <= '9') {
        out.push_back(static_cast<char>(ch));
      } else if (ch >= 'a' && ch <= 'f') {
        out.push_back(static_cast<char>(ch));
      } else if (ch >= 'A' && ch <= 'F') {
        out.push_back(static_cast<char>(ch - 'A' + 'a'));
      } else {
        return {};
      }
    }
    return out;
  }

  std::string sanitize_build_version(const std::string_view raw) {
    const auto trimmed = trim_ascii(raw);
    if (trimmed.empty() || trimmed.size() > 64 || trimmed.front() == '-') {
      return {};
    }
    for (const unsigned char ch : trimmed) {
      const bool ok = (ch >= 'a' && ch <= 'z') ||
                      (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') ||
                      ch == '.' || ch == '+' || ch == '_' || ch == '-';
      if (!ok) {
        return {};
      }
    }
    return std::string {trimmed};
  }

  build_info_t parse_build_info_text(const std::string_view text) {
    build_info_t result;
    std::size_t start = 0;
    while (start <= text.size()) {
      const auto end = text.find('\n', start);
      const auto line = trim_ascii(end == std::string_view::npos ? text.substr(start) : text.substr(start, end - start));
      if (line.starts_with("commit=")) {
        if (const auto c = sanitize_build_commit(line.substr(7)); !c.empty()) {
          result.commit = c;
        }
      } else if (line.starts_with("build_version=")) {
        if (const auto v = sanitize_build_version(line.substr(14)); !v.empty()) {
          result.version = v;
        }
      }
      if (end == std::string_view::npos) {
        break;
      }
      start = end + 1;
    }
    return result;
  }

  build_info_t read_build_info_from_dir(const fs::path &dir) {
    const auto file_text = read_small_regular_file_no_symlinks(dir / "BUILD-INFO.txt");
    if (file_text.empty()) {
      return {};
    }
    return parse_build_info_text(file_text);
  }

  build_info_t build_info() {
#ifdef SUNSHINE_TESTS
    {
      auto &state = test_override_state();
      std::lock_guard lock {state.mutex};
      if (state.value) {
        return build_info_t {
          sanitize_build_commit(state.value->commit),
          sanitize_build_version(state.value->version),
        };
      }
    }
#endif

    static const build_info_t cached = resolve_runtime_build_info();
    return cached;
  }

#ifdef SUNSHINE_TESTS
  void set_build_info_override_for_test(std::optional<build_info_t> override_info) {
    auto &state = test_override_state();
    std::lock_guard lock {state.mutex};
    state.value = std::move(override_info);
  }
#endif

}  // namespace sds
