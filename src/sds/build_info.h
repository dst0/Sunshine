/**
 * @file src/sds/build_info.h
 * @brief Compiled and sanitized build provenance metadata for paired `/serverinfo`.
 */
#pragma once

// standard includes
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace sds {

  /**
   * @brief Build commit and version metadata exposed to paired mTLS clients.
   */
  struct build_info_t {
    std::string commit;  ///< Lowercase hex git commit SHA (7..64 chars), or empty.
    std::string version;  ///< Sanitized build version token (`[A-Za-z0-9.+_][A-Za-z0-9.+_-]{0,63}`), or empty.
  };

  /**
   * @brief Validate and normalize a git commit SHA string (`[0-9a-f]{7,64}`).
   *
   * @param raw Candidate commit text.
   * @return Lowercase hex digest, or empty string when invalid.
   */
  std::string sanitize_build_commit(std::string_view raw);

  /**
   * @brief Validate and trim a build version token (`[A-Za-z0-9.+_][A-Za-z0-9.+_-]{0,63}`).
   *
   * @param raw Candidate version string.
   * @return Sanitized version string, or empty string when invalid.
   */
  std::string sanitize_build_version(std::string_view raw);

  /**
   * @brief Parse `commit=` and `build_version=` key-value lines from a `BUILD-INFO.txt` blob.
   *
   * @param text Raw text file content.
   * @return Sanitized build info struct.
   */
  build_info_t parse_build_info_text(std::string_view text);

  /**
   * @brief Read and sanitize `commit=` and `build_version=` from `dir/BUILD-INFO.txt`.
   *
   * @param dir Directory expected to contain a regular, non-symlink `BUILD-INFO.txt`.
   * @return Sanitized build info struct, or empty fields when missing/unreadable/invalid.
   */
  build_info_t read_build_info_from_dir(const std::filesystem::path &dir);

  /**
   * @brief Return the host binary's sanitized build commit and version.
   *
   * @return Build info resolved from compile-time header or sibling `BUILD-INFO.txt`.
   */
  build_info_t build_info();

#ifdef SUNSHINE_TESTS
  /**
   * @brief Override `build_info()` return value during unit tests.
   *
   * @param override_info Explicit build info to return, or `std::nullopt` to clear override.
   */
  void set_build_info_override_for_test(std::optional<build_info_t> override_info);
#endif

}  // namespace sds
