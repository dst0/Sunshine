/**
 * @file tests/unit/sds/sds_test_utils.h
 * @brief Shared helpers for secure-desktop-stream tests.
 */
#pragma once

// standard includes
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  // winsock2.h must precede windows.h so Boost.Asio headers included later do not trip
  // clang-format off
  #include <winsock2.h>
  #include <windows.h>
  #include <aclapi.h>
// clang-format on
#endif

// lib includes
#include <openssl/evp.h>

namespace test_utils::sds {
  /**
   * @brief Lowercase hex SHA-256 of a byte string.
   *
   * @param data Bytes.
   * @return 64 hex digits.
   */
  inline std::string sha256_hex(const std::string &data) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest {};
    unsigned int length = 0;
    EVP_Digest(data.data(), data.size(), digest.data(), &length, EVP_sha256(), nullptr);
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    for (unsigned int i = 0; i < length; ++i) {
      out.push_back(hex[digest[i] >> 4]);
      out.push_back(hex[digest[i] & 0x0F]);
    }
    return out;
  }

  /**
   * @brief Deterministic pseudo-random bytes.
   *
   * @param size Byte count.
   * @param seed Seed.
   * @return Bytes.
   */
  inline std::string random_bytes(std::size_t size, unsigned seed = 1) {
    std::mt19937 engine {seed};
    std::string out(size, '\0');
    for (auto &c : out) {
      c = static_cast<char>(engine() & 0xFF);
    }
    return out;
  }

  /**
   * @brief Convert a UTF-8 relative name into a filesystem path across Windows and POSIX.
   *
   * @param utf8 UTF-8 encoded path segment.
   * @return Filesystem path.
   */
  inline std::filesystem::path utf8_path(const std::string_view utf8) {
    return std::filesystem::path {std::u8string_view {reinterpret_cast<const char8_t *>(utf8.data()), utf8.size()}};
  }

  /**
   * @brief Read a whole file (allowing concurrent write/delete handles on Windows).
   *
   * @param path File.
   * @return Contents.
   */
  inline std::string read_file(const std::filesystem::path &path) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(
      path.c_str(),
      GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr,
      OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL,
      nullptr
    );
    if (handle == INVALID_HANDLE_VALUE) {
      return {};
    }
    std::string out;
    std::array<char, 64 * 1024> buf {};
    DWORD got = 0;
    while (ReadFile(handle, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
      out.append(buf.data(), got);
    }
    CloseHandle(handle);
    return out;
#else
    std::ifstream in {path, std::ios::binary};
    std::stringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
#endif
  }

  /**
   * @brief Write a whole file.
   *
   * @param path File.
   * @param data Contents.
   */
  inline void write_file(const std::filesystem::path &path, const std::string &data) {
    std::ofstream out {path, std::ios::binary | std::ios::trunc};
    out << data;
  }

  /**
   * @brief Fresh, empty scratch directory under the system temp directory with private owner-only permissions.
   *
   * @param prefix Name prefix.
   * @return Absolute path.
   */
  inline std::filesystem::path scratch_dir(const std::string &prefix) {
    std::random_device device;
    const auto path = std::filesystem::temp_directory_path() / (prefix + "_" + std::to_string(device()) + std::to_string(device()));  // NOSONAR(cpp:S5443): test scratch space
    std::filesystem::remove_all(path);
    std::filesystem::create_directories(path);
#ifdef _WIN32
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
      std::array<std::uint8_t, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> user_buf {};
      std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> system_sid {};
      std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> admins_sid {};
      DWORD user_len = 0;
      DWORD sys_len = static_cast<DWORD>(system_sid.size());
      DWORD adm_len = static_cast<DWORD>(admins_sid.size());
      if (
        GetTokenInformation(token, TokenUser, user_buf.data(), static_cast<DWORD>(user_buf.size()), &user_len) &&
        CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid.data(), &sys_len) &&
        CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins_sid.data(), &adm_len)
      ) {
        PSID user_sid = reinterpret_cast<TOKEN_USER *>(user_buf.data())->User.Sid;
        std::array<EXPLICIT_ACCESSW, 3> grants {};
        const std::array<PSID, 3> sids {user_sid, system_sid.data(), admins_sid.data()};
        for (std::size_t i = 0; i < grants.size(); ++i) {
          grants[i].grfAccessPermissions = FILE_ALL_ACCESS;
          grants[i].grfAccessMode = SET_ACCESS;
          grants[i].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
          BuildTrusteeWithSidW(&grants[i].Trustee, sids[i]);
        }
        PACL acl = nullptr;
        if (SetEntriesInAclW(static_cast<ULONG>(grants.size()), grants.data(), nullptr, &acl) == ERROR_SUCCESS && acl) {
          SetNamedSecurityInfoW(
            const_cast<wchar_t *>(path.c_str()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            acl,
            nullptr
          );
          LocalFree(acl);
        }
      }
      CloseHandle(token);
    }
#else
    std::filesystem::permissions(path, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
#endif
    return path;
  }
}  // namespace test_utils::sds
