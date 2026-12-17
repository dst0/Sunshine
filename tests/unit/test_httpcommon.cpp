/**
 * @file tests/unit/test_httpcommon.cpp
 * @brief Test src/httpcommon.*.
 */
// test includes
#include "../tests_common.h"

// standard includes
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// lib includes
#include <openssl/evp.h>
#include <Simple-Web-Server/utility.hpp>

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/file_handler.h>
#include <src/httpcommon.h>
#include <src/utility.h>

/**
 * @brief Isolate the startup credential check in a temporary credentials file.
 */
class RequireUserCredsTest: public BaseTest {
protected:
  void SetUp() override {
    BaseTest::SetUp();
    saved_username = config::sunshine.username;
    saved_password = config::sunshine.password;
    saved_salt = config::sunshine.salt;
    file = (std::filesystem::path {SUNSHINE_TEST_BIN_DIR} / "require_user_creds_test.json").string();
    std::filesystem::remove(file);
    config::sunshine.username.clear();
    config::sunshine.password.clear();
    config::sunshine.salt.clear();
  }

  void TearDown() override {
    std::filesystem::remove(file);
    config::sunshine.username = saved_username;
    config::sunshine.password = saved_password;
    config::sunshine.salt = saved_salt;
    BaseTest::TearDown();
  }

  std::string file;  ///< Temporary credentials file.

private:
  std::string saved_username;  ///< Username restored after the test.
  std::string saved_password;  ///< Password hash restored after the test.
  std::string saved_salt;  ///< Salt restored after the test.
};

TEST_F(RequireUserCredsTest, RefusesToStartWithoutCredentialsFile) {
  EXPECT_NE(http::require_user_creds(file), 0);
  EXPECT_TRUE(config::sunshine.username.empty());
}

TEST_F(RequireUserCredsTest, RefusesToStartWithIncompleteCredentials) {
  std::ofstream {file} << R"({"username": "admin"})";
  EXPECT_NE(http::require_user_creds(file), 0);

  std::ofstream {file} << R"({"username": "", "password": "", "salt": ""})";
  EXPECT_NE(http::require_user_creds(file), 0);

  std::ofstream {file} << "not json";
  EXPECT_NE(http::require_user_creds(file), 0);
}

TEST_F(RequireUserCredsTest, LoadsCredentialsCreatedWithTheCredsCommand) {
  ASSERT_EQ(http::save_user_creds(file, "admin", "a long passphrase"), 0);
  config::sunshine.username.clear();
  EXPECT_EQ(http::require_user_creds(file), 0);
  EXPECT_EQ(config::sunshine.username, "admin");
  EXPECT_FALSE(config::sunshine.password.empty());
}

/**
 * @brief Isolate generated private key and certificate files for create_creds tests.
 */
class CreateCredsTest: public BaseTest {
protected:
  void SetUp() override {
    BaseTest::SetUp();
    temp_dir = std::filesystem::path {SUNSHINE_TEST_BIN_DIR} / "httpcommon_create_creds_test";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    pkey_path = (temp_dir / "server.key").string();
    cert_path = (temp_dir / "server.crt").string();
  }

  void TearDown() override {
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    BaseTest::TearDown();
  }

  std::filesystem::path temp_dir;  ///< Temporary credential output directory.
  std::string pkey_path;  ///< Private key output file path.
  std::string cert_path;  ///< Certificate output file path.
};

TEST_F(CreateCredsTest, CreatesPrivateKeyWithOwnerOnlyPermissions) {
  ASSERT_EQ(http::create_creds(pkey_path, cert_path), 0);
  ASSERT_TRUE(std::filesystem::exists(pkey_path));
  ASSERT_TRUE(std::filesystem::exists(cert_path));
  EXPECT_GT(std::filesystem::file_size(pkey_path), 0u);
  EXPECT_GT(std::filesystem::file_size(cert_path), 0u);

#if !defined(_WIN32)
  const auto perms = std::filesystem::status(pkey_path).permissions() & std::filesystem::perms::mask;
  EXPECT_EQ(perms, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
#endif
}

TEST_F(BaseTest, CanonicalHeaderLinesValidationRejectsMalformedHeads) {
  EXPECT_TRUE(http::has_canonical_header_lines("GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n"));

  EXPECT_FALSE(http::has_canonical_header_lines(""));
  EXPECT_FALSE(http::has_canonical_header_lines("\r\nHost: localhost\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\nHost: localhost\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\rHost: localhost\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines(std::string_view {"GET /\0 HTTP/1.1\r\nHost: localhost\r\n\r\n", 36}));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\r\nHost: localhost\nX-Test: 1\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\r\nHost: localhost\rX-Test: 1\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines(std::string_view {"GET / HTTP/1.1\r\nX-Test: a\0b\r\n\r\n", 31}));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\r\nMissingColon\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\r\n: value\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\r\nHost: localhost\r\n folded\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\r\nHost: localhost\r\n\tfolded\r\n\r\n"));
  EXPECT_FALSE(http::has_canonical_header_lines("GET / HTTP/1.1\r\nHost Name: localhost\r\n\r\n"));
}

TEST_F(BaseTest, ValidateRequestFramingEnforcesTransferEncodingAndContentLengthLimits) {
  constexpr std::string_view valid_head = "POST /api/test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 128\r\n\r\n";
  SimpleWeb::CaseInsensitiveMultimap headers {
    {"Host", "localhost"},
    {"Content-Length", "128"},
  };
  std::size_t content_length = 999;
  EXPECT_TRUE(http::validate_request_framing(valid_head, headers, 1024, &content_length));
  EXPECT_EQ(content_length, 128u);

  SimpleWeb::CaseInsensitiveMultimap no_len_headers {{"Host", "localhost"}};
  EXPECT_TRUE(http::validate_request_framing("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", no_len_headers, 1024, &content_length));
  EXPECT_EQ(content_length, 0u);

  SimpleWeb::CaseInsensitiveMultimap chunked_headers {
    {"Host", "localhost"},
    {"Transfer-Encoding", "chunked"},
  };
  EXPECT_FALSE(http::validate_request_framing(valid_head, chunked_headers, 1024));

  SimpleWeb::CaseInsensitiveMultimap dup_len_headers {
    {"Host", "localhost"},
    {"Content-Length", "5"},
    {"Content-Length", "5"},
  };
  EXPECT_FALSE(http::validate_request_framing(valid_head, dup_len_headers, 1024));

  SimpleWeb::CaseInsensitiveMultimap bad_len_headers {{"Content-Length", "12abc"}};
  EXPECT_FALSE(http::validate_request_framing(valid_head, bad_len_headers, 1024));

  SimpleWeb::CaseInsensitiveMultimap plus_len_headers {{"Content-Length", "+5"}};
  EXPECT_FALSE(http::validate_request_framing(valid_head, plus_len_headers, 1024));

  SimpleWeb::CaseInsensitiveMultimap empty_len_headers {{"Content-Length", ""}};
  EXPECT_FALSE(http::validate_request_framing(valid_head, empty_len_headers, 1024));

  SimpleWeb::CaseInsensitiveMultimap overflow_len_headers {{"Content-Length", "99999999999999999999999999999"}};
  EXPECT_FALSE(http::validate_request_framing(valid_head, overflow_len_headers, 1024));

  EXPECT_FALSE(http::validate_request_framing(valid_head, headers, 127));
  EXPECT_FALSE(http::validate_request_framing("POST /api/test HTTP/1.1\nHost: localhost\r\n\r\n", headers, 1024));
}

TEST_F(BaseTest, ConnectionLimiterEnforcesCapAndReleasesSlotsOnDestruction) {
  http::connection_limiter_t zero_limiter {0};
  EXPECT_EQ(zero_limiter.try_acquire(), nullptr);

  http::connection_limiter_t limiter {2};
  auto lease1 = limiter.try_acquire();
  auto lease2 = limiter.try_acquire();
  ASSERT_NE(lease1, nullptr);
  ASSERT_NE(lease2, nullptr);
  EXPECT_EQ(limiter.try_acquire(), nullptr);

  lease1.reset();
  auto lease3 = limiter.try_acquire();
  ASSERT_NE(lease3, nullptr);
  EXPECT_EQ(limiter.try_acquire(), nullptr);
}

namespace {
  /**
   * @brief Admit a connection whose eviction is recorded under a name.
   *
   * @param admission Admission.
   * @param address Peer address.
   * @param name Name recorded in `closed` when the connection is evicted.
   * @param closed Names of evicted connections.
   * @return Slot.
   */
  std::shared_ptr<http::connection_slot_t> admit_named(http::connection_admission_t &admission, const std::string &address, const std::string &name, std::vector<std::string> &closed) {
    return admission.try_admit(address, [&closed, name]() {
      closed.push_back(name);
    });
  }
}  // namespace

TEST_F(BaseTest, ConnectionSourcesGroupMappedIpv6Prefixes64AndLoopback) {
  EXPECT_EQ(http::connection_source_key("::ffff:203.0.113.9"), "203.0.113.9");
  EXPECT_EQ(http::connection_source_key("203.0.113.9"), "203.0.113.9");
  EXPECT_EQ(http::connection_source_key("2001:db8:1:2:aaaa::1"), http::connection_source_key("2001:db8:1:2:bbbb:cccc:dddd:9"));
  EXPECT_EQ(http::connection_source_key("2001:db8:1:2::1"), "2001:db8:1:2::/64");
  EXPECT_NE(http::connection_source_key("2001:db8:1:3::1"), http::connection_source_key("2001:db8:1:2::1"));
  for (const auto *loopback : {"127.0.0.1", "127.0.0.2", "127.255.0.9", "::1", "::ffff:127.0.0.5"}) {
    EXPECT_EQ(http::connection_source_key(loopback), "loopback") << loopback;
  }
  EXPECT_EQ(http::connection_source_key("127.0.0.2", false), "127.0.0.2");
  EXPECT_EQ(http::connection_source_key("not an address"), "not an address");
}

TEST_F(BaseTest, ConnectionSourcesKeepOnLinkIpv6PeersApart) {
  // Hosts on the server's own /64 are separate sources; off-link peers are grouped by /64.
  EXPECT_EQ(http::connection_source_key("2001:db8:1:2::1", true, "2001:db8:1:2::ff"), "2001:db8:1:2::1");
  EXPECT_NE(http::connection_source_key("2001:db8:1:2::1", true, "2001:db8:1:2::ff"), http::connection_source_key("2001:db8:1:2::2", true, "2001:db8:1:2::ff"));
  EXPECT_EQ(http::connection_source_key("2001:db8:1:2::1", true, "2001:db8:9::1"), "2001:db8:1:2::/64");
  EXPECT_EQ(http::connection_source_key("2001:db8:1:2::1", true, "192.0.2.1"), "2001:db8:1:2::/64");
  // Link-local peers are always on-link: grouped by address and scope.
  EXPECT_NE(http::connection_source_key("fe80::1"), http::connection_source_key("fe80::2"));
  EXPECT_NE(http::connection_source_key("fe80::1%2"), http::connection_source_key("fe80::1%3"));
  EXPECT_EQ(http::connection_source_key("fe80::1%2"), http::connection_source_key("fe80::1%2"));
  EXPECT_EQ(http::connection_source_key("::ffff:192.0.2.1", true, "::ffff:192.0.2.2"), "192.0.2.1");
}

TEST_F(BaseTest, OnLinkIpv6SourcesShareOneCappedGroupPerPrefix) {
  // Every address on the server's own /64 is its own source inside one capped group.
  const auto a = http::connection_source("2001:db8:1:2::1", true, "2001:db8:1:2::ff");
  const auto b = http::connection_source("2001:db8:1:2::2", true, "2001:db8:1:2::ff");
  EXPECT_NE(a.key, b.key);
  EXPECT_EQ(a.group, b.group);
  EXPECT_TRUE(a.shared_prefix);
  // Each interface's link-local prefix is its own group.
  const auto l2 = http::connection_source("fe80::1%2");
  EXPECT_TRUE(l2.shared_prefix);
  EXPECT_EQ(l2.group, http::connection_source("fe80::9%2").group);
  EXPECT_NE(l2.group, http::connection_source("fe80::1%3").group);
  EXPECT_NE(l2.group, a.group);
  // Off-link IPv6: one source per /64, one capped group per /56 (one site gets 256 /64s).
  const auto s1 = http::connection_source("2001:db8:9:1::1", true, "2001:db8:1:2::ff");
  const auto s2 = http::connection_source("2001:db8:9:2::1", true, "2001:db8:1:2::ff");
  EXPECT_EQ(s1.key, "2001:db8:9:1::/64");
  EXPECT_NE(s1.key, s2.key);
  EXPECT_EQ(s1.group, s2.group);
  EXPECT_EQ(s1.group, "2001:db8:9::/56");
  EXPECT_TRUE(s1.shared_prefix);
  EXPECT_NE(s1.group, http::connection_source("2001:db8:9:100::1", true, "2001:db8:1:2::ff").group);
  // IPv4 and loopback are groups of their own.
  for (const auto &other : {http::connection_source("192.0.2.1"), http::connection_source("::ffff:192.0.2.1"), http::connection_source("127.0.0.5")}) {
    EXPECT_EQ(other.group, other.key);
    EXPECT_FALSE(other.shared_prefix);
  }
}

namespace {
  /**
   * @brief Admission driver that names slots, records evictions and lets a test mark slots protected.
   */
  struct named_admission_t {
    explicit named_admission_t(http::admission_limits_t limits):
        admission {limits} {}

    /**
     * @brief Admit a named connection.
     *
     * @param address Remote address.
     * @param name Slot name.
     * @param is_protected Whether the slot reports a running handler or parked response.
     * @param local Local address.
     * @return `true` when admitted.
     */
    bool admit(const std::string &address, const std::string &name, const bool is_protected = false, const std::string &local = {}) {
      busy[name] = is_protected;
      slots[name] = admission.try_admit(
        address,
        [this, name]() {
          closed.push_back(name);
        },
        {},
        [this, name]() {
          return busy.at(name);
        },
        local
      );
      return slots[name] != nullptr;
    }

    /**
     * @brief Whether a named slot was evicted.
     *
     * @param name Slot name.
     * @return `true` once evicted.
     */
    bool was_closed(const std::string &name) const {
      return std::ranges::count(closed, name) > 0;
    }

    http::connection_admission_t admission;  ///< Admission under test.
    std::vector<std::string> closed;  ///< Evicted slot names, in order.
    std::map<std::string, bool> busy;  ///< Protection flag per slot.
    std::map<std::string, std::shared_ptr<http::connection_slot_t>> slots;  ///< Admitted slots.
  };
}  // namespace

TEST_F(BaseTest, ConnectionAdmissionEvictsByTheDynamicFairShare) {
  // A source at its static share loses its oldest unprotected socket before a protected one.
  {
    named_admission_t pool {{.pre_auth = 8, .pre_auth_per_source = 2}};
    ASSERT_TRUE(pool.admit("192.0.2.1", "a1", true));
    ASSERT_TRUE(pool.admit("192.0.2.1", "a2"));
    ASSERT_TRUE(pool.admit("192.0.2.1", "a3", true));
    EXPECT_EQ(pool.closed, (std::vector<std::string> {"a2"}));
    ASSERT_TRUE(pool.admit("192.0.2.1", "a4"));
    EXPECT_EQ(pool.closed.back(), "a1") << "with nothing unprotected, its oldest protected socket goes";
  }

  // The re-review attack: four addresses fill the pool with protected sockets (running
  // handlers), a fifth connects in a loop. The admin's socket is never the victim.
  {
    named_admission_t pool {{.pre_auth = 16, .pre_auth_per_source = 4}};
    for (int host = 0; host < 4; ++host) {
      for (int i = 0; i < 4; ++i) {
        ASSERT_TRUE(pool.admit(std::format("198.51.100.{}", host + 1), std::format("h{}-{}", host, i), true));
      }
    }
    ASSERT_TRUE(pool.admit("192.0.2.50", "admin"));
    EXPECT_EQ(pool.closed, (std::vector<std::string> {"h0-0"})) << "fair share 3: an over-share host loses its oldest (protected) socket";
    for (int i = 0; i < 40; ++i) {
      ASSERT_TRUE(pool.admit("203.0.113.9", std::format("loop{}", i)));
      pool.slots.erase(std::format("loop{}", i));  // it connects and closes at once
    }
    EXPECT_FALSE(pool.was_closed("admin")) << "a source at or below the fair share is never a victim while others are above it";
    EXPECT_LE(pool.admission.usage().pre_auth, 16u);
  }

  // With many groups (fair share 1), a second connection from a group at the share never
  // kills that group's running handler: the group above the share pays. A group above the
  // share loses its unprotected socket first.
  {
    named_admission_t pool {{.pre_auth = 8, .pre_auth_per_source = 8}};
    ASSERT_TRUE(pool.admit("192.0.2.50", "admin1", true));
    for (int i = 0; i < 3; ++i) {
      ASSERT_TRUE(pool.admit("198.51.100.9", std::format("x{}", i), true));
    }
    for (int host = 1; host <= 4; ++host) {
      ASSERT_TRUE(pool.admit(std::format("203.0.113.{}", host), std::format("o{}", host), true));
    }
    ASSERT_TRUE(pool.admit("192.0.2.50", "admin2"));
    EXPECT_FALSE(pool.was_closed("admin1")) << "a group at the fair share keeps its protected socket";
    EXPECT_EQ(pool.closed, (std::vector<std::string> {"x0"})) << "the group above the share loses one";
    ASSERT_TRUE(pool.admit("192.0.2.50", "admin3"));
    EXPECT_EQ(pool.closed.back(), "admin2") << "above the share, its own unprotected socket goes first";
    EXPECT_FALSE(pool.was_closed("admin1"));
  }

  // A group at or below the fair share loses nothing while another is above it, not even an
  // unprotected socket.
  {
    named_admission_t pool {{.pre_auth = 4, .pre_auth_per_source = 4}};
    ASSERT_TRUE(pool.admit("192.0.2.1", "a1", true));
    ASSERT_TRUE(pool.admit("192.0.2.1", "a2", true));
    ASSERT_TRUE(pool.admit("192.0.2.1", "a3", true));
    ASSERT_TRUE(pool.admit("192.0.2.2", "b1"));
    ASSERT_TRUE(pool.admit("192.0.2.3", "c1"));
    EXPECT_EQ(pool.closed, (std::vector<std::string> {"a1"}));
  }

  // With no group above the fair share, the heaviest group's oldest unprotected socket goes; if
  // every socket is protected the pool grows (to twice its size) instead of refusing.
  {
    named_admission_t pool {{.pre_auth = 4, .pre_auth_per_source = 4}};
    ASSERT_TRUE(pool.admit("192.0.2.1", "a1", true));
    ASSERT_TRUE(pool.admit("192.0.2.2", "b1"));
    ASSERT_TRUE(pool.admit("192.0.2.3", "c1", true));
    ASSERT_TRUE(pool.admit("192.0.2.4", "d1", true));
    ASSERT_TRUE(pool.admit("192.0.2.5", "e1", true));
    EXPECT_EQ(pool.closed, (std::vector<std::string> {"b1"}));
    for (int i = 0; i < 8; ++i) {
      ASSERT_TRUE(pool.admit(std::format("198.51.100.{}", i + 1), std::format("p{}", i), true));
      EXPECT_LE(pool.admission.usage().pre_auth, 8u);
    }
    EXPECT_TRUE(pool.was_closed("a1")) << "at twice the pool size the oldest socket goes regardless";
  }

  // Stalled TLS handshakes are never protected, so a flood from many sources is displaced and
  // every newcomer gets in.
  {
    http::connection_admission_t pool {{.pre_auth = 4, .pre_auth_per_source = 2}};
    std::vector<std::shared_ptr<http::connection_slot_t>> held;
    for (int i = 0; i < 64; ++i) {
      held.push_back(pool.try_admit(std::format("203.0.113.{}", i % 8)));
      ASSERT_NE(held.back(), nullptr) << i;
    }
    EXPECT_EQ(pool.usage().pre_auth, 4u);
    EXPECT_NE(pool.try_admit("192.0.2.200"), nullptr);
  }
}

TEST_F(BaseTest, ConnectionAdmissionCapsOffLinkIpv6SitesAtHalfThePool) {
  named_admission_t pool {{.pre_auth = 8, .pre_auth_per_source = 4}};
  ASSERT_TRUE(pool.admit("192.0.2.1", "user"));
  // One remote site uses 40 of the 256 /64s of its /56: the /56 never holds more than half the pool.
  for (int i = 0; i < 40; ++i) {
    ASSERT_TRUE(pool.admit(std::format("2001:db8:9:{:x}::1", i), std::format("site{}", i)));
  }
  int alive = 0;
  for (int i = 0; i < 40; ++i) {
    alive += !pool.was_closed(std::format("site{}", i));
  }
  EXPECT_LE(alive, 4);
  EXPECT_FALSE(pool.was_closed("user"));
}

TEST_F(BaseTest, ConnectionAdmissionCapsOnLinkIpv6GroupsAtHalfThePool) {
  named_admission_t pool {{.pre_auth = 8, .pre_auth_per_source = 4}};
  ASSERT_TRUE(pool.admit("192.0.2.1", "user"));
  // One LAN host takes 32 addresses on the server's own /64: its group never holds more than
  // half the pool, and the other half stays with everyone else.
  for (int i = 0; i < 32; ++i) {
    ASSERT_TRUE(pool.admit(std::format("2001:db8:1:2::{:x}", i + 1), std::format("lan{}", i), false, "2001:db8:1:2::ff"));
  }
  const auto alive = [&pool](const std::string &prefix, const int count) {
    int n = 0;
    for (int i = 0; i < count; ++i) {
      n += !pool.was_closed(std::format("{}{}", prefix, i));
    }
    return n;
  };
  EXPECT_LE(alive("lan", 32), 4);
  EXPECT_FALSE(pool.was_closed("user"));
  // The same for each link-local prefix.
  for (int i = 0; i < 12; ++i) {
    ASSERT_TRUE(pool.admit(std::format("fe80::{:x}%2", i + 1), std::format("ll{}", i)));
  }
  EXPECT_LE(alive("ll", 12), 4);
  EXPECT_FALSE(pool.was_closed("user"));
}

TEST_F(BaseTest, ConnectionAdmissionEvictsInsteadOfRefusingNewcomers) {
  http::connection_admission_t admission {{.pre_auth = 6, .pre_auth_per_source = 2, .authenticated = 3}};
  std::vector<std::string> closed;
  std::map<std::string, std::shared_ptr<http::connection_slot_t>> slots;
  const auto admit = [&](const std::string &address, const std::string &name) {
    slots[name] = admit_named(admission, address, name, closed);
    ASSERT_NE(slots[name], nullptr) << name;
  };

  // A source over its share displaces only its own oldest socket.
  admit("192.0.2.1", "a1");
  admit("::ffff:192.0.2.1", "a2");
  admit("192.0.2.1", "a3");
  EXPECT_EQ(closed, (std::vector<std::string> {"a1"}));
  EXPECT_FALSE(slots["a1"]->promote()) << "an evicted socket cannot authenticate";

  admit("192.0.2.2", "b1");
  admit("192.0.2.2", "b2");
  admit("2001:db8::1", "c1");
  admit("2001:db8::2", "c2");  // Same /64 as c1.
  EXPECT_EQ(admission.usage().pre_auth, 6u);

  // A full pool displaces the oldest socket of the heaviest source (all tied here: a2 is oldest).
  admit("198.51.100.7", "d1");
  EXPECT_EQ(closed.back(), "a2");
  // More addresses in one /64 do not add slots: c1 makes way for c3.
  admit("2001:db8::3", "c3");
  EXPECT_EQ(closed.back(), "c1");
  // A light newcomer displaces the oldest socket among the heaviest sources (b and c, 2 each).
  admit("203.0.113.5", "e1");
  EXPECT_EQ(closed.back(), "b1");
  EXPECT_EQ(admission.usage().pre_auth, 6u);
  EXPECT_EQ(admission.usage().evicted, 4u);

  // A flood from one source never displaces the light sources' sockets.
  for (int i = 0; i < 20; ++i) {
    admit("192.0.2.9", "flood" + std::to_string(i));
  }
  for (const auto *survivor : {"d1", "e1"}) {
    EXPECT_EQ(std::ranges::count(closed, std::string {survivor}), 0) << survivor;
  }
  EXPECT_EQ(admission.usage().pre_auth, 6u);

  // Closing a pre-auth socket returns its slot; nothing is ever refused.
  const auto before = admission.usage().evicted;
  slots.erase("d1");
  admit("198.51.100.8", "f1");
  EXPECT_EQ(admission.usage().evicted, before);
  EXPECT_NE(admission.try_admit("198.51.100.9"), nullptr);
}

TEST_F(BaseTest, ConnectionAdmissionChargesTheAuthenticatedBudgetOnlyAfterPromotion) {
  http::connection_admission_t admission {{.pre_auth = 2, .pre_auth_per_source = 2, .authenticated = 2}};
  int notified = 0;
  auto first = admission.try_admit("192.0.2.1", {}, [&notified]() {
    ++notified;
  });
  auto second = admission.try_admit("192.0.2.1");
  ASSERT_NE(first, nullptr);
  ASSERT_NE(second, nullptr);

  // Promotion frees the pre-auth slot and tells the transport once.
  EXPECT_TRUE(first->promote());
  EXPECT_TRUE(first->authenticated());
  EXPECT_TRUE(first->promote()) << "promotion is idempotent";
  EXPECT_EQ(notified, 1);
  EXPECT_EQ(admission.usage().pre_auth, 1u);
  EXPECT_EQ(admission.usage().authenticated, 1u);
  auto third = admission.try_admit("192.0.2.1");
  ASSERT_NE(third, nullptr);
  EXPECT_EQ(admission.usage().evicted, 0u) << "authenticated connections never count against the pool";

  // The authenticated budget is enforced at promotion; a refused socket keeps its pre-auth slot.
  EXPECT_TRUE(second->promote());
  EXPECT_FALSE(third->promote());
  EXPECT_FALSE(third->authenticated());
  EXPECT_EQ(admission.usage().authenticated, 2u);
  EXPECT_EQ(admission.usage().pre_auth, 1u);

  first.reset();
  EXPECT_TRUE(third->promote());
  second.reset();
  third.reset();
  EXPECT_EQ(admission.usage().pre_auth, 0u);
  EXPECT_EQ(admission.usage().authenticated, 0u);

  http::connection_slot_t detached;
  EXPECT_FALSE(detached.promote());
  EXPECT_FALSE(detached.authenticated());
  EXPECT_TRUE(detached.admit_request());
}

TEST_F(BaseTest, ConnectionAdmissionCapsRequestsOfUnauthenticatedConnections) {
  http::connection_admission_t capped {{.pre_auth_requests = 2}};
  auto slot = capped.try_admit("192.0.2.1");
  ASSERT_NE(slot, nullptr);
  EXPECT_TRUE(slot->admit_request());
  EXPECT_TRUE(slot->admit_request());
  EXPECT_FALSE(slot->admit_request()) << "a third request on an unauthenticated connection is refused";
  ASSERT_TRUE(slot->promote());
  for (int i = 0; i < 10; ++i) {
    EXPECT_TRUE(slot->admit_request());
  }

  http::connection_admission_t unlimited {{}};
  auto other = unlimited.try_admit("192.0.2.1");
  for (int i = 0; i < 10; ++i) {
    EXPECT_TRUE(other->admit_request());
  }

  http::connection_admission_t none {{.pre_auth = 0}};
  EXPECT_EQ(none.try_admit("192.0.2.1"), nullptr);
}

TEST_F(BaseTest, HostStateLockIsOneProcessWideMutex) {
  EXPECT_EQ(http::host_state_mutex(), http::host_state_mutex());
  auto held = http::lock_host_state();
  ASSERT_TRUE(held.owns_lock());
  auto contender = std::async(std::launch::async, []() {
    return http::lock_host_state().owns_lock();
  });
  EXPECT_EQ(contender.wait_for(std::chrono::milliseconds {100}), std::future_status::timeout);
  held.unlock();
  ASSERT_EQ(contender.wait_for(std::chrono::seconds {5}), std::future_status::ready);
  EXPECT_TRUE(contender.get());
}

TEST_F(BaseTest, InitAutoRotatesLegacyRsaCertToCnsa2WhenRequired) {
  namespace fs = std::filesystem;
  const fs::path temp_dir = fs::path {SUNSHINE_TEST_BIN_DIR} / "httpcommon_rotate_cnsa2_test";
  std::error_code ec;
  fs::remove_all(temp_dir, ec);
  ASSERT_TRUE(fs::create_directories(temp_dir, ec));

  const std::string saved_creds_file = config::sunshine.credentials_file;
  const std::string saved_username = config::sunshine.username;
  const std::string saved_password = config::sunshine.password;
  const std::string saved_salt = config::sunshine.salt;
  const bool saved_fresh = config::sunshine.flags[config::flag::FRESH_STATE];
  const bool saved_cnsa2 = config::nvhttp.require_cnsa2;
  const std::string saved_cert = config::nvhttp.cert;
  const std::string saved_pkey = config::nvhttp.pkey;

  const auto cleanup = util::fail_guard([&]() {
    config::sunshine.credentials_file = saved_creds_file;
    config::sunshine.username = saved_username;
    config::sunshine.password = saved_password;
    config::sunshine.salt = saved_salt;
    config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh;
    config::nvhttp.require_cnsa2 = saved_cnsa2;
    config::nvhttp.cert = saved_cert;
    config::nvhttp.pkey = saved_pkey;
    fs::remove_all(temp_dir, ec);
  });

  const fs::path creds_file = temp_dir / "creds.json";
  const fs::path cert_file = temp_dir / "server.crt";
  const fs::path key_file = temp_dir / "server.key";
  ASSERT_EQ(http::save_user_creds(creds_file.string(), "admin", "test-passphrase-123"), 0);

  const auto rsa_creds = crypto::gen_creds("Legacy RSA Test Server", 2048);
  ASSERT_EQ(file_handler::write_file(cert_file.string().c_str(), rsa_creds.x509), 0);
  ASSERT_EQ(file_handler::write_file(key_file.string().c_str(), rsa_creds.pkey), 0);

  config::sunshine.credentials_file = creds_file.string();
  config::sunshine.flags[config::flag::FRESH_STATE] = false;
  config::nvhttp.require_cnsa2 = true;
  config::nvhttp.cert = cert_file.string();
  config::nvhttp.pkey = key_file.string();

  EXPECT_EQ(http::init(), 0);
  EXPECT_TRUE(fs::exists(cert_file.string() + ".legacy.bak"));
  EXPECT_TRUE(fs::exists(key_file.string() + ".legacy.bak"));
#ifndef _WIN32
  const auto owner_rw = fs::perms::owner_read | fs::perms::owner_write;
  EXPECT_EQ(fs::status(key_file).permissions() & fs::perms::mask, owner_rw);
  EXPECT_EQ(fs::status(key_file.string() + ".legacy.bak").permissions() & fs::perms::mask, owner_rw);
#endif

  const auto rotated_pem = file_handler::read_file(cert_file.string().c_str());
  const auto rotated_x509 = crypto::x509(rotated_pem);
  ASSERT_NE(rotated_x509, nullptr);
  EXPECT_TRUE(crypto::is_cnsa2_compliant_cert(rotated_x509));
}

#ifndef _WIN32
TEST_F(BaseTest, InitRejectsSymlinksDuringRotationAndKeyWrite) {
  namespace fs = std::filesystem;
  const fs::path temp_dir = fs::path {SUNSHINE_TEST_BIN_DIR} / "httpcommon_symlink_reject_test";
  std::error_code ec;
  fs::remove_all(temp_dir, ec);
  ASSERT_TRUE(fs::create_directories(temp_dir, ec));

  const std::string saved_creds_file = config::sunshine.credentials_file;
  const std::string saved_username = config::sunshine.username;
  const std::string saved_password = config::sunshine.password;
  const std::string saved_salt = config::sunshine.salt;
  const bool saved_fresh = config::sunshine.flags[config::flag::FRESH_STATE];
  const bool saved_cnsa2 = config::nvhttp.require_cnsa2;
  const std::string saved_cert = config::nvhttp.cert;
  const std::string saved_pkey = config::nvhttp.pkey;

  const auto cleanup = util::fail_guard([&]() {
    config::sunshine.credentials_file = saved_creds_file;
    config::sunshine.username = saved_username;
    config::sunshine.password = saved_password;
    config::sunshine.salt = saved_salt;
    config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh;
    config::nvhttp.require_cnsa2 = saved_cnsa2;
    config::nvhttp.cert = saved_cert;
    config::nvhttp.pkey = saved_pkey;
    fs::remove_all(temp_dir, ec);
  });

  const fs::path creds_file = temp_dir / "creds.json";
  const fs::path cert_file = temp_dir / "server.crt";
  const fs::path key_file = temp_dir / "server.key";
  ASSERT_EQ(http::save_user_creds(creds_file.string(), "admin", "test-passphrase-123"), 0);

  const auto rsa_creds = crypto::gen_creds("Legacy RSA Symlink Test", 2048);
  config::sunshine.credentials_file = creds_file.string();
  config::sunshine.flags[config::flag::FRESH_STATE] = false;
  config::nvhttp.require_cnsa2 = true;
  config::nvhttp.cert = cert_file.string();
  config::nvhttp.pkey = key_file.string();

  // 1. Dangling symlink at backup destination must fail closed without creating target
  ASSERT_EQ(file_handler::write_file(cert_file.string().c_str(), rsa_creds.x509), 0);
  ASSERT_EQ(file_handler::write_file(key_file.string().c_str(), rsa_creds.pkey), 0);
  const fs::path key_bak = temp_dir / "server.key.legacy.bak";
  const fs::path dangling_target = temp_dir / "should_not_exist";
  fs::create_symlink(dangling_target, key_bak, ec);
  ASSERT_FALSE(ec);
  EXPECT_NE(http::init(), 0);
  EXPECT_FALSE(fs::exists(dangling_target));
  EXPECT_TRUE(fs::symlink_status(key_bak).type() == fs::file_type::symlink);
  fs::remove(key_bak, ec);

  // 2. Dangling symlink at private key path must be rejected (init + O_NOFOLLOW)
  fs::remove(key_file, ec);
  fs::create_symlink(dangling_target, key_file, ec);
  ASSERT_FALSE(ec);
  EXPECT_NE(http::init(), 0);
  EXPECT_FALSE(fs::exists(dangling_target));
  fs::remove(key_file, ec);

  // 3. Symlink at cert path must be rejected
  fs::remove(cert_file, ec);
  fs::create_symlink(dangling_target, cert_file, ec);
  ASSERT_FALSE(ec);
  EXPECT_NE(http::init(), 0);
  EXPECT_FALSE(fs::exists(dangling_target));
}
#endif

namespace {
  bool httpcommon_openssl_has_pqc() {
    bool available = true;
    for (const char *name : {"ML-KEM-1024", "X25519", "ML-DSA-87", "ED25519", "SLH-DSA-SHA2-256f"}) {
      EVP_KEYMGMT *keymgmt = EVP_KEYMGMT_fetch(nullptr, name, nullptr);
      available = available && keymgmt != nullptr;
      EVP_KEYMGMT_free(keymgmt);
    }
    return available;
  }

  std::optional<std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>> split_hex_pair(std::string_view combined) {
    const auto sep = combined.find(':');
    if (sep == std::string_view::npos || combined.find(':', sep + 1) != std::string_view::npos || sep == 0 || sep + 1 >= combined.size()) {
      return std::nullopt;
    }
    auto decode = [](std::string_view hex) {
      const auto str = util::from_hex_vec(std::string {hex}, true);
      return std::vector<std::uint8_t>(str.begin(), str.end());
    };
    return std::pair {decode(combined.substr(0, sep)), decode(combined.substr(sep + 1))};
  }
}  // namespace

TEST(HttpCommonCnsa2Test, BuildCnsa2SignedManifestProducesForwardHexAndVerifies) {
  const auto creds = crypto::gen_cnsa2_tls_creds("Manifest Test Server");
  if (!httpcommon_openssl_has_pqc()) {
    EXPECT_FALSE(http::build_cnsa2_signed_manifest(creds.x509).has_value());
    EXPECT_FALSE(http::decapsulate_cnsa2_session_kem("00:11").has_value());
    return;
  }

  const auto manifest = http::build_cnsa2_signed_manifest(creds.x509);
  ASSERT_TRUE(manifest.has_value());

  const auto x509 = crypto::x509(creds.x509);
  ASSERT_NE(x509, nullptr);
  const auto expected_sha384 = crypto::cert_sha384(x509);
  ASSERT_TRUE(expected_sha384.has_value());
  EXPECT_EQ(manifest->cert_sha384_hex, util::hex_vec(*expected_sha384, true));

  const auto kem_pair = split_hex_pair(manifest->kem_pk_hex);
  const auto sig_pair = split_hex_pair(manifest->sig_pk_hex);
  const auto hsig_pair = split_hex_pair(manifest->hybrid_sig_hex);
  ASSERT_TRUE(kem_pair.has_value());
  ASSERT_TRUE(sig_pair.has_value());
  ASSERT_TRUE(hsig_pair.has_value());

  const auto slh_pk_str = util::from_hex_vec(manifest->slh_pk_hex, true);
  const std::vector<std::uint8_t> slh_pk(slh_pk_str.begin(), slh_pk_str.end());
  const auto slh_sig_str = util::from_hex_vec(manifest->slh_sig_hex, true);
  const std::vector<std::uint8_t> slh_sig(slh_sig_str.begin(), slh_sig_str.end());

  const std::string payload =
    manifest->suite_id + ":" + manifest->cert_sha384_hex + ":" +
    manifest->kem_pk_hex + ":" + manifest->sig_pk_hex + ":" + manifest->slh_pk_hex;
  EXPECT_TRUE(crypto::hybrid_verify(
    sig_pair->first,
    sig_pair->second,
    payload,
    crypto::hybrid_signature_t {hsig_pair->first, hsig_pair->second}
  ));
  EXPECT_TRUE(crypto::slh_dsa_verify(slh_pk, payload, slh_sig));

  const auto encap = crypto::hybrid_kem_encapsulate(kem_pair->first, kem_pair->second);
  ASSERT_TRUE(encap.has_value());
  const std::string ct_hex =
    util::hex_vec(encap->ciphertext.ml_kem_ct, true) + ":" +
    util::hex_vec(encap->ciphertext.x25519_eph_pub, true);
  const auto decap = http::decapsulate_cnsa2_session_kem(ct_hex);
  ASSERT_TRUE(decap.has_value());
  EXPECT_EQ(*decap, encap->shared_secret);
}

TEST(HttpCommonCnsa2Test, DecapsulateCnsa2SessionKemRejectsMalformedInputs) {
  for (const std::string_view bad : {"", "abcd", ":aabb", "aabb:", "aa:bb:cc", "a:bb", "zz:bb", "00:11"}) {
    EXPECT_FALSE(http::decapsulate_cnsa2_session_kem(bad).has_value()) << bad;
  }
}
