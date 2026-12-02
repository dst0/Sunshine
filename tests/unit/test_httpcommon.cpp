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
#include <Simple-Web-Server/utility.hpp>

// local includes
#include <src/config.h>
#include <src/httpcommon.h>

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

TEST_F(BaseTest, ConnectionAdmissionProtectsRequestsInFlightButNeverRefuses) {
  http::connection_admission_t admission {{.pre_auth = 4, .pre_auth_per_source = 2}};
  std::vector<std::string> closed;
  std::map<std::string, bool> busy;
  std::map<std::string, std::shared_ptr<http::connection_slot_t>> slots;
  const auto admit = [&](const std::string &address, const std::string &name, const bool is_busy) {
    busy[name] = is_busy;
    slots[name] = admission.try_admit(
      address,
      [&closed, name]() {
        closed.push_back(name);
      },
      {},
      [&busy, name]() {
        return busy.at(name);
      }
    );
    return slots[name] != nullptr;
  };

  // A source at its share displaces its oldest idle socket before any busy one (a request in
  // flight: a pairing request waiting for the PIN, a password check).
  ASSERT_TRUE(admit("192.0.2.1", "a1", true));
  ASSERT_TRUE(admit("192.0.2.1", "a2", false));
  ASSERT_TRUE(admit("192.0.2.1", "a3", false));
  EXPECT_EQ(closed, (std::vector<std::string> {"a2"}));
  // With every socket of the source busy, its newcomer still gets in: the source would go over
  // its share, so its oldest busy socket goes.
  busy["a3"] = true;
  ASSERT_TRUE(admit("192.0.2.1", "a4", true));
  EXPECT_EQ(closed.back(), "a1");

  // A full pool of busy sockets within their shares still admits light newcomers...
  ASSERT_TRUE(admit("192.0.2.2", "b1", true));
  ASSERT_TRUE(admit("192.0.2.2", "b2", true));
  EXPECT_EQ(admission.usage().pre_auth, 4u);
  const auto evicted = closed.size();
  ASSERT_TRUE(admit("198.51.100.1", "c1", false));
  EXPECT_EQ(closed.size(), evicted) << "requests in flight within their share are protected";
  EXPECT_EQ(admission.usage().pre_auth, 5u);
  // ...and an idle socket goes before any protected one, even from a lighter source.
  ASSERT_TRUE(admit("198.51.100.2", "d1", false));
  EXPECT_EQ(closed.back(), "c1");
  ASSERT_TRUE(admit("198.51.100.3", "e1", false));
  EXPECT_EQ(closed.back(), "d1");
  EXPECT_EQ(admission.usage().pre_auth, 5u);

  // At twice the pool size the heaviest source loses its oldest socket even if busy; nobody is
  // ever refused.
  busy["e1"] = true;
  ASSERT_TRUE(admit("198.51.100.4", "f1", true));
  ASSERT_TRUE(admit("198.51.100.5", "g1", true));
  ASSERT_TRUE(admit("198.51.100.6", "h1", true));
  EXPECT_LE(admission.usage().pre_auth, 8u);
  ASSERT_TRUE(admit("198.51.100.7", "i1", true));
  EXPECT_LE(admission.usage().pre_auth, 8u);
  EXPECT_EQ(std::ranges::count(closed, std::string {"a3"}), 1) << "the oldest socket of a heaviest source";

  // Stalled TLS handshakes are never busy, so a flood from many sources is displaced and every
  // newcomer gets in.
  http::connection_admission_t pool {{.pre_auth = 4, .pre_auth_per_source = 2}};
  std::vector<std::shared_ptr<http::connection_slot_t>> held;
  for (int i = 0; i < 64; ++i) {
    held.push_back(pool.try_admit(std::format("203.0.113.{}", i % 8)));
    ASSERT_NE(held.back(), nullptr) << i;
  }
  EXPECT_EQ(pool.usage().pre_auth, 4u);
  EXPECT_NE(pool.try_admit("192.0.2.200"), nullptr);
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
