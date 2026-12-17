/**
 * @file tests/unit/test_nvhttp_client_auth.cpp
 * @brief Test exact paired-client certificate authorization and persistence.
 */

// test includes
#include "../certificate_test_utils.h"
#include "../tests_common.h"

// standard includes
#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/logging.h>
#include <src/nvhttp.h>

namespace fs = std::filesystem;

static_assert(std::is_same_v<decltype(&nvhttp::pin), bool (*)(std::string_view, const std::string &, std::string)>);

/**
 * @brief Isolate paired-client authorization tests from the user's Sunshine state.
 */
class ClientAuthorizationTest: public BaseTest {
protected:
  /**
   * @brief Redirect persisted client state to the test build directory.
   */
  void SetUp() override {
    BaseTest::SetUp();
    original_state_file = config::nvhttp.file_state;
    original_fresh_state = config::sunshine.flags[config::flag::FRESH_STATE];
    original_require_cnsa2 = config::nvhttp.require_cnsa2;
    state_file = fs::path {SUNSHINE_TEST_BIN_DIR} / "client_authorization_state.json";

    config::nvhttp.file_state = state_file.string();
    config::sunshine.flags[config::flag::FRESH_STATE] = false;
    config::nvhttp.require_cnsa2 = false;
    nvhttp::test_support::reset_client_state();

    std::error_code remove_error;
    fs::remove(state_file, remove_error);
  }

  /**
   * @brief Remove test state and restore the caller's configuration.
   */
  void TearDown() override {
    nvhttp::test_support::reset_client_state();
    std::error_code remove_error;
    fs::remove(state_file, remove_error);

    config::nvhttp.file_state = original_state_file;
    config::sunshine.flags[config::flag::FRESH_STATE] = original_fresh_state;
    config::nvhttp.require_cnsa2 = original_require_cnsa2;
    BaseTest::TearDown();
  }

private:
  fs::path state_file;  ///< Task-specific persisted state fixture.
  std::string original_state_file;  ///< State-file setting restored after each test.
  bool original_fresh_state;  ///< Fresh-state flag restored after each test.
  bool original_require_cnsa2;  ///< CNSA 2.0 requirement flag restored after each test.
};

class Cnsa2ClientAuthorizationTest: public ClientAuthorizationTest {
protected:
  void SetUp() override {
    ClientAuthorizationTest::SetUp();
    config::nvhttp.require_cnsa2 = true;
  }
};

TEST_F(ClientAuthorizationTest, CanonicalIdentityFailsClosedAndTracksEnableState) {
  const auto paired_credentials = test_utils::certificates::generate_ca_credentials();
  const auto crlf_certificate = test_utils::certificates::to_crlf_pem(paired_credentials.x509);
  const auto unknown_credentials = crypto::gen_creds("Sunshine Unknown Client", 2048);
  const auto uuid = nvhttp::test_support::add_client("paired", crlf_certificate, true);

  EXPECT_TRUE(nvhttp::test_support::add_client("invalid", "not a certificate", true).empty());
  ASSERT_FALSE(uuid.empty());
  EXPECT_EQ(nvhttp::get_cert_by_uuid(uuid), paired_credentials.x509);
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(crlf_certificate));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(unknown_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate("not a certificate"));

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, true));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
}

TEST_F(ClientAuthorizationTest, DerivedLeafDoesNotInheritPairedAuthorization) {
  const auto paired_credentials = test_utils::certificates::generate_ca_credentials();
  const auto derived_credentials = test_utils::certificates::generate_derived_leaf(paired_credentials);
  const auto uuid = nvhttp::test_support::add_client("paired issuer", paired_credentials.x509, true);

  ASSERT_FALSE(uuid.empty());
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(derived_credentials.x509));

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(derived_credentials.x509));
}

TEST_F(ClientAuthorizationTest, MultipleClientsPersistAndUnpairIndependently) {
  const auto enabled_credentials = test_utils::certificates::generate_ca_credentials("Sunshine Enabled Client");
  const auto disabled_credentials = crypto::gen_creds("Sunshine Disabled Client", 2048);
  const auto expired_credentials = test_utils::certificates::expire_credentials(
    test_utils::certificates::generate_ca_credentials("Sunshine Expired Client")
  );

  const auto enabled_uuid = nvhttp::test_support::add_client("enabled", enabled_credentials.x509, true);
  const auto disabled_uuid = nvhttp::test_support::add_client("disabled", disabled_credentials.x509, false);
  const auto expired_uuid = nvhttp::test_support::add_client("expired", expired_credentials.x509, true);
  ASSERT_FALSE(enabled_uuid.empty());
  ASSERT_FALSE(disabled_uuid.empty());
  ASSERT_FALSE(expired_uuid.empty());
  EXPECT_EQ(nvhttp::get_all_clients().size(), 3);

  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(expired_credentials.x509));

  nvhttp::test_support::reset_client_state();
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));
  nvhttp::test_support::reload_client_state();

  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(expired_credentials.x509));

  ASSERT_TRUE(nvhttp::set_client_enabled(disabled_uuid, true));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  ASSERT_TRUE(nvhttp::unpair_client(enabled_uuid));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(enabled_credentials.x509));

  nvhttp::erase_all_clients();
  nvhttp::test_support::reset_client_state();
  nvhttp::test_support::reload_client_state();
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(disabled_credentials.x509));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(expired_credentials.x509));
}

TEST_F(ClientAuthorizationTest, DuplicateCertificateIdentityFailsClosed) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("first", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());
  EXPECT_FALSE(nvhttp::test_support::duplicate_client("missing"));
  ASSERT_TRUE(nvhttp::test_support::duplicate_client(uuid));

  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
}

TEST_F(ClientAuthorizationTest, RePairingReplacesDuplicateCertificateIdentity) {
  const auto paired_credentials = test_utils::certificates::generate_ca_credentials();
  const auto other_credentials = test_utils::certificates::generate_ca_credentials("Sunshine Other Client");
  const auto original_uuid = nvhttp::test_support::add_client("original", paired_credentials.x509, true);
  const auto other_uuid = nvhttp::test_support::add_client("other", other_credentials.x509, true);
  ASSERT_FALSE(original_uuid.empty());
  ASSERT_FALSE(other_uuid.empty());
  ASSERT_TRUE(nvhttp::test_support::duplicate_client(original_uuid));
  ASSERT_EQ(nvhttp::get_all_clients().size(), 3);
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));

  const auto repaired_uuid = nvhttp::test_support::add_client(
    "repaired",
    test_utils::certificates::to_crlf_pem(paired_credentials.x509),
    true
  );

  ASSERT_FALSE(repaired_uuid.empty());
  EXPECT_NE(repaired_uuid, original_uuid);
  EXPECT_EQ(nvhttp::get_all_clients().size(), 2);
  EXPECT_EQ(nvhttp::get_cert_by_uuid(repaired_uuid), paired_credentials.x509);
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(other_credentials.x509));

  nvhttp::test_support::reset_client_state();
  nvhttp::test_support::reload_client_state();
  EXPECT_EQ(nvhttp::get_all_clients().size(), 2);
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(paired_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(other_credentials.x509));
}

TEST_F(ClientAuthorizationTest, ConcurrentStateChangesRemainConsistent) {
  const auto credentials = test_utils::certificates::generate_ca_credentials();
  const auto uuid = nvhttp::test_support::add_client("concurrent", credentials.x509, true);
  ASSERT_FALSE(uuid.empty());

  std::atomic_bool operations_succeeded {true};
  std::vector<std::jthread> workers;
  for (std::size_t worker = 0; worker < 4; ++worker) {
    workers.emplace_back([&operations_succeeded, uuid, certificate = credentials.x509, worker]() {
      for (std::size_t iteration = 0; iteration < 8; ++iteration) {
        if (!nvhttp::set_client_enabled(uuid, (worker + iteration) % 2 == 0)) {
          operations_succeeded = false;
        }
        static_cast<void>(nvhttp::test_support::authorize_client_certificate(certificate));
      }
    });
  }
  workers.clear();

  EXPECT_TRUE(operations_succeeded);
  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(credentials.x509));
}

TEST_F(ClientAuthorizationTest, GetClientStatusFailsClosedWhenMissing) {
  const auto missing_credentials = test_utils::certificates::generate_ca_credentials("Unpaired Client");
  const auto missing = nvhttp::test_support::get_client_status(missing_credentials.x509);
  EXPECT_FALSE(missing.first);
  EXPECT_TRUE(missing.second.empty());

  const auto paired_credentials = test_utils::certificates::generate_ca_credentials("Paired Client");
  const auto uuid = nvhttp::test_support::add_client("laptop", paired_credentials.x509, false);
  ASSERT_FALSE(uuid.empty());

  const auto disabled = nvhttp::test_support::get_client_status(paired_credentials.x509);
  EXPECT_FALSE(disabled.first);
  EXPECT_EQ(disabled.second, "laptop");

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, true));
  const auto enabled = nvhttp::test_support::get_client_status(paired_credentials.x509);
  EXPECT_TRUE(enabled.first);
  EXPECT_EQ(enabled.second, "laptop");
}

TEST_F(ClientAuthorizationTest, GetAllClientCertsReturnsSnapshotOfPairedCertificates) {
  const auto creds_a = test_utils::certificates::generate_ca_credentials("Snapshot A");
  const auto creds_b = test_utils::certificates::generate_ca_credentials("Snapshot B");
  ASSERT_FALSE(nvhttp::test_support::add_client("a", creds_a.x509, true).empty());
  ASSERT_FALSE(nvhttp::test_support::add_client("b", creds_b.x509, false).empty());

  auto x509_a = crypto::x509(creds_a.x509);
  auto x509_b = crypto::x509(creds_b.x509);
  const auto certs = nvhttp::get_all_client_certs();
  EXPECT_EQ(certs.size(), 2u);
  EXPECT_NE(std::ranges::find(certs, crypto::pem(x509_a)), certs.end());
  EXPECT_NE(std::ranges::find(certs, crypto::pem(x509_b)), certs.end());
}

TEST(NvhttpSurroundParamsTest, AcceptsOnlyOneToSixteenAsciiDigits) {
  EXPECT_TRUE(nvhttp::test_support::is_valid_surround_params("0"));
  EXPECT_TRUE(nvhttp::test_support::is_valid_surround_params("65536"));
  EXPECT_TRUE(nvhttp::test_support::is_valid_surround_params("1234567890123456"));
  EXPECT_EQ(nvhttp::test_support::sanitize_surround_params("65536"), "65536");

  EXPECT_FALSE(nvhttp::test_support::is_valid_surround_params(""));
  EXPECT_FALSE(nvhttp::test_support::is_valid_surround_params("12345678901234567"));
  EXPECT_FALSE(nvhttp::test_support::is_valid_surround_params("-1"));
  EXPECT_FALSE(nvhttp::test_support::is_valid_surround_params("+10"));
  EXPECT_FALSE(nvhttp::test_support::is_valid_surround_params("12;echo"));
  EXPECT_FALSE(nvhttp::test_support::is_valid_surround_params("12a"));
  EXPECT_TRUE(nvhttp::test_support::sanitize_surround_params("12;echo").empty());
  EXPECT_TRUE(nvhttp::test_support::sanitize_surround_params("12345678901234567").empty());
}

namespace {
  std::streampos current_log_end() {
    logging::log_flush();
    std::ifstream input {"test_sunshine.log", std::ios::binary | std::ios::ate};
    return input.is_open() ? input.tellg() : std::streampos {0};
  }

  std::string read_log_from(const std::streampos start_pos) {
    logging::log_flush();
    std::ifstream input {"test_sunshine.log", std::ios::binary};
    if (!input.is_open()) {
      return {};
    }
    if (start_pos > 0) {
      input.seekg(start_pos);
    }
    return {std::istreambuf_iterator<char> {input}, std::istreambuf_iterator<char> {}};
  }
}  // namespace

TEST_F(Cnsa2ClientAuthorizationTest, ExcludesLegacyClientFromAuthWhileKeepingItListedAndUnpairable) {
  const auto rsa_credentials = crypto::gen_creds("Legacy RSA Client", 2048);
  const auto p384_credentials = crypto::gen_cnsa2_tls_creds("Modern P384 Client");

  const auto rsa_uuid = nvhttp::test_support::add_client("legacy-rsa", rsa_credentials.x509, true);
  const auto p384_uuid = nvhttp::test_support::add_client("modern-p384", p384_credentials.x509, true);
  ASSERT_FALSE(rsa_uuid.empty());
  ASSERT_FALSE(p384_uuid.empty());

  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(rsa_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(p384_credentials.x509));

  const auto clients = nvhttp::get_all_clients();
  ASSERT_EQ(clients.size(), 2u);
  const auto rsa_it = std::ranges::find_if(clients, [&](const auto &entry) {
    return entry.at("uuid") == rsa_uuid;
  });
  const auto p384_it = std::ranges::find_if(clients, [&](const auto &entry) {
    return entry.at("uuid") == p384_uuid;
  });
  ASSERT_NE(rsa_it, clients.end());
  ASSERT_NE(p384_it, clients.end());
  EXPECT_FALSE(rsa_it->at("cnsa2_compliant").get<bool>());
  EXPECT_TRUE(p384_it->at("cnsa2_compliant").get<bool>());

  // Reloading persisted state under require_cnsa2 logs one summary warning for the legacy client.
  const auto log_start = current_log_end();
  nvhttp::test_support::reset_client_state();
  nvhttp::test_support::reload_client_state();
  const auto reload_log = read_log_from(log_start);
  EXPECT_TRUE(reload_log.contains("1 paired client(s) use non-CNSA-2.0 certificates"));
  EXPECT_FALSE(nvhttp::test_support::authorize_client_certificate(rsa_credentials.x509));
  EXPECT_TRUE(nvhttp::test_support::authorize_client_certificate(p384_credentials.x509));

  // Legacy client remains unpairable via its UUID.
  EXPECT_TRUE(nvhttp::unpair_client(rsa_uuid));
  EXPECT_EQ(nvhttp::get_all_clients().size(), 1u);
  EXPECT_TRUE(nvhttp::get_cert_by_uuid(rsa_uuid).empty());
}

TEST_F(Cnsa2ClientAuthorizationTest, UnpairedP384ClientReturnsUnpairedErrorWithoutWarningLog) {
  const auto paired_p384 = crypto::gen_cnsa2_tls_creds("Paired P384 Client");
  const auto unpaired_p384 = crypto::gen_cnsa2_tls_creds("Unpaired P384 Client");

  ASSERT_FALSE(nvhttp::test_support::add_client("paired-p384", paired_p384.x509, true).empty());
  EXPECT_STREQ(
    nvhttp::test_support::verify_client_certificate_error(unpaired_p384.x509),
    crypto::UNPAIRED_CERTIFICATE_ERROR
  );

  const auto unpaired_der = crypto::x509_der(crypto::x509(unpaired_p384.x509));
  ASSERT_TRUE(unpaired_der.has_value());

  const auto log_start = current_log_end();
  const auto verified = nvhttp::test_support::verify_client_connection(unpaired_der->data(), unpaired_der->size());
  EXPECT_FALSE(verified.has_value());

  const auto new_log = read_log_from(log_start);
  EXPECT_FALSE(new_log.contains("Warning: SSL Verification error"));
  EXPECT_TRUE(new_log.contains("Debug: SSL Verification :: Client certificate identity is not paired"));
}
