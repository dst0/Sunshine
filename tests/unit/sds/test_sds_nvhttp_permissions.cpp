/**
 * @file tests/unit/sds/test_sds_nvhttp_permissions.cpp
 * @brief Test per-client sds permissions in the nvhttp paired-client store.
 */

// local includes
// Include mic.h before tests_common.h so Boost.Asio precedes Windows headers.
#include <src/sds/mic.h>

// test includes
#include "../../certificate_test_utils.h"
#include "../../tests_common.h"
#include "sds_test_utils.h"

// standard includes
#include <atomic>
#include <filesystem>
#include <future>
#include <string>
#include <vector>

// lib includes
#include <boost/asio/ip/address.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>

// local includes
#include <src/config.h>
#include <src/nvhttp.h>
#include <src/sds/sds.h>

namespace fs = std::filesystem;
namespace pt = boost::property_tree;

namespace {
  /**
   * @brief Isolated paired-client state.
   */
  class SdsNvhttpPermissionsTest: public BaseTest {
  protected:
    void SetUp() override {
      BaseTest::SetUp();
      base = test_utils::sds::scratch_dir("sds_nvhttp");
      saved_state_file = config::nvhttp.file_state;
      saved_fresh_state = config::sunshine.flags[config::flag::FRESH_STATE];
      saved_defaults = config::sds.default_permissions;
      config::nvhttp.file_state = (base / "state.json").string();
      config::sunshine.flags[config::flag::FRESH_STATE] = false;
      config::sds.default_permissions.clear();
      nvhttp::test_support::reset_client_state();
    }

    void TearDown() override {
      nvhttp::test_support::reset_client_state();
      config::nvhttp.file_state = saved_state_file;
      config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh_state;
      config::sds.default_permissions = saved_defaults;
      std::error_code ec;
      fs::remove_all(base, ec);
      BaseTest::TearDown();
    }

    /**
     * @brief Permissions reported by get_all_clients() for a UUID.
     *
     * @param uuid Client UUID.
     * @return Permission names.
     */
    static std::vector<std::string> listed_permissions(const std::string &uuid) {
      for (const auto &client : nvhttp::get_all_clients()) {
        if (client["uuid"] == uuid) {
          return client["permissions"].get<std::vector<std::string>>();
        }
      }
      return {"<missing>"};
    }

    fs::path base;  ///< Scratch root.
    std::string saved_state_file;  ///< Restored after the test.
    bool saved_fresh_state = false;  ///< Restored after the test.
    std::vector<std::string> saved_defaults;  ///< Restored after the test.
  };
}  // namespace

TEST_F(SdsNvhttpPermissionsTest, NewPairingsGetConfiguredDefaults) {
  const auto plain = crypto::gen_creds("Default Client", 2048);
  const auto uuid = nvhttp::test_support::add_client("default", plain.x509, true);
  EXPECT_TRUE(listed_permissions(uuid).empty()) << "no permissions by default";

  config::sds.default_permissions = {"clipboard_read", "clipboard_write"};
  const auto other = crypto::gen_creds("Trusted Client", 2048);
  const auto trusted = nvhttp::test_support::add_client("trusted", other.x509, true);
  EXPECT_EQ(listed_permissions(trusted), (std::vector<std::string> {"clipboard_read", "clipboard_write"}));
}

TEST_F(SdsNvhttpPermissionsTest, PermissionsAreNormalizedPersistedAndReloaded) {
  const auto creds = crypto::gen_creds("Client", 2048);
  const auto uuid = nvhttp::test_support::add_client("client", creds.x509, true);
  EXPECT_TRUE(nvhttp::set_client_permissions(uuid, {"mic", "bogus", "file_upload", "mic"}));
  EXPECT_FALSE(nvhttp::set_client_permissions("no-such-uuid", {"mic"}));
  EXPECT_EQ(listed_permissions(uuid), (std::vector<std::string> {"file_upload", "mic"}));

  nvhttp::test_support::reset_client_state();
  nvhttp::test_support::reload_client_state();
  EXPECT_EQ(listed_permissions(uuid), (std::vector<std::string> {"file_upload", "mic"}));

  // An explicitly empty list stays empty even when defaults would grant something.
  config::sds.default_permissions = {"clipboard_read"};
  ASSERT_TRUE(nvhttp::set_client_permissions(uuid, {}));
  nvhttp::test_support::reset_client_state();
  nvhttp::test_support::reload_client_state();
  EXPECT_TRUE(listed_permissions(uuid).empty());
}

TEST_F(SdsNvhttpPermissionsTest, LoadIgnoresUnknownNamesAndDefaultsMissingLists) {
  const auto first = crypto::gen_creds("First", 2048);
  const auto second = crypto::gen_creds("Second", 2048);
  pt::ptree root;
  root.put("root.uniqueid", "test-unique-id");
  pt::ptree devices;
  {
    pt::ptree device;
    device.put("name", "with-list");
    device.put("cert", first.x509);
    device.put("uuid", "uuid-with-list");
    device.put("enabled", true);
    pt::ptree permissions;
    for (const auto *name : {"file_download", "root_shell", "clipboard_read"}) {
      pt::ptree entry;
      entry.put_value(name);
      permissions.push_back({"", entry});
    }
    device.add_child("permissions", permissions);
    devices.push_back({"", device});
  }
  {
    pt::ptree device;
    device.put("name", "legacy");
    device.put("cert", second.x509);
    device.put("uuid", "uuid-legacy");
    devices.push_back({"", device});
  }
  root.add_child("root.named_devices", devices);
  pt::write_json(config::nvhttp.file_state, root);

  config::sds.default_permissions = {"clipboard_write"};
  nvhttp::test_support::reload_client_state();
  EXPECT_EQ(listed_permissions("uuid-with-list"), (std::vector<std::string> {"clipboard_read", "file_download"}));
  EXPECT_EQ(listed_permissions("uuid-legacy"), (std::vector<std::string> {"clipboard_write"}));
}

TEST_F(SdsNvhttpPermissionsTest, FindEnabledClientFailsClosed) {
  const auto creds = test_utils::certificates::generate_ca_credentials("Lookup Client");
  const auto uuid = nvhttp::test_support::add_client("lookup", test_utils::certificates::to_crlf_pem(creds.x509), true);
  ASSERT_TRUE(nvhttp::set_client_permissions(uuid, {"file_upload"}));
  auto certificate = crypto::x509(creds.x509);
  const auto canonical = crypto::pem(certificate);

  auto found = nvhttp::find_enabled_client(canonical);
  ASSERT_TRUE(found);
  EXPECT_EQ(found->uuid, uuid);
  EXPECT_EQ(found->name, "lookup");
  EXPECT_EQ(found->permissions, std::vector<std::string> {"file_upload"});

  EXPECT_FALSE(nvhttp::find_enabled_client("").has_value());
  EXPECT_FALSE(nvhttp::find_enabled_client(crypto::gen_creds("Other", 2048).x509).has_value());

  EXPECT_TRUE(sds::permission_granted(canonical, sds::permission_e::file_upload));
  EXPECT_FALSE(sds::permission_granted(canonical, sds::permission_e::mic));
  EXPECT_FALSE(sds::permission_granted(canonical, sds::permission_e::count));
  EXPECT_FALSE(sds::permission_granted("unknown", sds::permission_e::file_upload));

  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
  EXPECT_FALSE(nvhttp::find_enabled_client(canonical).has_value());
  EXPECT_FALSE(sds::permission_granted(canonical, sds::permission_e::file_upload));
  ASSERT_TRUE(nvhttp::set_client_enabled(uuid, true));
  ASSERT_TRUE(nvhttp::test_support::duplicate_client(uuid));
  EXPECT_FALSE(nvhttp::find_enabled_client(canonical).has_value()) << "duplicate identities are ambiguous";
}

TEST_F(SdsNvhttpPermissionsTest, ModuleRunsWithProductionCollaborators) {
  const auto saved_clipboard = config::sds.clipboard;
  config::sds.clipboard = false;
  sds::prepare_clipboard_backend();  // disabled: nothing is created
  config::sds.clipboard = true;
  sds::prepare_clipboard_backend();
  sds::prepare_clipboard_backend();  // idempotent until consumed

  sds::options_t options;
  options.files.inbox = base / "inbox";
  options.files.outbox = base / "outbox";
  sds::dependencies_t deps;
  deps.observe_sessions = false;
  ASSERT_EQ(sds::start(options, deps), 0);
  EXPECT_TRUE(sds::running());
  const auto creds = crypto::gen_creds("Production Collaborators", 2048);
  const auto uuid = nvhttp::test_support::add_client("prod", creds.x509, true);
  ASSERT_TRUE(nvhttp::set_client_permissions(uuid, {"file_download"}));
  auto certificate = crypto::x509(creds.x509);

  sds::request_t request;
  request.cert_pem = crypto::pem(certificate);
  std::promise<sds::reply_t> promise;
  sds::handle(sds::op_e::outbox_list, request, [&promise](sds::reply_t reply) {
    promise.set_value(std::move(reply));
  });
  EXPECT_EQ(promise.get_future().get().status, 409) << "the real rtsp session table has no stream for this client";
  sds::stop();
  config::sds.clipboard = saved_clipboard;
}

TEST_F(SdsNvhttpPermissionsTest, OnClientChangedImmediatelyDeactivatesActiveMicSession) {
  const auto saved_mic = config::sds.mic_passthrough;
  config::sds.mic_passthrough = true;
  std::atomic_int starts {0};
  std::atomic_int stops {0};

  struct probe_sink_t final: sds::mic::sink_t {
    probe_sink_t(std::atomic_int &starts_ref, std::atomic_int &stops_ref):
        starts_ref(starts_ref),
        stops_ref(stops_ref) {}

    int start() override {
      ++starts_ref;
      return 0;
    }

    void write(std::span<const std::int16_t>) override {}

    void stop() override {
      ++stops_ref;
    }

    std::string_view name() const override {
      return "probe";
    }

    std::atomic_int &starts_ref;
    std::atomic_int &stops_ref;
  };

  sds::mic::set_sink_provider({
    []() {
      return true;
    },
    [&]() -> std::unique_ptr<sds::mic::sink_t> {
      return std::make_unique<probe_sink_t>(starts, stops);
    },
  });
  std::shared_ptr<sds::mic::session_t> session;
  auto restore = util::fail_guard([&]() {
    sds::mic::stop_session(session);
    sds::mic::set_sink_provider({});
    config::sds.mic_passthrough = saved_mic;
  });

  const auto creds = crypto::gen_creds("Mic Client", 2048);
  const auto uuid = nvhttp::test_support::add_client("mic-client", creds.x509, true);
  ASSERT_TRUE(nvhttp::set_client_permissions(uuid, {"mic"}));
  auto certificate = crypto::x509(creds.x509);
  const auto canonical = crypto::pem(certificate);

  sds::mic::session_config_t cfg;
  cfg.key = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
  cfg.ping_payload = "0123456789ABCDEF";
  cfg.expected_address = boost::asio::ip::make_address("127.0.0.1");
  cfg.client_cert = canonical;
  cfg.start_playout_thread = true;

  session = sds::mic::start_session(std::move(cfg));
  ASSERT_TRUE(session);
  EXPECT_TRUE(session->active());
  EXPECT_EQ(starts.load(), 1);
  EXPECT_EQ(stops.load(), 0);

  // Revoke mic permission and notify: active session must deactivate immediately without waiting 1s.
  ASSERT_TRUE(nvhttp::set_client_permissions(uuid, {}));
  sds::on_client_changed(canonical);
  EXPECT_FALSE(session->active());
  EXPECT_EQ(stops.load(), 1);
}

TEST_F(SdsNvhttpPermissionsTest, CipherAndMicClearKeyMaterialOnTeardown) {
  const crypto::aes_t key {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
  crypto::cipher::gcm_t gcm {key, false};
  EXPECT_EQ(gcm.key, key);
  gcm.cleanse_key();
  EXPECT_TRUE(gcm.key.empty());

  sds::mic::packet_cipher_t cipher {key};
  const auto datagram = cipher.encrypt(1, 960, std::vector<std::uint8_t> {1, 2, 3});
  ASSERT_FALSE(datagram.empty());
  cipher.clear_key();
  const auto header = sds::mic::parse_header(datagram);
  ASSERT_TRUE(header);
  EXPECT_FALSE(cipher.decrypt(datagram, *header).has_value());
}

TEST_F(SdsNvhttpPermissionsTest, ValidatesTileRefinementThresholdQueryContract) {
  bool enabled = false;
  int threshold = -1;
  std::string err;

  // Omitted threshold preserves backward-compatible default 10
  EXPECT_TRUE(nvhttp::test_support::validate_tile_refinement_params("", std::nullopt, false, "", enabled, threshold, err));
  EXPECT_FALSE(enabled);
  EXPECT_EQ(threshold, 10);

  EXPECT_TRUE(nvhttp::test_support::validate_tile_refinement_params("1", std::nullopt, false, "", enabled, threshold, err));
  EXPECT_TRUE(enabled);
  EXPECT_EQ(threshold, 10);

  // Valid range 0..32 when sdsTileRefinement=1
  for (const auto &[raw, expected] : std::vector<std::pair<std::string_view, int>> {{"0", 0}, {"10", 10}, {"26", 26}, {"32", 32}}) {
    EXPECT_TRUE(nvhttp::test_support::validate_tile_refinement_params("1", raw, false, "", enabled, threshold, err)) << raw;
    EXPECT_TRUE(enabled);
    EXPECT_EQ(threshold, expected);
  }

  // Reject non-integer, out-of-range, empty, or threshold supplied when sdsTileRefinement != "1"
  for (const auto bad : std::vector<std::string_view> {"", "-1", "33", "abc", "10abc", "+10", " 10", "10.5"}) {
    EXPECT_FALSE(nvhttp::test_support::validate_tile_refinement_params("1", bad, false, "", enabled, threshold, err)) << bad;
    EXPECT_EQ(err, "Invalid sdsTileRefinementThreshold parameter");
  }
  for (const auto flag : std::vector<std::string_view> {"", "0"}) {
    EXPECT_FALSE(nvhttp::test_support::validate_tile_refinement_params(flag, std::string_view {"10"}, false, "", enabled, threshold, err));
    EXPECT_EQ(err, "Invalid sdsTileRefinementThreshold parameter");
  }

  // Invalid sdsTileRefinement and HDR/chroma conflict checks remain enforced
  EXPECT_FALSE(nvhttp::test_support::validate_tile_refinement_params("2", std::nullopt, false, "", enabled, threshold, err));
  EXPECT_EQ(err, "Invalid sdsTileRefinement parameter");

  EXPECT_FALSE(nvhttp::test_support::validate_tile_refinement_params("1", std::string_view {"10"}, true, "", enabled, threshold, err));
  EXPECT_EQ(err, "sdsTileRefinement cannot be combined with HDR or sdsChromaMode");

  EXPECT_FALSE(nvhttp::test_support::validate_tile_refinement_params("1", std::string_view {"10"}, false, "ycocgr_p010_a1", enabled, threshold, err));
  EXPECT_EQ(err, "sdsTileRefinement cannot be combined with HDR or sdsChromaMode");
}

TEST_F(SdsNvhttpPermissionsTest, ZeroArgStartProbesMicSinkAvailability) {
  const auto saved_sds = config::sds;
  auto restore = util::fail_guard([&]() {
    sds::stop();
    sds::set_mic_available(false);
    sds::mic::set_sink_provider({});
    config::sds = saved_sds;
  });

  config::sds.clipboard = false;
  config::sds.file_transfer = false;
  config::sds.file_inbox_dir = (base / "inbox").string();
  config::sds.file_outbox_dir = (base / "outbox").string();

  std::atomic_int available_calls {0};
  std::atomic_bool sink_ok {true};
  sds::mic::set_sink_provider({
    [&]() {
      ++available_calls;
      return sink_ok.load();
    },
    []() -> std::unique_ptr<sds::mic::sink_t> {
      return nullptr;
    },
  });

  // Enabled and sink available -> "mic" advertised.
  config::sds.mic_passthrough = true;
  sink_ok = true;
  EXPECT_TRUE(sds::mic::sink_available());
  ASSERT_EQ(sds::start(), 0);
  const int calls_at_start = available_calls.load();
  EXPECT_NE(sds::server_features().find("mic"), std::string::npos);
  EXPECT_EQ(available_calls.load(), calls_at_start + 1);

  // Repeated queries within the 5-second TTL reuse the cached probe without calling sink_available().
  sink_ok = false;
  EXPECT_NE(sds::server_features().find("mic"), std::string::npos);
  EXPECT_EQ(available_calls.load(), calls_at_start + 1);

  // Once the cache is invalidated (or expires after 5s), availability changes are reflected dynamically.
  sds::invalidate_mic_sink_cache_for_test();
  EXPECT_EQ(sds::server_features().find("mic"), std::string::npos);
  EXPECT_EQ(available_calls.load(), calls_at_start + 2);
  sink_ok = true;
  sds::invalidate_mic_sink_cache_for_test();
  EXPECT_NE(sds::server_features().find("mic"), std::string::npos);
  EXPECT_EQ(available_calls.load(), calls_at_start + 3);
  sds::stop();

  // Stopping and starting with explicit options resets the dynamic (-1) mode so it does not leak.
  sds::options_t explicit_options;
  explicit_options.clipboard = false;
  explicit_options.file_transfer = false;
  explicit_options.mic_passthrough = true;
  explicit_options.files.inbox = base / "inbox";
  explicit_options.files.outbox = base / "outbox";
  sds::dependencies_t explicit_deps;
  explicit_deps.observe_sessions = false;
  const int calls_before_explicit = available_calls.load();
  ASSERT_EQ(sds::start(explicit_options, explicit_deps), 0);
  EXPECT_EQ(sds::server_features().find("mic"), std::string::npos);
  EXPECT_EQ(available_calls.load(), calls_before_explicit);
  sds::stop();

  // Enabled but sink unavailable -> "mic" absent.
  sink_ok = false;
  EXPECT_FALSE(sds::mic::sink_available());
  ASSERT_EQ(sds::start(), 0);
  EXPECT_EQ(sds::server_features().find("mic"), std::string::npos);
  sds::stop();

  // Disabled -> "mic" absent and provider available() is not probed at startup.
  config::sds.mic_passthrough = false;
  sink_ok = true;
  const int calls_before = available_calls.load();
  ASSERT_EQ(sds::start(), 0);
  EXPECT_EQ(available_calls.load(), calls_before);
  EXPECT_EQ(sds::server_features().find("mic"), std::string::npos);
  sds::stop();
}
