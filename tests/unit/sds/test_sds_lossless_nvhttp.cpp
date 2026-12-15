/**
 * @file tests/unit/sds/test_sds_lossless_nvhttp.cpp
 * @brief End-to-end tests of `/launch` and `/resume` SDLL v1 lossless negotiation parameters.
 */

// local includes
// Include mic.h before tests_common.h so Boost.Asio precedes Windows headers.
#include <src/sds/mic.h>

// test includes
#include "../../tests_common.h"
#include "sds_test_utils.h"

// standard includes
#include <chrono>
#include <filesystem>
#include <format>
#include <future>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

// lib includes
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <display_device/settings_manager_interface.h>
#include <display_device/settings_persistence_interface.h>
#include <Simple-Web-Server/client_https.hpp>

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/display_device.h>
#include <src/nvhttp.h>
#include <src/process.h>
#include <src/rtsp.h>
#include <src/stream.h>
#include <src/video.h>
#include <src/video_packed444.h>

namespace fs = std::filesystem;
namespace pt = boost::property_tree;
using namespace std::literals;

namespace {
  using https_client_t = SimpleWeb::Client<SimpleWeb::HTTPS>;

  /**
   * @brief Credentials written to disk for the verifying HTTPS server/client.
   */
  struct credential_files_t {
    std::string cert_pem;  ///< Canonical certificate PEM.
    fs::path cert;  ///< Certificate file path.
    fs::path key;  ///< Private key file path.
  };

  /**
   * @brief Parsed XML response from `/launch`, `/resume`, or `/serverinfo`.
   */
  struct xml_reply_t {
    int http_status = 0;  ///< Transport HTTP status code.
    int status_code = 0;  ///< GameStream XML `root.<xmlattr>.status_code`.
    std::string status_message;  ///< GameStream XML `root.<xmlattr>.status_message`.
    pt::ptree tree;  ///< Full parsed XML tree.
  };

  /**
   * @brief Stub settings manager reporting a configurable active display resolution for lossless `/launch` and `/resume` tests.
   */
  class stub_display_settings_manager_t: public display_device::SettingsManagerInterface {
  public:
    /**
     * @brief Construct a stub settings manager reporting one active primary display of `width x height`.
     *
     * @param width Active display width in pixels.
     * @param height Active display height in pixels.
     */
    stub_display_settings_manager_t(unsigned int width, unsigned int height) {
      devices_.push_back(display_device::EnumeratedDevice {
        .m_device_id = "test-display",
        .m_display_name = "TEST-1",
        .m_friendly_name = "Test Display",
        .m_info = display_device::EnumeratedDevice::Info {
          .m_resolution = {width, height},
          .m_primary = true,
        },
      });
    }

    [[nodiscard]] display_device::EnumeratedDeviceList enumAvailableDevices() const override {
      return devices_;
    }

    [[nodiscard]] std::string getDisplayName(const std::string &device_id) const override {
      return device_id;
    }

    [[nodiscard]] ApplyResult applySettings(const display_device::SingleDisplayConfiguration &) override {
      return ApplyResult::Ok;
    }

    [[nodiscard]] RevertResult revertSettings() override {
      return RevertResult::Ok;
    }

    [[nodiscard]] bool resetPersistence() override {
      return true;
    }

  private:
    display_device::EnumeratedDeviceList devices_;  ///< Reported active displays.
  };

  /**
   * @brief Fixture mounting production `/launch`, `/resume`, and `/serverinfo` over verifying mTLS.
   */
  class SdsLosslessNvhttpTest: public BaseTest {
  protected:
    void SetUp() override {
      BaseTest::SetUp();
      base_ = test_utils::sds::scratch_dir("sds_lossless_nvhttp");

      saved_state_file_ = config::nvhttp.file_state;
      saved_fresh_state_ = config::sunshine.flags[config::flag::FRESH_STATE];
      saved_lossless_video_ = config::sds.lossless_video;
      saved_lossless_encoder_ = config::sds.lossless_encoder;
      saved_max_stream_width_ = config::video.max_stream_width;
      saved_max_stream_height_ = config::video.max_stream_height;
      saved_chosen_encoder_ = video::test_support::get_chosen_encoder_for_test();
      saved_proc_ = std::move(proc::proc);

      config::nvhttp.file_state = (base_ / "state.json").string();
      config::sunshine.flags[config::flag::FRESH_STATE] = false;
      config::sds.lossless_video = true;
      config::sds.lossless_encoder = "auto";

      boost::process::v1::environment env = boost::this_process::environment();
      std::vector<proc::ctx_t> apps;
      proc::ctx_t app;
      app.name = "Desktop";
      app.id = "42";
      apps.push_back(std::move(app));
      // A slow prep command keeps proc_t::execute() running long enough for parallel requests to overlap.
      proc::ctx_t slow;
      slow.name = "Slow start";
      slow.id = "43";
#ifdef _WIN32
      slow.prep_cmds.emplace_back("cmd /c ping -n 2 127.0.0.1 > nul", "", false);
#else
      slow.prep_cmds.emplace_back("sleep 0.5", "", false);
#endif
      apps.push_back(std::move(slow));
      proc::proc = proc::proc_t(std::move(env), std::move(apps));

      nvhttp::test_support::reset_client_state();
      rtsp_stream::test_support::pop_launch_session();

      server_creds_ = write_creds("server", crypto::gen_cnsa2_tls_creds("Sunshine Lossless Test Server"));
      client_creds_ = write_creds("client", crypto::gen_cnsa2_tls_creds("Sunshine Lossless Test Client"));
      ASSERT_FALSE(nvhttp::test_support::add_client("test-client", client_creds_.cert_pem, true).empty());

      https_server_ = nvhttp::test_support::make_verifying_https_server(
        server_creds_.cert.string(),
        server_creds_.key.string(),
        handler_scope_
      );
      https_server_->config.address = "127.0.0.1";
      https_server_->config.port = 0;
      https_server_->resource["^/serverinfo$"]["GET"] = nvhttp::test_support::serverinfo_https;
      https_server_->resource["^/launch$"]["GET"] = [this](auto resp, auto req) {
        nvhttp::test_support::launch_https(host_audio_, std::move(resp), std::move(req));
      };
      https_server_->resource["^/resume$"]["GET"] = [this](auto resp, auto req) {
        nvhttp::test_support::resume_https(host_audio_, std::move(resp), std::move(req));
      };
      https_server_->resource["^/cancel$"]["GET"] = nvhttp::test_support::cancel_https;

      std::promise<unsigned short> port_promise;
      auto port_future = port_promise.get_future();
      https_thread_ = std::jthread([this, promise = std::move(port_promise)]() mutable {
        https_server_->start([&promise](unsigned short port) {
          promise.set_value(port);
        });
      });
      ASSERT_EQ(port_future.wait_for(10s), std::future_status::ready);
      https_port_ = port_future.get();
    }

    void TearDown() override {
      if (dummy_session_) {
        rtsp_stream::test_support::remove_session(dummy_session_);
        dummy_session_.reset();
      }
      display_device::test_reset_display_device();
      video::test_support::set_probe_encoders_override_for_test(nullptr);
      video::test_support::set_chosen_encoder_for_test(saved_chosen_encoder_);
      rtsp_stream::test_support::pop_launch_session();
      proc::proc.terminate();
      proc::proc = std::move(saved_proc_);

      if (https_server_) {
        https_server_->stop();
      }
      if (https_thread_.joinable()) {
        https_thread_.join();
      }
      https_server_.reset();

      nvhttp::test_support::reset_client_state();
      config::nvhttp.file_state = saved_state_file_;
      config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh_state_;
      config::sds.lossless_video = saved_lossless_video_;
      config::sds.lossless_encoder = saved_lossless_encoder_;
      config::video.max_stream_width = saved_max_stream_width_;
      config::video.max_stream_height = saved_max_stream_height_;

      std::error_code ec;
      fs::remove_all(base_, ec);
      BaseTest::TearDown();
    }

    /**
     * @brief Write PEM credentials to scratch disk.
     *
     * @param name Filename prefix.
     * @param creds Generated certificate and private key.
     * @return File paths and canonical certificate PEM.
     */
    credential_files_t write_creds(const std::string &name, const crypto::creds_t &creds) {
      credential_files_t files;
      auto certificate = crypto::x509(creds.x509);
      files.cert_pem = crypto::pem(certificate);
      files.cert = base_ / (name + "_cert.pem");
      files.key = base_ / (name + "_key.pem");
      test_utils::sds::write_file(files.cert, creds.x509);
      test_utils::sds::write_file(files.key, creds.pkey);
      return files;
    }

    /**
     * @brief Send an authenticated HTTPS GET request and parse the XML response.
     *
     * @param path Request path and query string.
     * @return Parsed XML response.
     */
    xml_reply_t get_xml(const std::string &path) const {
      https_client_t cli(std::format("127.0.0.1:{}", https_port_), false, client_creds_.cert.string(), client_creds_.key.string());
      cli.config.timeout = 10;
      auto resp = cli.request("GET", path);
      xml_reply_t out;
      out.http_status = std::stoi(resp->status_code.substr(0, 3));
      std::istringstream ss(resp->content.string());
      pt::read_xml(ss, out.tree);
      out.status_code = out.tree.get<int>("root.<xmlattr>.status_code", 0);
      out.status_message = out.tree.get<std::string>("root.<xmlattr>.status_message", "");
      return out;
    }

    /**
     * @brief Insert a synthetic RUNNING compressed session and seed `chosen_encoder` so non-lossless paths skip hardware encoder probing.
     */
    void insert_dummy_active_session() {
      if (!dummy_session_) {
        dummy_session_ = stream::session::test_support::make_session(
          client_creds_.cert_pem,
          stream::session::state_e::RUNNING
        );
        rtsp_stream::test_support::insert_session(dummy_session_);
        video::test_support::set_chosen_encoder_for_test(&video::software);
      }
    }

    /**
     * @brief Remove the synthetic RUNNING session and restore `saved_chosen_encoder_`.
     */
    void remove_dummy_active_session() {
      if (dummy_session_) {
        rtsp_stream::test_support::remove_session(dummy_session_);
        dummy_session_.reset();
        video::test_support::set_chosen_encoder_for_test(saved_chosen_encoder_);
      }
    }

    /**
     * @brief Build a `/launch` query string with required parameters plus extra suffix parameters.
     *
     * @param extra Additional `&key=value` parameters.
     * @return Full `/launch?...` path.
     */
    static std::string launch_path(std::string_view extra = {}) {
      return std::format(
        "/launch?rikey=00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF&rikeyid=1&localAudioPlayMode=0&appid=0&corever=1&mode=1920x1080x60&sdsGcmAad=1{}",
        extra
      );
    }

    /**
     * @brief Build a `/resume` query string with required parameters plus extra suffix parameters.
     *
     * @param extra Additional `&key=value` parameters.
     * @return Full `/resume?...` path.
     */
    static std::string resume_path(std::string_view extra = {}) {
      return std::format(
        "/resume?rikey=00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF&rikeyid=1&corever=1&mode=1920x1080x60&sdsGcmAad=1{}",
        extra
      );
    }

    fs::path base_;  ///< Scratch directory.
    std::string saved_state_file_;  ///< Restored after test.
    bool saved_fresh_state_ = false;  ///< Restored after test.
    bool saved_lossless_video_ = true;  ///< Restored after test.
    std::string saved_lossless_encoder_;  ///< Restored after test.
    int saved_max_stream_width_ = 0;  ///< Restored after test.
    int saved_max_stream_height_ = 0;  ///< Restored after test.
    video::encoder_t *saved_chosen_encoder_ = nullptr;  ///< Restored after test.
    proc::proc_t saved_proc_;  ///< Restored after test.
    credential_files_t server_creds_;  ///< Server mTLS identity.
    credential_files_t client_creds_;  ///< Paired client mTLS identity.
    std::shared_ptr<SimpleWeb::ScopeRunner> handler_scope_;  ///< HTTPS handler scope.
    std::unique_ptr<SimpleWeb::ServerBase<nvhttp::SunshineHTTPS>> https_server_;  ///< Verifying HTTPS server.
    std::jthread https_thread_;  ///< HTTPS server thread.
    unsigned short https_port_ = 0;  ///< Assigned loopback port.
    bool host_audio_ = false;  ///< State shared by `/launch` and `/resume`.
    std::shared_ptr<stream::session_t> dummy_session_;  ///< Synthetic session for skipping hardware probes.
  };
}  // namespace

TEST_F(SdsLosslessNvhttpTest, LaunchNegotiatesLosslessParamsAndRejectsInvalidOrConflictingOptions) {
  // Default / sdsLosslessMode=0 leaves lossless_mode disabled (dummy active session skips hardware probe).
  insert_dummy_active_session();
  {
    const auto r = get_xml(launch_path());
    ASSERT_EQ(r.http_status, 200);
    EXPECT_EQ(r.status_code, 200) << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_FALSE(sess->lossless_mode);
  }
  {
    const auto r = get_xml(launch_path("&sdsLosslessMode=0"));
    ASSERT_EQ(r.http_status, 200);
    EXPECT_EQ(r.status_code, 200) << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_FALSE(sess->lossless_mode);
  }
  remove_dummy_active_session();

  // Invalid sdsLosslessMode values.
  for (const auto *bad_mode : {"&sdsLosslessMode=2", "&sdsLosslessMode=true"}) {
    const auto r = get_xml(launch_path(bad_mode));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Invalid sdsLosslessMode parameter");
    EXPECT_EQ(rtsp_stream::test_support::pop_launch_session(), nullptr);
  }

  // Disabled config::sds.lossless_video rejects sdsLosslessMode=1.
  config::sds.lossless_video = false;
  {
    const auto r = get_xml(launch_path("&sdsLosslessMode=1"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Lossless video mode is disabled on host");
    EXPECT_EQ(rtsp_stream::test_support::pop_launch_session(), nullptr);
  }
  config::sds.lossless_video = true;

  // Mutual exclusion with HDR, sdsChromaMode, and sdsTileRefinement.
  {
    const auto r = get_xml(launch_path("&sdsLosslessMode=1&hdrMode=1"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "sdsLosslessMode cannot be combined with HDR, sdsChromaMode, or sdsTileRefinement");
  }
  {
    const auto extra = std::format("&sdsLosslessMode=1&sdsChromaMode={}", video::PACKED_YCOCGR_MODE_NAME);
    const auto r = get_xml(launch_path(extra));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "sdsLosslessMode cannot be combined with HDR, sdsChromaMode, or sdsTileRefinement");
  }
  {
    const auto r = get_xml(launch_path("&sdsLosslessMode=1&sdsTileRefinement=1"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "sdsLosslessMode cannot be combined with HDR, sdsChromaMode, or sdsTileRefinement");
  }

  // sdsLosslessHash variants (default=crc32c, crc32c, blake3, off, none, invalid).
  struct hash_case_t {
    const char *query;
    std::uint8_t expected;
  };

  for (const auto &hc : std::vector<hash_case_t> {
         {"&sdsLosslessMode=1", 1},
         {"&sdsLosslessMode=1&sdsLosslessHash=crc32c", 1},
         {"&sdsLosslessMode=1&sdsLosslessHash=blake3", 2},
         {"&sdsLosslessMode=1&sdsLosslessHash=off", 0},
         {"&sdsLosslessMode=1&sdsLosslessHash=none", 0},
       }) {
    const auto r = get_xml(launch_path(hc.query));
    EXPECT_EQ(r.status_code, 200) << hc.query << ": " << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr) << hc.query;
    EXPECT_TRUE(sess->lossless_mode);
    EXPECT_EQ(sess->lossless_hash_algo, hc.expected) << hc.query;
    EXPECT_EQ(sess->lossless_encoder_pref, "auto");
  }
  {
    const auto r = get_xml(launch_path("&sdsLosslessMode=1&sdsLosslessHash=sha256"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Invalid sdsLosslessHash parameter");
  }

  // sdsLosslessEncoder variants (auto, gpu, cpu, invalid) and host-configured preference interaction.
  for (const auto *enc : {"auto", "gpu", "cpu"}) {
    const auto r = get_xml(launch_path(std::format("&sdsLosslessMode=1&sdsLosslessEncoder={}", enc)));
    EXPECT_EQ(r.status_code, 200) << enc << ": " << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr) << enc;
    EXPECT_TRUE(sess->lossless_mode);
    EXPECT_EQ(sess->lossless_encoder_pref, enc);
  }
  {
    config::sds.lossless_encoder = "gpu";
    const auto keep_gpu = get_xml(launch_path("&sdsLosslessMode=1&sdsLosslessEncoder=auto"));
    EXPECT_EQ(keep_gpu.status_code, 200);
    auto sess_gpu = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess_gpu, nullptr);
    EXPECT_EQ(sess_gpu->lossless_encoder_pref, "gpu");

    const auto override_cpu = get_xml(launch_path("&sdsLosslessMode=1&sdsLosslessEncoder=cpu"));
    EXPECT_EQ(override_cpu.status_code, 200);
    auto sess_cpu = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess_cpu, nullptr);
    EXPECT_EQ(sess_cpu->lossless_encoder_pref, "cpu");
    config::sds.lossless_encoder = "auto";
  }
  {
    const auto r = get_xml(launch_path("&sdsLosslessMode=1&sdsLosslessEncoder=vulkan"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Invalid sdsLosslessEncoder parameter");
  }
}

TEST_F(SdsLosslessNvhttpTest, ResumeNegotiatesLosslessParamsAndRejectsInvalidOrConflictingOptions) {
  // Start a placebo running app so `/resume` passes the running-app check.
  auto placebo_launch = std::make_shared<rtsp_stream::launch_session_t>();
  placebo_launch->width = 1920;
  placebo_launch->height = 1080;
  placebo_launch->fps = 60;
  placebo_launch->surround_info = 2;
  ASSERT_EQ(proc::proc.execute(42, placebo_launch), 0);
  ASSERT_GT(proc::proc.running(), 0);

  // sdsLosslessMode=0 with active dummy session succeeds and leaves lossless disabled.
  insert_dummy_active_session();
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=0"));
    EXPECT_EQ(r.status_code, 200) << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_FALSE(sess->lossless_mode);
  }
  remove_dummy_active_session();

  // Invalid mode and disabled config flag.
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=invalid"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Invalid sdsLosslessMode parameter");
  }
  config::sds.lossless_video = false;
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=1"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Lossless video mode is disabled on host");
  }
  config::sds.lossless_video = true;

  // Mutual exclusion with HDR, sdsChromaMode, and sdsTileRefinement.
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=1&hdrMode=1"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "sdsLosslessMode cannot be combined with HDR, sdsChromaMode, or sdsTileRefinement");
  }
  {
    const auto extra = std::format("&sdsLosslessMode=1&sdsChromaMode={}", video::PACKED_YCOCGR_MODE_NAME);
    const auto r = get_xml(resume_path(extra));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "sdsLosslessMode cannot be combined with HDR, sdsChromaMode, or sdsTileRefinement");
  }
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=1&sdsTileRefinement=1"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "sdsLosslessMode cannot be combined with HDR, sdsChromaMode, or sdsTileRefinement");
  }

  // Valid hash + encoder combinations and invalid values.
  for (const auto &[hash_name, expected_hash] : std::vector<std::pair<const char *, std::uint8_t>> {
         {"crc32c", 1},
         {"blake3", 2},
         {"off", 0},
         {"none", 0},
       }) {
    const auto r = get_xml(resume_path(std::format("&sdsLosslessMode=1&sdsLosslessHash={}&sdsLosslessEncoder=cpu", hash_name)));
    EXPECT_EQ(r.status_code, 200) << hash_name << ": " << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr) << hash_name;
    EXPECT_TRUE(sess->lossless_mode);
    EXPECT_EQ(sess->lossless_hash_algo, expected_hash);
    EXPECT_EQ(sess->lossless_encoder_pref, "cpu");
  }
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=1&sdsLosslessHash=md5"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Invalid sdsLosslessHash parameter");
  }
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=1&sdsLosslessEncoder=bogus"));
    EXPECT_EQ(r.status_code, 400);
    EXPECT_EQ(r.status_message, "Invalid sdsLosslessEncoder parameter");
  }
}

TEST_F(SdsLosslessNvhttpTest, ParallelLaunchResumeAndCancelLeaveConsistentState) {
#ifdef SUNSHINE_BUILD_FLATPAK
  GTEST_SKIP() << "Flatpak prep commands require host flatpak-spawn D-Bus";
#endif
  // Each request uses its own connection, so the HTTP server runs the handlers on parallel threads.
  const std::string launch_slow = "/launch?rikey=00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF&rikeyid=1&localAudioPlayMode=0&appid=43&corever=1&mode=1920x1080x60&sdsGcmAad=1&sdsLosslessMode=1";
  constexpr int launches = 4;
  std::vector<std::future<xml_reply_t>> replies;
  replies.reserve(launches);
  for (int i = 0; i < launches; ++i) {
    replies.push_back(std::async(std::launch::async, [this, &launch_slow]() {
      return get_xml(launch_slow);
    }));
  }
  int started = 0;
  int refused = 0;
  for (auto &reply : replies) {
    const auto r = reply.get();
    if (r.status_code == 200) {
      ++started;
    } else if (r.status_code == 400 && r.status_message == "An app is already running on this host") {
      ++refused;
    }
  }
  EXPECT_EQ(started, 1) << "the app must start exactly once";
  EXPECT_EQ(refused, launches - 1);
  EXPECT_EQ(proc::proc.running(), 43);
  EXPECT_NE(rtsp_stream::test_support::pop_launch_session(), nullptr);
  EXPECT_EQ(rtsp_stream::test_support::pop_launch_session(), nullptr) << "one launch session per started app";

  // Cancels racing a resume: whichever order they run in, the app ends up terminated once.
  std::vector<std::future<xml_reply_t>> mixed;
  mixed.push_back(std::async(std::launch::async, [this]() {
    return get_xml("/cancel");
  }));
  mixed.push_back(std::async(std::launch::async, [this]() {
    return get_xml(resume_path("&sdsLosslessMode=1"));
  }));
  mixed.push_back(std::async(std::launch::async, [this]() {
    return get_xml("/cancel");
  }));
  for (auto &reply : mixed) {
    EXPECT_EQ(reply.get().http_status, 200);
  }
  EXPECT_EQ(proc::proc.running(), 0);
  rtsp_stream::test_support::pop_launch_session();
}

TEST_F(SdsLosslessNvhttpTest, LaunchAndResumeReportStreamDimensionsAndSessionResolutionFlags) {
  auto placebo_launch = std::make_shared<rtsp_stream::launch_session_t>();
  placebo_launch->width = 1920;
  placebo_launch->height = 1080;
  placebo_launch->fps = 60;
  placebo_launch->surround_info = 2;

  // Clamped compressed launch reports post-cap dimensions and tri-state sdsMatchRes/sdsRevertRes.
  config::video.max_stream_width = 1280;
  config::video.max_stream_height = 720;
  insert_dummy_active_session();
  {
    const auto r = get_xml(launch_path("&sdsMatchRes=0"));
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    EXPECT_EQ(r.tree.get<int>("root.sdsStreamWidth", 0), 1280);
    EXPECT_EQ(r.tree.get<int>("root.sdsStreamHeight", 0), 720);
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    ASSERT_TRUE(sess->sds_match_resolution.has_value());
    EXPECT_FALSE(*sess->sds_match_resolution);
    EXPECT_FALSE(sess->sds_revert_resolution.has_value());
  }
  {
    const auto r = get_xml(launch_path("&sdsMatchRes=1&sdsRevertRes=1"));
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_EQ(sess->sds_match_resolution, std::optional<bool> {true});
    EXPECT_EQ(sess->sds_revert_resolution, std::optional<bool> {true});
  }
  {
    const auto r = get_xml(launch_path());
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_FALSE(sess->sds_match_resolution.has_value());
    EXPECT_FALSE(sess->sds_revert_resolution.has_value());
  }
  remove_dummy_active_session();

  config::video.max_stream_width = 0;
  config::video.max_stream_height = 0;

  // Uncapped odd compressed dimensions are rounded down to even before negotiation/reporting.
  insert_dummy_active_session();
  {
    const auto r = get_xml(
      "/launch?rikey=00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF&rikeyid=1&localAudioPlayMode=0&appid=0&corever=1&mode=1921x1081x60&sdsGcmAad=1"
    );
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    EXPECT_EQ(r.tree.get<int>("root.sdsStreamWidth", 0), 1920);
    EXPECT_EQ(r.tree.get<int>("root.sdsStreamHeight", 0), 1080);
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_EQ(sess->width, 1920);
    EXPECT_EQ(sess->height, 1080);
  }
  remove_dummy_active_session();

  // Lossless launch and resume report actual active display resolution when determinable.
  const auto persistence = display_device::test_make_watched_persistence();
  display_device::test_install_settings_manager(
    std::make_unique<stub_display_settings_manager_t>(2560, 1440),
    persistence
  );
  {
    const auto r = get_xml(launch_path("&sdsLosslessMode=1&sdsMatchRes=0"));
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    const int reported_w = r.tree.get<int>("root.sdsStreamWidth", 0);
    const int reported_h = r.tree.get<int>("root.sdsStreamHeight", 0);
    // If no live X11/Wayland output overrides the stub settings manager, expect 2560x1440; otherwise positive live display dimensions.
    EXPECT_GT(reported_w, 0);
    EXPECT_GT(reported_h, 0);
    if (platf::active_display_backend() != "wayland" && platf::active_display_backend() != "x11") {
      EXPECT_EQ(reported_w, 2560);
      EXPECT_EQ(reported_h, 1440);
    }
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_TRUE(sess->lossless_mode);
  }

  ASSERT_EQ(proc::proc.execute(42, placebo_launch), 0);
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=1&sdsMatchRes=0"));
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    EXPECT_GT(r.tree.get<int>("root.sdsStreamWidth", 0), 0);
    EXPECT_GT(r.tree.get<int>("root.sdsStreamHeight", 0), 0);
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_EQ(sess->sds_match_resolution, std::optional<bool> {false});
  }

  // Keep a dummy active session inserted while verifying sdsMatchRes=1&sdsRevertRes=0 on `/resume`
  // so unit tests never mutate a live Xvfb/Wayland/developer display mode.
  insert_dummy_active_session();
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=1&sdsMatchRes=1&sdsRevertRes=0"));
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    EXPECT_GT(r.tree.get<int>("root.sdsStreamWidth", 0), 0);
    EXPECT_GT(r.tree.get<int>("root.sdsStreamHeight", 0), 0);
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_EQ(sess->sds_match_resolution, std::optional<bool> {true});
    EXPECT_EQ(sess->sds_revert_resolution, std::optional<bool> {false});
  }
  remove_dummy_active_session();
  display_device::test_reset_display_device();

  // Concurrent compressed resume while an unprobed lossless session is active must invoke probe_encoders()
  // (returning 503 on probe failure, or 200 OK with a non-null chosen_encoder on probe success).
  auto active_lossless = stream::session::test_support::make_session(
    client_creds_.cert_pem,
    stream::session::state_e::RUNNING
  );
  rtsp_stream::test_support::insert_session(active_lossless);
  video::test_support::set_chosen_encoder_for_test(nullptr);
  EXPECT_FALSE(video::has_chosen_encoder());

  int probe_calls = 0;
  video::test_support::set_probe_encoders_override_for_test([&probe_calls]() {
    ++probe_calls;
    return -1;
  });
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=0"));
    EXPECT_EQ(probe_calls, 1);
    EXPECT_EQ(r.status_code, 503);
    EXPECT_FALSE(video::has_chosen_encoder());
    EXPECT_EQ(rtsp_stream::test_support::pop_launch_session(), nullptr);
  }

  video::test_support::set_probe_encoders_override_for_test([&probe_calls]() {
    ++probe_calls;
    video::test_support::set_chosen_encoder_for_test(video::test_support::get_software_encoder_for_test());
    return 0;
  });
  {
    const auto r = get_xml(resume_path("&sdsLosslessMode=0"));
    EXPECT_EQ(probe_calls, 2);
    ASSERT_EQ(r.status_code, 200) << r.status_message;
    EXPECT_TRUE(video::has_chosen_encoder());
    auto sess = rtsp_stream::test_support::pop_launch_session();
    ASSERT_NE(sess, nullptr);
    EXPECT_FALSE(sess->lossless_mode);
  }

  video::test_support::set_probe_encoders_override_for_test(nullptr);
  video::test_support::set_chosen_encoder_for_test(saved_chosen_encoder_);
  rtsp_stream::test_support::remove_session(active_lossless);
}
