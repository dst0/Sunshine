/**
 * @file tests/unit/sds/test_sds_focus_context.cpp
 * @brief Test focus-context terminal allowlists, auth decoupling, capabilities, and events.
 */

// test includes
#include "../../tests_common.h"

// standard includes
#include <atomic>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

// local includes
#include <src/platform/common.h>
#include <src/sds/auth.h>
#include <src/sds/focus_context.h>
#include <src/sds/sds.h>

using namespace std::literals;

namespace {
  class fake_focus_backend_t final: public sds::focus_context::backend_t {
  public:
    int start(std::function<void(sds::focus_context::kind_e)> on_change) override {
      std::lock_guard lock {mutex_};
      on_change_ = std::move(on_change);
      ++starts_;
      running_ = true;
      return 0;
    }

    void stop() override {
      std::lock_guard lock {mutex_};
      on_change_ = nullptr;
      if (running_) {
        ++stops_;
        running_ = false;
      }
    }

    [[nodiscard]] sds::focus_context::kind_e current() const override {
      return current_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool available() const override {
      return available_.load(std::memory_order_acquire);
    }

    [[nodiscard]] std::string_view name() const override {
      return "fake"sv;
    }

    void emit(sds::focus_context::kind_e kind) {
      std::function<void(sds::focus_context::kind_e)> cb;
      {
        std::lock_guard lock {mutex_};
        current_.store(kind, std::memory_order_release);
        cb = on_change_;
      }
      if (cb) {
        cb(kind);
      }
    }

    int starts() const {
      std::lock_guard lock {mutex_};
      return starts_;
    }

    int stops() const {
      std::lock_guard lock {mutex_};
      return stops_;
    }

    std::atomic<bool> available_ {true};

  private:
    mutable std::mutex mutex_;
    std::atomic<sds::focus_context::kind_e> current_ {sds::focus_context::kind_e::normal};
    std::function<void(sds::focus_context::kind_e)> on_change_;
    bool running_ = false;
    int starts_ = 0;
    int stops_ = 0;
  };
}  // namespace

TEST(SdsFocusContextTest, HostOsNameIsCanonical) {
  const std::string os = platf::host_os_name();
#if defined(_WIN32)
  EXPECT_EQ(os, "windows");
#elif defined(__APPLE__)
  EXPECT_EQ(os, "macos");
#elif defined(__linux__)
  EXPECT_EQ(os, "linux");
#else
  EXPECT_EQ(os, "other");
#endif
}

TEST(SdsFocusContextTest, LinuxTerminalAllowlistAndWmClass) {
  using namespace sds::focus_context;
  EXPECT_TRUE(is_linux_terminal_app_id("qterminal"));
  EXPECT_TRUE(is_linux_terminal_app_id("org.lxqt.qterminal.desktop"));
  EXPECT_TRUE(is_linux_terminal_app_id("  ORG.GNOME.Console.desktop \n"));
  EXPECT_TRUE(is_linux_terminal_app_id("kitty"));
  EXPECT_TRUE(is_linux_terminal_app_id("com.mitchellh.ghostty"));
  EXPECT_FALSE(is_linux_terminal_app_id("code"));
  EXPECT_FALSE(is_linux_terminal_app_id("jetbrains-clion"));
  EXPECT_FALSE(is_linux_terminal_app_id("firefox"));
  EXPECT_FALSE(is_linux_terminal_app_id(""));
  EXPECT_FALSE(is_linux_terminal_app_id(".desktop"));

  const std::string qterm_blob = "qterminal\0Qterminal\0"s;
  EXPECT_TRUE(is_linux_wm_class_terminal(qterm_blob));
  const std::string browser_blob = "Navigator\0firefox\0"s;
  EXPECT_FALSE(is_linux_wm_class_terminal(browser_blob));
  EXPECT_FALSE(is_linux_wm_class_terminal(""sv));
}

TEST(SdsFocusContextTest, WindowsAndMacOsTerminalAllowlists) {
  using namespace sds::focus_context;
  EXPECT_TRUE(is_windows_terminal_exe("WindowsTerminal.exe", ""));
  EXPECT_TRUE(is_windows_terminal_exe("", "CASCADIA_HOSTING_WINDOW_CLASS"));
  EXPECT_TRUE(is_windows_terminal_exe("mintty.exe", ""));
  EXPECT_FALSE(is_windows_terminal_exe("conhost.exe", "ConsoleWindowClass"));
  EXPECT_FALSE(is_windows_terminal_exe("Code.exe", "Chrome_WidgetWin_1"));
  EXPECT_FALSE(is_windows_terminal_exe("", ""));

  EXPECT_TRUE(is_macos_terminal_bundle_id("com.apple.Terminal"));
  EXPECT_TRUE(is_macos_terminal_bundle_id("com.googlecode.iterm2"));
  EXPECT_TRUE(is_macos_terminal_bundle_id("com.mitchellh.ghostty"));
  EXPECT_FALSE(is_macos_terminal_bundle_id("com.microsoft.VSCode"));
  EXPECT_FALSE(is_macos_terminal_bundle_id(""));
}

TEST(SdsFocusContextTest, KindToStringCoversAllValues) {
  using namespace sds::focus_context;
  EXPECT_STREQ(kind_to_string(kind_e::normal), "normal");
  EXPECT_STREQ(kind_to_string(kind_e::terminal), "terminal");
}

TEST(SdsFocusContextTest, AuthPermitsCapabilitiesAndEventsWithFocusContextOnly) {
  sds::client_t client;
  client.cert = "paired";
  client.uuid = "u1";
  client.name = "mac";
  // No clipboard/files/mic permissions granted.
  client.permissions.reset();

  sds::rate_limiter_t rate(100.0);
  sds::auth_context_t ctx;
  ctx.find_client = [&](std::string_view cert) -> std::optional<sds::client_t> {
    if (cert == "paired") {
      return client;
    }
    return std::nullopt;
  };
  ctx.feature_available = [](sds::feature_e f) {
    return f == sds::feature_e::focus_context;
  };
  ctx.stream_active = [](std::string_view cert) {
    return cert == "paired";
  };
  ctx.clipboard_rate = &rate;
  ctx.open_uploads = [](std::string_view) {
    return std::size_t {0};
  };

  sds::request_view_t req;
  req.cert_pem = "paired";
  EXPECT_TRUE(sds::authorize(ctx, req, sds::op_e::capabilities).ok());
  EXPECT_TRUE(sds::authorize(ctx, req, sds::op_e::events).ok());
  EXPECT_EQ(sds::authorize(ctx, req, sds::op_e::clipboard_get).status, 404);
  EXPECT_EQ(sds::authorize(ctx, req, sds::op_e::upload_create).status, 404);
}

TEST(SdsFocusContextTest, RuntimePublishesInitialAndCoalescedTransitionEvents) {
  auto fake = std::make_shared<fake_focus_backend_t>();

  // Wrapper delegating lifetime to shared_ptr for test inspection.
  struct proxy_t final: public sds::focus_context::backend_t {
    explicit proxy_t(std::shared_ptr<fake_focus_backend_t> inner):
        inner_(std::move(inner)) {}

    int start(std::function<void(sds::focus_context::kind_e)> cb) override {
      return inner_->start(std::move(cb));
    }

    void stop() override {
      inner_->stop();
    }

    [[nodiscard]] sds::focus_context::kind_e current() const override {
      return inner_->current();
    }

    [[nodiscard]] bool available() const override {
      return inner_->available();
    }

    [[nodiscard]] std::string_view name() const override {
      return inner_->name();
    }

    std::shared_ptr<fake_focus_backend_t> inner_;
  };

  sds::client_t client;
  client.cert = "cert-a";
  client.uuid = "u1";
  client.name = "mac";
  bool active = true;

  sds::options_t opts;
  opts.clipboard = false;
  opts.file_transfer = false;
  opts.mic_passthrough = false;
  opts.tile_refinement = false;
  opts.lossless_video = false;
  opts.focus_context = true;

  sds::dependencies_t deps;
  deps.observe_sessions = false;
  deps.stream_active = [&](std::string_view cert) {
    return active && cert == "cert-a";
  };
  deps.find_client = [&](std::string_view cert) -> std::optional<sds::client_t> {
    if (cert == "cert-a") {
      return client;
    }
    return std::nullopt;
  };
  deps.make_focus_context_backend = [&]() {
    return std::make_unique<proxy_t>(fake);
  };

  ASSERT_EQ(sds::start(opts, std::move(deps)), 0);
  EXPECT_EQ(sds::server_features(), "focus_context");

  auto call = [](sds::op_e op, std::map<std::string, std::string, std::less<>> query = {}) {
    sds::reply_t out;
    std::promise<void> done;
    auto f = done.get_future();
    sds::request_t r;
    r.cert_pem = "cert-a";
    r.query = std::move(query);
    sds::handle(op, std::move(r), [&](sds::reply_t reply) {
      out = std::move(reply);
      done.set_value();
    });
    f.wait();
    return out;
  };

  const auto caps = call(sds::op_e::capabilities);
  ASSERT_EQ(caps.status, 200);
  ASSERT_TRUE(caps.json.has_value());
  EXPECT_EQ((*caps.json)["host_os"], platf::host_os_name());
  EXPECT_EQ((*caps.json)["features"], nlohmann::json::array({"focus_context"}));

  EXPECT_EQ(fake->starts(), 0);
  sds::on_stream_state("cert-a", true);
  sds::drain_for_test();
  EXPECT_EQ(fake->starts(), 1);

  fake->emit(sds::focus_context::kind_e::terminal);
  fake->emit(sds::focus_context::kind_e::normal);
  fake->emit(sds::focus_context::kind_e::terminal);
  sds::drain_for_test();

  const auto ev = call(sds::op_e::events, {{"after", "0"}, {"timeout", "0"}});
  ASSERT_EQ(ev.status, 200);
  ASSERT_FALSE(ev.body.empty());
  const auto parsed = nlohmann::json::parse(ev.body);
  const auto &events = parsed["events"];
  ASSERT_EQ(events.size(), 1u) << "coalescing must keep only the latest focus_context";
  EXPECT_EQ(events[0]["type"], "focus_context");
  EXPECT_EQ(events[0]["kind"], "terminal");

  active = false;
  sds::on_stream_state("cert-a", false);
  sds::drain_for_test();
  EXPECT_EQ(fake->stops(), 1);
  sds::stop();
}
