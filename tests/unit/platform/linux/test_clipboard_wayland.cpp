/**
 * @file tests/unit/platform/linux/test_clipboard_wayland.cpp
 * @brief Unit tests for Wayland clipboard own-selection echo tracking and startup guards.
 */
#ifdef SUNSHINE_BUILD_WAYLAND

  // test includes
  #include "../../../tests_common.h"

  // standard includes
  #include <chrono>
  #include <cstdlib>
  #include <optional>
  #include <string>
  #include <vector>

  // local includes
  #include "src/logging.h"
  #include "src/platform/linux/clipboard_linux.h"

using namespace std::literals;

namespace {
  /**
   * @brief Restore an environment variable at scope exit.
   */
  class scoped_env_t {
  public:
    scoped_env_t(const char *name, const char *value):
        name_ {name} {
      if (const char *previous = std::getenv(name)) {
        previous_ = previous;
      }
      logging::log_flush();
      if (value) {
        setenv(name, value, 1);
      } else {
        unsetenv(name);
      }
    }

    scoped_env_t(const scoped_env_t &) = delete;
    scoped_env_t &operator=(const scoped_env_t &) = delete;

    ~scoped_env_t() {
      logging::log_flush();
      if (previous_) {
        setenv(name_.c_str(), previous_->c_str(), 1);
      } else {
        unsetenv(name_.c_str());
      }
    }

  private:
    std::string name_;
    std::optional<std::string> previous_;
  };
}  // namespace

TEST(ClipboardWaylandTrackerTest, ConsumesStalePendingMarkersWhilePreservingNewerOnes) {
  sds::clipboard::wl::own_selection_tracker_t tracker;
  auto owned2 = std::make_shared<sds::clipboard::wl::owned_t>();
  owned2->item.text = "two";
  auto owned3 = std::make_shared<sds::clipboard::wl::owned_t>();
  owned3->item.text = "three";
  auto owned4 = std::make_shared<sds::clipboard::wl::owned_t>();
  owned4->item.text = "four";

  tracker.record_own_write("application/x-sds-own-2", owned2);
  tracker.record_own_write("application/x-sds-own-3", owned3);
  tracker.record_own_write("application/x-sds-own-4", owned4);

  // An external offer does not match or consume any pending own markers.
  EXPECT_FALSE(tracker.consume_own_offer({"text/plain;charset=utf-8"}, "application/x-sds-own-4").has_value());
  EXPECT_EQ(tracker.pending_own_markers.size(), 3u);

  // Delayed echo of marker 3 consumes markers 2..3 while retaining marker 4 and returns owned3.
  const auto match3 = tracker.consume_own_offer({"text/plain", "application/x-sds-own-3"}, "application/x-sds-own-4");
  ASSERT_TRUE(match3.has_value());
  EXPECT_EQ(*match3, owned3);
  ASSERT_EQ(tracker.pending_own_markers.size(), 1u);
  EXPECT_EQ(tracker.pending_own_markers.front().first, "application/x-sds-own-4");

  // Echo of marker 4 consumes the remaining marker and returns owned4.
  const auto match4 = tracker.consume_own_offer({"application/x-sds-own-4"}, "application/x-sds-own-4");
  ASSERT_TRUE(match4.has_value());
  EXPECT_EQ(*match4, owned4);
  EXPECT_TRUE(tracker.pending_own_markers.empty());

  // Fallback match against active_marker still works when pending_own_markers is empty (with nullptr payload).
  const auto active_match = tracker.consume_own_offer({"application/x-sds-own-9"}, "application/x-sds-own-9");
  ASSERT_TRUE(active_match.has_value());
  EXPECT_EQ(*active_match, nullptr);
}

TEST(ClipboardWaylandTrackerTest, BoundsPendingMarkersToMaxCapacity) {
  sds::clipboard::wl::own_selection_tracker_t tracker;
  for (std::size_t i = 0; i < 40; ++i) {
    tracker.record_own_write("application/x-sds-own-" + std::to_string(i));
  }
  EXPECT_EQ(tracker.pending_own_markers.size(), sds::clipboard::wl::own_selection_tracker_t::max_pending_markers);
  EXPECT_EQ(tracker.pending_own_markers.front().first, "application/x-sds-own-8");
  EXPECT_EQ(tracker.pending_own_markers.back().first, "application/x-sds-own-39");
}

TEST(ClipboardWaylandTrackerTest, TracksNullSelectionClearsWithoutSwallowingExternalClears) {
  sds::clipboard::wl::own_selection_tracker_t tracker;
  EXPECT_FALSE(tracker.consume_null_selection());

  // Clearing an already-empty seat must not leak pending_null_clears.
  EXPECT_FALSE(tracker.record_null_clear_if_needed(false));
  EXPECT_EQ(tracker.pending_null_clears, 0u);
  EXPECT_FALSE(tracker.consume_null_selection());

  EXPECT_TRUE(tracker.record_null_clear_if_needed(true));
  tracker.record_null_clear();
  EXPECT_EQ(tracker.pending_null_clears, 2u);
  EXPECT_TRUE(tracker.consume_null_selection());
  EXPECT_TRUE(tracker.consume_null_selection());
  EXPECT_FALSE(tracker.consume_null_selection());
}

TEST(ClipboardWaylandBackendTest, FailsToStartWithoutWaylandDisplay) {
  const scoped_env_t guard {"WAYLAND_DISPLAY", nullptr};
  auto backend = sds::clipboard::wl::make_backend();
  ASSERT_TRUE(backend);
  EXPECT_EQ(backend->name(), "wayland");
  EXPECT_LT(backend->start([]() {}), 0);
  EXPECT_FALSE(backend->read({100, 100}, 10ms));
  EXPECT_EQ(backend->write({.text = "x", .png = std::nullopt}), -1);
}

#endif  // SUNSHINE_BUILD_WAYLAND
