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

TEST(ClipboardWaylandTrackerTest, SupersededOwnEchoDoesNotRestoreStaleOwnershipOrBlockNewerOffer) {
  sds::clipboard::wl::own_selection_tracker_t tracker;
  auto owned2 = std::make_shared<sds::clipboard::wl::owned_t>();
  owned2->marker_mime = "application/x-sds-own-2";
  owned2->item.text = "stale-two";

  auto owned3 = std::make_shared<sds::clipboard::wl::owned_t>();
  owned3->marker_mime = "application/x-sds-own-3";
  owned3->item.text = "fresh-three";

  // Publish own-2, receive an unrelated external selection, then supersede with own-3.
  tracker.record_own_write(owned2->marker_mime, owned2);
  EXPECT_FALSE(tracker.consume_own_offer({"text/plain"}).has_value());
  tracker.record_own_write(owned3->marker_mime, owned3);

  // An arriving echo of own-2 is consumed without restoring stale owned2 over own-3 or cleared state.
  const auto match2 = tracker.consume_own_offer({"text/plain", "application/x-sds-own-2"}, owned3->marker_mime);
  ASSERT_TRUE(match2.has_value());
  EXPECT_EQ(*match2, owned2);
  EXPECT_FALSE(sds::clipboard::wl::should_restore_own_selection(true, true, owned3->marker_mime, *match2));
  EXPECT_FALSE(sds::clipboard::wl::should_restore_own_selection(false, true, owned3->marker_mime, *match2));
  EXPECT_FALSE(sds::clipboard::wl::should_restore_own_selection(false, true, "", *match2));
  EXPECT_FALSE(sds::clipboard::wl::should_restore_own_selection(false, false, owned3->marker_mime, *match2));

  // own-3 remains queued so its later echo still resolves to owned3 and is eligible when active_source_marker matches.
  ASSERT_EQ(tracker.pending_own_markers.size(), 1u);
  EXPECT_EQ(tracker.pending_own_markers.front().first, owned3->marker_mime);
  const auto match3 = tracker.consume_own_offer({"application/x-sds-own-3"}, owned3->marker_mime);
  ASSERT_TRUE(match3.has_value());
  EXPECT_EQ(*match3, owned3);
  EXPECT_TRUE(sds::clipboard::wl::should_restore_own_selection(false, true, owned3->marker_mime, *match3));
}

TEST(ClipboardWaylandTrackerTest, ExternalOrNullSelectionPreservesActiveSourceMarkerForOwnEcho) {
  sds::clipboard::wl::own_selection_tracker_t tracker;
  auto owned1 = std::make_shared<sds::clipboard::wl::owned_t>();
  owned1->marker_mime = "application/x-sds-own-1";
  owned1->item.text = "superseded-one";

  auto owned2 = std::make_shared<sds::clipboard::wl::owned_t>();
  owned2->marker_mime = "application/x-sds-own-2";
  owned2->item.text = "active-two";

  // Publish own-1, supersede it with own-2 (live source_ with active_source_marker == own-2).
  tracker.record_own_write(owned1->marker_mime, owned1);
  tracker.record_own_write(owned2->marker_mime, owned2);
  bool owning = true;
  const bool has_source = true;
  const std::string active_source_marker = owned2->marker_mime;

  // An external or null selection arrives before own-2's echo: owning_ clears, active_source_marker_ remains intact.
  EXPECT_FALSE(tracker.consume_own_offer({"text/plain;charset=utf-8"}).has_value());
  EXPECT_FALSE(tracker.consume_null_selection());
  owning = false;

  // An echo for the older superseded marker must NOT restore ownership.
  const auto match1 = tracker.consume_own_offer({"text/plain", owned1->marker_mime});
  ASSERT_TRUE(match1.has_value());
  EXPECT_EQ(*match1, owned1);
  EXPECT_FALSE(sds::clipboard::wl::should_restore_own_selection(owning, has_source, active_source_marker, *match1));

  // A subsequent compositor echo matching active_source_marker DOES restore ownership while source_ is alive.
  const auto match2 = tracker.consume_own_offer({"text/plain", owned2->marker_mime});
  ASSERT_TRUE(match2.has_value());
  EXPECT_EQ(*match2, owned2);
  EXPECT_TRUE(sds::clipboard::wl::should_restore_own_selection(owning, has_source, active_source_marker, *match2));
}

TEST(ClipboardWaylandTrackerTest, UpdateOwnOfferReplacesPendingLazySnapshotWithoutWeakeningMarkerCheck) {
  sds::clipboard::wl::own_selection_tracker_t tracker;
  auto initial = std::make_shared<sds::clipboard::wl::owned_t>();
  initial->marker_mime = "application/x-sds-own-5";
  initial->lazy = std::make_shared<sds::clipboard::wl::lazy_state_t>();
  initial->lazy->offer_id = "offer-5";
  initial->lazy->kind = "files";

  auto other = std::make_shared<sds::clipboard::wl::owned_t>();
  other->marker_mime = "application/x-sds-own-6";
  other->item.text = "six";

  tracker.record_own_write(initial->marker_mime, initial);
  tracker.record_own_write(other->marker_mime, other);

  auto completed = std::make_shared<sds::clipboard::wl::owned_t>();
  completed->marker_mime = "application/x-sds-own-5";
  completed->lazy = initial->lazy;
  completed->lazy->ready = true;
  completed->item.file_offer = "copy\nfile:///tmp/staged.bin";

  // Updating an unknown marker must leave queued entries untouched.
  tracker.update_own_offer("application/x-sds-own-999", completed);
  tracker.update_own_offer(completed->marker_mime, completed);

  // Echoing the updated marker returns the completed payload and still validates marker equality.
  const auto matched = tracker.consume_own_offer({"x-special/gnome-copied-files", "application/x-sds-own-5"}, completed->marker_mime);
  ASSERT_TRUE(matched.has_value());
  EXPECT_EQ(*matched, completed);
  ASSERT_TRUE((*matched)->item.file_offer.has_value());
  EXPECT_EQ(*(*matched)->item.file_offer, "copy\nfile:///tmp/staged.bin");
  EXPECT_TRUE(sds::clipboard::wl::should_restore_own_selection(false, true, completed->marker_mime, *matched));
  EXPECT_FALSE(sds::clipboard::wl::should_restore_own_selection(false, true, "application/x-sds-own-6", *matched));

  const auto matched_other = tracker.consume_own_offer({"application/x-sds-own-6"}, other->marker_mime);
  ASSERT_TRUE(matched_other.has_value());
  EXPECT_EQ(*matched_other, other);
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
  EXPECT_LT(backend->start([]() {
  }),
            0);
  EXPECT_FALSE(backend->read({100, 100}, 10ms));
  EXPECT_EQ(backend->write({.text = "x", .png = std::nullopt}), -1);
}

#endif  // SUNSHINE_BUILD_WAYLAND
