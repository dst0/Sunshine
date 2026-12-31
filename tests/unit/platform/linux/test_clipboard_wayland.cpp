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

namespace sds::clipboard::wl {
  /**
   * @brief Compute the next Wayland reconnect backoff duration, doubling from 250ms up to 1000ms.
   *
   * @param current Current backoff duration (non-positive resets to the 250ms initial delay).
   * @return Next backoff duration in milliseconds.
   */
  std::chrono::milliseconds next_reconnect_backoff(std::chrono::milliseconds current);

  /**
   * @brief Stress-test concurrent `post()` and `stop()` calls on `wl_backend_t` for `wake_fd_` races.
   *
   * @param iterations Number of start/post/stop cycles to execute.
   * @return True if every posted task resolved or cancelled and no write hit a closed/reused FD.
   */
  bool test_concurrent_post_and_stop(int iterations);
}  // namespace sds::clipboard::wl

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

TEST(ClipboardWaylandTrackerTest, RestoredOwnEchoPreservesPublishedGenerationForRetireFileClipboard) {
  sds::clipboard::wl::own_selection_tracker_t tracker;
  std::uint64_t generation = 1;
  std::uint64_t max_generation = 1;

  // Publish file clipboard offer at generation G = 2.
  generation = ++max_generation;
  const std::uint64_t published_gen = generation;
  auto owned = std::make_shared<sds::clipboard::wl::owned_t>();
  owned->generation = published_gen;
  owned->marker_mime = "application/x-sds-own-2";
  owned->item.file_offer = "copy\nfile:///tmp/secret.txt";
  tracker.record_own_write(owned->marker_mime, owned);

  bool owning = true;
  std::shared_ptr<const sds::clipboard::wl::owned_t> current_owned = owned;
  const std::string active_source_marker = owned->marker_mime;

  // Before our compositor echo arrives, an in-flight external selection bumps generation_ to G + 1 = 3.
  EXPECT_FALSE(tracker.consume_own_offer({"text/plain;charset=utf-8"}).has_value());
  generation = ++max_generation;
  EXPECT_EQ(generation, 3u);
  owning = false;
  current_owned.reset();

  // Even during the transient !owning_ window, retire_file_clipboard(G) recognizes the in-flight offer.
  EXPECT_TRUE(sds::clipboard::wl::should_retire_owned_clipboard(published_gen, owning, current_owned, true, active_source_marker, tracker));
  EXPECT_FALSE(sds::clipboard::wl::should_retire_owned_clipboard(99u, owning, current_owned, true, active_source_marker, tracker));

  // Compositor echoes our live offer: ownership and generation_ are restored to G = 2.
  const auto matched = tracker.consume_own_offer({"x-special/gnome-copied-files", owned->marker_mime});
  ASSERT_TRUE(matched.has_value());
  EXPECT_EQ(
    sds::clipboard::wl::classify_own_selection_echo(owning, true, active_source_marker, *matched),
    sds::clipboard::wl::own_echo_action_e::restore_owned
  );
  owning = true;
  current_owned = *matched;
  generation = current_owned->generation;
  EXPECT_EQ(generation, published_gen);

  // retire_file_clipboard(G) succeeds after restoration, while stale generations and text-only items do not retire.
  EXPECT_TRUE(sds::clipboard::wl::should_retire_owned_clipboard(published_gen, owning, current_owned, true, active_source_marker, tracker));
  EXPECT_FALSE(sds::clipboard::wl::should_retire_owned_clipboard(published_gen + 1, owning, current_owned, true, active_source_marker, tracker));

  // If a newer offer G' takes ownership, max_generation ensures a strictly fresh generation (4 > 3),
  // and retiring old generation G = 2 is rejected.
  generation = ++max_generation;
  EXPECT_EQ(generation, 4u);
  auto newer = std::make_shared<sds::clipboard::wl::owned_t>();
  newer->generation = generation;
  newer->marker_mime = "application/x-sds-own-4";
  newer->item.file_offer = "copy\nfile:///tmp/newer.txt";
  current_owned = newer;
  EXPECT_FALSE(sds::clipboard::wl::should_retire_owned_clipboard(published_gen, owning, current_owned, true, newer->marker_mime, tracker));
  EXPECT_TRUE(sds::clipboard::wl::should_retire_owned_clipboard(newer->generation, owning, current_owned, true, newer->marker_mime, tracker));
}

TEST(ClipboardWaylandTrackerTest, CompleteAndFailLazyOfferApplyDuringTransientPreEchoWindow) {
  sds::clipboard::wl::own_selection_tracker_t tracker;

  auto initial = std::make_shared<sds::clipboard::wl::owned_t>();
  initial->generation = 7;
  initial->marker_mime = "application/x-sds-own-7";
  initial->lazy = std::make_shared<sds::clipboard::wl::lazy_state_t>();
  initial->lazy->offer_id = "lazy-7";
  initial->lazy->kind = "files";
  tracker.record_own_write(initial->marker_mime, initial);

  // Transient external selection clears owning_ and owned_ while source_ remains in flight.
  bool owning = false;
  std::shared_ptr<const sds::clipboard::wl::owned_t> current_owned;
  const std::string active_marker = initial->marker_mime;

  // Unknown offer_id does not resolve.
  EXPECT_EQ(
    sds::clipboard::wl::resolve_active_lazy_offer("wrong-id", owning, current_owned, true, active_marker, tracker),
    nullptr
  );
  EXPECT_EQ(tracker.find_own_offer(""), nullptr);
  EXPECT_EQ(tracker.find_own_offer("application/x-sds-own-missing"), nullptr);

  // Matching offer_id resolves from own_tracker_ while !owning_ and source_ is active.
  const auto target = sds::clipboard::wl::resolve_active_lazy_offer(
    "lazy-7",
    owning,
    current_owned,
    true,
    active_marker,
    tracker
  );
  ASSERT_EQ(target, initial);

  // Completing during !owning_ updates own_tracker_ so the later compositor echo restores ready == true.
  auto completed = std::make_shared<sds::clipboard::wl::owned_t>();
  completed->generation = target->generation;
  completed->marker_mime = target->marker_mime;
  completed->lazy = target->lazy;
  completed->lazy->ready = true;
  completed->item.file_offer = "copy\nfile:///tmp/lazy-staged.txt";
  tracker.update_own_offer(completed->marker_mime, completed);

  const auto echoed = tracker.consume_own_offer({"x-special/gnome-copied-files", active_marker});
  ASSERT_TRUE(echoed.has_value());
  EXPECT_EQ(
    sds::clipboard::wl::classify_own_selection_echo(owning, true, active_marker, *echoed),
    sds::clipboard::wl::own_echo_action_e::restore_owned
  );
  ASSERT_NE(*echoed, nullptr);
  EXPECT_EQ((*echoed)->generation, 7u);
  ASSERT_NE((*echoed)->lazy, nullptr);
  EXPECT_TRUE((*echoed)->lazy->ready);
  EXPECT_EQ((*echoed)->item.file_offer, "copy\nfile:///tmp/lazy-staged.txt");

  // Failing a lazy offer during !owning_ marks lazy->failed and clears the tracked snapshot so echo cannot restore it.
  auto doomed = std::make_shared<sds::clipboard::wl::owned_t>();
  doomed->generation = 8;
  doomed->marker_mime = "application/x-sds-own-8";
  doomed->lazy = std::make_shared<sds::clipboard::wl::lazy_state_t>();
  doomed->lazy->offer_id = "lazy-8";
  doomed->lazy->kind = "image";
  tracker.record_own_write(doomed->marker_mime, doomed);

  const auto doomed_target = sds::clipboard::wl::resolve_active_lazy_offer(
    "lazy-8",
    false,
    nullptr,
    true,
    doomed->marker_mime,
    tracker
  );
  ASSERT_EQ(doomed_target, doomed);
  doomed_target->lazy->failed = true;
  tracker.update_own_offer(doomed_target->marker_mime, nullptr);

  const auto doomed_echo = tracker.consume_own_offer({"image/png", doomed->marker_mime});
  ASSERT_TRUE(doomed_echo.has_value());
  EXPECT_EQ(*doomed_echo, nullptr);
  EXPECT_EQ(
    sds::clipboard::wl::classify_own_selection_echo(false, true, doomed->marker_mime, *doomed_echo),
    sds::clipboard::wl::own_echo_action_e::discard_superseded
  );
}

TEST(ClipboardWaylandTrackerTest, ClassifyOwnSelectionEchoPreservesExternalOfferOnSupersededEcho) {
  using sds::clipboard::wl::classify_own_selection_echo;
  using sds::clipboard::wl::own_echo_action_e;

  auto stale = std::make_shared<sds::clipboard::wl::owned_t>();
  stale->generation = 2;
  stale->marker_mime = "application/x-sds-own-2";
  stale->item.text = "stale";

  auto active = std::make_shared<sds::clipboard::wl::owned_t>();
  active->generation = 3;
  active->marker_mime = "application/x-sds-own-3";
  active->item.text = "active";

  // External offer currently active (!owning), no live source or mismatched active_source_marker -> discard_superseded
  // so on_selection destroys the stale incoming offer instead of clobbering current_offer_.
  EXPECT_EQ(classify_own_selection_echo(false, false, "", stale), own_echo_action_e::discard_superseded);
  EXPECT_EQ(classify_own_selection_echo(false, true, "", stale), own_echo_action_e::discard_superseded);
  EXPECT_EQ(
    classify_own_selection_echo(false, true, active->marker_mime, stale),
    own_echo_action_e::discard_superseded
  );

  // Even while owning `active`, a delayed echo for `stale` is discarded rather than replacing `current_offer_`.
  EXPECT_EQ(
    classify_own_selection_echo(true, true, active->marker_mime, stale),
    own_echo_action_e::discard_superseded
  );

  // Normal echo of the currently owned active source keeps active ownership (both primary and active_marker fallback).
  EXPECT_EQ(
    classify_own_selection_echo(true, true, active->marker_mime, active),
    own_echo_action_e::keep_active
  );
  EXPECT_EQ(
    classify_own_selection_echo(true, true, active->marker_mime, nullptr),
    own_echo_action_e::keep_active
  );

  // A failed lazy offer never restores ownership even if its marker still matches active_source_marker.
  auto failed_lazy = std::make_shared<sds::clipboard::wl::owned_t>();
  failed_lazy->generation = 4;
  failed_lazy->marker_mime = "application/x-sds-own-4";
  failed_lazy->lazy = std::make_shared<sds::clipboard::wl::lazy_state_t>();
  failed_lazy->lazy->failed = true;
  EXPECT_EQ(
    classify_own_selection_echo(false, true, failed_lazy->marker_mime, failed_lazy),
    own_echo_action_e::discard_superseded
  );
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

TEST(ClipboardWaylandBackendTest, FailsToStartWithUnreachableWaylandDisplay) {
  const scoped_env_t guard {"WAYLAND_DISPLAY", "sds-nonexistent-wayland-display-test"};
  auto backend = sds::clipboard::wl::make_backend();
  ASSERT_TRUE(backend);
  EXPECT_EQ(backend->name(), "wayland");
  EXPECT_LT(backend->start([]() {
  }),
            0);
  EXPECT_FALSE(backend->read({100, 100}, 10ms));
  EXPECT_EQ(backend->write({.text = "x", .png = std::nullopt}), -1);
}

TEST(ClipboardWaylandBackendTest, StopIsIdempotentAndRejectsSubsequentOperations) {
  const scoped_env_t guard {"WAYLAND_DISPLAY", "sds-nonexistent-wayland-display-test"};
  auto backend = sds::clipboard::wl::make_backend();
  ASSERT_TRUE(backend);
  backend->stop();
  EXPECT_LT(backend->start([]() {
  }),
            0);
  backend->stop();
  backend->stop();

  EXPECT_FALSE(backend->read({100, 100}, 10ms));
  EXPECT_EQ(backend->write({.text = "x", .png = std::nullopt}), -1);
  EXPECT_FALSE(backend->file_clipboard_generation().has_value());
  EXPECT_FALSE(backend->publish_file_clipboard(1, "copy\nfile:///tmp/a.txt", []() {
    return true;
  }));
  backend->retire_file_clipboard(1);
  EXPECT_FALSE(backend->publish_lazy_offer(1, "offer-1", "files", [](std::string, std::vector<std::string>) {
  }));
  backend->complete_lazy_offer("offer-1", "copy\nfile:///tmp/a.txt", "", []() {
    return true;
  });
  backend->fail_lazy_offer("offer-1");
  backend->stop();
}

TEST(ClipboardWaylandBackendTest, ConcurrentPostAndStopDoesNotRaceOrWriteClosedWakeFd) {
  EXPECT_TRUE(sds::clipboard::wl::test_concurrent_post_and_stop(200));
}

TEST(ClipboardWaylandReadSelectionTest, FallsThroughToTextAndPngWhenFileOfferEnabledWithoutFileMime) {
  using sds::clipboard::limits_t;
  using sds::clipboard::wl::select_read_mimes;

  const limits_t limits {.text_max = 1024, .image_max = 4096, .file_offer = true};

  const auto text_only = select_read_mimes({"text/plain;charset=utf-8", "text/plain"}, limits);
  EXPECT_FALSE(text_only.file_mime.has_value());
  EXPECT_EQ(text_only.text_mime, "text/plain;charset=utf-8");
  EXPECT_FALSE(text_only.png_mime.has_value());

  const auto png_only = select_read_mimes({"image/png"}, limits);
  EXPECT_FALSE(png_only.file_mime.has_value());
  EXPECT_FALSE(png_only.text_mime.has_value());
  EXPECT_EQ(png_only.png_mime, "image/png");

  const auto text_and_png = select_read_mimes({"text/plain", "UTF8_STRING", "image/png"}, limits);
  EXPECT_FALSE(text_and_png.file_mime.has_value());
  EXPECT_EQ(text_and_png.text_mime, "UTF8_STRING");
  EXPECT_EQ(text_and_png.png_mime, "image/png");

  const auto gnome_and_text = select_read_mimes({"text/plain;charset=utf-8", "text/uri-list", "x-special/gnome-copied-files"}, limits);
  EXPECT_EQ(gnome_and_text.file_mime, "x-special/gnome-copied-files");
  EXPECT_FALSE(gnome_and_text.text_mime.has_value());
  EXPECT_FALSE(gnome_and_text.png_mime.has_value());

  const auto uri_and_text = select_read_mimes({"text/plain;charset=utf-8", "text/uri-list", "image/png"}, limits);
  EXPECT_EQ(uri_and_text.file_mime, "text/uri-list");
  EXPECT_FALSE(uri_and_text.text_mime.has_value());
  EXPECT_FALSE(uri_and_text.png_mime.has_value());
}

TEST(ClipboardWaylandReadSelectionTest, FilesOnlyPollIgnoresTextAndReturnsFileMime) {
  using sds::clipboard::limits_t;
  using sds::clipboard::wl::select_read_mimes;

  const limits_t files_only {.text_max = 0, .image_max = 0, .file_offer = true};

  const auto text_only = select_read_mimes({"text/plain;charset=utf-8", "image/png"}, files_only);
  EXPECT_FALSE(text_only.file_mime.has_value());
  EXPECT_FALSE(text_only.text_mime.has_value());
  EXPECT_FALSE(text_only.png_mime.has_value());

  const auto file_and_text = select_read_mimes({"text/plain;charset=utf-8", "text/uri-list"}, files_only);
  EXPECT_EQ(file_and_text.file_mime, "text/uri-list");
  EXPECT_FALSE(file_and_text.text_mime.has_value());
  EXPECT_FALSE(file_and_text.png_mime.has_value());
}

TEST(ClipboardWaylandReadSelectionTest, DisabledFileOfferIgnoresFileMimeAndReadsTextAndPng) {
  using sds::clipboard::limits_t;
  using sds::clipboard::wl::select_read_mimes;

  const limits_t text_only_limits {.text_max = 1024, .image_max = 0, .file_offer = false};
  const auto text_only = select_read_mimes({"x-special/gnome-copied-files", "text/uri-list", "text/plain;charset=utf-8", "image/png"}, text_only_limits);
  EXPECT_FALSE(text_only.file_mime.has_value());
  EXPECT_EQ(text_only.text_mime, "text/plain;charset=utf-8");
  EXPECT_FALSE(text_only.png_mime.has_value());

  const limits_t both_limits {.text_max = 1024, .image_max = 4096, .file_offer = false};
  const auto both = select_read_mimes({"x-special/gnome-copied-files", "text/plain", "image/png"}, both_limits);
  EXPECT_FALSE(both.file_mime.has_value());
  EXPECT_EQ(both.text_mime, "text/plain");
  EXPECT_EQ(both.png_mime, "image/png");
}

TEST(ClipboardWaylandReadSelectionTest, ReadOwnedItemPreservesEchoPayloadClearsFileOfferAndAppliesLimits) {
  using sds::clipboard::item_t;
  using sds::clipboard::wl::read_owned_item;

  item_t owned;
  owned.text = "hello";
  owned.png = std::vector<std::uint8_t> {137, 80, 78, 71, 13, 10, 26, 10};
  owned.file_offer = "copy\nfile:///tmp/example.txt";

  // With file_offer=true and non-zero limits, preserve text/PNG for echo matching while stripping file_offer.
  const auto echoed = read_owned_item(owned, {.text_max = 16, .image_max = 16, .file_offer = true});
  EXPECT_EQ(echoed.text, "hello");
  ASSERT_TRUE(echoed.png.has_value());
  EXPECT_EQ(*echoed.png, *owned.png);
  EXPECT_FALSE(echoed.file_offer.has_value());

  // Files-only poll returns empty even when owned item has text, PNG, and file_offer.
  const auto files_only = read_owned_item(owned, {.text_max = 0, .image_max = 0, .file_offer = true});
  EXPECT_TRUE(files_only.empty());

  // Size caps drop oversized representations instead of truncating.
  const auto text_capped = read_owned_item(owned, {.text_max = 4, .image_max = 16, .file_offer = true});
  EXPECT_FALSE(text_capped.text.has_value());
  ASSERT_TRUE(text_capped.png.has_value());
  EXPECT_FALSE(text_capped.file_offer.has_value());

  const auto png_capped = read_owned_item(owned, {.text_max = 16, .image_max = 4, .file_offer = false});
  EXPECT_EQ(png_capped.text, "hello");
  EXPECT_FALSE(png_capped.png.has_value());
  EXPECT_FALSE(png_capped.file_offer.has_value());
}

TEST(ClipboardWaylandReconnectTest, BackoffDoublesCapsAndResets) {
  using sds::clipboard::wl::next_reconnect_backoff;

  auto backoff = next_reconnect_backoff(0ms);
  EXPECT_EQ(backoff, 250ms);

  backoff = next_reconnect_backoff(backoff);
  EXPECT_EQ(backoff, 500ms);

  backoff = next_reconnect_backoff(backoff);
  EXPECT_EQ(backoff, 1000ms);

  backoff = next_reconnect_backoff(backoff);
  EXPECT_EQ(backoff, 1000ms);

  EXPECT_EQ(next_reconnect_backoff(-50ms), 250ms);
  EXPECT_EQ(next_reconnect_backoff(50ms), 250ms);
  EXPECT_EQ(next_reconnect_backoff(300ms), 600ms);
  EXPECT_EQ(next_reconnect_backoff(600ms), 1000ms);
  EXPECT_EQ(next_reconnect_backoff(5000ms), 1000ms);
}

#endif  // SUNSHINE_BUILD_WAYLAND
