/**
 * @file src/platform/linux/clipboard_linux.h
 * @brief Linux clipboard backends (X11 and xdg-desktop-portal) and their shared helpers.
 */
#pragma once

// standard includes
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// local includes
#include "src/sds/clipboard_backend.h"

namespace sds::clipboard {
  namespace fdio {
    /**
     * @brief Outcome of a bounded file descriptor transfer.
     */
    enum class status_e {
      ok,  ///< Completed (EOF reached when reading, everything written when writing).
      too_large,  ///< More than the allowed number of bytes was available.
      timeout,  ///< The deadline passed first.
      error,  ///< Read or write failed (including a closed pipe).
    };

    /**
     * @brief Data read from a file descriptor and how the read ended.
     */
    struct read_result_t {
      status_e status = status_e::error;  ///< How the read ended.
      std::vector<std::uint8_t> data;  ///< Bytes read (complete only when status is ok).
    };

    /**
     * @brief Read until EOF without blocking past the deadline or buffering more than `cap` bytes.
     *
     * The descriptor is switched to non-blocking mode. It is not closed.
     *
     * @param fd Readable descriptor (typically a pipe from the portal).
     * @param cap Largest accepted payload; one more byte makes the result too_large.
     * @param deadline Time at which the read is abandoned.
     * @return Read status and data.
     */
    read_result_t read_capped(int fd, std::size_t cap, std::chrono::steady_clock::time_point deadline);

    /**
     * @brief Write all bytes without blocking past the deadline.
     *
     * The descriptor is switched to non-blocking mode and SIGPIPE is suppressed for the
     * calling thread, so a reader that went away yields status_e::error.
     *
     * @param fd Writable descriptor.
     * @param data Bytes to write.
     * @param deadline Time at which the write is abandoned.
     * @return Write status.
     */
    status_e write_all(int fd, std::span<const std::uint8_t> data, std::chrono::steady_clock::time_point deadline);
  }  // namespace fdio

  namespace helpers {
    /** @brief Convert an x-special/gnome-copied-files "copy\n..." offer into a CRLF text/uri-list payload. */
    std::string derive_uri_list(std::string_view gnome_offer);

    /** @brief Normalize a text/uri-list payload into "copy\n..." format (empty if no URIs). */
    std::string normalize_uri_list_offer(std::string_view raw_uri_list);

    /** @brief Safely open a staged 0600 regular PNG file owned by geteuid(), rejecting symlinks. */
    bool open_verified_staged_image(std::string_view path, int &out_fd, std::size_t &out_size);
  }  // namespace helpers

  namespace x11 {
    /**
     * @brief Tunables of the X11 backend (tests shorten the timeouts).
     */
    struct options_t {
      std::chrono::milliseconds transfer_timeout {5000};  ///< Idle time after which an INCR transfer to or from another client is abandoned.
      std::size_t incr_chunk = 0;  ///< INCR chunk/threshold in bytes; 0 derives it from the server's maximum request size.
    };

    /**
     * @brief Create the X11 CLIPBOARD backend (own connection to $DISPLAY on its own thread).
     *
     * @param options Tunables.
     * @return Backend; start() fails when the display or XFixes is unavailable.
     */
    std::unique_ptr<backend_t> make_backend(const options_t &options = {});

    /**
     * @brief Return true if an X11 window class/name/process string matches a known clipboard manager.
     */
    bool is_clipboard_manager_name(std::string_view value);
  }  // namespace x11

  namespace xdp {
    /**
     * @brief Create the xdg-desktop-portal Clipboard backend on the shared RemoteDesktop session.
     *
     * @return Backend; start() fails when the portal session cannot provide clipboard access.
     */
    std::unique_ptr<backend_t> make_backend();
  }  // namespace xdp

#ifdef SUNSHINE_BUILD_WAYLAND
  namespace wl {
    /**
     * @brief Lazy-pull state shared between an advertised Wayland offer and its completion callback.
     */
    struct lazy_state_t {
      std::string offer_id;  ///< Unique lazy offer identifier.
      std::string kind;  ///< Lazy offer kind (`"files"` or `"image"`).
      bool ready = false;  ///< Whether staged payload bytes are ready to serve.
      bool failed = false;  ///< Whether the lazy offer failed or was cancelled.
      bool pull_requested = false;  ///< Whether `on_pull` has already been invoked.
      backend_t::lazy_pull_callback_t on_pull;  ///< Callback triggered on first local paste.
      std::function<bool()> allowed;  ///< Authorization check re-evaluated before serving bytes.
    };

    /**
     * @brief Selection payload owned by the Wayland backend.
     */
    struct owned_t {
      std::uint64_t generation = 0;  ///< Clipboard generation assigned when taking ownership.
      item_t item;  ///< Immediate or completed clipboard item payload.
      std::string uri_list;  ///< Derived CRLF `text/uri-list` payload for file offers.
      int image_fd = -1;  ///< Verified open descriptor for staged lazy PNG images.
      std::size_t image_size = 0;  ///< Byte size of `image_fd`.
      std::shared_ptr<lazy_state_t> lazy;  ///< Shared lazy-pull state when advertising a lazy offer.
      std::string marker_mime;  ///< Unique own-selection marker MIME offered on the data source.

      ~owned_t();
    };

    /**
     * @brief Tracks in-flight own selection markers and null-selection clears to ignore async compositor echoes.
     */
    struct own_selection_tracker_t {
      static constexpr std::size_t max_pending_markers = 32;  ///< Maximum pending markers retained before oldest eviction.

      std::deque<std::pair<std::string, std::shared_ptr<owned_t>>> pending_own_markers;  ///< Marker MIMEs and payloads awaiting compositor selection echo.
      std::uint64_t pending_null_clears = 0;  ///< Outstanding set_selection(nullptr) clears awaiting selection(nullptr).

      /**
       * @brief Record an outgoing `set_selection(nullptr)` clear.
       */
      void record_null_clear();

      /**
       * @brief Record an outgoing `set_selection(nullptr)` clear only when a selection exists.
       *
       * @param has_selection True when the backend owns or observes a selection on the seat.
       * @return True if a clear was recorded and should be sent to the compositor.
       */
      bool record_null_clear_if_needed(bool has_selection);

      /**
       * @brief Record an outgoing source marker MIME and its owned payload, evicting the oldest if at capacity.
       *
       * @param marker_mime Unique marker MIME offered on the data source.
       * @param owned Payload associated with the outgoing data source.
       */
      void record_own_write(std::string marker_mime, std::shared_ptr<owned_t> owned = {});

      /**
       * @brief Look up the tracked owned payload for a pending own-selection marker without consuming it.
       *
       * @param marker_mime Unique marker MIME identifying the pending entry.
       * @return Tracked payload when present, or `nullptr`.
       */
      [[nodiscard]] std::shared_ptr<owned_t> find_own_offer(std::string_view marker_mime) const;

      /**
       * @brief Update the owned payload stored for a pending own-selection marker.
       *
       * Replaces the pre-completion snapshot in `pending_own_markers` once a live lazy offer
       * finishes staging its files or image descriptor.
       *
       * @param marker_mime Unique marker MIME identifying the pending entry.
       * @param updated Completed payload to store.
       */
      void update_own_offer(std::string_view marker_mime, std::shared_ptr<owned_t> updated);

      /**
       * @brief Consume a null selection event if it corresponds to an outstanding own clear.
       *
       * @return True when the null selection was an expected echo of our own clear.
       */
      bool consume_null_selection();

      /**
       * @brief Check whether an incoming offer's MIMEs match an active or pending own marker.
       *
       * If a pending marker matches, all pending markers up through that match are erased while
       * preserving newer pending markers.
       *
       * @param mimes MIME types advertised on the incoming offer.
       * @param active_marker Marker MIME of the currently owned selection, if any.
       * @return Matched owned payload (or nullptr when matched only via `active_marker`), or `std::nullopt` for external offers.
       */
      std::optional<std::shared_ptr<owned_t>> consume_own_offer(
        const std::vector<std::string> &mimes,
        std::string_view active_marker = {}
      );
    };

    /**
     * @brief Disposition of a compositor selection event that matched an own-selection marker.
     */
    enum class own_echo_action_e {
      keep_active,  ///< Matches the currently owned active data source; adopt offer without changing ownership.
      restore_owned,  ///< Matches the live in-flight data source after a transient external/null event; restore ownership and generation.
      discard_superseded,  ///< Stale echo from a superseded or failed data source; destroy incoming offer and keep `current_offer_` intact.
    };

    /**
     * @brief Classify how `on_selection` should handle a matched own-selection compositor echo.
     *
     * @param owning Current backend ownership state.
     * @param has_source Whether the backend currently holds a live data source.
     * @param active_source_marker Marker MIME of the live data source, or empty when none.
     * @param matched_owned Payload matched in `own_selection_tracker_t`.
     * @return Echo disposition (`keep_active`, `restore_owned`, or `discard_superseded`).
     */
    own_echo_action_e classify_own_selection_echo(
      bool owning,
      bool has_source,
      std::string_view active_source_marker,
      const std::shared_ptr<owned_t> &matched_owned
    );

    /**
     * @brief Return whether a matched compositor echo may restore backend ownership.
     *
     * Rejects echoes belonging to superseded data sources whose marker MIME does not match
     * the currently active source marker.
     *
     * @param owning Current backend ownership state.
     * @param has_source Whether the backend currently holds a live data source.
     * @param active_source_marker Marker MIME of the live data source, or empty when none.
     * @param matched_owned Payload matched in `own_selection_tracker_t`.
     * @return True when ownership should be restored from `matched_owned`.
     */
    bool should_restore_own_selection(
      bool owning,
      bool has_source,
      std::string_view active_source_marker,
      const std::shared_ptr<owned_t> &matched_owned
    );

    /**
     * @brief Resolve the owned lazy offer matching `offer_id` across active ownership or a pre-echo in-flight source.
     *
     * @param offer_id Lazy offer identifier to match.
     * @param owning Current backend ownership state.
     * @param owned Currently owned payload when `owning` is true.
     * @param has_source Whether the backend currently holds a live data source.
     * @param active_source_marker Marker MIME of the live data source, or empty when none.
     * @param tracker Pending own-selection tracker holding pre-echo snapshots.
     * @return Matching owned snapshot, or `nullptr` if `offer_id` is not active.
     */
    std::shared_ptr<const owned_t> resolve_active_lazy_offer(
      std::string_view offer_id,
      bool owning,
      const std::shared_ptr<const owned_t> &owned,
      bool has_source,
      std::string_view active_source_marker,
      const own_selection_tracker_t &tracker
    );

    /**
     * @brief Check whether `retire_file_clipboard(target_generation)` matches the active or in-flight file/lazy offer.
     *
     * @param target_generation Generation returned when the file/lazy offer was published.
     * @param owning Current backend ownership state.
     * @param owned Currently owned payload when `owning` is true.
     * @param has_source Whether the backend currently holds a live data source.
     * @param active_source_marker Marker MIME of the live data source, or empty when none.
     * @param tracker Pending own-selection tracker holding pre-echo snapshots.
     * @return True when the backend still owns or has in-flight the file/lazy offer for `target_generation`.
     */
    bool should_retire_owned_clipboard(
      std::uint64_t target_generation,
      bool owning,
      const std::shared_ptr<const owned_t> &owned,
      bool has_source,
      std::string_view active_source_marker,
      const own_selection_tracker_t &tracker
    );

    /**
     * @brief MIME types selected for a Wayland clipboard read operation.
     */
    struct read_selection_t {
      std::optional<std::string> file_mime;  ///< Preferred native file-copy MIME to read.
      std::optional<std::string> text_mime;  ///< Preferred UTF-8 text MIME to read.
      std::optional<std::string> png_mime;  ///< Preferred PNG image MIME to read.
    };

    /**
     * @brief Select which offered Wayland MIME types to read for the requested limits.
     *
     * Prefers native file-copy MIMEs when `limits.file_offer` is set, falling back to text/PNG
     * when `limits.text_max > 0` or `limits.image_max > 0` (files-only polls leave both zero).
     *
     * @param offered_mimes MIME types advertised on the incoming Wayland offer.
     * @param limits Requested read limits and file-offer preference.
     * @return Selected MIME types to request via `zwlr_data_control_offer_v1_receive`.
     */
    [[nodiscard]] read_selection_t select_read_mimes(
      const std::vector<std::string> &offered_mimes,
      const limits_t &limits
    );

    /**
     * @brief Build the read response for content currently owned by the Wayland backend.
     *
     * Returns an empty item on files-only polls and always clears `file_offer` so a network
     * file offer is never re-exported as a local copy or text.
     *
     * @param owned_item Payload stored for the currently owned selection.
     * @param limits Requested read limits and file-offer preference.
     * @return Filtered owned payload with size caps applied.
     */
    [[nodiscard]] item_t read_owned_item(const item_t &owned_item, const limits_t &limits);

    /**
     * @brief Create the Wayland wlr-data-control clipboard backend (own connection to WAYLAND_DISPLAY).
     *
     * @return Backend; start() fails when WAYLAND_DISPLAY or zwlr_data_control_manager_v1 is unavailable.
     */
    std::unique_ptr<backend_t> make_backend();
  }  // namespace wl
#endif
}  // namespace sds::clipboard
