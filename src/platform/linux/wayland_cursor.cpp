/**
 * @file src/platform/linux/wayland_cursor.cpp
 * @brief Wayland ext-image-copy-capture-v1 pointer cursor shape poller.
 */

#include "wayland_cursor.h"

#ifdef SUNSHINE_BUILD_WAYLAND

  #include "private_input_reconnect.h"
  #include "src/config.h"
  #include "src/logging.h"
  #include "src/utility.h"

  #include <algorithm>
  #include <cerrno>
  #include <chrono>
  #include <cstdint>
  #include <cstring>
  #include <deque>
  #include <ext-image-capture-source-v1.h>
  #include <ext-image-copy-capture-v1.h>
  #include <memory>
  #include <poll.h>
  #include <string>
  #include <string_view>
  #include <sys/mman.h>
  #include <unistd.h>
  #include <wayland-client.h>
  #include <xdg-output-unstable-v1.h>

using namespace std::literals;

namespace wl {
  namespace {

    struct output_entry_t {
      wl_output *proxy {nullptr};
      zxdg_output_v1 *xdg_output {nullptr};
      std::string name;
    };

    class wayland_cursor_shape_source_t;

    extern const wl_registry_listener kRegistryListener;
    extern const wl_seat_listener kSeatListener;
    extern const zxdg_output_v1_listener kXdgOutputListener;
    extern const ext_image_copy_capture_cursor_session_v1_listener kCursorSessionListener;
    extern const ext_image_copy_capture_session_v1_listener kCaptureSessionListener;
    extern const ext_image_copy_capture_frame_v1_listener kFrameListener;

    /**
     * @brief Non-blocking cursor-shape reader backed by ext_image_copy_capture_cursor_session_v1.
     */
    class wayland_cursor_shape_source_t final: public platf::cursor_shape_source_t {
    public:
      wayland_cursor_shape_source_t() = default;

      ~wayland_cursor_shape_source_t() override {
        cleanup_all();
      }

      wayland_cursor_shape_source_t(const wayland_cursor_shape_source_t &) = delete;
      wayland_cursor_shape_source_t &operator=(const wayland_cursor_shape_source_t &) = delete;

      /**
       * @brief Connect to Wayland, bind ext-image-copy-capture globals, and verify cursor capture readiness.
       *
       * @return True when the compositor exposes a pointer and an active cursor capture session.
       */
      bool init() {
        if (!connect_display(true)) {
          return false;
        }

        if (!pointer_ || !cursor_session_) {
          BOOST_LOG(warning) << "[wlcursor] Wayland seat has no pointer or cursor session unavailable; falling back to composited cursor"sv;
          cleanup_all();
          return false;
        }

        BOOST_LOG(info) << "[wlcursor] Wayland ext-image-copy-capture separate cursor initialized"sv;
        return true;
      }

      /**
       * @brief Poll the private Wayland connection without blocking and return the latest cursor shape.
       *
       * @param[out] out Populated with the current cursor shape and enter/leave visibility.
       * @return True once a cursor shape has been captured, false before the first frame arrives or while disconnected.
       */
      bool poll(platf::cursor_shape_t &out) override {
        if (!display_ || wl_display_get_error(display_) != 0 || !platf::private_input::socket_fd_is_alive(wl_display_get_fd(display_)) || !pump_nonblocking()) {
          cleanup_all();
          if (reconnect_throttle_.allow_attempt()) {
            if (connect_display(false)) {
              reconnect_throttle_.record_success();
              if (pointer_ && !cursor_session_) {
                next_session_retry_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
              }
            } else {
              reconnect_throttle_.record_failure();
            }
          }
          if (!cursor_session_) {
            return false;
          }
        }

        if (stopped_) {
          reset_session();
          stopped_ = false;
          next_session_retry_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
        }

        if (pointer_ && !cursor_session_ && std::chrono::steady_clock::now() >= next_session_retry_) {
          ensure_session();
          if (pointer_ && !cursor_session_) {
            next_session_retry_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
          }
        }

        if (cursor_session_ && constraints_ready_ && !frame_ && !stopped_) {
          if (ensure_shm_buffer()) {
            submit_next_frame();
          }
        }

        if (!cursor_session_) {
          return false;
        }

        return tracker_.read(entered_, out);
      }

      static void handle_global(void *data, wl_registry *reg, std::uint32_t name, const char *iface, std::uint32_t ver) {
        static_cast<wayland_cursor_shape_source_t *>(data)->on_global(reg, name, iface, ver);
      }

      static void handle_seat_capabilities(void *data, wl_seat *, std::uint32_t caps) {
        static_cast<wayland_cursor_shape_source_t *>(data)->on_seat_capabilities(caps);
      }

      static void handle_cursor_enter(void *data, ext_image_copy_capture_cursor_session_v1 *) {
        static_cast<wayland_cursor_shape_source_t *>(data)->entered_ = true;
      }

      static void handle_cursor_leave(void *data, ext_image_copy_capture_cursor_session_v1 *) {
        static_cast<wayland_cursor_shape_source_t *>(data)->entered_ = false;
      }

      static void handle_cursor_hotspot(void *data, ext_image_copy_capture_cursor_session_v1 *, std::int32_t x, std::int32_t y) {
        auto *self = static_cast<wayland_cursor_shape_source_t *>(data);
        self->pending_hot_x_ = x;
        self->pending_hot_y_ = y;
      }

      static void handle_session_buffer_size(void *data, ext_image_copy_capture_session_v1 *, std::uint32_t w, std::uint32_t h) {
        auto *self = static_cast<wayland_cursor_shape_source_t *>(data);
        self->pending_w_ = w;
        self->pending_h_ = h;
      }

      static void handle_session_shm_format(void *data, ext_image_copy_capture_session_v1 *, std::uint32_t fmt) {
        auto *self = static_cast<wayland_cursor_shape_source_t *>(data);
        if (fmt == WL_SHM_FORMAT_ARGB8888) {
          self->pending_has_argb_ = true;
        } else if (fmt == WL_SHM_FORMAT_XRGB8888) {
          self->pending_has_xrgb_ = true;
        }
      }

      static void handle_session_done(void *data, ext_image_copy_capture_session_v1 *) {
        auto *self = static_cast<wayland_cursor_shape_source_t *>(data);
        self->buf_w_ = self->pending_w_;
        self->buf_h_ = self->pending_h_;
        self->has_argb_ = self->pending_has_argb_;
        self->has_xrgb_ = self->pending_has_xrgb_;
        self->pending_has_argb_ = false;
        self->pending_has_xrgb_ = false;
        self->constraints_ready_ = (self->buf_w_ > 0 && self->buf_h_ > 0 && (self->has_argb_ || self->has_xrgb_));
      }

      static void handle_session_stopped(void *data, ext_image_copy_capture_session_v1 *) {
        static_cast<wayland_cursor_shape_source_t *>(data)->stopped_ = true;
      }

      static void handle_frame_ready(void *data, ext_image_copy_capture_frame_v1 *) {
        static_cast<wayland_cursor_shape_source_t *>(data)->on_frame_ready();
      }

      static void handle_frame_failed(void *data, ext_image_copy_capture_frame_v1 *, std::uint32_t reason) {
        static_cast<wayland_cursor_shape_source_t *>(data)->on_frame_failed(reason);
      }

    private:
      /**
       * @brief Connect to the Wayland display, bind cursor capture globals, and initialize pointer session if ready.
       *
       * @param wait_for_pointer True during initial setup to wait briefly for asynchronous @c WL_SEAT_CAPABILITY_POINTER.
       * @return True when the display connection and required Wayland globals are bound.
       */
      bool connect_display(bool wait_for_pointer) {
        display_ = wl_display_connect(nullptr);
        if (!display_) {
          BOOST_LOG(debug) << "[wlcursor] Could not connect to Wayland display"sv;
          return false;
        }

        registry_ = wl_display_get_registry(display_);
        if (!registry_) {
          cleanup_all();
          return false;
        }
        wl_registry_add_listener(registry_, &kRegistryListener, this);
        if (wl_display_roundtrip(display_) < 0) {
          cleanup_all();
          return false;
        }

        if (!shm_ || !seat_ || !output_src_mgr_ || !capture_mgr_ || outputs_.empty()) {
          BOOST_LOG(info) << "[wlcursor] Wayland compositor lacks ext-image-copy-capture cursor interfaces; falling back to composited cursor"sv;
          cleanup_all();
          return false;
        }

        // Stop listening for registry hotplugs once initial globals and outputs are bound.
        if (registry_) {
          wl_registry_destroy(registry_);
          registry_ = nullptr;
        }

        if (xdg_output_mgr_) {
          for (auto &entry : outputs_) {
            entry.xdg_output = zxdg_output_manager_v1_get_xdg_output(xdg_output_mgr_, entry.proxy);
            if (entry.xdg_output) {
              zxdg_output_v1_add_listener(entry.xdg_output, &kXdgOutputListener, &entry);
            }
          }
          if (wl_display_roundtrip(display_) < 0) {
            cleanup_all();
            return false;
          }
          for (auto &entry : outputs_) {
            if (entry.xdg_output) {
              zxdg_output_v1_destroy(entry.xdg_output);
              entry.xdg_output = nullptr;
            }
          }
          zxdg_output_manager_v1_destroy(xdg_output_mgr_);
          xdg_output_mgr_ = nullptr;
        }

        std::size_t chosen = 0;
        if (!config::video.output_name.empty()) {
          bool matched = false;
          for (std::size_t i = 0; i < outputs_.size(); ++i) {
            if (outputs_[i].name == config::video.output_name) {
              chosen = i;
              matched = true;
              break;
            }
          }
          if (!matched) {
            const auto idx = util::from_view(config::video.output_name);
            if (idx >= 0 && static_cast<std::size_t>(idx) < outputs_.size()) {
              chosen = static_cast<std::size_t>(idx);
            }
          }
        }
        output_ = outputs_[chosen].proxy;
        for (std::size_t i = 0; i < outputs_.size(); ++i) {
          if (i != chosen && outputs_[i].proxy) {
            wl_output_destroy(outputs_[i].proxy);
            outputs_[i].proxy = nullptr;
          }
        }
        outputs_.clear();

        // Dispatch seat capabilities once more in case pointer capability arrived asynchronously.
        if (wl_display_roundtrip(display_) < 0) {
          cleanup_all();
          return false;
        }

        if (!pointer_ && wait_for_pointer) {
          const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
          while (!pointer_) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
              break;
            }
            const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            const int slice_ms = static_cast<int>(std::min<std::int64_t>(15, std::max<std::int64_t>(1, remaining_ms)));
            if (!pump_events(slice_ms)) {
              cleanup_all();
              return false;
            }
          }
        }

        if (pointer_) {
          ensure_session();
          if (cursor_session_) {
            // Drain initial constraints and kick off the first cursor capture frame.
            if (wl_display_roundtrip(display_) < 0) {
              cleanup_all();
              return false;
            }
            if (constraints_ready_ && !frame_) {
              if (ensure_shm_buffer() && submit_next_frame()) {
                if (wl_display_roundtrip(display_) < 0) {
                  cleanup_all();
                  return false;
                }
              }
            }
          }
        }

        return true;
      }

      /**
       * @brief Poll and dispatch pending Wayland events up to @p timeout_ms milliseconds.
       *
       * @param timeout_ms Maximum wait duration in milliseconds (@c 0 for non-blocking).
       * @return True when the display connection remains healthy without protocol or socket errors.
       */
      bool pump_events(int timeout_ms) {
        while (wl_display_prepare_read(display_) != 0) {
          if (wl_display_dispatch_pending(display_) < 0) {
            return false;
          }
        }
        wl_display_flush(display_);

        struct pollfd pfd {};
        pfd.fd = wl_display_get_fd(display_);
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, timeout_ms);
        if (pr > 0 && (pfd.revents & POLLIN)) {
          if (wl_display_read_events(display_) < 0) {
            return false;
          }
        } else {
          wl_display_cancel_read(display_);
          if ((pr < 0 && errno != EINTR) || (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))) {
            return false;
          }
        }

        if (wl_display_dispatch_pending(display_) < 0) {
          return false;
        }
        if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
          return false;
        }
        return wl_display_get_error(display_) == 0;
      }

      /**
       * @brief Dispatch already-queued and socket-ready Wayland events without blocking.
       *
       * @return True when the display connection remains healthy without protocol or socket errors.
       */
      bool pump_nonblocking() {
        return pump_events(0);
      }

      void ensure_session() {
        if (cursor_session_ || !output_ || !pointer_ || !output_src_mgr_ || !capture_mgr_) {
          return;
        }
        source_ = ext_output_image_capture_source_manager_v1_create_source(output_src_mgr_, output_);
        if (!source_) {
          return;
        }
        cursor_session_ = ext_image_copy_capture_manager_v1_create_pointer_cursor_session(capture_mgr_, source_, pointer_);
        if (!cursor_session_) {
          ext_image_capture_source_v1_destroy(source_);
          source_ = nullptr;
          return;
        }
        ext_image_copy_capture_cursor_session_v1_add_listener(cursor_session_, &kCursorSessionListener, this);

        capture_session_ = ext_image_copy_capture_cursor_session_v1_get_capture_session(cursor_session_);
        if (!capture_session_) {
          reset_session();
          return;
        }
        ext_image_copy_capture_session_v1_add_listener(capture_session_, &kCaptureSessionListener, this);
        wl_display_flush(display_);
      }

      void reset_session() {
        if (frame_) {
          ext_image_copy_capture_frame_v1_destroy(frame_);
          frame_ = nullptr;
        }
        if (capture_session_) {
          ext_image_copy_capture_session_v1_destroy(capture_session_);
          capture_session_ = nullptr;
        }
        if (cursor_session_) {
          ext_image_copy_capture_cursor_session_v1_destroy(cursor_session_);
          cursor_session_ = nullptr;
        }
        if (source_) {
          ext_image_capture_source_v1_destroy(source_);
          source_ = nullptr;
        }
        constraints_ready_ = false;
        entered_ = false;
        pending_w_ = 0;
        pending_h_ = 0;
        pending_has_argb_ = false;
        pending_has_xrgb_ = false;
        buf_w_ = 0;
        buf_h_ = 0;
        has_argb_ = false;
        has_xrgb_ = false;
        pending_hot_x_ = 0;
        pending_hot_y_ = 0;
        tracker_.reset();
      }

      bool ensure_shm_buffer() {
        if (!shm_ || buf_w_ == 0 || buf_h_ == 0 || (!has_argb_ && !has_xrgb_)) {
          return false;
        }
        const std::uint32_t chosen_fmt = has_argb_ ? WL_SHM_FORMAT_ARGB8888 : WL_SHM_FORMAT_XRGB8888;
        if (shm_buffer_ && shm_w_ == buf_w_ && shm_h_ == buf_h_ && shm_fmt_ == chosen_fmt) {
          return true;
        }

        destroy_shm_buffer();

        if (buf_w_ > 4096 || buf_h_ > 4096) {
          return false;
        }
        const std::uint32_t stride = buf_w_ * 4u;
        const std::size_t size = static_cast<std::size_t>(stride) * static_cast<std::size_t>(buf_h_);

        shm_fd_ = memfd_create("sunshine-wl-cursor", MFD_CLOEXEC);
        if (shm_fd_ < 0) {
          return false;
        }
        if (ftruncate(shm_fd_, static_cast<off_t>(size)) < 0) {
          destroy_shm_buffer();
          return false;
        }
        void *map = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd_, 0);
        if (map == MAP_FAILED) {
          destroy_shm_buffer();
          return false;
        }
        shm_mapping_ = static_cast<std::uint8_t *>(map);
        shm_size_ = size;

        shm_pool_ = wl_shm_create_pool(shm_, shm_fd_, static_cast<std::int32_t>(size));
        if (!shm_pool_) {
          destroy_shm_buffer();
          return false;
        }
        shm_buffer_ = wl_shm_pool_create_buffer(
          shm_pool_,
          0,
          static_cast<std::int32_t>(buf_w_),
          static_cast<std::int32_t>(buf_h_),
          static_cast<std::int32_t>(stride),
          chosen_fmt
        );
        if (!shm_buffer_) {
          destroy_shm_buffer();
          return false;
        }

        shm_w_ = buf_w_;
        shm_h_ = buf_h_;
        shm_stride_ = stride;
        shm_fmt_ = chosen_fmt;
        return true;
      }

      void destroy_shm_buffer() {
        if (shm_buffer_) {
          wl_buffer_destroy(shm_buffer_);
          shm_buffer_ = nullptr;
        }
        if (shm_pool_) {
          wl_shm_pool_destroy(shm_pool_);
          shm_pool_ = nullptr;
        }
        if (shm_mapping_ && shm_size_ > 0) {
          munmap(shm_mapping_, shm_size_);
          shm_mapping_ = nullptr;
          shm_size_ = 0;
        }
        if (shm_fd_ >= 0) {
          close(shm_fd_);
          shm_fd_ = -1;
        }
        shm_w_ = 0;
        shm_h_ = 0;
        shm_stride_ = 0;
        shm_fmt_ = 0;
      }

      bool submit_next_frame() {
        if (!capture_session_ || !shm_buffer_ || frame_) {
          return false;
        }
        frame_ = ext_image_copy_capture_session_v1_create_frame(capture_session_);
        if (!frame_) {
          return false;
        }
        ext_image_copy_capture_frame_v1_add_listener(frame_, &kFrameListener, this);
        ext_image_copy_capture_frame_v1_attach_buffer(frame_, shm_buffer_);
        ext_image_copy_capture_frame_v1_damage_buffer(
          frame_,
          0,
          0,
          static_cast<std::int32_t>(shm_w_),
          static_cast<std::int32_t>(shm_h_)
        );
        ext_image_copy_capture_frame_v1_capture(frame_);
        wl_display_flush(display_);
        return true;
      }

      void cleanup_all() {
        reset_session();
        destroy_shm_buffer();

        if (pointer_) {
          if (seat_version_ >= WL_POINTER_RELEASE_SINCE_VERSION) {
            wl_pointer_release(pointer_);
          } else {
            wl_pointer_destroy(pointer_);
          }
          pointer_ = nullptr;
        }
        if (seat_) {
          if (seat_version_ >= WL_SEAT_RELEASE_SINCE_VERSION) {
            wl_seat_release(seat_);
          } else {
            wl_seat_destroy(seat_);
          }
          seat_ = nullptr;
        }
        if (output_) {
          wl_output_destroy(output_);
          output_ = nullptr;
        }
        for (auto &entry : outputs_) {
          if (entry.xdg_output) {
            zxdg_output_v1_destroy(entry.xdg_output);
          }
          if (entry.proxy) {
            wl_output_destroy(entry.proxy);
          }
        }
        outputs_.clear();
        if (xdg_output_mgr_) {
          zxdg_output_manager_v1_destroy(xdg_output_mgr_);
          xdg_output_mgr_ = nullptr;
        }
        if (capture_mgr_) {
          ext_image_copy_capture_manager_v1_destroy(capture_mgr_);
          capture_mgr_ = nullptr;
        }
        if (output_src_mgr_) {
          ext_output_image_capture_source_manager_v1_destroy(output_src_mgr_);
          output_src_mgr_ = nullptr;
        }
        if (shm_) {
          wl_shm_destroy(shm_);
          shm_ = nullptr;
        }
        if (registry_) {
          wl_registry_destroy(registry_);
          registry_ = nullptr;
        }
        if (display_) {
          wl_display_disconnect(display_);
          display_ = nullptr;
        }
        stopped_ = false;
        next_session_retry_ = {};
        seat_version_ = 1;
      }

      void on_global(wl_registry *reg, std::uint32_t name, const char *iface, std::uint32_t ver) {
        const std::string_view sv {iface};
        if (sv == wl_shm_interface.name && !shm_) {
          shm_ = static_cast<wl_shm *>(wl_registry_bind(reg, name, &wl_shm_interface, 1u));
        } else if (sv == wl_seat_interface.name && !seat_) {
          seat_version_ = std::min(ver, 7u);
          seat_ = static_cast<wl_seat *>(wl_registry_bind(reg, name, &wl_seat_interface, seat_version_));
          if (seat_) {
            wl_seat_add_listener(seat_, &kSeatListener, this);
          }
        } else if (sv == wl_output_interface.name) {
          auto *out = static_cast<wl_output *>(wl_registry_bind(reg, name, &wl_output_interface, std::min(ver, 4u)));
          if (out) {
            outputs_.push_back(output_entry_t {out, nullptr, {}});
          }
        } else if (sv == zxdg_output_manager_v1_interface.name && !xdg_output_mgr_) {
          xdg_output_mgr_ = static_cast<zxdg_output_manager_v1 *>(
            wl_registry_bind(reg, name, &zxdg_output_manager_v1_interface, std::min(ver, 3u))
          );
        } else if (sv == ext_output_image_capture_source_manager_v1_interface.name && !output_src_mgr_) {
          output_src_mgr_ = static_cast<ext_output_image_capture_source_manager_v1 *>(
            wl_registry_bind(reg, name, &ext_output_image_capture_source_manager_v1_interface, 1u)
          );
        } else if (sv == ext_image_copy_capture_manager_v1_interface.name && !capture_mgr_) {
          capture_mgr_ = static_cast<ext_image_copy_capture_manager_v1 *>(
            wl_registry_bind(reg, name, &ext_image_copy_capture_manager_v1_interface, 1u)
          );
        }
      }

      void on_seat_capabilities(std::uint32_t caps) {
        const bool has_pointer = (caps & WL_SEAT_CAPABILITY_POINTER) != 0u;
        if (has_pointer && !pointer_) {
          pointer_ = wl_seat_get_pointer(seat_);
        } else if (!has_pointer && pointer_) {
          reset_session();
          if (seat_version_ >= WL_POINTER_RELEASE_SINCE_VERSION) {
            wl_pointer_release(pointer_);
          } else {
            wl_pointer_destroy(pointer_);
          }
          pointer_ = nullptr;
        }
      }

      void on_frame_ready() {
        if (shm_mapping_ && shm_w_ > 0 && shm_h_ > 0 && shm_stride_ >= shm_w_ * 4u) {
          platf::cursor_shape_t candidate;
          platf::cursor_shape_from_argb32(
            shm_mapping_,
            static_cast<int>(shm_stride_),
            static_cast<int>(shm_w_),
            static_cast<int>(shm_h_),
            pending_hot_x_,
            pending_hot_y_,
            shm_fmt_ == WL_SHM_FORMAT_XRGB8888,
            0u,
            candidate
          );
          tracker_.update(std::move(candidate));
        }
        if (frame_) {
          ext_image_copy_capture_frame_v1_destroy(frame_);
          frame_ = nullptr;
        }
      }

      void on_frame_failed(std::uint32_t reason) {
        if (frame_) {
          ext_image_copy_capture_frame_v1_destroy(frame_);
          frame_ = nullptr;
        }
        if (reason == EXT_IMAGE_COPY_CAPTURE_FRAME_V1_FAILURE_REASON_BUFFER_CONSTRAINTS) {
          destroy_shm_buffer();
        } else if (reason == EXT_IMAGE_COPY_CAPTURE_FRAME_V1_FAILURE_REASON_STOPPED) {
          stopped_ = true;
        }
      }

      wl_display *display_ {nullptr};  ///< Dedicated Wayland connection for cursor capture.
      wl_registry *registry_ {nullptr};  ///< Wayland registry.
      wl_shm *shm_ {nullptr};  ///< SHM global for cursor buffer allocation.
      wl_seat *seat_ {nullptr};  ///< Seat global providing wl_pointer.
      std::uint32_t seat_version_ {1};  ///< Bound wl_seat interface version.
      wl_pointer *pointer_ {nullptr};  ///< Pointer object passed to cursor session.
      wl_output *output_ {nullptr};  ///< Selected Wayland output proxy.
      std::deque<output_entry_t> outputs_;  ///< Discovered outputs during init (deque preserves element pointers).
      zxdg_output_manager_v1 *xdg_output_mgr_ {nullptr};  ///< Optional xdg-output manager for name matching.
      ext_output_image_capture_source_manager_v1 *output_src_mgr_ {nullptr};  ///< Capture source factory.
      ext_image_copy_capture_manager_v1 *capture_mgr_ {nullptr};  ///< Image copy capture manager.

      ext_image_capture_source_v1 *source_ {nullptr};  ///< Output capture source.
      ext_image_copy_capture_cursor_session_v1 *cursor_session_ {nullptr};  ///< Cursor metadata session.
      ext_image_copy_capture_session_v1 *capture_session_ {nullptr};  ///< Cursor image capture session.
      ext_image_copy_capture_frame_v1 *frame_ {nullptr};  ///< In-flight frame capture, if any.

      std::uint32_t pending_w_ {0};
      std::uint32_t pending_h_ {0};
      bool pending_has_argb_ {false};
      bool pending_has_xrgb_ {false};

      std::uint32_t buf_w_ {0};
      std::uint32_t buf_h_ {0};
      bool has_argb_ {false};
      bool has_xrgb_ {false};
      bool constraints_ready_ {false};
      bool stopped_ {false};
      std::chrono::steady_clock::time_point next_session_retry_ {};
      platf::private_input::reconnect_throttle_t reconnect_throttle_ {std::chrono::milliseconds(500)};  ///< Cooldown between failed Wayland reconnect attempts.

      int shm_fd_ {-1};
      std::size_t shm_size_ {0};
      std::uint8_t *shm_mapping_ {nullptr};
      wl_shm_pool *shm_pool_ {nullptr};
      wl_buffer *shm_buffer_ {nullptr};
      std::uint32_t shm_w_ {0};
      std::uint32_t shm_h_ {0};
      std::uint32_t shm_stride_ {0};
      std::uint32_t shm_fmt_ {0};

      bool entered_ {false};
      std::int32_t pending_hot_x_ {0};
      std::int32_t pending_hot_y_ {0};
      platf::cursor_shape_tracker_t tracker_;
    };

    const wl_registry_listener kRegistryListener {
      .global = &wayland_cursor_shape_source_t::handle_global,
      .global_remove = [](void *, wl_registry *, std::uint32_t) {
      },
    };

    const wl_seat_listener kSeatListener {
      .capabilities = &wayland_cursor_shape_source_t::handle_seat_capabilities,
      .name = [](void *, wl_seat *, const char *) {
      },
    };

    const zxdg_output_v1_listener kXdgOutputListener {
      .logical_position = [](void *, zxdg_output_v1 *, std::int32_t, std::int32_t) {
      },
      .logical_size = [](void *, zxdg_output_v1 *, std::int32_t, std::int32_t) {
      },
      .done = [](void *, zxdg_output_v1 *) {
      },
      .name = [](void *data, zxdg_output_v1 *, const char *name) {
        if (name) {
          static_cast<output_entry_t *>(data)->name = name;
        }
      },
      .description = [](void *, zxdg_output_v1 *, const char *) {
      },
    };

    const ext_image_copy_capture_cursor_session_v1_listener kCursorSessionListener {
      .enter = &wayland_cursor_shape_source_t::handle_cursor_enter,
      .leave = &wayland_cursor_shape_source_t::handle_cursor_leave,
      .position = [](void *, ext_image_copy_capture_cursor_session_v1 *, std::int32_t, std::int32_t) {
      },
      .hotspot = &wayland_cursor_shape_source_t::handle_cursor_hotspot,
    };

    const ext_image_copy_capture_session_v1_listener kCaptureSessionListener {
      .buffer_size = &wayland_cursor_shape_source_t::handle_session_buffer_size,
      .shm_format = &wayland_cursor_shape_source_t::handle_session_shm_format,
      .dmabuf_device = [](void *, ext_image_copy_capture_session_v1 *, wl_array *) {
      },
      .dmabuf_format = [](void *, ext_image_copy_capture_session_v1 *, std::uint32_t, wl_array *) {
      },
      .done = &wayland_cursor_shape_source_t::handle_session_done,
      .stopped = &wayland_cursor_shape_source_t::handle_session_stopped,
    };

    const ext_image_copy_capture_frame_v1_listener kFrameListener {
      .transform = [](void *, ext_image_copy_capture_frame_v1 *, std::uint32_t) {
      },
      .damage = [](void *, ext_image_copy_capture_frame_v1 *, std::int32_t, std::int32_t, std::int32_t, std::int32_t) {
      },
      .presentation_time = [](void *, ext_image_copy_capture_frame_v1 *, std::uint32_t, std::uint32_t, std::uint32_t) {
      },
      .ready = &wayland_cursor_shape_source_t::handle_frame_ready,
      .failed = &wayland_cursor_shape_source_t::handle_frame_failed,
    };

  }  // namespace

  std::unique_ptr<platf::cursor_shape_source_t> make_cursor_shape_source() {
    auto source = std::make_unique<wayland_cursor_shape_source_t>();
    if (!source->init()) {
      return nullptr;
    }
    return source;
  }

}  // namespace wl

#else

namespace wl {
  std::unique_ptr<platf::cursor_shape_source_t> make_cursor_shape_source() {
    return nullptr;
  }
}  // namespace wl

#endif
