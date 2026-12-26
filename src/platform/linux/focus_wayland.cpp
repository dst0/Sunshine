/**
 * @file src/platform/linux/focus_wayland.cpp
 * @brief Wayland `zwlr_foreign_toplevel_manager_v1` focus-context watcher.
 */

// standard includes
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>

// platform includes
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include <wayland-client.h>

// local includes
#include "focus_linux.h"
#include "src/logging.h"
#ifdef __linux__
  #include "src/platform/common.h"
#endif
#include "wlr-foreign-toplevel-management-unstable-v1.h"

using namespace std::literals;

namespace sds::focus_context::wl {
  namespace {
    constexpr std::size_t MAX_APP_ID_BYTES = 128;
    constexpr auto INITIAL_RECONNECT_BACKOFF = 250ms;
    constexpr auto MAX_RECONNECT_BACKOFF = 1000ms;

    struct toplevel_state_t {
      zwlr_foreign_toplevel_handle_v1 *handle = nullptr;
      std::string app_id;
      bool activated = false;
      bool pending_activated = false;
      std::string pending_app_id;
    };

    class wl_focus_backend_t final: public backend_t {
    public:
      ~wl_focus_backend_t() override {
        stop();
      }

      int start(std::function<void(kind_e)> on_change) override {
        stop();
        const char *wl_display_env = std::getenv("WAYLAND_DISPLAY");
        if (!wl_display_env || !*wl_display_env) {
          return -1;
        }
        wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_fd_ < 0) {
          return -1;
        }
        {
          std::lock_guard lock {cb_mutex_};
          on_change_ = std::move(on_change);
        }
        stop_requested_.store(false, std::memory_order_release);
        current_.store(kind_e::normal, std::memory_order_release);
        std::promise<bool> ready;
        auto ready_future = ready.get_future();
        thread_ = std::thread([this, &ready]() {
          run(ready);
        });
        if (!ready_future.get()) {
          stop();
          return -1;
        }
        return 0;
      }

      void stop() override {
        stop_requested_.store(true, std::memory_order_release);
        if (wake_fd_ >= 0) {
          const std::uint64_t one = 1;
          if (::write(wake_fd_, &one, sizeof(one)) < 0) {
            // Best-effort eventfd wakeup; stop_requested_ is already atomic-released.
          }
        }
        if (thread_.joinable()) {
          thread_.join();
        }
        if (wake_fd_ >= 0) {
          ::close(wake_fd_);
          wake_fd_ = -1;
        }
        {
          std::lock_guard lock {cb_mutex_};
          on_change_ = nullptr;
        }
        current_.store(kind_e::normal, std::memory_order_release);
      }

      [[nodiscard]] kind_e current() const override {
        return current_.load(std::memory_order_acquire);
      }

      [[nodiscard]] bool available() const override {
        const char *wl_display_env = std::getenv("WAYLAND_DISPLAY");
        return wl_display_env && *wl_display_env;
      }

      [[nodiscard]] std::string_view name() const override {
        return "wayland"sv;
      }

    private:
      struct handle_ctx_t {
        wl_focus_backend_t *self = nullptr;
        zwlr_foreign_toplevel_handle_v1 *handle = nullptr;
      };

      void run(std::promise<bool> &ready) {
        bool signaled = false;
        auto signal_ready = [&](bool ok) {
          if (!signaled) {
            signaled = true;
            ready.set_value(ok);
          }
        };
        auto backoff = INITIAL_RECONNECT_BACKOFF;
        while (!stop_requested_.load(std::memory_order_acquire)) {
          const bool connected = run_session(signal_ready);
          if (!connected && !signaled) {
            signal_ready(false);
            return;
          }
          if (stop_requested_.load(std::memory_order_acquire)) {
            break;
          }
          if (connected) {
            backoff = INITIAL_RECONNECT_BACKOFF;
          }
          pollfd pfd {wake_fd_, POLLIN, 0};
          const int timeout_ms = static_cast<int>(backoff.count());
          if (::poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLIN)) {
            drain_wake();
          }
          backoff = std::min(backoff * 2, MAX_RECONNECT_BACKOFF);
        }
        signal_ready(false);
      }

      template<typename SignalFn>
      bool run_session(SignalFn &signal_ready) {
        wl_display *display = wl_display_connect(nullptr);
        if (!display) {
          return false;
        }
        wl_registry *registry = wl_display_get_registry(display);
        if (!registry) {
          wl_display_disconnect(display);
          return false;
        }

        manager_ = nullptr;
        toplevels_.clear();
#ifdef __linux__
        active_toplevel_ = nullptr;
#endif

        static constexpr wl_registry_listener reg_listener {
          .global = &wl_focus_backend_t::on_registry_global,
          .global_remove = &wl_focus_backend_t::on_registry_remove,
        };
        wl_registry_add_listener(registry, &reg_listener, this);
        wl_display_roundtrip(display);

        if (!manager_) {
          cleanup_session(display, registry);
          return false;
        }

        // Process initial toplevel burst.
        wl_display_roundtrip(display);
        recompute_kind();
        signal_ready(true);

        const int wl_fd = wl_display_get_fd(display);
        while (!stop_requested_.load(std::memory_order_acquire)) {
          while (wl_display_prepare_read(display) != 0) {
            if (wl_display_dispatch_pending(display) < 0) {
              cleanup_session(display, registry);
              return true;
            }
          }
          if (wl_display_flush(display) < 0 && errno != EAGAIN) {
            wl_display_cancel_read(display);
            break;
          }
          pollfd fds[2] {
            {wl_fd, POLLIN, 0},
            {wake_fd_, POLLIN, 0},
          };
          const int rc = ::poll(fds, 2, -1);
          if (rc < 0) {
            wl_display_cancel_read(display);
            if (errno == EINTR) {
              continue;
            }
            break;
          }
          if (fds[1].revents & POLLIN) {
            drain_wake();
            wl_display_cancel_read(display);
            break;
          }
          if (fds[0].revents & POLLIN) {
            if (wl_display_read_events(display) < 0 || wl_display_dispatch_pending(display) < 0) {
              break;
            }
          } else {
            wl_display_cancel_read(display);
          }
          if (fds[0].revents & (POLLERR | POLLHUP)) {
            break;
          }
        }

        cleanup_session(display, registry);
        return true;
      }

      void cleanup_session(wl_display *display, wl_registry *registry) {
        for (auto &[handle, ctx] : toplevels_) {
          zwlr_foreign_toplevel_handle_v1_destroy(handle);
          delete ctx.handle_ctx;
        }
        toplevels_.clear();
#ifdef __linux__
        active_toplevel_ = nullptr;
#endif
        recompute_kind();
        if (manager_) {
          zwlr_foreign_toplevel_manager_v1_stop(manager_);
          zwlr_foreign_toplevel_manager_v1_destroy(manager_);
          manager_ = nullptr;
        }
        if (registry) {
          wl_registry_destroy(registry);
        }
        if (display) {
          wl_display_disconnect(display);
        }
      }

      void drain_wake() const {
        std::uint64_t val = 0;
        while (::read(wake_fd_, &val, sizeof(val)) > 0) {
        }
      }

      void recompute_kind() {
        kind_e next = kind_e::normal;
#ifdef __linux__
        zwlr_foreign_toplevel_handle_v1 *next_active = nullptr;
#endif
        for (const auto &[handle, entry] : toplevels_) {
          if (entry.state.activated) {
#ifdef __linux__
            if (!next_active) {
              next_active = handle;
            }
#endif
            if (is_linux_terminal_app_id(entry.state.app_id)) {
              next = kind_e::terminal;
            }
          }
        }
#ifdef __linux__
        if (next_active != active_toplevel_) {
          active_toplevel_ = next_active;
          if (next_active != nullptr) {
            platf::resync_wayland_keyboard_locks();
          }
        }
#endif
        const kind_e prev = current_.exchange(next, std::memory_order_acq_rel);
        if (prev != next) {
          std::function<void(kind_e)> cb;
          {
            std::lock_guard lock {cb_mutex_};
            cb = on_change_;
          }
          if (cb) {
            cb(next);
          }
        }
      }

      static void on_registry_global(
        void *data,
        wl_registry *registry,
        std::uint32_t name,
        const char *interface,
        std::uint32_t version
      ) {
        auto *self = static_cast<wl_focus_backend_t *>(data);
        if (std::strcmp(interface, zwlr_foreign_toplevel_manager_v1_interface.name) == 0 && !self->manager_) {
          const auto bind_ver = std::min<std::uint32_t>(version, 3);
          self->manager_ = static_cast<zwlr_foreign_toplevel_manager_v1 *>(
            wl_registry_bind(registry, name, &zwlr_foreign_toplevel_manager_v1_interface, bind_ver)
          );
          static constexpr zwlr_foreign_toplevel_manager_v1_listener mgr_listener {
            .toplevel = &wl_focus_backend_t::on_manager_toplevel,
            .finished = &wl_focus_backend_t::on_manager_finished,
          };
          zwlr_foreign_toplevel_manager_v1_add_listener(self->manager_, &mgr_listener, self);
        }
      }

      static void on_registry_remove(void *, wl_registry *, std::uint32_t) {}

      static void on_manager_toplevel(void *data, zwlr_foreign_toplevel_manager_v1 *, zwlr_foreign_toplevel_handle_v1 *handle) {
        auto *self = static_cast<wl_focus_backend_t *>(data);
        auto *ctx = new handle_ctx_t {self, handle};
        tracked_toplevel_t entry;
        entry.state.handle = handle;
        entry.handle_ctx = ctx;
        self->toplevels_.emplace(handle, std::move(entry));

        static constexpr zwlr_foreign_toplevel_handle_v1_listener handle_listener {
          .title = &wl_focus_backend_t::on_handle_title,
          .app_id = &wl_focus_backend_t::on_handle_app_id,
          .output_enter = &wl_focus_backend_t::on_handle_output_enter,
          .output_leave = &wl_focus_backend_t::on_handle_output_leave,
          .state = &wl_focus_backend_t::on_handle_state,
          .done = &wl_focus_backend_t::on_handle_done,
          .closed = &wl_focus_backend_t::on_handle_closed,
          .parent = &wl_focus_backend_t::on_handle_parent,
        };
        zwlr_foreign_toplevel_handle_v1_add_listener(handle, &handle_listener, ctx);
      }

      static void on_manager_finished(void *data, zwlr_foreign_toplevel_manager_v1 *mgr) {
        auto *self = static_cast<wl_focus_backend_t *>(data);
        if (self->manager_ == mgr) {
          zwlr_foreign_toplevel_manager_v1_destroy(mgr);
          self->manager_ = nullptr;
        }
      }

      static void on_handle_title(void *, zwlr_foreign_toplevel_handle_v1 *, const char *) {
        // Privacy invariant: window titles are never inspected or stored.
      }

      static void on_handle_app_id(void *data, zwlr_foreign_toplevel_handle_v1 *, const char *app_id) {
        auto *ctx = static_cast<handle_ctx_t *>(data);
        const auto it = ctx->self->toplevels_.find(ctx->handle);
        if (it == ctx->self->toplevels_.end()) {
          return;
        }
        std::string_view sv = app_id ? std::string_view {app_id} : std::string_view {};
        if (sv.size() > MAX_APP_ID_BYTES) {
          sv = sv.substr(0, MAX_APP_ID_BYTES);
        }
        it->second.state.pending_app_id.assign(sv);
      }

      static void on_handle_output_enter(void *, zwlr_foreign_toplevel_handle_v1 *, wl_output *) {}

      static void on_handle_output_leave(void *, zwlr_foreign_toplevel_handle_v1 *, wl_output *) {}

      static void on_handle_state(void *data, zwlr_foreign_toplevel_handle_v1 *, wl_array *state) {
        auto *ctx = static_cast<handle_ctx_t *>(data);
        const auto it = ctx->self->toplevels_.find(ctx->handle);
        if (it == ctx->self->toplevels_.end() || !state || !state->data) {
          return;
        }
        const auto *values = static_cast<const std::uint32_t *>(state->data);
        const std::size_t count = state->size / sizeof(std::uint32_t);
        it->second.state.pending_activated = std::any_of(values, values + count, [](std::uint32_t v) {
          return v == ZWLR_FOREIGN_TOPLEVEL_HANDLE_V1_STATE_ACTIVATED;
        });
      }

      static void on_handle_done(void *data, zwlr_foreign_toplevel_handle_v1 *) {
        auto *ctx = static_cast<handle_ctx_t *>(data);
        const auto it = ctx->self->toplevels_.find(ctx->handle);
        if (it == ctx->self->toplevels_.end()) {
          return;
        }
        it->second.state.app_id = it->second.state.pending_app_id;
        it->second.state.activated = it->second.state.pending_activated;
        ctx->self->recompute_kind();
      }

      static void on_handle_closed(void *data, zwlr_foreign_toplevel_handle_v1 *) {
        auto *ctx = static_cast<handle_ctx_t *>(data);
        auto *self = ctx->self;
        const auto it = self->toplevels_.find(ctx->handle);
        if (it != self->toplevels_.end()) {
          zwlr_foreign_toplevel_handle_v1_destroy(ctx->handle);
          delete it->second.handle_ctx;
          self->toplevels_.erase(it);
          self->recompute_kind();
        }
      }

      static void on_handle_parent(void *, zwlr_foreign_toplevel_handle_v1 *, zwlr_foreign_toplevel_handle_v1 *) {}

      struct tracked_toplevel_t {
        toplevel_state_t state;
        handle_ctx_t *handle_ctx = nullptr;
      };

      std::atomic<bool> stop_requested_ {false};
      std::atomic<kind_e> current_ {kind_e::normal};
      int wake_fd_ = -1;
      std::thread thread_;
      mutable std::mutex cb_mutex_;
      std::function<void(kind_e)> on_change_;

      zwlr_foreign_toplevel_manager_v1 *manager_ = nullptr;
#ifdef __linux__
      zwlr_foreign_toplevel_handle_v1 *active_toplevel_ = nullptr;
#endif
      std::unordered_map<zwlr_foreign_toplevel_handle_v1 *, tracked_toplevel_t> toplevels_;
    };
  }  // namespace

  std::unique_ptr<backend_t> make_backend() {
    return std::make_unique<wl_focus_backend_t>();
  }
}  // namespace sds::focus_context::wl
