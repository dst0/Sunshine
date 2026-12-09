/**
 * @file src/platform/linux/focus_x11.cpp
 * @brief X11 `_NET_ACTIVE_WINDOW` + `XA_WM_CLASS` focus-context watcher.
 */

// standard includes
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

// platform includes
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include <X11/Xatom.h>
#include <X11/Xlib.h>

// local includes
#include "focus_linux.h"

using namespace std::literals;

namespace sds::focus_context::x11 {
  namespace {
    std::mutex error_mutex;
    std::map<Display *, int> error_counts;
    XErrorHandler previous_error_handler = nullptr;
    std::once_flag error_handler_once;

    int x11_error_handler(Display *dpy, XErrorEvent *event) {
      XErrorHandler prev = nullptr;
      {
        std::lock_guard lock {error_mutex};
        if (const auto it = error_counts.find(dpy); it != error_counts.end()) {
          ++it->second;
          return 0;
        }
        prev = previous_error_handler;
      }
      return prev ? prev(dpy, event) : 0;
    }

    void register_display(Display *dpy) {
      std::call_once(error_handler_once, []() {
        const XErrorHandler prev = XSetErrorHandler(x11_error_handler);
        std::lock_guard lock {error_mutex};
        previous_error_handler = prev;
      });
      std::lock_guard lock {error_mutex};
      error_counts[dpy] = 0;
    }

    void unregister_display(Display *dpy) {
      std::lock_guard lock {error_mutex};
      error_counts.erase(dpy);
    }

    class x11_focus_backend_t final: public backend_t {
    public:
      ~x11_focus_backend_t() override {
        stop();
      }

      int start(std::function<void(kind_e)> on_change) override {
        stop();
        const char *display_env = std::getenv("DISPLAY");
        if (!display_env || !*display_env) {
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
        const char *display_env = std::getenv("DISPLAY");
        return display_env && *display_env;
      }

      [[nodiscard]] std::string_view name() const override {
        return "x11"sv;
      }

    private:
      void run(std::promise<bool> &ready) {
        Display *dpy = XOpenDisplay(nullptr);
        if (!dpy) {
          ready.set_value(false);
          return;
        }
        register_display(dpy);
        const Window root = DefaultRootWindow(dpy);
        const Atom net_active_window = XInternAtom(dpy, "_NET_ACTIVE_WINDOW", False);
        XSelectInput(dpy, root, PropertyChangeMask);
        XFlush(dpy);

        sample_active_window(dpy, root, net_active_window);
        ready.set_value(true);

        const int x11_fd = ConnectionNumber(dpy);
        while (!stop_requested_.load(std::memory_order_acquire)) {
          while (XPending(dpy) > 0) {
            XEvent ev {};
            XNextEvent(dpy, &ev);
            if (ev.type == PropertyNotify && ev.xproperty.window == root && ev.xproperty.atom == net_active_window) {
              sample_active_window(dpy, root, net_active_window);
            }
          }
          XFlush(dpy);
          pollfd fds[2] {
            {x11_fd, POLLIN, 0},
            {wake_fd_, POLLIN, 0},
          };
          const int rc = ::poll(fds, 2, -1);
          if (rc < 0) {
            if (errno == EINTR) {
              continue;
            }
            break;
          }
          if (fds[1].revents & POLLIN) {
            std::uint64_t val = 0;
            while (::read(wake_fd_, &val, sizeof(val)) > 0) {
            }
            break;
          }
          if (fds[0].revents & (POLLERR | POLLHUP)) {
            break;
          }
        }

        unregister_display(dpy);
        XCloseDisplay(dpy);
        update_kind(kind_e::normal);
      }

      void sample_active_window(Display *dpy, Window root, Atom net_active_window) {
        Atom actual_type = None;
        int actual_format = 0;
        unsigned long nitems = 0;
        unsigned long bytes_after = 0;
        unsigned char *prop = nullptr;
        if (XGetWindowProperty(
              dpy,
              root,
              net_active_window,
              0,
              1,
              False,
              XA_WINDOW,
              &actual_type,
              &actual_format,
              &nitems,
              &bytes_after,
              &prop
            ) != Success ||
            !prop) {
          update_kind(kind_e::normal);
          return;
        }
        Window active = None;
        if (actual_type == XA_WINDOW && actual_format == 32 && nitems >= 1) {
          active = *reinterpret_cast<Window *>(prop);
        }
        XFree(prop);
        if (active == None) {
          update_kind(kind_e::normal);
          return;
        }

        Atom class_type = None;
        int class_format = 0;
        unsigned long class_items = 0;
        unsigned long class_after = 0;
        unsigned char *class_prop = nullptr;
        kind_e next = kind_e::normal;
        // Privacy invariant: read ONLY XA_WM_CLASS, never _NET_WM_NAME or WM_NAME.
        if (XGetWindowProperty(
              dpy,
              active,
              XA_WM_CLASS,
              0,
              64,
              False,
              XA_STRING,
              &class_type,
              &class_format,
              &class_items,
              &class_after,
              &class_prop
            ) == Success &&
            class_prop) {
          if (class_type == XA_STRING && class_format == 8 && class_items > 0) {
            next = is_linux_wm_class_terminal(std::string_view {reinterpret_cast<const char *>(class_prop), class_items}) ?
                     kind_e::terminal :
                     kind_e::normal;
          }
          XFree(class_prop);
        }
        update_kind(next);
      }

      void update_kind(kind_e next) {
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

      std::atomic<bool> stop_requested_ {false};
      std::atomic<kind_e> current_ {kind_e::normal};
      int wake_fd_ = -1;
      std::thread thread_;
      mutable std::mutex cb_mutex_;
      std::function<void(kind_e)> on_change_;
    };
  }  // namespace

  std::unique_ptr<backend_t> make_backend() {
    return std::make_unique<x11_focus_backend_t>();
  }
}  // namespace sds::focus_context::x11
