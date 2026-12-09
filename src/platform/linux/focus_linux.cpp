/**
 * @file src/platform/linux/focus_linux.cpp
 * @brief Auto-selecting Linux focus-context watcher (Wayland / X11).
 */

// standard includes
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <string_view>

// local includes
#include "focus_linux.h"
#include "src/logging.h"
#include "src/platform/common.h"

using namespace std::literals;

namespace sds::focus_context {
  namespace {
    bool display_configured() {
      const char *display = std::getenv("DISPLAY");
      return display && *display;
    }

    bool wayland_configured() {
      const char *display = std::getenv("WAYLAND_DISPLAY");
      return display && *display;
    }

    class auto_focus_backend_t final: public backend_t {
    public:
      ~auto_focus_backend_t() override {
        stop();
      }

      int start(std::function<void(kind_e)> on_change) override {
        stop();
        std::lock_guard lock {mutex_};
        const auto active_backend = platf::active_display_backend();
#ifdef SUNSHINE_BUILD_WAYLAND
        if (active_backend == "wayland" && wayland_configured()) {
          if (auto backend = std::shared_ptr<backend_t>(wl::make_backend()); backend->start(on_change) == 0) {
            return activate(std::move(backend));
          }
        }
#endif
#ifdef SUNSHINE_BUILD_X11
        if (display_configured()) {
          if (auto backend = std::shared_ptr<backend_t>(x11::make_backend()); backend->start(on_change) == 0) {
            return activate(std::move(backend));
          }
        }
#endif
#ifdef SUNSHINE_BUILD_WAYLAND
        if (active_backend != "wayland" && wayland_configured()) {
          if (auto backend = std::shared_ptr<backend_t>(wl::make_backend()); backend->start(on_change) == 0) {
            return activate(std::move(backend));
          }
        }
#endif
        return -1;
      }

      void stop() override {
        std::shared_ptr<backend_t> backend;
        {
          std::lock_guard lock {mutex_};
          backend = std::move(active_);
        }
        if (backend) {
          backend->stop();
        }
      }

      [[nodiscard]] kind_e current() const override {
        const auto backend = current_backend();
        return backend ? backend->current() : kind_e::normal;
      }

      [[nodiscard]] bool available() const override {
        bool ok = false;
#ifdef SUNSHINE_BUILD_WAYLAND
        ok = ok || wayland_configured();
#endif
#ifdef SUNSHINE_BUILD_X11
        ok = ok || display_configured();
#endif
        return ok;
      }

      [[nodiscard]] std::string_view name() const override {
        std::lock_guard lock {mutex_};
        return name_;
      }

    private:
      int activate(std::shared_ptr<backend_t> backend) {
        name_ = backend->name();
        BOOST_LOG(info) << "[focus_context] Using the "sv << name_ << " focus-context watcher"sv;
        active_ = std::move(backend);
        return 0;
      }

      std::shared_ptr<backend_t> current_backend() const {
        std::lock_guard lock {mutex_};
        return active_;
      }

      mutable std::mutex mutex_;
      std::shared_ptr<backend_t> active_;
      std::string_view name_ = "linux"sv;
    };
  }  // namespace

  std::unique_ptr<backend_t> make_backend() {
    bool usable = false;
#ifdef SUNSHINE_BUILD_WAYLAND
    usable = usable || wayland_configured();
#endif
#ifdef SUNSHINE_BUILD_X11
    usable = usable || display_configured();
#endif
    if (!usable) {
      return nullptr;
    }
    return std::make_unique<auto_focus_backend_t>();
  }
}  // namespace sds::focus_context
