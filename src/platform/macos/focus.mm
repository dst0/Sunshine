/**
 * @file src/platform/macos/focus.mm
 * @brief macOS `NSWorkspaceDidActivateApplicationNotification` focus-context watcher.
 */

// standard includes
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

// platform includes
#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>

// local includes
#include "src/sds/focus_context.h"

using namespace std::literals;

namespace sds::focus_context {
  namespace {
    struct shared_state_t {
      std::atomic<bool> alive {true};
      std::atomic<kind_e> current {kind_e::normal};
      std::mutex cb_mutex;
      std::function<void(kind_e)> on_change;

      void update_from_app(NSRunningApplication *app) {
        if (!alive.load(std::memory_order_acquire)) {
          return;
        }
        std::string bundle_id;
        if (app != nil && app.bundleIdentifier != nil) {
          const char *utf8 = [app.bundleIdentifier UTF8String];
          if (utf8) {
            bundle_id = utf8;
          }
        }
        const kind_e next = is_macos_terminal_bundle_id(bundle_id) ? kind_e::terminal : kind_e::normal;
        const kind_e prev = current.exchange(next, std::memory_order_acq_rel);
        if (prev != next) {
          std::function<void(kind_e)> cb;
          {
            std::lock_guard lock {cb_mutex};
            if (!alive.load(std::memory_order_acquire)) {
              return;
            }
            cb = on_change;
          }
          if (cb) {
            cb(next);
          }
        }
      }
    };

    class mac_focus_backend_t final: public backend_t {
    public:
      ~mac_focus_backend_t() override {
        stop();
      }

      int start(std::function<void(kind_e)> on_change) override {
        stop();
        @autoreleasepool {
          auto state = std::make_shared<shared_state_t>();
          {
            std::lock_guard lock {state->cb_mutex};
            state->on_change = std::move(on_change);
          }
          id obs = [[[NSWorkspace sharedWorkspace] notificationCenter]
            addObserverForName:NSWorkspaceDidActivateApplicationNotification
                        object:nil
                         queue:nil
                    usingBlock:^(NSNotification *note) {
                      NSRunningApplication *app = note.userInfo[NSWorkspaceApplicationKey];
                      state->update_from_app(app);
                    }];
          [obs retain];
          {
            std::lock_guard lock {obs_mutex_};
            state_ = state;
            observer_ = obs;
          }
          state->update_from_app([[NSWorkspace sharedWorkspace] frontmostApplication]);
        }
        return 0;
      }

      void stop() override {
        @autoreleasepool {
          id observer_to_remove = nil;
          std::shared_ptr<shared_state_t> state;
          {
            std::lock_guard lock {obs_mutex_};
            state = std::move(state_);
            observer_to_remove = observer_;
            observer_ = nil;
          }
          if (state) {
            state->alive.store(false, std::memory_order_release);
            std::lock_guard lock {state->cb_mutex};
            state->on_change = nullptr;
          }
          if (observer_to_remove != nil) {
            [[[NSWorkspace sharedWorkspace] notificationCenter] removeObserver:observer_to_remove];
            [observer_to_remove release];
          }
        }
      }

      [[nodiscard]] kind_e current() const override {
        std::lock_guard lock {obs_mutex_};
        return state_ ? state_->current.load(std::memory_order_acquire) : kind_e::normal;
      }

      [[nodiscard]] bool available() const override {
        return true;
      }

      [[nodiscard]] std::string_view name() const override {
        return "macos"sv;
      }

    private:
      mutable std::mutex obs_mutex_;
      std::shared_ptr<shared_state_t> state_;
      id observer_ = nil;
    };
  }  // namespace

  std::unique_ptr<backend_t> make_backend() {
    return std::make_unique<mac_focus_backend_t>();
  }
}  // namespace sds::focus_context
