/**
 * @file src/platform/windows/focus.cpp
 * @brief Windows `EVENT_SYSTEM_FOREGROUND` focus-context watcher.
 */

// standard includes
#include <atomic>
#include <condition_variable>
#include <functional>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

// platform includes
#include <windows.h>

// local includes
#include "src/platform/windows/utf_utils.h"
#include "src/sds/focus_context.h"

using namespace std::literals;

namespace sds::focus_context {
  namespace {
    class win_focus_backend_t final: public backend_t {
    public:
      ~win_focus_backend_t() override {
        stop();
      }

      int start(std::function<void(kind_e)> on_change) override {
        stop();
        {
          std::lock_guard lock {cb_mutex_};
          on_change_ = std::move(on_change);
        }
        stop_requested_.store(false, std::memory_order_release);
        current_.store(kind_e::normal, std::memory_order_release);
        thread_ready_ = false;
        thread_tid_ = 0;
        thread_ = std::thread([this]() {
          run();
        });
        std::unique_lock lock {thread_mutex_};
        thread_cv_.wait(lock, [this]() {
          return thread_ready_;
        });
        return 0;
      }

      void stop() override {
        stop_requested_.store(true, std::memory_order_release);
        DWORD tid = 0;
        {
          std::lock_guard lock {thread_mutex_};
          tid = thread_tid_;
        }
        if (tid != 0) {
          PostThreadMessageW(tid, WM_QUIT, 0, 0);
        }
        if (thread_.joinable()) {
          thread_.join();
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
        return true;
      }

      [[nodiscard]] std::string_view name() const override {
        return "windows"sv;
      }

    private:
      static win_focus_backend_t *&active_instance() {
        static thread_local win_focus_backend_t *instance = nullptr;
        return instance;
      }

      static void CALLBACK on_foreground(
        HWINEVENTHOOK,
        DWORD event,
        HWND hwnd,
        LONG id_object,
        LONG id_child,
        DWORD,
        DWORD
      ) {
        if (event != EVENT_SYSTEM_FOREGROUND || id_object != OBJID_WINDOW || id_child != CHILDID_SELF) {
          return;
        }
        if (auto *self = active_instance(); self && !self->stop_requested_.load(std::memory_order_acquire)) {
          self->classify_hwnd(hwnd);
        }
      }

      void run() {
        MSG dummy {};
        PeekMessageW(&dummy, nullptr, WM_USER, WM_USER, PM_NOREMOVE);
        {
          std::lock_guard lock {thread_mutex_};
          thread_tid_ = GetCurrentThreadId();
          thread_ready_ = true;
        }
        thread_cv_.notify_all();

        if (stop_requested_.load(std::memory_order_acquire)) {
          return;
        }

        active_instance() = this;
        HWINEVENTHOOK hook = SetWinEventHook(
          EVENT_SYSTEM_FOREGROUND,
          EVENT_SYSTEM_FOREGROUND,
          nullptr,
          &win_focus_backend_t::on_foreground,
          0,
          0,
          WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
        );

        classify_hwnd(GetForegroundWindow());

        MSG msg {};
        while (!stop_requested_.load(std::memory_order_acquire) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
          TranslateMessage(&msg);
          DispatchMessageW(&msg);
        }

        if (hook) {
          UnhookWinEvent(hook);
        }
        active_instance() = nullptr;
      }

      void classify_hwnd(HWND hwnd) {
        if (!hwnd) {
          update_kind(kind_e::normal);
          return;
        }
        std::string exe_base;
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid != 0) {
          HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
          if (proc) {
            wchar_t path_buf[MAX_PATH * 2] {};
            DWORD len = static_cast<DWORD>(std::size(path_buf));
            if (QueryFullProcessImageNameW(proc, 0, path_buf, &len) && len > 0) {
              const std::wstring_view full {path_buf, len};
              const auto slash = full.find_last_of(L"\\/");
              const std::wstring_view base = (slash == std::wstring_view::npos) ? full : full.substr(slash + 1);
              exe_base = utf_utils::to_utf8(std::wstring {base});
            }
            CloseHandle(proc);
          }
        }

        // Privacy invariant: read ONLY class name (for elevated terminal fallback), never window title.
        std::string class_name;
        wchar_t class_buf[128] {};
        const int class_len = GetClassNameW(hwnd, class_buf, static_cast<int>(std::size(class_buf)));
        if (class_len > 0) {
          class_name = utf_utils::to_utf8(std::wstring {class_buf, static_cast<std::size_t>(class_len)});
        }

        const kind_e next = is_windows_terminal_exe(exe_base, class_name) ? kind_e::terminal : kind_e::normal;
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
      std::mutex thread_mutex_;
      std::condition_variable thread_cv_;
      bool thread_ready_ = false;
      DWORD thread_tid_ = 0;
      std::thread thread_;
      mutable std::mutex cb_mutex_;
      std::function<void(kind_e)> on_change_;
    };
  }  // namespace

  std::unique_ptr<backend_t> make_backend() {
    return std::make_unique<win_focus_backend_t>();
  }
}  // namespace sds::focus_context
