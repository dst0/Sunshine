/**
 * @file src/platform/linux/clipboard_wayland.cpp
 * @brief Wayland wlr-data-control clipboard backend for the shared clipboard.
 */

#include "clipboard_linux.h"
#include "src/logging.h"
#include "src/sds/clipboard_backend_util.h"
#include "src/sds/file_clipboard.h"
#include "wlr-data-control-unstable-v1.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>
#include <wayland-client.h>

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

  namespace {
    using steady = std::chrono::steady_clock;
    constexpr auto write_wait = 3s;
    constexpr auto lazy_pull_wait = 120s;
    constexpr auto initial_reconnect_backoff = 250ms;
    constexpr auto max_reconnect_backoff = 1000ms;
    constexpr int max_outgoing_transfers = 8;

    constexpr std::string_view mime_text_utf8 = "text/plain;charset=utf-8";
    constexpr std::string_view mime_text_plain = "text/plain";
    constexpr std::string_view mime_utf8_string = "UTF8_STRING";
    constexpr std::string_view mime_image_png = "image/png";
    constexpr std::string_view mime_gnome_files = "x-special/gnome-copied-files";
    constexpr std::string_view mime_uri_list = "text/uri-list";
    constexpr std::string_view mime_marker_prefix = "application/x-sds-own-";

    struct pending_send_t {
      std::string mime;
      int fd = -1;
      steady::time_point deadline {};
    };

    struct offer_state_t {
      zwlr_data_control_offer_v1 *proxy = nullptr;
      std::vector<std::string> mimes;
    };

    struct task_t {
      std::function<void()> run;
      std::function<void()> cancel;
    };

    class wl_backend_t final: public backend_t {
    public:
      ~wl_backend_t() override {
        stop();
      }

      int start(std::function<void()> on_change) override {
        stop();
        const auto *wl_disp = std::getenv("WAYLAND_DISPLAY");
        if (!wl_disp || *wl_disp == '\0') {
          return -1;
        }
        {
          std::lock_guard lock(queue_mutex_);
          wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
          if (wake_fd_ < 0) {
            return -1;
          }
        }
        notifier_.start(std::move(on_change));

        std::promise<bool> ready;
        auto fut = ready.get_future();
        {
          std::lock_guard lock(queue_mutex_);
          running_.store(true, std::memory_order_release);
        }
        thread_ = std::thread([this, disp = std::string {wl_disp}, &ready]() {
          run_loop(disp, ready);
        });
        if (!fut.get()) {
          stop();
          return -1;
        }
        return 0;
      }

      void stop() override {
        {
          std::lock_guard lock(queue_mutex_);
          if (running_.exchange(false, std::memory_order_acq_rel)) {
            wake();
          }
        }
        if (thread_.joinable()) {
          thread_.join();
        }
        notifier_.stop();
        cancel_pending_tasks(true);
        {
          std::lock_guard lock(queue_mutex_);
          if (wake_fd_ >= 0) {
            ::close(wake_fd_);
            wake_fd_ = -1;
          }
        }
      }

      std::optional<item_t> read(const limits_t &limits, std::chrono::milliseconds timeout) override {
        const auto deadline = steady::now() + timeout;

        struct pipe_plan_t {
          bool from_owned = false;
          item_t owned_item;
          std::string text_mime;
          int text_fd = -1;
          std::string png_mime;
          int png_fd = -1;
          std::string file_mime;
          int file_fd = -1;

          pipe_plan_t() = default;
          pipe_plan_t(const pipe_plan_t &) = delete;
          pipe_plan_t &operator=(const pipe_plan_t &) = delete;

          pipe_plan_t(pipe_plan_t &&other) noexcept:
              from_owned {other.from_owned},
              owned_item {std::move(other.owned_item)},
              text_mime {std::move(other.text_mime)},
              text_fd {std::exchange(other.text_fd, -1)},
              png_mime {std::move(other.png_mime)},
              png_fd {std::exchange(other.png_fd, -1)},
              file_mime {std::move(other.file_mime)},
              file_fd {std::exchange(other.file_fd, -1)} {}

          pipe_plan_t &operator=(pipe_plan_t &&other) noexcept {
            if (this != &other) {
              close_fds();
              from_owned = other.from_owned;
              owned_item = std::move(other.owned_item);
              text_mime = std::move(other.text_mime);
              text_fd = std::exchange(other.text_fd, -1);
              png_mime = std::move(other.png_mime);
              png_fd = std::exchange(other.png_fd, -1);
              file_mime = std::move(other.file_mime);
              file_fd = std::exchange(other.file_fd, -1);
            }
            return *this;
          }

          ~pipe_plan_t() {
            close_fds();
          }

          void close_fds() noexcept {
            if (text_fd >= 0) {
              ::close(text_fd);
              text_fd = -1;
            }
            if (png_fd >= 0) {
              ::close(png_fd);
              png_fd = -1;
            }
            if (file_fd >= 0) {
              ::close(file_fd);
              file_fd = -1;
            }
          }
        };

        auto plan_promise = std::make_shared<std::promise<pipe_plan_t>>();
        auto plan_future = plan_promise->get_future();
        const bool posted = post({
          [this, limits, plan_promise]() {
            pipe_plan_t plan;
            if (owning_ && owned_) {
              plan.from_owned = true;
              plan.owned_item = read_owned_item(owned_->item, limits);
              plan_promise->set_value(std::move(plan));
              return;
            }
            if (!current_offer_ || !display_) {
              plan_promise->set_value(std::move(plan));
              return;
            }

            auto open_receive = [&](std::string_view mime, std::string &out_mime, int &out_fd) {
              int fds[2] = {-1, -1};
              if (::pipe2(fds, O_CLOEXEC) != 0) {
                return;
              }
              out_mime.assign(mime);
              zwlr_data_control_offer_v1_receive(current_offer_->proxy, out_mime.c_str(), fds[1]);
              ::close(fds[1]);
              out_fd = fds[0];
            };

            const auto sel = select_read_mimes(current_offer_->mimes, limits);
            if (sel.file_mime) {
              open_receive(*sel.file_mime, plan.file_mime, plan.file_fd);
            }
            if (sel.text_mime) {
              open_receive(*sel.text_mime, plan.text_mime, plan.text_fd);
            }
            if (sel.png_mime) {
              open_receive(*sel.png_mime, plan.png_mime, plan.png_fd);
            }
            wl_display_flush(display_);
            plan_promise->set_value(std::move(plan));
          },
          [plan_promise]() {
            plan_promise->set_value(pipe_plan_t {});
          },
        });

        if (!posted || plan_future.wait_until(deadline) != std::future_status::ready) {
          return std::nullopt;
        }
        auto plan = plan_future.get();

        if (plan.from_owned) {
          plan.close_fds();
          return plan.owned_item.empty() ? std::nullopt : std::optional {std::move(plan.owned_item)};
        }

        item_t out;
        if (plan.file_fd >= 0) {
          const auto res = fdio::read_capped(plan.file_fd, file_clipboard::offer_max, deadline);
          ::close(plan.file_fd);
          plan.file_fd = -1;
          if (res.status == fdio::status_e::ok) {
            std::string raw(reinterpret_cast<const char *>(res.data.data()), res.data.size());
            auto normalized = util::mime_equal(plan.file_mime, mime_uri_list) ? helpers::normalize_uri_list_offer(raw) : std::move(raw);
            if (!normalized.empty()) {
              out.file_offer = std::move(normalized);
            }
          }
        }
        if (plan.text_fd >= 0) {
          const auto res = fdio::read_capped(plan.text_fd, limits.text_max, deadline);
          ::close(plan.text_fd);
          plan.text_fd = -1;
          if (res.status == fdio::status_e::ok) {
            std::string_view raw(reinterpret_cast<const char *>(res.data.data()), res.data.size());
            if (auto text = util::sanitize_text(raw)) {
              out.text = std::move(text);
            }
          }
        }
        if (plan.png_fd >= 0) {
          const auto res = fdio::read_capped(plan.png_fd, limits.image_max, deadline);
          ::close(plan.png_fd);
          plan.png_fd = -1;
          if (res.status == fdio::status_e::ok && util::png_header_sane(res.data)) {
            out.png = res.data;
          }
        }
        plan.close_fds();
        util::apply_limits(out, limits);
        return out.empty() ? std::nullopt : std::optional {std::move(out)};
      }

      int write(const item_t &item) override {
        auto result = std::make_shared<std::promise<int>>();
        auto fut = result->get_future();
        auto owned = std::make_shared<owned_t>();
        owned->item = item;
        owned->item.file_offer.reset();
        const bool posted = post({
          [this, result, owned = std::move(owned)]() mutable {
            result->set_value(take_ownership(std::move(owned)));
          },
          [result]() {
            result->set_value(-1);
          },
        });
        if (!posted || fut.wait_for(write_wait) != std::future_status::ready) {
          return -1;
        }
        return fut.get();
      }

      [[nodiscard]] bool supports_file_clipboard() const override {
        return true;
      }

      std::optional<std::uint64_t> file_clipboard_generation() override {
        auto res = std::make_shared<std::promise<std::optional<std::uint64_t>>>();
        auto fut = res->get_future();
        const bool posted = post({
          [this, res]() {
            res->set_value(generation_);
          },
          [res]() {
            res->set_value(std::nullopt);
          },
        });
        if (!posted || fut.wait_for(write_wait) != std::future_status::ready) {
          return std::nullopt;
        }
        return fut.get();
      }

      std::optional<std::uint64_t> publish_file_clipboard(
        std::uint64_t expected,
        std::string offer,
        std::function<bool()> allowed
      ) override {
        if (!offer.starts_with("copy\n") || offer.size() > file_clipboard::offer_max) {
          return std::nullopt;
        }
        const auto deadline = steady::now() + write_wait;
        auto owned = std::make_shared<owned_t>();
        owned->uri_list = helpers::derive_uri_list(offer);
        owned->item.file_offer = std::move(offer);
        auto res = std::make_shared<std::promise<std::optional<std::uint64_t>>>();
        auto fut = res->get_future();
        const bool posted = post({
          [this, expected, owned = std::move(owned), allowed = std::move(allowed), deadline, res]() mutable {
            if (generation_ != expected || steady::now() >= deadline || !allowed() || take_ownership(std::move(owned)) != 0) {
              res->set_value(std::nullopt);
              return;
            }
            res->set_value(generation_);
          },
          [res]() {
            res->set_value(std::nullopt);
          },
        });
        if (!posted || fut.wait_until(deadline) != std::future_status::ready) {
          return std::nullopt;
        }
        return fut.get();
      }

      void retire_file_clipboard(std::uint64_t generation) override {
        auto done = std::make_shared<std::promise<void>>();
        auto fut = done->get_future();
        if (post({
              [this, generation, done]() {
                if (should_retire_owned_clipboard(generation, owning_, owned_, source_ != nullptr, active_source_marker_, own_tracker_)) {
                  take_ownership(std::make_shared<owned_t>());
                }
                done->set_value();
              },
              [done]() {
                done->set_value();
              },
            })) {
          fut.wait_for(write_wait);
        }
      }

      std::optional<std::uint64_t> publish_lazy_offer(
        std::uint64_t expected,
        std::string offer_id,
        std::string kind,
        lazy_pull_callback_t on_pull
      ) override {
        if (offer_id.empty() || (kind != "files" && kind != "image")) {
          return std::nullopt;
        }
        const auto deadline = steady::now() + write_wait;
        auto owned = std::make_shared<owned_t>();
        auto lazy = std::make_shared<lazy_state_t>();
        lazy->offer_id = std::move(offer_id);
        lazy->kind = std::move(kind);
        lazy->on_pull = std::move(on_pull);
        owned->lazy = std::move(lazy);
        auto res = std::make_shared<std::promise<std::optional<std::uint64_t>>>();
        auto fut = res->get_future();
        const bool posted = post({
          [this, expected, owned = std::move(owned), deadline, res]() mutable {
            if (generation_ != expected || steady::now() >= deadline || take_ownership(std::move(owned)) != 0) {
              res->set_value(std::nullopt);
              return;
            }
            res->set_value(generation_);
          },
          [res]() {
            res->set_value(std::nullopt);
          },
        });
        if (!posted || fut.wait_until(deadline) != std::future_status::ready) {
          return std::nullopt;
        }
        return fut.get();
      }

      void complete_lazy_offer(
        std::string_view offer_id,
        std::string native_offer,
        std::string staged_image_path,
        std::function<bool()> allowed
      ) override {
        const std::string id {offer_id};
        auto done = std::make_shared<std::promise<void>>();
        auto fut = done->get_future();
        if (post({
              [this, id, native_offer = std::move(native_offer), staged_image_path = std::move(staged_image_path), allowed = std::move(allowed), done]() mutable {
                const auto target = resolve_active_lazy_offer(id, owning_, owned_, source_ != nullptr, active_source_marker_, own_tracker_);
                if (target && !target->lazy->failed) {
                  if (!allowed || allowed()) {
                    auto updated = std::make_shared<owned_t>();
                    updated->generation = target->generation;
                    updated->lazy = target->lazy;
                    updated->marker_mime = target->marker_mime;
                    if (updated->lazy->kind == "files") {
                      if (!native_offer.starts_with("copy\n")) {
                        target->lazy->failed = true;
                        own_tracker_.update_own_offer(target->marker_mime, nullptr);
                        reject_pending_lazy_sends();
                        done->set_value();
                        return;
                      }
                      updated->uri_list = helpers::derive_uri_list(native_offer);
                      updated->item.file_offer = std::move(native_offer);
                    } else if (updated->lazy->kind == "image") {
                      int fd = -1;
                      std::size_t img_size = 0;
                      if (!helpers::open_verified_staged_image(staged_image_path, fd, img_size)) {
                        target->lazy->failed = true;
                        own_tracker_.update_own_offer(target->marker_mime, nullptr);
                        reject_pending_lazy_sends();
                        done->set_value();
                        return;
                      }
                      updated->image_fd = fd;
                      updated->image_size = img_size;
                    }
                    updated->lazy->allowed = std::move(allowed);
                    updated->lazy->ready = true;
                    own_tracker_.update_own_offer(updated->marker_mime, updated);
                    if (owning_ && owned_ == target) {
                      owned_ = std::move(updated);
                      flush_pending_lazy_sends();
                    }
                  } else {
                    target->lazy->failed = true;
                    own_tracker_.update_own_offer(target->marker_mime, nullptr);
                    reject_pending_lazy_sends();
                  }
                }
                done->set_value();
              },
              [done]() {
                done->set_value();
              },
            })) {
          fut.wait_for(write_wait);
        }
      }

      void fail_lazy_offer(std::string_view offer_id) override {
        const std::string id {offer_id};
        post({
          [this, id]() {
            if (const auto target = resolve_active_lazy_offer(id, owning_, owned_, source_ != nullptr, active_source_marker_, own_tracker_)) {
              target->lazy->failed = true;
              own_tracker_.update_own_offer(target->marker_mime, nullptr);
              reject_pending_lazy_sends();
              take_ownership(std::make_shared<owned_t>());
            }
          },
          []() {
          },
        });
      }

      [[nodiscard]] std::string_view name() const override {
        return "wayland"sv;
      }

    private:
      friend bool ::sds::clipboard::wl::test_concurrent_post_and_stop(int iterations);

      bool post(task_t task) {
        {
          std::lock_guard lock(queue_mutex_);
          if (!running_.load(std::memory_order_acquire)) {
            if (task.cancel) {
              task.cancel();
            }
            return false;
          }
          tasks_.push_back(std::move(task));
          wake();
        }
        return true;
      }

      void wake() const {
        if (wake_fd_ >= 0) {
          const std::uint64_t one = 1;
          [[maybe_unused]] const auto n = ::write(wake_fd_, &one, sizeof(one));
        }
      }

      void drain_wake() const {
        std::uint64_t val = 0;
        while (::read(wake_fd_, &val, sizeof(val)) > 0) {
        }
      }

      void cancel_pending_tasks(bool stop_accepting = false) {
        std::deque<task_t> remaining;
        {
          std::lock_guard lock(queue_mutex_);
          if (stop_accepting) {
            running_.store(false, std::memory_order_release);
          }
          remaining.swap(tasks_);
        }
        while (!remaining.empty()) {
          auto t = std::move(remaining.front());
          remaining.pop_front();
          if (t.cancel) {
            t.cancel();
          }
        }
      }

      bool connect_wl(const std::string &disp_name) {
        cleanup_wl();
        session_lost_ = false;

        display_ = wl_display_connect(disp_name.c_str());
        if (!display_) {
          return false;
        }

        static const wl_registry_listener reg_listener = {
          .global = [](void *data, wl_registry *reg, std::uint32_t name, const char *iface, std::uint32_t ver) {
            auto *self = static_cast<wl_backend_t *>(data);
            const std::string_view iface_sv {iface};
            if (iface_sv == wl_seat_interface.name && !self->seat_) {
              self->seat_ = static_cast<wl_seat *>(wl_registry_bind(reg, name, &wl_seat_interface, 1u));
            } else if (iface_sv == zwlr_data_control_manager_v1_interface.name && !self->mgr_) {
              self->mgr_ = static_cast<zwlr_data_control_manager_v1 *>(
                wl_registry_bind(reg, name, &zwlr_data_control_manager_v1_interface, std::min(ver, 2u))
              );
            }
          },
          .global_remove = [](void *, wl_registry *, std::uint32_t) {
          },
        };

        registry_ = wl_display_get_registry(display_);
        if (!registry_) {
          cleanup_wl();
          return false;
        }
        wl_registry_add_listener(registry_, &reg_listener, this);
        if (wl_display_roundtrip(display_) < 0 || !seat_ || !mgr_) {
          cleanup_wl();
          return false;
        }

        device_ = zwlr_data_control_manager_v1_get_data_device(mgr_, seat_);
        if (!device_) {
          cleanup_wl();
          return false;
        }

        static const zwlr_data_control_device_v1_listener dev_listener = {
          .data_offer = [](void *data, zwlr_data_control_device_v1 *, zwlr_data_control_offer_v1 *offer) {
            static_cast<wl_backend_t *>(data)->on_data_offer(offer);
          },
          .selection = [](void *data, zwlr_data_control_device_v1 *, zwlr_data_control_offer_v1 *offer) {
            static_cast<wl_backend_t *>(data)->on_selection(offer);
          },
          .finished = [](void *data, zwlr_data_control_device_v1 *) {
            static_cast<wl_backend_t *>(data)->session_lost_ = true;
          },
          .primary_selection = [](void *data, zwlr_data_control_device_v1 *, zwlr_data_control_offer_v1 *offer) {
            static_cast<wl_backend_t *>(data)->discard_offer(offer);
          },
        };

        zwlr_data_control_device_v1_add_listener(device_, &dev_listener, this);
        if (wl_display_roundtrip(display_) < 0 || session_lost_) {
          cleanup_wl();
          return false;
        }
        return true;
      }

      bool wait_for_reconnect_backoff(std::chrono::milliseconds backoff) {
        const auto retry_at = steady::now() + backoff;
        while (running_.load(std::memory_order_acquire)) {
          const auto now = steady::now();
          if (now >= retry_at) {
            return true;
          }
          const auto remaining_ms = static_cast<int>(
            std::min<std::chrono::milliseconds::rep>(
              std::chrono::ceil<std::chrono::milliseconds>(retry_at - now).count(),
              backoff.count()
            )
          );
          pollfd wake_pfd {wake_fd_, POLLIN, 0};
          const int rc = ::poll(&wake_pfd, 1, remaining_ms);
          if (rc < 0) {
            if (errno == EINTR) {
              continue;
            }
            return running_.load(std::memory_order_acquire);
          }
          if (wake_pfd.revents & POLLIN) {
            drain_wake();
            cancel_pending_tasks();
            if (!running_.load(std::memory_order_acquire)) {
              return false;
            }
          }
        }
        return false;
      }

      bool run_session_loop() {
        session_lost_ = false;
        while (running_.load(std::memory_order_acquire) && !session_lost_) {
          run_pending_tasks();
          reap_expired_lazy_sends();
          if (!running_.load(std::memory_order_acquire)) {
            return false;
          }
          if (session_lost_) {
            return true;
          }

          bool prepared = false;
          while (running_.load(std::memory_order_acquire) && !session_lost_) {
            if (wl_display_prepare_read(display_) == 0) {
              prepared = true;
              break;
            }
            if (wl_display_dispatch_pending(display_) < 0) {
              session_lost_ = true;
              return true;
            }
          }
          if (!prepared) {
            return session_lost_ && running_.load(std::memory_order_acquire);
          }
          if (!running_.load(std::memory_order_acquire)) {
            wl_display_cancel_read(display_);
            return false;
          }
          if (session_lost_) {
            wl_display_cancel_read(display_);
            return true;
          }

          bool want_pollout = false;
          if (wl_display_flush(display_) < 0) {
            if (errno != EAGAIN) {
              wl_display_cancel_read(display_);
              session_lost_ = true;
              return true;
            }
            want_pollout = true;
          }

          pollfd pfds[2] = {
            {wl_display_get_fd(display_), static_cast<short>(POLLIN | (want_pollout ? POLLOUT : 0)), 0},
            {wake_fd_, POLLIN, 0},
          };
          const int timeout_ms = next_poll_timeout_ms();
          if (::poll(pfds, 2, timeout_ms) < 0) {
            wl_display_cancel_read(display_);
            if (errno == EINTR) {
              continue;
            }
            session_lost_ = true;
            return true;
          }
          if (pfds[0].revents & POLLIN) {
            if (wl_display_read_events(display_) < 0) {
              session_lost_ = true;
              return true;
            }
            if (wl_display_dispatch_pending(display_) < 0) {
              session_lost_ = true;
              return true;
            }
            if (session_lost_) {
              return true;
            }
          } else {
            wl_display_cancel_read(display_);
          }
          if (pfds[1].revents & POLLIN) {
            drain_wake();
          }
          if (pfds[0].revents & (POLLERR | POLLHUP)) {
            session_lost_ = true;
            return true;
          }
        }
        return session_lost_ && running_.load(std::memory_order_acquire);
      }

      void run_loop(const std::string &disp_name, std::promise<bool> &ready) {
        if (!connect_wl(disp_name)) {
          cancel_pending_tasks(true);
          reject_pending_lazy_sends();
          cleanup_wl();
          ready.set_value(false);
          return;
        }
        ready.set_value(true);

        auto backoff = initial_reconnect_backoff;
        while (running_.load(std::memory_order_acquire)) {
          const bool session_lost = run_session_loop();
          if (!session_lost || !running_.load(std::memory_order_acquire)) {
            break;
          }

          BOOST_LOG(warning) << "[clipboard/wayland] Wayland connection lost; reconnecting"sv;
          cancel_pending_tasks();
          reject_pending_lazy_sends();
          cleanup_wl();

          while (running_.load(std::memory_order_acquire)) {
            if (!wait_for_reconnect_backoff(backoff)) {
              break;
            }
            if (connect_wl(disp_name)) {
              BOOST_LOG(info) << "[clipboard/wayland] Reconnected to Wayland display "sv << disp_name;
              backoff = initial_reconnect_backoff;
              break;
            }
            cancel_pending_tasks();
            backoff = next_reconnect_backoff(backoff);
          }
        }

        cancel_pending_tasks(true);
        reject_pending_lazy_sends();
        cleanup_wl();
      }

      void run_pending_tasks() {
        std::deque<task_t> batch;
        {
          std::lock_guard lock(queue_mutex_);
          batch.swap(tasks_);
        }
        while (!batch.empty()) {
          auto t = std::move(batch.front());
          batch.pop_front();
          if (t.run) {
            t.run();
          }
        }
      }

      void on_data_offer(zwlr_data_control_offer_v1 *offer) {
        if (!offer) {
          return;
        }
        auto st = std::make_unique<offer_state_t>();
        st->proxy = offer;
        static const zwlr_data_control_offer_v1_listener offer_listener = {
          .offer = [](void *data, zwlr_data_control_offer_v1 *, const char *mime) {
            if (mime && *mime) {
              static_cast<offer_state_t *>(data)->mimes.emplace_back(mime);
            }
          },
        };
        zwlr_data_control_offer_v1_add_listener(offer, &offer_listener, st.get());
        pending_offers_[offer] = std::move(st);
      }

      void discard_offer(zwlr_data_control_offer_v1 *offer) {
        if (!offer) {
          return;
        }
        pending_offers_.erase(offer);
        zwlr_data_control_offer_v1_destroy(offer);
      }

      void destroy_current_offer() {
        current_offer_.reset();
        if (current_offer_proxy_) {
          zwlr_data_control_offer_v1_destroy(current_offer_proxy_);
          current_offer_proxy_ = nullptr;
        }
      }

      void on_selection(zwlr_data_control_offer_v1 *offer) {
        if (!offer) {
          destroy_current_offer();
          if (own_tracker_.consume_null_selection()) {
            return;
          }
          generation_ = ++max_generation_;
          owning_ = false;
          owned_.reset();
          reject_pending_lazy_sends();
          return;
        }
        auto it = pending_offers_.find(offer);
        if (it == pending_offers_.end()) {
          zwlr_data_control_offer_v1_destroy(offer);
          return;
        }
        auto st = std::move(it->second);
        pending_offers_.erase(it);

        const std::string_view active_marker = (owning_ && owned_) ? std::string_view {owned_->marker_mime} : std::string_view {};
        auto matched_owned = own_tracker_.consume_own_offer(st->mimes, active_marker);
        if (matched_owned) {
          switch (classify_own_selection_echo(owning_, source_ != nullptr, active_source_marker_, *matched_owned)) {
            case own_echo_action_e::restore_owned:
              destroy_current_offer();
              current_offer_proxy_ = st->proxy;
              current_offer_ = std::move(st);
              owning_ = true;
              owned_ = std::move(*matched_owned);
              if (owned_->generation != 0) {
                generation_ = owned_->generation;
              }
              return;
            case own_echo_action_e::keep_active:
              destroy_current_offer();
              current_offer_proxy_ = st->proxy;
              current_offer_ = std::move(st);
              return;
            case own_echo_action_e::discard_superseded:
              if (st->proxy) {
                zwlr_data_control_offer_v1_destroy(st->proxy);
              }
              return;
          }
        }

        destroy_current_offer();
        current_offer_proxy_ = st->proxy;
        current_offer_ = std::move(st);

        generation_ = ++max_generation_;
        owning_ = false;
        owned_.reset();
        reject_pending_lazy_sends();

        const bool relevant = std::ranges::any_of(current_offer_->mimes, [](const std::string &m) {
          return util::mime_equal(m, mime_text_utf8) ||
                 util::mime_equal(m, mime_text_plain) ||
                 util::mime_equal(m, mime_utf8_string) ||
                 util::mime_equal(m, mime_image_png) ||
                 util::mime_equal(m, mime_gnome_files) ||
                 util::mime_equal(m, mime_uri_list);
        });
        if (relevant) {
          notifier_.notify();
        }
      }

      int take_ownership(std::shared_ptr<owned_t> next) {
        if (!mgr_ || !device_) {
          return -1;
        }
        reject_pending_lazy_sends();
        generation_ = ++max_generation_;
        next->generation = generation_;
        next->marker_mime = std::string {mime_marker_prefix} + std::to_string(generation_);

        if (next->item.empty() && !next->lazy) {
          const bool had_selection = owning_ || source_ != nullptr || current_offer_ != nullptr;
          if (source_) {
            zwlr_data_control_source_v1_destroy(source_);
            source_ = nullptr;
          }
          active_source_marker_.clear();
          if (own_tracker_.record_null_clear_if_needed(had_selection)) {
            zwlr_data_control_device_v1_set_selection(device_, nullptr);
            wl_display_flush(display_);
          }
          owned_.reset();
          owning_ = false;
          return 0;
        }

        auto *new_src = zwlr_data_control_manager_v1_create_data_source(mgr_);
        if (!new_src) {
          return -1;
        }

        static const zwlr_data_control_source_v1_listener src_listener = {
          .send = [](void *data, zwlr_data_control_source_v1 *src, const char *mime, int32_t fd) {
            static_cast<wl_backend_t *>(data)->on_source_send(src, mime ? mime : "", fd);
          },
          .cancelled = [](void *data, zwlr_data_control_source_v1 *src) {
            static_cast<wl_backend_t *>(data)->on_source_cancelled(src);
          },
        };
        zwlr_data_control_source_v1_add_listener(new_src, &src_listener, this);

        zwlr_data_control_source_v1_offer(new_src, next->marker_mime.c_str());
        if (next->lazy) {
          if (next->lazy->kind == "files") {
            zwlr_data_control_source_v1_offer(new_src, mime_gnome_files.data());
            zwlr_data_control_source_v1_offer(new_src, mime_uri_list.data());
          } else if (next->lazy->kind == "image") {
            zwlr_data_control_source_v1_offer(new_src, mime_image_png.data());
          }
        } else {
          if (next->item.text) {
            zwlr_data_control_source_v1_offer(new_src, mime_text_utf8.data());
            zwlr_data_control_source_v1_offer(new_src, mime_utf8_string.data());
            zwlr_data_control_source_v1_offer(new_src, mime_text_plain.data());
          }
          if (next->item.png) {
            zwlr_data_control_source_v1_offer(new_src, mime_image_png.data());
          }
          if (next->item.file_offer) {
            zwlr_data_control_source_v1_offer(new_src, mime_gnome_files.data());
            zwlr_data_control_source_v1_offer(new_src, mime_uri_list.data());
          }
        }

        own_tracker_.record_own_write(next->marker_mime, next);
        zwlr_data_control_device_v1_set_selection(device_, new_src);
        wl_display_flush(display_);

        if (source_) {
          zwlr_data_control_source_v1_destroy(source_);
        }
        source_ = new_src;
        active_source_marker_ = next->marker_mime;
        owned_ = std::move(next);
        owning_ = true;
        return 0;
      }

      void on_source_cancelled(zwlr_data_control_source_v1 *src) {
        if (src == source_) {
          zwlr_data_control_source_v1_destroy(source_);
          source_ = nullptr;
          active_source_marker_.clear();
          owning_ = false;
          owned_.reset();
          reject_pending_lazy_sends();
        } else {
          zwlr_data_control_source_v1_destroy(src);
        }
      }

      void on_source_send(zwlr_data_control_source_v1 *src, std::string mime, int fd) {
        if (fd < 0) {
          return;
        }
        if (src != source_ || !owning_ || !owned_) {
          ::close(fd);
          return;
        }
        if (owned_->lazy && !owned_->lazy->ready) {
          if (owned_->lazy->failed || pending_lazy_sends_.size() >= max_outgoing_transfers) {
            ::close(fd);
            return;
          }
          pending_lazy_sends_.push_back({mime, fd, steady::now() + lazy_pull_wait});
          if (!owned_->lazy->pull_requested && owned_->lazy->on_pull) {
            owned_->lazy->pull_requested = true;
            std::vector<std::string> targets;
            if (owned_->lazy->kind == "files") {
              targets = {std::string {mime_gnome_files}, std::string {mime_uri_list}};
            } else {
              targets = {std::string {mime_image_png}};
            }
            owned_->lazy->on_pull(owned_->lazy->offer_id, std::move(targets));
          }
          return;
        }
        serve_owned_send(owned_, mime, fd, steady::now() + write_wait);
      }

      void flush_pending_lazy_sends() {
        auto sends = std::move(pending_lazy_sends_);
        pending_lazy_sends_.clear();
        const auto now = steady::now();
        for (auto &s : sends) {
          if (!owned_ || !owned_->lazy || !owned_->lazy->ready || now >= s.deadline) {
            ::close(s.fd);
            continue;
          }
          serve_owned_send(owned_, s.mime, s.fd, now + write_wait);
        }
      }

      void reap_expired_lazy_sends() {
        if (pending_lazy_sends_.empty()) {
          return;
        }
        const auto now = steady::now();
        std::erase_if(pending_lazy_sends_, [now](const pending_send_t &s) {
          if (now >= s.deadline) {
            if (s.fd >= 0) {
              ::close(s.fd);
            }
            return true;
          }
          return false;
        });
      }

      int next_poll_timeout_ms() const {
        if (pending_lazy_sends_.empty()) {
          return -1;
        }
        const auto now = steady::now();
        auto earliest = pending_lazy_sends_.front().deadline;
        for (const auto &s : pending_lazy_sends_) {
          if (s.deadline < earliest) {
            earliest = s.deadline;
          }
        }
        if (earliest <= now) {
          return 0;
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(earliest - now).count();
        return static_cast<int>(std::clamp<std::chrono::milliseconds::rep>(ms, 1, 60000));
      }

      void reject_pending_lazy_sends() {
        for (auto &s : pending_lazy_sends_) {
          if (s.fd >= 0) {
            ::close(s.fd);
          }
        }
        pending_lazy_sends_.clear();
      }

      void serve_owned_send(const std::shared_ptr<const owned_t> &owned, std::string_view mime, int fd, steady::time_point deadline) {
        if (!owned || (owned->lazy && owned->lazy->allowed && !owned->lazy->allowed())) {
          ::close(fd);
          return;
        }

        std::shared_ptr<const std::vector<std::uint8_t>> bytes;
        if (util::mime_equal(mime, mime_text_utf8) || util::mime_equal(mime, mime_utf8_string) || util::mime_equal(mime, mime_text_plain)) {
          if (owned->item.text) {
            bytes = std::make_shared<std::vector<std::uint8_t>>(owned->item.text->begin(), owned->item.text->end());
          }
        } else if (util::mime_equal(mime, mime_image_png)) {
          if (owned->item.png) {
            bytes = std::make_shared<std::vector<std::uint8_t>>(owned->item.png->begin(), owned->item.png->end());
          } else if (owned->image_fd >= 0 && owned->image_size > 0) {
            spawn_fd_copy_writer(owned, fd, deadline);
            return;
          }
        } else if (util::mime_equal(mime, mime_gnome_files)) {
          if (owned->item.file_offer) {
            bytes = std::make_shared<std::vector<std::uint8_t>>(owned->item.file_offer->begin(), owned->item.file_offer->end());
          }
        } else if (util::mime_equal(mime, mime_uri_list)) {
          if (!owned->uri_list.empty()) {
            bytes = std::make_shared<std::vector<std::uint8_t>>(owned->uri_list.begin(), owned->uri_list.end());
          }
        }

        if (!bytes) {
          ::close(fd);
          return;
        }
        if (active_writers_->fetch_add(1, std::memory_order_acq_rel) >= max_outgoing_transfers) {
          active_writers_->fetch_sub(1, std::memory_order_acq_rel);
          ::close(fd);
          return;
        }
        std::thread([writers = active_writers_, bytes = std::move(bytes), fd, deadline]() {
          (void) fdio::write_all(fd, *bytes, deadline);
          ::close(fd);
          writers->fetch_sub(1, std::memory_order_acq_rel);
        }).detach();
      }

      void spawn_fd_copy_writer(const std::shared_ptr<const owned_t> &owned, int out_fd, steady::time_point deadline) {
        if (active_writers_->fetch_add(1, std::memory_order_acq_rel) >= max_outgoing_transfers) {
          active_writers_->fetch_sub(1, std::memory_order_acq_rel);
          ::close(out_fd);
          return;
        }
        std::thread([writers = active_writers_, owned, out_fd, deadline]() {
          std::array<std::uint8_t, 64 * 1024> buf {};
          std::size_t off = 0;
          while (off < owned->image_size) {
            const std::size_t to_read = std::min(buf.size(), owned->image_size - off);
            const ssize_t n = ::pread(owned->image_fd, buf.data(), to_read, static_cast<off_t>(off));
            if (n < 0 && errno == EINTR) {
              continue;
            }
            if (n <= 0) {
              break;
            }
            if (fdio::write_all(out_fd, std::span<const std::uint8_t>(buf.data(), static_cast<std::size_t>(n)), deadline) != fdio::status_e::ok) {
              break;
            }
            off += static_cast<std::size_t>(n);
          }
          ::close(out_fd);
          writers->fetch_sub(1, std::memory_order_acq_rel);
        }).detach();
      }

      void cleanup_wl() {
        current_offer_.reset();
        if (current_offer_proxy_) {
          zwlr_data_control_offer_v1_destroy(current_offer_proxy_);
          current_offer_proxy_ = nullptr;
        }
        for (auto &[proxy, _] : pending_offers_) {
          zwlr_data_control_offer_v1_destroy(proxy);
        }
        pending_offers_.clear();
        if (source_) {
          zwlr_data_control_source_v1_destroy(source_);
          source_ = nullptr;
        }
        if (device_) {
          zwlr_data_control_device_v1_destroy(device_);
          device_ = nullptr;
        }
        if (mgr_) {
          zwlr_data_control_manager_v1_destroy(mgr_);
          mgr_ = nullptr;
        }
        if (seat_) {
          wl_seat_destroy(seat_);
          seat_ = nullptr;
        }
        if (registry_) {
          wl_registry_destroy(registry_);
          registry_ = nullptr;
        }
        if (display_) {
          wl_display_disconnect(display_);
          display_ = nullptr;
        }
        owning_ = false;
        owned_.reset();
        active_source_marker_.clear();
        own_tracker_ = {};
      }

      std::atomic<bool> running_ {false};
      std::shared_ptr<std::atomic<int>> active_writers_ = std::make_shared<std::atomic<int>>(0);
      int wake_fd_ = -1;
      std::thread thread_;
      std::mutex queue_mutex_;
      std::deque<task_t> tasks_;
      util::change_notifier_t notifier_;

      wl_display *display_ = nullptr;
      wl_registry *registry_ = nullptr;
      wl_seat *seat_ = nullptr;
      zwlr_data_control_manager_v1 *mgr_ = nullptr;
      zwlr_data_control_device_v1 *device_ = nullptr;
      zwlr_data_control_source_v1 *source_ = nullptr;
      bool session_lost_ = false;

      std::map<zwlr_data_control_offer_v1 *, std::unique_ptr<offer_state_t>> pending_offers_;
      std::unique_ptr<offer_state_t> current_offer_;
      zwlr_data_control_offer_v1 *current_offer_proxy_ = nullptr;

      std::uint64_t generation_ = 1;
      std::uint64_t max_generation_ = 1;
      bool owning_ = false;
      std::shared_ptr<const owned_t> owned_;
      std::string active_source_marker_;
      own_selection_tracker_t own_tracker_;
      std::vector<pending_send_t> pending_lazy_sends_;
    };
  }  // namespace

  owned_t::~owned_t() {
    if (image_fd >= 0) {
      ::close(image_fd);
    }
  }

  void own_selection_tracker_t::record_null_clear() {
    ++pending_null_clears;
  }

  bool own_selection_tracker_t::record_null_clear_if_needed(bool has_selection) {
    if (!has_selection) {
      return false;
    }
    record_null_clear();
    return true;
  }

  void own_selection_tracker_t::record_own_write(std::string marker_mime, std::shared_ptr<owned_t> owned) {
    if (marker_mime.empty()) {
      return;
    }
    while (pending_own_markers.size() >= max_pending_markers) {
      pending_own_markers.pop_front();
    }
    pending_own_markers.emplace_back(std::move(marker_mime), std::move(owned));
  }

  std::shared_ptr<owned_t> own_selection_tracker_t::find_own_offer(std::string_view marker_mime) const {
    if (marker_mime.empty()) {
      return nullptr;
    }
    for (const auto &entry : pending_own_markers) {
      if (entry.first == marker_mime) {
        return entry.second;
      }
    }
    return nullptr;
  }

  void own_selection_tracker_t::update_own_offer(std::string_view marker_mime, std::shared_ptr<owned_t> updated) {
    if (marker_mime.empty()) {
      return;
    }
    for (auto &entry : pending_own_markers) {
      if (entry.first == marker_mime) {
        entry.second = std::move(updated);
        break;
      }
    }
  }

  bool own_selection_tracker_t::consume_null_selection() {
    if (pending_null_clears == 0) {
      return false;
    }
    --pending_null_clears;
    return true;
  }

  std::optional<std::shared_ptr<owned_t>> own_selection_tracker_t::consume_own_offer(
    const std::vector<std::string> &mimes,
    std::string_view active_marker
  ) {
    for (auto it = pending_own_markers.begin(); it != pending_own_markers.end(); ++it) {
      if (std::ranges::any_of(mimes, [&](const std::string &m) {
            return m == it->first;
          })) {
        auto matched = std::move(it->second);
        pending_own_markers.erase(pending_own_markers.begin(), std::next(it));
        return matched;
      }
    }
    if (!active_marker.empty() && std::ranges::any_of(mimes, [&](const std::string &m) {
          return m == active_marker;
        })) {
      return std::shared_ptr<owned_t> {};
    }
    return std::nullopt;
  }

  own_echo_action_e classify_own_selection_echo(
    bool owning,
    bool has_source,
    std::string_view active_source_marker,
    const std::shared_ptr<owned_t> &matched_owned
  ) {
    if (!has_source || active_source_marker.empty()) {
      return own_echo_action_e::discard_superseded;
    }
    if (owning) {
      if (matched_owned == nullptr || matched_owned->marker_mime == active_source_marker) {
        return own_echo_action_e::keep_active;
      }
      return own_echo_action_e::discard_superseded;
    }
    if (
      matched_owned != nullptr &&
      matched_owned->marker_mime == active_source_marker &&
      (!matched_owned->lazy || !matched_owned->lazy->failed)
    ) {
      return own_echo_action_e::restore_owned;
    }
    return own_echo_action_e::discard_superseded;
  }

  bool should_restore_own_selection(
    bool owning,
    bool has_source,
    std::string_view active_source_marker,
    const std::shared_ptr<owned_t> &matched_owned
  ) {
    return classify_own_selection_echo(owning, has_source, active_source_marker, matched_owned) == own_echo_action_e::restore_owned;
  }

  std::shared_ptr<const owned_t> resolve_active_lazy_offer(
    std::string_view offer_id,
    bool owning,
    const std::shared_ptr<const owned_t> &owned,
    bool has_source,
    std::string_view active_source_marker,
    const own_selection_tracker_t &tracker
  ) {
    if (offer_id.empty()) {
      return nullptr;
    }
    if (owning && owned && owned->lazy && owned->lazy->offer_id == offer_id) {
      return owned;
    }
    if (!owning && has_source && !active_source_marker.empty()) {
      if (auto pending = tracker.find_own_offer(active_source_marker); pending && pending->lazy && pending->lazy->offer_id == offer_id) {
        return pending;
      }
    }
    return nullptr;
  }

  bool should_retire_owned_clipboard(
    std::uint64_t target_generation,
    bool owning,
    const std::shared_ptr<const owned_t> &owned,
    bool has_source,
    std::string_view active_source_marker,
    const own_selection_tracker_t &tracker
  ) {
    if (target_generation == 0) {
      return false;
    }
    if (owning && owned && owned->generation == target_generation && (owned->item.file_offer || owned->lazy)) {
      return true;
    }
    if (!owning && has_source && !active_source_marker.empty()) {
      if (auto pending = tracker.find_own_offer(active_source_marker); pending && pending->generation == target_generation && (pending->item.file_offer || pending->lazy)) {
        return true;
      }
    }
    return false;
  }

  std::chrono::milliseconds next_reconnect_backoff(std::chrono::milliseconds current) {
    if (current <= std::chrono::milliseconds {0}) {
      return initial_reconnect_backoff;
    }
    if (current >= max_reconnect_backoff) {
      return max_reconnect_backoff;
    }
    return std::clamp(current * 2, initial_reconnect_backoff, max_reconnect_backoff);
  }

  bool test_concurrent_post_and_stop(int iterations) {
    for (int iter = 0; iter < iterations; ++iter) {
      wl_backend_t backend;
      {
        std::lock_guard lock(backend.queue_mutex_);
        backend.wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (backend.wake_fd_ < 0) {
          return false;
        }
        backend.running_.store(true, std::memory_order_release);
      }

      backend.thread_ = std::thread([&backend]() {
        while (backend.running_.load(std::memory_order_acquire)) {
          backend.run_pending_tasks();
          pollfd wake_pfd {backend.wake_fd_, POLLIN, 0};
          if (::poll(&wake_pfd, 1, 50) > 0 && (wake_pfd.revents & POLLIN)) {
            backend.drain_wake();
          }
        }
      });

      std::atomic<bool> go {false};
      std::atomic<int> attempted {0};
      std::atomic<int> resolved {0};
      auto post_worker = [&]() {
        while (!go.load(std::memory_order_acquire)) {
          std::this_thread::yield();
        }
        for (int i = 0; i < 256; ++i) {
          attempted.fetch_add(1, std::memory_order_relaxed);
          backend.post({
            [&resolved]() {
              resolved.fetch_add(1, std::memory_order_relaxed);
            },
            [&resolved]() {
              resolved.fetch_add(1, std::memory_order_relaxed);
            },
          });
        }
      };

      std::thread poster_a(post_worker);
      std::thread poster_b(post_worker);
      go.store(true, std::memory_order_release);
      while (attempted.load(std::memory_order_relaxed) == 0) {
        std::this_thread::yield();
      }
      backend.stop();

      const int canary_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
      poster_a.join();
      poster_b.join();

      std::uint64_t stray = 0;
      const ssize_t n = canary_fd >= 0 ? ::read(canary_fd, &stray, sizeof(stray)) : -1;
      const int read_err = errno;
      if (canary_fd >= 0) {
        ::close(canary_fd);
      }
      if (canary_fd < 0 || n >= 0 || read_err != EAGAIN) {
        return false;
      }

      backend.stop();
      if (resolved.load(std::memory_order_relaxed) != attempted.load(std::memory_order_relaxed)) {
        return false;
      }
      {
        std::lock_guard lock(backend.queue_mutex_);
        if (backend.wake_fd_ != -1 || backend.running_.load(std::memory_order_acquire)) {
          return false;
        }
      }
      if (backend.post({
            [&resolved]() {
              resolved.fetch_add(1, std::memory_order_relaxed);
            },
            [&resolved]() {
              resolved.fetch_add(1, std::memory_order_relaxed);
            },
          })) {
        return false;
      }
      if (resolved.load(std::memory_order_relaxed) != attempted.load(std::memory_order_relaxed) + 1) {
        return false;
      }
    }
    return true;
  }

  read_selection_t select_read_mimes(const std::vector<std::string> &offered_mimes, const limits_t &limits) {
    read_selection_t sel;
    if (limits.file_offer) {
      if (auto m = util::pick_mime(offered_mimes, {mime_gnome_files, mime_uri_list})) {
        sel.file_mime = std::move(*m);
        return sel;
      }
      if (limits.text_max == 0 && limits.image_max == 0) {
        return sel;
      }
    }
    if (limits.text_max > 0) {
      sel.text_mime = util::pick_mime(offered_mimes, {mime_text_utf8, mime_utf8_string, mime_text_plain});
    }
    if (limits.image_max > 0) {
      sel.png_mime = util::pick_mime(offered_mimes, {mime_image_png});
    }
    return sel;
  }

  item_t read_owned_item(const item_t &owned_item, const limits_t &limits) {
    const bool files_only = limits.file_offer && limits.text_max == 0 && limits.image_max == 0;
    item_t item = files_only ? item_t {} : owned_item;
    // Never re-export a network file offer as a local copy or text.
    item.file_offer.reset();
    util::apply_limits(item, limits);
    return item;
  }

  std::unique_ptr<backend_t> make_backend() {
    return std::make_unique<wl_backend_t>();
  }
}  // namespace sds::clipboard::wl
