/** @file src/platform/linux/private_input_reconnect.h
 *  @brief Shared socket liveness and reconnect-throttling helpers for private Linux virtual input sessions.
 */
#pragma once

#include <cerrno>
#include <chrono>
#include <poll.h>

namespace platf::private_input {
  /**
   * @brief Non-blocking check that an open Wayland or X11 socket descriptor is still connected.
   *
   * @param fd Socket file descriptor, or `-1` if closed.
   * @return True when `fd >= 0` and `poll()` reports no error/hangup condition.
   */
  inline bool socket_fd_is_alive(int fd) {
    if (fd < 0) {
      return false;
    }
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN;
    int pr = 0;
    do {
      pr = ::poll(&pfd, 1, 0);
    } while (pr < 0 && errno == EINTR);
    if (pr < 0) {
      return false;
    }
    return pr == 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) == 0;
  }

  /**
   * @brief Rate-limits failed reconnect attempts while allowing immediate recovery on new sessions.
   */
  class reconnect_throttle_t {
  public:
    /**
     * @brief Construct a reconnect throttle with the given cooldown between failed attempts.
     *
     * @param cooldown Minimum interval between consecutive failed reconnect attempts.
     */
    explicit reconnect_throttle_t(std::chrono::milliseconds cooldown = std::chrono::milliseconds(250)):
        cooldown_(cooldown) {}

    /**
     * @brief Report whether a reconnect attempt is currently permitted.
     *
     * @param bypass_cooldown True to ignore the cooldown (e.g., on new client connection).
     * @return True if an attempt may proceed now.
     */
    bool allow_attempt(bool bypass_cooldown = false) const {
      if (bypass_cooldown || !has_failed_attempt_) {
        return true;
      }
      return (std::chrono::steady_clock::now() - last_failed_attempt_) >= cooldown_;
    }

    /** @brief Clear any pending backoff after a successful connection. */
    void record_success() {
      has_failed_attempt_ = false;
    }

    /** @brief Record a failed connection attempt to arm the cooldown window. */
    void record_failure() {
      has_failed_attempt_ = true;
      last_failed_attempt_ = std::chrono::steady_clock::now();
    }

  private:
    std::chrono::milliseconds cooldown_;  ///< Minimum delay after a failed attempt.
    bool has_failed_attempt_ = false;  ///< Whether a previous reconnect attempt failed.
    std::chrono::steady_clock::time_point last_failed_attempt_ {};  ///< Timestamp of last failed attempt.
  };
}  // namespace platf::private_input
