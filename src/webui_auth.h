/**
 * @file src/webui_auth.h
 * @brief Declarations for Web UI password hashing, Basic authentication and login rate limiting.
 */
#pragma once

// standard includes
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

// lib includes
#include <boost/asio/ip/address.hpp>

/**
 * @brief Web UI credential handling: password hashing, Basic authentication and login rate limiting.
 */
namespace webui_auth {
  /**
   * @brief PBKDF2-HMAC-SHA256 iterations used for newly stored passwords.
   * @details OWASP's 2023 recommendation for PBKDF2-HMAC-SHA256. Successful logins re-hash
   *          passwords stored with fewer iterations.
   */
  constexpr std::uint32_t PBKDF2_ITERATIONS = 600000;

  /**
   * @brief Largest iteration count accepted from a stored hash (bounds the cost of one login).
   */
  constexpr std::uint32_t PBKDF2_MAX_ITERATIONS = 10000000;

  /**
   * @brief Random salt size for newly stored passwords, in bytes.
   */
  constexpr std::size_t SALT_SIZE = 16;

  /**
   * @brief Derived key size, in bytes.
   */
  constexpr std::size_t HASH_SIZE = 32;

  /**
   * @brief Scheme identifier at the start of a stored PBKDF2 hash.
   */
  constexpr std::string_view PBKDF2_SCHEME = "pbkdf2-sha256";

  /**
   * @brief Longest Authorization header that is evaluated; longer headers are rejected.
   */
  constexpr std::size_t MAX_AUTHORIZATION_SIZE = 4096;

  /**
   * @brief Username the Web UI sends on purpose to make the browser forget its credentials.
   */
  constexpr std::string_view LOGOUT_USERNAME = "sunshine-logout";

  /**
   * @brief Lifetime of a cached successful verification.
   */
  constexpr auto VERIFICATION_CACHE_TTL = std::chrono::minutes {10};

  /**
   * @brief Maximum number of cached successful verifications.
   */
  constexpr std::size_t VERIFICATION_CACHE_SIZE = 64;

  /**
   * @brief Name of the session cookie issued after a successful login.
   */
  constexpr std::string_view SESSION_COOKIE = "sds_session";

  /**
   * @brief Idle lifetime of a session token (renewed each time it is accepted).
   */
  constexpr auto SESSION_IDLE_TTL = std::chrono::hours {1};

  /**
   * @brief Maximum number of live session tokens (the oldest are dropped).
   */
  constexpr std::size_t SESSION_STORE_SIZE = 64;

  /**
   * @brief Result of checking a password against a stored hash.
   */
  enum class password_match_e {
    mismatch,  ///< The password does not match, or the stored hash is malformed.
    match,  ///< The password matches a current PBKDF2 hash.
    match_needs_upgrade,  ///< The password matches a legacy or weaker hash that should be replaced.
  };

  /**
   * @brief Hash a password for storage.
   *
   * @param password Plain-text password.
   * @param iterations PBKDF2 iteration count.
   * @return Self-describing hash `pbkdf2-sha256$<iterations>$<salt-b64>$<hash-b64>`.
   */
  std::string hash_password(std::string_view password, std::uint32_t iterations = PBKDF2_ITERATIONS);

  /**
   * @brief Check a password against a stored hash.
   * @details Accepts the PBKDF2 format produced by @ref hash_password and the legacy
   *          `hex(SHA-256(password + salt))` format. All comparisons are constant time.
   *
   * @param password Plain-text password to check.
   * @param stored_hash Stored hash.
   * @param legacy_salt Salt stored next to a legacy hash; ignored for PBKDF2 hashes.
   * @return Whether the password matches and whether the stored hash should be upgraded.
   */
  password_match_e verify_password(std::string_view password, std::string_view stored_hash, std::string_view legacy_salt);

  /**
   * @brief Compare two byte strings in time independent of their contents.
   *
   * @param a First value.
   * @param b Second value.
   * @return `true` when both values are equal.
   */
  bool constant_time_equals(std::string_view a, std::string_view b);

  /**
   * @brief Encode bytes as standard base64 with padding.
   *
   * @param data Bytes to encode.
   * @return Base64 text.
   */
  std::string base64_encode(std::string_view data);

  /**
   * @brief Decode strict standard base64 (correct alphabet, length and padding).
   *
   * @param text Base64 text.
   * @return Decoded bytes, or no value for malformed input.
   */
  std::optional<std::string> base64_decode(std::string_view text);

  /**
   * @brief Username and password decoded from an HTTP Basic Authorization header.
   */
  struct basic_credentials_t {
    std::string username;  ///< Decoded user name.
    std::string password;  ///< Decoded password.
  };

  /**
   * @brief Parse an HTTP Basic Authorization header value.
   * @details Requires the `Basic` scheme, strict base64 and a `user:password` pair with a
   *          non-empty password.
   *
   * @param header Authorization header value.
   * @return Decoded credentials, or no value for anything else.
   */
  std::optional<basic_credentials_t> parse_basic_authorization(std::string_view header);

  /**
   * @brief Limits for @ref login_limiter_t.
   */
  struct limiter_config_t {
    std::size_t max_failures_per_source = 5;  ///< Failures from one source that trigger its lockout.
    std::chrono::seconds source_window = std::chrono::minutes {15};  ///< Window in which source failures are counted.
    std::chrono::seconds source_lockout = std::chrono::minutes {15};  ///< Duration of a source lockout.
    std::size_t max_failures_global = 50;  ///< Failures from all sources that trigger the global lockout.
    std::chrono::seconds global_window = std::chrono::minutes {15};  ///< Window in which global failures are counted.
    std::chrono::seconds global_lockout = std::chrono::minutes {5};  ///< Duration of the global lockout.
    std::size_t max_tracked_sources = 1024;  ///< Upper bound on tracked sources (memory bound).
  };

  /**
   * @brief Thread-safe failed-login tracker with per-source and global lockouts.
   */
  class login_limiter_t {
  public:
    using clock = std::chrono::steady_clock;  ///< Monotonic clock used for all time points.

    /**
     * @brief Create a limiter.
     *
     * @param config Limits to enforce.
     */
    explicit login_limiter_t(limiter_config_t config = {});

    /**
     * @brief Check whether a source may attempt a login now.
     *
     * @param source Source key (see @ref source_key).
     * @param now Current time.
     * @return Remaining lockout (rounded up to whole seconds), or no value when allowed.
     */
    std::optional<std::chrono::seconds> locked_for(const std::string &source, clock::time_point now);

    /**
     * @brief Record a failed login and apply lockouts.
     *
     * @param source Source key.
     * @param now Current time.
     */
    void record_failure(const std::string &source, clock::time_point now);

    /**
     * @brief Count a credential presented while the source is locked out.
     * @details Counted against the source only (it renews the source's lockout window), not
     *          against the global ceiling, so it cannot lock out other sources.
     *
     * @param source Source key.
     * @param now Current time.
     */
    void record_locked_attempt(const std::string &source, clock::time_point now);

    /**
     * @brief Forget the failures of a source after a successful login.
     *
     * @param source Source key.
     * @param forget_failures `false` keeps the history (loopback is shared by every local user,
     *        so the admin's own logins must not erase another local user's failed guesses).
     */
    void record_success(const std::string &source, bool forget_failures = true);

    /**
     * @brief Result of try_begin().
     */
    enum class begin_e {
      started,  ///< The caller may evaluate one password and must call finish().
      busy,  ///< Another attempt of this source is in progress, or in-progress attempts could reach the global ceiling: wait_for_finish().
      locked,  ///< The source or every source is locked out.
    };

    /**
     * @brief Reserve one password evaluation for a source.
     * @details The attempt counts like a failure until finish(), and a source evaluates at most
     *          one password at a time, so parallel guesses cannot all pass the lockout check before
     *          the first failure is recorded.
     *
     * @param source Source key.
     * @param now Current time.
     * @param remaining Set to the remaining lockout (whole seconds) when the result is `locked`.
     * @param generation Set to the finish() count, for wait_for_finish() after `busy`.
     * @return Whether the attempt started.
     */
    begin_e try_begin(const std::string &source, clock::time_point now, std::chrono::seconds &remaining, std::uint64_t &generation);

    /**
     * @brief Complete an attempt started by try_begin() and wake waiting attempts.
     *
     * @param source Source key.
     * @param success Whether the password matched.
     * @param forget_failures Forwarded to record_success() on success.
     * @param now Current time (used for a failure).
     */
    void finish(const std::string &source, bool success, bool forget_failures, clock::time_point now);

    /**
     * @brief Wait until any attempt finishes after `generation` was read.
     *
     * @param generation Value returned through try_begin().
     * @param deadline Give up at this time.
     * @return `true` when an attempt finished, `false` on timeout.
     */
    bool wait_for_finish(std::uint64_t generation, clock::time_point deadline);

    /**
     * @brief Forget all state.
     */
    void reset();

    /**
     * @brief Number of tracked sources.
     *
     * @return Tracked source count.
     */
    std::size_t tracked_sources();

  private:
    /**
     * @brief Failure history of one source.
     */
    struct source_state_t {
      std::vector<clock::time_point> failures;  ///< Failure times within the window.
      clock::time_point locked_until {};  ///< End of the current lockout.
      clock::time_point last_seen {};  ///< Time of the last failure, used for eviction.
      bool in_flight = false;  ///< A password of this source is being evaluated.
    };

    /**
     * @brief Drop entries until a new source fits, preferring unlocked and stale ones.
     *
     * @param now Current time.
     */
    void make_room(clock::time_point now);

    /**
     * @brief record_failure() while the mutex is held.
     *
     * @param source Source key.
     * @param now Current time.
     */
    void record_failure_locked(const std::string &source, clock::time_point now);

    /**
     * @brief record_success() while the mutex is held.
     *
     * @param source Source key.
     * @param forget_failures Whether to forget the source's failures.
     */
    void record_success_locked(const std::string &source, bool forget_failures);

    limiter_config_t config_;  ///< Enforced limits.
    std::mutex mutex_;  ///< Protects all state below.
    std::condition_variable finished_cv_;  ///< Signalled by finish().
    std::map<std::string, source_state_t> sources_;  ///< State per source.
    std::vector<clock::time_point> global_failures_;  ///< Failure times from all sources within the window.
    clock::time_point global_locked_until_ {};  ///< End of the global lockout.
    std::size_t global_in_flight_ = 0;  ///< Attempts between try_begin() and finish().
    std::uint64_t finished_ = 0;  ///< Number of finish() calls (wake-up generation).
  };

  /**
   * @brief Derive the rate-limiting key for a remote address.
   * @details IPv4 addresses are tracked individually; IPv6 addresses by their /64 prefix, since a
   *          single host can use any address in its prefix. IPv4-mapped IPv6 is treated as IPv4.
   *
   * @param address Remote address.
   * @return Source key.
   */
  std::string source_key(const boost::asio::ip::address &address);

  /**
   * @brief Outcome of authenticating one request.
   */
  enum class outcome_e {
    authenticated,  ///< Valid credentials.
    missing,  ///< No Authorization header (not counted as a failure).
    rejected,  ///< Invalid credentials.
    locked_out,  ///< Too many failures; credentials were not evaluated.
  };

  /**
   * @brief Result of authenticating one request.
   */
  struct result_t {
    outcome_e outcome;  ///< What happened.
    std::chrono::seconds retry_after {0};  ///< Remaining lockout when `outcome` is `locked_out`.
    std::string session_token {};  ///< Session token to send in a cookie on success: a new one, or the accepted one whose idle lifetime was just renewed (empty when none).
  };

  /**
   * @brief Authenticate a Web UI request against the configured credentials.
   * @details While a source is locked out, only a session token issued by an earlier
   *          successful login of this same Authorization header is accepted (an unguessable
   *          credential, so the lockout cannot be bypassed by probing); every other attempt is
   *          refused unevaluated and counted. Otherwise reuses cached successful verifications,
   *          applies the login limiter before evaluating any password, records failures, issues
   *          a session token after a successful login and transparently upgrades legacy password
   *          hashes.
   *
   * @param authorization Authorization header value, if present.
   * @param remote Remote address of the request.
   * @param session_token Value of the session cookie, if present.
   * @return Authentication result.
   */
  result_t authenticate(std::optional<std::string_view> authorization, const boost::asio::ip::address &remote, std::optional<std::string_view> session_token = std::nullopt);

  /**
   * @brief `Set-Cookie` value carrying a session token (HttpOnly, Secure, SameSite=Strict).
   *
   * @param token Token from result_t::session_token.
   * @return Header value.
   */
  std::string session_cookie_header(std::string_view token);

  /**
   * @brief Extract the session token from a `Cookie` header value.
   *
   * @param cookie_header `Cookie` header value.
   * @return Token, or no value when the cookie is absent or malformed.
   */
  std::optional<std::string> session_token_from_cookie(std::string_view cookie_header);

  /**
   * @brief Drop all cached successful verifications (call after the credentials change).
   */
  void clear_verification_cache();

  /**
   * @brief Lock guarding `config::sunshine` username, password hash and salt.
   * @details authenticate() reads them under a shared lock; anything that replaces them (saving
   *          new credentials, the legacy-hash upgrade) holds it exclusively.
   *
   * @return Process-wide reader/writer lock.
   */
  std::shared_mutex &credentials_mutex();

#ifdef SUNSHINE_TESTS
  /**
   * @brief Forget all failed-login state (per-source and global).
   */
  void reset_limiter_for_testing();

  /**
   * @brief Number of password hash evaluations performed by @ref authenticate so far.
   *
   * @return Evaluation count.
   */
  std::size_t password_evaluations_for_testing();

  /**
   * @brief Number of cached successful verifications.
   *
   * @return Cache entry count.
   */
  std::size_t verification_cache_size_for_testing();
#endif
}  // namespace webui_auth
