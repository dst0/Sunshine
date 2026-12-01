/**
 * @file src/httpcommon.h
 * @brief Declarations for common HTTP.
 */
#pragma once

// standard includes
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

// lib includes
#include <Simple-Web-Server/utility.hpp>

// local includes
#include "network.h"
#include "thread_safe.h"

namespace http {

  /**
   * @brief Initialize shared HTTP client state.
   *
   * @return 0 when HTTP state initializes successfully; nonzero on failure.
   */
  int init();
  /**
   * @brief Generate HTTPS credential files from the provided key and certificate paths.
   *
   * @param pkey Private key PEM data or private key file path.
   * @param cert Certificate data or object used by the operation.
   * @return Created creds object or status.
   */
  int create_creds(const std::string &pkey, const std::string &cert);
  int save_user_creds(
    const std::string &file,
    const std::string &username,
    const std::string &password,
    bool run_our_mouth = false
  );

  /**
   * @brief Load the Web UI credentials and refuse to continue without them.
   * @details There is no unauthenticated first-run setup: credentials must be created with
   *          `sunshine --creds <username>` before Sunshine starts.
   *
   * @param file Credentials file path.
   * @return 0 when credentials were loaded; -1 (after logging how to create them) otherwise.
   */
  int require_user_creds(const std::string &file);

  /**
   * @brief Reload Web UI user credentials from disk.
   *
   * @param file Credentials file path.
   * @return 0 when credentials reload successfully; nonzero on failure.
   */
  int reload_user_creds(const std::string &file);

  /**
   * @brief Check that a raw HTTP request head uses canonical CRLF framing without bare LF/CR/NUL, missing colons, or obs-fold.
   *
   * @param raw Bounded raw request line and headers ending with `\r\n\r\n`.
   * @return `true` when the request line and every header field name and framing are canonical.
   */
  bool has_canonical_header_lines(std::string_view raw);

  /**
   * @brief Validate request framing (`has_canonical_header_lines`, no `Transfer-Encoding`, and a single decimal `Content-Length` within `max_body_size`).
   *
   * @param raw_header Raw HTTP request head.
   * @param header Parsed request header multimap.
   * @param max_body_size Maximum permitted `Content-Length` in bytes.
   * @param content_length Optional out parameter receiving the parsed `Content-Length` (0 when absent).
   * @return `true` when request framing is unambiguous and within limits.
   */
  bool validate_request_framing(
    std::string_view raw_header,
    const SimpleWeb::CaseInsensitiveMultimap &header,
    std::size_t max_body_size,
    std::size_t *content_length = nullptr
  );

  /**
   * @brief Lock-free RAII concurrency cap for accepted HTTP/HTTPS connections.
   */
  class connection_limiter_t {
  public:
    /**
     * @brief Construct a limiter permitting up to `max_connections` live sockets.
     *
     * @param max_connections Maximum concurrent connections.
     */
    explicit connection_limiter_t(std::size_t max_connections);

    /**
     * @brief Attempt to acquire a connection slot lease.
     *
     * @return Opaque lease releasing the slot when destroyed, or null if the limit is reached.
     */
    std::shared_ptr<void> try_acquire();

  private:
    struct state_t;  ///< Shared atomic counter and limit outliving individual connections.
    std::shared_ptr<state_t> state_;  ///< Owned accounting state.
  };

  /**
   * @brief Process-wide mutex serializing every handler that changes host state.
   * @details GameStream handlers (`/launch`, `/resume`, `/cancel`, `/serverinfo` ...) on both
   *          nvhttp servers and the Web UI's state-changing handlers share it, so app launch and
   *          termination, session overrides and config/credential writes never run in parallel.
   *          `/sds` handlers never take it: they only enqueue work.
   *
   * @return Shared mutex (also installed as the nvhttp servers' handler mutex).
   */
  std::shared_ptr<std::mutex> host_state_mutex();

  /**
   * @brief Lock @ref host_state_mutex for the rest of the caller's scope.
   *
   * @return Owning lock.
   */
  std::unique_lock<std::mutex> lock_host_state();

  /**
   * @brief Key used to count a peer's unauthenticated connections.
   *
   * @param remote_address Peer address as reported by the server.
   * @return Normalized address (IPv4-mapped IPv6 folded to IPv4), or the input when unparsable.
   */
  std::string connection_source_key(std::string_view remote_address);

  /**
   * @brief Connection admission limits.
   */
  struct admission_limits_t {
    std::size_t pre_auth = 32;  ///< Connections that have not authenticated yet (TLS handshake, first request), all peers.
    std::size_t pre_auth_per_source = 8;  ///< Unauthenticated connections per source address (browsers and Qt open up to six per host at once).
    std::size_t authenticated = 64;  ///< Connections after authentication (verified client certificate, Web UI login).
  };

  /**
   * @brief Admitted connection counts.
   */
  struct admission_usage_t {
    std::size_t pre_auth = 0;  ///< Connections in the pre-authentication pool.
    std::size_t authenticated = 0;  ///< Connections charged to the authenticated budget.
  };

  /**
   * @brief One admitted connection: it holds a pre-authentication slot until promote() charges the authenticated budget.
   */
  class connection_slot_t {
  public:
    /**
     * @brief Release whichever slot the connection holds.
     */
    ~connection_slot_t();

    /**
     * @brief Move the connection from the pre-authentication pool to the authenticated budget.
     *
     * @return `true` when the connection now holds an authenticated slot (also when it already did).
     */
    bool promote();

    /**
     * @brief Whether promote() succeeded.
     *
     * @return `true` once the connection is charged to the authenticated budget.
     */
    bool authenticated() const;

  private:
    friend class connection_admission_t;
    struct state_t;  ///< Counters shared with the owning admission.
    std::shared_ptr<state_t> state_;  ///< Accounting owner.
    std::string source_;  ///< Source key charged while unauthenticated.
    bool authenticated_ = false;  ///< Holds an authenticated slot instead of a pre-auth one.
  };

  /**
   * @brief Two-stage connection admission: a small per-source-capped pool for unauthenticated sockets and a separate authenticated budget.
   * @details An unpaired peer can only occupy `pre_auth_per_source` slots of the pre-auth pool,
   *          and authenticated connections never compete with unauthenticated ones.
   */
  class connection_admission_t {
  public:
    /**
     * @brief Create independent counters.
     *
     * @param limits Admission limits.
     */
    explicit connection_admission_t(admission_limits_t limits = {});

    /**
     * @brief Admit a freshly accepted connection into the pre-authentication pool.
     *
     * @param remote_address Peer address.
     * @return Slot (keep it in the connection context), or null when the pool or the source's share is full.
     */
    std::shared_ptr<connection_slot_t> try_admit(std::string_view remote_address);

    /**
     * @brief Current counts.
     *
     * @return Usage snapshot.
     */
    admission_usage_t usage() const;

    /**
     * @brief Install pre-authentication admission on a server.
     * @details The slot is stored as the connection context. With `promote_after_verification`,
     *          `on_connection_authenticated` (which runs after the client certificate was verified)
     *          promotes it and refuses the connection when the authenticated budget is full;
     *          otherwise the server promotes it itself after a successful login, or never.
     *
     * @tparam Server SimpleWeb server type.
     * @param server Server, before start().
     * @param limits Admission limits.
     * @param promote_after_verification Promote once the TLS client certificate is verified.
     * @return Admission (for usage inspection).
     */
    template<class Server>
    static std::shared_ptr<connection_admission_t> install(Server &server, admission_limits_t limits, bool promote_after_verification) {
      auto admission = std::make_shared<connection_admission_t>(limits);
      server.on_connection_accepted = [admission](const auto &request) {
        auto slot = admission->try_admit(request->remote_endpoint().address().to_string());
        if (!slot) {
          return false;
        }
        request->connection_context(std::move(slot));
        return true;
      };
      if (promote_after_verification) {
        server.on_connection_authenticated = [](const auto &request) {
          auto slot = std::static_pointer_cast<connection_slot_t>(request->connection_context());
          return slot && slot->promote();
        };
      }
      return admission;
    }

  private:
    std::shared_ptr<connection_slot_t::state_t> state_;  ///< Shared counters outliving the admission.
  };

  extern std::string unique_id;
  extern net::net_e origin_web_ui_allowed;

}  // namespace http
