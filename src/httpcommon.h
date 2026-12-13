/**
 * @file src/httpcommon.h
 * @brief Declarations for common HTTP.
 */
#pragma once

// standard includes
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

// lib includes
#include <Simple-Web-Server/utility.hpp>

// local includes
#include "crypto.h"
#include "network.h"
#include "thread_safe.h"

namespace http {

  /**
   * @brief Runtime CNSA 2.0 / PQC identity bundle (ML-KEM-1024+X25519, ML-DSA-87+Ed25519, SLH-DSA-SHA2-256f).
   */
  struct cnsa2_identity_t {
    crypto::hybrid_kem_keypair_t kem;
    crypto::hybrid_sig_keypair_t sig;
    crypto::raw_keypair_t slh_root;
  };

  /**
   * @brief Signed CNSA 2.0 host capability manifest fields exposed over paired HTTPS.
   */
  struct cnsa2_signed_manifest_t {
    std::string suite_id;
    std::string cert_sha384_hex;
    std::string kem_pk_hex;
    std::string sig_pk_hex;
    std::string slh_pk_hex;
    std::string hybrid_sig_hex;
    std::string slh_sig_hex;
  };

  /**
   * @brief Return the host's runtime CNSA 2.0 / PQC identity bundle (lazily generated).
   */
  const std::optional<cnsa2_identity_t> &cnsa2_host_identity();

  /**
   * @brief Sign the host TLS certificate SHA-384 + PQC public keys using Hybrid Sig + SLH-DSA.
   */
  std::optional<cnsa2_signed_manifest_t> build_cnsa2_signed_manifest(const std::string_view &cert_pem);

  /**
   * @brief Decapsulate a client's ML-KEM-1024 + X25519 ciphertext against the host runtime PQC identity.
   */
  std::optional<crypto::aes_t> decapsulate_cnsa2_session_kem(const std::string_view &ct_hex);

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
   * @brief Who an unauthenticated connection (or pairing request) is charged to: a source inside a group.
   */
  struct connection_source_t {
    std::string key;  ///< Source: IPv4 address, off-link IPv6 /64, on-link IPv6 address with scope, or "loopback".
    std::string group;  ///< Group: the source itself (IPv4, loopback), the server's own on-link /64, fe80::/64 of one scope, or an off-link /56.
    bool shared_prefix = false;  ///< IPv6 group whose sources are free to one host (capped at half the pool or store).
  };

  /**
   * @brief Source and group used to share unauthenticated connections and pairing sessions fairly.
   * @details IPv4-mapped IPv6 is folded to IPv4. An off-link IPv6 peer's source is its /64
   *          prefix (one remote host can use any address in it), inside a group per /56 (one
   *          site typically gets 256 /64s). An on-link peer (link-local, or in the /64 of the
   *          server's own address for the connection) keeps its own address and scope
   *          (`fe80::1%2`) as its source, inside one group per prefix (per scope for link-local).
   *          These IPv6 groups are capped at half the pool (and half the pairing store), since
   *          their sources are free to one host. With `loopback_is_one_source` all of
   *          127.0.0.0/8 and `::1` count as one source (any local user can bind every loopback
   *          address).
   *
   * @param remote_address Peer address as reported by the server.
   * @param loopback_is_one_source Group every loopback address together.
   * @param local_address Server address the connection arrived on (empty when unknown).
   * @return Source and group; the input itself when it is not an address.
   */
  connection_source_t connection_source(std::string_view remote_address, bool loopback_is_one_source = true, std::string_view local_address = {});

  /**
   * @brief Source key of connection_source().
   *
   * @param remote_address Peer address as reported by the server.
   * @param loopback_is_one_source Group every loopback address together.
   * @param local_address Server address the connection arrived on (empty when unknown).
   * @return Source key, or the input when it is not an address.
   */
  std::string connection_source_key(std::string_view remote_address, bool loopback_is_one_source = true, std::string_view local_address = {});

  /**
   * @brief Connection admission limits.
   */
  struct admission_limits_t {
    std::size_t pre_auth = 64;  ///< Connections that have not authenticated yet, all sources.
    std::size_t pre_auth_per_source = 8;  ///< Unauthenticated connections per source (browsers and Qt open up to six per host at once).
    std::size_t authenticated = 64;  ///< Connections after authentication (verified client certificate, Web UI login).
    std::size_t pre_auth_requests = 0;  ///< Requests an unauthenticated connection may send; 0 for no limit.
    std::chrono::milliseconds pre_auth_lifetime {10000};  ///< Lifetime of an unauthenticated connection, keep-alive included.
    bool loopback_is_one_source = true;  ///< Count every loopback address as one source (tests turn it off to stand in for separate hosts).
  };

  /**
   * @brief Admitted connection counts.
   */
  struct admission_usage_t {
    std::size_t pre_auth = 0;  ///< Connections in the pre-authentication pool.
    std::size_t authenticated = 0;  ///< Connections charged to the authenticated budget.
    std::size_t evicted = 0;  ///< Unauthenticated connections closed so far to admit newer ones.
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
     * @details Also tells the transport that the pre-authentication lifetime no longer applies.
     *
     * @return `true` when the connection now holds an authenticated slot (also when it already
     *         did); `false` when the budget is full or the connection was evicted.
     */
    bool promote();

    /**
     * @brief Whether promote() succeeded.
     *
     * @return `true` once the connection is charged to the authenticated budget.
     */
    bool authenticated() const;

    /**
     * @brief Count one request on the connection.
     *
     * @return `false` when an unauthenticated connection exceeds `pre_auth_requests`.
     */
    bool admit_request();

  private:
    friend class connection_admission_t;
    struct state_t;  ///< Counters shared with the owning admission.
    std::shared_ptr<state_t> state_;  ///< Accounting owner.
    std::string source_;  ///< Source key charged while unauthenticated.
    std::string group_;  ///< Source group charged while unauthenticated.
    std::uint64_t order_ = 0;  ///< Admission order (lower is older).
    std::function<void()> close_;  ///< Closes the connection when it is evicted.
    std::function<void()> on_authenticated_;  ///< Tells the transport the connection authenticated.
    std::function<bool()> busy_;  ///< Whether the connection is protected: a handler running or a response parked (e.g. a pairing request waiting for the PIN).
    std::size_t requests_ = 0;  ///< Requests seen while unauthenticated.
    bool authenticated_ = false;  ///< Holds an authenticated slot instead of a pre-auth one.
    bool evicted_ = false;  ///< Lost its pre-auth slot to a newer connection.
  };

  /**
   * @brief Two-stage connection admission: a pool for unauthenticated sockets and a separate authenticated budget.
   * @details A newcomer is never refused:
   *          1. When its source (address) already holds `pre_auth_per_source` slots, that
   *             source's oldest unprotected socket is closed, else its oldest protected one.
   *          2. A capped IPv6 group (the server's own on-link /64, fe80::/64 per scope, or an
   *             off-link /56) holds at most half the pool; at that cap it loses its oldest
   *             unprotected socket (heaviest source first), else its oldest protected one.
   *          3. When the pool is full, the fair share is max(1, pool / active groups). A newcomer
   *             whose group is above the fair share displaces a socket of its own group
   *             (unprotected first); at the share, only an unprotected one of its own. Otherwise
   *             the group holding the most sockets above the fair share loses one (unprotected
   *             first, oldest first); with no group above it, the heaviest group's oldest
   *             unprotected socket goes. A group at or below the fair share never loses a
   *             protected socket, and never any socket while another group is above it, except
   *             an unprotected one of the newcomer's own group.
   *          4. If nothing may be displaced, the pool grows, up to twice its size, where the
   *             heaviest group loses its oldest socket regardless.
   *          Protected means a handler running or a response parked (a pairing request waiting
   *          for the PIN). TLS handshakes, request reads and response writes are never protected.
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
     * @param close Closes this connection if it is evicted later (may be empty).
     * @param on_authenticated Called when promote() succeeds (may be empty).
     * @param busy Reports whether the connection is protected: a handler running or a parked response (may be empty: never).
     * @param local_address Server address the connection arrived on (empty when unknown).
     * @return Slot (keep it in the connection context), or null only when the limits allow no unauthenticated connection at all.
     */
    std::shared_ptr<connection_slot_t> try_admit(std::string_view remote_address, std::function<void()> close = {}, std::function<void()> on_authenticated = {}, std::function<bool()> busy = {}, std::string_view local_address = {});

    /**
     * @brief Current counts.
     *
     * @return Usage snapshot.
     */
    admission_usage_t usage() const;

    /**
     * @brief Install pre-authentication admission on a server.
     * @details The slot is stored as the connection context and the server's
     *          `pre_auth_lifetime_ms` is set from the limits. With `promote_after_verification`,
     *          `on_connection_authenticated` (which runs after the client certificate was
     *          verified) promotes it and refuses the connection when the authenticated budget is
     *          full; otherwise the server promotes it itself after a successful login, or never.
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
      server.config.pre_auth_lifetime_ms = static_cast<long>(limits.pre_auth_lifetime.count());
      server.on_connection_accepted = [admission](const auto &request) {
        auto slot = admission->admit(*request);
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

    /**
     * @brief try_admit() for a server request, wiring eviction and the authentication mark to its transport control.
     *
     * @tparam Request SimpleWeb request type.
     * @param request Connection-level request of the accepted connection.
     * @return Slot, or null only when the limits allow no unauthenticated connection at all.
     */
    template<class Request>
    std::shared_ptr<connection_slot_t> admit(const Request &request) {
      std::function<void()> close;
      std::function<void()> on_authenticated;
      std::function<bool()> busy;
      if (auto control = request.connection_control()) {
        close = [control]() {
          control->close();
        };
        on_authenticated = [control]() {
          control->mark_authenticated();
        };
        busy = [control]() {
          return control->busy();
        };
      }
      return try_admit(request.remote_endpoint().address().to_string(), std::move(close), std::move(on_authenticated), std::move(busy), request.local_endpoint().address().to_string());
    }

  private:
    std::shared_ptr<connection_slot_t::state_t> state_;  ///< Shared counters outliving the admission.
  };

  extern std::string unique_id;
  extern net::net_e origin_web_ui_allowed;

}  // namespace http
