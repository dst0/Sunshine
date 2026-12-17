/**
 * @file src/nvhttp.h
 * @brief Declarations for the nvhttp (GameStream) server.
 */
// macros
#pragma once

// standard includes
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// lib includes
#include <boost/property_tree/ptree.hpp>
#include <nlohmann/json.hpp>
#include <Simple-Web-Server/server_https.hpp>

// local includes
#include "crypto.h"

/**
 * @brief Contains all the functions and variables related to the nvhttp (GameStream) server.
 */
namespace rtsp_stream {
  struct launch_session_t;
}  // namespace rtsp_stream

namespace nvhttp {

  /**
   * @brief The protocol version.
   * @details The version of the GameStream protocol we are mocking.
   * @note The negative 4th number indicates to Moonlight that this is Sunshine.
   */
  constexpr auto VERSION = "7.1.431.-1";

  /**
   * @brief The GFE version we are replicating.
   */
  constexpr auto GFE_VERSION = "3.23.0.74";

  /**
   * @brief The HTTP port, as a difference from the config port.
   */
  constexpr auto PORT_HTTP = 0;

  /**
   * @brief The HTTPS port, as a difference from the config port.
   */
  constexpr auto PORT_HTTPS = -5;

  /**
   * @brief Maximum number of pairing sessions retained at one time.
   */
  constexpr std::size_t MAX_PENDING_PAIRING_SESSIONS = 32;

  /**
   * @brief Maximum number of pairing sessions one source (as grouped by http::connection_source_key()) may hold.
   * @details A newer request from the same source replaces that source's oldest session, and a
   *          full store replaces the oldest session of the source holding the most, so one host
   *          cannot fill the operator's list or deny pairing to others.
   */
  constexpr std::size_t MAX_PENDING_PAIRING_SESSIONS_PER_SOURCE = 4;

  /**
   * @brief Number of hexadecimal characters in an operator approval identifier.
   */
  constexpr std::size_t PAIRING_ID_SIZE = 32;

  /**
   * @brief Maximum number of bytes accepted for an operator-supplied paired-client name.
   */
  constexpr std::size_t MAX_PAIRING_CLIENT_NAME_SIZE = 128;

  /**
   * @brief Lifetime of an incomplete pairing session.
   */
  constexpr auto PAIRING_SESSION_TIMEOUT = std::chrono::minutes {5};

  /**
   * @brief Start the nvhttp server.
   * @examples
   * nvhttp::start();
   * @examples_end
   */
  void start();

  /**
   * @brief Setup the nvhttp server.
   * @param pkey
   * @param cert
   */
  void setup(const std::string &pkey, const std::string &cert);

  /**
   * @brief Maximum request size accepted by the plain HTTP GameStream server.
   * @details The plain HTTP server only serves small GET requests (`/serverinfo`, `/pair`), so
   *          anything larger is rejected before it is buffered.
   */
  constexpr std::size_t HTTP_MAX_REQUEST_SIZE = 64 * 1024;

  /**
   * @brief Requests one connection may send to the plain HTTP GameStream server.
   * @details Nothing on that port authenticates, and its responses close the connection, so a
   *          longer keep-alive only serves a peer trying to hold a connection slot.
   */
  constexpr std::size_t HTTP_MAX_REQUESTS_PER_CONNECTION = 4;

  /**
   * @brief Largest request body a single HTTPS request is expected to carry (file chunk size).
   */
  constexpr std::size_t HTTPS_MAX_CHUNK_SIZE = 4 * 1024 * 1024;

  /**
   * @brief Maximum request size accepted by the HTTPS GameStream server.
   * @details Shared limit for request headers and body (`file_chunk_max + 64 KiB`). Larger requests
   *          are rejected before their body is buffered.
   */
  constexpr std::size_t HTTPS_MAX_REQUEST_SIZE = HTTPS_MAX_CHUNK_SIZE + 64 * 1024;

  /**
   * @brief Paired client identity verified during the TLS handshake of one HTTPS connection.
   */
  struct verified_client_t {
    std::string cert;  ///< PEM certificate presented by the client.
    std::string name;  ///< Friendly name stored when the client was paired.
  };

  /**
   * @brief Simple-Web-Server HTTPS backend configured for Sunshine certificate handling.
   *
   * Each connection remembers the paired client verified during its own TLS handshake, so that
   * requests can be attributed to the certificate of the connection they arrived on.
   */
  class SunshineHTTPS: public SimpleWeb::HTTPS {
  public:
    SunshineHTTPS() = default;
    SunshineHTTPS(const SunshineHTTPS &) = delete;
    SunshineHTTPS &operator=(const SunshineHTTPS &) = delete;
    ~SunshineHTTPS() = default;
  };

  /**
   * @brief Shared HTTPS request object received by GameStream handlers.
   */
  using req_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request>;

  /**
   * @brief Look up the paired client verified on the connection that carried a request.
   *
   * @param request HTTPS request received by the GameStream server.
   * @return Verified client identity, or no value when the connection was not verified or is gone.
   */
  std::optional<verified_client_t> verified_client(const req_https_t &request);

  /**
   * @brief Look up the PEM certificate verified on the connection that carried a request.
   *
   * @param request HTTPS request received by the GameStream server.
   * @return PEM certificate, or no value when the connection was not verified or is gone.
   */
  std::optional<std::string> verified_client_cert(const req_https_t &request);

  /**
   * @brief Whether a GameStream request runs without the host-state lock (http::host_state_mutex()).
   * @details Every other handler on both nvhttp servers runs one at a time, so `/launch`,
   *          `/resume`, `/cancel` and `/serverinfo` never touch app, session or override state
   *          concurrently. `/sds/...` only enqueues work; `/pair` uses its own locks and waits on
   *          the Web UI PIN.
   *
   * @param path Request path.
   * @return `true` for `/sds`, `/sds/...` and `/pair`.
   */
  bool handler_runs_outside_host_state_lock(std::string_view path);

  /**
   * @brief Enumerates supported pAIR PHASE options.
   */
  enum class PAIR_PHASE {
    NONE,  ///< Sunshine is not in a pairing phase
    GETSERVERCERT,  ///< Sunshine is in the get server certificate phase
    CLIENTCHALLENGE,  ///< Sunshine is in the client challenge phase
    SERVERCHALLENGERESP,  ///< Sunshine is in the server challenge response phase
    CLIENTPAIRINGSECRET  ///< Sunshine is in the client pairing secret phase
  };

  /**
   * @brief Shared result used to return the completed pairing outcome to a PIN submitter.
   */
  struct pairing_completion_t {
    std::condition_variable condition;  ///< Wakes the REST request when pairing finishes.
    std::mutex mutex;  ///< Protects the completion result.
    std::optional<bool> result;  ///< Final pairing result, or no value while the handshake is pending.
  };

  /**
   * @brief Pairing handshake state exchanged with a Moonlight client.
   */
  struct pair_session_t {
    struct {
      std::string uniqueID = {};  ///< Client-provided pairing-session identifier.
      std::string cert = {};  ///< Client certificate bytes exchanged during pairing.
      std::string name = {};  ///< Client name recorded after successful pairing.
    } client;  ///< Client object or client certificate data owned by this state..

    std::unique_ptr<crypto::aes_t> cipher_key = {};  ///< Cipher key.
    std::vector<uint8_t> clienthash = {};  ///< Client certificate hash used during pairing.

    std::string serversecret = {};  ///< Server pairing secret.
    std::string serverchallenge = {};  ///< Server challenge sent during pairing.
    std::shared_ptr<pairing_completion_t> completion = std::make_shared<pairing_completion_t>();  ///< Result shared with the REST request waiting for the handshake.

    struct {
      util::Either<
        std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response>,
        std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response>>
        response;  ///< Pending HTTP or HTTPS response completed after PIN approval.
      std::string salt = {};  ///< Client-provided salt used to derive the pairing key.
      std::string id = {};  ///< Unguessable identifier used by the Web UI to approve this session.
      std::string device_name = {};  ///< Untrusted device name reported by the pairing client.
      std::string address = {};  ///< Network address from which the pairing request originated.
      std::string local_address = {};  ///< Server address the request arrived on (groups on-link IPv6 peers by address).
      std::uint64_t connection_id = 0;  ///< Connection carrying the parked response (0 when none).
      std::chrono::steady_clock::time_point expires_at = std::chrono::steady_clock::time_point::max();  ///< Deadline for completing this pairing session.
    } async_insert_pin;  ///< Async insert pin.

    /**
     * @brief used as a security measure to prevent out of order calls
     */
    struct v2_state_t {
      std::array<std::uint8_t, 32> salt {};
      std::array<std::uint8_t, 32> client_nonce {};
      std::array<std::uint8_t, 32> server_nonce {};
      std::array<std::uint8_t, 48> client_fp {};
      std::array<std::uint8_t, 48> server_fp {};
      crypto::sha384_t transcript_hash {};
      crypto::aes_t k_c2s;
      crypto::aes_t k_receipt;

      v2_state_t() = default;
      v2_state_t(v2_state_t &&) noexcept = default;
      v2_state_t &operator=(v2_state_t &&) noexcept = default;
      v2_state_t(const v2_state_t &) = delete;
      v2_state_t &operator=(const v2_state_t &) = delete;

      ~v2_state_t() {
        k_c2s.cleanse();
        k_receipt.cleanse();
      }
    };

    std::optional<v2_state_t> v2_state;  ///< Populated when this session uses TLS 1.3 `/pair-v2`.

    PAIR_PHASE last_phase = PAIR_PHASE::NONE;
    bool failed = false;  ///< Whether protocol validation failed and the session must be removed.
  };

  /**
   * @brief Operator-visible context for a pairing request awaiting PIN approval.
   */
  struct pending_pairing_t {
    std::string id;  ///< Unguessable approval identifier.
    std::string name;  ///< Untrusted device name reported by the pairing client.
    std::string address;  ///< Network address from which the request originated.
  };

  /**
   * @brief Result of inserting a new pairing session into bounded pending storage.
   */
  enum class pair_session_insert_e {
    ADDED,  ///< The session was inserted successfully.
    ALREADY_EXISTS,  ///< A session with the same client unique ID is already active.
    FULL  ///< The bounded session store has reached its limit (no longer returned: older sessions are replaced).
  };

  /**
   * @brief Validate an operator approval identifier received from the REST API.
   *
   * @param pairing_id Approval identifier to validate.
   * @return `true` when the value has the exact hexadecimal format Sunshine generates.
   */
  bool is_valid_pairing_id(std::string_view pairing_id);

  /**
   * @brief Validate a Moonlight pairing PIN received from the REST API.
   *
   * @param pin PIN to validate.
   * @return `true` when the value contains exactly four ASCII digits.
   */
  bool is_valid_pairing_pin(std::string_view pin);

  /**
   * @brief Validate an operator-supplied paired-client name received from the REST API.
   *
   * @param name Client name to validate.
   * @return `true` when the name is non-empty and within the storage limit.
   */
  bool is_valid_pairing_name(std::string_view name);

  /**
   * @brief Insert a newly created pairing session into bounded pending storage.
   *
   * @param sess Pairing session to insert.
   * @param pairing_id Receives the unguessable approval identifier on success.
   * @return Status describing whether the session was inserted.
   */
  pair_session_insert_e insert_pair_session(pair_session_t sess, std::string &pairing_id);

  /**
   * @brief Evict an abandoned in-progress pairing session for a client.
   *
   * A fresh `getservercert` request means the client abandoned its previous handshake and
   * started over: the phase machine never accepts `getservercert` twice for one session, so
   * the old handshake cannot resume. Evicting it lets the retry proceed instead of failing
   * with 409 until the session expires. Sessions still waiting for operator PIN approval
   * (`last_phase == NONE`) are left untouched, so a pending approval cannot be displaced
   * by a stray `getservercert`. Eviction completes the old session as failed, waking any
   * PIN submitter waiting on it, and orphans no live HTTP response: the response is
   * consumed when PIN approval advances the session past the certificate phase.
   *
   * @param unique_id Client-provided pairing-session identifier.
   * @return `true` when an in-progress session was evicted.
   */
  bool evict_abandoned_pair_session(const std::string &unique_id);

  /**
   * @brief Drop pairing sessions still waiting for a PIN whose parked request was carried by a connection that closed.
   * @details Their response can never be delivered, so they would only block a retry (409) and
   *          clutter the operator's list until they expire.
   *
   * @param connection_id Closed connection.
   */
  void forget_pairing_connection(std::uint64_t connection_id);

  /**
   * @brief Remove pairing sessions whose completion deadline has passed.
   *
   * @param now Monotonic time used to evaluate session deadlines.
   */
  void expire_pair_sessions(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

  /**
   * @brief List pairing requests that are waiting for operator PIN approval.
   *
   * @return Pending requests ordered from oldest to newest.
   */
  std::vector<pending_pairing_t> get_pending_pairings();

  /**
   * @brief Cancel a pairing request that is waiting for operator approval.
   *
   * @param pairing_id Unguessable approval identifier returned by @ref get_pending_pairings.
   * @return `true` if the pending request was found and cancelled.
   */
  bool cancel_pairing(std::string_view pairing_id);

  /**
   * @brief removes the temporary pairing session
   * @param sess
   */
  void remove_session(const pair_session_t &sess);

  /**
   * @brief Pair, phase 1
   *
   * Moonlight will send a salt and client certificate, we'll also need the user provided pin.
   *
   * PIN and SALT will be used to derive a shared AES key that needs to be stored
   * in order to be used to decrypt_symmetric in the next phases.
   *
   * At this stage we only have to send back our public certificate.
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param pin PIN supplied by the client during pairing.
   */
  void getservercert(pair_session_t &sess, boost::property_tree::ptree &tree, const std::string &pin);

  /**
   * @brief Pair, phase 2
   *
   * Using the AES key that we generated in phase 1 we have to decrypt the client challenge,
   *
   * We generate a SHA256 hash with the following:
   *  - Decrypted challenge
   *  - Server certificate signature
   *  - Server secret: a randomly generated secret
   *
   * The hash + server_challenge will then be AES encrypted and sent as the `challengeresponse` in the returned XML
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param challenge Client challenge bytes from the pairing request.
   */
  void clientchallenge(pair_session_t &sess, boost::property_tree::ptree &tree, const std::string &challenge);

  /**
   * @brief Pair, phase 3
   *
   * Moonlight will send back a `serverchallengeresp`: an AES encrypted client hash,
   * we have to send back the `pairingsecret`:
   * using our private key we have to sign the certificate_signature + server_secret (generated in phase 2)
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param encrypted_response Encrypted response.
   */
  void serverchallengeresp(pair_session_t &sess, boost::property_tree::ptree &tree, const std::string &encrypted_response);

  /**
   * @brief Pair, phase 4 (final)
   *
   * We now have to use everything we exchanged before in order to verify and finally pair the clients
   *
   * We'll check the client_hash obtained at phase 3, it should contain the following:
   *   - The original server_challenge
   *   - The signature of the X509 client_cert
   *   - The unencrypted client_pairing_secret
   * We'll check that SHA256(server_challenge + client_public_cert_signature + client_secret) == client_hash
   *
   * Then using the client certificate public key we should be able to verify that
   * the client secret has been signed by Moonlight
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param client_pairing_secret Client pairing secret.
   */
  void clientpairingsecret(pair_session_t &sess, boost::property_tree::ptree &tree, const std::string &client_pairing_secret);

  /**
   * @brief Apply the user supplied PIN to the explicitly selected pairing request.
   * @param pairing_id Unguessable identifier of the pairing request to approve.
   * @param pin The user supplied pin.
   * @param name The user supplied name.
   * @return `true` if Moonlight proves the PIN by completing the handshake, `false` otherwise.
   * @note The handshake wait uses the configured `ping_timeout` and never exceeds the pairing session deadline.
   * @examples
   * bool pin_status = nvhttp::pin("0123456789abcdef0123456789abcdef", "1234", "laptop");
   * @examples_end
   */
  bool pin(std::string_view pairing_id, const std::string &pin, std::string name);

  /**
   * @brief Remove single client.
   * @param uuid The UUID of the client to remove.
   * @examples
   * nvhttp::unpair_client("4D7BB2DD-5704-A405-B41C-891A022932E1");
   * @examples_end
   *
   * @return True when the client entry was found and removed.
   */
  bool unpair_client(std::string_view uuid);

  /**
   * @brief Enable or disable a client.
   * @param uuid The UUID of the client.
   * @param enabled Whether the client should be enabled.
   * @return true if the client was found and updated.
   */
  bool set_client_enabled(std::string_view uuid, bool enabled);
  /**
   * @brief Get cert by UUID.
   *
   * @param uuid Client UUID being looked up or removed.
   * @return PEM certificate for the paired client, or an empty string when unknown.
   */
  std::string get_cert_by_uuid(std::string_view uuid);

  /**
   * @brief Get all paired clients.
   * @return The list of all paired clients.
   * @examples
   * nlohmann::json clients = nvhttp::get_all_clients();
   * @examples_end
   */
  nlohmann::json get_all_clients();

  /**
   * @brief Snapshot the PEM certificates of all paired clients.
   *
   * @return Vector of stored client certificates.
   */
  std::vector<std::string> get_all_client_certs();

  /**
   * @brief Paired-client identity used by the secure-desktop-stream endpoints.
   */
  struct client_info_t {
    std::string uuid;  ///< Persistent client UUID.
    std::string name;  ///< Friendly client name.
    std::vector<std::string> permissions;  ///< Granted permissions (canonical names).
  };

  /**
   * @brief Find the single enabled paired client with exactly this canonical certificate.
   *
   * @param cert_pem Canonical PEM certificate.
   * @return Client, or no value when unknown, disabled or ambiguous.
   */
  std::optional<client_info_t> find_enabled_client(std::string_view cert_pem);

  /**
   * @brief Replace a client's secure-desktop-stream permissions and persist them.
   *
   * Unknown names are dropped; the list is stored in canonical order.
   *
   * @param uuid Client UUID.
   * @param permissions Permission names.
   * @return `true` when the client exists.
   */
  bool set_client_permissions(std::string_view uuid, const std::vector<std::string> &permissions);

  /**
   * @brief Remove all paired clients.
   * @examples
   * nvhttp::erase_all_clients();
   * @examples_end
   */
  void erase_all_clients();

  /**
   * @brief Get codec mode flags.
   *
   * @return Moonlight codec capability bitmask for the currently probed encoders.
   */
  uint32_t get_codec_mode_flags();

#ifdef SUNSHINE_TESTS
  /**
   * @brief Test-only accessors for paired-client authorization state.
   */
  namespace test_support {
    /**
     * @brief Create the production HTTPS server and expose its callback lifetime guard.
     *
     * @param certificate_file Path to the server certificate PEM file.
     * @param private_key_file Path to the matching private key PEM file.
     * @param handler_scope Receives the scope runner that prevents destruction during callbacks.
     * @param verify_paired_clients Install the production paired-client certificate verification.
     * @return HTTPS server ready for test endpoint configuration.
     */
    std::unique_ptr<SimpleWeb::ServerBase<SunshineHTTPS>> make_https_server(
      const std::string &certificate_file,
      const std::string &private_key_file,
      std::shared_ptr<SimpleWeb::ScopeRunner> &handler_scope,
      bool verify_paired_clients = false,
      bool allow_unverified_pairing_path = false
    );

    /**
     * @brief Create the production HTTPS server with paired-client certificate verification enabled.
     *
     * The verify callback applies the same acceptance rule as the one installed by start().
     *
     * @param certificate_file Path to the server certificate PEM file.
     * @param private_key_file Path to the matching private key PEM file.
     * @param handler_scope Receives the scope runner that prevents destruction during callbacks.
     * @return HTTPS server ready for test endpoint configuration.
     */
    std::unique_ptr<SimpleWeb::ServerBase<SunshineHTTPS>> make_verifying_https_server(
      const std::string &certificate_file,
      const std::string &private_key_file,
      std::shared_ptr<SimpleWeb::ScopeRunner> &handler_scope
    );

    /**
     * @brief Dispatch an HTTPS server-info request through the production handler.
     *
     * @param response HTTPS response object to populate.
     * @param request HTTPS request data from the test client.
     */
    void serverinfo_https(
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    /**
     * @brief Dispatch a plain-HTTP server-info request through the production handler.
     *
     * @param response HTTP response object to populate.
     * @param request HTTP request data from the test client.
     */
    void serverinfo_http(
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request> request
    );

    /**
     * @brief Dispatch an HTTPS application-list request through the production handler.
     *
     * @param response HTTPS response object to populate.
     * @param request HTTPS request data from the test client.
     */
    void applist_https(
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    /**
     * @brief Dispatch an HTTPS application-asset request through the production handler.
     *
     * @param response HTTPS response object to populate.
     * @param request HTTPS request data from the test client.
     */
    void appasset_https(
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    /**
     * @brief Dispatch an HTTPS cancel request through the production handler.
     *
     * @param response HTTPS response object to populate.
     * @param request HTTPS request data from the test client.
     */
    void cancel_https(
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    /**
     * @brief Dispatch an HTTPS launch request through the production handler.
     *
     * @param host_audio Host audio state updated by launch.
     * @param response HTTPS response object to populate.
     * @param request HTTPS request data from the test client.
     */
    void launch_https(
      bool &host_audio,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    /**
     * @brief Dispatch an HTTPS resume request through the production handler.
     *
     * @param host_audio Host audio state updated by resume.
     * @param response HTTPS response object to populate.
     * @param request HTTPS request data from the test client.
     */
    void resume_https(
      bool &host_audio,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    /**
     * @brief Dispatch an HTTPS pairing request through the production handler.
     *
     * @param response HTTPS response object to populate.
     * @param request HTTPS request data from the test client.
     */
    void pair_https(
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    void pair_v2_https(
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request> request
    );

    void pair_http(
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request> request
    );

    std::shared_ptr<rtsp_stream::launch_session_t> make_launch_session_for_test(
      bool host_audio,
      const SimpleWeb::CaseInsensitiveMultimap &args,
      const verified_client_t &client
    );

    /**
     * @brief Query whether a certificate belongs to an enabled paired client.
     *
     * @param cert_pem PEM-encoded client certificate.
     * @return Pair of (enabled, friendly name).
     */
    std::pair<bool, std::string> get_client_status(std::string_view cert_pem);

    /**
     * @brief Validate a GameStream `surroundParams` query parameter.
     *
     * @param params Candidate parameter value.
     * @return `true` when `params` matches `^[0-9]{1,16}$`.
     */
    bool is_valid_surround_params(std::string_view params);

    /**
     * @brief Sanitize a `surroundParams` value as @ref make_launch_session does.
     *
     * @param params Candidate parameter value.
     * @return Validated value, or empty string when invalid.
     */
    std::string sanitize_surround_params(std::string_view params);

    /**
     * @brief Create the production plain HTTP server.
     *
     * @return HTTP server ready for test endpoint configuration.
     */
    std::unique_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTP>> make_http_server();

    /**
     * @brief Count the live connections that currently have a verified client identity.
     *
     * @return Number of registry entries.
     */
    std::size_t verified_connection_count();

    /**
     * @brief Dispatch a plain-HTTP pairing request through the production handler.
     *
     * @param response HTTP response object to populate.
     * @param request HTTP request data from the test client.
     */
    void pair_http(
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request> request
    );

    /**
     * @brief Clear in-memory paired-client records without changing persisted state.
     */
    void reset_client_state();

    /**
     * @brief Add a paired-client record for authorization tests.
     *
     * @param name Human-readable client name.
     * @param cert PEM-encoded client certificate.
     * @param enabled Whether the client may connect.
     * @return Persistent UUID for the added client, or an empty string when invalid.
     */
    std::string add_client(const std::string &name, std::string cert, bool enabled);

    /**
     * @brief Duplicate a paired-client record to simulate legacy conflicting state.
     *
     * @param uuid Persistent UUID of the record to duplicate.
     * @return `true` when the source record was found and duplicated.
     */
    bool duplicate_client(std::string_view uuid);

    /**
     * @brief Run the production certificate authorization checks against PEM input.
     *
     * @param cert PEM-encoded certificate presented by a client.
     * @return `true` when the exact certificate belongs to one enabled paired client.
     */
    bool authorize_client_certificate(std::string_view cert);

    /**
     * @brief Return the exact verification error string for a PEM-encoded client certificate.
     *
     * @param cert PEM-encoded certificate presented by a client.
     * @return `nullptr` when authorized, otherwise the error string returned by @ref verify_client_certificate.
     */
    const char *verify_client_certificate_error(std::string_view cert);

    /**
     * @brief Invoke the TLS connection client-certificate verifier directly for unit testing.
     *
     * @param cert_der DER-encoded leaf certificate bytes.
     * @param cert_der_len Length of `cert_der` in bytes.
     * @return Verified client identity, or no value when denied.
     */
    std::optional<verified_client_t> verify_client_connection(const std::uint8_t *cert_der, std::size_t cert_der_len);

    /**
     * @brief Complete and remove a pairing session without running the protocol phases.
     *
     * @param pairing_id Operator approval identifier of the test session.
     * @param success Pairing result delivered to the waiting PIN submitter.
     * @return `true` when the session was found and completed.
     */
    bool complete_pairing(std::string_view pairing_id, bool success);

    /**
     * @brief Reload paired-client authorization state from the configured state file.
     */
    void reload_client_state();

    /**
     * @brief Validate `sdsTileRefinement` and `sdsTileRefinementThreshold` launch/resume parameters.
     */
    bool validate_tile_refinement_params(
      std::string_view sds_tile_refinement,
      std::optional<std::string_view> sds_tile_refinement_threshold,
      bool enable_hdr,
      std::string_view sds_chroma_mode,
      bool &tile_refinement_out,
      int &tile_refinement_threshold_out,
      std::string &error_msg_out
    );
  }  // namespace test_support
#endif
}  // namespace nvhttp
