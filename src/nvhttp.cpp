/**
 * @file src/nvhttp.cpp
 * @brief Definitions for the nvhttp (GameStream) server.
 */
// macros
#define BOOST_BIND_GLOBAL_PLACEHOLDERS

// standard includes
#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <format>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>

// lib includes
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <openssl/x509.h>
#include <Simple-Web-Server/server_http.hpp>

// local includes
#include "config.h"
#include "display_device.h"
#include "file_handler.h"
#include "globals.h"
#include "httpcommon.h"
#include "logging.h"
#include "network.h"
#include "nvhttp.h"
#include "platform/common.h"
#ifdef SUNSHINE_BUILD_WAYLAND
  #include "platform/linux/wayland_display_mode.h"
#endif
#ifdef SUNSHINE_BUILD_X11
  #include "platform/linux/x11_display_mode.h"
#endif
#include "process.h"
#include "rtsp.h"
#include "sds/auth.h"
#include "sds/build_info.h"
#include "sds/http.h"
#include "sds/permissions.h"
#include "sds/sds.h"
#include "sds/tile_refiner.h"
#include "string_hash.h"
#include "system_tray.h"
#include "utility.h"
#include "uuid.h"
#include "video.h"
#include "video_packed444.h"

using namespace std::literals;

namespace nvhttp {

  static constexpr std::string_view EMPTY_PROPERTY_TREE_ERROR_MSG = "Property tree is empty. Probably, control flow got interrupted by an unexpected C++ exception. This is a bug in Sunshine. Moonlight-qt will report Malformed XML (missing root element)."sv;

  namespace fs = std::filesystem;
  namespace pt = boost::property_tree;

  crypto::cert_chain_t cert_chain;  ///< Enabled paired-client certificates accepted by Sunshine's GameStream HTTPS server.

  /**
   * @brief Get the mutex protecting paired-client authorization state.
   *
   * @return Mutex serializing paired-client state and certificate authorization changes.
   */
  std::mutex &client_auth_mutex() {
    static std::mutex mutex;
    return mutex;
  }

  namespace {
    struct tls_peer_cert_t {
      std::string pem;
      std::array<std::uint8_t, 48> sha384 {};
      bool cnsa2_compliant = false;
    };

    bool remember_verified_client(std::uint64_t connection_id, verified_client_t client);
    void forget_verified_client(std::uint64_t connection_id) noexcept;
    void remember_tls_peer_cert(std::uint64_t connection_id, const std::uint8_t *cert_der, std::size_t cert_der_len);
    std::optional<tls_peer_cert_t> lookup_tls_peer_cert(std::uint64_t connection_id);
    void forget_tls_peer_cert(std::uint64_t connection_id) noexcept;
  }  // namespace

  bool handler_runs_outside_host_state_lock(const std::string_view path) {
    // `/sds` handlers only enqueue work and park long-polls. Pairing has its own locks
    // (pairing sessions, paired-client store) and waits for the Web UI PIN and the client's
    // next round trip, so holding the host lock there would stall every GameStream request.
    return path == "/sds"sv || path.starts_with("/sds/"sv) || path == "/pair"sv || path == "/pair-v2"sv;
  }

  /**
   * @brief Run a GameStream server's handlers one at a time under the shared host-state lock.
   *
   * @tparam Server SimpleWeb server type.
   * @param server Server, before start().
   */
  template<class Server>
  void serialize_gamestream_handlers(Server &server) {
    server.handler_mutex = http::host_state_mutex();
    server.handler_runs_concurrently = [](const auto &request) {
      return handler_runs_outside_host_state_lock(request.path);
    };
  }

  /**
   * @brief HTTPS server backend that adds Sunshine's client-certificate verification.
   */
  class SunshineHTTPSServer: public SimpleWeb::ServerBase<SunshineHTTPS> {
  public:
    using verify_callback_t = std::function<std::optional<verified_client_t>(const std::uint8_t *, std::size_t)>;

    /**
     * @brief Initialize the HTTPS server with Sunshine's certificate and key files.
     *
     * @param certification_file Path to the server certificate file.
     * @param private_key_file Path to the matching private key file.
     */
    SunshineHTTPSServer(const std::string &certification_file, const std::string &private_key_file):
        ServerBase<SunshineHTTPS>::ServerBase(443) {
      config.is_https = true;
      config.cert_file = certification_file;
      config.key_file = private_key_file;
      // Reject oversized requests before their body is buffered.
      config.max_request_streambuf_size = HTTPS_MAX_REQUEST_SIZE;
      config.max_request_header_size = 64 * 1024;
      config.timeout_content = 30;
      // Unauthenticated sockets get a small per-source pool; verified clients a separate budget.
      http::connection_admission_t::install(*this, http::admission_limits_t {}, true);
      serialize_gamestream_handlers(*this);
      on_connection_closed = [](const std::uint64_t connection_id) {
        forget_verified_client(connection_id);
        forget_tls_peer_cert(connection_id);
        forget_pairing_connection(connection_id);
      };
      on_request_header = [](const std::shared_ptr<Request> &request) {
        return http::validate_request_framing(request->raw_header, request->header, HTTPS_MAX_REQUEST_SIZE);
      };
      on_error = [](const std::shared_ptr<Request> &, const SimpleWeb::error_code &ec) {
        if (ec == SimpleWeb::error::operation_aborted || ec == SimpleWeb::error::eof) {
          return;
        }
        BOOST_LOG(debug) << "nvhttp HTTPS server transport error: "sv << ec.message();
      };
    }

    /**
     * @brief Configure client certificate verification callback executed after mTLS handshake.
     */
    void set_verify_callback(verify_callback_t cb) {
      verify_ = std::move(cb);
      if (verify_) {
        config.require_client_cert = true;
        on_verify_client = [this](const std::uint64_t connection_id, const std::uint8_t *cert_der, const std::size_t cert_der_len) {
          remember_tls_peer_cert(connection_id, cert_der, cert_der_len);
          auto client = verify_(cert_der, cert_der_len);
          if (!client) {
            return false;
          }
          return remember_verified_client(connection_id, std::move(*client));
        };
      } else {
        config.require_client_cert = false;
        on_verify_client = nullptr;
      }
    }

  private:
    verify_callback_t verify_;  ///< Callback that validates a client's TLS certificate after handshake.
  };

  /**
   * @brief HTTPS server type used for GameStream endpoints requiring TLS.
   */
  using https_server_t = SunshineHTTPSServer;

  /**
   * @brief Plain HTTP GameStream server with Sunshine's request size limit.
   */
  class SunshineHTTPServer: public SimpleWeb::Server<SimpleWeb::HTTP> {
  public:
    /**
     * @brief Initialize the plain HTTP server and reject oversized requests before buffering them.
     */
    SunshineHTTPServer() {
      config.max_request_streambuf_size = HTTP_MAX_REQUEST_SIZE;
      config.max_request_header_size = 64 * 1024;
      config.timeout_content = 30;
      // Nothing on this port authenticates: every connection stays in the pre-auth pool, so its
      // lifetime and its number of requests are capped (pairing needs one request per connection).
      http::connection_admission_t::install(*this, http::admission_limits_t {.pre_auth_requests = HTTP_MAX_REQUESTS_PER_CONNECTION}, false);
      serialize_gamestream_handlers(*this);
      on_connection_closed = [](const std::uint64_t connection_id) {
        forget_pairing_connection(connection_id);
      };
      on_request_header = [](const std::shared_ptr<Request> &request) {
        if (const auto slot = std::static_pointer_cast<http::connection_slot_t>(request->connection_context()); slot && !slot->admit_request()) {
          return false;
        }
        return http::validate_request_framing(request->raw_header, request->header, HTTP_MAX_REQUEST_SIZE);
      };
      on_error = [](const std::shared_ptr<Request> &, const SimpleWeb::error_code &ec) {
        if (ec == SimpleWeb::error::operation_aborted || ec == SimpleWeb::error::eof) {
          return;
        }
        BOOST_LOG(debug) << "nvhttp HTTP server transport error: "sv << ec.message();
      };
    }
  };

  /**
   * @brief Plain HTTP server type used for GameStream endpoints without TLS.
   */
  using http_server_t = SunshineHTTPServer;

  /**
   * @brief Internal HTTPS credential paths for the configuration server.
   */
  struct conf_intern_t {
    std::string servercert;  ///< Server certificate PEM string.
    std::string pkey;  ///< Private key PEM string or path.
  };

  conf_intern_t conf_intern;  ///< TLS credential paths loaded from Sunshine's runtime configuration.

  /**
   * @brief Certificate entry associated with a client name and UUID.
   */
  struct named_cert_t {
    std::string name;  ///< Human-readable name for this item.
    std::string uuid;  ///< Persistent Moonlight client UUID associated with the certificate.
    std::string cert;  ///< Certificate PEM string or path.
    bool enabled = true;  ///< Whether this persisted client entry may connect.
    std::vector<std::string> permissions;  ///< Granted secure-desktop-stream permissions (canonical names).
  };

  /**
   * @brief Persisted pairing data for one Moonlight client.
   */
  struct client_t {
    std::vector<named_cert_t> named_devices;  ///< Persisted Moonlight clients allowed to pair or reconnect.
  };

  // uniqueID, session
  std::unordered_map<std::string, pair_session_t, util::transparent_string_hash, std::equal_to<>> map_id_sess;  ///< Pairing sessions keyed by temporary unique ID.

  /**
   * @brief Get the mutex protecting pairing-session state.
   *
   * @return Mutex serializing pairing-session storage and lifecycle transitions.
   */
  std::mutex &map_id_sess_mutex() {
    static std::mutex mutex;
    return mutex;
  }

  client_t client_root;  ///< In-memory representation of the paired-client database.
  std::atomic<uint32_t> session_id_counter;  ///< Monotonic counter used to allocate GameStream session IDs.

  namespace {
    /**
     * @brief Registry of verified client identities for live HTTPS connections.
     */
    struct verified_connections_t {
      std::mutex mutex;  ///< Protects `entries`.
      std::unordered_map<std::uint64_t, verified_client_t> entries;  ///< Entries keyed by opaque connection ID.
    };

    /**
     * @brief Get the process-wide registry of verified HTTPS connections.
     *
     * @return Registry shared by all GameStream HTTPS servers.
     */
    verified_connections_t &verified_connections() {
      static verified_connections_t registry;
      return registry;
    }

    bool remember_verified_client(const std::uint64_t connection_id, verified_client_t client) {
      if (connection_id == 0) {
        return false;
      }
      auto &registry = verified_connections();
      std::scoped_lock lock {registry.mutex};
      registry.entries.insert_or_assign(connection_id, std::move(client));
      return true;
    }

    void forget_verified_client(const std::uint64_t connection_id) noexcept {
      if (connection_id == 0) {
        return;
      }
      auto &registry = verified_connections();
      std::scoped_lock lock {registry.mutex};
      registry.entries.erase(connection_id);
    }

    struct tls_peer_registry_t {
      std::mutex mutex;
      std::unordered_map<std::uint64_t, tls_peer_cert_t> entries;
    };

    tls_peer_registry_t &tls_peer_registry() {
      static tls_peer_registry_t registry;
      return registry;
    }

    void remember_tls_peer_cert(const std::uint64_t connection_id, const std::uint8_t *cert_der, const std::size_t cert_der_len) {
      if (connection_id == 0) {
        return;
      }
      if (!cert_der || cert_der_len == 0) {
        forget_tls_peer_cert(connection_id);
        return;
      }
      const unsigned char *der_ptr = cert_der;
      crypto::x509_t x509 {d2i_X509(nullptr, &der_ptr, static_cast<long>(cert_der_len))};
      if (!x509 || der_ptr != cert_der + cert_der_len) {
        forget_tls_peer_cert(connection_id);
        return;
      }
      const auto fp = crypto::cert_sha384(x509);
      if (!fp) {
        forget_tls_peer_cert(connection_id);
        return;
      }
      tls_peer_cert_t info {
        crypto::pem(x509),
        *fp,
        crypto::is_cnsa2_compliant_cert(x509),
      };
      auto &registry = tls_peer_registry();
      std::scoped_lock lock {registry.mutex};
      registry.entries.insert_or_assign(connection_id, std::move(info));
    }

    std::optional<tls_peer_cert_t> lookup_tls_peer_cert(const std::uint64_t connection_id) {
      if (connection_id == 0) {
        return std::nullopt;
      }
      auto &registry = tls_peer_registry();
      std::scoped_lock lock {registry.mutex};
      if (const auto it = registry.entries.find(connection_id); it != registry.entries.end()) {
        return it->second;
      }
      return std::nullopt;
    }

    void forget_tls_peer_cert(const std::uint64_t connection_id) noexcept {
      if (connection_id == 0) {
        return;
      }
      auto &registry = tls_peer_registry();
      std::scoped_lock lock {registry.mutex};
      registry.entries.erase(connection_id);
    }
  }  // namespace

  bool is_client_enabled(const X509 *certificate);

  std::optional<verified_client_t> verified_client(const req_https_t &request) {
    if (!request) {
      return std::nullopt;
    }

    const auto connection_id = request->connection_id();
    if (connection_id == 0) {
      return std::nullopt;
    }

    std::optional<verified_client_t> client;
    {
      auto &registry = verified_connections();
      std::scoped_lock lock {registry.mutex};
      if (const auto it = registry.entries.find(connection_id); it != registry.entries.end()) {
        client = it->second;
      }
    }
    if (!client) {
      return std::nullopt;
    }

    // The client may have been unpaired or disabled after this connection's handshake.
    const auto certificate = crypto::x509(client->cert);
    std::scoped_lock lock {client_auth_mutex()};
    if (!certificate || !is_client_enabled(certificate.get())) {
      return std::nullopt;
    }
    return client;
  }

  std::optional<std::string> verified_client_cert(const req_https_t &request) {
    if (auto client = verified_client(request)) {
      return std::move(client->cert);
    }
    return std::nullopt;
  }

  /**
   * @brief Case-insensitive map used for HTTP headers and query parameters.
   */
  using args_t = SimpleWeb::CaseInsensitiveMultimap;
  /**
   * @brief Shared HTTPS response object passed to GameStream handlers.
   */
  using resp_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response>;
  /**
   * @brief Shared HTTP response object passed to redirect and discovery handlers.
   */
  using resp_http_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response>;
  /**
   * @brief Shared HTTP request object received by redirect and discovery handlers.
   */
  using req_http_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request>;

  /**
   * @brief Certificate operations supported by the pairing API.
   */
  enum class op_e {
    ADD,  ///< Add certificate
    REMOVE  ///< Remove certificate
  };

  /**
   * @brief Read a named query argument from the HTTP request map.
   *
   * @param args Parsed query-string argument map.
   * @param name Query parameter name to read.
   * @param default_value Value returned when the parameter is absent.
   * @return Query parameter value, default value, or an empty string.
   */
  std::string get_arg(const args_t &args, const char *name, const char *default_value = nullptr) {
    auto it = args.find(name);
    if (it == std::end(args)) {
      if (default_value != nullptr) {
        return std::string(default_value);
      }

      throw std::out_of_range(name);
    }
    return it->second;
  }

  /**
   * @brief Persist the current state to its backing store.
   */
  void save_state() {
    pt::ptree root;

    if (fs::exists(config::nvhttp.file_state)) {
      try {
        pt::read_json(config::nvhttp.file_state, root);
      } catch (std::exception &e) {
        BOOST_LOG(error) << "Couldn't read "sv << config::nvhttp.file_state << ": "sv << e.what();
        return;
      }
    }

    root.erase("root"s);

    root.put("root.uniqueid", http::unique_id);
    client_t &client = client_root;
    pt::ptree node;

    pt::ptree named_cert_nodes;
    for (auto &named_cert : client.named_devices) {
      pt::ptree named_cert_node;
      named_cert_node.put("name"s, named_cert.name);
      named_cert_node.put("cert"s, named_cert.cert);
      named_cert_node.put("uuid"s, named_cert.uuid);
      named_cert_node.put("enabled"s, named_cert.enabled);
      pt::ptree permission_nodes;
      for (const auto &permission : named_cert.permissions) {
        pt::ptree permission_node;
        permission_node.put_value(permission);
        permission_nodes.push_back(std::make_pair(""s, permission_node));
      }
      named_cert_node.add_child("permissions"s, permission_nodes);
      named_cert_nodes.push_back(std::make_pair(""s, named_cert_node));
    }
    root.add_child("root.named_devices"s, named_cert_nodes);

    try {
      pt::write_json(config::nvhttp.file_state, root);
    } catch (std::exception &e) {
      BOOST_LOG(error) << "Couldn't write "sv << config::nvhttp.file_state << ": "sv << e.what();
      return;
    }
  }

  /**
   * @brief Convert a PEM certificate to Sunshine's canonical OpenSSL serialization.
   *
   * @param cert_pem PEM-encoded certificate to canonicalize.
   * @return Canonical PEM text, or an empty string when the certificate is invalid.
   */
  std::string canonical_certificate_pem(const std::string_view cert_pem) {
    auto certificate = crypto::x509(cert_pem);
    return certificate ? crypto::pem(certificate) : std::string {};
  }

  /**
   * @brief Rebuild the GameStream trust stores from enabled paired-client records.
   *
   * @note The caller must hold `client_auth_mutex()`.
   */
  void rebuild_client_cert_chain() {
    cert_chain.clear();
    for (const auto &named_cert : client_root.named_devices) {
      if (!named_cert.enabled) {
        continue;
      }

      auto certificate = crypto::x509(named_cert.cert);
      if (!certificate) {
        BOOST_LOG(warning) << "Ignoring invalid paired-client certificate"sv;
        continue;
      }

      if (config::nvhttp.require_cnsa2 && !crypto::is_cnsa2_compliant_cert(certificate)) {
        continue;
      }

      cert_chain.add(std::move(certificate));
    }
  }

  /**
   * @brief Check whether a certificate exactly matches an enabled paired-client record.
   *
   * @param certificate Parsed client certificate to compare by canonical X.509 identity.
   * @return `true` only when exactly one matching paired-client record is enabled.
   * @note The caller must hold `client_auth_mutex()`.
   */
  bool is_client_enabled(const X509 *certificate) {
    bool matched = false;
    for (const auto &named_cert : client_root.named_devices) {
      if (auto stored_certificate = crypto::x509(named_cert.cert); !stored_certificate || X509_cmp(stored_certificate.get(), certificate) != 0) {
        continue;
      }

      if (matched || !named_cert.enabled) {
        return false;
      }
      matched = true;
    }
    return matched;
  }

  /**
   * @brief Verify a client certificate against the exact enabled paired identity.
   *
   * @param certificate Parsed client certificate presented during the TLS handshake.
   * @return `nullptr` when authorized, otherwise a non-sensitive error string.
   * @note The caller must hold `client_auth_mutex()`.
   */
  const char *verify_client_certificate(X509 *certificate) {
    if (const auto verification_error = cert_chain.verify(certificate); verification_error) {
      return verification_error;
    }
    return is_client_enabled(certificate) ? nullptr : "Client certificate identity is not enabled";
  }

  /**
   * @brief Load state from its backing store.
   */
  void load_state() {
    if (!fs::exists(config::nvhttp.file_state)) {
      BOOST_LOG(info) << "File "sv << config::nvhttp.file_state << " doesn't exist"sv;
      http::unique_id = uuid_util::uuid_t::generate().string();
      return;
    }

    pt::ptree tree;
    try {
      pt::read_json(config::nvhttp.file_state, tree);
    } catch (std::exception &e) {
      BOOST_LOG(error) << "Couldn't read "sv << config::nvhttp.file_state << ": "sv << e.what();

      return;
    }

    auto unique_id_p = tree.get_optional<std::string>("root.uniqueid");
    if (!unique_id_p) {
      // This file doesn't contain moonlight credentials
      http::unique_id = uuid_util::uuid_t::generate().string();
      return;
    }
    http::unique_id = std::move(*unique_id_p);

    auto root = tree.get_child("root");
    client_t client;

    // Import from old format
    if (root.get_child_optional("devices")) {
      auto device_nodes = root.get_child("devices");
      for (auto &[_, device_node] : device_nodes) {
        auto uniqID = device_node.get<std::string>("uniqueid");

        if (device_node.count("certs")) {
          for (auto &[_, el] : device_node.get_child("certs")) {
            named_cert_t named_cert;
            named_cert.name = ""s;
            named_cert.cert = el.get_value<std::string>();
            named_cert.uuid = uuid_util::uuid_t::generate().string();
            client.named_devices.emplace_back(named_cert);
          }
        }
      }
    }

    if (root.count("named_devices")) {
      for (auto &[_, el] : root.get_child("named_devices")) {
        named_cert_t named_cert;
        named_cert.name = el.get_child("name").get_value<std::string>();
        named_cert.cert = el.get_child("cert").get_value<std::string>();
        named_cert.uuid = el.get_child("uuid").get_value<std::string>();
        named_cert.enabled = el.get<bool>("enabled", true);
        if (const auto permission_nodes = el.get_child_optional("permissions"); permission_nodes) {
          std::vector<std::string> names;
          for (const auto &[_, permission_node] : *permission_nodes) {
            names.push_back(permission_node.get_value<std::string>());
          }
          named_cert.permissions = sds::normalize_permissions(names);
        } else {
          named_cert.permissions = sds::normalize_permissions(config::sds.default_permissions);
        }
        client.named_devices.emplace_back(named_cert);
      }
    }

    for (auto &named_cert : client.named_devices) {
      auto canonical_certificate = canonical_certificate_pem(named_cert.cert);
      if (!canonical_certificate.empty()) {
        named_cert.cert = std::move(canonical_certificate);
      }
    }

    std::lock_guard lock {client_auth_mutex()};
    client_root = std::move(client);
    rebuild_client_cert_chain();
    if (config::nvhttp.require_cnsa2) {
      std::size_t legacy_count = 0;
      for (const auto &named_cert : client_root.named_devices) {
        if (const auto cert = crypto::x509(named_cert.cert); cert && !crypto::is_cnsa2_compliant_cert(cert)) {
          ++legacy_count;
        }
      }
      if (legacy_count > 0) {
        BOOST_LOG(warning) << legacy_count
                           << " paired client(s) use non-CNSA-2.0 certificates and are disabled while require_cnsa2 is enabled; re-pair or remove them"sv;
      }
    }
  }

  /**
   * @brief Add authorized client data.
   *
   * A completed pairing replaces all records with the same exact X.509 identity so legacy duplicate records cannot make the newly paired client fail authorization.
   *
   * @param name Human-readable name to assign.
   * @param cert Certificate data or object used by the operation.
   * @return Persistent UUID for the added client, or an empty string when the certificate is invalid.
   */
  std::string add_authorized_client(const std::string &name, std::string &&cert) {
    auto certificate = crypto::x509(cert);
    if (!certificate) {
      return {};
    }

    named_cert_t named_cert;
    named_cert.name = name;
    named_cert.cert = crypto::pem(certificate);
    named_cert.uuid = uuid_util::uuid_t::generate().string();
    named_cert.permissions = sds::normalize_permissions(config::sds.default_permissions);
    const auto uuid = named_cert.uuid;

    std::lock_guard lock {client_auth_mutex()};
    std::erase_if(client_root.named_devices, [&certificate](const named_cert_t &existing_client) {
      auto existing_certificate = crypto::x509(existing_client.cert);
      return existing_certificate && X509_cmp(existing_certificate.get(), certificate.get()) == 0;
    });
    client_root.named_devices.emplace_back(std::move(named_cert));
    rebuild_client_cert_chain();

    if (!config::sunshine.flags[config::flag::FRESH_STATE]) {
      save_state();
    }
    return uuid;
  }

  namespace {
    /**
     * @brief Validate that a GameStream `surroundParams` string contains 1 to 16 ASCII digits.
     *
     * @param params Candidate parameter value.
     * @return `true` when valid.
     */
    bool is_valid_surround_params_value(const std::string_view params) {
      return !params.empty() && params.size() <= 16 && std::ranges::all_of(params, [](const unsigned char ch) {
        return ch >= '0' && ch <= '9';
      });
    }

    /**
     * @brief Return `params` if valid (`^[0-9]{1,16}$`), otherwise an empty string.
     *
     * @param params Candidate parameter value.
     * @return Sanitized parameter value.
     */
    std::string sanitize_surround_params_value(const std::string_view params) {
      if (params.empty()) {
        return {};
      }
      if (!is_valid_surround_params_value(params)) {
        BOOST_LOG(warning) << "Ignoring invalid surroundParams parameter"sv;
        return {};
      }
      return std::string {params};
    }

    /**
     * @brief Write an HTTP 401 XML response and close the keep-alive socket after sending.
     *
     * @param response HTTPS response object.
     */
    void write_unauthorized(const resp_https_t &response) {
      pt::ptree tree;
      tree.put("root.<xmlattr>.status_code", 401);
      tree.put("root.<xmlattr>.status_message", "The client is not authorized. Certificate verification failed.");
      std::ostringstream data;
      pt::write_xml(data, tree);
      response->write(SimpleWeb::StatusCode::client_error_unauthorized, data.str());
      response->close_connection_after_response = true;
    }

    /**
     * @brief Validate client `sdsChromaMode` before touching display configuration.
     */
    bool validate_pre_probe_packed_chroma(
      std::string_view sds_chroma_mode,
      const rtsp_stream::launch_session_t &launch_session,
      std::string_view &error_msg
    ) {
      if (sds_chroma_mode.empty()) {
        return true;
      }
      if (sds_chroma_mode != video::PACKED_YCOCGR_MODE_NAME) {
        error_msg = "Invalid sdsChromaMode parameter";
        return false;
      }
      if (launch_session.enable_hdr || !video::compute_ycocgr_a1_layout(launch_session.width, launch_session.height).has_value()) {
        error_msg = "Unsupported sdsChromaMode configuration";
        return false;
      }
      return true;
    }

    /**
     * @brief Validate `sdsChromaMode` against the probed encoder and activate session packed mode.
     */
    bool activate_packed_chroma_after_probe(
      std::string_view sds_chroma_mode,
      rtsp_stream::launch_session_t &launch_session,
      bool no_active_sessions,
      bool &packed_activated,
      std::string_view &error_msg
    ) {
      if (sds_chroma_mode.empty()) {
        if (no_active_sessions) {
          video::clear_session_packed_ycocgr_mode();
        }
        return true;
      }

      int packed_mode = 0;
      if (!video::validate_packed_ycocgr_request(
            sds_chroma_mode,
            video::is_packed_ycocgr_encoder_active(),
            video::is_packed_ycocgr_supported(),
            1,
            launch_session.enable_hdr ? 1 : 0,
            launch_session.width,
            launch_session.height,
            packed_mode
          )) {
        error_msg = "Unsupported sdsChromaMode on active encoder";
        return false;
      }

      launch_session.packed_ycocgr_mode = packed_mode;
      if (packed_mode == 1) {
        video::set_session_packed_ycocgr_mode(1);
        packed_activated = true;
      }
      return true;
    }
  }  // namespace

  /**
   * @brief Create launch session.
   *
   * @param host_audio Host audio.
   * @param args Arguments forwarded to the callable or parser.
   * @param client Paired client verified on the connection that requested the launch.
   * @return Constructed launch session object.
   */
  std::shared_ptr<rtsp_stream::launch_session_t> make_launch_session(bool host_audio, const args_t &args, const verified_client_t &client) {
    auto launch_session = std::make_shared<rtsp_stream::launch_session_t>();

    launch_session->id = ++session_id_counter;

    const auto rikey_arg = get_arg(args, "rikey");
    if ((rikey_arg.size() != 32 && rikey_arg.size() != 64) || !std::all_of(rikey_arg.begin(), rikey_arg.end(), [](unsigned char ch) {
          return std::isxdigit(ch) != 0;
        })) {
      return nullptr;
    }
    auto rikey = util::from_hex_vec(rikey_arg, true);
    if (rikey.size() != 16 && rikey.size() != 32) {
      return nullptr;
    }
    if (config::nvhttp.require_cnsa2 && rikey.size() != 32) {
      BOOST_LOG(error) << "Rejecting 128-bit rikey while require_cnsa2 is enabled"sv;
      return nullptr;
    }
    std::copy(rikey.cbegin(), rikey.cend(), std::back_inserter(launch_session->gcm_key));
    OPENSSL_cleanse(rikey.data(), rikey.size());

    const auto kem_ct_it = args.find("sdsKemCt");
    const bool has_kem_ct = kem_ct_it != args.end() && !kem_ct_it->second.empty();
    if (has_kem_ct) {
      auto kem_ss = http::decapsulate_cnsa2_session_kem(kem_ct_it->second);
      if (!kem_ss || kem_ss->size() != 32) {
        BOOST_LOG(error) << "Rejecting launch/resume with invalid sdsKemCt hybrid KEM ciphertext"sv;
        return nullptr;
      }
      std::string ikm;
      ikm.reserve(kem_ss->size() + launch_session->gcm_key.size());
      ikm.append(reinterpret_cast<const char *>(kem_ss->data()), kem_ss->size());
      ikm.append(reinterpret_cast<const char *>(launch_session->gcm_key.data()), launch_session->gcm_key.size());
      auto combined = crypto::hkdf_sha384(ikm, "sds-cnsa2-session-kem-v2", rikey_arg, 32);
      OPENSSL_cleanse(ikm.data(), ikm.size());
      if (combined.size() != 32) {
        return nullptr;
      }
      launch_session->gcm_key = std::move(combined);
      launch_session->kem_applied = true;
    }

    launch_session->host_audio = host_audio;
    auto mode = std::stringstream(get_arg(args, "mode", "0x0x0"));
    // Split mode by the char "x", to populate width/height/fps
    int x = 0;
    std::string segment;
    while (std::getline(mode, segment, 'x')) {
      if (x == 0) {
        launch_session->width = atoi(segment.c_str());
      }
      if (x == 1) {
        launch_session->height = atoi(segment.c_str());
      }
      if (x == 2) {
        launch_session->fps = atoi(segment.c_str());
      }
      x++;
    }
    // Cap the session resolution up front so downstream consumers (e.g. the display device
    // configuration that switches the host display mode) target the actual streamed size
    // instead of the uncapped client request.
    config::cap_stream_resolution(launch_session->width, launch_session->height);
    launch_session->unique_id = (get_arg(args, "uniqueid", "unknown"));
    launch_session->appid = (int) util::from_view(get_arg(args, "appid", "unknown"));
    launch_session->enable_sops = util::from_view(get_arg(args, "sops", "0"));
    launch_session->surround_info = (int) util::from_view(get_arg(args, "surroundAudioInfo", "196610"));
    launch_session->surround_params = sanitize_surround_params_value(get_arg(args, "surroundParams", ""));
    launch_session->continuous_audio = util::from_view(get_arg(args, "continuousAudio", "0"));
    launch_session->gcmap = (int) util::from_view(get_arg(args, "gcmap", "0"));
    launch_session->enable_hdr = util::from_view(get_arg(args, "hdrMode", "0"));
    if (const auto match_it = args.find("sdsMatchRes"); match_it != args.end() && (match_it->second == "0" || match_it->second == "1")) {
      launch_session->sds_match_resolution = (match_it->second == "1");
    }
    if (const auto revert_it = args.find("sdsRevertRes"); revert_it != args.end() && (revert_it->second == "0" || revert_it->second == "1")) {
      launch_session->sds_revert_resolution = (revert_it->second == "1");
    }

    // Negotiate 22-byte domain-separated GCM AAD (`sdsGcmAad=1`)
    const auto sds_gcm_aad_arg = get_arg(args, "sdsGcmAad", "0");
    if (sds_gcm_aad_arg != "0"sv && sds_gcm_aad_arg != "1"sv) {
      BOOST_LOG(error) << "Rejecting launch/resume with invalid sdsGcmAad value"sv;
      return nullptr;
    }
    if (config::nvhttp.require_cnsa2 && sds_gcm_aad_arg != "1"sv) {
      BOOST_LOG(error) << "Rejecting launch/resume without sdsGcmAad=1 while require_cnsa2 is enabled"sv;
      return nullptr;
    }
    launch_session->rtsp_gcm_aad = (sds_gcm_aad_arg == "1"sv);

    const auto sds_channel_kdf_arg = get_arg(args, "sdsChannelKdf", "0");
    if (sds_channel_kdf_arg != "0"sv && sds_channel_kdf_arg != "1"sv) {
      BOOST_LOG(error) << "Rejecting launch/resume with invalid sdsChannelKdf value"sv;
      return nullptr;
    }

    // Encrypted RTSP is enabled with client reported corever >= 1
    auto corever = util::from_view(get_arg(args, "corever", "0"));
    if (config::nvhttp.require_cnsa2 && corever < 1) {
      BOOST_LOG(error) << "Rejecting plaintext RTSP (corever < 1) while require_cnsa2 is enabled"sv;
      return nullptr;
    }
    launch_session->client_cert = client.cert;
    launch_session->client_name = client.name;

    // Generate the unique identifiers for this connection that we will send later during RTSP handshake
    std::array<unsigned char, 8> raw_payload;
    RAND_bytes(raw_payload.data(), raw_payload.size());
    launch_session->av_ping_payload = util::hex_vec(raw_payload);
    RAND_bytes((unsigned char *) &launch_session->control_connect_data, sizeof(launch_session->control_connect_data));

    launch_session->iv.resize(16);
    uint32_t prepend_iv = util::endian::big<uint32_t>((int) util::from_view(get_arg(args, "rikeyid")));
    auto prepend_iv_p = (uint8_t *) &prepend_iv;
    std::copy(prepend_iv_p, prepend_iv_p + sizeof(prepend_iv), std::begin(launch_session->iv));

    if (launch_session->gcm_key.size() == 32 && (sds_channel_kdf_arg == "1"sv || has_kem_ct)) {
      launch_session->channel_keys = crypto::derive_session_stream_keys(
        launch_session->gcm_key,
        std::string_view {reinterpret_cast<const char *>(launch_session->iv.data()), sizeof(prepend_iv)}
      );
      if (!launch_session->channel_keys) {
        return nullptr;
      }
    }

    if (corever >= 1) {
      const auto &rtsp_key = launch_session->channel_keys ? launch_session->channel_keys->rtsp_key : launch_session->gcm_key;
      launch_session->rtsp_cipher = crypto::cipher::gcm_t {
        rtsp_key,
        false
      };
      launch_session->rtsp_iv_counter = 0;
    }
    launch_session->rtsp_url_scheme = launch_session->rtsp_cipher ? "rtspenc://"s : "rtsp://"s;
    return launch_session;
  }

  /**
   * @brief Write a completed response to the client waiting for PIN approval.
   *
   * @param sess Pairing session that owns the waiting response.
   * @param tree XML response body to write.
   * @return `true` when a live response was available.
   */
  bool write_pairing_response(pair_session_t &sess, const pt::ptree &tree) {
    std::ostringstream data;
    pt::write_xml(data, tree);

    auto &response = sess.async_insert_pin.response;
    if (response.has_left() && response.left()) {
      response.left()->close_connection_after_response = true;
      response.left()->write(data.str());
    } else if (response.has_right() && response.right()) {
      response.right()->close_connection_after_response = true;
      response.right()->write(data.str());
    } else {
      return false;
    }

    response = std::monostate {};
    return true;
  }

  /**
   * @brief Publish the final result of a pairing handshake.
   *
   * @param sess Pairing session whose waiter should be notified.
   * @param success Whether the client completed the authenticated handshake.
   */
  void complete_pairing(pair_session_t &sess, const bool success) {
    {
      std::lock_guard lock {sess.completion->mutex};
      if (sess.completion->result.has_value()) {
        return;
      }
      sess.completion->result = success;
    }
    sess.completion->condition.notify_all();
  }

  /**
   * @brief Expire stale pairing sessions while the session mutex is held.
   *
   * @param now Monotonic time used to evaluate session deadlines.
   */
  void expire_pair_sessions_unlocked(const std::chrono::steady_clock::time_point now) {
    for (auto it = map_id_sess.begin(); it != map_id_sess.end();) {
      if (it->second.async_insert_pin.expires_at > now) {
        ++it;
        continue;
      }

      pt::ptree tree;
      tree.put("root.paired", 0);
      tree.put("root.<xmlattr>.status_code", 408);
      tree.put("root.<xmlattr>.status_message", "Pairing session expired");
      write_pairing_response(it->second, tree);
      complete_pairing(it->second, false);
      it = map_id_sess.erase(it);
    }
  }

  namespace {
    /**
     * @brief Source and group a pairing session is charged to, grouped like connection admission
     *        (on-link IPv6 peers by address and scope inside a capped group, off-link ones by
     *        /64 inside a capped /56, loopback as one source).
     *
     * @param sess Pairing session.
     * @return Source and group.
     */
    http::connection_source_t pairing_source(const pair_session_t &sess) {
      return http::connection_source(sess.async_insert_pin.address, true, sess.async_insert_pin.local_address);
    }

    /**
     * @brief Whether a session still holds a parked response it could deliver.
     *
     * @param sess Pairing session.
     * @return `true` while the parked HTTP or HTTPS response is set.
     */
    bool has_parked_response(const pair_session_t &sess) {
      const auto &response = sess.async_insert_pin.response;
      return (response.has_left() && response.left()) || (response.has_right() && response.right());
    }

    /**
     * @brief Remove a session while the session mutex is held, answering its parked request.
     *
     * @param it Session to remove.
     */
    void replace_pair_session_unlocked(decltype(map_id_sess)::iterator it) {
      pt::ptree tree;
      tree.put("root.paired", 0);
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "Pairing request replaced by a newer one");
      write_pairing_response(it->second, tree);
      complete_pairing(it->second, false);
      map_id_sess.erase(it);
    }

    /**
     * @brief Replace one session among those `in_scope` accepts (mutex held): sessions still
     *        waiting for a PIN first, then the heaviest source (address), then the oldest.
     *
     * @param in_scope Which sessions may be replaced.
     * @return `true` when a session was removed.
     */
    bool replace_pair_session_in_unlocked(const std::function<bool(const http::connection_source_t &)> &in_scope) {
      std::map<std::string, std::size_t> per_source;
      for (const auto &[id, sess] : map_id_sess) {
        ++per_source[pairing_source(sess).key];
      }
      auto victim = map_id_sess.end();
      std::tuple<bool, std::size_t, std::chrono::steady_clock::time_point> victim_rank {};
      for (auto it = map_id_sess.begin(); it != map_id_sess.end(); ++it) {
        const auto source = pairing_source(it->second);
        if (!in_scope(source)) {
          continue;
        }
        const std::tuple<bool, std::size_t, std::chrono::steady_clock::time_point> rank {it->second.last_phase != PAIR_PHASE::NONE, ~per_source[source.key], it->second.async_insert_pin.expires_at};
        if (victim == map_id_sess.end() || rank < victim_rank) {
          victim = it;
          victim_rank = rank;
        }
      }
      if (victim == map_id_sess.end()) {
        return false;
      }
      replace_pair_session_unlocked(victim);
      return true;
    }

    /**
     * @brief Count the pending sessions per source key or per group (mutex held).
     *
     * @param by_group Count groups instead of sources.
     * @return Counts.
     */
    std::map<std::string, std::size_t> count_pair_sessions_unlocked(const bool by_group) {
      std::map<std::string, std::size_t> counts;
      for (const auto &[id, sess] : map_id_sess) {
        const auto source = pairing_source(sess);
        ++counts[by_group ? source.group : source.key];
      }
      return counts;
    }

    /**
     * @brief Make room in a full store for a session of `group` by the dynamic fair share (mutex held).
     * @details Same rule as connection admission: fair share = max(1, store size / active
     *          groups). A group at or above it replaces its own session; otherwise the group with
     *          the most sessions above it (ties: the oldest session), else the heaviest group.
     *
     * @param group Newcomer's group.
     * @return `true` when a session was removed.
     */
    bool make_pair_session_room_unlocked(const std::string &group) {
      const auto groups = count_pair_sessions_unlocked(true);
      const std::size_t active = groups.size() + (groups.contains(group) ? 0 : 1);
      const std::size_t fair = std::max<std::size_t>(1, MAX_PENDING_PAIRING_SESSIONS / active);
      std::string chosen = group;
      if (const auto own = groups.find(group); own == groups.end() || own->second < fair) {
        std::map<std::string, std::chrono::steady_clock::time_point> oldest;
        for (const auto &[id, sess] : map_id_sess) {
          auto [it, inserted] = oldest.try_emplace(pairing_source(sess).group, sess.async_insert_pin.expires_at);
          if (!inserted) {
            it->second = std::min(it->second, sess.async_insert_pin.expires_at);
          }
        }
        chosen.clear();
        bool above = false;
        for (const auto &[candidate, count] : groups) {
          const bool candidate_above = count > fair;
          if (above && !candidate_above) {
            continue;
          }
          if (chosen.empty() || (candidate_above && !above) || count > groups.at(chosen) || (count == groups.at(chosen) && oldest.at(candidate) < oldest.at(chosen))) {
            chosen = candidate;
            above = candidate_above;
          }
        }
      }
      return replace_pair_session_in_unlocked([&chosen](const http::connection_source_t &source) {
        return source.group == chosen;
      });
    }
  }  // namespace

  pair_session_insert_e insert_pair_session(pair_session_t sess, std::string &pairing_id) {
    std::scoped_lock lock {map_id_sess_mutex()};
    const auto now = std::chrono::steady_clock::now();
    expire_pair_sessions_unlocked(now);
    pairing_id.clear();

    if (const auto existing = map_id_sess.find(sess.client.uniqueID); existing != map_id_sess.end()) {
      // A session waiting for a PIN whose parked request can no longer be answered cannot be
      // completed: the client's retry replaces it (sessions entered on stdin park nothing).
      const auto &waiting = existing->second.async_insert_pin;
      if (existing->second.last_phase != PAIR_PHASE::NONE || waiting.connection_id == 0 || has_parked_response(existing->second)) {
        return pair_session_insert_e::ALREADY_EXISTS;
      }
      replace_pair_session_unlocked(existing);
    }
    // One source holds at most MAX_PENDING_PAIRING_SESSIONS_PER_SOURCE sessions; a capped IPv6
    // group (on-link /64, fe80::/64, off-link /56: their sources are free to one host) at most
    // half the store; and a full store makes room by the dynamic fair share, so a host with
    // many addresses cannot push out others' sessions.
    const auto source = pairing_source(sess);
    while (count_pair_sessions_unlocked(false)[source.key] >= MAX_PENDING_PAIRING_SESSIONS_PER_SOURCE && replace_pair_session_in_unlocked([&source](const http::connection_source_t &candidate) {
             return candidate.key == source.key;
           })) {
    }
    if (source.shared_prefix) {
      while (count_pair_sessions_unlocked(true)[source.group] >= MAX_PENDING_PAIRING_SESSIONS / 2 && replace_pair_session_in_unlocked([&source](const http::connection_source_t &candidate) {
               return candidate.group == source.group;
             })) {
      }
    }
    while (map_id_sess.size() >= MAX_PENDING_PAIRING_SESSIONS) {
      if (!make_pair_session_room_unlocked(source.group)) {
        return pair_session_insert_e::FULL;
      }
    }

    do {
      pairing_id = crypto::rand_alphabet(PAIRING_ID_SIZE, "0123456789abcdef"sv);
    } while (std::ranges::any_of(map_id_sess, [&](const auto &entry) {
      return entry.second.async_insert_pin.id == pairing_id;
    }));

    sess.async_insert_pin.id = pairing_id;
    sess.async_insert_pin.expires_at = now + PAIRING_SESSION_TIMEOUT;
    map_id_sess.try_emplace(sess.client.uniqueID, std::move(sess));
    return pair_session_insert_e::ADDED;
  }

  void forget_pairing_connection(const std::uint64_t connection_id) {
    if (connection_id == 0) {
      return;
    }
    std::scoped_lock lock {map_id_sess_mutex()};
    for (auto it = map_id_sess.begin(); it != map_id_sess.end();) {
      auto &sess = it->second;
      if (sess.last_phase == PAIR_PHASE::NONE && sess.async_insert_pin.connection_id == connection_id && has_parked_response(sess)) {
        complete_pairing(sess, false);
        it = map_id_sess.erase(it);
      } else {
        ++it;
      }
    }
  }

  bool evict_abandoned_pair_session(const std::string &unique_id) {
    std::scoped_lock lock {map_id_sess_mutex()};
    const auto sess_it = map_id_sess.find(unique_id);
    if (sess_it == map_id_sess.end() || sess_it->second.last_phase == PAIR_PHASE::NONE) {
      return false;
    }

    complete_pairing(sess_it->second, false);
    map_id_sess.erase(sess_it);
    return true;
  }

  bool is_valid_pairing_id(const std::string_view pairing_id) {
    return pairing_id.size() == PAIRING_ID_SIZE && std::ranges::all_of(pairing_id, [](const char character) {
             return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') || (character >= 'A' && character <= 'F');
           });
  }

  bool is_valid_pairing_pin(const std::string_view pin) {
    return pin.size() == 4 && std::ranges::all_of(pin, [](const char character) {
             return character >= '0' && character <= '9';
           });
  }

  bool is_valid_pairing_name(const std::string_view name) {
    return !name.empty() && name.size() <= MAX_PAIRING_CLIENT_NAME_SIZE;
  }

  void expire_pair_sessions(const std::chrono::steady_clock::time_point now) {
    std::scoped_lock lock {map_id_sess_mutex()};
    expire_pair_sessions_unlocked(now);
  }

  std::vector<pending_pairing_t> get_pending_pairings() {
    std::scoped_lock lock {map_id_sess_mutex()};
    expire_pair_sessions_unlocked(std::chrono::steady_clock::now());

    std::vector<const pair_session_t *> pending_sessions;
    pending_sessions.reserve(map_id_sess.size());
    for (const auto &[_, sess] : map_id_sess) {
      if (sess.last_phase == PAIR_PHASE::NONE) {
        pending_sessions.push_back(&sess);
      }
    }
    std::ranges::sort(pending_sessions, {}, [](const pair_session_t *sess) {
      return sess->async_insert_pin.expires_at;
    });

    std::vector<pending_pairing_t> result;
    result.reserve(pending_sessions.size());
    for (const auto *sess : pending_sessions) {
      result.push_back({
        .id = sess->async_insert_pin.id,
        .name = sess->async_insert_pin.device_name,
        .address = sess->async_insert_pin.address,
      });
    }
    return result;
  }

  bool cancel_pairing(const std::string_view pairing_id) {
    if (!is_valid_pairing_id(pairing_id)) {
      return false;
    }

    std::scoped_lock lock {map_id_sess_mutex()};
    expire_pair_sessions_unlocked(std::chrono::steady_clock::now());

    const auto sess_it = std::ranges::find_if(map_id_sess, [&](const auto &entry) {
      return entry.second.last_phase == PAIR_PHASE::NONE && entry.second.async_insert_pin.id == pairing_id;
    });
    if (sess_it == map_id_sess.end()) {
      return false;
    }

    pt::ptree tree;
    tree.put("root.paired", 0);
    tree.put("root.<xmlattr>.status_code", 400);
    tree.put("root.<xmlattr>.status_message", "Pairing request cancelled by operator");
    write_pairing_response(sess_it->second, tree);
    complete_pairing(sess_it->second, false);
    map_id_sess.erase(sess_it);
    return true;
  }

  void remove_session(const pair_session_t &sess) {
    std::scoped_lock lock {map_id_sess_mutex()};
    if (const auto sess_it = map_id_sess.find(sess.client.uniqueID); sess_it != map_id_sess.end()) {
      complete_pairing(sess_it->second, false);
      map_id_sess.erase(sess_it);
    }
  }

  /**
   * @brief Return the GameStream pairing failure response.
   *
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param status_msg Status msg.
   */
  void fail_pair(pair_session_t &sess, pt::ptree &tree, const std::string &status_msg) {
    tree.put("root.paired", 0);
    tree.put("root.<xmlattr>.status_code", 400);
    tree.put("root.<xmlattr>.status_message", status_msg);
    sess.failed = true;
    complete_pairing(sess, false);
  }

  /**
   * @brief Return the server certificate text for pairing responses.
   *
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param pin PIN supplied by the client during pairing.
   */
  namespace {
    void complete_pair_v2_init(pair_session_t &sess, pt::ptree &tree, const std::string &pin) {
      auto &v2 = *sess.v2_state;
      auto server_x509 = crypto::x509(conf_intern.servercert);
      auto server_pkey = crypto::pkey(conf_intern.pkey);
      const auto server_der = crypto::x509_der(server_x509);
      if (!server_x509 || !server_pkey || !server_der || server_der->size() > 65535) {
        fail_pair(sess, tree, "Server pairing credentials unavailable");
        return;
      }
      if (config::nvhttp.require_cnsa2 && !crypto::is_cnsa2_compliant_cert(server_x509)) {
        fail_pair(sess, tree, "Server certificate does not satisfy CNSA 2.0");
        return;
      }

      auto keys = crypto::derive_pair_v2_keys(pin, v2.transcript_hash);
      if (!keys) {
        fail_pair(sess, tree, "Failed to derive pairing keys");
        return;
      }
      auto cleanse_keys = util::fail_guard([&keys]() {
        keys->cleanse();
      });

      constexpr std::string_view server_sig_label = "SDS-PAIR-V2-SERVER-SIG\0"sv;
      std::string sig_msg;
      sig_msg.reserve(server_sig_label.size() + v2.transcript_hash.size());
      sig_msg.append(server_sig_label);
      sig_msg.append(reinterpret_cast<const char *>(v2.transcript_hash.data()), v2.transcript_hash.size());
      const auto server_sig = crypto::sign384(server_pkey, sig_msg);
      if (server_sig.empty() || server_sig.size() > 65535) {
        fail_pair(sess, tree, "Failed to sign pairing transcript");
        return;
      }

      std::string pt_s2c;
      pt_s2c.reserve(v2.server_fp.size() + 2 + server_der->size() + 2 + server_sig.size());
      pt_s2c.append(reinterpret_cast<const char *>(v2.server_fp.data()), v2.server_fp.size());
      const auto der_len = static_cast<std::uint16_t>(server_der->size());
      pt_s2c.push_back(static_cast<char>((der_len >> 8) & 0xFFu));
      pt_s2c.push_back(static_cast<char>(der_len & 0xFFu));
      pt_s2c.append(reinterpret_cast<const char *>(server_der->data()), server_der->size());
      const auto sig_len = static_cast<std::uint16_t>(server_sig.size());
      pt_s2c.push_back(static_cast<char>((sig_len >> 8) & 0xFFu));
      pt_s2c.push_back(static_cast<char>(sig_len & 0xFFu));
      pt_s2c.append(reinterpret_cast<const char *>(server_sig.data()), server_sig.size());

      std::array<std::uint8_t, 12> iv_s2c {};
      if (RAND_bytes(iv_s2c.data(), static_cast<int>(iv_s2c.size())) != 1) {
        fail_pair(sess, tree, "Failed to generate pairing nonce");
        return;
      }

      constexpr std::string_view s2c_aad_label = "SDS-PAIR-V2-S2C\0"sv;
      std::string aad_s2c;
      aad_s2c.reserve(s2c_aad_label.size() + v2.transcript_hash.size());
      aad_s2c.append(s2c_aad_label);
      aad_s2c.append(reinterpret_cast<const char *>(v2.transcript_hash.data()), v2.transcript_hash.size());

      const auto sealed = crypto::seal_aes256_gcm(keys->k_s2c, iv_s2c, aad_s2c, pt_s2c);
      if (!sealed) {
        fail_pair(sess, tree, "Failed to seal pairing payload");
        return;
      }

      v2.k_c2s = std::move(keys->k_c2s);
      v2.k_receipt = std::move(keys->k_receipt);

      tree.put("root.<xmlattr>.status_code", 200);
      tree.put("root.paired", 1);
      tree.put("root.pairingversion", 2);
      tree.put("root.servernonce", util::hex_vec(v2.server_nonce, true));
      tree.put("root.serverfp", util::hex_vec(v2.server_fp, true));
      tree.put("root.iv", util::hex_vec(iv_s2c, true));
      tree.put("root.payload", util::hex_vec(*sealed, true));
    }

    bool is_valid_unique_id(const std::string_view unique_id) {
      if (unique_id.empty() || unique_id.size() > 64) {
        return false;
      }
      return std::ranges::all_of(unique_id, [](const char ch) {
        return (ch >= '0' && ch <= '9') ||
               (ch >= 'a' && ch <= 'z') ||
               (ch >= 'A' && ch <= 'Z') ||
               ch == '_' || ch == '-' || ch == '.';
      });
    }

    bool is_hex_bytes(const std::string_view s, const std::size_t expected_bytes) {
      if (s.size() != expected_bytes * 2) {
        return false;
      }
      return std::ranges::all_of(s, [](const unsigned char ch) {
        return std::isxdigit(ch) != 0;
      });
    }

    bool is_hex_min_bytes(const std::string_view s, const std::size_t min_bytes) {
      if (s.size() < min_bytes * 2 || (s.size() % 2) != 0) {
        return false;
      }
      return std::ranges::all_of(s, [](const unsigned char ch) {
        return std::isxdigit(ch) != 0;
      });
    }

    bool is_client_cert_disabled_unlocked(const X509 *peer_x509) {
      if (!peer_x509) {
        return false;
      }
      for (const auto &existing : client_root.named_devices) {
        auto existing_x509 = crypto::x509(existing.cert);
        if (existing_x509 && X509_cmp(existing_x509.get(), peer_x509) == 0 && !existing.enabled) {
          return true;
        }
      }
      return false;
    }
  }  // namespace

  void getservercert(pair_session_t &sess, pt::ptree &tree, const std::string &pin) {
    if (sess.last_phase != PAIR_PHASE::NONE) {
      fail_pair(sess, tree, "Out of order call to getservercert");
      return;
    }
    sess.last_phase = PAIR_PHASE::GETSERVERCERT;

    if (sess.v2_state) {
      complete_pair_v2_init(sess, tree, pin);
      return;
    }

    if (config::nvhttp.require_cnsa2) {
      fail_pair(sess, tree, "CNSA 2.0 requires TLS 1.3 pairing via /pair-v2");
      return;
    }

    if (sess.async_insert_pin.salt.size() < 32) {
      fail_pair(sess, tree, "Salt too short");
      return;
    }

    std::string_view salt_view {sess.async_insert_pin.salt.data(), 32};

    auto salt = util::from_hex<std::array<uint8_t, 16>>(salt_view, true);

    auto key = crypto::gen_aes_key(salt, pin);
    sess.cipher_key = std::make_unique<crypto::aes_t>(key);

    tree.put("root.paired", 1);
    tree.put("root.plaincert", util::hex_vec(conf_intern.servercert, true));
    tree.put("root.<xmlattr>.status_code", 200);
  }

  /**
   * @brief Handle the client-challenge phase of GameStream pairing.
   *
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param challenge Client challenge bytes from the pairing request.
   */
  void clientchallenge(pair_session_t &sess, pt::ptree &tree, const std::string &challenge) {
    if (sess.last_phase != PAIR_PHASE::GETSERVERCERT) {
      fail_pair(sess, tree, "Out of order call to clientchallenge");
      return;
    }
    sess.last_phase = PAIR_PHASE::CLIENTCHALLENGE;

    if (!sess.cipher_key) {
      fail_pair(sess, tree, "Cipher key not set");
      return;
    }
    crypto::cipher::ecb_t cipher(*sess.cipher_key, false);

    std::vector<uint8_t> decrypted;
    cipher.decrypt(challenge, decrypted);

    auto x509 = crypto::x509(conf_intern.servercert);
    auto sign = crypto::signature(x509);
    auto serversecret = crypto::rand(16);

    decrypted.insert(std::end(decrypted), std::begin(sign), std::end(sign));
    decrypted.insert(std::end(decrypted), std::begin(serversecret), std::end(serversecret));

    auto hash = crypto::hash({(char *) decrypted.data(), decrypted.size()});
    auto serverchallenge = crypto::rand(16);

    std::string plaintext;
    plaintext.reserve(hash.size() + serverchallenge.size());

    plaintext.insert(std::end(plaintext), std::begin(hash), std::end(hash));
    plaintext.insert(std::end(plaintext), std::begin(serverchallenge), std::end(serverchallenge));

    std::vector<uint8_t> encrypted;
    cipher.encrypt(plaintext, encrypted);

    sess.serversecret = std::move(serversecret);
    sess.serverchallenge = std::move(serverchallenge);

    tree.put("root.paired", 1);
    tree.put("root.challengeresponse", util::hex_vec(encrypted, true));
    tree.put("root.<xmlattr>.status_code", 200);
  }

  /**
   * @brief Handle the server-challenge response phase of GameStream pairing.
   *
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param encrypted_response Encrypted response.
   */
  void serverchallengeresp(pair_session_t &sess, pt::ptree &tree, const std::string &encrypted_response) {
    if (sess.last_phase != PAIR_PHASE::CLIENTCHALLENGE) {
      fail_pair(sess, tree, "Out of order call to serverchallengeresp");
      return;
    }
    sess.last_phase = PAIR_PHASE::SERVERCHALLENGERESP;

    if (!sess.cipher_key || sess.serversecret.empty()) {
      fail_pair(sess, tree, "Cipher key or serversecret not set");
      return;
    }

    std::vector<uint8_t> decrypted;
    crypto::cipher::ecb_t cipher(*sess.cipher_key, false);

    cipher.decrypt(encrypted_response, decrypted);

    sess.clienthash = std::move(decrypted);

    auto serversecret = sess.serversecret;
    auto sign = crypto::sign256(crypto::pkey(conf_intern.pkey), serversecret);

    serversecret.insert(std::end(serversecret), std::begin(sign), std::end(sign));

    tree.put("root.pairingsecret", util::hex_vec(serversecret, true));
    tree.put("root.paired", 1);
    tree.put("root.<xmlattr>.status_code", 200);
  }

  /**
   * @brief Handle the client pairing-secret phase of GameStream pairing.
   *
   * @param sess Pairing session that owns the request state.
   * @param tree XML property tree used for the response body.
   * @param client_pairing_secret Client pairing secret.
   */
  void clientpairingsecret(pair_session_t &sess, pt::ptree &tree, const std::string &client_pairing_secret) {
    if (sess.last_phase != PAIR_PHASE::SERVERCHALLENGERESP) {
      fail_pair(sess, tree, "Out of order call to clientpairingsecret");
      return;
    }
    sess.last_phase = PAIR_PHASE::CLIENTPAIRINGSECRET;

    auto &client = sess.client;

    if (client_pairing_secret.size() <= 16) {
      fail_pair(sess, tree, "Client pairing secret too short");
      return;
    }

    std::string_view secret {client_pairing_secret.data(), 16};
    std::string_view sign {client_pairing_secret.data() + secret.size(), client_pairing_secret.size() - secret.size()};

    auto x509 = crypto::x509(client.cert);
    if (!x509) {
      fail_pair(sess, tree, "Invalid client certificate");
      return;
    }
    auto x509_sign = crypto::signature(x509);

    std::string data;
    data.reserve(sess.serverchallenge.size() + x509_sign.size() + secret.size());

    data.insert(std::end(data), std::begin(sess.serverchallenge), std::end(sess.serverchallenge));
    data.insert(std::end(data), std::begin(x509_sign), std::end(x509_sign));
    data.insert(std::end(data), std::begin(secret), std::end(secret));

    auto hash = crypto::hash(data);

    // if hash not correct, probably MITM
    bool same_hash = hash.size() == sess.clienthash.size() && std::equal(hash.begin(), hash.end(), sess.clienthash.begin());
    auto verify = crypto::verify256(crypto::x509(client.cert), secret, sign);
    bool paired = false;
    if (same_hash && verify) {
      // The client is now successfully paired and will be authorized to connect
      paired = !add_authorized_client(client.name, std::move(client.cert)).empty();
    }

    tree.put("root.paired", paired ? 1 : 0);
    tree.put("root.<xmlattr>.status_code", 200);
    complete_pairing(sess, paired);
  }

  template<class T>
  struct tunnel;

  /**
   * @brief HTTPS tunnel session used for encrypted client requests.
   */
  template<>
  struct tunnel<SunshineHTTPS> {
    static auto constexpr to_string = "HTTPS"sv;  ///< To string.
  };

  /**
   * @brief Plain HTTP server wrapper used for non-TLS endpoints.
   */
  template<>
  struct tunnel<SimpleWeb::HTTP> {
    static auto constexpr to_string = "NONE"sv;  ///< To string.
  };

  /**
   * @brief Write req details to the log.
   *
   * @param request HTTP request data from the client.
   */
  template<class T>
  void print_req(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    BOOST_LOG(debug) << "TUNNEL :: "sv << tunnel<T>::to_string;

    BOOST_LOG(debug) << "METHOD :: "sv << request->method;
    BOOST_LOG(debug) << "DESTINATION :: "sv << request->path;

    // Headers and query fields can carry pairing material and session keys.
  }

  /**
   * @brief Return a GameStream HTTP not-found response.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  template<class T>
  void not_found(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    print_req<T>(request);

    pt::ptree tree;
    tree.put("root.<xmlattr>.status_code", 404);

    std::ostringstream data;

    pt::write_xml(data, tree);
    response->write(data.str());

    *response
      << "HTTP/1.1 404 NOT FOUND\r\n"
      << data.str();

    response->close_connection_after_response = true;
  }

  /**
   * @brief Start a GameStream pairing session for a `getservercert` request.
   *
   * @tparam T HTTP server transport type.
   * @param response HTTP response retained while Web UI PIN approval is pending.
   * @param request HTTP request containing the client pairing parameters.
   * @param args Parsed request query parameters.
   * @param tree XML property tree used for immediate responses.
   * @param unique_id Client-provided pairing-session identifier.
   * @return `true` when the response remains pending for Web UI PIN approval.
   */
  template<class T>
  bool start_pairing_session(
    const std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> &response,
    const std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> &request,
    const args_t &args,
    pt::ptree &tree,
    const std::string &unique_id
  ) {
    const bool pin_stdin = config::sunshine.flags[config::flag::PIN_STDIN];
    auto make_session = [&]() {
      pair_session_t fresh_sess;
      fresh_sess.client.uniqueID = unique_id;
      fresh_sess.client.cert = util::from_hex_vec(get_arg(args, "clientcert"), true);
      fresh_sess.async_insert_pin.salt = get_arg(args, "salt");
      fresh_sess.async_insert_pin.device_name = get_arg(args, "devicename");
      fresh_sess.async_insert_pin.address = net::addr_to_normalized_string(boost::asio::ip::make_address(request->remote_endpoint().address().to_string()));
      fresh_sess.async_insert_pin.local_address = request->local_endpoint().address().to_string();
      if (!pin_stdin) {
        fresh_sess.async_insert_pin.response = response;
        fresh_sess.async_insert_pin.connection_id = request->connection_id();
      }

      BOOST_LOG(debug) << fresh_sess.client.cert;
      return fresh_sess;
    };

    std::string pairing_id;
    auto insert_result = insert_pair_session(make_session(), pairing_id);
    if (insert_result == pair_session_insert_e::ALREADY_EXISTS && evict_abandoned_pair_session(unique_id)) {
      // The previous handshake was abandoned mid-flight; the old session cannot resume,
      // so replace it with a fresh one and retry the insert once.
      insert_result = insert_pair_session(make_session(), pairing_id);
    }
    switch (insert_result) {
      using enum pair_session_insert_e;

      case ALREADY_EXISTS:
        tree.put("root.paired", 0);
        tree.put("root.<xmlattr>.status_code", 409);
        tree.put("root.<xmlattr>.status_message", "A pairing session with this uniqueid already exists");
        return false;
      case FULL:
        tree.put("root.paired", 0);
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message", "Too many pending pairing sessions");
        return false;
      case ADDED:
        break;
      default:
        // All enumerators are handled above; any other value cannot occur.
        std::unreachable();
    }

    if (!pin_stdin) {
      // The response waits for the operator's PIN, possibly for longer than the transport's
      // content timeout; it lives as long as the session (its connection closing drops it).
      response->set_wait_limit(PAIRING_SESSION_TIMEOUT);
#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
      system_tray::update_tray_require_pin();
#endif
      return true;
    }

    std::string pin;
    std::cout << "Please insert pin: "sv;
    std::getline(std::cin, pin);

    std::scoped_lock lock {map_id_sess_mutex()};
    expire_pair_sessions_unlocked(std::chrono::steady_clock::now());
    const auto sess_it = map_id_sess.find(unique_id);
    if (sess_it == map_id_sess.end() || sess_it->second.async_insert_pin.id != pairing_id) {
      tree.put("root.paired", 0);
      tree.put("root.<xmlattr>.status_code", 408);
      tree.put("root.<xmlattr>.status_message", "Pairing session expired");
      return false;
    }

    getservercert(sess_it->second, tree, pin);
    if (sess_it->second.failed) {
      map_id_sess.erase(sess_it);
    }
    return false;
  }

  /**
   * @brief Dispatch the top-level GameStream pairing request by phase.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  template<class T>
  void pair(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    print_req<T>(request);

    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      if (!verified_client(request)) {
        write_unauthorized(response);
        return;
      }
    }

    pt::ptree tree;

    auto fg = util::fail_guard([&tree, &response]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

    if (config::nvhttp.require_cnsa2) {
      if constexpr (std::is_same_v<SimpleWeb::HTTP, T>) {
        BOOST_LOG(warning) << "Rejecting plain HTTP /pair request while require_cnsa2 is enabled"sv;
      } else {
        BOOST_LOG(warning) << "Rejecting legacy AES-ECB /pair request while require_cnsa2 is enabled"sv;
      }
      tree.put("root.paired", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "CNSA 2.0 requires TLS 1.3 pairing via /pair-v2");
      return;
    }

    auto args = request->parse_query_string();
    if (args.find("uniqueid"s) == std::end(args)) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing uniqueid parameter");

      return;
    }

    auto uniqID {get_arg(args, "uniqueid")};

    const auto phrase_it = args.find("phrase");
    if (phrase_it != std::end(args) && phrase_it->second == "getservercert"sv) {
      if (start_pairing_session<T>(response, request, args, tree, uniqID)) {
        fg.disable();
      }
      return;
    }
    if (phrase_it != std::end(args) && phrase_it->second == "pairchallenge"sv) {
      tree.put("root.paired", 1);
      tree.put("root.<xmlattr>.status_code", 200);
      return;
    }

    std::scoped_lock lock {map_id_sess_mutex()};
    expire_pair_sessions_unlocked(std::chrono::steady_clock::now());
    auto sess_it = map_id_sess.find(uniqID);
    if (sess_it == std::end(map_id_sess)) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid uniqueid");

      return;
    }

    bool pairing_complete = false;
    if (const auto challenge_it = args.find("clientchallenge"); challenge_it != std::end(args)) {
      auto challenge = util::from_hex_vec(challenge_it->second, true);
      clientchallenge(sess_it->second, tree, challenge);
    } else if (const auto response_it = args.find("serverchallengeresp"); response_it != std::end(args)) {
      auto encrypted_response = util::from_hex_vec(response_it->second, true);
      serverchallengeresp(sess_it->second, tree, encrypted_response);
    } else if (const auto secret_it = args.find("clientpairingsecret"); secret_it != std::end(args)) {
      auto pairingsecret = util::from_hex_vec(secret_it->second, true);
      clientpairingsecret(sess_it->second, tree, pairingsecret);
      pairing_complete = true;
    } else {
      fail_pair(sess_it->second, tree, "Invalid pairing request");
    }

    if (pairing_complete || sess_it->second.failed) {
      map_id_sess.erase(sess_it);
    }
  }

  bool pin(const std::string_view pairing_id, const std::string &pin, std::string name) {
    if (!is_valid_pairing_id(pairing_id) || !is_valid_pairing_pin(pin) || !is_valid_pairing_name(name)) {
      return false;
    }

    std::shared_ptr<pairing_completion_t> completion;
    auto completion_deadline = std::chrono::steady_clock::time_point::min();
    {
      std::scoped_lock lock {map_id_sess_mutex()};
      const auto now = std::chrono::steady_clock::now();
      expire_pair_sessions_unlocked(now);
      const auto sess_it = std::ranges::find_if(map_id_sess, [&](const auto &entry) {
        return entry.second.last_phase == PAIR_PHASE::NONE && entry.second.async_insert_pin.id == pairing_id;
      });
      if (sess_it == map_id_sess.end()) {
        return false;
      }

      auto &sess = sess_it->second;
      pt::ptree tree;
      getservercert(sess, tree, pin);
      if (!sess.failed) {
        sess.client.name = std::move(name);
      }

      if (!write_pairing_response(sess, tree) || sess.failed) {
        complete_pairing(sess, false);
        map_id_sess.erase(sess_it);
        return false;
      }

      completion = sess.completion;
      completion_deadline = std::min(sess.async_insert_pin.expires_at, now + config::stream.ping_timeout);
    }

    {
      std::unique_lock lock {completion->mutex};
      if (completion->condition.wait_until(lock, completion_deadline, [&completion]() {
            return completion->result.has_value();
          })) {
        return *completion->result;
      }
    }

    std::scoped_lock lock {map_id_sess_mutex()};
    if (const auto sess_it = std::ranges::find_if(map_id_sess, [&](const auto &entry) {
          return entry.second.async_insert_pin.id == pairing_id && entry.second.completion == completion;
        });
        sess_it != map_id_sess.end()) {
      complete_pairing(sess_it->second, false);
      map_id_sess.erase(sess_it);
    }
    return false;
  }

  void pair_v2(const resp_https_t response, const req_https_t request) {
    print_req<SunshineHTTPS>(request);

    const auto tls_peer = lookup_tls_peer_cert(request->connection_id());
    if (!tls_peer) {
      write_unauthorized(response);
      return;
    }

    pt::ptree tree;
    auto fg = util::fail_guard([&tree, &response]() {
      std::ostringstream data;
      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

    auto fail_v2 = [&](const int status_code, const std::string &msg) {
      tree.put("root.paired", 0);
      tree.put("root.<xmlattr>.status_code", status_code);
      tree.put("root.<xmlattr>.status_message", msg);
    };

    const auto peer_x509 = crypto::x509(tls_peer->pem);
    if (!peer_x509) {
      fail_v2(401, "Invalid TLS client certificate");
      return;
    }

    if (config::nvhttp.require_cnsa2 && !tls_peer->cnsa2_compliant) {
      fail_v2(403, "Client certificate does not meet CNSA 2.0 requirements");
      return;
    }

    {
      std::lock_guard lock {client_auth_mutex()};
      if (is_client_cert_disabled_unlocked(peer_x509.get())) {
        fail_v2(403, "Client certificate is disabled");
        return;
      }
    }

    const auto server_x509 = crypto::x509(conf_intern.servercert);
    const auto server_fp = crypto::cert_sha384(server_x509);
    if (!server_x509 || !server_fp) {
      fail_v2(500, "Server pairing credentials unavailable");
      return;
    }
    if (config::nvhttp.require_cnsa2 && !crypto::is_cnsa2_compliant_cert(server_x509)) {
      fail_v2(403, "Server certificate does not satisfy CNSA 2.0");
      return;
    }

    auto args = request->parse_query_string();
    const auto uniqID = get_arg(args, "uniqueid", "");
    if (!is_valid_unique_id(uniqID)) {
      fail_v2(400, "Invalid uniqueid parameter");
      return;
    }

    const auto phrase = get_arg(args, "phrase", "");
    if (phrase == "init"sv) {
      const auto devicename = get_arg(args, "devicename", "");
      const auto salt_hex = get_arg(args, "salt", "");
      const auto client_nonce_hex = get_arg(args, "clientnonce", "");
      const auto client_fp_hex = get_arg(args, "clientfp", "");
      const auto client_cert_hex = get_arg(args, "clientcert", "");

      if (!is_valid_pairing_name(devicename)) {
        fail_v2(400, "Invalid devicename parameter");
        return;
      }
      if (!is_hex_bytes(salt_hex, 32) || !is_hex_bytes(client_nonce_hex, 32) || !is_hex_bytes(client_fp_hex, 48) || !is_hex_min_bytes(client_cert_hex, 1)) {
        fail_v2(400, "Invalid pairing parameters");
        return;
      }

      const auto salt = util::from_hex<std::array<std::uint8_t, 32>>(salt_hex, true);
      const auto client_nonce = util::from_hex<std::array<std::uint8_t, 32>>(client_nonce_hex, true);
      const auto client_fp = util::from_hex<std::array<std::uint8_t, 48>>(client_fp_hex, true);
      const auto client_cert_pem = util::from_hex_vec(client_cert_hex, true);
      const auto param_x509 = crypto::x509(client_cert_pem);

      if (!param_x509 || X509_cmp(param_x509.get(), peer_x509.get()) != 0 || !crypto::constant_time_eq(std::string_view {reinterpret_cast<const char *>(client_fp.data()), client_fp.size()}, std::string_view {reinterpret_cast<const char *>(tls_peer->sha384.data()), tls_peer->sha384.size()})) {
        fail_v2(403, "Client certificate fingerprint mismatch");
        return;
      }

      std::array<std::uint8_t, 32> server_nonce {};
      if (RAND_bytes(server_nonce.data(), static_cast<int>(server_nonce.size())) != 1) {
        fail_v2(500, "Failed to generate server nonce");
        return;
      }

      const auto transcript_hash = crypto::compute_pair_v2_transcript_hash(
        salt,
        client_nonce,
        server_nonce,
        tls_peer->sha384,
        *server_fp,
        uniqID
      );

      const bool pin_stdin = config::sunshine.flags[config::flag::PIN_STDIN];
      auto make_v2_session = [&]() {
        pair_session_t fresh_sess;
        fresh_sess.client.uniqueID = uniqID;
        fresh_sess.client.cert = tls_peer->pem;
        fresh_sess.async_insert_pin.device_name = devicename;
        fresh_sess.async_insert_pin.address = net::addr_to_normalized_string(boost::asio::ip::make_address(request->remote_endpoint().address().to_string()));
        fresh_sess.async_insert_pin.local_address = request->local_endpoint().address().to_string();
        if (!pin_stdin) {
          fresh_sess.async_insert_pin.response = response;
          fresh_sess.async_insert_pin.connection_id = request->connection_id();
        }
        pair_session_t::v2_state_t st;
        st.salt = salt;
        st.client_nonce = client_nonce;
        st.server_nonce = server_nonce;
        st.client_fp = tls_peer->sha384;
        st.server_fp = *server_fp;
        st.transcript_hash = transcript_hash;
        fresh_sess.v2_state.emplace(std::move(st));
        return fresh_sess;
      };

      std::string pairing_id;
      auto insert_result = insert_pair_session(make_v2_session(), pairing_id);
      if (insert_result == pair_session_insert_e::ALREADY_EXISTS && evict_abandoned_pair_session(uniqID)) {
        insert_result = insert_pair_session(make_v2_session(), pairing_id);
      }
      switch (insert_result) {
        using enum pair_session_insert_e;
        case ALREADY_EXISTS:
          fail_v2(409, "A pairing session with this uniqueid already exists");
          return;
        case FULL:
          fail_v2(503, "Too many pending pairing sessions");
          return;
        case ADDED:
          break;
        default:
          std::unreachable();
      }

      if (!pin_stdin) {
        response->set_wait_limit(PAIRING_SESSION_TIMEOUT);
#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
        system_tray::update_tray_require_pin();
#endif
        fg.disable();
        return;
      }

      std::string pin_str;
      std::cout << "Please insert pin: "sv;
      std::getline(std::cin, pin_str);

      std::scoped_lock lock {map_id_sess_mutex()};
      expire_pair_sessions_unlocked(std::chrono::steady_clock::now());
      const auto sess_it = map_id_sess.find(uniqID);
      if (sess_it == map_id_sess.end() || sess_it->second.async_insert_pin.id != pairing_id) {
        fail_v2(408, "Pairing session expired");
        return;
      }
      getservercert(sess_it->second, tree, pin_str);
      if (sess_it->second.failed) {
        map_id_sess.erase(sess_it);
      }
      return;
    }

    if (phrase == "confirm"sv) {
      const auto iv_hex = get_arg(args, "iv", "");
      const auto proof_hex = get_arg(args, "proof", "");
      if (!is_hex_bytes(iv_hex, 12) || !is_hex_min_bytes(proof_hex, crypto::cipher::tag_size)) {
        fail_v2(400, "Invalid pairing proof format");
        return;
      }
      const auto iv_c2s = util::from_hex<std::array<std::uint8_t, 12>>(iv_hex, true);
      const auto proof_bytes = util::from_hex_vec(proof_hex, true);

      std::optional<pair_session_t> sess_holder;
      {
        std::scoped_lock lock {map_id_sess_mutex()};
        expire_pair_sessions_unlocked(std::chrono::steady_clock::now());
        const auto sess_it = map_id_sess.find(uniqID);
        if (sess_it == map_id_sess.end() || !sess_it->second.v2_state || sess_it->second.last_phase != PAIR_PHASE::GETSERVERCERT) {
          fail_v2(400, "Invalid or out-of-order pairing session");
          return;
        }
        sess_holder.emplace(std::move(sess_it->second));
        map_id_sess.erase(sess_it);
      }

      auto &sess = *sess_holder;
      const auto &v2 = *sess.v2_state;
      const auto sess_x509 = crypto::x509(sess.client.cert);
      if (!sess_x509 || X509_cmp(sess_x509.get(), peer_x509.get()) != 0 || !crypto::constant_time_eq(std::string_view {reinterpret_cast<const char *>(tls_peer->sha384.data()), tls_peer->sha384.size()}, std::string_view {reinterpret_cast<const char *>(v2.client_fp.data()), v2.client_fp.size()})) {
        complete_pairing(sess, false);
        fail_v2(403, "TLS client identity changed mid-pairing");
        return;
      }

      constexpr std::string_view c2s_aad_label = "SDS-PAIR-V2-C2S\0"sv;
      std::string aad_c2s;
      aad_c2s.reserve(c2s_aad_label.size() + v2.transcript_hash.size());
      aad_c2s.append(c2s_aad_label);
      aad_c2s.append(reinterpret_cast<const char *>(v2.transcript_hash.data()), v2.transcript_hash.size());

      const auto opened = crypto::open_aes256_gcm(v2.k_c2s, iv_c2s, aad_c2s, proof_bytes);
      if (!opened || opened->size() < v2.client_fp.size() + 2) {
        complete_pairing(sess, false);
        fail_v2(403, "Pairing proof verification failed");
        return;
      }

      const std::size_t fp_len = v2.client_fp.size();
      const std::uint16_t sig_len = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>((*opened)[fp_len]) << 8) | static_cast<std::uint16_t>((*opened)[fp_len + 1])
      );
      if (opened->size() != fp_len + 2 + sig_len || sig_len == 0) {
        complete_pairing(sess, false);
        fail_v2(400, "Malformed pairing proof");
        return;
      }

      if (!crypto::constant_time_eq(
            std::string_view {reinterpret_cast<const char *>(opened->data()), fp_len},
            std::string_view {reinterpret_cast<const char *>(v2.client_fp.data()), fp_len}
          )) {
        complete_pairing(sess, false);
        fail_v2(403, "Client fingerprint mismatch in proof");
        return;
      }

      constexpr std::string_view client_sig_label = "SDS-PAIR-V2-CLIENT-SIG\0"sv;
      std::string client_sig_msg;
      client_sig_msg.reserve(client_sig_label.size() + v2.transcript_hash.size());
      client_sig_msg.append(client_sig_label);
      client_sig_msg.append(reinterpret_cast<const char *>(v2.transcript_hash.data()), v2.transcript_hash.size());
      const std::string_view client_sig_view {
        reinterpret_cast<const char *>(opened->data() + fp_len + 2),
        sig_len
      };
      if (!crypto::verify384(peer_x509, client_sig_msg, client_sig_view)) {
        complete_pairing(sess, false);
        fail_v2(403, "Client signature verification failed");
        return;
      }

      const std::string client_name = !sess.client.name.empty() ?
                                        sess.client.name :
                                        (!sess.async_insert_pin.device_name.empty() ? sess.async_insert_pin.device_name : "Moonlight Client"s);
      std::string cert_copy = tls_peer->pem;
      if (add_authorized_client(client_name, std::move(cert_copy)).empty()) {
        complete_pairing(sess, false);
        fail_v2(500, "Failed to persist authorized client");
        return;
      }

      std::array<std::uint8_t, 12> iv_r {};
      if (RAND_bytes(iv_r.data(), static_cast<int>(iv_r.size())) != 1) {
        complete_pairing(sess, false);
        fail_v2(500, "Failed to generate receipt nonce");
        return;
      }

      constexpr std::string_view receipt_pt_label = "SDS-PAIRED-V2\0"sv;
      std::string receipt_pt;
      receipt_pt.reserve(receipt_pt_label.size() + v2.transcript_hash.size());
      receipt_pt.append(receipt_pt_label);
      receipt_pt.append(reinterpret_cast<const char *>(v2.transcript_hash.data()), v2.transcript_hash.size());

      constexpr std::string_view receipt_aad_label = "SDS-PAIR-V2-RECEIPT\0"sv;
      std::string aad_r;
      aad_r.reserve(receipt_aad_label.size() + v2.transcript_hash.size());
      aad_r.append(receipt_aad_label);
      aad_r.append(reinterpret_cast<const char *>(v2.transcript_hash.data()), v2.transcript_hash.size());

      const auto sealed_receipt = crypto::seal_aes256_gcm(v2.k_receipt, iv_r, aad_r, receipt_pt);
      if (!sealed_receipt) {
        complete_pairing(sess, false);
        fail_v2(500, "Failed to seal pairing receipt");
        return;
      }

      tree.put("root.<xmlattr>.status_code", 200);
      tree.put("root.paired", 1);
      tree.put("root.pairingversion", 2);
      tree.put("root.iv", util::hex_vec(iv_r, true));
      tree.put("root.receipt", util::hex_vec(*sealed_receipt, true));
      complete_pairing(sess, true);
      return;
    }

    fail_v2(400, "Unsupported pairing phrase");
  }

  namespace {
    struct parsed_session_overrides_t {
      std::optional<std::string> encoder;
      std::optional<std::string> adapter;
      std::optional<std::string> capture_adapter;
      std::optional<std::string> display_backend;
      bool hevc_requested = false;
      std::optional<bool> match_resolution;
      std::optional<bool> revert_resolution;
    };

    bool is_allowed_session_encoder(std::string_view encoder) {
      static constexpr std::array<std::string_view, 9> allowed {
        "",
        "auto",
        "vaapi",
        "vulkan",
        "software",
        "nvenc",
        "quicksync",
        "amdvce",
        "videotoolbox",
      };
      return std::ranges::find(allowed, encoder) != allowed.end();
    }

    bool is_binary_flag_or_empty(std::string_view value) {
      return value.empty() || value == "0" || value == "1";
    }

    bool parse_tile_refinement_threshold(std::string_view value, int &threshold_out) {
      if (value.empty()) {
        return false;
      }
      int parsed = 0;
      const auto *begin = value.data();
      const auto *end = value.data() + value.size();
      const auto [ptr, ec] = std::from_chars(begin, end, parsed);
      if (ec != std::errc {} || ptr != end) {
        return false;
      }
      if (parsed < 0 || parsed > sds::tile_wire::MAX_CHROMA_ERROR_THRESHOLD) {
        return false;
      }
      threshold_out = parsed;
      return true;
    }

    bool validate_tile_refinement_request(
      std::string_view sds_tile_refinement,
      std::optional<std::string_view> sds_tile_refinement_threshold,
      const rtsp_stream::launch_session_t &launch_session,
      std::string_view sds_chroma_mode,
      bool &tile_refinement_out,
      int &tile_refinement_threshold_out,
      std::string_view &error_msg
    ) {
      tile_refinement_out = false;
      tile_refinement_threshold_out = sds::tile_wire::CHROMA_ERROR_THRESHOLD;
      if (!is_binary_flag_or_empty(sds_tile_refinement)) {
        error_msg = "Invalid sdsTileRefinement parameter";
        return false;
      }
      tile_refinement_out = (sds_tile_refinement == "1");
      if (sds_tile_refinement_threshold.has_value()) {
        if (!tile_refinement_out || !parse_tile_refinement_threshold(*sds_tile_refinement_threshold, tile_refinement_threshold_out)) {
          error_msg = "Invalid sdsTileRefinementThreshold parameter";
          return false;
        }
      }
      if (!tile_refinement_out) {
        return true;
      }
      if (launch_session.enable_hdr || !sds_chroma_mode.empty()) {
        error_msg = "sdsTileRefinement cannot be combined with HDR or sdsChromaMode";
        return false;
      }
      return true;
    }

    bool validate_lossless_request(
      std::string_view sds_lossless_mode,
      std::string_view sds_lossless_hash,
      std::string_view sds_lossless_encoder,
      const rtsp_stream::launch_session_t &launch_session,
      std::string_view sds_chroma_mode,
      bool &lossless_out,
      std::uint8_t &hash_algo_out,
      std::string &encoder_pref_out,
      std::string_view &error_msg
    ) {
      lossless_out = false;
      hash_algo_out = 1;  // crc32c default
      encoder_pref_out = config::sds.lossless_encoder.empty() ? std::string {"auto"} : config::sds.lossless_encoder;

      if (sds_lossless_mode.empty() || sds_lossless_mode == "0") {
        return true;
      }
      if (!is_binary_flag_or_empty(sds_lossless_mode)) {
        error_msg = "Invalid sdsLosslessMode parameter";
        return false;
      }
      lossless_out = (sds_lossless_mode == "1");
      if (!lossless_out) {
        return true;
      }
      if (!config::sds.lossless_video) {
        error_msg = "Lossless video mode is disabled on host";
        return false;
      }
      if (launch_session.enable_hdr || !sds_chroma_mode.empty() || launch_session.tile_refinement) {
        error_msg = "sdsLosslessMode cannot be combined with HDR, sdsChromaMode, or sdsTileRefinement";
        return false;
      }
      if (sds_lossless_hash.empty() || sds_lossless_hash == "crc32c") {
        hash_algo_out = 1;
      } else if (sds_lossless_hash == "blake3") {
        hash_algo_out = 2;
      } else if (sds_lossless_hash == "off" || sds_lossless_hash == "none") {
        hash_algo_out = 0;
      } else {
        error_msg = "Invalid sdsLosslessHash parameter";
        return false;
      }
      if (!sds_lossless_encoder.empty()) {
        if (sds_lossless_encoder != "auto" && sds_lossless_encoder != "gpu" && sds_lossless_encoder != "cpu") {
          error_msg = "Invalid sdsLosslessEncoder parameter";
          return false;
        }
        if (encoder_pref_out == "auto" || sds_lossless_encoder == "cpu") {
          encoder_pref_out = std::string {sds_lossless_encoder};
        }
      }
      return true;
    }

    std::string build_paired_sds_features() {
      std::string features = sds::server_features();
      const auto has_token = [&features](std::string_view token) {
        std::size_t pos = 0;
        while (pos < features.size()) {
          const auto comma = features.find(',', pos);
          const auto piece = (comma == std::string::npos) ?
                               std::string_view {features}.substr(pos) :
                               std::string_view {features}.substr(pos, comma - pos);
          if (piece == token) {
            return true;
          }
          if (comma == std::string::npos) {
            break;
          }
          pos = comma + 1;
        }
        return false;
      };
      const auto append_token = [&features, &has_token](std::string_view token) {
        if (has_token(token)) {
          return;
        }
        if (!features.empty()) {
          features.push_back(',');
        }
        features += token;
      };

      if (has_token("file_clipboard"sv)) {
        append_token("lazy_clipboard"sv);
      }
      if (has_token("files"sv)) {
        append_token("xdnd_drop"sv);
      }
      if (video::is_packed_ycocgr_supported()) {
        append_token("hw_ycocgr_444"sv);
      }
      append_token("host_encoder"sv);
      append_token("host_capture_adapter"sv);
      append_token("host_resolution"sv);
      if (platf::available_display_backends().size() > 1) {
        append_token("host_display_backend"sv);
      }
      append_token("adaptive_tile_refinement"sv);
      if (config::sds.lossless_video) {
        append_token("lossless_video"sv);
      }
      return features;
    }

    std::string join_available_encoders() {
      std::string out;
      for (const auto &enc : video::available_encoders()) {
        if (!out.empty()) {
          out.push_back(',');
        }
        out += enc;
      }
      return out;
    }

    std::optional<parsed_session_overrides_t> validate_session_overrides(
      const args_t &args,
      pt::ptree &tree,
      std::string_view root_flag_key
    ) {
      parsed_session_overrides_t parsed;
      const auto set_bad_request = [&](std::string_view msg) -> std::nullopt_t {
        tree.put(std::string {"root."} + std::string {root_flag_key}, 0);
        tree.put("root.<xmlattr>.status_code", 400);
        tree.put("root.<xmlattr>.status_message", std::string {msg});
        return std::nullopt;
      };

      if (const auto enc_it = args.find("sdsEncoder"); enc_it != args.end() && !enc_it->second.empty()) {
        if (!is_allowed_session_encoder(enc_it->second)) {
          return set_bad_request("Invalid sdsEncoder parameter");
        }
        if (enc_it->second != "auto") {
          parsed.encoder = enc_it->second;
        }
      }

      if (const auto ad_it = args.find("sdsAdapter"); ad_it != args.end() && !ad_it->second.empty()) {
        auto validated = platf::validate_render_adapter_id(ad_it->second);
        if (!validated) {
          return set_bad_request("Invalid sdsAdapter parameter");
        }
        parsed.adapter = std::move(validated);
      }

      if (const auto cap_it = args.find("sdsCaptureAdapter"); cap_it != args.end() && !cap_it->second.empty()) {
        auto validated = platf::validate_render_adapter_id(cap_it->second);
        if (!validated) {
          return set_bad_request("Invalid sdsCaptureAdapter parameter");
        }
        parsed.capture_adapter = std::move(validated);
      }

      if (const auto db_it = args.find("sdsDisplayBackend"); db_it != args.end() && !db_it->second.empty()) {
        if (db_it->second != "auto") {
          const auto backends = platf::available_display_backends();
          if (std::ranges::find(backends, db_it->second) == backends.end()) {
            return set_bad_request("Invalid sdsDisplayBackend parameter");
          }
          parsed.display_backend = db_it->second;
        }
      }

      const auto parse_bool_arg = [&](const char *key, bool &out) -> bool {
        const auto it = args.find(key);
        if (it == args.end() || it->second.empty()) {
          out = false;
          return true;
        }
        if (!is_binary_flag_or_empty(it->second)) {
          return false;
        }
        out = (it->second == "1");
        return true;
      };

      const auto parse_opt_bool_arg = [&](const char *key, std::optional<bool> &out) -> bool {
        const auto it = args.find(key);
        if (it == args.end() || it->second.empty()) {
          out.reset();
          return true;
        }
        if (!is_binary_flag_or_empty(it->second)) {
          return false;
        }
        out = (it->second == "1");
        return true;
      };

      if (!parse_bool_arg("sdsHevc", parsed.hevc_requested) || !parse_opt_bool_arg("sdsMatchRes", parsed.match_resolution) || !parse_opt_bool_arg("sdsRevertRes", parsed.revert_resolution)) {
        return set_bad_request("Invalid sds session flag");
      }

      return parsed;
    }

    void normalize_compressed_stream_dimensions(rtsp_stream::launch_session_t &launch_session) {
      if (launch_session.lossless_mode) {
        return;
      }
      if (launch_session.width > 0 && (launch_session.width % 2) != 0) {
        launch_session.width = std::max(2, launch_session.width & ~1);
      }
      if (launch_session.height > 0 && (launch_session.height % 2) != 0) {
        launch_session.height = std::max(2, launch_session.height & ~1);
      }
    }

    bool apply_session_overrides(
      const parsed_session_overrides_t &overrides,
      [[maybe_unused]] const rtsp_stream::launch_session_t &launch_session
    ) {
      platf::set_session_display_backend_override(overrides.display_backend);
      if (!platf::ensure_active_display_backend()) {
        return false;
      }
      platf::set_session_render_device_override(overrides.adapter);
      platf::set_session_capture_adapter_override(overrides.capture_adapter);
      video::set_session_encoder_override(overrides.encoder, overrides.hevc_requested, overrides.adapter.has_value());
#if defined(SUNSHINE_BUILD_WAYLAND) || defined(SUNSHINE_BUILD_X11)
      if (overrides.match_resolution.value_or(false) && launch_session.width > 0 && launch_session.height > 0 && launch_session.fps > 0) {
        const auto active_backend = platf::active_display_backend();
        const bool revert_mode = overrides.revert_resolution.value_or(true);
        bool matched = true;
  #ifdef SUNSHINE_BUILD_WAYLAND
        if (active_backend == "wayland") {
          matched = platf::wayland_mode::apply_and_maybe_save(
            launch_session.width,
            launch_session.height,
            launch_session.fps,
            revert_mode,
            config::video.output_name
          );
        }
  #endif
  #ifdef SUNSHINE_BUILD_X11
        if (active_backend == "x11") {
          matched = platf::x11_mode::apply_and_maybe_save(
            launch_session.width,
            launch_session.height,
            launch_session.fps,
            revert_mode,
            config::video.output_name
          );
        }
  #endif
        if (!matched) {
          BOOST_LOG(warning) << "Host resolution match skipped or refused for "
                             << launch_session.width << 'x' << launch_session.height << '@' << launch_session.fps
                             << " (" << active_backend << ')';
        }
      }
#endif
      return true;
    }

    /**
     * @brief Resolve the effective stream dimensions reported via `<sdsStreamWidth>` / `<sdsStreamHeight>`.
     *
     * For compressed/SDTR streams, returns the post-clamp `launch_session.width x launch_session.height`.
     * For bit-exact SDLL lossless streams, queries the active post-override display resolution when available.
     *
     * @param launch_session Negotiated launch session parameters.
     * @return Effective `{width, height}` when positive, or `std::nullopt`.
     */
    std::optional<std::pair<int, int>> resolve_negotiated_stream_dimensions(const rtsp_stream::launch_session_t &launch_session) {
      int w = launch_session.width;
      int h = launch_session.height;
      if (launch_session.lossless_mode) {
        std::optional<std::pair<int, int>> active_res;
#if defined(SUNSHINE_BUILD_WAYLAND) || defined(SUNSHINE_BUILD_X11)
        const auto active_backend = platf::active_display_backend();
  #ifdef SUNSHINE_BUILD_WAYLAND
        if (!active_res && active_backend == "wayland") {
          active_res = platf::wayland_mode::query_output_resolution(config::video.output_name);
        }
  #endif
  #ifdef SUNSHINE_BUILD_X11
        if (!active_res && active_backend == "x11") {
          active_res = platf::x11_mode::query_output_resolution(config::video.output_name);
        }
  #endif
#endif
        if (!active_res) {
          active_res = display_device::query_active_resolution(config::video.output_name);
        }
        if (active_res && active_res->first > 0 && active_res->second > 0) {
          w = active_res->first;
          h = active_res->second;
        }
      }
      if (w > 0 && h > 0) {
        return std::pair {w, h};
      }
      return std::nullopt;
    }

    void revert_session_overrides_and_display() {
      display_device::revert_configuration();
#ifdef SUNSHINE_BUILD_WAYLAND
      platf::wayland_mode::revert_if_saved();
#endif
#ifdef SUNSHINE_BUILD_X11
      platf::x11_mode::revert_if_saved();
#endif
      platf::set_session_display_backend_override(std::nullopt);
      platf::set_session_capture_adapter_override(std::nullopt);
      video::clear_session_encoder_override();
      video::clear_session_packed_ycocgr_mode();
    }
  }  // namespace

  uint32_t get_codec_mode_flags() {
    uint32_t codec_mode_flags = SCM_H264;
    if (video::last_encoder_probe_supported_yuv444_for_codec[0]) {
      codec_mode_flags |= SCM_H264_HIGH8_444;
    }
    if (video::active_hevc_mode >= 2) {
      codec_mode_flags |= SCM_HEVC;
      if (video::last_encoder_probe_supported_yuv444_for_codec[1]) {
        codec_mode_flags |= SCM_HEVC_REXT8_444;
      }
    }
    if ((video::active_hevc_mode == 3 || video::active_hevc_mode == 5) && video::last_encoder_probe_supported_dynamic_range_for_codec[1]) {
      codec_mode_flags |= SCM_HEVC_MAIN10;
    }
    if ((video::active_hevc_mode == 4 || video::active_hevc_mode == 5) && video::last_encoder_probe_supported_dynamic_range_yuv444_for_codec[1]) {
      codec_mode_flags |= SCM_HEVC_REXT10_444;
    }

    if (video::active_av1_mode >= 2) {
      codec_mode_flags |= SCM_AV1_MAIN8;
      if (video::last_encoder_probe_supported_yuv444_for_codec[2]) {
        codec_mode_flags |= SCM_AV1_HIGH8_444;
      }
    }
    if ((video::active_av1_mode == 3 || video::active_av1_mode == 5) && video::last_encoder_probe_supported_dynamic_range_for_codec[2]) {
      codec_mode_flags |= SCM_AV1_MAIN10;
    }
    if ((video::active_av1_mode == 4 || video::active_av1_mode == 5) && video::last_encoder_probe_supported_dynamic_range_yuv444_for_codec[2]) {
      codec_mode_flags |= SCM_AV1_HIGH10_444;
    }
    return codec_mode_flags;
  }

  /**
   * @brief Build the GameStream server-info response.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  template<class T>
  void serverinfo(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    print_req<T>(request);

    if constexpr (std::is_same_v<SimpleWeb::HTTP, T>) {
      if (config::nvhttp.require_cnsa2) {
        pt::ptree tree;
        tree.put("root.<xmlattr>.status_code", 403);
        tree.put("root.<xmlattr>.status_message", "CNSA 2.0 requires HTTPS TLS 1.3");
        std::ostringstream data;
        pt::write_xml(data, tree);
        response->write(SimpleWeb::StatusCode::client_error_forbidden, data.str());
        response->close_connection_after_response = true;
        return;
      }
    }

    int pair_status = 0;
    bool is_verified_https_client = false;
    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      if (verified_client(request)) {
        is_verified_https_client = true;
        auto args = request->parse_query_string();
        auto clientID = args.find("uniqueid"s);

        if (clientID != std::end(args)) {
          pair_status = 1;
        }
      } else {
        const auto tls_peer = lookup_tls_peer_cert(request->connection_id());
        const auto peer_x509 = tls_peer ? crypto::x509(tls_peer->pem) : crypto::x509_t {nullptr};
        if (!tls_peer || !peer_x509) {
          write_unauthorized(response);
          return;
        }
        {
          std::lock_guard lock {client_auth_mutex()};
          if (is_client_cert_disabled_unlocked(peer_x509.get())) {
            write_unauthorized(response);
            return;
          }
        }
        if (config::nvhttp.require_cnsa2 && !tls_peer->cnsa2_compliant) {
          pt::ptree tree;
          tree.put("root.<xmlattr>.status_code", 403);
          tree.put("root.<xmlattr>.status_message", "Client certificate does not meet CNSA 2.0 requirements");
          std::ostringstream data;
          pt::write_xml(data, tree);
          response->write(SimpleWeb::StatusCode::client_error_forbidden, data.str());
          response->close_connection_after_response = true;
          return;
        }
      }
    }

    const auto local_addr = boost::asio::ip::make_address(request->local_endpoint().address().to_string());

    pt::ptree tree;

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put("root.hostname", config::nvhttp.sunshine_name);

    tree.put("root.appversion", VERSION);
    tree.put("root.GfeVersion", GFE_VERSION);
    tree.put("root.uniqueid", http::unique_id);
    tree.put("root.HttpsPort", net::map_port(PORT_HTTPS));
    tree.put("root.ExternalPort", net::map_port(PORT_HTTP));
    tree.put("root.MaxLumaPixelsHEVC", video::active_hevc_mode > 1 ? "1869449984" : "0");

    // Only include the MAC address for requests sent from paired clients over HTTPS.
    // For unpaired HTTPS or legacy HTTP requests, use a placeholder MAC address that Moonlight knows to ignore.
    if (is_verified_https_client) {
      tree.put("root.mac", platf::get_mac_address(net::addr_to_normalized_string(local_addr)));
    } else {
      tree.put("root.mac", "00:00:00:00:00:00");
    }

    // Moonlight clients track LAN IPv6 addresses separately from LocalIP which is expected to
    // always be an IPv4 address. If we return that same IPv6 address here, it will clobber the
    // stored LAN IPv4 address. To avoid this, we need to return an IPv4 address in this field
    // when we get a request over IPv6.
    //
    // HACK: We should return the IPv4 address of local interface here, but we don't currently
    // have that implemented. For now, we will emulate the behavior of GFE+GS-IPv6-Forwarder,
    // which returns 127.0.0.1 as LocalIP for IPv6 connections. Moonlight clients with IPv6
    // support know to ignore this bogus address.
    if (local_addr.is_v6() && !local_addr.to_v6().is_v4_mapped()) {
      tree.put("root.LocalIP", "127.0.0.1");
    } else {
      tree.put("root.LocalIP", net::addr_to_normalized_string(local_addr));
    }

    const uint32_t codec_mode_flags = get_codec_mode_flags();
    tree.put("root.ServerCodecModeSupport", codec_mode_flags);

    if (!config::nvhttp.external_ip.empty()) {
      tree.put("root.ExternalIP", config::nvhttp.external_ip);
    }

    auto current_appid = proc::proc.running();
    tree.put("root.PairStatus", pair_status);
    tree.put("root.PairingVersion", 2);
    tree.put("root.currentgame", current_appid);
    tree.put("root.state", current_appid > 0 ? "SUNSHINE_SERVER_BUSY" : "SUNSHINE_SERVER_FREE");

    // Public TLS 1.3 discovery advertises pairing protocol version and CNSA 2.0 policy without leaking paired telemetry.
    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      tree.put("root.sdsPairingVersion", 2);
      tree.put("root.sdsCnsa2Required", config::nvhttp.require_cnsa2 ? 1 : 0);
    }

    // secure-desktop-stream feature discovery (DESIGN 3.1), only for paired HTTPS clients.
    if (is_verified_https_client) {
      tree.put("root.sdsGcmAad", 1);
      tree.put("root.sdsChannelKdf", 1);
      if (video::is_packed_ycocgr_supported()) {
        tree.put(
          "root.sdsPacked444MaxSize",
          std::format("{}x{}", video::PACKED_YCOCGR_MAX_ENC_W, video::PACKED_YCOCGR_MAX_ENC_H)
        );
      }
      tree.put("root.sdsVersion", sds::PROTOCOL_VERSION);
      tree.put("root.sdsHostOs", platf::host_os_name());
      if (const auto build = sds::build_info(); !build.commit.empty() || !build.version.empty()) {
        if (!build.commit.empty()) {
          tree.put("root.sdsBuildCommit", build.commit);
        }
        if (!build.version.empty()) {
          tree.put("root.sdsBuildVersion", build.version);
        }
      }
      tree.put("root.sdsFeatures", build_paired_sds_features());
      tree.put("root.sdsEncoders", join_available_encoders());
      tree.put("root.sdsSoftwareCodecModeSupport", video::software_codec_mode_flags());
      tree.put("root.sdsLosslessBackends", sds::lossless::available_encoder_backends());
      if (const auto backends = platf::available_display_backends(); !backends.empty()) {
        std::string joined;
        for (const auto &b : backends) {
          if (!joined.empty()) {
            joined.push_back(',');
          }
          joined += b;
        }
        tree.put("root.sdsDisplayBackends", joined);
        tree.put("root.sdsDefaultDisplayBackend", platf::default_display_backend());
      }
      tree.put("root.sdsCnsa2Suite", "CNSA-2.0-MLKEM1024-X25519-MLDSA87-ED25519-SLHDSA256F-AES256GCM-SHA384");

      const auto sinfo_args = request->parse_query_string();
      if (get_arg(sinfo_args, "sdsPqcManifest", "0") == "1") {
        if (const auto manifest = http::build_cnsa2_signed_manifest(conf_intern.servercert)) {
          tree.put("root.sdsPqcCertSha384", manifest->cert_sha384_hex);
          tree.put("root.sdsPqcKemPk", manifest->kem_pk_hex);
          tree.put("root.sdsPqcSigPk", manifest->sig_pk_hex);
          tree.put("root.sdsSlhDsaPk", manifest->slh_pk_hex);
          tree.put("root.sdsPqcHybridSig", manifest->hybrid_sig_hex);
          tree.put("root.sdsPqcSlhSig", manifest->slh_sig_hex);
        }
      }

      pt::ptree adapters_tree;
      for (const auto &adapter : platf::enumerate_render_adapters()) {
        pt::ptree adapter_node;
        adapter_node.put("ID", adapter.id);
        adapter_node.put("Name", adapter.name);
        adapter_node.put("Vendor", adapter.vendor);
        if (!adapter.pci_slot.empty()) {
          adapter_node.put("PciSlot", adapter.pci_slot);
        }
        adapter_node.put("Default", adapter.is_default ? 1 : 0);
        adapter_node.put("CaptureDefault", adapter.is_capture_default ? 1 : 0);
        adapters_tree.push_back(std::make_pair("Adapter", std::move(adapter_node)));
      }
      tree.add_child("root.sdsAdapters", adapters_tree);
    }

    std::ostringstream data;

    pt::write_xml(data, tree);
    response->write(data.str());
    response->close_connection_after_response = true;
  }

  nlohmann::json get_all_clients() {
    nlohmann::json named_cert_nodes = nlohmann::json::array();
    std::lock_guard lock {client_auth_mutex()};
    for (const auto &named_cert : client_root.named_devices) {
      const auto certificate = crypto::x509(named_cert.cert);
      nlohmann::json named_cert_node;
      named_cert_node["name"] = named_cert.name;
      named_cert_node["uuid"] = named_cert.uuid;
      named_cert_node["enabled"] = named_cert.enabled;
      named_cert_node["permissions"] = named_cert.permissions;
      named_cert_node["cnsa2_compliant"] = certificate && crypto::is_cnsa2_compliant_cert(certificate);
      named_cert_nodes.push_back(named_cert_node);
    }

    return named_cert_nodes;
  }

  std::vector<std::string> get_all_client_certs() {
    std::vector<std::string> certs;
    std::lock_guard lock {client_auth_mutex()};
    certs.reserve(client_root.named_devices.size());
    for (const auto &named_cert : client_root.named_devices) {
      if (!named_cert.cert.empty()) {
        certs.push_back(named_cert.cert);
      }
    }
    return certs;
  }

  /**
   * @brief Build the GameStream application list response.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void applist(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);
    if (!verified_client(request)) {
      write_unauthorized(response);
      return;
    }

    proc::refresh(config::stream.file_apps);

    pt::ptree tree;

    auto g = util::fail_guard([&tree, &response]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

    auto &apps = tree.add_child("root", pt::ptree {});

    apps.put("<xmlattr>.status_code", 200);

    for (auto &proc : proc::proc.get_apps()) {
      pt::ptree app;

      app.put("IsHdrSupported"s, video::active_hevc_mode >= 3 ? 1 : 0);
      app.put("AppTitle"s, proc.name);
      app.put("ID", proc.id);

      apps.push_back(std::make_pair("App", app));
    }
  }

  /**
   * @brief Launch the requested application for a GameStream session.
   *
   * @param host_audio Host audio.
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void launch(bool &host_audio, resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    const auto client = verified_client(request);
    if (!client) {
      write_unauthorized(response);
      return;
    }

    pt::ptree tree;
    bool revert_display_configuration {false};
    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      if (tree.empty()) {
        BOOST_LOG(error) << EMPTY_PROPERTY_TREE_ERROR_MSG;
      }

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;

      if (revert_display_configuration) {
        revert_session_overrides_and_display();
      }
    });

    auto args = request->parse_query_string();
    if (
      args.find("rikey"s) == std::end(args) ||
      args.find("rikeyid"s) == std::end(args) ||
      args.find("localAudioPlayMode"s) == std::end(args) ||
      args.find("appid"s) == std::end(args)
    ) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing a required launch parameter");

      return;
    }

    if (const auto rikey_arg = get_arg(args, "rikey"); (rikey_arg.size() != 32 && rikey_arg.size() != 64) || !std::all_of(rikey_arg.begin(), rikey_arg.end(), [](unsigned char ch) {
                                                         return std::isxdigit(ch) != 0;
                                                       })) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid rikey parameter length");
      return;
    }

    if (const auto surround_it = args.find("surroundParams"); surround_it != args.end() && !surround_it->second.empty() && !is_valid_surround_params_value(surround_it->second)) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid surroundParams parameter");
      return;
    }

    const auto session_overrides = validate_session_overrides(args, tree, "gamesession"sv);
    if (!session_overrides) {
      return;
    }

    const auto sds_chroma_mode = get_arg(args, "sdsChromaMode", "");
    if (!sds_chroma_mode.empty() && sds_chroma_mode != video::PACKED_YCOCGR_MODE_NAME) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid sdsChromaMode parameter");
      return;
    }
    const auto sds_tile_refinement = get_arg(args, "sdsTileRefinement", "");
    std::optional<std::string_view> sds_tile_refinement_threshold;
    if (const auto it = args.find("sdsTileRefinementThreshold"); it != args.end()) {
      sds_tile_refinement_threshold = std::string_view {it->second};
    }
    const auto sds_lossless_mode = get_arg(args, "sdsLosslessMode", "");
    const auto sds_lossless_hash = get_arg(args, "sdsLosslessHash", "");
    const auto sds_lossless_encoder = get_arg(args, "sdsLosslessEncoder", "");

    auto appid = util::from_view(get_arg(args, "appid"));

    auto current_appid = proc::proc.running();
    if (current_appid > 0) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "An app is already running on this host");

      return;
    }

    host_audio = util::from_view(get_arg(args, "localAudioPlayMode"));
    auto launch_session = make_launch_session(host_audio, args, *client);
    if (!launch_session) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid launch session parameters");
      return;
    }

    std::string_view chroma_error;
    if (!validate_pre_probe_packed_chroma(sds_chroma_mode, *launch_session, chroma_error)) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }
    if (!validate_tile_refinement_request(
          sds_tile_refinement,
          sds_tile_refinement_threshold,
          *launch_session,
          sds_chroma_mode,
          launch_session->tile_refinement,
          launch_session->tile_refinement_threshold,
          chroma_error
        )) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }
    if (!validate_lossless_request(
          sds_lossless_mode,
          sds_lossless_hash,
          sds_lossless_encoder,
          *launch_session,
          sds_chroma_mode,
          launch_session->lossless_mode,
          launch_session->lossless_hash_algo,
          launch_session->lossless_encoder_pref,
          chroma_error
        )) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }

    normalize_compressed_stream_dimensions(*launch_session);

    bool packed_activated = false;
    auto packed_guard = util::fail_guard([&packed_activated]() {
      if (packed_activated) {
        video::clear_session_packed_ycocgr_mode();
      }
    });

    const bool no_active_sessions = (rtsp_stream::session_count() == 0);
    if (no_active_sessions) {
      // The display should be restored in case something fails as there are no other sessions.
      revert_display_configuration = true;

      if (!apply_session_overrides(*session_overrides, *launch_session)) {
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message", "Failed to switch display backend");
        tree.put("root.gamesession", 0);

        return;
      }

      // We want to prepare display only if there are no active sessions at
      // the moment. This should be done before probing encoders as it could
      // change the active displays.
      display_device::configure_display(config::video, *launch_session);
    }

    // Probe encoders before compressed streaming whenever no session is active
    // or an earlier lossless-only session skipped encoder probing (`chosen_encoder == nullptr`).
    if (!launch_session->lossless_mode && (no_active_sessions || !video::has_chosen_encoder()) && video::probe_encoders()) {
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "Failed to initialize video capture/encoding. Is a display connected and turned on?");
      tree.put("root.gamesession", 0);

      return;
    }

    if (!activate_packed_chroma_after_probe(sds_chroma_mode, *launch_session, no_active_sessions, packed_activated, chroma_error)) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }

    auto encryption_mode = net::encryption_mode_for_address(boost::asio::ip::make_address(request->remote_endpoint().address().to_string()));
    if ((!launch_session->rtsp_cipher && (encryption_mode == config::ENCRYPTION_MODE_MANDATORY || config::nvhttp.require_cnsa2)) || (config::nvhttp.require_cnsa2 && launch_session->gcm_key.size() != 32)) {
      BOOST_LOG(error) << "Rejecting client that cannot comply with mandatory/CNSA 2.0 encryption requirement"sv;

      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Encryption is mandatory for this host but unsupported by the client");
      tree.put("root.gamesession", 0);

      return;
    }

    if (appid > 0) {
      auto err = proc::proc.execute((int) appid, launch_session);
      if (err) {
        tree.put("root.<xmlattr>.status_code", err);
        tree.put("root.<xmlattr>.status_message", "Failed to start the specified application");
        tree.put("root.gamesession", 0);

        return;
      }
    }

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put(
      "root.sessionUrl0",
      std::format(
        "{}{}:{}",
        launch_session->rtsp_url_scheme,
        net::addr_to_url_escaped_string(boost::asio::ip::make_address(request->local_endpoint().address().to_string())),
        static_cast<int>(net::map_port(rtsp_stream::RTSP_SETUP_PORT))
      )
    );
    tree.put("root.gamesession", 1);
    tree.put("root.sdsGcmAad", launch_session->rtsp_gcm_aad ? 1 : 0);
    tree.put("root.sdsChannelKdf", launch_session->channel_keys.has_value() ? 1 : 0);
    tree.put("root.sdsKem", launch_session->kem_applied ? 1 : 0);
    if (const auto dims = resolve_negotiated_stream_dimensions(*launch_session)) {
      tree.put("root.sdsStreamWidth", dims->first);
      tree.put("root.sdsStreamHeight", dims->second);
    }

    rtsp_stream::launch_session_raise(launch_session);
    packed_activated = false;

    // Stream was started successfully, we will revert the config when the app or session terminates
    revert_display_configuration = false;
  }

  /**
   * @brief Resume an existing GameStream session.
   *
   * @param host_audio Host audio.
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void resume(bool &host_audio, resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    const auto client = verified_client(request);
    if (!client) {
      write_unauthorized(response);
      return;
    }

    pt::ptree tree;
    bool revert_display_configuration {false};
    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      if (tree.empty()) {
        BOOST_LOG(error) << EMPTY_PROPERTY_TREE_ERROR_MSG;
      }

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;

      if (revert_display_configuration) {
        revert_session_overrides_and_display();
      }
    });

    auto current_appid = proc::proc.running();
    if (current_appid == 0) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "No running app to resume");

      return;
    }

    auto args = request->parse_query_string();
    if (
      args.find("rikey"s) == std::end(args) ||
      args.find("rikeyid"s) == std::end(args)
    ) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing a required resume parameter");

      return;
    }

    if (const auto rikey_arg = get_arg(args, "rikey"); (rikey_arg.size() != 32 && rikey_arg.size() != 64) || !std::all_of(rikey_arg.begin(), rikey_arg.end(), [](unsigned char ch) {
                                                         return std::isxdigit(ch) != 0;
                                                       })) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid rikey parameter length");
      return;
    }

    if (const auto surround_it = args.find("surroundParams"); surround_it != args.end() && !surround_it->second.empty() && !is_valid_surround_params_value(surround_it->second)) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid surroundParams parameter");
      return;
    }

    const auto session_overrides = validate_session_overrides(args, tree, "resume"sv);
    if (!session_overrides) {
      return;
    }

    const auto sds_chroma_mode = get_arg(args, "sdsChromaMode", "");
    if (!sds_chroma_mode.empty() && sds_chroma_mode != video::PACKED_YCOCGR_MODE_NAME) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid sdsChromaMode parameter");
      return;
    }
    const auto sds_tile_refinement = get_arg(args, "sdsTileRefinement", "");
    std::optional<std::string_view> sds_tile_refinement_threshold;
    if (const auto it = args.find("sdsTileRefinementThreshold"); it != args.end()) {
      sds_tile_refinement_threshold = std::string_view {it->second};
    }
    const auto sds_lossless_mode = get_arg(args, "sdsLosslessMode", "");
    const auto sds_lossless_hash = get_arg(args, "sdsLosslessHash", "");
    const auto sds_lossless_encoder = get_arg(args, "sdsLosslessEncoder", "");

    // Newer Moonlight clients send localAudioPlayMode on /resume too,
    // so we should use it if it's present in the args and there are
    // no active sessions we could be interfering with.
    const bool no_active_sessions {rtsp_stream::session_count() == 0};
    if (no_active_sessions && args.find("localAudioPlayMode"s) != std::end(args)) {
      host_audio = util::from_view(get_arg(args, "localAudioPlayMode"));
    }
    const auto launch_session = make_launch_session(host_audio, args, *client);
    if (!launch_session) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid launch session parameters");
      return;
    }

    std::string_view chroma_error;
    if (!validate_pre_probe_packed_chroma(sds_chroma_mode, *launch_session, chroma_error)) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }
    if (!validate_tile_refinement_request(
          sds_tile_refinement,
          sds_tile_refinement_threshold,
          *launch_session,
          sds_chroma_mode,
          launch_session->tile_refinement,
          launch_session->tile_refinement_threshold,
          chroma_error
        )) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }
    if (!validate_lossless_request(
          sds_lossless_mode,
          sds_lossless_hash,
          sds_lossless_encoder,
          *launch_session,
          sds_chroma_mode,
          launch_session->lossless_mode,
          launch_session->lossless_hash_algo,
          launch_session->lossless_encoder_pref,
          chroma_error
        )) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }

    normalize_compressed_stream_dimensions(*launch_session);

    bool packed_activated = false;
    auto packed_guard = util::fail_guard([&packed_activated]() {
      if (packed_activated) {
        video::clear_session_packed_ycocgr_mode();
      }
    });

    if (no_active_sessions) {
      revert_display_configuration = true;
      if (!apply_session_overrides(*session_overrides, *launch_session)) {
        tree.put("root.resume", 0);
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message", "Failed to switch display backend");

        return;
      }

      // We want to prepare display only if there are no active sessions at
      // the moment. This should be done before probing encoders as it could
      // change the active displays.
      display_device::configure_display(config::video, *launch_session);
    }

    // Probe encoders before compressed streaming whenever no session is active
    // or an earlier lossless-only session skipped encoder probing (`chosen_encoder == nullptr`).
    if (!launch_session->lossless_mode && (no_active_sessions || !video::has_chosen_encoder()) && video::probe_encoders()) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "Failed to initialize video capture/encoding. Is a display connected and turned on?");

      return;
    }

    if (!activate_packed_chroma_after_probe(sds_chroma_mode, *launch_session, no_active_sessions, packed_activated, chroma_error)) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", chroma_error);
      return;
    }

    auto encryption_mode = net::encryption_mode_for_address(boost::asio::ip::make_address(request->remote_endpoint().address().to_string()));
    if ((!launch_session->rtsp_cipher && (encryption_mode == config::ENCRYPTION_MODE_MANDATORY || config::nvhttp.require_cnsa2)) || (config::nvhttp.require_cnsa2 && launch_session->gcm_key.size() != 32)) {
      BOOST_LOG(error) << "Rejecting client that cannot comply with mandatory/CNSA 2.0 encryption requirement"sv;

      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Encryption is mandatory for this host but unsupported by the client");
      tree.put("root.resume", 0);

      return;
    }

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put(
      "root.sessionUrl0",
      std::format(
        "{}{}:{}",
        launch_session->rtsp_url_scheme,
        net::addr_to_url_escaped_string(boost::asio::ip::make_address(request->local_endpoint().address().to_string())),
        static_cast<int>(net::map_port(rtsp_stream::RTSP_SETUP_PORT))
      )
    );
    tree.put("root.resume", 1);
    tree.put("root.sdsGcmAad", launch_session->rtsp_gcm_aad ? 1 : 0);
    tree.put("root.sdsChannelKdf", launch_session->channel_keys.has_value() ? 1 : 0);
    tree.put("root.sdsKem", launch_session->kem_applied ? 1 : 0);
    if (const auto dims = resolve_negotiated_stream_dimensions(*launch_session)) {
      tree.put("root.sdsStreamWidth", dims->first);
      tree.put("root.sdsStreamHeight", dims->second);
    }

    rtsp_stream::launch_session_raise(launch_session);
    revert_display_configuration = false;
    packed_activated = false;
  }

  /**
   * @brief Check whether cel.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void cancel(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);
    if (!verified_client(request)) {
      write_unauthorized(response);
      return;
    }

    pt::ptree tree;
    auto g = util::fail_guard([&tree, &response]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

    tree.put("root.cancel", 1);
    tree.put("root.<xmlattr>.status_code", 200);

    rtsp_stream::terminate_sessions();

    if (proc::proc.running() > 0) {
      proc::proc.terminate();
    }

    // The config needs to be reverted regardless of whether "proc::proc.terminate()" was called or not.
    revert_session_overrides_and_display();
  }

  /**
   * @brief Return an application asset requested by the client.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void appasset(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);
    if (!verified_client(request)) {
      write_unauthorized(response);
      return;
    }

    auto args = request->parse_query_string();
    auto app_image = proc::proc.get_app_image((int) util::from_view(get_arg(args, "appid")));

    std::ifstream in(app_image, std::ios::binary);
    if (!in.is_open()) {
      BOOST_LOG(warning) << "Couldn't open app image at path ["sv << app_image << ']';
      response->write(SimpleWeb::StatusCode::client_error_not_found);
      response->close_connection_after_response = true;
      return;
    }

    SimpleWeb::CaseInsensitiveMultimap headers;
    headers.emplace("Content-Type", "image/png");
    response->write(SimpleWeb::StatusCode::success_ok, in, headers);
    response->close_connection_after_response = true;
  }

  void setup(const std::string &pkey, const std::string &cert) {
    conf_intern.pkey = pkey;
    conf_intern.servercert = cert;
  }

  /**
   * @brief Check whether a paired client certificate is allowed to connect and retrieve its friendly name.
   *
   * @param cert_pem PEM-encoded client certificate to look up.
   * @return Pair of (bool enabled, string name) where "enabled" is True when the client certificate belongs to an
             enabled device and "name" is the friendly client name set during pairing.
   */
  std::pair<bool, std::string> get_client_status(const std::string_view cert_pem);

  /**
   * @brief Verify the DER-encoded client certificate presented on a completed TLS handshake against the paired clients.
   *
   * @param cert_der DER-encoded leaf certificate bytes.
   * @param cert_der_len Length of `cert_der` in bytes.
   * @return Verified client identity, or no value when the client must be denied.
   */
  std::optional<verified_client_t> verify_client_connection(const std::uint8_t *cert_der, const std::size_t cert_der_len) {
    const unsigned char *der_ptr = cert_der;
    crypto::x509_t x509 {
      (cert_der && cert_der_len > 0) ? d2i_X509(nullptr, &der_ptr, static_cast<long>(cert_der_len)) : nullptr
    };
    if (!x509 || der_ptr != cert_der + cert_der_len) {
      BOOST_LOG(info) << "unknown -- denied"sv;
      return std::nullopt;
    }

    bool verified = false;

    auto fg = util::fail_guard([&]() {
      std::array<char, 256> subject_name;

      X509_NAME_oneline(X509_get_subject_name(x509.get()), subject_name.data(), subject_name.size());

      BOOST_LOG(debug) << subject_name.data() << " -- "sv << (verified ? "verified"sv : "denied"sv);
    });

    if (config::nvhttp.require_cnsa2 && !crypto::is_cnsa2_compliant_cert(x509)) {
      BOOST_LOG(warning) << "Rejecting non-CNSA-2.0 client certificate while require_cnsa2 is enabled"sv;
      return std::nullopt;
    }

    std::lock_guard lock {client_auth_mutex()};
    auto err_str = verify_client_certificate(x509.get());
    if (err_str) {
      if (std::string_view(err_str) == crypto::UNPAIRED_CERTIFICATE_ERROR) {
        BOOST_LOG(debug) << "SSL Verification :: "sv << err_str;
      } else {
        BOOST_LOG(warning) << "SSL Verification error :: "sv << err_str;
      }

      return std::nullopt;
    }

    // Check if this client is enabled
    auto pem = crypto::pem(x509);
    auto [enabled, client_name] = get_client_status(pem);
    if (!enabled) {
      BOOST_LOG(info) << "Client is disabled -- denied"sv;
      return std::nullopt;
    }

    verified = true;
    return verified_client_t {std::move(pem), std::move(client_name)};
  }

  void start() {
    platf::set_thread_name("nvhttp");
    auto shutdown_event = mail::man->event<bool>(mail::shutdown);

    auto port_http = net::map_port(PORT_HTTP);
    auto port_https = net::map_port(PORT_HTTPS);
    auto address_family = net::af_from_enum_string(config::sunshine.address_family);

    bool clean_slate = config::sunshine.flags[config::flag::FRESH_STATE];

    if (!clean_slate) {
      load_state();
    }

    auto pkey = file_handler::read_file(config::nvhttp.pkey.c_str());
    auto cert = file_handler::read_file(config::nvhttp.cert.c_str());
    setup(pkey, cert);

    // resume doesn't always get the parameter "localAudioPlayMode"
    // launch will store it in host_audio
    bool host_audio {};

    https_server_t https_server {config::nvhttp.cert, config::nvhttp.pkey};
    http_server_t http_server;

    // Verify certificates after establishing connection
    https_server.set_verify_callback(verify_client_connection);

    https_server.on_verify_failed = [](resp_https_t resp, req_https_t req) {
      pt::ptree tree;
      auto g = util::fail_guard([&tree, &resp]() {
        std::ostringstream data;

        pt::write_xml(data, tree);
        resp->write(data.str());
        resp->close_connection_after_response = true;
      });

      tree.put("root.<xmlattr>.status_code"s, 401);
      tree.put("root.<xmlattr>.query"s, req->path);
      tree.put("root.<xmlattr>.status_message"s, "The client is not authorized. Certificate verification failed."s);
    };

    https_server.default_resource["GET"] = not_found<SunshineHTTPS>;
    https_server.resource["^/serverinfo$"]["GET"] = serverinfo<SunshineHTTPS>;
    https_server.config.allow_unverified_pairing_path = true;
    https_server.resource["^/pair$"]["GET"] = [](auto resp, auto req) {
      pair<SunshineHTTPS>(resp, req);
    };
    https_server.resource["^/pair-v2$"]["GET"] = pair_v2;
    https_server.resource["^/applist$"]["GET"] = applist;
    https_server.resource["^/appasset$"]["GET"] = appasset;
    https_server.resource["^/launch$"]["GET"] = [&host_audio](auto resp, auto req) {
      launch(host_audio, resp, req);
    };
    https_server.resource["^/resume$"]["GET"] = [&host_audio](auto resp, auto req) {
      resume(host_audio, resp, req);
    };
    https_server.resource["^/cancel$"]["GET"] = cancel;
    sds::start();
    sds::http::register_routes(https_server);  // SDS-MERGE: keep max_request_streambuf_size >= sds::max_request_body_size()

    https_server.config.reuse_address = true;
    https_server.config.address = net::get_bind_address(address_family);
    https_server.config.port = port_https;

    http_server.default_resource["GET"] = not_found<SimpleWeb::HTTP>;
    http_server.resource["^/serverinfo$"]["GET"] = serverinfo<SimpleWeb::HTTP>;
    http_server.resource["^/pair$"]["GET"] = [](auto resp, auto req) {
      pair<SimpleWeb::HTTP>(resp, req);
    };
    sds::http::register_plain_http_guard(http_server);

    http_server.config.reuse_address = true;
    http_server.config.address = net::get_bind_address(address_family);
    http_server.config.port = port_http;

    auto accept_and_run = [&](auto *web_server) {
      try {
        std::string name = "nvhttp::" + std::to_string(web_server->config.port);
        platf::set_thread_name(name);
        web_server->start();
      } catch (const std::exception &err) {
        // It's possible the exception gets thrown after calling http_server->stop() from a different thread
        if (shutdown_event->peek()) {
          return;
        }

        BOOST_LOG(fatal) << "Couldn't start http server on ports ["sv << port_http << ", "sv << port_https << "]: "sv << err.what();
        shutdown_event->raise(true);
        return;
      }
    };
    std::jthread ssl {accept_and_run, &https_server};
    std::jthread tcp {accept_and_run, &http_server};

    // Wait for any event
    shutdown_event->view();

    // Release parked long-polls and in-flight sds responses while the servers still exist.
    sds::stop();
    https_server.stop();
    http_server.stop();

    ssl.join();
    tcp.join();
  }

  void erase_all_clients() {
    std::lock_guard lock {client_auth_mutex()};
    client_root = {};
    cert_chain.clear();
    save_state();
  }

  bool unpair_client(const std::string_view uuid) {
    std::lock_guard lock {client_auth_mutex()};
    bool removed = false;
    for (auto it = client_root.named_devices.begin(); it != client_root.named_devices.end();) {
      if ((*it).uuid == uuid) {
        it = client_root.named_devices.erase(it);
        removed = true;
      } else {
        ++it;
      }
    }

    rebuild_client_cert_chain();
    save_state();
    return removed;
  }

  bool set_client_enabled(const std::string_view uuid, bool enabled) {
    std::lock_guard lock {client_auth_mutex()};
    for (auto &named_cert : client_root.named_devices) {
      if (named_cert.uuid == uuid) {
        named_cert.enabled = enabled;
        rebuild_client_cert_chain();
        save_state();
        return true;
      }
    }
    return false;
  }

  /**
   * @brief Get cert by UUID.
   */
  std::string get_cert_by_uuid(const std::string_view uuid) {
    std::lock_guard lock {client_auth_mutex()};
    for (const auto &named_cert : client_root.named_devices) {
      if (named_cert.uuid == uuid) {
        return named_cert.cert;
      }
    }
    return {};
  }

  /**
   * @brief Check whether a paired client certificate is allowed to connect and return its friendly name.
   */
  std::pair<bool, std::string> get_client_status(const std::string_view cert_pem) {
    const client_t &client = client_root;
    for (const auto &named_cert : client.named_devices) {
      if (named_cert.cert == cert_pem) {
        return {named_cert.enabled, named_cert.name};
      }
    }
    return {false, {}};
  }

  std::optional<client_info_t> find_enabled_client(const std::string_view cert_pem) {
    if (cert_pem.empty()) {
      return std::nullopt;
    }
    std::lock_guard lock {client_auth_mutex()};
    std::optional<client_info_t> found;
    for (const auto &named_cert : client_root.named_devices) {
      if (named_cert.cert != cert_pem) {
        continue;
      }
      if (found || !named_cert.enabled) {
        // Duplicate or disabled identities fail closed, like the TLS verify callback.
        return std::nullopt;
      }
      found = client_info_t {named_cert.uuid, named_cert.name, named_cert.permissions};
    }
    return found;
  }

  bool set_client_permissions(const std::string_view uuid, const std::vector<std::string> &permissions) {
    std::lock_guard lock {client_auth_mutex()};
    for (auto &named_cert : client_root.named_devices) {
      if (named_cert.uuid == uuid) {
        named_cert.permissions = sds::normalize_permissions(permissions);
        if (!config::sunshine.flags[config::flag::FRESH_STATE]) {
          save_state();
        }
        return true;
      }
    }
    return false;
  }

#ifdef SUNSHINE_TESTS
  namespace test_support {
    std::unique_ptr<SimpleWeb::ServerBase<SunshineHTTPS>> make_https_server(
      const std::string &certificate_file,
      const std::string &private_key_file,
      std::shared_ptr<SimpleWeb::ScopeRunner> &handler_scope,
      const bool verify_paired_clients,
      const bool allow_unverified_pairing_path
    ) {
      /**
       * @brief Expose the production HTTPS handler scope to lifetime regression tests.
       */
      class test_https_server_t: public SunshineHTTPSServer {
      public:
        using SunshineHTTPSServer::handler_runner;
        using SunshineHTTPSServer::SunshineHTTPSServer;
      };

      auto server = std::make_unique<test_https_server_t>(certificate_file, private_key_file);
      server->config.allow_unverified_pairing_path = allow_unverified_pairing_path;
      handler_scope = server->handler_runner;
      if (verify_paired_clients) {
        server->set_verify_callback(verify_client_connection);
        server->on_verify_failed = [](const resp_https_t &response, const req_https_t &) {
          response->close_connection_after_response = true;
          response->write(SimpleWeb::StatusCode::client_error_unauthorized);
        };
      }
      return server;
    }

    std::unique_ptr<SimpleWeb::ServerBase<SunshineHTTPS>> make_verifying_https_server(
      const std::string &certificate_file,
      const std::string &private_key_file,
      std::shared_ptr<SimpleWeb::ScopeRunner> &handler_scope
    ) {
      return make_https_server(certificate_file, private_key_file, handler_scope, true);
    }

    void serverinfo_https(resp_https_t response, req_https_t request) {
      serverinfo<SunshineHTTPS>(std::move(response), std::move(request));
    }

    void serverinfo_http(
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request> request
    ) {
      serverinfo<SimpleWeb::HTTP>(std::move(response), std::move(request));
    }

    void applist_https(resp_https_t response, req_https_t request) {
      applist(std::move(response), std::move(request));
    }

    void appasset_https(resp_https_t response, req_https_t request) {
      appasset(std::move(response), std::move(request));
    }

    void cancel_https(resp_https_t response, req_https_t request) {
      cancel(std::move(response), std::move(request));
    }

    void launch_https(bool &host_audio, resp_https_t response, req_https_t request) {
      launch(host_audio, std::move(response), std::move(request));
    }

    void resume_https(bool &host_audio, resp_https_t response, req_https_t request) {
      resume(host_audio, std::move(response), std::move(request));
    }

    void pair_https(resp_https_t response, req_https_t request) {
      pair<SunshineHTTPS>(std::move(response), std::move(request));
    }

    void pair_v2_https(resp_https_t response, req_https_t request) {
      pair_v2(std::move(response), std::move(request));
    }

    void pair_http(
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response> response,
      std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request> request
    ) {
      pair<SimpleWeb::HTTP>(std::move(response), std::move(request));
    }

    std::shared_ptr<rtsp_stream::launch_session_t> make_launch_session_for_test(
      const bool host_audio,
      const SimpleWeb::CaseInsensitiveMultimap &args,
      const verified_client_t &client
    ) {
      return make_launch_session(host_audio, args, client);
    }

    std::pair<bool, std::string> get_client_status(const std::string_view cert_pem) {
      std::lock_guard lock {client_auth_mutex()};
      return nvhttp::get_client_status(cert_pem);
    }

    bool is_valid_surround_params(const std::string_view params) {
      return is_valid_surround_params_value(params);
    }

    std::string sanitize_surround_params(const std::string_view params) {
      return sanitize_surround_params_value(params);
    }

    std::unique_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTP>> make_http_server() {
      return std::make_unique<http_server_t>();
    }

    std::size_t verified_connection_count() {
      auto &registry = verified_connections();
      std::scoped_lock lock {registry.mutex};
      return registry.entries.size();
    }

    void reset_client_state() {
      std::lock_guard lock {client_auth_mutex()};
      client_root = {};
      cert_chain.clear();
    }

    std::string add_client(const std::string &name, std::string cert, bool enabled) {
      auto uuid = add_authorized_client(name, std::move(cert));
      if (!uuid.empty() && !enabled) {
        set_client_enabled(uuid, false);
      }
      return uuid;
    }

    bool duplicate_client(const std::string_view uuid) {
      std::lock_guard lock {client_auth_mutex()};
      const auto client_it = std::ranges::find(client_root.named_devices, uuid, &named_cert_t::uuid);
      if (client_it == client_root.named_devices.end()) {
        return false;
      }

      auto duplicate = *client_it;
      duplicate.uuid = uuid_util::uuid_t::generate().string();
      client_root.named_devices.emplace_back(std::move(duplicate));
      rebuild_client_cert_chain();
      save_state();
      return true;
    }

    bool authorize_client_certificate(const std::string_view cert) {
      auto certificate = crypto::x509(cert);
      if (!certificate) {
        return false;
      }

      std::lock_guard lock {client_auth_mutex()};
      return verify_client_certificate(certificate.get()) == nullptr;
    }

    const char *verify_client_certificate_error(const std::string_view cert) {
      auto certificate = crypto::x509(cert);
      std::lock_guard lock {client_auth_mutex()};
      return verify_client_certificate(certificate.get());
    }

    std::optional<verified_client_t> verify_client_connection(const std::uint8_t *cert_der, const std::size_t cert_der_len) {
      return nvhttp::verify_client_connection(cert_der, cert_der_len);
    }

    bool complete_pairing(const std::string_view pairing_id, const bool success) {
      std::scoped_lock lock {map_id_sess_mutex()};
      const auto sess_it = std::ranges::find_if(map_id_sess, [&](const auto &entry) {
        return entry.second.async_insert_pin.id == pairing_id;
      });
      if (sess_it == map_id_sess.end()) {
        return false;
      }

      nvhttp::complete_pairing(sess_it->second, success);
      map_id_sess.erase(sess_it);
      return true;
    }

    void reload_client_state() {
      load_state();
    }

    bool validate_tile_refinement_params(
      std::string_view sds_tile_refinement,
      std::optional<std::string_view> sds_tile_refinement_threshold,
      bool enable_hdr,
      std::string_view sds_chroma_mode,
      bool &tile_refinement_out,
      int &tile_refinement_threshold_out,
      std::string &error_msg_out
    ) {
      rtsp_stream::launch_session_t launch_session {};
      launch_session.enable_hdr = enable_hdr;
      std::string_view err;
      const bool ok = validate_tile_refinement_request(
        sds_tile_refinement,
        sds_tile_refinement_threshold,
        launch_session,
        sds_chroma_mode,
        tile_refinement_out,
        tile_refinement_threshold_out,
        err
      );
      error_msg_out = std::string {err};
      return ok;
    }
  }  // namespace test_support
#endif
}  // namespace nvhttp
