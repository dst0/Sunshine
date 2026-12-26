/**
 * @file tests/unit/sds/test_sds_http.cpp
 * @brief End-to-end tests of `/sds/v1` over the production HTTPS server with client
 *        certificates (checks S1, S2, S6, S10; asynchronous responses).
 */

// test includes
#include "../../tests_common.h"
#include "../../tls_test_utils.h"
#include "fake_clipboard_backend.h"
#include "sds_test_utils.h"

// standard includes
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

// lib includes
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <Simple-Web-Server/client_http.hpp>
#include <Simple-Web-Server/client_https.hpp>
#include <Simple-Web-Server/server_http.hpp>

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/httpcommon.h>
#include <src/nvhttp.h>
#include <src/platform/common.h>
#include <src/sds/http.h>
#include <src/sds/lossless_codec.h>
#include <src/sds/lossless_hash.h>
#include <src/sds/sds.h>

namespace fs = std::filesystem;
using namespace std::literals;

namespace {
  using https_client_t = SimpleWeb::Client<SimpleWeb::HTTPS>;
  using http_client_t = SimpleWeb::Client<SimpleWeb::HTTP>;

  /**
   * @brief Credentials written to disk for Simple-Web-Server.
   */
  struct credential_files_t {
    std::string cert_pem;  ///< Canonical certificate PEM.
    std::string key_pem;  ///< Private key PEM.
    fs::path cert;  ///< Certificate file.
    fs::path key;  ///< Private key file.
  };

  /**
   * @brief Result of a request that may fail at the transport level.
   */
  struct result_t {
    int status = 0;  ///< HTTP status (0 when the connection failed).
    std::string body;  ///< Response body.
    SimpleWeb::CaseInsensitiveMultimap header;  ///< Response headers.
  };

  /** @brief Real TLS peer permitting partial writes, paused reads and explicit resets. */
  class raw_peer_t {
  public:
    /** @brief Connect using synthetic mTLS credentials. */
    raw_peer_t(unsigned short port, const credential_files_t &credentials):
        context(make_context(credentials)),
        socket(io, context) {
      socket.lowest_layer().open(boost::asio::ip::tcp::v4());
      socket.lowest_layer().set_option(boost::asio::socket_base::receive_buffer_size(1024));
      socket.lowest_layer().connect({boost::asio::ip::make_address("127.0.0.1"), port}, error);
      if (!error) {
        socket.handshake(boost::asio::ssl::stream_base::client, error);
      }
    }

    ~raw_peer_t() {
      reset();
    }

    /** @brief Write a header or partial body without waiting for a response. */
    void send(std::string_view bytes) {
      boost::asio::write(socket, boost::asio::buffer(bytes), error);
    }

    /** @brief Read until closure under a hard test deadline. @return Received byte count. */
    std::size_t drain(std::chrono::seconds timeout = 5s) {
      boost::system::error_code ignored;
      socket.lowest_layer().set_option(boost::asio::socket_base::receive_buffer_size(1024 * 1024), ignored);
      std::array<char, 64 * 1024> buffer {};
      std::size_t received = 0;
      bool finished = false;
      std::function<void()> read;
      read = [&]() {
        socket.async_read_some(boost::asio::buffer(buffer), [&](const boost::system::error_code &ec, std::size_t count) {
          received += count;
          if (ec) {
            error = ec;
            finished = true;
          } else {
            read();
          }
        });
      };
      read();
      io.restart();
      io.run_for(timeout);
      if (!finished) {
        reset();
        io.restart();
        io.run();
        error = boost::asio::error::timed_out;
      }
      return received;
    }

    /** @brief Force a TCP reset so queued server writes take their error path. */
    void reset() {
      boost::system::error_code ignored;
      if (socket.lowest_layer().is_open()) {
        socket.lowest_layer().set_option(boost::asio::socket_base::linger(true, 0), ignored);
        socket.lowest_layer().close(ignored);
      }
    }

    boost::system::error_code error;  ///< Last real socket result.

  private:
    /** @brief Load credentials before SSL_new snapshots its context configuration. */
    static boost::asio::ssl::context make_context(const credential_files_t &credentials) {
      boost::asio::ssl::context result(boost::asio::ssl::context::tls_client);
      result.set_verify_mode(boost::asio::ssl::verify_none);
      result.use_certificate_chain_file(credentials.cert.string());
      result.use_private_key_file(credentials.key.string(), boost::asio::ssl::context::pem);
      return result;
    }

    boost::asio::io_context io;  ///< Test peer event loop.
    boost::asio::ssl::context context;  ///< Synthetic credential context.
    boost::asio::ssl::stream<boost::asio::ip::tcp::socket> socket;  ///< Actual encrypted socket.
  };

  /** @brief Full-duplex mTLS peer supporting HTTP/1.1 101 upgrades and SDLL/SDLC binary framing. */
  class lossless_peer_t {
  public:
    /** @brief Connect and complete mTLS handshake with the test server. */
    lossless_peer_t(unsigned short port, const credential_files_t &credentials):
        context(make_context(credentials)),
        socket(io, context) {
      socket.lowest_layer().open(boost::asio::ip::tcp::v4());
      socket.lowest_layer().connect({boost::asio::ip::make_address("127.0.0.1"), port}, error);
      if (!error) {
        socket.handshake(boost::asio::ssl::stream_base::client, error);
      }
    }

    ~lossless_peer_t() {
      close();
    }

    /** @brief Write raw bytes synchronously over the TLS stream. */
    void send(std::string_view bytes) {
      boost::asio::write(socket, boost::asio::buffer(bytes.data(), bytes.size()), error);
    }

    /** @brief Write binary bytes synchronously over the TLS stream. */
    void send_bytes(const std::uint8_t *data, std::size_t len) {
      boost::asio::write(socket, boost::asio::buffer(data, len), error);
    }

    /** @brief Read until `\r\n\r\n`, preserving any trailing bytes in `rx_buf_`. */
    bool read_http_head(std::string &out_head, std::chrono::seconds timeout = 5s) {
      out_head.clear();
      const std::string marker = "\r\n\r\n";
      while (true) {
        const auto pos = find_marker(marker);
        if (pos != std::string::npos) {
          const std::size_t head_len = pos + marker.size();
          out_head.assign(reinterpret_cast<const char *>(rx_buf_.data()), head_len);
          rx_buf_.erase(rx_buf_.begin(), rx_buf_.begin() + static_cast<std::ptrdiff_t>(head_len));
          return true;
        }
        if (!read_more(timeout)) {
          return false;
        }
      }
    }

    /** @brief Read exactly `n` bytes from the TLS stream (consuming buffered bytes first). */
    bool read_exact(std::size_t n, std::vector<std::uint8_t> &out, std::chrono::seconds timeout = 5s) {
      while (rx_buf_.size() < n) {
        if (!read_more(timeout)) {
          return false;
        }
      }
      out.assign(rx_buf_.begin(), rx_buf_.begin() + static_cast<std::ptrdiff_t>(n));
      rx_buf_.erase(rx_buf_.begin(), rx_buf_.begin() + static_cast<std::ptrdiff_t>(n));
      return true;
    }

    /** @brief Read one complete SDLL v1 frame packet and its parsed header. */
    bool read_sdll_frame(
      std::vector<std::uint8_t> &out_packet,
      sds::lossless::frame_header_t &out_header,
      std::chrono::seconds timeout = 5s
    ) {
      std::vector<std::uint8_t> hdr_bytes;
      if (!read_exact(sds::lossless::HEADER_SIZE, hdr_bytes, timeout)) {
        return false;
      }
      if (!sds::lossless::parse_frame_header(hdr_bytes.data(), hdr_bytes.size(), out_header)) {
        return false;
      }
      std::vector<std::uint8_t> payload;
      if (!read_exact(out_header.payload_len, payload, timeout)) {
        return false;
      }
      out_packet.clear();
      out_packet.reserve(hdr_bytes.size() + payload.size());
      out_packet.insert(out_packet.end(), hdr_bytes.begin(), hdr_bytes.end());
      out_packet.insert(out_packet.end(), payload.begin(), payload.end());
      return true;
    }

    /** @brief Read one complete SDCU cursor packet. */
    bool read_cursor_packet(sds::lossless::cursor_packet_t &out, std::chrono::seconds timeout = 5s) {
      std::vector<std::uint8_t> head;
      if (!read_exact(sds::lossless::CURSOR_HEADER_SIZE, head, timeout)) {
        return false;
      }
      std::uint32_t shape_len = 0;
      if (!sds::lossless::parse_cursor_header(head.data(), head.size(), out, shape_len)) {
        return false;
      }
      std::vector<std::uint8_t> shape;
      if (shape_len > 0 && !read_exact(shape_len, shape, timeout)) {
        return false;
      }
      head.insert(head.end(), shape.begin(), shape.end());
      return sds::lossless::parse_cursor_packet(head.data(), head.size(), out);
    }

    /** @brief Wait for the server to close the upgraded TLS stream. */
    bool wait_closed(std::chrono::seconds timeout = 5s) {
      while (read_more(timeout)) {
        rx_buf_.clear();
      }
      return error && error != boost::asio::error::timed_out;
    }

    /** @brief Detect an unexpected frame without consuming data or closing the TLS connection. */
    bool frame_bytes_waiting() {
      return !rx_buf_.empty() || SSL_pending(socket.native_handle()) > 0 || socket.lowest_layer().available() > 0;
    }

    /** @brief Close the underlying socket. */
    void close() {
      boost::system::error_code ignored;
      if (socket.lowest_layer().is_open()) {
        socket.lowest_layer().close(ignored);
      }
    }

    boost::system::error_code error;  ///< Last socket error.

  private:
    std::size_t find_marker(std::string_view marker) const {
      const std::string_view view(reinterpret_cast<const char *>(rx_buf_.data()), rx_buf_.size());
      return view.find(marker);
    }

    bool read_more(std::chrono::seconds timeout) {
      std::array<std::uint8_t, 8192> buf {};
      std::size_t got = 0;
      bool done = false;
      boost::system::error_code read_ec;
      socket.async_read_some(boost::asio::buffer(buf), [&](const boost::system::error_code &ec, std::size_t n) {
        read_ec = ec;
        got = n;
        done = true;
      });
      io.restart();
      io.run_for(timeout);
      if (!done) {
        close();
        io.restart();
        io.run();
        error = boost::asio::error::timed_out;
        return false;
      }
      if (got > 0) {
        rx_buf_.insert(rx_buf_.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(got));
      }
      if (read_ec) {
        error = read_ec;
        return false;
      }
      return got > 0;
    }

    static boost::asio::ssl::context make_context(const credential_files_t &credentials) {
      boost::asio::ssl::context result(boost::asio::ssl::context::tls_client);
      result.set_verify_mode(boost::asio::ssl::verify_none);
      result.use_certificate_chain_file(credentials.cert.string());
      result.use_private_key_file(credentials.key.string(), boost::asio::ssl::context::pem);
      return result;
    }

    boost::asio::io_context io;  ///< Test peer event loop.
    boost::asio::ssl::context context;  ///< Client TLS context.
    boost::asio::ssl::stream<boost::asio::ip::tcp::socket> socket;  ///< Upgraded TLS socket.
    std::vector<std::uint8_t> rx_buf_;  ///< Read-ahead buffer across HTTP/binary boundary.
  };

  /**
   * @brief Send the lossless upgrade request, optionally followed by pipelined bytes, and read the response head.
   *
   * @param peer Connected peer.
   * @param pipelined Bytes written in the same write right after the request.
   * @return Response head, or empty on failure.
   */
  std::string upgrade_lossless(lossless_peer_t &peer, std::string_view pipelined = {}) {
    std::string request =
      "GET /sds/v1/lossless-stream HTTP/1.1\r\n"
      "Host: 127.0.0.1\r\n"
      "Upgrade: sds-lossless-v1\r\n"
      "Connection: Upgrade\r\n"
      "\r\n";
    request.append(pipelined);
    peer.send(request);
    std::string head;
    if (peer.error || !peer.read_http_head(head)) {
      return {};
    }
    return head;
  }

  /**
   * @brief Serialize one SDLL control message.
   *
   * @param type Message type.
   * @param arg Argument.
   * @return Wire bytes.
   */
  std::string control_bytes(sds::lossless::control_msg_e type, std::uint32_t arg) {
    std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> bytes {};
    sds::lossless::serialize_control_msg(type, arg, bytes.data());
    return std::string {reinterpret_cast<const char *>(bytes.data()), bytes.size()};
  }

  /**
   * @brief Poll a condition until it holds.
   *
   * @param predicate Condition.
   * @param limit Maximum wait.
   * @return Whether the condition held in time.
   */
  bool wait_until(const std::function<bool()> &predicate, std::chrono::milliseconds limit = 3000ms) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline) {
      if (predicate()) {
        return true;
      }
      std::this_thread::sleep_for(5ms);
    }
    return predicate();
  }

  /**
   * @brief Submit one frame until the attached stream starts sending it.
   *
   * The 101 can reach the client before the host attaches the stream, and a frame submitted
   * before that is dropped.
   *
   * @param peer Upgraded peer.
   * @param frame BGRA pixels.
   * @param w Width.
   * @param h Height.
   * @param ts Capture timestamp.
   * @return Whether frame bytes arrived in time.
   */
  bool submit_until_sent(lossless_peer_t &peer, const std::vector<std::uint8_t> &frame, int w, int h, std::uint64_t ts) {
    return wait_until([&]() {
      sds::submit_lossless_bgra_frame(frame.data(), w * 4, w, h, ts);
      return wait_until([&]() {
        return peer.frame_bytes_waiting();
      },
                        100ms);
    });
  }

  /**
   * @brief Paired HTTPS server with the sds routes and a plain HTTP server with the guard.
   */
  class SdsHttpTest: public BaseTest {
  protected:
    void SetUp() override {
      BaseTest::SetUp();
      base = test_utils::sds::scratch_dir("sds_http");
      saved_state_file = config::nvhttp.file_state;
      saved_fresh_state = config::sunshine.flags[config::flag::FRESH_STATE];
      config::nvhttp.file_state = (base / "state.json").string();
      config::sunshine.flags[config::flag::FRESH_STATE] = false;
      nvhttp::test_support::reset_client_state();

      server_creds = write_creds("server", crypto::gen_cnsa2_tls_creds("Sunshine SDS Test Server"));
      client_a = write_creds("a", crypto::gen_cnsa2_tls_creds("SDS Client A"));
      client_b = write_creds("b", crypto::gen_cnsa2_tls_creds("SDS Client B"));
      stranger = write_creds("stranger", crypto::gen_cnsa2_tls_creds("SDS Stranger"));
      uuid_a = nvhttp::test_support::add_client("A", client_a.cert_pem, true);
      uuid_b = nvhttp::test_support::add_client("B", client_b.cert_pem, true);
      ASSERT_FALSE(uuid_a.empty());
      ASSERT_FALSE(uuid_b.empty());
      const std::vector<std::string> all {"clipboard_read", "clipboard_write", "file_upload", "file_download"};
      ASSERT_TRUE(nvhttp::set_client_permissions(uuid_a, all));
      ASSERT_TRUE(nvhttp::set_client_permissions(uuid_b, all));
      {
        std::lock_guard lock {mutex};
        streaming = {client_a.cert_pem, client_b.cert_pem};
      }

      options.files.inbox = base / "inbox";
      options.files.outbox = base / "outbox";
      options.files.chunk_max = 64 * 1024;
      options.clipboard_text_max = 16 * 1024;
      options.clipboard_image_max = 128 * 1024;
      options.files.min_free_space = 0;
      configure_limits();
      sds::dependencies_t deps;
      deps.stream_active = [this](std::string_view cert) {
        std::lock_guard lock {mutex};
        return streaming.contains(std::string {cert});
      };
      deps.lossless_active = [this](std::string_view cert) {
        std::lock_guard lock {mutex};
        return lossless_sessions.contains(std::string {cert});
      };
      deps.any_lossless_active = [this]() {
        std::lock_guard lock {mutex};
        return !lossless_sessions.empty();
      };
      deps.lossless_config = [this](std::string_view cert, std::uint8_t &hash_algo, std::string &encoder_pref) {
        std::function<void()> hook;
        {
          std::lock_guard lock {mutex};
          hook = lossless_config_hook;
        }
        if (hook) {
          hook();
        }
        std::lock_guard lock {mutex};
        const auto it = lossless_sessions.find(std::string {cert});
        if (it == lossless_sessions.end()) {
          return false;
        }
        hash_algo = it->second.hash_algo;
        encoder_pref = it->second.encoder_pref;
        return true;
      };
      deps.make_clipboard_backend = test_utils::sds::fake_backend_factory(std::make_shared<test_utils::sds::fake_clipboard_state_t>());
      deps.observe_sessions = false;
      ASSERT_EQ(sds::start(options, std::move(deps)), 0);

      https_server = nvhttp::test_support::make_verifying_https_server(server_creds.cert.string(), server_creds.key.string(), handler_scope);
      https_server->config.address = "127.0.0.1";
      https_server->config.port = 0;
      https_server->resource["^/serverinfo$"]["GET"] = nvhttp::test_support::serverinfo_https;
      configure_transport_limits();
      transport = sds::http::register_routes(*https_server, transport_limits);
      configure_transport_server();
      EXPECT_EQ(https_server->config.max_request_streambuf_size, sds::max_request_body_size());
      std::promise<unsigned short> https_port_promise;
      auto https_port_future = https_port_promise.get_future();
      https_thread = std::jthread([this, promise = std::move(https_port_promise)]() mutable {
        https_server->start([&promise](unsigned short port) {
          promise.set_value(port);
        });
      });
      ASSERT_EQ(https_port_future.wait_for(10s), std::future_status::ready);
      https_port = https_port_future.get();

      http_server = std::make_unique<SimpleWeb::Server<SimpleWeb::HTTP>>();
      http_server->config.address = "127.0.0.1";
      http_server->config.port = 0;
      http_server->resource["^/serverinfo$"]["GET"] = nvhttp::test_support::serverinfo_http;
      sds::http::register_plain_http_guard(*http_server);
      std::promise<unsigned short> http_port_promise;
      auto http_port_future = http_port_promise.get_future();
      http_thread = std::jthread([this, promise = std::move(http_port_promise)]() mutable {
        http_server->start([&promise](unsigned short port) {
          promise.set_value(port);
        });
      });
      ASSERT_EQ(http_port_future.wait_for(10s), std::future_status::ready);
      http_port = http_port_future.get();
    }

    void TearDown() override {
      // Release parked responses before the servers go away, as nvhttp::start() does.
      sds::stop();
      if (https_server) {
        https_server->stop();
      }
      if (http_server) {
        http_server->stop();
      }
      if (https_thread.joinable()) {
        https_thread.join();
      }
      if (http_thread.joinable()) {
        http_thread.join();
      }
      https_server.reset();
      http_server.reset();
      nvhttp::test_support::reset_client_state();
      config::nvhttp.file_state = saved_state_file;
      config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh_state;
      std::error_code ec;
      fs::remove_all(base, ec);
      BaseTest::TearDown();
    }

    /**
     * @brief Configure specialized limits before starting the production HTTP adapter.
     */
    virtual void configure_limits() {}

    /** @brief Override transport limits for deterministic wire regressions. */
    virtual void configure_transport_limits() {}

    /** @brief Install fixture-only observers before the HTTP thread starts. */
    virtual void configure_transport_server() {}

    /** @brief Wait for an observable network lifecycle transition. */
    bool wait_usage(const std::function<bool(sds::http::transport_usage_t)> &predicate) {
      const auto deadline = std::chrono::steady_clock::now() + 3s;
      do {
        if (predicate(transport->usage())) {
          return true;
        }
        std::this_thread::sleep_for(2ms);
      } while (std::chrono::steady_clock::now() < deadline);
      return predicate(transport->usage());
    }

    /**
     * @brief Write credentials to the scratch directory.
     *
     * @param name File prefix.
     * @param creds Credentials.
     * @return Paths and canonical PEM.
     */
    credential_files_t write_creds(const std::string &name, const crypto::creds_t &creds) {
      credential_files_t files;
      auto certificate = crypto::x509(creds.x509);
      files.cert_pem = crypto::pem(certificate);
      files.key_pem = creds.pkey;
      files.cert = base / (name + "_cert.pem");
      files.key = base / (name + "_key.pem");
      test_utils::sds::write_file(files.cert, creds.x509);
      test_utils::sds::write_file(files.key, creds.pkey);
      return files;
    }

    /**
     * @brief HTTPS client presenting a certificate (or none).
     *
     * @param creds Credentials, or nullptr for no client certificate.
     * @return Client.
     */
    std::unique_ptr<https_client_t> client(const credential_files_t *creds) const {
      auto result = creds ? std::make_unique<https_client_t>(std::format("127.0.0.1:{}", https_port), false, creds->cert.string(), creds->key.string()) : std::make_unique<https_client_t>(std::format("127.0.0.1:{}", https_port), false);
      result->config.timeout = 10;
      return result;
    }

    /**
     * @brief Perform a request, mapping transport failures to status 0.
     *
     * @tparam Client Client type.
     * @param client Client.
     * @param method Method.
     * @param path Path and query.
     * @param body Body.
     * @param headers Headers.
     * @return Result.
     */
    template<class Client>
    static result_t send(Client &client, const std::string &method, const std::string &path, const std::string &body = {}, const SimpleWeb::CaseInsensitiveMultimap &headers = {}) {
      result_t result;
      try {
        auto response = client.request(method, path, body, headers);
        result.status = std::stoi(response->status_code.substr(0, 3));
        result.body = response->content.string();
        result.header = response->header;
      } catch (const std::exception &) {
        result.status = 0;
      }
      return result;
    }

    /**
     * @brief Set the active-stream state of a certificate.
     *
     * @param cert Certificate PEM.
     * @param active Stream state.
     */
    void set_streaming(const std::string &cert, bool active) {
      std::lock_guard lock {mutex};
      if (active) {
        streaming.insert(cert);
      } else {
        streaming.erase(cert);
      }
    }

    /**
     * @brief Configure whether a client certificate has an active lossless video session.
     *
     * @param cert Certificate PEM.
     * @param active Lossless session state.
     * @param hash_algo Initial frame hash algorithm.
     * @param encoder_pref Preferred encoder backend.
     */
    void set_lossless_session(
      const std::string &cert,
      bool active,
      sds::lossless::hash_algo_e hash_algo = sds::lossless::hash_algo_e::crc32c,
      std::string encoder_pref = "cpu"
    ) {
      {
        std::lock_guard lock {mutex};
        if (active) {
          lossless_sessions[cert] = lossless_session_cfg_t {
            static_cast<std::uint8_t>(hash_algo),
            std::move(encoder_pref),
          };
        } else {
          lossless_sessions.erase(cert);
        }
      }
      sds::on_lossless_sessions_changed(active ? std::string_view {} : std::string_view {cert});
      sds::drain_for_test();
    }

    /** @brief Per-client lossless configuration stored in the test fixture. */
    struct lossless_session_cfg_t {
      std::uint8_t hash_algo = static_cast<std::uint8_t>(sds::lossless::hash_algo_e::crc32c);  ///< Hash algorithm.
      std::string encoder_pref = "cpu";  ///< Encoder preference.
    };

    fs::path base;  ///< Scratch root.
    std::string saved_state_file;  ///< Restored after the test.
    bool saved_fresh_state = false;  ///< Restored after the test.
    credential_files_t server_creds;  ///< Server identity.
    credential_files_t client_a;  ///< Paired client A.
    credential_files_t client_b;  ///< Paired client B.
    credential_files_t stranger;  ///< Unpaired client.
    std::string uuid_a;  ///< UUID of A.
    std::string uuid_b;  ///< UUID of B.
    sds::options_t options;  ///< Module options.
    sds::http::transport_limits_t transport_limits;  ///< Fixture transport caps.
    std::shared_ptr<sds::http::transport_budget_t> transport;  ///< Lifetime accounting observer.
    std::mutex mutex;  ///< Protects streaming.
    std::set<std::string> streaming;  ///< Active streams.
    std::map<std::string, lossless_session_cfg_t> lossless_sessions;  ///< Active lossless sessions by cert.
    std::function<void()> lossless_config_hook;  ///< Runs (on the HTTP thread) when an upgrade reads its lossless configuration.
    std::shared_ptr<SimpleWeb::ScopeRunner> handler_scope;  ///< HTTPS handler scope.
    std::unique_ptr<SimpleWeb::ServerBase<nvhttp::SunshineHTTPS>> https_server;  ///< Paired server.
    std::unique_ptr<SimpleWeb::Server<SimpleWeb::HTTP>> http_server;  ///< Plain server.
    std::jthread https_thread;  ///< Runs the HTTPS server.
    std::jthread http_thread;  ///< Runs the HTTP server.
    unsigned short https_port = 0;  ///< HTTPS port.
    unsigned short http_port = 0;  ///< HTTP port.
  };

  /**
   * @brief Real mTLS server whose clipboard body cap exceeds the historical 4 MiB limit.
   */
  class SdsLargePayloadHttpTest: public SdsHttpTest {
  protected:
    void configure_limits() override {
      options.clipboard_text_max = 6 * 1024 * 1024;
    }
  };

  /** @brief Tiny body reservations expose pre-worker memory leaks without large allocations. */
  class SdsBoundedBodyHttpTest: public SdsHttpTest {
  protected:
    void configure_transport_limits() override {
      transport_limits.connections = 4;
      transport_limits.client_connections = 3;
      transport_limits.bytes = 96 * 1024;
      transport_limits.client_bytes = 64 * 1024;
      transport_limits.content_timeout = 5;
    }

    void configure_transport_server() override {
      // These tests keep verified sockets idle before their first request.
      https_server->config.timeout_handshake_ms = 10000;
    }
  };

  /** @brief A short body timeout is isolated from quota/collision timing tests. */
  class SdsBodyTimeoutHttpTest: public SdsBoundedBodyHttpTest {
  protected:
    void configure_transport_limits() override {
      SdsBoundedBodyHttpTest::configure_transport_limits();
      transport_limits.content_timeout = 1;
    }
  };

  /** @brief Exercise the legal case where an application retains a zero-body Request. */
  class SdsRetainedRequestHttpTest: public SdsHttpTest {
  protected:
    void configure_transport_limits() override {
      transport_limits.connections = 2;
      transport_limits.client_connections = 1;
    }

    void configure_transport_server() override {
      auto admit = https_server->on_request_header;
      https_server->on_request_header = [this, admit](auto request) {
        if (!admit(request)) {
          return false;
        }
        std::lock_guard lock {retained_mutex};
        retained = request;
        return true;
      };
    }

    /** @brief Release the independently held Request. */
    void release_request() {
      std::lock_guard lock {retained_mutex};
      retained.reset();
    }

    void TearDown() override {
      release_request();
      SdsHttpTest::TearDown();
    }

    std::mutex retained_mutex;  ///< Protects the test observer.
    std::shared_ptr<sds::http::https_server_t::Request> retained;  ///< Independent Request owner.
  };

  /**
   * @brief Check whether binding additional `127.0.0.2..max_last_octet` loopback aliases succeeds on this host.
   *
   * macOS and FreeBSD `lo0` only configure `127.0.0.1` by default (`EADDRNOTAVAIL` on `.2+`).
   *
   * @param max_last_octet Highest `127.0.0.x` last octet required by the caller.
   * @return True when every tested loopback alias can be bound.
   */
  bool loopback_aliases_available(int max_last_octet = 9) {
    boost::asio::io_context io;
    for (int octet = 2; octet <= max_last_octet; ++octet) {
      boost::asio::ip::tcp::socket probe {io};
      boost::system::error_code ec;
      probe.open(boost::asio::ip::tcp::v4(), ec);
      if (ec) {
        return false;
      }
      probe.bind({boost::asio::ip::make_address(std::format("127.0.0.{}", octet)), 0}, ec);
      if (ec) {
        return false;
      }
    }
    return true;
  }

  /** @brief Silent TCP peers that never start TLS, each bound to a chosen loopback source address. */
  struct silent_peers_t {
    /**
     * @brief Connect sockets that send nothing.
     *
     * @param source Local source address (any 127.0.0.0/8 address works on Linux).
     * @param port Server port.
     * @param count Number of sockets.
     */
    void open(const char *source, unsigned short port, int count) {
      for (int i = 0; i < count; ++i) {
        auto socket = std::make_unique<boost::asio::ip::tcp::socket>(io);
        boost::system::error_code ec;
        socket->open(boost::asio::ip::tcp::v4(), ec);
        socket->bind({boost::asio::ip::make_address(source), 0}, ec);
        socket->connect({boost::asio::ip::make_address("127.0.0.1"), port}, ec);
        ASSERT_FALSE(ec) << source << ": " << ec.message();
        socket->non_blocking(true);
        sockets.push_back(std::move(socket));
      }
    }

    /**
     * @brief Count sockets the server has not closed yet.
     *
     * @return Open sockets.
     */
    std::size_t open_count() {
      std::size_t open = 0;
      for (auto &socket : sockets) {
        std::array<char, 64> buffer {};
        boost::system::error_code ec;
        socket->read_some(boost::asio::buffer(buffer), ec);
        if (ec == boost::asio::error::would_block) {
          ++open;
        }
      }
      return open;
    }

    /**
     * @brief Wait until the server closed every socket.
     *
     * @param limit Maximum wait.
     * @return Time until all were closed, or no value on timeout.
     */
    std::optional<std::chrono::steady_clock::duration> wait_all_closed(std::chrono::seconds limit) {
      const auto started = std::chrono::steady_clock::now();
      while (std::chrono::steady_clock::now() - started < limit) {
        if (open_count() == 0) {
          return std::chrono::steady_clock::now() - started;
        }
        std::this_thread::sleep_for(20ms);
      }
      return std::nullopt;
    }

    boost::asio::io_context io;  ///< Socket context (never run).
    std::vector<std::unique_ptr<boost::asio::ip::tcp::socket>> sockets;  ///< Connected sockets.
  };

  /** @brief Production server plus two GameStream-style handlers that expose handler concurrency. */
  class SdsSerializedHandlersHttpTest: public SdsHttpTest {
  protected:
    void configure_transport_server() override {
      https_server->resource["^/test-hold$"]["GET"] = [this](auto response, auto) {
        entered.set_value();
        released.wait();
        response->write(SimpleWeb::StatusCode::success_ok, "held");
      };
      https_server->resource["^/test-probe$"]["GET"] = [this](auto response, auto) {
        ++probes;
        response->write(SimpleWeb::StatusCode::success_ok, "probe");
      };
    }

    void TearDown() override {
      release_hold();
      SdsHttpTest::TearDown();
    }

    /** @brief Let `/test-hold` return. */
    void release_hold() {
      std::call_once(release_once, [this]() {
        release.set_value();
      });
    }

    std::promise<void> entered;  ///< Set when `/test-hold` runs.
    std::promise<void> release;  ///< Ends `/test-hold`.
    std::shared_future<void> released = release.get_future().share();  ///< Waited on by `/test-hold`.
    std::once_flag release_once;  ///< Releases exactly once.
    std::atomic_int probes {0};  ///< `/test-probe` executions.
  };

  /**
   * @brief Small pre-auth pool and short deadlines; loopback aliases stand in for separate LAN hosts.
   */
  class SdsPreAuthHttpTest: public SdsHttpTest {
  protected:
    void configure_transport_limits() override {
      transport_limits.pre_auth_connections = 16;
      transport_limits.pre_auth_per_source = 4;
      transport_limits.pre_auth_lifetime = 1500ms;
      transport_limits.pre_auth_loopback_is_one_source = false;
    }

    void configure_transport_server() override {
      https_server->config.timeout_handshake_ms = 1000;
    }
  };

  /** @brief Opens silent (or stalled) sockets from rotating loopback aliases until stopped. */
  class connect_flood_t {
  public:
    /**
     * @brief Start flooding.
     *
     * @param port Server port.
     * @param sources Source addresses used in turn.
     * @param interval Pause between connections.
     * @param payload Bytes written right after connecting, then the socket stalls (e.g. the start
     *        of a TLS record to stall a handshake); empty for silent sockets.
     */
    connect_flood_t(unsigned short port, std::vector<std::string> sources, std::chrono::milliseconds interval, std::string payload = {}):
        thread_([this, port, sources = std::move(sources), interval, payload = std::move(payload)](std::stop_token stop) {
          boost::asio::io_context io;
          std::vector<std::unique_ptr<boost::asio::ip::tcp::socket>> held;
          auto next_tick = std::chrono::steady_clock::now();
          for (std::size_t i = 0; !stop.stop_requested(); ++i) {
            auto socket = std::make_unique<boost::asio::ip::tcp::socket>(io);
            boost::system::error_code ec;
            socket->open(boost::asio::ip::tcp::v4(), ec);
            socket->bind({boost::asio::ip::make_address(sources[i % sources.size()]), 0}, ec);
            socket->connect({boost::asio::ip::make_address("127.0.0.1"), port}, ec);
            if (!ec && !payload.empty()) {
              boost::asio::write(*socket, boost::asio::buffer(payload), ec);
            }
            if (!ec) {
              held.push_back(std::move(socket));
              ++opened;
            }
            if (held.size() > 400) {
              boost::system::error_code ignored;
              for (std::size_t idx = 0; idx < 200; ++idx) {
                held[idx]->set_option(boost::asio::socket_base::linger(true, 0), ignored);
                held[idx]->close(ignored);
              }
              held.erase(held.begin(), held.begin() + 200);
            }
            next_tick += interval;
            if (std::chrono::steady_clock::now() < next_tick) {
              std::this_thread::sleep_until(next_tick);
            }
          }
        }) {}

    std::atomic_size_t opened {0};  ///< Connections opened so far.

  private:
    std::jthread thread_;  ///< Flooding thread.
  };

  /** @brief Two large outputs fit globally, only one fits per certificate. */
  class SdsBoundedOutputHttpTest: public SdsLargePayloadHttpTest {
  protected:
    void configure_transport_limits() override {
      transport_limits.connections = 5;
      transport_limits.client_connections = 3;
      transport_limits.bytes = 20 * 1024 * 1024;
      transport_limits.client_bytes = 12 * 1024 * 1024;
      transport_limits.content_timeout = 10;
    }
  };

  /** @brief Production HTTPS server configured with allow_unverified_pairing_path=true and SDS routes. */
  class SdsUnverifiedPairingHttpTest: public SdsHttpTest {
  protected:
    void configure_transport_limits() override {
      transport_limits.connections = 4;
      transport_limits.client_connections = 2;
      transport_limits.bytes = 64 * 1024;
      transport_limits.client_bytes = 32 * 1024;
      transport_limits.content_timeout = 5;
    }

    void configure_transport_server() override {
      saved_require_cnsa2 = config::nvhttp.require_cnsa2;
      config::nvhttp.require_cnsa2 = true;
      nvhttp::setup(server_creds.key_pem, server_creds.cert_pem);
      https_server->config.allow_unverified_pairing_path = true;
      https_server->resource["^/pair-v2$"]["GET"] = nvhttp::test_support::pair_v2_https;
      https_server->resource["^/applist$"]["GET"] = nvhttp::test_support::applist_https;
      auto admit = https_server->on_request_header;
      https_server->on_request_header = [this, admit](auto request) {
        if (!admit(request)) {
          return false;
        }
        std::function<void(std::shared_ptr<sds::http::https_server_t::Request>)> hook;
        {
          std::lock_guard lock {hook_mutex};
          hook = admitted_hook;
        }
        if (hook) {
          hook(request);
        }
        return true;
      };
    }

    void TearDown() override {
      config::nvhttp.require_cnsa2 = saved_require_cnsa2;
      SdsHttpTest::TearDown();
    }

    bool saved_require_cnsa2 = true;  ///< Restored after the test.
    std::mutex hook_mutex;  ///< Protects admitted_hook.
    std::function<void(std::shared_ptr<sds::http::https_server_t::Request>)> admitted_hook;  ///< Optional observer for admitted headers.
  };
}  // namespace

TEST_F(SdsBoundedBodyHttpTest, PartialBodiesReserveBeforeBufferingAndReleaseOnReset) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  const auto header = std::format("PUT /sds/v1/files/uploads/00000000000000000000000000000000 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\nx", 24 * 1024);
  raw_peer_t first(https_port, client_a);
  ASSERT_FALSE(first.error);
  first.send(header);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 48 * 1024 && usage.requests == 1;
  }));
  raw_peer_t denied_client(https_port, client_a);
  denied_client.send(header);
  EXPECT_EQ(denied_client.drain(), 0u);
  EXPECT_NE(denied_client.error, boost::asio::error::timed_out);
  raw_peer_t other(https_port, client_b);
  other.send(header);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 96 * 1024 && usage.requests == 2;
  }));
  raw_peer_t denied_global(https_port, client_b);
  denied_global.send("POST /sds/v1/files/uploads HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n");
  EXPECT_EQ(denied_global.drain(), 0u);
  EXPECT_NE(denied_global.error, boost::asio::error::timed_out);
  first.reset();
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 48 * 1024 && usage.requests == 1;
  }));
  other.reset();
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 0 && usage.requests == 0;
  }));
}

TEST_F(SdsRetainedRequestHttpTest, ZeroBodyRequestCanOutliveItsDisconnectedSocket) {
  {
    auto peer = client(&client_a);
    ASSERT_EQ(send(*peer, "PUT", "/sds/v1/clipboard", "", {{"Content-Type", "text/plain;charset=utf-8"}, {"X-SDS-Client-Seq", "1"}}).status, 204);
  }
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 0 && usage.requests == 1 && usage.bytes == 0;
  }));
  {
    auto denied = client(&client_a);
    EXPECT_EQ(send(*denied, "GET", "/sds/v1/capabilities").status, 0);
  }
  release_request();
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.requests == 0 && usage.bytes == 0;
  }));
  {
    auto admitted = client(&client_a);
    EXPECT_EQ(send(*admitted, "PUT", "/sds/v1/clipboard", "", {{"Content-Type", "text/plain;charset=utf-8"}, {"X-SDS-Client-Seq", "2"}}).status, 204);
  }
  release_request();
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 0 && usage.requests == 0 && usage.bytes == 0;
  }));
}

TEST_F(SdsBodyTimeoutHttpTest, IncompleteBodyTimeoutReturnsTheReservation) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  raw_peer_t peer(https_port, client_a);
  peer.send("PUT /sds/v1/clipboard HTTP/1.1\r\nHost: localhost\r\nContent-Length: 24576\r\n\r\nx");
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 48 * 1024;
  }));
  EXPECT_EQ(peer.drain(), 0u);
  EXPECT_NE(peer.error, boost::asio::error::timed_out);
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 0 && usage.requests == 0;
  }));
}

TEST_F(SdsBoundedBodyHttpTest, IdleTlsConnectionsRespectCertificateAndGlobalCaps) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  raw_peer_t first(https_port, client_a);
  raw_peer_t second(https_port, client_a);
  raw_peer_t third(https_port, client_a);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 3 && usage.pre_auth_connections == 0;
  }));
  raw_peer_t denied_client(https_port, client_a);
  denied_client.send("GET /sds/v1/capabilities HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(denied_client.drain(), 0u);
  EXPECT_NE(denied_client.error, boost::asio::error::timed_out);
  raw_peer_t other(https_port, client_b);
  ASSERT_FALSE(other.error);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 4;
  }));
  // The verified-connection budget is charged after client verification, so a fifth verified
  // socket finishes TLS and is then closed without serving a request.
  raw_peer_t denied_global(https_port, client_b);
  denied_global.send("GET /sds/v1/capabilities HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(denied_global.drain(), 0u);
  EXPECT_NE(denied_global.error, boost::asio::error::timed_out);
  first.reset();
  second.reset();
  third.reset();
  other.reset();
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 0 && usage.pre_auth_connections == 0;
  }));
}

TEST_F(SdsHttpTest, SilentSocketsFromOnePeerCannotLockOutPairedClients) {
  if (!loopback_aliases_available(2)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  // An unpaired LAN peer opens more silent sockets than the whole 64-connection budget.
  silent_peers_t attacker;
  attacker.open("127.0.0.2", https_port, 80);
  // Loopback is one source (like the paired clients here): let every accept callback run, so
  // the newest sockets of that source are the clients' own.
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.pre_auth_connections == 8 && usage.pre_auth_evicted == 72;
  }));

  // Paired clients still connect and complete requests.
  auto a = client(&client_a);
  EXPECT_EQ(send(*a, "GET", "/sds/v1/capabilities").status, 200);
  auto b = client(&client_b);
  EXPECT_EQ(send(*b, "GET", "/serverinfo").status, 200);

  // The 2 s handshake deadline closes the silent sockets that were admitted (well before the
  // 5 s request timeout that used to bound them); the others were refused at once.
  const auto closed_after = attacker.wait_all_closed(6s);
  ASSERT_TRUE(closed_after) << attacker.open_count() << " silent sockets still open";
  EXPECT_LT(*closed_after, 4s);
}

TEST_F(SdsPreAuthHttpTest, UnverifiedSocketsGetASmallPerSourcePoolAndExpire) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  if (!loopback_aliases_available(6)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  silent_peers_t peers;
  peers.open("127.0.0.2", https_port, 10);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.pre_auth_connections == 4 && usage.pre_auth_evicted == 6;
  }))
    << "per-source cap";
  peers.open("127.0.0.3", https_port, 10);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.pre_auth_connections == 8;
  }));
  for (const auto *source : {"127.0.0.4", "127.0.0.5", "127.0.0.6"}) {
    peers.open(source, https_port, 10);
  }
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.pre_auth_connections == 16;
  }))
    << "pool cap across sources";
  EXPECT_EQ(transport->usage().connections, 0u) << "unverified sockets never charge the verified budget";

  // The handshake deadline releases every admitted silent socket.
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.pre_auth_connections == 0;
  }));
  EXPECT_TRUE(peers.wait_all_closed(3s));

  // A verified socket moves to the verified budget and frees its pre-auth slot.
  raw_peer_t verified(https_port, client_a);
  ASSERT_FALSE(verified.error);
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 1 && usage.pre_auth_connections == 0;
  }));
}

TEST_F(SdsPreAuthHttpTest, MultiAddressConnectFloodCannotLockOutPairedClients) {
  if (!loopback_aliases_available(5)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  // A LAN peer with four addresses keeps its sockets filling the pool and opens new ones all the
  // time, so freed slots are contested; newcomers displace the heaviest sources' oldest sockets.
  silent_peers_t peers;
  for (const auto *source : {"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"}) {
    peers.open(source, https_port, 6);
  }
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.pre_auth_connections == 16;
  }));
  connect_flood_t flood {https_port, {"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"}, 5ms};

  for (int round = 0; round < 5; ++round) {
    auto a = client(&client_a);
    EXPECT_EQ(send(*a, "GET", "/sds/v1/capabilities").status, 200) << "round " << round;
    auto b = client(&client_b);
    EXPECT_EQ(send(*b, "GET", "/serverinfo").status, 200) << "round " << round;
    std::this_thread::sleep_for(300ms);
  }
  EXPECT_GT(flood.opened.load(), 100u);
  EXPECT_GT(transport->usage().pre_auth_evicted, 50u);
}

TEST_F(SdsPreAuthHttpTest, StalledHandshakeFloodFromManyAliasesCannotLockOutPairedClients) {
  if (!loopback_aliases_available(9)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  // Eight addresses keep starting TLS handshakes and stalling them after a record header, more
  // than twice the pool. A stalled handshake must stay evictable, so paired clients get in.
  std::vector<std::string> aliases;
  for (int i = 2; i < 10; ++i) {
    aliases.push_back(std::format("127.0.0.{}", i));
  }
  connect_flood_t flood {https_port, aliases, 2ms, std::string {"\x16\x03\x01", 3}};
  std::this_thread::sleep_for(500ms);

  for (int round = 0; round < 5; ++round) {
    auto a = client(&client_a);
    EXPECT_EQ(send(*a, "GET", "/sds/v1/capabilities").status, 200) << "round " << round;
    auto b = client(&client_b);
    EXPECT_EQ(send(*b, "GET", "/serverinfo").status, 200) << "round " << round;
    std::this_thread::sleep_for(200ms);
  }
  EXPECT_GT(flood.opened.load(), 200u);
  EXPECT_LE(transport->usage().pre_auth_connections, 32u);
}

TEST_F(SdsHttpTest, LoopbackAliasesCountAsOneSourceAndCannotFillThePool) {
  if (!loopback_aliases_available(5)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  // Any local user can bind every 127.0.0.0/8 address: together they get one source's share.
  silent_peers_t peers;
  for (const auto *source : {"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"}) {
    peers.open(source, https_port, 10);
  }
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.pre_auth_connections == 8 && usage.pre_auth_evicted == 32;
  }));
  EXPECT_LE(transport->usage().pre_auth_connections, 8u);
  auto a = client(&client_a);
  EXPECT_EQ(send(*a, "GET", "/sds/v1/capabilities").status, 200);
}

TEST_F(SdsSerializedHandlersHttpTest, GameStreamHandlersRunOneAtATimeWhileSdsStaysConcurrent) {
  auto holder = client(&client_a);
  auto held = std::async(std::launch::async, [&]() {
    return send(*holder, "GET", "/test-hold");
  });
  ASSERT_EQ(entered.get_future().wait_for(5s), std::future_status::ready);

  auto prober = client(&client_b);
  auto probe = std::async(std::launch::async, [&]() {
    return send(*prober, "GET", "/test-probe");
  });
  EXPECT_EQ(probe.wait_for(300ms), std::future_status::timeout) << "a second GameStream handler must wait for the running one";
  EXPECT_EQ(probes.load(), 0);

  // `/sds` only enqueues work and never waits for a GameStream handler.
  auto sds_client = client(&client_b);
  EXPECT_EQ(send(*sds_client, "GET", "/sds/v1/capabilities").status, 200);

  release_hold();
  ASSERT_EQ(held.wait_for(10s), std::future_status::ready);
  EXPECT_EQ(held.get().status, 200);
  ASSERT_EQ(probe.wait_for(10s), std::future_status::ready);
  EXPECT_EQ(probe.get().status, 200);
  EXPECT_EQ(probes.load(), 1);
}

TEST_F(SdsSerializedHandlersHttpTest, GameStreamHandlersShareTheHostStateLockWithTheWebUi) {
  for (const auto *path : {"/sds", "/sds/v1/events", "/pair"}) {
    EXPECT_TRUE(nvhttp::handler_runs_outside_host_state_lock(path)) << path;
  }
  for (const auto *path : {"/launch", "/resume", "/cancel", "/serverinfo", "/applist", "/sdsx", "/pairing"}) {
    EXPECT_FALSE(nvhttp::handler_runs_outside_host_state_lock(path)) << path;
  }

  auto prober = client(&client_a);
  std::future<result_t> probe;
  {
    const auto host_state = http::lock_host_state();
    probe = std::async(std::launch::async, [&]() {
      return send(*prober, "GET", "/test-probe");
    });
    EXPECT_EQ(probe.wait_for(300ms), std::future_status::timeout) << "a Web UI writer holding the lock delays GameStream handlers";
    auto sds_client = client(&client_b);
    EXPECT_EQ(send(*sds_client, "GET", "/sds/v1/capabilities").status, 200);
  }
  ASSERT_EQ(probe.wait_for(10s), std::future_status::ready);
  EXPECT_EQ(probe.get().status, 200);
}

TEST_F(SdsHttpTest, AmbiguousFramingAndOversizedHeadersCloseBeforeDispatch) {
  for (const auto *framing : {"Content-Length: 1\r\nContent-Length: 1\r\n", "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n", "Transfer-Encoding: chunked\r\n", "Transfer-Encoding: gzip\r\n", "Content-Length: 1x\r\n", "Content-Length: +1\r\n", "Content-Length: 184467440737095516160\r\n", "Content-Length : 1\r\n", "Content-Length:\r\n", " invalid-fold\r\nContent-Length: 1\r\n"}) {
    raw_peer_t peer(https_port, client_a);
    peer.send(std::string("PUT /sds/v1/clipboard HTTP/1.1\r\nHost: localhost\r\n") + framing + "\r\nx");
    EXPECT_EQ(peer.drain(), 0u) << framing;
    EXPECT_NE(peer.error, boost::asio::error::timed_out);
  }
  raw_peer_t oversized(https_port, client_a);
  oversized.send("GET /sds/v1/capabilities HTTP/1.1\r\nHost: localhost\r\nX-Large: " + std::string(64 * 1024, 'x') + "\r\n\r\n");
  EXPECT_EQ(oversized.drain(), 0u);
  EXPECT_NE(oversized.error, boost::asio::error::timed_out);
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 0 && usage.requests == 0;
  }));
}

TEST_F(SdsBoundedOutputHttpTest, SlowTlsReaderKeepsOutputChargedUntilSendCompletion) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  const std::string payload(5 * 1024 * 1024, 's');
  {
    auto writer = client(&client_a);
    ASSERT_EQ(send(*writer, "PUT", "/sds/v1/clipboard", payload, {{"Content-Type", "text/plain;charset=utf-8"}, {"X-SDS-Client-Seq", "1"}}).status, 204);
  }
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 0;
  }));
  raw_peer_t slow(https_port, client_a);
  slow.send("GET /sds/v1/clipboard?type=text%2Fplain HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 10 * 1024 * 1024 && usage.requests == 1;
  }));
  auto same = client(&client_a);
  EXPECT_EQ(send(*same, "GET", "/sds/v1/clipboard?type=text%2Fplain").status, 0);
  auto other = client(&client_b);
  EXPECT_EQ(send(*other, "GET", "/sds/v1/clipboard?type=text%2Fplain").body, payload);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 10 * 1024 * 1024;
  }));
  EXPECT_GT(slow.drain(), payload.size());
  EXPECT_NE(slow.error, boost::asio::error::timed_out);
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 0 && usage.requests == 0;
  }));
}

TEST_F(SdsBoundedOutputHttpTest, ResetDuringTlsSendReleasesOutputReservation) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  const std::string payload(5 * 1024 * 1024, 'r');
  {
    auto writer = client(&client_a);
    ASSERT_EQ(send(*writer, "PUT", "/sds/v1/clipboard", payload, {{"Content-Type", "text/plain;charset=utf-8"}, {"X-SDS-Client-Seq", "1"}}).status, 204);
  }
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 0;
  }));
  raw_peer_t slow(https_port, client_a);
  slow.send("GET /sds/v1/clipboard?type=text%2Fplain HTTP/1.1\r\nHost: localhost\r\n\r\n");
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 10 * 1024 * 1024;
  }));
  slow.reset();
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.bytes == 0 && usage.requests == 0;
  }));
}

TEST_F(SdsLargePayloadHttpTest, ClipboardPayloadAboveFourMiBTraversesTheProductionHttpsServer) {
  const std::string payload(5 * 1024 * 1024 + 17, 'p');
  auto a = client(&client_a);
  const auto put = send(*a, "PUT", "/sds/v1/clipboard", payload, {{"Content-Type", "text/plain;charset=utf-8"}, {"X-SDS-Client-Seq", "1"}});
  ASSERT_EQ(put.status, 204);
  auto b = client(&client_b);
  const auto get = send(*b, "GET", "/sds/v1/clipboard?type=text%2Fplain");
  ASSERT_EQ(get.status, 200);
  EXPECT_EQ(get.body.size(), payload.size());
  EXPECT_EQ(test_utils::sds::sha256_hex(get.body), test_utils::sds::sha256_hex(payload));
  ASSERT_NE(get.header.find("X-SDS-Host-Seq"), get.header.end());
  EXPECT_EQ(get.header.find("X-SDS-Host-Seq")->second, "1");
}

TEST_F(SdsHttpTest, PairedClientGetsCapabilitiesAsJson) {
  auto a = client(&client_a);
  const auto reply = send(*a, "GET", "/sds/v1/capabilities");
  ASSERT_EQ(reply.status, 200) << reply.body;
  const auto body = nlohmann::json::parse(reply.body);
  EXPECT_EQ(body["version"], 1);
  EXPECT_EQ(body["permissions"], nlohmann::json::array({"clipboard_read", "clipboard_write", "file_upload", "file_download"}));
  EXPECT_EQ(reply.header.find("Content-Type")->second, "application/json");
  EXPECT_EQ(reply.header.find("Cache-Control")->second, "no-store");
  EXPECT_EQ(nvhttp::test_support::verified_connection_count(), 1u);
}

TEST_F(SdsHttpTest, PlainHttpNeverRoutesSdsEndpoints) {
  http_client_t plain {std::format("127.0.0.1:{}", http_port)};
  plain.config.timeout = 10;
  const nlohmann::json upload {{"name", "x"}, {"size", 1}, {"sha256", test_utils::sds::sha256_hex("x")}};
  for (const auto *method : {"GET", "PUT", "POST", "DELETE", "PATCH", "OPTIONS"}) {
    for (const auto *path : {"/sds/v1/capabilities", "/sds/v1/files/uploads", "/sds/v1/clipboard", "/sds", "/sds/anything"}) {
      http_client_t fresh {std::format("127.0.0.1:{}", http_port)};
      fresh.config.timeout = 10;
      const auto reply = send(fresh, method, path, upload.dump());
      EXPECT_EQ(reply.status, 404) << method << ' ' << path;
    }
  }
  EXPECT_EQ(sds::state_for_test(client_a.cert_pem).open_uploads, 0u);
}

TEST_F(SdsHttpTest, ClientsWithoutPairedCertificateAreRejected) {
  // No client certificate: the TLS handshake fails before HTTP.
  auto anonymous = client(nullptr);
  EXPECT_EQ(send(*anonymous, "GET", "/sds/v1/capabilities").status, 0);

  // Unknown certificate: nvhttp's verify callback answers with its 401 document; sds is never reached.
  auto unknown = client(&stranger);
  const auto reply = send(*unknown, "GET", "/sds/v1/capabilities");
  EXPECT_TRUE(reply.body.empty() || reply.body.find("status_code=\"401\"") != std::string::npos) << reply.body;
  EXPECT_EQ(reply.body.find("\"version\""), std::string::npos);
  EXPECT_EQ(nvhttp::test_support::verified_connection_count(), 0u);

  // A client unpaired while its keep-alive connection stays open loses access immediately.
  auto a = client(&client_a);
  ASSERT_EQ(send(*a, "GET", "/sds/v1/capabilities").status, 200);
  ASSERT_TRUE(nvhttp::set_client_enabled(uuid_a, false));
  const auto disabled = send(*a, "GET", "/sds/v1/capabilities");
  EXPECT_EQ(disabled.status, 401);
  EXPECT_EQ(nlohmann::json::parse(disabled.body)["error"], "unauthorized");
}

TEST_F(SdsHttpTest, NoStreamAndMissingPermissionOverHttps) {
  auto a = client(&client_a);
  set_streaming(client_a.cert_pem, false);
  const auto no_stream = send(*a, "GET", "/sds/v1/files/outbox");
  EXPECT_EQ(no_stream.status, 409);
  EXPECT_EQ(nlohmann::json::parse(no_stream.body)["error"], "no_active_stream");
  set_streaming(client_a.cert_pem, true);
  ASSERT_TRUE(nvhttp::set_client_permissions(uuid_a, {"clipboard_read"}));
  const auto forbidden = send(*a, "GET", "/sds/v1/files/outbox");
  EXPECT_EQ(forbidden.status, 403);
  EXPECT_EQ(nlohmann::json::parse(forbidden.body)["error"], "forbidden");
}

TEST_F(SdsHttpTest, UnknownEndpointsMethodsAndDuplicateParameters) {
  auto a = client(&client_a);
  const auto unknown = send(*a, "GET", "/sds/v1/nope");
  EXPECT_EQ(unknown.status, 404);
  EXPECT_EQ(nlohmann::json::parse(unknown.body)["error"], "not_found");
  EXPECT_EQ(send(*a, "DELETE", "/sds/v1/capabilities").status, 405);
  EXPECT_EQ(send(*a, "GET", "/sds/v1/input/locks").status, 405);
  EXPECT_EQ(send(*a, "GET", "/sds/v1/files/uploads/0123456789ABCDEF0123456789abcdef").status, 404);
  EXPECT_EQ(send(*a, "GET", "/sds/v1/events?timeout=1&timeout=2").status, 400);
}

TEST_F(SdsHttpTest, OversizedBodiesAreRejectedBeforeTheHandler) {
  // Larger than the server-wide buffer limit: Simple-Web-Server refuses it without buffering.
  const nlohmann::json padding {{"name", "x"}, {"size", 1}, {"sha256", test_utils::sds::sha256_hex("x")}, {"pad", std::string(sds::max_request_body_size() + 1024, 'p')}};
  auto a = client(&client_a);
  const auto refused = send(*a, "POST", "/sds/v1/files/uploads", padding.dump());
  EXPECT_TRUE(refused.status == 0 || refused.status == 413) << refused.status;
  EXPECT_EQ(sds::state_for_test(client_a.cert_pem).open_uploads, 0u);

  // Within the server limit but above the operation's limit: 413 from the authorization pipeline.
  auto b = client(&client_b);
  const auto too_large = send(*b, "PUT", "/sds/v1/files/uploads/0123456789abcdef0123456789abcdef?offset=0", std::string(options.files.chunk_max + 1, 'c'));
  EXPECT_EQ(too_large.status, 413);
  EXPECT_EQ(nlohmann::json::parse(too_large.body)["error"], "too_large");
}

TEST_F(SdsHttpTest, UploadOverHttpsAndSessionIsolation) {
  auto a = client(&client_a);
  auto b = client(&client_b);
  const auto data = test_utils::sds::random_bytes(100 * 1024, 9);
  const nlohmann::json create {{"name", "Cafe\xCC\x81 menu.pdf"}, {"size", data.size()}, {"sha256", test_utils::sds::sha256_hex(data)}};
  const auto created = send(*a, "POST", "/sds/v1/files/uploads", create.dump(), {{"Content-Type", "application/json"}});
  ASSERT_EQ(created.status, 201) << created.body;
  const auto id = nlohmann::json::parse(created.body)["id"].get<std::string>();

  std::size_t offset = 0;
  while (offset < data.size()) {
    const auto chunk = data.substr(offset, options.files.chunk_max);
    // Client B can never write into A's session.
    EXPECT_EQ(send(*b, "PUT", std::format("/sds/v1/files/uploads/{}?offset={}", id, offset), chunk).status, 404);
    const auto written = send(*a, "PUT", std::format("/sds/v1/files/uploads/{}?offset={}", id, offset), chunk, {{"Content-Type", "application/octet-stream"}});
    ASSERT_EQ(written.status, 200) << written.body;
    offset = nlohmann::json::parse(written.body)["offset"].get<std::size_t>();
  }
  EXPECT_EQ(send(*b, "POST", std::format("/sds/v1/files/uploads/{}/complete", id)).status, 404);
  const auto completed = send(*a, "POST", std::format("/sds/v1/files/uploads/{}/complete", id));
  ASSERT_EQ(completed.status, 201) << completed.body;
  const auto name = nlohmann::json::parse(completed.body)["name"].get<std::string>();
  EXPECT_EQ(name, "Caf\xC3\xA9 menu.pdf") << "NFD names are stored as NFC";
  EXPECT_EQ(test_utils::sds::read_file(options.files.inbox / test_utils::sds::utf8_path(name)), data);
}

TEST_F(SdsHttpTest, ServerInfoIsAnsweredWhileAnUploadChunkIsBeingWritten) {
  auto a = client(&client_a);
  const nlohmann::json create {{"name", "slow.bin"}, {"size", 5}, {"sha256", test_utils::sds::sha256_hex("hello")}};
  const auto created = send(*a, "POST", "/sds/v1/files/uploads", create.dump());
  ASSERT_EQ(created.status, 201);
  const auto id = nlohmann::json::parse(created.body)["id"].get<std::string>();

  // Keep the file worker busy so the chunk stays in flight.
  std::promise<void> release;
  auto released = release.get_future().share();
  ASSERT_TRUE(sds::post_to_file_worker_for_test([released]() {
    released.wait();
  }));
  auto uploader = client(&client_a);
  auto chunk = std::async(std::launch::async, [&]() {
    return send(*uploader, "PUT", std::format("/sds/v1/files/uploads/{}?offset=0", id), "hello"s);
  });
  EXPECT_EQ(chunk.wait_for(100ms), std::future_status::timeout);

  auto b = client(&client_b);
  const auto started = std::chrono::steady_clock::now();
  const auto info = send(*b, "GET", "/serverinfo?uniqueid=test");
  EXPECT_LT(std::chrono::steady_clock::now() - started, 3s);
  ASSERT_EQ(info.status, 200);
  EXPECT_NE(info.body.find("<sdsVersion>1</sdsVersion>"), std::string::npos) << info.body;
  EXPECT_NE(info.body.find(std::string {"<sdsHostOs>"} + platf::host_os_name() + "</sdsHostOs>"), std::string::npos) << info.body;
  EXPECT_NE(info.body.find("<sdsFeatures>clipboard,files,xdnd_drop,host_encoder,host_capture_adapter,host_resolution,adaptive_tile_refinement,lossless_video</sdsFeatures>"), std::string::npos) << info.body;

  http_client_t plain(std::format("127.0.0.1:{}", http_port));
  const auto plain_info = plain.request("GET", "/serverinfo?uniqueid=test");
  ASSERT_EQ(plain_info->status_code, "403 Forbidden");
  const std::string plain_body = plain_info->content.string();
  EXPECT_EQ(plain_body.find("<sdsHostOs>"), std::string::npos) << plain_body;
  EXPECT_EQ(plain_body.find("<sdsFeatures>"), std::string::npos) << plain_body;
  EXPECT_EQ(chunk.wait_for(0ms), std::future_status::timeout) << "the chunk is still being processed";

  release.set_value();
  ASSERT_EQ(chunk.wait_for(10s), std::future_status::ready);
  const auto written = chunk.get();
  EXPECT_EQ(written.status, 200);
  EXPECT_EQ(nlohmann::json::parse(written.body)["offset"], 5);
}

TEST_F(SdsHttpTest, ParkedLongPollDoesNotBlockOtherRequestsAndEndsWithTheStream) {
  sds::on_stream_state(client_b.cert_pem, true);
  sds::drain_for_test();
  auto poller = client(&client_b);
  auto poll = std::async(std::launch::async, [&]() {
    return send(*poller, "GET", "/sds/v1/events?timeout=55");
  });
  EXPECT_EQ(poll.wait_for(200ms), std::future_status::timeout);

  auto a = client(&client_a);
  EXPECT_EQ(send(*a, "GET", "/sds/v1/capabilities").status, 200);
  EXPECT_EQ(send(*a, "GET", "/serverinfo").status, 200);

  set_streaming(client_b.cert_pem, false);
  sds::on_stream_state(client_b.cert_pem, false);
  ASSERT_EQ(poll.wait_for(10s), std::future_status::ready);
  const auto ended = poll.get();
  ASSERT_EQ(ended.status, 200);
  EXPECT_EQ(nlohmann::json::parse(ended.body)["events"][0]["type"], "stream_ended");
}

TEST_F(SdsHttpTest, LosslessStreamHttpUpgradeEndToEnd) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  // Missing or invalid Upgrade / Connection headers must fail with 400.
  {
    auto a = client(&client_a);
    EXPECT_EQ(send(*a, "GET", "/sds/v1/lossless-stream").status, 400);
    EXPECT_EQ(send(*a, "GET", "/sds/v1/lossless-stream", "", {{"Upgrade", "websocket"}, {"Connection", "Upgrade"}}).status, 400);
    EXPECT_EQ(send(*a, "GET", "/sds/v1/lossless-stream", "", {{"Upgrade", "sds-lossless-v1"}}).status, 400);
  }

  // Valid upgrade headers without an active lossless session must fail with 409 no_active_stream.
  {
    lossless_peer_t peer(https_port, client_a);
    ASSERT_FALSE(peer.error);
    peer.send(
      "GET /sds/v1/lossless-stream HTTP/1.1\r\n"
      "Host: 127.0.0.1\r\n"
      "Upgrade: sds-lossless-v1\r\n"
      "Connection: Upgrade\r\n"
      "\r\n"
    );
    ASSERT_FALSE(peer.error);
    std::string head;
    ASSERT_TRUE(peer.read_http_head(head));
    EXPECT_NE(head.find("HTTP/1.1 409 "), std::string::npos) << head;
  }

  // Activate lossless session for client A and upgrade over mTLS.
  set_lossless_session(client_a.cert_pem, true, sds::lossless::hash_algo_e::crc32c, "cpu");

  lossless_peer_t peer(https_port, client_a);
  ASSERT_FALSE(peer.error);
  peer.send(
    "GET /sds/v1/lossless-stream HTTP/1.1\r\n"
    "Host: 127.0.0.1\r\n"
    "Upgrade: sds-lossless-v1\r\n"
    "Connection: Upgrade\r\n"
    "\r\n"
  );
  ASSERT_FALSE(peer.error);

  std::string upgrade_head;
  ASSERT_TRUE(peer.read_http_head(upgrade_head));
  EXPECT_TRUE(upgrade_head.starts_with("HTTP/1.1 101 Switching Protocols\r\n")) << upgrade_head;
  EXPECT_NE(upgrade_head.find("Upgrade: sds-lossless-v1\r\n"), std::string::npos) << upgrade_head;
  EXPECT_NE(upgrade_head.find("Connection: Upgrade\r\n"), std::string::npos) << upgrade_head;

  sds::drain_for_test();
  ASSERT_TRUE(sds::lossless_wanted());

  const int w = 160;
  const int h = 96;
  const int stride = w * 4;
  auto make_bgra = [&](std::uint8_t base_r, std::uint8_t base_g, std::uint8_t base_b) {
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(stride) * h);
    for (int y = 0; y < h; ++y) {
      for (int x = 0; x < w; ++x) {
        const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
        buf[off + 0] = static_cast<std::uint8_t>((base_b + x * 3 + y) & 0xFFu);
        buf[off + 1] = static_cast<std::uint8_t>((base_g + x + y * 5) & 0xFFu);
        buf[off + 2] = static_cast<std::uint8_t>((base_r + x * 7 + y * 2) & 0xFFu);
        buf[off + 3] = static_cast<std::uint8_t>((x ^ y) & 0xFFu);
      }
    }
    return buf;
  };

  auto verify_rgb24 = [&](const std::uint8_t *decoded, const std::vector<std::uint8_t> &expected) {
    ASSERT_NE(decoded, nullptr);
    for (int y = 0; y < h; ++y) {
      for (int x = 0; x < w; ++x) {
        const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
        ASSERT_EQ(decoded[off + 0], expected[off + 0]) << "B (" << x << "," << y << ")";
        ASSERT_EQ(decoded[off + 1], expected[off + 1]) << "G (" << x << "," << y << ")";
        ASSERT_EQ(decoded[off + 2], expected[off + 2]) << "R (" << x << "," << y << ")";
      }
    }
  };

  const auto f1 = make_bgra(10, 40, 80);
  auto f2 = f1;
  for (int y = 16; y < 48; ++y) {
    for (int x = 32; x < 96; ++x) {
      const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
      f2[off + 0] = 220;
      f2[off + 1] = 15;
      f2[off + 2] = 250;
    }
  }

  sds::lossless::cpu_decoder_t dec(2);
  std::vector<std::uint8_t> pkt;
  sds::lossless::frame_header_t hdr {};
  sds::lossless::decode_stats_t dstats {};

  // Frame 1: keyframe with CRC32C
  sds::submit_lossless_bgra_frame(f1.data(), stride, w, h, 1000);
  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  EXPECT_NE((hdr.flags & sds::lossless::FLAG_KEYFRAME), 0u);
  EXPECT_EQ(hdr.hash_algo, sds::lossless::hash_algo_e::crc32c);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);
  verify_rgb24(dec.current_bgra(), f1);

  // Frame 2: delta with CRC32C
  sds::submit_lossless_bgra_frame(f2.data(), stride, w, h, 2000);
  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  EXPECT_EQ((hdr.flags & sds::lossless::FLAG_KEYFRAME), 0u);
  EXPECT_EQ(hdr.hash_algo, sds::lossless::hash_algo_e::crc32c);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);
  verify_rgb24(dec.current_bgra(), f2);

  // Send set_hash_algo(blake3) followed by request_keyframe and verify next frame is a BLAKE3 keyframe.
  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE * 2> ctrl {};
  sds::lossless::serialize_control_msg(
    sds::lossless::control_msg_e::set_hash_algo,
    static_cast<std::uint32_t>(sds::lossless::hash_algo_e::blake3),
    ctrl.data()
  );
  sds::lossless::serialize_control_msg(
    sds::lossless::control_msg_e::request_keyframe,
    0,
    ctrl.data() + sds::lossless::CONTROL_MSG_SIZE
  );
  peer.send_bytes(ctrl.data(), ctrl.size());
  ASSERT_FALSE(peer.error);

  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  EXPECT_NE((hdr.flags & sds::lossless::FLAG_KEYFRAME), 0u);
  EXPECT_EQ(hdr.hash_algo, sds::lossless::hash_algo_e::blake3);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);
  verify_rgb24(dec.current_bgra(), f2);

  const auto control = [&](sds::lossless::control_msg_e type, std::uint32_t arg) {
    std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> bytes {};
    sds::lossless::serialize_control_msg(type, arg, bytes.data());
    peer.send_bytes(bytes.data(), bytes.size());
  };
  using sds::lossless::control_msg_e;
  control(control_msg_e::ack_frame, static_cast<std::uint32_t>(hdr.frame_id));
  control(control_msg_e::request_keyframe, 0);
  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  const auto first_unacked = static_cast<std::uint32_t>(hdr.frame_id);
  sds::submit_lossless_bgra_frame(f1.data(), stride, w, h, 3000);
  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  ASSERT_EQ(hdr.capture_ts_us, 3000u);

  control(control_msg_e::ack_frame, first_unacked - 1);
  control(control_msg_e::request_keyframe, 0);
  control(control_msg_e::request_keyframe, 0);
  std::this_thread::sleep_for(250ms);
  ASSERT_FALSE(peer.frame_bytes_waiting());
  sds::submit_lossless_bgra_frame(f1.data(), stride, w, h, 4000);
  sds::submit_lossless_bgra_frame(f2.data(), stride, w, h, 5000);
  control(control_msg_e::ack_frame, first_unacked);
  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  EXPECT_EQ(hdr.capture_ts_us, 5000u);
  EXPECT_NE((hdr.flags & sds::lossless::FLAG_KEYFRAME), 0u);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);
  verify_rgb24(dec.current_bgra(), f2);

  // Verify static-frame skip: repeating identical RGB (even with altered alpha) sends no packet
  // and keeps frame_id contiguous on the next changed frame.
  const std::uint64_t last_sent_fid = hdr.frame_id;
  control(control_msg_e::ack_frame, static_cast<std::uint32_t>(last_sent_fid));
  auto f2_alpha = f2;
  for (std::size_t idx = 3; idx < f2_alpha.size(); idx += 4u) {
    f2_alpha[idx] ^= 0x5Au;
  }
  sds::submit_lossless_bgra_frame(f2_alpha.data(), stride, w, h, 6000);
  std::this_thread::sleep_for(150ms);
  EXPECT_FALSE(peer.frame_bytes_waiting());

  sds::submit_lossless_bgra_frame(f1.data(), stride, w, h, 7000);
  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  EXPECT_EQ(hdr.frame_id, last_sent_fid + 1);
  EXPECT_EQ(hdr.capture_ts_us, 7000u);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);
  verify_rgb24(dec.current_bgra(), f1);

  // Verify set_cursor_mode control message toggles state & resets on new upgrade.
  EXPECT_FALSE(sds::lossless_client_cursor_requested());
  const std::uint64_t gen_before = sds::lossless_cursor_generation();
  control(control_msg_e::set_cursor_mode, 1);
  // Synchronization barrier: request_keyframe triggers another packet after set_cursor_mode is parsed.
  control(control_msg_e::ack_frame, static_cast<std::uint32_t>(hdr.frame_id));
  control(control_msg_e::request_keyframe, 0);
  ASSERT_TRUE(peer.read_sdll_frame(pkt, hdr));
  EXPECT_TRUE(sds::lossless_client_cursor_requested());
  EXPECT_GT(sds::lossless_cursor_generation(), gen_before);

  sds::lossless::cursor_packet_t cur_pkt;
  cur_pkt.flags = sds::lossless::CURSOR_FLAG_VISIBLE | sds::lossless::CURSOR_FLAG_SHAPE;
  cur_pkt.serial = 42u;
  cur_pkt.width = 4;
  cur_pkt.height = 4;
  cur_pkt.hot_x = 1;
  cur_pkt.hot_y = 1;
  cur_pkt.bgra.assign(64, 0x80u);
  EXPECT_TRUE(sds::submit_lossless_cursor(cur_pkt));

  // New upgrade from the same paired client must reset client_cursor_requested() until re-negotiated.
  lossless_peer_t peer2(https_port, client_a);
  ASSERT_FALSE(peer2.error);
  peer2.send(
    "GET /sds/v1/lossless-stream HTTP/1.1\r\n"
    "Host: 127.0.0.1\r\n"
    "Upgrade: sds-lossless-v1\r\n"
    "Connection: Upgrade\r\n"
    "\r\n"
  );
  ASSERT_FALSE(peer2.error);
  std::string upgrade_head2;
  ASSERT_TRUE(peer2.read_http_head(upgrade_head2));
  ASSERT_TRUE(upgrade_head2.starts_with("HTTP/1.1 101 ")) << upgrade_head2;
  // The 101 can arrive before the host attached the stream; the re-sent last frame only goes
  // to the attached stream.
  ASSERT_TRUE(peer2.read_sdll_frame(pkt, hdr));
  EXPECT_FALSE(sds::lossless_client_cursor_requested());
  EXPECT_FALSE(sds::submit_lossless_cursor(cur_pkt));
  EXPECT_TRUE(peer.wait_closed());

  // Stop the lossless session and verify the upgraded TLS stream closes cleanly.
  set_lossless_session(client_a.cert_pem, false);
  EXPECT_TRUE(peer2.wait_closed());
}

TEST_F(SdsHttpTest, LosslessZeroCopyPipelineKeepsFramesInFlightAndRetainedFramesBounded) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  using sds::lossless::control_msg_e;
  // "auto" selects the hybrid encoder (CPU for small damage, GPU if one exists).
  set_lossless_session(client_a.cert_pem, true, sds::lossless::hash_algo_e::crc32c, "auto");
  lossless_peer_t peer(https_port, client_a);
  ASSERT_FALSE(peer.error);
  ASSERT_TRUE(upgrade_lossless(peer).starts_with("HTTP/1.1 101 "));

  const int w = 128;
  const int h = 64;
  const int stride = w * 4;
  // Every index is a different frame: a 16x16 block moves and changes colour.
  const auto frame = [&](int index) {
    auto buf = std::make_shared<std::vector<std::uint8_t>>(static_cast<std::size_t>(stride) * h);
    for (int y = 0; y < h; ++y) {
      for (int x = 0; x < w; ++x) {
        const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
        const bool block = y >= 8 && y < 24 && x >= (index * 16) % (w - 16) && x < (index * 16) % (w - 16) + 16;
        (*buf)[off + 0] = static_cast<std::uint8_t>(block ? index * 37 : x * 3 + y);
        (*buf)[off + 1] = static_cast<std::uint8_t>(block ? 255 - index : x + y * 5);
        (*buf)[off + 2] = static_cast<std::uint8_t>(block ? index * 11 : x * 7);
        (*buf)[off + 3] = 255;
      }
    }
    return buf;
  };
  // The capture path hands the stream a reference to its own image; track every one.
  std::vector<std::weak_ptr<const void>> retained;
  const auto submit = [&](int index) {
    auto buf = frame(index);
    retained.emplace_back(buf);
    sds::submit_lossless_bgra_frame_shared(buf, buf->data(), stride, w, h, 1000u + static_cast<std::uint64_t>(index));
  };
  const auto live = [&]() {
    return std::count_if(retained.begin(), retained.end(), [](const auto &owner) {
      return !owner.expired();
    });
  };

  sds::lossless::cpu_decoder_t dec(2);
  std::vector<std::uint8_t> pkt;
  sds::lossless::frame_header_t hdr {};
  const auto read_and_decode = [&]() {
    sds::lossless::decode_stats_t stats {};
    return peer.read_sdll_frame(pkt, hdr) && dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &stats) && stats.hash_matched;
  };
  const auto control = [&](control_msg_e type, std::uint64_t arg) {
    peer.send(control_bytes(type, static_cast<std::uint32_t>(arg)));
  };

  submit(0);
  ASSERT_TRUE(read_and_decode());
  const auto id1 = hdr.frame_id;
  // The client's first ACK turns on pacing; the keyframe it then requests proves it was applied.
  control(control_msg_e::ack_frame, 0);
  control(control_msg_e::request_keyframe, 0);
  ASSERT_TRUE(read_and_decode());
  EXPECT_NE(hdr.flags & sds::lossless::FLAG_KEYFRAME, 0u);

  // Two frames are in flight: nothing more goes out however many frames arrive, and the stream
  // keeps only the newest one besides the last encoded frame.
  for (int i = 1; i <= 40; ++i) {
    submit(i);
  }
  std::this_thread::sleep_for(250ms);
  EXPECT_FALSE(peer.frame_bytes_waiting());
  EXPECT_LE(live(), 3);

  // One ACK frees one slot, and the newest frame (not a backlog) goes out.
  control(control_msg_e::ack_frame, id1);
  ASSERT_TRUE(read_and_decode());
  EXPECT_EQ(hdr.capture_ts_us, 1040u);
  submit(41);
  std::this_thread::sleep_for(200ms);
  EXPECT_FALSE(peer.frame_bytes_waiting());
  control(control_msg_e::ack_frame, hdr.frame_id);
  ASSERT_TRUE(read_and_decode());
  EXPECT_EQ(hdr.capture_ts_us, 1041u);
  control(control_msg_e::ack_frame, hdr.frame_id);

  // Static frames (same RGB) are skipped and use neither the window nor a frame id.
  for (int k = 0; k < 4; ++k) {
    submit(41);
    std::this_thread::sleep_for(30ms);
  }
  std::this_thread::sleep_for(100ms);
  EXPECT_FALSE(peer.frame_bytes_waiting());
  submit(42);
  ASSERT_TRUE(read_and_decode());
  EXPECT_EQ(hdr.capture_ts_us, 1042u);
  const auto id_a = hdr.frame_id;
  submit(43);
  ASSERT_TRUE(read_and_decode());
  EXPECT_EQ(hdr.capture_ts_us, 1043u);
  EXPECT_EQ(hdr.frame_id, id_a + 1);
  submit(44);
  std::this_thread::sleep_for(200ms);
  EXPECT_FALSE(peer.frame_bytes_waiting()) << "the two changed frames fill the window";
  control(control_msg_e::ack_frame, id_a);
  ASSERT_TRUE(read_and_decode());
  EXPECT_EQ(hdr.capture_ts_us, 1044u);
  EXPECT_LE(live(), 3);

  // Ending the session releases every frame the stream still held.
  set_lossless_session(client_a.cert_pem, false);
  EXPECT_TRUE(peer.wait_closed());
  EXPECT_TRUE(wait_until([&]() {
    return live() == 0;
  }))
    << live() << " frames still retained";
}

TEST_F(SdsHttpTest, LosslessCursorPacketsGoOnlyToTheStreamThatNegotiatedThemAndAreRateLimited) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  using sds::lossless::control_msg_e;
  sds::lossless::cursor_packet_t hidden;
  hidden.serial = 1;
  sds::lossless::cursor_packet_t shape;
  shape.flags = sds::lossless::CURSOR_FLAG_VISIBLE | sds::lossless::CURSOR_FLAG_SHAPE;
  shape.serial = 2;
  shape.width = 8;
  shape.height = 8;
  shape.hot_x = 2;
  shape.hot_y = 3;
  shape.bgra.assign(8u * 8u * 4u, 0x5Au);

  set_lossless_session(client_a.cert_pem, true);
  // A paired, streaming client without a lossless session cannot upgrade, so it negotiates nothing.
  {
    lossless_peer_t outsider(https_port, client_b);
    ASSERT_FALSE(outsider.error);
    const auto head = upgrade_lossless(outsider, control_bytes(control_msg_e::set_cursor_mode, 1));
    EXPECT_NE(head.find("HTTP/1.1 409 "), std::string::npos) << head;
  }
  EXPECT_FALSE(sds::lossless_client_cursor_requested());

  lossless_peer_t a(https_port, client_a);
  ASSERT_FALSE(a.error);
  ASSERT_TRUE(upgrade_lossless(a).starts_with("HTTP/1.1 101 "));
  const int w = 64;
  const int h = 32;
  const std::vector<std::uint8_t> f(static_cast<std::size_t>(w) * h * 4u, 0x30u);
  sds::submit_lossless_bgra_frame(f.data(), w * 4, w, h, 1);
  std::vector<std::uint8_t> pkt;
  sds::lossless::frame_header_t hdr {};
  ASSERT_TRUE(a.read_sdll_frame(pkt, hdr));

  // Nothing is sent before the stream negotiates the cursor.
  EXPECT_FALSE(sds::submit_lossless_cursor(shape));
  std::this_thread::sleep_for(100ms);
  EXPECT_FALSE(a.frame_bytes_waiting());

  a.send(control_bytes(control_msg_e::set_cursor_mode, 1) + control_bytes(control_msg_e::request_keyframe, 0));
  ASSERT_TRUE(a.read_sdll_frame(pkt, hdr));
  ASSERT_TRUE(sds::lossless_client_cursor_requested());
  ASSERT_TRUE(sds::submit_lossless_cursor(shape));
  sds::lossless::cursor_packet_t got;
  ASSERT_TRUE(a.read_cursor_packet(got));
  EXPECT_EQ(got.serial, 2u);
  EXPECT_EQ(got.width, 8u);
  EXPECT_EQ(got.hot_y, 3u);
  EXPECT_EQ(got.bgra, shape.bgra);

  // A burst is capped by the stream's packet bucket.
  int sent = 0;
  for (int i = 0; i < 40; ++i) {
    if (sds::submit_lossless_cursor(hidden)) {
      ++sent;
    }
  }
  EXPECT_GE(sent, 1);
  EXPECT_LE(sent, static_cast<int>(sds::lossless::cursor_send_budget_t::kPacketBurst));
  for (int i = 0; i < sent; ++i) {
    ASSERT_TRUE(a.read_cursor_packet(got)) << i;
    EXPECT_EQ(got.flags, 0u);
    EXPECT_TRUE(got.bgra.empty());
  }
  std::this_thread::sleep_for(100ms);
  EXPECT_FALSE(a.frame_bytes_waiting());

  // Another client with its own lossless session takes the stream over: A's negotiation does not carry over.
  set_lossless_session(client_b.cert_pem, true);
  lossless_peer_t b(https_port, client_b);
  ASSERT_FALSE(b.error);
  ASSERT_TRUE(upgrade_lossless(b).starts_with("HTTP/1.1 101 "));
  EXPECT_TRUE(a.wait_closed());
  // A's last frame is not re-sent to B: B's first frame is a keyframe of a frame captured after it took over.
  std::this_thread::sleep_for(150ms);
  EXPECT_FALSE(b.frame_bytes_waiting());
  const std::vector<std::uint8_t> fb(f.size(), 0x61u);
  sds::submit_lossless_bgra_frame(fb.data(), w * 4, w, h, 2);
  ASSERT_TRUE(b.read_sdll_frame(pkt, hdr));
  EXPECT_EQ(hdr.capture_ts_us, 2u);
  EXPECT_NE(hdr.flags & sds::lossless::FLAG_KEYFRAME, 0u);
  {
    sds::lossless::cpu_decoder_t dec_b(1);
    sds::lossless::decode_stats_t stats {};
    ASSERT_TRUE(dec_b.decode_frame(pkt.data(), pkt.size(), true, nullptr, &stats));
    EXPECT_TRUE(stats.hash_matched);
    ASSERT_NE(dec_b.current_bgra(), nullptr);
    EXPECT_EQ(dec_b.current_bgra()[0], 0x61u);
  }
  EXPECT_FALSE(sds::lossless_client_cursor_requested());
  EXPECT_FALSE(sds::submit_lossless_cursor(shape));
  std::this_thread::sleep_for(100ms);
  EXPECT_FALSE(b.frame_bytes_waiting());

  // Control bytes pipelined right behind the upgrade request belong to that stream and count.
  lossless_peer_t b2(https_port, client_b);
  ASSERT_FALSE(b2.error);
  ASSERT_TRUE(upgrade_lossless(b2, control_bytes(control_msg_e::set_cursor_mode, 1)).starts_with("HTTP/1.1 101 "));
  ASSERT_TRUE(b2.read_sdll_frame(pkt, hdr));
  EXPECT_TRUE(b.wait_closed());
  EXPECT_TRUE(wait_until([]() {
    return sds::lossless_client_cursor_requested();
  }));
  EXPECT_TRUE(sds::submit_lossless_cursor(shape));
  ASSERT_TRUE(b2.read_cursor_packet(got));
  EXPECT_EQ(got.serial, 2u);

  // Ending B's session closes its stream and the negotiation goes with it.
  set_lossless_session(client_b.cert_pem, false);
  EXPECT_TRUE(b2.wait_closed());
  EXPECT_FALSE(sds::lossless_client_cursor_requested());
  EXPECT_FALSE(sds::submit_lossless_cursor(shape));
  set_lossless_session(client_a.cert_pem, false);
}

TEST_F(SdsBoundedBodyHttpTest, LosslessUpgradesKeepTheirConnectionSlotAndFreeItWhenReplaced) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  set_lossless_session(client_a.cert_pem, true);
  auto current = std::make_unique<lossless_peer_t>(https_port, client_a);
  ASSERT_FALSE(current->error);
  ASSERT_TRUE(upgrade_lossless(*current).starts_with("HTTP/1.1 101 "));
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 1 && usage.pre_auth_connections == 0;
  }));

  // The upgraded socket stays charged to the client's verified-connection budget (3 here).
  raw_peer_t second(https_port, client_a);
  raw_peer_t third(https_port, client_a);
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 3;
  }));
  raw_peer_t denied(https_port, client_a);
  denied.send("GET /sds/v1/capabilities HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(denied.drain(), 0u);
  EXPECT_NE(denied.error, boost::asio::error::timed_out);
  second.reset();
  third.reset();
  ASSERT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 1;
  }));

  // Re-upgrading (as a client does to renegotiate) more often than the cap replaces the stream
  // and frees the replaced stream's slot every time.
  for (int round = 0; round < 5; ++round) {
    auto next = std::make_unique<lossless_peer_t>(https_port, client_a);
    ASSERT_FALSE(next->error) << round;
    ASSERT_TRUE(upgrade_lossless(*next).starts_with("HTTP/1.1 101 ")) << round;
    EXPECT_TRUE(current->wait_closed()) << round;
    current = std::move(next);
    EXPECT_TRUE(wait_usage([](auto usage) {
      return usage.connections == 1;
    }))
      << round;
  }

  // Ending the session closes the stream and returns its slot.
  set_lossless_session(client_a.cert_pem, false);
  EXPECT_TRUE(current->wait_closed());
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 0 && usage.pre_auth_connections == 0 && usage.requests == 0 && usage.bytes == 0;
  }));
}

TEST_F(SdsHttpTest, ALosslessSessionThatEndsDuringItsUpgradeLeavesNoStreamAttached) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  set_lossless_session(client_a.cert_pem, true);
  // The session ends after the handler's first check, before the stream is attached; its
  // refresh (on the control worker) has nothing to detach yet.
  {
    std::lock_guard lock {mutex};
    lossless_config_hook = [this]() {
      std::lock_guard inner {mutex};
      lossless_sessions.erase(client_a.cert_pem);
    };
  }
  lossless_peer_t peer(https_port, client_a);
  ASSERT_FALSE(peer.error);
  ASSERT_TRUE(upgrade_lossless(peer).starts_with("HTTP/1.1 101 "));
  EXPECT_TRUE(peer.wait_closed()) << "the handler checks the session again and detaches the stream";
  EXPECT_TRUE(wait_until([]() {
    return !sds::lossless_wanted();
  }));
  {
    std::lock_guard lock {mutex};
    lossless_config_hook = nullptr;
  }

  // A session that stays active keeps its stream.
  set_lossless_session(client_a.cert_pem, true);
  lossless_peer_t kept(https_port, client_a);
  ASSERT_FALSE(kept.error);
  ASSERT_TRUE(upgrade_lossless(kept).starts_with("HTTP/1.1 101 "));
  const std::vector<std::uint8_t> f(64u * 32u * 4u, 0x22u);
  ASSERT_TRUE(submit_until_sent(kept, f, 64, 32, 1));
  std::vector<std::uint8_t> pkt;
  sds::lossless::frame_header_t hdr {};
  EXPECT_TRUE(kept.read_sdll_frame(pkt, hdr));
  set_lossless_session(client_a.cert_pem, false);
  EXPECT_TRUE(kept.wait_closed());
}

TEST_F(SdsHttpTest, MetricsEndpointRequiresMtlsAndActiveStreamAndNeverExposesPlainHttp) {
  // Plain HTTP must never expose /sds/v1/metrics.
  http_client_t plain(std::format("127.0.0.1:{}", http_port));
  const auto plain_reply = send(plain, "GET", "/sds/v1/metrics");
  EXPECT_EQ(plain_reply.status, 404);

  // No client cert or unpaired client cert -> rejected / 401.
  auto unauth_client = client(nullptr);
  EXPECT_NE(send(*unauth_client, "GET", "/sds/v1/metrics").status, 200);
  auto stranger_client = client(&stranger);
  EXPECT_NE(send(*stranger_client, "GET", "/sds/v1/metrics").status, 200);

  // Paired client without an active stream -> 409 no_active_stream.
  set_streaming(client_a.cert_pem, false);
  auto c_a = client(&client_a);
  const auto inactive_reply = send(*c_a, "GET", "/sds/v1/metrics");
  EXPECT_EQ(inactive_reply.status, 409);

  // Active stream -> 200 with Cache-Control: no-store, X-Content-Type-Options: nosniff, and valid JSON schema.
  set_streaming(client_a.cert_pem, true);
  std::this_thread::sleep_for(60ms);
  const auto ok_reply = send(*c_a, "GET", "/sds/v1/metrics");
  ASSERT_EQ(ok_reply.status, 200);
  EXPECT_EQ(ok_reply.header.find("Cache-Control")->second, "no-store");
  EXPECT_EQ(ok_reply.header.find("X-Content-Type-Options")->second, "nosniff");

  const auto json = nlohmann::json::parse(ok_reply.body);
  EXPECT_TRUE(json.contains("cpu_percent"));
  EXPECT_TRUE(json.contains("gpu_percent"));
  EXPECT_TRUE(json.contains("ram_bytes"));
  EXPECT_TRUE(json.contains("vram_bytes"));
  ASSERT_TRUE(json["ram_bytes"].is_number_unsigned());
  EXPECT_GT(json["ram_bytes"].get<std::uint64_t>(), 0ULL);

  // Bursting beyond metrics_rate (2/s) hits 429 with Retry-After.
  int saw_429 = 0;
  for (int i = 0; i < 6; ++i) {
    const auto burst = send(*c_a, "GET", "/sds/v1/metrics");
    if (burst.status == 429) {
      ++saw_429;
      EXPECT_NE(burst.header.find("Retry-After"), burst.header.end());
      break;
    }
  }
  EXPECT_GT(saw_429, 0);
}

TEST_F(SdsHttpTest, MetricsRequestsGoThroughTheDispatcherAndPipelineOfEverySdsRequest) {
  auto a = client(&client_a);
  // Dispatcher checks run before the pipeline (and before the metrics bucket is charged).
  for (const auto *method : {"PUT", "POST", "DELETE"}) {
    EXPECT_EQ(send(*a, method, "/sds/v1/metrics").status, 405) << method;
  }
  EXPECT_EQ(send(*a, "GET", "/sds/v1/metrics?x=1&x=2").status, 400);
  EXPECT_EQ(send(*a, "GET", "/sds/v1/metrics/extra").status, 404);

  // Step 7: within the server's buffer limit but above the small-body limit.
  const auto too_large = send(*a, "GET", "/sds/v1/metrics", std::string(sds::SMALL_BODY_MAX + 1, 'm'));
  EXPECT_EQ(too_large.status, 413);
  EXPECT_EQ(nlohmann::json::parse(too_large.body)["error"], "too_large");

  const auto ok = send(*a, "GET", "/sds/v1/metrics");
  ASSERT_EQ(ok.status, 200) << ok.body;
  EXPECT_EQ(ok.header.find("Content-Type")->second, "application/json");

  // A client unpaired while its keep-alive connection stays open loses access immediately.
  ASSERT_TRUE(nvhttp::set_client_enabled(uuid_a, false));
  const auto disabled = send(*a, "GET", "/sds/v1/metrics");
  EXPECT_EQ(disabled.status, 401);
  EXPECT_EQ(nlohmann::json::parse(disabled.body)["error"], "unauthorized");
  EXPECT_EQ(disabled.body.find("ram_bytes"), std::string::npos);
}

TEST_F(SdsSerializedHandlersHttpTest, MetricsAreAnsweredWhileAGameStreamHandlerHoldsTheHostStateLock) {
  auto holder = client(&client_a);
  auto held = std::async(std::launch::async, [&]() {
    return send(*holder, "GET", "/test-hold");
  });
  ASSERT_EQ(entered.get_future().wait_for(5s), std::future_status::ready);

  // The metrics endpoint runs on the SDS file worker and never takes the host-state lock.
  auto poller = client(&client_b);
  auto metrics = std::async(std::launch::async, [&]() {
    return send(*poller, "GET", "/sds/v1/metrics");
  });
  ASSERT_EQ(metrics.wait_for(5s), std::future_status::ready) << "a metrics poll must not wait for a GameStream handler";
  const auto reply = metrics.get();
  EXPECT_EQ(reply.status, 200) << reply.body;

  release_hold();
  ASSERT_EQ(held.wait_for(10s), std::future_status::ready);
  EXPECT_EQ(held.get().status, 200);
}

TEST_F(SdsUnverifiedPairingHttpTest, UnpairedCnsa2ClientReachesServerinfoAndPairV2Only) {
  {
    auto unpaired = client(&stranger);
    const auto info = send(*unpaired, "GET", "/serverinfo");
    ASSERT_EQ(info.status, 200) << info.body;
    EXPECT_NE(info.body.find("<PairStatus>0</PairStatus>"), std::string::npos) << info.body;
    EXPECT_NE(info.body.find("<sdsPairingVersion>2</sdsPairingVersion>"), std::string::npos) << info.body;
    EXPECT_NE(info.body.find("<sdsCnsa2Required>1</sdsCnsa2Required>"), std::string::npos) << info.body;
  }

  {
    auto unpaired = client(&stranger);
    const auto pair_v2_reply = send(*unpaired, "GET", "/pair-v2?uniqueid=unpaired01");
    ASSERT_EQ(pair_v2_reply.status, 200) << pair_v2_reply.body;
    EXPECT_NE(pair_v2_reply.body.find("status_code=\"400\""), std::string::npos) << pair_v2_reply.body;
  }

  for (const auto &[method, path, body] : std::vector<std::tuple<std::string, std::string, std::string>> {
         {"GET", "/sds/status", {}},
         {"GET", "/sds/v1/capabilities", {}},
         {"GET", "/applist", {}},
         {"POST", "/pair-v2", {}},
         {"GET", "/serverinfo", "x"},
         {"GET", "/pair-v2?uniqueid=unpaired01", "x"},
       }) {
    auto unpaired = client(&stranger);
    const auto reply = send(*unpaired, method, path, body);
    EXPECT_NE(reply.status, 200) << method << ' ' << path;
    if (!body.empty()) {
      EXPECT_EQ(reply.status, 0) << method << ' ' << path;
    } else {
      EXPECT_TRUE(reply.status == 401 || reply.status == 0) << method << ' ' << path << " -> " << reply.status;
    }
  }

  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 0 && usage.pre_auth_connections == 0 && usage.requests == 0 && usage.bytes == 0;
  }));
}

TEST_F(SdsUnverifiedPairingHttpTest, UnverifiedAndPairedBudgetAccountingStayIsolatedAndLeakFree) {
  bool reserve_ok = false;
  bool over_global_rejected = false;
  std::size_t observed_requests = 0;
  std::size_t observed_bytes = 0;
  {
    std::lock_guard lock {hook_mutex};
    admitted_hook = [&](std::shared_ptr<sds::http::https_server_t::Request> request) {
      if (request->path == "/serverinfo" && request->reserve_response) {
        reserve_ok = request->reserve_response(1024);
        over_global_rejected = !request->reserve_response(transport_limits.bytes);
        const auto usage = transport->usage();
        observed_requests = usage.requests;
        observed_bytes = usage.bytes;
      }
    };
  }

  {
    auto unpaired = client(&stranger);
    const auto info = send(*unpaired, "GET", "/serverinfo");
    ASSERT_EQ(info.status, 200);
  }
  EXPECT_TRUE(reserve_ok);
  EXPECT_TRUE(over_global_rejected);
  EXPECT_EQ(observed_requests, 1u);
  EXPECT_EQ(observed_bytes, 2048u);
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 0 && usage.pre_auth_connections == 0 && usage.requests == 0 && usage.bytes == 0;
  }));

  {
    std::lock_guard lock {hook_mutex};
    admitted_hook = nullptr;
  }

  {
    auto paired = client(&client_a);
    ASSERT_EQ(send(*paired, "GET", "/sds/v1/capabilities").status, 200);
    EXPECT_EQ(transport->usage().connections, 1u);
    ASSERT_EQ(send(*paired, "PUT", "/sds/v1/clipboard", "ok", {{"Content-Type", "text/plain;charset=utf-8"}, {"X-SDS-Client-Seq", "1"}}).status, 204);
    EXPECT_EQ(send(*paired, "PUT", "/sds/v1/clipboard", std::string(transport_limits.client_bytes, 'x'), {{"Content-Type", "text/plain;charset=utf-8"}, {"X-SDS-Client-Seq", "2"}}).status, 0);
    ASSERT_EQ(send(*paired, "GET", "/serverinfo").status, 200);
  }
  EXPECT_TRUE(wait_usage([](auto usage) {
    return usage.connections == 0 && usage.pre_auth_connections == 0 && usage.requests == 0 && usage.bytes == 0;
  }));
}
