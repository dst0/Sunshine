/**
 * @file tests/unit/test_confighttp.cpp
 * @brief Test src/confighttp.cpp
 *
 * These tests use a real HTTPS client/server to test the actual confighttp endpoints.
 * While this is more of an integration test approach, it's the most practical way to
 * verify that the confighttp functions work correctly end-to-end.
 */

// test includes
#include "../tests_common.h"
#include "../tests_log_checker.h"
#include "../tls_test_utils.h"

// standard includes
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

// lib includes
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <Simple-Web-Server/client_https.hpp>
#include <Simple-Web-Server/crypto.hpp>
#include <Simple-Web-Server/server_https.hpp>

// local includes
#include <src/config.h>
#include <src/confighttp.h>
#include <src/crypto.h>
#include <src/httpcommon.h>
#include <src/network.h>
#include <src/nvhttp.h>
#include <src/process.h>
#include <src/utility.h>
#include <src/webui_auth.h>

#ifdef SUNSHINE_BUILD_PORTAL
  #include <src/platform/linux/misc.h>
#endif

using namespace std::literals;

namespace {
  // Test certificates
  const std::string TEST_PRIVATE_KEY = R"(-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDLePNlWN06FLlM
ujWzIX8UICO7SWfH5DXlafVjpxwi/WCkdO6FxixqRNGu71wMvJXFbDlNR8fqX2xo
+eq17J3uFKn+qdjmP3L38bkqxhoJ/nCrXkeGyCTQ+Daug63ZYSJeW2Mmf+LAR5/i
/fWYfXpSlbcf5XJQPEWvENpLqWu+NOU50dJXIEVYpUXRx2+x4ZbwkH7tVJm94L+C
OUyiJKQPyWgU2aFsyJGwHFfePfSUpfYHqbHZV/ILpY59VJairBwE99bx/mBvMI7a
hBmJTSDuDffJcPDhFF5kZa0UkQPrPvhXcQaSRti7v0VonEQj8pTSnGYr9ktWKk92
wxDyn9S3AgMBAAECggEAbEhQ14WELg2rUz7hpxPTaiV0fo4hEcrMN+u8sKzVF3Xa
QYsNCNoe9urq3/r39LtDxU3D7PGfXYYszmz50Jk8ruAGW8WN7XKkv3i/fxjv8JOc
6EYDMKJAnYkKqLLhCQddX/Oof2udg5BacVWPpvhX6a1NSEc2H6cDupfwZEWkVhMi
bCC3JcNmjFa8N7ow1/5VQiYVTjpxfV7GY1GRe7vMvBucdQKH3tUG5PYXKXytXw/j
KDLaECiYVT89KbApkI0zhy7I5g3LRq0Rs5fmYLCjVebbuAL1W5CJHFJeFOgMKvnO
QSl7MfHkTnzTzUqwkwXjgNMGsTosV4UloL9gXVF6GQKBgQD5fI771WETkpaKjWBe
6XUVSS98IOAPbTGpb8CIhSjzCuztNAJ+0ey1zklQHonMFbdmcWTkTJoF3ECqAos9
vxB4ROg+TdqGDcRrXa7Twtmhv66QvYxttkaK3CqoLX8CCTnjgXBCijo6sCpo6H1T
+y55bBDpxZjNFT5BV3+YPBfWQwKBgQDQyNt+saTqJqxGYV7zWQtOqKORRHAjaJpy
m5035pky5wORsaxQY8HxbsTIQp9jBSw3SQHLHN/NAXDl2k7VAw/axMc+lj9eW+3z
2Hv5LVgj37jnJYEpYwehvtR0B4jZnXLyLwShoBdRPkGlC5fs9+oWjQZoDwMLZfTg
eZVOJm6SfQKBgQDfxYcB/kuKIKsCLvhHaSJpKzF6JoqRi6FFlkScrsMh66TCxSmP
0n58O0Cqqhlyge/z5LVXyBVGOF2Pn6SAh4UgOr4MVAwyvNp2aprKuTQ2zhSnIjx4
k0sGdZ+VJOmMS/YuRwUHya+cwDHp0s3Gq77tja5F38PD/s/OD8sUIqJGvQKBgBfI
6ghy4GC0ayfRa+m5GSqq14dzDntaLU4lIDIAGS/NVYDBhunZk3yXq99Mh6/WJQVf
Uc77yRsnsN7ekeB+as33YONmZm2vd1oyLV1jpwjfMcdTZHV8jKAGh1l4ikSQRUoF
xTdMb5uXxg6xVWtvisFq63HrU+N2iAESmMnAYxRZAoGAVEFJRRjPrSIUTCCKRiTE
br+cHqy6S5iYRxGl9riKySBKeU16fqUACIvUqmqlx4Secj3/Hn/VzYEzkxcSPwGi
qMgdS0R+tacca7NopUYaaluneKYdS++DNlT/m+KVHqLynQr54z1qBlThg9KGrpmM
LGZkXtQpx6sX7v3Kq56PkNk=
-----END PRIVATE KEY-----)";

  const std::string TEST_PUBLIC_CERT = R"(-----BEGIN CERTIFICATE-----
MIIC6zCCAdOgAwIBAgIBATANBgkqhkiG9w0BAQsFADA5MQswCQYDVQQGEwJJVDEW
MBQGA1UECgwNR2FtZXNPbldoYWxlczESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTIy
MDQwOTA5MTYwNVoXDTQyMDQwNDA5MTYwNVowOTELMAkGA1UEBhMCSVQxFjAUBgNV
BAoMDUdhbWVzT25XaGFsZXMxEjAQBgNVBAMMCWxvY2FsaG9zdDCCASIwDQYJKoZI
hvcNAQEBBQADggEPADCCAQoCggEBAMt482VY3ToUuUy6NbMhfxQgI7tJZ8fkNeVp
9WOnHCL9YKR07oXGLGpE0a7vXAy8lcVsOU1Hx+pfbGj56rXsne4Uqf6p2OY/cvfx
uSrGGgn+cKteR4bIJND4Nq6DrdlhIl5bYyZ/4sBHn+L99Zh9elKVtx/lclA8Ra8Q
2kupa7405TnR0lcgRVilRdHHb7HhlvCQfu1Umb3gv4I5TKIkpA/JaBTZoWzIkbAc
V9499JSl9gepsdlX8guljn1UlqKsHAT31vH+YG8wjtqEGYlNIO4N98lw8OEUXmRl
rRSRA+s++FdxBpJG2Lu/RWicRCPylNKcZiv2S1YqT3bDEPKf1LcCAwEAATANBgkq
hkiG9w0BAQsFAAOCAQEAqPBqzvDjl89pZMll3Ge8RS7HeDuzgocrhOcT2jnk4ag7
/TROZuISjDp6+SnL3gPEt7E2OcFAczTg3l/wbT5PFb6vM96saLm4EP0zmLfK1FnM
JDRahKutP9rx6RO5OHqsUB+b4jA4W0L9UnXUoLKbjig501AUix0p52FBxu+HJ90r
HlLs3Vo6nj4Z/PZXrzaz8dtQ/KJMpd/g/9xlo6BKAnRk5SI8KLhO4hW6zG0QA56j
X4wnh1bwdiidqpcgyuKossLOPxbS786WmsesaAWPnpoY6M8aija+ALwNNuWWmyMg
9SVDV76xJzM36Uq7Kg3QJYTlY04WmPIdJHkCtXWf9g==
-----END CERTIFICATE-----)";
}  // namespace

/**
 * @brief Test fixture that sets up a minimal HTTPS server with confighttp-style routes
 *
 * This fixture creates a real server to test the actual confighttp functions.
 */
class ConfigHttpTest: public BaseTest {  // NOSONAR(cpp:S3656): protected members are intentional for test fixture subclassing
protected:
  std::unique_ptr<SimpleWeb::Server<SimpleWeb::HTTPS>> server;
  std::unique_ptr<SimpleWeb::Client<SimpleWeb::HTTPS>> client;
  std::jthread server_thread;
  unsigned short port = 0;

  std::string saved_username;
  std::string saved_password;
  std::string saved_salt;
  std::string saved_credentials_file;
  std::string saved_locale;
  std::vector<std::string> saved_csrf_allowed_origins;
  std::filesystem::path test_web_dir;
  std::filesystem::path cert_file;
  std::filesystem::path key_file;
  std::filesystem::path web_dir_test_file;

  /**
   * @brief Adjust the server (admission, extra routes) after the production Web UI limits are installed, before it starts.
   */
  virtual void customize_server() {}

  void SetUp() override {
    BaseTest::SetUp();
    nvhttp::expire_pair_sessions(std::chrono::steady_clock::time_point::max());
    confighttp::set_virtual_input_license_status_provider_for_testing([]() {
      lvh::LicenseStatus license;
      license.service_available = true;
      license.state = lvh::LicenseState::licensed;
      license.active_devices = 2;
      license.message = "Test license status";
      return lvh::LicenseResult {lvh::OperationStatus::success(), std::move(license)};
    });
    confighttp::set_permission_statuses_for_testing(nlohmann::json::array({
      {{"id", "screen_recording"}, {"status", "denied"}, {"required", true}, {"verifiable", true}},
      {{"id", "notifications"}, {"status", "granted"}, {"required", false}, {"verifiable", true}},
    }));

    // Save current config
    saved_username = config::sunshine.username;
    saved_password = config::sunshine.password;
    saved_salt = config::sunshine.salt;
    saved_credentials_file = config::sunshine.credentials_file;
    saved_locale = config::sunshine.locale;
    saved_csrf_allowed_origins = config::sunshine.csrf_allowed_origins;

    // Set up test credentials (computed once: PBKDF2 at full strength is deliberately slow)
    static const auto test_password_hash = webui_auth::hash_password("testpass");
    config::sunshine.username = "testuser";
    config::sunshine.salt.clear();
    config::sunshine.password = test_password_hash;
    webui_auth::reset_limiter_for_testing();

    // Set test locale
    config::sunshine.locale = "en";

    // Set test web UI port (will be used in SetUp after server starts)
    // For now, just set the base defaults - we'll add the port-specific ones after server starts
    config::sunshine.csrf_allowed_origins = {
      "https://localhost",
      "https://127.0.0.1",
      "https://[::1]"
    };

    // Create test web directory in temp
    test_web_dir = std::filesystem::temp_directory_path() / "sunshine_test_confighttp";  // NOSONAR(cpp:S5443): safe for tests
    std::filesystem::create_directories(test_web_dir / "web");
    config::sunshine.credentials_file = (test_web_dir / "credentials.json").string();
    confighttp::set_portal_token_path_provider_for_testing([this]() {
      return test_web_dir / "portal_token";
    });

    // Create the SPA entry document in config::web_dir(), creating parent directories with proper permissions
    std::filesystem::path web_dir_path(config::web_dir());
    std::filesystem::create_directories(web_dir_path);
    web_dir_test_file = web_dir_path / "index.html";

    std::ofstream test_html(web_dir_test_file);
    test_html << "<html><head><title>Test Page</title></head><body><h1>Test Page Content</h1></body></html>";
    test_html.close();

    // Write certificates to temp files (Simple-Web-Server expects file paths)
    cert_file = test_web_dir / "test_cert.pem";
    key_file = test_web_dir / "test_key.pem";

    std::ofstream cert_out(cert_file);
    cert_out << TEST_PUBLIC_CERT;
    cert_out.close();

    std::ofstream key_out(key_file);
    key_out << TEST_PRIVATE_KEY;
    key_out.close();

    // Set up server
    server = std::make_unique<SimpleWeb::Server<SimpleWeb::HTTPS>>(cert_file.string(), key_file.string());
    server->config.port = 0;  // OS assigns port
    server->config.reuse_address = true;
    server->config.timeout_request = 5;
    server->config.timeout_content = 300;
    confighttp::configure_server_limits(*server);
    customize_server();

    // Add a route to test authentication directly
    server->resource["^/auth-test$"]["GET"] = [](
                                                const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                              ) {
      // Call the actual confighttp::authenticate function
      const bool authenticated = confighttp::authenticate(response, request);

      if (authenticated) {
        SimpleWeb::CaseInsensitiveMultimap headers;
        headers.emplace("Content-Type", "text/plain");
        response->write("authenticated", headers);
      }
      // If not authenticated, authenticate() already sent the response
    };

    // Add a route to test send_unauthorized
    server->resource["^/unauthorized-test$"]["GET"] = [](
                                                        const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                        const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                      ) {
      // Call the actual confighttp::send_unauthorized function
      confighttp::send_unauthorized(response, request);
    };

    // Add a route to test not_found
    server->resource["^/notfound-test$"]["GET"] = [](
                                                    const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                    const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &
                                                  ) {
      // Call the actual confighttp::not_found function
      confighttp::not_found(response, "Test not found");
    };

    // Add a route to test bad_request
    server->resource["^/badrequest-test$"]["GET"] = [](
                                                      const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                      const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &
                                                    ) {
      // Call the actual confighttp::bad_request function
      confighttp::bad_request(response, "Test bad request");
    };

    // Add a route to test send_response with JSON
    server->resource["^/json-test$"]["GET"] = [](
                                                const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                [[maybe_unused]] const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                              ) {
      // Call the actual confighttp::send_response function
      nlohmann::json test_json;
      test_json["status"] = "success";
      test_json["message"] = "Test JSON response";
      test_json["code"] = 200;
      confighttp::send_response(response, test_json);
    };

    // Add a route to test send_redirect
    server->resource["^/redirect-test$"]["GET"] = [](
                                                    const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                    const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                  ) {
      // Call the actual confighttp::send_redirect function
      confighttp::send_redirect(response, request, "/redirected-location");
    };

    // Add a route to test check_content_type
    server->resource["^/content-type-test$"]["POST"] = [](
                                                         const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                         const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                       ) {
      // Call the actual confighttp::check_content_type function
      if (confighttp::check_content_type(response, request, "application/json")) {
        SimpleWeb::CaseInsensitiveMultimap headers;
        headers.emplace("Content-Type", "text/plain");
        response->write("content-type-valid", headers);
      }
      // If check fails, check_content_type already sent an error response
    };

    // Add a route to test CSRF token generation
    server->resource["^/csrf-token-test$"]["GET"] = [](
                                                      const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                      const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                    ) {
      // Call the actual confighttp::getCSRFToken function
      confighttp::getCSRFToken(response, request);
    };

    // Add a route to test CSRF validation (successful)
    server->resource["^/csrf-validate-test$"]["POST"] = [](
                                                          const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                          const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                        ) {
      // Validate CSRF token
      std::string client_id = confighttp::get_client_id(request);
      if (confighttp::validate_csrf_token(response, request, client_id)) {
        SimpleWeb::CaseInsensitiveMultimap headers;
        headers.emplace("Content-Type", "text/plain");
        response->write("csrf-valid", headers);
      }
      // If validation fails, validate_csrf_token already sent an error response
    };

    // Add a route to test getPage (requires auth)
    server->resource["^/page-test$"]["GET"] = [](
                                                const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                              ) {
      // Call the actual confighttp::getPage function
      // Note: This reads the SPA index from config::web_dir(), so the fixture creates it in SetUp().
      confighttp::getPage(response, request, true, false);
    };

    // Add a route to test getPage without auth requirement
    server->resource["^/page-noauth-test$"]["GET"] = [](
                                                       const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                       const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                     ) {
      confighttp::getPage(response, request, false, false);
    };

    // Add a route to test getPage with redirect_if_username
    server->resource["^/page-redirect-test$"]["GET"] = [](
                                                         const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                         const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                       ) {
      confighttp::getPage(response, request, false, true);
    };

    // Add a route to test getLocale
    server->resource["^/locale-test$"]["GET"] = [](
                                                  const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                  const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                ) {
      // Call the actual confighttp::getLocale function
      confighttp::getLocale(response, request);
    };

    // Add a route to test browseDirectory
    server->resource["^/browse-test$"]["GET"] = [](
                                                  const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response,
                                                  const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &request
                                                ) {
      confighttp::browseDirectory(response, request);
    };

    server->resource["^/virtual-input-status-test$"]["GET"] = confighttp::getVirtualInputStatus;
    server->resource["^/virtual-input-license-test$"]["GET"] = confighttp::getVirtualInputLicense;
    server->resource["^/virtual-input-license-test$"]["POST"] = confighttp::updateVirtualInputLicense;
    server->resource["^/permissions-test$"]["GET"] = confighttp::getPermissions;
    server->resource["^/permissions-test$"]["POST"] = confighttp::requestPermission;
    server->resource["^/pairing-test$"]["DELETE"] = confighttp::cancelPairing;
    server->resource["^/pairing-test$"]["GET"] = confighttp::getPendingPairings;
    server->resource["^/pairing-test$"]["POST"] = confighttp::savePin;
    server->resource["^/portal-token-reset-test$"]["POST"] = confighttp::resetPortalToken;
    server->resource["^/api/apps$"]["POST"] = confighttp::saveApp;
    server->resource["^/api/clients/list$"]["GET"] = confighttp::getClients;
    server->resource["^/api/clients/unpair$"]["POST"] = confighttp::unpair;
    server->resource["^/api/clients/unpair-all$"]["POST"] = confighttp::unpairAll;
    server->resource["^/api/clients/permissions$"]["POST"] = confighttp::updateClientPermissions;
    server->resource["^/api/password$"]["POST"] = confighttp::savePassword;
    server->resource["^/api/covers/upload$"]["POST"] = confighttp::uploadCover;
    server->default_resource["GET"] = confighttp::getFallbackPage;

    // Start server
    server_thread = std::jthread([this]() {
      server->start([this](const unsigned short assigned_port) {
        port = assigned_port;
      });
    });

    // Wait for port assignment
    for (int i = 0; i < 100 && port == 0; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    ASSERT_NE(port, 0) << "Server failed to start";

    // Now that we have the port, add it to CSRF allowed origins
    config::sunshine.csrf_allowed_origins.push_back(std::format("https://localhost:{}", port));
    config::sunshine.csrf_allowed_origins.push_back(std::format("https://127.0.0.1:{}", port));
    config::sunshine.csrf_allowed_origins.push_back(std::format("https://[::1]:{}", port));

    // Set up client
    client = std::make_unique<SimpleWeb::Client<SimpleWeb::HTTPS>>(std::format("localhost:{}", port), false);
    client->config.timeout = 5;
  }

  void TearDown() override {
    if (server) {
      server->stop();
    }
    if (server_thread.joinable()) {
      server_thread.join();
    }
    confighttp::reset_virtual_input_license_status_provider_for_testing();
    confighttp::reset_permission_statuses_for_testing();
    confighttp::reset_portal_token_path_provider_for_testing();
    webui_auth::reset_limiter_for_testing();

    config::sunshine.username = saved_username;
    config::sunshine.password = saved_password;
    config::sunshine.salt = saved_salt;
    config::sunshine.credentials_file = saved_credentials_file;
    config::sunshine.locale = saved_locale;
    config::sunshine.csrf_allowed_origins = saved_csrf_allowed_origins;
    nvhttp::expire_pair_sessions(std::chrono::steady_clock::time_point::max());

    // Clean up test HTML file from config::web_dir()
    if (std::filesystem::exists(web_dir_test_file)) {
      std::filesystem::remove(web_dir_test_file);
    }

    if (std::filesystem::exists(test_web_dir)) {
      std::filesystem::remove_all(test_web_dir);
    }
    BaseTest::TearDown();
  }

  static std::string create_auth_header(const std::string &username, const std::string &password) {
    return "Basic " + SimpleWeb::Crypto::Base64::encode(username + ":" + password);
  }

  /**
   * @brief Build authenticated JSON POST headers with a fresh CSRF token.
   *
   * @return Headers suitable for POST /api/apps.
   */
  SimpleWeb::CaseInsensitiveMultimap authenticated_json_headers() {
    SimpleWeb::CaseInsensitiveMultimap auth_headers;
    auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
    const auto token_response = client->request("GET", "/csrf-token-test", "", auth_headers);
    EXPECT_EQ(token_response->status_code, "200 OK");
    const auto csrf_token = nlohmann::json::parse(token_response->content.string()).at("csrf_token").get<std::string>();

    SimpleWeb::CaseInsensitiveMultimap headers;
    headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
    headers.emplace("Content-Type", "application/json");
    headers.emplace("X-CSRF-Token", csrf_token);
    return headers;
  }

  /**
   * @brief Redirect apps.json to a temporary directory and restore process state on destruction.
   */
  class ScopedSaveAppAppsFile {
  public:
    /**
     * @brief Create the temporary apps.json directory and take ownership of `proc::proc`.
     *
     * @param subdir Directory name under `SUNSHINE_TEST_BIN_DIR`.
     */
    explicit ScopedSaveAppAppsFile(std::string_view subdir):
        test_dir(std::filesystem::path(SUNSHINE_TEST_BIN_DIR) / subdir) {
      std::filesystem::create_directories(test_dir);
      config::stream.file_apps = (test_dir / "apps.json").string();
    }

    ScopedSaveAppAppsFile(const ScopedSaveAppAppsFile &) = delete;
    ScopedSaveAppAppsFile &operator=(const ScopedSaveAppAppsFile &) = delete;

    /**
     * @brief Restore `file_apps`/`proc::proc` and remove the temporary directory.
     */
    ~ScopedSaveAppAppsFile() noexcept {
      try {
        config::stream.file_apps = previous_file_apps;
        proc::proc = std::move(previous_proc);
        std::error_code ec;
        std::filesystem::remove_all(test_dir, ec);
      } catch (...) {
        ADD_FAILURE() << "Failed to restore apps.json path or process manager state";
      }
    }

    std::filesystem::path test_dir;  ///< Temporary directory for apps.json.
    std::string previous_file_apps {config::stream.file_apps};  ///< Prior apps.json path.
    proc::proc_t previous_proc {std::move(proc::proc)};  ///< Prior process manager state.
  };

  /**
   * @brief Insert a test pairing request into the production pending-session registry.
   *
   * @return Unguessable approval identifier assigned to the request.
   */
  static std::string insert_pending_pairing() {
    nvhttp::pair_session_t session;
    session.client.uniqueID = "rest-api-client";
    session.async_insert_pin.salt = "ff5dc6eda99339a8a0793e216c4257c4";
    session.async_insert_pin.device_name = "REST client";
    session.async_insert_pin.address = "192.0.2.30";

    std::string pairing_id;
    EXPECT_EQ(nvhttp::insert_pair_session(std::move(session), pairing_id), nvhttp::pair_session_insert_e::ADDED);
    return pairing_id;
  }

  static void assert_security_headers(const std::shared_ptr<SimpleWeb::Client<SimpleWeb::HTTPS>::Response> &response) {
    const auto x_frame = response->header.find("X-Frame-Options");
    ASSERT_NE(x_frame, response->header.end());
    ASSERT_EQ(x_frame->second, "DENY");

    const auto csp = response->header.find("Content-Security-Policy");
    ASSERT_NE(csp, response->header.end());
    ASSERT_EQ(csp->second, confighttp::WEB_UI_CSP);
  }

  static void assert_json_error_response(const std::shared_ptr<SimpleWeb::Client<SimpleWeb::HTTPS>::Response> &response, const std::string_view &expected_message, const std::string_view &expected_status_code) {
    const auto content_type = response->header.find("Content-Type");
    ASSERT_NE(content_type, response->header.end());
    ASSERT_TRUE(content_type->second.find("application/json") != std::string::npos);

    assert_security_headers(response);

    const std::string body = response->content.string();
    ASSERT_TRUE(body.find(expected_message) != std::string::npos);
    ASSERT_TRUE(body.find(expected_status_code) != std::string::npos);
  }
};

namespace {
  /**
   * @brief HTTP request used to verify a shared endpoint contract.
   */
  struct endpoint_request_t {
    const char *name;  ///< Stable parameter name.
    const char *method;  ///< HTTP method.
    const char *path;  ///< Test-server route.
    const char *body;  ///< Request body.
  };

  /**
   * @brief Invalid virtual-input license request and expected error.
   */
  struct invalid_license_request_t {
    const char *name;  ///< Stable parameter name.
    const char *body;  ///< Invalid request body.
    const char *expected_error;  ///< Expected response error.
  };

  /**
   * @brief Return the stable name for an endpoint request parameter.
   *
   * @param param_info Parameter information supplied by GoogleTest.
   * @return Stable test suffix.
   */
  std::string endpoint_request_name(const testing::TestParamInfo<endpoint_request_t> &param_info) {
    return param_info.param.name;
  }

  /**
   * @brief Return the stable name for an invalid license request parameter.
   *
   * @param param_info Parameter information supplied by GoogleTest.
   * @return Stable test suffix.
   */
  std::string invalid_license_request_name(const testing::TestParamInfo<invalid_license_request_t> &param_info) {
    return param_info.param.name;
  }
}  // namespace

/**
 * @brief Parameterized fixture for endpoints that require authentication.
 */
class AuthenticatedConfigHttpEndpointTest: public ConfigHttpTest, public testing::WithParamInterface<endpoint_request_t> {};

/**
 * @brief Parameterized fixture for endpoints protected from cross-origin requests.
 */
class CsrfProtectedConfigHttpEndpointTest: public ConfigHttpTest, public testing::WithParamInterface<endpoint_request_t> {};

/**
 * @brief Parameterized fixture for invalid virtual-input license requests.
 */
class InvalidVirtualInputLicenseRequestTest: public ConfigHttpTest, public testing::WithParamInterface<invalid_license_request_t> {};

TEST_P(AuthenticatedConfigHttpEndpointTest, RejectsUnauthenticatedRequest) {
  const auto &request = GetParam();
  const auto response = client->request(request.method, request.path, request.body);
  ASSERT_EQ(response->status_code, "401 Unauthorized");
  EXPECT_NE(response->header.find("WWW-Authenticate"), response->header.end());
}

INSTANTIATE_TEST_SUITE_P(
  ConfigHttpEndpoints,
  AuthenticatedConfigHttpEndpointTest,
  testing::Values(
    endpoint_request_t {"Page", "GET", "/page-test", ""},
    endpoint_request_t {"CsrfToken", "GET", "/csrf-token-test", ""},
    endpoint_request_t {"BrowseDirectory", "GET", "/browse-test", ""},
    endpoint_request_t {"PairingList", "GET", "/pairing-test", ""},
    endpoint_request_t {"PortalTokenReset", "POST", "/portal-token-reset-test", ""},
    endpoint_request_t {"VirtualInputStatus", "GET", "/virtual-input-status-test", ""},
    endpoint_request_t {"VirtualInputLicense", "GET", "/virtual-input-license-test", ""},
    endpoint_request_t {"VirtualInputLicenseUpdate", "POST", "/virtual-input-license-test", R"({"action":"validate"})"}
  ),
  endpoint_request_name
);

TEST_P(CsrfProtectedConfigHttpEndpointTest, RejectsCrossOriginRequestWithoutToken) {
  const auto &request = GetParam();
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Origin", "https://example.invalid");

  const auto response = client->request(request.method, request.path, request.body, headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_TRUE(response->content.string().contains("Missing CSRF token"));
}

INSTANTIATE_TEST_SUITE_P(
  ConfigHttpEndpoints,
  CsrfProtectedConfigHttpEndpointTest,
  testing::Values(
    endpoint_request_t {"CsrfValidation", "POST", "/csrf-validate-test", ""},
    endpoint_request_t {"PortalTokenReset", "POST", "/portal-token-reset-test", ""},
    endpoint_request_t {"VirtualInputLicenseUpdate", "POST", "/virtual-input-license-test", R"({"action":"validate"})"}
  ),
  endpoint_request_name
);

TEST_P(InvalidVirtualInputLicenseRequestTest, ReturnsExpectedError) {
  const auto &request = GetParam();
  const auto headers = authenticated_json_headers();

  const auto response = client->request("POST", "/virtual-input-license-test", request.body, headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_TRUE(response->content.string().contains(request.expected_error));
}

INSTANTIATE_TEST_SUITE_P(
  InvalidRequests,
  InvalidVirtualInputLicenseRequestTest,
  testing::Values(
    invalid_license_request_t {"InvalidJson", "not-json", "Invalid license request"},
    invalid_license_request_t {"UnknownAction", R"({"action":"unknown"})", "Unknown license action"},
    invalid_license_request_t {"MissingActivationKey", R"({"action":"activate","license_key":""})", "License key is required"}
  ),
  invalid_license_request_name
);

TEST_F(ConfigHttpTest, PairingMutationsRejectUnauthenticatedRestRequests) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Content-Type", "application/json");

  const auto post_response = client->request(
    "POST",
    "/pairing-test",
    R"({"pairing_id":"0123456789abcdef0123456789abcdef","pin":"1234","name":"Client"})",
    headers
  );
  EXPECT_EQ(post_response->status_code, "401 Unauthorized");

  const auto delete_response = client->request(
    "DELETE",
    "/pairing-test",
    R"({"pairing_id":"0123456789abcdef0123456789abcdef"})",
    headers
  );
  EXPECT_EQ(delete_response->status_code, "401 Unauthorized");
}

TEST_F(ConfigHttpTest, PairingMutationsRejectCrossOriginRestRequestsWithoutCsrfToken) {
  const std::string pairing_id = insert_pending_pairing();
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Content-Type", "application/json");
  headers.emplace("Origin", "https://example.invalid");

  const auto post_response = client->request(
    "POST",
    "/pairing-test",
    nlohmann::json {
      {"pairing_id", pairing_id},
      {"pin", "1234"},
      {"name", "Client"},
    }
      .dump(),
    headers
  );
  EXPECT_EQ(post_response->status_code, "400 Bad Request");
  EXPECT_TRUE(post_response->content.string().contains("Missing CSRF token"));

  const auto delete_response = client->request(
    "DELETE",
    "/pairing-test",
    nlohmann::json {{"pairing_id", pairing_id}}.dump(),
    headers
  );
  EXPECT_EQ(delete_response->status_code, "400 Bad Request");
  EXPECT_TRUE(delete_response->content.string().contains("Missing CSRF token"));
  EXPECT_EQ(nvhttp::get_pending_pairings().size(), 1);
}

TEST_F(ConfigHttpTest, PairingRestApiListsAuthenticatedPendingRequests) {
  const std::string pairing_id = insert_pending_pairing();
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/pairing-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");
  const auto body = nlohmann::json::parse(response->content.string());
  ASSERT_EQ(body.at("pairings").size(), 1);
  EXPECT_EQ(body.at("pairings").front().at("id"), pairing_id);
  EXPECT_EQ(body.at("pairings").front().at("name"), "REST client");
  EXPECT_EQ(body.at("pairings").front().at("address"), "192.0.2.30");
}

TEST_F(ConfigHttpTest, PairingRestApiRejectsMalformedFieldsWithoutConsumingRequest) {
  const std::string pairing_id = insert_pending_pairing();
  const std::array invalid_requests {
    nlohmann::json {{"pairing_id", "not-a-pairing-id"}, {"pin", "1234"}, {"name", "Client"}},
    nlohmann::json {{"pairing_id", pairing_id}, {"pin", "123"}, {"name", "Client"}},
    nlohmann::json {{"pairing_id", pairing_id}, {"pin", "12a4"}, {"name", "Client"}},
    nlohmann::json {{"pairing_id", pairing_id}, {"pin", "1234"}, {"name", ""}},
    nlohmann::json {{"pairing_id", pairing_id}, {"pin", "1234"}, {"name", std::string(nvhttp::MAX_PAIRING_CLIENT_NAME_SIZE + 1, 'a')}},
  };

  const auto headers = authenticated_json_headers();
  for (const auto &request : invalid_requests) {
    const auto response = client->request("POST", "/pairing-test", request.dump(), headers);
    EXPECT_EQ(response->status_code, "400 Bad Request");
  }

  const auto pending = nvhttp::get_pending_pairings();
  ASSERT_EQ(pending.size(), 1);
  EXPECT_EQ(pending.front().id, pairing_id);
}

TEST_F(ConfigHttpTest, PairingRestApiCancelsOnlyExplicitRequest) {
  const std::string pairing_id = insert_pending_pairing();
  const auto headers = authenticated_json_headers();

  const auto response = client->request(
    "DELETE",
    "/pairing-test",
    nlohmann::json {{"pairing_id", pairing_id}}.dump(),
    headers
  );
  ASSERT_EQ(response->status_code, "200 OK");
  EXPECT_TRUE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
  EXPECT_TRUE(nvhttp::get_pending_pairings().empty());
}

TEST_F(ConfigHttpTest, PairingRestApiReportsIncompleteHandshakeAsFailure) {
  const std::string pairing_id = insert_pending_pairing();
  const auto headers = authenticated_json_headers();

  const auto response = client->request(
    "POST",
    "/pairing-test",
    nlohmann::json {
      {"pairing_id", pairing_id},
      {"pin", "9875"},
      {"name", "Client"},
    }
      .dump(),
    headers
  );
  ASSERT_EQ(response->status_code, "200 OK");
  EXPECT_FALSE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
  EXPECT_TRUE(nvhttp::get_pending_pairings().empty());
}

TEST_F(ConfigHttpTest, PortalTokenResetHandlesSavedTokenForCurrentPlatform) {
  const auto token_path = test_web_dir / "portal_token";
  std::ofstream(token_path) << "saved-token";

  const auto headers = authenticated_json_headers();

  const auto response = client->request("POST", "/portal-token-reset-test", "", headers);

  ASSERT_EQ(response->status_code, "200 OK");
  EXPECT_TRUE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
#if defined(linux) || defined(__FreeBSD__)
  EXPECT_FALSE(std::filesystem::exists(token_path));
#else
  EXPECT_TRUE(std::filesystem::exists(token_path));
#endif
}

TEST_F(ConfigHttpTest, PortalTokenResetSucceedsWhenTokenDoesNotExist) {
  const auto headers = authenticated_json_headers();

  const auto response = client->request("POST", "/portal-token-reset-test", "", headers);

  ASSERT_EQ(response->status_code, "200 OK");
  EXPECT_TRUE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
}

TEST_F(ConfigHttpTest, PortalTokenResetReportsDeletionFailure) {
  const auto token_path = test_web_dir / "portal_token";
  std::filesystem::create_directories(token_path);
  std::ofstream(token_path / "contents") << "not empty";

  const auto headers = authenticated_json_headers();

  const auto response = client->request("POST", "/portal-token-reset-test", "", headers);

  ASSERT_EQ(response->status_code, "200 OK");
#if defined(linux) || defined(__FreeBSD__)
  EXPECT_FALSE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
#else
  EXPECT_TRUE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
#endif
  EXPECT_TRUE(std::filesystem::exists(token_path));
}

#ifdef SUNSHINE_BUILD_PORTAL
TEST_F(ConfigHttpTest, PortalTokenResetUsesSessionResolverAndPreservesOtherDesktops) {
  const auto active_token = test_web_dir / "portal_token.kde";
  const auto other_token = test_web_dir / "portal_token.gnome";
  std::ofstream(active_token) << "kde-token";
  std::ofstream(other_token) << "gnome-token";
  confighttp::set_portal_token_path_provider_for_testing([this]() {
    return portal::get_saved_token_path_for_testing(test_web_dir, "KDE");
  });

  const auto headers = authenticated_json_headers();
  const auto response = client->request("POST", "/portal-token-reset-test", "", headers);

  ASSERT_EQ(response->status_code, "200 OK");
  EXPECT_TRUE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
  EXPECT_FALSE(std::filesystem::exists(active_token));
  ASSERT_TRUE(std::filesystem::exists(other_token));
  std::ifstream remaining_token(other_token);
  std::string value;
  std::getline(remaining_token, value);
  EXPECT_EQ(value, "gnome-token");
}

TEST_F(ConfigHttpTest, PortalTokenResetRemovesMigratedLegacyToken) {
  const auto legacy_token = test_web_dir / "portal_token";
  const auto active_token = test_web_dir / "portal_token.kde";
  std::ofstream(legacy_token) << "legacy-token";
  confighttp::set_portal_token_path_provider_for_testing([this]() {
    return portal::get_saved_token_path_for_testing(test_web_dir, "KDE");
  });

  const auto headers = authenticated_json_headers();
  const auto response = client->request("POST", "/portal-token-reset-test", "", headers);

  ASSERT_EQ(response->status_code, "200 OK");
  EXPECT_TRUE(nlohmann::json::parse(response->content.string()).at("status").get<bool>());
  EXPECT_FALSE(std::filesystem::exists(legacy_token));
  EXPECT_FALSE(std::filesystem::exists(active_token));
  EXPECT_EQ(portal::get_saved_token_path_for_testing(test_web_dir, "KDE"), active_token);
  EXPECT_FALSE(std::filesystem::exists(active_token));
}
#endif

// Test: confighttp::authenticate() rejects requests without auth header
TEST_F(ConfigHttpTest, AuthenticateRejectsNoAuth) {
  const auto response = client->request("GET", "/auth-test");
  ASSERT_EQ(response->status_code, "401 Unauthorized");

  // Check for WWW-Authenticate header
  const auto www_auth = response->header.find("WWW-Authenticate");
  ASSERT_NE(www_auth, response->header.end());
}

// Test: confighttp::authenticate() accepts valid credentials
TEST_F(ConfigHttpTest, AuthenticateAcceptsValidCredentials) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/auth-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const std::string body = response->content.string();
  ASSERT_EQ(body, "authenticated");
}

// Test: a successful login sets an HttpOnly, Secure, SameSite=Strict session cookie and re-sends it on use
TEST_F(ConfigHttpTest, AuthenticateSetsAStrictSessionCookie) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  const auto response = client->request("GET", "/auth-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");
  const auto set_cookie = response->header.find("Set-Cookie");
  ASSERT_NE(set_cookie, response->header.end());
  EXPECT_TRUE(set_cookie->second.starts_with("sds_session="));
  for (const auto *attribute : {"; HttpOnly", "; Secure", "; SameSite=Strict"}) {
    EXPECT_NE(set_cookie->second.find(attribute), std::string::npos) << attribute;
  }

  headers.emplace("Cookie", set_cookie->second.substr(0, set_cookie->second.find(';')));
  const auto again = client->request("GET", "/auth-test", "", headers);
  ASSERT_EQ(again->status_code, "200 OK");
  const auto renewed = again->header.find("Set-Cookie");
  ASSERT_NE(renewed, again->header.end()) << "an accepted session cookie is re-sent so the browser renews its Max-Age";
  EXPECT_EQ(renewed->second, set_cookie->second) << "the same token, renewed, not a new one";

  SimpleWeb::CaseInsensitiveMultimap wrong;
  wrong.emplace("Authorization", create_auth_header("testuser", "wrongpass"));
  const auto rejected = client->request("GET", "/auth-test", "", wrong);
  EXPECT_EQ(rejected->header.find("Set-Cookie"), rejected->header.end());
}

// Test: confighttp::authenticate() rejects invalid password
TEST_F(ConfigHttpTest, AuthenticateRejectsInvalidPassword) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "wrongpass"));

  const auto response = client->request("GET", "/auth-test", "", headers);
  ASSERT_EQ(response->status_code, "401 Unauthorized");
}

// Test: confighttp::authenticate() is case-insensitive for username
TEST_F(ConfigHttpTest, AuthenticateCaseInsensitiveUsername) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("TESTUSER", "testpass"));

  const auto response = client->request("GET", "/auth-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");
}

// Test: confighttp::send_unauthorized() sends proper 401 response
TEST_F(ConfigHttpTest, SendUnauthorizedResponse) {
  const auto response = client->request("GET", "/unauthorized-test");
  ASSERT_EQ(response->status_code, "401 Unauthorized");

  // Check for WWW-Authenticate header
  const auto www_auth = response->header.find("WWW-Authenticate");
  ASSERT_NE(www_auth, response->header.end());
  ASSERT_TRUE(www_auth->second.find("Basic realm") != std::string::npos);

  // Check security headers
  assert_security_headers(response);

  // Check JSON response
  const std::string body = response->content.string();
  ASSERT_TRUE(body.find("Unauthorized") != std::string::npos);
  ASSERT_TRUE(body.find("401") != std::string::npos);
}

// Test: confighttp::not_found() sends proper 404 response
TEST_F(ConfigHttpTest, NotFoundResponse) {
  const auto response = client->request("GET", "/notfound-test");
  ASSERT_EQ(response->status_code, "404 Not Found");
  assert_json_error_response(response, "Test not found", "404");
}

// Test: confighttp::bad_request() sends proper 400 response
TEST_F(ConfigHttpTest, BadRequestResponse) {
  const auto response = client->request("GET", "/badrequest-test");
  ASSERT_EQ(response->status_code, "400 Bad Request");
  assert_json_error_response(response, "Test bad request", "400");
}

// Test: confighttp::send_response() sends proper JSON response
TEST_F(ConfigHttpTest, SendResponseJson) {
  const auto response = client->request("GET", "/json-test");
  ASSERT_EQ(response->status_code, "200 OK");

  // Check Content-Type
  const auto content_type = response->header.find("Content-Type");
  ASSERT_NE(content_type, response->header.end());
  ASSERT_TRUE(content_type->second.find("application/json") != std::string::npos);

  // Check security headers
  assert_security_headers(response);

  // Check JSON content
  const std::string body = response->content.string();
  ASSERT_TRUE(body.find("\"status\":\"success\"") != std::string::npos || body.find("\"status\": \"success\"") != std::string::npos);
  ASSERT_TRUE(body.find("Test JSON response") != std::string::npos);
  ASSERT_TRUE(body.find("200") != std::string::npos);
}

// Test: confighttp::send_redirect() sends proper redirect response
TEST_F(ConfigHttpTest, SendRedirectResponse) {
  const auto response = client->request("GET", "/redirect-test");
  ASSERT_EQ(response->status_code, "307 Temporary Redirect");

  // Check Location header
  const auto location = response->header.find("Location");
  ASSERT_NE(location, response->header.end());
  ASSERT_EQ(location->second, "/redirected-location");

  // Check security headers
  assert_security_headers(response);
}

// Test: confighttp::check_content_type() accepts valid content type
TEST_F(ConfigHttpTest, CheckContentTypeValid) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Content-Type", "application/json");

  const auto response = client->request("POST", "/content-type-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const std::string body = response->content.string();
  ASSERT_EQ(body, "content-type-valid");
}

// Test: confighttp::check_content_type() rejects missing content type
TEST_F(ConfigHttpTest, CheckContentTypeMissing) {
  const auto response = client->request("POST", "/content-type-test");
  ASSERT_EQ(response->status_code, "400 Bad Request");

  const std::string body = response->content.string();
  ASSERT_TRUE(body.find("Content type not provided") != std::string::npos);
}

// Test: confighttp::check_content_type() rejects wrong content type
TEST_F(ConfigHttpTest, CheckContentTypeWrong) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Content-Type", "text/plain");

  const auto response = client->request("POST", "/content-type-test", "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");

  const std::string body = response->content.string();
  ASSERT_TRUE(body.find("Content type mismatch") != std::string::npos);
}

// Test: confighttp::check_content_type() handles content type with charset
TEST_F(ConfigHttpTest, CheckContentTypeWithCharset) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Content-Type", "application/json; charset=utf-8");

  const auto response = client->request("POST", "/content-type-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const std::string body = response->content.string();
  ASSERT_EQ(body, "content-type-valid");
}

// Test: CSRF token generation
TEST_F(ConfigHttpTest, CSRFTokenGeneration) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/csrf-token-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const std::string body = response->content.string();
  nlohmann::json json_body = nlohmann::json::parse(body);

  ASSERT_TRUE(json_body.contains("csrf_token"));
  ASSERT_FALSE(json_body["csrf_token"].get<std::string>().empty());

  // Tokens consist of 32 random bytes encoded as URL-safe hexadecimal.
  const auto token = json_body["csrf_token"].get<std::string>();
  ASSERT_EQ(token.size(), 64);
  EXPECT_EQ(token.find_first_not_of("0123456789ABCDEF"), std::string::npos);
}

// Test: CSRF token validation with valid token in header
TEST_F(ConfigHttpTest, CSRFValidationWithValidTokenInHeader) {
  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  // First, get a CSRF token
  const auto token_response = client->request("GET", "/csrf-token-test", "", auth_headers);
  ASSERT_EQ(token_response->status_code, "200 OK");

  const std::string token_body = token_response->content.string();
  nlohmann::json token_json = nlohmann::json::parse(token_body);
  std::string csrf_token = token_json["csrf_token"].get<std::string>();

  // Now make a POST request with the token
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("X-CSRF-Token", csrf_token);

  const auto response = client->request("POST", "/csrf-validate-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const std::string body = response->content.string();
  ASSERT_EQ(body, "csrf-valid");
}

// Test: a state-changing request without Origin, Referer or CSRF token is rejected
TEST_F(ConfigHttpTest, CSRFValidationRejectsRequestWithoutOriginRefererOrToken) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("POST", "/csrf-validate-test", "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_NE(response->content.string().find("Missing CSRF token"), std::string::npos);
}

TEST_F(ConfigHttpTest, DeniedCsrfRequestDoesNotLogReferer) {
  constexpr auto marker = "synthetic-referer-value-for-log-test";
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Referer", std::string("https://example.invalid/path?value=") + marker);

  const auto response = client->request("POST", "/csrf-validate-test", "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_NE(response->content.string().find("Missing CSRF token"), std::string::npos);
  ASSERT_TRUE(log_checker::line_contains("test_sunshine.log", "CSRF protection blocked request"));
  EXPECT_FALSE(log_checker::line_contains("test_sunshine.log", marker));
}

// Test: an invalid CSRF token is rejected when no allowed Origin/Referer is present
TEST_F(ConfigHttpTest, CSRFValidationWithInvalidToken) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("X-CSRF-Token", "invalid_token_12345678901234567890");

  // Obtain a real token first so the rejection is about the mismatch, not a missing token.
  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  ASSERT_EQ(client->request("GET", "/csrf-token-test", "", auth_headers)->status_code, "200 OK");

  const auto response = client->request("POST", "/csrf-validate-test", "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_NE(response->content.string().find("Invalid CSRF token"), std::string::npos);
}

// Test: Origin "null" (sandboxed or privacy-stripped browser context) is not trusted
TEST_F(ConfigHttpTest, CSRFValidationRejectsNullOrigin) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Origin", "null");

  const auto response = client->request("POST", "/csrf-validate-test", "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
}

// Test: look-alike origins do not match the allowed localhost origins
TEST_F(ConfigHttpTest, CSRFValidationRejectsLookAlikeOrigins) {
  for (const auto *origin : {"https://localhost.evil.example", "http://localhost", "https://127.0.0.1.evil.example", "https://evil.example/https://localhost"}) {
    SimpleWeb::CaseInsensitiveMultimap headers;
    headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
    headers.emplace("Origin", origin);

    const auto response = client->request("POST", "/csrf-validate-test", "", headers);
    EXPECT_EQ(response->status_code, "400 Bad Request") << origin;
  }
}

// Test: allowed SSH tunnel origins require X-CSRF-Token and succeed when both match
TEST_F(ConfigHttpTest, CSRFValidationAllowsSshTunnelOriginsWithToken) {
  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  const auto token_response = client->request("GET", "/csrf-token-test", "", auth_headers);
  ASSERT_EQ(token_response->status_code, "200 OK");
  const auto token = nlohmann::json::parse(token_response->content.string()).at("csrf_token").get<std::string>();

  for (const auto *origin : {"https://localhost:47990", "https://localhost:8443", "https://127.0.0.1:9000", "https://[::1]:47990"}) {
    SimpleWeb::CaseInsensitiveMultimap without_token;
    without_token.emplace("Authorization", create_auth_header("testuser", "testpass"));
    without_token.emplace("Origin", origin);
    const auto rejected = client->request("POST", "/csrf-validate-test", "", without_token);
    EXPECT_EQ(rejected->status_code, "400 Bad Request") << origin;

    SimpleWeb::CaseInsensitiveMultimap with_token = without_token;
    with_token.emplace("X-CSRF-Token", token);
    const auto accepted = client->request("POST", "/csrf-validate-test", "", with_token);
    EXPECT_EQ(accepted->status_code, "200 OK") << origin;
  }
}

// Test: scripts without browser headers must pass X-CSRF-Token in headers, never as a query parameter
TEST_F(ConfigHttpTest, CSRFValidationAllowsHeaderTokenWithoutBrowserHeaders) {
  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  const auto token_response = client->request("GET", "/csrf-token-test", "", auth_headers);
  ASSERT_EQ(token_response->status_code, "200 OK");
  const auto token = nlohmann::json::parse(token_response->content.string()).at("csrf_token").get<std::string>();

  SimpleWeb::CaseInsensitiveMultimap query_only_headers;
  query_only_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  const auto query_response = client->request("POST", "/csrf-validate-test?csrf_token=" + token, "", query_only_headers);
  ASSERT_EQ(query_response->status_code, "400 Bad Request");
  EXPECT_TRUE(query_response->content.string().contains("Missing CSRF token"));

  SimpleWeb::CaseInsensitiveMultimap duplicate_token_headers = query_only_headers;
  duplicate_token_headers.emplace("X-CSRF-Token", token);
  duplicate_token_headers.emplace("X-CSRF-Token", token);
  const auto duplicate_response = client->request("POST", "/csrf-validate-test", "", duplicate_token_headers);
  ASSERT_EQ(duplicate_response->status_code, "400 Bad Request");
  EXPECT_TRUE(duplicate_response->content.string().contains("Invalid CSRF token"));

  SimpleWeb::CaseInsensitiveMultimap valid_headers = query_only_headers;
  valid_headers.emplace("X-CSRF-Token", token);
  const auto valid_response = client->request("POST", "/csrf-validate-test", "", valid_headers);
  ASSERT_EQ(valid_response->status_code, "200 OK");
  EXPECT_EQ(valid_response->content.string(), "csrf-valid");
}

// Test: same-origin Origin header alone does not bypass X-CSRF-Token verification
TEST_F(ConfigHttpTest, CSRFRequiresTokenEvenWithAllowedOrigin) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Origin", std::format("https://localhost:{}", port));

  const auto response = client->request("POST", "/csrf-validate-test", "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_TRUE(response->content.string().contains("Missing CSRF token"));
}

// Test: same-origin Referer header alone does not bypass X-CSRF-Token verification
TEST_F(ConfigHttpTest, CSRFRequiresTokenEvenWithAllowedReferer) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Referer", std::format("https://localhost:{}/some/page", port));

  const auto response = client->request("POST", "/csrf-validate-test", "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_TRUE(response->content.string().contains("Missing CSRF token"));
}

// Test: disallowed or multiple Origin headers reject immediately even with an allowed Referer and valid CSRF token
TEST_F(ConfigHttpTest, CSRFRejectsDisallowedOriginWithoutFallingBackToReferer) {
  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  const auto token_response = client->request("GET", "/csrf-token-test", "", auth_headers);
  ASSERT_EQ(token_response->status_code, "200 OK");
  const auto token = nlohmann::json::parse(token_response->content.string()).at("csrf_token").get<std::string>();

  SimpleWeb::CaseInsensitiveMultimap mismatched_origin;
  mismatched_origin.emplace("Authorization", create_auth_header("testuser", "testpass"));
  mismatched_origin.emplace("Origin", "https://example.invalid");
  mismatched_origin.emplace("Referer", std::format("https://localhost:{}/some/page", port));
  mismatched_origin.emplace("X-CSRF-Token", token);

  const auto rejected = client->request("POST", "/csrf-validate-test", "", mismatched_origin);
  ASSERT_EQ(rejected->status_code, "400 Bad Request");
  EXPECT_TRUE(rejected->content.string().contains("Origin not allowed"));

  SimpleWeb::CaseInsensitiveMultimap multi_origin;
  multi_origin.emplace("Authorization", create_auth_header("testuser", "testpass"));
  multi_origin.emplace("Origin", std::format("https://localhost:{}", port));
  multi_origin.emplace("Origin", std::format("https://localhost:{}", port));
  multi_origin.emplace("X-CSRF-Token", token);

  const auto rejected_multi = client->request("POST", "/csrf-validate-test", "", multi_origin);
  ASSERT_EQ(rejected_multi->status_code, "400 Bad Request");
  EXPECT_TRUE(rejected_multi->content.string().contains("Origin not allowed"));
}

// Test: confighttp::getPage() serves HTML with authentication
TEST_F(ConfigHttpTest, GetPageWithAuth) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/page-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  // Check Content-Type
  const auto content_type = response->header.find("Content-Type");
  ASSERT_NE(content_type, response->header.end());
  ASSERT_TRUE(content_type->second.find("text/html") != std::string::npos);
  ASSERT_TRUE(content_type->second.find("charset=utf-8") != std::string::npos);

  // Check security headers
  assert_security_headers(response);

  // Check HTML content
  const std::string body = response->content.string();
  ASSERT_TRUE(body.find("<html>") != std::string::npos);
  ASSERT_TRUE(body.find("Test Page Content") != std::string::npos);
  ASSERT_TRUE(body.find("</html>") != std::string::npos);
}

// Test: confighttp::getPage() works without authentication when require_auth=false
TEST_F(ConfigHttpTest, GetPageWithoutAuthRequired) {
  const auto response = client->request("GET", "/page-noauth-test");
  ASSERT_EQ(response->status_code, "200 OK");

  // Check HTML content is served
  const std::string body = response->content.string();
  ASSERT_TRUE(body.find("Test Page Content") != std::string::npos);
}

// Test: confighttp::getPage() redirects when redirect_if_username=true and username is set
TEST_F(ConfigHttpTest, GetPageRedirectsWhenUsernameSet) {
  // Username is set in SetUp(), so redirect_if_username should trigger redirect
  const auto response = client->request("GET", "/page-redirect-test");
  ASSERT_EQ(response->status_code, "307 Temporary Redirect");

  // Check redirect location
  const auto location = response->header.find("Location");
  ASSERT_NE(location, response->header.end());
  ASSERT_EQ(location->second, "/");
}

// Test: confighttp::getPage() doesn't redirect when username is empty
TEST_F(ConfigHttpTest, GetPageNoRedirectWhenUsernameEmpty) {
  // Temporarily clear username
  const std::string saved = config::sunshine.username;
  config::sunshine.username = "";

  const auto response = client->request("GET", "/page-redirect-test");
  ASSERT_EQ(response->status_code, "200 OK");

  // Restore username
  config::sunshine.username = saved;
}

// Test: browser routes fall back to the SPA entry document
TEST_F(ConfigHttpTest, BrowserRouteFallsBackToSpaEntry) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  for (const std::string_view path : {"/future-browser-route", "/apiary", "/assets2"}) {
    const auto response = client->request("GET", std::string {path}, "", headers);
    EXPECT_EQ(response->status_code, "200 OK") << path;
    EXPECT_NE(response->content.string().find("Test Page Content"), std::string::npos) << path;
  }
}

// Test: server-owned route prefixes retain 404 behavior instead of returning the SPA
TEST_F(ConfigHttpTest, ServerResourcePrefixesDoNotFallBackToSpaEntry) {
  for (const std::string_view path : {"/api", "/api/unknown", "/assets", "/assets/missing.js", "/images", "/images/missing.png"}) {
    const auto response = client->request("GET", std::string {path});
    EXPECT_EQ(response->status_code, "404 Not Found") << path;
  }
}

// Test: confighttp::getLocale() returns locale JSON
TEST_F(ConfigHttpTest, GetLocaleReturnsJson) {
  const auto response = client->request("GET", "/locale-test");
  ASSERT_EQ(response->status_code, "200 OK");

  // Check Content-Type
  const auto content_type = response->header.find("Content-Type");
  ASSERT_NE(content_type, response->header.end());
  ASSERT_TRUE(content_type->second.find("application/json") != std::string::npos);

  // Check security headers
  assert_security_headers(response);

  // Check JSON content
  const std::string body = response->content.string();
  ASSERT_TRUE(body.find("\"status\":true") != std::string::npos || body.find("\"status\": true") != std::string::npos);
  ASSERT_TRUE(body.find("\"locale\":\"en\"") != std::string::npos || body.find("\"locale\": \"en\"") != std::string::npos);
}

/**
 * @brief Test fixture for confighttp::browseDirectory tests.
 *
 * Creates a known directory structure in the system temp directory so that
 * the browse endpoint can be exercised with predictable contents.
 *
 * Layout:
 *   sunshine_browse_test/
 *   ├── subdir_a/
 *   ├── subdir_b/
 *   ├── file_alpha.txt
 *   ├── file_beta.txt
 *   └── test_exec[.exe]   (executable file)
 */
class BrowseDirectoryTest: public ConfigHttpTest {  // NOSONAR(cpp:S3656): protected members are intentional for test fixture subclassing
protected:
  std::filesystem::path browse_test_dir;

  void SetUp() override {
    ConfigHttpTest::SetUp();

    browse_test_dir = std::filesystem::temp_directory_path() / "sunshine_browse_test";  // NOSONAR(cpp:S5443): safe for tests

    // Remove any leftover directory from a previous interrupted run
    if (std::filesystem::exists(browse_test_dir)) {
      std::filesystem::remove_all(browse_test_dir);
    }

    std::filesystem::create_directories(browse_test_dir / "subdir_a");
    std::filesystem::create_directories(browse_test_dir / "subdir_b");
    std::ofstream(browse_test_dir / "file_alpha.txt") << "alpha";
    std::ofstream(browse_test_dir / "file_beta.txt") << "beta";

#ifdef _WIN32
    std::ofstream(browse_test_dir / "test_exec.exe") << "fake exe";
#else
    const auto exec_file = browse_test_dir / "test_exec";
    std::ofstream(exec_file) << "#!/bin/sh\necho hello";
    std::filesystem::permissions(
      exec_file,
      std::filesystem::perms::owner_read | std::filesystem::perms::owner_write | std::filesystem::perms::owner_exec,
      std::filesystem::perm_options::replace
    );
#endif
  }

  void TearDown() override {
    if (std::filesystem::exists(browse_test_dir)) {
      std::filesystem::remove_all(browse_test_dir);
    }
    ConfigHttpTest::TearDown();
  }

  /**
   * @brief URL-encodes a single query-parameter value.
   *
   * All characters except unreserved ones (RFC 3986) are percent-encoded so
   * that slashes, backslashes, colons, etc. in filesystem paths are
   * transmitted correctly.
   */
  static std::string url_encode_param(const std::string &str) {
    std::string encoded;
    for (const unsigned char c : str) {
      if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
        encoded += static_cast<char>(c);
      } else {
        encoded += std::format("%{:02X}", static_cast<int>(c));
      }
    }
    return encoded;
  }

  /**
   * @brief Builds the /browse-test URL with optional path and type query params.
   */
  std::string browse_url(const std::string &path = "", const std::string &type = "") const {
    std::string url = "/browse-test";
    std::string sep = "?";
    if (!path.empty()) {
      url += sep + "path=" + url_encode_param(path);
      sep = "&";
    }
    if (!type.empty()) {
      url += sep + "type=" + type;
    }
    return url;
  }

  /**
   * @brief Helper: locate an entry by name in the JSON entries array.
   */
  static nlohmann::json::const_iterator find_entry(const nlohmann::json &entries, const std::string &name) {
    return std::ranges::find_if(entries, [&name](const nlohmann::json &e) {
      return e.at("name").get<std::string>() == name;
    });
  }
};

// Test: browseDirectory returns 200 with valid JSON for a real directory
TEST_F(BrowseDirectoryTest, BrowseListsValidDirectory) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const auto content_type = response->header.find("Content-Type");
  ASSERT_NE(content_type, response->header.end());
  ASSERT_TRUE(content_type->second.find("application/json") != std::string::npos);

  assert_security_headers(response);

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  ASSERT_TRUE(json.contains("path"));
  ASSERT_TRUE(json.contains("parent"));
  ASSERT_TRUE(json.contains("entries"));
  ASSERT_TRUE(json["entries"].is_array());
}

// Test: returned 'path' field matches the requested directory
TEST_F(BrowseDirectoryTest, BrowseResponsePathMatchesRequest) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const std::filesystem::path returned = std::filesystem::weakly_canonical(json["path"].get<std::string>());
  const std::filesystem::path expected = std::filesystem::weakly_canonical(browse_test_dir);
  ASSERT_EQ(returned, expected);
}

// Test: returned 'parent' field is the parent of 'path'
TEST_F(BrowseDirectoryTest, BrowseResponseParentIsCorrect) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const std::filesystem::path returned_path(json["path"].get<std::string>());
  const std::filesystem::path returned_parent(json["parent"].get<std::string>());
  ASSERT_EQ(returned_parent, returned_path.parent_path());
}

// Test: entries contain the expected subdirectories and files with correct types
TEST_F(BrowseDirectoryTest, BrowseResponseContainsExpectedEntries) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const auto &entries = json["entries"];

  const auto subdir_a = find_entry(entries, "subdir_a");
  ASSERT_NE(subdir_a, entries.end());
  ASSERT_EQ((*subdir_a)["type"].get<std::string>(), "directory");

  const auto subdir_b = find_entry(entries, "subdir_b");
  ASSERT_NE(subdir_b, entries.end());
  ASSERT_EQ((*subdir_b)["type"].get<std::string>(), "directory");

  const auto file_alpha = find_entry(entries, "file_alpha.txt");
  ASSERT_NE(file_alpha, entries.end());
  ASSERT_EQ((*file_alpha)["type"].get<std::string>(), "file");

  const auto file_beta = find_entry(entries, "file_beta.txt");
  ASSERT_NE(file_beta, entries.end());
  ASSERT_EQ((*file_beta)["type"].get<std::string>(), "file");
}

// Test: every entry has non-empty 'name', 'type', and 'path' fields
TEST_F(BrowseDirectoryTest, BrowseEntryFieldsArePresent) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  for (const auto &entry : json["entries"]) {
    ASSERT_TRUE(entry.contains("name"));
    ASSERT_TRUE(entry.contains("type"));
    ASSERT_TRUE(entry.contains("path"));
    ASSERT_FALSE(entry["name"].get<std::string>().empty());
    ASSERT_FALSE(entry["path"].get<std::string>().empty());
    const auto type = entry["type"].get<std::string>();
    ASSERT_TRUE(type == "directory" || type == "file");
  }
}

// Test: entries are sorted – all directories appear before any file
TEST_F(BrowseDirectoryTest, BrowseEntriesSortedDirsFirst) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  bool seen_file = false;
  for (const auto &entry : json["entries"]) {
    const std::string type = entry["type"].get<std::string>();
    if (type == "file") {
      seen_file = true;
    } else if (type == "directory") {
      ASSERT_FALSE(seen_file) << "Directory '" << entry["name"] << "' appears after a file in the listing";
    }
  }
}

// Test: entries within each group (dirs / files) are sorted case-insensitively
TEST_F(BrowseDirectoryTest, BrowseEntriesSortedAlphabeticallyWithinGroups) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  std::string prev_dir;
  std::string prev_file;
  for (const auto &entry : json["entries"]) {
    std::string name = entry["name"].get<std::string>();
    std::ranges::transform(name, name.begin(), ::tolower);

    if (entry["type"] == "directory") {
      if (!prev_dir.empty()) {
        ASSERT_LE(prev_dir, name) << "Directories are not in alphabetical order";
      }
      prev_dir = name;
    } else {
      if (!prev_file.empty()) {
        ASSERT_LE(prev_file, name) << "Files are not in alphabetical order";
      }
      prev_file = name;
    }
  }
}

// Test: type=directory filter excludes files from the listing
TEST_F(BrowseDirectoryTest, BrowseTypeDirFilterExcludesFiles) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string(), "directory"), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const auto &entries = json["entries"];

  for (const auto &entry : entries) {
    ASSERT_EQ(entry["type"].get<std::string>(), "directory")
      << "Non-directory entry '" << entry["name"] << "' found with type=directory filter";
  }

  // Subdirectories must still be present
  ASSERT_NE(find_entry(entries, "subdir_a"), entries.end());
  ASSERT_NE(find_entry(entries, "subdir_b"), entries.end());
}

// Test: type=file returns both files and directories
TEST_F(BrowseDirectoryTest, BrowseTypeFileReturnsBoth) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string(), "file"), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const auto &entries = json["entries"];

  const bool has_dir = std::ranges::any_of(entries, [](const nlohmann::json &e) {
    return e["type"] == "directory";
  });
  const bool has_file = std::ranges::any_of(entries, [](const nlohmann::json &e) {
    return e["type"] == "file";
  });
  ASSERT_TRUE(has_dir);
  ASSERT_TRUE(has_file);
}

// Test: type=executable still includes directories for navigation
TEST_F(BrowseDirectoryTest, BrowseTypeExecutableIncludesDirs) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string(), "executable"), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const auto &entries = json["entries"];

  const bool has_dir = std::ranges::any_of(entries, [](const nlohmann::json &e) {
    return e["type"] == "directory";
  });
  ASSERT_TRUE(has_dir);
}

// Test: type=executable excludes plain (non-executable) files
TEST_F(BrowseDirectoryTest, BrowseTypeExecutableExcludesNonExecutableFiles) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string(), "executable"), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const auto &entries = json["entries"];

  // file_alpha.txt and file_beta.txt have no execute permission / wrong extension
  for (const auto &entry : entries) {
    if (entry["type"] == "file") {
      const std::string name = entry["name"].get<std::string>();
      ASSERT_NE(name, "file_alpha.txt") << "Non-executable file included in type=executable listing";
      ASSERT_NE(name, "file_beta.txt") << "Non-executable file included in type=executable listing";
    }
  }
}

// Test: type=executable includes the known executable file
TEST_F(BrowseDirectoryTest, BrowseTypeExecutableIncludesExecutableFile) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url(browse_test_dir.string(), "executable"), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const auto &entries = json["entries"];

#ifdef _WIN32
  const std::string exec_name = "test_exec.exe";
#else
  const std::string exec_name = "test_exec";
#endif

  ASSERT_NE(find_entry(entries, exec_name), entries.end())
    << "Expected executable file '" << exec_name << "' not found with type=executable filter";
}

// Test: supplying a file path navigates to its parent directory
TEST_F(BrowseDirectoryTest, BrowseFilepathNavigatesToParentDirectory) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const std::filesystem::path file_path = browse_test_dir / "file_alpha.txt";
  const auto response = client->request("GET", browse_url(file_path.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const std::filesystem::path returned = std::filesystem::weakly_canonical(json["path"].get<std::string>());
  const std::filesystem::path expected = std::filesystem::weakly_canonical(browse_test_dir);
  ASSERT_EQ(returned, expected);
}

// Test: a non-existent child path falls back to the existing parent directory
TEST_F(BrowseDirectoryTest, BrowseNonexistentChildPathFallsBackToParent) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const std::filesystem::path nonexistent = browse_test_dir / "does_not_exist_xyz";
  const auto response = client->request("GET", browse_url(nonexistent.string()), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const std::filesystem::path returned = std::filesystem::weakly_canonical(json["path"].get<std::string>());
  const std::filesystem::path expected = std::filesystem::weakly_canonical(browse_test_dir);
  ASSERT_EQ(returned, expected);
}

// Test: a path where both the target and its parent don't exist returns 400
TEST_F(BrowseDirectoryTest, BrowseTrulyNonexistentPathReturnsBadRequest) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  // Construct a deeply non-existent path (parent also doesn't exist)
  const std::string nonexistent = "/sunshine_nonexistent_xyz_54321/also_nonexistent";
  const auto response = client->request("GET", browse_url(nonexistent), "", headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
}

// Test: omitting the path parameter returns a valid response (defaults to a browsable location)
TEST_F(BrowseDirectoryTest, BrowseEmptyPathReturnsValidResponse) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/browse-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  ASSERT_TRUE(json.contains("path"));
  ASSERT_TRUE(json.contains("parent"));
  ASSERT_TRUE(json.contains("entries"));
  ASSERT_TRUE(json["entries"].is_array());
}

#ifdef _WIN32
// Test (Windows): empty/root path returns the list of logical drive letters
TEST_F(BrowseDirectoryTest, BrowseWindowsEmptyPathReturnsDriveList) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/browse-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  ASSERT_EQ(json["path"].get<std::string>(), "");
  ASSERT_EQ(json["parent"].get<std::string>(), "");
  ASSERT_GT(json["entries"].size(), 0u);

  // Every entry must look like "X:\" – a drive letter root
  for (const auto &entry : json["entries"]) {
    ASSERT_EQ(entry["type"].get<std::string>(), "directory");
    const std::string name = entry["name"].get<std::string>();
    ASSERT_EQ(name.size(), 3u) << "Drive entry name should be 3 chars, e.g. 'C:\\'";
    ASSERT_TRUE(std::isalpha(static_cast<unsigned char>(name[0])));
    ASSERT_EQ(name[1], ':');
    ASSERT_EQ(name[2], '\\');
  }
}
#else
// Test (Unix): browsing "/" returns path == "/" and parent == "/" (at root, parent == self)
TEST_F(BrowseDirectoryTest, BrowseUnixRootParentEqualsSelf) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", browse_url("/"), "", headers);
  ASSERT_EQ(response->status_code, "200 OK");

  const nlohmann::json json = nlohmann::json::parse(response->content.string());
  const std::string path = json["path"].get<std::string>();
  const std::string parent = json["parent"].get<std::string>();

  ASSERT_EQ(path, "/");
  ASSERT_EQ(parent, "/");
}
#endif

// ============================================================
// Direct unit tests for virtual input driver status helpers
// ============================================================

// Test: empty minimum driver versions accept any detected version
TEST(ConfigHttpDriverStatusTest, IsDriverVersionSupported_EmptyMinimum_ReturnsTrue) {
  ASSERT_TRUE(confighttp::is_driver_version_supported("", ""));
  ASSERT_TRUE(confighttp::is_driver_version_supported("1.0.0.0", ""));
}

// Test: equal and newer numeric driver versions are supported
TEST(ConfigHttpDriverStatusTest, IsDriverVersionSupported_EqualOrNewerVersion_ReturnsTrue) {
  ASSERT_TRUE(confighttp::is_driver_version_supported("1.17.0.0", "1.17.0.0"));
  ASSERT_TRUE(confighttp::is_driver_version_supported("1.18.0.0", "1.17.0.0"));
  ASSERT_TRUE(confighttp::is_driver_version_supported("2.0", "1.17.0.0"));
}

// Test: older numeric driver versions are unsupported
TEST(ConfigHttpDriverStatusTest, IsDriverVersionSupported_OlderVersion_ReturnsFalse) {
  ASSERT_FALSE(confighttp::is_driver_version_supported("1.16.9.9", "1.17.0.0"));
  ASSERT_FALSE(confighttp::is_driver_version_supported("1.16", "1.17.0.0"));
}

// Test: invalid driver versions are unsupported when a minimum is required
TEST(ConfigHttpDriverStatusTest, IsDriverVersionSupported_InvalidVersion_ReturnsFalse) {
  ASSERT_FALSE(confighttp::is_driver_version_supported("", "1.17.0.0"));
  ASSERT_FALSE(confighttp::is_driver_version_supported("1.17.beta", "1.17.0.0"));
  ASSERT_FALSE(confighttp::is_driver_version_supported("1.17.", "1.17.0.0"));
}

// Test: numeric 0.0.x development versions are identified consistently
TEST(ConfigHttpDriverStatusTest, IsDriverVersionDevelopment_RecognizesZeroMajorAndMinor) {
  ASSERT_TRUE(confighttp::is_driver_version_development("0.0.0"));
  ASSERT_TRUE(confighttp::is_driver_version_development("0.0.0.42"));
  ASSERT_TRUE(confighttp::is_driver_version_development("0.0.1.0"));
  ASSERT_FALSE(confighttp::is_driver_version_development("0.0"));
  ASSERT_FALSE(confighttp::is_driver_version_development("0.1.0"));
  ASSERT_FALSE(confighttp::is_driver_version_development("development"));
}

// Test: numeric development versions always bypass the production minimum
TEST(ConfigHttpDriverStatusTest, IsDriverVersionSupported_DevelopmentVersionBypassesMinimum) {
  ASSERT_TRUE(confighttp::is_driver_version_supported("0.0.0", "2026.823.352.3"));  // NOSONAR(cpp:S1313): not IP addresses
  ASSERT_TRUE(confighttp::is_driver_version_supported("0.0.0.42", "2026.823.352.3"));  // NOSONAR(cpp:S1313): not IP addresses
  ASSERT_TRUE(confighttp::is_driver_version_supported("0.0.1.0", "2026.823.352.3"));  // NOSONAR(cpp:S1313): not IP addresses
  ASSERT_FALSE(confighttp::is_driver_version_supported("0.0", "2026.823.352.3"));  // NOSONAR(cpp:S1313): not IP addresses
}

// Test: driver status JSON includes compatibility and supported version metadata
TEST(ConfigHttpDriverStatusTest, BuildDriverStatus_IncludesExpectedFields) {
  const auto status = confighttp::build_driver_status(true, "1.17.0.0", "1.17.0.0");  // NOSONAR(cpp:S1313): not an IP address

  ASSERT_TRUE(status["installed"].get<bool>());
  ASSERT_EQ(status["version"].get<std::string>(), "1.17.0.0");
  ASSERT_EQ(status["minimum_version"].get<std::string>(), "1.17.0.0");
  ASSERT_EQ(status["supported_versions"].get<std::string>(), ">= 1.17.0.0");
  ASSERT_FALSE(status["development_version"].get<bool>());
  ASSERT_TRUE(status["version_compatible"].get<bool>());
}

// Test: missing drivers are not compatible even when any version would be accepted
TEST(ConfigHttpDriverStatusTest, BuildDriverStatus_NotInstalledIsNotCompatible) {
  const auto status = confighttp::build_driver_status(false, "", "");

  ASSERT_FALSE(status["installed"].get<bool>());
  ASSERT_EQ(status["supported_versions"].get<std::string>(), "Any");
  ASSERT_FALSE(status["development_version"].get<bool>());
  ASSERT_FALSE(status["version_compatible"].get<bool>());
}

// Test: detected drivers remain installed when their version is too old
TEST(ConfigHttpDriverStatusTest, BuildDriverStatus_OlderDetectedDriverIsInstalledButIncompatible) {
  const auto status = confighttp::build_driver_status(true, "2026.820.1844.57", "2026.823.352.3");  // NOSONAR(cpp:S1313): not IP addresses

  ASSERT_TRUE(status["installed"].get<bool>());
  ASSERT_FALSE(status["development_version"].get<bool>());
  ASSERT_FALSE(status["version_compatible"].get<bool>());
}

// Test: development status remains compatible while retaining the production floor metadata
TEST(ConfigHttpDriverStatusTest, BuildDriverStatus_DevelopmentVersionIsCompatible) {
  const auto status = confighttp::build_driver_status(true, "0.0.0.42", "2026.823.352.3");  // NOSONAR(cpp:S1313): not IP addresses

  ASSERT_EQ(status["minimum_version"].get<std::string>(), "2026.823.352.3");  // NOSONAR(cpp:S1313): not an IP address
  ASSERT_EQ(status["supported_versions"].get<std::string>(), ">= 2026.823.352.3");  // NOSONAR(cpp:S1313): not an IP address
  ASSERT_TRUE(status["development_version"].get<bool>());
  ASSERT_TRUE(status["version_compatible"].get<bool>());
}

TEST(ConfigHttpDriverStatusTest, BuildsLiveVirtualInputDriverStatus) {
  const auto virtualhid = confighttp::get_virtualhid_driver_status();
  EXPECT_TRUE(virtualhid.contains("installed"));
  EXPECT_TRUE(virtualhid.contains("version"));
  EXPECT_TRUE(virtualhid.contains("version_compatible"));
  EXPECT_TRUE(virtualhid.contains("development_version"));
  EXPECT_TRUE(virtualhid.contains("backend_name"));
  EXPECT_TRUE(virtualhid.contains("requires_installed_driver"));
#ifdef __APPLE__
  EXPECT_EQ(virtualhid["minimum_version"].get<std::string>(), LIBVIRTUALHID_MACOS_MINIMUM_VERSION);
  EXPECT_EQ(virtualhid["supported_versions"].get<std::string>(), std::format(">= {}", LIBVIRTUALHID_MACOS_MINIMUM_VERSION));
  if (std::filesystem::exists("/Applications/VirtualHIDBroker.app/Contents/Info.plist")) {
    EXPECT_TRUE(virtualhid["installed"].get<bool>());
    EXPECT_FALSE(virtualhid["version"].get<std::string>().empty());
  }
#else
  EXPECT_EQ(virtualhid["minimum_version"].get<std::string>(), LIBVIRTUALHID_MINIMUM_VERSION);
  EXPECT_EQ(virtualhid["supported_versions"].get<std::string>(), std::format(">= {}", LIBVIRTUALHID_MINIMUM_VERSION));
#endif

  const auto vigembus = confighttp::get_vigembus_driver_status();
  EXPECT_TRUE(vigembus.contains("installed"));
  EXPECT_TRUE(vigembus.contains("version"));
  EXPECT_TRUE(vigembus.contains("minimum_version"));
  EXPECT_TRUE(vigembus.contains("version_compatible"));
}

TEST(ConfigHttpLicenseStatusTest, ClearsSensitiveRequestString) {
  std::string sensitive_value = "license-key";
  confighttp::clear_sensitive_string_for_testing(sensitive_value);
  EXPECT_TRUE(sensitive_value.empty());
}

TEST_F(ConfigHttpTest, VirtualInputStatusReturnsBothBackends) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/virtual-input-status-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");
  const auto body = nlohmann::json::parse(response->content.string());
  ASSERT_TRUE(body.contains("virtualhid"));
  ASSERT_TRUE(body.contains("vigembus"));
  EXPECT_TRUE(body.at("virtualhid").contains("installed"));
  EXPECT_TRUE(body.at("vigembus").contains("installed"));
}

TEST_F(ConfigHttpTest, PermissionsEndpointRequiresAuthenticationAndCsrf) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Content-Type", "application/json");
  EXPECT_EQ(client->request("GET", "/permissions-test", "", headers)->status_code, "401 Unauthorized");
  EXPECT_EQ(client->request("POST", "/permissions-test", R"({"id":"screen_recording"})", headers)->status_code, "401 Unauthorized");

  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Origin", "https://example.invalid");
  const auto response = client->request("POST", "/permissions-test", R"({"id":"screen_recording"})", headers);
  EXPECT_EQ(response->status_code, "400 Bad Request");
  EXPECT_TRUE(response->content.string().contains("Missing CSRF token"));
}

TEST_F(ConfigHttpTest, PermissionsEndpointReturnsRequiredAndOptionalStatuses) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/permissions-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");
  const auto body = nlohmann::json::parse(response->content.string());
  ASSERT_EQ(body.at("permissions").size(), 2U);
  EXPECT_EQ(body.at("permissions").at(0).at("id"), "screen_recording");
  EXPECT_TRUE(body.at("permissions").at(0).at("required").get<bool>());
  EXPECT_FALSE(body.at("permissions").at(1).at("required").get<bool>());
}

TEST_F(ConfigHttpTest, PermissionsEndpointRejectsMalformedAndUnknownRequests) {
  const auto headers = authenticated_json_headers();

  EXPECT_EQ(client->request("POST", "/permissions-test", "not-json", headers)->status_code, "400 Bad Request");
  EXPECT_EQ(client->request("POST", "/permissions-test", R"({"id":1})", headers)->status_code, "400 Bad Request");
  EXPECT_EQ(client->request("POST", "/permissions-test", R"({"id":"unknown"})", headers)->status_code, "400 Bad Request");
}

TEST_F(ConfigHttpTest, VirtualInputLicenseReturnsCurrentStatus) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/virtual-input-license-test", "", headers);
  ASSERT_EQ(response->status_code, "200 OK");
  const auto body = nlohmann::json::parse(response->content.string());
  EXPECT_TRUE(body.at("operation_ok").get<bool>());
  EXPECT_TRUE(body.at("service_available").get<bool>());
  EXPECT_EQ(body.at("state").get<std::string>(), "licensed");
  EXPECT_TRUE(body.at("licensed").get<bool>());
  EXPECT_EQ(body.at("active_devices").get<unsigned int>(), 2U);
  EXPECT_EQ(body.at("message").get<std::string>(), "Test license status");
}

// Test: every public license state maps to a stable Web UI state string
TEST(ConfigHttpLicenseStatusTest, BuildVirtualHidLicenseStatus_MapsEveryState) {
  using enum lvh::LicenseState;

  const std::array states {
    std::pair {unavailable, "unavailable"s},
    std::pair {unlicensed, "unlicensed"s},
    std::pair {licensed, "licensed"s},
    std::pair {expired, "expired"s},
    std::pair {disabled, "disabled"s},
    std::pair {invalid, "invalid"s},
  };

  for (const auto &[state, expected] : states) {
    lvh::LicenseStatus license;
    license.state = state;
    const auto output = confighttp::build_virtualhid_license_status({lvh::OperationStatus::success(), license});
    EXPECT_EQ(output["state"].get<std::string>(), expected);
    EXPECT_EQ(output["licensed"].get<bool>(), state == licensed);
  }
}

// Test: license status JSON includes all customer-visible metadata without a key field
TEST(ConfigHttpLicenseStatusTest, BuildVirtualHidLicenseStatus_IncludesExpectedFields) {
  lvh::LicenseStatus license;
  license.service_available = true;
  license.state = lvh::LicenseState::licensed;
  license.active_devices = 2;
  license.activation_limit = 5;
  license.activation_usage = 1;
  license.plan_name = "Yearly";
  license.customer_email = "customer@example.com";
  license.message = "License is active";
  license.purchase_url = "https://example.com/buy";
  license.manage_account_url = "https://example.com/manage";

  const auto output = confighttp::build_virtualhid_license_status({lvh::OperationStatus::success(), license});
  EXPECT_TRUE(output["operation_ok"].get<bool>());
  EXPECT_TRUE(output["service_available"].get<bool>());
  EXPECT_EQ(output["active_devices"].get<unsigned int>(), 2U);
  EXPECT_EQ(output["activation_limit"].get<unsigned int>(), 5U);
  EXPECT_EQ(output["activation_usage"].get<unsigned int>(), 1U);
  EXPECT_EQ(output["plan_name"].get<std::string>(), "Yearly");
  EXPECT_EQ(output["customer_email"].get<std::string>(), "customer@example.com");
  EXPECT_FALSE(output.contains("expires_at"));
  EXPECT_EQ(output["message"].get<std::string>(), "License is active");
  EXPECT_EQ(output["purchase_url"].get<std::string>(), "https://example.com/buy");
  EXPECT_EQ(output["manage_account_url"].get<std::string>(), "https://example.com/manage");
  EXPECT_EQ(output["error"].get<std::string>(), "");
  EXPECT_FALSE(output.contains("license_key"));
}

// Test: failed license operations preserve the latest status and expose only the safe error message
TEST(ConfigHttpLicenseStatusTest, BuildVirtualHidLicenseStatus_IncludesOperationFailure) {
  lvh::LicenseStatus license;
  license.service_available = true;
  license.state = lvh::LicenseState::invalid;
  const auto operation = lvh::OperationStatus::failure(lvh::ErrorCode::license_invalid, "License is invalid");

  const auto output = confighttp::build_virtualhid_license_status({operation, license});
  EXPECT_FALSE(output["operation_ok"].get<bool>());
  EXPECT_EQ(output["state"].get<std::string>(), "invalid");
  EXPECT_EQ(output["error"].get<std::string>(), "License is invalid");
}

// ============================================================
// Direct unit tests for browseDirectory helper functions
// ============================================================

// Test: is_browsable_executable correctly identifies executable files
#ifdef _WIN32
TEST_F(BrowseDirectoryTest, IsBrowsableExecutable_WindowsExeExtension_ReturnsTrue) {
  const std::filesystem::path exec_file = browse_test_dir / "test_exec.exe";
  const std::filesystem::directory_entry entry(exec_file);
  ASSERT_TRUE(confighttp::is_browsable_executable(entry, std::filesystem::status(exec_file)));
}

TEST_F(BrowseDirectoryTest, IsBrowsableExecutable_WindowsBatExtension_ReturnsTrue) {
  const std::filesystem::path bat_file = browse_test_dir / "test_script.bat";
  std::ofstream(bat_file) << "@echo off";
  const std::filesystem::directory_entry entry(bat_file);
  ASSERT_TRUE(confighttp::is_browsable_executable(entry, std::filesystem::status(bat_file)));
  std::filesystem::remove(bat_file);
}

TEST_F(BrowseDirectoryTest, IsBrowsableExecutable_WindowsTxtExtension_ReturnsFalse) {
  const std::filesystem::path txt_file = browse_test_dir / "file_alpha.txt";
  const std::filesystem::directory_entry entry(txt_file);
  ASSERT_FALSE(confighttp::is_browsable_executable(entry, std::filesystem::status(txt_file)));
}

TEST_F(BrowseDirectoryTest, IsBrowsableExecutable_WindowsCaseInsensitive_ReturnsTrue) {
  // .EXE uppercase should still be recognized
  const std::filesystem::path upper_exe = browse_test_dir / "UPPER.EXE";
  std::ofstream(upper_exe) << "fake";
  const std::filesystem::directory_entry entry(upper_exe);
  ASSERT_TRUE(confighttp::is_browsable_executable(entry, std::filesystem::status(upper_exe)));
  std::filesystem::remove(upper_exe);
}
#else
TEST_F(BrowseDirectoryTest, IsBrowsableExecutable_LinuxExecBitSet_ReturnsTrue) {
  const std::filesystem::path exec_file = browse_test_dir / "test_exec";
  const std::filesystem::directory_entry entry(exec_file);
  ASSERT_TRUE(confighttp::is_browsable_executable(entry, std::filesystem::status(exec_file)));
}

TEST_F(BrowseDirectoryTest, IsBrowsableExecutable_LinuxNoExecBit_ReturnsFalse) {
  const std::filesystem::path txt_file = browse_test_dir / "file_alpha.txt";
  const std::filesystem::directory_entry entry(txt_file);
  ASSERT_FALSE(confighttp::is_browsable_executable(entry, std::filesystem::status(txt_file)));
}

TEST_F(BrowseDirectoryTest, IsBrowsableExecutable_LinuxGroupExecBit_ReturnsTrue) {
  const std::filesystem::path group_exec = browse_test_dir / "group_exec_file";
  std::ofstream(group_exec) << "#!/bin/sh";
  std::filesystem::permissions(
    group_exec,
    std::filesystem::perms::owner_read | std::filesystem::perms::owner_write | std::filesystem::perms::group_exec,
    std::filesystem::perm_options::replace
  );
  const std::filesystem::directory_entry entry(group_exec);
  ASSERT_TRUE(confighttp::is_browsable_executable(entry, std::filesystem::status(group_exec)));
  std::filesystem::remove(group_exec);
}
#endif

// Test: build_browse_entries returns all entries for "any" type
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_TypeAny_ReturnsAllEntries) {
  const auto entries = confighttp::build_browse_entries(browse_test_dir, "any");
  ASSERT_TRUE(entries.is_array());
  ASSERT_EQ(entries.size(), 5u);
}

// Test: build_browse_entries returns only directories for "directory" type
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_TypeDirectory_OnlyReturnsDirs) {
  const auto entries = confighttp::build_browse_entries(browse_test_dir, "directory");
  ASSERT_TRUE(entries.is_array());
  ASSERT_EQ(entries.size(), 2u);  // subdir_a, subdir_b
  for (const auto &e : entries) {
    ASSERT_EQ(e["type"].get<std::string>(), "directory");
  }
}

// Test: build_browse_entries returns dirs and files for "file" type
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_TypeFile_ReturnsDirsAndFiles) {
  const auto entries = confighttp::build_browse_entries(browse_test_dir, "file");
  ASSERT_TRUE(entries.is_array());
  const bool has_dir = std::ranges::any_of(entries, [](const nlohmann::json &e) {
    return e["type"] == "directory";
  });
  const bool has_file = std::ranges::any_of(entries, [](const nlohmann::json &e) {
    return e["type"] == "file";
  });
  ASSERT_TRUE(has_dir);
  ASSERT_TRUE(has_file);
}

// Test: build_browse_entries for "executable" includes dirs and only executable files
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_TypeExecutable_IncludesDirsAndExecFiles) {
  const auto entries = confighttp::build_browse_entries(browse_test_dir, "executable");
  ASSERT_TRUE(entries.is_array());

  // All directories must still be present for navigation
  ASSERT_NE(find_entry(entries, "subdir_a"), entries.end());
  ASSERT_NE(find_entry(entries, "subdir_b"), entries.end());

#ifdef _WIN32
  const std::string exec_name = "test_exec.exe";
#else
  const std::string exec_name = "test_exec";
#endif
  ASSERT_NE(find_entry(entries, exec_name), entries.end())
    << "Expected executable '" << exec_name << "' not found";

  // Non-executable text files must NOT appear
  ASSERT_EQ(find_entry(entries, "file_alpha.txt"), entries.end());
  ASSERT_EQ(find_entry(entries, "file_beta.txt"), entries.end());
}

// Test: build_browse_entries sorts directories before files
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_SortsDirsBeforeFiles) {
  const auto entries = confighttp::build_browse_entries(browse_test_dir, "any");
  ASSERT_GE(entries.size(), 3u);

  bool seen_file = false;
  for (const auto &e : entries) {
    if (e["type"] == "file") {
      seen_file = true;
    } else {
      // directory after a file means incorrect sort order
      ASSERT_FALSE(seen_file)
        << "Directory '" << e["name"].get<std::string>() << "' appeared after a file entry";
    }
  }
}

// Test: build_browse_entries sorts entries alphabetically within each group
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_SortsAlphabeticallyWithinGroups) {
  const auto entries = confighttp::build_browse_entries(browse_test_dir, "any");

  // Collect names of dirs and files separately and check they are in order
  std::vector<std::string> dir_names;
  std::vector<std::string> file_names;
  for (const auto &e : entries) {
    auto name = e["name"].get<std::string>();
    std::ranges::transform(name, name.begin(), [](unsigned char c) {
      return std::tolower(c);
    });
    if (e["type"] == "directory") {
      dir_names.push_back(name);
    } else {
      file_names.push_back(name);
    }
  }

  ASSERT_TRUE(std::ranges::is_sorted(dir_names))
    << "Directory names are not in alphabetical order";
  ASSERT_TRUE(std::ranges::is_sorted(file_names))
    << "File names are not in alphabetical order";
}

// Test: every entry returned by build_browse_entries has the required fields
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_EachEntryHasRequiredFields) {
  const auto entries = confighttp::build_browse_entries(browse_test_dir, "any");
  ASSERT_FALSE(entries.empty());
  for (const auto &e : entries) {
    ASSERT_TRUE(e.contains("name")) << "Entry missing 'name' field";
    ASSERT_TRUE(e.contains("type")) << "Entry missing 'type' field";
    ASSERT_TRUE(e.contains("path")) << "Entry missing 'path' field";
    const std::string type = e["type"].get<std::string>();
    ASSERT_TRUE(type == "directory" || type == "file")
      << "Unexpected entry type: " << type;
  }
}

// Test: build_browse_entries on an empty directory returns an empty array
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_EmptyDirectory_ReturnsEmptyArray) {
  const std::filesystem::path empty_dir = browse_test_dir / "empty_subdir_for_test";
  std::filesystem::create_directory(empty_dir);

  const auto entries = confighttp::build_browse_entries(empty_dir, "any");

  std::filesystem::remove(empty_dir);

  ASSERT_TRUE(entries.is_array());
  ASSERT_TRUE(entries.empty());
}

// Test: build_browse_entries on a non-existent path returns an empty array (does not throw)
TEST_F(BrowseDirectoryTest, BuildBrowseEntries_NonexistentDirectory_ReturnsEmptyArray) {
  const auto entries = confighttp::build_browse_entries("/sunshine_nonexistent_dir_xyz_99999", "any");
  ASSERT_TRUE(entries.is_array());
  ASSERT_TRUE(entries.empty());
}

#ifdef _WIN32
// Test: get_windows_drives returns at least one drive
TEST_F(BrowseDirectoryTest, GetWindowsDrives_ReturnsAtLeastOneDrive) {
  const auto drives = confighttp::get_windows_drives();
  ASSERT_TRUE(drives.is_array());
  ASSERT_GT(drives.size(), 0u);
}

// Test: get_windows_drives entries have correct name/type/path fields
TEST_F(BrowseDirectoryTest, GetWindowsDrives_EntriesHaveCorrectFormat) {
  for (const auto drives = confighttp::get_windows_drives(); const auto &drive : drives) {
    ASSERT_TRUE(drive.contains("name"));
    ASSERT_TRUE(drive.contains("type"));
    ASSERT_TRUE(drive.contains("path"));
    ASSERT_EQ(drive["type"].get<std::string>(), "directory");
    const std::string name = drive["name"].get<std::string>();
    ASSERT_EQ(name.size(), 3u) << "Drive name should be 3 chars, e.g. 'C:\\'";
    ASSERT_TRUE(std::isalpha(static_cast<unsigned char>(name[0])));
    ASSERT_EQ(name[1], ':');
    ASSERT_EQ(name[2], '\\');
    ASSERT_EQ(drive["path"].get<std::string>(), name);
  }
}
#endif

TEST_F(ConfigHttpTest, SaveAppDoesNotLogExistingAppConfiguration) {
  using json = nlohmann::json;
  constexpr auto marker = "synthetic-app-environment-value-for-log-test";
  ScopedSaveAppAppsFile apps_file("save_app_log_privacy");
  {
    const json initial {{"env", {{"SDS_TEST_VALUE", marker}}}, {"apps", json::array()}};
    std::ofstream file(config::stream.file_apps);
    ASSERT_TRUE(file.is_open());
    file << initial.dump();
  }
  const auto headers = authenticated_json_headers();
  const json input {{"name", "SDS log privacy fixture"}, {"index", -1}};
  const auto response = client->request("POST", "/api/apps", input.dump(), headers);
  ASSERT_EQ(response->status_code, "200 OK");
  std::ifstream file(config::stream.file_apps);
  const auto saved = json::parse(file);
  EXPECT_EQ(saved.at("env").at("SDS_TEST_VALUE"), marker);
  ASSERT_TRUE(log_checker::line_contains("test_sunshine.log", "DESTINATION :: /api/apps"));
  EXPECT_FALSE(log_checker::line_contains("test_sunshine.log", marker));
}

TEST_F(ConfigHttpTest, SaveAppNormalizesOptionalImagePath) {
  using json = nlohmann::json;
  ScopedSaveAppAppsFile apps_file("save_app_image_path");
  const auto headers = authenticated_json_headers();

  const std::array<std::pair<json, std::string>, 7> cases {{
    {json::object(), ""},
    {json {{"image-path", nullptr}}, ""},
    {json {{"image-path", 42}}, ""},
    {json {{"image-path", ""}}, ""},
    {json {{"image-path", " \t "}}, ""},
    {json {{"image-path", "  /covers/cover.png  "}}, "/covers/cover.png"},
    {json {{"image-path", "/covers/cover.png"}}, "/covers/cover.png"},
  }};

  for (const auto &[fields, expected_path] : cases) {
    for (const int index : {-1, 0}) {
      SCOPED_TRACE(fields.dump() + " index=" + std::to_string(index));
      json initial {{"env", json::object()}, {"apps", json::array()}};
      if (index == 0) {
        initial["apps"].push_back({{"name", "Before"}, {"image-path", "old.png"}});
      }
      {
        std::ofstream file(config::stream.file_apps);
        file << initial.dump();
      }

      json input = fields;
      input["name"] = "Image test";
      input["index"] = index;
      const auto response = client->request("POST", "/api/apps", input.dump(), headers);
      ASSERT_EQ(response->status_code, "200 OK");
      EXPECT_TRUE(json::parse(response->content.string()).at("status").get<bool>());

      std::ifstream file(config::stream.file_apps);
      const auto saved = json::parse(file);
      json expected {{"name", "Image test"}};
      if (!expected_path.empty()) {
        expected["image-path"] = expected_path;
      }
      EXPECT_EQ(saved.at("apps"), json::array({expected}));
      EXPECT_EQ(saved.at("env"), initial.at("env"));
    }
  }
}

TEST_F(ConfigHttpTest, SaveAppOmitsNullOptionalFieldsAndPreservesConfiguredValues) {
  using json = nlohmann::json;
  ScopedSaveAppAppsFile apps_file("save_app_optional_fields");
  {
    std::ofstream file(config::stream.file_apps);
    file << json {{"env", json::object()}, {"apps", json::array()}}.dump();
  }
  const auto headers = authenticated_json_headers();

  json null_fields {
    {"name", "Null optional"},
    {"index", -1},
    {"prep-cmd", nullptr},
    {"detached", nullptr},
    {"exclude-global-prep-cmd", nullptr},
    {"elevated", nullptr},
    {"auto-detach", nullptr},
    {"wait-all", nullptr},
    {"exit-timeout", nullptr},
    {"cmd", nullptr},
    {"output", nullptr},
    {"working-dir", nullptr},
    {"image-path", nullptr},
  };
  auto null_response = client->request("POST", "/api/apps", null_fields.dump(), headers);
  ASSERT_EQ(null_response->status_code, "200 OK");
  {
    std::ifstream file(config::stream.file_apps);
    const auto saved = json::parse(file);
    ASSERT_EQ(saved.at("apps").size(), 1U);
    EXPECT_EQ(saved.at("apps").at(0), (json {{"name", "Null optional"}}));
  }

  json configured {
    {"name", "Configured"},
    {"index", -1},
    {"prep-cmd", json::array({json {{"do", "prepare"}, {"undo", "restore"}, {"elevated", false}}})},
    {"detached", json::array({"background"})},
    {"exclude-global-prep-cmd", false},
    {"elevated", false},
    {"auto-detach", false},
    {"wait-all", false},
    {"exit-timeout", 0},
    {"cmd", "launch --argument"},
    {"output", "/logs/app.log"},
    {"working-dir", "/apps"},
    {"image-path", "/covers/cover.png"},
  };
  auto configured_response = client->request("POST", "/api/apps", configured.dump(), headers);
  ASSERT_EQ(configured_response->status_code, "200 OK");
  {
    std::ifstream file(config::stream.file_apps);
    const auto saved = json::parse(file);
    ASSERT_EQ(saved.at("apps").size(), 2U);
    json expected = configured;
    expected.erase("index");
    EXPECT_EQ(saved.at("apps").at(0), expected);
  }

  json nested_null_prep {
    {"name", "Prep null members"},
    {"index", -1},
    {"prep-cmd", json::array({json {{"do", "prepare"}, {"undo", nullptr}, {"elevated", nullptr}}})},
  };
  auto nested_response = client->request("POST", "/api/apps", nested_null_prep.dump(), headers);
  ASSERT_EQ(nested_response->status_code, "200 OK");
  {
    std::ifstream file(config::stream.file_apps);
    const auto saved = json::parse(file);
    ASSERT_EQ(saved.at("apps").size(), 3U);
    const auto &app = saved.at("apps").at(2);
    ASSERT_TRUE(app.contains("prep-cmd"));
    ASSERT_EQ(app.at("prep-cmd").size(), 1U);
    EXPECT_EQ(app.at("prep-cmd").at(0), (json {{"do", "prepare"}}));
    EXPECT_FALSE(app.at("prep-cmd").at(0).contains("undo"));
    EXPECT_FALSE(app.at("prep-cmd").at(0).contains("elevated"));
  }
}

TEST_F(ConfigHttpTest, ClientPermissionsApiValidatesAndPersists) {
  const auto saved_state_file = config::nvhttp.file_state;
  const auto saved_fresh_state = config::sunshine.flags[config::flag::FRESH_STATE];
  config::nvhttp.file_state = (test_web_dir / "client_permissions_state.json").string();
  config::sunshine.flags[config::flag::FRESH_STATE] = false;
  nvhttp::test_support::reset_client_state();
  const auto restore = util::fail_guard([&]() {
    nvhttp::test_support::reset_client_state();
    config::nvhttp.file_state = saved_state_file;
    config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh_state;
  });
  const auto uuid = nvhttp::test_support::add_client("permissions client", crypto::gen_creds("Permissions Client", 2048).x509, true);
  ASSERT_FALSE(uuid.empty());

  SimpleWeb::CaseInsensitiveMultimap unauthenticated;
  unauthenticated.emplace("Content-Type", "application/json");
  const auto denied = client->request("POST", "/api/clients/permissions", nlohmann::json {{"uuid", uuid}, {"permissions", {"mic"}}}.dump(), unauthenticated);
  EXPECT_EQ(denied->status_code, "401 Unauthorized");

  const std::array invalid_bodies {
    std::string {"not json"},
    nlohmann::json::array().dump(),
    nlohmann::json {{"uuid", uuid}}.dump(),
    nlohmann::json {{"permissions", nlohmann::json::array()}}.dump(),
    nlohmann::json {{"uuid", uuid}, {"permissions", "mic"}}.dump(),
    nlohmann::json {{"uuid", uuid}, {"permissions", {1}}}.dump(),
    nlohmann::json {{"uuid", uuid}, {"permissions", {"mic", "root"}}}.dump(),
  };
  for (const auto &body : invalid_bodies) {
    const auto response = client->request("POST", "/api/clients/permissions", body, authenticated_json_headers());
    EXPECT_EQ(response->status_code, "400 Bad Request") << body;
  }

  const auto unknown = client->request("POST", "/api/clients/permissions", nlohmann::json {{"uuid", "missing"}, {"permissions", {"mic"}}}.dump(), authenticated_json_headers());
  ASSERT_EQ(unknown->status_code, "200 OK");
  EXPECT_FALSE(nlohmann::json::parse(unknown->content.string()).at("status").get<bool>());

  const auto updated = client->request("POST", "/api/clients/permissions", nlohmann::json {{"uuid", uuid}, {"permissions", {"file_upload", "clipboard_read", "file_upload"}}}.dump(), authenticated_json_headers());
  ASSERT_EQ(updated->status_code, "200 OK");
  const auto body = nlohmann::json::parse(updated->content.string());
  EXPECT_TRUE(body.at("status").get<bool>());
  EXPECT_EQ(body.at("permissions"), nlohmann::json::array({"clipboard_read", "file_upload"}));
  const auto clients = nvhttp::get_all_clients();
  ASSERT_EQ(clients.size(), 1U);
  EXPECT_EQ(clients.at(0).at("permissions"), nlohmann::json::array({"clipboard_read", "file_upload"}));
}

/**
 * @brief Build JSON headers for a same-origin browser request.
 *
 * @param port Test server port used in the Origin header.
 * @return Headers with Content-Type and a same-origin Origin.
 */
static SimpleWeb::CaseInsensitiveMultimap same_origin_json_headers(const unsigned short port) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Content-Type", "application/json");
  headers.emplace("Origin", std::format("https://localhost:{}", port));
  return headers;
}

// Test: without configured credentials, POST /api/password cannot be used to claim the account
TEST_F(ConfigHttpTest, PasswordEndpointCannotCreateFirstCredentials) {
  config::sunshine.username.clear();
  config::sunshine.password.clear();
  config::sunshine.salt.clear();

  const nlohmann::json body {{"newUsername", "attacker"}, {"newPassword", "owned"}, {"confirmNewPassword", "owned"}};
  const auto response = client->request("POST", "/api/password", body.dump(), same_origin_json_headers(port));

  EXPECT_NE(response->status_code.substr(0, 3), "200");
  EXPECT_FALSE(std::filesystem::exists(config::sunshine.credentials_file));
  EXPECT_TRUE(config::sunshine.username.empty());
}

// Test: POST /api/password requires valid current credentials
TEST_F(ConfigHttpTest, PasswordEndpointRequiresAuthentication) {
  const nlohmann::json body {
    {"currentUsername", "testuser"},
    {"currentPassword", "testpass"},
    {"newUsername", "attacker"},
    {"newPassword", "owned"},
    {"confirmNewPassword", "owned"}
  };
  const auto response = client->request("POST", "/api/password", body.dump(), same_origin_json_headers(port));

  EXPECT_EQ(response->status_code, "401 Unauthorized");
  EXPECT_FALSE(std::filesystem::exists(config::sunshine.credentials_file));
  EXPECT_EQ(config::sunshine.username, "testuser");
}

TEST_F(ConfigHttpTest, PasswordEndpointDoesNotDiscloseMalformedInput) {
  constexpr auto marker = "synthetic-password-value-for-log-test";
  const auto headers = authenticated_json_headers();
  const std::string incomplete_json = std::string(R"({"newPassword": ")") + marker;
  const auto response = client->request("POST", "/api/password", incomplete_json, headers);
  ASSERT_EQ(response->status_code, "400 Bad Request");
  ASSERT_TRUE(log_checker::line_contains("test_sunshine.log", "SavePassword:"));
  EXPECT_FALSE(log_checker::line_contains("test_sunshine.log", marker));
  EXPECT_EQ(response->content.string().find(marker), std::string::npos);
  EXPECT_FALSE(std::filesystem::exists(config::sunshine.credentials_file));
}

// Test: an authenticated user can change the credentials
TEST_F(ConfigHttpTest, PasswordEndpointChangesCredentialsWhenAuthenticated) {
  const auto headers = authenticated_json_headers();
  const nlohmann::json body {
    {"currentUsername", "testuser"},
    {"currentPassword", "testpass"},
    {"newUsername", "newuser"},
    {"newPassword", "new passphrase"},
    {"confirmNewPassword", "new passphrase"}
  };
  const auto response = client->request("POST", "/api/password", body.dump(), headers);

  ASSERT_EQ(response->status_code, "200 OK") << response->content.string();
  EXPECT_TRUE(std::filesystem::exists(config::sunshine.credentials_file));
  EXPECT_EQ(config::sunshine.username, "newuser");

  SimpleWeb::CaseInsensitiveMultimap old_auth;
  old_auth.emplace("Authorization", create_auth_header("testuser", "testpass"));
  EXPECT_EQ(client->request("GET", "/auth-test", "", old_auth)->status_code, "401 Unauthorized");

  SimpleWeb::CaseInsensitiveMultimap new_auth;
  new_auth.emplace("Authorization", create_auth_header("newuser", "new passphrase"));
  EXPECT_EQ(client->request("GET", "/auth-test", "", new_auth)->status_code, "200 OK");
}

// Test: the Authorization header must use the Basic scheme
TEST_F(ConfigHttpTest, AuthenticateRequiresBasicPrefix) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", "Token " + SimpleWeb::Crypto::Base64::encode("testuser:testpass"));
  EXPECT_EQ(client->request("GET", "/auth-test", "", headers)->status_code, "401 Unauthorized");

  SimpleWeb::CaseInsensitiveMultimap raw;
  raw.emplace("Authorization", SimpleWeb::Crypto::Base64::encode("xxxxxxtestuser:testpass"));
  EXPECT_EQ(client->request("GET", "/auth-test", "", raw)->status_code, "401 Unauthorized");
}

// Test: repeated failures lock the source out with 429 and Retry-After, without checking the password
TEST_F(ConfigHttpTest, RepeatedLoginFailuresLockOutTheSource) {
  SimpleWeb::CaseInsensitiveMultimap wrong;
  wrong.emplace("Authorization", create_auth_header("testuser", "wrongpass"));
  for (int i = 0; i < 5; ++i) {
    ASSERT_EQ(client->request("GET", "/auth-test", "", wrong)->status_code, "401 Unauthorized") << i;
  }

  const auto evaluations = webui_auth::password_evaluations_for_testing();
  SimpleWeb::CaseInsensitiveMultimap right;
  right.emplace("Authorization", create_auth_header("testuser", "testpass"));
  const auto response = client->request("GET", "/auth-test", "", right);

  ASSERT_EQ(response->status_code, "429 Too Many Requests");
  const auto retry_after = response->header.find("Retry-After");
  ASSERT_NE(retry_after, response->header.end());
  const auto seconds = std::stoi(retry_after->second);
  EXPECT_GT(seconds, 0);
  EXPECT_LE(seconds, 15 * 60);
  EXPECT_EQ(response->header.find("WWW-Authenticate"), response->header.end());
  EXPECT_EQ(webui_auth::password_evaluations_for_testing(), evaluations);
  EXPECT_NE(response->content.string().find("Too many failed login attempts"), std::string::npos);
}

// Test: covers can no longer be downloaded from a URL (no outbound connections)
TEST_F(ConfigHttpTest, UploadCoverRejectsUrlDownloads) {
  const nlohmann::json body {{"key", "igdb_1234"}, {"url", "https://images.igdb.com/igdb/image/upload/t_cover_big_2x/abc.png"}};
  const auto response = client->request("POST", "/api/covers/upload", body.dump(), authenticated_json_headers());

  ASSERT_EQ(response->status_code, "400 Bad Request");
  EXPECT_NE(response->content.string().find("not supported"), std::string::npos);
  EXPECT_FALSE(std::filesystem::exists(platf::appdata() / "covers" / "igdb_1234.png"));
}

// Test: only PNG data is accepted
TEST_F(ConfigHttpTest, UploadCoverRejectsNonImageData) {
  for (const std::string &data : {std::string {"GIF89a....."}, std::string {"<svg onload=alert(1)>"}, std::string {"\xff\xd8\xff\xe0jpeg", 8}, std::string {}}) {
    const nlohmann::json body {{"key", "not_an_image"}, {"data", SimpleWeb::Crypto::Base64::encode(data)}};
    const auto response = client->request("POST", "/api/covers/upload", body.dump(), authenticated_json_headers());
    EXPECT_EQ(response->status_code, "400 Bad Request") << data;
  }
  const nlohmann::json invalid_base64 {{"key", "not_an_image"}, {"data", "%%%"}};
  EXPECT_EQ(client->request("POST", "/api/covers/upload", invalid_base64.dump(), authenticated_json_headers())->status_code, "400 Bad Request");
  EXPECT_FALSE(std::filesystem::exists(platf::appdata() / "covers" / "not_an_image.png"));
}

// Test: cover keys cannot escape the covers directory
TEST_F(ConfigHttpTest, UploadCoverRejectsUnsafeKeys) {
  const std::string png {"\x89PNG\r\n\x1a\n0000", 12};
  for (const auto &key : std::initializer_list<std::string> {"../escape", "a/b", "", std::string(65, 'a'), "name.png", "a b"}) {
    const nlohmann::json body {{"key", key}, {"data", SimpleWeb::Crypto::Base64::encode(png)}};
    const auto response = client->request("POST", "/api/covers/upload", body.dump(), authenticated_json_headers());
    EXPECT_EQ(response->status_code, "400 Bad Request") << key;
  }
}

// Test: a valid PNG upload is stored, up to the largest size that fits the request limit
TEST_F(ConfigHttpTest, UploadCoverStoresPngUpToTheSizeLimit) {
  std::string largest(confighttp::COVER_MAX_SIZE, 'x');
  largest.replace(0, 8, std::string {"\x89PNG\r\n\x1a\n", 8});
  for (const auto &[key, data] : {std::pair {"test_cover_small", std::string {"\x89PNG\r\n\x1a\nrest-of-png", 19}}, std::pair {"test_cover_largest", largest}}) {
    const auto path = platf::appdata() / "covers" / (std::string {key} + ".png");
    std::filesystem::remove(path);
    const nlohmann::json body {{"key", key}, {"data", SimpleWeb::Crypto::Base64::encode(data)}};
    ASSERT_LE(body.dump().size(), confighttp::MAX_REQUEST_SIZE);
    const auto response = client->request("POST", "/api/covers/upload", body.dump(), authenticated_json_headers());

    ASSERT_EQ(response->status_code, "200 OK") << key << ": " << response->content.string().substr(0, 200);
    ASSERT_TRUE(std::filesystem::exists(path));
    std::ifstream stored {path, std::ios::binary};
    const std::string contents {std::istreambuf_iterator<char> {stored}, std::istreambuf_iterator<char> {}};
    EXPECT_EQ(contents, data);
    stored.close();
    std::filesystem::remove(path);
  }
}

// Test: cover uploads are CSRF protected
TEST_F(ConfigHttpTest, UploadCoverRequiresCsrfProtection) {
  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Content-Type", "application/json");
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  headers.emplace("Origin", "https://example.invalid");
  const nlohmann::json body {{"key", "csrf_cover"}, {"data", SimpleWeb::Crypto::Base64::encode(std::string {"\x89PNG\r\n\x1a\n", 8})}};
  const auto response = client->request("POST", "/api/covers/upload", body.dump(), headers);
  EXPECT_EQ(response->status_code, "400 Bad Request");
  EXPECT_FALSE(std::filesystem::exists(platf::appdata() / "covers" / "csrf_cover.png"));
}

// Test: the decoded image size limit is enforced independently of the request limit
TEST(ConfigHttpCoverValidationTest, RejectsOversizedAndUnknownImages) {
  std::string error;
  EXPECT_LE(confighttp::COVER_MAX_SIZE, 4u * 1024 * 1024);
  std::string oversized(confighttp::COVER_MAX_SIZE + 1, '\0');
  oversized.replace(0, 8, std::string {"\x89PNG\r\n\x1a\n", 8});
  EXPECT_FALSE(confighttp::validate_cover_image(oversized, error));
  EXPECT_NE(error.find("too large"), std::string::npos);

  std::string largest(confighttp::COVER_MAX_SIZE, '\0');
  largest.replace(0, 8, std::string {"\x89PNG\r\n\x1a\n", 8});
  EXPECT_EQ(confighttp::validate_cover_image(largest, error), ".png");

  EXPECT_FALSE(confighttp::validate_cover_image(std::string {"\xff\xd8\xff\xe0", 4}, error)) << "JPEG covers cannot be displayed";

  EXPECT_FALSE(confighttp::validate_cover_image("BM....", error));
  EXPECT_FALSE(confighttp::validate_cover_image("", error));
  EXPECT_TRUE(confighttp::is_valid_cover_key("igdb_1234-x"));
  EXPECT_FALSE(confighttp::is_valid_cover_key(".."));
}

// Test: the Web UI refuses oversized requests before buffering their body
TEST_F(ConfigHttpTest, OversizedRequestIsRejectedBeforeBuffering) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  const SimpleWeb::CaseInsensitiveMultimap headers = authenticated_json_headers();
  const std::string accepted_body(1024 * 1024, ' ');
  EXPECT_EQ(client->request("POST", "/content-type-test", accepted_body, headers)->status_code, "200 OK");

  boost::asio::io_context io;
  boost::asio::ssl::context context {boost::asio::ssl::context::tls_client};
  context.set_verify_mode(boost::asio::ssl::verify_none);
  boost::asio::ssl::stream<boost::asio::ip::tcp::socket> stream {io, context};
  boost::asio::ip::tcp::resolver resolver {io};
  boost::asio::connect(stream.lowest_layer(), resolver.resolve("localhost", std::to_string(port)));
  stream.handshake(boost::asio::ssl::stream_base::client);

  const auto request = std::format(
    "POST /api/covers/upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
    confighttp::MAX_REQUEST_SIZE + 1
  );
  boost::asio::write(stream, boost::asio::buffer(request));

  // Only the headers were sent: the server must drop the connection instead of waiting for the body.
  std::array<char, 1> byte {};
  boost::system::error_code ec;
  const auto read = stream.read_some(boost::asio::buffer(byte), ec);
  EXPECT_EQ(read, 0);
  EXPECT_TRUE(ec);
}

// Test: the strict CSP forbids everything the Web UI does not need
TEST(ConfigHttpCspTest, PolicyIsStrict) {
  const std::string_view csp = confighttp::WEB_UI_CSP;
  for (const auto *directive : {
         "default-src 'self'",
         "connect-src 'self'",
         "img-src 'self' data: blob:",
         "style-src 'self' 'unsafe-inline'",
         "script-src 'self'",
         "font-src 'self'",
         "object-src 'none'",
         "base-uri 'self'",
         "form-action 'self'",
         "frame-ancestors 'none'",
       }) {
    EXPECT_NE(csp.find(directive), std::string_view::npos) << directive;
  }
  EXPECT_EQ(csp.find("unsafe-eval"), std::string_view::npos);
  EXPECT_EQ(csp.find("script-src 'self' 'unsafe-inline'"), std::string_view::npos);
  EXPECT_EQ(csp.find("http"), std::string_view::npos);
  EXPECT_EQ(csp.find('*'), std::string_view::npos);
}

// Test: every kind of Web UI response carries the CSP
TEST_F(ConfigHttpTest, EveryResponseCarriesTheContentSecurityPolicy) {
  SimpleWeb::CaseInsensitiveMultimap auth;
  auth.emplace("Authorization", create_auth_header("testuser", "testpass"));
  SimpleWeb::CaseInsensitiveMultimap wrong;
  wrong.emplace("Authorization", create_auth_header("testuser", "nope"));

  const std::vector<std::pair<std::string, std::shared_ptr<SimpleWeb::Client<SimpleWeb::HTTPS>::Response>>> responses {
    {"page", client->request("GET", "/page-test", "", auth)},
    {"spa fallback", client->request("GET", "/some/route", "", auth)},
    {"json", client->request("GET", "/json-test")},
    {"unauthorized", client->request("GET", "/auth-test")},
    {"wrong password", client->request("GET", "/auth-test", "", wrong)},
    {"not found", client->request("GET", "/api/unknown")},
    {"bad request", client->request("GET", "/badrequest-test")},
    {"redirect", client->request("GET", "/redirect-test")},
  };
  for (const auto &[name, response] : responses) {
    const auto csp = response->header.find("Content-Security-Policy");
    ASSERT_NE(csp, response->header.end()) << name;
    EXPECT_EQ(csp->second, confighttp::WEB_UI_CSP) << name;
  }

  const auto login = client->request("GET", "/auth-test", "", auth);
  const auto set_cookie = login->header.find("Set-Cookie");
  ASSERT_NE(set_cookie, login->header.end());
  SimpleWeb::CaseInsensitiveMultimap session = auth;
  session.emplace("Cookie", set_cookie->second.substr(0, set_cookie->second.find(';')));

  for (int i = 0; i < 5; ++i) {
    client->request("GET", "/auth-test", "", wrong);
  }
  // The admin's session cookie keeps working during a lockout; a bare header is refused, even
  // the one verified before (cached).
  EXPECT_EQ(client->request("GET", "/auth-test", "", session)->status_code, "200 OK");
  const auto locked = client->request("GET", "/auth-test", "", auth);
  ASSERT_EQ(locked->status_code, "429 Too Many Requests");
  const auto locked_csp = locked->header.find("Content-Security-Policy");
  ASSERT_NE(locked_csp, locked->header.end());
  EXPECT_EQ(locked_csp->second, confighttp::WEB_UI_CSP);
}

namespace {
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

  /**
   * @brief Open sockets from loopback aliases, each stalling its TLS handshake after a record header.
   *
   * @param io I/O context.
   * @param port Server port.
   * @param aliases Source addresses used in turn.
   * @param count Sockets to open.
   * @param pause Pause after each socket, so the server sees it before the next.
   * @return The open sockets.
   */
  std::vector<std::unique_ptr<boost::asio::ip::tcp::socket>> stall_handshakes(boost::asio::io_context &io, const unsigned short port, const std::vector<std::string> &aliases, const int count, const std::chrono::milliseconds pause) {
    std::vector<std::unique_ptr<boost::asio::ip::tcp::socket>> stalled;
    auto next_tick = std::chrono::steady_clock::now();
    for (int i = 0; i < count; ++i) {
      auto socket = std::make_unique<boost::asio::ip::tcp::socket>(io);
      boost::system::error_code ec;
      socket->open(boost::asio::ip::tcp::v4(), ec);
      socket->bind({boost::asio::ip::make_address(aliases[i % aliases.size()]), 0}, ec);
      socket->connect({boost::asio::ip::make_address("127.0.0.1"), port}, ec);
      if (!ec) {
        boost::asio::write(*socket, boost::asio::buffer(std::string_view {"\x16\x03\x01", 3}), ec);
        stalled.push_back(std::move(socket));
      }
      next_tick += pause;
      if (std::chrono::steady_clock::now() < next_tick) {
        std::this_thread::sleep_until(next_tick);
      }
    }
    return stalled;
  }

  /**
   * @brief Web UI server whose loopback aliases stand in for separate LAN hosts (small pool).
   */
  class ConfigHttpMultiHostTest: public ConfigHttpTest {
  protected:
    void customize_server() override {
      http::connection_admission_t::install(*server, http::admission_limits_t {.pre_auth = 16, .pre_auth_per_source = 4, .loopback_is_one_source = false}, false);
      // A handler that keeps running (protected while it runs) and a large response that a
      // peer can leave unread (its write is never protected).
      server->resource["^/slow-handler-test$"]["GET"] = [](const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response, const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &) {
        std::this_thread::sleep_for(std::chrono::seconds {5});
        response->write("slow");
      };
      server->resource["^/large-test$"]["GET"] = [](const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response> &response, const std::shared_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request> &) {
        response->write(std::string(8 * 1024 * 1024, 'x'));
      };
    }
  };
}  // namespace

// Test: stalled TLS handshakes from every loopback alias (one source) never lock the admin out:
// a handshake is not a request in flight, so it is displaced like a silent socket.
TEST_F(ConfigHttpTest, StalledHandshakesFromLoopbackAliasesDoNotLockOutTheWebUi) {
  if (!loopback_aliases_available(5)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  boost::asio::io_context io;
  const auto stalled = stall_handshakes(io, port, {"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"}, 40, std::chrono::milliseconds {3});
  ASSERT_EQ(stalled.size(), 40u);
  // Let every accept callback run, so the newest socket of the shared loopback source is the admin's.
  std::this_thread::sleep_for(std::chrono::milliseconds {300});

  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  SimpleWeb::Client<SimpleWeb::HTTPS> admin {std::format("127.0.0.1:{}", port), false};
  admin.config.timeout = 10;
  const auto started = std::chrono::steady_clock::now();
  EXPECT_EQ(admin.request("GET", "/auth-test", "", auth_headers)->status_code, "200 OK");
  EXPECT_EQ(admin.request("GET", "/auth-test", "", auth_headers)->status_code, "200 OK");
  EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds {2}) << "admitted at once, not after the handshake deadline";
}

// Test: a continuous stalled-handshake flood from eight addresses (more than twice the pool)
// never refuses the admin's connections.
TEST_F(ConfigHttpMultiHostTest, StalledHandshakeFloodFromManyAliasesNeverRefusesTheAdmin) {
  if (!loopback_aliases_available(9)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  std::atomic_size_t opened {0};
  std::jthread flood {[this, &opened](const std::stop_token &token) {
    boost::asio::io_context io;
    std::vector<std::string> aliases;
    for (int i = 2; i < 10; ++i) {
      aliases.push_back(std::format("127.0.0.{}", i));
    }
    std::vector<std::unique_ptr<boost::asio::ip::tcp::socket>> held;
    while (!token.stop_requested()) {
      auto batch = stall_handshakes(io, port, aliases, 16, std::chrono::milliseconds {2});
      opened += batch.size();
      for (auto &socket : batch) {
        held.push_back(std::move(socket));
      }
      if (held.size() > 400) {
        boost::system::error_code ignored;
        for (std::size_t idx = 0; idx < 200; ++idx) {
          held[idx]->set_option(boost::asio::socket_base::linger(true, 0), ignored);
          held[idx]->close(ignored);
        }
        held.erase(held.begin(), held.begin() + 200);
      }
    }
  }};
  std::this_thread::sleep_for(std::chrono::milliseconds {500});

  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  for (int round = 0; round < 5; ++round) {
    SimpleWeb::Client<SimpleWeb::HTTPS> admin {std::format("127.0.0.1:{}", port), false};
    admin.config.timeout = 10;
    std::string status;
    try {
      status = admin.request("GET", "/auth-test", "", auth_headers)->status_code;
    } catch (const std::exception &e) {
      status = e.what();
    }
    EXPECT_EQ(status, "200 OK") << "round " << round;
    std::this_thread::sleep_for(std::chrono::milliseconds {200});
  }
  flood.request_stop();
  flood.join();
  EXPECT_GT(opened.load(), 200u);
}

namespace {
  /**
   * @brief A TLS client from a given source address that sends one request and never reads the response.
   */
  class unread_request_t {
  public:
    /**
     * @brief Connect from `source`, finish the handshake and send `target`.
     *
     * @param port Server port.
     * @param source Source address.
     * @param target Request target.
     */
    unread_request_t(const unsigned short port, const std::string &source, const std::string &target):
        context_ {boost::asio::ssl::context::tls_client},
        stream_ {io_, context_} {
      context_.set_verify_mode(boost::asio::ssl::verify_none);
      auto &socket = stream_.lowest_layer();
      boost::system::error_code ec;
      socket.open(boost::asio::ip::tcp::v4(), ec);
      socket.bind({boost::asio::ip::make_address(source), 0}, ec);
      socket.set_option(boost::asio::socket_base::receive_buffer_size(4096), ec);
      socket.connect({boost::asio::ip::make_address("127.0.0.1"), port}, ec);
      if (!ec) {
        stream_.handshake(boost::asio::ssl::stream_base::client, ec);
      }
      if (!ec) {
        boost::asio::write(stream_, boost::asio::buffer(std::format("GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n", target)), ec);
      }
      ok = !ec;
    }

    bool ok = false;  ///< Connected, handshaken and sent.

  private:
    boost::asio::io_context io_;  ///< I/O context.
    boost::asio::ssl::context context_;  ///< TLS context.
    boost::asio::ssl::stream<boost::asio::ip::tcp::socket> stream_;  ///< TLS stream (never read).
  };
}  // namespace

// Test: four addresses fill the pool with running handlers and unread large responses while a
// fifth connects and closes in a loop; the admin still gets through every time.
TEST_F(ConfigHttpMultiHostTest, SlowReadAndSlowHandlerFloodNeverLocksOutTheAdmin) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  if (!loopback_aliases_available(6)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  std::vector<std::unique_ptr<unread_request_t>> held;
  for (int host = 0; host < 4; ++host) {
    const auto source = std::format("127.0.0.{}", host + 2);
    for (const auto *target : {"/slow-handler-test", "/slow-handler-test", "/large-test", "/large-test"}) {
      held.push_back(std::make_unique<unread_request_t>(port, source, target));
      ASSERT_TRUE(held.back()->ok) << source << target;
    }
  }
  std::atomic_size_t connects {0};
  std::jthread loop {[this, &connects](const std::stop_token &token) {
    boost::asio::io_context io;
    auto next_tick = std::chrono::steady_clock::now();
    while (!token.stop_requested()) {
      boost::asio::ip::tcp::socket socket {io};
      boost::system::error_code ec;
      socket.open(boost::asio::ip::tcp::v4(), ec);
      socket.bind({boost::asio::ip::make_address("127.0.0.6"), 0}, ec);
      socket.connect({boost::asio::ip::make_address("127.0.0.1"), port}, ec);
      connects += !ec;
      // Reset instead of a normal close, so the loop never runs out of ports in TIME_WAIT, and
      // let the server drop the socket before the next one: the loop's own source stays empty.
      socket.set_option(boost::asio::socket_base::linger(true, 0), ec);
      socket.close(ec);
      next_tick += std::chrono::milliseconds {1};
      if (std::chrono::steady_clock::now() < next_tick) {
        std::this_thread::sleep_until(next_tick);
      }
    }
  }};
  std::this_thread::sleep_for(std::chrono::milliseconds {200});

  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  for (int round = 0; round < 8; ++round) {
    SimpleWeb::Client<SimpleWeb::HTTPS> admin {std::format("127.0.0.1:{}", port), false};
    admin.config.timeout = 5;
    std::string status;
    try {
      status = admin.request("GET", "/auth-test", "", auth_headers)->status_code;
    } catch (const std::exception &e) {
      status = e.what();
    }
    EXPECT_EQ(status, "200 OK") << "round " << round;
  }
  EXPECT_GT(connects.load(), 50u) << "the connect loop kept running";
}

// Test: Web UI bind address is strictly loopback in pc mode and uses configured bind in lan/wan mode
TEST(ConfigHttpBindAddressTest, RestrictsPcModeToLoopbackAndAllowsLanMode) {
  const std::string saved_bind_address = config::sunshine.bind_address;
  const auto restore = util::fail_guard([&]() {
    config::sunshine.bind_address = saved_bind_address;
  });

  config::sunshine.bind_address.clear();
  EXPECT_EQ(confighttp::resolve_bind_address(net::IPV4, "pc"), "127.0.0.1");
  EXPECT_EQ(confighttp::resolve_bind_address(net::BOTH, "pc"), "::1");
  EXPECT_EQ(confighttp::resolve_bind_address(net::IPV4, "lan"), "0.0.0.0");
  EXPECT_EQ(confighttp::resolve_bind_address(net::BOTH, "lan"), "::");

  config::sunshine.bind_address = "192.168.1.50";
  EXPECT_EQ(confighttp::resolve_bind_address(net::BOTH, "pc"), "127.0.0.1");
  EXPECT_EQ(confighttp::resolve_bind_address(net::BOTH, "lan"), "192.168.1.50");
}

// Test: /api/clients/unpair and /api/clients/unpair-all revoke clients and enforce CSRF
TEST_F(ConfigHttpTest, UnpairAndUnpairAllRevokePairedClients) {
  const auto saved_state_file = config::nvhttp.file_state;
  const auto saved_fresh_state = config::sunshine.flags[config::flag::FRESH_STATE];
  const auto state_file = test_web_dir / "unpair_clients_state.json";
  std::filesystem::remove(state_file);
  config::nvhttp.file_state = state_file.string();
  config::sunshine.flags[config::flag::FRESH_STATE] = false;
  nvhttp::test_support::reset_client_state();
  const auto restore = util::fail_guard([&]() {
    nvhttp::test_support::reset_client_state();
    std::error_code ec;
    std::filesystem::remove(state_file, ec);
    config::nvhttp.file_state = saved_state_file;
    config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh_state;
  });

  const auto creds1 = crypto::gen_creds("Unpair Client One", 2048);
  const auto creds2 = crypto::gen_creds("Unpair Client Two", 2048);
  const auto uuid1 = nvhttp::test_support::add_client("one", creds1.x509, true);
  const auto uuid2 = nvhttp::test_support::add_client("two", creds2.x509, true);
  ASSERT_FALSE(uuid1.empty());
  ASSERT_FALSE(uuid2.empty());
  ASSERT_EQ(nvhttp::get_all_clients().size(), 2U);

  // Missing CSRF token must not unpair the client.
  SimpleWeb::CaseInsensitiveMultimap missing_csrf;
  missing_csrf.emplace("Authorization", create_auth_header("testuser", "testpass"));
  missing_csrf.emplace("Content-Type", "application/json");
  missing_csrf.emplace("Origin", std::format("https://localhost:{}", port));
  const auto csrf_blocked = client->request("POST", "/api/clients/unpair", nlohmann::json {{"uuid", uuid1}}.dump(), missing_csrf);
  ASSERT_EQ(csrf_blocked->status_code, "400 Bad Request");
  EXPECT_TRUE(csrf_blocked->content.string().contains("Missing CSRF token"));
  EXPECT_EQ(nvhttp::get_all_clients().size(), 2U);

  const auto unpair_one = client->request("POST", "/api/clients/unpair", nlohmann::json {{"uuid", uuid1}}.dump(), authenticated_json_headers());
  ASSERT_EQ(unpair_one->status_code, "200 OK");
  EXPECT_TRUE(nlohmann::json::parse(unpair_one->content.string()).at("status").get<bool>());
  EXPECT_TRUE(nvhttp::get_cert_by_uuid(uuid1).empty());
  ASSERT_EQ(nvhttp::get_all_clients().size(), 1U);
  EXPECT_FALSE(nvhttp::get_cert_by_uuid(uuid2).empty());

  const auto unpair_all = client->request("POST", "/api/clients/unpair-all", "{}", authenticated_json_headers());
  ASSERT_EQ(unpair_all->status_code, "200 OK");
  EXPECT_TRUE(nlohmann::json::parse(unpair_all->content.string()).at("status").get<bool>());
  EXPECT_TRUE(nvhttp::get_all_clients().empty());
}

// Test: Web UI HTTPS server rejects smuggling, non-canonical framing, and >64 KiB headers
TEST_F(ConfigHttpTest, HardeningRejectsSmugglingNonCanonicalHeadsAndOversizedHeaders) {
  SDS_SKIP_WITHOUT_PQ_TLS_CLIENT();
  auto send_and_expect_drop = [this](const std::string &raw_request) {
    boost::asio::io_context io;
    boost::asio::ssl::context context {boost::asio::ssl::context::tls_client};
    context.set_verify_mode(boost::asio::ssl::verify_none);
    boost::asio::ssl::stream<boost::asio::ip::tcp::socket> stream {io, context};
    boost::asio::ip::tcp::resolver resolver {io};
    boost::asio::connect(stream.lowest_layer(), resolver.resolve("localhost", std::to_string(port)));
    stream.handshake(boost::asio::ssl::stream_base::client);

    boost::system::error_code write_ec;
    boost::asio::write(stream, boost::asio::buffer(raw_request), write_ec);

    std::array<char, 1> byte {};
    boost::system::error_code read_ec;
    const auto read = stream.read_some(boost::asio::buffer(byte), read_ec);
    EXPECT_EQ(read, 0U) << raw_request.substr(0, 64);
    EXPECT_TRUE(read_ec) << raw_request.substr(0, 64);
  };

  send_and_expect_drop("POST /api/clients/unpair HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
  send_and_expect_drop("GET /json-test HTTP/1.1\nHost: localhost\r\n\r\n");
  send_and_expect_drop("GET /json-test HTTP/1.1\r\nHost: localhost\nX-Test: 1\r\n\r\n");
  send_and_expect_drop("GET /json-test HTTP/1.1\r\nHost: localhost\r\n folded\r\n\r\n");
  send_and_expect_drop("GET /json-test HTTP/1.1\r\nBadHeader\r\n\r\n");
  send_and_expect_drop("GET /json-test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na");
  send_and_expect_drop("GET /json-test HTTP/1.1\r\nX-Pad: " + std::string(65 * 1024, 'a'));
}

// Test: Web UI writers wait for the host-state lock that GameStream handlers hold, but only after
// authentication and CSRF checks, and readers never wait for it.
TEST_F(ConfigHttpTest, StateChangingHandlersRunUnderTheHostStateLockAfterAuthentication) {
  const auto headers = authenticated_json_headers();

  struct writer_t {
    const char *method;  ///< HTTP method.
    const char *path;  ///< Route.
    const char *body;  ///< Request body (harmless or invalid on purpose).
  };

  const std::array writers {
    writer_t {"POST", "/api/clients/unpair", R"({"uuid":"00000000-0000-0000-0000-000000000000"})"},
    writer_t {"POST", "/api/clients/permissions", "{}"},
    writer_t {"POST", "/api/password", "{}"},
    writer_t {"DELETE", "/pairing-test", R"({"pairing_id":"0123456789abcdef0123456789abcdef"})"},
    writer_t {"POST", "/portal-token-reset-test", ""},
  };
  std::vector<std::future<std::string>> pending;
  {
    const auto host_state = http::lock_host_state();
    for (const auto &writer : writers) {
      pending.push_back(std::async(std::launch::async, [this, writer, headers]() {
        SimpleWeb::Client<SimpleWeb::HTTPS> writer_client {std::format("localhost:{}", port), false};
        writer_client.config.timeout = 10;
        return writer_client.request(writer.method, writer.path, writer.body, headers)->status_code;
      }));
    }

    // Authentication happens before the lock (no password check runs under it) ...
    SimpleWeb::CaseInsensitiveMultimap json_only;
    json_only.emplace("Content-Type", "application/json");
    EXPECT_EQ(client->request("POST", "/api/clients/unpair", "{}", json_only)->status_code, "401 Unauthorized");
    // ... and readers never take it.
    SimpleWeb::CaseInsensitiveMultimap auth_headers;
    auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
    EXPECT_EQ(client->request("GET", "/pairing-test", "", auth_headers)->status_code, "200 OK");

    for (auto &writer : pending) {
      EXPECT_EQ(writer.wait_for(std::chrono::milliseconds {300}), std::future_status::timeout) << "a writer ran while the host state was locked";
    }
  }
  for (auto &writer : pending) {
    ASSERT_EQ(writer.wait_for(std::chrono::seconds {10}), std::future_status::ready);
    EXPECT_FALSE(writer.get().empty());
  }
}

// Test: silent sockets from every loopback alias share one source's slots (any local user can bind
// all of 127.0.0.0/8), so the admin still gets in at once, and a login moves the connection to the
// authenticated budget.
TEST_F(ConfigHttpTest, SilentSocketsFromOnePeerDoNotLockOutTheWebUi) {
  if (!loopback_aliases_available(5)) {
    GTEST_SKIP() << "127.0.0.2 loopback alias unavailable on this host";
  }
  boost::asio::io_context io;
  std::vector<std::unique_ptr<boost::asio::ip::tcp::socket>> silent;
  for (const auto *alias : {"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"}) {
    for (int i = 0; i < 20; ++i) {
      auto socket = std::make_unique<boost::asio::ip::tcp::socket>(io);
      boost::system::error_code ec;
      socket->open(boost::asio::ip::tcp::v4(), ec);
      socket->bind({boost::asio::ip::make_address(alias), 0}, ec);
      socket->connect({boost::asio::ip::make_address("127.0.0.1"), port}, ec);
      ASSERT_FALSE(ec) << ec.message();
      silent.push_back(std::move(socket));
    }
  }
  // The admin is a loopback client too: let every silent socket's accept callback run first, so
  // the newest socket of the shared loopback source is the admin's.
  std::this_thread::sleep_for(std::chrono::milliseconds {500});

  // The admin gets in at once instead of waiting for the silent sockets to time out.
  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));
  SimpleWeb::Client<SimpleWeb::HTTPS> admin {std::format("127.0.0.1:{}", port), false};
  admin.config.timeout = 10;
  const auto started = std::chrono::steady_clock::now();
  EXPECT_EQ(admin.request("GET", "/auth-test", "", auth_headers)->status_code, "200 OK");
  EXPECT_EQ(admin.request("GET", "/auth-test", "", auth_headers)->status_code, "200 OK");
  EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds {2});
}

TEST_F(ConfigHttpTest, CSRFTokenGenerationFailureReturns500WithSecurityHeaders) {
  const auto restore = util::fail_guard([]() {
    confighttp::reset_csrf_token_generator_for_testing();
  });
  confighttp::set_csrf_token_generator_for_testing([](const std::string &) -> std::optional<std::string> {
    return std::nullopt;
  });

  SimpleWeb::CaseInsensitiveMultimap headers;
  headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  const auto response = client->request("GET", "/csrf-token-test", "", headers);
  ASSERT_EQ(response->status_code, "500 Internal Server Error");

  const auto content_type = response->header.find("Content-Type");
  ASSERT_NE(content_type, response->header.end());
  EXPECT_EQ(content_type->second, "application/json");

  const auto xfo = response->header.find("X-Frame-Options");
  ASSERT_NE(xfo, response->header.end());
  EXPECT_EQ(xfo->second, "DENY");

  const auto csp = response->header.find("Content-Security-Policy");
  ASSERT_NE(csp, response->header.end());
  EXPECT_EQ(csp->second, confighttp::WEB_UI_CSP);

  const auto json_body = nlohmann::json::parse(response->content.string());
  EXPECT_EQ(json_body.at("status_code").get<int>(), 500);
  EXPECT_FALSE(json_body.at("status").get<bool>());
  EXPECT_EQ(json_body.at("error").get<std::string>(), "Internal Server Error");
}

// Test: /api/clients/list reports cnsa2_required and per-client cnsa2_compliant flags
TEST_F(ConfigHttpTest, ClientsListReportsCnsa2RequiredAndClientCompliance) {
  const auto saved_state_file = config::nvhttp.file_state;
  const auto saved_fresh_state = config::sunshine.flags[config::flag::FRESH_STATE];
  const auto saved_require_cnsa2 = config::nvhttp.require_cnsa2;
  const auto state_file = test_web_dir / "clients_list_cnsa2_state.json";
  std::filesystem::remove(state_file);
  config::nvhttp.file_state = state_file.string();
  config::sunshine.flags[config::flag::FRESH_STATE] = false;
  nvhttp::test_support::reset_client_state();
  const auto restore = util::fail_guard([&]() {
    nvhttp::test_support::reset_client_state();
    std::error_code ec;
    std::filesystem::remove(state_file, ec);
    config::nvhttp.file_state = saved_state_file;
    config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh_state;
    config::nvhttp.require_cnsa2 = saved_require_cnsa2;
  });

  const auto rsa_creds = crypto::gen_creds("List RSA Client", 2048);
  const auto p384_creds = crypto::gen_cnsa2_tls_creds("List P384 Client");
  const auto rsa_uuid = nvhttp::test_support::add_client("legacy", rsa_creds.x509, true);
  const auto p384_uuid = nvhttp::test_support::add_client("modern", p384_creds.x509, true);
  ASSERT_FALSE(rsa_uuid.empty());
  ASSERT_FALSE(p384_uuid.empty());

  SimpleWeb::CaseInsensitiveMultimap auth_headers;
  auth_headers.emplace("Authorization", create_auth_header("testuser", "testpass"));

  for (const bool required : {true, false}) {
    config::nvhttp.require_cnsa2 = required;
    const auto response = client->request("GET", "/api/clients/list", "", auth_headers);
    ASSERT_EQ(response->status_code, "200 OK");
    const auto body = nlohmann::json::parse(response->content.string());
    EXPECT_TRUE(body.at("status").get<bool>());
    EXPECT_EQ(body.at("cnsa2_required").get<bool>(), required);
    const auto &named_certs = body.at("named_certs");
    ASSERT_EQ(named_certs.size(), 2U);

    const auto rsa_it = std::ranges::find_if(named_certs, [&](const auto &entry) {
      return entry.at("uuid") == rsa_uuid;
    });
    const auto p384_it = std::ranges::find_if(named_certs, [&](const auto &entry) {
      return entry.at("uuid") == p384_uuid;
    });
    ASSERT_NE(rsa_it, named_certs.end());
    ASSERT_NE(p384_it, named_certs.end());
    EXPECT_FALSE(rsa_it->at("cnsa2_compliant").get<bool>());
    EXPECT_TRUE(p384_it->at("cnsa2_compliant").get<bool>());
  }
}
