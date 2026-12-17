/**
 * @file src/confighttp.h
 * @brief Declarations for the Web UI Config HTTP server.
 */
#pragma once

// standard includes
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

// lib includes
#include <libvirtualhid/license.hpp>
#include <nlohmann/json.hpp>
#include <Simple-Web-Server/server_https.hpp>

// local includes
#include "network.h"
#include "thread_safe.h"

namespace confighttp {
  constexpr auto PORT_HTTPS = 1;  ///< GameStream port offset for port https.

  /**
   * @brief Content-Security-Policy sent with every Web UI response.
   * @details Only same-origin scripts, styles, fonts, images and requests; no plugins, framing,
   *          cross-origin base URIs or cross-origin form posts. Inline styles stay allowed for
   *          Bootstrap and Vue style bindings. `base-uri 'self'` (not `'none'`) keeps the Web UI's
   *          own `<base href="/">` working, which relative API URLs rely on.
   */
  constexpr auto WEB_UI_CSP =
    "default-src 'self'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

  /**
   * @brief Maximum request size (headers and body) accepted by the Web UI server.
   * @details Larger requests are rejected before their body is buffered.
   */
  constexpr std::size_t MAX_REQUEST_SIZE = 4 * 1024 * 1024;

  /**
   * @brief Maximum size of an uploaded cover image after base64 decoding.
   * @details The image travels base64-encoded (4/3 larger) inside a JSON body, so this is the largest
   *          image whose upload still fits in @ref MAX_REQUEST_SIZE with 64 KiB to spare (about 2.95 MiB).
   */
  constexpr std::size_t COVER_MAX_SIZE = (MAX_REQUEST_SIZE - 64 * 1024) / 4 * 3;

  // Type aliases for HTTPS server components
  using https_server_t = SimpleWeb::Server<SimpleWeb::HTTPS>;
  using resp_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Response>;
  using req_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTPS>::Request>;

  // Main server start function
  void start();

  void print_req(const req_https_t &request);
  void send_response(const resp_https_t &response, const nlohmann::json &output_tree);
  void send_unauthorized(const resp_https_t &response, const req_https_t &request);
  void send_redirect(const resp_https_t &response, const req_https_t &request, const char *path);
  void send_too_many_requests(const resp_https_t &response, const req_https_t &request, std::chrono::seconds retry_after);
  bool authenticate(const resp_https_t &response, const req_https_t &request);
  void not_found(const resp_https_t &response, const std::string &error_message = "Not Found");
  void bad_request(const resp_https_t &response, const std::string &error_message = "Bad Request");

  /**
   * @brief Send a 500 Internal Server Error response.
   *
   * @param response The HTTP response object.
   * @param error_message The error message to include in the response.
   */
  void internal_server_error(const resp_https_t &response, const std::string &error_message = "Internal Server Error");
  /**
   * @brief Check content type.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   * @param contentType Expected HTTP content type.
   * @return True when the request passes validation and processing may continue.
   */
  bool check_content_type(const resp_https_t &response, const req_https_t &request, const std::string_view &contentType);
  /**
   * @brief Validate CSRF token.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   * @param client_id Client identifier used to look up the CSRF token.
   * @return True when the request passes validation and processing may continue.
   */
  bool validate_csrf_token(const resp_https_t &response, const req_https_t &request, const std::string &client_id);
  std::string get_client_id(const req_https_t &request);
  /**
   * @brief Validate an application index and report an invalid index through the response.
   *
   * @param response HTTP response object to populate.
   * @param index Zero-based index of the item being addressed.
   * @return True when the index identifies an existing application.
   */
  bool check_app_index(const resp_https_t &response, int index);
  /**
   * @brief Serve the Web UI single-page application entry document.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   * @param require_auth Whether HTTP authentication is required.
   * @param redirect_if_username Whether configured users should be redirected to the authenticated home route.
   */
  void getPage(const resp_https_t &response, const req_https_t &request, bool require_auth = true, bool redirect_if_username = false);
  /**
   * @brief Serve the SPA entry for browser routes and preserve 404 responses for server-owned route prefixes.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void getFallbackPage(const resp_https_t &response, const req_https_t &request);
  void getAsset(const resp_https_t &response, const req_https_t &request);
  void browseDirectory(const resp_https_t &response, const req_https_t &request);
  void getLocale(const resp_https_t &response, const req_https_t &request);
  void getCSRFToken(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief List authenticated pairing requests awaiting operator approval.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void getPendingPairings(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Cancel an explicitly selected pairing request.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void cancelPairing(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Apply a PIN to an explicitly selected pairing request.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void savePin(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Get the list of paired clients.
   *
   * @param response The HTTP response object.
   * @param request The HTTP request object.
   *
   * @api_examples{/api/clients/list|:| GET|:| null}
   */
  void getClients(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Unpair a single paired client and terminate its active sessions.
   *
   * @param response The HTTP response object.
   * @param request The HTTP request object.
   *
   * @api_examples{/api/clients/unpair|:| POST|:| {"uuid":"<uuid>"}}
   */
  void unpair(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Unpair all paired clients and terminate all active sessions.
   *
   * @param response The HTTP response object.
   * @param request The HTTP request object.
   *
   * @api_examples{/api/clients/unpair-all|:| POST|:| null}
   */
  void unpairAll(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Replace the secure-desktop-stream permissions of a paired client.
   *
   * The body for the POST request should be JSON serialized in the following format:
   * @code{.json}
   * {
   *   "uuid": "<uuid>",
   *   "permissions": ["clipboard_read", "clipboard_write", "file_upload", "file_download", "mic"]
   * }
   * @endcode
   * Unknown permission names are rejected with 400.
   *
   * @param response The HTTP response object.
   * @param request The HTTP request object.
   *
   * @api_examples{/api/clients/permissions|:| POST|:| {"uuid":"<uuid>","permissions":["clipboard_read"]}}
   */
  void updateClientPermissions(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Check whether a detected driver version identifies a development build.
   *
   * Numeric versions beginning with `0.0` and containing at least three
   * components are development builds.
   *
   * @param version Detected driver version.
   * @return True when the version identifies a development build.
   */
  bool is_driver_version_development(std::string_view version);

  /**
   * @brief Check whether a detected driver version satisfies a minimum version.
   *
   * Empty minimum versions accept any detected version. Non-empty minimum versions
   * require a fully numeric dotted version string. Development versions beginning
   * with `0.0` are always accepted.
   *
   * @param version Detected driver version.
   * @param minimum_version Minimum supported driver version, or empty for any version.
   * @return True when the driver version is supported.
   */
  bool is_driver_version_supported(std::string_view version, std::string_view minimum_version);

  /**
   * @brief Build a standard driver status response.
   *
   * @param installed Whether the driver was detected.
   * @param version Detected driver version.
   * @param minimum_version Minimum supported driver version, or empty for any version.
   * @return Driver status JSON object.
   */
  nlohmann::json build_driver_status(bool installed, const std::string &version, std::string_view minimum_version);

  /**
   * @brief Convert a libvirtualhid license result into a Web UI response.
   *
   * @param result License operation result.
   * @return License status JSON object without the submitted license key.
   */
  nlohmann::json build_virtualhid_license_status(const lvh::LicenseResult &result);

  /**
   * @brief Build Virtual HID Broker version and installation status.
   *
   * @return Virtual HID Broker status JSON.
   */
  nlohmann::json get_virtualhid_driver_status();

  /**
   * @brief Build ViGEmBus fallback driver version and installation status.
   *
   * @return ViGEmBus fallback driver status JSON.
   */
  nlohmann::json get_vigembus_driver_status();

  void getVirtualInputStatus(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Return the host's permission statuses to the Web UI.
   *
   * @param response HTTPS response receiving the status JSON.
   * @param request Authenticated HTTPS request.
   */
  void getPermissions(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Initiate a native permission request from the Web UI.
   *
   * @param response HTTPS response receiving the request result.
   * @param request Authenticated, CSRF protected request.
   */
  void requestPermission(const resp_https_t &response, const req_https_t &request);

  void getVirtualInputLicense(const resp_https_t &response, const req_https_t &request);

  void updateVirtualInputLicense(const resp_https_t &response, const req_https_t &request);

  void resetPortalToken(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Save an application with optional fields normalized before persistence.
   */
  void saveApp(const resp_https_t &response, const req_https_t &request);

  void savePassword(const resp_https_t &response, const req_https_t &request);

  void uploadCover(const resp_https_t &response, const req_https_t &request);

  /**
   * @brief Check that uploaded cover data is a PNG image within the size limit.
   * @details Only PNG is accepted because cover images are served and validated as PNG elsewhere
   *          (`proc::validate_app_image_path`, `getCover`, the GameStream app asset).
   *
   * @param data Decoded image bytes.
   * @param error Receives a user-facing reason when the image is rejected.
   * @return File extension (`.png`) for an accepted image, or no value.
   */
  std::optional<std::string_view> validate_cover_image(std::string_view data, std::string &error);

  /**
   * @brief Check that a cover key is safe to use as a file name.
   *
   * @param key Cover key from the request.
   * @return `true` for 1-64 letters, digits, `_` or `-`.
   */
  bool is_valid_cover_key(std::string_view key);

  /**
   * @brief Apply the Web UI server's request limits.
   *
   * @param server Server to configure.
   */
  void configure_server_limits(https_server_t &server);

  /**
   * @brief Determine the listening bind address for the Web UI HTTPS server.
   *
   * @param address_family Configured Sunshine address family.
   * @param origin_web_ui_allowed Configured `origin_web_ui_allowed` policy (`pc`, `lan`, `wan`).
   * @return Loopback address when restricted to `pc`; otherwise the configured bind address.
   */
  std::string resolve_bind_address(net::af_e address_family, std::string_view origin_web_ui_allowed);

#ifdef SUNSHINE_TESTS
  /**
   * @brief Replace native permission statuses for deterministic HTTP tests.
   *
   * @param permissions JSON array returned by the status endpoint.
   */
  void set_permission_statuses_for_testing(nlohmann::json permissions);

  /**
   * @brief Restore native permission status queries after HTTP tests.
   */
  void reset_permission_statuses_for_testing();

  using virtual_input_license_status_provider_t = std::function<lvh::LicenseResult()>;  ///< Test provider for current libvirtualhid license status.
  using portal_token_path_provider_t = std::function<std::filesystem::path()>;  ///< Test provider for the XDG Portal token path.
  using csrf_token_generator_t = std::function<std::optional<std::string>(const std::string &)>;  ///< Test generator for CSRF tokens.

  /**
   * @brief Replace the virtual-input license status provider for unit tests.
   *
   * @param status_provider Provider returning the license status for the response.
   */
  void set_virtual_input_license_status_provider_for_testing(virtual_input_license_status_provider_t status_provider);

  /**
   * @brief Restore the production virtual-input license status provider after a unit test.
   */
  void reset_virtual_input_license_status_provider_for_testing();

  /**
   * @brief Replace the XDG Portal token path provider for unit tests.
   *
   * @param path_provider Provider returning the token path used by the reset endpoint.
   */
  void set_portal_token_path_provider_for_testing(portal_token_path_provider_t path_provider);

  /**
   * @brief Restore the production XDG Portal token path provider after a unit test.
   */
  void reset_portal_token_path_provider_for_testing();

  /**
   * @brief Exercise request-local sensitive string clearing for unit tests.
   *
   * @param value Mutable sensitive string to overwrite and clear.
   */
  void clear_sensitive_string_for_testing(std::string &value);

  /**
   * @brief Replace the CSRF token generator for unit tests.
   *
   * @param generator Generator returning a token or `std::nullopt` to simulate CSPRNG failure.
   */
  void set_csrf_token_generator_for_testing(csrf_token_generator_t generator);

  /**
   * @brief Restore the production CSRF token generator after a unit test.
   */
  void reset_csrf_token_generator_for_testing();
#endif

  // Browse helper functions (also exposed for unit testing)
  /**
   * @brief Checks whether a directory entry qualifies as an executable file.
   * @param entry The directory entry to check.
   * @param status The cached file status for the entry.
   * @return True if the file should be included in an executable-type listing.
   */
  bool is_browsable_executable(const std::filesystem::directory_entry &entry, const std::filesystem::file_status &status);

  /**
   * @brief Lists, filters, and sorts the entries of a directory for the browse API.
   * @param dir_path The directory to list.
   * @param type_str Filter type: "directory", "executable", "file", or "any".
   * @return Sorted JSON array of entry objects with name/type/path fields.
   */
  nlohmann::json build_browse_entries(const std::filesystem::path &dir_path, const std::string &type_str);

#ifdef _WIN32
  /**
   * @brief Builds a JSON array of available Windows drive letters.
   * @return JSON array of drive-letter entries.
   */
  nlohmann::json get_windows_drives();
#endif
}  // namespace confighttp

// mime types map
/**
 * @brief File-extension to MIME-type mapping used when serving the Web UI.
 */
const std::map<std::string, std::string, std::less<>> mime_types = {
  {"css", "text/css"},
  {"gif", "image/gif"},
  {"htm", "text/html"},
  {"html", "text/html"},
  {"ico", "image/x-icon"},
  {"jpeg", "image/jpeg"},
  {"jpg", "image/jpeg"},
  {"js", "application/javascript"},
  {"json", "application/json"},
  {"png", "image/png"},
  {"svg", "image/svg+xml"},
  {"ttf", "font/ttf"},
  {"txt", "text/plain"},
  {"woff2", "font/woff2"},
  {"xml", "text/xml"},
};
