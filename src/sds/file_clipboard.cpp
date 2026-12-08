/** @file src/sds/file_clipboard.cpp
 *  @brief The bounded native file clipboard bundle and Linux source/destination policy.
 */
#include "file_clipboard.h"

#include <algorithm>
#include <array>
#include <openssl/rand.h>
#include <utility>

#ifdef __linux__
  #include "files.h"
  #include "src/config.h"
  #include "src/platform/common.h"

  #include <cerrno>
  #include <cstdlib>
  #include <fcntl.h>
  #include <filesystem>
  #include <glib.h>
  #include <limits>
  #include <mutex>
  #include <openssl/evp.h>
  #include <set>
  #include <sys/stat.h>
  #include <sys/statvfs.h>
  #include <type_traits>
  #include <unistd.h>
  #include <vector>
#endif

namespace sds::file_clipboard {
  namespace {
    constexpr std::uint64_t staging_headroom = 64ull * 1024 * 1024;  ///< Minimum free space kept by every stage.

#ifdef SUNSHINE_TESTS
    /**
     * @brief Simulated free space for tests.
     *
     * @return Override storage.
     */
    std::optional<std::uint64_t> &free_space_override() {
      static std::optional<std::uint64_t> value;
      return value;
    }

    /**
     * @brief Mutex for @ref free_space_override.
     *
     * @return Mutex.
     */
    std::mutex &free_space_override_mutex() {
      static std::mutex mutex;
      return mutex;
    }
#endif

#ifdef __linux__
    /**
     * @brief Apply the test override (if any) to a measured free-space value.
     *
     * @param measured Measured free bytes.
     * @return Free bytes to use.
     */
    std::optional<std::uint64_t> reported_free_space(std::optional<std::uint64_t> measured) {
  #ifdef SUNSHINE_TESTS
      std::lock_guard lock {free_space_override_mutex()};
      if (free_space_override()) {
        return free_space_override();
      }
  #endif
      return measured;
    }
#endif
  }  // namespace

#ifdef SUNSHINE_TESTS
  void set_free_space_override_for_testing(std::optional<std::uint64_t> bytes) {
    std::lock_guard lock {free_space_override_mutex()};
    free_space_override() = bytes;
  }
#endif

  std::uint64_t staging_floor(std::uint64_t min_free_bytes) {
    return std::max(min_free_bytes, staging_headroom);
  }

  /**
   * @brief Counters shared by a staging budget and its reservations.
   */
  struct staging_reservation_t::state_t {
    mutable std::mutex mutex;  ///< Protects the counters.
    std::uint64_t global_max = 0;  ///< Declared bytes across all clients.
    std::uint64_t client_max = 0;  ///< Declared bytes per client.
    std::uint64_t reserved = 0;  ///< Declared bytes held.
    std::uint64_t unwritten = 0;  ///< Held bytes not yet written.
    std::map<std::string, std::uint64_t, std::less<>> clients;  ///< Declared bytes per client (erased at zero).
  };

  staging_reservation_t::~staging_reservation_t() {
    if (!state_) {
      return;
    }
    std::lock_guard lock {state_->mutex};
    state_->reserved -= bytes_;
    state_->unwritten -= unwritten_;
    if (const auto it = state_->clients.find(client_); it != state_->clients.end()) {
      it->second -= bytes_;
      if (it->second == 0) {
        state_->clients.erase(it);
      }
    }
  }

  void staging_reservation_t::written(std::uint64_t bytes) {
    if (!state_) {
      return;
    }
    std::lock_guard lock {state_->mutex};
    const auto done = std::min(bytes, unwritten_);
    unwritten_ -= done;
    state_->unwritten -= done;
  }

  staging_budget_t::staging_budget_t(std::uint64_t global_max, std::uint64_t client_max):
      state_(std::make_shared<staging_reservation_t::state_t>()) {
    state_->global_max = global_max;
    state_->client_max = client_max;
  }

  std::shared_ptr<staging_reservation_t> staging_budget_t::reserve(const std::string &client, std::uint64_t bytes) {
    std::lock_guard lock {state_->mutex};
    const auto it = state_->clients.find(client);
    const auto held = it == state_->clients.end() ? 0 : it->second;
    if (bytes > state_->global_max - state_->reserved || bytes > state_->client_max - held) {
      return nullptr;
    }
    auto reservation = std::make_shared<staging_reservation_t>();
    reservation->state_ = state_;
    reservation->client_ = client;
    reservation->bytes_ = bytes;
    reservation->unwritten_ = bytes;
    state_->reserved += bytes;
    state_->unwritten += bytes;
    state_->clients[client] += bytes;
    return reservation;
  }

  std::uint64_t staging_budget_t::reserved() const {
    std::lock_guard lock {state_->mutex};
    return state_->reserved;
  }

  std::uint64_t staging_budget_t::reserved(const std::string &client) const {
    std::lock_guard lock {state_->mutex};
    const auto it = state_->clients.find(client);
    return it == state_->clients.end() ? 0 : it->second;
  }

  std::uint64_t staging_budget_t::unwritten() const {
    std::lock_guard lock {state_->mutex};
    return state_->unwritten;
  }

  std::optional<std::string> new_epoch() {
    std::array<unsigned char, 16> bytes;
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
      return std::nullopt;
    }
    std::string hex;
    for (auto byte : bytes) {
      hex += "0123456789abcdef"[byte >> 4];
      hex += "0123456789abcdef"[byte & 15];
    }
    return hex;
  }

#ifdef __linux__
  namespace {
    constexpr std::string_view stage_prefix = "sds-file-clipboard-";
    constexpr std::string_view lazy_stage_dir = "sds-clipboard-stage";
    constexpr std::string_view lazy_prefix = "sds-lazy-";
    constexpr std::uint64_t stage_headroom_bytes = staging_headroom;

    bool forbidden_component(std::string_view prev_part, std::string_view part) {
      if (part.empty() || part == "." || part == ".." || part.starts_with(stage_prefix) || part.starts_with(lazy_prefix) || part == lazy_stage_dir) {
        return true;
      }
      if (part == ".ssh" || part == ".gnupg" || part == "Xauthority" || (prev_part == ".config" && (part == "sunshine" || part.ends_with("-sunshine"))) || (part.starts_with("sds-") && (part.ends_with("-sunshine") || part.ends_with("-display") || part.ends_with("-wayland")))) {
        return true;
      }
      return false;
    }

    bool path_is_or_under(std::string_view candidate, const std::filesystem::path &blocked) {
      if (blocked.empty() || !blocked.is_absolute()) {
        return false;
      }
      auto norm = blocked.lexically_normal().string();
      while (norm.size() > 1 && norm.back() == '/') {
        norm.pop_back();
      }
      if (norm == "/") {
        return false;
      }
      return candidate == norm || (candidate.size() > norm.size() && candidate.starts_with(norm) && candidate[norm.size()] == '/');
    }

    bool sensitive_sunshine_dir_name(const std::filesystem::path &dir) {
      const auto name = dir.filename().string();
      return name == "credentials" || name == "sunshine" || (name.starts_with("sds-") && name.ends_with("-sunshine"));
    }

    bool forbidden_sunshine_path(std::string_view absolute_path) {
      const auto norm_candidate = std::filesystem::path(absolute_path).lexically_normal().string();
      auto check_env_sub = [&](const char *var, std::string_view sub) {
        const auto *val = std::getenv(var);
        if (!val || *val != '/') {
          return false;
        }
        return path_is_or_under(norm_candidate, std::filesystem::path(val) / sub);
      };
      if (check_env_sub("CONFIGURATION_DIRECTORY", "sunshine") || check_env_sub("XDG_CONFIG_HOME", "sunshine") || check_env_sub("HOME", ".config/sunshine")) {
        return true;
      }

      std::vector<std::filesystem::path> bases;
      if (const auto *cfg_dir = std::getenv("CONFIGURATION_DIRECTORY"); cfg_dir && *cfg_dir == '/') {
        bases.push_back(std::filesystem::path(cfg_dir) / "sunshine");
      }
      if (const auto *xdg_cfg = std::getenv("XDG_CONFIG_HOME"); xdg_cfg && *xdg_cfg == '/') {
        bases.push_back(std::filesystem::path(xdg_cfg) / "sunshine");
      }
      if (const auto *home = std::getenv("HOME"); home && *home == '/') {
        bases.push_back(std::filesystem::path(home) / ".config" / "sunshine");
      }
      if (!config::sunshine.config_file.empty()) {
        const std::filesystem::path cfg_path {config::sunshine.config_file};
        if (cfg_path.is_absolute() && cfg_path.has_parent_path()) {
          bases.push_back(cfg_path.parent_path());
        }
      }
      std::error_code ec;
      if (const auto cwd = std::filesystem::current_path(ec); !ec && cwd.is_absolute()) {
        bases.push_back(cwd);
      }

      for (const auto *raw : {
             &config::nvhttp.file_state,
             &config::sunshine.credentials_file,
             &config::nvhttp.pkey,
             &config::nvhttp.cert,
             &config::sunshine.config_file,
           }) {
        if (raw->empty()) {
          continue;
        }
        const std::filesystem::path configured {*raw};
        if (configured.is_absolute()) {
          if (path_is_or_under(norm_candidate, configured)) {
            return true;
          }
          if (configured.has_parent_path() && sensitive_sunshine_dir_name(configured.parent_path()) && path_is_or_under(norm_candidate, configured.parent_path())) {
            return true;
          }
        } else {
          for (const auto &base : bases) {
            const auto resolved = base / configured;
            if (path_is_or_under(norm_candidate, resolved)) {
              return true;
            }
            if (configured.has_parent_path() && resolved.has_parent_path() && sensitive_sunshine_dir_name(resolved.parent_path()) && path_is_or_under(norm_candidate, resolved.parent_path())) {
              return true;
            }
          }
        }
      }
      return false;
    }

    std::optional<std::uint64_t> available_space(int dir_fd) {
  #ifdef SUNSHINE_TESTS
      if (const auto simulated = reported_free_space(std::nullopt)) {
        return simulated;
      }
  #endif
      struct statvfs vfs {};
      if (fstatvfs(dir_fd, &vfs) != 0 || vfs.f_frsize == 0) {
        return std::nullopt;
      }
      if constexpr (std::is_signed_v<decltype(vfs.f_bavail)>) {
        if (vfs.f_bavail < 0) {
          return 0;
        }
      }
      const auto bavail = static_cast<std::uint64_t>(vfs.f_bavail);
      const auto frsize = static_cast<std::uint64_t>(vfs.f_frsize);
      if (bavail > std::numeric_limits<std::uint64_t>::max() / frsize) {
        return std::numeric_limits<std::uint64_t>::max();
      }
      return bavail * frsize;
    }

    class fd_t {
    public:
      explicit fd_t(int n = -1):
          n_ {n} {}

      ~fd_t() {
        if (n_ >= 0) {
          close(n_);
        }
      }

      fd_t(const fd_t &) = delete;
      fd_t &operator=(const fd_t &) = delete;

      fd_t(fd_t &&other) noexcept:
          n_ {std::exchange(other.n_, -1)} {}

      fd_t &operator=(fd_t &&other) noexcept {
        std::swap(n_, other.n_);
        return *this;
      }

      [[nodiscard]] int get() const {
        return n_;
      }

      explicit operator bool() const {
        return n_ >= 0;
      }

    private:
      int n_;
    };

    std::string runtime_path() {
      return "/run/user/" + std::to_string(geteuid());
    }

    bool private_node(int fd, bool directory) {
      struct stat st {};
      return fd >= 0 && fstat(fd, &st) == 0 &&
             (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode) && st.st_size > 0) &&
             st.st_uid == geteuid() && !(st.st_mode & 0077);
    }

    fd_t secure_runtime() {
      const auto *env = std::getenv("XDG_RUNTIME_DIR");
      const auto path = runtime_path();
      if (!geteuid() || !env || env != path) {
        return fd_t {};
      }
      // Every ancestor of this fixed path is system-controlled. Reject runtime symlinks.
      fd_t runtime {open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
      return private_node(runtime.get(), true) ? std::move(runtime) : fd_t {};
    }

    bool safe_name(std::string_view name) {
      if (name.empty() || name.size() > 200) {
        return false;
      }
      const auto safe = files::sanitize_file_name(name);
      return safe && *safe == name;
    }

    std::string name_key(const std::string &name) {
      const std::unique_ptr<gchar, decltype(&g_free)> folded {g_utf8_casefold(name.c_str(), name.size()), &g_free};
      const std::unique_ptr<gchar, decltype(&g_free)> normalized {g_utf8_normalize(folded.get(), -1, G_NORMALIZE_NFC), &g_free};
      return normalized ? normalized.get() : name;
    }

    int hex_value(char c) {
      if (c >= '0' && c <= '9') {
        return c - '0';
      }
      if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
      }
      if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
      }
      return -1;
    }

    std::optional<std::string> uri_path(std::string_view uri) {
      if (!uri.starts_with("file:///") || uri.size() > 4096) {
        return std::nullopt;
      }
      uri.remove_prefix(7);
      std::string path;
      for (std::size_t i = 0; i < uri.size(); ++i) {
        char c = uri[i];
        if (c == '%') {
          if (i + 2 >= uri.size()) {
            return std::nullopt;
          }
          const int hi = hex_value(uri[i + 1]), lo = hex_value(uri[i + 2]);
          if (hi < 0 || lo < 0) {
            return std::nullopt;
          }
          c = static_cast<char>(hi * 16 + lo);
          i += 2;
          if (c == '/' || c == '\0') {
            return std::nullopt;
          }
        } else if (static_cast<unsigned char>(c) <= 0x20 || c == '#' || c == '?') {
          return std::nullopt;
        }
        path.push_back(c);
      }
      return path;
    }

    std::string file_uri(std::string_view path) {
      std::string uri = "file://";
      for (const unsigned char c : path) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' || c == '-' || c == '~') {
          uri += static_cast<char>(c);
        } else {
          uri += '%';
          uri += "0123456789ABCDEF"[c >> 4];
          uri += "0123456789ABCDEF"[c & 15];
        }
      }
      return uri;
    }

    fd_t source_file(std::string_view absolute_path, std::string &name) {
      if (absolute_path.empty() || absolute_path.front() != '/' || forbidden_sunshine_path(absolute_path)) {
        return fd_t {};
      }
      fd_t directory {open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
      auto remaining = absolute_path.substr(1);
      std::string prev_part;
      while (directory) {
        const auto end = remaining.find('/');
        const std::string part {remaining.substr(0, end)};
        if (forbidden_component(prev_part, part)) {
          return fd_t {};
        }
        if (end == std::string_view::npos) {
          name = part;
          struct stat initial {};
          // Reject device/FIFO arguments before attempting an open; O_PATH allows checking
          // the exact inode without opening a device even if a local rename wins the race.
          fd_t pin {openat(directory.get(), name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC)};
          if (!pin || fstat(pin.get(), &initial) != 0 || !S_ISREG(initial.st_mode) || initial.st_uid != geteuid()) {
            return fd_t {};
          }
          const auto proc = "/proc/self/fd/" + std::to_string(pin.get());
          fd_t readable {open(proc.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC)};
          struct stat check {};
          if (!readable || fstat(readable.get(), &check) != 0 || initial.st_ino != check.st_ino || initial.st_dev != check.st_dev) {
            return fd_t {};
          }
          return readable;
        }
        directory = fd_t {openat(directory.get(), part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
        prev_part = part;
        remaining.remove_prefix(end + 1);
      }
      return fd_t {};
    }

    std::string encode(const std::vector<unsigned char> &bytes) {
      if (bytes.empty()) {
        return {};
      }
      std::string out(4 * ((bytes.size() + 2) / 3) + 1, '\0');
      const auto n = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(out.data()), bytes.data(), static_cast<int>(bytes.size()));
      out.resize(static_cast<std::size_t>(n));
      return out;
    }

    std::optional<std::vector<unsigned char>> decode(const std::string &data, std::size_t remaining) {
      if (data.empty()) {
        return std::vector<unsigned char> {};
      }
      if (data.size() % 4 || data.size() > 4 * ((remaining + 2) / 3)) {
        return std::nullopt;
      }
      const auto padding = data.ends_with("==") ? 2 : data.ends_with("=") ? 1 :
                                                                            0;
      const auto decoded_size = data.size() / 4 * 3 - padding;
      if (decoded_size > remaining) {
        return std::nullopt;
      }
      std::vector<unsigned char> bytes(data.size() / 4 * 3);
      const auto n = EVP_DecodeBlock(bytes.data(), reinterpret_cast<const unsigned char *>(data.data()), static_cast<int>(data.size()));
      if (n < 0 || static_cast<std::size_t>(n) != bytes.size()) {
        return std::nullopt;
      }
      bytes.resize(decoded_size);
      if (encode(bytes) != data) {
        return std::nullopt;
      }
      return bytes;
    }

    bool bounded_json_depth(std::string_view body) {
      int depth = 0;
      unsigned structure = 0;
      bool quoted = false, escaped = false;
      for (const char c : body) {
        if (quoted) {
          if (escaped) {
            escaped = false;
          } else if (c == '\\') {
            escaped = true;
          } else if (c == '"') {
            quoted = false;
          }
        } else if (c == '"') {
          quoted = true;
        } else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
          continue;
        } else {
          // The schema has at most 16 flat file objects with two string values each.
          // Stop oversized token arrays before they can expand into a large JSON tree.
          if (++structure > 128) {
            return false;
          }
          if (c == '{' || c == '[') {
            if (++depth > 3) {
              return false;
            }
          } else if (c == '}' || c == ']') {
            if (--depth < 0) {
              return false;
            }
          } else if (c != ',' && c != ':') {
            return false;
          }
        }
      }
      return !quoted && depth == 0;
    }
  }  // namespace

  bool private_x11_enabled() {
    const auto *env = std::getenv("SDS_FILE_CLIPBOARD");
    const bool env_enabled = env && std::string_view {env} == "1";
    if (!config::sds.file_clipboard && !env_enabled) {
      return false;
    }
    const auto uid = geteuid();
    if (!uid) {
      return false;
    }
    if (const auto *display = std::getenv("DISPLAY"); display && *display != '\0') {
      if (const auto *auth = std::getenv("XAUTHORITY"); auth && *auth != '\0') {
        struct stat st {};
        if (::stat(auth, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == uid && st.st_size > 0) {
          return true;
        }
      } else {
        return true;
      }
    }
    if (const auto *wl = std::getenv("WAYLAND_DISPLAY"); wl && *wl != '\0') {
      const std::string_view wl_sv {wl};
      std::string sock;
      if (wl_sv.front() == '/') {
        sock.assign(wl_sv);
      } else if (const auto *xdg = std::getenv("XDG_RUNTIME_DIR"); xdg && *xdg != '\0') {
        sock = std::string {xdg} + "/" + std::string {wl_sv};
      }
      if (!sock.empty()) {
        struct stat st {};
        if (::stat(sock.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == uid) {
          return true;
        }
      }
    }
    return false;
  }

  std::optional<nlohmann::json> read_offer(std::string_view offer, const std::function<bool()> &allowed) {
    if (offer.size() > offer_max || !offer.starts_with("copy\n")) {
      return std::nullopt;
    }
    offer.remove_prefix(5);
    auto entries = nlohmann::json::array();
    std::set<std::string> names;
    std::size_t remaining = bytes_max;
    while (!offer.empty()) {
      if (entries.size() >= file_max || !allowed()) {
        return std::nullopt;
      }
      const auto end = offer.find('\n');
      auto uri = offer.substr(0, end);
      if (uri.ends_with('\r')) {
        uri.remove_suffix(1);
      }
      auto path = uri_path(uri);
      if (!path) {
        return std::nullopt;
      }
      std::string name;
      auto file = source_file(*path, name);
      struct stat before {};
      if (!file || !safe_name(name) || !names.insert(name_key(name)).second || fstat(file.get(), &before) || before.st_size < 0 || static_cast<std::uintmax_t>(before.st_size) > remaining) {
        return std::nullopt;
      }
      std::vector<unsigned char> data(static_cast<std::size_t>(before.st_size));
      std::size_t offset = 0;
      while (offset < data.size()) {
        if (!allowed()) {
          return std::nullopt;
        }
        const auto n = read(file.get(), data.data() + offset, std::min<std::size_t>(data.size() - offset, 64 * 1024));
        if (n < 0 && errno == EINTR) {
          continue;
        }
        if (n <= 0) {
          return std::nullopt;
        }
        offset += static_cast<std::size_t>(n);
      }
      struct stat after {};
      if (fstat(file.get(), &after) || before.st_size != after.st_size || before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec || before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec) {
        return std::nullopt;
      }
      remaining -= data.size();
      entries.push_back({{"name", std::move(name)}, {"data", encode(data)}});
      if (end == std::string_view::npos) {
        break;
      }
      offer.remove_prefix(end + 1);
    }
    if (entries.empty() || !allowed()) {
      return std::nullopt;
    }
    return nlohmann::json {{"files", std::move(entries)}};
  }

  class stage_t {
  public:
    explicit stage_t(fd_t root_fd, std::string name):
        root {std::move(root_fd)},
        leaf {std::move(name)} {}

    ~stage_t() {
      if (root && !leaf.empty()) {
        for (const auto &name : files) {
          unlinkat(directory.get(), name.c_str(), 0);
        }
        unlinkat(root.get(), leaf.c_str(), AT_REMOVEDIR);
      }
    }

    fd_t root;
    std::string leaf;
    fd_t directory;
    std::vector<std::string> files;
    std::string offer = "copy";
  };

  std::shared_ptr<const stage_t> stage(std::string_view body, const std::function<bool()> &allowed) {
    if (!allowed() || body.size() > wire_max || !bounded_json_depth(body)) {
      return {};
    }
    bool duplicate = false;
    std::array<std::set<std::string>, 4> keys;
    const auto parse = [&duplicate, &keys](int depth, nlohmann::json::parse_event_t event, nlohmann::json &value) {
      if (event == nlohmann::json::parse_event_t::object_start) {
        keys.at(static_cast<std::size_t>(depth + 1)).clear();
      }
      if (event == nlohmann::json::parse_event_t::key && !keys.at(static_cast<std::size_t>(depth)).insert(value.get<std::string>()).second) {
        duplicate = true;
      }
      return true;
    };
    const auto parsed = nlohmann::json::parse(body, parse, false);
    if (duplicate || !parsed.is_object() || parsed.size() != 1 || !parsed.contains("files")) {
      return {};
    }
    const auto &entries = parsed.at("files");
    if (!entries.is_array() || entries.empty() || entries.size() > file_max) {
      return {};
    }
    auto root = secure_runtime();
    const auto token = new_epoch();
    if (!root || !token) {
      return {};
    }
    const auto free_space = available_space(root.get());
    if (!free_space || *free_space < stage_headroom_bytes) {
      return {};
    }
    std::uint64_t free_remaining = *free_space;
    const auto leaf = std::string {stage_prefix} + *token;
    if (mkdirat(root.get(), leaf.c_str(), 0700) != 0) {
      return {};
    }
    auto offer = std::make_shared<stage_t>(std::move(root), leaf);
    offer->directory = fd_t {openat(offer->root.get(), leaf.c_str(), O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
    if (!private_node(offer->directory.get(), true)) {
      return {};
    }
    std::size_t remaining = bytes_max;
    std::set<std::string> names;
    for (const auto &entry : entries) {
      if (!allowed() || !entry.is_object() || entry.size() != 2 || !entry.contains("name") || !entry.at("name").is_string() || !entry.contains("data") || !entry.at("data").is_string()) {
        return {};
      }
      const auto &name = entry.at("name").get_ref<const std::string &>();
      if (!safe_name(name) || !names.insert(name_key(name)).second) {
        return {};
      }
      auto bytes = decode(entry.at("data").get_ref<const std::string &>(), remaining);
      if (!bytes) {
        return {};
      }
      if (free_remaining < stage_headroom_bytes || free_remaining - stage_headroom_bytes < bytes->size()) {
        return {};
      }
      free_remaining -= bytes->size();
      remaining -= bytes->size();
      fd_t fd {openat(offer->directory.get(), name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)};
      if (!fd) {
        return {};
      }
      offer->files.push_back(name);
      std::size_t offset = 0;
      while (offset < bytes->size()) {
        if (!allowed()) {
          return {};
        }
        const auto n = write(fd.get(), bytes->data() + offset, std::min<std::size_t>(bytes->size() - offset, 64 * 1024));
        if (n < 0 && errno == EINTR) {
          continue;
        }
        if (n <= 0) {
          return {};
        }
        offset += static_cast<std::size_t>(n);
      }
      offer->offer += '\n';
      offer->offer += file_uri(runtime_path() + '/' + leaf + '/' + name);
    }
    return allowed() ? offer : nullptr;
  }

  std::string_view native_offer(const stage_t &stage) {
    return stage.offer;
  }

  std::shared_ptr<const stage_t> make_test_stage(std::string offer) {
    auto out = std::make_shared<stage_t>(fd_t {}, std::string {});
    out->offer = std::move(offer);
    return out;
  }

  namespace {
    struct evp_ctx_deleter_t {
      void operator()(EVP_MD_CTX *ctx) const {
        if (ctx) {
          EVP_MD_CTX_free(ctx);
        }
      }
    };

    using md_ctx_ptr = std::unique_ptr<EVP_MD_CTX, evp_ctx_deleter_t>;

    std::string digest_to_hex(std::span<const unsigned char> digest) {
      std::string hex;
      hex.reserve(digest.size() * 2);
      for (const unsigned char b : digest) {
        hex += "0123456789abcdef"[b >> 4];
        hex += "0123456789abcdef"[b & 15];
      }
      return hex;
    }

    std::optional<std::string> sha256_bytes_hex(std::span<const char> bytes) {
      md_ctx_ptr ctx {EVP_MD_CTX_new()};
      if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        return std::nullopt;
      }
      if (!bytes.empty() && EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) != 1) {
        return std::nullopt;
      }
      std::array<unsigned char, EVP_MAX_MD_SIZE> md {};
      unsigned int md_len = 0;
      if (EVP_DigestFinal_ex(ctx.get(), md.data(), &md_len) != 1) {
        return std::nullopt;
      }
      return digest_to_hex(std::span<const unsigned char> {md.data(), md_len});
    }

    bool stat_matches(const struct stat &a, const struct stat &b) {
      return a.st_ino == b.st_ino &&
             a.st_dev == b.st_dev &&
             a.st_size == b.st_size &&
             a.st_ctim.tv_sec == b.st_ctim.tv_sec &&
             a.st_ctim.tv_nsec == b.st_ctim.tv_nsec &&
             a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
             a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
    }

    class posix_source_handle_t final: public source_handle_t {
    public:
      posix_source_handle_t(fd_t fd, const struct stat &initial):
          fd_ {std::move(fd)},
          initial_ {initial},
          md_ctx_ {EVP_MD_CTX_new()} {
        if (md_ctx_ && EVP_DigestInit_ex(md_ctx_.get(), EVP_sha256(), nullptr) != 1) {
          md_ctx_.reset();
        }
      }

      bool read_chunk(
        std::uint64_t offset,
        std::size_t length,
        std::vector<char> &out,
        std::string &chunk_sha256_hex
      ) override {
        std::lock_guard lock {mutex_};
        struct stat before {};
        if (!fd_ || ::fstat(fd_.get(), &before) != 0 || !stat_matches(initial_, before)) {
          return false;
        }
        const auto file_size = static_cast<std::uint64_t>(initial_.st_size);
        if (offset > file_size) {
          return false;
        }
        const auto remaining = file_size - offset;
        const auto to_read = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, length));
        out.resize(to_read);
        std::size_t total = 0;
        while (total < to_read) {
          const auto got = ::pread(fd_.get(), out.data() + total, to_read - total, static_cast<off_t>(offset + total));
          if (got < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
          }
          if (got <= 0) {
            return false;
          }
          total += static_cast<std::size_t>(got);
        }
        struct stat after {};
        if (::fstat(fd_.get(), &after) != 0 || !stat_matches(initial_, after)) {
          return false;
        }
        const auto chunk_hex = sha256_bytes_hex(out);
        if (!chunk_hex) {
          return false;
        }
        chunk_sha256_hex = *chunk_hex;

        if (offset == 0) {
          if (md_ctx_ && EVP_DigestInit_ex(md_ctx_.get(), EVP_sha256(), nullptr) == 1 && (out.empty() || EVP_DigestUpdate(md_ctx_.get(), out.data(), out.size()) == 1)) {
            sequential_ok_ = true;
            hashed_until_ = out.size();
            cached_sha256_.reset();
          } else {
            sequential_ok_ = false;
          }
        } else if (sequential_ok_ && offset == hashed_until_) {
          if (md_ctx_ && (out.empty() || EVP_DigestUpdate(md_ctx_.get(), out.data(), out.size()) == 1)) {
            hashed_until_ += out.size();
          } else {
            sequential_ok_ = false;
          }
        } else if (!(sequential_ok_ && offset + out.size() <= hashed_until_)) {
          sequential_ok_ = false;
        }
        return true;
      }

      bool finalize_file_sha256(std::string &out_hex) override {
        std::lock_guard lock {mutex_};
        struct stat now {};
        if (!fd_ || ::fstat(fd_.get(), &now) != 0 || !stat_matches(initial_, now)) {
          return false;
        }
        if (cached_sha256_) {
          out_hex = *cached_sha256_;
          return true;
        }
        const auto file_size = static_cast<std::uint64_t>(initial_.st_size);
        if (sequential_ok_ && hashed_until_ == file_size && md_ctx_) {
          md_ctx_ptr copy {EVP_MD_CTX_new()};
          std::array<unsigned char, EVP_MAX_MD_SIZE> md {};
          unsigned int md_len = 0;
          if (copy && EVP_MD_CTX_copy_ex(copy.get(), md_ctx_.get()) == 1 && EVP_DigestFinal_ex(copy.get(), md.data(), &md_len) == 1) {
            cached_sha256_ = digest_to_hex(std::span<const unsigned char> {md.data(), md_len});
            out_hex = *cached_sha256_;
            return true;
          }
        }
        // Full re-hash from fd offset 0 when chunks arrived out of order.
        md_ctx_ptr ctx {EVP_MD_CTX_new()};
        if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
          return false;
        }
        std::vector<char> buf(64 * 1024);
        std::uint64_t off = 0;
        while (off < file_size) {
          const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(file_size - off, buf.size()));
          const auto got = ::pread(fd_.get(), buf.data(), want, static_cast<off_t>(off));
          if (got < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
          }
          if (got <= 0) {
            return false;
          }
          if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(got)) != 1) {
            return false;
          }
          off += static_cast<std::uint64_t>(got);
        }
        struct stat after {};
        if (::fstat(fd_.get(), &after) != 0 || !stat_matches(initial_, after)) {
          return false;
        }
        std::array<unsigned char, EVP_MAX_MD_SIZE> md {};
        unsigned int md_len = 0;
        if (EVP_DigestFinal_ex(ctx.get(), md.data(), &md_len) != 1) {
          return false;
        }
        cached_sha256_ = digest_to_hex(std::span<const unsigned char> {md.data(), md_len});
        out_hex = *cached_sha256_;
        return true;
      }

    private:
      std::mutex mutex_;
      fd_t fd_;
      struct stat initial_ {};
      md_ctx_ptr md_ctx_;
      bool sequential_ok_ = true;
      std::uint64_t hashed_until_ = 0;
      std::optional<std::string> cached_sha256_;
    };

    bool ensure_private_subdir(int parent_fd, std::string_view name, fd_t &out_fd) {
      std::string dir_name {name};
      if (mkdirat(parent_fd, dir_name.c_str(), 0700) != 0 && errno != EEXIST) {
        return false;
      }
      fd_t fd {openat(parent_fd, dir_name.c_str(), O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
      if (!private_node(fd.get(), true)) {
        return false;
      }
      out_fd = std::move(fd);
      return true;
    }

    struct stage_parent_t {
      fd_t fd;
      std::filesystem::path path;
    };

    std::optional<stage_parent_t> open_lazy_stage_parent(
      std::uint64_t required_bytes,
      std::uint64_t min_free_bytes,
      const std::filesystem::path &override_base
    ) {
      const std::uint64_t needed = required_bytes + staging_floor(min_free_bytes);
      const auto try_base = [&](const std::filesystem::path &base_path, bool create_base) -> std::optional<stage_parent_t> {
        if (base_path.empty() || !base_path.is_absolute()) {
          return std::nullopt;
        }
        std::error_code ec;
        if (create_base) {
          std::filesystem::create_directories(base_path, ec);
          if (ec) {
            return std::nullopt;
          }
        }
        fd_t base_fd {open(base_path.c_str(), O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
        if (!base_fd) {
          return std::nullopt;
        }
        struct stat st {};
        if (::fstat(base_fd.get(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0002) != 0) {
          return std::nullopt;
        }
        fd_t stage_fd;
        if (!ensure_private_subdir(base_fd.get(), lazy_stage_dir, stage_fd)) {
          return std::nullopt;
        }
        const auto free_space = available_space(stage_fd.get());
        if (!free_space || *free_space < needed) {
          return std::nullopt;
        }
        return stage_parent_t {std::move(stage_fd), base_path / std::string {lazy_stage_dir}};
      };

      if (!override_base.empty()) {
        return try_base(override_base, true);
      }
      if (const auto *env = std::getenv("XDG_RUNTIME_DIR"); geteuid() && env && env == runtime_path()) {
        if (auto res = try_base(std::filesystem::path {env}, false)) {
          return res;
        }
      }
      if (const auto appdata_dir = platf::appdata(); !appdata_dir.empty()) {
        return try_base(appdata_dir, true);
      }
      return std::nullopt;
    }

    class posix_chunk_stage_t final: public chunk_stage_t {
    public:
      posix_chunk_stage_t(
        fd_t parent_fd,
        std::string leaf_name,
        std::filesystem::path full_dir,
        std::unique_ptr<fs::directory_t> dir_handle
      ):
          parent_fd_ {std::move(parent_fd)},
          leaf_name_ {std::move(leaf_name)},
          full_dir_ {std::move(full_dir)},
          dir_handle_ {std::move(dir_handle)} {
      }

      ~posix_chunk_stage_t() override {
        if (!parent_fd_ || leaf_name_.empty()) {
          return;
        }
        dir_handle_.reset();
        std::error_code ec;
        std::filesystem::remove_all(full_dir_, ec);
      }

      [[nodiscard]] std::filesystem::path dir_path() const override {
        return full_dir_;
      }

      [[nodiscard]] std::string file_uri_for(std::string_view filename) const override {
        return file_uri((full_dir_ / std::string {filename}).string());
      }

      [[nodiscard]] std::string native_copy_offer(const std::vector<std::string> &filenames) const override {
        std::string out = "copy";
        for (const auto &name : filenames) {
          out += '\n';
          out += file_uri_for(name);
        }
        return out;
      }

      [[nodiscard]] std::vector<std::string> uris_for(const std::vector<std::string> &filenames) const override {
        std::vector<std::string> out;
        out.reserve(filenames.size());
        for (const auto &name : filenames) {
          out.push_back(file_uri_for(name));
        }
        return out;
      }

      std::error_code create_part(std::string_view part_name, std::unique_ptr<fs::file_t> &out) override {
        return dir_handle_->create_exclusive(part_name, out);
      }

      std::error_code commit_part(std::string_view part_name, std::string_view final_name) override {
        switch (dir_handle_->rename_noreplace(part_name, final_name)) {
          case fs::rename_result_e::ok:
            return {};
          case fs::rename_result_e::exists:
            return std::make_error_code(std::errc::file_exists);
          case fs::rename_result_e::error:
            return std::make_error_code(std::errc::io_error);
        }
        return std::make_error_code(std::errc::io_error);
      }

      void remove_file(std::string_view name) override {
        (void) dir_handle_->remove(name);
      }

      [[nodiscard]] std::optional<std::uint64_t> free_space() const override {
        return reported_free_space(dir_handle_->free_space());
      }

    private:
      fd_t parent_fd_;
      std::string leaf_name_;
      std::filesystem::path full_dir_;
      std::unique_ptr<fs::directory_t> dir_handle_;
    };
  }  // namespace

  std::optional<std::vector<lazy_source_entry_t>> capture_lazy_sources(
    std::string_view offer,
    std::uint64_t max_file_bytes,
    std::size_t max_entries
  ) {
    if (offer.size() > offer_max || !offer.starts_with("copy\n")) {
      return std::nullopt;
    }
    offer.remove_prefix(5);
    std::vector<lazy_source_entry_t> entries;
    std::set<std::string> names;
    std::uint64_t total_bytes = 0;

    while (!offer.empty()) {
      if (entries.size() >= max_entries) {
        return std::nullopt;
      }
      const auto end = offer.find('\n');
      auto uri = offer.substr(0, end);
      if (uri.ends_with('\r')) {
        uri.remove_suffix(1);
      }
      const auto path = uri_path(uri);
      if (!path) {
        return std::nullopt;
      }
      std::string name;
      auto fd = source_file(*path, name);
      struct stat st {};
      if (!fd || !safe_name(name) || !names.insert(name_key(name)).second || ::fstat(fd.get(), &st) != 0 || st.st_size < 0) {
        return std::nullopt;
      }
      const auto size = static_cast<std::uint64_t>(st.st_size);
      if (size > max_file_bytes || total_bytes > max_file_bytes - size) {
        return std::nullopt;
      }
      total_bytes += size;
      entries.push_back(lazy_source_entry_t {
        .id = "e" + std::to_string(entries.size()),
        .name = std::move(name),
        .size = size,
        .handle = std::make_shared<posix_source_handle_t>(std::move(fd), st),
      });
      if (end == std::string_view::npos) {
        break;
      }
      offer.remove_prefix(end + 1);
    }

    if (entries.empty()) {
      return std::nullopt;
    }
    return entries;
  }

  std::optional<host_image_stage_t> stage_host_image(
    std::span<const std::uint8_t> png_bytes,
    std::uint64_t min_free_bytes
  ) {
    if (png_bytes.empty()) {
      return std::nullopt;
    }
    auto parent = open_lazy_stage_parent(png_bytes.size(), min_free_bytes, {});
    const auto token = new_epoch();
    if (!parent || !token) {
      return std::nullopt;
    }
    const auto leaf = std::string {lazy_prefix} + *token;
    if (mkdirat(parent->fd.get(), leaf.c_str(), 0700) != 0) {
      return std::nullopt;
    }
    auto lease = std::make_shared<stage_t>(std::move(parent->fd), leaf);
    lease->directory = fd_t {openat(lease->root.get(), leaf.c_str(), O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
    if (!private_node(lease->directory.get(), true)) {
      return std::nullopt;
    }
    constexpr const char *filename = "clipboard.png";
    fd_t write_fd {openat(lease->directory.get(), filename, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)};
    if (!write_fd || ::fchmod(write_fd.get(), 0600) != 0) {
      return std::nullopt;
    }
    lease->files.push_back(filename);
    std::size_t offset = 0;
    while (offset < png_bytes.size()) {
      const auto n = ::write(write_fd.get(), png_bytes.data() + offset, std::min<std::size_t>(png_bytes.size() - offset, 64 * 1024));
      if (n < 0 && errno == EINTR) {
        continue;
      }
      if (n <= 0) {
        return std::nullopt;
      }
      offset += static_cast<std::size_t>(n);
    }
    write_fd = fd_t {};
    fd_t read_fd {openat(lease->directory.get(), filename, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)};
    struct stat st {};
    if (!read_fd || ::fstat(read_fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
      return std::nullopt;
    }
    lease->offer = "copy\n" + file_uri((parent->path / leaf / filename).string());
    return host_image_stage_t {
      .entry_id = "e0",
      .name = filename,
      .size = png_bytes.size(),
      .handle = std::make_shared<posix_source_handle_t>(std::move(read_fd), st),
      .lease = std::move(lease),
    };
  }

  std::shared_ptr<chunk_stage_t> create_chunk_stage(
    std::uint64_t required_bytes,
    std::uint64_t min_free_bytes,
    const std::filesystem::path &override_base
  ) {
    auto parent = open_lazy_stage_parent(required_bytes, min_free_bytes, override_base);
    const auto token = new_epoch();
    if (!parent || !token) {
      return {};
    }
    const auto leaf = std::string {lazy_prefix} + *token;
    if (mkdirat(parent->fd.get(), leaf.c_str(), 0700) != 0) {
      return {};
    }
    fd_t leaf_fd {openat(parent->fd.get(), leaf.c_str(), O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
    if (!private_node(leaf_fd.get(), true)) {
      unlinkat(parent->fd.get(), leaf.c_str(), AT_REMOVEDIR);
      return {};
    }
    const auto full_dir = parent->path / leaf;
    std::unique_ptr<fs::directory_t> dir_handle;
    if (const auto ec = fs::open_directory(full_dir, true, dir_handle); ec || !dir_handle) {
      unlinkat(parent->fd.get(), leaf.c_str(), AT_REMOVEDIR);
      return {};
    }
    return std::make_shared<posix_chunk_stage_t>(std::move(parent->fd), leaf, full_dir, std::move(dir_handle));
  }
#else
  class stage_t {
  public:
    std::string offer = "copy";
  };

  bool private_x11_enabled() {
    return false;
  }

  std::optional<nlohmann::json> read_offer(std::string_view, const std::function<bool()> &) {
    return {};
  }

  std::shared_ptr<const stage_t> stage(std::string_view, const std::function<bool()> &) {
    return {};
  }

  std::string_view native_offer(const stage_t &stage) {
    return stage.offer;
  }

  std::shared_ptr<const stage_t> make_test_stage(std::string offer) {
    auto out = std::make_shared<stage_t>();
    out->offer = std::move(offer);
    return out;
  }

  std::optional<std::vector<lazy_source_entry_t>> capture_lazy_sources(std::string_view, std::uint64_t, std::size_t) {
    return std::nullopt;
  }

  std::optional<host_image_stage_t> stage_host_image(std::span<const std::uint8_t>, std::uint64_t) {
    return std::nullopt;
  }

  std::shared_ptr<chunk_stage_t> create_chunk_stage(std::uint64_t, std::uint64_t, const std::filesystem::path &) {
    return {};
  }
#endif
}  // namespace sds::file_clipboard
