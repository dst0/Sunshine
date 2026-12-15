/**
 * @file src/httpcommon.cpp
 * @brief Definitions for common HTTP.
 */
#define BOOST_BIND_GLOBAL_PLACEHOLDERS

// standard includes
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <format>
#include <fstream>
#include <tuple>
#include <utility>

#ifndef _WIN32
  #include <fcntl.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

// lib includes
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <Simple-Web-Server/server_http.hpp>
#include <Simple-Web-Server/server_https.hpp>
#include <vector>

// local includes
#include "config.h"
#include "crypto.h"
#include "file_handler.h"
#include "httpcommon.h"
#include "logging.h"
#include "network.h"
#include "nvhttp.h"
#include "platform/common.h"
#include "process.h"
#include "rtsp.h"
#include "utility.h"
#include "uuid.h"
#include "webui_auth.h"

namespace http {
  using namespace std::literals;
  namespace fs = std::filesystem;
  namespace pt = boost::property_tree;

  int reload_user_creds(const std::string &file);
  /**
   * @brief Check whether the Web UI credentials file exists and is readable.
   *
   * @param file Path to the credentials file.
   * @return True when the credentials file is present.
   */
  bool user_creds_exist(const std::string &file);

  std::string unique_id;  ///< Unique ID.
  net::net_e origin_web_ui_allowed;  ///< Origin web ui allowed.

  /**
   * @brief Load persisted HTTP credentials and initialize shared request state.
   */
  int init() {
    bool clean_slate = config::sunshine.flags[config::flag::FRESH_STATE];
    origin_web_ui_allowed = net::from_enum_string(config::nvhttp.origin_web_ui_allowed);

    if (clean_slate) {
      unique_id = uuid_util::uuid_t::generate().string();
      auto dir = std::filesystem::temp_directory_path() / "Sunshine"sv;
      config::nvhttp.cert = (dir / ("cert-"s + unique_id)).string();
      config::nvhttp.pkey = (dir / ("pkey-"s + unique_id)).string();
    }

    if (require_user_creds(config::sunshine.credentials_file)) {
      return -1;
    }
    {
      std::error_code ec {};
      const auto pkey_st = fs::symlink_status(config::nvhttp.pkey, ec);
      if (!ec && pkey_st.type() == fs::file_type::symlink) {
        BOOST_LOG(fatal) << "Refusing symlink private key path ["sv << config::nvhttp.pkey << ']';
        return -1;
      }
      ec.clear();
      const auto cert_st = fs::symlink_status(config::nvhttp.cert, ec);
      if (!ec && cert_st.type() == fs::file_type::symlink) {
        BOOST_LOG(fatal) << "Refusing symlink certificate path ["sv << config::nvhttp.cert << ']';
        return -1;
      }
    }

    if ((!fs::exists(config::nvhttp.pkey) || !fs::exists(config::nvhttp.cert)) && create_creds(config::nvhttp.pkey, config::nvhttp.cert)) {
      return -1;
    }

    // Check existing server certificate for legacy RSA / weak EC migration status.
    {
      std::error_code cert_ec {};
      const auto cert_st = fs::symlink_status(config::nvhttp.cert, cert_ec);
      if (!cert_ec && cert_st.type() == fs::file_type::symlink) {
        BOOST_LOG(fatal) << "Refusing symlink certificate path ["sv << config::nvhttp.cert << ']';
        return -1;
      }
    }
    if (fs::exists(config::nvhttp.cert)) {
      const auto cert_pem = file_handler::read_file(config::nvhttp.cert.c_str());
      auto x509 = crypto::x509(cert_pem);
      const bool cert_compliant = x509 && crypto::is_cnsa2_compliant_cert(x509);
      if (!cert_compliant) {
        if (x509) {
          if (auto *pk = X509_get0_pubkey(x509.get())) {
            BOOST_LOG(warning) << "Legacy non-CNSA-2.0 TLS certificate detected (" << EVP_PKEY_get_bits(pk)
                               << "-bit); ECDSA P-384 migration is required."sv;
          }
        } else {
          BOOST_LOG(warning) << "Invalid/unreadable server TLS certificate detected."sv;
        }
        if (config::nvhttp.require_cnsa2) {
          auto backup_legacy_file = [](const fs::path &src_path, const bool is_private_key) -> bool {
            std::error_code ec {};
            const auto src_status = fs::symlink_status(src_path, ec);
            if (ec == std::errc::no_such_file_or_directory || src_status.type() == fs::file_type::not_found) {
              return true;
            }
            if (ec) {
              BOOST_LOG(fatal) << "Failed to inspect legacy TLS file ["sv << src_path << "]: "sv << ec.message();
              return false;
            }
            if (src_status.type() == fs::file_type::symlink || src_status.type() != fs::file_type::regular) {
              BOOST_LOG(fatal) << "Refusing to back up non-regular or symlink TLS file ["sv << src_path << ']';
              return false;
            }
            if (is_private_key) {
              fs::permissions(src_path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
              if (ec) {
                BOOST_LOG(fatal) << "Failed to restrict permissions on legacy private key ["sv << src_path << "]: "sv << ec.message();
                return false;
              }
            }

            const auto inspect_dst = [](const fs::path &candidate, fs::file_status &out_status, std::error_code &out_ec) -> bool {
              out_ec.clear();
              out_status = fs::symlink_status(candidate, out_ec);
              if (out_ec == std::errc::no_such_file_or_directory || out_status.type() == fs::file_type::not_found) {
                out_ec.clear();
                return false;
              }
              return true;
            };

            fs::path dst_path = src_path.string() + ".legacy.bak";
            fs::file_status dst_status {};
            bool dst_exists = inspect_dst(dst_path, dst_status, ec);
            if (dst_exists && (ec || dst_status.type() == fs::file_type::symlink)) {
              BOOST_LOG(fatal) << "Refusing unsafe legacy backup destination ["sv << dst_path << ']';
              return false;
            }
            for (int attempt = 1; dst_exists && attempt <= 16; ++attempt) {
              dst_path = src_path.string() + std::format(".legacy.bak.{}", attempt);
              dst_exists = inspect_dst(dst_path, dst_status, ec);
              if (dst_exists && (ec || dst_status.type() == fs::file_type::symlink)) {
                BOOST_LOG(fatal) << "Refusing unsafe legacy backup destination ["sv << dst_path << ']';
                return false;
              }
            }
            if (dst_exists) {
              if (dst_status.type() != fs::file_type::regular) {
                BOOST_LOG(fatal) << "Refusing to replace non-regular legacy backup ["sv << dst_path << ']';
                return false;
              }
              if (is_private_key) {
                fs::permissions(dst_path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
                if (ec) {
                  BOOST_LOG(fatal) << "Failed to restrict permissions on existing legacy backup ["sv << dst_path << "]: "sv << ec.message();
                  return false;
                }
              }
              fs::remove(dst_path, ec);
              if (ec) {
                BOOST_LOG(fatal) << "Failed to remove previous legacy backup ["sv << dst_path << "]: "sv << ec.message();
                return false;
              }
            }
            fs::rename(src_path, dst_path, ec);
            if (ec) {
              BOOST_LOG(fatal) << "Failed to back up legacy TLS file ["sv << src_path << "] -> ["sv << dst_path << "]: "sv << ec.message();
              return false;
            }
            if (is_private_key) {
              fs::permissions(dst_path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
              if (ec) {
                BOOST_LOG(fatal) << "Failed to restrict permissions on legacy private key backup ["sv << dst_path << "]: "sv << ec.message();
                return false;
              }
            }
            BOOST_LOG(info) << "Backed up legacy TLS file ["sv << src_path << "] to ["sv << dst_path << ']';
            return true;
          };

          if (!backup_legacy_file(config::nvhttp.cert, false) || !backup_legacy_file(config::nvhttp.pkey, true)) {
            return -1;
          }
          if (create_creds(config::nvhttp.pkey, config::nvhttp.cert) != 0) {
            BOOST_LOG(fatal) << "Failed to regenerate CNSA 2.0 TLS certificate during migration."sv;
            return -1;
          }
          const auto rotated_pem = file_handler::read_file(config::nvhttp.cert.c_str());
          auto rotated_x509 = crypto::x509(rotated_pem);
          if (!rotated_x509 || !crypto::is_cnsa2_compliant_cert(rotated_x509)) {
            BOOST_LOG(fatal) << "Regenerated TLS certificate failed CNSA 2.0 compliance check."sv;
            return -1;
          }
          BOOST_LOG(warning) << "Rotated legacy TLS credentials to CNSA 2.0 ECDSA P-384; clients will re-pair cleanly."sv;
        }
      }
    }
    return 0;
  }

  const std::optional<cnsa2_identity_t> &cnsa2_host_identity() {
    static std::once_flag once;
    static std::optional<cnsa2_identity_t> identity;
    std::call_once(once, []() {
      auto kem = crypto::gen_hybrid_kem();
      auto sig = crypto::gen_hybrid_sig();
      auto slh = crypto::gen_slh_dsa();
      if (kem && sig && slh) {
        identity.emplace(cnsa2_identity_t {std::move(*kem), std::move(*sig), std::move(*slh)});
      }
    });
    return identity;
  }

  std::optional<cnsa2_signed_manifest_t> build_cnsa2_signed_manifest(const std::string_view &cert_pem) {
    const auto &id = cnsa2_host_identity();
    auto x509 = crypto::x509(cert_pem);
    if (!id || !x509) {
      return std::nullopt;
    }
    int der_len = i2d_X509(x509.get(), nullptr);
    if (der_len <= 0) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> der(static_cast<std::size_t>(der_len));
    unsigned char *der_p = der.data();
    if (i2d_X509(x509.get(), &der_p) != der_len) {
      return std::nullopt;
    }
    const auto sha384_bytes = crypto::hash384(std::string_view {reinterpret_cast<const char *>(der.data()), der.size()});
    const auto cert_sha384_hex = util::hex_vec(sha384_bytes, false);

    auto concat_hex = [](const std::vector<std::uint8_t> &a, const std::vector<std::uint8_t> &b) {
      return util::hex_vec(a, false) + ":" + util::hex_vec(b, false);
    };
    const std::string suite = "CNSA-2.0-MLKEM1024-X25519-MLDSA87-ED25519-SLHDSA256F-AES256GCM-SHA384";
    const auto kem_pk_hex = concat_hex(id->kem.ml_kem_1024.public_key, id->kem.x25519.public_key);
    const auto sig_pk_hex = concat_hex(id->sig.ml_dsa_87.public_key, id->sig.ed25519.public_key);
    const auto slh_pk_hex = util::hex_vec(id->slh_root.public_key, false);

    const std::string payload = suite + ":" + cert_sha384_hex + ":" + kem_pk_hex + ":" + sig_pk_hex + ":" + slh_pk_hex;
    auto hsig = crypto::hybrid_sign(id->sig, payload);
    auto ssig = crypto::slh_dsa_sign(id->slh_root.secret_key, payload);
    if (!hsig || !ssig) {
      return std::nullopt;
    }

    return cnsa2_signed_manifest_t {
      suite,
      cert_sha384_hex,
      kem_pk_hex,
      sig_pk_hex,
      slh_pk_hex,
      concat_hex(hsig->ml_dsa_sig, hsig->ed25519_sig),
      util::hex_vec(*ssig, false),
    };
  }

  std::optional<crypto::aes_t> decapsulate_cnsa2_session_kem(const std::string_view &ct_hex) {
    const auto sep = ct_hex.find(':');
    if (sep == std::string_view::npos || sep == 0 || sep + 1 >= ct_hex.size()) {
      return std::nullopt;
    }
    const auto ml_hex = ct_hex.substr(0, sep);
    const auto x_hex = ct_hex.substr(sep + 1);
    auto is_even_hex = [](std::string_view s) {
      return !s.empty() && (s.size() % 2 == 0) &&
             std::all_of(s.begin(), s.end(), [](unsigned char c) {
               return std::isxdigit(c) != 0;
             });
    };
    if (!is_even_hex(ml_hex) || !is_even_hex(x_hex)) {
      return std::nullopt;
    }
    const auto &id = cnsa2_host_identity();
    if (!id) {
      return std::nullopt;
    }
    auto ml_str = util::from_hex_vec(std::string {ml_hex}, true);
    auto x_str = util::from_hex_vec(std::string {x_hex}, true);
    crypto::hybrid_kem_ciphertext_t ct {
      std::vector<std::uint8_t>(ml_str.begin(), ml_str.end()),
      std::vector<std::uint8_t>(x_str.begin(), x_str.end()),
    };
    return crypto::hybrid_kem_decapsulate(id->kem, ct);
  }

  int require_user_creds(const std::string &file) {
    if (user_creds_exist(file) && reload_user_creds(file) == 0 && !config::sunshine.username.empty() && !config::sunshine.password.empty()) {
      return 0;
    }

    BOOST_LOG(fatal) << "No Web UI credentials are configured in ["sv << file << "]. Sunshine will not start without them."sv;
    BOOST_LOG(fatal) << "Create them first by running: sunshine --creds <username>  (the password is prompted for)"sv;
    return -1;
  }

  /**
   * @brief Save user creds.
   *
   * @param file Credentials file path.
   * @param username Username to save.
   * @param password Password to save.
   * @param run_our_mouth Whether to log user-facing status messages.
   * @return 0 on success, non-zero on failure.
   */
  int save_user_creds(const std::string &file, const std::string &username, const std::string &password, bool run_our_mouth) {
    pt::ptree outputTree;

    if (fs::exists(file)) {
      try {
        pt::read_json(file, outputTree);
      } catch (std::exception &e) {
        BOOST_LOG(error) << "Couldn't read user credentials: "sv << e.what();
        return -1;
      }
    }

    // The PBKDF2 hash carries its own salt and iteration count; the legacy salt field is kept
    // (empty) so the file keeps the layout older code and tools expect.
    outputTree.put("username", username);
    outputTree.put("salt", "");
    try {
      outputTree.put("password", webui_auth::hash_password(password));

      // The file holds the password hash: make it private to the user running Sunshine before the
      // hash is written (writing truncates the file and keeps its permissions).
      {
        std::ofstream touch {file, std::ios::app};
      }
      std::error_code permissions_error;
      fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, permissions_error);
      if (permissions_error) {
        BOOST_LOG(warning) << "Couldn't restrict permissions of ["sv << file << "]: "sv << permissions_error.message();
      }

      pt::write_json(file, outputTree);
    } catch (std::exception &e) {
      BOOST_LOG(error) << "error writing to the credentials file, perhaps try this again as an administrator? Details: "sv << e.what();
      return -1;
    }
    webui_auth::clear_verification_cache();

    BOOST_LOG(info) << "New credentials have been created"sv;
    return 0;
  }

  /**
   * @brief Check whether the Web UI credentials file exists and is readable.
   */
  bool user_creds_exist(const std::string &file) {
    if (!fs::exists(file)) {
      return false;
    }

    pt::ptree inputTree;
    try {
      pt::read_json(file, inputTree);
      return inputTree.find("username") != inputTree.not_found() &&
             inputTree.find("password") != inputTree.not_found() &&
             inputTree.find("salt") != inputTree.not_found();
    } catch (std::exception &e) {
      BOOST_LOG(error) << "validating user credentials: "sv << e.what();
    }

    return false;
  }

  /**
   * @brief Reload the Web UI credentials from disk.
   */
  int reload_user_creds(const std::string &file) {
    pt::ptree inputTree;
    try {
      pt::read_json(file, inputTree);
      config::sunshine.username = inputTree.get<std::string>("username");
      config::sunshine.password = inputTree.get<std::string>("password");
      config::sunshine.salt = inputTree.get<std::string>("salt");
    } catch (std::exception &e) {
      BOOST_LOG(error) << "loading user credentials: "sv << e.what();
      return -1;
    }
    return 0;
  }

  /**
   * @brief Shared atomic connection counter for @ref connection_limiter_t.
   */
  struct connection_limiter_t::state_t {
    /**
     * @brief RAII slot lease decrementing @ref state_t on destruction.
     */
    struct lease_t {
      /**
       * @brief Acquire ownership of one counted connection slot.
       *
       * @param owner Shared counter state.
       */
      explicit lease_t(std::shared_ptr<state_t> owner):
          state(std::move(owner)) {}

      std::shared_ptr<state_t> state;  ///< Accounting owner.

      ~lease_t() {
        if (state) {
          state->active.fetch_sub(1, std::memory_order_relaxed);
        }
      }
    };

    /**
     * @brief Construct counter state with a maximum connection limit.
     *
     * @param max_connections Maximum concurrent leases.
     */
    explicit state_t(const std::size_t max_connections):
        limit(max_connections) {}

    std::atomic<std::size_t> active {0};  ///< Currently leased connection count.
    std::size_t limit = 0;  ///< Maximum concurrent leases.
  };

  namespace {

#ifndef _WIN32
    /**
     * @brief Create or truncate a file with owner-only (`0600`) permissions before writing bytes.
     *
     * @param path Destination path.
     * @param content Contents to write.
     * @return `0` on success, `-1` on failure.
     */
    int write_private_file(const std::string &path, const std::string_view content) {
      const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
      if (fd < 0) {
        return -1;
      }

      if (::fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        ::close(fd);
        return -1;
      }

      const char *data = content.data();
      std::size_t remaining = content.size();
      while (remaining > 0) {
        const auto written = ::write(fd, data, remaining);
        if (written < 0) {
          if (errno == EINTR) {
            continue;
          }
          ::close(fd);
          return -1;
        }
        data += written;
        remaining -= static_cast<std::size_t>(written);
      }

      return ::close(fd) == 0 ? 0 : -1;
    }
#endif
  }  // namespace

  std::shared_ptr<std::mutex> host_state_mutex() {
    static const auto mutex = std::make_shared<std::mutex>();
    return mutex;
  }

  std::unique_lock<std::mutex> lock_host_state() {
    return std::unique_lock<std::mutex> {*host_state_mutex()};
  }

  connection_source_t connection_source(const std::string_view remote_address, const bool loopback_is_one_source, const std::string_view local_address) {
    const auto single = [](std::string key) {
      connection_source_t source {.key = key, .group = key};
      return source;
    };
    boost::system::error_code ec;
    const auto parsed = boost::asio::ip::make_address(std::string {remote_address}, ec);
    if (ec) {
      return single(std::string {remote_address});
    }
    const auto address = net::normalize_address(parsed);
    if (loopback_is_one_source && address.is_loopback()) {
      return single("loopback");
    }
    if (!address.is_v6()) {
      return single(address.to_string());
    }
    const auto v6 = address.to_v6();
    const auto prefix64 = [](const boost::asio::ip::address_v6 &value) {
      auto bytes = value.to_bytes();
      std::fill(bytes.begin() + 8, bytes.end(), 0);
      return boost::asio::ip::address_v6 {bytes};
    };
    if (v6.is_link_local()) {
      // Every link-local peer of one interface shares fe80::/64: one group per scope, one source
      // per address and scope (the same address on two interfaces is two hosts).
      return {.key = v6.to_string(), .group = std::format("fe80::/64%{}", v6.scope_id()), .shared_prefix = true};
    }
    if (!local_address.empty()) {
      boost::system::error_code local_ec;
      const auto local = net::normalize_address(boost::asio::ip::make_address(std::string {local_address}, local_ec));
      if (!local_ec && local.is_v6() && prefix64(local.to_v6()) == prefix64(v6)) {
        // Hosts on the server's own /64 keep their own address inside one capped group.
        return {.key = v6.to_string(), .group = prefix64(v6).to_string() + "/64 on-link", .shared_prefix = true};
      }
    }
    // Off-link: one source per /64, and a /56 (256 /64s are typical for one site) is one group
    // capped like an on-link prefix.
    auto bytes56 = v6.to_bytes();
    std::fill(bytes56.begin() + 7, bytes56.end(), 0);
    return {.key = prefix64(v6).to_string() + "/64", .group = boost::asio::ip::address_v6 {bytes56}.to_string() + "/56", .shared_prefix = true};
  }

  std::string connection_source_key(const std::string_view remote_address, const bool loopback_is_one_source, const std::string_view local_address) {
    return connection_source(remote_address, loopback_is_one_source, local_address).key;
  }

  /**
   * @brief Counters shared by an admission and its connection slots.
   */
  struct connection_slot_t::state_t {
    std::mutex mutex;  ///< Protects the counters and every slot's accounting fields.
    admission_limits_t limits;  ///< Immutable limits.
    std::size_t authenticated = 0;  ///< Authenticated connections.
    std::size_t evicted = 0;  ///< Evictions so far.
    std::uint64_t next_order = 0;  ///< Admission order counter.
    std::vector<connection_slot_t *> pending;  ///< Slots holding a pre-auth slot (unordered).
    std::map<std::string, std::size_t, std::less<>> sources;  ///< Pre-auth slots per source (erased at zero).
    std::map<std::string, std::size_t, std::less<>> groups;  ///< Pre-auth slots per source group (erased at zero).

    /**
     * @brief Drop a slot from the pre-auth pool while the mutex is held.
     *
     * @param slot Slot to remove.
     */
    void remove_pending_locked(connection_slot_t *slot) {
      std::erase(pending, slot);
      if (const auto it = sources.find(slot->source_); it != sources.end() && --it->second == 0) {
        sources.erase(it);
      }
      if (const auto it = groups.find(slot->group_); it != groups.end() && --it->second == 0) {
        groups.erase(it);
      }
    }

    /**
     * @brief Evict one pre-auth slot among those `in_scope` accepts (mutex held).
     * @details Unprotected sockets go first; then the heaviest group, then the heaviest source
     *          (address) inside it, then the oldest. A protected socket (a handler running or a
     *          pairing response parked for the PIN) is only taken when `allow_protected` is set.
     *
     * @param in_scope Which slots may be evicted.
     * @param allow_protected Whether protected slots may be evicted.
     * @param closes Receives the victim's close callback, run after unlocking.
     * @return `true` when a socket was evicted.
     */
    bool evict_locked(const std::function<bool(const connection_slot_t &)> &in_scope, const bool allow_protected, std::vector<std::function<void()>> &closes) {
      connection_slot_t *victim = nullptr;
      std::tuple<bool, std::size_t, std::size_t, std::uint64_t> victim_rank {};
      for (auto *slot : pending) {
        if (!in_scope(*slot)) {
          continue;
        }
        const bool is_protected = slot->busy_ && slot->busy_();
        if (is_protected && !allow_protected) {
          continue;
        }
        const std::tuple<bool, std::size_t, std::size_t, std::uint64_t> rank {is_protected, ~groups.at(slot->group_), ~sources.at(slot->source_), slot->order_};
        if (!victim || rank < victim_rank) {
          victim = slot;
          victim_rank = rank;
        }
      }
      if (!victim) {
        return false;
      }
      remove_pending_locked(victim);
      victim->evicted_ = true;
      ++evicted;
      if (victim->close_) {
        closes.push_back(victim->close_);
      }
      return true;
    }

    /**
     * @brief Make room in a full pool for a newcomer from `group` (mutex held).
     * @details The fair share is max(1, pool size / active groups), the newcomer's group
     *          included. A newcomer whose group is above the fair share displaces a socket of its
     *          own group (unprotected first); at the share, only an unprotected one of its own.
     *          Otherwise the group holding the most sockets above the fair share loses one (ties:
     *          the group with the oldest socket), protected sockets last; with no group above the
     *          fair share, the heaviest group's oldest unprotected socket goes (nothing when it
     *          has none). A group at or below the fair share never loses a protected socket, and
     *          never any socket while another group is above it, except an unprotected one of
     *          the newcomer's own group.
     *
     * @param group Newcomer's group.
     * @param closes Receives the victim's close callback, run after unlocking.
     * @return `true` when a socket was evicted.
     */
    bool make_room_locked(const std::string &group, std::vector<std::function<void()>> &closes) {
      const std::size_t active = groups.size() + (groups.contains(group) ? 0 : 1);
      const std::size_t fair = std::max<std::size_t>(1, limits.pre_auth / active);
      // A newcomer's own group above the fair share may lose a protected socket; at the share
      // only an unprotected one (a group at the share keeps its running handlers).
      if (const auto own = groups.find(group); own != groups.end() && own->second >= fair && evict_locked([&group](const connection_slot_t &slot) {
                                                 return slot.group_ == group;
                                               },
                                                                                                          own->second > fair,
                                                                                                          closes)) {
        return true;
      }
      std::map<std::string, std::uint64_t, std::less<>> oldest;
      for (const auto *slot : pending) {
        auto [it, inserted] = oldest.try_emplace(slot->group_, slot->order_);
        if (!inserted) {
          it->second = std::min(it->second, slot->order_);
        }
      }
      const std::string *chosen = nullptr;
      for (const auto &[candidate, load] : groups) {
        if (load <= fair) {
          continue;
        }
        if (!chosen || load > groups.at(*chosen) || (load == groups.at(*chosen) && oldest.at(candidate) < oldest.at(*chosen))) {
          chosen = &candidate;
        }
      }
      if (chosen) {
        return evict_locked(
          [chosen](const connection_slot_t &slot) {
            return slot.group_ == *chosen;
          },
          true,
          closes
        );
      }
      // No group above the fair share: only the heaviest group(s) may lose an unprotected socket.
      std::size_t heaviest = 0;
      for (const auto &[candidate, load] : groups) {
        heaviest = std::max(heaviest, load);
      }
      return evict_locked(
        [this, heaviest](const connection_slot_t &slot) {
          return groups.at(slot.group_) == heaviest;
        },
        false,
        closes
      );
    }
  };

  connection_slot_t::~connection_slot_t() {
    if (!state_) {
      return;
    }
    std::lock_guard lock {state_->mutex};
    if (authenticated_) {
      --state_->authenticated;
    } else if (!evicted_) {
      state_->remove_pending_locked(this);
    }
  }

  bool connection_slot_t::promote() {
    if (!state_) {
      return false;
    }
    std::function<void()> notify;
    {
      std::lock_guard lock {state_->mutex};
      if (authenticated_) {
        return true;
      }
      if (evicted_ || state_->authenticated >= state_->limits.authenticated) {
        return false;
      }
      state_->remove_pending_locked(this);
      ++state_->authenticated;
      authenticated_ = true;
      notify = on_authenticated_;
    }
    if (notify) {
      notify();
    }
    return true;
  }

  bool connection_slot_t::authenticated() const {
    if (!state_) {
      return false;
    }
    std::lock_guard lock {state_->mutex};
    return authenticated_;
  }

  bool connection_slot_t::admit_request() {
    if (!state_) {
      return true;
    }
    std::lock_guard lock {state_->mutex};
    if (authenticated_ || state_->limits.pre_auth_requests == 0) {
      return true;
    }
    return ++requests_ <= state_->limits.pre_auth_requests;
  }

  connection_admission_t::connection_admission_t(const admission_limits_t limits):
      state_(std::make_shared<connection_slot_t::state_t>()) {
    state_->limits = limits;
  }

  std::shared_ptr<connection_slot_t> connection_admission_t::try_admit(const std::string_view remote_address, std::function<void()> close, std::function<void()> on_authenticated, std::function<bool()> busy, const std::string_view local_address) {
    auto source = connection_source(remote_address, state_->limits.loopback_is_one_source, local_address);
    std::vector<std::function<void()>> closes;
    std::shared_ptr<connection_slot_t> slot;
    {
      std::lock_guard lock {state_->mutex};
      const auto &limits = state_->limits;
      if (limits.pre_auth == 0 || limits.pre_auth_per_source == 0) {
        return nullptr;
      }
      const auto load = [](const auto &counts, const std::string &key) -> std::size_t {
        const auto it = counts.find(key);
        return it == counts.end() ? 0 : it->second;
      };
      // A newcomer is never refused. A source (address) at its static share displaces its own
      // oldest unprotected socket, else its oldest protected one.
      while (load(state_->sources, source.key) >= limits.pre_auth_per_source &&
             state_->evict_locked(
               [&source](const connection_slot_t &slot) {
                 return slot.source_ == source.key;
               },
               true,
               closes
             )) {
      }
      // Prefixes whose addresses are free to one host (the server's own on-link /64, each
      // fe80::/64 per scope, each off-link /56) are groups capped at half the pool each; the
      // newcomer's group at its cap loses its oldest unprotected socket (heaviest source
      // first), else its oldest protected one.
      if (source.shared_prefix) {
        const std::size_t cap = std::max<std::size_t>(1, limits.pre_auth / 2);
        while (load(state_->groups, source.group) >= cap &&
               state_->evict_locked(
                 [&source](const connection_slot_t &slot) {
                   return slot.group_ == source.group;
                 },
                 true,
                 closes
               )) {
        }
      }
      // A full pool makes room by the dynamic fair share. If nothing may be displaced (every
      // socket is protected and no group is above the fair share), the pool grows, up to twice
      // its size, where the heaviest group loses its oldest socket regardless.
      if (state_->pending.size() >= limits.pre_auth && !state_->make_room_locked(source.group, closes) && state_->pending.size() >= 2 * limits.pre_auth) {
        state_->evict_locked(
          [](const connection_slot_t &) {
            return true;
          },
          true,
          closes
        );
      }
      slot = std::make_shared<connection_slot_t>();
      slot->state_ = state_;
      slot->source_ = source.key;
      slot->group_ = source.group;
      slot->order_ = ++state_->next_order;
      slot->close_ = std::move(close);
      slot->on_authenticated_ = std::move(on_authenticated);
      slot->busy_ = std::move(busy);
      state_->pending.push_back(slot.get());
      ++state_->sources[source.key];
      ++state_->groups[source.group];
    }
    for (const auto &evict : closes) {
      evict();
    }
    return slot;
  }

  admission_usage_t connection_admission_t::usage() const {
    std::lock_guard lock {state_->mutex};
    return {state_->pending.size(), state_->authenticated, state_->evicted};
  }

  connection_limiter_t::connection_limiter_t(const std::size_t max_connections):
      state_(std::make_shared<state_t>(max_connections)) {}

  std::shared_ptr<void> connection_limiter_t::try_acquire() {
    auto current = state_->active.load(std::memory_order_relaxed);
    while (current < state_->limit) {
      if (state_->active.compare_exchange_weak(current, current + 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        return std::make_shared<state_t::lease_t>(state_);
      }
    }
    return {};
  }

  bool has_canonical_header_lines(std::string_view raw) {
    return sds_http_has_canonical_header_lines(
      reinterpret_cast<const std::uint8_t *>(raw.data()),
      raw.size()
    );
  }

  bool validate_request_framing(
    const std::string_view raw_header,
    const SimpleWeb::CaseInsensitiveMultimap &header,
    const std::size_t max_body_size,
    std::size_t *content_length
  ) {
    std::vector<SdsHttpHeaderRef> header_refs;
    header_refs.reserve(header.size());
    for (const auto &entry : header) {
      header_refs.push_back(SdsHttpHeaderRef {
        reinterpret_cast<const std::uint8_t *>(entry.first.data()),
        entry.first.size(),
        reinterpret_cast<const std::uint8_t *>(entry.second.data()),
        entry.second.size(),
      });
    }
    return sds_http_validate_request_framing(
      reinterpret_cast<const std::uint8_t *>(raw_header.data()),
      raw_header.size(),
      header_refs.empty() ? nullptr : header_refs.data(),
      header_refs.size(),
      max_body_size,
      content_length
    );
  }

  /**
   * @brief Generate HTTPS credential files from the provided key and certificate paths.
   */
  int create_creds(const std::string &pkey, const std::string &cert) {
    fs::path pkey_path = pkey;
    fs::path cert_path = cert;

    auto creds = crypto::gen_cnsa2_tls_creds("Sunshine Gamestream Host"sv);
    if (creds.x509.empty() || creds.pkey.empty()) {
      BOOST_LOG(error) << "Couldn't generate CNSA 2.0 TLS credentials"sv;
      return -1;
    }

    auto pkey_dir = pkey_path;
    auto cert_dir = cert_path;
    pkey_dir.remove_filename();
    cert_dir.remove_filename();

    std::error_code err_code {};
    if (!pkey_dir.empty()) {
      fs::create_directories(pkey_dir, err_code);
      if (err_code) {
        BOOST_LOG(error) << "Couldn't create directory ["sv << pkey_dir << "] :"sv << err_code.message();
        return -1;
      }
    }

    if (!cert_dir.empty()) {
      fs::create_directories(cert_dir, err_code);
      if (err_code) {
        BOOST_LOG(error) << "Couldn't create directory ["sv << cert_dir << "] :"sv << err_code.message();
        return -1;
      }
    }

#ifdef _WIN32
    if (file_handler::write_file(pkey.c_str(), creds.pkey)) {
      BOOST_LOG(error) << "Couldn't open ["sv << config::nvhttp.pkey << ']';
      return -1;
    }
#else
    if (write_private_file(pkey, creds.pkey) != 0) {
      BOOST_LOG(error) << "Couldn't open ["sv << pkey << ']';
      return -1;
    }
#endif

    if (file_handler::write_file(cert.c_str(), creds.x509)) {
      BOOST_LOG(error) << "Couldn't open ["sv << config::nvhttp.cert << ']';
      return -1;
    }

    fs::permissions(pkey_path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, err_code);

    if (err_code) {
      BOOST_LOG(error) << "Couldn't change permissions of ["sv << config::nvhttp.pkey << "] :"sv << err_code.message();
      return -1;
    }

    fs::permissions(cert_path, fs::perms::owner_read | fs::perms::group_read | fs::perms::others_read | fs::perms::owner_write, fs::perm_options::replace, err_code);

    if (err_code) {
      BOOST_LOG(error) << "Couldn't change permissions of ["sv << config::nvhttp.cert << "] :"sv << err_code.message();
      return -1;
    }

    return 0;
  }
}  // namespace http
