/**
 * @file src/platform/linux/misc.h
 * @brief Miscellaneous declarations for Linux.
 */
#pragma once

// standard includes
#include <chrono>
#include <fcntl.h>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include <vector>

// local includes
#include "src/utility.h"

#ifndef DOXYGEN
KITTY_USING_MOVE_T(file_t, int, -1, {
  if (el >= 0) {
    close(el);
  }
});
#else
/**
 * @brief Move-only wrapper for a POSIX file descriptor.
 */
class file_t;
#endif

/**
 * @brief Enumerates supported window system options.
 */
enum class window_system_e {
  NONE,  ///< No window system
  X11,  ///< X11
  WAYLAND,  ///< Wayland
};

extern window_system_e window_system;  ///< Window system.

namespace dyn {
  /**
   * @brief Opaque shared-library handle returned by the dynamic loader.
   */
  struct library_t;

  /**
   * @brief Generic GLX procedure pointer returned by the loader.
   */
  using apiproc = void (*)(void);

  /**
   * @brief Load named functions from an open shared library.
   * @param handle Library whose symbols are queried.
   * @param funcs Function pointer destinations and corresponding symbol names.
   * @param strict Whether missing symbols make the operation fail.
   * @return Zero on success or minus one when a required symbol is missing.
   */
  int load(library_t *handle, const std::vector<std::tuple<apiproc *, const char *>> &funcs, bool strict = true);
  /**
   * @brief Open the first available shared library from a nonempty list.
   * @return Open library handle, or null if none could be loaded.
   */
  library_t *handle(const std::vector<const char *> &libs);

}  // namespace dyn

#ifdef SUNSHINE_BUILD_PORTAL
namespace portal {
  /**
   * @brief Check if a Portal restore token already exists on disk.
   *
   * @return True if a saved token was found.
   */
  bool has_saved_token();

  /**
   * @brief Clear a restore token if it already exists on disk.
   */
  void clear_saved_token();

  /**
   * @brief Get path of the XDG Portal restore token.
   *
   * @return Path of token that may include the session desktop as a suffix (e.g. .gnome, .kde).
   */
  std::filesystem::path get_saved_token_path();

  #ifdef SUNSHINE_TESTS
  /**
   * @brief Resolve and migrate a saved token using isolated test inputs.
   *
   * @param directory Directory containing test tokens.
   * @param desktop Session desktop used to select the token suffix.
   * @return Path of the selected test token.
   */
  std::filesystem::path get_saved_token_path_for_testing(const std::filesystem::path &directory, const std::string &desktop);

  /**
   * @brief Override the token path used by portal persistence in unit tests.
   *
   * @param path Token path used by load, save, clear and existence checks.
   */
  void set_saved_token_path_for_testing(const std::filesystem::path &path);

  /**
   * @brief Restore the production token path after a unit test.
   */
  void reset_saved_token_path_for_testing();
  #endif

  /**
   * @brief Check if the Portal service responds to a DBus Ping within 2 seconds.
   *
   * @return True if the Portal is reachable.
   */
  bool is_portal_service_reachable();

  inline std::jthread xdg_worker;  ///< XDG worker thread to negotiate restore token.
  inline std::once_flag xdg_worker_flag;  ///< Flag to ensure xdg_worker spawns only once.
}  // namespace portal
#endif

namespace platf {
  /**
   * @brief Remove environment variables that can load untrusted GUI modules.
   *
   * Loader paths and module lists used by Qt, GTK, GIO, and GdkPixbuf are removed before any of those libraries
   * can initialize. The caller determines whether privileged execution requires the policy.
   *
   * @return `true` when the environment is safe to use; `false` if a variable could not be removed.
   */
  bool sanitize_process_environment();

  /**
   * @brief Log a hint when no graphical session is visible to Sunshine.
   *
   * Called after every capture method failed to initialize. When neither `WAYLAND_DISPLAY` nor `DISPLAY` is set
   * and the configured capture method is not KMS, an error explains that Sunshine is not running inside a
   * graphical session and how to export the session environment to systemd.
   *
   * @return `true` when the hint was logged; `false` when a session variable is set or KMS capture is configured.
   */
  bool log_missing_graphical_session_hint();

  /**
   * @brief Choose KMS capture if no capture method is chosen and a display is lit now.
   *
   * The capture method is chosen at startup, and KMS lists only lit displays: with every screen blanked then (power
   * saving), none is chosen. This is called before each probe (display_names(), display()) to choose KMS once a
   * display is lit. Only KMS is checked again, and only when the configured capture method is KMS or automatic.
   *
   * @return `true` when a capture method is chosen.
   */
  bool choose_kms_capture_if_none();

  /**
   * @brief Replace the KMS display check used by choose_kms_capture_if_none(), for tests.
   *
   * @param verifier Returns whether KMS has a display to capture; an empty function restores the real check.
   */
  void set_kms_verifier_for_testing(std::function<bool()> verifier);

  /**
   * @brief Forget the chosen capture method, for tests.
   */
  void reset_capture_sources_for_testing();

  /**
   * @brief Report whether KMS is the chosen capture method, for tests.
   *
   * @return `true` when KMS capture is chosen.
   */
  bool kms_capture_chosen_for_testing();

  /**
   * @brief Replace the display backend switch ensurer used by ensure_active_display_backend(), for tests.
   *
   * @param ensurer Returns whether an active display backend is ready; an empty function restores the real check.
   */
  void set_display_backend_ensurer_for_testing(std::function<bool()> ensurer);

  /**
   * @brief Open a DRM card node and drop implicit DRM master, if any.
   *
   * Performs `open(path, flags | O_CLOEXEC)` and probes the resulting fd with
   * `DRM_IOCTL_AUTH_MAGIC`. If the kernel implicitly handed us master, calls
   * `drmDropMaster` and re-verifies before returning. Master check/drop failures
   * are logged as warnings but do not fail the call: the caller still receives
   * a usable fd.
   *
   * Callers should use this helper for any `/dev/dri/cardN` open so we never
   * keep implicit master and block compositors from re-acquiring it on VT
   * switches.
   *
   * @param path Path to the DRM card node (e.g. `/dev/dri/card0`).
   * @param flags `open()` flags. `O_CLOEXEC` is always OR-ed in.
   * @return A file descriptor on success, or `-1` if `open()` itself fails.
   */
  int open_drm_card_fd(const std::filesystem::path &path, int flags = O_RDWR);

  /**
   * @brief Resolve canonical lowercase PCI slot (e.g. "0000:02:00.0") for a DRM sysfs node name (e.g. "card0", "renderD128").
   */
  std::string drm_node_pci_slot(std::string_view drm_node_name);

  /**
   * @brief Resolve canonical lowercase PCI slot for a DRM kernel connector ID via `/sys/class/drm`.
   */
  std::string drm_connector_id_pci_slot(unsigned long connector_id);

  /**
   * @brief Parsed X11 display environment variables read from `SUNSHINE_X11_ENV_FILE`.
   */
  struct x11_env_vars_t {
    std::optional<std::string> display;  ///< Parsed `DISPLAY` value when present and safe.
    std::optional<std::string> xauthority;  ///< Parsed `XAUTHORITY` value when present and safe.
  };

  /**
   * @brief Check whether a display backend name is in the exclusive switcher allowlist.
   *
   * @param backend Candidate backend argument.
   * @return True only for `"wayland"` or `"x11"`.
   */
  bool is_allowed_display_switch_backend(std::string_view backend);

  /**
   * @brief Validate syntax of a `SUNSHINE_DISPLAY_SWITCH_CMD` executable path.
   *
   * Rejects empty paths, relative paths, whitespace, control characters, backslashes, and `".."`.
   *
   * @param cmd Candidate executable path.
   * @return True when @p cmd satisfies path syntax constraints.
   */
  bool validate_display_switch_cmd_path_syntax(std::string_view cmd);

  /**
   * @brief Explain why `lstat`/`stat` metadata disqualifies a display switcher executable.
   *
   * Requires a non-symlink regular file owned by root or by @p service_uid (the user Sunshine
   * runs as, as OpenSSH accepts files owned by root or the user), not group/world writable
   * (`(st_mode & 0022) == 0`), and executable (`(st_mode & 0111) != 0`). A systemd user unit that
   * needs a mount namespace (`InaccessiblePaths=`, `PrivateUsers=`) runs in a user namespace where
   * root-owned files appear as the overflow uid, so only a script owned by the service user can be
   * verified there.
   *
   * @param lst Result from `lstat`.
   * @param st Result from `stat`.
   * @param service_uid Effective uid of the Sunshine process.
   * @return Empty when the checks pass, otherwise the reason.
   */
  std::string display_switch_cmd_file_problem(const struct stat &lst, const struct stat &st, uid_t service_uid);

  /**
   * @brief Validate `lstat` and `stat` metadata for a display switcher executable.
   *
   * @param lst Result from `lstat`.
   * @param st Result from `stat`.
   * @param service_uid Effective uid of the Sunshine process.
   * @return True when display_switch_cmd_file_problem() finds nothing.
   */
  bool validate_display_switch_cmd_metadata(const struct stat &lst, const struct stat &st, uid_t service_uid);

  /**
   * @brief Explain why a directory on the switcher's path disqualifies it.
   *
   * Anyone who can write a directory above the script can replace the script, whoever owns it, so
   * group- or world-writable directories (sticky or not) are rejected.
   *
   * @param dir Directory path, for the message.
   * @param st Result from `stat` on @p dir.
   * @return Empty when the directory is acceptable, otherwise the reason.
   */
  std::string display_switch_cmd_dir_problem(const std::string &dir, const struct stat &st);

  /**
   * @brief Explain why `SUNSHINE_DISPLAY_SWITCH_CMD` path syntax or on-disk permissions are unsafe.
   *
   * @param cmd Candidate executable path.
   * @return Empty when @p cmd is safe to execute directly via `execv`, otherwise the reason.
   */
  std::string display_switch_cmd_problem(std::string_view cmd);

  /**
   * @brief Validate `SUNSHINE_DISPLAY_SWITCH_CMD` path syntax and on-disk permissions.
   *
   * @param cmd Candidate executable path.
   * @return True when display_switch_cmd_problem() finds nothing.
   */
  bool validate_display_switch_cmd(std::string_view cmd);

  /**
   * @brief Parse `DISPLAY=` and `XAUTHORITY=` entries from X11 environment file text without shell expansion.
   *
   * @param content Raw file contents.
   * @return Parsed safe `DISPLAY` and `XAUTHORITY` values.
   */
  x11_env_vars_t parse_x11_env_content(std::string_view content);

  /**
   * @brief Safely validate and load `DISPLAY=` / `XAUTHORITY=` from an X11 environment file.
   *
   * Rejects symlinks (`O_NOFOLLOW`), non-regular files, files not owned by @p expected_uid,
   * and group/world-writable files.
   *
   * @param path Path to the environment file.
   * @param expected_uid Expected owner UID (typically `geteuid()`).
   * @param[out] out Parsed X11 environment variables on success.
   * @return True when the file passed validation and was read successfully.
   */
  bool load_x11_env_file(const std::filesystem::path &path, uid_t expected_uid, x11_env_vars_t &out);

  /**
   * @brief Generic frame pacing logic for Linux capture methods.
   *
   * Advances the frame pacing timeline and re-anchors it if the capture thread falls behind.
   *
   * @param next_frame Time point that the next frame will be targeted against.
   * @param delay Delay interval used to pace next frame.
   * @param logger The sleep_overshoot_logger for tracking discontinuities.
   */
  inline void handle_pacing(std::chrono::steady_clock::time_point &next_frame, std::chrono::nanoseconds delay, auto &logger) {
    auto now = std::chrono::steady_clock::now();

    if (next_frame > now) {
      std::this_thread::sleep_until(next_frame);
      logger.first_point(next_frame);
      logger.second_point_now_and_log();
    }

    next_frame += delay;
    if (next_frame < now) {  // some major slowdown happened; we couldn't keep up
      next_frame = now + delay;
    }
  }

#if defined(__linux__) && defined(SUNSHINE_BUILD_DRM)
  namespace kms {
    /**
     * @brief Force-construct the DRM privileged worker thread while the calling
     *        thread still holds CAP_SYS_ADMIN in CAP_PERMITTED.
     *
     * This must be called before dropping CAP_SYS_ADMIN from the calling thread,
     * since newly-created threads inherit its capability sets.
     */
    void ensure_privileged_drm_worker_started();

    /**
     * @brief Drop the DRM worker thread's privileges.
     */
    void drop_drm_worker_privileges();

    /**
     * @brief Open a DRM card file descriptor using the privileged DRM worker.
     *
     * @param path Path to the DRM card node.
     * @return A file descriptor on success, or `-1` on failure.
     */
    int privileged_open_drm_card_fd(const char *path);
  }  // namespace kms
#endif
}  // namespace platf
