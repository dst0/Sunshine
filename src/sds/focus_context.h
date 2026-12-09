/**
 * @file src/sds/focus_context.h
 * @brief Privacy-preserving host focus-context classifier (`normal` vs `terminal`).
 *
 * Only inspects coarse application identifiers (`app_id`, `WM_CLASS`, `.exe` basename,
 * or macOS bundle identifier) locally against curated terminal allowlists. Window titles,
 * command lines, and paths are never read or transmitted.
 */
#pragma once

// standard includes
#include <functional>
#include <memory>
#include <string_view>

namespace sds::focus_context {
  /**
   * @brief Coarse focus category exposed to paired streaming clients.
   */
  enum class kind_e {
    normal,  ///< Standard GUI desktop application (or IDE).
    terminal,  ///< Standalone terminal emulator where Copy/Paste uses `Ctrl+Shift+C/V` (or `Cmd+C/V`).
  };

  /**
   * @brief Convert focus category to its wire string.
   *
   * @param kind Focus category.
   * @return `"normal"` or `"terminal"`.
   */
  [[nodiscard]] const char *kind_to_string(kind_e kind) noexcept;

  /**
   * @brief Check whether a Linux Wayland `app_id` or desktop token matches a known terminal emulator.
   *
   * Strips surrounding whitespace and optional `.desktop` suffix, then compares case-insensitively.
   *
   * @param app_id Application identifier (`xdg_toplevel` `app_id` or single `WM_CLASS` token).
   * @return `true` when @p app_id identifies a standalone terminal emulator.
   */
  [[nodiscard]] bool is_linux_terminal_app_id(std::string_view app_id);

  /**
   * @brief Check whether an X11 `XA_WM_CLASS` property blob matches a known terminal emulator.
   *
   * Splits on NUL bytes (`instance\0Class\0`) and checks each non-empty token with
   * is_linux_terminal_app_id().
   *
   * @param wm_class_blob Raw `XA_WM_CLASS` bytes.
   * @return `true` when any token identifies a standalone terminal emulator.
   */
  [[nodiscard]] bool is_linux_wm_class_terminal(std::string_view wm_class_blob);

  /**
   * @brief Check whether a Windows foreground executable/class matches a modern terminal emulator.
   *
   * Intentionally excludes `conhost.exe` (where Windows 10/11 default Ctrl+C/V shortcuts apply)
   * and IDE windows.
   *
   * @param exe_basename Process image basename (for example `windowsterminal.exe`).
   * @param window_class Win32 window class name (optional fallback when process handle is denied).
   * @return `true` when the foreground window is a modern Windows terminal emulator.
   */
  [[nodiscard]] bool is_windows_terminal_exe(std::string_view exe_basename, std::string_view window_class);

  /**
   * @brief Check whether a macOS bundle identifier matches a known terminal emulator.
   *
   * @param bundle_id Application bundle identifier (for example `com.apple.Terminal`).
   * @return `true` when @p bundle_id identifies a standalone terminal emulator.
   */
  [[nodiscard]] bool is_macos_terminal_bundle_id(std::string_view bundle_id);

  /**
   * @brief Platform watcher emitting coarse focus-context transitions.
   */
  class backend_t {
  public:
    virtual ~backend_t() = default;

    /**
     * @brief Begin observing foreground focus transitions.
     *
     * @param on_change Callback invoked when current() transitions between `normal` and `terminal`.
     * @return Zero on success, negative when no display/session watcher could start.
     */
    virtual int start(std::function<void(kind_e)> on_change) = 0;

    /**
     * @brief Stop observing and join any watcher thread (idempotent).
     */
    virtual void stop() = 0;

    /**
     * @brief Current focus category.
     *
     * @return Latest observed focus category (`normal` when unknown or stopped).
     */
    [[nodiscard]] virtual kind_e current() const = 0;

    /**
     * @brief Whether a platform focus watcher can operate in this environment.
     *
     * @return `true` when supported.
     */
    [[nodiscard]] virtual bool available() const = 0;

    /**
     * @brief Diagnostic backend name (static string literal).
     *
     * @return Backend name.
     */
    [[nodiscard]] virtual std::string_view name() const = 0;
  };

  /**
   * @brief Create the platform focus-context watcher.
   *
   * @return Backend instance, or `nullptr` on unsupported platforms.
   */
  std::unique_ptr<backend_t> make_backend();
}  // namespace sds::focus_context
