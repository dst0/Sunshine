/**
 * @file src/sds/focus_context_classifier.cpp
 * @brief Terminal-emulator allowlists for coarse focus-context classification.
 */

// standard includes
#include <algorithm>
#include <array>
#include <cctype>
#include <string>
#include <string_view>

// local includes
#include "focus_context.h"

using namespace std::literals;

namespace sds::focus_context {
  namespace {
    /**
     * @brief ASCII-lowercase and trim surrounding ASCII whitespace.
     *
     * @param input Input view.
     * @return Normalized string.
     */
    std::string normalize_ascii_lower(std::string_view input) {
      while (!input.empty() && std::isspace(static_cast<unsigned char>(input.front()))) {
        input.remove_prefix(1);
      }
      while (!input.empty() && std::isspace(static_cast<unsigned char>(input.back()))) {
        input.remove_suffix(1);
      }
      std::string out;
      out.reserve(input.size());
      for (const unsigned char ch : input) {
        out.push_back(static_cast<char>(std::tolower(ch)));
      }
      return out;
    }

    constexpr std::array<std::string_view, 43> LINUX_TERMINALS {
      "alacritty"sv,
      "blackbox"sv,
      "com.gexperts.tilix"sv,
      "com.mitchellh.ghostty"sv,
      "com.raggesilver.blackbox"sv,
      "contour"sv,
      "cool-retro-term"sv,
      "deepin-terminal"sv,
      "dev.warp.warp"sv,
      "foot"sv,
      "footclient"sv,
      "ghostty"sv,
      "gnome-terminal"sv,
      "gnome-terminal-server"sv,
      "guake"sv,
      "hyper"sv,
      "kgx"sv,
      "kitty"sv,
      "konsole"sv,
      "lxterminal"sv,
      "mate-terminal"sv,
      "org.alacritty"sv,
      "org.gnome.console"sv,
      "org.gnome.ptyxis"sv,
      "org.gnome.terminal"sv,
      "org.kde.konsole"sv,
      "org.lxqt.qterminal"sv,
      "org.wezfurlong.wezterm"sv,
      "ptyxis"sv,
      "qterminal"sv,
      "rio"sv,
      "roxterm"sv,
      "rxvt"sv,
      "sakura"sv,
      "st"sv,
      "st-256color"sv,
      "tabby"sv,
      "terminator"sv,
      "terminology"sv,
      "tilda"sv,
      "tilix"sv,
      "urxvt"sv,
      "uxterm"sv,
    };

    constexpr std::array<std::string_view, 6> LINUX_TERMINALS_EXTRA {
      "warp"sv,
      "wezterm"sv,
      "wezterm-gui"sv,
      "xfce4-terminal"sv,
      "xterm"sv,
      "zutty"sv,
    };

    constexpr std::array<std::string_view, 9> WINDOWS_TERMINALS {
      "alacritty.exe"sv,
      "contour.exe"sv,
      "hyper.exe"sv,
      "kitty.exe"sv,
      "mintty.exe"sv,
      "rio.exe"sv,
      "tabby.exe"sv,
      "wezterm-gui.exe"sv,
      "windowsterminal.exe"sv,
    };

    constexpr std::array<std::string_view, 12> MACOS_TERMINALS {
      "co.zeit.hyper"sv,
      "com.apple.terminal"sv,
      "com.contourterminal.contour"sv,
      "com.github.wez.wezterm"sv,
      "com.googlecode.iterm2"sv,
      "com.mitchellh.ghostty"sv,
      "com.raphaelamorim.rio"sv,
      "dev.warp.warp-stable"sv,
      "io.alacritty"sv,
      "net.kovidgoyal.kitty"sv,
      "org.alacritty"sv,
      "org.tabby"sv,
    };
  }  // namespace

  const char *kind_to_string(kind_e kind) noexcept {
    switch (kind) {
      case kind_e::terminal:
        return "terminal";
      case kind_e::normal:
        return "normal";
    }
    return "normal";
  }

  bool is_linux_terminal_app_id(std::string_view app_id) {
    std::string norm = normalize_ascii_lower(app_id);
    if (norm.empty()) {
      return false;
    }
    constexpr auto desktop_suffix = ".desktop"sv;
    if (norm.ends_with(desktop_suffix)) {
      norm.resize(norm.size() - desktop_suffix.size());
    }
    if (norm.empty()) {
      return false;
    }
    const auto contains = [&norm](const auto &list) {
      return std::find(list.begin(), list.end(), std::string_view {norm}) != list.end();
    };
    return contains(LINUX_TERMINALS) || contains(LINUX_TERMINALS_EXTRA);
  }

  bool is_linux_wm_class_terminal(std::string_view wm_class_blob) {
    std::size_t pos = 0;
    while (pos < wm_class_blob.size()) {
      const auto nul = wm_class_blob.find('\0', pos);
      const auto token = (nul == std::string_view::npos) ?
                           wm_class_blob.substr(pos) :
                           wm_class_blob.substr(pos, nul - pos);
      if (!token.empty() && is_linux_terminal_app_id(token)) {
        return true;
      }
      if (nul == std::string_view::npos) {
        break;
      }
      pos = nul + 1;
    }
    return false;
  }

  bool is_windows_terminal_exe(std::string_view exe_basename, std::string_view window_class) {
    const std::string exe_norm = normalize_ascii_lower(exe_basename);
    if (!exe_norm.empty()) {
      if (std::find(WINDOWS_TERMINALS.begin(), WINDOWS_TERMINALS.end(), std::string_view {exe_norm}) != WINDOWS_TERMINALS.end()) {
        return true;
      }
    }
    const std::string class_norm = normalize_ascii_lower(window_class);
    return class_norm == "cascadia_hosting_window_class"sv;
  }

  bool is_macos_terminal_bundle_id(std::string_view bundle_id) {
    const std::string norm = normalize_ascii_lower(bundle_id);
    if (norm.empty()) {
      return false;
    }
    return std::find(MACOS_TERMINALS.begin(), MACOS_TERMINALS.end(), std::string_view {norm}) != MACOS_TERMINALS.end();
  }
}  // namespace sds::focus_context
