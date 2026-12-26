/** @file src/platform/linux/wayland_virtual_input.h
 *  @brief Keyboard, mouse, and Unicode delivery confined to a private local Wayland compositor.
 */
#pragma once

#include "private_input_reconnect.h"
#include "virtual-keyboard-unstable-v1.h"
#include "wlr-virtual-pointer-unstable-v1.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/input-event-codes.h>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <wayland-client.h>

namespace platf::wayland_virtual_input {
  inline constexpr std::uint32_t kShiftMask = (1u << 0);  ///< XKB Shift modifier mask.
  inline constexpr std::uint32_t kCapsLockMask = (1u << 1);  ///< XKB Lock (Caps Lock) modifier mask.
  inline constexpr std::uint32_t kControlMask = (1u << 2);  ///< XKB Control modifier mask.
  inline constexpr std::uint32_t kAltMask = (1u << 3);  ///< XKB Mod1 (Alt) modifier mask.
  inline constexpr std::uint32_t kNumLockMask = (1u << 4);  ///< XKB Mod2 (Num Lock) modifier mask.
  inline constexpr std::uint32_t kSuperMask = (1u << 6);  ///< XKB Mod4 (Super/Meta) modifier mask.

  /** @brief Track depressed and locked XKB modifier masks with rising-edge lock toggles. */
  struct modifier_state_tracker_t {
    std::uint32_t lr_mod_bits = 0;  ///< Independent held bits for left/right depressed modifiers.
    std::uint32_t held_lock_bits = 0;  ///< Currently held lock keys to suppress repeat toggling.
    std::uint32_t mods_depressed = 0;  ///< Active XKB depressed modifier mask.
    std::uint32_t mods_locked = kNumLockMask;  ///< Active XKB locked modifier mask (Num Lock enabled by default).

    /** @brief Clear depressed modifiers and held lock keys while preserving locked state across reconnects. */
    void reset_depressed() {
      lr_mod_bits = 0;
      held_lock_bits = 0;
      mods_depressed = 0;
    }

    /** @brief Return a copy updated for a Linux evdev key press or release event without mutating this tracker. */
    [[nodiscard]] modifier_state_tracker_t updated(std::uint32_t ev, bool release) const {
      modifier_state_tracker_t next = *this;
      next.update(ev, release);
      return next;
    }

    /** @brief Synchronize locked Num Lock and/or Caps Lock bits without altering depressed modifiers. */
    void sync_locks(std::optional<bool> num_lock, std::optional<bool> caps_lock) {
      if (num_lock.has_value()) {
        if (*num_lock) {
          mods_locked |= kNumLockMask;
        } else {
          mods_locked &= ~kNumLockMask;
        }
        held_lock_bits &= ~(1u << 1);
      }
      if (caps_lock.has_value()) {
        if (*caps_lock) {
          mods_locked |= kCapsLockMask;
        } else {
          mods_locked &= ~kCapsLockMask;
        }
        held_lock_bits &= ~(1u << 0);
      }
    }

    /** @brief Return a copy with locked Num Lock and/or Caps Lock bits synchronized without mutating this tracker. */
    [[nodiscard]] modifier_state_tracker_t synced_locks(std::optional<bool> num_lock, std::optional<bool> caps_lock) const {
      modifier_state_tracker_t next = *this;
      next.sync_locks(num_lock, caps_lock);
      return next;
    }

    /** @brief Update modifier masks for a Linux evdev key press or release event. */
    void update(std::uint32_t ev, bool release) {
      auto set_bit = [&](std::uint32_t &mask, std::uint32_t bit, bool down) {
        if (down) {
          mask |= bit;
        } else {
          mask &= ~bit;
        }
      };
      auto update_lock = [&](std::uint32_t held_bit, std::uint32_t lock_mask) {
        if (!release) {
          if (!(held_lock_bits & held_bit)) {
            mods_locked ^= lock_mask;
          }
          held_lock_bits |= held_bit;
        } else {
          held_lock_bits &= ~held_bit;
        }
      };
      switch (ev) {
        case KEY_LEFTSHIFT:
          set_bit(lr_mod_bits, 1u << 0, !release);
          break;
        case KEY_RIGHTSHIFT:
          set_bit(lr_mod_bits, 1u << 1, !release);
          break;
        case KEY_LEFTCTRL:
          set_bit(lr_mod_bits, 1u << 2, !release);
          break;
        case KEY_RIGHTCTRL:
          set_bit(lr_mod_bits, 1u << 3, !release);
          break;
        case KEY_LEFTALT:
          set_bit(lr_mod_bits, 1u << 4, !release);
          break;
        case KEY_RIGHTALT:
          set_bit(lr_mod_bits, 1u << 5, !release);
          break;
        case KEY_LEFTMETA:
          set_bit(lr_mod_bits, 1u << 6, !release);
          break;
        case KEY_RIGHTMETA:
          set_bit(lr_mod_bits, 1u << 7, !release);
          break;
        case KEY_CAPSLOCK:
          update_lock(1u << 0, kCapsLockMask);
          break;
        case KEY_NUMLOCK:
          update_lock(1u << 1, kNumLockMask);
          break;
        default:
          break;
      }
      mods_depressed = 0;
      if (lr_mod_bits & ((1u << 0) | (1u << 1))) {
        mods_depressed |= kShiftMask;
      }
      if (lr_mod_bits & ((1u << 2) | (1u << 3))) {
        mods_depressed |= kControlMask;
      }
      if (lr_mod_bits & ((1u << 4) | (1u << 5))) {
        mods_depressed |= kAltMask;
      }
      if (lr_mod_bits & ((1u << 6) | (1u << 7))) {
        mods_depressed |= kSuperMask;
      }
    }
  };

  /** @brief Track pressed Linux evdev keycodes so host-side repeat never emits duplicate Wayland key presses. */
  struct key_press_deduper_t {
    std::array<bool, 256> pressed_ {};  ///< Pressed state indexed by Linux evdev keycode.

    /** @brief Return whether a press or release event for `ev` should be emitted to the Wayland compositor. */
    [[nodiscard]] bool should_emit(std::uint32_t ev, bool release) const noexcept {
      if (!release && ev < pressed_.size() && pressed_[ev]) {
        return false;
      }
      return true;
    }

    /** @brief Record a successfully emitted key press or release event. */
    void record(std::uint32_t ev, bool release) noexcept {
      if (ev < pressed_.size()) {
        pressed_[ev] = !release;
      }
    }

    /** @brief Clear all tracked pressed key states on disconnect or session reset. */
    void reset() noexcept {
      pressed_.fill(false);
    }
  };

  /** @brief Return whether a locked-modifier resync should pulse `0 -> mods_locked` so wlroots emits an update. */
  [[nodiscard]] inline bool should_pulse_locked_resync(std::uint32_t mods_locked, bool force_resync) noexcept {
    return force_resync && mods_locked != 0;
  }

  /** @brief Return whether a pressed evdev key may change window focus in the compositor. */
  [[nodiscard]] inline bool is_focus_changing_key(std::uint32_t ev, std::uint32_t mods_depressed) noexcept {
    switch (ev) {
      case KEY_LEFTMETA:
      case KEY_RIGHTMETA:
      case KEY_ESC:
      case KEY_ENTER:
      case KEY_KPENTER:
        return true;
      case KEY_TAB:
      case KEY_F4:
        return (mods_depressed & kAltMask) != 0;
      default:
        return false;
    }
  }

  /** @brief Validate SUNSHINE_PRIVATE_WAYLAND_INPUT / WAYLAND_DISPLAY confinement under /run/user/<uid>/<instance>-wayland/. */
  inline bool validate_private_socket_paths(
    uid_t uid,
    std::string_view target,
    std::string_view display,
    std::string_view xdg_runtime_dir,
    std::string *out_dir = nullptr,
    std::string *out_sock = nullptr
  ) {
    if (!uid || target.empty() || display.empty() || target != display) {
      return false;
    }
    if (display.find('\0') != std::string_view::npos || display.find("..") != std::string_view::npos) {
      return false;
    }
    std::string sock;
    if (display.front() == '/') {
      sock.assign(display);
    } else {
      if (xdg_runtime_dir.empty() || xdg_runtime_dir.front() != '/') {
        return false;
      }
      sock.reserve(xdg_runtime_dir.size() + 1 + display.size());
      sock.assign(xdg_runtime_dir);
      if (sock.back() != '/') {
        sock.push_back('/');
      }
      sock.append(display);
    }

    const auto prefix = "/run/user/" + std::to_string(uid) + "/";
    if (!sock.starts_with(prefix)) {
      return false;
    }
    const auto rel = std::string_view {sock}.substr(prefix.size());
    const auto slash = rel.find('/');
    if (slash == std::string_view::npos || rel.find('/', slash + 1) != std::string_view::npos) {
      return false;
    }
    const auto instance_dir = rel.substr(0, slash);
    const auto leaf = rel.substr(slash + 1);
    if (!instance_dir.ends_with("-wayland") || instance_dir.size() <= std::string_view {"-wayland"}.size()) {
      return false;
    }
    for (const char ch : instance_dir) {
      const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
      if (!ok) {
        return false;
      }
    }
    if (!leaf.starts_with("wayland-") || leaf.size() <= std::string_view {"wayland-"}.size()) {
      return false;
    }
    for (const char ch : leaf.substr(std::string_view {"wayland-"}.size())) {
      if (ch < '0' || ch > '9') {
        return false;
      }
    }
    if (out_dir) {
      *out_dir = prefix + std::string {instance_dir};
    }
    if (out_sock) {
      *out_sock = std::move(sock);
    }
    return true;
  }

  /** @brief Translate a Moonlight Windows virtual key into a Linux evdev keycode. */
  inline std::uint32_t vk_to_evdev(std::uint16_t vk, bool extended) {
    if (vk >= 0x31 && vk <= 0x39) {
      return KEY_1 + (vk - 0x31);
    }
    if (vk == 0x30) {
      return KEY_0;
    }
    if (vk >= 0x70 && vk <= 0x79) {
      return KEY_F1 + (vk - 0x70);
    }
    if (vk == 0x7A) {
      return KEY_F11;
    }
    if (vk == 0x7B) {
      return KEY_F12;
    }
    if (vk >= 0x7C && vk <= 0x87) {
      return KEY_F13 + (vk - 0x7C);
    }

    switch (vk) {
      case 0x41:
        return KEY_A;
      case 0x42:
        return KEY_B;
      case 0x43:
        return KEY_C;
      case 0x44:
        return KEY_D;
      case 0x45:
        return KEY_E;
      case 0x46:
        return KEY_F;
      case 0x47:
        return KEY_G;
      case 0x48:
        return KEY_H;
      case 0x49:
        return KEY_I;
      case 0x4A:
        return KEY_J;
      case 0x4B:
        return KEY_K;
      case 0x4C:
        return KEY_L;
      case 0x4D:
        return KEY_M;
      case 0x4E:
        return KEY_N;
      case 0x4F:
        return KEY_O;
      case 0x50:
        return KEY_P;
      case 0x51:
        return KEY_Q;
      case 0x52:
        return KEY_R;
      case 0x53:
        return KEY_S;
      case 0x54:
        return KEY_T;
      case 0x55:
        return KEY_U;
      case 0x56:
        return KEY_V;
      case 0x57:
        return KEY_W;
      case 0x58:
        return KEY_X;
      case 0x59:
        return KEY_Y;
      case 0x5A:
        return KEY_Z;

      case 0x60:
        return KEY_KP0;
      case 0x61:
        return KEY_KP1;
      case 0x62:
        return KEY_KP2;
      case 0x63:
        return KEY_KP3;
      case 0x64:
        return KEY_KP4;
      case 0x65:
        return KEY_KP5;
      case 0x66:
        return KEY_KP6;
      case 0x67:
        return KEY_KP7;
      case 0x68:
        return KEY_KP8;
      case 0x69:
        return KEY_KP9;

      case 0x08:
        return KEY_BACKSPACE;
      case 0x09:
        return KEY_TAB;
      case 0x0D:
        return extended ? KEY_KPENTER : KEY_ENTER;
      case 0x10:
      case 0xA0:
        return KEY_LEFTSHIFT;
      case 0xA1:
        return KEY_RIGHTSHIFT;
      case 0x11:
      case 0xA2:
        return KEY_LEFTCTRL;
      case 0xA3:
        return KEY_RIGHTCTRL;
      case 0x12:
      case 0xA4:
        return KEY_LEFTALT;
      case 0xA5:
        return KEY_RIGHTALT;
      case 0x13:
        return KEY_PAUSE;
      case 0x14:
        return KEY_CAPSLOCK;
      case 0x1B:
        return KEY_ESC;
      case 0x20:
        return KEY_SPACE;
      case 0x21:
        return KEY_PAGEUP;
      case 0x22:
        return KEY_PAGEDOWN;
      case 0x23:
        return KEY_END;
      case 0x24:
        return KEY_HOME;
      case 0x25:
        return KEY_LEFT;
      case 0x26:
        return KEY_UP;
      case 0x27:
        return KEY_RIGHT;
      case 0x28:
        return KEY_DOWN;
      case 0x2C:
        return KEY_SYSRQ;
      case 0x2D:
        return KEY_INSERT;
      case 0x2E:
        return KEY_DELETE;
      case 0x5B:
        return KEY_LEFTMETA;
      case 0x5C:
        return KEY_RIGHTMETA;
      case 0x5D:
        return KEY_COMPOSE;
      case 0x6A:
        return KEY_KPASTERISK;
      case 0x6B:
        return KEY_KPPLUS;
      case 0x6D:
        return KEY_KPMINUS;
      case 0x6E:
        return KEY_KPDOT;
      case 0x6F:
        return KEY_KPSLASH;
      case 0x90:
        return KEY_NUMLOCK;
      case 0x91:
        return KEY_SCROLLLOCK;
      case 0xAD:
        return KEY_MUTE;
      case 0xAE:
        return KEY_VOLUMEDOWN;
      case 0xAF:
        return KEY_VOLUMEUP;
      case 0xB0:
        return KEY_NEXTSONG;
      case 0xB1:
        return KEY_PREVIOUSSONG;
      case 0xB2:
        return KEY_STOPCD;
      case 0xB3:
        return KEY_PLAYPAUSE;
      case 0xBA:
        return KEY_SEMICOLON;
      case 0xBB:
        return KEY_EQUAL;
      case 0xBC:
        return KEY_COMMA;
      case 0xBD:
        return KEY_MINUS;
      case 0xBE:
        return KEY_DOT;
      case 0xBF:
        return KEY_SLASH;
      case 0xC0:
        return KEY_GRAVE;
      case 0xDB:
        return KEY_LEFTBRACE;
      case 0xDC:
        return KEY_BACKSLASH;
      case 0xDD:
        return KEY_RIGHTBRACE;
      case 0xDE:
        return KEY_APOSTROPHE;
      case 0xE2:
        return KEY_102ND;
      case 0x100:
        return KEY_UNDO;
      case 0x101:
        return KEY_CUT;
      case 0x102:
        return KEY_COPY;
      case 0x103:
        return KEY_PASTE;
      default:
        return 0;
    }
  }

  /** @brief Decode valid UTF-8 byte stream into Unicode codepoints (skipping NUL and invalid sequences). */
  inline std::vector<std::uint32_t> decode_utf8_codepoints(const char *utf8, int size) {
    std::vector<std::uint32_t> out;
    if (!utf8 || size <= 0) {
      return out;
    }
    const auto *p = reinterpret_cast<const unsigned char *>(utf8);
    int i = 0;
    while (i < size) {
      const unsigned char c0 = p[i];
      std::uint32_t cp = 0;
      int len = 0;
      if (c0 < 0x80) {
        cp = c0;
        len = 1;
      } else if ((c0 & 0xE0) == 0xC0 && i + 1 < size && (p[i + 1] & 0xC0) == 0x80) {
        cp = ((c0 & 0x1FU) << 6) | (p[i + 1] & 0x3FU);
        len = 2;
        if (cp < 0x80) {
          cp = 0;
        }
      } else if ((c0 & 0xF0) == 0xE0 && i + 2 < size && (p[i + 1] & 0xC0) == 0x80 && (p[i + 2] & 0xC0) == 0x80) {
        cp = ((c0 & 0x0FU) << 12) | ((p[i + 1] & 0x3FU) << 6) | (p[i + 2] & 0x3FU);
        len = 3;
        if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) {
          cp = 0;
        }
      } else if ((c0 & 0xF8) == 0xF0 && i + 3 < size && (p[i + 1] & 0xC0) == 0x80 && (p[i + 2] & 0xC0) == 0x80 && (p[i + 3] & 0xC0) == 0x80) {
        cp = ((c0 & 0x07U) << 18) | ((p[i + 1] & 0x3FU) << 12) | ((p[i + 2] & 0x3FU) << 6) | (p[i + 3] & 0x3FU);
        len = 4;
        if (cp < 0x10000 || cp > 0x10FFFF) {
          cp = 0;
        }
      } else {
        ++i;
        continue;
      }
      i += len;
      if (cp != 0) {
        out.push_back(cp);
      }
    }
    return out;
  }

  /** @brief Build a self-contained US XKB keymap string, optionally binding spare evdev key 240 (<I248>) to `unicode_cp`. */
  inline std::string build_xkb_keymap(std::uint32_t unicode_cp = 0) {
    std::string out;
    out.reserve(5200);
    out +=
      "xkb_keymap {\n"
      "xkb_keycodes \"sds\" {\n"
      "  minimum = 8;\n"
      "  maximum = 255;\n"
      "  <ESC> = 9; <AE01> = 10; <AE02> = 11; <AE03> = 12; <AE04> = 13; <AE05> = 14;\n"
      "  <AE06> = 15; <AE07> = 16; <AE08> = 17; <AE09> = 18; <AE10> = 19; <AE11> = 20;\n"
      "  <AE12> = 21; <BKSP> = 22; <TAB> = 23; <AD01> = 24; <AD02> = 25; <AD03> = 26;\n"
      "  <AD04> = 27; <AD05> = 28; <AD06> = 29; <AD07> = 30; <AD08> = 31; <AD09> = 32;\n"
      "  <AD10> = 33; <AD11> = 34; <AD12> = 35; <RTRN> = 36; <LCTL> = 37; <AC01> = 38;\n"
      "  <AC02> = 39; <AC03> = 40; <AC04> = 41; <AC05> = 42; <AC06> = 43; <AC07> = 44;\n"
      "  <AC08> = 45; <AC09> = 46; <AC10> = 47; <AC11> = 48; <TLDE> = 49; <LFSH> = 50;\n"
      "  <BKSL> = 51; <AB01> = 52; <AB02> = 53; <AB03> = 54; <AB04> = 55; <AB05> = 56;\n"
      "  <AB06> = 57; <AB07> = 58; <AB08> = 59; <AB09> = 60; <AB10> = 61; <RTSH> = 62;\n"
      "  <KPMU> = 63; <LALT> = 64; <SPCE> = 65; <CAPS> = 66; <FK01> = 67; <FK02> = 68;\n"
      "  <FK03> = 69; <FK04> = 70; <FK05> = 71; <FK06> = 72; <FK07> = 73; <FK08> = 74;\n"
      "  <FK09> = 75; <FK10> = 76; <NMLK> = 77; <SCLK> = 78; <KP7> = 79; <KP8> = 80;\n"
      "  <KP9> = 81; <KPSU> = 82; <KP4> = 83; <KP5> = 84; <KP6> = 85; <KPAD> = 86;\n"
      "  <KP1> = 87; <KP2> = 88; <KP3> = 89; <KP0> = 90; <KPDL> = 91; <LSGT> = 94;\n"
      "  <FK11> = 95; <FK12> = 96; <KPEN> = 104; <RCTL> = 105; <KPDV> = 106; <PRSC> = 107;\n"
      "  <RALT> = 108; <HOME> = 110; <UP> = 111; <PGUP> = 112; <LEFT> = 113; <RGHT> = 114;\n"
      "  <END> = 115; <DOWN> = 116; <PGDN> = 117; <INS> = 118; <DELE> = 119;\n"
      "  <MUTE> = 121; <VOL-> = 122; <VOL+> = 123; <PAUS> = 127; <LWIN> = 133; <RWIN> = 134;\n"
      "  <COMP> = 135; <STOP> = 136; <UNDO> = 139; <COPY> = 141; <PAST> = 143; <CUT> = 145;\n"
      "  <I171> = 171; <I172> = 172; <I173> = 173;\n"
      "  <FK13> = 191; <FK14> = 192; <FK15> = 193; <FK16> = 194; <FK17> = 195; <FK18> = 196;\n"
      "  <FK19> = 197; <FK20> = 198; <FK21> = 199; <FK22> = 200; <FK23> = 201; <FK24> = 202;\n"
      "  <I248> = 248;\n"
      "};\n"
      "xkb_types \"sds\" {\n"
      "  virtual_modifiers NumLock;\n"
      "  type \"ONE_LEVEL\" { modifiers = none; map[none] = Level1; level_name[Level1] = \"Any\"; };\n"
      "  type \"TWO_LEVEL\" {\n"
      "    modifiers = Shift;\n"
      "    map[Shift] = Level2;\n"
      "    level_name[Level1] = \"Base\";\n"
      "    level_name[Level2] = \"Shift\";\n"
      "  };\n"
      "  type \"ALPHABETIC\" {\n"
      "    modifiers = Shift + Lock;\n"
      "    map[none] = Level1;\n"
      "    map[Shift] = Level2;\n"
      "    map[Lock] = Level2;\n"
      "    map[Shift+Lock] = Level1;\n"
      "    level_name[Level1] = \"Base\";\n"
      "    level_name[Level2] = \"Caps\";\n"
      "  };\n"
      "  type \"KEYPAD\" {\n"
      "    modifiers = Shift + NumLock;\n"
      "    map[none] = Level1;\n"
      "    map[Shift] = Level2;\n"
      "    map[NumLock] = Level2;\n"
      "    map[Shift+NumLock] = Level1;\n"
      "    level_name[Level1] = \"Base\";\n"
      "    level_name[Level2] = \"Number\";\n"
      "  };\n"
      "};\n"
      "xkb_compat \"sds\" {\n"
      "  virtual_modifiers NumLock;\n"
      "  interpret.useModMapMods = AnyLevel;\n"
      "  interpret.repeat = False;\n"
      "  interpret Shift_L+AnyOf(all) { action = SetMods(modifiers=Shift,clearLocks); };\n"
      "  interpret Shift_R+AnyOf(all) { action = SetMods(modifiers=Shift,clearLocks); };\n"
      "  interpret Control_L+AnyOf(all) { action = SetMods(modifiers=Control); };\n"
      "  interpret Control_R+AnyOf(all) { action = SetMods(modifiers=Control); };\n"
      "  interpret Alt_L+AnyOf(all) { action = SetMods(modifiers=Mod1); };\n"
      "  interpret Alt_R+AnyOf(all) { action = SetMods(modifiers=Mod1); };\n"
      "  interpret Super_L+AnyOf(all) { action = SetMods(modifiers=Mod4); };\n"
      "  interpret Super_R+AnyOf(all) { action = SetMods(modifiers=Mod4); };\n"
      "  interpret Caps_Lock+AnyOf(all) { action = LockMods(modifiers=Lock); };\n"
      "  interpret Num_Lock+AnyOf(all) { virtualModifier = NumLock; action = LockMods(modifiers=NumLock); };\n"
      "};\n"
      "xkb_symbols \"sds\" {\n"
      "  key <ESC>  { [ Escape ] };\n"
      "  key <AE01> { [ 1, exclam ] }; key <AE02> { [ 2, at ] }; key <AE03> { [ 3, numbersign ] };\n"
      "  key <AE04> { [ 4, dollar ] }; key <AE05> { [ 5, percent ] }; key <AE06> { [ 6, asciicircum ] };\n"
      "  key <AE07> { [ 7, ampersand ] }; key <AE08> { [ 8, asterisk ] }; key <AE09> { [ 9, parenleft ] };\n"
      "  key <AE10> { [ 0, parenright ] }; key <AE11> { [ minus, underscore ] }; key <AE12> { [ equal, plus ] };\n"
      "  key <BKSP> { [ BackSpace ] }; key <TAB> { [ Tab, ISO_Left_Tab ] };\n"
      "  key <AD01> { [ q, Q ] }; key <AD02> { [ w, W ] }; key <AD03> { [ e, E ] }; key <AD04> { [ r, R ] };\n"
      "  key <AD05> { [ t, T ] }; key <AD06> { [ y, Y ] }; key <AD07> { [ u, U ] }; key <AD08> { [ i, I ] };\n"
      "  key <AD09> { [ o, O ] }; key <AD10> { [ p, P ] }; key <AD11> { [ bracketleft, braceleft ] };\n"
      "  key <AD12> { [ bracketright, braceright ] }; key <RTRN> { [ Return ] };\n"
      "  key <AC01> { [ a, A ] }; key <AC02> { [ s, S ] }; key <AC03> { [ d, D ] }; key <AC04> { [ f, F ] };\n"
      "  key <AC05> { [ g, G ] }; key <AC06> { [ h, H ] }; key <AC07> { [ j, J ] }; key <AC08> { [ k, K ] };\n"
      "  key <AC09> { [ l, L ] }; key <AC10> { [ semicolon, colon ] }; key <AC11> { [ apostrophe, quotedbl ] };\n"
      "  key <TLDE> { [ grave, asciitilde ] }; key <BKSL> { [ backslash, bar ] };\n"
      "  key <AB01> { [ z, Z ] }; key <AB02> { [ x, X ] }; key <AB03> { [ c, C ] }; key <AB04> { [ v, V ] };\n"
      "  key <AB05> { [ b, B ] }; key <AB06> { [ n, N ] }; key <AB07> { [ m, M ] };\n"
      "  key <AB08> { [ comma, less ] }; key <AB09> { [ period, greater ] }; key <AB10> { [ slash, question ] };\n"
      "  key <LSGT> { [ less, greater ] }; key <SPCE> { [ space ] };\n"
      "  key <LFSH> { [ Shift_L ] }; key <RTSH> { [ Shift_R ] };\n"
      "  key <LCTL> { [ Control_L ] }; key <RCTL> { [ Control_R ] };\n"
      "  key <LALT> { [ Alt_L ] }; key <RALT> { [ Alt_R ] };\n"
      "  key <LWIN> { [ Super_L ] }; key <RWIN> { [ Super_R ] };\n"
      "  key <CAPS> { [ Caps_Lock ] }; key <NMLK> { [ Num_Lock ] }; key <SCLK> { [ Scroll_Lock ] };\n"
      "  key <FK01> { [ F1 ] }; key <FK02> { [ F2 ] }; key <FK03> { [ F3 ] }; key <FK04> { [ F4 ] };\n"
      "  key <FK05> { [ F5 ] }; key <FK06> { [ F6 ] }; key <FK07> { [ F7 ] }; key <FK08> { [ F8 ] };\n"
      "  key <FK09> { [ F9 ] }; key <FK10> { [ F10 ] }; key <FK11> { [ F11 ] }; key <FK12> { [ F12 ] };\n"
      "  key <FK13> { [ F13 ] }; key <FK14> { [ F14 ] }; key <FK15> { [ F15 ] }; key <FK16> { [ F16 ] };\n"
      "  key <FK17> { [ F17 ] }; key <FK18> { [ F18 ] }; key <FK19> { [ F19 ] }; key <FK20> { [ F20 ] };\n"
      "  key <FK21> { [ F21 ] }; key <FK22> { [ F22 ] }; key <FK23> { [ F23 ] }; key <FK24> { [ F24 ] };\n"
      "  key <KP7>  { type=\"KEYPAD\", [ KP_Home, KP_7 ] }; key <KP8> { type=\"KEYPAD\", [ KP_Up, KP_8 ] };\n"
      "  key <KP9>  { type=\"KEYPAD\", [ KP_Prior, KP_9 ] }; key <KPSU> { [ KP_Subtract ] };\n"
      "  key <KP4>  { type=\"KEYPAD\", [ KP_Left, KP_4 ] }; key <KP5> { type=\"KEYPAD\", [ KP_Begin, KP_5 ] };\n"
      "  key <KP6>  { type=\"KEYPAD\", [ KP_Right, KP_6 ] }; key <KPAD> { [ KP_Add ] };\n"
      "  key <KP1>  { type=\"KEYPAD\", [ KP_End, KP_1 ] }; key <KP2> { type=\"KEYPAD\", [ KP_Down, KP_2 ] };\n"
      "  key <KP3>  { type=\"KEYPAD\", [ KP_Next, KP_3 ] }; key <KP0> { type=\"KEYPAD\", [ KP_Insert, KP_0 ] };\n"
      "  key <KPDL> { type=\"KEYPAD\", [ KP_Delete, KP_Decimal ] };\n"
      "  key <KPEN> { [ KP_Enter ] }; key <KPDV> { [ KP_Divide ] }; key <KPMU> { [ KP_Multiply ] };\n"
      "  key <HOME> { [ Home ] }; key <UP> { [ Up ] }; key <PGUP> { [ Prior ] }; key <LEFT> { [ Left ] };\n"
      "  key <RGHT> { [ Right ] }; key <END> { [ End ] }; key <DOWN> { [ Down ] }; key <PGDN> { [ Next ] };\n"
      "  key <INS>  { [ Insert ] }; key <DELE> { [ Delete ] }; key <PRSC> { [ Print ] };\n"
      "  key <PAUS> { [ Pause ] }; key <COMP> { [ Menu ] };\n"
      "  key <MUTE> { [ XF86AudioMute ] }; key <VOL-> { [ XF86AudioLowerVolume ] }; key <VOL+> { [ XF86AudioRaiseVolume ] };\n"
      "  key <STOP> { [ XF86AudioStop ] }; key <UNDO> { [ Undo ] }; key <COPY> { [ XF86Copy ] };\n"
      "  key <PAST> { [ XF86Paste ] }; key <CUT> { [ XF86Cut ] };\n"
      "  key <I171> { [ XF86AudioNext ] }; key <I172> { [ XF86AudioPlay ] }; key <I173> { [ XF86AudioPrev ] };\n";
    if (unicode_cp != 0) {
      char buf[64];
      std::snprintf(buf, sizeof(buf), "  key <I248> { type=\"ONE_LEVEL\", [ U%04X ] };\n", unicode_cp);
      out += buf;
    } else {
      out += "  key <I248> { [ NoSymbol ] };\n";
    }
    out +=
      "  modifier_map Shift   { <LFSH>, <RTSH> };\n"
      "  modifier_map Lock    { <CAPS> };\n"
      "  modifier_map Control { <LCTL>, <RCTL> };\n"
      "  modifier_map Mod1    { <LALT>, <RALT> };\n"
      "  modifier_map Mod2    { <NMLK> };\n"
      "  modifier_map Mod4    { <LWIN>, <RWIN> };\n"
      "};\n"
      "};\n";
    return out;
  }

  /** @brief Virtual pointer + keyboard connection confined to a private local Wayland compositor. */
  class session_t {
  public:
    session_t() {
      connect_locked();
    }

    ~session_t() {
      const std::lock_guard lock {mutex_};
      reset_all();
    }

    session_t(const session_t &) = delete;
    session_t &operator=(const session_t &) = delete;

    /** @brief Report whether the private compositor accepted the connection and is still alive. */
    explicit operator bool() const {
      const std::lock_guard lock {mutex_};
      return is_connection_alive_locked();
    }

    /**
     * @brief Ensure the virtual pointer and keyboard are connected, bypassing reconnect cooldown.
     *
     * @return True if the Wayland virtual pointer and keyboard session is connected and healthy.
     */
    bool ensure_connected() {
      const std::lock_guard lock {mutex_};
      return ensure_connected_locked(true);
    }

    /** @brief Disconnect the private Wayland virtual input session and reset cached state. */
    void disconnect() {
      const std::lock_guard lock {mutex_};
      reset_all();
    }

    /** @brief Send a relative pointer motion event, retrying once on a broken compositor connection. */
    void move(int dx, int dy) {
      const std::lock_guard lock {mutex_};
      send_with_retry_locked([&] {
        zwlr_virtual_pointer_v1_motion(
          pointer_,
          now_ms(),
          wl_fixed_from_int(std::clamp(dx, -32767, 32767)),
          wl_fixed_from_int(std::clamp(dy, -32767, 32767))
        );
        zwlr_virtual_pointer_v1_frame(pointer_);
        return true;
      });
    }

    /** @brief Send an absolute pointer motion event, retrying once on a broken compositor connection. */
    void absolute(float x, float y, int width, int height) {
      const std::lock_guard lock {mutex_};
      if (!std::isfinite(x) || !std::isfinite(y)) {
        return;
      }
      const std::uint32_t w = width > 0 ? static_cast<std::uint32_t>(width) : 1920u;
      const std::uint32_t h = height > 0 ? static_cast<std::uint32_t>(height) : 1080u;
      const auto cx = static_cast<std::uint32_t>(std::clamp(x, 0.f, static_cast<float>(w - 1)));
      const auto cy = static_cast<std::uint32_t>(std::clamp(y, 0.f, static_cast<float>(h - 1)));
      send_with_retry_locked([&] {
        zwlr_virtual_pointer_v1_motion_absolute(pointer_, now_ms(), cx, cy, w, h);
        zwlr_virtual_pointer_v1_frame(pointer_);
        return true;
      });
    }

    /** @brief Send a mouse button event, retrying once on a broken compositor connection. */
    void button(int button, bool release) {
      constexpr std::array<std::uint32_t, 5> buttons {BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_SIDE, BTN_EXTRA};
      const std::lock_guard lock {mutex_};
      if (button < 1 || button > static_cast<int>(buttons.size())) {
        return;
      }
      if (!release) {
        locked_resync_pending_ = true;
      }
      send_with_retry_locked([&] {
        zwlr_virtual_pointer_v1_button(
          pointer_,
          now_ms(),
          buttons[button - 1],
          release ? WL_POINTER_BUTTON_STATE_RELEASED : WL_POINTER_BUTTON_STATE_PRESSED
        );
        zwlr_virtual_pointer_v1_frame(pointer_);
        return true;
      });
    }

    /** @brief Accumulate high-resolution wheel distance and send discrete scroll steps. */
    void scroll(int distance, bool horizontal) {
      const std::lock_guard lock {mutex_};
      if (!ensure_connected_locked()) {
        return;
      }
      auto &remainder = horizontal ? horizontal_remainder_ : vertical_remainder_;
      const int total = remainder + std::clamp(distance, -32767, 32767);
      const int steps = total / 120;
      remainder = total % 120;
      if (!steps) {
        return;
      }
      // Positive Moonlight vertical distance scrolls up (negative Wayland axis).
      const int signed_steps = horizontal ? steps : -steps;
      const auto axis = horizontal ? WL_POINTER_AXIS_HORIZONTAL_SCROLL : WL_POINTER_AXIS_VERTICAL_SCROLL;
      send_after_connect_locked([&] {
        const auto t = now_ms();
        zwlr_virtual_pointer_v1_axis_source(pointer_, WL_POINTER_AXIS_SOURCE_WHEEL);
        zwlr_virtual_pointer_v1_axis_discrete(pointer_, t, axis, wl_fixed_from_double(signed_steps * 15.0), signed_steps);
        zwlr_virtual_pointer_v1_frame(pointer_);
        return true;
      });
    }

    /** @brief Send a keyboard key event and sync modifier state, retrying once on disconnect. */
    void key(std::uint16_t vk, bool release, bool extended) {
      const std::lock_guard lock {mutex_};
      const auto ev = vk_to_evdev(vk, extended);
      if (!ev || !key_deduper_.should_emit(ev, release)) {
        return;
      }
      const bool is_lock_key = (ev == KEY_NUMLOCK || ev == KEY_CAPSLOCK);
      const auto now = std::chrono::steady_clock::now();
      if (!release && !is_lock_key && last_key_time_ != std::chrono::steady_clock::time_point {} && (now - last_key_time_) >= kLockedResyncIdleThreshold) {
        locked_resync_pending_ = true;
      }
      modifier_state_tracker_t committed_mods {};
      bool pulsed = false;
      if (send_with_retry_locked([&] {
            pulsed = !release && !is_lock_key && should_pulse_locked_resync(mods_.mods_locked, locked_resync_pending_);
            if (pulsed) {
              emit_modifiers_locked(mods_, true);
            }
            zwp_virtual_keyboard_v1_key(
              keyboard_,
              now_ms(),
              ev,
              release ? WL_KEYBOARD_KEY_STATE_RELEASED : WL_KEYBOARD_KEY_STATE_PRESSED
            );
            committed_mods = mods_.updated(ev, release);
            emit_modifiers_locked(committed_mods, false);
            return true;
          })) {
        key_deduper_.record(ev, release);
        mods_ = committed_mods;
        last_key_time_ = now;
        if (pulsed || is_lock_key) {
          locked_resync_pending_ = false;
        }
        if (!release && is_focus_changing_key(ev, committed_mods.mods_depressed)) {
          locked_resync_pending_ = true;
        }
      }
    }

    /** @brief Synchronize locked Num Lock and/or Caps Lock state with the private Wayland compositor. */
    bool sync_locks(std::optional<bool> num_lock, std::optional<bool> caps_lock) {
      if (!num_lock.has_value() && !caps_lock.has_value()) {
        return true;
      }
      const std::lock_guard lock {mutex_};
      modifier_state_tracker_t committed_mods {};
      if (send_with_retry_locked([&] {
            committed_mods = mods_.synced_locks(num_lock, caps_lock);
            emit_modifiers_locked(committed_mods, true);
            return true;
          })) {
        mods_ = committed_mods;
        locked_resync_pending_ = false;
        return true;
      }
      return false;
    }

    /** @brief Mark locked modifiers stale and immediately pulse them if connected with non-zero locked state. */
    void resync_locked_modifiers() {
      const std::lock_guard lock {mutex_};
      locked_resync_pending_ = true;
      if (is_connection_alive_locked() && mods_.mods_locked != 0) {
        emit_modifiers_locked(mods_, true);
        if (flush_or_reset_locked()) {
          locked_resync_pending_ = false;
        }
      }
    }

    /** @brief Type UTF-8 codepoints via a temporary XKB binding, retrying once on disconnect. */
    void unicode(const char *utf8, int size) {
      const auto cps = decode_utf8_codepoints(utf8, size);
      if (cps.empty()) {
        return;
      }
      const std::lock_guard lock {mutex_};
      constexpr std::uint32_t unicode_evdev_key = 240;  // KEY_UNKNOWN -> XKB <I248> (240 + 8)
      send_with_retry_locked([&] {
        for (const auto cp : cps) {
          if (last_unicode_cp_ != cp) {
            if (!upload_keymap(build_xkb_keymap(cp))) {
              reset_all();
              return false;
            }
            last_unicode_cp_ = cp;
            zwp_virtual_keyboard_v1_modifiers(keyboard_, mods_.mods_depressed, 0, mods_.mods_locked, 0);
          }
          const auto t = now_ms();
          zwp_virtual_keyboard_v1_key(keyboard_, t, unicode_evdev_key, WL_KEYBOARD_KEY_STATE_PRESSED);
          zwp_virtual_keyboard_v1_key(keyboard_, t, unicode_evdev_key, WL_KEYBOARD_KEY_STATE_RELEASED);
        }
        return true;
      });
    }

  private:
    struct wl_disconnect_t {
      void operator()(wl_display *d) const {
        if (d) {
          wl_display_disconnect(d);
        }
      }
    };

    static std::uint32_t now_ms() {
      const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()
      )
                        .count();
      return static_cast<std::uint32_t>(ms & 0xFFFFFFFFu);
    }

    bool upload_keymap(const std::string &keymap) {
      const int fd = memfd_create("sds-xkb-keymap", MFD_CLOEXEC);
      if (fd < 0) {
        return false;
      }
      const std::size_t len = keymap.size() + 1;  // Include trailing NUL for XKB clients.
      std::size_t off = 0;
      bool ok = true;
      while (off < len) {
        const ssize_t n = ::write(fd, keymap.c_str() + off, len - off);
        if (n < 0) {
          if (errno == EINTR) {
            continue;
          }
          ok = false;
          break;
        }
        off += static_cast<std::size_t>(n);
      }
      if (ok && ::lseek(fd, 0, SEEK_SET) == 0) {
        zwp_virtual_keyboard_v1_keymap(keyboard_, WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1, fd, static_cast<std::uint32_t>(len));
      } else {
        ok = false;
      }
      ::close(fd);
      return ok;
    }

    bool is_connection_alive_locked() const {
      return display_ && pointer_ && keyboard_ && wl_display_get_error(display_.get()) == 0 && platf::private_input::socket_fd_is_alive(wl_display_get_fd(display_.get()));
    }

    /**
     * @brief Non-blocking drain of pending Wayland events.
     *
     * @return True if the connection remains healthy, or false if the socket failed or hung up.
     */
    bool drain_events_locked() {
      if (!display_) {
        return false;
      }
      while (wl_display_prepare_read(display_.get()) != 0) {
        if (wl_display_dispatch_pending(display_.get()) < 0) {
          return false;
        }
      }
      while (wl_display_flush(display_.get()) < 0) {
        if (errno == EINTR) {
          continue;
        }
        if (errno == EAGAIN) {
          break;
        }
        wl_display_cancel_read(display_.get());
        return false;
      }

      struct pollfd pfd {};
      pfd.fd = wl_display_get_fd(display_.get());
      pfd.events = POLLIN;
      int pr = 0;
      do {
        pr = ::poll(&pfd, 1, 0);
      } while (pr < 0 && errno == EINTR);

      if (pr < 0) {
        wl_display_cancel_read(display_.get());
        return false;
      }
      if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        wl_display_cancel_read(display_.get());
        return false;
      }
      if (pr > 0 && (pfd.revents & POLLIN) != 0) {
        if (wl_display_read_events(display_.get()) < 0) {
          return false;
        }
        if (wl_display_dispatch_pending(display_.get()) < 0) {
          return false;
        }
      } else {
        wl_display_cancel_read(display_.get());
      }
      return wl_display_get_error(display_.get()) == 0;
    }

    bool ensure_connected_locked(bool bypass_cooldown = false) {
      if (is_connection_alive_locked() && drain_events_locked()) {
        return true;
      }
      reset_all();
      if (!reconnect_throttle_.allow_attempt(bypass_cooldown)) {
        return false;
      }
      return connect_locked();
    }

    void emit_modifiers_locked(const modifier_state_tracker_t &mods, bool force_locked_resync) {
      if (should_pulse_locked_resync(mods.mods_locked, force_locked_resync)) {
        // Pulse 0 -> mods_locked so wlroots emits wl_keyboard.modifiers even when the virtual
        // keyboard already held the same locked mask (works around compositors whose seat
        // focus path resets newly focused windows from an empty physical keyboard_group).
        zwp_virtual_keyboard_v1_modifiers(keyboard_, mods.mods_depressed, 0, 0, 0);
      }
      zwp_virtual_keyboard_v1_modifiers(keyboard_, mods.mods_depressed, 0, mods.mods_locked, 0);
    }

    bool connect_locked() {
      const auto *target = std::getenv("SUNSHINE_PRIVATE_WAYLAND_INPUT");
      const auto *display = std::getenv("WAYLAND_DISPLAY");
      const auto *xdg_runtime = std::getenv("XDG_RUNTIME_DIR");
      const auto uid = geteuid();
      std::string dir_path;
      std::string sock_path;
      if (!target || !display || !validate_private_socket_paths(uid, target, display, xdg_runtime ? xdg_runtime : "", &dir_path, &sock_path)) {
        reconnect_throttle_.record_failure();
        return false;
      }

      struct stat dir {}, sock {};
      if (lstat(dir_path.c_str(), &dir) != 0 || !S_ISDIR(dir.st_mode) || dir.st_uid != uid || (dir.st_mode & 0077) != 0 || lstat(sock_path.c_str(), &sock) != 0 || !S_ISSOCK(sock.st_mode) || sock.st_uid != uid || (sock.st_mode & 0077) != 0) {
        reconnect_throttle_.record_failure();
        return false;
      }

      display_.reset(wl_display_connect(display));
      if (!display_) {
        reconnect_throttle_.record_failure();
        return false;
      }

      static constexpr wl_registry_listener reg_listener = {
        .global = [](void *data, wl_registry *reg, std::uint32_t name, const char *iface, std::uint32_t ver) {
          auto *s = static_cast<session_t *>(data);
          const std::string_view iface_sv {iface};
          if (iface_sv == wl_seat_interface.name && !s->seat_) {
            s->seat_ = static_cast<wl_seat *>(wl_registry_bind(reg, name, &wl_seat_interface, std::min(ver, 7u)));
          } else if (iface_sv == zwlr_virtual_pointer_manager_v1_interface.name && !s->ptr_mgr_) {
            s->ptr_mgr_ = static_cast<zwlr_virtual_pointer_manager_v1 *>(
              wl_registry_bind(reg, name, &zwlr_virtual_pointer_manager_v1_interface, std::min(ver, 2u))
            );
          } else if (iface_sv == zwp_virtual_keyboard_manager_v1_interface.name && !s->kbd_mgr_) {
            s->kbd_mgr_ = static_cast<zwp_virtual_keyboard_manager_v1 *>(
              wl_registry_bind(reg, name, &zwp_virtual_keyboard_manager_v1_interface, 1u)
            );
          }
        },
        .global_remove = [](void *, wl_registry *, std::uint32_t) {
        },
      };

      registry_ = wl_display_get_registry(display_.get());
      if (!registry_) {
        reset_all();
        reconnect_throttle_.record_failure();
        return false;
      }
      wl_registry_add_listener(registry_, &reg_listener, this);
      wl_display_roundtrip(display_.get());
      wl_registry_destroy(registry_);
      registry_ = nullptr;

      if (!seat_ || !ptr_mgr_ || !kbd_mgr_) {
        reset_all();
        reconnect_throttle_.record_failure();
        return false;
      }

      pointer_ = zwlr_virtual_pointer_manager_v1_create_virtual_pointer(ptr_mgr_, seat_);
      keyboard_ = zwp_virtual_keyboard_manager_v1_create_virtual_keyboard(kbd_mgr_, seat_);
      if (!pointer_ || !keyboard_ || !upload_keymap(build_xkb_keymap(0))) {
        reset_all();
        reconnect_throttle_.record_failure();
        return false;
      }
      zwp_virtual_keyboard_v1_modifiers(keyboard_, mods_.mods_depressed, 0, mods_.mods_locked, 0);
      if (wl_display_roundtrip(display_.get()) < 0) {
        reset_all();
        reconnect_throttle_.record_failure();
        return false;
      }
      reconnect_throttle_.record_success();
      locked_resync_pending_ = true;
      last_key_time_ = {};
      return true;
    }

    /**
     * @brief Flush queued Wayland requests or reset the session on socket/protocol failure.
     *
     * @return True if queued requests flushed without error, or false after resetting the session.
     */
    bool flush_or_reset_locked() {
      if (!display_) {
        return false;
      }
      while (wl_display_flush(display_.get()) < 0) {
        if (errno == EINTR) {
          continue;
        }
        if (errno == EAGAIN) {
          break;
        }
        reset_all();
        return false;
      }
      if (wl_display_get_error(display_.get()) != 0) {
        reset_all();
        return false;
      }
      return true;
    }

    /**
     * @brief Execute a Wayland input emission closure on a connected session and retry once on flush failure.
     *
     * @tparam Fn Callable taking no arguments and returning `bool`.
     * @param fn Input emission callable executed while `mutex_` is held and the session is connected.
     * @return True if emission and flush succeeded on the initial or retried attempt.
     */
    template<typename Fn>
    bool send_after_connect_locked(Fn &&fn) {
      if (fn() && flush_or_reset_locked()) {
        return true;
      }
      if (!ensure_connected_locked(true)) {
        return false;
      }
      return fn() && flush_or_reset_locked();
    }

    /**
     * @brief Ensure the session is connected, execute a Wayland input emission closure, and retry once on disconnect.
     *
     * @tparam Fn Callable taking no arguments and returning `bool`.
     * @param fn Input emission callable executed while `mutex_` is held.
     * @return True if the connection was ready and emission plus flush succeeded.
     */
    template<typename Fn>
    bool send_with_retry_locked(Fn &&fn) {
      if (!ensure_connected_locked()) {
        return false;
      }
      return send_after_connect_locked(std::forward<Fn>(fn));
    }

    void reset_all() {
      if (keyboard_) {
        zwp_virtual_keyboard_v1_destroy(keyboard_);
        keyboard_ = nullptr;
      }
      if (pointer_) {
        zwlr_virtual_pointer_v1_destroy(pointer_);
        pointer_ = nullptr;
      }
      if (kbd_mgr_) {
        zwp_virtual_keyboard_manager_v1_destroy(kbd_mgr_);
        kbd_mgr_ = nullptr;
      }
      if (ptr_mgr_) {
        zwlr_virtual_pointer_manager_v1_destroy(ptr_mgr_);
        ptr_mgr_ = nullptr;
      }
      if (seat_) {
        wl_seat_destroy(seat_);
        seat_ = nullptr;
      }
      if (registry_) {
        wl_registry_destroy(registry_);
        registry_ = nullptr;
      }
      display_.reset();
      vertical_remainder_ = 0;
      horizontal_remainder_ = 0;
      mods_.reset_depressed();
      key_deduper_.reset();
      last_unicode_cp_ = 0;
      locked_resync_pending_ = false;
      last_key_time_ = {};
    }

    static constexpr auto kLockedResyncIdleThreshold = std::chrono::milliseconds(500);

    std::unique_ptr<wl_display, wl_disconnect_t> display_;
    wl_registry *registry_ = nullptr;
    wl_seat *seat_ = nullptr;
    zwlr_virtual_pointer_manager_v1 *ptr_mgr_ = nullptr;
    zwp_virtual_keyboard_manager_v1 *kbd_mgr_ = nullptr;
    zwlr_virtual_pointer_v1 *pointer_ = nullptr;
    zwp_virtual_keyboard_v1 *keyboard_ = nullptr;
    mutable std::mutex mutex_;
    platf::private_input::reconnect_throttle_t reconnect_throttle_;
    int vertical_remainder_ = 0;
    int horizontal_remainder_ = 0;
    modifier_state_tracker_t mods_;
    key_press_deduper_t key_deduper_;
    std::uint32_t last_unicode_cp_ = 0;
    bool locked_resync_pending_ = false;
    std::chrono::steady_clock::time_point last_key_time_ {};
  };
}  // namespace platf::wayland_virtual_input
