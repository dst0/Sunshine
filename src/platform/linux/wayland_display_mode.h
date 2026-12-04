/**
 * @file src/platform/linux/wayland_display_mode.h
 * @brief Wayland wlr-output-management host resolution switching and revert utilities.
 */
#pragma once

namespace platf::wayland_mode {

  /**
   * @brief Validate client display mode parameters against safe bounds.
   * @details Requires even width in [640, 7680], even height in [480, 4320], fps in [24, 240].
   */
  bool validate_mode_params(int width, int height, int fps);

  /**
   * @brief Switch the active Wayland output to width x height @ fps and optionally save original mode.
   * @param width Target width in pixels.
   * @param height Target height in pixels.
   * @param fps Target refresh rate in Hz.
   * @param revert When true, remember the pre-stream mode for revert_if_saved(); when false, clear any saved mode.
   * @return true if already matching or switched cleanly; false on validation or compositor failure.
   */
  bool apply_and_maybe_save(int width, int height, int fps, bool revert);

  /**
   * @brief Revert to the saved original Wayland display mode if one was stored with revert=true.
   */
  void revert_if_saved();

  /**
   * @brief Return whether an original Wayland display mode is currently saved for revert.
   */
  bool has_saved_mode();

}  // namespace platf::wayland_mode
