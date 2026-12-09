/**
 * @file src/platform/linux/wayland_display_mode.h
 * @brief Wayland wlr-output-management host resolution switching and revert utilities.
 */
#pragma once

// standard includes
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace platf::wayland_mode {

  /**
   * @brief Lightweight Wayland output head descriptor used for target head selection.
   */
  struct head_candidate_t {
    std::string name;  ///< Wayland output head name (e.g. "DP-1", "HDMI-A-1").
    bool enabled = false;  ///< Whether the head is currently enabled in the compositor.
    bool finished = false;  ///< Whether the head has been marked finished/removed.
  };

  /**
   * @brief Select the target Wayland head index matching `preferred_output`, or fall back to an active head.
   *
   * @param heads Enumerated Wayland output heads.
   * @param preferred_output Optional output name or legacy 0-based numeric monitor index.
   * @return Index into `heads`, or `std::nullopt` when no non-finished head exists.
   */
  std::optional<std::size_t> select_target_head_index(
    const std::vector<head_candidate_t> &heads,
    std::string_view preferred_output = {}
  );

  /**
   * @brief Validate client display mode parameters against safe bounds.
   * @details Requires even width in [640, 7680], even height in [480, 4320], fps in [24, 240].
   *
   * @param width Target width in pixels.
   * @param height Target height in pixels.
   * @param fps Target refresh rate in Hz.
   * @return `true` when the requested mode parameters are within allowed bounds.
   */
  bool validate_mode_params(int width, int height, int fps);

  /**
   * @brief Switch the target Wayland output to width x height @ fps and optionally save original mode.
   *
   * @param width Target width in pixels.
   * @param height Target height in pixels.
   * @param fps Target refresh rate in Hz.
   * @param revert When true, remember the pre-stream mode for revert_if_saved(); when false, clear any saved mode.
   * @param preferred_output Optional Wayland output head name or numeric index matching `config::video.output_name`.
   * @return true if already matching or switched cleanly; false on validation or compositor failure.
   */
  bool apply_and_maybe_save(int width, int height, int fps, bool revert, std::string_view preferred_output = {});

  /**
   * @brief Query the active resolution of the target Wayland output non-destructively.
   *
   * @param preferred_output Optional Wayland output head name or numeric index matching `config::video.output_name`.
   * @return Active `{width, height}` in physical pixels when determinable, or `std::nullopt`.
   */
  std::optional<std::pair<int, int>> query_output_resolution(std::string_view preferred_output = {});

  /**
   * @brief Revert to the saved original Wayland display mode if one was stored with revert=true.
   */
  void revert_if_saved();

  /**
   * @brief Return whether an original Wayland display mode is currently saved for revert.
   *
   * @return `true` when a saved Wayland display mode is pending revert.
   */
  bool has_saved_mode();

}  // namespace platf::wayland_mode
