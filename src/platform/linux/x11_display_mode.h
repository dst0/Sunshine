/**
 * @file src/platform/linux/x11_display_mode.h
 * @brief X11 XRandR host resolution switching and CVT 1.2 timing utilities.
 */
#pragma once

// standard includes
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace platf::x11_mode {

  constexpr unsigned long CVT_HSYNC_POSITIVE = 1;  ///< XRandR `RR_HSyncPositive` flag constant.
  constexpr unsigned long CVT_VSYNC_NEGATIVE = 8;  ///< XRandR `RR_VSyncNegative` flag constant.

  /**
   * @brief Pure-C++ VESA CVT 1.2 reduced-blanking display timing parameters.
   */
  struct cvt_mode_t {
    int width = 0;  ///< Active horizontal pixels.
    int height = 0;  ///< Active vertical lines.
    int fps = 0;  ///< Target refresh rate in Hz.
    unsigned long dot_clock_hz = 0;  ///< Pixel clock in Hz.
    unsigned int h_sync_start = 0;  ///< Horizontal sync start pixel.
    unsigned int h_sync_end = 0;  ///< Horizontal sync end pixel.
    unsigned int h_total = 0;  ///< Total horizontal pixels per line.
    unsigned int v_sync_start = 0;  ///< Vertical sync start line.
    unsigned int v_sync_end = 0;  ///< Vertical sync end line.
    unsigned int v_total = 0;  ///< Total vertical lines per frame.
    unsigned long mode_flags = 0;  ///< XRandR sync polarity flags.
    std::string name;  ///< Mode name registered with XRandR.
  };

  /**
   * @brief Lightweight XRandR output descriptor used for target output selection.
   */
  struct output_candidate_t {
    std::string name;  ///< XRandR output name (e.g. "DP-1", "HDMI-0").
    bool connected = false;  ///< True when `connection == RR_Connected`.
    bool has_active_mode = false;  ///< True when assigned to a CRTC with an active mode.
    bool is_primary = false;  ///< True when this output matches `XRRGetOutputPrimary()`.
    std::string pci_slot;  ///< Lowercase PCI bus ID owning this output's DRM connector, when queried.
  };

  /**
   * @brief Select the target X11 output index matching `preferred_output` or `capture_pci_slot`, falling back to primary/first active output.
   *
   * @param outputs Enumerated XRandR outputs in screen-resource order (matching numeric monitor indices in `x11grab`).
   * @param preferred_output Optional output name or legacy 0-based numeric monitor index (`config::video.output_name`).
   * @param capture_pci_slot Optional lowercase PCI slot from an active session capture-adapter override when `preferred_output` is empty.
   * @return Index into `outputs`, or `std::nullopt` when no connected active output exists.
   */
  std::optional<std::size_t> select_target_output_index(
    const std::vector<output_candidate_t> &outputs,
    std::string_view preferred_output = {},
    std::string_view capture_pci_slot = {}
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
   * @brief Compute VESA CVT 1.2 reduced-blanking timing parameters for the given mode.
   *
   * @param width Target width in pixels.
   * @param height Target height in pixels.
   * @param fps Target refresh rate in Hz.
   * @return Populated timings if parameters are valid, or std::nullopt otherwise.
   */
  std::optional<cvt_mode_t> compute_cvt_rb_mode(int width, int height, int fps);

  /**
   * @brief Switch the target X11 output to width x height @ fps and optionally save original mode.
   *
   * @param width Target width in pixels.
   * @param height Target height in pixels.
   * @param fps Target refresh rate in Hz.
   * @param revert When true, remember the pre-stream mode for revert_if_saved(); when false, clear any saved mode.
   * @param preferred_output Optional XRandR output name or numeric index matching `config::video.output_name`.
   * @return true if already matching, skipped on non-X11, or switched cleanly; false on validation/XRandR failure.
   */
  bool apply_and_maybe_save(int width, int height, int fps, bool revert, std::string_view preferred_output = {});

  /**
   * @brief Query the active resolution of the target X11 output non-destructively.
   *
   * @param preferred_output Optional XRandR output name or numeric index matching `config::video.output_name`.
   * @return Active `{width, height}` in physical pixels when determinable, or `std::nullopt`.
   */
  std::optional<std::pair<int, int>> query_output_resolution(std::string_view preferred_output = {});

  /**
   * @brief Revert to the saved original X11 display mode if one was stored with revert=true.
   */
  void revert_if_saved();

  /**
   * @brief Return whether an original X11 display mode is currently saved for revert.
   *
   * @return `true` when a saved X11 display mode is pending revert.
   */
  bool has_saved_mode();

  /**
   * @brief Detect the lowercase PCI bus ID (e.g. "0000:02:00.0") driving the active X11 display, if determinable.
   *
   * @return Lowercase PCI bus ID, or empty string when unavailable.
   */
  std::string detect_active_display_pci();

  /**
   * @brief Find the connected active XRandR output name owned by `pci_slot`, if any.
   *
   * @param pci_slot PCI bus ID (e.g. "0000:02:00.0").
   * @return Matching connected active XRandR output name, or empty string when none matches.
   */
  std::string find_output_name_for_pci(std::string_view pci_slot);

}  // namespace platf::x11_mode
