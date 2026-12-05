/**
 * @file src/platform/linux/x11grab.h
 * @brief Declarations for x11 capture.
 */
#pragma once

// standard includes
#include <cstdint>
#include <optional>

// local includes
#include "src/platform/common.h"
#include "src/utility.h"

// X11 Display
extern "C" struct _XDisplay;

namespace egl {
  class cursor_t;
}

namespace platf::x11 {
  struct cursor_ctx_raw_t;
  /**
   * @brief Release cursor context resources.
   *
   * @param ctx Native context object used by the operation or callback.
   */
  void freeCursorCtx(cursor_ctx_raw_t *ctx);
  /**
   * @brief Release display resources.
   *
   * @param xdisplay X11 display connection.
   */
  void freeDisplay(_XDisplay *xdisplay);

  /**
   * @brief XFixes cursor image pointer released with `XFree`.
   */
  using cursor_ctx_t = util::safe_ptr<cursor_ctx_raw_t, &freeCursorCtx>;
  /**
   * @brief X11 display pointer released with `XCloseDisplay`.
   */
  using xdisplay_t = util::safe_ptr<_XDisplay, &freeDisplay>;

  /**
   * @brief X11 cursor image and positioning state used during capture.
   */
  class cursor_t {
  public:
    /**
     * @brief Allocate the underlying object and wrap it in the owning handle.
     *
     * @return Created backend object, or null when creation fails.
     */
    static std::optional<cursor_t> make();

    /**
     * @brief Run the capture loop for this backend.
     *
     * @param img Image or frame object to read from or populate.
     */
    void capture(egl::cursor_t &img);

    /**
     * Capture and blend the cursor into the image
     *
     * img <-- destination image
     * offsetX, offsetY <--- Top left corner of the virtual screen
     * @param img Image or frame object to read from or populate.
     * @param offsetX Offset x.
     * @param offsetY Offset y.
     */
    void blend(img_t &img, int offsetX, int offsetY);

    cursor_ctx_t ctx;  ///< X11 cursor context used to track and blend cursor images.
  };

  /**
   * @brief Convert an XFixes ARGB cursor image into a bounded straight-alpha BGRA8 shape.
   *
   * Sprites larger than `cursor_shape_t::max_dim` are cropped, the hotspot is clamped inside
   * the result, premultiplied colour is un-premultiplied, and a sprite with no visible pixel
   * becomes a hidden shape without pixels.
   *
   * @param pixels Source pixels (one ARGB value per `unsigned long`, `raw_w` per row), or null.
   * @param raw_w Source width.
   * @param raw_h Source height.
   * @param xhot Source hotspot X.
   * @param yhot Source hotspot Y.
   * @param serial Native cursor serial.
   * @param out Replaced with the converted shape.
   */
  void cursor_shape_from_argb(
    const unsigned long *pixels,
    int raw_w,
    int raw_h,
    int xhot,
    int yhot,
    std::uint32_t serial,
    cursor_shape_t &out
  );

  /**
   * @brief Open and initialize the display connection used for capture.
   *
   * @return Constructed display object.
   */
  xdisplay_t make_display();

#ifdef SUNSHINE_TESTS
  /**
   * @brief Make RandR queries return NULL, as they do when an X request fails.
   *
   * @param screen_resources_failures Number of upcoming screen resources queries that fail; negative fails all of them.
   * @param fail_crtc_info Whether CRTC info queries fail.
   * @return 0 on success, or nonzero when the X11 libraries could not be loaded.
   */
  int fail_randr_for_testing(int screen_resources_failures, bool fail_crtc_info);
#endif
}  // namespace platf::x11
