/**
 * @file src/platform/linux/focus_linux.h
 * @brief Internal declarations for Linux Wayland and X11 focus-context watchers.
 */
#pragma once

// standard includes
#include <memory>

// local includes
#include "src/sds/focus_context.h"

namespace sds::focus_context {
#ifdef SUNSHINE_BUILD_WAYLAND
  namespace wl {
    /**
     * @brief Create the Wayland `zwlr_foreign_toplevel_manager_v1` focus-context backend.
     *
     * @return Backend instance.
     */
    std::unique_ptr<backend_t> make_backend();
  }  // namespace wl
#endif

#ifdef SUNSHINE_BUILD_X11
  namespace x11 {
    /**
     * @brief Create the X11 `_NET_ACTIVE_WINDOW` + `XA_WM_CLASS` focus-context backend.
     *
     * @return Backend instance.
     */
    std::unique_ptr<backend_t> make_backend();
  }  // namespace x11
#endif
}  // namespace sds::focus_context
