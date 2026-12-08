/**
 * @file src/platform/linux/wayland_cursor.h
 * @brief Wayland ext-image-copy-capture-v1 pointer cursor shape source.
 */
#pragma once

#include "src/platform/common.h"

#include <memory>

namespace wl {

  /**
   * @brief Create a Wayland cursor shape source using ext-image-copy-capture-v1.
   *
   * Connects on its own Wayland display connection and returns @c nullptr when
   * the compositor lacks @c ext_output_image_capture_source_manager_v1,
   * @c ext_image_copy_capture_manager_v1, @c wl_seat, @c wl_shm, or an output.
   *
   * @return Cursor shape source, or @c nullptr when unsupported.
   */
  std::unique_ptr<platf::cursor_shape_source_t> make_cursor_shape_source();

}  // namespace wl
