/**
 * @file src/sds/lossless_gpu_encoder.h
 * @brief Platform abstraction for host GPU Compute and CPU SIMD SDLL v1 lossless encoders.
 */
#pragma once

#include "lossless_codec.h"

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace sds::lossless {

  /**
   * @brief Linux DMA-BUF BGRA-class frame descriptor for zero-copy GPU import.
   */
  struct dmabuf_frame_t {
    std::uint32_t fourcc {0};  ///< DRM fourcc (DRM_FORMAT_XRGB8888 or DRM_FORMAT_ARGB8888).
    std::uint64_t modifier {0};  ///< DRM format modifier (or DRM_FORMAT_MOD_INVALID).
    int width {0};  ///< Frame width in pixels.
    int height {0};  ///< Frame height in pixels.
    std::uint32_t plane_count {1};  ///< Number of valid planes in @ref fds, @ref offsets, and @ref pitches (1..4).
    std::array<int, 4> fds {-1, -1, -1, -1};  ///< Borrowed DMA-BUF file descriptors (caller retains ownership).
    std::array<std::uint32_t, 4> offsets {};  ///< Byte offsets per plane.
    std::array<std::uint32_t, 4> pitches {};  ///< Row strides in bytes per plane.
    std::uint64_t dev {0};  ///< fstat st_dev of plane 0 fd for import cache keying.
    std::uint64_t ino {0};  ///< fstat st_ino of plane 0 fd for import cache keying.
  };

  /**
   * @brief Windows D3D11 shared-texture frame descriptor for zero-copy GPU import.
   */
  struct d3d11_frame_t {
    void *shared_handle {nullptr};  ///< NT shared handle from IDXGIResource1::CreateSharedHandle (caller retains ownership).
    std::uint32_t img_id {0};  ///< Stable capture image pool identifier for shared resource cache keying.
    const void *tex_key {nullptr};  ///< Capture texture pointer used to invalidate cache entries when recreated.
    std::uint64_t adapter_luid {0};  ///< Packed DXGI adapter LUID owning the capture texture.
    std::uint64_t display_gen {0};  ///< Monotonic display session generation for shared cache validation.
    std::uint32_t dxgi_format {0};  ///< DXGI_FORMAT of the shared capture texture.
    int width {0};  ///< Frame width in pixels.
    int height {0};  ///< Frame height in pixels.
    float inv_sdr_white_scale {1.0f};  ///< Inverse SDR white scale applied to scRGB FP16 pixels before sRGB encoding.
  };

  class encoder_backend_t {
  public:
    virtual ~encoder_backend_t() = default;

    [[nodiscard]] virtual std::string name() const = 0;
    [[nodiscard]] virtual bool is_gpu() const = 0;

    /**
     * @brief Human-readable description of the active compute device (e.g. GPU name + render node).
     */
    [[nodiscard]] virtual std::string device_info() const {
      return {};
    }

    /**
     * @brief True when this backend can import Linux DMA-BUF frames directly on GPU.
     */
    [[nodiscard]] virtual bool supports_dmabuf() const {
      return false;
    }

    /**
     * @brief True when this backend can import Windows D3D11 NT shared textures directly on GPU.
     */
    [[nodiscard]] virtual bool supports_d3d11_shared() const {
      return false;
    }

    virtual void reset() = 0;

    virtual bool load_reference(
      const std::uint8_t *bgra,
      int stride,
      int width,
      int height
    ) {
      (void) bgra;
      (void) stride;
      (void) width;
      (void) height;
      return false;
    }

    virtual bool encode_frame(
      const std::uint8_t *bgra,
      int stride,
      int width,
      int height,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      hash_algo_e hash_algo,
      bool force_keyframe,
      std::vector<std::uint8_t> &out_packet,
      encode_stats_t *out_stats = nullptr
    ) = 0;

    /**
     * @brief Encode a Linux DMA-BUF frame directly on the GPU without a CPU frame copy.
     */
    virtual bool encode_frame_dmabuf(
      const dmabuf_frame_t &frame,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      hash_algo_e hash_algo,
      bool force_keyframe,
      std::vector<std::uint8_t> &out_packet,
      encode_stats_t *out_stats = nullptr
    ) {
      (void) frame;
      (void) frame_id;
      (void) capture_ts_us;
      (void) hash_algo;
      (void) force_keyframe;
      (void) out_packet;
      (void) out_stats;
      return false;
    }

    /**
     * @brief Encode a Windows D3D11 shared texture directly on the GPU without a CPU frame copy.
     */
    virtual bool encode_frame_d3d11(
      const d3d11_frame_t &frame,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      hash_algo_e hash_algo,
      bool force_keyframe,
      std::vector<std::uint8_t> &out_packet,
      encode_stats_t *out_stats = nullptr
    ) {
      (void) frame;
      (void) frame_id;
      (void) capture_ts_us;
      (void) hash_algo;
      (void) force_keyframe;
      (void) out_packet;
      (void) out_stats;
      return false;
    }
  };

  /**
   * @brief Create the CPU SIMD encoder backend (always available on all OSes).
   */
  std::unique_ptr<encoder_backend_t> make_cpu_encoder_backend(int thread_count = 0);

  /**
   * @brief Try to create the native GPU Compute encoder backend for the current OS
   *        (Metal on macOS, Vulkan Compute on Linux, D3D11 CS 5.0 on Windows).
   *        Returns nullptr if unavailable.
   */
  std::unique_ptr<encoder_backend_t> make_gpu_encoder_backend();

  /**
   * @brief Comma-separated list of supported lossless encoder backends on this host (e.g. "metal,cpu").
   */
  std::string available_encoder_backends();

  /**
   * @brief Create a hybrid encoder backend that encodes small dirty areas on CPU
   *        and delegates keyframes / large damage to `large_backend` (if non-null).
   */
  std::unique_ptr<encoder_backend_t> make_hybrid_encoder_backend(
    std::unique_ptr<encoder_backend_t> large_backend,
    int cpu_max_dirty_tiles = -1
  );

  /**
   * @brief Select encoder backend according to preference ("auto", "gpu", "cpu")
   *        and hybrid dirty-tile CPU cutoff (`-1` = adaptive auto, `0` = GPU always, `>0` = CPU cap).
   */
  std::unique_ptr<encoder_backend_t> select_encoder_backend(
    std::string_view preference,
    int hybrid_max_cpu_tiles = -1
  );

#ifdef __linux__
  /**
   * @brief Validated Vulkan subresource layout parameters for a single DMA-BUF plane.
   */
  struct dmabuf_plane_layout_t {
    std::uint32_t offset {0};  ///< Byte offset of the plane within the DMA-BUF.
    std::uint32_t row_pitch {0};  ///< Row stride in bytes of the plane.
  };

  /**
   * @brief Outcome of validating a Linux DMA-BUF descriptor against driver plane count.
   */
  struct dmabuf_validation_result_t {
    bool valid {false};  ///< True when the descriptor and plane FDs are valid for single-BO Vulkan import.
    std::uint32_t plane_count {0};  ///< Validated plane count matching the driver's DRM modifier expectation.
    std::array<dmabuf_plane_layout_t, 4> layouts {};  ///< Validated plane layouts for indices `0 .. plane_count - 1`.
    std::string reason;  ///< Diagnostic failure reason when @ref valid is false.
  };

  /**
   * @brief Validate a Linux DMA-BUF frame descriptor and plane FDs for non-disjoint Vulkan import.
   *
   * Verifies modifier validity, plane count (`1 <= expected_planes <= 4`, `frame.plane_count >= expected_planes`),
   * primary plane dimensions/stride, valid file descriptors for all expected planes, and matching
   * `st_dev`/`st_ino` across all planes via `fstat` so disjoint multi-BO buffers are rejected safely.
   *
   * @param frame Borrowed DMA-BUF frame descriptor to validate.
   * @param expected_planes Plane count reported by the Vulkan driver for `(format, frame.modifier)`.
   * @return Validation status, populated plane layouts, or a failure diagnostic.
   */
  dmabuf_validation_result_t validate_dmabuf_frame_planes(
    const dmabuf_frame_t &frame,
    int expected_planes
  );
#endif

}  // namespace sds::lossless
