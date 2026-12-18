/**
 * @file src/video.cpp
 * @brief Definitions for video.
 */
// standard includes
#include <algorithm>
#include <array>
#include <atomic>
#include <bitset>
#include <cmath>
#include <deque>
#include <filesystem>
#include <list>
#include <mutex>
#include <thread>
#include <utility>

// lib includes
#include <boost/pointer_cast.hpp>

extern "C" {
#include <libavutil/imgutils.h>
#include <libavutil/mastering_display_metadata.h>
#include <libavutil/opt.h>
#include <libavutil/pixdesc.h>
#if !defined(_WIN32) && !defined(__APPLE__)
  #include <ffnvcodec/nvEncodeAPI.h>
#endif
}

// local includes
#include "cbs.h"
#include "config.h"
#include "display_device.h"
#include "globals.h"
#include "input.h"
#include "logging.h"
#include "nvenc/nvenc_encoder.h"
#include "platform/common.h"
#include "sds/sds.h"
#include "sync.h"
#include "video.h"

#ifdef _WIN32
extern "C" {
  #include <libavutil/hwcontext_d3d11va.h>
}
#endif

#ifdef SUNSHINE_BUILD_WAYLAND
  #include "platform/linux/graphics.h"

  #include <drm_fourcc.h>
  #include <sys/stat.h>
#endif

using namespace std::literals;

namespace video {

  bool allow_encoder_probing(const std::vector<display_device::EnumeratedDevice> &devices) {
    // If there are no devices, then either the API is not working correctly or OS does not support the lib.
    // Either way we should not block the probing in this case as we can't tell what's wrong.
    if (devices.empty()) {
      return true;
    }

#ifdef _WIN32
    // Since Windows 11 24H2, it is possible that there will be no active devices present
    // for some reason (probably a bug). Trying to probe encoders in such a state locks/breaks the DXGI
    // and also the display device for Windows. So we must have at least 1 active device.
    const bool at_least_one_device_is_active = std::ranges::any_of(devices, [](const auto &device) {
      // If device has additional info, it is active.
      return static_cast<bool>(device.m_info);
    });

    if (at_least_one_device_is_active) {
      return true;
    }

    BOOST_LOG(error) << "No display devices are active at the moment! Cannot probe the encoders.";
    return false;
#else
    // A sleeping display enumerates as inactive on other platforms, and the wake-up call
    // lives in platf::display(), which probing must reach for the display to ever wake.
    return true;
#endif
  }

  /**
   * @brief Release context resources.
   */
  void free_ctx(AVCodecContext *ctx) {
    avcodec_free_context(&ctx);
  }

  /**
   * @brief Release an FFmpeg frame allocated by the capture or conversion backend.
   */
  void free_frame(AVFrame *frame) {
    av_frame_free(&frame);
  }

  /**
   * @brief Release a backend buffer allocated for capture or conversion.
   */
  void free_buffer(AVBufferRef *ref) {
    av_buffer_unref(&ref);
  }

  namespace nv {

    /**
     * @brief Enumerates supported profile h264 options.
     */
    enum class profile_h264_e : int {
      high = 2,  ///< High profile
      high_444p = 3,  ///< High 4:4:4 Predictive profile
    };

    /**
     * @brief Enumerates supported profile HEVC options.
     */
    enum class profile_hevc_e : int {
      main = 0,  ///< Main profile
      main_10 = 1,  ///< Main 10 profile
      rext = 2,  ///< Rext profile
    };

  }  // namespace nv

  namespace qsv {

    /**
     * @brief Enumerates supported profile h264 options.
     */
    enum class profile_h264_e : int {
      high = 100,  ///< High profile
      high_444p = 244,  ///< High 4:4:4 Predictive profile
    };

    /**
     * @brief Enumerates supported profile HEVC options.
     */
    enum class profile_hevc_e : int {
      main = 1,  ///< Main profile
      main_10 = 2,  ///< Main 10 profile
      rext = 4,  ///< RExt profile
    };

    /**
     * @brief Enumerates supported profile AV1 options.
     */
    enum class profile_av1_e : int {
      main = 1,  ///< Main profile
      high = 2,  ///< High profile
    };

  }  // namespace qsv

  int select_h264_profile(std::string_view encoder_name, const config_t &config, int amd_coder) {
    if (config.chromaSamplingType == 1) {
      return AV_PROFILE_H264_HIGH_444_PREDICTIVE;
    }

    if (encoder_name == "h264_amf"sv && amd_coder == std::to_underlying(amf::coder_e::cavlc)) {
      return AV_PROFILE_H264_CONSTRAINED_BASELINE;
    }

    return AV_PROFILE_H264_HIGH;
  }

  /**
   * @brief Resolve a client-requested dynamic range against probed encoder capabilities.
   *
   * @param encoder Selected encoder and its probed codec capabilities.
   * @param config Client-requested stream configuration.
   * @return Effective stream configuration, downgraded to SDR when HDR is unsupported.
   */
  config_t resolve_dynamic_range(const encoder_t &encoder, config_t config) {
    if (!config.dynamicRange) {
      return config;
    }

    const auto &video_format = encoder.codec_from_config(config);
    const auto capability = config.chromaSamplingType == 1 ?
                              encoder_t::DYNAMIC_RANGE_YUV444 :
                              encoder_t::DYNAMIC_RANGE;
    if (video_format[capability]) {
      return config;
    }

    const auto mode = config.chromaSamplingType == 1 ? "YUV 4:4:4 dynamic range"sv : "dynamic range"sv;
    BOOST_LOG(warning) << video_format.name << ": "sv << mode << " not supported, falling back to SDR"sv;
    config.dynamicRange = 0;
    return config;
  }

  /**
   * @brief Create an FFmpeg hardware device buffer for D3D11VA input.
   *
   * @param encode_device Encode device.
   * @return Hardware buffer on success, or an error code on failure.
   */
  util::Either<avcodec_buffer_t, int> dxgi_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *);
  /**
   * @brief Create an FFmpeg hardware device buffer for VA-API input.
   *
   * @param encode_device Encode device.
   * @return Hardware buffer on success, or an error code on failure.
   */
  util::Either<avcodec_buffer_t, int> vaapi_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *);
  /**
   * @brief Create an FFmpeg hardware device buffer for CUDA input.
   *
   * @param encode_device Encode device.
   * @return Hardware buffer on success, or an error code on failure.
   */
  util::Either<avcodec_buffer_t, int> cuda_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *);
  /**
   * @brief Create an FFmpeg hardware device buffer for Vulkan input.
   *
   * @return Hardware buffer on success, or an error code on failure.
   */
  util::Either<avcodec_buffer_t, int> vulkan_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *);

  int avcodec_software_encode_device_t::convert(platf::img_t &img) {
    // If we need to add aspect ratio padding, we need to scale into an intermediate output buffer
    bool requires_padding = (sw_frame->width != sws_output_frame->width || sw_frame->height != sws_output_frame->height);

    // Detect the actual capture pixel format. PipeWire-based captures (KWin
    // screencast / XDG portal) deliver NV12 with 1 byte per pixel, while
    // KMS/DMABUF captures deliver BGR0 (4 bytes per pixel). The capture
    // backend reports bytes per pixel in img.pixel_pitch; fall back to the row
    // pitch heuristic when it is unavailable.
    const auto pixel_pitch = img.pixel_pitch > 0 ? img.pixel_pitch : (img.row_pitch / std::max(img.width, 1));
    const auto input_fmt = (pixel_pitch == 1) ? AV_PIX_FMT_NV12 : AV_PIX_FMT_BGR0;

    // The sws context is created with the default BGR0 source format;
    // recreate it once if the capture is actually NV12.
    if (input_fmt != sws_src_format) {
      sws_src_format = input_fmt;
      if (reinit_sws(input_fmt) < 0) {
        return -1;
      }
      // The colorspace details were applied to the previous sws context.
      apply_colorspace();
    }

    // Setup the input frame using the caller's img_t
    sws_input_frame->data[0] = img.data;
    sws_input_frame->linesize[0] = img.row_pitch;
    if (input_fmt == AV_PIX_FMT_NV12) {
      sws_input_frame->data[1] = img.data + static_cast<std::size_t>(img.row_pitch) * img.height;
      sws_input_frame->linesize[1] = img.row_pitch;
    } else {
      sws_input_frame->data[1] = nullptr;
      sws_input_frame->linesize[1] = 0;
    }
    sws_input_frame->data[2] = nullptr;
    sws_input_frame->linesize[2] = 0;
    sws_input_frame->data[3] = nullptr;
    sws_input_frame->linesize[3] = 0;

    // Perform color conversion and scaling to the final size
    auto status = sws_scale_frame(sws.get(), requires_padding ? sws_output_frame.get() : sw_frame.get(), sws_input_frame.get());
    if (status < 0) {
      std::array<char, AV_ERROR_MAX_STRING_SIZE> string;
      BOOST_LOG(error) << "Couldn't scale frame: "sv << av_make_error_string(string.data(), AV_ERROR_MAX_STRING_SIZE, status);
      return -1;
    }

    // If we require aspect ratio padding, copy the output frame into the final padded frame
    if (requires_padding) {
      auto fmt_desc = av_pix_fmt_desc_get(static_cast<AVPixelFormat>(sws_output_frame->format));
      auto planes = av_pix_fmt_count_planes(static_cast<AVPixelFormat>(sws_output_frame->format));
      for (int plane = 0; plane < planes; plane++) {
        auto shift_h = plane == 0 ? 0 : fmt_desc->log2_chroma_h;
        auto shift_w = plane == 0 ? 0 : fmt_desc->log2_chroma_w;
        auto offset = ((offsetW >> shift_w) * fmt_desc->comp[plane].step) + (offsetH >> shift_h) * sw_frame->linesize[plane];

        // Copy line-by-line to preserve leading padding for each row
        for (int line = 0; line < sws_output_frame->height >> shift_h; line++) {
          memcpy(sw_frame->data[plane] + offset + (line * sw_frame->linesize[plane]), sws_output_frame->data[plane] + (line * sws_output_frame->linesize[plane]), static_cast<std::size_t>(sws_output_frame->width >> shift_w) * fmt_desc->comp[plane].step);
        }
      }
    }

    // If frame is not a software frame, it means we still need to transfer from main memory
    // to vram memory
    if (frame->hw_frames_ctx) {
      auto transfer_status = av_hwframe_transfer_data(frame, sw_frame.get(), 0);
      if (transfer_status < 0) {
        std::array<char, AV_ERROR_MAX_STRING_SIZE> string;
        BOOST_LOG(error) << "Failed to transfer image data to hardware frame: "sv << av_make_error_string(string.data(), AV_ERROR_MAX_STRING_SIZE, transfer_status);
        return -1;
      }
    }

    return 0;
  }

  int avcodec_software_encode_device_t::set_frame(AVFrame *in_frame, AVBufferRef *hw_frames_ctx) {
    this->frame = in_frame;

    // If it's a hwframe, allocate buffers for hardware
    if (hw_frames_ctx) {
      hw_frame.reset(in_frame);

      if (av_hwframe_get_buffer(hw_frames_ctx, in_frame, 0)) {
        return -1;
      }
    } else {
      sw_frame.reset(in_frame);
    }

    return 0;
  }

  void avcodec_software_encode_device_t::apply_colorspace() {
    auto avcodec_colorspace = avcodec_colorspace_from_sunshine_colorspace(colorspace);
    sws_setColorspaceDetails(sws.get(), sws_getCoefficients(SWS_CS_DEFAULT), 0, sws_getCoefficients(avcodec_colorspace.software_format), avcodec_colorspace.range - 1, 0, 1 << 16, 1 << 16);
  }

  void avcodec_software_encode_device_t::prefill() {
    auto active_frame = sw_frame ? sw_frame.get() : this->frame;
    av_frame_get_buffer(active_frame, 0);
    av_frame_make_writable(active_frame);
    std::array<ptrdiff_t, 4> linesize = {active_frame->linesize[0], active_frame->linesize[1], active_frame->linesize[2], active_frame->linesize[3]};
    av_image_fill_black(active_frame->data, linesize.data(), static_cast<AVPixelFormat>(active_frame->format), active_frame->color_range, active_frame->width, active_frame->height);
  }

  int avcodec_software_encode_device_t::init(int in_width, int in_height, AVFrame *in_frame, AVPixelFormat format, bool hardware_frame) {
    // If the device used is hardware, yet the image resides on main memory
    if (hardware_frame) {
      sw_frame.reset(av_frame_alloc());

      sw_frame->width = in_frame->width;
      sw_frame->height = in_frame->height;
      sw_frame->format = format;
    } else {
      this->frame = in_frame;
    }

    // Fill aspect ratio padding in the destination frame
    prefill();

    auto out_width = in_frame->width;
    auto out_height = in_frame->height;

    // Ensure aspect ratio is maintained
    auto scalar = std::fminf(static_cast<float>(out_width) / in_width, static_cast<float>(out_height) / in_height);
    out_width = in_width * scalar;
    out_height = in_height * scalar;

    sws_input_frame.reset(av_frame_alloc());
    sws_input_frame->width = in_width;
    sws_input_frame->height = in_height;
    sws_input_frame->format = AV_PIX_FMT_BGR0;

    sws_output_frame.reset(av_frame_alloc());
    sws_output_frame->width = out_width;
    sws_output_frame->height = out_height;
    sws_output_frame->format = format;

    // Result is always positive
    offsetW = (in_frame->width - out_width) / 2;
    offsetH = (in_frame->height - out_height) / 2;

    sws_src_format = AV_PIX_FMT_BGR0;

    return reinit_sws(sws_src_format);
  }

  int avcodec_software_encode_device_t::reinit_sws(AVPixelFormat src_format) {
    sws_input_frame->format = src_format;

    sws.reset(sws_alloc_context());
    if (!sws) {
      return -1;
    }

    AVDictionary *options {nullptr};
    av_dict_set_int(&options, "srcw", sws_input_frame->width, 0);
    av_dict_set_int(&options, "srch", sws_input_frame->height, 0);
    av_dict_set_int(&options, "src_format", src_format, 0);
    av_dict_set_int(&options, "dstw", sws_output_frame->width, 0);
    av_dict_set_int(&options, "dsth", sws_output_frame->height, 0);
    av_dict_set_int(&options, "dst_format", sws_output_frame->format, 0);
    av_dict_set_int(&options, "sws_flags", SWS_LANCZOS | SWS_ACCURATE_RND, 0);
    av_dict_set_int(&options, "threads", config::video.min_threads, 0);

    auto status = av_opt_set_dict(sws.get(), &options);
    av_dict_free(&options);
    if (status < 0) {
      std::array<char, AV_ERROR_MAX_STRING_SIZE> string;
      BOOST_LOG(error) << "Failed to set SWS options: "sv << av_make_error_string(string.data(), AV_ERROR_MAX_STRING_SIZE, status);
      return -1;
    }

    status = sws_init_context(sws.get(), nullptr, nullptr);
    if (status < 0) {
      std::array<char, AV_ERROR_MAX_STRING_SIZE> string;
      BOOST_LOG(error) << "Failed to initialize SWS: "sv << av_make_error_string(string.data(), AV_ERROR_MAX_STRING_SIZE, status);
      return -1;
    }

    return 0;
  }

  /**
   * @brief Enumerates supported flag options.
   */
  enum flag_e : uint32_t {
    DEFAULT = 0,  ///< Default flags
    PARALLEL_ENCODING = 1 << 1,  ///< Capture and encoding can run concurrently on separate threads
    H264_ONLY = 1 << 2,  ///< When HEVC is too heavy
    LIMITED_GOP_SIZE = 1 << 3,  ///< Some encoders don't like it when you have an infinite GOP_SIZE. e.g. VAAPI
    SINGLE_SLICE_ONLY = 1 << 4,  ///< Never use multiple slices. Older intel iGPU's ruin it for everyone else
    CBR_WITH_VBR = 1 << 5,  ///< Use a VBR rate control mode to simulate CBR
    RELAXED_COMPLIANCE = 1 << 6,  ///< Use FF_COMPLIANCE_UNOFFICIAL compliance mode
    NO_RC_BUF_LIMIT = 1 << 7,  ///< Don't set rc_buffer_size
    REF_FRAMES_INVALIDATION = 1 << 8,  ///< Support reference frames invalidation
    ALWAYS_REPROBE = 1 << 9,  ///< This is an encoder of last resort and we want to aggressively probe for a better one
    YUV444_SUPPORT = 1 << 10,  ///< Encoder may support 4:4:4 chroma sampling depending on hardware
    ASYNC_TEARDOWN = 1 << 11,  ///< Encoder supports async teardown on a different thread
    FIXED_GOP_SIZE = 1 << 12,  ///< Use fixed small GOP size (encoder doesn't support on-demand IDR frames)
  };

  /**
   * @brief FFmpeg AVCodec encode session and parameter-set rewriting state.
   */
  class avcodec_encode_session_t: public encode_session_t {
  public:
    avcodec_encode_session_t() = default;

    /**
     * @brief Initialize an FFmpeg encode session and its hardware encode device.
     *
     * @param avcodec_ctx Open FFmpeg codec context for the selected encoder.
     * @param encode_device Platform encode device that supplies frames to FFmpeg.
     * @param inject Whether SPS/VPS replacement data should be injected.
     */
    avcodec_encode_session_t(avcodec_ctx_t &&avcodec_ctx, std::unique_ptr<platf::avcodec_encode_device_t> encode_device, int inject):
        avcodec_ctx {std::move(avcodec_ctx)},
        device {std::move(encode_device)},
        inject {inject} {
    }

    /**
     * @brief Move an FFmpeg encode session without duplicating codec/device ownership.
     *
     * @param other Source object whose state is copied or moved into this object.
     */
    avcodec_encode_session_t(avcodec_encode_session_t &&other) noexcept = default;

    ~avcodec_encode_session_t() {
      // Flush any remaining frames in the encoder if the encoder started up (frame num > 0)
      if (avcodec_ctx->frame_num > 0 && avcodec_send_frame(avcodec_ctx.get(), nullptr) == 0) {
        packet_raw_avcodec pkt;
        while (avcodec_receive_packet(avcodec_ctx.get(), pkt.av_packet) == 0);
      }

      // Order matters here because the context relies on the hwdevice still being valid
      avcodec_ctx.reset();
      device.reset();
    }

    // Ensure objects are destroyed in the correct order
    /**
     * @brief Assign state from another instance while preserving ownership semantics.
     *
     * @param other Source object whose state is copied or moved into this object.
     * @return Reference or value produced by the operator.
     */
    avcodec_encode_session_t &operator=(avcodec_encode_session_t &&other) {
      device = std::move(other.device);
      avcodec_ctx = std::move(other.avcodec_ctx);
      replacements = std::move(other.replacements);
      sps = std::move(other.sps);
      vps = std::move(other.vps);
      frame_timestamps = std::move(other.frame_timestamps);

      inject = other.inject;

      return *this;
    }

    /**
     * @brief Encode one frame with FFmpeg AVCodec and prepare packet replacements.
     *
     * @param img Image or frame object to read from or populate.
     * @return Conversion status.
     */
    int convert(platf::img_t &img) override {
      if (!device) {
        return -1;
      }
      return device->convert(img);
    }

    /**
     * @brief Mark the frame as a request for an IDR frame.
     */
    void request_idr_frame() override {
      if (device && device->frame) {
        auto &frame = device->frame;
        frame->pict_type = AV_PICTURE_TYPE_I;
        frame->flags |= AV_FRAME_FLAG_KEY;
      }
    }

    /**
     * @brief Mark the frame as a request for a normal inter frame.
     */
    void request_normal_frame() override {
      if (device && device->frame) {
        auto &frame = device->frame;
        frame->pict_type = AV_PICTURE_TYPE_NONE;
        frame->flags &= ~AV_FRAME_FLAG_KEY;
      }
    }

    /**
     * @brief Mark the frame range whose references must be invalidated.
     *
     * @param first_frame First frame.
     * @param last_frame Last frame.
     */
    void invalidate_ref_frames(int64_t first_frame, int64_t last_frame) override {
      BOOST_LOG(error) << "Encoder doesn't support reference frame invalidation";
      request_idr_frame();
    }

    avcodec_ctx_t avcodec_ctx;  ///< FFmpeg codec context owned by the encode session.
    std::unique_ptr<platf::avcodec_encode_device_t> device;  ///< Platform device used by the FFmpeg hardware encoder.

    std::vector<packet_raw_t::replace_t> replacements;  ///< NAL-unit byte ranges that must be replaced before packet send.

    cbs::nal_t sps;  ///< Original and rewritten sequence parameter set for IDR injection.
    cbs::nal_t vps;  ///< Original and rewritten HEVC video parameter set for IDR injection.

    // inject sps/vps data into idr pictures
    int inject;  ///< Number of upcoming IDR frames that should receive rewritten parameter sets.

    frame_timestamp_queue_t frame_timestamps;  ///< Capture timestamps of in-flight frames keyed by pts, awaiting their encoded packets.
  };

  /**
   * @brief NVENC encode session and device state for hardware encoding.
   */
  class nvenc_encode_session_t: public encode_session_t {
  public:
    /**
     * @brief Explicitly initialize an NVENC encode session and take ownership of its device.
     *
     * @param encode_device Encode device.
     */
    explicit nvenc_encode_session_t(std::unique_ptr<platf::nvenc_encode_device_t> encode_device):
        device(std::move(encode_device)) {
    }

    /**
     * @brief Encode one frame with NVENC and return the packet payload.
     *
     * @param img Image or frame object to read from or populate.
     * @return Conversion status.
     */
    int convert(platf::img_t &img) override {
      if (!device) {
        return -1;
      }
      return device->convert(img);
    }

    /**
     * @brief Mark the frame as a request for an IDR frame.
     */
    void request_idr_frame() override {
      force_idr = true;
    }

    /**
     * @brief Mark the frame as a request for a normal inter frame.
     */
    void request_normal_frame() override {
      force_idr = false;
    }

    /**
     * @brief Mark the frame range whose references must be invalidated.
     *
     * @param first_frame First frame.
     * @param last_frame Last frame.
     */
    void invalidate_ref_frames(int64_t first_frame, int64_t last_frame) override {
      if (!device || !device->nvenc) {
        return;
      }

      if (!device->nvenc->invalidate_ref_frames(first_frame, last_frame)) {
        force_idr = true;
      }
    }

    /**
     * @brief Submit the next frame to NVENC and return the encoded payload.
     *
     * @param frame_index Monotonic frame index assigned by the video pipeline.
     * @return Encoded NVENC frame payload and frame metadata.
     */
    nvenc::nvenc_encoded_frame encode_frame(uint64_t frame_index) {
      if (!device || !device->nvenc) {
        return {};
      }

      auto result = device->nvenc->encode_frame(frame_index, force_idr);
      force_idr = false;
      return result;
    }

  private:
    std::unique_ptr<platf::nvenc_encode_device_t> device;
    bool force_idr = false;
  };

  /**
   * @brief Native VideoToolbox encode session and device state for hardware encoding.
   */
  class vt_encode_session_t: public encode_session_t {
  public:
    /**
     * @brief Initialize a VideoToolbox encode session and take ownership of its device.
     *
     * @param encode_device Encode device.
     */
    vt_encode_session_t(std::unique_ptr<platf::vt_encode_device_t> encode_device):
        device(std::move(encode_device)) {
    }

    /**
     * @brief Supply the next captured image to the encode device.
     *
     * @param img Image or frame object to read from or populate.
     * @return Conversion status.
     */
    int convert(platf::img_t &img) override {
      if (!device) {
        return -1;
      }
      return device->convert(img);
    }

    /**
     * @brief Mark the frame as a request for an IDR frame.
     */
    void request_idr_frame() override {
      force_idr = true;
    }

    /**
     * @brief Mark the frame as a request for a normal inter frame.
     */
    void request_normal_frame() override {
      force_idr = false;
    }

    /**
     * @brief Mark the frame range whose references must be invalidated.
     * @note VideoToolbox has no reference frame invalidation; recover with an IDR frame instead.
     *
     * @param first_frame First frame.
     * @param last_frame Last frame.
     */
    void invalidate_ref_frames(int64_t first_frame, int64_t last_frame) override {
      force_idr = true;
    }

    /**
     * @brief Submit the next frame to VideoToolbox.
     *
     * @param frame_index Monotonic frame index assigned by the video pipeline.
     * @param sink Receives the encoded frame once VideoToolbox delivers it.
     * @return False when this or an earlier frame failed to encode.
     */
    bool encode_frame(uint64_t frame_index, platf::vt_frame_sink_t sink) {
      if (!device) {
        return false;
      }

      const auto submitted = device->encode_frame(frame_index, force_idr, std::move(sink));
      force_idr = false;
      return submitted;
    }

  private:
    std::unique_ptr<platf::vt_encode_device_t> device;
    bool force_idr = false;
  };

  /**
   * @brief Context object used while synchronizing encode sessions.
   */
  struct sync_session_ctx_t {
    safe::signal_t *join_event;  ///< Signal raised when the capture and encode workers should join.
    safe::mail_raw_t::event_t<bool> shutdown_event;  ///< Event raised when the stream should shut down.
    safe::mail_raw_t::queue_t<packet_t> packets;  ///< Queue receiving encoded video packets for the stream sender.
    safe::mail_raw_t::event_t<bool> idr_events;  ///< Event raised when an IDR frame is requested.
    safe::mail_raw_t::event_t<hdr_info_t> hdr_events;  ///< Event carrying updated HDR metadata.
    safe::mail_raw_t::event_t<input::touch_port_t> touch_port_events;  ///< Event carrying updated touch viewport metadata.

    config_t config;  ///< Stream or encoder configuration captured for the worker.
    int frame_nr;  ///< Next capture-frame number assigned to encoded packets.
    stream::session_t *channel_data;  ///< Stream session forwarded to packet senders.
  };

  /**
   * @brief Synchronization state for one encode session.
   */
  struct sync_session_t {
    sync_session_ctx_t *ctx;  ///< Shared capture/encode synchronization context.
    std::unique_ptr<encode_session_t> session;  ///< Active encoder session used by the capture thread.
  };

  /**
   * @brief Queue of encode-session contexts waiting for capture work.
   */
  using encode_session_ctx_queue_t = safe::queue_t<sync_session_ctx_t>;
  /**
   * @brief Platform capture status returned by encode operations.
   */
  using encode_e = platf::capture_e;

  /**
   * @brief Capture thread context shared with the encoder session.
   */
  struct capture_ctx_t {
    img_event_t images;  ///< Queue of captured images waiting for encode.
    config_t config;  ///< Stream or encoder configuration captured for the worker.
  };

  /**
   * @brief Asynchronous capture thread state.
   */
  struct capture_thread_async_ctx_t {
    std::shared_ptr<safe::queue_t<capture_ctx_t>> capture_ctx_queue;  ///< Capture ctx queue.
    std::jthread capture_thread;  ///< Capture thread.

    safe::signal_t reinit_event;  ///< Reinit event.
    const encoder_t *encoder_p;  ///< Encoder p.
    sync_util::sync_t<std::weak_ptr<platf::display_t>> display_wp;  ///< Display wp.
  };

  /**
   * @brief Synchronous capture thread state.
   */
  struct capture_thread_sync_ctx_t {
    encode_session_ctx_queue_t encode_session_ctx_queue {30};  ///< Encode session ctx queue.
  };

  /**
   * @brief Start the synchronous multi-client capture thread.
   *
   * @param ctx Unused state required by the shared capture lifetime callback signature.
   * @return 0 when the capture thread is started.
   */
  int start_capture_sync(capture_thread_sync_ctx_t &ctx);
  /**
   * @brief Leave synchronous capture cleanup to the capture thread.
   *
   * @param ctx Unused state required by the shared capture lifetime callback signature.
   */
  void end_capture_sync(capture_thread_sync_ctx_t &ctx);
  /**
   * @brief Start the asynchronous capture thread.
   *
   * @param ctx Native context object used by the operation or callback.
   * @return 0 when the capture thread is started; nonzero on setup failure.
   */
  int start_capture_async(capture_thread_async_ctx_t &ctx);
  /**
   * @brief Stop capture async processing.
   *
   * @param ctx Native context object used by the operation or callback.
   */
  void end_capture_async(capture_thread_async_ctx_t &ctx);

  // Keep a reference counter to ensure the capture thread only runs when other threads have a reference to the capture thread
  auto capture_thread_async = safe::make_shared<capture_thread_async_ctx_t>(start_capture_async, end_capture_async);  ///< Capture thread async.
  auto capture_thread_sync = safe::make_shared<capture_thread_sync_ctx_t>(start_capture_sync, end_capture_sync);  ///< Capture thread sync.

#ifdef _WIN32
  /**
   * @brief NVENC.
   */
  encoder_t nvenc {
    "nvenc"sv,
    std::make_unique<encoder_platform_formats_nvenc>(
      platf::mem_type_e::dxgi,
      platf::pix_fmt_e::nv12,
      platf::pix_fmt_e::p010,
      platf::pix_fmt_e::ayuv,
      platf::pix_fmt_e::yuv444p16
    ),
    {
      {},  // Common options
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "av1_nvenc"s,
      {},  // capabilities
    },
    {
      {},  // Common options
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "hevc_nvenc"s,
      {},  // capabilities
    },
    {
      {},  // Common options
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "h264_nvenc"s,
      {},  // capabilities
    },
    PARALLEL_ENCODING | REF_FRAMES_INVALIDATION | YUV444_SUPPORT | ASYNC_TEARDOWN  // flags
  };
#elif !defined(__APPLE__)
  encoder_t nvenc {
    "nvenc"sv,
    std::make_unique<encoder_platform_formats_avcodec>(
  #ifdef _WIN32
      AV_HWDEVICE_TYPE_D3D11VA,
      AV_HWDEVICE_TYPE_NONE,
      AV_PIX_FMT_D3D11,
  #else
      AV_HWDEVICE_TYPE_CUDA,
      AV_HWDEVICE_TYPE_NONE,
      AV_PIX_FMT_CUDA,
  #endif
      AV_PIX_FMT_NV12,
      AV_PIX_FMT_P010,
      AV_PIX_FMT_YUV444P,
      AV_PIX_FMT_YUV444P16,
  #ifdef _WIN32
      dxgi_init_avcodec_hardware_input_buffer
  #else
      cuda_init_avcodec_hardware_input_buffer
  #endif
    ),
    {
      // Common options
      {
        {"delay"s, 0},
        {"forced-idr"s, 1},
        {"zerolatency"s, 1},
        {"surfaces"s, 1},
        {"cbr_padding"s, false},
        {"preset"s, &config::video.nv_legacy.preset},
        {"tune"s, NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY},
        {"rc"s, NV_ENC_PARAMS_RC_CBR},
        {"multipass"s, &config::video.nv_legacy.multipass},
        {"spatial-aq"s, &config::video.nv_legacy.spatial_aq},
        // FFmpeg's av1_nvenc ignores AVCodecContext::slices, so the client's slice count is mapped to tiles here
        // (power-of-two counts, biased toward rows, same as the direct NVENC encoder). Software AV1 decoders
        // such as dav1d only parallelize a low-latency stream across tiles.
        {"tile-rows"s, std::function<const std::string(const config_t &)>([](const config_t &cfg) {
           return cfg.slicesPerFrame > 1 ? std::to_string((int) std::pow(2, std::ceil(std::log2(cfg.slicesPerFrame) / 2))) : "-1"s;
         })},
        {"tile-columns"s, std::function<const std::string(const config_t &)>([](const config_t &cfg) {
           return cfg.slicesPerFrame > 1 ? std::to_string((int) std::pow(2, std::floor(std::log2(cfg.slicesPerFrame) / 2))) : "-1"s;
         })},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {
        // Restore the preset tile layout if the requested layout fails.
        {"tile-rows"s, -1},
        {"tile-columns"s, -1},
      },
      "av1_nvenc"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"delay"s, 0},
        {"forced-idr"s, 1},
        {"zerolatency"s, 1},
        {"surfaces"s, 1},
        {"cbr_padding"s, false},
        {"preset"s, &config::video.nv_legacy.preset},
        {"tune"s, NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY},
        {"rc"s, NV_ENC_PARAMS_RC_CBR},
        {"multipass"s, &config::video.nv_legacy.multipass},
        {"spatial-aq"s, &config::video.nv_legacy.spatial_aq},
      },
      {
        // SDR-specific options
        {"profile"s, std::to_underlying(nv::profile_hevc_e::main)},
      },
      {
        // HDR-specific options
        {"profile"s, std::to_underlying(nv::profile_hevc_e::main_10)},
      },
      // libavcodec will automatically use the rext profile for
      // YUV444 SDR and HDR content, so it doesn't need to be specified here
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "hevc_nvenc"s,
      {},  // capabilities
    },
    {
      {
        {"delay"s, 0},
        {"forced-idr"s, 1},
        {"zerolatency"s, 1},
        {"surfaces"s, 1},
        {"cbr_padding"s, false},
        {"preset"s, &config::video.nv_legacy.preset},
        {"tune"s, NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY},
        {"rc"s, NV_ENC_PARAMS_RC_CBR},
        {"coder"s, &config::video.nv_legacy.h264_coder},
        {"multipass"s, &config::video.nv_legacy.multipass},
        {"spatial-aq"s, &config::video.nv_legacy.spatial_aq},
      },
      {
        // SDR-specific options
        {"profile"s, std::to_underlying(nv::profile_h264_e::high)},
      },
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "h264_nvenc"s,
      {},  // capabilities
    },
    PARALLEL_ENCODING | YUV444_SUPPORT
  };
#endif

#ifdef _WIN32
  /**
   * @brief Quicksync.
   */
  encoder_t quicksync {
    "quicksync"sv,
    std::make_unique<encoder_platform_formats_avcodec>(
      AV_HWDEVICE_TYPE_D3D11VA,
      AV_HWDEVICE_TYPE_QSV,
      AV_PIX_FMT_QSV,
      AV_PIX_FMT_NV12,
      AV_PIX_FMT_P010,
      AV_PIX_FMT_VUYX,
      AV_PIX_FMT_XV30,
      dxgi_init_avcodec_hardware_input_buffer
    ),
    {
      // Common options
      {
        {"preset"s, &config::video.qsv.qsv_preset},
        {"forced_idr"s, 1},
        {"async_depth"s, 1},
        {"low_delay_brc"s, 1},
        {"low_power"s, 1},
      },
      {
        // SDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_av1_e::main)},
      },
      {
        // HDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_av1_e::main)},
      },
      {
        // YUV444 SDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_av1_e::high)},
      },
      {
        // YUV444 HDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_av1_e::high)},
      },
      {},  // Fallback options
      "av1_qsv"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"preset"s, &config::video.qsv.qsv_preset},
        {"forced_idr"s, 1},
        {"async_depth"s, 1},
        {"low_delay_brc"s, 1},
        {"low_power"s, 1},
        {"recovery_point_sei"s, 0},
        {"pic_timing_sei"s, 0},
      },
      {
        // SDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_hevc_e::main)},
      },
      {
        // HDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_hevc_e::main_10)},
      },
      {
        // YUV444 SDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_hevc_e::rext)},
      },
      {
        // YUV444 HDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_hevc_e::rext)},
      },
      {
        // Fallback options
        {"low_power"s, []() {
           return config::video.qsv.qsv_slow_hevc ? 0 : 1;
         }},
      },
      "hevc_qsv"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"preset"s, &config::video.qsv.qsv_preset},
        {"cavlc"s, &config::video.qsv.qsv_cavlc},
        {"forced_idr"s, 1},
        {"async_depth"s, 1},
        {"low_delay_brc"s, 1},
        {"low_power"s, 1},
        {"recovery_point_sei"s, 0},
        {"vcm"s, 1},
        {"pic_timing_sei"s, 0},
        {"max_dec_frame_buffering"s, 1},
      },
      {
        // SDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_h264_e::high)},
      },
      {},  // HDR-specific options
      {
        // YUV444 SDR-specific options
        {"profile"s, std::to_underlying(qsv::profile_h264_e::high_444p)},
      },
      {},  // YUV444 HDR-specific options
      {
        // Fallback options
        {"low_power"s, 0},  // Some old/low-end Intel GPUs don't support low power encoding
      },
      "h264_qsv"s,
      {},  // capabilities
    },
    PARALLEL_ENCODING | CBR_WITH_VBR | RELAXED_COMPLIANCE | NO_RC_BUF_LIMIT | YUV444_SUPPORT
  };

  /**
   * @brief Amdvce.
   */
  encoder_t amdvce {
    "amdvce"sv,
    std::make_unique<encoder_platform_formats_avcodec>(
      AV_HWDEVICE_TYPE_D3D11VA,
      AV_HWDEVICE_TYPE_NONE,
      AV_PIX_FMT_D3D11,
      AV_PIX_FMT_NV12,
      AV_PIX_FMT_P010,
      AV_PIX_FMT_NONE,
      AV_PIX_FMT_NONE,
      dxgi_init_avcodec_hardware_input_buffer
    ),
    {
      // Common options
      {
        {"filler_data"s, false},
        {"forced_idr"s, 1},
        {"latency"s, "lowest_latency"s},
        {"async_depth"s, 1},
        {"skip_frame"s, 0},
        {"log_to_dbg"s, []() {
           return config::sunshine.min_log_level < 2 ? 1 : 0;
         }},
        {"preencode"s, &config::video.amd.amd_preanalysis},
        {"quality"s, &config::video.amd.amd_quality_av1},
        {"rc"s, &config::video.amd.amd_rc_av1},
        {"usage"s, &config::video.amd.amd_usage_av1},
        {"enforce_hrd"s, &config::video.amd.amd_enforce_hrd},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "av1_amf"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"filler_data"s, false},
        {"forced_idr"s, 1},
        {"latency"s, 1},
        {"async_depth"s, 1},
        {"skip_frame"s, 0},
        {"log_to_dbg"s, []() {
           return config::sunshine.min_log_level < 2 ? 1 : 0;
         }},
        {"gops_per_idr"s, 1},
        {"header_insertion_mode"s, "idr"s},
        {"preencode"s, &config::video.amd.amd_preanalysis},
        {"quality"s, &config::video.amd.amd_quality_hevc},
        {"rc"s, &config::video.amd.amd_rc_hevc},
        {"usage"s, &config::video.amd.amd_usage_hevc},
        {"vbaq"s, &config::video.amd.amd_vbaq},
        {"enforce_hrd"s, &config::video.amd.amd_enforce_hrd},
        {"max_au_size"s, &config::video.amd.amd_max_au_size},
        {"level"s, [](const config_t &cfg) {
           if (cfg.packed_ycocgr_mode == 1) {
             return "auto"s;
           }
           // For 4K and below, try to use level 5.1 or 5.2 if possible
           if (auto size = cfg.width * cfg.height; size <= 8912896) {
             if (size * cfg.framerate <= 534773760) {
               return "5.1"s;
             } else if (size * cfg.framerate <= 1069547520) {
               return "5.2"s;
             }
           }
           return "auto"s;
         }},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "hevc_amf"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"filler_data"s, false},
        {"forced_idr"s, 1},
        {"latency"s, 1},
        {"async_depth"s, 1},
        {"frame_skipping"s, 0},
        {"log_to_dbg"s, []() {
           return config::sunshine.min_log_level < 2 ? 1 : 0;
         }},
        {"preencode"s, &config::video.amd.amd_preanalysis},
        {"quality"s, &config::video.amd.amd_quality_h264},
        {"rc"s, &config::video.amd.amd_rc_h264},
        {"usage"s, &config::video.amd.amd_usage_h264},
        {"vbaq"s, &config::video.amd.amd_vbaq},
        {"coder"s, &config::video.amd.amd_coder},
        {"enforce_hrd"s, &config::video.amd.amd_enforce_hrd},
        {"max_au_size"s, &config::video.amd.amd_max_au_size},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {
        // Fallback options
        {"usage"s, 2 /* AMF_VIDEO_ENCODER_USAGE_LOW_LATENCY */},  // Workaround for https://github.com/GPUOpen-LibrariesAndSDKs/AMF/issues/410
      },
      "h264_amf"s,
      {},  // capabilities
    },
    PARALLEL_ENCODING
  };

  /**
   * @brief Mediafoundation.
   */
  encoder_t mediafoundation {
    "mediafoundation"sv,
    std::make_unique<encoder_platform_formats_avcodec>(
      AV_HWDEVICE_TYPE_D3D11VA,
      AV_HWDEVICE_TYPE_NONE,
      AV_PIX_FMT_D3D11,
      AV_PIX_FMT_NV12,  // SDR 4:2:0 8-bit (only format Qualcomm supports)
      AV_PIX_FMT_NONE,  // No HDR - Qualcomm MF only supports 8-bit
      AV_PIX_FMT_NONE,  // No YUV444 SDR
      AV_PIX_FMT_NONE,  // No YUV444 HDR
      dxgi_init_avcodec_hardware_input_buffer
    ),
    {
      // Common options for AV1 - Qualcomm MF encoder
      {
        {"hw_encoding"s, 1},
        {"rate_control"s, "cbr"s},
        {"scenario"s, "display_remoting"s},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "av1_mf"s,
      {},  // capabilities
    },
    {
      // Common options for HEVC - Qualcomm MF encoder
      {
        {"hw_encoding"s, 1},
        {"rate_control"s, "cbr"s},
        {"scenario"s, "display_remoting"s},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "hevc_mf"s,
      {},  // capabilities
    },
    {
      // Common options for H.264 - Qualcomm MF encoder
      {
        {"hw_encoding"s, 1},
        {"rate_control"s, "cbr"s},
        {"scenario"s, "display_remoting"s},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "h264_mf"s,
      {},  // capabilities
    },
    PARALLEL_ENCODING | FIXED_GOP_SIZE  // MF encoder doesn't support on-demand IDR frames
  };
#endif

  /**
   * @brief Software.
   */
  encoder_t software {
    "software"sv,
    std::make_unique<encoder_platform_formats_avcodec>(
      AV_HWDEVICE_TYPE_NONE,
      AV_HWDEVICE_TYPE_NONE,
      AV_PIX_FMT_NONE,
      AV_PIX_FMT_YUV420P,
      AV_PIX_FMT_YUV420P10,
      AV_PIX_FMT_YUV444P,
      AV_PIX_FMT_YUV444P10,
      nullptr
    ),
    {
      // libsvtav1 takes different presets than libx264/libx265.
      // We set an infinite GOP length, use a low delay prediction structure,
      // force I frames to be key frames, and set max bitrate to default to work
      // around a FFmpeg bug with CBR mode.
      {
        {"svtav1-params"s, "keyint=-1:pred-struct=1:force-key-frames=1:mbr=0"s},
        {"preset"s, &config::video.sw.svtav1_preset},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options

#ifdef ENABLE_BROKEN_AV1_ENCODER
           // Due to bugs preventing on-demand IDR frames from working and very poor
           // real-time encoding performance, we do not enable libsvtav1 by default.
           // It is only suitable for testing AV1 until the IDR frame issue is fixed.
      "libsvtav1"s,
#else
      {},
#endif
      {},  // capabilities
    },
    {
      // x265's Info SEI is so long that it causes the IDR picture data to be
      // kicked to the 2nd packet in the frame, breaking Moonlight's parsing logic.
      // It also looks like gop_size isn't passed on to x265, so we have to set
      // 'keyint=-1' in the parameters ourselves.
      {
        {"forced-idr"s, 1},
        {"x265-params"s, "info=0:keyint=-1"s},
        {"preset"s, &config::video.sw.sw_preset},
        {"tune"s, &config::video.sw.sw_tune},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "libx265"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"preset"s, &config::video.sw.sw_preset},
        {"tune"s, &config::video.sw.sw_tune},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "libx264"s,
      {},  // capabilities
    },
    H264_ONLY | PARALLEL_ENCODING | ALWAYS_REPROBE | YUV444_SUPPORT
  };

#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__FreeBSD__)
  /**
   * @brief VA-API.
   */
  encoder_t vaapi {
    "vaapi"sv,
    std::make_unique<encoder_platform_formats_avcodec>(
      AV_HWDEVICE_TYPE_VAAPI,
      AV_HWDEVICE_TYPE_NONE,
      AV_PIX_FMT_VAAPI,
      AV_PIX_FMT_NV12,
      AV_PIX_FMT_P010,
      AV_PIX_FMT_NONE,
      AV_PIX_FMT_NONE,
      vaapi_init_avcodec_hardware_input_buffer
    ),
    {
      // Common options
      {
        {"async_depth"s, 1},
        {"blbrc"s, &config::video.vaapi.blbrc},
        {"idr_interval"s, std::numeric_limits<int>::max()},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "av1_vaapi"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"async_depth"s, 1},
        {"blbrc"s, &config::video.vaapi.blbrc},
        {"sei"s, 0},
        {"idr_interval"s, std::numeric_limits<int>::max()},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "hevc_vaapi"s,
      {},  // capabilities
    },
    {
      // Common options
      {
        {"async_depth"s, 1},
        {"blbrc"s, &config::video.vaapi.blbrc},
        {"sei"s, 0},
        {"idr_interval"s, std::numeric_limits<int>::max()},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "h264_vaapi"s,
      {},  // capabilities
    },
    // RC buffer size will be set in platform code if supported
    LIMITED_GOP_SIZE | PARALLEL_ENCODING | NO_RC_BUF_LIMIT
  };

  #ifdef SUNSHINE_BUILD_VULKAN
  encoder_t vulkan {
    "vulkan"sv,
    std::make_unique<encoder_platform_formats_avcodec>(
      AV_HWDEVICE_TYPE_VULKAN,
      AV_HWDEVICE_TYPE_NONE,
      AV_PIX_FMT_VULKAN,
      AV_PIX_FMT_NV12,
      AV_PIX_FMT_P010,
      AV_PIX_FMT_NONE,
      AV_PIX_FMT_NONE,
      vulkan_init_avcodec_hardware_input_buffer
    ),
    {
      // AV1
      {
        {"idr_interval"s, std::numeric_limits<int>::max()},
        {"tune"s, &config::video.vk.tune},
        {"rc_mode"s, &config::video.vk.rc_mode},
        {"units"s, 0},
        {"usage"s, "stream"s},
        {"content"s, "rendered"s},
        {"async_depth"s, 1},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "av1_vulkan"s,
      {},  // capabilities
    },
    {
      // HEVC
      {
        {"idr_interval"s, std::numeric_limits<int>::max()},
        {"tune"s, &config::video.vk.tune},
        {"rc_mode"s, &config::video.vk.rc_mode},
        {"units"s, 0},
        {"usage"s, "stream"s},
        {"content"s, "rendered"s},
        {"async_depth"s, 1},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "hevc_vulkan"s,
      {},  // capabilities
    },
    {
      // H.264
      {
        {"idr_interval"s, std::numeric_limits<int>::max()},
        {"tune"s, &config::video.vk.tune},
        {"rc_mode"s, &config::video.vk.rc_mode},
        {"units"s, 0},
        {"usage"s, "stream"s},
        {"content"s, "rendered"s},
        {"async_depth"s, 1},
      },
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "h264_vulkan"s,
      {},  // capabilities
    },
    LIMITED_GOP_SIZE | PARALLEL_ENCODING
  };
  #endif  // SUNSHINE_BUILD_VULKAN
#endif  // linux

#ifdef __APPLE__
  /**
   * @brief VideoToolbox, driven directly through VTCompressionSession.
   */
  encoder_t videotoolbox {
    "videotoolbox"sv,
    std::make_unique<encoder_platform_formats_vt>(
      platf::mem_type_e::videotoolbox,
      platf::pix_fmt_e::nv12,
      platf::pix_fmt_e::p010,
      platf::pix_fmt_e::unknown,
      platf::pix_fmt_e::unknown
    ),
    {
      // Common options
      {},
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "av1_vt"s,
      {},  // capabilities
    },
    {
      // Common options
      {},
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "hevc_vt"s,
      {},  // capabilities
    },
    {
      // Common options
      {},
      {},  // SDR-specific options
      {},  // HDR-specific options
      {},  // YUV444 SDR-specific options
      {},  // YUV444 HDR-specific options
      {},  // Fallback options
      "h264_vt"s,
      {},  // capabilities
    },
    PARALLEL_ENCODING
  };
#endif

  static const std::vector encoders {
#ifndef __APPLE__
    &nvenc,
#endif
#ifdef _WIN32
    &quicksync,
    &amdvce,
    &mediafoundation,
#endif
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__FreeBSD__)
  #ifdef SUNSHINE_BUILD_VULKAN
    &vulkan,
  #endif
    &vaapi,
#endif
#ifdef __APPLE__
    &videotoolbox,
#endif
    &software
  };

  static encoder_t *chosen_encoder;
  int active_hevc_mode;  ///< HEVC mode selected by the most recent encoder probe.
  int active_av1_mode;  ///< AV1 mode selected by the most recent encoder probe.
  bool last_encoder_probe_supports_packed_ycocgr = false;  ///< Whether the last probe selected a packed YCoCg-R capable encoder.
  bool last_encoder_probe_supported_ref_frames_invalidation = false;  ///< Whether the last probe found reference-frame invalidation support.
  std::array<bool, 3> last_encoder_probe_supported_yuv444_for_codec = {};  ///< YUV444 support discovered for each probed codec.
  std::array<bool, 3> last_encoder_probe_supported_dynamic_range_for_codec = {};  ///< 10-bit 4:2:0 support discovered for each probed codec.
  std::array<bool, 3> last_encoder_probe_supported_dynamic_range_yuv444_for_codec = {};  ///< 10-bit YUV444 support discovered for each probed codec.

  namespace {
    struct probe_snapshot_t {
      bool valid = false;
      std::string render_device;
      std::string config_encoder;
      int config_hevc_mode = 0;
      int config_av1_mode = 0;
      encoder_t *chosen = nullptr;
      std::bitset<encoder_t::MAX_FLAGS> h264_caps;
      std::bitset<encoder_t::MAX_FLAGS> hevc_caps;
      std::bitset<encoder_t::MAX_FLAGS> av1_caps;
      int active_hevc_mode = 0;
      int active_av1_mode = 0;
      bool supports_packed_ycocgr = false;
      bool ref_frames_invalidation = false;
      std::array<bool, 3> yuv444 {};
      std::array<bool, 3> dynamic_range {};
      std::array<bool, 3> dynamic_range_yuv444 {};
    };

    std::mutex session_override_mutex;
    std::optional<std::string> session_encoder_override;
    bool session_hevc_requested = false;
    bool session_adapter_overridden = false;
    bool last_probe_used_override = false;
    std::string last_probed_encoder_override = "__unprobed__";
    bool last_probed_hevc_requested = false;
    std::string last_probed_render_device;
    std::string last_probed_config_encoder;
    int last_probed_config_hevc_mode = -1;
    int last_probed_config_av1_mode = -1;
    probe_snapshot_t default_probe_snapshot;
#ifdef SUNSHINE_TESTS
    std::function<int()> test_probe_encoders_override;
#endif

    void capture_default_snapshot_unlocked(const std::string &render_device) {
      if (!chosen_encoder) {
        return;
      }
      default_probe_snapshot.valid = true;
      default_probe_snapshot.render_device = render_device;
      default_probe_snapshot.config_encoder = config::video.encoder;
      default_probe_snapshot.config_hevc_mode = config::video.hevc_mode;
      default_probe_snapshot.config_av1_mode = config::video.av1_mode;
      default_probe_snapshot.chosen = chosen_encoder;
      default_probe_snapshot.h264_caps = chosen_encoder->h264.capabilities;
      default_probe_snapshot.hevc_caps = chosen_encoder->hevc.capabilities;
      default_probe_snapshot.av1_caps = chosen_encoder->av1.capabilities;
      default_probe_snapshot.active_hevc_mode = active_hevc_mode;
      default_probe_snapshot.active_av1_mode = active_av1_mode;
      default_probe_snapshot.supports_packed_ycocgr = last_encoder_probe_supports_packed_ycocgr;
      default_probe_snapshot.ref_frames_invalidation = last_encoder_probe_supported_ref_frames_invalidation;
      default_probe_snapshot.yuv444 = last_encoder_probe_supported_yuv444_for_codec;
      default_probe_snapshot.dynamic_range = last_encoder_probe_supported_dynamic_range_for_codec;
      default_probe_snapshot.dynamic_range_yuv444 = last_encoder_probe_supported_dynamic_range_yuv444_for_codec;
    }

    void restore_default_snapshot_unlocked() {
      if (!default_probe_snapshot.valid || !default_probe_snapshot.chosen) {
        return;
      }
      chosen_encoder = default_probe_snapshot.chosen;
      chosen_encoder->h264.capabilities = default_probe_snapshot.h264_caps;
      chosen_encoder->hevc.capabilities = default_probe_snapshot.hevc_caps;
      chosen_encoder->av1.capabilities = default_probe_snapshot.av1_caps;
      active_hevc_mode = default_probe_snapshot.active_hevc_mode;
      active_av1_mode = default_probe_snapshot.active_av1_mode;
      last_encoder_probe_supports_packed_ycocgr = default_probe_snapshot.supports_packed_ycocgr;
      last_encoder_probe_supported_ref_frames_invalidation = default_probe_snapshot.ref_frames_invalidation;
      last_encoder_probe_supported_yuv444_for_codec = default_probe_snapshot.yuv444;
      last_encoder_probe_supported_dynamic_range_for_codec = default_probe_snapshot.dynamic_range;
      last_encoder_probe_supported_dynamic_range_yuv444_for_codec = default_probe_snapshot.dynamic_range_yuv444;
      last_probe_used_override = false;
      last_probed_encoder_override.clear();
      last_probed_hevc_requested = false;
      last_probed_render_device = default_probe_snapshot.render_device;
      last_probed_config_encoder = default_probe_snapshot.config_encoder;
      last_probed_config_hevc_mode = default_probe_snapshot.config_hevc_mode;
      last_probed_config_av1_mode = default_probe_snapshot.config_av1_mode;
    }

#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__FreeBSD__)
    bool linux_has_nvidia_adapter() {
      std::error_code ec;
      if (std::filesystem::exists("/dev/nvidiactl", ec)) {
        return true;
      }
      for (const auto &adapter : platf::enumerate_render_adapters()) {
        if (adapter.vendor == "NVIDIA") {
          return true;
        }
      }
      return false;
    }
#endif
  }  // namespace

  std::vector<std::string> available_encoders() {
    std::vector<std::string> result;
    result.reserve(encoders.size());
    for (const auto *enc : encoders) {
      if (!enc) {
        continue;
      }
#if defined(__linux__) || defined(linux) || defined(__linux) || defined(__FreeBSD__)
      if (enc->name == "nvenc" && !linux_has_nvidia_adapter()) {
        continue;
      }
#endif
      if (enc->name == "software" && !avcodec_find_encoder_by_name(enc->h264.name.c_str())) {
        continue;
      }
      result.emplace_back(enc->name);
    }
    return result;
  }

  uint32_t software_codec_mode_flags() {
    if (!avcodec_find_encoder_by_name(software.h264.name.c_str())) {
      return 0;
    }
    uint32_t flags = SCM_H264 | SCM_H264_HIGH8_444;
    if (config::video.hevc_mode != 1 && avcodec_find_encoder_by_name(software.hevc.name.c_str())) {
      flags |= SCM_HEVC | SCM_HEVC_REXT8_444;
      if (config::video.hevc_mode == 3 || config::video.hevc_mode == 5) {
        flags |= SCM_HEVC_MAIN10;
      }
      if (config::video.hevc_mode == 4 || config::video.hevc_mode == 5) {
        flags |= SCM_HEVC_REXT10_444;
      }
    }
    return flags;
  }

  void set_session_encoder_override(std::optional<std::string> encoder, bool hevc_requested, bool adapter_overridden) {
    std::lock_guard lock(session_override_mutex);
    if (encoder && (encoder->empty() || *encoder == "auto")) {
      encoder.reset();
    }
    session_encoder_override = std::move(encoder);
    session_hevc_requested = hevc_requested;
    session_adapter_overridden = adapter_overridden;
  }

  void clear_session_encoder_override() {
    platf::set_session_render_device_override(std::nullopt);
    {
      std::lock_guard lock(session_override_mutex);
      session_encoder_override.reset();
      session_hevc_requested = false;
      session_adapter_overridden = false;
      const auto current_dev = platf::resolve_render_device();
      if (last_probe_used_override && default_probe_snapshot.valid && default_probe_snapshot.render_device == current_dev && default_probe_snapshot.config_encoder == config::video.encoder && default_probe_snapshot.config_hevc_mode == config::video.hevc_mode && default_probe_snapshot.config_av1_mode == config::video.av1_mode) {
        restore_default_snapshot_unlocked();
      } else if (last_probe_used_override) {
        chosen_encoder = nullptr;
        last_probed_encoder_override = "__unprobed__";
      }
    }
    (void) platf::needs_encoder_reenumeration();
  }

  std::optional<std::string> current_session_encoder_override() {
    std::lock_guard lock(session_override_mutex);
    return session_encoder_override;
  }

  /**
   * @brief Recreate a display capture object after a capture failure.
   *
   * @param disp Display connection or display handle.
   * @param type Protocol, message, or resource type selector.
   * @param display_name Display name.
   * @param config Configuration values to apply.
   */
  void reset_display(std::shared_ptr<platf::display_t> &disp, const platf::mem_type_e &type, const std::string &display_name, const config_t &config) {
    // We try this twice, in case we still get an error on reinitialization
    for (int x = 0; x < 2; ++x) {
      disp.reset();
      disp = platf::display(type, display_name, config);
      if (disp) {
        break;
      }

      // The capture code depends on us to sleep between failures
      std::this_thread::sleep_for(200ms);
    }
  }

  /**
   * @brief Update the list of display names before or during a stream.
   * @details This will attempt to keep `current_display_index` pointing at the same display.
   * @param dev_type The encoder device type used for display lookup.
   * @param display_names The list of display names to repopulate.
   * @param current_display_index The current display index or -1 if not yet known.
   */
  void refresh_displays(platf::mem_type_e dev_type, std::vector<std::string> &display_names, int &current_display_index) {
    // It is possible that the output name may be empty even if it wasn't before (device disconnected) or vice-versa
    const auto output_name {display_device::map_output_name(config::video.output_name)};
    std::string current_display_name;

    // If we have a current display index, let's start with that
    if (current_display_index >= 0 && current_display_index < display_names.size()) {
      current_display_name = display_names.at(current_display_index);
    }

    // Refresh the display names
    auto old_display_names = std::move(display_names);
    display_names = platf::display_names(dev_type);

    // If we now have no displays, let's put the old display array back and fail
    if (display_names.empty() && !old_display_names.empty()) {
      BOOST_LOG(error) << "No displays were found after reenumeration!"sv;
      display_names = std::move(old_display_names);
      return;
    } else if (display_names.empty()) {
      display_names.emplace_back(output_name);
    }

    // We now have a new display name list, so reset the index back to 0
    current_display_index = 0;

    // If we had a name previously, let's try to find it in the new list
    if (!current_display_name.empty()) {
      for (int x = 0; x < display_names.size(); ++x) {
        if (display_names[x] == current_display_name) {
          current_display_index = x;
          return;
        }
      }

      // The old display was removed, so we'll start back at the first display again
      BOOST_LOG(warning) << "Previous active display ["sv << current_display_name << "] is no longer present"sv;
    } else {
      for (int x = 0; x < display_names.size(); ++x) {
        if (display_names[x] == output_name) {
          current_display_index = x;
          return;
        }
      }
    }
  }

  /**
   * @brief Run the shared display capture thread for asynchronous encoding.
   * @details Capture callbacks share this thread's session queues and reusable image pool.
   *
   * @param capture_ctx_queue Capture context queue.
   * @param display_wp Weak pointer holder for the active display.
   * @param reinit_event Signal raised while the display is being reinitialized.
   * @param encoder Selected encoder.
   */
  void captureThread(
    std::shared_ptr<safe::queue_t<capture_ctx_t>> capture_ctx_queue,
    sync_util::sync_t<std::weak_ptr<platf::display_t>> &display_wp,
    safe::signal_t &reinit_event,
    const encoder_t &encoder
  ) {
    std::vector<capture_ctx_t> capture_ctxs;

    auto fg = util::fail_guard([&capture_ctx_queue, &capture_ctxs]() {
      capture_ctx_queue->stop();

      // Stop all sessions listening to this thread
      for (auto &capture_ctx : capture_ctxs) {
        capture_ctx.images->stop();
      }
      for (auto &capture_ctx : capture_ctx_queue->unsafe()) {
        capture_ctx.images->stop();
      }
    });

    auto switch_display_event = mail::man->event<int>(mail::switch_display);

    // Wait for the initial capture context or a request to stop the queue
    auto initial_capture_ctx = capture_ctx_queue->pop();
    if (!initial_capture_ctx) {
      return;
    }
    capture_ctxs.emplace_back(std::move(*initial_capture_ctx));

    // Get all the monitor names now, rather than at boot, to
    // get the most up-to-date list available monitors
    bool any_tile_refinement = capture_ctxs.front().config.tile_refinement;
    std::vector<std::string> display_names;
    int display_p = -1;
    refresh_displays(encoder.platform_formats->dev_type, display_names, display_p);
    auto disp = platf::display(encoder.platform_formats->dev_type, display_names[display_p], capture_ctxs.front().config);
    if (!disp) {
      return;
    }
    display_wp = disp;

    constexpr auto capture_buffer_size = 12;
    std::list<std::shared_ptr<platf::img_t>> imgs(capture_buffer_size);

    std::vector<std::optional<std::chrono::steady_clock::time_point>> imgs_used_timestamps;
    const std::chrono::seconds trim_timeot = 3s;
    auto trim_imgs = [&imgs, &imgs_used_timestamps, &trim_timeot]() {
      // count allocated and used within current pool
      size_t allocated_count = 0;
      size_t used_count = 0;
      for (const auto &img : imgs) {
        if (img) {
          allocated_count += 1;
          if (img.use_count() > 1) {
            used_count += 1;
          }
        }
      }

      // remember the timestamp of currently used count
      const auto now = std::chrono::steady_clock::now();
      if (imgs_used_timestamps.size() <= used_count) {
        imgs_used_timestamps.resize(used_count + 1);
      }
      imgs_used_timestamps[used_count] = now;

      // decide whether to trim allocated unused above the currently used count
      // based on last used timestamp and universal timeout
      size_t trim_target = used_count;
      for (size_t i = used_count; i < imgs_used_timestamps.size(); i++) {
        if (imgs_used_timestamps[i] && now - *imgs_used_timestamps[i] < trim_timeot) {
          trim_target = i;
        }
      }

      // trim allocated unused above the newly decided trim target
      if (allocated_count > trim_target) {
        size_t to_trim = allocated_count - trim_target;
        // prioritize trimming least recently used
        for (auto it = imgs.rbegin(); it != imgs.rend(); it++) {
          auto &img = *it;
          if (img && img.use_count() == 1) {
            img.reset();
            to_trim -= 1;
            if (to_trim == 0) {
              break;
            }
          }
        }
        // forget timestamps that no longer relevant
        imgs_used_timestamps.resize(trim_target + 1);
      }
    };

    auto pull_free_image_callback = [&capture_ctx_queue, &imgs, &disp, &trim_imgs](std::shared_ptr<platf::img_t> &img_out) {
      img_out.reset();
      while (capture_ctx_queue->running()) {
        // pick first allocated but unused
        for (auto it = imgs.begin(); it != imgs.end(); it++) {
          if (*it && it->use_count() == 1) {
            img_out = *it;
            if (it != imgs.begin()) {
              // move image to the front of the list to prioritize its reusal
              imgs.erase(it);
              imgs.push_front(img_out);
            }
            break;
          }
        }
        // otherwise pick first unallocated
        if (!img_out) {
          for (auto it = imgs.begin(); it != imgs.end(); it++) {
            if (!*it) {
              // allocate image
              *it = disp->alloc_img();
              img_out = *it;
              if (it != imgs.begin()) {
                // move image to the front of the list to prioritize its reusal
                imgs.erase(it);
                imgs.push_front(img_out);
              }
              break;
            }
          }
        }
        if (img_out) {
          // trim allocated but unused portion of the pool based on timeouts
          trim_imgs();
          img_out->frame_timestamp.reset();
          return true;
        } else {
          // sleep and retry if image pool is full
          std::this_thread::sleep_for(1ms);
        }
      }
      return false;
    };

    // Capture takes place on this thread
    platf::set_thread_name("video::capture");
    platf::adjust_thread_priority(platf::thread_priority_e::critical);

    while (capture_ctx_queue->running()) {
      bool artificial_reinit = false;

      auto push_captured_image_callback = [&capture_ctxs, &capture_ctx_queue, &switch_display_event, &artificial_reinit, &any_tile_refinement](std::shared_ptr<platf::img_t> &&img, bool frame_captured) {
        KITTY_WHILE_LOOP(auto capture_ctx = std::begin(capture_ctxs), capture_ctx != std::end(capture_ctxs), {
          if (!capture_ctx->images->running()) {
            capture_ctx = capture_ctxs.erase(capture_ctx);

            continue;
          }

          if (frame_captured) {
            capture_ctx->images->raise(img);
          }

          ++capture_ctx;
        })

        if (!capture_ctx_queue->running()) {
          return false;
        }

        while (capture_ctx_queue->peek()) {
          auto next_ctx = capture_ctx_queue->pop();
          if (next_ctx) {
            if (next_ctx->config.tile_refinement && !any_tile_refinement) {
              any_tile_refinement = true;
              artificial_reinit = true;
            }
            capture_ctxs.emplace_back(std::move(*next_ctx));
          }
        }

        if (switch_display_event->peek()) {
          artificial_reinit = true;
        }

        if (artificial_reinit) {
          return false;
        }

        return true;
      };

      auto status = disp->capture(push_captured_image_callback, pull_free_image_callback, &display_cursor);

      if (artificial_reinit && status != platf::capture_e::capture_error) {
        status = platf::capture_e::reinit;

        artificial_reinit = false;
      }

      switch (status) {
        case platf::capture_e::reinit:
          {
            reinit_event.raise(true);

            // Some classes of images contain references to the display --> display won't delete unless img is deleted
            for (auto &img : imgs) {
              img.reset();
            }

            // display_wp is modified in this thread only
            // Wait for the other shared_ptr's of display to be destroyed.
            // New displays will only be created in this thread.
            while (display_wp->use_count() != 1) {
              // Free images that weren't consumed by the encoders. These can reference the display and prevent
              // the ref count from reaching 1. We do this here rather than on the encoder thread to avoid race
              // conditions where the encoding loop might free a good frame after reinitializing if we capture
              // a new frame here before the encoder has finished reinitializing.
              KITTY_WHILE_LOOP(auto capture_ctx = std::begin(capture_ctxs), capture_ctx != std::end(capture_ctxs), {
                if (!capture_ctx->images->running()) {
                  capture_ctx = capture_ctxs.erase(capture_ctx);
                  continue;
                }

                while (capture_ctx->images->try_pop()) {
                }

                ++capture_ctx;
              });

              std::this_thread::sleep_for(20ms);
            }

            while (capture_ctx_queue->running()) {
              // Release the display before reenumerating displays, since some capture backends
              // only support a single display session per device/application.
              disp.reset();

              // Refresh display names since a display removal might have caused the reinitialization
              refresh_displays(encoder.platform_formats->dev_type, display_names, display_p);

              // Process any pending display switch with the new list of displays
              if (switch_display_event->peek()) {
                display_p = std::clamp(*switch_display_event->pop(), 0, static_cast<int>(display_names.size()) - 1);
              }

              // reset_display() will sleep between retries
              config_t display_cfg = capture_ctxs.empty() ? config_t {} : capture_ctxs.front().config;
              display_cfg.tile_refinement = any_tile_refinement;
              reset_display(disp, encoder.platform_formats->dev_type, display_names[display_p], display_cfg);
              if (disp) {
                break;
              }
            }
            if (!disp) {
              return;
            }

            display_wp = disp;

            reinit_event.reset();
            continue;
          }
        case platf::capture_e::capture_error:
        case platf::capture_e::ok:
        case platf::capture_e::timeout:
        case platf::capture_e::interrupted:
          return;
        default:
          BOOST_LOG(error) << "Unrecognized capture status ["sv << std::to_underlying(status) << ']';
          return;
      }
    }
  }

  void remember_frame_timestamp(frame_timestamp_queue_t &timestamps, int64_t frame_nr, const std::optional<std::chrono::steady_clock::time_point> &frame_timestamp) {
    if (!frame_timestamp) {
      return;
    }

    timestamps.emplace_back(frame_nr, *frame_timestamp);
    if (timestamps.size() > 128) {
      timestamps.pop_front();
    }
  }

  std::optional<std::chrono::steady_clock::time_point> match_frame_timestamp(frame_timestamp_queue_t &timestamps, int64_t pts) {
    while (!timestamps.empty() && timestamps.front().first < pts) {
      timestamps.pop_front();
    }

    if (!timestamps.empty() && timestamps.front().first == pts) {
      auto timestamp = timestamps.front().second;
      timestamps.pop_front();
      return timestamp;
    }

    return std::nullopt;
  }

  /**
   * @brief Drain encoded packets from an FFmpeg encoder session.
   *
   * @param frame_nr Monotonic frame index assigned by the video pipeline.
   * @param session Active FFmpeg encoder session.
   * @param packets Output queue that receives encoded packets.
   * @param channel_data Stream session that receives each encoded packet.
   * @param frame_timestamp Capture timestamp associated with the encoded frame.
   * @return 0 when packets are queued; nonzero when encoding or packetization fails.
   */
  int encode_avcodec(int64_t frame_nr, avcodec_encode_session_t &session, safe::mail_raw_t::queue_t<packet_t> &packets, stream::session_t *channel_data, std::optional<std::chrono::steady_clock::time_point> frame_timestamp) {
    auto &frame = session.device->frame;
    frame->pts = frame_nr;

    remember_frame_timestamp(session.frame_timestamps, frame_nr, frame_timestamp);

    auto &ctx = session.avcodec_ctx;

    auto &sps = session.sps;
    auto &vps = session.vps;

    // send the frame to the encoder
    auto ret = avcodec_send_frame(ctx.get(), frame);
    if (ret < 0) {
      std::array<char, AV_ERROR_MAX_STRING_SIZE> err_str {0};
      BOOST_LOG(error) << "Could not send a frame for encoding: "sv << av_make_error_string(err_str.data(), AV_ERROR_MAX_STRING_SIZE, ret);

      return -1;
    }

    while (ret >= 0) {
      auto packet = std::make_unique<packet_raw_avcodec>();
      auto av_packet = packet.get()->av_packet;

      ret = avcodec_receive_packet(ctx.get(), av_packet);
      if (ret == AVERROR(EAGAIN) || ret == AVERROR_EOF) {
        return 0;
      } else if (ret < 0) {
        return ret;
      }

      if (av_packet->flags & AV_PKT_FLAG_KEY) {
        BOOST_LOG(debug) << "Frame "sv << frame_nr << ": IDR Keyframe (AV_FRAME_FLAG_KEY)"sv;
      }

      if ((frame->flags & AV_FRAME_FLAG_KEY) && !(av_packet->flags & AV_PKT_FLAG_KEY)) {
        BOOST_LOG(error) << "Encoder did not produce IDR frame when requested!"sv;
      }

      if (session.inject) {
        if (session.inject == 1) {
          auto h264 = cbs::make_sps_h264(ctx.get(), av_packet);

          sps = std::move(h264.sps);
        } else {
          auto hevc = cbs::make_sps_hevc(ctx.get(), av_packet);

          sps = std::move(hevc.sps);
          vps = std::move(hevc.vps);

          session.replacements.emplace_back(
            std::string_view(reinterpret_cast<const char *>(std::begin(vps.old)), vps.old.size()),
            std::string_view(reinterpret_cast<const char *>(std::begin(vps._new)), vps._new.size())
          );
        }

        session.inject = 0;

        session.replacements.emplace_back(
          std::string_view(reinterpret_cast<const char *>(std::begin(sps.old)), sps.old.size()),
          std::string_view(reinterpret_cast<const char *>(std::begin(sps._new)), sps._new.size())
        );
      }

      packet->frame_timestamp = match_frame_timestamp(session.frame_timestamps, av_packet->pts);

      packet->replacements = &session.replacements;
      packet->channel_data = channel_data;
      packets->raise(std::move(packet));
    }

    return 0;
  }

  /**
   * @brief Encode one frame through NVENC and queue the resulting packet.
   *
   * @param frame_nr Monotonic frame index assigned by the video pipeline.
   * @param session Active NVENC encoder session.
   * @param packets Output queue that receives the encoded packet.
   * @param channel_data Stream session that receives the encoded packet.
   * @param frame_timestamp Capture timestamp associated with the encoded frame.
   * @return 0 when packets are queued; nonzero when NVENC encoding fails.
   */
  int encode_nvenc(int64_t frame_nr, nvenc_encode_session_t &session, safe::mail_raw_t::queue_t<packet_t> &packets, stream::session_t *channel_data, std::optional<std::chrono::steady_clock::time_point> frame_timestamp) {
    auto encoded_frame = session.encode_frame(frame_nr);
    if (encoded_frame.data.empty()) {
      BOOST_LOG(error) << "NvENC returned empty packet";
      return -1;
    }

    if (frame_nr != encoded_frame.frame_index) {
      BOOST_LOG(error) << "NvENC frame index mismatch " << frame_nr << " " << encoded_frame.frame_index;
    }

    auto packet = std::make_unique<packet_raw_generic>(std::move(encoded_frame.data), encoded_frame.frame_index, encoded_frame.idr);
    packet->channel_data = channel_data;
    packet->after_ref_frame_invalidation = encoded_frame.after_ref_frame_invalidation;
    packet->frame_timestamp = frame_timestamp;
    packets->raise(std::move(packet));

    return 0;
  }

  /**
   * @brief Submit one frame to VideoToolbox; its packet is queued when the encoder delivers it.
   *
   * @param frame_nr Monotonic frame index assigned by the video pipeline.
   * @param session Active VideoToolbox encoder session.
   * @param packets Output queue that receives the encoded packet.
   * @param channel_data Stream session that receives the encoded packet.
   * @param frame_timestamp Capture timestamp associated with the encoded frame.
   * @return 0 when the frame is submitted; nonzero when VideoToolbox encoding fails.
   */
  int encode_vt(int64_t frame_nr, vt_encode_session_t &session, safe::mail_raw_t::queue_t<packet_t> &packets, stream::session_t *channel_data, std::optional<std::chrono::steady_clock::time_point> frame_timestamp) {
    auto sink = [frame_nr, packets, channel_data, frame_timestamp](platf::vt_encoded_frame &&encoded_frame) {
      if (frame_nr != static_cast<int64_t>(encoded_frame.frame_index)) {
        BOOST_LOG(error) << "VideoToolbox frame index mismatch " << frame_nr << " " << encoded_frame.frame_index;
      }

      auto packet = std::make_unique<packet_raw_generic>(std::move(encoded_frame.data), encoded_frame.frame_index, encoded_frame.idr);
      packet->channel_data = channel_data;
      packet->frame_timestamp = frame_timestamp;
      packets->raise(std::move(packet));
    };

    if (!session.encode_frame(frame_nr, std::move(sink))) {
      BOOST_LOG(error) << "VideoToolbox could not encode frame " << frame_nr;
      return -1;
    }

    return 0;
  }

  /**
   * @brief Encode one captured frame and queue packets for transmission.
   *
   * @param frame_nr Frame nr.
   * @param session Active streaming or pairing session for the request.
   * @param packets Packets queued or emitted by the stream.
   * @param channel_data Channel data.
   * @param frame_timestamp Frame timestamp.
   * @return 0 when the frame is encoded and queued; nonzero on encoder failure.
   */
  int encode(int64_t frame_nr, encode_session_t &session, safe::mail_raw_t::queue_t<packet_t> &packets, stream::session_t *channel_data, std::optional<std::chrono::steady_clock::time_point> frame_timestamp) {
    if (auto avcodec_session = dynamic_cast<avcodec_encode_session_t *>(&session)) {
      return encode_avcodec(frame_nr, *avcodec_session, packets, channel_data, frame_timestamp);
    } else if (auto nvenc_session = dynamic_cast<nvenc_encode_session_t *>(&session)) {
      return encode_nvenc(frame_nr, *nvenc_session, packets, channel_data, frame_timestamp);
    } else if (auto vt_session = dynamic_cast<vt_encode_session_t *>(&session)) {
      return encode_vt(frame_nr, *vt_session, packets, channel_data, frame_timestamp);
    }

    return -1;
  }

  /**
   * @brief Create an AVCodec encode session.
   *
   * FFmpeg's `av1_nvenc` ignores `AVCodecContext::slices`. Requests for zero or one slice keep the automatic layout.
   * Larger requests select power-of-two row and column counts with a bias toward rows, matching the direct NVENC
   * encoder. Requests for 3, 4, and 5 slices produce 2×1, 2×2, and 4×2 tiles, respectively, in rows × columns order.
   * If codec initialization fails, the session retries once with both tile options set to -1 to restore the
   * encoder's automatic layout.
   *
   * @param disp Display being encoded.
   * @param encoder Selected encoder.
   * @param config Video configuration.
   * @param width Encoded frame width.
   * @param height Encoded frame height.
   * @param encode_device AVCodec encode device.
   * @return AVCodec encode session, or nullptr on failure.
   */
  namespace {
    bool is_packed_ycocgr_encoder_name(std::string_view name) {
      return name == "vaapi"sv || name == "amdvce"sv || name == "quicksync"sv;
    }

    int resolve_packed_ycocgr_mode(const config_t &config) {
      if (config.packed_ycocgr_mode != 0) {
        return config.packed_ycocgr_mode == 1 ? 1 : -1;
      }
      return (!config.ignore_session_packed_ycocgr && get_session_packed_ycocgr_mode() == 1) ? 1 : 0;
    }

    std::optional<packed_ycocgr_layout_t> resolve_packed_ycocgr_layout(
      const encoder_t &encoder,
      const config_t &config,
      int logical_w,
      int logical_h
    ) {
      if (!is_packed_ycocgr_encoder_name(encoder.name) || !encoder.hevc[encoder_t::PASSED] || !encoder.hevc[encoder_t::DYNAMIC_RANGE] || config.videoFormat != 1) {
        BOOST_LOG(error) << "Packed YCoCg-R P010 requires VAAPI, AMF, or QuickSync HEVC 10-bit support"sv;
        return std::nullopt;
      }

      auto layout = compute_ycocgr_a1_layout(logical_w, logical_h);
      if (!layout) {
        BOOST_LOG(error) << "Packed YCoCg-R P010 geometry out of bounds: "sv << logical_w << 'x' << logical_h;
      }
      return layout;
    }
  }  // namespace

  std::unique_ptr<avcodec_encode_session_t> make_avcodec_encode_session(
    platf::display_t *disp,
    const encoder_t &encoder,
    const config_t &config,
    int width,
    int height,
    std::unique_ptr<platf::avcodec_encode_device_t> encode_device
  ) {
    auto platform_formats = dynamic_cast<const encoder_platform_formats_avcodec *>(encoder.platform_formats.get());
    if (!platform_formats) {
      return nullptr;
    }

    bool hardware = platform_formats->avcodec_base_dev_type != AV_HWDEVICE_TYPE_NONE;

    const int packed_mode = encode_device->packed_ycocgr_mode != 0 ?
                              encode_device->packed_ycocgr_mode :
                              resolve_packed_ycocgr_mode(config);
    if (packed_mode < 0) {
      BOOST_LOG(error) << "Invalid packed YCoCg-R mode requested"sv;
      return nullptr;
    }

    auto &video_format = encoder.codec_from_config(config);
    if (!video_format[encoder_t::PASSED] || !disp->is_codec_supported(video_format.name, config)) {
      BOOST_LOG(error) << encoder.name << ": "sv << video_format.name << " mode not supported"sv;
      return nullptr;
    }

    std::optional<packed_ycocgr_layout_t> packed_layout;
    if (packed_mode == 1) {
      if (!hardware) {
        BOOST_LOG(error) << "Packed YCoCg-R P010 requires a hardware encode device"sv;
        return nullptr;
      }

      const int logical_w = encode_device->packed_logical_width > 0 ? encode_device->packed_logical_width : config.width;
      const int logical_h = encode_device->packed_logical_height > 0 ? encode_device->packed_logical_height : config.height;
      packed_layout = resolve_packed_ycocgr_layout(encoder, config, logical_w, logical_h);
      if (!packed_layout) {
        return nullptr;
      }

      encode_device->packed_ycocgr_mode = 1;
      encode_device->packed_logical_width = packed_layout->logical_w;
      encode_device->packed_logical_height = packed_layout->logical_h;
    } else if (config.chromaSamplingType == 1) {
      if (!video_format[encoder_t::YUV444]) {
        BOOST_LOG(error) << video_format.name << ": YUV 4:4:4 not supported"sv;
        return nullptr;
      }

      if (config.dynamicRange && !video_format[encoder_t::DYNAMIC_RANGE_YUV444]) {
        BOOST_LOG(error) << video_format.name << ": YUV 4:4:4 dynamic range not supported"sv;
        return nullptr;
      }

    } else {
      if (config.dynamicRange && !video_format[encoder_t::DYNAMIC_RANGE]) {
        BOOST_LOG(error) << video_format.name << ": dynamic range not supported"sv;
        return nullptr;
      }
    }

    auto codec = avcodec_find_encoder_by_name(video_format.name.c_str());
    if (!codec) {
      BOOST_LOG(error) << "Couldn't open ["sv << video_format.name << ']';

      return nullptr;
    }

    auto colorspace = packed_mode == 1 ?
                        sunshine_colorspace_t {colorspace_e::rec709, true, 10} :
                        encode_device->colorspace;
    if (packed_mode == 1) {
      encode_device->colorspace = colorspace;
    }

    auto sw_fmt = packed_mode == 1 ?
                    AV_PIX_FMT_P010 :
                  (colorspace.bit_depth == 8 && config.chromaSamplingType == 0)  ? platform_formats->avcodec_pix_fmt_8bit :
                  (colorspace.bit_depth == 8 && config.chromaSamplingType == 1)  ? platform_formats->avcodec_pix_fmt_yuv444_8bit :
                  (colorspace.bit_depth == 10 && config.chromaSamplingType == 0) ? platform_formats->avcodec_pix_fmt_10bit :
                  (colorspace.bit_depth == 10 && config.chromaSamplingType == 1) ? platform_formats->avcodec_pix_fmt_yuv444_10bit :
                                                                                   AV_PIX_FMT_NONE;

    // Allow up to 1 retry to apply the set of fallback options.
    //
    // Note: If we later end up needing multiple sets of
    // fallback options, we may need to allow more retries
    // to try applying each set.
    avcodec_ctx_t ctx;
    for (int retries = 0; retries < 2; retries++) {
      ctx.reset(avcodec_alloc_context3(codec));
      ctx->width = packed_mode == 1 ? packed_layout->enc_w : config.width;
      ctx->height = packed_mode == 1 ? packed_layout->enc_h : config.height;
      const AVRational fps = video::framerate_to_rational(config);
      ctx->framerate = fps;
      ctx->time_base = AVRational {fps.den, fps.num};

      switch (config.videoFormat) {
        case 0:
          // 10-bit h264 encoding is not supported by our streaming protocol
          assert(!config.dynamicRange);
          ctx->profile = select_h264_profile(video_format.name, config, config::video.amd.amd_coder);
          break;

        case 1:
          if (packed_mode == 1) {
            ctx->profile = AV_PROFILE_HEVC_MAIN_10;
          } else if (config.chromaSamplingType == 1) {
            // HEVC uses the same RExt profile for both 8 and 10 bit YUV 4:4:4 encoding
            ctx->profile = AV_PROFILE_HEVC_REXT;
          } else {
            ctx->profile = config.dynamicRange ? AV_PROFILE_HEVC_MAIN_10 : AV_PROFILE_HEVC_MAIN;
          }
          break;

        case 2:
          // AV1 supports both 8 and 10 bit encoding with the same Main profile
          // but YUV 4:4:4 sampling requires High profile
          ctx->profile = (config.chromaSamplingType == 1) ? AV_PROFILE_AV1_HIGH : AV_PROFILE_AV1_MAIN;
          break;
      }

      // B-frames delay decoder output, so never use them
      ctx->max_b_frames = 0;

      // Use an infinite GOP length since I-frames are generated on demand
      // Exception: encoders with FIXED_GOP_SIZE flag don't support on-demand IDR
      if (encoder.flags & FIXED_GOP_SIZE) {
        // Fixed GOP for encoders that don't support on-demand IDR (e.g. Media Foundation)
        ctx->gop_size = 120;  // ~2 seconds at 60 FPS - larger to reduce oversized IDR frame frequency
        ctx->keyint_min = 120;
      } else {
        ctx->gop_size = encoder.flags & LIMITED_GOP_SIZE ?
                          std::numeric_limits<std::int16_t>::max() :
                          std::numeric_limits<int>::max();
        ctx->keyint_min = std::numeric_limits<int>::max();
      }

      // Some client decoders have limits on the number of reference frames
      if (config.numRefFrames) {
        if (video_format[encoder_t::REF_FRAMES_RESTRICT]) {
          ctx->refs = config.numRefFrames;
        } else {
          BOOST_LOG(warning) << "Client requested reference frame limit, but encoder doesn't support it!"sv;
        }
      }

      // We forcefully reset the flags to avoid clash on reuse of AVCodecContext
      ctx->flags = 0;
      ctx->flags |= AV_CODEC_FLAG_CLOSED_GOP | AV_CODEC_FLAG_LOW_DELAY;

      ctx->flags2 |= AV_CODEC_FLAG2_FAST;

      auto avcodec_colorspace = avcodec_colorspace_from_sunshine_colorspace(colorspace);

      if (packed_mode == 1) {
        ctx->color_range = AVCOL_RANGE_JPEG;
        ctx->color_primaries = AVCOL_PRI_BT709;
        ctx->color_trc = AVCOL_TRC_BT709;
        ctx->colorspace = AVCOL_SPC_BT709;
      } else {
        ctx->color_range = avcodec_colorspace.range;
        ctx->color_primaries = avcodec_colorspace.primaries;
        ctx->color_trc = avcodec_colorspace.transfer_function;
        ctx->colorspace = avcodec_colorspace.matrix;
      }

      // Used by cbs::make_sps_hevc
      ctx->sw_pix_fmt = sw_fmt;

      if (hardware) {
        avcodec_buffer_t encoding_stream_context;

        ctx->pix_fmt = platform_formats->avcodec_dev_pix_fmt;

        // Create the base hwdevice context
        auto buf_or_error = platform_formats->init_avcodec_hardware_input_buffer(encode_device.get());
        if (buf_or_error.has_right()) {
          return nullptr;
        }
        encoding_stream_context = std::move(buf_or_error.left());

        // If this encoder requires derivation from the base, derive the desired type
        if (platform_formats->avcodec_derived_dev_type != AV_HWDEVICE_TYPE_NONE) {
          avcodec_buffer_t derived_context;

          // Allow the hwdevice to prepare for this type of context to be derived
          if (encode_device->prepare_to_derive_context(platform_formats->avcodec_derived_dev_type)) {
            return nullptr;
          }

          auto err = av_hwdevice_ctx_create_derived(&derived_context, platform_formats->avcodec_derived_dev_type, encoding_stream_context.get(), 0);
          if (err) {
            std::array<char, AV_ERROR_MAX_STRING_SIZE> err_str {0};
            BOOST_LOG(error) << "Failed to derive device context: "sv << av_make_error_string(err_str.data(), AV_ERROR_MAX_STRING_SIZE, err);

            return nullptr;
          }

          encoding_stream_context = std::move(derived_context);
        }

        // Initialize avcodec hardware frames
        {
          avcodec_buffer_t frame_ref {av_hwframe_ctx_alloc(encoding_stream_context.get())};

          auto frame_ctx = (AVHWFramesContext *) frame_ref->data;
          frame_ctx->format = ctx->pix_fmt;
          frame_ctx->sw_format = sw_fmt;
          frame_ctx->height = ctx->height;
          frame_ctx->width = ctx->width;
          frame_ctx->initial_pool_size = 0;

          // Allow the hwdevice to modify hwframe context parameters
          encode_device->init_hwframes(frame_ctx);

          if (auto err = av_hwframe_ctx_init(frame_ref.get()); err < 0) {
            return nullptr;
          }

          ctx->hw_frames_ctx = av_buffer_ref(frame_ref.get());
        }

        ctx->slices = config.slicesPerFrame;
      } else /* software */ {
        ctx->pix_fmt = sw_fmt;

        // Clients will request for the fewest slices per frame to get the
        // most efficient encode, but we may want to provide more slices than
        // requested to ensure we have enough parallelism for good performance.
        ctx->slices = std::max(config.slicesPerFrame, config::video.min_threads);
      }

      if (encoder.flags & SINGLE_SLICE_ONLY) {
        ctx->slices = 1;
      }

      ctx->thread_type = FF_THREAD_SLICE;
      ctx->thread_count = ctx->slices;

      config_t option_config = config;
      option_config.packed_ycocgr_mode = packed_mode;

      AVDictionary *options {nullptr};
      auto handle_option = [&options, &option_config](const encoder_t::option_t &option) {
        std::visit(
          util::overloaded {
            [&options, &option](int v) {
              av_dict_set_int(&options, option.name.c_str(), v, 0);
            },
            [&options, &option](int *v) {
              av_dict_set_int(&options, option.name.c_str(), *v, 0);
            },
            [&options, &option](std::optional<int> *v) {
              if (v->has_value()) {
                av_dict_set_int(&options, option.name.c_str(), **v, 0);
              }
            },
            [&options, &option](const std::function<int()> &v) {
              av_dict_set_int(&options, option.name.c_str(), v(), 0);
            },
            [&options, &option](const std::string &v) {
              av_dict_set(&options, option.name.c_str(), v.c_str(), 0);
            },
            [&options, &option](std::string *v) {
              if (!v->empty()) {
                av_dict_set(&options, option.name.c_str(), v->c_str(), 0);
              }
            },
            [&options, &option, &option_config](const std::function<const std::string(const config_t &cfg)> &v) {
              av_dict_set(&options, option.name.c_str(), v(option_config).c_str(), 0);
            }
          },
          option.value
        );
      };

      // Apply common options, then format-specific overrides
      for (auto &option : video_format.common_options) {
        handle_option(option);
      }
      if (packed_mode == 1) {
        for (auto &option : video_format.hdr_options) {
          handle_option(option);
        }
      } else {
        for (auto &option : (config.dynamicRange ? video_format.hdr_options : video_format.sdr_options)) {
          handle_option(option);
        }
        if (config.chromaSamplingType == 1) {
          for (auto &option : (config.dynamicRange ? video_format.hdr444_options : video_format.sdr444_options)) {
            handle_option(option);
          }
        }
      }
      if (retries > 0) {
        for (auto &option : video_format.fallback_options) {
          handle_option(option);
        }
      }

      auto bitrate = ((config::video.max_bitrate > 0) ? std::min(config.bitrate, config::video.max_bitrate) : config.bitrate) * 1000;
      BOOST_LOG(info) << "Streaming bitrate is " << bitrate;
      ctx->rc_max_rate = bitrate;
      ctx->bit_rate = bitrate;

      if (encoder.flags & CBR_WITH_VBR) {
        // Ensure rc_max_bitrate != bit_rate to force VBR mode
        ctx->bit_rate--;
      } else {
        ctx->rc_min_rate = bitrate;
      }

      if (encoder.flags & RELAXED_COMPLIANCE) {
        ctx->strict_std_compliance = FF_COMPLIANCE_UNOFFICIAL;
      }

      if (!(encoder.flags & NO_RC_BUF_LIMIT)) {
        if (!hardware && (ctx->slices > 1 || config.videoFormat == 1)) {
          // Use a larger rc_buffer_size for software encoding when slices are enabled,
          // because libx264 can severely degrade quality if the buffer is too small.
          // libx265 encounters this issue more frequently, so always scale the
          // buffer by 1.5x for software HEVC encoding.
          ctx->rc_buffer_size = bitrate / ((config.framerate * 10) / 15);
        } else {
          ctx->rc_buffer_size = bitrate / config.framerate;

#ifndef __APPLE__
          if (encoder.name == "nvenc" && config::video.nv_legacy.vbv_percentage_increase > 0) {
            ctx->rc_buffer_size += ctx->rc_buffer_size * config::video.nv_legacy.vbv_percentage_increase / 100;
          }
#endif
        }
      }

      // Allow the encoding device a final opportunity to set/unset or override any options
      encode_device->init_codec_options(ctx.get(), &options);

      // avcodec_open2() leaves rejected or unused options in the dictionary; free them before a retry or return.
      const auto status = avcodec_open2(ctx.get(), codec, &options);
      av_dict_free(&options);
      if (status) {
        std::array<char, AV_ERROR_MAX_STRING_SIZE> err_str {0};

        if (!video_format.fallback_options.empty() && retries == 0) {
          BOOST_LOG(info)
            << "Retrying with fallback configuration options for ["sv << video_format.name << "] after error: "sv
            << av_make_error_string(err_str.data(), AV_ERROR_MAX_STRING_SIZE, status);

          continue;
        } else {
          BOOST_LOG(error)
            << "Could not open codec ["sv
            << video_format.name << "]: "sv
            << av_make_error_string(err_str.data(), AV_ERROR_MAX_STRING_SIZE, status);

          return nullptr;
        }
      }

      // Successfully opened the codec
      break;
    }

    avcodec_frame_t frame {av_frame_alloc()};
    frame->format = ctx->pix_fmt;
    frame->width = ctx->width;
    frame->height = ctx->height;
    frame->color_range = ctx->color_range;
    frame->color_primaries = ctx->color_primaries;
    frame->color_trc = ctx->color_trc;
    frame->colorspace = ctx->colorspace;
    frame->chroma_location = ctx->chroma_sample_location;

    // Attach HDR metadata to the AVFrame
    if (colorspace_is_hdr(colorspace)) {
      SS_HDR_METADATA hdr_metadata;
      if (disp->get_hdr_metadata(hdr_metadata)) {
        auto mdm = av_mastering_display_metadata_create_side_data(frame.get());

        mdm->display_primaries[0][0] = av_make_q(hdr_metadata.displayPrimaries[0].x, 50000);
        mdm->display_primaries[0][1] = av_make_q(hdr_metadata.displayPrimaries[0].y, 50000);
        mdm->display_primaries[1][0] = av_make_q(hdr_metadata.displayPrimaries[1].x, 50000);
        mdm->display_primaries[1][1] = av_make_q(hdr_metadata.displayPrimaries[1].y, 50000);
        mdm->display_primaries[2][0] = av_make_q(hdr_metadata.displayPrimaries[2].x, 50000);
        mdm->display_primaries[2][1] = av_make_q(hdr_metadata.displayPrimaries[2].y, 50000);

        mdm->white_point[0] = av_make_q(hdr_metadata.whitePoint.x, 50000);
        mdm->white_point[1] = av_make_q(hdr_metadata.whitePoint.y, 50000);

        mdm->min_luminance = av_make_q(hdr_metadata.minDisplayLuminance, 10000);
        mdm->max_luminance = av_make_q(hdr_metadata.maxDisplayLuminance, 1);

        mdm->has_luminance = hdr_metadata.maxDisplayLuminance != 0 ? 1 : 0;
        mdm->has_primaries = hdr_metadata.displayPrimaries[0].x != 0 ? 1 : 0;

        if (hdr_metadata.maxContentLightLevel != 0 || hdr_metadata.maxFrameAverageLightLevel != 0) {
          auto clm = av_content_light_metadata_create_side_data(frame.get());

          clm->MaxCLL = hdr_metadata.maxContentLightLevel;
          clm->MaxFALL = hdr_metadata.maxFrameAverageLightLevel;
        }
      } else {
        BOOST_LOG(error) << "Couldn't get display hdr metadata when colorspace selection indicates it should have one";
      }
    }

    std::unique_ptr<platf::avcodec_encode_device_t> encode_device_final;

    if (!encode_device->hardware) {
      auto software_encode_device = std::make_unique<avcodec_software_encode_device_t>();

      if (software_encode_device->init(width, height, frame.get(), sw_fmt, hardware)) {
        return nullptr;
      }
      software_encode_device->colorspace = colorspace;

      encode_device_final = std::move(software_encode_device);
    } else {
      encode_device_final = std::move(encode_device);
    }

    if (encode_device_final->set_frame(frame.release(), ctx->hw_frames_ctx)) {
      return nullptr;
    }

    encode_device_final->apply_colorspace();

    auto session = std::make_unique<avcodec_encode_session_t>(
      std::move(ctx),
      std::move(encode_device_final),

      // 0 ==> don't inject, 1 ==> inject for h264, 2 ==> inject for hevc
      config.videoFormat <= 1 ? (1 - static_cast<int>(video_format[encoder_t::VUI_PARAMETERS])) * (1 + config.videoFormat) : 0
    );

    return session;
  }

  /**
   * @brief Create NVENC encode session.
   *
   * @param client_config Client stream configuration negotiated for this session.
   * @param encode_device Encode device.
   * @return Constructed NVENC encode session object.
   */
  std::unique_ptr<nvenc_encode_session_t> make_nvenc_encode_session(const config_t &client_config, std::unique_ptr<platf::nvenc_encode_device_t> encode_device) {
    if (!encode_device->init_encoder(client_config, encode_device->colorspace)) {
      return nullptr;
    }

    return std::make_unique<nvenc_encode_session_t>(std::move(encode_device));
  }

  /**
   * @brief Create native VideoToolbox encode session.
   *
   * @param disp Display being encoded.
   * @param client_config Client stream configuration negotiated for this session.
   * @param encode_device Encode device.
   * @return Constructed VideoToolbox encode session object.
   */
  std::unique_ptr<vt_encode_session_t> make_vt_encode_session(platf::display_t *disp, const config_t &client_config, std::unique_ptr<platf::vt_encode_device_t> encode_device) {
    if (colorspace_is_hdr(encode_device->colorspace)) {
      SS_HDR_METADATA hdr_metadata;
      if (disp && disp->get_hdr_metadata(hdr_metadata)) {
        encode_device->set_hdr_metadata(hdr_metadata);
      } else {
        BOOST_LOG(error) << "Couldn't get display hdr metadata when colorspace selection indicates it should have one";
      }
    }

    if (!encode_device->init_encoder(client_config, encode_device->colorspace)) {
      return nullptr;
    }

    return std::make_unique<vt_encode_session_t>(std::move(encode_device));
  }

  /**
   * @brief Create encode session.
   *
   * @param disp Display connection or display handle.
   * @param encoder Encoder configuration or encoder instance.
   * @param config Configuration values to apply.
   * @param width Frame or display width in pixels.
   * @param height Frame or display height in pixels.
   * @param encode_device Encode device.
   * @return Constructed encode session object.
   */
  std::unique_ptr<encode_session_t> make_encode_session(platf::display_t *disp, const encoder_t &encoder, const config_t &config, int width, int height, std::unique_ptr<platf::encode_device_t> encode_device) {
    if (dynamic_cast<platf::avcodec_encode_device_t *>(encode_device.get())) {
      auto avcodec_encode_device = boost::dynamic_pointer_cast<platf::avcodec_encode_device_t>(std::move(encode_device));
      return make_avcodec_encode_session(disp, encoder, config, width, height, std::move(avcodec_encode_device));
    } else if (dynamic_cast<platf::nvenc_encode_device_t *>(encode_device.get())) {
      auto nvenc_encode_device = boost::dynamic_pointer_cast<platf::nvenc_encode_device_t>(std::move(encode_device));
      return make_nvenc_encode_session(config, std::move(nvenc_encode_device));
    } else if (dynamic_cast<platf::vt_encode_device_t *>(encode_device.get())) {
      auto vt_encode_device = boost::dynamic_pointer_cast<platf::vt_encode_device_t>(std::move(encode_device));
      return make_vt_encode_session(disp, config, std::move(vt_encode_device));
    }

    return nullptr;
  }

  bool scale_bgra_for_tile_refinement(
    const std::uint8_t *src_bgra,
    int src_stride,
    int src_w,
    int src_h,
    int dst_w,
    int dst_h,
    std::vector<std::uint8_t> &scratch,
    std::optional<std::array<int, 4>> *cursor_xywh
  ) {
    if (!src_bgra || src_w <= 0 || src_h <= 0 || dst_w <= 0 || dst_h <= 0 || src_w > 16384 || src_h > 16384 || dst_w > 16384 || dst_h > 16384 || src_stride < src_w * 4) {
      return false;
    }

    const double scale = std::min(
      static_cast<double>(dst_w) / static_cast<double>(src_w),
      static_cast<double>(dst_h) / static_cast<double>(src_h)
    );
    const int scaled_w = std::clamp(static_cast<int>(std::lround(static_cast<double>(src_w) * scale)), 1, dst_w);
    const int scaled_h = std::clamp(static_cast<int>(std::lround(static_cast<double>(src_h) * scale)), 1, dst_h);
    const int offset_x = (dst_w - scaled_w) / 2;
    const int offset_y = (dst_h - scaled_h) / 2;

    const std::size_t dst_row_bytes = static_cast<std::size_t>(dst_w) * 4u;
    const std::size_t total_bytes = dst_row_bytes * static_cast<std::size_t>(dst_h);
    scratch.resize(total_bytes);

    const auto fill_black_pixels = [](std::uint8_t *row, int start_x, int end_x) {
      for (int x = start_x; x < end_x; ++x) {
        std::uint8_t *p = row + static_cast<std::size_t>(x) * 4u;
        p[0] = 0;
        p[1] = 0;
        p[2] = 0;
        p[3] = 255;
      }
    };

    for (int y = 0; y < offset_y; ++y) {
      fill_black_pixels(scratch.data() + static_cast<std::size_t>(y) * dst_row_bytes, 0, dst_w);
    }
    for (int y = offset_y + scaled_h; y < dst_h; ++y) {
      fill_black_pixels(scratch.data() + static_cast<std::size_t>(y) * dst_row_bytes, 0, dst_w);
    }

    std::vector<int> x0_tab(static_cast<std::size_t>(scaled_w));
    std::vector<int> x1_tab(static_cast<std::size_t>(scaled_w));
    std::vector<int> wx_tab(static_cast<std::size_t>(scaled_w));
    for (int dx = 0; dx < scaled_w; ++dx) {
      const double fx = ((static_cast<double>(dx) + 0.5) * static_cast<double>(src_w) / static_cast<double>(scaled_w)) - 0.5;
      if (fx <= 0.0) {
        x0_tab[static_cast<std::size_t>(dx)] = 0;
        x1_tab[static_cast<std::size_t>(dx)] = 0;
        wx_tab[static_cast<std::size_t>(dx)] = 0;
      } else if (fx >= static_cast<double>(src_w - 1)) {
        x0_tab[static_cast<std::size_t>(dx)] = src_w - 1;
        x1_tab[static_cast<std::size_t>(dx)] = src_w - 1;
        wx_tab[static_cast<std::size_t>(dx)] = 0;
      } else {
        const int ix = static_cast<int>(fx);
        x0_tab[static_cast<std::size_t>(dx)] = ix;
        x1_tab[static_cast<std::size_t>(dx)] = std::min(ix + 1, src_w - 1);
        wx_tab[static_cast<std::size_t>(dx)] = std::clamp(static_cast<int>((fx - static_cast<double>(ix)) * 256.0 + 0.5), 0, 256);
      }
    }

    for (int dy = 0; dy < scaled_h; ++dy) {
      int y0 = 0;
      int y1 = 0;
      int wy = 0;
      const double fy = ((static_cast<double>(dy) + 0.5) * static_cast<double>(src_h) / static_cast<double>(scaled_h)) - 0.5;
      if (fy <= 0.0) {
        y0 = 0;
        y1 = 0;
        wy = 0;
      } else if (fy >= static_cast<double>(src_h - 1)) {
        y0 = src_h - 1;
        y1 = src_h - 1;
        wy = 0;
      } else {
        const int iy = static_cast<int>(fy);
        y0 = iy;
        y1 = std::min(iy + 1, src_h - 1);
        wy = std::clamp(static_cast<int>((fy - static_cast<double>(iy)) * 256.0 + 0.5), 0, 256);
      }
      const int wy_inv = 256 - wy;

      const std::uint8_t *row0 = src_bgra + static_cast<std::size_t>(y0) * static_cast<std::size_t>(src_stride);
      const std::uint8_t *row1 = src_bgra + static_cast<std::size_t>(y1) * static_cast<std::size_t>(src_stride);
      std::uint8_t *dst_row = scratch.data() + static_cast<std::size_t>(offset_y + dy) * dst_row_bytes;

      if (offset_x > 0) {
        fill_black_pixels(dst_row, 0, offset_x);
      }
      if (offset_x + scaled_w < dst_w) {
        fill_black_pixels(dst_row, offset_x + scaled_w, dst_w);
      }

      for (int dx = 0; dx < scaled_w; ++dx) {
        const std::size_t idx = static_cast<std::size_t>(dx);
        const std::size_t sx0 = static_cast<std::size_t>(x0_tab[idx]) * 4u;
        const std::size_t sx1 = static_cast<std::size_t>(x1_tab[idx]) * 4u;
        const int wx = wx_tab[idx];
        const int wx_inv = 256 - wx;
        const int w00 = wx_inv * wy_inv;
        const int w10 = wx * wy_inv;
        const int w01 = wx_inv * wy;
        const int w11 = wx * wy;
        std::uint8_t *out = dst_row + static_cast<std::size_t>(offset_x + dx) * 4u;
        out[0] = static_cast<std::uint8_t>((row0[sx0 + 0] * w00 + row0[sx1 + 0] * w10 + row1[sx0 + 0] * w01 + row1[sx1 + 0] * w11 + 32768) >> 16);
        out[1] = static_cast<std::uint8_t>((row0[sx0 + 1] * w00 + row0[sx1 + 1] * w10 + row1[sx0 + 1] * w01 + row1[sx1 + 1] * w11 + 32768) >> 16);
        out[2] = static_cast<std::uint8_t>((row0[sx0 + 2] * w00 + row0[sx1 + 2] * w10 + row1[sx0 + 2] * w01 + row1[sx1 + 2] * w11 + 32768) >> 16);
        out[3] = 255;
      }
    }

    if (cursor_xywh && cursor_xywh->has_value()) {
      const auto [cx, cy, cw, ch] = **cursor_xywh;
      if (cw <= 0 || ch <= 0) {
        cursor_xywh->reset();
      } else {
        const double max_x = static_cast<double>(dst_w);
        const double max_y = static_cast<double>(dst_h);
        const double off_x = static_cast<double>(offset_x);
        const double off_y = static_cast<double>(offset_y);
        const int x0 = static_cast<int>(std::clamp(off_x + std::floor(static_cast<double>(cx) * scale), 0.0, max_x));
        const int y0 = static_cast<int>(std::clamp(off_y + std::floor(static_cast<double>(cy) * scale), 0.0, max_y));
        const int x1 = static_cast<int>(std::clamp(off_x + std::ceil((static_cast<double>(cx) + static_cast<double>(cw)) * scale), 0.0, max_x));
        const int y1 = static_cast<int>(std::clamp(off_y + std::ceil((static_cast<double>(cy) + static_cast<double>(ch)) * scale), 0.0, max_y));
        if (x1 > x0 && y1 > y0) {
          *cursor_xywh = std::array<int, 4> {x0, y0, x1 - x0, y1 - y0};
        } else {
          cursor_xywh->reset();
        }
      }
    }

    return true;
  }

  /**
   * @brief Safely tap a CPU-mapped or readback BGRA capture image into the SDS tile refiner.
   *
   * Skips frames with no CPU BGRA buffer (`!data` and `!cpu_bgra_data`) without blocking, and scales
   * into `scratch` whenever the captured frame dimensions differ from the negotiated stream size.
   *
   * @param img Captured frame from the platform display backend.
   * @param disp Active capture display (checked to skip torn mid-resize frames).
   * @param stream_width Negotiated client stream width (`config.width`).
   * @param stream_height Negotiated client stream height (`config.height`).
   * @param scratch Reusable BGRA8 scratch buffer for resolution mismatch scaling.
   */
  void tap_tile_refinement_frame(
    const platf::img_t &img,
    const platf::display_t *disp,
    int stream_width,
    int stream_height,
    std::vector<std::uint8_t> &scratch
  ) {
    if (!sds::tile_refinement_wanted()) {
      return;
    }
    const bool has_direct_bgra = !img.is_vram_only && img.data != nullptr && img.pixel_pitch == 4;
    const std::uint8_t *bgra = has_direct_bgra ? img.data : img.cpu_bgra_data;
    const int row_pitch = has_direct_bgra ? img.row_pitch : img.cpu_bgra_row_pitch;
    if (!bgra || img.width <= 0 || img.height <= 0 || row_pitch < img.width * 4) {
      return;
    }
    if (disp && (img.width != disp->width || img.height != disp->height)) {
      return;
    }

    const int target_w = stream_width > 0 ? stream_width : img.width;
    const int target_h = stream_height > 0 ? stream_height : img.height;
    if (img.width == target_w && img.height == target_h) {
      std::optional<sds::cursor_rect_t> cursor_rect;
      if (img.has_cursor_rect && img.cursor_w > 0 && img.cursor_h > 0) {
        cursor_rect = sds::cursor_rect_t {img.cursor_x, img.cursor_y, img.cursor_w, img.cursor_h};
      }
      sds::submit_bgra_frame(bgra, row_pitch, img.width, img.height, cursor_rect);
      return;
    }

    std::optional<std::array<int, 4>> cursor_xywh;
    if (img.has_cursor_rect && img.cursor_w > 0 && img.cursor_h > 0) {
      cursor_xywh = std::array<int, 4> {img.cursor_x, img.cursor_y, img.cursor_w, img.cursor_h};
    }
    if (!scale_bgra_for_tile_refinement(bgra, row_pitch, img.width, img.height, target_w, target_h, scratch, &cursor_xywh)) {
      return;
    }
    std::optional<sds::cursor_rect_t> scaled_cursor;
    if (cursor_xywh.has_value()) {
      scaled_cursor = sds::cursor_rect_t {(*cursor_xywh)[0], (*cursor_xywh)[1], (*cursor_xywh)[2], (*cursor_xywh)[3]};
    }
    sds::submit_bgra_frame(scratch.data(), target_w * 4, target_w, target_h, scaled_cursor);
  }

  /**
   * @brief Run one encode loop for a display capture stream.
   *
   * @param frame_nr Frame counter updated as frames are encoded.
   * @param mail Session mail bus.
   * @param images Captured image event source.
   * @param config Video configuration.
   * @param disp Display being encoded.
   * @param encode_device Platform encode device.
   * @param reinit_event Signal raised while the encoder/display is reinitializing.
   * @param encoder Selected encoder.
   * @param channel_data Stream session carried with each encoded packet.
   */
  void encode_run(
    int &frame_nr,  // Store progress of the frame number
    safe::mail_t mail,
    img_event_t images,
    config_t config,
    std::shared_ptr<platf::display_t> disp,
    std::unique_ptr<platf::encode_device_t> encode_device,
    safe::signal_t &reinit_event,
    const encoder_t &encoder,
    stream::session_t *channel_data
  ) {
    if (config.packed_ycocgr_mode == 0) {
      config.packed_ycocgr_mode = get_session_packed_ycocgr_mode();
    }
    auto session = make_encode_session(disp.get(), encoder, config, disp->width, disp->height, std::move(encode_device));
    if (!session) {
      return;
    }

    // As a workaround for NVENC hangs and to generally speed up encoder reinit,
    // we will complete the encoder teardown in a separate thread if supported.
    // This will move expensive processing off the encoder thread to allow us
    // to restart encoding as soon as possible. For cases where the NVENC driver
    // hang occurs, this thread may probably never exit, but it will allow
    // streaming to continue without requiring a full restart of Sunshine.
    auto fail_guard = util::fail_guard([&encoder, &session] {
      if (encoder.flags & ASYNC_TEARDOWN) {
        std::jthread encoder_teardown_thread {[session = std::move(session)]() mutable {
          BOOST_LOG(info) << "Starting async encoder teardown";
          session.reset();
          BOOST_LOG(info) << "Async encoder teardown complete";
        }};
        encoder_teardown_thread.detach();
      }
    });

    // set max frame time based on client-requested target framerate.
    double minimum_fps_target = (config::video.minimum_fps_target > 0.0) ? config::video.minimum_fps_target : (config.framerate / 2);
    std::chrono::duration<double, std::milli> max_frametime {1000.0 / minimum_fps_target};
    BOOST_LOG(info) << "Minimum FPS target set to ~"sv << minimum_fps_target << "fps ("sv << max_frametime.count() << "ms)"sv;

    auto shutdown_event = mail->event<bool>(mail::shutdown);
    auto packets = mail::man->queue<packet_t>(mail::video_packets);
    auto idr_events = mail->event<bool>(mail::idr);
    auto invalidate_ref_frames_events = mail->event<std::pair<int64_t, int64_t>>(mail::invalidate_ref_frames);

    {
      // Load a dummy image into the AVFrame to ensure we have something to encode
      // even if we timeout waiting on the first frame. This is a relatively large
      // allocation which can be freed immediately after convert(), so we do this
      // in a separate scope.
      auto dummy_img = disp->alloc_img();
      if (!dummy_img || disp->dummy_img(dummy_img.get()) || session->convert(*dummy_img)) {
        return;
      }
    }

    std::vector<std::uint8_t> tile_refinement_scratch;

    while (true) {
      bool requested_idr_frame = false;

      while (invalidate_ref_frames_events->peek()) {
        if (auto frames = invalidate_ref_frames_events->pop(0ms)) {
          session->invalidate_ref_frames(frames->first, frames->second);
        }
      }

      if (idr_events->peek()) {
        requested_idr_frame = true;
        idr_events->pop();
      }

      if (requested_idr_frame) {
        session->request_idr_frame();
      }

      std::optional<std::chrono::steady_clock::time_point> frame_timestamp;

      // Encode at a minimum FPS to avoid image quality issues with static content
      if (!requested_idr_frame || images->peek()) {
        if (auto img = images->pop(max_frametime)) {
          frame_timestamp = img->frame_timestamp;
          tap_tile_refinement_frame(*img, disp.get(), config.width, config.height, tile_refinement_scratch);
          if (session->convert(*img)) {
            BOOST_LOG(error) << "Could not convert image"sv;
            return;
          }
        } else if (!images->running()) {
          break;
        }
      }

      // Break out of the encoding loop if any of the following are true:
      // a) The stream is ending
      // b) Sunshine is quitting
      // c) The capture side is waiting to reinit and we've encoded at least one frame
      //
      // If we have to reinit before we have received any captured frames, we will encode
      // the blank dummy frame just to let Moonlight know that we're alive.
      //
      // Ensure that this check occurs as close as possible to the encode call to prevent packets
      // in flight after encoder teardown.
      if (shutdown_event->peek() || !images->running() || (reinit_event.peek() && frame_nr > 1)) {
        break;
      }

      if (encode(frame_nr++, *session, packets, channel_data, frame_timestamp)) {
        BOOST_LOG(error) << "Could not encode video packet"sv;
        return;
      }

      session->request_normal_frame();

      // While streaming check to see if the mouse is present and enable Mouse Keys to force the cursor to appear
      // This is useful for KVM switch scenarios where mouse may disappear during streaming
      platf::enable_mouse_keys();
    }
  }

  input::touch_port_t make_port(platf::display_t *display, const config_t &config) {
    float wd = display->width;
    float hd = display->height;

    float wt = config.width;
    float ht = config.height;

    auto scalar = std::fminf(wt / wd, ht / hd);

    // we initialize scalar_tpcoords and logical dimensions to default values in case they are not set (non-KMS)
    float scalar_tpcoords = 1.0f;
    int display_env_logical_width = 0;
    int display_env_logical_height = 0;
    if (display->logical_width > 0 && display->logical_height > 0 && display->env_logical_width > 0 && display->env_logical_height > 0) {
      scalar_tpcoords = touch_port_scale(wd, hd, display->logical_width, display->logical_height, display->transform);
      display_env_logical_width = display->env_logical_width;
      display_env_logical_height = display->env_logical_height;
    }

    auto w2 = scalar * wd;
    auto h2 = scalar * hd;

    auto offsetX = (config.width - w2) * 0.5f;
    auto offsetY = (config.height - h2) * 0.5f;

    return input::touch_port_t {
      {
        display->offset_x,
        display->offset_y,
        config.width,
        config.height,
        display->logical_width,
        display->logical_height,
        display->env_offset_x,
        display->env_offset_y,
        display->output_name,
        display->transform,
      },
      display->env_width,
      display->env_height,
      offsetX,
      offsetY,
      1.0f / scalar,
      scalar_tpcoords,
      display_env_logical_width,
      display_env_logical_height
    };
  }

  /**
   * @brief Create encode device.
   *
   * @param disp Display connection or display handle.
   * @param encoder Encoder configuration or encoder instance.
   * @param config Configuration values to apply.
   * @return Constructed encode device object.
   */
  std::unique_ptr<platf::encode_device_t> make_encode_device(platf::display_t &disp, const encoder_t &encoder, const config_t &config) {
    std::unique_ptr<platf::encode_device_t> result;

    const int packed_mode = resolve_packed_ycocgr_mode(config);
    if (packed_mode < 0) {
      BOOST_LOG(error) << "Invalid packed_ycocgr_mode: "sv << config.packed_ycocgr_mode;
      return {};
    }

    std::optional<packed_ycocgr_layout_t> packed_layout;
    if (packed_mode == 1) {
      packed_layout = resolve_packed_ycocgr_layout(encoder, config, config.width, config.height);
      if (!packed_layout) {
        return {};
      }
    }

    auto colorspace = packed_mode == 1 ?
                        sunshine_colorspace_t {colorspace_e::rec709, true, 10} :
                        colorspace_from_client_config(config, disp.is_hdr());

    platf::pix_fmt_e pix_fmt;
    if (packed_mode == 1) {
      pix_fmt = encoder.platform_formats->pix_fmt_10bit;
    } else if (config.chromaSamplingType == 1) {
      // YUV 4:4:4
      if (!(encoder.flags & YUV444_SUPPORT)) {
        // Encoder can't support YUV 4:4:4 regardless of hardware capabilities
        return {};
      }
      pix_fmt = (colorspace.bit_depth == 10) ?
                  encoder.platform_formats->pix_fmt_yuv444_10bit :
                  encoder.platform_formats->pix_fmt_yuv444_8bit;
    } else {
      // YUV 4:2:0
      pix_fmt = (colorspace.bit_depth == 10) ?
                  encoder.platform_formats->pix_fmt_10bit :
                  encoder.platform_formats->pix_fmt_8bit;
    }

    {
      auto encoder_name = encoder.codec_from_config(config).name;

      BOOST_LOG(info) << "Creating encoder " << logging::bracket(encoder_name);

      BOOST_LOG(info) << "Color coding: " << colorspace_to_string(colorspace.colorspace);
      BOOST_LOG(info) << "Color depth: " << colorspace.bit_depth << "-bit";
      BOOST_LOG(info) << "Color range: " << (colorspace.full_range ? "JPEG" : "MPEG");
      if (packed_mode == 1) {
        BOOST_LOG(info) << "Packed YCoCg-R 4:4:4 Layout A1: logical=" << packed_layout->logical_w << 'x' << packed_layout->logical_h
                        << ", coded=" << packed_layout->enc_w << 'x' << packed_layout->enc_h;
      }
    }

    if (dynamic_cast<const encoder_platform_formats_avcodec *>(encoder.platform_formats.get())) {
      result = disp.make_avcodec_encode_device(pix_fmt);
    } else if (dynamic_cast<const encoder_platform_formats_nvenc *>(encoder.platform_formats.get())) {
      result = disp.make_nvenc_encode_device(pix_fmt);
    } else if (dynamic_cast<const encoder_platform_formats_vt *>(encoder.platform_formats.get())) {
      result = disp.make_vt_encode_device(pix_fmt);
    }

    if (result) {
      result->colorspace = colorspace;
      if (packed_mode == 1) {
        result->packed_ycocgr_mode = 1;
        result->packed_logical_width = packed_layout->logical_w;
        result->packed_logical_height = packed_layout->logical_h;
      }
    }

    return result;
  }

  /**
   * @brief Create synced session.
   *
   * @param disp Display connection or display handle.
   * @param encoder Encoder configuration or encoder instance.
   * @param img Image or frame object to read from or populate.
   * @param ctx Native context object used by the operation or callback.
   * @return Constructed synced session object.
   */
  std::optional<sync_session_t> make_synced_session(platf::display_t *disp, const encoder_t &encoder, platf::img_t &img, sync_session_ctx_t &ctx) {
    sync_session_t encode_session;

    encode_session.ctx = &ctx;

    auto encode_device = make_encode_device(*disp, encoder, ctx.config);
    if (!encode_device) {
      return std::nullopt;
    }

    // absolute mouse coordinates require that the dimensions of the screen are known
    ctx.touch_port_events->raise(make_port(disp, ctx.config));

    // Update client with our current HDR display state
    auto hdr_info = std::make_unique<hdr_info_raw_t>(false);
    if (colorspace_is_hdr(encode_device->colorspace)) {
      if (disp->get_hdr_metadata(hdr_info->metadata)) {
        hdr_info->enabled = true;
      } else {
        BOOST_LOG(error) << "Couldn't get display hdr metadata when colorspace selection indicates it should have one";
      }
    }
    ctx.hdr_events->raise(std::move(hdr_info));

    auto session = make_encode_session(disp, encoder, ctx.config, img.width, img.height, std::move(encode_device));
    if (!session) {
      return std::nullopt;
    }

    // Load the initial image to prepare for encoding
    if (session->convert(img)) {
      BOOST_LOG(error) << "Could not convert initial image"sv;
      return std::nullopt;
    }

    encode_session.session = std::move(session);

    return encode_session;
  }

  /**
   * @brief Run synchronized capture and encoding.
   *
   * @param synced_session_ctxs Active synchronized session contexts.
   * @param encode_session_ctx_queue Pending synchronized session context queue.
   * @param display_names Cached display names.
   * @param display_p Active display index.
   * @return Encoder loop result.
   */
  encode_e encode_run_sync(
    std::vector<std::unique_ptr<sync_session_ctx_t>> &synced_session_ctxs,
    encode_session_ctx_queue_t &encode_session_ctx_queue,
    std::vector<std::string> &display_names,
    int &display_p
  ) {
    const auto &encoder = *chosen_encoder;

    std::shared_ptr<platf::display_t> disp;

    auto switch_display_event = mail::man->event<int>(mail::switch_display);

    if (synced_session_ctxs.empty()) {
      auto ctx = encode_session_ctx_queue.pop();
      if (!ctx) {
        return encode_e::ok;
      }

      synced_session_ctxs.emplace_back(std::make_unique<sync_session_ctx_t>(std::move(*ctx)));
    }

    const bool any_tile_refinement = std::any_of(
      synced_session_ctxs.begin(),
      synced_session_ctxs.end(),
      [](const auto &ctx) {
        return ctx && ctx->config.tile_refinement;
      }
    );

    while (encode_session_ctx_queue.running()) {
      // Refresh display names since a display removal might have caused the reinitialization
      refresh_displays(encoder.platform_formats->dev_type, display_names, display_p);

      // Process any pending display switch with the new list of displays
      if (switch_display_event->peek()) {
        display_p = std::clamp(*switch_display_event->pop(), 0, static_cast<int>(display_names.size()) - 1);
      }

      // reset_display() will sleep between retries
      config_t display_cfg = synced_session_ctxs.front()->config;
      display_cfg.tile_refinement = any_tile_refinement;
      reset_display(disp, encoder.platform_formats->dev_type, display_names[display_p], display_cfg);
      if (disp) {
        break;
      }
    }

    if (!disp) {
      return encode_e::capture_error;
    }

    auto img = disp->alloc_img();
    if (!img || disp->dummy_img(img.get())) {
      return encode_e::capture_error;
    }

    std::vector<sync_session_t> synced_sessions;
    for (auto &ctx : synced_session_ctxs) {
      auto synced_session = make_synced_session(disp.get(), encoder, *img, *ctx);
      if (!synced_session) {
        return encode_e::capture_error;
      }

      synced_sessions.emplace_back(std::move(*synced_session));
    }

    auto ec = platf::capture_e::ok;
    std::vector<std::uint8_t> tile_refinement_scratch;
    while (encode_session_ctx_queue.running()) {
      auto push_captured_image_callback = [&](std::shared_ptr<platf::img_t> &&captured_image, bool frame_captured) {
        while (encode_session_ctx_queue.peek()) {
          auto encode_session_ctx = encode_session_ctx_queue.pop();
          if (!encode_session_ctx) {
            return false;
          }

          synced_session_ctxs.emplace_back(std::make_unique<sync_session_ctx_t>(std::move(*encode_session_ctx)));
          if (synced_session_ctxs.back()->config.tile_refinement && !any_tile_refinement) {
            ec = platf::capture_e::reinit;
            return false;
          }

          auto encode_session = make_synced_session(disp.get(), encoder, *captured_image, *synced_session_ctxs.back());
          if (!encode_session) {
            ec = platf::capture_e::capture_error;
            return false;
          }

          synced_sessions.emplace_back(std::move(*encode_session));
        }

        if (frame_captured && captured_image) {
          int target_w = 0;
          int target_h = 0;
          for (const auto &ctx : synced_session_ctxs) {
            if (ctx && ctx->config.tile_refinement) {
              target_w = ctx->config.width;
              target_h = ctx->config.height;
              break;
            }
          }
          if (target_w <= 0 && !synced_session_ctxs.empty() && synced_session_ctxs.front()) {
            target_w = synced_session_ctxs.front()->config.width;
            target_h = synced_session_ctxs.front()->config.height;
          }
          tap_tile_refinement_frame(*captured_image, disp.get(), target_w, target_h, tile_refinement_scratch);
        }

        KITTY_WHILE_LOOP(auto pos = std::begin(synced_sessions), pos != std::end(synced_sessions), {
          auto ctx = pos->ctx;
          if (ctx->shutdown_event->peek()) {
            // Let waiting thread know it can delete shutdown_event
            ctx->join_event->raise(true);

            pos = synced_sessions.erase(pos);
            synced_session_ctxs.erase(std::find_if(std::begin(synced_session_ctxs), std::end(synced_session_ctxs), [&ctx_p = ctx](auto &ctx) {
              return ctx.get() == ctx_p;
            }));

            if (synced_sessions.empty()) {
              return false;
            }

            continue;
          }

          if (ctx->idr_events->peek()) {
            pos->session->request_idr_frame();
            ctx->idr_events->pop();
          }

          if (frame_captured && pos->session->convert(*captured_image)) {
            BOOST_LOG(error) << "Could not convert image"sv;
            ctx->shutdown_event->raise(true);

            continue;
          }

          std::optional<std::chrono::steady_clock::time_point> frame_timestamp;
          if (captured_image) {
            frame_timestamp = captured_image->frame_timestamp;
          }

          if (encode(ctx->frame_nr++, *pos->session, ctx->packets, ctx->channel_data, frame_timestamp)) {
            BOOST_LOG(error) << "Could not encode video packet"sv;
            ctx->shutdown_event->raise(true);

            continue;
          }

          pos->session->request_normal_frame();

          ++pos;
        })

        if (switch_display_event->peek()) {
          ec = platf::capture_e::reinit;
          return false;
        }

        return true;
      };

      auto pull_free_image_callback = [&img](std::shared_ptr<platf::img_t> &img_out) {
        img_out = img;
        img_out->frame_timestamp.reset();
        return true;
      };

      auto status = disp->capture(push_captured_image_callback, pull_free_image_callback, &display_cursor);
      switch (status) {
        case platf::capture_e::reinit:
        case platf::capture_e::capture_error:
        case platf::capture_e::ok:
        case platf::capture_e::timeout:
        case platf::capture_e::interrupted:
          return ec != platf::capture_e::ok ? ec : status;
      }
    }

    return encode_e::ok;
  }

  /**
   * @brief Run synchronous capture and encode work on the capture thread.
   */
  void captureThreadSync() {
    auto ref = capture_thread_sync.ref();

    std::vector<std::unique_ptr<sync_session_ctx_t>> synced_session_ctxs;

    auto &ctx = ref->encode_session_ctx_queue;
    auto lg = util::fail_guard([&ctx, &synced_session_ctxs]() {
      ctx.stop();

      for (const auto &session_ctx : synced_session_ctxs) {
        session_ctx->shutdown_event->raise(true);
        session_ctx->join_event->raise(true);
      }

      for (auto &pending_ctx : ctx.unsafe()) {
        pending_ctx.shutdown_event->raise(true);
        pending_ctx.join_event->raise(true);
      }
    });

    // Encoding and capture takes place on this thread
    platf::set_thread_name("video::capture_sync");
    platf::adjust_thread_priority(platf::thread_priority_e::high);

    std::vector<std::string> display_names;
    int display_p = -1;
    while (encode_run_sync(synced_session_ctxs, ctx, display_names, display_p) == encode_e::reinit) {}
  }

  /**
   * @brief Capture and encode video using the asynchronous capture thread.
   *
   * @param mail Session mail bus.
   * @param config Video configuration.
   * @param channel_data Stream session carried with each encoded packet.
   */
  void capture_async(
    safe::mail_t mail,
    config_t &config,
    stream::session_t *channel_data
  ) {
    auto shutdown_event = mail->event<bool>(mail::shutdown);

    auto images = std::make_shared<img_event_t::element_type>();
    auto lg = util::fail_guard([&images, &shutdown_event]() {
      images->stop();
      shutdown_event->raise(true);
    });

    auto ref = capture_thread_async.ref();
    if (!ref) {
      return;
    }

    ref->capture_ctx_queue->raise(capture_ctx_t {images, config});

    if (!ref->capture_ctx_queue->running()) {
      return;
    }

    int frame_nr = 1;

    auto touch_port_event = mail->event<input::touch_port_t>(mail::touch_port);
    auto hdr_event = mail->event<hdr_info_t>(mail::hdr);

    // Encoding takes place on this thread
    platf::adjust_thread_priority(platf::thread_priority_e::high);

    while (!shutdown_event->peek() && images->running()) {
      // Wait for the main capture event when the display is being reinitialized
      if (ref->reinit_event.peek()) {
        std::this_thread::sleep_for(20ms);
        continue;
      }
      // Wait for the display to be ready
      std::shared_ptr<platf::display_t> display;
      {
        auto display_lock = ref->display_wp.lock();
        if (ref->display_wp->expired()) {
          continue;
        }

        display = ref->display_wp->lock();
      }

      auto &encoder = *chosen_encoder;

      auto encode_device = make_encode_device(*display, encoder, config);
      if (!encode_device) {
        return;
      }

      // absolute mouse coordinates require that the dimensions of the screen are known
      touch_port_event->raise(make_port(display.get(), config));

      // Update client with our current HDR display state
      auto hdr_info = std::make_unique<hdr_info_raw_t>(false);
      if (colorspace_is_hdr(encode_device->colorspace)) {
        if (display->get_hdr_metadata(hdr_info->metadata)) {
          hdr_info->enabled = true;
        } else {
          BOOST_LOG(error) << "Couldn't get display hdr metadata when colorspace selection indicates it should have one";
        }
      }
      hdr_event->raise(std::move(hdr_info));

      encode_run(
        frame_nr,
        mail,
        images,
        config,
        display,
        std::move(encode_device),
        ref->reinit_event,
        *ref->encoder_p,
        channel_data
      );
    }
  }

  static_assert(platf::cursor_shape_t::max_dim == sds::lossless::MAX_CURSOR_DIM, "cursor sources must never report a sprite the SDCU packet rejects");

  bool lossless_image_pool_t::pull(platf::display_t &disp, std::shared_ptr<platf::img_t> &img_out, const std::function<bool()> &stopped) {
    img_out.reset();
    while (!stopped()) {
      for (auto &slot : slots_) {
        if (slot && slot.use_count() == 1) {
          // use_count() is a relaxed read. The last other holder dropped its reference with a
          // release decrement; this fence makes its reads of the pixels happen before the
          // capture backend overwrites them.
          std::atomic_thread_fence(std::memory_order_acquire);
          img_out = slot;
          img_out->frame_timestamp.reset();
          return true;
        }
      }
      for (auto &slot : slots_) {
        if (!slot) {
          slot = disp.alloc_img();
          if (slot) {
            img_out = slot;
            img_out->frame_timestamp.reset();
            return true;
          }
        }
      }
      std::this_thread::sleep_for(1ms);
    }
    return false;
  }

  void lossless_image_pool_t::clear() {
    for (auto &slot : slots_) {
      slot.reset();
    }
  }

  std::size_t lossless_image_pool_t::allocated() const {
    return static_cast<std::size_t>(std::count_if(slots_.begin(), slots_.end(), [](const auto &slot) {
      return slot != nullptr;
    }));
  }

  /**
   * @brief Dedicated CPU-accessible BGRA capture loop for SDLL v1 lossless video mode.
   */
  void capture_lossless(safe::mail_t mail, config_t config) {
    platf::adjust_thread_priority(platf::thread_priority_e::high);

    auto shutdown_event = mail->event<bool>(mail::shutdown);
    auto touch_port_event = mail->event<input::touch_port_t>(mail::touch_port);
    auto hdr_event = mail->event<hdr_info_t>(mail::hdr);
    auto switch_display_event = mail::man->event<int>(mail::switch_display);

    auto fg = util::fail_guard([&shutdown_event]() {
      shutdown_event->raise(true);
    });

    hdr_event->raise(std::make_unique<hdr_info_raw_t>(false));

    std::vector<std::string> display_names;
    int display_p = -1;
    std::unique_ptr<platf::cursor_shape_source_t> cursor_src;
    platf::cursor_shape_t cur_shape;
    std::uint64_t sent_cursor_gen = 0;
    std::uint32_t sent_cursor_serial = 0;
    bool sent_cursor_visible = false;
    bool has_sent_cursor = false;
    std::atomic<bool> display_cursor {true};

    const auto poll_and_submit_cursor = [&]() {
      if (!cursor_src || !sds::lossless_client_cursor_requested()) {
        return;
      }
      const std::uint64_t gen = sds::lossless_cursor_generation();
      if (cursor_src->poll(cur_shape)) {
        const bool need_send = !has_sent_cursor ||
                               gen != sent_cursor_gen ||
                               cur_shape.serial != sent_cursor_serial ||
                               cur_shape.visible != sent_cursor_visible;
        if (need_send) {
          sds::lossless::cursor_packet_t pkt;
          pkt.serial = cur_shape.serial;
          pkt.hot_x = cur_shape.hot_x;
          pkt.hot_y = cur_shape.hot_y;
          if (cur_shape.visible && !cur_shape.bgra.empty() && cur_shape.width > 0 && cur_shape.height > 0) {
            pkt.flags = sds::lossless::CURSOR_FLAG_VISIBLE | sds::lossless::CURSOR_FLAG_SHAPE;
            pkt.width = cur_shape.width;
            pkt.height = cur_shape.height;
            pkt.bgra = cur_shape.bgra;
          }
          if (sds::submit_lossless_cursor(pkt)) {
            has_sent_cursor = true;
            sent_cursor_gen = gen;
            sent_cursor_serial = cur_shape.serial;
            sent_cursor_visible = cur_shape.visible;
          }
        }
      } else {
        has_sent_cursor = false;
      }
    };

    const auto refresh_cursor_source = [&]() {
      cursor_src = platf::make_cursor_shape_source();
      has_sent_cursor = false;
      sent_cursor_gen = 0;
      sent_cursor_serial = 0;
      sent_cursor_visible = false;
      if (cursor_src != nullptr && sds::lossless_client_cursor_requested()) {
        poll_and_submit_cursor();
      }
      display_cursor = !(cursor_src != nullptr && sds::lossless_client_cursor_requested() && has_sent_cursor);
    };

    refresh_cursor_source();
    bool need_cursor_refresh = false;

#if defined(SUNSHINE_BUILD_WAYLAND) || defined(_WIN32)
  #ifdef SUNSHINE_BUILD_WAYLAND
    bool use_zero_copy_capture = (config::sds.lossless_zero_copy != "disabled") &&
                                 (platf::active_display_backend() == "wayland") &&
                                 sds::lossless_zero_copy_supported();
  #else
    bool use_zero_copy_capture = (config::sds.lossless_zero_copy != "disabled") &&
                                 sds::lossless_zero_copy_supported();
  #endif
    bool logged_zero_copy_active = false;
    bool logged_zero_copy_fallback = false;
    const auto fallback_to_ram = [&](std::string_view reason) {
      use_zero_copy_capture = false;
      if (!logged_zero_copy_fallback) {
        logged_zero_copy_fallback = true;
        BOOST_LOG(warning) << "SDLL zero-copy fallback to RAM capture: " << reason;
      }
    };
#endif

    while (!shutdown_event->peek()) {
#ifdef SUNSHINE_BUILD_WAYLAND
      const platf::mem_type_e capture_mem = use_zero_copy_capture ? platf::mem_type_e::vulkan : platf::mem_type_e::system;
#elif defined(_WIN32)
      const platf::mem_type_e capture_mem = use_zero_copy_capture ? platf::mem_type_e::dxgi : platf::mem_type_e::system;
#else
      const platf::mem_type_e capture_mem = platf::mem_type_e::system;
#endif
      refresh_displays(capture_mem, display_names, display_p);
      if (display_names.empty()) {
#if defined(SUNSHINE_BUILD_WAYLAND) || defined(_WIN32)
        if (use_zero_copy_capture) {
          fallback_to_ram("no displays reported for VRAM mem_type");
          continue;
        }
#endif
        std::this_thread::sleep_for(50ms);
        continue;
      }
      if (switch_display_event->peek()) {
        display_p = std::clamp(*switch_display_event->pop(), 0, static_cast<int>(display_names.size()) - 1);
        need_cursor_refresh = true;
      }
      if (need_cursor_refresh) {
        refresh_cursor_source();
        need_cursor_refresh = false;
      }

      auto disp = platf::display(capture_mem, display_names[display_p], config);
      if (!disp) {
#if defined(SUNSHINE_BUILD_WAYLAND) || defined(_WIN32)
        if (use_zero_copy_capture) {
          fallback_to_ram("failed to open VRAM zero-copy display");
          continue;
        }
#endif
        std::this_thread::sleep_for(50ms);
        continue;
      }

      config_t port_config = config;
      if (disp->width > 0 && disp->height > 0) {
        port_config.width = disp->width;
        port_config.height = disp->height;
      }
      touch_port_event->raise(make_port(disp.get(), port_config));

      lossless_image_pool_t pool;
      auto pull_cb = [&](std::shared_ptr<platf::img_t> &img_out) -> bool {
        return pool.pull(*disp, img_out, [&]() {
          return shutdown_event->peek();
        });
      };

      bool artificial_reinit = false;
      bool logged_bad_frame = false;
      auto push_cb = [&](std::shared_ptr<platf::img_t> &&img, bool frame_captured) -> bool {
        const bool want_client_cursor = (cursor_src != nullptr) && sds::lossless_client_cursor_requested();
        if (want_client_cursor) {
          poll_and_submit_cursor();
          display_cursor = !(want_client_cursor && has_sent_cursor);
        } else {
          has_sent_cursor = false;
          display_cursor = true;
        }

        if (frame_captured && img) {
#ifdef SUNSHINE_BUILD_WAYLAND
          if (use_zero_copy_capture && sds::lossless_dmabuf_failed()) {
            fallback_to_ram("GPU DMA-BUF encode failed");
            artificial_reinit = true;
            return false;
          }
          if (use_zero_copy_capture && img->is_vram_only) {
            auto *desc = dynamic_cast<egl::img_descriptor_t *>(img.get());
            if (desc && desc->sd.fds[0] >= 0 && desc->sd.width > 0 && desc->sd.height > 0 && desc->sd.pitches[0] >= static_cast<std::uint32_t>(desc->sd.width) * 4u && (desc->sd.fourcc == DRM_FORMAT_XRGB8888 || desc->sd.fourcc == DRM_FORMAT_ARGB8888)) {
              struct stat st {};
              std::uint64_t dev = 0;
              std::uint64_t ino = 0;
              if (fstat(desc->sd.fds[0], &st) == 0) {
                dev = static_cast<std::uint64_t>(st.st_dev);
                ino = static_cast<std::uint64_t>(st.st_ino);
              }
              std::uint32_t planes = 0;
              for (int i = 0; i < 4 && desc->sd.fds[i] >= 0; ++i) {
                ++planes;
              }
              sds::lossless::dmabuf_frame_t frame;
              frame.fourcc = desc->sd.fourcc;
              frame.modifier = desc->sd.modifier;
              frame.width = desc->sd.width;
              frame.height = desc->sd.height;
              frame.plane_count = std::max(1u, planes);
              frame.fds = desc->sd.fds;
              frame.offsets = desc->sd.offsets;
              frame.pitches = desc->sd.pitches;
              frame.dev = dev;
              frame.ino = ino;

              if (!logged_zero_copy_active) {
                logged_zero_copy_active = true;
                BOOST_LOG(info) << "SDLL zero-copy DMA-BUF path active (device "
                                << platf::resolve_render_device()
                                << ", modifier 0x" << std::hex << desc->sd.modifier << std::dec << ")";
              }
              const auto tp = img->frame_timestamp.value_or(std::chrono::steady_clock::now());
              const auto ts = std::chrono::duration_cast<std::chrono::microseconds>(tp.time_since_epoch()).count();
              // Safety: lossless_image_pool_t::pull() only reuses slots when use_count()==1
              // (preceded by an acquire fence), and ~img_descriptor_t() closes sd.fds once
              // after the last shared_ptr owner (the lossless stream worker) releases it.
              sds::submit_lossless_dmabuf_frame(
                std::shared_ptr<const void>(img),
                frame,
                static_cast<std::uint64_t>(ts)
              );
              platf::enable_mouse_keys();
            } else {
              fallback_to_ram("incompatible DMA-BUF surface descriptor");
              artificial_reinit = true;
              return false;
            }
          } else
#elif defined(_WIN32)
          if (use_zero_copy_capture && sds::lossless_d3d11_failed()) {
            fallback_to_ram("GPU D3D11 shared-texture encode failed");
            artificial_reinit = true;
            return false;
          }
          if (use_zero_copy_capture && img->is_vram_only) {
            platf::d3d11_shared_img_t shared_img;
            if (platf::get_d3d11_shared_img(*img, shared_img) && (shared_img.rotation == 0 || shared_img.rotation == 1) && shared_img.width == disp->width && shared_img.height == disp->height) {
              sds::lossless::d3d11_frame_t frame;
              frame.shared_handle = shared_img.shared_handle;
              frame.img_id = shared_img.img_id;
              frame.tex_key = shared_img.tex_key;
              frame.adapter_luid = shared_img.adapter_luid;
              frame.display_gen = shared_img.display_gen;
              frame.dxgi_format = shared_img.dxgi_format;
              frame.width = shared_img.width;
              frame.height = shared_img.height;
              frame.inv_sdr_white_scale = shared_img.inv_sdr_white_scale;

              if (!logged_zero_copy_active) {
                logged_zero_copy_active = true;
                BOOST_LOG(info) << "SDLL zero-copy D3D11 path active (format "
                                << shared_img.dxgi_format << ", "
                                << shared_img.width << "x" << shared_img.height << ")";
              }
              const auto tp = img->frame_timestamp.value_or(std::chrono::steady_clock::now());
              const auto ts = std::chrono::duration_cast<std::chrono::microseconds>(tp.time_since_epoch()).count();
              // Safety: lossless_image_pool_t::pull() only reuses slots when use_count()==1
              // (preceded by an acquire fence), and ~img_d3d_t() closes encoder_texture_handle
              // only after the last shared_ptr owner (the lossless stream worker) releases it.
              sds::submit_lossless_d3d11_frame(
                std::shared_ptr<const void>(img),
                frame,
                static_cast<std::uint64_t>(ts)
              );
              platf::enable_mouse_keys();
            } else {
              fallback_to_ram("incompatible D3D11 shared surface");
              artificial_reinit = true;
              return false;
            }
          } else
#endif
            if (!img->is_vram_only && img->data && img->pixel_pitch == 4 && img->width > 0 && img->height > 0 && img->row_pitch >= img->width * 4) {
            const auto tp = img->frame_timestamp.value_or(std::chrono::steady_clock::now());
            const auto ts = std::chrono::duration_cast<std::chrono::microseconds>(tp.time_since_epoch()).count();
            sds::submit_lossless_bgra_frame_shared(
              std::shared_ptr<const void>(img),
              img->data,
              img->row_pitch,
              img->width,
              img->height,
              static_cast<std::uint64_t>(ts)
            );
            platf::enable_mouse_keys();
          } else if (!logged_bad_frame) {
#if defined(SUNSHINE_BUILD_WAYLAND) || defined(_WIN32)
            if (use_zero_copy_capture) {
              fallback_to_ram("unexpected non-VRAM frame on zero-copy capture");
              artificial_reinit = true;
              return false;
            }
#endif
            logged_bad_frame = true;
            BOOST_LOG(warning) << "Lossless capture dropped incompatible frame: is_vram_only="
                               << img->is_vram_only << " pixel_pitch=" << img->pixel_pitch
                               << " size=" << img->width << "x" << img->height
                               << " row_pitch=" << img->row_pitch;
          }
        }
        if (shutdown_event->peek()) {
          return false;
        }
        if (switch_display_event->peek()) {
          artificial_reinit = true;
          return false;
        }
        return true;
      };

      auto status = disp->capture(push_cb, pull_cb, &display_cursor);
      pool.clear();
      disp.reset();

#if defined(SUNSHINE_BUILD_WAYLAND) || defined(_WIN32)
      if (use_zero_copy_capture && status == platf::capture_e::capture_error && !shutdown_event->peek()) {
        fallback_to_ram("VRAM capture reported capture error");
        status = platf::capture_e::reinit;
      }
#endif
      if (artificial_reinit && status != platf::capture_e::capture_error) {
        status = platf::capture_e::reinit;
      }
      if (status != platf::capture_e::reinit) {
        break;
      }
      need_cursor_refresh = true;
    }
  }

  /**
   * @brief Capture and encode video for a streaming session.
   *
   * @param mail Session mail bus.
   * @param config Client-requested video configuration, normalized before capture begins.
   * @param channel_data Stream session carried with each encoded packet.
   */
  void capture(
    safe::mail_t mail,
    config_t config,
    stream::session_t *channel_data
  ) {
    if (config.lossless_mode) {
      capture_lossless(std::move(mail), config);
      return;
    }
    if (!chosen_encoder) {
      BOOST_LOG(error) << "Cannot start compressed video capture: no active encoder has been probed"sv;
      mail->event<bool>(mail::shutdown)->raise(true);
      return;
    }
    if (config.packed_ycocgr_mode == 0) {
      config.packed_ycocgr_mode = get_session_packed_ycocgr_mode();
    }
    if (config.packed_ycocgr_mode == 1) {
      config.dynamicRange = 0;
    } else {
      config = resolve_dynamic_range(*chosen_encoder, config);
    }

    auto idr_events = mail->event<bool>(mail::idr);

    idr_events->raise(true);
    if (chosen_encoder->flags & PARALLEL_ENCODING) {
      capture_async(std::move(mail), config, channel_data);
    } else {
      safe::signal_t join_event;
      auto ref = capture_thread_sync.ref();
      ref->encode_session_ctx_queue.raise(sync_session_ctx_t {
        &join_event,
        mail->event<bool>(mail::shutdown),
        mail::man->queue<packet_t>(mail::video_packets),
        std::move(idr_events),
        mail->event<hdr_info_t>(mail::hdr),
        mail->event<input::touch_port_t>(mail::touch_port),
        config,
        1,
        channel_data,
      });

      // Wait for join signal
      join_event.view();
    }
  }

  /**
   * @brief Enumerates supported validate flag options.
   */
  enum validate_flag_e {
    VUI_PARAMS = 0x01,  ///< VUI parameters
  };

  /**
   * @brief Validate config before it is used.
   *
   * @param disp Display connection or display handle.
   * @param encoder Encoder configuration or encoder instance.
   * @param config Configuration values to apply.
   * @return 0 when the selected encoder/device accepts the configuration; nonzero otherwise.
   */
  int validate_config(std::shared_ptr<platf::display_t> disp, const encoder_t &encoder, const config_t &config) {
    config_t probe_config = config;
    if (probe_config.packed_ycocgr_mode == 0) {
      // Prevent global session_packed_ycocgr_mode from leaking into synthetic capability probes.
      probe_config.ignore_session_packed_ycocgr = true;
    }

    auto encode_device = make_encode_device(*disp, encoder, probe_config);
    if (!encode_device) {
      return -1;
    }

    auto session = make_encode_session(disp.get(), encoder, probe_config, disp->width, disp->height, std::move(encode_device));
    if (!session) {
      return -1;
    }

    {
      // Image buffers are large, so we use a separate scope to free it immediately after convert()
      auto img = disp->alloc_img();
      if (!img || disp->dummy_img(img.get()) || session->convert(*img)) {
        return -1;
      }
    }

    session->request_idr_frame();

    auto packets = mail::man->queue<packet_t>(mail::video_packets);
    while (!packets->peek()) {
      if (encode(1, *session, packets, nullptr, {})) {
        return -1;
      }
    }

    auto packet = packets->pop();
    if (!packet->is_idr()) {
      BOOST_LOG(error) << "First packet type is not an IDR frame"sv;

      return -1;
    }

    int flag = 0;

    // This check only applies for H.264 and HEVC
    if (config.videoFormat <= 1) {
      if (auto packet_avcodec = dynamic_cast<packet_raw_avcodec *>(packet.get())) {
        if (cbs::validate_sps(packet_avcodec->av_packet, config.videoFormat ? AV_CODEC_ID_H265 : AV_CODEC_ID_H264)) {
          flag |= VUI_PARAMS;
        }
      } else {
        // Don't check it for non-avcodec encoders.
        flag |= VUI_PARAMS;
      }
    }

    return flag;
  }

  /**
   * @brief Validate encoder before it is used.
   */
  bool validate_encoder(encoder_t &encoder, bool expect_failure) {
    const auto output_name {display_device::map_output_name(config::video.output_name)};
    std::shared_ptr<platf::display_t> disp;

    BOOST_LOG(info) << "Trying encoder ["sv << encoder.name << ']';
    auto fg = util::fail_guard([&]() {
      BOOST_LOG(info) << "Encoder ["sv << encoder.name << "] failed"sv;
    });

    bool sw_hevc_override = false;
    {
      std::lock_guard lock(session_override_mutex);
      sw_hevc_override = (encoder.name == "software" && session_encoder_override == "software" && session_hevc_requested);
    }
    auto test_hevc = active_hevc_mode >= 2 || (active_hevc_mode == 0 && (!(encoder.flags & H264_ONLY) || sw_hevc_override));
    auto test_av1 = active_av1_mode >= 2 || (active_av1_mode == 0 && !(encoder.flags & H264_ONLY));

    encoder.h264.capabilities.set();
    encoder.hevc.capabilities.set();
    encoder.av1.capabilities.set();

    // First, test encoder viability
    config_t config_max_ref_frames {1920, 1080, 60, 6000, 1000, 1, 1, 1, 0, 0, 0, 0};
    config_t config_autoselect {1920, 1080, 60, 6000, 1000, 1, 0, 1, 0, 0, 0, 0};

    // If the encoder isn't supported at all (not even H.264), bail early
    reset_display(disp, encoder.platform_formats->dev_type, output_name, config_autoselect);
    if (!disp) {
      return false;
    }
    if (!disp->is_codec_supported(encoder.h264.name, config_autoselect)) {
      fg.disable();
      BOOST_LOG(info) << "Encoder ["sv << encoder.name << "] is not supported on this GPU"sv;
      return false;
    }

    // If we're expecting failure, use the autoselect ref config first since that will always succeed
    // if the encoder is available.
    auto max_ref_frames_h264 = expect_failure ? -1 : validate_config(disp, encoder, config_max_ref_frames);
    auto autoselect_h264 = max_ref_frames_h264 >= 0 ? max_ref_frames_h264 : validate_config(disp, encoder, config_autoselect);
    if (autoselect_h264 < 0) {
      return false;
    } else if (expect_failure) {
      // We expected failure, but actually succeeded. Do the max_ref_frames probe we skipped.
      max_ref_frames_h264 = validate_config(disp, encoder, config_max_ref_frames);
    }

    std::vector<std::pair<validate_flag_e, encoder_t::flag_e>> packet_deficiencies {
      {VUI_PARAMS, encoder_t::VUI_PARAMETERS},
    };

    for (auto [validate_flag, encoder_flag] : packet_deficiencies) {
      encoder.h264[encoder_flag] = (max_ref_frames_h264 & validate_flag && autoselect_h264 & validate_flag);
    }

    encoder.h264[encoder_t::REF_FRAMES_RESTRICT] = max_ref_frames_h264 >= 0;
    encoder.h264[encoder_t::PASSED] = true;

    if (test_hevc) {
      config_max_ref_frames.videoFormat = 1;
      config_autoselect.videoFormat = 1;

      if (disp->is_codec_supported(encoder.hevc.name, config_autoselect)) {
        auto max_ref_frames_hevc = validate_config(disp, encoder, config_max_ref_frames);

        // If H.264 succeeded with max ref frames specified, assume that we can count on
        // HEVC to also succeed with max ref frames specified if HEVC is supported.
        auto autoselect_hevc = (max_ref_frames_hevc >= 0 || max_ref_frames_h264 >= 0) ?
                                 max_ref_frames_hevc :
                                 validate_config(disp, encoder, config_autoselect);

        for (auto [validate_flag, encoder_flag] : packet_deficiencies) {
          encoder.hevc[encoder_flag] = (max_ref_frames_hevc & validate_flag && autoselect_hevc & validate_flag);
        }

        encoder.hevc[encoder_t::REF_FRAMES_RESTRICT] = max_ref_frames_hevc >= 0;
        encoder.hevc[encoder_t::PASSED] = max_ref_frames_hevc >= 0 || autoselect_hevc >= 0;
      } else {
        BOOST_LOG(info) << "Encoder ["sv << encoder.hevc.name << "] is not supported on this GPU"sv;
        encoder.hevc.capabilities.reset();
      }
    } else {
      // Clear all cap bits for HEVC if we didn't probe it
      encoder.hevc.capabilities.reset();
    }

    if (test_av1) {
      config_max_ref_frames.videoFormat = 2;
      config_autoselect.videoFormat = 2;

      if (disp->is_codec_supported(encoder.av1.name, config_autoselect)) {
        auto max_ref_frames_av1 = validate_config(disp, encoder, config_max_ref_frames);

        // If H.264 succeeded with max ref frames specified, assume that we can count on
        // AV1 to also succeed with max ref frames specified if AV1 is supported.
        auto autoselect_av1 = (max_ref_frames_av1 >= 0 || max_ref_frames_h264 >= 0) ?
                                max_ref_frames_av1 :
                                validate_config(disp, encoder, config_autoselect);

        for (auto [validate_flag, encoder_flag] : packet_deficiencies) {
          encoder.av1[encoder_flag] = (max_ref_frames_av1 & validate_flag && autoselect_av1 & validate_flag);
        }

        encoder.av1[encoder_t::REF_FRAMES_RESTRICT] = max_ref_frames_av1 >= 0;
        encoder.av1[encoder_t::PASSED] = max_ref_frames_av1 >= 0 || autoselect_av1 >= 0;
      } else {
        BOOST_LOG(info) << "Encoder ["sv << encoder.av1.name << "] is not supported on this GPU"sv;
        encoder.av1.capabilities.reset();
      }
    } else {
      // Clear all cap bits for AV1 if we didn't probe it
      encoder.av1.capabilities.reset();
    }

    // Test HDR and YUV444 support
    {
      auto test_yuv444 = [&](auto &flag_map, auto video_format) {
        const config_t config = {1920, 1080, 60, 6000, 1000, 1, 0, 1, video_format, 0, 1, 0};

        reset_display(disp, encoder.platform_formats->dev_type, output_name, config);
        if (!disp) {
          return;
        }
        if (!flag_map[encoder_t::PASSED]) {
          return;
        }

        auto encoder_codec_name = encoder.codec_from_config(config).name;

        if ((encoder.flags & YUV444_SUPPORT) && disp->is_codec_supported(encoder_codec_name, config) && validate_config(disp, encoder, config) >= 0) {
          flag_map[encoder_t::YUV444] = true;
        } else {
          flag_map[encoder_t::YUV444] = false;
        }
      };

      auto test_yuv420_hdr = [&](auto &flag_map, auto video_format) {
        const config_t config = {1920, 1080, 60, 6000, 1000, 1, 0, 3, video_format, 1, 0, 0};

        reset_display(disp, encoder.platform_formats->dev_type, output_name, config);
        if (!disp) {
          return;
        }
        if (!flag_map[encoder_t::PASSED]) {
          return;
        }

        auto encoder_codec_name = encoder.codec_from_config(config).name;

        if (disp->is_codec_supported(encoder_codec_name, config) && validate_config(disp, encoder, config) >= 0) {
          flag_map[encoder_t::DYNAMIC_RANGE] = true;
        } else {
          flag_map[encoder_t::DYNAMIC_RANGE] = false;
        }
      };

      auto test_yuv444_hdr = [&](auto &flag_map, auto video_format) {
        const config_t config = {1920, 1080, 60, 6000, 1000, 1, 0, 3, video_format, 1, 1, 0};

        reset_display(disp, encoder.platform_formats->dev_type, output_name, config);
        if (!disp) {
          return;
        }
        if (!flag_map[encoder_t::PASSED]) {
          return;
        }

        auto encoder_codec_name = encoder.codec_from_config(config).name;

        if ((encoder.flags & YUV444_SUPPORT) && disp->is_codec_supported(encoder_codec_name, config) && validate_config(disp, encoder, config) >= 0) {
          flag_map[encoder_t::DYNAMIC_RANGE_YUV444] = true;
        } else {
          flag_map[encoder_t::DYNAMIC_RANGE_YUV444] = false;
        }
      };

      test_yuv444(encoder.h264, 0);
      // HDR is not supported with H.264. Don't bother even trying it.
      encoder.h264[encoder_t::DYNAMIC_RANGE] = false;
      encoder.h264[encoder_t::DYNAMIC_RANGE_YUV444] = false;

      test_yuv444(encoder.hevc, 1);
      test_yuv420_hdr(encoder.hevc, 1);
      test_yuv444_hdr(encoder.hevc, 1);
      test_yuv444(encoder.av1, 2);
      test_yuv420_hdr(encoder.av1, 2);
      test_yuv444_hdr(encoder.av1, 2);
    }

    encoder.h264[encoder_t::VUI_PARAMETERS] = encoder.h264[encoder_t::VUI_PARAMETERS] && !config::sunshine.flags[config::flag::FORCE_VIDEO_HEADER_REPLACE];
    encoder.hevc[encoder_t::VUI_PARAMETERS] = encoder.hevc[encoder_t::VUI_PARAMETERS] && !config::sunshine.flags[config::flag::FORCE_VIDEO_HEADER_REPLACE];

    if (!encoder.h264[encoder_t::VUI_PARAMETERS]) {
      BOOST_LOG(warning) << encoder.name << ": h264 missing sps->vui parameters"sv;
    }
    if (encoder.hevc[encoder_t::PASSED] && !encoder.hevc[encoder_t::VUI_PARAMETERS]) {
      BOOST_LOG(warning) << encoder.name << ": hevc missing sps->vui parameters"sv;
    }

    fg.disable();
    return true;
  }

  void reset_encoder_probe_results() {
    last_encoder_probe_supports_packed_ycocgr = false;
    last_encoder_probe_supported_ref_frames_invalidation = false;
    last_encoder_probe_supported_yuv444_for_codec = {};
    last_encoder_probe_supported_dynamic_range_for_codec = {};
    last_encoder_probe_supported_dynamic_range_yuv444_for_codec = {};
  }

  void record_encoder_probe_results(const encoder_t &encoder) {
    last_encoder_probe_supports_packed_ycocgr = is_packed_ycocgr_encoder_name(encoder.name);
    last_encoder_probe_supported_ref_frames_invalidation = (encoder.flags & REF_FRAMES_INVALIDATION);
    last_encoder_probe_supported_yuv444_for_codec[0] = encoder.h264[encoder_t::PASSED] &&
                                                       encoder.h264[encoder_t::YUV444];
    last_encoder_probe_supported_yuv444_for_codec[1] = encoder.hevc[encoder_t::PASSED] &&
                                                       encoder.hevc[encoder_t::YUV444];
    last_encoder_probe_supported_yuv444_for_codec[2] = encoder.av1[encoder_t::PASSED] &&
                                                       encoder.av1[encoder_t::YUV444];
    last_encoder_probe_supported_dynamic_range_for_codec[0] = encoder.h264[encoder_t::PASSED] &&
                                                              encoder.h264[encoder_t::DYNAMIC_RANGE];
    last_encoder_probe_supported_dynamic_range_for_codec[1] = encoder.hevc[encoder_t::PASSED] &&
                                                              encoder.hevc[encoder_t::DYNAMIC_RANGE];
    last_encoder_probe_supported_dynamic_range_for_codec[2] = encoder.av1[encoder_t::PASSED] &&
                                                              encoder.av1[encoder_t::DYNAMIC_RANGE];
    last_encoder_probe_supported_dynamic_range_yuv444_for_codec[0] = encoder.h264[encoder_t::PASSED] &&
                                                                     encoder.h264[encoder_t::DYNAMIC_RANGE_YUV444];
    last_encoder_probe_supported_dynamic_range_yuv444_for_codec[1] = encoder.hevc[encoder_t::PASSED] &&
                                                                     encoder.hevc[encoder_t::DYNAMIC_RANGE_YUV444];
    last_encoder_probe_supported_dynamic_range_yuv444_for_codec[2] = encoder.av1[encoder_t::PASSED] &&
                                                                     encoder.av1[encoder_t::DYNAMIC_RANGE_YUV444];
  }

  int probe_encoders() {
#ifdef SUNSHINE_TESTS
    std::function<int()> probe_override;
    {
      std::lock_guard lock(session_override_mutex);
      probe_override = test_probe_encoders_override;
    }
    if (probe_override) {
      return probe_override();
    }
#endif
    if (!allow_encoder_probing(display_device::enumerate_devices())) {
      // Error already logged
      return -1;
    }

    auto encoder_list = encoders;

    std::string override_encoder;
    bool hevc_requested = false;
    bool adapter_overridden = false;
    {
      std::lock_guard lock(session_override_mutex);
      override_encoder = session_encoder_override.value_or("");
      hevc_requested = session_hevc_requested;
      adapter_overridden = session_adapter_overridden;
    }

    const auto current_render_device = platf::resolve_render_device();
    const bool device_changed = platf::needs_encoder_reenumeration();
    const bool override_changed =
      (last_probed_encoder_override == "__unprobed__") ||
      (override_encoder != last_probed_encoder_override) ||
      (override_encoder == "software" && hevc_requested != last_probed_hevc_requested) ||
      (current_render_device != last_probed_render_device) ||
      (config::video.encoder != last_probed_config_encoder) ||
      (config::video.hevc_mode != last_probed_config_hevc_mode) ||
      (config::video.av1_mode != last_probed_config_av1_mode);

    // If we already have a good encoder, check to see if another probe is required
    if (chosen_encoder && !override_changed && !(chosen_encoder->flags & ALWAYS_REPROBE) && !device_changed) {
      return 0;
    }

    // Restart encoder selection
    auto previous_encoder = chosen_encoder;
    chosen_encoder = nullptr;
    active_hevc_mode = config::video.hevc_mode;
    active_av1_mode = config::video.av1_mode;
    reset_encoder_probe_results();

    auto adjust_encoder_constraints_hevc = [&](encoder_t *encoder) {
      // If we can't satisfy both the encoder and codec requirement, prefer the encoder over codec support
      if (active_hevc_mode == 5 && !encoder->hevc[encoder_t::DYNAMIC_RANGE] && !encoder->hevc[encoder_t::DYNAMIC_RANGE_YUV444]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support HEVC Main10 Rext10_444 on this system"sv;
        active_hevc_mode = 0;
      } else if (active_hevc_mode == 4 && !encoder->hevc[encoder_t::DYNAMIC_RANGE_YUV444]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support HEVC Rext10_444 on this system"sv;
        active_hevc_mode = 0;
      } else if (active_hevc_mode == 3 && !encoder->hevc[encoder_t::DYNAMIC_RANGE]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support HEVC Main10 on this system"sv;
        active_hevc_mode = 0;
      } else if (active_hevc_mode == 2 && !encoder->hevc[encoder_t::PASSED]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support HEVC on this system"sv;
        active_hevc_mode = 0;
      }
    };

    auto adjust_encoder_constraints_av1 = [&](encoder_t *encoder) {
      // If we can't satisfy both the encoder and codec requirement, prefer the encoder over codec support
      if (active_av1_mode == 5 && !encoder->av1[encoder_t::DYNAMIC_RANGE] && !encoder->av1[encoder_t::DYNAMIC_RANGE_YUV444]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support AV1 Main10 Rext10_444 on this system"sv;
        active_av1_mode = 0;
      } else if (active_av1_mode == 4 && !encoder->av1[encoder_t::DYNAMIC_RANGE_YUV444]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support AV1 Rext10_444 on this system"sv;
        active_av1_mode = 0;
      } else if (active_av1_mode == 3 && !encoder->av1[encoder_t::DYNAMIC_RANGE]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support AV1 Main10 on this system"sv;
        active_av1_mode = 0;
      } else if (active_av1_mode == 2 && !encoder->av1[encoder_t::PASSED]) {
        BOOST_LOG(warning) << "Encoder ["sv << encoder->name << "] does not support AV1 on this system"sv;
        active_av1_mode = 0;
      }
    };

    const auto &requested_encoder = !override_encoder.empty() ? override_encoder : config::video.encoder;
    if (!requested_encoder.empty()) {
      // If there is a specific encoder specified, use it if it passes validation
      KITTY_WHILE_LOOP(auto pos = std::begin(encoder_list), pos != std::end(encoder_list), {
        auto encoder = *pos;

        if (encoder->name == requested_encoder) {
          // Remove the encoder from the list entirely if it fails validation
          const bool expect_failure = override_encoder.empty() && previous_encoder && previous_encoder != encoder;
          if (!validate_encoder(*encoder, expect_failure)) {
            pos = encoder_list.erase(pos);
            break;
          }

          // We will return an encoder here even if it fails one of the codec requirements specified by the user
          adjust_encoder_constraints_hevc(encoder);
          adjust_encoder_constraints_av1(encoder);

          chosen_encoder = encoder;
          break;
        }

        pos++;
      });

      if (chosen_encoder == nullptr) {
        BOOST_LOG(error) << "Couldn't find any working encoder matching ["sv << requested_encoder << ']';
        if (!override_encoder.empty()) {
          // Do not silently fall back when the client explicitly pinned an encoder.
          return -1;
        }
      }
    }

    BOOST_LOG(info) << "// Testing for available encoders, this may generate errors. You can safely ignore those errors. //"sv;

    // If we haven't found an encoder yet, but we want one with specific codec support, search for that now.
    if (chosen_encoder == nullptr && (active_hevc_mode >= 2 || active_av1_mode >= 2)) {
      KITTY_WHILE_LOOP(auto pos = std::begin(encoder_list), pos != std::end(encoder_list), {
        auto encoder = *pos;

        // Remove the encoder from the list entirely if it fails validation
        if (!validate_encoder(*encoder, previous_encoder && previous_encoder != encoder)) {
          pos = encoder_list.erase(pos);
          continue;
        }

        // Skip it if it doesn't support the specified codec at all
        if ((active_hevc_mode >= 2 && !encoder->hevc[encoder_t::PASSED]) || (active_av1_mode >= 2 && !encoder->av1[encoder_t::PASSED])) {
          pos++;
          continue;
        }

        // Skip it if it doesn't support HDR on the specified codec
        if ((active_hevc_mode == 5 && !encoder->hevc[encoder_t::DYNAMIC_RANGE] && !encoder->hevc[encoder_t::DYNAMIC_RANGE_YUV444]) || (active_av1_mode == 5 && !encoder->av1[encoder_t::DYNAMIC_RANGE] && !encoder->av1[encoder_t::DYNAMIC_RANGE_YUV444])) {
          pos++;
          continue;
        }

        // Skip it if it doesn't support HDR on the specified codec
        if ((active_hevc_mode == 4 && !encoder->hevc[encoder_t::DYNAMIC_RANGE_YUV444]) || (active_av1_mode == 4 && !encoder->av1[encoder_t::DYNAMIC_RANGE_YUV444])) {
          pos++;
          continue;
        }

        // Skip it if it doesn't support HDR on the specified codec
        if ((active_hevc_mode == 3 && !encoder->hevc[encoder_t::DYNAMIC_RANGE]) || (active_av1_mode == 3 && !encoder->av1[encoder_t::DYNAMIC_RANGE])) {
          pos++;
          continue;
        }

        chosen_encoder = encoder;
        break;
      });

      if (chosen_encoder == nullptr) {
        BOOST_LOG(error) << "Couldn't find any working encoder that meets HEVC/AV1 requirements"sv;
      }
    }

    // If no encoder was specified or the specified encoder was unusable, keep trying
    // the remaining encoders until we find one that passes validation.
    if (chosen_encoder == nullptr) {
      KITTY_WHILE_LOOP(auto pos = std::begin(encoder_list), pos != std::end(encoder_list), {
        auto encoder = *pos;

        // If we've used a previous encoder and it's not this one, we expect this encoder to
        // fail to validate. It will use a slightly different order of checks to more quickly
        // eliminate failing encoders.
        if (!validate_encoder(*encoder, previous_encoder && previous_encoder != encoder)) {
          pos = encoder_list.erase(pos);
          continue;
        }

        // We will return an encoder here even if it fails one of the codec requirements specified by the user
        adjust_encoder_constraints_hevc(encoder);
        adjust_encoder_constraints_av1(encoder);

        chosen_encoder = encoder;
        break;
      });
    }

    if (chosen_encoder == nullptr) {
      const auto output_name {display_device::map_output_name(config::video.output_name)};
      BOOST_LOG(fatal) << "Unable to find display or encoder during startup."sv;
      if (!config::video.adapter_name.empty() || !output_name.empty()) {
        BOOST_LOG(fatal) << "Please ensure your manually chosen GPU and monitor are connected and powered on."sv;
      } else {
        BOOST_LOG(fatal) << "Please check that a display is connected and powered on."sv;
      }
      return -1;
    }

    BOOST_LOG(info);
    BOOST_LOG(info) << "// Ignore any errors mentioned above, they are not relevant. //"sv;
    BOOST_LOG(info);

    auto &encoder = *chosen_encoder;

    record_encoder_probe_results(encoder);

    BOOST_LOG(debug) << "------  h264 ------"sv;
    for (int x = 0; x < encoder_t::MAX_FLAGS; ++x) {
      auto flag = static_cast<encoder_t::flag_e>(x);
      BOOST_LOG(debug) << encoder_t::from_flag(flag) << (encoder.h264[flag] ? ": supported"sv : ": unsupported"sv);
    }
    BOOST_LOG(debug) << "-------------------"sv;
    BOOST_LOG(info) << "Found H.264 encoder: "sv << encoder.h264.name << " ["sv << encoder.name << ']';

    if (encoder.hevc[encoder_t::PASSED]) {
      BOOST_LOG(debug) << "------  hevc ------"sv;
      for (int x = 0; x < encoder_t::MAX_FLAGS; ++x) {
        auto flag = static_cast<encoder_t::flag_e>(x);
        BOOST_LOG(debug) << encoder_t::from_flag(flag) << (encoder.hevc[flag] ? ": supported"sv : ": unsupported"sv);
      }
      BOOST_LOG(debug) << "-------------------"sv;

      BOOST_LOG(info) << "Found HEVC encoder: "sv << encoder.hevc.name << " ["sv << encoder.name << ']';
    }

    if (encoder.av1[encoder_t::PASSED]) {
      BOOST_LOG(debug) << "------  av1 ------"sv;
      for (int x = 0; x < encoder_t::MAX_FLAGS; ++x) {
        auto flag = static_cast<encoder_t::flag_e>(x);
        BOOST_LOG(debug) << encoder_t::from_flag(flag) << (encoder.av1[flag] ? ": supported"sv : ": unsupported"sv);
      }
      BOOST_LOG(debug) << "-------------------"sv;

      BOOST_LOG(info) << "Found AV1 encoder: "sv << encoder.av1.name << " ["sv << encoder.name << ']';
    }

    // 2 - passed
    // 3 - HDR yuv420
    // 4 - HDR yuv444
    // 5 - HDR yuv420 & HDR yuv444

    if (active_hevc_mode == 0) {
      active_hevc_mode = 1;
      if (encoder.hevc[encoder_t::PASSED]) {
        active_hevc_mode = 2;
        if (encoder.hevc[encoder_t::DYNAMIC_RANGE]) {
          active_hevc_mode += 1;
        }
        if (encoder.hevc[encoder_t::DYNAMIC_RANGE_YUV444]) {
          active_hevc_mode += 2;
        }
      }
      BOOST_LOG(debug) << "ENCODER STATUS ACTIVE_HEVC_MODE: "sv << active_hevc_mode;
    }

    if (active_av1_mode == 0) {
      active_av1_mode = 1;
      if (encoder.av1[encoder_t::PASSED]) {
        active_av1_mode = 2;
        if (encoder.av1[encoder_t::DYNAMIC_RANGE]) {
          active_av1_mode += 1;
        }
        if (encoder.av1[encoder_t::DYNAMIC_RANGE_YUV444]) {
          active_av1_mode += 2;
        }
      }
      BOOST_LOG(debug) << "ENCODER STATUS ACTIVE_AV1_MODE: "sv << active_av1_mode;
    }

    {
      std::lock_guard lock(session_override_mutex);
      last_probed_encoder_override = override_encoder;
      last_probed_hevc_requested = hevc_requested;
      last_probed_render_device = current_render_device;
      last_probed_config_encoder = config::video.encoder;
      last_probed_config_hevc_mode = config::video.hevc_mode;
      last_probed_config_av1_mode = config::video.av1_mode;
      last_probe_used_override = !override_encoder.empty() || adapter_overridden;
      if (!last_probe_used_override) {
        capture_default_snapshot_unlocked(current_render_device);
      }
    }

    return 0;
  }

  bool has_chosen_encoder() {
    return chosen_encoder != nullptr;
  }

#ifdef SUNSHINE_TESTS
  namespace test_support {
    encoder_t *get_chosen_encoder_for_test() {
      return chosen_encoder;
    }

    encoder_t *get_software_encoder_for_test() {
      return &software;
    }

    void set_chosen_encoder_for_test(encoder_t *encoder) {
      chosen_encoder = encoder;
    }

    void set_probe_encoders_override_for_test(std::function<int()> fn) {
      std::lock_guard lock(session_override_mutex);
      test_probe_encoders_override = std::move(fn);
    }
  }  // namespace test_support
#endif

  bool is_packed_ycocgr_encoder_active() {
    return last_encoder_probe_supports_packed_ycocgr;
  }

  bool is_packed_ycocgr_supported() {
    return last_encoder_probe_supports_packed_ycocgr &&
           (active_hevc_mode == 3 || active_hevc_mode == 5) &&
           last_encoder_probe_supported_dynamic_range_for_codec[1];
  }

  /**
   * @brief Initialize AVCodec hardware input buffers for VA-API.
   */
  util::Either<avcodec_buffer_t, int> vaapi_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *encode_device) {
    avcodec_buffer_t hw_device_buf;

    // If an egl hwdevice
    if (encode_device->init_hw_device) {
      if (encode_device->init_hw_device(encode_device, &hw_device_buf)) {
        return -1;
      }

      return hw_device_buf;
    }

    auto render_device = platf::resolve_render_device();

    auto status = av_hwdevice_ctx_create(&hw_device_buf, AV_HWDEVICE_TYPE_VAAPI, render_device.empty() ? nullptr : render_device.c_str(), nullptr, 0);
    if (status < 0) {
      std::array<char, AV_ERROR_MAX_STRING_SIZE> string;
      BOOST_LOG(error) << "Failed to create a VAAPI device: "sv << av_make_error_string(string.data(), AV_ERROR_MAX_STRING_SIZE, status);
      return -1;
    }

    return hw_device_buf;
  }

#ifdef SUNSHINE_BUILD_VULKAN
  util::Either<avcodec_buffer_t, int> vulkan_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *encode_device) {
    avcodec_buffer_t hw_device_buf;

    if (encode_device && encode_device->init_hw_device) {
      if (encode_device->init_hw_device(encode_device, &hw_device_buf)) {
        return -1;
      }
      return hw_device_buf;
    }

    // Try render device path first, auto-detecting the GPU with a connected display
    auto render_device = platf::resolve_render_device();

    auto status = av_hwdevice_ctx_create(&hw_device_buf, AV_HWDEVICE_TYPE_VULKAN, render_device.c_str(), nullptr, 0);
    if (status >= 0) {
      BOOST_LOG(info) << "Using Vulkan device: "sv << render_device;
      return hw_device_buf;
    }

    // Fallback: try device indices for multi-GPU systems
    const std::array<const char *, 4> devices = {"1", "0", "2", "3"};
    for (auto device : devices) {
      status = av_hwdevice_ctx_create(&hw_device_buf, AV_HWDEVICE_TYPE_VULKAN, device, nullptr, 0);
      if (status >= 0) {
        BOOST_LOG(info) << "Using Vulkan device index: "sv << device;
        return hw_device_buf;
      }
    }

    BOOST_LOG(error) << "Failed to create a Vulkan device"sv;
    return -1;
  }
#endif

  /**
   * @brief Initialize AVCodec hardware input buffers for CUDA.
   */
  util::Either<avcodec_buffer_t, int> cuda_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *encode_device) {
    avcodec_buffer_t hw_device_buf;

    auto status = av_hwdevice_ctx_create(&hw_device_buf, AV_HWDEVICE_TYPE_CUDA, nullptr, nullptr, 1 /* AV_CUDA_USE_PRIMARY_CONTEXT */);
    if (status < 0) {
      std::array<char, AV_ERROR_MAX_STRING_SIZE> string;
      BOOST_LOG(error) << "Failed to create a CUDA device: "sv << av_make_error_string(string.data(), AV_ERROR_MAX_STRING_SIZE, status);
      return -1;
    }

    return hw_device_buf;
  }

#ifdef _WIN32
}

/**
 * @brief No-op lock callback used when FFmpeg requires a D3D11VA lock function.
 */
void do_nothing(void *) {  // NOSONAR(cpp:S5008): FFmpeg's D3D11VA lock callbacks require a void pointer for user data.
}

namespace video {
  /**
   * @brief Create an FFmpeg D3D11VA hardware device from Sunshine's DXGI device.
   */
  util::Either<avcodec_buffer_t, int> dxgi_init_avcodec_hardware_input_buffer(platf::avcodec_encode_device_t *encode_device) {
    avcodec_buffer_t ctx_buf {av_hwdevice_ctx_alloc(AV_HWDEVICE_TYPE_D3D11VA)};
    auto ctx = (AVD3D11VADeviceContext *) ((AVHWDeviceContext *) ctx_buf->data)->hwctx;

    std::fill_n((std::uint8_t *) ctx, sizeof(AVD3D11VADeviceContext), 0);

    auto device = encode_device->d3d11_device;

    device->AddRef();
    ctx->device = device;

    ctx->lock_ctx = (void *) 1;
    ctx->lock = do_nothing;
    ctx->unlock = do_nothing;

    auto err = av_hwdevice_ctx_init(ctx_buf.get());
    if (err) {
      std::array<char, AV_ERROR_MAX_STRING_SIZE> err_str {0};
      BOOST_LOG(error) << "Failed to create FFMpeg hardware device context: "sv << av_make_error_string(err_str.data(), AV_ERROR_MAX_STRING_SIZE, err);

      return err;
    }

    return ctx_buf;
  }
#endif

  /**
   * @brief Start capture async.
   */
  int start_capture_async(capture_thread_async_ctx_t &capture_thread_ctx) {
    capture_thread_ctx.encoder_p = chosen_encoder;
    capture_thread_ctx.reinit_event.reset();

    capture_thread_ctx.capture_ctx_queue = std::make_shared<safe::queue_t<capture_ctx_t>>(30);

    capture_thread_ctx.capture_thread = std::jthread {
      captureThread,
      capture_thread_ctx.capture_ctx_queue,
      std::ref(capture_thread_ctx.display_wp),
      std::ref(capture_thread_ctx.reinit_event),
      std::ref(*capture_thread_ctx.encoder_p)
    };

    return 0;
  }

  /**
   * @brief Stop capture async processing.
   */
  void end_capture_async(capture_thread_async_ctx_t &capture_thread_ctx) {
    capture_thread_ctx.capture_ctx_queue->stop();

    capture_thread_ctx.capture_thread.join();
  }

  /**
   * @brief Start capture sync.
   * @details The shared lifetime callback supplies unused state; the thread accesses the shared capture queue directly.
   */
  int start_capture_sync(capture_thread_sync_ctx_t &) {
    std::jthread {&captureThreadSync}.detach();
    return 0;
  }

  /**
   * @brief Leave synchronous capture cleanup to the capture thread.
   */
  void end_capture_sync(capture_thread_sync_ctx_t &) {
    // The capture thread stops its queue and signals its sessions when it exits.
  }

  /**
   * @brief Map an FFmpeg hardware device type to Sunshine's capture memory type.
   */
  platf::mem_type_e map_base_dev_type(AVHWDeviceType type) {
    using enum platf::mem_type_e;
    switch (type) {
      case AV_HWDEVICE_TYPE_D3D11VA:
        return dxgi;
      case AV_HWDEVICE_TYPE_VAAPI:
        return vaapi;
#ifdef SUNSHINE_BUILD_VULKAN
      case AV_HWDEVICE_TYPE_VULKAN:
        return vulkan;
#endif
      case AV_HWDEVICE_TYPE_CUDA:
        return cuda;
      case AV_HWDEVICE_TYPE_NONE:
        return system;
      default:
        return unknown;
    }

    return unknown;
  }

  /**
   * @brief Map an FFmpeg pixel format to Sunshine's pixel format.
   */
  platf::pix_fmt_e map_pix_fmt(AVPixelFormat fmt) {
    using enum platf::pix_fmt_e;
    switch (fmt) {
      case AV_PIX_FMT_VUYX:
        return ayuv;
      case AV_PIX_FMT_XV30:
        return y410;
      case AV_PIX_FMT_YUV420P10:
        return yuv420p10;
      case AV_PIX_FMT_YUV420P:
        return yuv420p;
      case AV_PIX_FMT_NV12:
        return nv12;
      case AV_PIX_FMT_P010:
        return p010;
      case AV_PIX_FMT_YUV444P:
        return yuv444p;
      case AV_PIX_FMT_YUV444P16:
        return yuv444p16;
      default:
        return unknown;
    }

    return unknown;
  }

}  // namespace video
