/**
 * @file src/platform/common.h
 * @brief Declarations for common platform specific utilities.
 */
#pragma once

// standard includes
#include <algorithm>
#include <atomic>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// lib includes
#include <boost/core/noncopyable.hpp>
#ifndef _WIN32
  #include <boost/asio.hpp>
#endif

// local includes
#ifndef _WIN32
  #include "src/compat/boost_process.h"
#endif
#include "src/config.h"
#include "src/logging.h"
#include "src/thread_safe.h"
#include "src/utility.h"
#include "src/video_colorspace.h"

extern "C" {
#include <moonlight-common-c/src/Limelight.h>
}

using namespace std::literals;

struct sockaddr;
struct AVFrame;
struct AVBufferRef;
struct AVHWFramesContext;
struct AVCodecContext;
struct AVDictionary;

#ifdef _WIN32
struct ID3D11Device;

// Forward declarations of boost classes to avoid having to include boost headers
// here, which results in issues with Windows.h and WinSock2.h include order.
namespace boost {
  namespace asio {
    namespace ip {
      class address;
    }  // namespace ip
  }  // namespace asio

  namespace filesystem {
    class path;
  }

  namespace process::v1 {
    class child;
    class group;
    template<typename Char>
    class basic_environment;
    /**
     * @brief Map of environment variable names to values.
     */
    using environment = basic_environment<char>;
  }  // namespace process::v1
}  // namespace boost
#endif
namespace video {
  struct config_t;
}  // namespace video

namespace nvenc {
  class nvenc_encoder;
}

namespace platf {
  // Limited by bits in activeGamepadMask
  constexpr auto MAX_GAMEPADS = 16;  ///< Maximum number of simultaneously tracked gamepads.

  constexpr std::uint32_t DPAD_UP = 0x0001;  ///< Moonlight gamepad button mask bit for D-pad up.
  constexpr std::uint32_t DPAD_DOWN = 0x0002;  ///< Moonlight gamepad button mask bit for D-pad down.
  constexpr std::uint32_t DPAD_LEFT = 0x0004;  ///< Moonlight gamepad button mask bit for D-pad left.
  constexpr std::uint32_t DPAD_RIGHT = 0x0008;  ///< Moonlight gamepad button mask bit for D-pad right.
  constexpr std::uint32_t START = 0x0010;  ///< Moonlight gamepad button mask bit for Start.
  constexpr std::uint32_t BACK = 0x0020;  ///< Moonlight gamepad button mask bit for Back.
  constexpr std::uint32_t LEFT_STICK = 0x0040;  ///< Moonlight gamepad button mask bit for left stick press.
  constexpr std::uint32_t RIGHT_STICK = 0x0080;  ///< Moonlight gamepad button mask bit for right stick press.
  constexpr std::uint32_t LEFT_BUTTON = 0x0100;  ///< Moonlight gamepad button mask bit for left shoulder.
  constexpr std::uint32_t RIGHT_BUTTON = 0x0200;  ///< Moonlight gamepad button mask bit for right shoulder.
  constexpr std::uint32_t HOME = 0x0400;  ///< Moonlight gamepad button mask bit for Home.
  constexpr std::uint32_t A = 0x1000;  ///< Moonlight gamepad button mask bit for A.
  constexpr std::uint32_t B = 0x2000;  ///< Moonlight gamepad button mask bit for B.
  constexpr std::uint32_t X = 0x4000;  ///< Moonlight gamepad button mask bit for X.
  constexpr std::uint32_t Y = 0x8000;  ///< Moonlight gamepad button mask bit for Y.
  constexpr std::uint32_t PADDLE1 = 0x010000;  ///< Moonlight gamepad button mask bit for paddle 1.
  constexpr std::uint32_t PADDLE2 = 0x020000;  ///< Moonlight gamepad button mask bit for paddle 2.
  constexpr std::uint32_t PADDLE3 = 0x040000;  ///< Moonlight gamepad button mask bit for paddle 3.
  constexpr std::uint32_t PADDLE4 = 0x080000;  ///< Moonlight gamepad button mask bit for paddle 4.
  constexpr std::uint32_t TOUCHPAD_BUTTON = 0x100000;  ///< Moonlight gamepad button mask bit for touchpad click.
  constexpr std::uint32_t MISC_BUTTON = 0x200000;  ///< Moonlight gamepad button mask bit for the miscellaneous button.

  /**
   * @brief Gamepad type exposed to clients and why it may be disabled.
   */
  struct supported_gamepad_t {
    std::string name;  ///< Human-readable name for this item.
    bool is_enabled;  ///< Whether this gamepad type is currently available.
    std::string reason_disabled;  ///< Human-readable reason the gamepad type is disabled.
  };

  /**
   * @brief Enumerates supported gamepad feedback options.
   */
  enum class gamepad_feedback_e {
    rumble,  ///< Rumble
    rumble_triggers,  ///< Rumble triggers
    set_motion_event_state,  ///< Set motion event state
    set_rgb_led,  ///< Set RGB LED
    set_player_leds,  ///< Set player indicator LEDs
    set_adaptive_triggers,  ///< Set adaptive triggers
  };

  /**
   * @brief Feedback command sent from Sunshine to a virtual gamepad.
   */
  struct gamepad_feedback_msg_t {
    /**
     * @brief Create a rumble object or message.
     *
     * @param id Identifier for the controller, session, display, or resource.
     * @param lowfreq Low-frequency rumble motor intensity.
     * @param highfreq High-frequency rumble motor intensity.
     * @return Constructed rumble object.
     */
    static gamepad_feedback_msg_t make_rumble(std::uint16_t id, std::uint16_t lowfreq, std::uint16_t highfreq) {
      gamepad_feedback_msg_t msg;
      msg.type = gamepad_feedback_e::rumble;
      msg.id = id;
      msg.data.rumble = {lowfreq, highfreq};
      return msg;
    }

    /**
     * @brief Create rumble triggers.
     *
     * @param id Identifier for the controller, session, display, or resource.
     * @param left Left trigger or motor payload for the feedback command.
     * @param right Right trigger or motor payload for the feedback command.
     * @return Constructed rumble triggers object.
     */
    static gamepad_feedback_msg_t make_rumble_triggers(std::uint16_t id, std::uint16_t left, std::uint16_t right) {
      gamepad_feedback_msg_t msg;
      msg.type = gamepad_feedback_e::rumble_triggers;
      msg.id = id;
      msg.data.rumble_triggers = {left, right};
      return msg;
    }

    /**
     * @brief Motion-event feedback command payload for a controller.
     *
     * @param id Identifier for the controller, session, display, or resource.
     * @param motion_type Motion type.
     * @param report_rate Report rate.
     * @return Constructed motion event state object.
     */
    static gamepad_feedback_msg_t make_motion_event_state(std::uint16_t id, std::uint8_t motion_type, std::uint16_t report_rate) {
      gamepad_feedback_msg_t msg;
      msg.type = gamepad_feedback_e::set_motion_event_state;
      msg.id = id;
      msg.data.motion_event_state.motion_type = motion_type;
      msg.data.motion_event_state.report_rate = report_rate;
      return msg;
    }

    /**
     * @brief Create RGB led.
     *
     * @param id Identifier for the controller, session, display, or resource.
     * @param r Red color channel value.
     * @param g Green color channel value.
     * @param b Blue color channel value.
     * @return Constructed RGB led object.
     */
    static gamepad_feedback_msg_t make_rgb_led(std::uint16_t id, std::uint8_t r, std::uint8_t g, std::uint8_t b) {
      gamepad_feedback_msg_t msg;
      msg.type = gamepad_feedback_e::set_rgb_led;
      msg.id = id;
      msg.data.rgb_led = {r, g, b};
      return msg;
    }

    /**
     * @brief Create player indicator LED state.
     *
     * @param id Identifier for the controller, session, display, or resource.
     * @param solid Four-bit mask of solid player indicators.
     * @param flashing Four-bit mask of flashing player indicators.
     * @return Constructed player indicator LED object.
     */
    static gamepad_feedback_msg_t make_player_leds(std::uint16_t id, std::uint8_t solid, std::uint8_t flashing) {
      gamepad_feedback_msg_t msg;
      msg.type = gamepad_feedback_e::set_player_leds;
      msg.id = id;
      msg.data.player_leds = {solid, flashing};
      return msg;
    }

    /**
     * @brief Create adaptive triggers.
     *
     * @param id Identifier for the controller, session, display, or resource.
     * @param event_flags Event flags.
     * @param type_left Type left.
     * @param type_right Type right.
     * @param left Left trigger or motor payload for the feedback command.
     * @param right Right trigger or motor payload for the feedback command.
     * @return Constructed adaptive triggers object.
     */
    static gamepad_feedback_msg_t make_adaptive_triggers(std::uint16_t id, uint8_t event_flags, uint8_t type_left, uint8_t type_right, const std::array<uint8_t, 10> &left, const std::array<uint8_t, 10> &right) {
      gamepad_feedback_msg_t msg;
      msg.type = gamepad_feedback_e::set_adaptive_triggers;
      msg.id = id;
      msg.data.adaptive_triggers = {.event_flags = event_flags, .type_left = type_left, .type_right = type_right, .left = left, .right = right};
      return msg;
    }

    gamepad_feedback_e type;  ///< Feedback command type stored in the union payload.
    std::uint16_t id;  ///< Controller identifier associated with this message.

    union {
      struct {
        std::uint16_t lowfreq;  ///< Low-frequency rumble motor intensity.
        std::uint16_t highfreq;  ///< High-frequency rumble motor intensity.
      } rumble;  ///< Main rumble-motor payload.

      struct {
        std::uint16_t left_trigger;  ///< Left-trigger rumble motor intensity.
        std::uint16_t right_trigger;  ///< Right-trigger rumble motor intensity.
      } rumble_triggers;  ///< Trigger-rumble payload.

      struct {
        std::uint16_t report_rate;  ///< Requested motion-sensor report rate.
        std::uint8_t motion_type;  ///< Motion-sensor type to configure.
      } motion_event_state;  ///< Motion-event configuration payload.

      struct {
        std::uint8_t r;  ///< Red LED channel intensity.
        std::uint8_t g;  ///< Green LED channel intensity.
        std::uint8_t b;  ///< Blue LED channel intensity.
      } rgb_led;  ///< RGB LED payload.

      struct {
        std::uint8_t solid;  ///< Bit mask of solid player indicators.
        std::uint8_t flashing;  ///< Bit mask of flashing player indicators.
      } player_leds;  ///< Player-indicator LED payload.

      struct {
        uint8_t event_flags;  ///< Flags describing which adaptive-trigger data is present.
        uint8_t type_left;  ///< Left adaptive-trigger effect type.
        uint8_t type_right;  ///< Right adaptive-trigger effect type.
        std::array<uint8_t, 10> left;  ///< Left adaptive-trigger effect parameters.
        std::array<uint8_t, 10> right;  ///< Right adaptive-trigger effect parameters.
      } adaptive_triggers;  ///< Adaptive-trigger effect payload.
    } data;  ///< Controller feedback payload for the selected feedback type.
  };

  /**
   * @brief Queue used to deliver controller feedback commands to the platform backend.
   */
  using feedback_queue_t = safe::mail_raw_t::queue_t<gamepad_feedback_msg_t>;

  namespace speaker {
    /**
     * @brief Enumerates supported speaker options.
     */
    enum speaker_e {
      FRONT_LEFT,  ///< Front left
      FRONT_RIGHT,  ///< Front right
      FRONT_CENTER,  ///< Front center
      LOW_FREQUENCY,  ///< Low frequency
      BACK_LEFT,  ///< Back left
      BACK_RIGHT,  ///< Back right
      SIDE_LEFT,  ///< Side left
      SIDE_RIGHT,  ///< Side right
      MAX_SPEAKERS,  ///< Maximum number of speakers
    };

    /**
     * @brief Moonlight speaker order for stereo audio.
     */
    constexpr std::array<std::uint8_t, 2> map_stereo {
      FRONT_LEFT,
      FRONT_RIGHT
    };
    /**
     * @brief Moonlight speaker order for 5.1 surround audio.
     */
    constexpr std::array<std::uint8_t, 6> map_surround51 {
      FRONT_LEFT,
      FRONT_RIGHT,
      FRONT_CENTER,
      LOW_FREQUENCY,
      BACK_LEFT,
      BACK_RIGHT,
    };
    /**
     * @brief Moonlight speaker order for 7.1 surround audio.
     */
    constexpr std::array<std::uint8_t, 8> map_surround71 {
      FRONT_LEFT,
      FRONT_RIGHT,
      FRONT_CENTER,
      LOW_FREQUENCY,
      BACK_LEFT,
      BACK_RIGHT,
      SIDE_LEFT,
      SIDE_RIGHT,
    };
  }  // namespace speaker

  /**
   * @brief Enumerates supported mem type options.
   */
  enum class mem_type_e {
    system,  ///< System memory
    vaapi,  ///< VAAPI
    dxgi,  ///< DXGI
    cuda,  ///< CUDA
    videotoolbox,  ///< VideoToolbox
    vulkan,  ///< Vulkan
    unknown  ///< Unknown
  };

  /**
   * @brief Enumerates supported pix fmt options.
   */
  enum class pix_fmt_e {
    yuv420p,  ///< YUV 4:2:0
    yuv420p10,  ///< YUV 4:2:0 10-bit
    nv12,  ///< NV12
    p010,  ///< P010
    ayuv,  ///< AYUV
    yuv444p16,  ///< Planar 10-bit (shifted to 16-bit) YUV 4:4:4
    yuv444p,  ///< Planar 8-bit YUV 4:4:4
    y410,  ///< Y410
    unknown  ///< Unknown
  };

  /**
   * @brief Convert a Sunshine pixel format enum to its string name.
   *
   * @param pix_fmt Sunshine pixel format to convert or allocate for.
   * @return Value converted from pix fmt.
   */
  inline std::string_view from_pix_fmt(pix_fmt_e pix_fmt) {
    using namespace std::literals;
#ifndef DOXYGEN
  #define _CONVERT(x) \
    case pix_fmt_e::x: \
      return #x##sv
#endif
    switch (pix_fmt) {
      _CONVERT(yuv420p);
      _CONVERT(yuv420p10);
      _CONVERT(nv12);
      _CONVERT(p010);
      _CONVERT(ayuv);
      _CONVERT(yuv444p16);
      _CONVERT(yuv444p);
      _CONVERT(y410);
      _CONVERT(unknown);
    }
#ifndef DOXYGEN
  #undef _CONVERT
#endif

    return "unknown"sv;
  }

  // Dimensions for touchscreen input
  /**
   * @brief Touchscreen coordinate bounds used to scale absolute input.
   */
  struct touch_port_t {
    int offset_x;  ///< Horizontal offset in physical pixels.
    int offset_y;  ///< Vertical offset in physical pixels.
    int width;  ///< Frame or display width in pixels.
    int height;  ///< Frame or display height in pixels.
    int logical_width;  ///< Logical width after display scaling.
    int logical_height;  ///< Logical height after display scaling.
    int env_offset_x {};  ///< Horizontal origin of the full input environment in native desktop coordinates.
    int env_offset_y {};  ///< Vertical origin of the full input environment in native desktop coordinates.
    std::string output_name {};  ///< Native connector name used to assign compositor-managed touch and pen devices.
    int transform {};  ///< Wayland output transform (rotation) of the display.
  };

  // These values must match Limelight-internal.h's SS_FF_* constants!
  namespace platform_caps {
    /**
     * @brief Bitset containing platform capability flags.
     */
    using caps_t = uint32_t;

    /**
     * @brief Capability bit indicating native pen and touch support.
     */
    constexpr caps_t pen_touch = 0x01;  // Pen and touch events
    /**
     * @brief Capability bit indicating controller touchpad and motion support.
     */
    constexpr caps_t controller_touch = 0x02;  // Controller touch and motion events
    constexpr caps_t controller_model = 0x04;  ///< Controller arrival uses the high nibble for an optional model.
  };  // namespace platform_caps

  /**
   * @brief Button and axis state received for a virtual gamepad.
   */
  struct gamepad_state_t {
    std::uint32_t buttonFlags;  ///< Moonlight button mask for the current gamepad state.
    std::uint8_t lt;  ///< Left trigger value.
    std::uint8_t rt;  ///< Right trigger value.
    std::int16_t lsX;  ///< Left stick X-axis value.
    std::int16_t lsY;  ///< Left stick Y-axis value.
    std::int16_t rsX;  ///< Right stick X-axis value.
    std::int16_t rsY;  ///< Right stick Y-axis value.
  };

  /**
   * @brief Global and client-relative identifiers for a virtual gamepad.
   */
  struct gamepad_id_t {
    // The global index is used when looking up gamepads in the platform's
    // gamepad array. It identifies gamepads uniquely among all clients.
    int globalIndex;  ///< Index unique across all connected clients.

    // The client-relative index is the controller number as reported by the
    // client. It must be used when communicating back to the client via
    // the input feedback queue.
    std::uint8_t clientRelativeIndex;  ///< Client relative index.
  };

  /**
   * @brief Transport-independent controller models reported in the high nibble of an arrival type.
   */
  enum class gamepad_model_t : std::uint8_t {
    unspecified = 0,  ///< Client reported only its controller family.
    xbox_360 = 1,  ///< Xbox 360-compatible controller.
    xbox_one = 2,  ///< Xbox One-compatible controller.
    xbox_series = 3,  ///< Xbox Series-compatible controller.
    dualshock4 = 4,  ///< DualShock 4-compatible controller.
    dualsense = 5,  ///< DualSense-compatible controller.
    switch_pro = 6,  ///< Nintendo Switch Pro-compatible controller.
  };

  /**
   * @brief Capabilities reported when a controller is connected.
   */
  struct gamepad_arrival_t {
    std::uint8_t type;  ///< Legacy controller family in the low nibble of the arrival type.
    std::uint16_t capabilities;  ///< Capability flags advertised by the controller.
    std::uint32_t supportedButtons;  ///< Button mask supported by the connected controller.
    gamepad_model_t model = gamepad_model_t::unspecified;  ///< Optional model advertised by the client.
  };

  /**
   * @brief Decode the model and legacy fallback family from the packed arrival byte.
   * @param type Arrival type byte, with a model in the high nibble when negotiated.
   * @param capabilities Reported controller capabilities in host byte order.
   * @param buttons Supported buttons in host byte order.
   * @return Controller metadata with family and model separated.
   */
  constexpr gamepad_arrival_t decode_gamepad_arrival(std::uint8_t type, std::uint16_t capabilities, std::uint32_t buttons) {
    const std::byte encoded_type {type};
    const auto family = std::to_integer<std::uint8_t>(encoded_type & std::byte {0x0F});
    const auto model = static_cast<gamepad_model_t>(std::to_integer<std::uint8_t>(encoded_type >> 4));
    return {family, capabilities, buttons, model};
  }

  /**
   * @brief Touchpad contact data reported by a controller.
   */
  struct gamepad_touch_t {
    gamepad_id_t id;  ///< Gamepad identifier for the event.
    std::uint8_t eventType;  ///< Moonlight event type for the input packet.
    std::uint32_t pointerId;  ///< Client-provided pointer identifier for a touch contact.
    float x;  ///< Horizontal coordinate or vector component.
    float y;  ///< Vertical coordinate or vector component.
    float pressure;  ///< Contact pressure reported by the client.
  };

  /**
   * @brief Accelerometer or gyroscope sample from a controller.
   */
  struct gamepad_motion_t {
    gamepad_id_t id;  ///< Gamepad identifier for the event.
    std::uint8_t motionType;  ///< Motion type.

    // Accel: m/s^2
    // Gyro: deg/s
    float x;  ///< Horizontal coordinate or vector component.
    float y;  ///< Vertical coordinate or vector component.
    float z;  ///< Depth or Z-axis vector component.
  };

  /**
   * @brief Battery state reported by a virtual gamepad.
   */
  struct gamepad_battery_t {
    gamepad_id_t id;  ///< Gamepad identifier for the event.
    std::uint8_t state;  ///< Battery state reported by the client.
    std::uint8_t percentage;  ///< Battery charge percentage.
  };

  /**
   * @brief Absolute touchscreen event data from the client.
   */
  struct touch_input_t {
    std::uint8_t eventType;  ///< Moonlight event type for the input packet.
    std::uint16_t rotation;  ///< Degrees (0..360) or LI_ROT_UNKNOWN.
    std::uint32_t pointerId;  ///< Client-provided pointer identifier for a touch contact.
    float x;  ///< Horizontal coordinate or vector component.
    float y;  ///< Vertical coordinate or vector component.
    float pressureOrDistance;  ///< Distance for hover and pressure for contact.
    float contactAreaMajor;  ///< Major axis of the reported contact area.
    float contactAreaMinor;  ///< Minor axis of the reported contact area.
  };

  /**
   * @brief Pen tablet event data from the client.
   */
  struct pen_input_t {
    std::uint8_t eventType;  ///< Moonlight event type for the input packet.
    std::uint8_t toolType;  ///< Pen tool type reported by the client.
    std::uint8_t penButtons;  ///< Button mask for the active pen tool.
    std::uint8_t tilt;  ///< Degrees (0..90) or LI_TILT_UNKNOWN.
    std::uint16_t rotation;  ///< Degrees (0..360) or LI_ROT_UNKNOWN.
    float x;  ///< Horizontal coordinate or vector component.
    float y;  ///< Vertical coordinate or vector component.
    float pressureOrDistance;  ///< Distance for hover and pressure for contact.
    float contactAreaMajor;  ///< Major axis of the reported contact area.
    float contactAreaMinor;  ///< Minor axis of the reported contact area.
  };

  /**
   * @brief RAII helper that runs shutdown cleanup when destroyed.
   */
  class deinit_t {
  public:
    /**
     * @brief Destroy the deinitializer.
     */
    virtual ~deinit_t() = default;
  };

  /**
   * @brief Captured frame buffer shared between capture and encode stages.
   */
  struct img_t: std::enable_shared_from_this<img_t> {
  public:
    img_t() = default;

    img_t(img_t &&) = delete;
    img_t(const img_t &) = delete;
    img_t &operator=(img_t &&) = delete;
    img_t &operator=(const img_t &) = delete;

    std::uint8_t *data {};  ///< Pointer to the captured image buffer.
    std::int32_t width {};  ///< Image width in pixels.
    std::int32_t height {};  ///< Image height in pixels.
    std::int32_t pixel_pitch {};  ///< Bytes per pixel in the image buffer.
    std::int32_t row_pitch {};  ///< Bytes between consecutive image rows.
    bool is_vram_only {false};  ///< True when the underlying pixel buffer lives in GPU VRAM only (never read on CPU).
    const std::uint8_t *cpu_bgra_data {};  ///< Optional CPU-readable BGRA8 snapshot of a VRAM frame (`is_vram_only == true`).
    std::int32_t cpu_bgra_row_pitch {};  ///< Bytes between consecutive rows in `cpu_bgra_data` when non-null.
    bool has_cursor_rect {false};  ///< True when a software cursor was blended into `data`.
    std::int32_t cursor_x {};  ///< Blended cursor bounding-box left pixel.
    std::int32_t cursor_y {};  ///< Blended cursor bounding-box top pixel.
    std::int32_t cursor_w {};  ///< Blended cursor bounding-box width in pixels.
    std::int32_t cursor_h {};  ///< Blended cursor bounding-box height in pixels.

    std::optional<std::chrono::steady_clock::time_point> frame_timestamp;  ///< Capture timestamp associated with the frame.

    /**
     * @brief Destroy the image.
     */
    virtual ~img_t() = default;
  };

#ifdef _WIN32
  /**
   * @brief Borrowed shared D3D11 texture metadata extracted from a Windows VRAM capture image.
   */
  struct d3d11_shared_img_t {
    void *shared_handle {nullptr};  ///< NT shared handle opened with ID3D11Device1::OpenSharedResource1.
    std::uint32_t img_id {0};  ///< Stable capture image pool identifier.
    const void *tex_key {nullptr};  ///< Capture texture pointer used to invalidate cache entries on recreation.
    std::uint64_t adapter_luid {0};  ///< Packed DXGI adapter LUID owning the capture texture.
    std::uint64_t display_gen {0};  ///< Monotonic display session generation to prevent stale handle cache reuse.
    std::uint32_t dxgi_format {0};  ///< DXGI_FORMAT of the shared capture texture.
    std::uint32_t rotation {0};  ///< DXGI_MODE_ROTATION reported by the capture output.
    int width {0};  ///< Texture width in pixels.
    int height {0};  ///< Texture height in pixels.
    float inv_sdr_white_scale {1.0f};  ///< Inverse SDR white scale for scRGB FP16 captures.
  };

  /**
   * @brief Extract shared D3D11 texture metadata from a Windows VRAM capture image.
   *
   * @param img Captured frame image.
   * @param[out] out Populated shared texture descriptor when `img` is a valid VRAM texture.
   * @return `true` when `img` carries a usable shared D3D11 texture handle.
   */
  bool get_d3d11_shared_img(const img_t &img, d3d11_shared_img_t &out);
#endif

  /**
   * @brief Host cursor sprite metadata and straight-alpha BGRA8 pixels.
   */
  struct cursor_shape_t {
    static constexpr std::uint16_t max_dim = 256;  ///< Largest width or height a source reports (larger sprites are cropped); matches the SDCU limit.

    bool visible {false};  ///< True when the cursor is visible (at least one pixel has alpha > 0).
    std::uint32_t serial {0};  ///< Native cursor shape serial for change detection.
    std::uint16_t width {0};  ///< Cursor width in pixels.
    std::uint16_t height {0};  ///< Cursor height in pixels.
    std::uint16_t hot_x {0};  ///< Hotspot X offset in pixels.
    std::uint16_t hot_y {0};  ///< Hotspot Y offset in pixels.
    std::vector<std::uint8_t> bgra;  ///< Un-premultiplied straight-alpha BGRA8 pixel data.
  };

  /**
   * @brief Convert one premultiplied ARGB8888/XRGB8888 32-bit pixel into straight-alpha BGRA8 bytes.
   *
   * @param argb Pixel packed as (A<<24)|(R<<16)|(G<<8)|B.
   * @param force_opaque True for XRGB8888 where the top byte is ignored and alpha is 255.
   * @param[out] dst_bgra Destination 4-byte BGRA pixel.
   * @param[in,out] any_visible Set to true if the pixel has non-zero alpha.
   */
  inline void unpremultiply_argb32_to_bgra(
    std::uint32_t argb,
    bool force_opaque,
    std::uint8_t dst_bgra[4],
    bool &any_visible
  ) {
    const std::uint8_t a = force_opaque ? 0xFFu : static_cast<std::uint8_t>((argb >> 24) & 0xFFu);
    std::uint8_t r = static_cast<std::uint8_t>((argb >> 16) & 0xFFu);
    std::uint8_t g = static_cast<std::uint8_t>((argb >> 8) & 0xFFu);
    std::uint8_t b = static_cast<std::uint8_t>(argb & 0xFFu);
    if (a == 0u) {
      r = 0u;
      g = 0u;
      b = 0u;
    } else if (a < 255u) {
      r = static_cast<std::uint8_t>(std::min<int>(255, (static_cast<int>(r) * 255 + (a / 2)) / a));
      g = static_cast<std::uint8_t>(std::min<int>(255, (static_cast<int>(g) * 255 + (a / 2)) / a));
      b = static_cast<std::uint8_t>(std::min<int>(255, (static_cast<int>(b) * 255 + (a / 2)) / a));
    }
    if (a > 0u) {
      any_visible = true;
    }
    dst_bgra[0] = b;
    dst_bgra[1] = g;
    dst_bgra[2] = r;
    dst_bgra[3] = a;
  }

  /**
   * @brief Convert a strided premultiplied ARGB8888/XRGB8888 image into a straight-alpha BGRA8 @ref cursor_shape_t.
   *
   * Crops sprites larger than @ref cursor_shape_t::max_dim and clears pixels if all alpha values are 0.
   *
   * @param src Pointer to top-left pixel bytes (little-endian 32-bit ARGB/XRGB words).
   * @param stride_bytes Source row pitch in bytes.
   * @param raw_w Source width in pixels.
   * @param raw_h Source height in pixels.
   * @param xhot Hotspot X offset in pixels.
   * @param yhot Hotspot Y offset in pixels.
   * @param force_opaque True for XRGB8888, false for ARGB8888.
   * @param serial Serial to record on @p out.
   * @param[out] out Populated cursor shape.
   */
  inline void cursor_shape_from_argb32(
    const std::uint8_t *src,
    int stride_bytes,
    int raw_w,
    int raw_h,
    int xhot,
    int yhot,
    bool force_opaque,
    std::uint32_t serial,
    cursor_shape_t &out
  ) {
    out = cursor_shape_t {};
    out.serial = serial;
    const int w = std::clamp(raw_w, 0, static_cast<int>(cursor_shape_t::max_dim));
    const int h = std::clamp(raw_h, 0, static_cast<int>(cursor_shape_t::max_dim));
    if (w <= 0 || h <= 0 || !src || stride_bytes < w * 4) {
      return;
    }

    out.width = static_cast<std::uint16_t>(w);
    out.height = static_cast<std::uint16_t>(h);
    out.hot_x = static_cast<std::uint16_t>(std::clamp(xhot, 0, w - 1));
    out.hot_y = static_cast<std::uint16_t>(std::clamp(yhot, 0, h - 1));
    out.bgra.resize(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4u);

    bool any_visible = false;
    for (int y = 0; y < h; ++y) {
      const std::uint8_t *src_row = src + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride_bytes);
      std::uint8_t *dst_row = out.bgra.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(w) * 4u;
      for (int x = 0; x < w; ++x) {
        std::uint32_t argb = 0;
        std::memcpy(&argb, src_row + static_cast<std::size_t>(x) * 4u, sizeof(argb));
        unpremultiply_argb32_to_bgra(argb, force_opaque, dst_row + static_cast<std::size_t>(x) * 4u, any_visible);
      }
    }

    out.visible = any_visible;
    if (!any_visible) {
      out.width = 0;
      out.height = 0;
      out.hot_x = 0;
      out.hot_y = 0;
      out.bgra.clear();
    }
  }

  /**
   * @brief Test whether a Win32 color cursor pixel buffer has any non-zero alpha byte in `w x h`.
   *
   * @param src Top-left 32-bpp BGRA pixel buffer (little-endian ARGB words).
   * @param stride_bytes Source row pitch in bytes.
   * @param w Cropped width in pixels.
   * @param h Cropped height in pixels.
   * @return `true` if at least one pixel has alpha != 0.
   */
  inline bool win32_color_cursor_has_alpha(
    const std::uint8_t *src,
    int stride_bytes,
    int w,
    int h
  ) {
    if (!src || w <= 0 || h <= 0 || stride_bytes < w * 4) {
      return false;
    }
    for (int y = 0; y < h; ++y) {
      const std::uint8_t *row = src + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride_bytes);
      for (int x = 0; x < w; ++x) {
        if (row[static_cast<std::size_t>(x) * 4u + 3u] != 0u) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * @brief Convert a Win32 color or masked-color cursor (`hbmColor` + optional 1-bpp AND `hbmMask`)
   *        into a straight-alpha BGRA8 @ref cursor_shape_t.
   *
   * When any pixel in the cropped sprite has non-zero alpha, pixels are treated as premultiplied
   * ARGB32 and converted via @ref cursor_shape_from_argb32. When all alpha bytes are zero (masked
   * color cursor), alpha is derived from @p and_mask (bit 0 = opaque, bit 1 = transparent).
   *
   * @param color_src Top-left 32-bpp BGRA pixel buffer.
   * @param color_stride_bytes Row pitch of @p color_src in bytes.
   * @param and_mask Optional top-down 1-bpp AND mask bytes (MSB = leftmost pixel), or null.
   * @param mask_stride_bytes Row pitch of @p and_mask in bytes.
   * @param raw_w Source width in pixels.
   * @param raw_h Source height in pixels.
   * @param xhot Hotspot X offset in pixels.
   * @param yhot Hotspot Y offset in pixels.
   * @param serial Serial to record on @p out.
   * @param[out] out Populated cursor shape.
   */
  inline void cursor_shape_from_win32_color(
    const std::uint8_t *color_src,
    int color_stride_bytes,
    const std::uint8_t *and_mask,
    int mask_stride_bytes,
    int raw_w,
    int raw_h,
    int xhot,
    int yhot,
    std::uint32_t serial,
    cursor_shape_t &out
  ) {
    out = cursor_shape_t {};
    out.serial = serial;
    const int w = std::clamp(raw_w, 0, static_cast<int>(cursor_shape_t::max_dim));
    const int h = std::clamp(raw_h, 0, static_cast<int>(cursor_shape_t::max_dim));
    if (w <= 0 || h <= 0 || !color_src || color_stride_bytes < w * 4) {
      return;
    }

    if (win32_color_cursor_has_alpha(color_src, color_stride_bytes, w, h)) {
      cursor_shape_from_argb32(color_src, color_stride_bytes, raw_w, raw_h, xhot, yhot, false, serial, out);
      return;
    }

    const int min_mask_stride = (w + 7) / 8;
    if (!and_mask || mask_stride_bytes < min_mask_stride) {
      return;
    }

    out.width = static_cast<std::uint16_t>(w);
    out.height = static_cast<std::uint16_t>(h);
    out.hot_x = static_cast<std::uint16_t>(std::clamp(xhot, 0, w - 1));
    out.hot_y = static_cast<std::uint16_t>(std::clamp(yhot, 0, h - 1));
    out.bgra.resize(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4u);

    bool any_visible = false;
    for (int y = 0; y < h; ++y) {
      const std::uint8_t *src_row = color_src + static_cast<std::size_t>(y) * static_cast<std::size_t>(color_stride_bytes);
      const std::uint8_t *mask_row = and_mask + static_cast<std::size_t>(y) * static_cast<std::size_t>(mask_stride_bytes);
      std::uint8_t *dst_row = out.bgra.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(w) * 4u;
      for (int x = 0; x < w; ++x) {
        const bool masked_out = ((mask_row[x >> 3] >> (7 - (x & 7))) & 1u) != 0u;
        std::uint8_t *dst_px = dst_row + static_cast<std::size_t>(x) * 4u;
        if (masked_out) {
          dst_px[0] = 0u;
          dst_px[1] = 0u;
          dst_px[2] = 0u;
          dst_px[3] = 0u;
        } else {
          const std::uint8_t *src_px = src_row + static_cast<std::size_t>(x) * 4u;
          dst_px[0] = src_px[0];
          dst_px[1] = src_px[1];
          dst_px[2] = src_px[2];
          dst_px[3] = 0xFFu;
          any_visible = true;
        }
      }
    }

    out.visible = any_visible;
    if (!any_visible) {
      out.width = 0;
      out.height = 0;
      out.hot_x = 0;
      out.hot_y = 0;
      out.bgra.clear();
    }
  }

  /**
   * @brief Convert a Win32 monochrome AND/XOR cursor mask pair into a straight-alpha BGRA8 @ref cursor_shape_t.
   *
   * Mask bit combinations:
   * - `(AND=0, XOR=0)` -> opaque black `(0, 0, 0, 255)`
   * - `(AND=0, XOR=1)` -> opaque white `(255, 255, 255, 255)`
   * - `(AND=1, XOR=0)` -> transparent `(0, 0, 0, 0)`
   * - `(AND=1, XOR=1)` -> screen invert fallback, rendered as opaque neutral gray `(128, 128, 128, 255)`
   *
   * @param and_mask Top-down 1-bpp AND mask bytes (MSB = leftmost pixel).
   * @param xor_mask Top-down 1-bpp XOR mask bytes (MSB = leftmost pixel).
   * @param mask_stride_bytes Row pitch of both masks in bytes.
   * @param raw_w Source width in pixels.
   * @param raw_h Source height in pixels.
   * @param xhot Hotspot X offset in pixels.
   * @param yhot Hotspot Y offset in pixels.
   * @param serial Serial to record on @p out.
   * @param[out] out Populated cursor shape.
   */
  inline void cursor_shape_from_win32_monochrome(
    const std::uint8_t *and_mask,
    const std::uint8_t *xor_mask,
    int mask_stride_bytes,
    int raw_w,
    int raw_h,
    int xhot,
    int yhot,
    std::uint32_t serial,
    cursor_shape_t &out
  ) {
    out = cursor_shape_t {};
    out.serial = serial;
    const int w = std::clamp(raw_w, 0, static_cast<int>(cursor_shape_t::max_dim));
    const int h = std::clamp(raw_h, 0, static_cast<int>(cursor_shape_t::max_dim));
    const int min_mask_stride = (w + 7) / 8;
    if (w <= 0 || h <= 0 || !and_mask || !xor_mask || mask_stride_bytes < min_mask_stride) {
      return;
    }

    out.width = static_cast<std::uint16_t>(w);
    out.height = static_cast<std::uint16_t>(h);
    out.hot_x = static_cast<std::uint16_t>(std::clamp(xhot, 0, w - 1));
    out.hot_y = static_cast<std::uint16_t>(std::clamp(yhot, 0, h - 1));
    out.bgra.resize(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4u);

    bool any_visible = false;
    for (int y = 0; y < h; ++y) {
      const std::uint8_t *and_row = and_mask + static_cast<std::size_t>(y) * static_cast<std::size_t>(mask_stride_bytes);
      const std::uint8_t *xor_row = xor_mask + static_cast<std::size_t>(y) * static_cast<std::size_t>(mask_stride_bytes);
      std::uint8_t *dst_row = out.bgra.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(w) * 4u;
      for (int x = 0; x < w; ++x) {
        const std::uint8_t bit = static_cast<std::uint8_t>(1u << (7 - (x & 7)));
        const bool and_bit = (and_row[x >> 3] & bit) != 0u;
        const bool xor_bit = (xor_row[x >> 3] & bit) != 0u;
        std::uint8_t *dst_px = dst_row + static_cast<std::size_t>(x) * 4u;
        if (!and_bit && !xor_bit) {
          dst_px[0] = 0u;
          dst_px[1] = 0u;
          dst_px[2] = 0u;
          dst_px[3] = 0xFFu;
          any_visible = true;
        } else if (!and_bit && xor_bit) {
          dst_px[0] = 0xFFu;
          dst_px[1] = 0xFFu;
          dst_px[2] = 0xFFu;
          dst_px[3] = 0xFFu;
          any_visible = true;
        } else if (and_bit && !xor_bit) {
          dst_px[0] = 0u;
          dst_px[1] = 0u;
          dst_px[2] = 0u;
          dst_px[3] = 0u;
        } else {
          dst_px[0] = 0x80u;
          dst_px[1] = 0x80u;
          dst_px[2] = 0x80u;
          dst_px[3] = 0xFFu;
          any_visible = true;
        }
      }
    }

    out.visible = any_visible;
    if (!any_visible) {
      out.width = 0;
      out.height = 0;
      out.hot_x = 0;
      out.hot_y = 0;
      out.bgra.clear();
    }
  }

  /**
   * @brief Tracks cursor shape updates and bumps the serial only when pixels, size, or hotspot change.
   */
  class cursor_shape_tracker_t {
  public:
    /**
     * @brief Record a newly captured shape, bumping the serial only on actual content/size/hotspot changes.
     *
     * @param candidate Newly converted cursor shape (its incoming serial is ignored).
     * @return True when the stored shape or serial changed.
     */
    bool update(cursor_shape_t candidate) {
      const std::uint64_t hash = hash_shape(candidate);
      if (has_shape_ && hash == last_hash_ && shapes_match(candidate, last_)) {
        return false;
      }
      if (++next_serial_ == 0u) {
        ++next_serial_;
      }
      candidate.serial = next_serial_;
      last_ = std::move(candidate);
      last_hash_ = hash;
      has_shape_ = true;
      return true;
    }

    /**
     * @brief Reset tracked shape state while keeping serial progression monotonic.
     */
    void reset() {
      has_shape_ = false;
      last_ = cursor_shape_t {};
      last_hash_ = 0;
    }

    /**
     * @brief Copy the latest tracked shape into @p out, applying @p entered visibility gating.
     *
     * @param entered Whether the pointer is currently inside the captured area.
     * @param[out] out Populated with the current cursor shape.
     * @return True when a shape has been captured, false if none is available yet.
     */
    bool read(bool entered, cursor_shape_t &out) const {
      if (!has_shape_) {
        return false;
      }
      out = last_;
      out.visible = entered && last_.visible;
      return true;
    }

    [[nodiscard]] bool has_shape() const {
      return has_shape_;
    }

    [[nodiscard]] std::uint32_t current_serial() const {
      return last_.serial;
    }

  private:
    static std::uint64_t hash_shape(const cursor_shape_t &s) {
      std::uint64_t h = 14695981039346656037ull;
      const auto mix = [&h](std::uint64_t v) {
        h ^= v;
        h *= 1099511628211ull;
      };
      mix(s.visible ? 1ull : 0ull);
      mix(s.width);
      mix(s.height);
      mix(s.hot_x);
      mix(s.hot_y);
      mix(s.bgra.size());
      for (const std::uint8_t b : s.bgra) {
        mix(b);
      }
      return h;
    }

    static bool shapes_match(const cursor_shape_t &a, const cursor_shape_t &b) {
      return a.visible == b.visible &&
             a.width == b.width &&
             a.height == b.height &&
             a.hot_x == b.hot_x &&
             a.hot_y == b.hot_y &&
             a.bgra == b.bgra;
    }

    bool has_shape_ {false};  ///< True once at least one shape has been recorded.
    std::uint32_t next_serial_ {0};  ///< Monotonic serial assigned on content changes.
    std::uint64_t last_hash_ {0};  ///< FNV-1a hash of `last_` for fast unchanged checks.
    cursor_shape_t last_ {};  ///< Latest captured cursor shape.
  };

  /**
   * @brief Platform reader for polling the active cursor shape without screen blending.
   */
  class cursor_shape_source_t {
  public:
    virtual ~cursor_shape_source_t() = default;

    /**
     * @brief Query the current host cursor shape into `out`.
     * @param out Populated with current visibility, serial, dimensions, hotspot, and BGRA8 pixels.
     * @return `true` when the cursor shape was read successfully.
     */
    virtual bool poll(cursor_shape_t &out) = 0;
  };

  /**
   * @brief Host and virtual audio sink names for audio routing.
   */
  struct sink_t {
    // Play on host PC
    std::string host;  ///< Host playback sink name.

    // On macOS and Windows, it is not possible to create a virtual sink
    // Therefore, it is optional
    /**
     * @brief Optional virtual sink names for each supported channel layout.
     */
    struct null_t {
      std::string stereo;  ///< Virtual sink name for stereo audio.
      std::string surround51;  ///< Virtual sink name for 5.1 surround audio.
      std::string surround71;  ///< Virtual sink name for 7.1 surround audio.
    };

    std::optional<null_t> null;  ///< Optional virtual sink names for monitor capture.
  };

  /**
   * @brief Base interface for hardware or software frame conversion.
   */
  struct encode_device_t {
    virtual ~encode_device_t() = default;

    /**
     * @brief Convert a captured image into the encoder input representation.
     *
     * @param img Image or frame object to read from or populate.
     * @return Conversion status.
     */
    virtual int convert(platf::img_t &img) = 0;

    video::sunshine_colorspace_t colorspace;  ///< Colorspace metadata expected by the encoder.
    int packed_ycocgr_mode {0};  ///< Packed YCoCg-R mode (0 = off, 1 = Layout A1).
    int packed_logical_width {0};  ///< Logical desktop width in pixels for packed YCoCg-R mode.
    int packed_logical_height {0};  ///< Logical desktop height in pixels for packed YCoCg-R mode.
  };

  /**
   * @brief AVCodec-backed encode device and frame state.
   */
  struct avcodec_encode_device_t: encode_device_t {
    bool hardware = false;  ///< Whether this device supplies hardware frames instead of software conversion.
    /**
     * @brief Callback signature for backend-specific FFmpeg hardware device initialization.
     */
    using init_hw_device_fn_t = int (*)(avcodec_encode_device_t *encode_device, AVBufferRef **hw_device_buf);
    init_hw_device_fn_t init_hw_device = nullptr;  ///< Optional backend-specific hardware device initializer.
#ifdef _WIN32
    ID3D11Device *d3d11_device = nullptr;  ///< Native D3D11 device borrowed while the encode device is alive.
#endif
    AVFrame *frame {};  ///< FFmpeg frame currently owned by the encode device.

    /**
     * @brief Convert a captured image into the encoder input representation.
     *
     * @param img Image or frame object to read from or populate.
     * @return Conversion status.
     */
    int convert(platf::img_t &img) override {
      return -1;
    }

    /**
     * @brief Apply the configured colorspace metadata to the active frame.
     */
    virtual void apply_colorspace() {
      // Backends without additional colorspace state need no update here.
    }

    /**
     * @brief Set the frame to be encoded.
     * @note Implementations must take ownership of 'new_frame'.
     *
     * @param new_frame Video or graphics frame being processed.
     * @param hw_frames_ctx FFmpeg hardware frames context associated with the frame.
     * @return Status from updating frame.
     */
    virtual int set_frame(AVFrame *new_frame, AVBufferRef *hw_frames_ctx) {
      BOOST_LOG(error) << "Illegal call to hwdevice_t::set_frame(). Did you forget to override it?";
      return -1;
    };

    /**
     * @brief Initialize the hwframes context.
     * @note Implementations may set parameters during initialization of the hwframes context.
     *
     * @param frames FFmpeg hardware frames context to initialize.
     */
    virtual void init_hwframes(AVHWFramesContext *frames) {
      // The base implementation leaves FFmpeg's hardware-frame parameters unchanged.
    };

    /**
     * @brief Allow platform-specific code to adjust codec options.
     * @note Implementations may set or modify codec options prior to codec initialization.
     *
     * @param ctx Native context object used by the operation or callback.
     * @param options Request options or socket options to apply.
     */
    virtual void init_codec_options(AVCodecContext *ctx, AVDictionary **options) {
      // The base implementation requires no platform-specific codec options.
    };

    /**
     * @brief Prepare to derive a context.
     * @note Implementations may make modifications required before context derivation
     *
     * @param hw_device_type FFmpeg hardware device type requested for context derivation.
     * @return 0 when context derivation may continue; nonzero to abort.
     */
    virtual int prepare_to_derive_context(int hw_device_type) {
      return 0;
    };
  };

  /**
   * @brief NVENC-backed encode device state.
   */
  struct nvenc_encode_device_t: encode_device_t {
    /**
     * @brief Initialize the platform encoder for the client stream configuration.
     *
     * @param client_config Client stream configuration negotiated for this session.
     * @param colorspace Colorimetry information used for conversion or encoding.
     * @return True when the backend successfully completes the requested action.
     */
    virtual bool init_encoder(const video::config_t &client_config, const video::sunshine_colorspace_t &colorspace) = 0;

    nvenc::nvenc_encoder *nvenc = nullptr;  ///< NVENC encoder instance owned by the encode device.
  };

  /**
   * @brief A single encoded frame produced by a native VideoToolbox encoder.
   */
  struct vt_encoded_frame {
    std::vector<uint8_t> data;  ///< Annex-B elementary stream for exactly one frame.
    uint64_t frame_index = 0;  ///< Frame index the data corresponds to.
    bool idr = false;  ///< Whether the frame is an IDR frame.
  };

  /**
   * @brief Receives one encoded frame from a native VideoToolbox encoder.
   *
   * Called on a VideoToolbox thread, once for each frame that encodes successfully, in submission order.
   */
  using vt_frame_sink_t = std::function<void(vt_encoded_frame &&frame)>;

  /**
   * @brief Native VideoToolbox-backed encode device state.
   */
  struct vt_encode_device_t: encode_device_t {
    /**
     * @brief Supply display HDR10 static metadata before initializing the encoder.
     *
     * @param metadata Static HDR10 display and light-level metadata.
     */
    virtual void set_hdr_metadata([[maybe_unused]] const SS_HDR_METADATA &metadata) {
      // Default no-op for VideoToolbox backends that do not consume static HDR10 metadata.
    }

    /**
     * @brief Initialize the platform encoder for the client stream configuration.
     *
     * @param client_config Client stream configuration negotiated for this session.
     * @param colorspace Colorimetry information used for conversion or encoding.
     * @return True when the backend successfully completes the requested action.
     */
    virtual bool init_encoder(const video::config_t &client_config, const video::sunshine_colorspace_t &colorspace) = 0;

    /**
     * @brief Submit the frame most recently supplied via convert() for encoding.
     *
     * Returns once the frame is submitted, blocking only while the encoder already holds as many
     * frames as it keeps in flight, or until the first frame of a session is encoded. The encoded
     * frame is handed to the sink later. After a failure no further frames reach any sink, so the
     * caller must tear down and recreate the device.
     *
     * @param frame_index Frame index to associate with the encoded output.
     * @param force_idr Whether the frame must be encoded as an IDR frame.
     * @param sink Receives the encoded frame.
     * @return False when this or an earlier frame failed to encode.
     */
    virtual bool encode_frame(uint64_t frame_index, bool force_idr, vt_frame_sink_t sink) = 0;
  };

  /**
   * @brief Enumerates supported capture options.
   */
  enum class capture_e : int {
    ok,  ///< Success
    reinit,  ///< Need to reinitialize
    timeout,  ///< Timeout
    interrupted,  ///< Capture was interrupted
    capture_error  ///< Capture failed.
  };

  /**
   * @brief Abstract display capture backend used by the streaming pipeline.
   */
  class display_t {
  public:
    /**
     * @brief Callback for when a new image is ready.
     * When display has a new image ready or a timeout occurs, this callback will be called with the image.
     * If a frame was captured, frame_captured will be true. If a timeout occurred, it will be false.
     * @retval true On success
     * @retval false On break request
     */
    using push_captured_image_cb_t = std::function<bool(std::shared_ptr<img_t> &&img, bool frame_captured)>;

    /**
     * @brief Get free image from pool.
     * Calls must be synchronized.
     * Blocks until there is free image in the pool or capture is interrupted.
     * @retval true On success, img_out contains free image
     * @retval false When capture has been interrupted, img_out contains nullptr
     */
    using pull_free_image_cb_t = std::function<bool(std::shared_ptr<img_t> &img_out)>;

    display_t() noexcept = default;

    /**
     * @brief Capture a frame.
     * @param push_captured_image_cb The callback that is called with captured image,
     * must be called from the same thread as capture()
     * @param pull_free_image_cb Capture backends call this callback to get empty image from the pool.
     * If backend uses multiple threads, calls to this callback must be synchronized.
     * Calls to this callback and push_captured_image_cb must be synchronized as well.
     * @param cursor A pointer to the shared atomic flag that indicates whether the cursor should be captured as well.
     * @retval capture_e::ok When stopping
     * @retval capture_e::capture_error On error
     * @retval capture_e::reinit When need of reinitialization
     */
    virtual capture_e capture(const push_captured_image_cb_t &push_captured_image_cb, const pull_free_image_cb_t &pull_free_image_cb, const std::atomic<bool> *cursor) = 0;

    /**
     * @brief Allocate an image buffer compatible with this display backend.
     *
     * @return Allocated img object, or null when unavailable.
     */
    virtual std::shared_ptr<img_t> alloc_img() = 0;

    /**
     * @brief Populate a fallback image when real capture data is unavailable.
     *
     * @param img Image or frame object to read from or populate.
     * @return Capture status reported to the streaming pipeline.
     */
    virtual int dummy_img(img_t *img) = 0;

    /**
     * @brief Create AVCodec encode device.
     *
     * @param pix_fmt Sunshine pixel format to convert or allocate for.
     * @return Constructed AVCodec encode device object.
     */
    virtual std::unique_ptr<avcodec_encode_device_t> make_avcodec_encode_device(pix_fmt_e pix_fmt) {
      return nullptr;
    }

    /**
     * @brief Create NVENC encode device.
     *
     * @param pix_fmt Sunshine pixel format to convert or allocate for.
     * @return Constructed NVENC encode device object.
     */
    virtual std::unique_ptr<nvenc_encode_device_t> make_nvenc_encode_device(pix_fmt_e pix_fmt) {
      return nullptr;
    }

    /**
     * @brief Create a native VideoToolbox encode device.
     *
     * @param pix_fmt Sunshine pixel format to convert or allocate for.
     * @return Constructed VideoToolbox encode device object.
     */
    virtual std::unique_ptr<vt_encode_device_t> make_vt_encode_device(pix_fmt_e pix_fmt) {
      return nullptr;
    }

    /**
     * @brief Report whether the active display mode is HDR.
     *
     * @return True when the active display mode is HDR.
     */
    virtual bool is_hdr() {
      return false;
    }

    /**
     * @brief Read HDR metadata for the active display mode.
     *
     * @param metadata Output structure populated with HDR metadata.
     * @return True when HDR metadata was written to `metadata`.
     */
    virtual bool get_hdr_metadata(SS_HDR_METADATA &metadata) {
      std::memset(&metadata, 0, sizeof(metadata));
      return false;
    }

    /**
     * @brief Check that a given codec is supported by the display device.
     * @param name The FFmpeg codec name (or similar for non-FFmpeg codecs).
     * @param config The codec configuration.
     * @return `true` if supported, `false` otherwise.
     */
    virtual bool is_codec_supported(std::string_view name, const ::video::config_t &config) {
      return true;
    }

    virtual ~display_t() = default;

    // Offsets for when streaming a specific monitor. By default, they are 0.
    std::string output_name;  ///< Native connector name of the captured display for absolute input assignment.
    int offset_x {0};  ///< Horizontal capture offset in physical pixels.
    int offset_y {0};  ///< Vertical capture offset in physical pixels.
    int env_offset_x {0};  ///< Horizontal origin of the full capture environment in native desktop coordinates.
    int env_offset_y {0};  ///< Vertical origin of the full capture environment in native desktop coordinates.
    int env_width {0};  ///< Width of the full capture environment in physical pixels.
    int env_height {0};  ///< Height of the full capture environment in physical pixels.
    int env_logical_width {0};  ///< Width of the full capture environment after display scaling.
    int env_logical_height {0};  ///< Height of the full capture environment after display scaling.
    int width {0};  ///< Width of the captured display in physical pixels.
    int height {0};  ///< Height of the captured display in physical pixels.
    int logical_width {0};  ///< Width of the captured display after display scaling.
    int logical_height {0};  ///< Height of the captured display after display scaling.
    int transform {0};  ///< Wayland output transform (rotation) of the captured display.

  protected:
    // collect capture timing data (at loglevel debug)
    logging::time_delta_periodic_logger sleep_overshoot_logger = {debug, "Frame capture sleep overshoot"};  ///< Periodic logger for capture sleep overshoot measurements.
  };

  /**
   * @brief Audio capture source used by the streaming pipeline.
   */
  class mic_t {
  public:
    /**
     * @brief Deliver a captured audio sample to Sunshine's audio pipeline.
     *
     * @param frame_buffer Destination for captured floating-point PCM samples.
     * @return Capture status reported to the streaming pipeline.
     */
    virtual capture_e sample(std::vector<float> &frame_buffer) = 0;

    virtual ~mic_t() = default;
  };

  /**
   * @brief Platform audio controller that manages sinks and microphone capture.
   */
  class audio_control_t {
  public:
    /**
     * @brief Update the sink value on the backend.
     *
     * @param sink Audio sink name to route or capture.
     * @return Status from updating sink.
     */
    virtual int set_sink(const std::string &sink) = 0;

    /**
     * @brief Create a microphone capture stream for the requested layout.
     *
     * @param mapping Opus channel mapping table for the requested layout.
     * @param channels Number of audio channels in the stream.
     * @param sample_rate Audio sample rate in hertz.
     * @param frame_size Number of samples captured per audio frame.
     * @param continuous Whether silent audio should continue to be emitted.
     * @param host_audio_enabled Whether host playback should remain enabled during capture.
     * @return Microphone capture object for the requested audio layout.
     */
    virtual std::unique_ptr<mic_t> microphone(const std::uint8_t *mapping, int channels, std::uint32_t sample_rate, std::uint32_t frame_size, bool continuous, [[maybe_unused]] bool host_audio_enabled) = 0;

    /**
     * @brief Check if the audio sink is available in the system.
     * @param sink Sink to be checked.
     * @returns True if available, false otherwise.
     */
    virtual bool is_sink_available(const std::string &sink) = 0;

    /**
     * @brief Query host and virtual sink names available to Sunshine.
     *
     * @return Host and virtual sink names when the backend can report them.
     */
    virtual std::optional<sink_t> sink_info() = 0;

    /**
     * @brief Destroy the audio control.
     */
    virtual ~audio_control_t() = default;
  };

  /**
   * @brief Platform-specific input backend context.
   */
  struct input_raw_t;

  /**
   * @brief Release a platform input backend created by input().
   *
   * @param input Platform input backend to release.
   */
  void freeInput(input_raw_t *input);

  /**
   * @brief Owning pointer for a platform input backend.
   */
  using input_t = util::safe_ptr<input_raw_t, &freeInput>;

  std::filesystem::path appdata();

  std::filesystem::path get_xdg_restore_token_path();  ///< XDG restore token path.

  /**
   * @brief Return the hardware MAC address associated with a network address.
   *
   * @param address Network address being parsed or filtered.
   * @return Hardware MAC address string, or an empty string when it cannot be resolved.
   */
  std::string get_mac_address(const std::string_view &address);

  /**
   * @brief Convert a socket address to a printable IP address.
   *
   * @param ip_addr Socket address to format.
   * @return Printable address, or an empty string for an unsupported address family.
   */
  std::string from_sockaddr(const sockaddr *const);
  /**
   * @brief Convert a socket address to a port and printable IP address.
   *
   * @param ip_addr Socket address to format.
   * @return Port in network byte order and printable address, or zero and an empty string for an unsupported family.
   */
  std::pair<std::uint16_t, std::string> from_sockaddr_ex(const sockaddr *const);

  /**
   * @brief Create the platform audio controller.
   *
   * @return Platform audio controller, or nullptr when audio control is unavailable.
   */
  std::unique_ptr<audio_control_t> audio_control();

  /**
   * @brief Get the display_t instance for the given hwdevice_type.
   * If display_name is empty, use the first monitor that's compatible you can find
   * If you require to use this parameter in a separate thread, make a copy of it.
   * @param display_name The name of the monitor that SHOULD be displayed
   * @param config Stream configuration
   * @return The display_t instance based on hwdevice_type.
   */
  std::shared_ptr<display_t> display(mem_type_e hwdevice_type, const std::string &display_name, const video::config_t &config);

  /**
   * @brief Create a lightweight platform cursor-shape reader for client-side cursor rendering.
   *
   * @return Cursor shape source, or `nullptr` if unavailable on the active display backend.
   */
  std::unique_ptr<cursor_shape_source_t> make_cursor_shape_source();

  // A list of names of displays accepted as display_name with the mem_type_e
  /**
   * @brief List display names accepted by the selected capture backend.
   *
   * @param hwdevice_type Hardware device type requested for capture or encode.
   * @return Display names accepted by the selected capture backend.
   */
  std::vector<std::string> display_names(mem_type_e hwdevice_type);

  /**
   * @brief Check if GPUs/drivers have changed since the last call to this function.
   * @return `true` if a change has occurred or if it is unknown whether a change occurred.
   */
  bool needs_encoder_reenumeration();

  /**
   * @brief Launch a configured preparation or application command.
   *
   * @param elevated Whether the command should run with elevated privileges.
   * @param interactive Whether the command should run in an interactive session.
   * @param cmd Command line to execute or inspect.
   * @param working_dir Working directory for the child process.
   * @param env Environment variables for the child process.
   * @param file Optional stdio file handle connected to the child process.
   * @param ec Error code returned by the asynchronous operation.
   * @param group Process group used when launching the command.
   * @return Child process handle for the launched command.
   */
  boost::process::v1::child run_command(bool elevated, bool interactive, const std::string &cmd, boost::filesystem::path &working_dir, const boost::process::v1::environment &env, FILE *file, std::error_code &ec, boost::process::v1::group *group);

  /**
   * @brief Enumerates supported thread priority options.
   */
  enum class thread_priority_e : int {
    low,  ///< Low priority
    normal,  ///< Normal priority
    high,  ///< High priority
    critical  ///< Critical priority
  };
  /**
   * @brief Apply the requested scheduling priority to the current thread.
   *
   * @param priority Thread priority requested from the platform backend.
   */
  void adjust_thread_priority(thread_priority_e priority);

  /**
   * @brief Name the current thread for use with development tools.
   * @note On Linux this will be truncated after 15 characters.
   *
   * @param name Human-readable name to assign.
   */
  void set_thread_name(std::string_view name);

  void enable_mouse_keys();

  // Allow OS-specific actions to be taken to prepare for streaming
  void streaming_will_start();
  void streaming_will_stop();

  void restart();

  /**
   * @brief Platform buffer pointer and size for batched socket sends.
   */
  struct buffer_descriptor_t {
    const char *buffer;  ///< Pointer to the payload buffer.
    size_t size;  ///< Size of the buffer in bytes.

    // Constructors required for emplace_back() prior to C++20
    /**
     * @brief Describe a contiguous byte buffer for batched socket sending.
     *
     * @param buffer Serialized byte buffer to read from or write to.
     * @param size Number of bytes or elements requested.
     */
    buffer_descriptor_t(const char *buffer, size_t size):
        buffer(buffer),
        size(size) {
    }

    buffer_descriptor_t():
        buffer(nullptr),
        size(0) {
    }
  };

  /**
   * @brief Buffers and native metadata for one batched send operation.
   */
  struct batched_send_info_t {
    // Optional headers to be prepended to each packet
    const char *headers;  ///< Optional header bytes prepended to each payload.
    size_t header_size;  ///< Header size in bytes.

    // One or more data buffers to use for the payloads
    //
    // NB: Data buffers must be aligned to payload size!
    std::vector<buffer_descriptor_t> &payload_buffers;  ///< Payload buffers containing one or more packet blocks.
    size_t payload_size;  ///< Payload size in bytes for each packet block.

    // The offset (in header+payload message blocks) in the header and payload
    // buffers to begin sending messages from
    size_t block_offset;  ///< First packet block index to send.

    // The number of header+payload message blocks to send
    size_t block_count;  ///< Number of packet blocks to send.

    std::uintptr_t native_socket;  ///< Platform socket handle used for the send operation.
    boost::asio::ip::address &target_address;  ///< Destination IP address for outgoing packets.
    uint16_t target_port;  ///< Destination UDP port for outgoing packets.
    boost::asio::ip::address &source_address;  ///< Local source IP address for outgoing packets.

    /**
     * @brief Locate a payload region without changing the batch descriptor or its buffers.
     * @param offset The offset in the total payload data (bytes).
     * @return Buffer descriptor describing the region at the given offset.
     */
    buffer_descriptor_t buffer_for_payload_offset(ptrdiff_t offset) const {
      for (const auto &desc : payload_buffers) {
        if (offset < desc.size) {
          return {
            desc.buffer + offset,
            desc.size - offset,
          };
        } else {
          offset -= desc.size;
        }
      }
      return {};
    }
  };

  /**
   * @brief Send fixed-size UDP payload blocks without modifying the batch descriptor.
   *
   * @param send_info Socket addresses, buffers, and sizes for the send operation.
   * @return True when all requested packet blocks are submitted to the socket.
   */
  bool send_batch(const batched_send_info_t &send_info);

  /**
   * @brief Destination address and payload data for one UDP send.
   */
  struct send_info_t {
    const char *header;  ///< Optional header bytes prepended to the payload.
    size_t header_size;  ///< Header size in bytes.
    const char *payload;  ///< Payload bytes to send after the header.
    size_t payload_size;  ///< Payload size in bytes for each packet block.

    std::uintptr_t native_socket;  ///< Platform socket handle used for the send operation.
    boost::asio::ip::address &target_address;  ///< Destination IP address for outgoing packets.
    uint16_t target_port;  ///< Destination UDP port for outgoing packets.
    boost::asio::ip::address &source_address;  ///< Local source IP address for outgoing packets.
  };

  /**
   * @brief Send the serialized response over the active socket.
   *
   * @param send_info Socket addresses, buffers, and sizes for the send operation.
   * @return True when the packet is submitted to the socket.
   */
  bool send(send_info_t &send_info);

  /**
   * @brief Identifies traffic classes used for socket QoS tagging.
   */
  enum class qos_data_type_e : int {
    audio,  ///< Audio
    video  ///< Video
  };

  /**
   * @brief Enable QoS on the given socket for traffic to the specified destination.
   * @param native_socket The native socket handle.
   * @param address The destination address for traffic sent on this socket.
   * @param port The destination port for traffic sent on this socket.
   * @param data_type The type of traffic sent on this socket.
   * @param dscp_tagging Specifies whether to enable DSCP tagging on outgoing traffic.
   *
   * @return Cleanup handle that restores or releases QoS state when destroyed.
   */
  std::unique_ptr<deinit_t> enable_socket_qos(uintptr_t native_socket, boost::asio::ip::address &address, uint16_t port, qos_data_type_e data_type, bool dscp_tagging);

  /**
   * @brief Open a url in the default web browser.
   * @param url The url to open.
   */
  void open_url(const std::string &url);

  /**
   * @brief Attempt to gracefully terminate a process group.
   * @param native_handle The native handle of the process group.
   * @return `true` if termination was successfully requested.
   */
  bool request_process_group_exit(std::uintptr_t native_handle);

  /**
   * @brief Check if a process group still has running children.
   * @param native_handle The native handle of the process group.
   * @return `true` if processes are still running.
   */
  bool process_group_running(std::uintptr_t native_handle);

  /**
   * @brief Create the platform input backend for a stream.
   *
   * @return Platform-specific input backend for the active stream.
   */
  input_t input();
  /**
   * @brief Get the current mouse position for platform input tests.
   *
   * @param input The input_t instance to use.
   * @return Screen coordinates of the mouse, or `std::nullopt` when the platform cannot observe the cursor.
   *
   * @note This helper exists only so tests can observe virtual mouse movement. Production input paths should submit
   * mouse events through `move_mouse()` or `abs_mouse()` instead of reading the host cursor location.
   *
   * @examples
   * if (auto location = get_mouse_loc(input)) {
   *   auto [x, y] = *location;
   * }
   * @examples_end
   */
  std::optional<util::point_t> get_mouse_loc(input_t &input);
  /**
   * @brief Move mouse using the backend coordinate system.
   *
   * @param input Platform input backend that receives the event.
   * @param deltaX Delta x.
   * @param deltaY Delta y.
   */
  void move_mouse(input_t &input, int deltaX, int deltaY);
  /**
   * @brief Retarget the virtual mouse and move it relatively.
   *
   * @param input Platform input backend that receives the event.
   * @param touch_port Desktop and streamed-display bounds for the pointer.
   * @param deltaX Delta x.
   * @param deltaY Delta y.
   */
  void move_mouse(input_t &input, const touch_port_t &touch_port, int deltaX, int deltaY);
  /**
   * @brief Move the pointer to an absolute client-provided touch coordinate.
   *
   * @param input Platform input backend that receives the event.
   * @param touch_port Touch coordinate bounds used for scaling.
   * @param x Horizontal absolute coordinate from the client.
   * @param y Vertical absolute coordinate from the client.
   */
  void abs_mouse(input_t &input, const touch_port_t &touch_port, float x, float y);
  /**
   * @brief Press or release a virtual mouse button.
   *
   * @param input Platform input backend that receives the event.
   * @param button Mouse button identifier to press or release.
   * @param release Whether the key or button event is a release.
   */
  void button_mouse(input_t &input, int button, bool release);
  /**
   * @brief Apply a vertical scroll event to the virtual mouse.
   *
   * @param input Platform input backend that receives the event.
   * @param distance High-resolution scroll distance reported by the client.
   */
  void scroll(input_t &input, int distance);
  /**
   * @brief Apply a horizontal scroll event to the virtual mouse.
   *
   * @param input Platform input backend that receives the event.
   * @param distance High-resolution scroll distance reported by the client.
   */
  void hscroll(input_t &input, int distance);
  /**
   * @brief Press or release a virtual keyboard key.
   *
   * @param input Platform input backend that receives the event.
   * @param modcode Portable key code to update.
   * @param release Whether the key or button event is a release.
   * @param flags Bit flags that modify the requested operation.
   * @param extended Whether the client positively identified an extended key.
   */
  void keyboard_update(input_t &input, uint16_t modcode, bool release, uint8_t flags, bool extended = false);
  void gamepad_update(input_t &input, int nr, const gamepad_state_t &gamepad_state);
  /**
   * @brief Submit UTF-8 text input to the keyboard backend.
   *
   * @param input Platform input backend that receives the event.
   * @param utf8 UTF-8 text submitted by the client.
   * @param size Number of bytes or elements requested.
   */
  void unicode(input_t &input, const char *utf8, int size);

  /**
   * @brief Per-client input context allocated by a platform backend.
   */
  using client_input_t = deinit_t;

  /**
   * @brief Allocate a context to store per-client input data.
   * @param input The global input context.
   * @return A unique pointer to a per-client input data context.
   */
  std::unique_ptr<client_input_t> allocate_client_input_context(input_t &input);

  /**
   * @brief Send a touch event to the OS.
   * @param input The client-specific input context.
   * @param touch_port The current viewport for translating to screen coordinates.
   * @param touch The touch event.
   */
  void touch_update(client_input_t *input, const touch_port_t &touch_port, const touch_input_t &touch);

  /**
   * @brief Send a pen event to the OS.
   * @param input The client-specific input context.
   * @param touch_port The current viewport for translating to screen coordinates.
   * @param pen The pen event.
   */
  void pen_update(client_input_t *input, const touch_port_t &touch_port, const pen_input_t &pen);

  /**
   * @brief Send a gamepad touch event to the OS.
   * @param input The global input context.
   * @param touch The touch event.
   */
  void gamepad_touch(input_t &input, const gamepad_touch_t &touch);

  /**
   * @brief Send a gamepad motion event to the OS.
   * @param input The global input context.
   * @param motion The motion event.
   */
  void gamepad_motion(input_t &input, const gamepad_motion_t &motion);

  /**
   * @brief Send a gamepad battery event to the OS.
   * @param input The global input context.
   * @param battery The battery event.
   */
  void gamepad_battery(input_t &input, const gamepad_battery_t &battery);

  /**
   * @brief Create a new virtual gamepad.
   * @param input The global input context.
   * @param id The gamepad ID.
   * @param metadata Controller metadata from client (empty if none provided).
   * @param feedback_queue The queue for posting messages back to the client.
   * @return 0 on success.
   */
  int alloc_gamepad(input_t &input, const gamepad_id_t &id, const gamepad_arrival_t &metadata, feedback_queue_t feedback_queue);
  /**
   * @brief Rebind an existing virtual gamepad to a resumed client session.
   *
   * @param input Platform input backend that owns the virtual gamepad.
   * @param id Global and client-relative identifiers for the resumed controller.
   * @param feedback_queue Queue used to return gamepad feedback to the resumed client.
   * @return 0 when the gamepad exists and was rebound; otherwise -1.
   */
  int rebind_gamepad(input_t &input, const gamepad_id_t &id, feedback_queue_t feedback_queue);
  /**
   * @brief Release gamepad resources.
   *
   * @param input Platform input backend that receives the event.
   * @param nr Controller index assigned by the client.
   */
  void free_gamepad(input_t &input, int nr);

  /**
   * @brief Get the supported platform capabilities to advertise to the client.
   * @return Capability flags.
   */
  platform_caps::caps_t get_capabilities();

  constexpr auto SERVICE_NAME = "Sunshine";  ///< mDNS service instance name advertised for GameStream discovery.
  constexpr auto SERVICE_TYPE = "_nvstream._tcp";  ///< mDNS service type advertised for GameStream discovery.

  namespace publish {
    [[nodiscard]] std::unique_ptr<deinit_t> start();
  }

  /**
   * @brief Initialize the platform-specific high precision timer.
   *
   * @return Cleanup handle for initialized platform resources, or null if none are needed.
   */
  [[nodiscard]] std::unique_ptr<deinit_t> init();

  /**
   * @brief Returns the current computer name in UTF-8.
   * @return Computer name or a placeholder upon failure.
   */
  std::string get_host_name();

  /**
   * @brief Hardware render adapter metadata advertised to paired clients.
   */
  struct render_adapter_t {
    std::string id;  ///< Canonical device path (e.g. /dev/dri/by-path/pci-...-render).
    std::string name;  ///< Human-readable GPU name with PCI slot.
    std::string vendor;  ///< Short vendor label or PCI vendor hex ID.
    bool is_default;  ///< True when matching the host default encoder render device.
    std::string pci_slot {};  ///< Canonical PCI bus ID (e.g. "0000:02:00.0") when available.
    std::string vendor_id {};  ///< Lowercase PCI vendor hex ID (e.g. "1002").
    std::string device_id {};  ///< Lowercase PCI device hex ID (e.g. "73bf").
    bool is_capture_default = false;  ///< True when matching the active host display/X11 capture GPU.
  };

  /**
   * @brief Resolves the render device path to use for hardware encoding.
   * @details Checks active per-session override first, then `config::video.adapter_name`,
   *          then auto-detection via `find_render_node_with_display()`.
   * @return Resolved render device path (may be empty on non-Linux platforms).
   */
  std::string resolve_render_device();

  /**
   * @brief Enumerate available hardware render adapters on this host.
   * @return Ordered list of render adapters with at most one marked default.
   */
  std::vector<render_adapter_t> enumerate_render_adapters();

  /**
   * @brief Set or clear the thread-safe per-session render device override.
   * @param device Validated adapter device path or std::nullopt to clear.
   */
  void set_session_render_device_override(std::optional<std::string> device);

  /**
   * @brief Validate a client-requested adapter ID against enumerate_render_adapters().
   * @param adapter_id Requested adapter ID.
   * @return Canonical adapter ID on match, or std::nullopt if absent/invalid.
   */
  std::optional<std::string> validate_render_adapter_id(std::string_view adapter_id);

  /**
   * @brief Set or clear the thread-safe per-session X11/display capture adapter override.
   * @param device Validated adapter device path or std::nullopt to clear.
   */
  void set_session_capture_adapter_override(std::optional<std::string> device);

  /**
   * @brief Return whether a per-session X11/display capture adapter override is currently active.
   */
  bool is_session_capture_adapter_overridden();

  /**
   * @brief Resolve metadata for the active capture/render adapter (session override or host capture default).
   * @return Matching adapter metadata when available, or std::nullopt otherwise.
   */
  std::optional<render_adapter_t> resolve_capture_adapter();

  /**
   * @brief Enumerate runtime-available display backends on this host (e.g. {"wayland", "x11"}).
   * @return Ordered list of backends; empty on non-Linux hosts or when none are initialized.
   */
  std::vector<std::string> available_display_backends();

  /**
   * @brief Return the default display backend name (e.g. "wayland" or "x11"), or empty if inapplicable.
   */
  std::string default_display_backend();

  /**
   * @brief Set or clear the thread-safe per-session display backend override.
   * @param backend Validated backend name ("wayland" or "x11") or std::nullopt to clear.
   */
  void set_session_display_backend_override(std::optional<std::string> backend);

  /**
   * @brief Return the active display backend for the current session (override or host default).
   */
  std::string active_display_backend();

  /**
   * @brief Ensure the requested display backend is active and reachable on Linux.
   *
   * When an exclusive display switch command is configured, switches to @p backend if needed.
   *
   * @param backend Target display backend name ("wayland" or "x11").
   * @return True when the backend is ready or switching is not applicable; false on failure.
   */
  bool ensure_display_backend_ready(const std::string &backend);

  /**
   * @brief Ensure the current active display backend (override or default) is active and reachable.
   *
   * @return True when ready or switching is not applicable; false on switch or probe failure.
   */
  bool ensure_active_display_backend();

#ifdef __linux__
  /**
   * @brief Disconnect active private X11/Wayland virtual input sessions prior to a display backend switch.
   */
  void disconnect_private_input_backends();

  /**
   * @brief Reconnect the private virtual input session for the target display backend after a switch.
   *
   * @param target_backend Target display backend name ("wayland" or "x11").
   */
  void reconnect_private_input_backend(std::string_view target_backend);

  /**
   * @brief Re-push locked keyboard modifiers on the private Wayland backend after focus changes.
   */
  void resync_wayland_keyboard_locks();
#endif

  /**
   * @brief Synchronize locked Num Lock and/or Caps Lock state on the host keyboard backend.
   *
   * @param num_lock Desired Num Lock state, or `std::nullopt` to leave unchanged.
   * @param caps_lock Desired Caps Lock state, or `std::nullopt` to leave unchanged.
   * @return `true` when the active backend accepted the lock update.
   */
  bool sync_keyboard_locks(std::optional<bool> num_lock, std::optional<bool> caps_lock);

  /**
   * @brief Gets the supported gamepads for this platform backend.
   * @details This may be called prior to `platf::input()`!
   * @param input Pointer to the platform's `input_t` or `nullptr`.
   * @return Vector of gamepad options and status.
   */
  std::vector<supported_gamepad_t> &supported_gamepads(input_t *input);

  /**
   * @brief Platform timer object used for precise frame pacing.
   */
  struct high_precision_timer: private boost::noncopyable {
    virtual ~high_precision_timer() = default;

    /**
     * @brief Sleep for the duration
     * @param duration Sleep duration
     */
    virtual void sleep_for(const std::chrono::nanoseconds &duration) = 0;

    /**
     * @brief Explicitly check if platform-specific timer backend has been initialized successfully
     * @return `true` on success, `false` on error
     */
    virtual explicit operator bool() = 0;
  };

  /**
   * @brief Create platform-specific timer capable of high-precision sleep
   * @return A unique pointer to timer
   */
  std::unique_ptr<high_precision_timer> create_high_precision_timer();

  /**
   * @brief Check is the current process is running with elevated privileges (e.g. system admin/etc.)
   * @param all_caps Bool that specifies whether to check all caps or only CAP_SYS_ADMIN
   * @return True if capabilities specified to be checked are present.
   */
  bool has_elevated_privileges(bool all_caps);

  /**
   * @brief Drop elevated privileges (e.g. system admin/nice etc.)
   * @param all_caps Bool that specifies whether to drop all caps or only CAP_SYS_ADMIN
   */
  void drop_elevated_privileges(bool all_caps);

  /**
   * @brief Return the canonical lowercase OS identifier of this host.
   *
   * @return `"windows"`, `"macos"`, `"linux"`, or `"other"`.
   */
  inline const char *host_os_name() noexcept {
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "other";
#endif
  }

}  // namespace platf
