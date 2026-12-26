/**
 * @file tests/unit/test_session_overrides_and_modes.cpp
 * @brief Unit tests for adapter enumeration, session encoder overrides, XRandR CVT timings, and XDND helpers.
 */

// test includes
#include "../tests_common.h"

// standard includes
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

// local includes
#include <src/config.h>
#include <src/globals.h>
#include <src/platform/common.h>
#include <src/process.h>
#include <src/sds/sds.h>
#include <src/thread_safe.h>
#include <src/video.h>
#include <src/video_packed444.h>

#ifdef __linux__
  // standard includes
  #include <sys/socket.h>
  #include <unistd.h>

  // local includes
  #include <src/platform/linux/private_input_reconnect.h>
#endif
#ifdef SUNSHINE_BUILD_X11
  // local includes
  #include <src/platform/linux/misc.h>
  #include <src/platform/linux/x11_display_mode.h>
  #include <src/platform/linux/xdnd_x11.h>
#endif
#ifdef SUNSHINE_BUILD_WAYLAND
  // standard includes
  #include <dlfcn.h>

  // local includes
  #include <src/platform/linux/clipboard_linux.h>
  #include <src/platform/linux/wayland_display_mode.h>
  #include <src/platform/linux/wayland_virtual_input.h>
#endif

TEST(SessionOverrideTest, ValidatesAndResolvesRenderAdapterOverride) {
  platf::set_session_render_device_override(std::nullopt);
  platf::set_session_capture_adapter_override(std::nullopt);

  // Arbitrary paths must fail allowlist validation.
  EXPECT_FALSE(platf::validate_render_adapter_id(""));
  EXPECT_FALSE(platf::validate_render_adapter_id("/etc/passwd"));
  EXPECT_FALSE(platf::validate_render_adapter_id("pci-0000:ff:ff.f-render"));

  const auto adapters = platf::enumerate_render_adapters();
  int defaults = 0;
  int capture_defaults = 0;
  for (const auto &adapter : adapters) {
    EXPECT_FALSE(adapter.id.empty());
    EXPECT_FALSE(adapter.name.empty());
    EXPECT_EQ(platf::validate_render_adapter_id(adapter.id), adapter.id);
    if (adapter.is_default) {
      ++defaults;
    }
    if (adapter.is_capture_default) {
      ++capture_defaults;
    }
  }
  EXPECT_LE(defaults, 1);
  EXPECT_LE(capture_defaults, 1);

#ifdef __linux__
  const auto baseline_dev = platf::resolve_render_device();
  platf::set_session_render_device_override("/dev/dri/by-path/pci-0000:02:00.0-render");
  EXPECT_EQ(platf::resolve_render_device(), "/dev/dri/by-path/pci-0000:02:00.0-render");

  platf::set_session_render_device_override(std::nullopt);
  EXPECT_EQ(platf::resolve_render_device(), baseline_dev);

  EXPECT_FALSE(platf::is_session_capture_adapter_overridden());
  platf::set_session_capture_adapter_override("/dev/dri/by-path/pci-0000:02:00.0-render");
  EXPECT_TRUE(platf::is_session_capture_adapter_overridden());
  const auto cap = platf::resolve_capture_adapter();
  ASSERT_TRUE(cap.has_value());
  EXPECT_EQ(cap->id, "/dev/dri/by-path/pci-0000:02:00.0-render");
  EXPECT_EQ(cap->pci_slot, "0000:02:00.0");

  platf::set_session_capture_adapter_override(std::nullopt);
  EXPECT_FALSE(platf::is_session_capture_adapter_overridden());
#endif
}

TEST(SessionOverrideTest, AppliesCaptureGpuOffloadEnvironment) {
  boost::process::v1::environment mesa_env;
  platf::render_adapter_t amd_gpu;
  amd_gpu.id = "/dev/dri/by-path/pci-0000:02:00.0-render";
  amd_gpu.pci_slot = "0000:02:00.0";
  amd_gpu.vendor_id = "1002";
  amd_gpu.device_id = "7550";
  proc::apply_capture_gpu_env(mesa_env, amd_gpu);
  EXPECT_EQ(mesa_env["SUNSHINE_CAPTURE_ADAPTER"].to_string(), "/dev/dri/by-path/pci-0000:02:00.0-render");
  EXPECT_EQ(mesa_env["SUNSHINE_CAPTURE_PCI"].to_string(), "0000:02:00.0");
  EXPECT_EQ(mesa_env["DRI_PRIME"].to_string(), "pci-0000_02_00_0");
  EXPECT_EQ(mesa_env["MESA_VK_DEVICE_SELECT"].to_string(), "1002:7550!");
  EXPECT_EQ(mesa_env["SUNSHINE_CAPTURE_VK_DEVICE"].to_string(), "1002:7550!");

  boost::process::v1::environment nv_env;
  platf::render_adapter_t nv_gpu;
  nv_gpu.id = "/dev/dri/by-path/pci-0000:01:00.0-render";
  nv_gpu.pci_slot = "0000:01:00.0";
  nv_gpu.vendor_id = "10de";
  nv_gpu.device_id = "2684";
  proc::apply_capture_gpu_env(nv_env, nv_gpu);
  EXPECT_EQ(nv_env["__NV_PRIME_RENDER_OFFLOAD"].to_string(), "1");
  EXPECT_EQ(nv_env["__GLX_VENDOR_LIBRARY_NAME"].to_string(), "nvidia");
  EXPECT_EQ(nv_env["__VK_LAYER_NV_optimus"].to_string(), "NVIDIA_only");

#ifdef SUNSHINE_BUILD_X11
  EXPECT_TRUE(platf::drm_node_pci_slot("").empty());
  EXPECT_TRUE(platf::drm_node_pci_slot(".").empty());
  EXPECT_TRUE(platf::drm_node_pci_slot("..").empty());
  EXPECT_TRUE(platf::drm_node_pci_slot("../bad").empty());
  EXPECT_TRUE(platf::drm_node_pci_slot("card0\\bad").empty());
  EXPECT_TRUE(platf::drm_connector_id_pci_slot(0).empty());
#endif
}

TEST(SessionOverrideTest, SoftwareEncoderFlagsAndSessionOverrideState) {
  const auto encoders = video::available_encoders();
  EXPECT_NE(std::ranges::find(encoders, "software"), encoders.end());

  const auto sw_flags = video::software_codec_mode_flags();
  EXPECT_NE(sw_flags & SCM_H264, 0u);
  EXPECT_NE(sw_flags & SCM_H264_HIGH8_444, 0u);

  video::clear_session_encoder_override();
  EXPECT_FALSE(video::current_session_encoder_override());

  video::set_session_encoder_override("auto", false, false);
  EXPECT_FALSE(video::current_session_encoder_override());

  video::set_session_encoder_override("software", true, false);
  EXPECT_EQ(video::current_session_encoder_override(), "software");

  video::clear_session_encoder_override();
  EXPECT_FALSE(video::current_session_encoder_override());

  video::set_session_packed_ycocgr_mode(1);
  EXPECT_EQ(video::get_session_packed_ycocgr_mode(), 1);
  video::clear_session_packed_ycocgr_mode();
  EXPECT_EQ(video::get_session_packed_ycocgr_mode(), 0);
}

TEST(SessionOverrideTest, NullChosenEncoderSafetyInHasChosenEncoderAndCapture) {
  auto *saved_encoder = video::test_support::get_chosen_encoder_for_test();
  auto restore = util::fail_guard([saved_encoder]() {
    video::test_support::set_chosen_encoder_for_test(saved_encoder);
  });

  video::test_support::set_chosen_encoder_for_test(nullptr);
  EXPECT_FALSE(video::has_chosen_encoder());

  auto mail = std::make_shared<safe::mail_raw_t>();
  auto shutdown_event = mail->event<bool>(mail::shutdown);
  video::config_t cfg {};
  cfg.width = 1920;
  cfg.height = 1080;
  cfg.framerate = 60;
  cfg.lossless_mode = false;
  video::capture(mail, cfg, nullptr);
  EXPECT_TRUE(shutdown_event->peek());

  video::test_support::set_chosen_encoder_for_test(&video::software);
  EXPECT_TRUE(video::has_chosen_encoder());
}

TEST(TileRefinementScaleTest, ScalesPreservingAspectRatioLetterboxesAndTransformsCursorRect) {
  std::vector<std::uint8_t> scratch;
  EXPECT_FALSE(video::scale_bgra_for_tile_refinement(nullptr, 16, 4, 4, 8, 8, scratch));

  std::vector<std::uint8_t> src_same_aspect(static_cast<std::size_t>(128) * 72u * 4u, 0);
  for (int y = 0; y < 72; ++y) {
    for (int x = 0; x < 128; ++x) {
      const std::size_t off = (static_cast<std::size_t>(y) * 128u + static_cast<std::size_t>(x)) * 4u;
      src_same_aspect[off + 0] = 40;
      src_same_aspect[off + 1] = 120;
      src_same_aspect[off + 2] = 200;
      src_same_aspect[off + 3] = 255;
    }
  }

  EXPECT_FALSE(video::scale_bgra_for_tile_refinement(src_same_aspect.data(), 128 * 4, 0, 72, 64, 36, scratch));
  EXPECT_FALSE(video::scale_bgra_for_tile_refinement(src_same_aspect.data(), 128 * 4, 128, 72, 64, 0, scratch));
  EXPECT_FALSE(video::scale_bgra_for_tile_refinement(src_same_aspect.data(), 128 * 3, 128, 72, 64, 36, scratch));

  std::optional<std::array<int, 4>> cursor = std::array<int, 4> {20, 10, 16, 16};
  ASSERT_TRUE(video::scale_bgra_for_tile_refinement(src_same_aspect.data(), 128 * 4, 128, 72, 64, 36, scratch, &cursor));
  ASSERT_EQ(scratch.size(), static_cast<std::size_t>(64) * 36u * 4u);
  EXPECT_EQ(scratch[0], 40u);
  EXPECT_EQ(scratch[1], 120u);
  EXPECT_EQ(scratch[2], 200u);
  EXPECT_EQ(scratch[3], 255u);
  ASSERT_TRUE(cursor.has_value());
  EXPECT_EQ(*cursor, (std::array<int, 4> {10, 5, 8, 8}));

  const auto *reused_ptr = scratch.data();
  ASSERT_TRUE(video::scale_bgra_for_tile_refinement(src_same_aspect.data(), 128 * 4, 128, 72, 64, 36, scratch));
  EXPECT_EQ(scratch.data(), reused_ptr);

  // 16:10 source (160x100) into 16:9 stream (160x90) -> 144x90 centered with 8px black pillarbox bars on left & right.
  std::vector<std::uint8_t> src_16_10(static_cast<std::size_t>(160) * 100u * 4u, 0);
  for (std::size_t i = 0; i < 160u * 100u; ++i) {
    src_16_10[i * 4u + 0] = 50;
    src_16_10[i * 4u + 1] = 150;
    src_16_10[i * 4u + 2] = 250;
    src_16_10[i * 4u + 3] = 255;
  }
  std::optional<std::array<int, 4>> letterbox_cursor = std::array<int, 4> {0, 0, 20, 10};
  ASSERT_TRUE(video::scale_bgra_for_tile_refinement(src_16_10.data(), 160 * 4, 160, 100, 160, 90, scratch, &letterbox_cursor));
  ASSERT_EQ(scratch.size(), static_cast<std::size_t>(160) * 90u * 4u);
  // Left pillarbox pixel (x=2, y=45) must be opaque black.
  const std::size_t left_bar = (45u * 160u + 2u) * 4u;
  EXPECT_EQ(scratch[left_bar + 0], 0u);
  EXPECT_EQ(scratch[left_bar + 1], 0u);
  EXPECT_EQ(scratch[left_bar + 2], 0u);
  EXPECT_EQ(scratch[left_bar + 3], 255u);
  // Right pillarbox pixel (x=156, y=45) must be opaque black.
  const std::size_t right_bar = (45u * 160u + 156u) * 4u;
  EXPECT_EQ(scratch[right_bar + 0], 0u);
  EXPECT_EQ(scratch[right_bar + 1], 0u);
  EXPECT_EQ(scratch[right_bar + 2], 0u);
  EXPECT_EQ(scratch[right_bar + 3], 255u);
  // Active content pixel (x=80, y=45) preserves solid color.
  const std::size_t center_px = (45u * 160u + 80u) * 4u;
  EXPECT_EQ(scratch[center_px + 0], 50u);
  EXPECT_EQ(scratch[center_px + 1], 150u);
  EXPECT_EQ(scratch[center_px + 2], 250u);
  EXPECT_EQ(scratch[center_px + 3], 255u);
  ASSERT_TRUE(letterbox_cursor.has_value());
  EXPECT_EQ((*letterbox_cursor)[0], 8);
  EXPECT_EQ((*letterbox_cursor)[1], 0);
  EXPECT_EQ((*letterbox_cursor)[2], 18);
  EXPECT_EQ((*letterbox_cursor)[3], 9);

  // 16:9 source (160x90) upscaled into 4:3 target (320x240) -> 320x180 centered with 30px top/bottom letterbox bars.
  ASSERT_TRUE(video::scale_bgra_for_tile_refinement(src_16_10.data(), 160 * 4, 160, 90, 320, 240, scratch));
  const std::size_t top_bar = (10u * 320u + 160u) * 4u;
  EXPECT_EQ(scratch[top_bar + 0], 0u);
  EXPECT_EQ(scratch[top_bar + 1], 0u);
  EXPECT_EQ(scratch[top_bar + 2], 0u);
  EXPECT_EQ(scratch[top_bar + 3], 255u);
  const std::size_t mid_px = (120u * 320u + 160u) * 4u;
  EXPECT_EQ(scratch[mid_px + 0], 50u);
  EXPECT_EQ(scratch[mid_px + 1], 150u);
  EXPECT_EQ(scratch[mid_px + 2], 250u);

  // Oversized (> 16384) dimensions are rejected cleanly without allocating unbounded scratch buffers.
  EXPECT_FALSE(video::scale_bgra_for_tile_refinement(src_16_10.data(), 16385 * 4, 16385, 1, 64, 36, scratch));
  EXPECT_FALSE(video::scale_bgra_for_tile_refinement(src_16_10.data(), 160 * 4, 160, 100, 16385, 64, scratch));

  // Extreme cursor bounds near INT_MAX do not trigger signed integer or float-to-int overflow and clamp/reset safely.
  std::optional<std::array<int, 4>> huge_cursor = std::array<int, 4> {std::numeric_limits<int>::max() - 4, 10, 100, 20};
  ASSERT_TRUE(video::scale_bgra_for_tile_refinement(src_16_10.data(), 160 * 4, 160, 90, 160, 90, scratch, &huge_cursor));
  EXPECT_FALSE(huge_cursor.has_value());

  std::optional<std::array<int, 4>> wide_cursor = std::array<int, 4> {0, 0, std::numeric_limits<int>::max(), std::numeric_limits<int>::max()};
  ASSERT_TRUE(video::scale_bgra_for_tile_refinement(src_16_10.data(), 160 * 4, 160, 90, 320, 240, scratch, &wide_cursor));
  ASSERT_TRUE(wide_cursor.has_value());
  EXPECT_EQ(*wide_cursor, (std::array<int, 4> {0, 30, 320, 210}));
}

TEST(TileRefinementScaleTest, TapTileRefinementFrameAcceptsVramReadbackAndRescalesToStreamDimensions) {
  sds::options_t opts;
  opts.clipboard = false;
  opts.file_transfer = false;
  opts.mic_passthrough = false;
  opts.tile_refinement = true;
  opts.lossless_video = false;

  sds::dependencies_t deps;
  deps.observe_sessions = false;
  deps.stream_active = [](std::string_view cert) {
    return cert == "cert-tr";
  };
  deps.tile_refinement_active = [](std::string_view cert) {
    return cert == "cert-tr";
  };
  deps.any_tile_refinement_active = []() {
    return true;
  };
  deps.find_client = [](std::string_view cert) -> std::optional<sds::client_t> {
    if (cert != "cert-tr") {
      return std::nullopt;
    }
    return sds::client_t {.cert = "cert-tr", .uuid = "u1", .name = "tr-client"};
  };

  ASSERT_EQ(sds::start(opts, deps), 0);
  auto stop_guard = util::fail_guard([]() {
    sds::stop();
  });
  sds::on_tile_refinement_sessions_changed();
  // Drain worker queue by polling once with timeout=0 after frame submission.
  for (int i = 0; i < 50 && !sds::tile_refinement_wanted(); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  ASSERT_TRUE(sds::tile_refinement_wanted());

  std::vector<std::uint8_t> vram_bgra(static_cast<std::size_t>(256) * 144u * 4u, 0);
  for (std::size_t i = 0; i < 256u * 144u; ++i) {
    vram_bgra[i * 4u + 0] = 30;
    vram_bgra[i * 4u + 1] = 40;
    vram_bgra[i * 4u + 2] = 50;
    vram_bgra[i * 4u + 3] = 255;
  }

  platf::img_t vram_img;
  vram_img.width = 256;
  vram_img.height = 144;
  vram_img.is_vram_only = true;
  vram_img.data = nullptr;
  vram_img.cpu_bgra_data = vram_bgra.data();
  vram_img.cpu_bgra_row_pitch = 256 * 4;

  std::vector<std::uint8_t> scratch;
  video::tap_tile_refinement_frame(vram_img, nullptr, 128, 72, scratch);
  ASSERT_EQ(scratch.size(), static_cast<std::size_t>(128) * 72u * 4u);

  // Wait briefly for the tile refiner worker to ingest the 128x72 frame and emit its initial RESET_ALL batch.
  sds::reply_t got;
  for (int attempt = 0; attempt < 40; ++attempt) {
    std::promise<sds::reply_t> p;
    auto fut = p.get_future();
    sds::request_t req;
    req.cert_pem = "cert-tr";
    req.query["timeout"] = "0";
    sds::handle(sds::op_e::tile_refinement, std::move(req), [&p](sds::reply_t r) {
      p.set_value(std::move(r));
    });
    got = fut.get();
    if (got.status == 200) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_EQ(got.status, 200);
  ASSERT_GE(got.body.size(), sds::tile_wire::HEADER_SIZE);
  const auto *hdr = reinterpret_cast<const std::uint8_t *>(got.body.data());
  EXPECT_EQ(std::memcmp(hdr, sds::tile_wire::MAGIC.data(), 4), 0);
  const std::uint16_t frame_w = static_cast<std::uint16_t>(hdr[8] | (hdr[9] << 8));
  const std::uint16_t frame_h = static_cast<std::uint16_t>(hdr[10] | (hdr[11] << 8));
  EXPECT_EQ(frame_w, 128u);
  EXPECT_EQ(frame_h, 72u);
}

#ifdef SUNSHINE_BUILD_X11
TEST(X11DisplayModeTest, ValidatesBoundsStrictly) {
  using platf::x11_mode::validate_mode_params;
  EXPECT_TRUE(validate_mode_params(640, 480, 24));
  EXPECT_TRUE(validate_mode_params(2560, 1440, 60));
  EXPECT_TRUE(validate_mode_params(3440, 1440, 120));
  EXPECT_TRUE(validate_mode_params(3840, 2160, 60));
  EXPECT_TRUE(validate_mode_params(7680, 4320, 240));

  EXPECT_FALSE(validate_mode_params(638, 480, 60));
  EXPECT_FALSE(validate_mode_params(7682, 4320, 60));
  EXPECT_FALSE(validate_mode_params(1921, 1080, 60));
  EXPECT_FALSE(validate_mode_params(1920, 1081, 60));
  EXPECT_FALSE(validate_mode_params(1920, 478, 60));
  EXPECT_FALSE(validate_mode_params(1920, 4322, 60));
  EXPECT_FALSE(validate_mode_params(1920, 1080, 23));
  EXPECT_FALSE(validate_mode_params(1920, 1080, 241));
}

TEST(X11DisplayModeTest, ComputesExactVesaCvtReducedBlankingTimings) {
  using platf::x11_mode::compute_cvt_rb_mode;
  const auto m_1440 = compute_cvt_rb_mode(2560, 1440, 60);
  ASSERT_TRUE(m_1440);
  EXPECT_EQ(m_1440->dot_clock_hz, 241500000UL);
  EXPECT_EQ(m_1440->h_sync_start, 2608u);
  EXPECT_EQ(m_1440->h_sync_end, 2640u);
  EXPECT_EQ(m_1440->h_total, 2720u);
  EXPECT_EQ(m_1440->v_sync_start, 1443u);
  EXPECT_EQ(m_1440->v_sync_end, 1448u);
  EXPECT_EQ(m_1440->v_total, 1481u);

  const auto m_4k = compute_cvt_rb_mode(3840, 2160, 60);
  ASSERT_TRUE(m_4k);
  EXPECT_EQ(m_4k->dot_clock_hz, 533000000UL);
  EXPECT_EQ(m_4k->h_total, 4000u);
  EXPECT_EQ(m_4k->v_total, 2222u);

  const auto m_16_10 = compute_cvt_rb_mode(1920, 1200, 60);
  ASSERT_TRUE(m_16_10);
  EXPECT_EQ(m_16_10->dot_clock_hz, 154000000UL);
  EXPECT_EQ(m_16_10->v_sync_end, 1209u);
  EXPECT_EQ(m_16_10->v_total, 1235u);

  EXPECT_FALSE(compute_cvt_rb_mode(1921, 1080, 60));
  platf::x11_mode::revert_if_saved();
  EXPECT_FALSE(platf::x11_mode::has_saved_mode());
}

TEST(X11DisplayModeTest, SelectsPreferredOutputCapturePciAndPrimaryFallbacks) {
  using platf::x11_mode::output_candidate_t;
  using platf::x11_mode::select_target_output_index;

  const std::vector<output_candidate_t> outputs {
    {.name = "DP-1", .connected = true, .has_active_mode = true, .is_primary = true, .pci_slot = "0000:01:00.0"},
    {.name = "HDMI-0", .connected = false, .has_active_mode = false, .is_primary = false, .pci_slot = "0000:01:00.0"},
    {.name = "HDMI-A-1", .connected = true, .has_active_mode = true, .is_primary = false, .pci_slot = "0000:02:00.0"},
  };

  // Explicit output name matches that exact output instead of primary.
  EXPECT_EQ(select_target_output_index(outputs, "HDMI-A-1"), 2u);
  // Explicit numeric monitor index matches x11grab's RandR output ordering.
  EXPECT_EQ(select_target_output_index(outputs, "2"), 2u);
  // Disconnected numeric index or unknown name falls back to primary.
  EXPECT_EQ(select_target_output_index(outputs, "1"), 0u);
  EXPECT_EQ(select_target_output_index(outputs, "DP-99"), 0u);
  // Capture GPU PCI slot selects the active output attached to that GPU when preferred_output is empty.
  EXPECT_EQ(select_target_output_index(outputs, {}, "0000:02:00.0"), 2u);
  // Explicit preferred_output takes precedence over capture_pci_slot.
  EXPECT_EQ(select_target_output_index(outputs, "DP-1", "0000:02:00.0"), 0u);
  // Unknown capture PCI slot falls back to primary, then first active output.
  EXPECT_EQ(select_target_output_index(outputs, {}, "0000:99:00.0"), 0u);

  const std::vector<output_candidate_t> non_primary_only {
    {.name = "DP-1", .connected = false, .has_active_mode = false, .is_primary = false, .pci_slot = {}},
    {.name = "DP-2", .connected = true, .has_active_mode = true, .is_primary = false, .pci_slot = {}},
  };
  EXPECT_EQ(select_target_output_index(non_primary_only), 1u);

  const std::vector<output_candidate_t> none_active {
    {.name = "DP-1", .connected = true, .has_active_mode = false, .is_primary = true, .pci_slot = {}},
  };
  EXPECT_FALSE(select_target_output_index(none_active).has_value());
}

TEST(XdndHelperTest, ClampsCoordinatesAndFormatsUriPayloads) {
  using namespace platf::xdnd;
  EXPECT_EQ(map_normalized_to_screen(0.0, 0.0, 1920, 1080), (std::pair<int, int> {0, 0}));
  EXPECT_EQ(map_normalized_to_screen(1.0, 1.0, 1920, 1080), (std::pair<int, int> {1919, 1079}));
  EXPECT_EQ(map_normalized_to_screen(-0.5, 2.5, 1920, 1080), (std::pair<int, int> {0, 1079}));
  EXPECT_EQ(
    map_normalized_to_screen(std::numeric_limits<double>::quiet_NaN(), 0.5, 1001, 1001),
    (std::pair<int, int> {0, 500})
  );

  const std::vector<std::string> uris {"file:///tmp/a.txt", "file:///tmp/b%20c.png"};
  EXPECT_EQ(build_uri_list_payload(uris), "file:///tmp/a.txt\r\nfile:///tmp/b%20c.png\r\n");
  EXPECT_EQ(build_gnome_copy_payload(uris), "copy\nfile:///tmp/a.txt\nfile:///tmp/b%20c.png");
  EXPECT_TRUE(build_gnome_copy_payload({}).empty());
}
#endif

#ifdef SUNSHINE_BUILD_WAYLAND
TEST(WaylandVirtualInputTest, EnforcesSocketPathConfinement) {
  using platf::wayland_virtual_input::validate_private_socket_paths;
  std::string dir, sock;
  EXPECT_TRUE(validate_private_socket_paths(
    1000,
    "/run/user/1000/sds-host-wayland/wayland-0",
    "/run/user/1000/sds-host-wayland/wayland-0",
    "/run/user/1000",
    &dir,
    &sock
  ));
  EXPECT_EQ(dir, "/run/user/1000/sds-host-wayland");
  EXPECT_EQ(sock, "/run/user/1000/sds-host-wayland/wayland-0");

  EXPECT_TRUE(validate_private_socket_paths(
    1000,
    "sds-host-wayland/wayland-1",
    "sds-host-wayland/wayland-1",
    "/run/user/1000"
  ));

  // Reject mismatched target/display, root uid, traversal, wrong dir suffix, non-numeric socket, or wrong user.
  EXPECT_FALSE(validate_private_socket_paths(0, "/run/user/0/sds-wayland/wayland-0", "/run/user/0/sds-wayland/wayland-0", "/run/user/0"));
  EXPECT_FALSE(validate_private_socket_paths(1000, "a", "b", "/run/user/1000"));
  EXPECT_FALSE(validate_private_socket_paths(1000, "/run/user/1000/sds-wayland/../x/wayland-0", "/run/user/1000/sds-wayland/../x/wayland-0", "/run/user/1000"));
  EXPECT_FALSE(validate_private_socket_paths(1000, "/run/user/1001/sds-wayland/wayland-0", "/run/user/1001/sds-wayland/wayland-0", "/run/user/1000"));
  EXPECT_FALSE(validate_private_socket_paths(1000, "/run/user/1000/sds-display/wayland-0", "/run/user/1000/sds-display/wayland-0", "/run/user/1000"));
  EXPECT_FALSE(validate_private_socket_paths(1000, "/run/user/1000/sds-wayland/wayland-abc", "/run/user/1000/sds-wayland/wayland-abc", "/run/user/1000"));
  EXPECT_FALSE(validate_private_socket_paths(1000, "wayland-0", "wayland-0", "/run/user/1000"));
}

TEST(WaylandVirtualInputTest, MapsKeysDecodesUtf8AndBuildsKeymap) {
  using namespace platf::wayland_virtual_input;
  EXPECT_EQ(vk_to_evdev(0x41, false), static_cast<std::uint32_t>(KEY_A));
  EXPECT_EQ(vk_to_evdev(0x0D, false), static_cast<std::uint32_t>(KEY_ENTER));
  EXPECT_EQ(vk_to_evdev(0x0D, true), static_cast<std::uint32_t>(KEY_KPENTER));
  EXPECT_EQ(vk_to_evdev(0xFFFF, false), 0u);

  const auto cps = decode_utf8_codepoints("A\xD0\x9F\xF0\x9F\x98\x80", 7);
  ASSERT_EQ(cps.size(), 3u);
  EXPECT_EQ(cps[0], 0x41u);
  EXPECT_EQ(cps[1], 0x041Fu);
  EXPECT_EQ(cps[2], 0x1F600u);
  EXPECT_TRUE(decode_utf8_codepoints("\xFF\xFE", 2).empty());

  const auto base_map = build_xkb_keymap(0);
  EXPECT_NE(base_map.find("xkb_keymap"), std::string::npos);
  EXPECT_NE(base_map.find("<I248> { [ NoSymbol ] }"), std::string::npos);
  EXPECT_NE(base_map.find("virtualModifier = NumLock;"), std::string::npos);
  EXPECT_NE(base_map.find("map[Shift+Lock] = Level1;"), std::string::npos);
  const auto alpha_pos = base_map.find("type \"ALPHABETIC\"");
  ASSERT_NE(alpha_pos, std::string::npos);
  const auto alpha_end = base_map.find("};", alpha_pos);
  ASSERT_NE(alpha_end, std::string::npos);
  const auto alpha_block = base_map.substr(alpha_pos, alpha_end - alpha_pos);
  EXPECT_NE(alpha_block.find("map[none] = Level1;"), std::string::npos);
  EXPECT_NE(alpha_block.find("map[Shift+Lock] = Level1;"), std::string::npos);

  const auto uni_map = build_xkb_keymap(0x041Fu);
  EXPECT_NE(uni_map.find("<I248> { type=\"ONE_LEVEL\", [ U041F ] }"), std::string::npos);
}

TEST(WaylandVirtualInputTest, TracksLockModifiersWithRisingEdgeAndPreservesAcrossReset) {
  using namespace platf::wayland_virtual_input;

  modifier_state_tracker_t tracker;
  EXPECT_EQ(tracker.mods_depressed, 0u);
  EXPECT_EQ(tracker.held_lock_bits, 0u);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask);

  // Num Lock toggles once on rising edge; repeated presses while held do not flicker state.
  tracker.update(KEY_NUMLOCK, false);
  EXPECT_EQ(tracker.mods_locked, 0u);
  EXPECT_NE(tracker.held_lock_bits, 0u);
  tracker.update(KEY_NUMLOCK, false);
  EXPECT_EQ(tracker.mods_locked, 0u);
  tracker.update(KEY_NUMLOCK, true);
  EXPECT_EQ(tracker.mods_locked, 0u);
  EXPECT_EQ(tracker.held_lock_bits, 0u);
  tracker.update(KEY_NUMLOCK, false);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask);
  tracker.update(KEY_NUMLOCK, true);

  // Caps Lock toggles once on rising edge and suppresses key-repeat presses while held.
  tracker.update(KEY_CAPSLOCK, false);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask | kCapsLockMask);
  tracker.update(KEY_CAPSLOCK, false);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask | kCapsLockMask);
  tracker.update(KEY_CAPSLOCK, true);
  tracker.update(KEY_CAPSLOCK, false);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask);
  tracker.update(KEY_CAPSLOCK, true);
  EXPECT_EQ(tracker.held_lock_bits, 0u);

  // Depressed modifiers and held lock keys clear on reset_depressed() while mods_locked persists.
  tracker.update(KEY_LEFTSHIFT, false);
  tracker.update(KEY_LEFTCTRL, false);
  tracker.update(KEY_CAPSLOCK, false);
  EXPECT_EQ(tracker.mods_depressed, kShiftMask | kControlMask);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask | kCapsLockMask);
  EXPECT_NE(tracker.held_lock_bits, 0u);

  tracker.reset_depressed();
  EXPECT_EQ(tracker.lr_mod_bits, 0u);
  EXPECT_EQ(tracker.held_lock_bits, 0u);
  EXPECT_EQ(tracker.mods_depressed, 0u);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask | kCapsLockMask);
}

TEST(WaylandVirtualInputTest, StagesLockModifiersAcrossRetryWithoutDoubleToggle) {
  using namespace platf::wayland_virtual_input;

  modifier_state_tracker_t tracker;
  tracker.update(KEY_LEFTSHIFT, false);
  ASSERT_EQ(tracker.mods_depressed, kShiftMask);
  ASSERT_EQ(tracker.mods_locked, kNumLockMask);

  // Attempt 1 stages Num Lock press without mutating tracker, then simulates flush failure + reset_depressed().
  auto staged_num = tracker.updated(KEY_NUMLOCK, false);
  EXPECT_EQ(staged_num.mods_depressed, kShiftMask);
  EXPECT_EQ(staged_num.mods_locked, 0u);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask);
  tracker.reset_depressed();
  EXPECT_EQ(tracker.mods_depressed, 0u);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask);

  // Retry recomputes against reset state: drops stale depressed Shift and toggles Num Lock strictly once.
  staged_num = tracker.updated(KEY_NUMLOCK, false);
  EXPECT_EQ(staged_num.mods_depressed, 0u);
  EXPECT_EQ(staged_num.mods_locked, 0u);
  EXPECT_NE(staged_num.held_lock_bits, 0u);
  tracker = staged_num;
  tracker.update(KEY_NUMLOCK, true);
  EXPECT_EQ(tracker.mods_locked, 0u);
  EXPECT_EQ(tracker.held_lock_bits, 0u);

  // Repeat the same staged failure + retry cycle for Caps Lock with a stale Ctrl modifier.
  tracker.update(KEY_LEFTCTRL, false);
  auto staged_caps = tracker.updated(KEY_CAPSLOCK, false);
  EXPECT_EQ(staged_caps.mods_depressed, kControlMask);
  EXPECT_EQ(staged_caps.mods_locked, kCapsLockMask);
  EXPECT_EQ(tracker.mods_locked, 0u);
  tracker.reset_depressed();
  staged_caps = tracker.updated(KEY_CAPSLOCK, false);
  EXPECT_EQ(staged_caps.mods_depressed, 0u);
  EXPECT_EQ(staged_caps.mods_locked, kCapsLockMask);
  tracker = staged_caps;
  EXPECT_EQ(tracker.mods_locked, kCapsLockMask);
  tracker.update(KEY_CAPSLOCK, true);
  EXPECT_EQ(tracker.held_lock_bits, 0u);

  // A failed retry without committing leaves locked state untouched.
  const auto uncommitted = tracker.updated(KEY_CAPSLOCK, false);
  EXPECT_EQ(uncommitted.mods_locked, 0u);
  EXPECT_EQ(tracker.mods_locked, kCapsLockMask);
}

TEST(WaylandVirtualInputTest, CompilesKeymapWithXkbCommonAndAppliesNumLockAndCapsLock) {
  using namespace platf::wayland_virtual_input;

  struct xkb_context;
  struct xkb_keymap;
  struct xkb_state;

  using xkb_context_new_fn = xkb_context *(*)(int);
  using xkb_context_unref_fn = void (*)(xkb_context *);
  using xkb_keymap_new_from_string_fn = xkb_keymap *(*)(xkb_context *, const char *, int, int);
  using xkb_keymap_unref_fn = void (*)(xkb_keymap *);
  using xkb_state_new_fn = xkb_state *(*)(xkb_keymap *);
  using xkb_state_unref_fn = void (*)(xkb_state *);
  using xkb_state_update_mask_fn = int (*)(xkb_state *, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t);
  using xkb_state_key_get_one_sym_fn = std::uint32_t (*)(xkb_state *, std::uint32_t);

  void *handle = ::dlopen("libxkbcommon.so.0", RTLD_LAZY | RTLD_LOCAL);
  ASSERT_NE(handle, nullptr) << ::dlerror();
  auto dl_guard = util::fail_guard([handle]() {
    ::dlclose(handle);
  });

  auto xkb_context_new = reinterpret_cast<xkb_context_new_fn>(::dlsym(handle, "xkb_context_new"));
  auto xkb_context_unref = reinterpret_cast<xkb_context_unref_fn>(::dlsym(handle, "xkb_context_unref"));
  auto xkb_keymap_new_from_string = reinterpret_cast<xkb_keymap_new_from_string_fn>(::dlsym(handle, "xkb_keymap_new_from_string"));
  auto xkb_keymap_unref = reinterpret_cast<xkb_keymap_unref_fn>(::dlsym(handle, "xkb_keymap_unref"));
  auto xkb_state_new = reinterpret_cast<xkb_state_new_fn>(::dlsym(handle, "xkb_state_new"));
  auto xkb_state_unref = reinterpret_cast<xkb_state_unref_fn>(::dlsym(handle, "xkb_state_unref"));
  auto xkb_state_update_mask = reinterpret_cast<xkb_state_update_mask_fn>(::dlsym(handle, "xkb_state_update_mask"));
  auto xkb_state_key_get_one_sym = reinterpret_cast<xkb_state_key_get_one_sym_fn>(::dlsym(handle, "xkb_state_key_get_one_sym"));
  ASSERT_NE(xkb_context_new, nullptr);
  ASSERT_NE(xkb_context_unref, nullptr);
  ASSERT_NE(xkb_keymap_new_from_string, nullptr);
  ASSERT_NE(xkb_keymap_unref, nullptr);
  ASSERT_NE(xkb_state_new, nullptr);
  ASSERT_NE(xkb_state_unref, nullptr);
  ASSERT_NE(xkb_state_update_mask, nullptr);
  ASSERT_NE(xkb_state_key_get_one_sym, nullptr);

  constexpr int kXkbContextNoFlags = 0;
  constexpr int kXkbKeymapFormatTextV1 = 1;
  constexpr int kXkbKeymapCompileNoFlags = 0;

  xkb_context *ctx = xkb_context_new(kXkbContextNoFlags);
  ASSERT_NE(ctx, nullptr);
  auto ctx_guard = util::fail_guard([ctx, xkb_context_unref]() {
    xkb_context_unref(ctx);
  });

  const std::string keymap_str = build_xkb_keymap(0);
  xkb_keymap *keymap = xkb_keymap_new_from_string(ctx, keymap_str.c_str(), kXkbKeymapFormatTextV1, kXkbKeymapCompileNoFlags);
  ASSERT_NE(keymap, nullptr);
  auto keymap_guard = util::fail_guard([keymap, xkb_keymap_unref]() {
    xkb_keymap_unref(keymap);
  });

  xkb_state *state = xkb_state_new(keymap);
  ASSERT_NE(state, nullptr);
  auto state_guard = util::fail_guard([state, xkb_state_unref]() {
    xkb_state_unref(state);
  });

  constexpr std::uint32_t kKeyKp7 = KEY_KP7 + 8;  // <KP7> = 79
  constexpr std::uint32_t kKeyKp0 = KEY_KP0 + 8;  // <KP0> = 90
  constexpr std::uint32_t kKeyKpDot = KEY_KPDOT + 8;  // <KPDL> = 91
  constexpr std::uint32_t kKeyA = KEY_A + 8;  // <AC01> = 38

  modifier_state_tracker_t tracker;
  // Num Lock ON by default -> keypad produces digits and decimal.
  xkb_state_update_mask(state, tracker.mods_depressed, 0, tracker.mods_locked, 0, 0, 0);
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyKp7), 0xffb7u);  // XKB_KEY_KP_7
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyKp0), 0xffb0u);  // XKB_KEY_KP_0
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyKpDot), 0xffaeu);  // XKB_KEY_KP_Decimal

  // Num Lock toggled OFF -> keypad produces navigation keysyms.
  tracker.update(KEY_NUMLOCK, false);
  tracker.update(KEY_NUMLOCK, true);
  xkb_state_update_mask(state, tracker.mods_depressed, 0, tracker.mods_locked, 0, 0, 0);
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyKp7), 0xff95u);  // XKB_KEY_KP_Home
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyKp0), 0xff9eu);  // XKB_KEY_KP_Insert
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyKpDot), 0xff9fu);  // XKB_KEY_KP_Delete

  // Caps Lock ON -> uppercase 'A'; Shift + Caps Lock -> lowercase 'a'.
  xkb_state_update_mask(state, 0, 0, kCapsLockMask, 0, 0, 0);
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyA), 0x0041u);
  xkb_state_update_mask(state, kShiftMask, 0, kCapsLockMask, 0, 0, 0);
  EXPECT_EQ(xkb_state_key_get_one_sym(state, kKeyA), 0x0061u);
}

TEST(WaylandDisplayModeAndClipboardTest, ValidatesModesAndUriHelpers) {
  EXPECT_TRUE(platf::wayland_mode::validate_mode_params(3840, 2160, 60));
  EXPECT_FALSE(platf::wayland_mode::validate_mode_params(1921, 1080, 60));
  EXPECT_FALSE(platf::wayland_mode::validate_mode_params(1920, 1080, 241));
  EXPECT_FALSE(platf::wayland_mode::apply_and_maybe_save(1921, 1080, 60, true));
  EXPECT_FALSE(platf::wayland_mode::has_saved_mode());
  platf::wayland_mode::revert_if_saved();
  EXPECT_FALSE(platf::wayland_mode::has_saved_mode());

  EXPECT_EQ(
    sds::clipboard::helpers::derive_uri_list("copy\nfile:///tmp/a.txt\nfile:///tmp/b.png\n"),
    "file:///tmp/a.txt\r\nfile:///tmp/b.png\r\n"
  );
  EXPECT_EQ(
    sds::clipboard::helpers::normalize_uri_list_offer("# comment\r\nfile:///tmp/a.txt\r\n"),
    "copy\nfile:///tmp/a.txt"
  );

  using platf::wayland_mode::head_candidate_t;
  using platf::wayland_mode::select_target_head_index;
  const std::vector<head_candidate_t> heads {
    {.name = "HEADLESS-1", .enabled = true, .finished = true},
    {.name = "eDP-1", .enabled = false, .finished = false},
    {.name = "DP-1", .enabled = true, .finished = false},
    {.name = "HDMI-A-1", .enabled = true, .finished = false},
  };
  EXPECT_EQ(select_target_head_index(heads, "HDMI-A-1"), 3u);
  // Numeric monitor index skips finished and disabled heads to align with active wl_output indexing.
  EXPECT_EQ(select_target_head_index(heads, "0"), 2u);
  EXPECT_EQ(select_target_head_index(heads, "1"), 3u);
  // Unknown preferred output falls back to first enabled non-finished head.
  EXPECT_EQ(select_target_head_index(heads, "DP-99"), 2u);
  EXPECT_EQ(select_target_head_index(heads), 2u);

  const std::vector<head_candidate_t> disabled_only {
    {.name = "DP-1", .enabled = false, .finished = false},
  };
  EXPECT_EQ(select_target_head_index(disabled_only), 0u);

  const std::vector<head_candidate_t> finished_only {
    {.name = "DP-1", .enabled = true, .finished = true},
  };
  EXPECT_FALSE(select_target_head_index(finished_only).has_value());
}
#endif

#ifdef __linux__
namespace {
  /**
   * @brief RAII guard that sets or unsets an environment variable and restores its prior state on destruction.
   */
  class ScopedEnvVar {
  public:
    /**
     * @brief Save the current value of `name` and apply `value` (or unset if `nullptr`).
     *
     * @param name Environment variable name.
     * @param value Replacement value, or `nullptr` to unset.
     */
    ScopedEnvVar(const char *name, const char *value):
        name_(name) {
      if (const char *prev = std::getenv(name_)) {
        previous_ = std::string(prev);
      }
      if (value) {
        ::setenv(name_, value, 1);
      } else {
        ::unsetenv(name_);
      }
    }

    ~ScopedEnvVar() {
      if (previous_) {
        ::setenv(name_, previous_->c_str(), 1);
      } else {
        ::unsetenv(name_);
      }
    }

    ScopedEnvVar(const ScopedEnvVar &) = delete;
    ScopedEnvVar &operator=(const ScopedEnvVar &) = delete;

  private:
    const char *name_;  ///< Environment variable name.
    std::optional<std::string> previous_;  ///< Original value before override, if set.
  };
}  // namespace

TEST(SessionOverrideTest, PrivateInputReconnectDetectsClosedSocketAndThrottlesFailures) {
  EXPECT_FALSE(platf::private_input::socket_fd_is_alive(-1));

  int fds[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
  EXPECT_TRUE(platf::private_input::socket_fd_is_alive(fds[0]));
  EXPECT_EQ(::close(fds[1]), 0);
  EXPECT_FALSE(platf::private_input::socket_fd_is_alive(fds[0]));
  EXPECT_EQ(::close(fds[0]), 0);

  platf::private_input::reconnect_throttle_t throttle {std::chrono::hours(1)};
  EXPECT_TRUE(throttle.allow_attempt());
  throttle.record_failure();
  EXPECT_FALSE(throttle.allow_attempt());
  EXPECT_TRUE(throttle.allow_attempt(true));
  throttle.record_success();
  EXPECT_TRUE(throttle.allow_attempt());
}

TEST(SessionOverrideTest, PrivateInputLifecycleHooksAreSafeWithoutActiveInput) {
  platf::disconnect_private_input_backends();
  platf::reconnect_private_input_backend("wayland");
  platf::reconnect_private_input_backend("x11");
  platf::reconnect_private_input_backend("");
  #ifdef SUNSHINE_BUILD_WAYLAND
  if (std::getenv("SUNSHINE_PRIVATE_WAYLAND_INPUT") == nullptr) {
    platf::wayland_virtual_input::session_t session;
    EXPECT_FALSE(static_cast<bool>(session));
    EXPECT_FALSE(session.ensure_connected());
    session.move(1, 1);
    session.absolute(10.f, 10.f, 1920, 1080);
    session.button(1, false);
    session.scroll(120, false);
    session.key(0x41, false, false);
    session.unicode("a", 1);
    session.disconnect();
    EXPECT_FALSE(static_cast<bool>(session));
  }
  #endif

  ScopedEnvVar guard_wl {"SUNSHINE_PRIVATE_WAYLAND_INPUT", "wayland-nonexistent"};
  ScopedEnvVar guard_x11 {"SUNSHINE_PRIVATE_X11_INPUT", ":99999"};
  auto active_input = platf::input();
  ASSERT_NE(active_input.get(), nullptr);
  auto client_input = platf::allocate_client_input_context(active_input);
  EXPECT_NE(client_input.get(), nullptr);
  platf::disconnect_private_input_backends();
  platf::reconnect_private_input_backend("wayland");
  platf::reconnect_private_input_backend("x11");
  platf::reconnect_private_input_backend("");
  client_input.reset();
  active_input.reset();
}
#endif

#ifdef SUNSHINE_BUILD_WAYLAND
TEST(SessionOverrideTest, WaylandModifierTrackerSyncLocksAndResyncHelpers) {
  using namespace platf::wayland_virtual_input;
  modifier_state_tracker_t tracker;
  EXPECT_EQ(tracker.mods_locked, kNumLockMask);

  // Depressed Alt stays intact while syncing Num Lock and Caps Lock.
  tracker.update(KEY_LEFTALT, false);
  EXPECT_EQ(tracker.mods_depressed, kAltMask);

  // Hold both lock keys so held_lock_bits is populated before sync_locks clears the synced bits.
  tracker.update(KEY_NUMLOCK, false);
  tracker.update(KEY_CAPSLOCK, false);
  EXPECT_EQ(tracker.mods_locked, kCapsLockMask);
  EXPECT_EQ(tracker.held_lock_bits, (1u << 0) | (1u << 1));

  // Immutable synced_locks() leaves original tracker unchanged.
  const auto staged = tracker.synced_locks(true, std::nullopt);
  EXPECT_EQ(tracker.mods_locked, kCapsLockMask);
  EXPECT_EQ(staged.mods_locked, kCapsLockMask | kNumLockMask);
  EXPECT_EQ(staged.mods_depressed, kAltMask);
  EXPECT_EQ(staged.held_lock_bits, (1u << 0));

  tracker.sync_locks(true, false);
  EXPECT_EQ(tracker.mods_locked, kNumLockMask);
  EXPECT_EQ(tracker.mods_depressed, kAltMask);
  EXPECT_EQ(tracker.held_lock_bits, 0u);

  EXPECT_TRUE(should_pulse_locked_resync(kNumLockMask, true));
  EXPECT_FALSE(should_pulse_locked_resync(kNumLockMask, false));
  EXPECT_FALSE(should_pulse_locked_resync(0, true));

  EXPECT_TRUE(is_focus_changing_key(KEY_LEFTMETA, 0));
  EXPECT_TRUE(is_focus_changing_key(KEY_RIGHTMETA, 0));
  EXPECT_TRUE(is_focus_changing_key(KEY_ESC, 0));
  EXPECT_TRUE(is_focus_changing_key(KEY_ENTER, 0));
  EXPECT_TRUE(is_focus_changing_key(KEY_KPENTER, 0));
  EXPECT_FALSE(is_focus_changing_key(KEY_TAB, 0));
  EXPECT_TRUE(is_focus_changing_key(KEY_TAB, kAltMask));
  EXPECT_FALSE(is_focus_changing_key(KEY_F4, 0));
  EXPECT_TRUE(is_focus_changing_key(KEY_F4, kAltMask));
  EXPECT_FALSE(is_focus_changing_key(KEY_A, kAltMask));
}

TEST(SessionOverrideTest, WaylandKeyPressDeduperSuppressesDuplicatePresses) {
  using namespace platf::wayland_virtual_input;
  key_press_deduper_t deduper;

  EXPECT_TRUE(deduper.should_emit(KEY_A, false));
  deduper.record(KEY_A, false);
  EXPECT_FALSE(deduper.should_emit(KEY_A, false));
  EXPECT_TRUE(deduper.should_emit(KEY_B, false));

  EXPECT_TRUE(deduper.should_emit(KEY_A, true));
  deduper.record(KEY_A, true);
  EXPECT_TRUE(deduper.should_emit(KEY_A, false));

  deduper.record(KEY_A, false);
  EXPECT_FALSE(deduper.should_emit(KEY_A, false));
  deduper.reset();
  EXPECT_TRUE(deduper.should_emit(KEY_A, false));

  // Keycodes outside the 256-slot table always emit.
  EXPECT_TRUE(deduper.should_emit(256, false));
  deduper.record(256, false);
  EXPECT_TRUE(deduper.should_emit(256, false));
}
#endif
