/**
 * @file tests/unit/sds/test_lossless_d3d11_hybrid.cpp
 * @brief Unit tests for D3D11 shared-texture descriptor, hybrid backend forwarding, and stream fallback state.
 */

// test includes
#include "../../tests_common.h"

// standard includes
#include <cstdint>
#include <memory>
#include <vector>

// local includes
#include "src/sds/lossless_codec.h"
#include "src/sds/lossless_gpu_encoder.h"
#include "src/sds/lossless_stream.h"

namespace {
  class fake_d3d11_gpu_backend_t final: public sds::lossless::encoder_backend_t {
  public:
    std::string name() const override {
      return "fake-d3d11-gpu";
    }

    bool is_gpu() const override {
      return true;
    }

    bool supports_d3d11_shared() const override {
      return d3d11_supported;
    }

    void reset() override {
      ++reset_calls;
    }

    bool encode_frame(
      const std::uint8_t *,
      int,
      int width,
      int height,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      sds::lossless::hash_algo_e hash_algo,
      bool force_keyframe,
      std::vector<std::uint8_t> &out_packet,
      sds::lossless::encode_stats_t *
    ) override {
      last_ram_keyframe = force_keyframe;
      emit_minimal_packet(width, height, frame_id, capture_ts_us, hash_algo, force_keyframe, out_packet);
      return true;
    }

    bool encode_frame_d3d11(
      const sds::lossless::d3d11_frame_t &frame,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      sds::lossless::hash_algo_e hash_algo,
      bool force_keyframe,
      std::vector<std::uint8_t> &out_packet,
      sds::lossless::encode_stats_t *
    ) override {
      ++d3d11_calls;
      d3d11_keyframes.push_back(force_keyframe);
      last_frame = frame;
      if (!d3d11_succeeds || hash_algo == sds::lossless::hash_algo_e::blake3) {
        return false;
      }
      emit_minimal_packet(frame.width, frame.height, frame_id, capture_ts_us, hash_algo, force_keyframe, out_packet);
      return true;
    }

    bool d3d11_supported = true;
    bool d3d11_succeeds = true;
    int reset_calls = 0;
    int d3d11_calls = 0;
    bool last_ram_keyframe = false;
    std::vector<bool> d3d11_keyframes;
    sds::lossless::d3d11_frame_t last_frame {};

  private:
    static void emit_minimal_packet(
      int width,
      int height,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      sds::lossless::hash_algo_e hash_algo,
      bool keyframe,
      std::vector<std::uint8_t> &out_packet
    ) {
      sds::lossless::frame_header_t hdr;
      hdr.version = sds::lossless::PROTOCOL_VERSION;
      hdr.flags = (keyframe ? sds::lossless::FLAG_KEYFRAME : 0u) | sds::lossless::FLAG_GPU_ENCODED;
      hdr.frame_id = frame_id;
      hdr.capture_ts_us = capture_ts_us;
      hdr.width = static_cast<std::uint16_t>(width);
      hdr.height = static_cast<std::uint16_t>(height);
      hdr.tile_size = sds::lossless::TILE_SIZE;
      hdr.hash_algo = hash_algo;
      hdr.payload_len = 0;
      out_packet.resize(sds::lossless::HEADER_SIZE);
      sds::lossless::write_frame_header(out_packet.data(), hdr);
    }
  };
}  // namespace

TEST(LosslessD3d11HybridTest, ForwardsD3d11SharedAndInvalidatesCpuReference) {
  auto fake = std::make_unique<fake_d3d11_gpu_backend_t>();
  auto *raw = fake.get();
  auto hybrid = sds::lossless::make_hybrid_encoder_backend(std::move(fake), 100);
  ASSERT_TRUE(hybrid->supports_d3d11_shared());
  EXPECT_FALSE(hybrid->supports_dmabuf());

  constexpr int w = 64;
  constexpr int h = 64;
  std::vector<std::uint8_t> ram(static_cast<std::size_t>(w) * h * 4u, 0x20u);
  std::vector<std::uint8_t> pkt;

  // Frame 1 is the initial keyframe (large_ backend establishes GPU reference).
  ASSERT_TRUE(hybrid->encode_frame(ram.data(), w * 4, w, h, 1, 100, sds::lossless::hash_algo_e::crc32c, false, pkt));

  // Frame 2 has 1 dirty tile (<= 100), so cpu_ encodes it and invalidates large_ref_valid_.
  ram[0] = 0x55u;
  ASSERT_TRUE(hybrid->encode_frame(ram.data(), w * 4, w, h, 2, 150, sds::lossless::hash_algo_e::crc32c, false, pkt));

  // First D3D11 shared frame must force a GPU keyframe because large_ref_valid_ was invalidated.
  int dummy_tex = 0;
  int dummy_handle = 0;
  sds::lossless::d3d11_frame_t d3d11 {};
  d3d11.shared_handle = &dummy_handle;
  d3d11.img_id = 7u;
  d3d11.tex_key = &dummy_tex;
  d3d11.dxgi_format = 87u;  // DXGI_FORMAT_B8G8R8A8_UNORM
  d3d11.width = w;
  d3d11.height = h;
  d3d11.inv_sdr_white_scale = 0.5f;

  ASSERT_TRUE(hybrid->encode_frame_d3d11(d3d11, 3, 200, sds::lossless::hash_algo_e::crc32c, false, pkt));
  ASSERT_EQ(raw->d3d11_calls, 1);
  EXPECT_TRUE(raw->d3d11_keyframes[0]);
  EXPECT_EQ(raw->last_frame.shared_handle, &dummy_handle);
  EXPECT_EQ(raw->last_frame.img_id, 7u);
  EXPECT_EQ(raw->last_frame.tex_key, &dummy_tex);
  EXPECT_EQ(raw->last_frame.dxgi_format, 87u);
  EXPECT_FLOAT_EQ(raw->last_frame.inv_sdr_white_scale, 0.5f);

  // Second D3D11 shared frame should be an inter-frame (force_keyframe=false).
  ASSERT_TRUE(hybrid->encode_frame_d3d11(d3d11, 4, 300, sds::lossless::hash_algo_e::crc32c, false, pkt));
  ASSERT_EQ(raw->d3d11_calls, 2);
  EXPECT_FALSE(raw->d3d11_keyframes[1]);

  // Subsequent RAM frame must emit a keyframe because CPU reference was reset by D3D11 frames.
  ASSERT_TRUE(hybrid->encode_frame(ram.data(), w * 4, w, h, 5, 400, sds::lossless::hash_algo_e::crc32c, false, pkt));
  sds::lossless::frame_header_t parsed_hdr {};
  ASSERT_TRUE(sds::lossless::parse_frame_header(pkt.data(), pkt.size(), parsed_hdr));
  EXPECT_NE(parsed_hdr.flags & sds::lossless::FLAG_KEYFRAME, 0u);
}

TEST(LosslessD3d11HybridTest, FailedD3d11OrBlake3ForcesKeyframeOnRetry) {
  auto fake = std::make_unique<fake_d3d11_gpu_backend_t>();
  auto *raw = fake.get();
  raw->d3d11_succeeds = false;
  auto hybrid = sds::lossless::make_hybrid_encoder_backend(std::move(fake), 100);

  int dummy_tex = 0;
  int dummy_handle = 0;
  sds::lossless::d3d11_frame_t d3d11 {};
  d3d11.shared_handle = &dummy_handle;
  d3d11.img_id = 1u;
  d3d11.tex_key = &dummy_tex;
  d3d11.dxgi_format = 10u;  // DXGI_FORMAT_R16G16B16A16_FLOAT
  d3d11.width = 64;
  d3d11.height = 64;
  d3d11.inv_sdr_white_scale = 0.25f;

  std::vector<std::uint8_t> pkt;
  EXPECT_FALSE(hybrid->encode_frame_d3d11(d3d11, 1, 100, sds::lossless::hash_algo_e::crc32c, false, pkt));

  raw->d3d11_succeeds = true;
  EXPECT_FALSE(hybrid->encode_frame_d3d11(d3d11, 2, 150, sds::lossless::hash_algo_e::blake3, false, pkt));

  EXPECT_TRUE(hybrid->encode_frame_d3d11(d3d11, 3, 200, sds::lossless::hash_algo_e::crc32c, false, pkt));
  ASSERT_EQ(raw->d3d11_keyframes.size(), 3u);
  EXPECT_TRUE(raw->d3d11_keyframes[2]);
}

TEST(LosslessD3d11HybridTest, StreamSubmitRejectsInvalidD3d11DescriptorSafely) {
  sds::lossless::lossless_stream_t stream;
  stream.configure_session("client-cert-d3d11", sds::lossless::hash_algo_e::crc32c, "cpu");
  stream.set_active(true);

  EXPECT_FALSE(stream.d3d11_failed());
  auto owner = std::make_shared<int>(42);
  sds::lossless::d3d11_frame_t invalid {};
  invalid.width = 64;
  invalid.height = 64;
  // Missing shared_handle and tex_key: ignored before queuing.
  stream.submit_d3d11_frame(owner, invalid, 1000);
  EXPECT_FALSE(stream.d3d11_failed());

  stream.set_active(false);
  stream.shutdown();
}
