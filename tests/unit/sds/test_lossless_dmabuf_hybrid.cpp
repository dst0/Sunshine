/**
 * @file tests/unit/sds/test_lossless_dmabuf_hybrid.cpp
 * @brief Unit tests for hybrid backend DMA-BUF forwarding and reference invalidation.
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

namespace {
  class fake_dmabuf_gpu_backend_t final: public sds::lossless::encoder_backend_t {
  public:
    std::string name() const override {
      return "fake-dmabuf-gpu";
    }

    bool is_gpu() const override {
      return true;
    }

    std::string device_info() const override {
      return "FakeGPU (render=/dev/dri/renderD128)";
    }

    bool supports_dmabuf() const override {
      return dmabuf_supported;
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

    bool encode_frame_dmabuf(
      const sds::lossless::dmabuf_frame_t &frame,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      sds::lossless::hash_algo_e hash_algo,
      bool force_keyframe,
      std::vector<std::uint8_t> &out_packet,
      sds::lossless::encode_stats_t *
    ) override {
      ++dmabuf_calls;
      dmabuf_keyframes.push_back(force_keyframe);
      if (!dmabuf_succeeds) {
        return false;
      }
      emit_minimal_packet(frame.width, frame.height, frame_id, capture_ts_us, hash_algo, force_keyframe, out_packet);
      return true;
    }

    bool dmabuf_supported = true;
    bool dmabuf_succeeds = true;
    int reset_calls = 0;
    int dmabuf_calls = 0;
    bool last_ram_keyframe = false;
    std::vector<bool> dmabuf_keyframes;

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

TEST(LosslessDmabufHybridTest, ForwardsDmabufAndInvalidatesCpuReference) {
  auto fake = std::make_unique<fake_dmabuf_gpu_backend_t>();
  auto *raw = fake.get();
  auto hybrid = sds::lossless::make_hybrid_encoder_backend(std::move(fake), 100);
  ASSERT_TRUE(hybrid->supports_dmabuf());
  EXPECT_EQ(hybrid->device_info(), "FakeGPU (render=/dev/dri/renderD128)");

  constexpr int w = 64;
  constexpr int h = 64;
  std::vector<std::uint8_t> ram(static_cast<std::size_t>(w) * h * 4u, 0x20u);
  std::vector<std::uint8_t> pkt;

  // Frame 1 is the initial keyframe (large_ backend establishes GPU reference).
  ASSERT_TRUE(hybrid->encode_frame(ram.data(), w * 4, w, h, 1, 100, sds::lossless::hash_algo_e::none, false, pkt));

  // Frame 2 has 1 dirty tile (<= 100), so cpu_ encodes it and invalidates large_ref_valid_.
  ram[0] = 0x55u;
  ASSERT_TRUE(hybrid->encode_frame(ram.data(), w * 4, w, h, 2, 150, sds::lossless::hash_algo_e::none, false, pkt));

  // First DMA-BUF frame must force a GPU keyframe because large_ref_valid_ was invalidated.
  sds::lossless::dmabuf_frame_t dmabuf {};
  dmabuf.fourcc = 0x34325258u;
  dmabuf.width = w;
  dmabuf.height = h;
  dmabuf.plane_count = 1;
  dmabuf.fds[0] = 3;
  dmabuf.pitches[0] = w * 4;
  ASSERT_TRUE(hybrid->encode_frame_dmabuf(dmabuf, 3, 200, sds::lossless::hash_algo_e::none, false, pkt));
  ASSERT_EQ(raw->dmabuf_calls, 1);
  EXPECT_TRUE(raw->dmabuf_keyframes[0]);

  // Second DMA-BUF frame should be an inter-frame (force_keyframe=false).
  ASSERT_TRUE(hybrid->encode_frame_dmabuf(dmabuf, 4, 300, sds::lossless::hash_algo_e::none, false, pkt));
  ASSERT_EQ(raw->dmabuf_calls, 2);
  EXPECT_FALSE(raw->dmabuf_keyframes[1]);

  // Subsequent RAM frame must emit a keyframe because CPU reference was reset by DMA-BUF frames.
  ASSERT_TRUE(hybrid->encode_frame(ram.data(), w * 4, w, h, 5, 400, sds::lossless::hash_algo_e::none, false, pkt));
  sds::lossless::frame_header_t parsed_hdr {};
  ASSERT_TRUE(sds::lossless::parse_frame_header(pkt.data(), pkt.size(), parsed_hdr));
  EXPECT_NE(parsed_hdr.flags & sds::lossless::FLAG_KEYFRAME, 0u);
}

TEST(LosslessDmabufHybridTest, FailedDmabufForcesKeyframeOnRetry) {
  auto fake = std::make_unique<fake_dmabuf_gpu_backend_t>();
  auto *raw = fake.get();
  raw->dmabuf_succeeds = false;
  auto hybrid = sds::lossless::make_hybrid_encoder_backend(std::move(fake), 100);

  sds::lossless::dmabuf_frame_t dmabuf {};
  dmabuf.width = 64;
  dmabuf.height = 64;
  dmabuf.plane_count = 1;
  dmabuf.fds[0] = 3;
  dmabuf.pitches[0] = 64 * 4;
  std::vector<std::uint8_t> pkt;
  EXPECT_FALSE(hybrid->encode_frame_dmabuf(dmabuf, 1, 100, sds::lossless::hash_algo_e::none, false, pkt));

  raw->dmabuf_succeeds = true;
  EXPECT_TRUE(hybrid->encode_frame_dmabuf(dmabuf, 2, 200, sds::lossless::hash_algo_e::none, false, pkt));
  ASSERT_EQ(raw->dmabuf_keyframes.size(), 2u);
  EXPECT_TRUE(raw->dmabuf_keyframes[1]);
}
