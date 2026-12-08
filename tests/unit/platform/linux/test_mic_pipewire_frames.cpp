/**
 * @file tests/unit/platform/linux/test_mic_pipewire_frames.cpp
 * @brief Test buffer sizing for the PipeWire virtual microphone, including the PipeWire < 0.3.49 fallback.
 */
// test includes
#include "../../../tests_common.h"

// standard includes
#include <cstdint>
#include <limits>
#include <string>

// local includes
#include "src/platform/linux/mic_pipewire_frames.h"
#include "src/sds/mic.h"

namespace pipewire_frames = sds::mic::linux_sinks::pipewire_frames;

namespace {
  constexpr std::uint32_t STRIDE = sizeof(std::int16_t);  ///< Mono S16 frame size used by the sink.
  constexpr std::uint32_t BUFFER_BYTES = 8192 * STRIDE;  ///< A typical 8192-frame PipeWire audio buffer.
}  // namespace

TEST(SdsMicPipewireFramesTest, UsesRequestedFramesWhenTheyFitTheBuffer) {
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 256), 256u);
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 1), 1u);
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 8191), 8191u);
}

TEST(SdsMicPipewireFramesTest, CapsRequestedFramesToTheBuffer) {
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 8192), 8192u);
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 8193), 8192u);
  // A request above 32 bits must not wrap into a small frame count.
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, (std::uint64_t {1} << 32) + 16), 8192u);
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, std::numeric_limits<std::uint64_t>::max()), 8192u);
}

TEST(SdsMicPipewireFramesTest, WritesTheWholeBufferWithoutAHint) {
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 0), 8192u);
}

TEST(SdsMicPipewireFramesTest, IgnoresPartialTrailingFramesAndBadStrides) {
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES + 1, STRIDE, 0), 8192u);
  EXPECT_EQ(pipewire_frames::frames_to_write(1, STRIDE, 0), 0u);
  EXPECT_EQ(pipewire_frames::frames_to_write(0, STRIDE, 480), 0u);
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, 0, 480), 0u);
}

TEST(SdsMicPipewireFramesTest, FallbackHintWritesOneLatencyQuantum) {
  // PipeWire < 0.3.49 gives no hint, so the sink passes LATENCY_FRAMES: one 20 ms quantum, never the whole buffer.
  EXPECT_EQ(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, pipewire_frames::LATENCY_FRAMES), 960u);
  // A buffer smaller than one quantum is still written in full.
  EXPECT_EQ(pipewire_frames::frames_to_write(512 * STRIDE, STRIDE, pipewire_frames::LATENCY_FRAMES), 512u);
}

TEST(SdsMicPipewireFramesTest, NodeLatencyMatchesTheFallbackQuantum) {
  const auto expected = std::to_string(pipewire_frames::LATENCY_FRAMES) + "/" + std::to_string(sds::mic::SAMPLE_RATE);
  EXPECT_EQ(std::string {pipewire_frames::NODE_LATENCY}, expected);
  EXPECT_EQ(pipewire_frames::LATENCY_FRAMES * 1000 / sds::mic::SAMPLE_RATE, 20u);
}

static_assert(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 480) == 480);
static_assert(pipewire_frames::frames_to_write(BUFFER_BYTES, STRIDE, 0) == 8192);

#ifdef SUNSHINE_MIC_PIPEWIRE
namespace {
  template<class Buffer>
  concept has_requested_field = requires(const Buffer &buffer) { buffer.requested; };
}  // namespace

// The version guard must agree with the pw_buffer layout of the PipeWire headers this build uses.
static_assert(has_requested_field<struct pw_buffer> == static_cast<bool>(SDS_PIPEWIRE_HAS_BUFFER_REQUESTED));

TEST(SdsMicPipewireFramesTest, RequestedHintFollowsThePipewireHeaders) {
  struct pw_buffer buffer {};
  #if SDS_PIPEWIRE_HAS_BUFFER_REQUESTED
  buffer.requested = 480;
  EXPECT_EQ(pipewire_frames::requested_frames(buffer), 480u);
  buffer.requested = 0;
  EXPECT_EQ(pipewire_frames::requested_frames(buffer), 0u);
  #else
  EXPECT_EQ(pipewire_frames::requested_frames(buffer), pipewire_frames::LATENCY_FRAMES);
  #endif
}
#endif
