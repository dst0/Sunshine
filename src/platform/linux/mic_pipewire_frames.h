/**
 * @file src/platform/linux/mic_pipewire_frames.h
 * @brief Buffer sizing for the PipeWire virtual microphone, kept apart from the stream so it can be unit tested.
 */
#pragma once

// standard includes
#include <cstdint>
#include <string_view>

#ifdef SUNSHINE_MIC_PIPEWIRE
  // lib includes
  #include <pipewire/stream.h>
  #include <pipewire/version.h>

  /**
   * @brief Whether the PipeWire headers in use declare `pw_buffer::requested` (added in PipeWire 0.3.49).
   */
  #define SDS_PIPEWIRE_HAS_BUFFER_REQUESTED PW_CHECK_VERSION(0, 3, 49)
#endif

namespace sds::mic::linux_sinks::pipewire_frames {
  /**
   * @brief Quantum the stream asks the graph for through `node.latency` (20 ms at 48 kHz).
   */
  inline constexpr std::uint32_t LATENCY_FRAMES = 960;

  /**
   * @brief `node.latency` property value: LATENCY_FRAMES over the 48 kHz stream rate.
   */
  inline constexpr std::string_view NODE_LATENCY = "960/48000";

  /**
   * @brief Number of frames to write into one dequeued buffer.
   *
   * @param maxsize_bytes Size of the buffer's data plane in bytes.
   * @param stride Bytes per frame.
   * @param requested Frames the graph asked for, or 0 when it gave no hint.
   * @return `requested` capped to the buffer, or the whole buffer when there is no hint.
   */
  constexpr std::uint32_t frames_to_write(std::uint32_t maxsize_bytes, std::uint32_t stride, std::uint64_t requested) noexcept {
    if (stride == 0) {
      return 0;
    }
    const std::uint32_t capacity = maxsize_bytes / stride;
    if (requested > 0 && requested < capacity) {
      return static_cast<std::uint32_t>(requested);
    }
    return capacity;
  }

#ifdef SUNSHINE_MIC_PIPEWIRE
  /**
   * @brief Frame-count hint for a dequeued buffer.
   *
   * PipeWire older than 0.3.49 has no `pw_buffer::requested`. There the hint is our `node.latency` quantum: while
   * this stream runs, the graph quantum is at most that, so one cycle never needs more frames.
   *
   * @param buffer Buffer returned by `pw_stream_dequeue_buffer`.
   * @return Frames the graph asked for (0 when it gave no hint), or LATENCY_FRAMES on older PipeWire.
   */
  inline std::uint64_t requested_frames(const struct pw_buffer &buffer) noexcept {
  #if SDS_PIPEWIRE_HAS_BUFFER_REQUESTED
    return buffer.requested;
  #else
    static_cast<void>(buffer);
    return LATENCY_FRAMES;
  #endif
  }
#endif
}  // namespace sds::mic::linux_sinks::pipewire_frames
