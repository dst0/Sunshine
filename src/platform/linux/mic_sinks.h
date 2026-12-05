/**
 * @file src/platform/linux/mic_sinks.h
 * @brief Linux virtual microphone backends for microphone passthrough.
 */
#pragma once

// standard includes
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

// local includes
#include "src/sds/mic.h"

namespace sds::mic::linux_sinks {
  constexpr auto NODE_NAME = "sunshine-mic";  ///< PipeWire node name / PulseAudio source name.
  constexpr auto NODE_DESCRIPTION = "Moonlight Microphone";  ///< Human-readable device name.

  /**
   * @brief Whether a PipeWire daemon is reachable (always false without PipeWire support).
   *
   * @return True when a PipeWire core connection succeeds.
   */
  bool pipewire_available();

  /**
   * @brief Create a PipeWire `Audio/Source` stream sink.
   *
   * @return Sink, or nullptr without PipeWire support.
   */
  std::unique_ptr<sink_t> make_pipewire_sink();

  /**
   * @brief Whether a PulseAudio server is reachable.
   *
   * @return True when a PulseAudio context reaches the ready state.
   */
  bool pulse_available();

  /**
   * @brief Create a PulseAudio null-sink + remap-source sink.
   *
   * @return Sink.
   */
  std::unique_ptr<sink_t> make_pulse_sink();

  /**
   * @brief Flags of the PulseAudio playback stream that feeds the virtual microphone.
   * @details Includes `PA_STREAM_DONT_MOVE`: if the null sink disappears, the server kills the
   *          stream instead of letting `module-rescue-streams` move it (and the client's
   *          microphone audio) to the host speakers.
   *
   * @return `pa_stream_flags_t` value.
   */
  unsigned pulse_playback_stream_flags();

  /**
   * @brief Reference count for the PulseAudio virtual microphone modules shared by all sessions.
   * @details The modules use fixed names, so concurrent sessions share one null sink and remap
   *          source; only the last session to stop unloads them, so stopping one session never
   *          pulls the sink from under another session's playback stream.
   */
  class shared_modules_t {
  public:
    using load_fn = std::function<std::optional<std::vector<std::uint32_t>>()>;  ///< Loads the modules, returning their indices.
    using unload_fn = std::function<void(const std::vector<std::uint32_t> &)>;  ///< Unloads module indices (last first).

    /**
     * @brief Register a user, loading the modules when it is the first one.
     *
     * @param load Loader called only for the first user.
     * @return `false` (and no registration) when loading failed.
     */
    bool acquire(const load_fn &load);

    /**
     * @brief Unregister a user, unloading the modules when it was the last one.
     *
     * @param unload Unloader called only for the last user.
     */
    void release(const unload_fn &unload);

    /**
     * @brief Current number of users.
     *
     * @return Users.
     */
    std::size_t users() const;

  private:
    mutable std::mutex _mutex;  ///< Guards the state below and serializes loading/unloading.
    std::size_t _users = 0;  ///< Registered sessions.
    std::vector<std::uint32_t> _modules;  ///< Loaded module indices.
  };

  /**
   * @brief Process-wide registry used by the PulseAudio sink.
   *
   * @return Registry.
   */
  shared_modules_t &pulse_modules();
}  // namespace sds::mic::linux_sinks
