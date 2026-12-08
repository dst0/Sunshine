/**
 * @file src/sds/metrics.h
 * @brief Non-blocking, cached resource-usage sampler for Sunshine's own process (`GET /sds/v1/metrics`).
 */
#pragma once

// standard includes
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sds {
  /**
   * @brief Point-in-time resource usage snapshot for Sunshine's own process.
   */
  struct process_metrics_t {
    std::optional<double> cpu_percent;  ///< Normalized 0..100% CPU usage across logical CPUs.
    std::optional<double> gpu_percent;  ///< 0..100% GPU usage attributed to this process, if available.
    std::optional<std::uint64_t> ram_bytes;  ///< Resident / physical memory footprint in bytes.
    std::optional<std::uint64_t> vram_bytes;  ///< GPU video memory attributed to this process, if available.
  };

  /**
   * @brief Parsed aggregate values from Linux `/proc/self/fdinfo` DRM entries.
   */
  struct drm_fdinfo_sample_t {
    std::optional<std::uint64_t> vram_bytes;  ///< Total resident/allocated VRAM across unique DRM client IDs.
    std::optional<std::uint64_t> engine_time_ns;  ///< Cumulative DRM GPU engine busy time in nanoseconds.
  };

  /**
   * @brief Parse `VmRSS` in bytes from `/proc/self/status` contents.
   *
   * @param status_text Contents of `/proc/self/status`.
   * @return Resident set size in bytes when present and valid.
   */
  std::optional<std::uint64_t> parse_proc_status_rss_bytes(std::string_view status_text);

  /**
   * @brief Aggregate VRAM and GPU engine busy time across Linux `fdinfo` entries,
   *        deduplicating repeated file descriptors that share the same `drm-client-id`.
   *
   * @param fdinfo_contents Text contents of candidate `fdinfo` files.
   * @return Aggregated DRM metrics when any DRM entries are found.
   */
  drm_fdinfo_sample_t parse_linux_drm_fdinfo_entries(const std::vector<std::string> &fdinfo_contents);

  /**
   * @brief Thread-safe, cached sampler that inspects ONLY the current Sunshine process.
   *
   * Never spawns subprocesses, never enumerates other host processes, and caches results for
   * `min_sample_interval` (default 1000 ms) so repeated polls remain cheap and non-blocking.
   */
  class process_metrics_sampler_t {
  public:
    using clock = std::chrono::steady_clock;

    /**
     * @brief Construct a sampler and seed the baseline CPU timestamp.
     *
     * @param min_sample_interval Minimum interval between OS metric reads.
     */
    explicit process_metrics_sampler_t(std::chrono::milliseconds min_sample_interval = std::chrono::milliseconds {1000});

    /**
     * @brief Return a fresh or cached snapshot for the current Sunshine process.
     *
     * @param force_refresh Bypass the cache TTL when `true` (used in unit tests).
     * @return Current resource metrics for this process.
     */
    process_metrics_t sample(bool force_refresh = false);

  private:
    std::chrono::milliseconds min_sample_interval_;
    std::mutex mutex_;
    bool has_cached_ = false;
    clock::time_point last_sample_time_ {};
    process_metrics_t cached_ {};

    std::uint64_t prev_cpu_ns_ = 0;
    bool has_prev_cpu_ = false;
#ifdef __linux__
    std::uint64_t prev_drm_engine_ns_ = 0;
    bool has_prev_drm_engine_ = false;
#endif
    std::vector<std::uint64_t> last_nvml_timestamps_us_;
  };
}  // namespace sds
