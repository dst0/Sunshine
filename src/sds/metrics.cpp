/**
 * @file src/sds/metrics.cpp
 * @brief Cached self-process resource-usage sampler for `GET /sds/v1/metrics`.
 */
// standard includes
#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <set>
#include <sstream>
#include <thread>
#include <vector>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #ifndef PSAPI_VERSION
    #define PSAPI_VERSION 2
  #endif
  // windows.h must come before psapi.h
  // clang-format off
  #include <windows.h>
  #include <dxgi1_4.h>
  #include <psapi.h>
// clang-format on
#elif defined(__APPLE__)
  #include <libproc.h>
  #include <mach/mach_time.h>
  #include <sys/resource.h>
  #include <unistd.h>
#elif defined(__linux__)
  #include <dirent.h>
  #include <dlfcn.h>
  #include <unistd.h>
#elif defined(__FreeBSD__)
  // sys/types.h must precede sys/sysctl.h and sys/user.h on FreeBSD
  // clang-format off
  #include <sys/types.h>
  #include <sys/resource.h>
  #include <sys/sysctl.h>
  #include <sys/user.h>
  #include <unistd.h>
// clang-format on
#endif

// local includes
#include "metrics.h"

namespace sds {
  namespace {
    /**
     * @brief Trim leading and trailing ASCII whitespace.
     */
    std::string_view trim_ws(std::string_view text) {
      const auto first = text.find_first_not_of(" \t\r\n");
      if (first == std::string_view::npos) {
        return {};
      }
      const auto last = text.find_last_not_of(" \t\r\n");
      return text.substr(first, last - first + 1);
    }

    /**
     * @brief Parse an unsigned integer value plus optional binary/metric unit suffix (B, KiB, MiB, GiB, KB, MB, GB).
     */
    std::optional<std::uint64_t> parse_size_with_unit(std::string_view raw) {
      const auto s = trim_ws(raw);
      if (s.empty()) {
        return std::nullopt;
      }
      std::size_t idx = 0;
      while (idx < s.size() && (s[idx] >= '0' && s[idx] <= '9')) {
        ++idx;
      }
      if (idx == 0) {
        return std::nullopt;
      }
      std::uint64_t val = 0;
      const auto [ptr, ec] = std::from_chars(s.data(), s.data() + idx, val);
      if (ec != std::errc {} || ptr != s.data() + idx) {
        return std::nullopt;
      }
      const auto unit = trim_ws(s.substr(idx));
      std::uint64_t mul = 1;
      if (unit.empty() || unit == "B") {
        mul = 1;
      } else if (unit == "KiB" || unit == "kB" || unit == "KB") {
        mul = 1024ULL;
      } else if (unit == "MiB" || unit == "MB") {
        mul = 1024ULL * 1024ULL;
      } else if (unit == "GiB" || unit == "GB") {
        mul = 1024ULL * 1024ULL * 1024ULL;
      } else {
        return std::nullopt;
      }
      if (val > std::numeric_limits<std::uint64_t>::max() / mul) {
        return std::nullopt;
      }
      return val * mul;
    }

    /**
     * @brief Parse a non-negative integer optionally followed by `" ns"`.
     */
    std::optional<std::uint64_t> parse_ns_value(std::string_view raw) {
      const auto s = trim_ws(raw);
      if (s.empty()) {
        return std::nullopt;
      }
      std::size_t idx = 0;
      while (idx < s.size() && (s[idx] >= '0' && s[idx] <= '9')) {
        ++idx;
      }
      if (idx == 0) {
        return std::nullopt;
      }
      std::uint64_t val = 0;
      const auto [ptr, ec] = std::from_chars(s.data(), s.data() + idx, val);
      if (ec != std::errc {} || ptr != s.data() + idx) {
        return std::nullopt;
      }
      const auto unit = trim_ws(s.substr(idx));
      if (!unit.empty() && unit != "ns") {
        return std::nullopt;
      }
      return val;
    }

    double round_tenths(double v) {
      return std::round(std::clamp(v, 0.0, 100.0) * 10.0) / 10.0;
    }

#if defined(__linux__)
    bool read_small_file(const char *path, std::string &out, std::size_t max_bytes = 64 * 1024) {
      std::ifstream file(path, std::ios::in | std::ios::binary);
      if (!file.is_open()) {
        return false;
      }
      out.clear();
      out.resize(max_bytes);
      file.read(out.data(), static_cast<std::streamsize>(max_bytes));
      out.resize(static_cast<std::size_t>(file.gcount()));
      return !out.empty();
    }

    std::optional<std::uint64_t> read_linux_self_cpu_ns() {
      std::string stat_text;
      if (!read_small_file("/proc/self/stat", stat_text, 4096)) {
        return std::nullopt;
      }
      const auto rparen = stat_text.rfind(')');
      if (rparen == std::string::npos || rparen + 2 >= stat_text.size()) {
        return std::nullopt;
      }
      std::istringstream iss(stat_text.substr(rparen + 2));
      std::string token;
      // Field 3 is state (index 0 after ") "), field 14 is utime (index 11), field 15 is stime (index 12).
      std::uint64_t utime = 0;
      std::uint64_t stime = 0;
      for (int i = 0; i <= 12; ++i) {
        if (!(iss >> token)) {
          return std::nullopt;
        }
        if (i == 11) {
          const auto [p, ec] = std::from_chars(token.data(), token.data() + token.size(), utime);
          if (ec != std::errc {}) {
            return std::nullopt;
          }
        } else if (i == 12) {
          const auto [p, ec] = std::from_chars(token.data(), token.data() + token.size(), stime);
          if (ec != std::errc {}) {
            return std::nullopt;
          }
        }
      }
      const long clk_tck = ::sysconf(_SC_CLK_TCK);
      if (clk_tck <= 0) {
        return std::nullopt;
      }
      const std::uint64_t total_ticks = utime + stime;
      const double ns = (static_cast<double>(total_ticks) * 1'000'000'000.0) / static_cast<double>(clk_tck);
      return static_cast<std::uint64_t>(ns);
    }

    std::vector<std::string> read_linux_self_fdinfo_files() {
      std::vector<std::string> result;
      DIR *dir = ::opendir("/proc/self/fdinfo");
      if (!dir) {
        return result;
      }
      constexpr std::size_t MAX_FILES = 256;
      struct dirent *ent = nullptr;
      std::string content;
      while ((ent = ::readdir(dir)) != nullptr && result.size() < MAX_FILES) {
        if (ent->d_name[0] == '.') {
          continue;
        }
        std::string path = "/proc/self/fdinfo/";
        path += ent->d_name;
        if (read_small_file(path.c_str(), content, 16 * 1024)) {
          if (content.find("drm-") != std::string::npos) {
            result.push_back(std::move(content));
          }
        }
      }
      ::closedir(dir);
      return result;
    }

    /**
     * @brief Best-effort read-only NVML sampler for NVIDIA GPUs on Linux, strictly filtered to `getpid()`.
     */
    struct nvml_loader_t {
      using nvmlReturn_t = int;
      using nvmlDevice_t = void *;

      struct nvmlProcessInfo_v2_t {
        unsigned int pid;
        unsigned long long usedGpuMemory;
        unsigned int gpuInstanceId;
        unsigned int computeInstanceId;
      };

      struct nvmlProcessUtilizationSample_t {
        unsigned int pid;
        unsigned long long timeStamp;
        unsigned int smUtil;
        unsigned int memUtil;
        unsigned int encUtil;
        unsigned int decUtil;
      };

      using init_fn_t = nvmlReturn_t (*)();
      using count_fn_t = nvmlReturn_t (*)(unsigned int *);
      using handle_fn_t = nvmlReturn_t (*)(unsigned int, nvmlDevice_t *);
      using gfx_procs_fn_t = nvmlReturn_t (*)(nvmlDevice_t, unsigned int *, nvmlProcessInfo_v2_t *);
      using util_fn_t = nvmlReturn_t (*)(nvmlDevice_t, nvmlProcessUtilizationSample_t *, unsigned int *, unsigned long long);

      void *lib = nullptr;
      bool initialized = false;
      count_fn_t device_get_count = nullptr;
      handle_fn_t device_get_handle = nullptr;
      gfx_procs_fn_t get_gfx_procs = nullptr;
      gfx_procs_fn_t get_compute_procs = nullptr;
      util_fn_t get_proc_util = nullptr;

      nvml_loader_t() {
        lib = ::dlopen("libnvidia-ml.so.1", RTLD_LAZY | RTLD_LOCAL);
        if (!lib) {
          return;
        }
        auto init_fn = reinterpret_cast<init_fn_t>(::dlsym(lib, "nvmlInit_v2"));
        device_get_count = reinterpret_cast<count_fn_t>(::dlsym(lib, "nvmlDeviceGetCount_v2"));
        device_get_handle = reinterpret_cast<handle_fn_t>(::dlsym(lib, "nvmlDeviceGetHandleByIndex_v2"));
        get_gfx_procs = reinterpret_cast<gfx_procs_fn_t>(::dlsym(lib, "nvmlDeviceGetGraphicsRunningProcesses_v3"));
        get_compute_procs = reinterpret_cast<gfx_procs_fn_t>(::dlsym(lib, "nvmlDeviceGetComputeRunningProcesses_v3"));
        get_proc_util = reinterpret_cast<util_fn_t>(::dlsym(lib, "nvmlDeviceGetProcessUtilization"));
        if (!init_fn || !device_get_count || !device_get_handle) {
          return;
        }
        if (init_fn() == 0) {
          initialized = true;
        }
      }

      void query_self(
        std::vector<std::uint64_t> &last_timestamps_us,
        std::optional<std::uint64_t> &vram_out,
        std::optional<double> &gpu_out
      ) const {
        if (!initialized) {
          return;
        }
        unsigned int count = 0;
        if (device_get_count(&count) != 0 || count == 0 || count > 16) {
          return;
        }
        if (last_timestamps_us.size() < count) {
          last_timestamps_us.resize(count, 0);
        }
        constexpr int kNvmlErrorNotFound = 6;
        constexpr int kNvmlErrorInsufficientSize = 7;

        const unsigned int self_pid = static_cast<unsigned int>(::getpid());
        std::uint64_t total_vram = 0;
        bool found_vram = false;
        unsigned int max_util = 0;
        bool found_util = false;
        bool util_query_supported = false;

        for (unsigned int idx = 0; idx < count; ++idx) {
          nvmlDevice_t dev = nullptr;
          if (device_get_handle(idx, &dev) != 0 || !dev) {
            continue;
          }
          bool active_on_dev = false;
          auto scan_procs = [&](gfx_procs_fn_t fn) {
            if (!fn) {
              return;
            }
            unsigned int n = 64;
            std::vector<nvmlProcessInfo_v2_t> infos(n);
            int rc = fn(dev, &n, infos.data());
            if (rc == kNvmlErrorInsufficientSize && n > 64 && n <= 512) {
              infos.resize(n);
              rc = fn(dev, &n, infos.data());
            }
            if (rc == 0) {
              for (unsigned int i = 0; i < n; ++i) {
                if (infos[i].pid == self_pid) {
                  active_on_dev = true;
                  if (infos[i].usedGpuMemory != ~0ULL) {
                    total_vram += infos[i].usedGpuMemory;
                    found_vram = true;
                  }
                }
              }
            }
          };
          scan_procs(get_gfx_procs);
          scan_procs(get_compute_procs);

          if (get_proc_util) {
            unsigned int n = 64;
            std::vector<nvmlProcessUtilizationSample_t> samples(n);
            std::uint64_t &dev_ts = last_timestamps_us[idx];
            int rc = get_proc_util(dev, samples.data(), &n, dev_ts);
            if (rc == kNvmlErrorInsufficientSize && n > 64 && n <= 512) {
              samples.resize(n);
              rc = get_proc_util(dev, samples.data(), &n, dev_ts);
            }
            if (rc == 0) {
              if (active_on_dev) {
                util_query_supported = true;
              }
              std::uint64_t newest_ts = dev_ts;
              for (unsigned int i = 0; i < n; ++i) {
                newest_ts = std::max(newest_ts, static_cast<std::uint64_t>(samples[i].timeStamp));
                if (samples[i].pid == self_pid) {
                  const unsigned int busy = std::max({samples[i].smUtil, samples[i].encUtil, samples[i].decUtil});
                  max_util = std::max(max_util, std::min(busy, 100u));
                  found_util = true;
                  util_query_supported = true;
                }
              }
              dev_ts = newest_ts;
            } else if (rc == kNvmlErrorNotFound && active_on_dev) {
              util_query_supported = true;
            }
          }
        }
        if (found_vram) {
          vram_out = total_vram;
        }
        if (found_util) {
          gpu_out = round_tenths(static_cast<double>(max_util));
        } else if (util_query_supported) {
          gpu_out = 0.0;
        }
      }
    };

    const nvml_loader_t &nvml_loader() {
      static const nvml_loader_t loader;
      return loader;
    }
#elif defined(__APPLE__)
    std::optional<std::uint64_t> mach_time_to_ns(std::uint64_t ticks) {
      mach_timebase_info_data_t tb {};
      if (mach_timebase_info(&tb) != KERN_SUCCESS || tb.denom == 0) {
        return std::nullopt;
      }
      return static_cast<std::uint64_t>((static_cast<__uint128_t>(ticks) * tb.numer) / tb.denom);
    }
#endif
  }  // namespace

  std::optional<std::uint64_t> parse_proc_status_rss_bytes(std::string_view status_text) {
    std::size_t pos = 0;
    while (pos < status_text.size()) {
      const auto nl = status_text.find('\n', pos);
      const auto line = (nl == std::string_view::npos) ? status_text.substr(pos) : status_text.substr(pos, nl - pos);
      pos = (nl == std::string_view::npos) ? status_text.size() : nl + 1;

      if (line.starts_with("VmRSS:")) {
        return parse_size_with_unit(line.substr(6));
      }
    }
    return std::nullopt;
  }

  drm_fdinfo_sample_t parse_linux_drm_fdinfo_entries(const std::vector<std::string> &fdinfo_contents) {
    drm_fdinfo_sample_t out;
    std::set<std::string> seen_clients;
    std::uint64_t total_vram = 0;
    bool has_vram = false;
    std::uint64_t total_engine_ns = 0;
    bool has_engine = false;

    for (std::size_t idx = 0; idx < fdinfo_contents.size(); ++idx) {
      const std::string_view text = fdinfo_contents[idx];
      std::string drm_driver;
      std::string client_id;
      std::optional<std::uint64_t> entry_resident_vram;
      std::optional<std::uint64_t> entry_memory_vram;
      std::uint64_t entry_engine_ns = 0;
      bool entry_has_engine = false;

      std::size_t pos = 0;
      while (pos < text.size()) {
        const auto nl = text.find('\n', pos);
        const auto line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;

        const auto colon = line.find(':');
        if (colon == std::string_view::npos) {
          continue;
        }
        const auto key = trim_ws(line.substr(0, colon));
        const auto val = trim_ws(line.substr(colon + 1));
        if (key == "drm-driver") {
          drm_driver = std::string(val);
        } else if (key == "drm-client-id") {
          client_id = std::string(val);
        } else if (key == "drm-resident-vram") {
          if (const auto parsed = parse_size_with_unit(val); parsed) {
            entry_resident_vram = entry_resident_vram.value_or(0) + *parsed;
          }
        } else if (key == "drm-memory-vram") {
          if (const auto parsed = parse_size_with_unit(val); parsed) {
            entry_memory_vram = entry_memory_vram.value_or(0) + *parsed;
          }
        } else if (key.starts_with("drm-engine-") && !key.starts_with("drm-engine-capacity-")) {
          if (const auto parsed = parse_ns_value(val); parsed) {
            entry_engine_ns += *parsed;
            entry_has_engine = true;
          }
        }
      }

      if (!client_id.empty()) {
        const std::string dedup_key = drm_driver + ":" + client_id;
        if (!seen_clients.insert(dedup_key).second) {
          continue;
        }
      }
      const auto chosen_vram = entry_resident_vram.has_value() ? entry_resident_vram : entry_memory_vram;
      if (chosen_vram.has_value()) {
        total_vram += *chosen_vram;
        has_vram = true;
      }
      if (entry_has_engine) {
        total_engine_ns += entry_engine_ns;
        has_engine = true;
      }
    }

    if (has_vram) {
      out.vram_bytes = total_vram;
    }
    if (has_engine) {
      out.engine_time_ns = total_engine_ns;
    }
    return out;
  }

  process_metrics_sampler_t::process_metrics_sampler_t(std::chrono::milliseconds min_sample_interval):
      min_sample_interval_(std::max(min_sample_interval, std::chrono::milliseconds {100})) {
    // Seed baseline CPU counter so the first real request already has a delta.
    last_sample_time_ = clock::now();
#if defined(__linux__)
    if (const auto cpu_ns = read_linux_self_cpu_ns(); cpu_ns) {
      prev_cpu_ns_ = *cpu_ns;
      has_prev_cpu_ = true;
    }
#elif defined(__APPLE__)
    rusage_info_v4 ru {};
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, reinterpret_cast<rusage_info_t *>(&ru)) == 0) {
      if (const auto cpu_ns = mach_time_to_ns(ru.ri_user_time + ru.ri_system_time); cpu_ns) {
        prev_cpu_ns_ = *cpu_ns;
        has_prev_cpu_ = true;
      }
    }
#elif defined(_WIN32)
    FILETIME create_t {}, exit_t {}, kernel_t {}, user_t {};
    if (GetProcessTimes(GetCurrentProcess(), &create_t, &exit_t, &kernel_t, &user_t)) {
      ULARGE_INTEGER k {}, u {};
      k.LowPart = kernel_t.dwLowDateTime;
      k.HighPart = kernel_t.dwHighDateTime;
      u.LowPart = user_t.dwLowDateTime;
      u.HighPart = user_t.dwHighDateTime;
      prev_cpu_ns_ = (k.QuadPart + u.QuadPart) * 100ULL;
      has_prev_cpu_ = true;
    }
#elif defined(__FreeBSD__)
    struct rusage ru {};
    if (::getrusage(RUSAGE_SELF, &ru) == 0) {
      prev_cpu_ns_ =
        (static_cast<std::uint64_t>(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1'000'000'000ULL) +
        (static_cast<std::uint64_t>(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) * 1'000ULL);
      has_prev_cpu_ = true;
    }
#endif
  }

  process_metrics_t process_metrics_sampler_t::sample(bool force_refresh) {
    std::lock_guard lock {mutex_};
    const auto now = clock::now();
    if (!force_refresh && has_cached_ && (now - last_sample_time_) < min_sample_interval_) {
      return cached_;
    }

    const double wall_ns = static_cast<double>(
      std::max<std::int64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_sample_time_).count(), 1)
    );
    const unsigned int logical_cpus = std::max(1u, std::thread::hardware_concurrency());

    process_metrics_t result;
    std::optional<std::uint64_t> cpu_ns_now;

#if defined(__linux__)
    cpu_ns_now = read_linux_self_cpu_ns();
    {
      std::string status_text;
      if (read_small_file("/proc/self/status", status_text, 16 * 1024)) {
        result.ram_bytes = parse_proc_status_rss_bytes(status_text);
      }
    }
    {
      const auto fdinfos = read_linux_self_fdinfo_files();
      if (!fdinfos.empty()) {
        const auto drm = parse_linux_drm_fdinfo_entries(fdinfos);
        result.vram_bytes = drm.vram_bytes;
        if (drm.engine_time_ns.has_value()) {
          if (has_prev_drm_engine_ && *drm.engine_time_ns >= prev_drm_engine_ns_ && wall_ns >= 50'000'000.0) {
            const double delta_engine = static_cast<double>(*drm.engine_time_ns - prev_drm_engine_ns_);
            result.gpu_percent = round_tenths((delta_engine / wall_ns) * 100.0);
          } else if (has_cached_ && cached_.gpu_percent.has_value()) {
            result.gpu_percent = cached_.gpu_percent;
          }
          prev_drm_engine_ns_ = *drm.engine_time_ns;
          has_prev_drm_engine_ = true;
        }
      }
      if (!result.vram_bytes.has_value() || !result.gpu_percent.has_value()) {
        std::optional<std::uint64_t> nvml_vram;
        std::optional<double> nvml_gpu;
        nvml_loader().query_self(last_nvml_timestamps_us_, nvml_vram, nvml_gpu);
        if (!result.vram_bytes.has_value()) {
          result.vram_bytes = nvml_vram;
        }
        if (!result.gpu_percent.has_value()) {
          result.gpu_percent = nvml_gpu;
        }
      }
    }
#elif defined(__APPLE__)
    {
      rusage_info_v4 ru {};
      if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, reinterpret_cast<rusage_info_t *>(&ru)) == 0) {
        result.ram_bytes = static_cast<std::uint64_t>(ru.ri_phys_footprint);
        cpu_ns_now = mach_time_to_ns(ru.ri_user_time + ru.ri_system_time);
      }
    }
#elif defined(_WIN32)
    {
      FILETIME create_t {}, exit_t {}, kernel_t {}, user_t {};
      if (GetProcessTimes(GetCurrentProcess(), &create_t, &exit_t, &kernel_t, &user_t)) {
        ULARGE_INTEGER k {}, u {};
        k.LowPart = kernel_t.dwLowDateTime;
        k.HighPart = kernel_t.dwHighDateTime;
        u.LowPart = user_t.dwLowDateTime;
        u.HighPart = user_t.dwHighDateTime;
        cpu_ns_now = (k.QuadPart + u.QuadPart) * 100ULL;
      }
      PROCESS_MEMORY_COUNTERS_EX pmc {};
      pmc.cb = sizeof(pmc);
      if (GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS *>(&pmc), sizeof(pmc))) {
        result.ram_bytes = static_cast<std::uint64_t>(pmc.WorkingSetSize);
      }
      IDXGIFactory4 *factory = nullptr;
      if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory4), reinterpret_cast<void **>(&factory))) && factory) {
        std::uint64_t total_vram = 0;
        bool has_vram = false;
        IDXGIAdapter1 *adapter = nullptr;
        for (UINT i = 0; factory->EnumAdapters1(i, &adapter) != DXGI_ERROR_NOT_FOUND; ++i) {
          DXGI_ADAPTER_DESC1 desc {};
          if (SUCCEEDED(adapter->GetDesc1(&desc)) && (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0) {
            IDXGIAdapter3 *adapter3 = nullptr;
            if (SUCCEEDED(adapter->QueryInterface(__uuidof(IDXGIAdapter3), reinterpret_cast<void **>(&adapter3))) && adapter3) {
              DXGI_QUERY_VIDEO_MEMORY_INFO info {};
              if (SUCCEEDED(adapter3->QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &info))) {
                total_vram += info.CurrentUsage;
                has_vram = true;
              }
              adapter3->Release();
            }
          }
          adapter->Release();
        }
        factory->Release();
        if (has_vram) {
          result.vram_bytes = total_vram;
        }
      }
    }
#elif defined(__FreeBSD__)
    {
      int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, static_cast<int>(::getpid())};
      struct kinfo_proc kp {};
      std::size_t len = sizeof(kp);
      if (::sysctl(mib, 4, &kp, &len, nullptr, 0) == 0 && len >= sizeof(kp) && kp.ki_rssize > 0) {
        const int page_size = ::getpagesize();
        if (page_size > 0) {
          result.ram_bytes = static_cast<std::uint64_t>(kp.ki_rssize) * static_cast<std::uint64_t>(page_size);
        }
      }
      struct rusage ru {};
      if (::getrusage(RUSAGE_SELF, &ru) == 0) {
        cpu_ns_now =
          (static_cast<std::uint64_t>(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1'000'000'000ULL) +
          (static_cast<std::uint64_t>(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) * 1'000ULL);
        if (!result.ram_bytes.has_value() && ru.ru_maxrss > 0) {
          result.ram_bytes = static_cast<std::uint64_t>(ru.ru_maxrss) * 1024ULL;
        }
      }
    }
#endif

    if (cpu_ns_now.has_value()) {
      if (has_prev_cpu_ && *cpu_ns_now >= prev_cpu_ns_ && wall_ns >= 50'000'000.0) {
        const double delta_cpu = static_cast<double>(*cpu_ns_now - prev_cpu_ns_);
        const double pct = (delta_cpu / (wall_ns * static_cast<double>(logical_cpus))) * 100.0;
        result.cpu_percent = round_tenths(pct);
      } else if (has_cached_ && cached_.cpu_percent.has_value()) {
        result.cpu_percent = cached_.cpu_percent;
      }
      prev_cpu_ns_ = *cpu_ns_now;
      has_prev_cpu_ = true;
    }

    last_sample_time_ = now;
    cached_ = result;
    has_cached_ = true;
    return cached_;
  }
}  // namespace sds
