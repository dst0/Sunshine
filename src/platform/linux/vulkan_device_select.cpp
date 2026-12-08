/**
 * @file src/platform/linux/vulkan_device_select.cpp
 * @brief Shared DRM render-node matching and Vulkan device selection helpers.
 */

#include "vulkan_device_select.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <sys/stat.h>
#if defined(__FreeBSD__)
  #include <sys/types.h>
#else
  #include <sys/sysmacros.h>
#endif

#ifdef SUNSHINE_BUILD_VULKAN
  #include <drm_fourcc.h>

  #include "misc.h"
  #include "src/logging.h"
  #include "src/platform/common.h"
#endif

using namespace std::literals;

namespace platf::vk_select {

  namespace {
    constexpr std::uint32_t kVkDeviceTypeOther = 0;
    constexpr std::uint32_t kVkDeviceTypeIntegrated = 1;
    constexpr std::uint32_t kVkDeviceTypeDiscrete = 2;
    constexpr std::uint32_t kVkDeviceTypeVirtual = 3;
    constexpr std::uint32_t kVkDeviceTypeCpu = 4;
    constexpr std::uint32_t kDrmFormatArgb8888 = 0x34325241u;
    constexpr std::uint32_t kDrmFormatXrgb8888 = 0x34325258u;

    int score_device_type(std::uint32_t device_type) {
      if (device_type == kVkDeviceTypeDiscrete) {
        return 3;
      }
      if (device_type == kVkDeviceTypeIntegrated) {
        return 2;
      }
      if (device_type == kVkDeviceTypeVirtual || device_type == kVkDeviceTypeOther) {
        return 1;
      }
      return 0;
    }
  }  // namespace

  std::optional<std::size_t> select_vulkan_device_index(
    const std::vector<vulkan_device_candidate_t> &candidates,
    const std::optional<drm_device_id_t> &target
  ) {
    if (target.has_value()) {
      for (std::size_t i = 0; i < candidates.size(); ++i) {
        const auto &c = candidates[i];
        if (!c.eligible_compute || c.device_type == kVkDeviceTypeCpu) {
          continue;
        }
        if (c.has_drm && c.render_major == target->render_major && c.render_minor == target->render_minor) {
          return i;
        }
      }
      return std::nullopt;
    }

    int best_score = -1;
    std::optional<std::size_t> best_idx;
    for (std::size_t i = 0; i < candidates.size(); ++i) {
      const auto &c = candidates[i];
      if (!c.eligible_compute || c.device_type == kVkDeviceTypeCpu) {
        continue;
      }
      const int score = score_device_type(c.device_type);
      if (score > best_score) {
        best_score = score;
        best_idx = i;
      }
    }
    return best_idx;
  }

  bool capture_format_allowed(const std::uint32_t drm_format, const capture_modifier_filter_t &filter) {
    if (!filter.bgra_xrgb_only) {
      return true;
    }
    return drm_format == kDrmFormatArgb8888 || drm_format == kDrmFormatXrgb8888;
  }

  std::vector<std::uint64_t> filter_capture_modifiers(
    const std::vector<modifier_plane_info_t> &candidates,
    const capture_modifier_filter_t &filter
  ) {
    std::vector<std::uint64_t> out;
    out.reserve(candidates.size());
    for (const auto &c : candidates) {
      if (filter.require_single_plane && c.plane_count != 1u) {
        continue;
      }
      out.push_back(c.modifier);
    }
    return out;
  }

#ifdef SUNSHINE_BUILD_VULKAN
  static_assert(kDrmFormatArgb8888 == DRM_FORMAT_ARGB8888);
  static_assert(kDrmFormatXrgb8888 == DRM_FORMAT_XRGB8888);
  static_assert(VK_PHYSICAL_DEVICE_TYPE_OTHER == kVkDeviceTypeOther);
  static_assert(VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU == kVkDeviceTypeIntegrated);
  static_assert(VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU == kVkDeviceTypeDiscrete);
  static_assert(VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU == kVkDeviceTypeVirtual);
  static_assert(VK_PHYSICAL_DEVICE_TYPE_CPU == kVkDeviceTypeCpu);

  std::optional<vulkan_drm_target_t> resolve_vulkan_drm_target(const std::string &render_path) {
    if (render_path.empty() || render_path[0] != '/') {
      return std::nullopt;
    }

    struct stat node_stat {};
    if (stat(render_path.c_str(), &node_stat) != 0) {
      return std::nullopt;
    }

    std::error_code ec;
    auto canon = std::filesystem::weakly_canonical(render_path, ec);
    const std::string canonical_path = ec ? render_path : canon.string();
    const std::string node_name = std::filesystem::path {canonical_path}.filename().string();

    vulkan_drm_target_t out;
    out.configured_path = render_path;
    out.canonical_path = canonical_path;
    out.pci_slot = platf::drm_node_pci_slot(node_name);
    out.drm_id.render_major = static_cast<std::int64_t>(major(node_stat.st_rdev));
    out.drm_id.render_minor = static_cast<std::int64_t>(minor(node_stat.st_rdev));
    return out;
  }

  bool query_physical_device_drm_id(VkPhysicalDevice phys_dev, drm_device_id_t &out) {
    if (phys_dev == VK_NULL_HANDLE) {
      return false;
    }

    std::uint32_t ext_count = 0;
    if (vkEnumerateDeviceExtensionProperties(phys_dev, nullptr, &ext_count, nullptr) != VK_SUCCESS || ext_count == 0) {
      return false;
    }
    std::vector<VkExtensionProperties> exts(ext_count);
    if (vkEnumerateDeviceExtensionProperties(phys_dev, nullptr, &ext_count, exts.data()) != VK_SUCCESS) {
      return false;
    }

    bool has_drm_ext = false;
    for (const auto &e : exts) {
      if (std::strcmp(e.extensionName, VK_EXT_PHYSICAL_DEVICE_DRM_EXTENSION_NAME) == 0) {
        has_drm_ext = true;
        break;
      }
    }
    if (!has_drm_ext) {
      return false;
    }

    VkPhysicalDeviceDrmPropertiesEXT drm {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRM_PROPERTIES_EXT};
    VkPhysicalDeviceProperties2 props2 {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2};
    props2.pNext = &drm;
    vkGetPhysicalDeviceProperties2(phys_dev, &props2);

    if (!drm.hasRender) {
      return false;
    }
    out.render_major = drm.renderMajor;
    out.render_minor = drm.renderMinor;
    return true;
  }

  std::optional<std::size_t> find_vulkan_index_for_render_node(
    const std::vector<VkPhysicalDevice> &devs,
    const std::string &render_path
  ) {
    const auto target = resolve_vulkan_drm_target(render_path);
    if (!target) {
      return std::nullopt;
    }
    for (std::size_t i = 0; i < devs.size(); ++i) {
      drm_device_id_t drm_id {};
      if (query_physical_device_drm_id(devs[i], drm_id) && drm_id == target->drm_id) {
        return i;
      }
    }
    return std::nullopt;
  }

  std::string find_vulkan_index_string_for_render_node(const char *render_path) {
    if (!render_path || render_path[0] != '/') {
      return {};
    }

    static std::mutex cache_mutex;
    static std::string cached_result;
    static std::string cached_path;
    static bool cached = false;

    {
      std::lock_guard lock {cache_mutex};
      if (cached && cached_path == render_path) {
        return cached_result;
      }
    }

    VkApplicationInfo app {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO};
    app.apiVersion = VK_API_VERSION_1_1;

    VkInstanceCreateInfo ci {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ci.pApplicationInfo = &app;

    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ci, nullptr, &inst) != VK_SUCCESS) {
      return {};
    }

    std::uint32_t count = 0;
    vkEnumeratePhysicalDevices(inst, &count, nullptr);
    std::vector<VkPhysicalDevice> devs(count);
    if (count > 0) {
      vkEnumeratePhysicalDevices(inst, &count, devs.data());
    }

    std::string result;
    if (const auto idx = find_vulkan_index_for_render_node(devs, render_path); idx) {
      result = std::to_string(*idx);
    }
    vkDestroyInstance(inst, nullptr);

    {
      std::lock_guard lock {cache_mutex};
      cached_path = render_path;
      cached_result = result;
      cached = true;
    }
    return result;
  }

  std::vector<std::uint64_t> query_format_modifiers(
    VkPhysicalDevice phys_dev,
    VkFormat vk_fmt,
    VkFormatFeatureFlags required_features,
    const capture_modifier_filter_t &filter
  ) {
    if (phys_dev == VK_NULL_HANDLE) {
      return {};
    }

    VkDrmFormatModifierPropertiesListEXT mod_list {.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT};
    VkFormatProperties2 fmt_props2 {.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2};
    fmt_props2.pNext = &mod_list;

    vkGetPhysicalDeviceFormatProperties2(phys_dev, vk_fmt, &fmt_props2);
    if (mod_list.drmFormatModifierCount == 0) {
      return {};
    }

    std::vector<VkDrmFormatModifierPropertiesEXT> mod_props(mod_list.drmFormatModifierCount);
    mod_list.pDrmFormatModifierProperties = mod_props.data();
    vkGetPhysicalDeviceFormatProperties2(phys_dev, vk_fmt, &fmt_props2);

    std::vector<modifier_plane_info_t> candidates;
    candidates.reserve(mod_props.size());
    for (const auto &mp : mod_props) {
      if ((mp.drmFormatModifierTilingFeatures & required_features) == required_features) {
        candidates.push_back({mp.drmFormatModifier, mp.drmFormatModifierPlaneCount});
      }
    }
    return filter_capture_modifiers(candidates, filter);
  }

  std::map<std::uint32_t, std::vector<std::uint64_t>> get_supported_capture_modifiers(
    VkFormatFeatureFlags required_features,
    const capture_modifier_filter_t &filter
  ) {
    std::map<std::uint32_t, std::vector<std::uint64_t>> result;

    VkApplicationInfo app {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO};
    app.apiVersion = VK_API_VERSION_1_1;

    VkInstanceCreateInfo ci {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ci.pApplicationInfo = &app;
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ci, nullptr, &inst) != VK_SUCCESS) {
      BOOST_LOG(warning) << "[vulkan] Failed to create instance for modifier query"sv;
      return result;
    }

    std::uint32_t count = 0;
    vkEnumeratePhysicalDevices(inst, &count, nullptr);
    if (count == 0) {
      vkDestroyInstance(inst, nullptr);
      return result;
    }

    std::vector<VkPhysicalDevice> devs(count);
    vkEnumeratePhysicalDevices(inst, &count, devs.data());

    const auto render_path = platf::resolve_render_device();
    const auto matched_idx = find_vulkan_index_for_render_node(devs, render_path);
    if (!matched_idx) {
      BOOST_LOG(warning) << "[vulkan] Render device ["sv << render_path
                         << "] did not match any Vulkan physical device; refusing fallback"sv;
      vkDestroyInstance(inst, nullptr);
      return result;
    }
    VkPhysicalDevice phys_dev = devs[*matched_idx];

    static constexpr std::array<std::pair<std::uint32_t, VkFormat>, 4> formats_to_query {{
      {DRM_FORMAT_ARGB8888, VK_FORMAT_B8G8R8A8_UNORM},
      {DRM_FORMAT_XRGB8888, VK_FORMAT_B8G8R8A8_UNORM},
      {DRM_FORMAT_ABGR8888, VK_FORMAT_R8G8B8A8_UNORM},
      {DRM_FORMAT_XBGR8888, VK_FORMAT_R8G8B8A8_UNORM},
    }};

    for (const auto &[drm_fmt, vk_fmt] : formats_to_query) {
      if (!capture_format_allowed(drm_fmt, filter)) {
        continue;
      }
      auto modifiers = query_format_modifiers(phys_dev, vk_fmt, required_features, filter);
      if (!modifiers.empty()) {
        BOOST_LOG(debug) << "[vulkan] Format 0x"sv << std::hex << drm_fmt << std::dec
                         << " has "sv << modifiers.size() << " supported modifiers"sv;
        result[drm_fmt] = std::move(modifiers);
      }
    }

    vkDestroyInstance(inst, nullptr);
    return result;
  }
#endif

}  // namespace platf::vk_select
