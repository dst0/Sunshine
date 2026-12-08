/**
 * @file src/platform/linux/vulkan_device_select.h
 * @brief Shared DRM render-node matching and Vulkan device selection helpers.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#ifdef SUNSHINE_BUILD_VULKAN
  #include <vulkan/vulkan.h>
#endif

namespace platf::vk_select {

  /**
   * @brief Linux DRM render node major/minor device numbers.
   */
  struct drm_device_id_t {
    std::int64_t render_major {0};  ///< DRM render node major number.
    std::int64_t render_minor {0};  ///< DRM render node minor number.

    bool operator==(const drm_device_id_t &) const = default;
  };

  /**
   * @brief Pure description of a Vulkan physical device candidate for selection.
   */
  struct vulkan_device_candidate_t {
    std::uint32_t device_type {0};  ///< VkPhysicalDeviceType numeric value.
    bool eligible_compute {false};  ///< True when device meets compute queue & shared-memory limits.
    bool has_drm {false};  ///< True when VK_EXT_physical_device_drm reported a render node.
    std::int64_t render_major {0};  ///< Reported DRM render node major number.
    std::int64_t render_minor {0};  ///< Reported DRM render node minor number.
  };

  /**
   * @brief Select a Vulkan device index given candidate properties and an optional target DRM node.
   *
   * Never picks CPU devices. When @p target is present, strictly requires an eligible device
   * whose DRM render major/minor matches @p target and returns @c std::nullopt if none matches.
   * When @p target is absent, falls back to scoring (discrete > integrated > other).
   *
   * @param candidates Enumerated Vulkan physical device candidates.
   * @param target Optional target DRM render node major/minor.
   * @return Index into @p candidates, or @c std::nullopt if no suitable device exists.
   */
  std::optional<std::size_t> select_vulkan_device_index(
    const std::vector<vulkan_device_candidate_t> &candidates,
    const std::optional<drm_device_id_t> &target
  );

  /**
   * @brief Filter options applied when querying DRM format modifiers for capture.
   */
  struct capture_modifier_filter_t {
    bool require_single_plane {false};  ///< Restrict modifiers to single-plane formats (plane_count == 1).
    bool bgra_xrgb_only {false};  ///< Restrict DRM fourcc formats to ARGB8888 and XRGB8888.
  };

  /**
   * @brief Candidate DRM format modifier paired with its plane count.
   */
  struct modifier_plane_info_t {
    std::uint64_t modifier {0};  ///< DRM format modifier value.
    std::uint32_t plane_count {0};  ///< Vulkan-reported DRM modifier plane count.
  };

  /**
   * @brief Check whether a DRM fourcc format is allowed under @p filter.
   *
   * @param drm_format DRM fourcc format code.
   * @param filter Capture modifier filter criteria.
   * @return True if @p drm_format should be queried/advertised.
   */
  bool capture_format_allowed(std::uint32_t drm_format, const capture_modifier_filter_t &filter);

  /**
   * @brief Filter candidate modifiers according to @p filter.
   *
   * @param candidates Modifiers with plane counts reported by Vulkan.
   * @param filter Capture modifier filter criteria.
   * @return Filtered modifier list preserving input order.
   */
  std::vector<std::uint64_t> filter_capture_modifiers(
    const std::vector<modifier_plane_info_t> &candidates,
    const capture_modifier_filter_t &filter
  );

#ifdef SUNSHINE_BUILD_VULKAN
  /**
   * @brief Resolved DRM render node target metadata.
   */
  struct vulkan_drm_target_t {
    std::string configured_path;  ///< Raw configured or resolved render device path.
    std::string canonical_path;  ///< Canonical /dev/dri/renderD* path.
    std::string pci_slot;  ///< PCI bus slot if known (e.g. "0000:03:00.0").
    drm_device_id_t drm_id {};  ///< DRM render node major/minor numbers.
  };

  /**
   * @brief Resolve a DRM render node path (following by-path symlinks) to its major/minor and metadata.
   *
   * @param render_path Render node path (must start with '/').
   * @return Resolved target metadata, or @c std::nullopt if invalid or unreadable.
   */
  std::optional<vulkan_drm_target_t> resolve_vulkan_drm_target(const std::string &render_path);

  /**
   * @brief Query a Vulkan physical device's DRM render major/minor via VK_EXT_physical_device_drm.
   *
   * @param phys_dev Vulkan physical device handle.
   * @param[out] out Populated DRM render node major/minor when available.
   * @return True when VK_EXT_physical_device_drm is supported and reports a render node.
   */
  bool query_physical_device_drm_id(VkPhysicalDevice phys_dev, drm_device_id_t &out);

  /**
   * @brief Find the Vulkan device index matching @p render_path using a caller-owned device list.
   *
   * @param devs Physical devices enumerated from a Vulkan 1.1+ instance.
   * @param render_path Target DRM render node path.
   * @return Index into @p devs, or @c std::nullopt when no match exists.
   */
  std::optional<std::size_t> find_vulkan_index_for_render_node(
    const std::vector<VkPhysicalDevice> &devs,
    const std::string &render_path
  );

  /**
   * @brief Cached lookup returning the stringified Vulkan device index for FFmpeg hwdevice creation.
   *
   * @param render_path Target DRM render node path.
   * @return Decimal device index string, or empty string if no match was found.
   */
  std::string find_vulkan_index_string_for_render_node(const char *render_path);

  /**
   * @brief Query DRM format modifiers supported by a Vulkan physical device for a format and feature bits.
   *
   * @param phys_dev Vulkan physical device handle.
   * @param vk_fmt Vulkan format to query.
   * @param required_features Required VkFormatFeatureFlags on the modifier tiling features.
   * @param filter Optional filter restricting plane counts or formats.
   * @return Supported DRM format modifiers (may be empty).
   */
  std::vector<std::uint64_t> query_format_modifiers(
    VkPhysicalDevice phys_dev,
    VkFormat vk_fmt,
    VkFormatFeatureFlags required_features,
    const capture_modifier_filter_t &filter = {}
  );

  /**
   * @brief Query DRM format modifiers for common 8-bit capture formats on the resolved render device.
   *
   * @param required_features Required VkFormatFeatureFlags (e.g. SAMPLED_IMAGE or TRANSFER_SRC).
   * @param filter Optional filter restricting plane counts or formats.
   * @return Map from DRM fourcc format code to supported modifiers.
   */
  std::map<std::uint32_t, std::vector<std::uint64_t>> get_supported_capture_modifiers(
    VkFormatFeatureFlags required_features,
    const capture_modifier_filter_t &filter = {}
  );
#endif

}  // namespace platf::vk_select
