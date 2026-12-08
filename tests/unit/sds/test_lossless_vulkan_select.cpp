/**
 * @file tests/unit/sds/test_lossless_vulkan_select.cpp
 * @brief Unit tests for SDLL Vulkan device pinning against DRM render nodes.
 */

#ifdef __linux__

  // test includes
  #include "../../tests_common.h"

  // standard includes
  #include <cstdint>
  #include <optional>
  #include <vector>

  // local includes
  #include "src/platform/linux/vulkan_device_select.h"

namespace {
  constexpr std::uint32_t kTypeOther = 0;
  constexpr std::uint32_t kTypeIntegrated = 1;
  constexpr std::uint32_t kTypeDiscrete = 2;
  constexpr std::uint32_t kTypeCpu = 4;
}  // namespace

TEST(LosslessVulkanSelectTest, MatchesTargetRenderNodeEvenWhenLowerScored) {
  using platf::vk_select::drm_device_id_t;
  using platf::vk_select::select_vulkan_device_index;
  using platf::vk_select::vulkan_device_candidate_t;

  const std::vector<vulkan_device_candidate_t> candidates {
    {kTypeDiscrete, true, true, 226, 129},
    {kTypeIntegrated, true, true, 226, 128},
  };
  const auto picked = select_vulkan_device_index(candidates, drm_device_id_t {226, 128});
  ASSERT_TRUE(picked.has_value());
  EXPECT_EQ(*picked, 1u);
}

TEST(LosslessVulkanSelectTest, ReturnsNoneWhenTargetDoesNotMatchAnyEligibleDevice) {
  using platf::vk_select::drm_device_id_t;
  using platf::vk_select::select_vulkan_device_index;
  using platf::vk_select::vulkan_device_candidate_t;

  const std::vector<vulkan_device_candidate_t> candidates {
    {kTypeDiscrete, true, true, 226, 129},
    {kTypeIntegrated, true, false, 0, 0},
    {kTypeDiscrete, false, true, 226, 128},  // matches DRM id, not compute-eligible
  };
  const auto picked = select_vulkan_device_index(candidates, drm_device_id_t {226, 128});
  EXPECT_FALSE(picked.has_value());
}

TEST(LosslessVulkanSelectTest, ScoresByDeviceTypeWhenTargetAbsent) {
  using platf::vk_select::select_vulkan_device_index;
  using platf::vk_select::vulkan_device_candidate_t;

  const std::vector<vulkan_device_candidate_t> candidates {
    {kTypeOther, true, false, 0, 0},
    {kTypeIntegrated, true, true, 226, 128},
    {kTypeDiscrete, true, true, 226, 129},
  };
  const auto picked = select_vulkan_device_index(candidates, std::nullopt);
  ASSERT_TRUE(picked.has_value());
  EXPECT_EQ(*picked, 2u);
}

TEST(LosslessVulkanSelectTest, ExcludesCpuDevicesEvenWhenEligibleOrMatching) {
  using platf::vk_select::drm_device_id_t;
  using platf::vk_select::select_vulkan_device_index;
  using platf::vk_select::vulkan_device_candidate_t;

  const std::vector<vulkan_device_candidate_t> cpu_only {
    {kTypeCpu, true, true, 226, 128},
  };
  EXPECT_FALSE(select_vulkan_device_index(cpu_only, std::nullopt).has_value());
  EXPECT_FALSE(select_vulkan_device_index(cpu_only, drm_device_id_t {226, 128}).has_value());
}

TEST(LosslessVulkanSelectTest, FiltersSinglePlaneAndBgraXrgbForLosslessZeroCopy) {
  using platf::vk_select::capture_format_allowed;
  using platf::vk_select::capture_modifier_filter_t;
  using platf::vk_select::filter_capture_modifiers;
  using platf::vk_select::modifier_plane_info_t;

  constexpr std::uint32_t kArgb8888 = 0x34325241u;
  constexpr std::uint32_t kXrgb8888 = 0x34325258u;
  constexpr std::uint32_t kAbgr8888 = 0x34324241u;
  constexpr std::uint32_t kXbgr8888 = 0x34324258u;

  const std::vector<modifier_plane_info_t> candidates {
    {0ULL, 1u},
    {0x0100000000000006ULL, 2u},
    {0x0200000000000001ULL, 1u},
    {0x0300000000000002ULL, 0u},
  };

  const capture_modifier_filter_t default_filter {};
  EXPECT_TRUE(capture_format_allowed(kArgb8888, default_filter));
  EXPECT_TRUE(capture_format_allowed(kAbgr8888, default_filter));
  EXPECT_EQ(
    filter_capture_modifiers(candidates, default_filter),
    (std::vector<std::uint64_t> {0ULL, 0x0100000000000006ULL, 0x0200000000000001ULL, 0x0300000000000002ULL})
  );

  const capture_modifier_filter_t lossless_filter {true, true};
  EXPECT_TRUE(capture_format_allowed(kArgb8888, lossless_filter));
  EXPECT_TRUE(capture_format_allowed(kXrgb8888, lossless_filter));
  EXPECT_FALSE(capture_format_allowed(kAbgr8888, lossless_filter));
  EXPECT_FALSE(capture_format_allowed(kXbgr8888, lossless_filter));
  EXPECT_EQ(
    filter_capture_modifiers(candidates, lossless_filter),
    (std::vector<std::uint64_t> {0ULL, 0x0200000000000001ULL})
  );
}

#endif
