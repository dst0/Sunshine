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

#endif
