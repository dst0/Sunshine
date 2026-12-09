/**
 * @file src/sds/lossless_gpu_vulkan.cpp
 * @brief Linux Vulkan Compute bit-exact SDLL v1 lossless encoder (with safe CPU SIMD fallback when Vulkan unavailable).
 */

#include "lossless_gpu_encoder.h"

#ifdef __linux__

  #if defined(SUNSHINE_BUILD_VULKAN)
    #include <drm_fourcc.h>
    #include <unistd.h>
    #include <vulkan/vulkan.h>
  #endif

  #include "src/config.h"
  #include "src/logging.h"
  #include "src/platform/common.h"
  #include "src/platform/linux/vulkan_device_select.h"

  #include <algorithm>
  #include <array>
  #include <cstring>
  #include <list>
  #include <mutex>
  #include <string>
  #include <sys/stat.h>
  #include <vector>

namespace sds::lossless {
  namespace {
  #if defined(SUNSHINE_BUILD_VULKAN)
    constexpr std::uint32_t kLosslessSpirv[] =
    #include "shaders/sds_lossless_encode.spv.inc"
      ;

    struct vulkan_push_t {
      std::uint32_t stage;
      std::uint32_t width;
      std::uint32_t height;
      std::uint32_t tiles_x;
      std::uint32_t tiles_y;
      std::uint32_t is_keyframe;
      std::uint32_t copy_rect_count;
      std::uint32_t reserved0;
      std::uint32_t rects0[4];
      std::uint32_t sizes0[4];
      std::uint32_t rects1[4];
      std::uint32_t rects2[4];
      std::uint32_t sizes2[4];
      std::uint32_t rects3[4];
    };

    inline void write_u16_le(std::uint8_t *p, std::uint16_t v) {
      p[0] = static_cast<std::uint8_t>(v & 0xFFu);
      p[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    }

    inline void write_u32_le(std::uint8_t *p, std::uint32_t v) {
      p[0] = static_cast<std::uint8_t>(v & 0xFFu);
      p[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
      p[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
      p[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    }

    /**
     * @brief Copy a potentially strided BGRA frame into a tightly packed destination buffer.
     */
    inline void copy_bgra_tight(
      std::uint8_t *dst,
      const std::uint8_t *src,
      int src_stride,
      int dst_stride,
      int height
    ) {
      if (src_stride == dst_stride) {
        std::memcpy(dst, src, static_cast<std::size_t>(dst_stride) * static_cast<std::size_t>(height));
        return;
      }
      for (int y = 0; y < height; ++y) {
        std::memcpy(dst + static_cast<std::size_t>(y) * dst_stride, src + static_cast<std::size_t>(y) * src_stride, static_cast<std::size_t>(dst_stride));
      }
    }

    class vulkan_encoder_backend_t final: public encoder_backend_t {
    public:
      vulkan_encoder_backend_t() {
        VkApplicationInfo app {};
        app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        app.pApplicationName = "sunshine-lossless";
        app.apiVersion = VK_API_VERSION_1_1;

        VkInstanceCreateInfo ici {};
        ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ici.pApplicationInfo = &app;
        if (vkCreateInstance(&ici, nullptr, &instance_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateInstance failed";
          return;
        }

        const std::string configured_render = platf::resolve_render_device();
        const bool has_explicit_adapter = !config::video.adapter_name.empty();
        std::optional<platf::vk_select::vulkan_drm_target_t> target;
        if (!configured_render.empty() && configured_render[0] == '/') {
          target = platf::vk_select::resolve_vulkan_drm_target(configured_render);
          if (!target && (has_explicit_adapter || configured_render != "/dev/dri/renderD128")) {
            BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: target render node ["
                               << configured_render << "] is unreadable";
            return;
          }
        } else if (!configured_render.empty()) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: unsupported render device ["
                             << configured_render << "]";
          return;
        }

        std::uint32_t phys_count = 0;
        vkEnumeratePhysicalDevices(instance_, &phys_count, nullptr);
        if (phys_count == 0) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: no physical Vulkan devices found";
          return;
        }
        std::vector<VkPhysicalDevice> phys(phys_count);
        vkEnumeratePhysicalDevices(instance_, &phys_count, phys.data());

        std::vector<platf::vk_select::vulkan_device_candidate_t> candidates(phys.size());
        std::vector<std::uint32_t> candidate_qfs(phys.size(), 0);
        std::vector<std::string> candidate_names(phys.size());
        for (std::size_t idx = 0; idx < phys.size(); ++idx) {
          VkPhysicalDeviceProperties props {};
          vkGetPhysicalDeviceProperties(phys[idx], &props);
          candidate_names[idx] = props.deviceName;

          auto &cand = candidates[idx];
          cand.device_type = static_cast<std::uint32_t>(props.deviceType);
          platf::vk_select::drm_device_id_t drm_id {};
          if (platf::vk_select::query_physical_device_drm_id(phys[idx], drm_id)) {
            cand.has_drm = true;
            cand.render_major = drm_id.render_major;
            cand.render_minor = drm_id.render_minor;
          }

          if (props.deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU && props.limits.maxComputeSharedMemorySize >= 16384u && props.limits.maxComputeWorkGroupInvocations >= 64u) {
            std::uint32_t qcount = 0;
            vkGetPhysicalDeviceQueueFamilyProperties(phys[idx], &qcount, nullptr);
            std::vector<VkQueueFamilyProperties> qprops(qcount);
            vkGetPhysicalDeviceQueueFamilyProperties(phys[idx], &qcount, qprops.data());
            for (std::uint32_t qi = 0; qi < qcount; ++qi) {
              if (qprops[qi].queueFlags & VK_QUEUE_COMPUTE_BIT) {
                cand.eligible_compute = true;
                candidate_qfs[idx] = qi;
                break;
              }
            }
          }
        }

        const std::optional<platf::vk_select::drm_device_id_t> target_id =
          target ? std::optional<platf::vk_select::drm_device_id_t> {target->drm_id} : std::nullopt;
        const auto chosen_idx = platf::vk_select::select_vulkan_device_index(candidates, target_id);
        if (!chosen_idx) {
          if (target) {
            BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: no compute-capable Vulkan device matches render node ["
                               << target->canonical_path << "] (" << target->drm_id.render_major << ":"
                               << target->drm_id.render_minor << ")";
          } else {
            BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: no non-CPU Vulkan compute device found";
          }
          return;
        }

        phys_ = phys[*chosen_idx];
        queue_family_ = candidate_qfs[*chosen_idx];
        device_info_ = candidate_names[*chosen_idx];
        if (target) {
          device_info_ += " (render=" + target->canonical_path;
          if (!target->pci_slot.empty()) {
            device_info_ += ", pci=" + target->pci_slot;
          }
          device_info_ += ")";
        } else if (candidates[*chosen_idx].has_drm) {
          device_info_ += " (drm=" + std::to_string(candidates[*chosen_idx].render_major) + ":" +
                          std::to_string(candidates[*chosen_idx].render_minor) + ")";
        }

        vkGetPhysicalDeviceMemoryProperties(phys_, &mem_props_);

        std::uint32_t dev_ext_count = 0;
        bool has_ext_mem = false;
        bool has_ext_mem_fd = false;
        bool has_ext_dmabuf = false;
        bool has_drm_mod = false;
        if (vkEnumerateDeviceExtensionProperties(phys_, nullptr, &dev_ext_count, nullptr) == VK_SUCCESS && dev_ext_count > 0) {
          std::vector<VkExtensionProperties> dev_exts(dev_ext_count);
          if (vkEnumerateDeviceExtensionProperties(phys_, nullptr, &dev_ext_count, dev_exts.data()) == VK_SUCCESS) {
            for (const auto &e : dev_exts) {
              if (std::strcmp(e.extensionName, VK_KHR_EXTERNAL_MEMORY_EXTENSION_NAME) == 0) {
                has_ext_mem = true;
              } else if (std::strcmp(e.extensionName, VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME) == 0) {
                has_ext_mem_fd = true;
              } else if (std::strcmp(e.extensionName, VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME) == 0) {
                has_ext_dmabuf = true;
              } else if (std::strcmp(e.extensionName, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME) == 0) {
                has_drm_mod = true;
              }
            }
          }
        }
        const bool enable_dmabuf_exts = has_ext_mem && has_ext_mem_fd && has_ext_dmabuf && has_drm_mod;
        static constexpr std::array<const char *, 4> kDmabufExts {{
          VK_KHR_EXTERNAL_MEMORY_EXTENSION_NAME,
          VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME,
          VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME,
          VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME,
        }};

        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci {};
        qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qci.queueFamilyIndex = queue_family_;
        qci.queueCount = 1;
        qci.pQueuePriorities = &prio;

        VkDeviceCreateInfo dci {};
        dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        dci.queueCreateInfoCount = 1;
        dci.pQueueCreateInfos = &qci;
        if (enable_dmabuf_exts) {
          dci.enabledExtensionCount = static_cast<std::uint32_t>(kDmabufExts.size());
          dci.ppEnabledExtensionNames = kDmabufExts.data();
        }
        if (vkCreateDevice(phys_, &dci, nullptr, &device_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateDevice failed";
          return;
        }
        vkGetDeviceQueue(device_, queue_family_, 0, &queue_);
        if (enable_dmabuf_exts) {
          get_mem_fd_props_ = reinterpret_cast<PFN_vkGetMemoryFdPropertiesKHR>(
            vkGetDeviceProcAddr(device_, "vkGetMemoryFdPropertiesKHR")
          );
          dmabuf_supported_ = (get_mem_fd_props_ != nullptr);
        }

        VkDescriptorSetLayoutBinding bindings[6] {};
        for (std::uint32_t i = 0; i < 6; ++i) {
          bindings[i].binding = i;
          bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
          bindings[i].descriptorCount = 1;
          bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        }
        VkDescriptorSetLayoutCreateInfo dsl_ci {};
        dsl_ci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        dsl_ci.bindingCount = 6;
        dsl_ci.pBindings = bindings;
        if (vkCreateDescriptorSetLayout(device_, &dsl_ci, nullptr, &dsl_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateDescriptorSetLayout failed";
          return;
        }

        VkPushConstantRange pcr {};
        pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        pcr.offset = 0;
        pcr.size = sizeof(vulkan_push_t);

        VkPipelineLayoutCreateInfo pl_ci {};
        pl_ci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        pl_ci.setLayoutCount = 1;
        pl_ci.pSetLayouts = &dsl_;
        pl_ci.pushConstantRangeCount = 1;
        pl_ci.pPushConstantRanges = &pcr;
        if (vkCreatePipelineLayout(device_, &pl_ci, nullptr, &pipeline_layout_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreatePipelineLayout failed";
          return;
        }

        VkShaderModuleCreateInfo sm_ci {};
        sm_ci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        sm_ci.codeSize = sizeof(kLosslessSpirv);
        sm_ci.pCode = kLosslessSpirv;
        VkShaderModule shader_mod = VK_NULL_HANDLE;
        if (vkCreateShaderModule(device_, &sm_ci, nullptr, &shader_mod) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateShaderModule failed";
          return;
        }

        VkComputePipelineCreateInfo cp_ci {};
        cp_ci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        cp_ci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cp_ci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cp_ci.stage.module = shader_mod;
        cp_ci.stage.pName = "main";
        cp_ci.layout = pipeline_layout_;
        VkResult pres = vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cp_ci, nullptr, &pipeline_);
        vkDestroyShaderModule(device_, shader_mod, nullptr);
        if (pres != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateComputePipelines failed";
          return;
        }

        VkDescriptorPoolSize psz {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 6};
        VkDescriptorPoolCreateInfo dp_ci {};
        dp_ci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        dp_ci.maxSets = 1;
        dp_ci.poolSizeCount = 1;
        dp_ci.pPoolSizes = &psz;
        if (vkCreateDescriptorPool(device_, &dp_ci, nullptr, &desc_pool_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateDescriptorPool failed";
          return;
        }

        VkDescriptorSetAllocateInfo ds_ai {};
        ds_ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        ds_ai.descriptorPool = desc_pool_;
        ds_ai.descriptorSetCount = 1;
        ds_ai.pSetLayouts = &dsl_;
        if (vkAllocateDescriptorSets(device_, &ds_ai, &desc_set_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkAllocateDescriptorSets failed";
          return;
        }

        VkCommandPoolCreateInfo cmdp_ci {};
        cmdp_ci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        cmdp_ci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        cmdp_ci.queueFamilyIndex = queue_family_;
        if (vkCreateCommandPool(device_, &cmdp_ci, nullptr, &cmd_pool_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateCommandPool failed";
          return;
        }

        VkCommandBufferAllocateInfo cb_ai {};
        cb_ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cb_ai.commandPool = cmd_pool_;
        cb_ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        cb_ai.commandBufferCount = 1;
        if (vkAllocateCommandBuffers(device_, &cb_ai, &cmd_buf_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkAllocateCommandBuffers failed";
          return;
        }

        VkFenceCreateInfo f_ci {};
        f_ci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        if (vkCreateFence(device_, &f_ci, nullptr, &fence_) != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: vkCreateFence failed";
          return;
        }

        if (!create_host_buf(256 * sizeof(std::uint32_t), crc_table_)) {
          BOOST_LOG(warning) << "SDLL Vulkan encoder disabled: CRC table buffer allocation failed";
          return;
        }
        auto *tbl = static_cast<std::uint32_t *>(crc_table_.mapped);
        for (std::uint32_t i = 0; i < 256; ++i) {
          std::uint32_t c = i;
          for (int k = 0; k < 8; ++k) {
            c = (c & 1u) ? ((c >> 1) ^ 0x82F63B78u) : (c >> 1);
          }
          tbl[i] = c;
        }
        ready_ = true;
      }

      ~vulkan_encoder_backend_t() override {
        if (device_ != VK_NULL_HANDLE) {
          vkDeviceWaitIdle(device_);
          clear_dmabuf_cache();
          destroy_host_buf(curr_);
          destroy_host_buf(prev_);
          destroy_host_buf(pred_);
          destroy_host_buf(slots_);
          destroy_host_buf(row_crcs_);
          destroy_host_buf(crc_table_);
          if (fence_ != VK_NULL_HANDLE) {
            vkDestroyFence(device_, fence_, nullptr);
          }
          if (cmd_pool_ != VK_NULL_HANDLE) {
            vkDestroyCommandPool(device_, cmd_pool_, nullptr);
          }
          if (desc_pool_ != VK_NULL_HANDLE) {
            vkDestroyDescriptorPool(device_, desc_pool_, nullptr);
          }
          if (pipeline_ != VK_NULL_HANDLE) {
            vkDestroyPipeline(device_, pipeline_, nullptr);
          }
          if (pipeline_layout_ != VK_NULL_HANDLE) {
            vkDestroyPipelineLayout(device_, pipeline_layout_, nullptr);
          }
          if (dsl_ != VK_NULL_HANDLE) {
            vkDestroyDescriptorSetLayout(device_, dsl_, nullptr);
          }
          vkDestroyDevice(device_, nullptr);
        }
        if (instance_ != VK_NULL_HANDLE) {
          vkDestroyInstance(instance_, nullptr);
        }
      }

      [[nodiscard]] bool is_ready() const {
        return ready_;
      }

      std::string name() const override {
        return "vulkan";
      }

      bool is_gpu() const override {
        return true;
      }

      std::string device_info() const override {
        return device_info_;
      }

      bool supports_dmabuf() const override {
        return ready_ && dmabuf_supported_;
      }

      void reset() override {
        has_prev_ = false;
        width_ = 0;
        height_ = 0;
        prev_row_hashes_.clear();
        clear_dmabuf_cache();
      }

      bool load_reference(
        const std::uint8_t *bgra,
        int stride,
        int width,
        int height
      ) override {
        if (!ready_ || !bgra || width <= 0 || height <= 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM || stride < width * 4) {
          return false;
        }
        const int dst_stride = width * 4;
        const std::size_t frame_bytes = static_cast<std::size_t>(dst_stride) * static_cast<std::size_t>(height);
        const int tiles_x = (width + TILE_SIZE - 1) / TILE_SIZE;
        const int tiles_y = (height + TILE_SIZE - 1) / TILE_SIZE;
        const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);
        const int segs_x = (width + 255) / 256;

        if (!ensure_buffers(height, segs_x, frame_bytes, total_tiles)) {
          has_prev_ = false;
          prev_row_hashes_.clear();
          return false;
        }

        auto *prev_mapped = static_cast<std::uint8_t *>(prev_.mapped);
        copy_bgra_tight(prev_mapped, bgra, stride, dst_stride, height);

        if (!(curr_.cached && prev_.cached)) {
          prev_cpu_.resize(frame_bytes);
          copy_bgra_tight(prev_cpu_.data(), bgra, stride, dst_stride, height);
        }

        prev_row_hashes_.clear();
        width_ = width;
        height_ = height;
        has_prev_ = true;
        return true;
      }

      bool encode_frame(
        const std::uint8_t *bgra,
        int stride,
        int width,
        int height,
        std::uint64_t frame_id,
        std::uint64_t capture_ts_us,
        hash_algo_e hash_algo,
        bool force_keyframe,
        std::vector<std::uint8_t> &out_packet,
        encode_stats_t *out_stats
      ) override {
        if (!ready_ || !bgra || width <= 0 || height <= 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM || stride < width * 4) {
          return false;
        }
        const bool dims_changed = (width != width_ || height != height_);
        if (dims_changed) {
          clear_dmabuf_cache();
        }
        prev_row_hashes_.clear();
        const bool is_keyframe = force_keyframe || !has_prev_ || dims_changed;
        const int dst_stride = width * 4;
        const std::size_t frame_bytes = static_cast<std::size_t>(dst_stride) * static_cast<std::size_t>(height);
        const int tiles_x = (width + TILE_SIZE - 1) / TILE_SIZE;
        const int tiles_y = (height + TILE_SIZE - 1) / TILE_SIZE;
        const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);
        const int segs_x = (width + 255) / 256;

        if (!ensure_buffers(height, segs_x, frame_bytes, total_tiles)) {
          has_prev_ = false;
          return false;
        }

        auto *curr_mapped = static_cast<std::uint8_t *>(curr_.mapped);
        copy_bgra_tight(curr_mapped, bgra, stride, dst_stride, height);

        const bool use_cpu_shadow = !(curr_.cached && prev_.cached);
        if (use_cpu_shadow) {
          curr_cpu_.resize(frame_bytes);
          copy_bgra_tight(curr_cpu_.data(), bgra, stride, dst_stride, height);
        }
        const std::uint8_t *curr_host_ptr = use_cpu_shadow ? curr_cpu_.data() : curr_mapped;
        const std::uint8_t *prev_host_ptr = use_cpu_shadow ? prev_cpu_.data() : static_cast<const std::uint8_t *>(prev_.mapped);

        std::vector<copy_rect_t> copy_rects;
        if (!is_keyframe && (!use_cpu_shadow || prev_cpu_.size() == frame_bytes)) {
          copy_rects = detect_scroll_copy_rects(
            prev_host_ptr,
            dst_stride,
            curr_host_ptr,
            dst_stride,
            width,
            height
          );
        }

        vulkan_push_t pc {};
        fill_push_constants(pc, width, height, tiles_x, tiles_y, is_keyframe, copy_rects);

        vkResetCommandBuffer(cmd_buf_, 0);
        VkCommandBufferBeginInfo bi {};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        vkBeginCommandBuffer(cmd_buf_, &bi);

        vkCmdBindPipeline(cmd_buf_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_);
        vkCmdBindDescriptorSets(cmd_buf_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_layout_, 0, 1, &desc_set_, 0, nullptr);

        if (!is_keyframe && pc.copy_rect_count > 0) {
          pc.stage = 0;
          vkCmdPushConstants(cmd_buf_, pipeline_layout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pc), &pc);
          vkCmdDispatch(cmd_buf_, static_cast<std::uint32_t>(height), 1, 1);

          VkMemoryBarrier bar {};
          bar.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
          bar.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
          bar.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
          vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0, 1, &bar, 0, nullptr, 0, nullptr);
        }

        pc.stage = 1;
        vkCmdPushConstants(cmd_buf_, pipeline_layout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pc), &pc);
        vkCmdDispatch(cmd_buf_, static_cast<std::uint32_t>(tiles_x), static_cast<std::uint32_t>(tiles_y), 1);

        if (hash_algo == hash_algo_e::crc32c) {
          pc.stage = 2;
          vkCmdPushConstants(cmd_buf_, pipeline_layout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pc), &pc);
          vkCmdDispatch(cmd_buf_, static_cast<std::uint32_t>(segs_x), (static_cast<std::uint32_t>(height) + 63u) / 64u, 1);
        }

        VkMemoryBarrier end_bar {};
        end_bar.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        end_bar.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        end_bar.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &end_bar, 0, nullptr, 0, nullptr);
        vkEndCommandBuffer(cmd_buf_);

        vkResetFences(device_, 1, &fence_);
        VkSubmitInfo si {};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmd_buf_;
        if (vkQueueSubmit(queue_, 1, &si, fence_) != VK_SUCCESS) {
          return false;
        }

        std::array<std::uint8_t, 32> frame_hash {};
        if (hash_algo == hash_algo_e::blake3) {
          frame_hash = blake3_rgb24_from_bgra(curr_host_ptr, dst_stride, width, height);
        }

        if (vkWaitForFences(device_, 1, &fence_, VK_TRUE, UINT64_MAX) != VK_SUCCESS) {
          return false;
        }

        if (hash_algo == hash_algo_e::crc32c) {
          const auto *seg_crcs = static_cast<const std::uint32_t *>(row_crcs_.mapped);
          const std::uint32_t combined = crc32c_combine_row_segments(seg_crcs, width, height, 256);
          write_u32_le(frame_hash.data(), combined);
        }

        if (!assemble_encoded_packet(
              width,
              height,
              total_tiles,
              frame_id,
              capture_ts_us,
              hash_algo,
              is_keyframe,
              frame_hash,
              copy_rects,
              out_packet,
              out_stats
            )) {
          return false;
        }

        std::swap(curr_, prev_);
        if (use_cpu_shadow) {
          prev_cpu_.swap(curr_cpu_);
        }
        update_descriptors();
        has_prev_ = true;
        width_ = width;
        height_ = height;
        return true;
      }

      bool encode_frame_dmabuf(
        const dmabuf_frame_t &frame,
        std::uint64_t frame_id,
        std::uint64_t capture_ts_us,
        hash_algo_e hash_algo,
        bool force_keyframe,
        std::vector<std::uint8_t> &out_packet,
        encode_stats_t *out_stats
      ) override {
        if (!ready_ || !dmabuf_supported_ || frame.fds[0] < 0 || frame.width <= 0 || frame.height <= 0 || frame.width > MAX_FRAME_DIM || frame.height > MAX_FRAME_DIM || frame.pitches[0] < static_cast<std::uint32_t>(frame.width) * 4u || (frame.fourcc != DRM_FORMAT_XRGB8888 && frame.fourcc != DRM_FORMAT_ARGB8888)) {
          return false;
        }

        const int width = frame.width;
        const int height = frame.height;
        const bool dims_changed = (width != width_ || height != height_);
        if (dims_changed) {
          clear_dmabuf_cache();
          prev_row_hashes_.clear();
        }
        const bool is_keyframe = force_keyframe || !has_prev_ || dims_changed;
        const int dst_stride = width * 4;
        const std::size_t frame_bytes = static_cast<std::size_t>(dst_stride) * static_cast<std::size_t>(height);
        const int tiles_x = (width + TILE_SIZE - 1) / TILE_SIZE;
        const int tiles_y = (height + TILE_SIZE - 1) / TILE_SIZE;
        const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);
        const int segs_x = (width + 255) / 256;

        if (!ensure_buffers(height, segs_x, frame_bytes, total_tiles)) {
          has_prev_ = false;
          prev_row_hashes_.clear();
          return false;
        }

        dmabuf_cache_entry_t *imported = get_or_import_dmabuf(frame);
        if (!imported) {
          return false;
        }

        // Submission A: GPU copy DMA-BUF VkImage -> curr_.buf + compute stage 2 (per-row CRC32C segments).
        vulkan_push_t pc {};
        fill_push_constants(pc, width, height, tiles_x, tiles_y, is_keyframe, {});

        vkResetCommandBuffer(cmd_buf_, 0);
        VkCommandBufferBeginInfo bi {};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        vkBeginCommandBuffer(cmd_buf_, &bi);

        VkImageMemoryBarrier src_bar {};
        src_bar.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
        src_bar.srcAccessMask = 0;
        src_bar.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        src_bar.oldLayout = (imported->layout == VK_IMAGE_LAYOUT_UNDEFINED) ? VK_IMAGE_LAYOUT_UNDEFINED : VK_IMAGE_LAYOUT_GENERAL;
        src_bar.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        src_bar.srcQueueFamilyIndex = VK_QUEUE_FAMILY_EXTERNAL;
        src_bar.dstQueueFamilyIndex = queue_family_;
        src_bar.image = imported->image;
        src_bar.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &src_bar);

        VkBufferImageCopy region {};
        region.bufferOffset = 0;
        region.bufferRowLength = 0;
        region.bufferImageHeight = 0;
        region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
        region.imageOffset = {0, 0, 0};
        region.imageExtent = {static_cast<std::uint32_t>(width), static_cast<std::uint32_t>(height), 1u};
        vkCmdCopyImageToBuffer(cmd_buf_, imported->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, curr_.buf, 1, &region);

        VkImageMemoryBarrier rel_bar {};
        rel_bar.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
        rel_bar.srcAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        rel_bar.dstAccessMask = 0;
        rel_bar.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        rel_bar.newLayout = VK_IMAGE_LAYOUT_GENERAL;
        rel_bar.srcQueueFamilyIndex = queue_family_;
        rel_bar.dstQueueFamilyIndex = VK_QUEUE_FAMILY_EXTERNAL;
        rel_bar.image = imported->image;
        rel_bar.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, nullptr, 0, nullptr, 1, &rel_bar);

        VkMemoryBarrier copy_bar {};
        copy_bar.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        copy_bar.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        copy_bar.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &copy_bar, 0, nullptr, 0, nullptr);

        vkCmdBindPipeline(cmd_buf_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_);
        vkCmdBindDescriptorSets(cmd_buf_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_layout_, 0, 1, &desc_set_, 0, nullptr);
        pc.stage = 2;
        vkCmdPushConstants(cmd_buf_, pipeline_layout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pc), &pc);
        vkCmdDispatch(cmd_buf_, static_cast<std::uint32_t>(segs_x), (static_cast<std::uint32_t>(height) + 63u) / 64u, 1);

        VkMemoryBarrier crc_bar {};
        crc_bar.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        crc_bar.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        crc_bar.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &crc_bar, 0, nullptr, 0, nullptr);
        vkEndCommandBuffer(cmd_buf_);

        vkResetFences(device_, 1, &fence_);
        VkSubmitInfo si {};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmd_buf_;
        const bool submit_a_ok =
          (vkQueueSubmit(queue_, 1, &si, fence_) == VK_SUCCESS) &&
          (vkWaitForFences(device_, 1, &fence_, VK_TRUE, UINT64_MAX) == VK_SUCCESS);
        if (frame.dev == 0 || frame.ino == 0) {
          if (!dmabuf_cache_.empty() && &dmabuf_cache_.front() == imported) {
            destroy_dmabuf_entry(dmabuf_cache_.front());
            dmabuf_cache_.pop_front();
            imported = nullptr;
          }
        } else if (submit_a_ok) {
          imported->layout = VK_IMAGE_LAYOUT_GENERAL;
        }
        if (!submit_a_ok) {
          has_prev_ = false;
          prev_row_hashes_.clear();
          return false;
        }

        // Compute per-row hashes from GPU CRC32C segments (~34 KB at 1080p) and detect scroll CopyRects.
        const auto *seg_crcs = static_cast<const std::uint32_t *>(row_crcs_.mapped);
        curr_row_hashes_.resize(static_cast<std::size_t>(height));
        for (int y = 0; y < height; ++y) {
          const std::uint32_t *row_segs = seg_crcs + static_cast<std::size_t>(y) * static_cast<std::size_t>(segs_x);
          curr_row_hashes_[static_cast<std::size_t>(y)] =
            static_cast<std::uint64_t>(crc32c_combine_row_segments(row_segs, width, 1, 256));
        }

        std::vector<copy_rect_t> copy_rects;
        if (!is_keyframe && prev_row_hashes_.size() == static_cast<std::size_t>(height)) {
          copy_rects = detect_scroll_copy_rects_from_row_hashes(
            prev_row_hashes_.data(),
            curr_row_hashes_.data(),
            width,
            height
          );
        }

        std::array<std::uint8_t, 32> frame_hash {};
        if (hash_algo == hash_algo_e::crc32c) {
          const std::uint32_t combined = crc32c_combine_row_segments(seg_crcs, width, height, 256);
          write_u32_le(frame_hash.data(), combined);
        } else if (hash_algo == hash_algo_e::blake3) {
          static std::once_flag blake3_cpu_log_flag;
          std::call_once(blake3_cpu_log_flag, []() {
            BOOST_LOG(info) << "SDLL zero-copy with blake3 reads frame on CPU";
          });
          frame_hash = blake3_rgb24_from_bgra(
            static_cast<const std::uint8_t *>(curr_.mapped),
            dst_stride,
            width,
            height
          );
        }

        // Submission B: stage 0 (if copy rects) + stage 1 (tile encoding).
        fill_push_constants(pc, width, height, tiles_x, tiles_y, is_keyframe, copy_rects);

        vkResetCommandBuffer(cmd_buf_, 0);
        vkBeginCommandBuffer(cmd_buf_, &bi);
        vkCmdBindPipeline(cmd_buf_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_);
        vkCmdBindDescriptorSets(cmd_buf_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_layout_, 0, 1, &desc_set_, 0, nullptr);

        if (!is_keyframe && pc.copy_rect_count > 0) {
          pc.stage = 0;
          vkCmdPushConstants(cmd_buf_, pipeline_layout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pc), &pc);
          vkCmdDispatch(cmd_buf_, static_cast<std::uint32_t>(height), 1, 1);

          VkMemoryBarrier bar {};
          bar.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
          bar.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
          bar.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
          vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0, 1, &bar, 0, nullptr, 0, nullptr);
        }

        pc.stage = 1;
        vkCmdPushConstants(cmd_buf_, pipeline_layout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pc), &pc);
        vkCmdDispatch(cmd_buf_, static_cast<std::uint32_t>(tiles_x), static_cast<std::uint32_t>(tiles_y), 1);

        VkMemoryBarrier end_bar {};
        end_bar.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        end_bar.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        end_bar.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd_buf_, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &end_bar, 0, nullptr, 0, nullptr);
        vkEndCommandBuffer(cmd_buf_);

        vkResetFences(device_, 1, &fence_);
        if (vkQueueSubmit(queue_, 1, &si, fence_) != VK_SUCCESS || vkWaitForFences(device_, 1, &fence_, VK_TRUE, UINT64_MAX) != VK_SUCCESS) {
          has_prev_ = false;
          prev_row_hashes_.clear();
          return false;
        }

        if (!assemble_encoded_packet(
              width,
              height,
              total_tiles,
              frame_id,
              capture_ts_us,
              hash_algo,
              is_keyframe,
              frame_hash,
              copy_rects,
              out_packet,
              out_stats
            )) {
          return false;
        }

        std::swap(curr_, prev_);
        prev_row_hashes_.swap(curr_row_hashes_);
        update_descriptors();
        has_prev_ = true;
        width_ = width;
        height_ = height;
        return true;
      }

    private:
      struct dmabuf_cache_entry_t {
        std::uint64_t dev = 0;
        std::uint64_t ino = 0;
        std::uint64_t modifier = 0;
        std::uint32_t fourcc = 0;
        std::uint32_t pitch0 = 0;
        std::uint32_t offset0 = 0;
        int width = 0;
        int height = 0;
        VkImage image = VK_NULL_HANDLE;
        VkDeviceMemory mem = VK_NULL_HANDLE;
        VkImageLayout layout = VK_IMAGE_LAYOUT_UNDEFINED;
      };

      static constexpr std::size_t kMaxDmabufCacheEntries = 3;

      static void fill_push_constants(
        vulkan_push_t &pc,
        int width,
        int height,
        int tiles_x,
        int tiles_y,
        bool is_keyframe,
        const std::vector<copy_rect_t> &copy_rects
      ) {
        pc = vulkan_push_t {};
        pc.width = static_cast<std::uint32_t>(width);
        pc.height = static_cast<std::uint32_t>(height);
        pc.tiles_x = static_cast<std::uint32_t>(tiles_x);
        pc.tiles_y = static_cast<std::uint32_t>(tiles_y);
        pc.is_keyframe = is_keyframe ? 1u : 0u;
        pc.copy_rect_count = static_cast<std::uint32_t>(std::min<std::size_t>(copy_rects.size(), MAX_COPY_RECTS));
        if (pc.copy_rect_count > 0) {
          pc.rects0[0] = copy_rects[0].src_x;
          pc.rects0[1] = copy_rects[0].src_y;
          pc.rects0[2] = copy_rects[0].dst_x;
          pc.rects0[3] = copy_rects[0].dst_y;
          pc.sizes0[0] = copy_rects[0].w;
          pc.sizes0[1] = copy_rects[0].h;
        }
        if (pc.copy_rect_count > 1) {
          pc.sizes0[2] = copy_rects[1].src_x;
          pc.sizes0[3] = copy_rects[1].src_y;
          pc.rects1[0] = copy_rects[1].dst_x;
          pc.rects1[1] = copy_rects[1].dst_y;
          pc.rects1[2] = copy_rects[1].w;
          pc.rects1[3] = copy_rects[1].h;
        }
        if (pc.copy_rect_count > 2) {
          pc.rects2[0] = copy_rects[2].src_x;
          pc.rects2[1] = copy_rects[2].src_y;
          pc.rects2[2] = copy_rects[2].dst_x;
          pc.rects2[3] = copy_rects[2].dst_y;
          pc.sizes2[0] = copy_rects[2].w;
          pc.sizes2[1] = copy_rects[2].h;
        }
        if (pc.copy_rect_count > 3) {
          pc.sizes2[2] = copy_rects[3].src_x;
          pc.sizes2[3] = copy_rects[3].src_y;
          pc.rects3[0] = copy_rects[3].dst_x;
          pc.rects3[1] = copy_rects[3].dst_y;
          pc.rects3[2] = copy_rects[3].w;
          pc.rects3[3] = copy_rects[3].h;
        }
      }

      bool assemble_encoded_packet(
        int width,
        int height,
        std::size_t total_tiles,
        std::uint64_t frame_id,
        std::uint64_t capture_ts_us,
        hash_algo_e hash_algo,
        bool is_keyframe,
        const std::array<std::uint8_t, 32> &frame_hash,
        const std::vector<copy_rect_t> &copy_rects,
        std::vector<std::uint8_t> &out_packet,
        encode_stats_t *out_stats
      ) {
        const auto *slots = static_cast<const std::uint8_t *>(slots_.mapped);
        const std::size_t copy_bytes = copy_rects.size() * COPY_RECT_WIRE_SIZE;
        const std::size_t bitmap_bytes = (total_tiles + 7u) / 8u;
        std::size_t dirty_bytes = 0;
        encode_stats_t stats {};
        stats.total_tiles = static_cast<std::uint32_t>(total_tiles);
        stats.copy_rects = static_cast<std::uint32_t>(copy_rects.size());
        dirty_slots_.clear();

        for (std::size_t i = 0; i < total_tiles; ++i) {
          const std::uint8_t *slot = slots + i * static_cast<std::size_t>(GPU_TILE_SLOT_STRIDE);
          std::uint32_t hdr_w = 0;
          std::memcpy(&hdr_w, slot, sizeof(hdr_w));
          if ((hdr_w & 0xFFu) == 0u) {
            continue;
          }
          const std::uint8_t mode = static_cast<std::uint8_t>((hdr_w >> 8) & 0xFFu);
          const std::uint16_t plen = static_cast<std::uint16_t>((hdr_w >> 16) & 0xFFFFu);
          if (plen == 0 || plen > MAX_TILE_PAYLOAD || mode < static_cast<std::uint8_t>(tile_mode_e::solid) || mode > static_cast<std::uint8_t>(tile_mode_e::raw_rgb24)) {
            return false;
          }
          dirty_slots_.push_back(dirty_slot_ref_t {static_cast<std::uint32_t>(i), mode, plen});
          dirty_bytes += TILE_HEADER_SIZE + plen;
          switch (static_cast<tile_mode_e>(mode)) {
            case tile_mode_e::solid:
              ++stats.solid_tiles;
              break;
            case tile_mode_e::palette:
              ++stats.palette_tiles;
              break;
            case tile_mode_e::ycocgr_med_rice:
              ++stats.med_rice_tiles;
              break;
            case tile_mode_e::ycocgr_temporal_rice:
              ++stats.temporal_rice_tiles;
              break;
            case tile_mode_e::raw_rgb24:
              ++stats.raw_tiles;
              break;
          }
        }
        const std::uint32_t dirty_count = static_cast<std::uint32_t>(dirty_slots_.size());
        stats.dirty_tiles = dirty_count;

        const std::size_t payload_len = copy_bytes + bitmap_bytes + dirty_bytes;
        if (payload_len > MAX_PAYLOAD_BYTES) {
          return false;
        }

        out_packet.resize(HEADER_SIZE + payload_len);
        frame_header_t hdr;
        hdr.version = PROTOCOL_VERSION;
        hdr.flags = (is_keyframe ? FLAG_KEYFRAME : 0u) | FLAG_GPU_ENCODED;
        hdr.frame_id = frame_id;
        hdr.capture_ts_us = capture_ts_us;
        hdr.width = static_cast<std::uint16_t>(width);
        hdr.height = static_cast<std::uint16_t>(height);
        hdr.tile_size = TILE_SIZE;
        hdr.hash_algo = hash_algo;
        hdr.copy_rect_count = static_cast<std::uint8_t>(copy_rects.size());
        hdr.dirty_tile_count = dirty_count;
        hdr.payload_len = static_cast<std::uint32_t>(payload_len);
        hdr.frame_hash = frame_hash;
        write_frame_header(out_packet.data(), hdr);

        std::uint8_t *p = out_packet.data() + HEADER_SIZE;
        for (const auto &r : copy_rects) {
          write_u16_le(p + 0, r.src_x);
          write_u16_le(p + 2, r.src_y);
          write_u16_le(p + 4, r.dst_x);
          write_u16_le(p + 6, r.dst_y);
          write_u16_le(p + 8, r.w);
          write_u16_le(p + 10, r.h);
          p += COPY_RECT_WIRE_SIZE;
        }

        std::memset(p, 0, bitmap_bytes);
        for (const auto &ref : dirty_slots_) {
          p[ref.idx >> 3] |= static_cast<std::uint8_t>(1u << (ref.idx & 7u));
        }
        p += bitmap_bytes;

        for (const auto &ref : dirty_slots_) {
          const std::uint8_t *slot = slots + static_cast<std::size_t>(ref.idx) * static_cast<std::size_t>(GPU_TILE_SLOT_STRIDE);
          p[0] = ref.mode;
          write_u16_le(p + 1, ref.plen);
          std::memcpy(p + TILE_HEADER_SIZE, slot + 16, ref.plen);
          p += TILE_HEADER_SIZE + ref.plen;
        }

        if (out_stats) {
          *out_stats = stats;
        }
        return true;
      }

      int query_modifier_plane_count(VkFormat format, std::uint64_t modifier) const {
        VkDrmFormatModifierPropertiesListEXT mod_list {};
        mod_list.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT;
        VkFormatProperties2 fmt_props2 {};
        fmt_props2.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2;
        fmt_props2.pNext = &mod_list;
        vkGetPhysicalDeviceFormatProperties2(phys_, format, &fmt_props2);
        if (mod_list.drmFormatModifierCount == 0) {
          return 0;
        }
        std::vector<VkDrmFormatModifierPropertiesEXT> props(mod_list.drmFormatModifierCount);
        mod_list.pDrmFormatModifierProperties = props.data();
        vkGetPhysicalDeviceFormatProperties2(phys_, format, &fmt_props2);
        for (const auto &mp : props) {
          if (mp.drmFormatModifier == modifier) {
            return static_cast<int>(mp.drmFormatModifierPlaneCount);
          }
        }
        return 0;
      }

      void destroy_dmabuf_entry(dmabuf_cache_entry_t &e) {
        if (device_ == VK_NULL_HANDLE) {
          return;
        }
        if (e.image != VK_NULL_HANDLE) {
          vkDestroyImage(device_, e.image, nullptr);
          e.image = VK_NULL_HANDLE;
        }
        if (e.mem != VK_NULL_HANDLE) {
          vkFreeMemory(device_, e.mem, nullptr);
          e.mem = VK_NULL_HANDLE;
        }
      }

      void clear_dmabuf_cache() {
        for (auto &e : dmabuf_cache_) {
          destroy_dmabuf_entry(e);
        }
        dmabuf_cache_.clear();
      }

      /**
       * @brief Import (or retrieve from LRU cache) a Linux DMA-BUF frame as a Vulkan image.
       *
       * Supports both single-plane and multi-plane single-BO modifiers (such as AMD RDNA3 DCC).
       *
       * @param frame Borrowed DMA-BUF frame descriptor.
       * @return Cached image entry on success, or `nullptr` on validation or driver failure.
       */
      dmabuf_cache_entry_t *get_or_import_dmabuf(const dmabuf_frame_t &frame) {
        if (frame.dev != 0 && frame.ino != 0) {
          for (auto it = dmabuf_cache_.begin(); it != dmabuf_cache_.end(); ++it) {
            if (it->dev == frame.dev && it->ino == frame.ino && it->modifier == frame.modifier && it->fourcc == frame.fourcc && it->width == frame.width && it->height == frame.height && it->pitch0 == frame.pitches[0] && it->offset0 == frame.offsets[0]) {
              if (it != dmabuf_cache_.begin()) {
                dmabuf_cache_.splice(dmabuf_cache_.begin(), dmabuf_cache_, it);
              }
              return &dmabuf_cache_.front();
            }
          }
        }

        const int expected = query_modifier_plane_count(VK_FORMAT_B8G8R8A8_UNORM, frame.modifier);
        const auto validation = validate_dmabuf_frame_planes(frame, expected);
        if (!validation.valid) {
          BOOST_LOG(warning) << "SDLL Vulkan DMA-BUF validation failed (modifier=0x"
                             << std::hex << frame.modifier << std::dec
                             << ", expected_planes=" << expected
                             << ", avail_planes=" << frame.plane_count
                             << "): " << validation.reason;
          return nullptr;
        }

        VkPhysicalDeviceExternalImageFormatInfo ext_fmt_info {};
        ext_fmt_info.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO;
        ext_fmt_info.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;

        VkPhysicalDeviceImageDrmFormatModifierInfoEXT mod_fmt_info {};
        mod_fmt_info.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT;
        mod_fmt_info.pNext = &ext_fmt_info;
        mod_fmt_info.drmFormatModifier = frame.modifier;
        mod_fmt_info.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

        VkPhysicalDeviceImageFormatInfo2 fmt_info {};
        fmt_info.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2;
        fmt_info.pNext = &mod_fmt_info;
        fmt_info.format = VK_FORMAT_B8G8R8A8_UNORM;
        fmt_info.type = VK_IMAGE_TYPE_2D;
        fmt_info.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT;
        fmt_info.usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT;

        VkExternalImageFormatProperties ext_img_props {};
        ext_img_props.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES;

        VkImageFormatProperties2 img_fmt_props {};
        img_fmt_props.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2;
        img_fmt_props.pNext = &ext_img_props;

        const VkResult fmt_res = vkGetPhysicalDeviceImageFormatProperties2(phys_, &fmt_info, &img_fmt_props);
        if (fmt_res != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan DMA-BUF vkGetPhysicalDeviceImageFormatProperties2 failed: modifier=0x"
                             << std::hex << frame.modifier << std::dec
                             << ", planes=" << validation.plane_count
                             << ", result=" << fmt_res;
          return nullptr;
        }

        const int dup_fd = dup(frame.fds[0]);
        if (dup_fd < 0) {
          BOOST_LOG(warning) << "SDLL Vulkan DMA-BUF dup(fd) failed for modifier=0x"
                             << std::hex << frame.modifier << std::dec;
          return nullptr;
        }

        VkMemoryFdPropertiesKHR fd_props {};
        fd_props.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR;
        if (get_mem_fd_props_) {
          get_mem_fd_props_(device_, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, dup_fd, &fd_props);
        }

        VkExternalMemoryImageCreateInfo ext_ci {};
        ext_ci.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO;
        ext_ci.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;

        std::array<VkSubresourceLayout, 4> drm_layouts {};
        for (std::uint32_t i = 0; i < validation.plane_count; ++i) {
          drm_layouts[i].offset = validation.layouts[i].offset;
          drm_layouts[i].rowPitch = validation.layouts[i].row_pitch;
        }

        VkImageDrmFormatModifierExplicitCreateInfoEXT drm_ci {};
        drm_ci.sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT;
        drm_ci.drmFormatModifier = frame.modifier;
        drm_ci.drmFormatModifierPlaneCount = validation.plane_count;
        drm_ci.pPlaneLayouts = drm_layouts.data();
        ext_ci.pNext = &drm_ci;

        VkImageCreateInfo img_ci {};
        img_ci.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
        img_ci.pNext = &ext_ci;
        img_ci.imageType = VK_IMAGE_TYPE_2D;
        img_ci.format = VK_FORMAT_B8G8R8A8_UNORM;
        img_ci.extent = {static_cast<std::uint32_t>(frame.width), static_cast<std::uint32_t>(frame.height), 1u};
        img_ci.mipLevels = 1;
        img_ci.arrayLayers = 1;
        img_ci.samples = VK_SAMPLE_COUNT_1_BIT;
        img_ci.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT;
        img_ci.usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
        img_ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        img_ci.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

        VkImage img = VK_NULL_HANDLE;
        const VkResult create_res = vkCreateImage(device_, &img_ci, nullptr, &img);
        if (create_res != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan DMA-BUF vkCreateImage failed: modifier=0x"
                             << std::hex << frame.modifier << std::dec
                             << ", planes=" << validation.plane_count
                             << ", result=" << create_res;
          close(dup_fd);
          return nullptr;
        }

        VkImageMemoryRequirementsInfo2 req_info {};
        req_info.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_REQUIREMENTS_INFO_2;
        req_info.image = img;

        VkMemoryDedicatedRequirements ded_reqs {};
        ded_reqs.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS;

        VkMemoryRequirements2 mem_req2 {};
        mem_req2.sType = VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2;
        mem_req2.pNext = &ded_reqs;

        vkGetImageMemoryRequirements2(device_, &req_info, &mem_req2);
        const VkMemoryRequirements &mem_req = mem_req2.memoryRequirements;

        const std::uint32_t type_mask = fd_props.memoryTypeBits ? (fd_props.memoryTypeBits & mem_req.memoryTypeBits) : mem_req.memoryTypeBits;
        const std::uint32_t effective_mask = type_mask ? type_mask : mem_req.memoryTypeBits;
        std::uint32_t mem_idx = find_memory_type(effective_mask, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (mem_idx == UINT32_MAX) {
          mem_idx = find_memory_type(effective_mask, 0);
        }
        if (mem_idx == UINT32_MAX) {
          BOOST_LOG(warning) << "SDLL Vulkan DMA-BUF no compatible memory type: modifier=0x"
                             << std::hex << frame.modifier << std::dec
                             << ", planes=" << validation.plane_count
                             << ", mask=0x" << std::hex << effective_mask << std::dec;
          close(dup_fd);
          vkDestroyImage(device_, img, nullptr);
          return nullptr;
        }

        VkMemoryDedicatedAllocateInfo dedicated_info {};
        dedicated_info.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO;
        dedicated_info.image = img;

        VkImportMemoryFdInfoKHR import_fd {};
        import_fd.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR;
        import_fd.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
        import_fd.fd = dup_fd;
        if (ded_reqs.requiresDedicatedAllocation || ded_reqs.prefersDedicatedAllocation) {
          import_fd.pNext = &dedicated_info;
        }

        VkMemoryAllocateInfo alloc_info {};
        alloc_info.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        alloc_info.pNext = &import_fd;
        alloc_info.allocationSize = mem_req.size;
        alloc_info.memoryTypeIndex = mem_idx;

        VkDeviceMemory mem = VK_NULL_HANDLE;
        const VkResult alloc_res = vkAllocateMemory(device_, &alloc_info, nullptr, &mem);
        if (alloc_res != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan DMA-BUF vkAllocateMemory failed: modifier=0x"
                             << std::hex << frame.modifier << std::dec
                             << ", planes=" << validation.plane_count
                             << ", result=" << alloc_res;
          close(dup_fd);
          vkDestroyImage(device_, img, nullptr);
          return nullptr;
        }
        const VkResult bind_res = vkBindImageMemory(device_, img, mem, 0);
        if (bind_res != VK_SUCCESS) {
          BOOST_LOG(warning) << "SDLL Vulkan DMA-BUF vkBindImageMemory failed: modifier=0x"
                             << std::hex << frame.modifier << std::dec
                             << ", planes=" << validation.plane_count
                             << ", result=" << bind_res;
          vkFreeMemory(device_, mem, nullptr);
          vkDestroyImage(device_, img, nullptr);
          return nullptr;
        }

        while (dmabuf_cache_.size() >= kMaxDmabufCacheEntries) {
          destroy_dmabuf_entry(dmabuf_cache_.back());
          dmabuf_cache_.pop_back();
        }

        dmabuf_cache_.push_front(dmabuf_cache_entry_t {
          .dev = frame.dev,
          .ino = frame.ino,
          .modifier = frame.modifier,
          .fourcc = frame.fourcc,
          .pitch0 = frame.pitches[0],
          .offset0 = frame.offsets[0],
          .width = frame.width,
          .height = frame.height,
          .image = img,
          .mem = mem,
          .layout = VK_IMAGE_LAYOUT_UNDEFINED,
        });
        return &dmabuf_cache_.front();
      }

      struct host_buf_t {
        VkBuffer buf = VK_NULL_HANDLE;
        VkDeviceMemory mem = VK_NULL_HANDLE;
        void *mapped = nullptr;
        std::size_t size = 0;
        bool cached = false;
      };

      struct dirty_slot_ref_t {
        std::uint32_t idx;
        std::uint8_t mode;
        std::uint16_t plen;
      };

      std::uint32_t find_memory_type(std::uint32_t type_bits, VkMemoryPropertyFlags want) const {
        for (std::uint32_t i = 0; i < mem_props_.memoryTypeCount; ++i) {
          if ((type_bits & (1u << i)) && (mem_props_.memoryTypes[i].propertyFlags & want) == want) {
            return i;
          }
        }
        return UINT32_MAX;
      }

      /**
       * @brief Allocate a storage buffer in either device-local VRAM or host-visible memory.
       */
      bool create_storage_buf(std::size_t sz, bool device_only, host_buf_t &out) {
        destroy_host_buf(out);
        VkBufferCreateInfo ci {};
        ci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        ci.size = sz;
        ci.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (vkCreateBuffer(device_, &ci, nullptr, &out.buf) != VK_SUCCESS) {
          return false;
        }
        VkMemoryRequirements mr {};
        vkGetBufferMemoryRequirements(device_, out.buf, &mr);

        std::uint32_t mem_idx = UINT32_MAX;
        bool is_cached = false;
        if (device_only) {
          mem_idx = find_memory_type(mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
          if (mem_idx == UINT32_MAX) {
            mem_idx = find_memory_type(mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
          }
        } else {
          const VkMemoryPropertyFlags cached_want =
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
          const VkMemoryPropertyFlags fallback_want =
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
          mem_idx = find_memory_type(mr.memoryTypeBits, cached_want);
          if (mem_idx != UINT32_MAX) {
            is_cached = true;
          } else {
            mem_idx = find_memory_type(mr.memoryTypeBits, fallback_want);
          }
        }
        if (mem_idx == UINT32_MAX) {
          destroy_host_buf(out);
          return false;
        }

        VkMemoryAllocateInfo ai {};
        ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        ai.allocationSize = mr.size;
        ai.memoryTypeIndex = mem_idx;
        if (vkAllocateMemory(device_, &ai, nullptr, &out.mem) != VK_SUCCESS) {
          destroy_host_buf(out);
          return false;
        }
        if (vkBindBufferMemory(device_, out.buf, out.mem, 0) != VK_SUCCESS) {
          destroy_host_buf(out);
          return false;
        }
        if (!device_only) {
          if (vkMapMemory(device_, out.mem, 0, sz, 0, &out.mapped) != VK_SUCCESS || out.mapped == nullptr) {
            destroy_host_buf(out);
            return false;
          }
        }
        out.size = sz;
        out.cached = is_cached;
        return true;
      }

      bool create_host_buf(std::size_t sz, host_buf_t &out) {
        return create_storage_buf(sz, false, out);
      }

      void destroy_host_buf(host_buf_t &b) {
        if (b.mapped) {
          vkUnmapMemory(device_, b.mem);
          b.mapped = nullptr;
        }
        if (b.buf != VK_NULL_HANDLE) {
          vkDestroyBuffer(device_, b.buf, nullptr);
          b.buf = VK_NULL_HANDLE;
        }
        if (b.mem != VK_NULL_HANDLE) {
          vkFreeMemory(device_, b.mem, nullptr);
          b.mem = VK_NULL_HANDLE;
        }
        b.size = 0;
        b.cached = false;
      }

      void update_descriptors() {
        host_buf_t *all[6] = {&curr_, &prev_, &pred_, &slots_, &row_crcs_, &crc_table_};
        VkDescriptorBufferInfo bi[6] {};
        VkWriteDescriptorSet ws[6] {};
        for (int i = 0; i < 6; ++i) {
          bi[i].buffer = all[i]->buf;
          bi[i].offset = 0;
          bi[i].range = all[i]->size;
          ws[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
          ws[i].dstSet = desc_set_;
          ws[i].dstBinding = static_cast<std::uint32_t>(i);
          ws[i].descriptorCount = 1;
          ws[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
          ws[i].pBufferInfo = &bi[i];
        }
        vkUpdateDescriptorSets(device_, 6, ws, 0, nullptr);
      }

      bool ensure_buffers(int height, int segs_x, std::size_t frame_bytes, std::size_t total_tiles) {
        bool need_desc = false;
        if (frame_bytes > curr_.size || frame_bytes > prev_.size || frame_bytes > pred_.size) {
          if (!create_host_buf(frame_bytes, curr_) || !create_host_buf(frame_bytes, prev_) || !create_storage_buf(frame_bytes, true, pred_)) {
            return false;
          }
          need_desc = true;
        }
        const std::size_t slots_bytes = total_tiles * static_cast<std::size_t>(GPU_TILE_SLOT_STRIDE);
        if (slots_bytes > slots_.size) {
          if (!create_host_buf(slots_bytes, slots_)) {
            return false;
          }
          need_desc = true;
        }
        const std::size_t row_bytes = static_cast<std::size_t>(height) * static_cast<std::size_t>(segs_x) * sizeof(std::uint32_t);
        if (row_bytes > row_crcs_.size) {
          if (!create_host_buf(row_bytes, row_crcs_)) {
            return false;
          }
          need_desc = true;
        }
        if (need_desc) {
          update_descriptors();
        }
        return true;
      }

      VkInstance instance_ = VK_NULL_HANDLE;
      VkPhysicalDevice phys_ = VK_NULL_HANDLE;
      VkPhysicalDeviceMemoryProperties mem_props_ {};
      std::uint32_t queue_family_ = 0;
      VkDevice device_ = VK_NULL_HANDLE;
      VkQueue queue_ = VK_NULL_HANDLE;
      VkDescriptorSetLayout dsl_ = VK_NULL_HANDLE;
      VkPipelineLayout pipeline_layout_ = VK_NULL_HANDLE;
      VkPipeline pipeline_ = VK_NULL_HANDLE;
      VkDescriptorPool desc_pool_ = VK_NULL_HANDLE;
      VkDescriptorSet desc_set_ = VK_NULL_HANDLE;
      VkCommandPool cmd_pool_ = VK_NULL_HANDLE;
      VkCommandBuffer cmd_buf_ = VK_NULL_HANDLE;
      VkFence fence_ = VK_NULL_HANDLE;
      host_buf_t curr_, prev_, pred_, slots_, row_crcs_, crc_table_;
      std::vector<dirty_slot_ref_t> dirty_slots_;
      std::vector<std::uint8_t> curr_cpu_;
      std::vector<std::uint8_t> prev_cpu_;
      int width_ = 0;
      int height_ = 0;
      bool has_prev_ = false;
      bool ready_ = false;
      bool dmabuf_supported_ = false;
      PFN_vkGetMemoryFdPropertiesKHR get_mem_fd_props_ = nullptr;
      std::list<dmabuf_cache_entry_t> dmabuf_cache_;
      std::vector<std::uint64_t> prev_row_hashes_;
      std::vector<std::uint64_t> curr_row_hashes_;
      std::string device_info_;
    };
  #endif
  }  // namespace

  dmabuf_validation_result_t validate_dmabuf_frame_planes(
    const dmabuf_frame_t &frame,
    int expected_planes
  ) {
    dmabuf_validation_result_t res;
    constexpr std::uint64_t kDrmFormatModInvalid = 0x00ffffffffffffffULL;
  #if defined(SUNSHINE_BUILD_VULKAN)
    static_assert(kDrmFormatModInvalid == DRM_FORMAT_MOD_INVALID);
  #endif
    if (frame.modifier == kDrmFormatModInvalid) {
      res.reason = "invalid DRM format modifier";
      return res;
    }
    if (expected_planes < 1 || expected_planes > 4) {
      res.reason = "unsupported expected plane count";
      return res;
    }
    if (frame.plane_count < 1u || frame.plane_count > 4u || frame.plane_count < static_cast<std::uint32_t>(expected_planes)) {
      res.reason = "insufficient available DMA-BUF planes";
      return res;
    }
    if (frame.width <= 0 || frame.height <= 0 || frame.pitches[0] == 0 || frame.pitches[0] < static_cast<std::uint32_t>(frame.width) * 4u) {
      res.reason = "invalid frame dimensions or primary plane pitch";
      return res;
    }

    dev_t dev0 = 0;
    ino_t ino0 = 0;
    for (int i = 0; i < expected_planes; ++i) {
      if (frame.fds[i] < 0) {
        res.reason = "missing DMA-BUF fd for plane " + std::to_string(i);
        return res;
      }
      struct stat st {};
      if (::fstat(frame.fds[i], &st) != 0) {
        res.reason = "fstat failed for plane " + std::to_string(i);
        return res;
      }
      if (i == 0) {
        dev0 = st.st_dev;
        ino0 = st.st_ino;
      } else if (st.st_dev != dev0 || st.st_ino != ino0) {
        res.reason = "disjoint DMA-BUF planes (st_dev/st_ino mismatch at plane " + std::to_string(i) + ")";
        return res;
      }
      res.layouts[i] = {frame.offsets[i], frame.pitches[i]};
    }

    res.valid = true;
    res.plane_count = static_cast<std::uint32_t>(expected_planes);
    return res;
  }

  std::unique_ptr<encoder_backend_t> make_gpu_encoder_backend() {
  #if defined(SUNSHINE_BUILD_VULKAN)
    auto enc = std::make_unique<vulkan_encoder_backend_t>();
    return enc->is_ready() ? std::move(enc) : nullptr;
  #else
    return nullptr;
  #endif
  }

  std::string available_encoder_backends() {
    static const std::string cached = []() -> std::string {
  #if defined(SUNSHINE_BUILD_VULKAN)
      auto enc = make_gpu_encoder_backend();
      if (enc) {
        return "vulkan,cpu";
      }
  #endif
      return "cpu";
    }();
    return cached;
  }
}  // namespace sds::lossless

#endif
