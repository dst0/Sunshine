/**
 * @file tests/unit/sds/test_lossless_scroll_hashes.cpp
 * @brief Unit tests for GPU/CPU row-hash scroll CopyRect detection parity.
 */

// test includes
#include "../../tests_common.h"

// standard includes
#include <algorithm>
#include <cstdint>
#include <vector>

// local includes
#include "src/sds/lossless_codec.h"
#include "src/sds/lossless_hash.h"

namespace {
  std::vector<std::uint8_t> make_synthetic_bgra_frame(int width, int height, int scroll_offset) {
    std::vector<std::uint8_t> img(static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 4u);
    for (int y = 0; y < height; ++y) {
      const int logical_y = (y < 40 || y >= height - 40) ? y : (y + scroll_offset);
      for (int x = 0; x < width; ++x) {
        const std::size_t idx = (static_cast<std::size_t>(y) * static_cast<std::size_t>(width) + static_cast<std::size_t>(x)) * 4u;
        const std::uint32_t v = static_cast<std::uint32_t>(logical_y * 131u + x * 17u + (logical_y / 16) * 73u);
        img[idx + 0] = static_cast<std::uint8_t>(v & 0xFFu);
        img[idx + 1] = static_cast<std::uint8_t>((v >> 3) & 0xFFu);
        img[idx + 2] = static_cast<std::uint8_t>((v >> 7) & 0xFFu);
        img[idx + 3] = static_cast<std::uint8_t>((x + y) & 0xFFu);  // garbage alpha ignored
      }
    }
    return img;
  }

  std::vector<std::uint64_t> compute_row_crc32c_hashes_from_segments(
    const std::uint8_t *bgra,
    int stride,
    int width,
    int height
  ) {
    const int segs_x = (width + 255) / 256;
    std::vector<std::uint32_t> seg_crcs(static_cast<std::size_t>(height) * static_cast<std::size_t>(segs_x));
    for (int y = 0; y < height; ++y) {
      const std::uint8_t *row = bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride);
      for (int sx = 0; sx < segs_x; ++sx) {
        const int x0 = sx * 256;
        const int seg_w = std::min(256, width - x0);
        seg_crcs[static_cast<std::size_t>(y) * static_cast<std::size_t>(segs_x) + static_cast<std::size_t>(sx)] =
          sds::lossless::crc32c_rgb24_from_bgra_row(row + static_cast<std::size_t>(x0) * 4u, seg_w);
      }
    }

    std::vector<std::uint64_t> row_hashes(static_cast<std::size_t>(height));
    for (int y = 0; y < height; ++y) {
      const std::uint32_t *row_segs = seg_crcs.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(segs_x);
      row_hashes[static_cast<std::size_t>(y)] =
        static_cast<std::uint64_t>(sds::lossless::crc32c_combine_row_segments(row_segs, width, 1, 256));
    }
    return row_hashes;
  }
}  // namespace

TEST(LosslessScrollHashesTest, MatchesCpuScrollDetectionOnVerticalScroll) {
  constexpr int w = 640;
  constexpr int h = 480;
  const auto prev = make_synthetic_bgra_frame(w, h, 0);
  const auto curr = make_synthetic_bgra_frame(w, h, 48);

  const auto cpu_rects = sds::lossless::detect_scroll_copy_rects(prev.data(), w * 4, curr.data(), w * 4, w, h);
  ASSERT_FALSE(cpu_rects.empty());

  const auto prev_h = compute_row_crc32c_hashes_from_segments(prev.data(), w * 4, w, h);
  const auto curr_h = compute_row_crc32c_hashes_from_segments(curr.data(), w * 4, w, h);
  const auto hash_rects = sds::lossless::detect_scroll_copy_rects_from_row_hashes(prev_h.data(), curr_h.data(), w, h);

  ASSERT_EQ(hash_rects.size(), cpu_rects.size());
  for (std::size_t i = 0; i < cpu_rects.size(); ++i) {
    EXPECT_EQ(hash_rects[i].src_x, cpu_rects[i].src_x);
    EXPECT_EQ(hash_rects[i].src_y, cpu_rects[i].src_y);
    EXPECT_EQ(hash_rects[i].dst_x, cpu_rects[i].dst_x);
    EXPECT_EQ(hash_rects[i].dst_y, cpu_rects[i].dst_y);
    EXPECT_EQ(hash_rects[i].w, cpu_rects[i].w);
    EXPECT_EQ(hash_rects[i].h, cpu_rects[i].h);
  }
}

TEST(LosslessScrollHashesTest, ReturnsEmptyOnStaticOrTooSmallFrames) {
  constexpr int w = 320;
  constexpr int h = 256;
  const auto frame = make_synthetic_bgra_frame(w, h, 0);
  const auto hashes = compute_row_crc32c_hashes_from_segments(frame.data(), w * 4, w, h);
  EXPECT_TRUE(sds::lossless::detect_scroll_copy_rects_from_row_hashes(hashes.data(), hashes.data(), w, h).empty());

  EXPECT_TRUE(sds::lossless::detect_scroll_copy_rects_from_row_hashes(hashes.data(), hashes.data(), 32, h).empty());
  EXPECT_TRUE(sds::lossless::detect_scroll_copy_rects_from_row_hashes(hashes.data(), hashes.data(), w, 96).empty());
}
