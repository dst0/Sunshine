/**
 * @file tests/unit/platform/test_win32_cursor_shape.cpp
 * @brief Cross-platform unit tests for Win32 cursor pixel/mask conversion helpers.
 */

// test includes
#include "../../tests_common.h"

// standard includes
#include <array>
#include <cstdint>
#include <vector>

// local includes
#include "src/platform/common.h"

TEST(Win32CursorShapeTest, ConvertsAlphaColorCursorAndUnpremultiplies) {
  // 2x1 premultiplied ARGB32 (little-endian BGRA bytes in memory):
  // pixel 0: alpha=128, R=64, G=0, B=32 -> straight alpha R~=128, G=0, B~=64, A=128
  // pixel 1: alpha=0, R=0, G=0, B=0 -> transparent
  const std::array<std::uint8_t, 8> pixels {
    32u,
    0u,
    64u,
    128u,
    0u,
    0u,
    0u,
    0u,
  };
  platf::cursor_shape_t shape;
  platf::cursor_shape_from_win32_color(pixels.data(), 8, nullptr, 0, 2, 1, 5, -2, 11u, shape);

  EXPECT_TRUE(shape.visible);
  EXPECT_EQ(shape.serial, 11u);
  EXPECT_EQ(shape.width, 2u);
  EXPECT_EQ(shape.height, 1u);
  EXPECT_EQ(shape.hot_x, 1u);
  EXPECT_EQ(shape.hot_y, 0u);
  ASSERT_EQ(shape.bgra.size(), 8u);
  EXPECT_EQ(shape.bgra[0], 64u);
  EXPECT_EQ(shape.bgra[1], 0u);
  EXPECT_EQ(shape.bgra[2], 128u);
  EXPECT_EQ(shape.bgra[3], 128u);
  EXPECT_EQ(shape.bgra[4], 0u);
  EXPECT_EQ(shape.bgra[5], 0u);
  EXPECT_EQ(shape.bgra[6], 0u);
  EXPECT_EQ(shape.bgra[7], 0u);
}

TEST(Win32CursorShapeTest, MaskedColorCursorDerivesAlphaFromAndMaskWhenAlphaBytesAreZero) {
  // 3x2 color buffer with all alpha bytes == 0, stride = 16 (padded), mask_stride = 4 (DWORD-aligned)
  std::vector<std::uint8_t> color(2u * 16u, 0u);
  // Row 0: (0,0) blue=(10,20,30), (1,0) green=(40,50,60), (2,0) red=(70,80,90)
  color[0] = 10u;
  color[1] = 20u;
  color[2] = 30u;
  color[3] = 0u;
  color[4] = 40u;
  color[5] = 50u;
  color[6] = 60u;
  color[7] = 0u;
  color[8] = 70u;
  color[9] = 80u;
  color[10] = 90u;
  color[11] = 0u;
  // Row 1: (0,1) cyan=(11,22,33), (1,1) yellow=(44,55,66), (2,1) white=(77,88,99)
  color[16] = 11u;
  color[17] = 22u;
  color[18] = 33u;
  color[19] = 0u;
  color[20] = 44u;
  color[21] = 55u;
  color[22] = 66u;
  color[23] = 0u;
  color[24] = 77u;
  color[25] = 88u;
  color[26] = 99u;
  color[27] = 0u;

  // AND mask (MSB = x=0):
  // Row 0: x=0 -> 0 (opaque), x=1 -> 1 (transparent), x=2 -> 0 (opaque) => 0b01000000 = 0x40
  // Row 1: x=0 -> 1 (transparent), x=1 -> 0 (opaque), x=2 -> 1 (transparent) => 0b10100000 = 0xA0
  std::vector<std::uint8_t> and_mask(2u * 4u, 0u);
  and_mask[0] = 0x40u;
  and_mask[4] = 0xA0u;

  platf::cursor_shape_t shape;
  platf::cursor_shape_from_win32_color(color.data(), 16, and_mask.data(), 4, 3, 2, 1, 1, 21u, shape);

  EXPECT_TRUE(shape.visible);
  EXPECT_EQ(shape.serial, 21u);
  EXPECT_EQ(shape.width, 3u);
  EXPECT_EQ(shape.height, 2u);
  EXPECT_EQ(shape.hot_x, 1u);
  EXPECT_EQ(shape.hot_y, 1u);
  ASSERT_EQ(shape.bgra.size(), 3u * 2u * 4u);

  const std::array<std::uint8_t, 24> expected {
    10u,
    20u,
    30u,
    255u,
    0u,
    0u,
    0u,
    0u,
    70u,
    80u,
    90u,
    255u,
    0u,
    0u,
    0u,
    0u,
    44u,
    55u,
    66u,
    255u,
    0u,
    0u,
    0u,
    0u,
  };
  EXPECT_TRUE(std::equal(shape.bgra.begin(), shape.bgra.end(), expected.begin()));
}

TEST(Win32CursorShapeTest, MaskedColorCursorAllMaskedOutBecomesInvisible) {
  const std::vector<std::uint8_t> color(2u * 8u, 0x11u * 0u);  // all zeros (alpha == 0)
  const std::vector<std::uint8_t> and_mask(2u * 4u, 0xFFu);  // all transparent

  platf::cursor_shape_t shape;
  platf::cursor_shape_from_win32_color(color.data(), 8, and_mask.data(), 4, 2, 2, 0, 0, 22u, shape);

  EXPECT_FALSE(shape.visible);
  EXPECT_EQ(shape.serial, 22u);
  EXPECT_EQ(shape.width, 0u);
  EXPECT_EQ(shape.height, 0u);
  EXPECT_TRUE(shape.bgra.empty());
}

TEST(Win32CursorShapeTest, MaskedColorCursorCropsOversizedSpriteAndClampsHotspot) {
  constexpr int raw_w = 270;
  constexpr int raw_h = 265;
  const int color_stride = raw_w * 4;
  const int mask_stride = ((raw_w + 31) / 32) * 4;
  std::vector<std::uint8_t> color(static_cast<std::size_t>(color_stride) * raw_h, 0u);
  // Mark pixel (255, 255) with blue=0xAB, green=0xCD, red=0xEF, alpha=0
  const std::size_t px_off = static_cast<std::size_t>(255) * color_stride + 255u * 4u;
  color[px_off + 0] = 0xABu;
  color[px_off + 1] = 0xCDu;
  color[px_off + 2] = 0xEFu;
  // All AND bits = 0 -> opaque
  const std::vector<std::uint8_t> and_mask(static_cast<std::size_t>(mask_stride) * raw_h, 0u);

  platf::cursor_shape_t shape;
  platf::cursor_shape_from_win32_color(color.data(), color_stride, and_mask.data(), mask_stride, raw_w, raw_h, 300, 400, 23u, shape);

  EXPECT_TRUE(shape.visible);
  EXPECT_EQ(shape.width, platf::cursor_shape_t::max_dim);
  EXPECT_EQ(shape.height, platf::cursor_shape_t::max_dim);
  EXPECT_EQ(shape.hot_x, platf::cursor_shape_t::max_dim - 1u);
  EXPECT_EQ(shape.hot_y, platf::cursor_shape_t::max_dim - 1u);
  const std::size_t dst_off = (static_cast<std::size_t>(255) * platf::cursor_shape_t::max_dim + 255u) * 4u;
  EXPECT_EQ(shape.bgra[dst_off + 0], 0xABu);
  EXPECT_EQ(shape.bgra[dst_off + 1], 0xCDu);
  EXPECT_EQ(shape.bgra[dst_off + 2], 0xEFu);
  EXPECT_EQ(shape.bgra[dst_off + 3], 0xFFu);
}

TEST(Win32CursorShapeTest, MonochromeAndXorMasksConvertAcrossByteBoundaries) {
  // 10 pixels wide x 1 row tall -> 2 bytes per row, DWORD-aligned mask_stride = 4.
  // Pixel bits:
  // x=0: AND=0, XOR=0 -> opaque black (0,0,0,255)
  // x=1: AND=0, XOR=1 -> opaque white (255,255,255,255)
  // x=2: AND=1, XOR=0 -> transparent (0,0,0,0)
  // x=3: AND=1, XOR=1 -> invert fallback gray (128,128,128,255)
  // x=4..7: AND=1, XOR=0 -> transparent
  // x=8: AND=0, XOR=1 -> opaque white (second byte MSB)
  // x=9: AND=0, XOR=0 -> opaque black
  // x=10..15: padding bits (ignored)
  const std::array<std::uint8_t, 4> and_mask {0x3Fu, 0x00u, 0x00u, 0x00u};
  const std::array<std::uint8_t, 4> xor_mask {0x50u, 0x80u, 0x00u, 0x00u};

  platf::cursor_shape_t shape;
  platf::cursor_shape_from_win32_monochrome(and_mask.data(), xor_mask.data(), 4, 10, 1, 2, 0, 31u, shape);

  EXPECT_TRUE(shape.visible);
  EXPECT_EQ(shape.serial, 31u);
  EXPECT_EQ(shape.width, 10u);
  EXPECT_EQ(shape.height, 1u);
  EXPECT_EQ(shape.hot_x, 2u);
  EXPECT_EQ(shape.hot_y, 0u);
  ASSERT_EQ(shape.bgra.size(), 40u);

  const auto expect_px = [&](int x, std::uint8_t b, std::uint8_t g, std::uint8_t r, std::uint8_t a) {
    const std::size_t off = static_cast<std::size_t>(x) * 4u;
    EXPECT_EQ(shape.bgra[off + 0], b) << "x=" << x;
    EXPECT_EQ(shape.bgra[off + 1], g) << "x=" << x;
    EXPECT_EQ(shape.bgra[off + 2], r) << "x=" << x;
    EXPECT_EQ(shape.bgra[off + 3], a) << "x=" << x;
  };
  expect_px(0, 0u, 0u, 0u, 255u);
  expect_px(1, 255u, 255u, 255u, 255u);
  expect_px(2, 0u, 0u, 0u, 0u);
  expect_px(3, 128u, 128u, 128u, 255u);
  expect_px(4, 0u, 0u, 0u, 0u);
  expect_px(7, 0u, 0u, 0u, 0u);
  expect_px(8, 255u, 255u, 255u, 255u);
  expect_px(9, 0u, 0u, 0u, 255u);
}

TEST(Win32CursorShapeTest, AllTransparentMonochromeCursorBecomesInvisible) {
  const std::array<std::uint8_t, 4> and_mask {0xFFu, 0x00u, 0x00u, 0x00u};
  const std::array<std::uint8_t, 4> xor_mask {0x00u, 0x00u, 0x00u, 0x00u};

  platf::cursor_shape_t shape;
  platf::cursor_shape_from_win32_monochrome(and_mask.data(), xor_mask.data(), 4, 8, 1, 0, 0, 32u, shape);

  EXPECT_FALSE(shape.visible);
  EXPECT_EQ(shape.serial, 32u);
  EXPECT_EQ(shape.width, 0u);
  EXPECT_EQ(shape.height, 0u);
  EXPECT_TRUE(shape.bgra.empty());
}
