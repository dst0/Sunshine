/**
 * @file tests/unit/platform/linux/test_wayland_cursor.cpp
 * @brief Unit tests for Wayland cursor ARGB->BGRA conversion and serial-change tracking.
 */

// test includes
#include "../../../tests_common.h"

// standard includes
#include <array>
#include <cstdint>
#include <vector>

// local includes
#include "src/platform/common.h"

TEST(WaylandCursorShapeTest, ConvertsPremultipliedAndOpaquePixelsToStraightBgra) {
  // Pixel 0: premultiplied 50% grey (0x80404040) -> straight alpha=128, rgb=128
  // Pixel 1: fully transparent with non-zero RGB (0x00112233) -> zeroed RGB
  // Pixel 2: opaque pixel (0xFF123456) -> unchanged B=0x56, G=0x34, R=0x12, A=0xFF
  const std::array<std::uint32_t, 3> pixels {0x80404040u, 0x00112233u, 0xFF123456u};
  platf::cursor_shape_t shape;
  platf::cursor_shape_from_argb32(
    reinterpret_cast<const std::uint8_t *>(pixels.data()),
    12,
    3,
    1,
    1,
    0,
    false,
    9u,
    shape
  );

  ASSERT_TRUE(shape.visible);
  EXPECT_EQ(shape.serial, 9u);
  EXPECT_EQ(shape.width, 3u);
  EXPECT_EQ(shape.height, 1u);
  EXPECT_EQ(shape.hot_x, 1u);
  EXPECT_EQ(shape.hot_y, 0u);
  ASSERT_EQ(shape.bgra.size(), 12u);

  EXPECT_EQ(shape.bgra[0], 128u);
  EXPECT_EQ(shape.bgra[1], 128u);
  EXPECT_EQ(shape.bgra[2], 128u);
  EXPECT_EQ(shape.bgra[3], 0x80u);

  EXPECT_EQ(shape.bgra[4], 0u);
  EXPECT_EQ(shape.bgra[5], 0u);
  EXPECT_EQ(shape.bgra[6], 0u);
  EXPECT_EQ(shape.bgra[7], 0u);

  EXPECT_EQ(shape.bgra[8], 0x56u);
  EXPECT_EQ(shape.bgra[9], 0x34u);
  EXPECT_EQ(shape.bgra[10], 0x12u);
  EXPECT_EQ(shape.bgra[11], 0xFFu);
}

TEST(WaylandCursorShapeTest, XrgbForcesOpaqueAlphaEvenWhenTopByteZero) {
  const std::array<std::uint32_t, 1> pixels {0x00ABCDEFu};
  platf::cursor_shape_t shape;
  platf::cursor_shape_from_argb32(
    reinterpret_cast<const std::uint8_t *>(pixels.data()),
    4,
    1,
    1,
    0,
    0,
    true,
    1u,
    shape
  );
  ASSERT_TRUE(shape.visible);
  ASSERT_EQ(shape.bgra.size(), 4u);
  EXPECT_EQ(shape.bgra[0], 0xEFu);
  EXPECT_EQ(shape.bgra[1], 0xCDu);
  EXPECT_EQ(shape.bgra[2], 0xABu);
  EXPECT_EQ(shape.bgra[3], 0xFFu);
}

TEST(WaylandCursorShapeTest, TrackerBumpsSerialOnlyWhenContentSizeOrHotspotChanges) {
  platf::cursor_shape_tracker_t tracker;
  platf::cursor_shape_t polled;
  EXPECT_FALSE(tracker.read(true, polled));

  const std::array<std::uint32_t, 4> px1 {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFF000000u, 0xFF000000u};
  platf::cursor_shape_t s1;
  platf::cursor_shape_from_argb32(reinterpret_cast<const std::uint8_t *>(px1.data()), 8, 2, 2, 0, 0, false, 0u, s1);

  EXPECT_TRUE(tracker.update(s1));
  const std::uint32_t first_serial = tracker.current_serial();
  EXPECT_NE(first_serial, 0u);

  // Identical pixels/size/hotspot -> serial unchanged.
  EXPECT_FALSE(tracker.update(s1));
  EXPECT_EQ(tracker.current_serial(), first_serial);

  // Enter/leave visibility gating preserves shape and serial.
  ASSERT_TRUE(tracker.read(false, polled));
  EXPECT_FALSE(polled.visible);
  EXPECT_EQ(polled.serial, first_serial);
  ASSERT_TRUE(tracker.read(true, polled));
  EXPECT_TRUE(polled.visible);
  EXPECT_EQ(polled.serial, first_serial);

  // Hotspot change -> serial bumps.
  s1.hot_x = 1;
  EXPECT_TRUE(tracker.update(s1));
  const std::uint32_t second_serial = tracker.current_serial();
  EXPECT_NE(second_serial, first_serial);

  // Pixel change -> serial bumps.
  s1.bgra[0] = 0x10u;
  EXPECT_TRUE(tracker.update(s1));
  EXPECT_NE(tracker.current_serial(), second_serial);
}
