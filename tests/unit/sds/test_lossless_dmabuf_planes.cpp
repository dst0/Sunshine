/**
 * @file tests/unit/sds/test_lossless_dmabuf_planes.cpp
 * @brief Unit tests for Linux multi-plane DMA-BUF descriptor validation.
 */

#ifdef __linux__

  // test includes
  #include "../../tests_common.h"

  // standard includes
  #include <array>
  #include <unistd.h>

  // local includes
  #include "src/sds/lossless_gpu_encoder.h"
  #include "src/utility.h"

namespace {
  struct fd_pair_guard_t {
    std::array<int, 2> fds {-1, -1};

    ~fd_pair_guard_t() {
      for (int fd : fds) {
        if (fd >= 0) {
          ::close(fd);
        }
      }
    }
  };
}  // namespace

TEST(LosslessDmabufPlaneValidationTest, AcceptsSinglePlaneAndMultiPlaneSameBo) {
  fd_pair_guard_t pipe_a;
  ASSERT_EQ(::pipe(pipe_a.fds.data()), 0);
  const int dup_fd0 = ::dup(pipe_a.fds[0]);
  ASSERT_GE(dup_fd0, 0);
  auto close_dup = util::fail_guard([dup_fd0]() {
    ::close(dup_fd0);
  });

  sds::lossless::dmabuf_frame_t single {};
  single.fourcc = 0x34325258u;
  single.modifier = 0ULL;
  single.width = 1920;
  single.height = 1080;
  single.plane_count = 1;
  single.fds[0] = pipe_a.fds[0];
  single.offsets[0] = 0;
  single.pitches[0] = 1920u * 4u;

  const auto res_single = sds::lossless::validate_dmabuf_frame_planes(single, 1);
  ASSERT_TRUE(res_single.valid) << res_single.reason;
  EXPECT_EQ(res_single.plane_count, 1u);
  EXPECT_EQ(res_single.layouts[0].offset, 0u);
  EXPECT_EQ(res_single.layouts[0].row_pitch, 1920u * 4u);

  sds::lossless::dmabuf_frame_t multi {};
  multi.fourcc = 0x34325258u;
  multi.modifier = 0x020000001046bb04ULL;
  multi.width = 1920;
  multi.height = 1080;
  multi.plane_count = 2;
  multi.fds[0] = pipe_a.fds[0];
  multi.fds[1] = dup_fd0;
  multi.offsets[0] = 0;
  multi.offsets[1] = 8294400u;
  multi.pitches[0] = 7680u;
  multi.pitches[1] = 256u;

  const auto res_multi = sds::lossless::validate_dmabuf_frame_planes(multi, 2);
  ASSERT_TRUE(res_multi.valid) << res_multi.reason;
  EXPECT_EQ(res_multi.plane_count, 2u);
  EXPECT_EQ(res_multi.layouts[0].offset, 0u);
  EXPECT_EQ(res_multi.layouts[0].row_pitch, 7680u);
  EXPECT_EQ(res_multi.layouts[1].offset, 8294400u);
  EXPECT_EQ(res_multi.layouts[1].row_pitch, 256u);

  // Extra exported planes beyond driver's expected count are tolerated.
  multi.plane_count = 3;
  multi.fds[2] = dup_fd0;
  const auto res_extra = sds::lossless::validate_dmabuf_frame_planes(multi, 2);
  ASSERT_TRUE(res_extra.valid) << res_extra.reason;
  EXPECT_EQ(res_extra.plane_count, 2u);

  // Auxiliary plane pitch of 0 is permitted when fd is valid and non-disjoint.
  multi.plane_count = 2;
  multi.pitches[1] = 0u;
  const auto res_aux_zero = sds::lossless::validate_dmabuf_frame_planes(multi, 2);
  ASSERT_TRUE(res_aux_zero.valid) << res_aux_zero.reason;
}

TEST(LosslessDmabufPlaneValidationTest, RejectsInvalidCountsMissingFdsAndDisjointPlanes) {
  fd_pair_guard_t pipe_a;
  fd_pair_guard_t pipe_b;
  ASSERT_EQ(::pipe(pipe_a.fds.data()), 0);
  ASSERT_EQ(::pipe(pipe_b.fds.data()), 0);

  sds::lossless::dmabuf_frame_t frame {};
  frame.fourcc = 0x34325258u;
  frame.modifier = 0x020000001046bb04ULL;
  frame.width = 1920;
  frame.height = 1080;
  frame.plane_count = 2;
  frame.fds[0] = pipe_a.fds[0];
  frame.fds[1] = pipe_b.fds[0];
  frame.pitches[0] = 7680u;
  frame.pitches[1] = 256u;

  // Disjoint buffers (different st_ino).
  const auto res_disjoint = sds::lossless::validate_dmabuf_frame_planes(frame, 2);
  EXPECT_FALSE(res_disjoint.valid);
  EXPECT_NE(res_disjoint.reason.find("disjoint"), std::string::npos);

  // Missing fd on plane 1.
  frame.fds[1] = -1;
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 2).valid);

  // Mismatched expected vs available planes.
  frame.plane_count = 1;
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 2).valid);
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 0).valid);
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 5).valid);

  // Out-of-range available plane count.
  frame.plane_count = 0;
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 1).valid);
  frame.plane_count = 5;
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 1).valid);

  // Invalid modifier or undersized primary pitch.
  frame.plane_count = 1;
  frame.modifier = 0x00ffffffffffffffULL;
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 1).valid);
  frame.modifier = 0ULL;
  frame.pitches[0] = 100u;
  EXPECT_FALSE(sds::lossless::validate_dmabuf_frame_planes(frame, 1).valid);
}

#endif  // __linux__
