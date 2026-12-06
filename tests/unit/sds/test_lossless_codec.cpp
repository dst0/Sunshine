/**
 * @file tests/unit/sds/test_lossless_codec.cpp
 * @brief Unit tests for SDLL v1 lossless codec and canonical RGB24 CRC32C / BLAKE3 hashing.
 */

#ifdef SDS_STANDALONE_TEST
  #include <gtest/gtest.h>
#else
  #include "../../tests_common.h"
#endif

#include <src/sds/lossless_codec.h>
#include <src/sds/lossless_hash.h>
#ifndef SDS_STANDALONE_TEST
  #include <src/sds/lossless_gpu_encoder.h>
  #include <src/sds/lossless_stream.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

namespace {
  std::vector<std::uint8_t> make_pattern_bgra(int w, int h, int seed) {
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4u);
    std::uint32_t rng = static_cast<std::uint32_t>(seed * 2654435761u + 17u);
    for (int y = 0; y < h; ++y) {
      for (int x = 0; x < w; ++x) {
        const std::size_t idx = (static_cast<std::size_t>(y) * w + x) * 4u;
        if ((x / 32 + y / 32) % 3 == 0) {
          buf[idx + 0] = 40;
          buf[idx + 1] = 80;
          buf[idx + 2] = 120;
        } else if ((x / 32) % 2 == 0) {
          const bool fg = ((x + y) % 4) == 0;
          buf[idx + 0] = fg ? 240 : 12;
          buf[idx + 1] = fg ? 240 : 14;
          buf[idx + 2] = fg ? 240 : 18;
        } else {
          rng = rng * 1664525u + 1013904223u;
          buf[idx + 0] = static_cast<std::uint8_t>(rng >> 24);
          buf[idx + 1] = static_cast<uint8_t>(rng >> 16);
          buf[idx + 2] = static_cast<uint8_t>(rng >> 8);
        }
        buf[idx + 3] = static_cast<std::uint8_t>((x ^ y ^ seed) & 0xFF);
      }
    }
    return buf;
  }

  // Independent scalar reference BLAKE3-256 (per official spec) for SIMD parity verification.
  std::array<std::uint8_t, 32> ref_blake3_256_incremental(const std::uint8_t *data, std::size_t len, std::size_t slice_len) {
    constexpr std::array<std::uint32_t, 8> iv {
      0x6A09E667u,
      0xBB67AE85u,
      0x3C6EF372u,
      0xA54FF53Au,
      0x510E527Fu,
      0x9B05688Cu,
      0x1F83D9ABu,
      0x5BE0CD19u,
    };
    constexpr std::array<std::uint8_t, 16> perm {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};
    constexpr std::uint32_t kChunkStart = 1u << 0;
    constexpr std::uint32_t kChunkEnd = 1u << 1;
    constexpr std::uint32_t kParent = 1u << 2;
    constexpr std::uint32_t kRoot = 1u << 3;

    auto rotr = [](std::uint32_t x, int n) -> std::uint32_t {
      return (x >> n) | (x << (32 - n));
    };
    auto compress = [&](
                      const std::array<std::uint32_t, 8> &cv,
                      const std::uint8_t blk[64],
                      std::uint8_t blk_len,
                      std::uint64_t counter,
                      std::uint32_t flags
                    ) {
      std::array<std::uint32_t, 16> m {};
      for (std::size_t i = 0; i < 16; ++i) {
        m[i] = static_cast<std::uint32_t>(blk[i * 4 + 0]) |
               (static_cast<std::uint32_t>(blk[i * 4 + 1]) << 8) |
               (static_cast<std::uint32_t>(blk[i * 4 + 2]) << 16) |
               (static_cast<std::uint32_t>(blk[i * 4 + 3]) << 24);
      }
      std::array<std::uint32_t, 16> s {
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        iv[0],
        iv[1],
        iv[2],
        iv[3],
        static_cast<std::uint32_t>(counter),
        static_cast<std::uint32_t>(counter >> 32),
        static_cast<std::uint32_t>(blk_len),
        flags,
      };
      auto g_fn = [&](std::size_t a, std::size_t b, std::size_t c, std::size_t d, std::uint32_t mx, std::uint32_t my) {
        s[a] = s[a] + s[b] + mx;
        s[d] = rotr(s[d] ^ s[a], 16);
        s[c] = s[c] + s[d];
        s[b] = rotr(s[b] ^ s[c], 12);
        s[a] = s[a] + s[b] + my;
        s[d] = rotr(s[d] ^ s[a], 8);
        s[c] = s[c] + s[d];
        s[b] = rotr(s[b] ^ s[c], 7);
      };
      for (int r = 0; r < 7; ++r) {
        g_fn(0, 4, 8, 12, m[0], m[1]);
        g_fn(1, 5, 9, 13, m[2], m[3]);
        g_fn(2, 6, 10, 14, m[4], m[5]);
        g_fn(3, 7, 11, 15, m[6], m[7]);
        g_fn(0, 5, 10, 15, m[8], m[9]);
        g_fn(1, 6, 11, 12, m[10], m[11]);
        g_fn(2, 7, 8, 13, m[12], m[13]);
        g_fn(3, 4, 9, 14, m[14], m[15]);
        if (r < 6) {
          std::array<std::uint32_t, 16> p {};
          for (std::size_t i = 0; i < 16; ++i) {
            p[i] = m[perm[i]];
          }
          m = p;
        }
      }
      for (std::size_t i = 0; i < 8; ++i) {
        s[i] ^= s[i + 8];
      }
      return s;
    };

    struct out_node_t {
      std::array<std::uint32_t, 8> cv {};
      std::array<std::uint8_t, 64> blk {};
      std::uint8_t blk_len = 0;
      std::uint64_t counter = 0;
      std::uint32_t flags = 0;
    };

    auto node_cv = [&](const out_node_t &n) {
      const auto s = compress(n.cv, n.blk.data(), n.blk_len, n.counter, n.flags);
      std::array<std::uint32_t, 8> res {};
      std::copy_n(s.begin(), 8, res.begin());
      return res;
    };

    auto make_parent = [&](const std::array<std::uint32_t, 8> &l, const std::array<std::uint32_t, 8> &r) {
      out_node_t n;
      n.cv = iv;
      for (std::size_t i = 0; i < 8; ++i) {
        for (int b = 0; b < 4; ++b) {
          n.blk[i * 4 + b] = static_cast<std::uint8_t>((l[i] >> (b * 8)) & 0xFFu);
          n.blk[32 + i * 4 + b] = static_cast<std::uint8_t>((r[i] >> (b * 8)) & 0xFFu);
        }
      }
      n.blk_len = 64;
      n.counter = 0;
      n.flags = kParent;
      return n;
    };

    std::array<std::uint32_t, 8> chunk_cv = iv;
    std::uint64_t chunk_counter = 0;
    std::array<std::uint8_t, 64> blk {};
    std::uint8_t blk_len = 0;
    std::uint8_t blocks_compressed = 0;
    std::array<std::array<std::uint32_t, 8>, 54> cv_stack {};
    std::size_t stack_len = 0;

    auto push_cv = [&](std::array<std::uint32_t, 8> cv, std::uint64_t total_chunks) {
      while ((total_chunks & 1u) == 0) {
        --stack_len;
        cv = node_cv(make_parent(cv_stack[stack_len], cv));
        total_chunks >>= 1;
      }
      cv_stack[stack_len++] = cv;
    };

    std::size_t pos = 0;
    const std::size_t step = std::max<std::size_t>(1, slice_len);
    while (pos < len) {
      const std::size_t take_slice = std::min(step, len - pos);
      std::size_t rem = take_slice;
      const std::uint8_t *p = data + pos;
      while (rem > 0) {
        if (static_cast<std::size_t>(blocks_compressed) * 64u + blk_len == 1024u) {
          out_node_t leaf {chunk_cv, blk, blk_len, chunk_counter, (blocks_compressed == 0 ? kChunkStart : 0u) | kChunkEnd};
          const std::uint64_t total_chunks = chunk_counter + 1;
          push_cv(node_cv(leaf), total_chunks);
          chunk_cv = iv;
          chunk_counter = total_chunks;
          blk.fill(0);
          blk_len = 0;
          blocks_compressed = 0;
        }
        const std::size_t chunk_rem = 1024u - (static_cast<std::size_t>(blocks_compressed) * 64u + blk_len);
        std::size_t take_chunk = std::min(chunk_rem, rem);
        while (take_chunk > 0) {
          if (blk_len == 64u) {
            const auto s = compress(chunk_cv, blk.data(), 64u, chunk_counter, blocks_compressed == 0 ? kChunkStart : 0u);
            std::copy_n(s.begin(), 8, chunk_cv.begin());
            ++blocks_compressed;
            blk.fill(0);
            blk_len = 0;
          }
          const std::size_t take_blk = std::min<std::size_t>(64u - blk_len, take_chunk);
          std::memcpy(blk.data() + blk_len, p, take_blk);
          blk_len = static_cast<std::uint8_t>(blk_len + take_blk);
          p += take_blk;
          rem -= take_blk;
          take_chunk -= take_blk;
        }
      }
      pos += take_slice;
    }

    out_node_t out {chunk_cv, blk, blk_len, chunk_counter, (blocks_compressed == 0 ? kChunkStart : 0u) | kChunkEnd};
    while (stack_len > 0) {
      --stack_len;
      out = make_parent(cv_stack[stack_len], node_cv(out));
    }
    const auto final_s = compress(out.cv, out.blk.data(), out.blk_len, out.counter, out.flags | kRoot);
    std::array<std::uint8_t, 32> digest {};
    for (std::size_t i = 0; i < 8; ++i) {
      digest[i * 4 + 0] = static_cast<std::uint8_t>(final_s[i] & 0xFFu);
      digest[i * 4 + 1] = static_cast<std::uint8_t>((final_s[i] >> 8) & 0xFFu);
      digest[i * 4 + 2] = static_cast<std::uint8_t>((final_s[i] >> 16) & 0xFFu);
      digest[i * 4 + 3] = static_cast<std::uint8_t>((final_s[i] >> 24) & 0xFFu);
    }
    return digest;
  }
}  // namespace

TEST(LosslessHash, Crc32cStandardAndCombine) {
  const char *s = "123456789";
  EXPECT_EQ(sds::lossless::crc32c_update(0, reinterpret_cast<const std::uint8_t *>(s), 9), 0xE3069283u);

  const int w = 1920;
  const int h = 1080;
  const auto bgra = make_pattern_bgra(w, h, 7);
  const std::uint32_t full = sds::lossless::crc32c_rgb24_from_bgra(bgra.data(), w * 4, w, h);
  std::vector<std::uint32_t> row_crcs(static_cast<std::size_t>(h));
  std::uint32_t comb = sds::lossless::crc32c_rgb24_from_bgra_row(bgra.data(), w);
  row_crcs[0] = comb;
  for (int y = 1; y < h; ++y) {
    const auto row = sds::lossless::crc32c_rgb24_from_bgra_row(bgra.data() + static_cast<std::size_t>(y) * w * 4u, w);
    row_crcs[static_cast<std::size_t>(y)] = row;
    comb = sds::lossless::crc32c_combine(comb, row, static_cast<std::uint64_t>(w) * 3ULL);
  }
  EXPECT_EQ(comb, full);
  EXPECT_EQ(sds::lossless::crc32c_combine_rows(row_crcs.data(), row_crcs.size(), static_cast<std::uint64_t>(w) * 3ULL), full);

  const int widths[] = {1, 17, 255, 256, 257, 1366, 1920, 2560};
  std::uint32_t rng = 0x55AA33CCu;
  for (int tw : widths) {
    const int th = 7;
    std::vector<std::uint8_t> img(static_cast<std::size_t>(tw) * th * 4u);
    for (auto &b : img) {
      rng = rng * 1664525u + 1013904223u;
      b = static_cast<std::uint8_t>(rng >> 24);
    }
    const std::uint32_t expected = sds::lossless::crc32c_rgb24_from_bgra(img.data(), tw * 4, tw, th);
    std::vector<std::uint32_t> r_crcs(static_cast<std::size_t>(th));
    const int segs_x = (tw + 255) / 256;
    std::vector<std::uint32_t> seg_crcs(static_cast<std::size_t>(th) * static_cast<std::size_t>(segs_x));
    for (int y = 0; y < th; ++y) {
      const std::uint8_t *row_ptr = img.data() + static_cast<std::size_t>(y) * tw * 4u;
      r_crcs[static_cast<std::size_t>(y)] = sds::lossless::crc32c_rgb24_from_bgra_row(row_ptr, tw);
      for (int s = 0; s < segs_x; ++s) {
        const int sx = s * 256;
        const int sw = std::min(256, tw - sx);
        seg_crcs[static_cast<std::size_t>(y) * segs_x + s] =
          sds::lossless::crc32c_rgb24_from_bgra_row(row_ptr + static_cast<std::size_t>(sx) * 4u, sw);
      }
    }
    EXPECT_EQ(sds::lossless::crc32c_combine_rows(r_crcs.data(), r_crcs.size(), static_cast<std::uint64_t>(tw) * 3ULL), expected);
    EXPECT_EQ(sds::lossless::crc32c_combine_row_segments(seg_crcs.data(), tw, th, 256), expected);
  }
}

TEST(LosslessHash, Blake3OfficialVectors) {
  const auto empty = sds::lossless::blake3_hash(nullptr, 0);
  const std::array<std::uint8_t, 32> expected_empty {
    0xaf,
    0x13,
    0x49,
    0xb9,
    0xf5,
    0xf9,
    0xa1,
    0xa6,
    0xa0,
    0x40,
    0x4d,
    0xea,
    0x36,
    0xdc,
    0xc9,
    0x49,
    0x9b,
    0xcb,
    0x25,
    0xc9,
    0xad,
    0xc1,
    0x12,
    0xb7,
    0xcc,
    0x9a,
    0x93,
    0xca,
    0xe4,
    0x1f,
    0x32,
    0x62,
  };
  EXPECT_EQ(empty, expected_empty);

  const std::uint8_t abc[3] {'a', 'b', 'c'};
  const auto h_abc = sds::lossless::blake3_hash(abc, 3);
  const std::array<std::uint8_t, 32> expected_abc {
    0x64,
    0x37,
    0xb3,
    0xac,
    0x38,
    0x46,
    0x51,
    0x33,
    0xff,
    0xb6,
    0x3b,
    0x75,
    0x27,
    0x3a,
    0x8d,
    0xb5,
    0x48,
    0xc5,
    0x58,
    0x46,
    0x5d,
    0x79,
    0xdb,
    0x03,
    0xfd,
    0x35,
    0x9c,
    0x6c,
    0xd5,
    0xbd,
    0x9d,
    0x85,
  };
  EXPECT_EQ(h_abc, expected_abc);
}

TEST(LosslessCodec, MultiFrameScrollAndOddDimsRoundtrip) {
  const int w = 1366;
  const int h = 768;
  auto f1 = make_pattern_bgra(w, h, 1);
  auto f2 = f1;
  // Scroll up by 40 rows
  for (int y = 0; y < h - 40; ++y) {
    std::memcpy(f2.data() + static_cast<std::size_t>(y) * w * 4u, f1.data() + static_cast<std::size_t>(y + 40) * w * 4u, static_cast<std::size_t>(w) * 4u);
  }

  sds::lossless::cpu_encoder_t enc(2);
  sds::lossless::cpu_decoder_t dec(2);
  std::vector<std::uint8_t> pkt;
  sds::lossless::encode_stats_t estats;
  sds::lossless::decode_stats_t dstats;

  ASSERT_TRUE(enc.encode_frame(f1.data(), w * 4, w, h, 1, 1000, sds::lossless::hash_algo_e::crc32c, true, pkt, &estats));
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);

  ASSERT_TRUE(enc.encode_frame(f2.data(), w * 4, w, h, 2, 2000, sds::lossless::hash_algo_e::blake3, false, pkt, &estats));
  EXPECT_GE(estats.copy_rects, 1u);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);
}

TEST(LosslessHash, Blake3MultiChunkBoundarySizes) {
  for (std::size_t pixels : {std::size_t {341}, std::size_t {342}, std::size_t {683}, std::size_t {1025}, std::size_t {3414}}) {
    const int w = static_cast<int>(pixels);
    std::vector<std::uint8_t> rgb(pixels * 3u);
    std::vector<std::uint8_t> bgra(pixels * 4u);
    for (std::size_t i = 0; i < pixels; ++i) {
      const std::uint8_t r = static_cast<std::uint8_t>((i * 73u + 19u) & 0xFFu);
      const std::uint8_t g = static_cast<std::uint8_t>((i * 41u + 7u) & 0xFFu);
      const std::uint8_t b = static_cast<std::uint8_t>((i * 19u + 93u) & 0xFFu);
      rgb[i * 3u + 0] = r;
      rgb[i * 3u + 1] = g;
      rgb[i * 3u + 2] = b;
      bgra[i * 4u + 0] = b;
      bgra[i * 4u + 1] = g;
      bgra[i * 4u + 2] = r;
      bgra[i * 4u + 3] = static_cast<std::uint8_t>(i & 0xFFu);
    }
    const auto from_rgb = sds::lossless::blake3_hash(rgb.data(), rgb.size());
    const auto from_bgra = sds::lossless::blake3_rgb24_from_bgra(bgra.data(), w * 4, w, 1);
    EXPECT_EQ(from_bgra, from_rgb) << "bytes=" << rgb.size();

    bgra[pixels * 4u - 2u] ^= 0x01u;  // Flip 1 bit in the last pixel's R channel
    EXPECT_NE(sds::lossless::blake3_rgb24_from_bgra(bgra.data(), w * 4, w, 1), from_rgb);
  }
}

TEST(LosslessHash, Blake3SimdMultiChunkParity) {
  const std::array<std::size_t, 13> sizes {
    0u,
    1024u,
    4096u,
    4097u,
    8192u,
    8193u,
    16384u,
    16385u,
    24576u,
    32768u,
    32769u,
    131072u,
    1048577u
  };
  std::vector<std::uint8_t> data(sizes.back());
  std::uint32_t rng = 0x13579BDFu;
  for (std::size_t i = 0; i < data.size(); ++i) {
    rng = rng * 1664525u + 1013904223u;
    data[i] = static_cast<std::uint8_t>((rng >> 24) ^ (i & 0xFFu));
  }

  for (const std::size_t sz : sizes) {
    const std::uint8_t *ptr = (sz == 0) ? nullptr : data.data();
    const std::size_t slice_len = (sz <= 32768u) ? 1u : 137u;
    const auto expected = ref_blake3_256_incremental(ptr, sz, slice_len);
    const auto actual = sds::lossless::blake3_hash(ptr, sz);
    EXPECT_EQ(actual, expected) << "size=" << sz;
  }
}

TEST(LosslessCodec, ScrollDownZeroDirtyAndMalformedKeyframeRejection) {
  const int w = 641;
  const int h = 363;
  auto f1 = make_pattern_bgra(w, h, 5);
  auto f2 = f1;
  // Scroll down by 32 rows
  for (int y = h - 1; y >= 32; --y) {
    std::memcpy(f2.data() + static_cast<std::size_t>(y) * w * 4u, f1.data() + static_cast<std::size_t>(y - 32) * w * 4u, static_cast<std::size_t>(w) * 4u);
  }

  sds::lossless::cpu_encoder_t enc(2);
  sds::lossless::cpu_decoder_t dec(2);
  std::vector<std::uint8_t> pkt;
  sds::lossless::encode_stats_t estats;
  sds::lossless::decode_stats_t dstats;

  // Frame 1 keyframe
  ASSERT_TRUE(enc.encode_frame(f1.data(), w * 4, w, h, 1, 1000, sds::lossless::hash_algo_e::crc32c, true, pkt, &estats));
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);

  // Frame 2 identical -> 0 dirty tiles
  ASSERT_TRUE(enc.encode_frame(f1.data(), w * 4, w, h, 2, 2000, sds::lossless::hash_algo_e::blake3, false, pkt, &estats));
  EXPECT_EQ(estats.dirty_tiles, 0u);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);

  // Frame 3 scroll-down
  ASSERT_TRUE(enc.encode_frame(f2.data(), w * 4, w, h, 3, 3000, sds::lossless::hash_algo_e::crc32c, false, pkt, &estats));
  EXPECT_GE(estats.copy_rects, 1u);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);

  // Malformed delta-flagged-as-keyframe with fewer dirty tiles / copy rects must be rejected
  ASSERT_FALSE(pkt.empty());
  std::vector<std::uint8_t> bad_pkt = pkt;
  bad_pkt[6] |= static_cast<std::uint8_t>(sds::lossless::FLAG_KEYFRAME & 0xFFu);
  EXPECT_FALSE(dec.decode_frame(bad_pkt.data(), bad_pkt.size(), false, nullptr, nullptr));
}

TEST(LosslessCodec, IncrementalCrcMatchesFullFrameAndRoundtrips) {
  const int w = 320;
  const int h = 240;
  const int stride = w * 4;
  const auto f1 = make_pattern_bgra(w, h, 17);

  // Cursor-only change (24x24 inside [64..88, 64..88])
  auto f2 = f1;
  for (int y = 64; y < 88; ++y) {
    for (int x = 64; x < 88; ++x) {
      const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
      f2[off + 0] ^= 0x5Au;
      f2[off + 1] ^= 0x3Cu;
      f2[off + 2] ^= 0x7Eu;
    }
  }

  // 40-row upward scroll + dirty bottom band + extra dirty patch
  auto f3 = f2;
  for (int y = 0; y < h - 40; ++y) {
    std::memcpy(f3.data() + static_cast<std::size_t>(y) * stride, f2.data() + static_cast<std::size_t>(y + 40) * stride, static_cast<std::size_t>(stride));
  }
  const auto bottom = make_pattern_bgra(w, 40, 88);
  std::memcpy(f3.data() + static_cast<std::size_t>(h - 40) * stride, bottom.data(), bottom.size());
  f3[static_cast<std::size_t>(12) * stride + 12 * 4 + 2] ^= 0xFFu;

  // Static frame
  const auto f4 = f3;

  // Alpha-only change
  auto f5 = f4;
  for (std::size_t i = 3; i < f5.size(); i += 4u) {
    f5[i] ^= 0xA5u;
  }

  sds::lossless::cpu_encoder_t enc(2);
  sds::lossless::cpu_decoder_t dec(2);
  const std::array<const std::vector<std::uint8_t> *, 5> seq {&f1, &f2, &f3, &f4, &f5};

  for (std::size_t i = 0; i < seq.size(); ++i) {
    std::vector<std::uint8_t> pkt;
    sds::lossless::encode_stats_t estats {};
    ASSERT_TRUE(enc.encode_frame(
      seq[i]->data(),
      stride,
      w,
      h,
      i + 1,
      (i + 1) * 16666,
      sds::lossless::hash_algo_e::crc32c,
      i == 0,
      pkt,
      &estats
    )) << "frame "
       << i;

    sds::lossless::frame_header_t hdr {};
    ASSERT_TRUE(sds::lossless::parse_frame_header(pkt.data(), pkt.size(), hdr));

    std::vector<std::uint32_t> fresh_rows(static_cast<std::size_t>(h));
    for (int y = 0; y < h; ++y) {
      fresh_rows[static_cast<std::size_t>(y)] = sds::lossless::crc32c_rgb24_from_bgra_row(
        seq[i]->data() + static_cast<std::size_t>(y) * stride,
        w
      );
    }
    const std::uint32_t fresh_crc = sds::lossless::crc32c_combine_rows(
      fresh_rows.data(),
      fresh_rows.size(),
      static_cast<std::uint64_t>(w) * 3ULL
    );
    const std::uint32_t hdr_crc =
      static_cast<std::uint32_t>(hdr.frame_hash[0]) |
      (static_cast<std::uint32_t>(hdr.frame_hash[1]) << 8) |
      (static_cast<std::uint32_t>(hdr.frame_hash[2]) << 16) |
      (static_cast<std::uint32_t>(hdr.frame_hash[3]) << 24);
    EXPECT_EQ(hdr_crc, fresh_crc) << "frame " << i;

    sds::lossless::decode_stats_t dstats {};
    ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats)) << "frame " << i;
    EXPECT_TRUE(dstats.hash_verified);
    EXPECT_TRUE(dstats.hash_matched);
  }
}

TEST(LosslessCodec, DirtyProportionalCursorAndStaticCounts) {
  const int w = 640;
  const int h = 360;
  const int stride = w * 4;
  const auto f1 = make_pattern_bgra(w, h, 31);
  auto f2 = f1;
  for (int y = 100; y < 124; ++y) {
    for (int x = 100; x < 124; ++x) {
      const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
      f2[off + 0] ^= 0x11u;
      f2[off + 1] ^= 0x22u;
      f2[off + 2] ^= 0x33u;
    }
  }

  sds::lossless::cpu_encoder_t enc(2);
  std::vector<std::uint8_t> pkt;
  sds::lossless::encode_stats_t stats {};

  ASSERT_TRUE(enc.encode_frame(f1.data(), stride, w, h, 1, 1000, sds::lossless::hash_algo_e::crc32c, true, pkt, &stats));
  EXPECT_EQ(stats.dirty_tiles, stats.total_tiles);

  ASSERT_TRUE(enc.encode_frame(f2.data(), stride, w, h, 2, 2000, sds::lossless::hash_algo_e::crc32c, false, pkt, &stats));
  EXPECT_EQ(stats.copy_rects, 0u);
  EXPECT_GE(stats.dirty_tiles, 1u);
  EXPECT_LE(stats.dirty_tiles, 4u);

  ASSERT_TRUE(enc.encode_frame(f2.data(), stride, w, h, 3, 3000, sds::lossless::hash_algo_e::crc32c, false, pkt, &stats));
  EXPECT_EQ(stats.copy_rects, 0u);
  EXPECT_EQ(stats.dirty_tiles, 0u);
}

#ifndef SDS_STANDALONE_TEST
TEST(LosslessGpuEncoder, GpuVsCpuBitExactParity) {
  auto gpu_enc = sds::lossless::make_gpu_encoder_backend();
  if (!gpu_enc) {
    GTEST_SKIP() << "No hardware GPU lossless encoder available";
  }
  ASSERT_TRUE(gpu_enc->is_gpu());

  const int w = 1366;
  const int h = 768;
  const int stride = w * 4;

  // Frame 1: keyframe
  const auto f1 = make_pattern_bgra(w, h, 11);

  // Frame 2: identical RGB with scrambled alpha channel -> 0 dirty tiles
  auto f2 = f1;
  for (std::size_t idx = 3; idx < f2.size(); idx += 4u) {
    f2[idx] = static_cast<std::uint8_t>(f2[idx] ^ 0xA5u ^ ((idx >> 2) & 0xFFu));
  }

  // Frame 3: scroll up by 40 rows + new bottom strip -> copy_rects >= 1
  auto f3 = f2;
  for (int y = 0; y < h - 40; ++y) {
    std::memcpy(
      f3.data() + static_cast<std::size_t>(y) * stride,
      f2.data() + static_cast<std::size_t>(y + 40) * stride,
      static_cast<std::size_t>(stride)
    );
  }
  const auto bottom_strip = make_pattern_bgra(w, 40, 29);
  std::memcpy(
    f3.data() + static_cast<std::size_t>(h - 40) * stride,
    bottom_strip.data(),
    bottom_strip.size()
  );

  // Frame 4: scroll down by 32 rows + new top strip + BLAKE3 hash
  auto f4 = f3;
  for (int y = h - 1; y >= 32; --y) {
    std::memcpy(
      f4.data() + static_cast<std::size_t>(y) * stride,
      f3.data() + static_cast<std::size_t>(y - 32) * stride,
      static_cast<std::size_t>(stride)
    );
  }
  const auto top_strip = make_pattern_bgra(w, 32, 47);
  std::memcpy(f4.data(), top_strip.data(), top_strip.size());

  struct step_t {
    const std::vector<std::uint8_t> *frame;
    std::uint64_t frame_id;
    std::uint64_t ts_us;
    sds::lossless::hash_algo_e hash_algo;
    bool force_keyframe;
  };

  const std::array<step_t, 4> steps {{
    {&f1, 1, 1000, sds::lossless::hash_algo_e::crc32c, true},
    {&f2, 2, 2000, sds::lossless::hash_algo_e::crc32c, false},
    {&f3, 3, 3000, sds::lossless::hash_algo_e::crc32c, false},
    {&f4, 4, 4000, sds::lossless::hash_algo_e::blake3, false},
  }};

  sds::lossless::cpu_encoder_t cpu_enc(2);
  sds::lossless::cpu_decoder_t cpu_dec(2);
  std::vector<std::uint8_t> gpu_pkt;
  std::vector<std::uint8_t> cpu_pkt;

  for (std::size_t i = 0; i < steps.size(); ++i) {
    const auto &s = steps[i];
    sds::lossless::encode_stats_t gpu_stats {};
    sds::lossless::encode_stats_t cpu_stats {};

    ASSERT_TRUE(gpu_enc->encode_frame(
      s.frame->data(),
      stride,
      w,
      h,
      s.frame_id,
      s.ts_us,
      s.hash_algo,
      s.force_keyframe,
      gpu_pkt,
      &gpu_stats
    )) << "frame "
       << (i + 1);
    ASSERT_TRUE(cpu_enc.encode_frame(
      s.frame->data(),
      stride,
      w,
      h,
      s.frame_id,
      s.ts_us,
      s.hash_algo,
      s.force_keyframe,
      cpu_pkt,
      &cpu_stats
    )) << "frame "
       << (i + 1);

    if (i == 1) {
      EXPECT_EQ(gpu_stats.dirty_tiles, 0u);
    }
    if (i == 2 || i == 3) {
      EXPECT_GE(gpu_stats.copy_rects, 1u) << "frame " << (i + 1);
    }

    sds::lossless::frame_header_t gpu_hdr {};
    sds::lossless::frame_header_t cpu_hdr {};
    ASSERT_TRUE(sds::lossless::parse_frame_header(gpu_pkt.data(), gpu_pkt.size(), gpu_hdr));
    ASSERT_TRUE(sds::lossless::parse_frame_header(cpu_pkt.data(), cpu_pkt.size(), cpu_hdr));
    EXPECT_NE((gpu_hdr.flags & sds::lossless::FLAG_GPU_ENCODED), 0u) << "frame " << (i + 1);
    EXPECT_EQ((cpu_hdr.flags & sds::lossless::FLAG_GPU_ENCODED), 0u) << "frame " << (i + 1);
    EXPECT_EQ(gpu_hdr.hash_algo, s.hash_algo) << "frame " << (i + 1);
    EXPECT_EQ(gpu_hdr.frame_hash, cpu_hdr.frame_hash) << "frame " << (i + 1);

    sds::lossless::frame_header_t dec_hdr {};
    sds::lossless::decode_stats_t dec_stats {};
    ASSERT_TRUE(cpu_dec.decode_frame(gpu_pkt.data(), gpu_pkt.size(), true, &dec_hdr, &dec_stats))
      << "frame " << (i + 1);
    EXPECT_TRUE(dec_stats.hash_verified) << "frame " << (i + 1);
    EXPECT_TRUE(dec_stats.hash_matched) << "frame " << (i + 1);

    const std::uint8_t *decoded = cpu_dec.current_bgra();
    ASSERT_NE(decoded, nullptr);
    for (int y = 0; y < h; ++y) {
      for (int x = 0; x < w; ++x) {
        const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
        ASSERT_EQ(decoded[off + 0], (*s.frame)[off + 0]) << "B mismatch at (" << x << "," << y << ")";
        ASSERT_EQ(decoded[off + 1], (*s.frame)[off + 1]) << "G mismatch at (" << x << "," << y << ")";
        ASSERT_EQ(decoded[off + 2], (*s.frame)[off + 2]) << "R mismatch at (" << x << "," << y << ")";
      }
    }
  }
}

TEST(LosslessStream, ControlMessagesAndLifecycle) {
  sds::lossless::lossless_stream_t stream;
  EXPECT_FALSE(stream.active());
  EXPECT_EQ(stream.active_backend_name(), "none");

  stream.configure_session("client-cert-a", sds::lossless::hash_algo_e::crc32c, "cpu");
  stream.set_active(true);
  EXPECT_TRUE(stream.active());

  const int w = 64;
  const int h = 64;
  const auto f1 = make_pattern_bgra(w, h, 3);
  const auto f2 = make_pattern_bgra(w, h, 4);

  // Invalid frame parameters are ignored safely.
  stream.submit_bgra_frame(nullptr, w * 4, w, h, 100);
  stream.submit_bgra_frame(f1.data(), w * 4 - 1, w, h, 100);
  stream.submit_bgra_frame(f1.data(), w * 4, 0, h, 100);

  // Latest-frame-wins staging while active without an attached raw transport.
  stream.submit_bgra_frame(f1.data(), w * 4, w, h, 1000);
  stream.submit_bgra_frame(f2.data(), w * 4, w, h, 2000);

  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> msg_kf {};
  sds::lossless::serialize_control_msg(sds::lossless::control_msg_e::request_keyframe, 0, msg_kf.data());
  stream.on_client_bytes(msg_kf.data(), msg_kf.size());

  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> msg_hash {};
  sds::lossless::serialize_control_msg(
    sds::lossless::control_msg_e::set_hash_algo,
    static_cast<std::uint32_t>(sds::lossless::hash_algo_e::blake3),
    msg_hash.data()
  );
  stream.on_client_bytes(msg_hash.data(), msg_hash.size());

  // Misaligned noise bytes before a valid control message must resync cleanly.
  std::vector<std::uint8_t> noisy {'J', 'U', 'N', 'K', 'S', 'D', 0xFF};
  noisy.insert(noisy.end(), msg_kf.begin(), msg_kf.end());
  stream.on_client_bytes(noisy.data(), noisy.size());

  // Oversized (> 4096 bytes) control buffer must be dropped without breaking subsequent messages.
  std::vector<std::uint8_t> oversized(4097, 0xAB);
  stream.on_client_bytes(oversized.data(), oversized.size());
  stream.on_client_bytes(msg_hash.data(), msg_hash.size());

  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> msg_ack0 {};
  sds::lossless::serialize_control_msg(sds::lossless::control_msg_e::ack_frame, 0, msg_ack0.data());
  stream.on_client_bytes(msg_ack0.data(), msg_ack0.size());

  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> msg_ack1 {};
  sds::lossless::serialize_control_msg(sds::lossless::control_msg_e::ack_frame, 1, msg_ack1.data());
  stream.on_client_bytes(msg_ack1.data(), msg_ack1.size());

  stream.end_stream("other-client");
  stream.end_stream("client-cert-a");

  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> msg_cursor_on {};
  sds::lossless::serialize_control_msg(sds::lossless::control_msg_e::set_cursor_mode, 1, msg_cursor_on.data());
  stream.on_client_bytes(msg_cursor_on.data(), msg_cursor_on.size());
  EXPECT_TRUE(stream.client_cursor_requested());
  EXPECT_EQ(stream.cursor_generation(), 1u);

  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> msg_cursor_off {};
  sds::lossless::serialize_control_msg(sds::lossless::control_msg_e::set_cursor_mode, 0, msg_cursor_off.data());
  stream.on_client_bytes(msg_cursor_off.data(), msg_cursor_off.size());
  EXPECT_FALSE(stream.client_cursor_requested());
  EXPECT_EQ(stream.cursor_generation(), 1u);

  stream.on_client_bytes(msg_cursor_on.data(), msg_cursor_on.size());
  EXPECT_TRUE(stream.client_cursor_requested());
  EXPECT_EQ(stream.cursor_generation(), 2u);

  stream.set_active(false);
  EXPECT_FALSE(stream.active());
  EXPECT_FALSE(stream.client_cursor_requested());
  stream.submit_bgra_frame(f1.data(), w * 4, w, h, 3000);

  stream.shutdown();
  stream.shutdown();
}

TEST(LosslessCodec, ScrollDetectFastPathAndExactMatch) {
  const int w = 256;
  const int h = 256;
  const int stride = w * 4;
  const auto f1 = make_pattern_bgra(w, h, 11);

  // 0 changed rows -> empty
  EXPECT_TRUE(sds::lossless::detect_scroll_copy_rects(f1.data(), stride, f1.data(), stride, w, h).empty());

  // 2 changed rows (below 3-row scroll vote threshold) -> empty
  auto f_few = f1;
  f_few[static_cast<std::size_t>(32) * stride + 4] ^= 0xFFu;
  f_few[static_cast<std::size_t>(64) * stride + 8] ^= 0xFFu;
  EXPECT_TRUE(sds::lossless::detect_scroll_copy_rects(f1.data(), stride, f_few.data(), stride, w, h).empty());

  // Actual 32-row upward scroll -> detects CopyRect
  auto f_scroll = f1;
  for (int y = 0; y < h - 32; ++y) {
    std::memcpy(f_scroll.data() + static_cast<std::size_t>(y) * stride, f1.data() + static_cast<std::size_t>(y + 32) * stride, static_cast<std::size_t>(stride));
  }
  const auto rects = sds::lossless::detect_scroll_copy_rects(f1.data(), stride, f_scroll.data(), stride, w, h);
  EXPECT_FALSE(rects.empty());
}

TEST(LosslessGpuEncoder, HybridSwitchingBitExact) {
  const int w = 512;
  const int h = 288;
  const int stride = w * 4;
  const auto base = make_pattern_bgra(w, h, 41);

  auto stamp = [&](std::vector<std::uint8_t> &buf, int bx, int by, int bw, int bh, std::uint8_t v) {
    for (int y = by; y < by + bh; ++y) {
      for (int x = bx; x < bx + bw; ++x) {
        const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
        buf[off + 0] = static_cast<std::uint8_t>((v + x) & 0xFFu);
        buf[off + 1] = static_cast<std::uint8_t>((v ^ y) & 0xFFu);
        buf[off + 2] = static_cast<std::uint8_t>((v + x + y) & 0xFFu);
        buf[off + 3] = 255;
      }
    }
  };

  auto f_small1 = base;
  stamp(f_small1, 64, 64, 24, 24, 15);
  auto f_large1 = f_small1;
  stamp(f_large1, 32, 32, 256, 160, 70);  // > 8 dirty tiles
  auto f_static = f_large1;
  auto f_small2 = f_static;
  stamp(f_small2, 320, 120, 20, 20, 120);  // <= 8 dirty tiles
  auto f_scroll = f_small2;
  for (int y = 0; y < h - 40; ++y) {
    std::memcpy(f_scroll.data() + static_cast<std::size_t>(y) * stride, f_small2.data() + static_cast<std::size_t>(y + 40) * stride, static_cast<std::size_t>(stride));
  }
  stamp(f_scroll, 0, h - 40, w, 40, 200);
  auto f_small3 = f_scroll;
  stamp(f_small3, 96, 96, 16, 16, 33);

  const std::vector<const std::vector<std::uint8_t> *> seq {
    &base,
    &f_small1,
    &f_large1,
    &f_static,
    &f_small2,
    &f_scroll,
    &f_small3,
    &f_small3,
    &base,
    &f_small1,
    &f_large1,
    &f_small2
  };

  auto run_hybrid = [&](std::unique_ptr<sds::lossless::encoder_backend_t> large) {
    auto hybrid = sds::lossless::make_hybrid_encoder_backend(std::move(large), 8);
    sds::lossless::cpu_decoder_t dec(2);
    std::vector<std::uint8_t> pkt;
    for (std::size_t i = 0; i < seq.size(); ++i) {
      ASSERT_TRUE(hybrid->encode_frame(
        seq[i]->data(),
        stride,
        w,
        h,
        i + 1,
        (i + 1) * 16666,
        sds::lossless::hash_algo_e::crc32c,
        i == 0,
        pkt,
        nullptr
      )) << "frame "
         << i;
      sds::lossless::decode_stats_t dstats {};
      ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats)) << "frame " << i;
      EXPECT_TRUE(dstats.hash_verified);
      EXPECT_TRUE(dstats.hash_matched) << "frame " << i;
      const std::uint8_t *out = dec.current_bgra();
      ASSERT_NE(out, nullptr);
      for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
          const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
          ASSERT_EQ(out[off + 0], (*seq[i])[off + 0]) << "frame " << i << " (" << x << "," << y << ")";
          ASSERT_EQ(out[off + 1], (*seq[i])[off + 1]) << "frame " << i << " (" << x << "," << y << ")";
          ASSERT_EQ(out[off + 2], (*seq[i])[off + 2]) << "frame " << i << " (" << x << "," << y << ")";
        }
      }
    }
  };

  run_hybrid(sds::lossless::make_cpu_encoder_backend(2));
  if (auto gpu = sds::lossless::make_gpu_encoder_backend()) {
    run_hybrid(std::move(gpu));
  }
}

TEST(LosslessCodec, CursorPacketRoundtripAndMalformed) {
  sds::lossless::cursor_packet_t pkt;
  pkt.flags = sds::lossless::CURSOR_FLAG_VISIBLE | sds::lossless::CURSOR_FLAG_SHAPE;
  pkt.serial = 0x12345678u;
  pkt.x = -12;
  pkt.y = 480;
  pkt.hot_x = 3;
  pkt.hot_y = 5;
  pkt.width = 16;
  pkt.height = 12;
  pkt.bgra.resize(static_cast<std::size_t>(pkt.width) * pkt.height * 4u);
  for (std::size_t i = 0; i < pkt.bgra.size(); ++i) {
    pkt.bgra[i] = static_cast<std::uint8_t>((i * 29u + 7u) & 0xFFu);
  }

  std::vector<std::uint8_t> wire;
  ASSERT_TRUE(sds::lossless::serialize_cursor_packet(pkt, wire));
  ASSERT_EQ(wire.size(), sds::lossless::CURSOR_HEADER_SIZE + pkt.bgra.size());

  sds::lossless::cursor_packet_t meta {};
  std::uint32_t shape_len = 0;
  ASSERT_TRUE(sds::lossless::parse_cursor_header(wire.data(), wire.size(), meta, shape_len));
  EXPECT_EQ(shape_len, pkt.bgra.size());

  sds::lossless::cursor_packet_t parsed {};
  ASSERT_TRUE(sds::lossless::parse_cursor_packet(wire.data(), wire.size(), parsed));
  EXPECT_EQ(parsed.flags, pkt.flags);
  EXPECT_EQ(parsed.serial, pkt.serial);
  EXPECT_EQ(parsed.x, pkt.x);
  EXPECT_EQ(parsed.y, pkt.y);
  EXPECT_EQ(parsed.hot_x, pkt.hot_x);
  EXPECT_EQ(parsed.hot_y, pkt.hot_y);
  EXPECT_EQ(parsed.width, pkt.width);
  EXPECT_EQ(parsed.height, pkt.height);
  EXPECT_EQ(parsed.bgra, pkt.bgra);

  // Hidden cursor (no shape bytes) roundtrips cleanly.
  sds::lossless::cursor_packet_t hidden {};
  hidden.flags = 0;
  hidden.serial = 99u;
  ASSERT_TRUE(sds::lossless::serialize_cursor_packet(hidden, wire));
  ASSERT_EQ(wire.size(), sds::lossless::CURSOR_HEADER_SIZE);
  ASSERT_TRUE(sds::lossless::parse_cursor_packet(wire.data(), wire.size(), parsed));
  EXPECT_EQ(parsed.flags, 0u);
  EXPECT_EQ(parsed.serial, 99u);
  EXPECT_TRUE(parsed.bgra.empty());

  // Malformed: wrong magic, bad version, oversized dims, hot >= dim, mismatched shape_len
  ASSERT_TRUE(sds::lossless::serialize_cursor_packet(pkt, wire));
  {
    auto bad = wire;
    bad[0] = 'X';
    EXPECT_FALSE(sds::lossless::parse_cursor_packet(bad.data(), bad.size(), parsed));
  }
  {
    auto bad = wire;
    bad[4] = 99;
    EXPECT_FALSE(sds::lossless::parse_cursor_packet(bad.data(), bad.size(), parsed));
  }
  {
    auto bad = wire;
    bad[20] = 0x01;
    bad[21] = 0x01;  // width = 257 > MAX_CURSOR_DIM
    EXPECT_FALSE(sds::lossless::parse_cursor_header(bad.data(), bad.size(), meta, shape_len));
  }
  {
    auto bad = wire;
    bad[16] = 16;  // hot_x == width
    EXPECT_FALSE(sds::lossless::parse_cursor_header(bad.data(), bad.size(), meta, shape_len));
  }
  {
    auto bad = wire;
    bad.pop_back();
    EXPECT_FALSE(sds::lossless::parse_cursor_packet(bad.data(), bad.size(), parsed));
  }
  {
    sds::lossless::cursor_packet_t bad_shape = pkt;
    bad_shape.bgra.pop_back();
    EXPECT_FALSE(sds::lossless::serialize_cursor_packet(bad_shape, wire));
  }
}

TEST(LosslessCodec, CursorPacketsAreBoundedToTheMaximumSpriteSize) {
  sds::lossless::cursor_packet_t pkt;
  pkt.flags = sds::lossless::CURSOR_FLAG_VISIBLE | sds::lossless::CURSOR_FLAG_SHAPE;
  pkt.width = sds::lossless::MAX_CURSOR_DIM;
  pkt.height = sds::lossless::MAX_CURSOR_DIM;
  pkt.hot_x = sds::lossless::MAX_CURSOR_DIM - 1;
  pkt.hot_y = sds::lossless::MAX_CURSOR_DIM - 1;
  pkt.bgra.assign(static_cast<std::size_t>(pkt.width) * pkt.height * 4u, 0x7Fu);

  std::vector<std::uint8_t> wire;
  ASSERT_TRUE(sds::lossless::serialize_cursor_packet(pkt, wire));
  EXPECT_EQ(wire.size(), sds::lossless::CURSOR_HEADER_SIZE + 256u * 256u * 4u);

  auto too_wide = pkt;
  too_wide.width = sds::lossless::MAX_CURSOR_DIM + 1;
  too_wide.bgra.resize(static_cast<std::size_t>(too_wide.width) * too_wide.height * 4u);
  EXPECT_FALSE(sds::lossless::serialize_cursor_packet(too_wide, wire));

  auto unknown_flag = pkt;
  unknown_flag.flags |= 0x0004u;
  EXPECT_FALSE(sds::lossless::serialize_cursor_packet(unknown_flag, wire));

  // A hidden cursor carries no pixels: stray bytes are never sent.
  sds::lossless::cursor_packet_t hidden;
  hidden.bgra.assign(64, 0xEEu);
  ASSERT_TRUE(sds::lossless::serialize_cursor_packet(hidden, wire));
  EXPECT_EQ(wire.size(), sds::lossless::CURSOR_HEADER_SIZE);
}

TEST(LosslessStream, CursorSendBudgetBoundsPacketsAndBytes) {
  using budget_t = sds::lossless::cursor_send_budget_t;
  const auto t0 = budget_t::clock::now();
  constexpr std::size_t small = sds::lossless::CURSOR_HEADER_SIZE;
  constexpr std::size_t largest = sds::lossless::CURSOR_HEADER_SIZE + 256u * 256u * 4u;

  // Packet bucket: a full bucket allows the burst, then one packet per 1/120 s.
  budget_t packets(t0);
  for (int i = 0; i < static_cast<int>(budget_t::kPacketBurst); ++i) {
    EXPECT_TRUE(packets.try_consume(small, t0)) << i;
  }
  EXPECT_FALSE(packets.try_consume(small, t0));
  EXPECT_FALSE(packets.try_consume(small, t0 + std::chrono::milliseconds(5)));
  EXPECT_TRUE(packets.try_consume(small, t0 + std::chrono::milliseconds(9)));
  EXPECT_FALSE(packets.try_consume(small, t0 + std::chrono::milliseconds(9)));
  // A clock that goes backwards adds nothing.
  EXPECT_FALSE(packets.try_consume(small, t0));
  // Refill never exceeds the burst.
  const auto later = t0 + std::chrono::seconds(60);
  int allowed = 0;
  while (packets.try_consume(small, later)) {
    ++allowed;
  }
  EXPECT_EQ(allowed, static_cast<int>(budget_t::kPacketBurst));

  // Byte bucket: four maximum-size shapes, then about 4 MiB per second.
  budget_t bytes(t0);
  for (int i = 0; i < 4; ++i) {
    EXPECT_TRUE(bytes.try_consume(largest, t0)) << i;
  }
  EXPECT_FALSE(bytes.try_consume(largest, t0)) << "packet tokens remain, byte tokens do not";
  EXPECT_FALSE(bytes.try_consume(largest, t0 + std::chrono::milliseconds(50)));
  EXPECT_TRUE(bytes.try_consume(largest, t0 + std::chrono::milliseconds(70)));
  EXPECT_FALSE(bytes.try_consume(largest + static_cast<std::size_t>(budget_t::kByteBurst), later)) << "a packet larger than the burst never fits";

  // A refund returns what a refused send took; reset refills.
  budget_t refunds(t0);
  for (int i = 0; i < static_cast<int>(budget_t::kPacketBurst); ++i) {
    ASSERT_TRUE(refunds.try_consume(small, t0));
  }
  EXPECT_FALSE(refunds.try_consume(small, t0));
  refunds.refund(small);
  EXPECT_TRUE(refunds.try_consume(small, t0));
  EXPECT_FALSE(refunds.try_consume(small, t0));
  refunds.reset(t0);
  EXPECT_TRUE(refunds.try_consume(small, t0));
}

TEST(LosslessStream, ControlBytesFromAStreamThatIsNotAttachedAreIgnored) {
  sds::lossless::lossless_stream_t stream;
  stream.configure_session("client-cert-a", sds::lossless::hash_algo_e::crc32c, "cpu");
  stream.set_active(true);

  std::array<std::uint8_t, sds::lossless::CONTROL_MSG_SIZE> cursor_on {};
  sds::lossless::serialize_control_msg(sds::lossless::control_msg_e::set_cursor_mode, 1, cursor_on.data());

  // A stream that is not the attached one (replaced, closed, or never attached) cannot
  // negotiate the cursor or touch the session, and its close does not detach anything.
  stream.on_stream_bytes(1, cursor_on.data(), cursor_on.size());
  EXPECT_FALSE(stream.client_cursor_requested());
  EXPECT_EQ(stream.cursor_generation(), 0u);
  stream.on_stream_bytes(0, cursor_on.data(), cursor_on.size());
  EXPECT_FALSE(stream.client_cursor_requested());
  stream.on_raw_stream_closed(1);
  stream.on_raw_stream_closed(0);

  // Without an attached stream a cursor packet is never sent.
  sds::lossless::cursor_packet_t hidden;
  EXPECT_FALSE(stream.send_cursor_packet(hidden));
  stream.on_client_bytes(cursor_on.data(), cursor_on.size());
  ASSERT_TRUE(stream.client_cursor_requested());
  EXPECT_FALSE(stream.send_cursor_packet(hidden));

  // Ending the stream (even with no raw stream attached) drops the negotiation with it.
  stream.set_active(false);
  EXPECT_FALSE(stream.client_cursor_requested());
  stream.shutdown();
}

TEST(LosslessCodec, FrameAnalysisMustMatchTheFrameBeforeItDrivesAnEncode) {
  const int w = 100;  // 4 x 3 tiles of 32 px
  const int h = 70;
  const int stride = w * 4;
  const auto f1 = make_pattern_bgra(w, h, 5);
  auto f2 = f1;
  f2[(static_cast<std::size_t>(40) * w + 70) * 4u] ^= 0xFFu;  // tile (2, 1) = index 6

  sds::lossless::cpu_encoder_t enc(2);
  sds::lossless::frame_analysis_t a;
  std::vector<std::uint8_t> pkt;

  // Without a reference only a keyframe may be encoded.
  sds::lossless::frame_analysis_t delta_without_reference;
  delta_without_reference.valid = true;
  delta_without_reference.width = w;
  delta_without_reference.height = h;
  delta_without_reference.dirty_tiles = {6};
  ASSERT_TRUE(enc.analyze_frame(f1.data(), stride, w, h, true, a));
  EXPECT_TRUE(sds::lossless::validate_frame_analysis(a, w, h));
  EXPECT_EQ(a.dirty_tiles.size(), 12u);
  enc.reset();
  ASSERT_TRUE(enc.analyze_frame(f1.data(), stride, w, h, false, a));
  EXPECT_TRUE(a.is_keyframe) << "no reference yet";
  EXPECT_FALSE(enc.encode_analyzed(f1.data(), stride, delta_without_reference, 1, 0, sds::lossless::hash_algo_e::crc32c, pkt));
  ASSERT_TRUE(enc.encode_analyzed(f1.data(), stride, a, 1, 0, sds::lossless::hash_algo_e::crc32c, pkt));

  ASSERT_TRUE(enc.analyze_frame(f2.data(), stride, w, h, false, a));
  ASSERT_TRUE(sds::lossless::validate_frame_analysis(a, w, h));
  ASSERT_EQ(a.dirty_tiles, std::vector<std::uint32_t>({6u}));

  const auto rejects = [&](sds::lossless::frame_analysis_t bad, const char *why) {
    EXPECT_FALSE(sds::lossless::validate_frame_analysis(bad, w, h)) << why;
    std::vector<std::uint8_t> out;
    EXPECT_FALSE(enc.encode_analyzed(f2.data(), stride, bad, 2, 0, sds::lossless::hash_algo_e::crc32c, out)) << why;
    EXPECT_TRUE(out.empty()) << why;
  };
  {
    auto bad = a;
    bad.dirty_tiles = {12u};
    rejects(bad, "tile index past the grid");
  }
  {
    auto bad = a;
    bad.dirty_tiles = {6u, 3u};
    rejects(bad, "descending tiles");
  }
  {
    auto bad = a;
    bad.dirty_tiles = {6u, 6u};
    rejects(bad, "duplicate tiles");
  }
  {
    auto bad = a;
    bad.dirty_tiles.assign(13, 0u);
    rejects(bad, "more tiles than the grid");
  }
  {
    auto bad = a;
    bad.width = w + 32;
    rejects(bad, "stale frame size");
  }
  {
    auto bad = a;
    bad.valid = false;
    rejects(bad, "invalid analysis");
  }
  {
    auto bad = a;
    bad.copy_rects = {sds::lossless::copy_rect_t {0, 0, 0, 40, static_cast<std::uint16_t>(w), 40}};
    rejects(bad, "copy rect leaves the frame");
  }
  {
    auto bad = a;
    bad.copy_rects.assign(static_cast<std::size_t>(sds::lossless::MAX_COPY_RECTS) + 1, sds::lossless::copy_rect_t {0, 0, 0, 1, 8, 8});
    rejects(bad, "too many copy rects");
  }
  {
    auto bad = a;
    bad.is_keyframe = true;
    rejects(bad, "keyframe without every tile");
  }
  {
    sds::lossless::frame_analysis_t key;
    ASSERT_TRUE(enc.analyze_frame(f2.data(), stride, w, h, true, key));
    key.copy_rects = {sds::lossless::copy_rect_t {0, 0, 0, 1, 8, 8}};
    rejects(key, "keyframe with a copy rect");
  }
  EXPECT_FALSE(sds::lossless::validate_frame_analysis(a, 0, h));
  EXPECT_FALSE(sds::lossless::validate_frame_analysis(a, sds::lossless::MAX_FRAME_DIM + 1, h));

  // A tampered analysis must not move the reference either: the commit is refused and the
  // real delta still decodes.
  {
    auto bad = a;
    bad.dirty_tiles = {99u};
    EXPECT_FALSE(enc.commit_analyzed(f1.data(), stride, bad, sds::lossless::hash_algo_e::crc32c));
    EXPECT_FALSE(enc.commit_analyzed(nullptr, stride, a, sds::lossless::hash_algo_e::crc32c));
    EXPECT_FALSE(enc.commit_analyzed(f1.data(), stride - 1, a, sds::lossless::hash_algo_e::crc32c));
  }
  ASSERT_TRUE(enc.analyze_frame(f2.data(), stride, w, h, false, a));
  ASSERT_TRUE(enc.encode_analyzed(f2.data(), stride, a, 2, 0, sds::lossless::hash_algo_e::crc32c, pkt));
  sds::lossless::cpu_decoder_t dec(1);
  std::vector<std::uint8_t> key_pkt;
  sds::lossless::cpu_encoder_t key_enc(1);
  ASSERT_TRUE(key_enc.encode_frame(f1.data(), stride, w, h, 1, 0, sds::lossless::hash_algo_e::crc32c, true, key_pkt));
  sds::lossless::decode_stats_t stats {};
  ASSERT_TRUE(dec.decode_frame(key_pkt.data(), key_pkt.size(), true, nullptr, &stats));
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &stats));
  EXPECT_TRUE(stats.hash_matched);
}

namespace {
  /**
   * @brief Stand-in for the GPU backend of the hybrid encoder: a CPU encoder that can be told to fail.
   */
  class failing_large_backend_t final: public sds::lossless::encoder_backend_t {
  public:
    std::string name() const override {
      return "fake-large";
    }

    bool is_gpu() const override {
      return true;
    }

    void reset() override {
      ++resets;
      inner_.reset();
    }

    bool load_reference(const std::uint8_t *bgra, int stride, int width, int height) override {
      ++loads;
      return inner_.load_reference(bgra, stride, width, height);
    }

    bool encode_frame(
      const std::uint8_t *bgra,
      int stride,
      int width,
      int height,
      std::uint64_t frame_id,
      std::uint64_t capture_ts_us,
      sds::lossless::hash_algo_e hash_algo,
      bool force_keyframe,
      std::vector<std::uint8_t> &out_packet,
      sds::lossless::encode_stats_t *out_stats
    ) override {
      ++encodes;
      if (fail_next) {
        fail_next = false;
        out_packet.assign(16, 0xEEu);  // a failing backend may leave garbage behind
        return false;
      }
      return inner_.encode_frame(bgra, stride, width, height, frame_id, capture_ts_us, hash_algo, force_keyframe, out_packet, out_stats);
    }

    int encodes = 0;  ///< encode_frame calls.
    int resets = 0;  ///< reset calls.
    int loads = 0;  ///< load_reference calls.
    bool fail_next = false;  ///< Fail the next encode.

  private:
    sds::lossless::cpu_encoder_t inner_ {1};  ///< Real encoder producing valid packets.
  };
}  // namespace

TEST(LosslessGpuEncoder, AFailedLargeFrameDropsBothReferencesAndRestartsWithAKeyframe) {
  const int w = 96;
  const int h = 64;
  const int stride = w * 4;
  const auto f1 = make_pattern_bgra(w, h, 11);
  const auto f2 = make_pattern_bgra(w, h, 12);
  const auto f3 = make_pattern_bgra(w, h, 13);

  auto owned = std::make_unique<failing_large_backend_t>();
  auto *large = owned.get();
  // Threshold 0: every damaged frame goes to the large backend.
  auto hybrid = sds::lossless::make_hybrid_encoder_backend(std::move(owned), 0);
  sds::lossless::cpu_decoder_t dec(1);
  std::vector<std::uint8_t> pkt;
  sds::lossless::frame_header_t hdr {};
  sds::lossless::decode_stats_t stats {};

  ASSERT_TRUE(hybrid->encode_frame(f1.data(), stride, w, h, 1, 0, sds::lossless::hash_algo_e::crc32c, true, pkt, nullptr));
  EXPECT_EQ(large->encodes, 1);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &stats));

  large->fail_next = true;
  const int resets_before = large->resets;
  EXPECT_FALSE(hybrid->encode_frame(f2.data(), stride, w, h, 2, 0, sds::lossless::hash_algo_e::crc32c, false, pkt, nullptr));
  EXPECT_TRUE(pkt.empty()) << "a failed frame leaves no packet behind";
  EXPECT_GT(large->resets, resets_before) << "the large backend's reference is dropped too";

  // Not forced, yet a keyframe: neither backend has a reference any more.
  ASSERT_TRUE(hybrid->encode_frame(f3.data(), stride, w, h, 3, 0, sds::lossless::hash_algo_e::crc32c, false, pkt, nullptr));
  ASSERT_TRUE(sds::lossless::parse_frame_header(pkt.data(), pkt.size(), hdr));
  EXPECT_NE(hdr.flags & sds::lossless::FLAG_KEYFRAME, 0u);
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &stats));
  EXPECT_TRUE(stats.hash_matched);

  // And the pair stays in step afterwards.
  ASSERT_TRUE(hybrid->encode_frame(f1.data(), stride, w, h, 4, 0, sds::lossless::hash_algo_e::crc32c, false, pkt, nullptr));
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &stats));
  EXPECT_TRUE(stats.hash_matched);
}

TEST(LosslessCodec, HybridAdaptiveMode) {
  // Verify adaptive (-1) hybrid mode across keyframes, medium deltas (>=16 dirty tiles),
  // full-screen deltas (> base threshold), and reset/resolution transitions.
  const int w = 640;
  const int h = 360;
  const int stride = w * 4;
  auto f0 = make_pattern_bgra(w, h, 3);
  auto f_med = f0;
  for (int y = 0; y < 128; ++y) {
    std::uint8_t *row = f_med.data() + static_cast<std::size_t>(y) * stride;
    for (int x = 0; x < 160; ++x) {
      row[x * 4 + 0] ^= 0x5Au;
      row[x * 4 + 1] ^= 0x3Cu;
      row[x * 4 + 2] ^= 0x1Eu;
    }
  }
  auto f_full = make_pattern_bgra(w, h, 99);

  auto adaptive = sds::lossless::make_hybrid_encoder_backend(
    sds::lossless::make_cpu_encoder_backend(2),
    -1
  );
  sds::lossless::cpu_decoder_t dec(2);
  std::vector<std::uint8_t> pkt;

  const std::array<const std::vector<std::uint8_t> *, 9> seq {
    &f0,
    &f_full,
    &f_med,
    &f_full,
    &f_med,
    &f_full,
    &f_med,
    &f_full,
    &f_med
  };
  for (std::size_t i = 0; i < seq.size(); ++i) {
    ASSERT_TRUE(adaptive->encode_frame(
      seq[i]->data(),
      stride,
      w,
      h,
      i + 1,
      (i + 1) * 16666,
      sds::lossless::hash_algo_e::crc32c,
      i == 0,
      pkt,
      nullptr
    )) << "frame "
       << i;
    sds::lossless::decode_stats_t dstats {};
    ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats)) << "frame " << i;
    EXPECT_TRUE(dstats.hash_verified);
    EXPECT_TRUE(dstats.hash_matched) << "frame " << i;
  }
  adaptive->reset();
  ASSERT_TRUE(adaptive->encode_frame(
    f0.data(),
    stride,
    w,
    h,
    20,
    20 * 16666,
    sds::lossless::hash_algo_e::blake3,
    true,
    pkt,
    nullptr
  ));
  sds::lossless::decode_stats_t dstats {};
  ASSERT_TRUE(dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &dstats));
  EXPECT_TRUE(dstats.hash_matched);
}

TEST(LosslessGpuEncoder, AdaptiveHybridKeepsBothReferencesInStepAndDropsBothOnFailure) {
  // The default adaptive cutoff (-1) times the large backend's frames. The CPU reference must
  // still follow every frame the large backend encodes, and a failure must still drop both.
  // The adaptive cutoff stays within [32, max(64, tiles / 2)]: with 240 tiles a 16-tile edit
  // always stays on the CPU and a full-frame change always goes to the large backend, however
  // the timing samples come out.
  constexpr int w = 640;
  const int h = 360;
  constexpr int stride = w * 4;
  const auto base = make_pattern_bgra(w, h, 21);
  const auto recolor = [&base](std::uint8_t salt) {
    auto frame = base;
    for (std::size_t i = 0; i < frame.size(); i += 4) {
      frame[i + 0] ^= salt;
      frame[i + 1] ^= salt;
      frame[i + 2] ^= salt;
    }
    return frame;
  };
  const auto edit = [](std::vector<std::uint8_t> frame, std::uint8_t salt) {
    // 4 x 4 tiles in the top-left corner.
    for (int y = 0; y < 4 * sds::lossless::TILE_SIZE; ++y) {
      std::uint8_t *row = frame.data() + static_cast<std::size_t>(y) * stride;
      for (int x = 0; x < 4 * sds::lossless::TILE_SIZE; ++x) {
        row[x * 4 + 0] ^= salt;
        row[x * 4 + 1] ^= salt;
        row[x * 4 + 2] ^= salt;
      }
    }
    return frame;
  };

  auto owned = std::make_unique<failing_large_backend_t>();
  auto *large = owned.get();
  auto hybrid = sds::lossless::make_hybrid_encoder_backend(std::move(owned), -1);
  sds::lossless::cpu_decoder_t dec(1);
  std::vector<std::uint8_t> pkt;
  std::uint64_t frame_id = 0;
  const auto encode = [&](const std::vector<std::uint8_t> &frame, bool force) {
    ++frame_id;
    return hybrid->encode_frame(frame.data(), stride, w, h, frame_id, frame_id * 16666, sds::lossless::hash_algo_e::crc32c, force, pkt, nullptr);
  };
  const auto decodes = [&]() {
    sds::lossless::decode_stats_t stats {};
    return dec.decode_frame(pkt.data(), pkt.size(), true, nullptr, &stats) && stats.hash_verified && stats.hash_matched;
  };
  const auto is_keyframe = [&]() {
    sds::lossless::frame_header_t hdr {};
    return sds::lossless::parse_frame_header(pkt.data(), pkt.size(), hdr) && (hdr.flags & sds::lossless::FLAG_KEYFRAME) != 0;
  };

  // A keyframe, then full-frame changes and small edits: four CPU and two large timing samples,
  // enough for the adaptive cutoff to move off its starting value.
  std::vector<std::vector<std::uint8_t>> frames;
  std::vector<bool> on_large;
  frames.push_back(base);
  on_large.push_back(true);
  frames.push_back(recolor(0x11));
  on_large.push_back(true);
  frames.push_back(edit(frames.back(), 0x5A));
  on_large.push_back(false);
  frames.push_back(recolor(0x22));
  on_large.push_back(true);
  for (const std::uint8_t salt : {0x3C, 0x1E, 0x77, 0x2D}) {
    frames.push_back(edit(frames.back(), salt));
    on_large.push_back(false);
  }
  frames.push_back(recolor(0x44));
  on_large.push_back(true);
  int large_encodes = 0;
  for (std::size_t i = 0; i < frames.size(); ++i) {
    ASSERT_TRUE(encode(frames[i], i == 0)) << "frame " << i;
    if (on_large[i]) {
      ++large_encodes;
    }
    EXPECT_EQ(large->encodes, large_encodes) << "frame " << i;
    EXPECT_EQ(is_keyframe(), i == 0) << "frame " << i;
    ASSERT_TRUE(decodes()) << "frame " << i;
  }

  // A failed large frame leaves no packet and drops both references.
  large->fail_next = true;
  const int resets_before = large->resets;
  EXPECT_FALSE(encode(recolor(0x33), false));
  ++large_encodes;
  EXPECT_EQ(large->encodes, large_encodes);
  EXPECT_TRUE(pkt.empty()) << "a failed frame leaves no packet behind";
  EXPECT_GT(large->resets, resets_before) << "the large backend's reference is dropped too";

  // A small edit after the failure is still a keyframe: neither backend kept a reference.
  const auto recovered = edit(recolor(0x33), 0x66);
  ASSERT_TRUE(encode(recovered, false));
  ++large_encodes;
  EXPECT_EQ(large->encodes, large_encodes) << "keyframes go to the large backend";
  EXPECT_TRUE(is_keyframe());
  ASSERT_TRUE(decodes());

  // And the pair stays in step afterwards, on both sides of the cutoff.
  ASSERT_TRUE(encode(edit(recovered, 0x0F), false));
  EXPECT_EQ(large->encodes, large_encodes);
  EXPECT_FALSE(is_keyframe());
  ASSERT_TRUE(decodes());
  ASSERT_TRUE(encode(recolor(0x55), false));
  ++large_encodes;
  EXPECT_EQ(large->encodes, large_encodes);
  EXPECT_FALSE(is_keyframe());
  ASSERT_TRUE(decodes());
}
#endif
