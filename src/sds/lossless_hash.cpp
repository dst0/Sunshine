/**
 * @file src/sds/lossless_hash.cpp
 * @brief Hardware-accelerated CRC32C (with GF(2) combine) and self-contained BLAKE3-256.
 */

#include "lossless_hash.h"

#include <algorithm>
#include <cstring>
#include <vector>

#if defined(__aarch64__) || defined(_M_ARM64)
  #if defined(__ARM_FEATURE_CRC32)
    #include <arm_acle.h>
    #define SDS_HAVE_ARM_CRC32 1
  #endif
  #if defined(__GNUC__) || defined(__clang__)
    #include <arm_neon.h>
    #define SDS_HAVE_NEON 1
  #endif
#elif defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
  #if defined(_MSC_VER)
    #include <intrin.h>
    #define SDS_HAVE_X86_CRC32 1
  #elif defined(__GNUC__) || defined(__clang__)
    #include <cpuid.h>
    #include <nmmintrin.h>
    #define SDS_HAVE_X86_CRC32 1
    #if defined(__x86_64__) || defined(_M_X64)
      #include <immintrin.h>
      #define SDS_HAVE_X86_AVX2 1
      #define SDS_HAVE_X86_AVX512 1
    #endif
  #endif
#endif

namespace sds::lossless {
  namespace {
    constexpr std::uint32_t CRC32C_POLY = 0x82F63B78u;

    struct crc32c_tables_t {
      std::array<std::array<std::uint32_t, 256>, 8> t {};

      constexpr crc32c_tables_t() {
        for (std::uint32_t i = 0; i < 256; ++i) {
          std::uint32_t c = i;
          for (int k = 0; k < 8; ++k) {
            c = (c & 1u) ? ((c >> 1) ^ CRC32C_POLY) : (c >> 1);
          }
          t[0][i] = c;
        }
        for (int slice = 1; slice < 8; ++slice) {
          for (std::uint32_t i = 0; i < 256; ++i) {
            const std::uint32_t prev = t[slice - 1][i];
            t[slice][i] = (prev >> 8) ^ t[0][prev & 0xFFu];
          }
        }
      }
    };

    constexpr crc32c_tables_t kCrcTables {};

    inline std::uint32_t read_u32_le(const std::uint8_t *p) {
      return static_cast<std::uint32_t>(p[0]) |
             (static_cast<std::uint32_t>(p[1]) << 8) |
             (static_cast<std::uint32_t>(p[2]) << 16) |
             (static_cast<std::uint32_t>(p[3]) << 24);
    }

    // Used only by the hardware CRC32 paths, which clangarm64 (no __ARM_FEATURE_CRC32) does not build.
    [[maybe_unused]] inline std::uint64_t read_u64_le(const std::uint8_t *p) {
      return static_cast<std::uint64_t>(read_u32_le(p)) |
             (static_cast<std::uint64_t>(read_u32_le(p + 4)) << 32);
    }

    inline void write_u32_le(std::uint8_t *p, std::uint32_t v) {
      p[0] = static_cast<std::uint8_t>(v & 0xFFu);
      p[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
      p[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
      p[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    }

    [[maybe_unused]] std::uint32_t crc32c_sw(std::uint32_t crc, const std::uint8_t *data, std::size_t len) {
      std::uint32_t c = crc ^ 0xFFFFFFFFu;
      while (len >= 8) {
        const std::uint32_t lo = read_u32_le(data) ^ c;
        const std::uint32_t hi = read_u32_le(data + 4);
        c = kCrcTables.t[7][lo & 0xFFu] ^
            kCrcTables.t[6][(lo >> 8) & 0xFFu] ^
            kCrcTables.t[5][(lo >> 16) & 0xFFu] ^
            kCrcTables.t[4][(lo >> 24) & 0xFFu] ^
            kCrcTables.t[3][hi & 0xFFu] ^
            kCrcTables.t[2][(hi >> 8) & 0xFFu] ^
            kCrcTables.t[1][(hi >> 16) & 0xFFu] ^
            kCrcTables.t[0][(hi >> 24) & 0xFFu];
        data += 8;
        len -= 8;
      }
      while (len > 0) {
        c = (c >> 8) ^ kCrcTables.t[0][(c ^ *data++) & 0xFFu];
        --len;
      }
      return c ^ 0xFFFFFFFFu;
    }

#ifdef SDS_HAVE_X86_CRC32
    bool cpu_has_sse42() {
      static const bool supported = []() {
  #if defined(_MSC_VER)
        int info[4] = {};
        __cpuid(info, 1);
        return (info[2] & (1 << 20)) != 0;
  #else
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
          return (ecx & bit_SSE4_2) != 0;
        }
        return false;
  #endif
      }();
      return supported;
    }

  #if defined(__GNUC__) || defined(__clang__)
    __attribute__((target("sse4.2")))
  #endif
    std::uint32_t crc32c_x86_hw(std::uint32_t crc, const std::uint8_t *data, std::size_t len) {
      std::uint32_t c = crc ^ 0xFFFFFFFFu;
  #if defined(__x86_64__) || defined(_M_X64)
      std::uint64_t c64 = c;
      while (len >= 8) {
        c64 = _mm_crc32_u64(c64, read_u64_le(data));
        data += 8;
        len -= 8;
      }
      c = static_cast<std::uint32_t>(c64);
  #else
      while (len >= 4) {
        c = _mm_crc32_u32(c, read_u32_le(data));
        data += 4;
        len -= 4;
      }
  #endif
      while (len > 0) {
        c = _mm_crc32_u8(c, *data++);
        --len;
      }
      return c ^ 0xFFFFFFFFu;
    }
#endif

#ifdef SDS_HAVE_ARM_CRC32
    std::uint32_t crc32c_arm_hw(std::uint32_t crc, const std::uint8_t *data, std::size_t len) {
      std::uint32_t c = crc ^ 0xFFFFFFFFu;
      while (len >= 8) {
        c = __crc32cd(c, read_u64_le(data));
        data += 8;
        len -= 8;
      }
      if (len >= 4) {
        c = __crc32cw(c, read_u32_le(data));
        data += 4;
        len -= 4;
      }
      while (len > 0) {
        c = __crc32cb(c, *data++);
        --len;
      }
      return c ^ 0xFFFFFFFFu;
    }
#endif

    // GF(2) helpers for crc32c_combine (identical to zlib gf2_matrix_times / square)
    std::uint32_t gf2_matrix_times(const std::array<std::uint32_t, 32> &mat, std::uint32_t vec) {
      std::uint32_t sum = 0;
      std::size_t idx = 0;
      while (vec) {
        if (vec & 1u) {
          sum ^= mat[idx];
        }
        vec >>= 1;
        ++idx;
      }
      return sum;
    }

    void gf2_matrix_square(std::array<std::uint32_t, 32> &square, const std::array<std::uint32_t, 32> &mat) {
      for (std::size_t n = 0; n < 32; ++n) {
        square[n] = gf2_matrix_times(mat, mat[n]);
      }
    }

    /**
     * @brief Precomputed GF(2) shift operator M^len2 expanded into an 8x16 nibble table.
     */
    struct gf2_combiner_t {
      std::array<std::array<std::uint32_t, 16>, 8> nibble_lut {};

      explicit gf2_combiner_t(std::uint64_t len2) {
        std::array<std::uint32_t, 32> res {};
        for (std::size_t n = 0; n < 32; ++n) {
          res[n] = 1u << n;
        }
        if (len2 == 0) {
          build_lut(res);
          return;
        }

        std::array<std::uint32_t, 32> odd {};
        std::array<std::uint32_t, 32> even {};
        odd[0] = CRC32C_POLY;
        std::uint32_t row = 1;
        for (std::size_t n = 1; n < 32; ++n) {
          odd[n] = row;
          row <<= 1;
        }
        gf2_matrix_square(even, odd);
        gf2_matrix_square(odd, even);

        // odd now represents M^1 (1 zero-byte shift: odd = (M_bit)^8)
        while (len2 != 0) {
          gf2_matrix_square(even, odd);
          if (len2 & 1ULL) {
            for (std::size_t n = 0; n < 32; ++n) {
              res[n] = gf2_matrix_times(even, res[n]);
            }
          }
          len2 >>= 1;
          if (len2 == 0) {
            break;
          }
          gf2_matrix_square(odd, even);
          if (len2 & 1ULL) {
            for (std::size_t n = 0; n < 32; ++n) {
              res[n] = gf2_matrix_times(odd, res[n]);
            }
          }
          len2 >>= 1;
        }
        build_lut(res);
      }

      inline std::uint32_t apply(std::uint32_t crc) const {
        return nibble_lut[0][crc & 0xFu] ^
               nibble_lut[1][(crc >> 4) & 0xFu] ^
               nibble_lut[2][(crc >> 8) & 0xFu] ^
               nibble_lut[3][(crc >> 12) & 0xFu] ^
               nibble_lut[4][(crc >> 16) & 0xFu] ^
               nibble_lut[5][(crc >> 20) & 0xFu] ^
               nibble_lut[6][(crc >> 24) & 0xFu] ^
               nibble_lut[7][(crc >> 28) & 0xFu];
      }

    private:
      void build_lut(const std::array<std::uint32_t, 32> &mat) {
        for (std::size_t nib = 0; nib < 8; ++nib) {
          const std::size_t bit_base = nib * 4;
          for (std::uint32_t v = 0; v < 16; ++v) {
            std::uint32_t sum = 0;
            for (std::size_t b = 0; b < 4; ++b) {
              if ((v >> b) & 1u) {
                sum ^= mat[bit_base + b];
              }
            }
            nibble_lut[nib][v] = sum;
          }
        }
      }
    };

    // -------------------------------------------------------------------------
    // Self-contained BLAKE3-256 implementation (per official spec)
    // -------------------------------------------------------------------------
    constexpr std::array<std::uint32_t, 8> BLAKE3_IV {
      0x6A09E667u,
      0xBB67AE85u,
      0x3C6EF372u,
      0xA54FF53Au,
      0x510E527Fu,
      0x9B05688Cu,
      0x1F83D9ABu,
      0x5BE0CD19u,
    };

    constexpr std::uint32_t CHUNK_START = 1u << 0;
    constexpr std::uint32_t CHUNK_END = 1u << 1;
    constexpr std::uint32_t PARENT = 1u << 2;
    constexpr std::uint32_t ROOT = 1u << 3;

    constexpr std::size_t BLAKE3_BLOCK_LEN = 64;
    constexpr std::size_t BLAKE3_CHUNK_LEN = 1024;

    constexpr std::array<std::uint8_t, 16> MSG_PERMUTATION {
      2,
      6,
      3,
      10,
      7,
      0,
      4,
      13,
      1,
      11,
      12,
      5,
      9,
      14,
      15,
      8
    };

    inline std::uint32_t rotr32(std::uint32_t x, int n) {
      return (x >> n) | (x << (32 - n));
    }

    inline void g(
      std::array<std::uint32_t, 16> &state,
      std::size_t a,
      std::size_t b,
      std::size_t c,
      std::size_t d,
      std::uint32_t mx,
      std::uint32_t my
    ) {
      state[a] = state[a] + state[b] + mx;
      state[d] = rotr32(state[d] ^ state[a], 16);
      state[c] = state[c] + state[d];
      state[b] = rotr32(state[b] ^ state[c], 12);
      state[a] = state[a] + state[b] + my;
      state[d] = rotr32(state[d] ^ state[a], 8);
      state[c] = state[c] + state[d];
      state[b] = rotr32(state[b] ^ state[c], 7);
    }

    void blake3_round(std::array<std::uint32_t, 16> &state, const std::array<std::uint32_t, 16> &m) {
      g(state, 0, 4, 8, 12, m[0], m[1]);
      g(state, 1, 5, 9, 13, m[2], m[3]);
      g(state, 2, 6, 10, 14, m[4], m[5]);
      g(state, 3, 7, 11, 15, m[6], m[7]);
      g(state, 0, 5, 10, 15, m[8], m[9]);
      g(state, 1, 6, 11, 12, m[10], m[11]);
      g(state, 2, 7, 8, 13, m[12], m[13]);
      g(state, 3, 4, 9, 14, m[14], m[15]);
    }

    std::array<std::uint32_t, 16> blake3_compress(
      const std::array<std::uint32_t, 8> &cv,
      const std::uint8_t block[BLAKE3_BLOCK_LEN],
      std::uint8_t block_len,
      std::uint64_t counter,
      std::uint32_t flags
    ) {
      std::array<std::uint32_t, 16> m {};
      for (std::size_t i = 0; i < 16; ++i) {
        m[i] = read_u32_le(block + i * 4);
      }

      std::array<std::uint32_t, 16> state {
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        static_cast<std::uint32_t>(counter),
        static_cast<std::uint32_t>(counter >> 32),
        static_cast<std::uint32_t>(block_len),
        flags,
      };

      for (int r = 0; r < 7; ++r) {
        blake3_round(state, m);
        if (r < 6) {
          std::array<std::uint32_t, 16> permuted {};
          for (std::size_t i = 0; i < 16; ++i) {
            permuted[i] = m[MSG_PERMUTATION[i]];
          }
          m = permuted;
        }
      }

      for (std::size_t i = 0; i < 8; ++i) {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
      }
      return state;
    }

#ifdef SDS_HAVE_NEON
    template<int N>
    inline uint32x4_t rotr32_neon(uint32x4_t x) {
      return vsriq_n_u32(vshlq_n_u32(x, 32 - N), x, N);
    }

    template<>
    inline uint32x4_t rotr32_neon<16>(uint32x4_t x) {
      return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)));
    }

    inline void g_neon(
      uint32x4_t s[16],
      std::size_t a,
      std::size_t b,
      std::size_t c,
      std::size_t d,
      uint32x4_t mx,
      uint32x4_t my
    ) {
      s[a] = vaddq_u32(vaddq_u32(s[a], s[b]), mx);
      s[d] = rotr32_neon<16>(veorq_u32(s[d], s[a]));
      s[c] = vaddq_u32(s[c], s[d]);
      s[b] = rotr32_neon<12>(veorq_u32(s[b], s[c]));
      s[a] = vaddq_u32(vaddq_u32(s[a], s[b]), my);
      s[d] = rotr32_neon<8>(veorq_u32(s[d], s[a]));
      s[c] = vaddq_u32(s[c], s[d]);
      s[b] = rotr32_neon<7>(veorq_u32(s[b], s[c]));
    }

    /**
     * @brief Compress 4 contiguous 1024-byte BLAKE3 chunks in parallel across 4 NEON lanes.
     */
    void blake3_compress_4x_neon(
      const std::uint8_t *input,
      std::uint64_t counter_base,
      std::array<std::array<std::uint32_t, 8>, 4> &out_cvs
    ) {
      uint32x4_t cv[8];
      for (std::size_t i = 0; i < 8; ++i) {
        cv[i] = vdupq_n_u32(BLAKE3_IV[i]);
      }

      const std::uint32_t clo[4] {
        static_cast<std::uint32_t>(counter_base + 0),
        static_cast<std::uint32_t>(counter_base + 1),
        static_cast<std::uint32_t>(counter_base + 2),
        static_cast<std::uint32_t>(counter_base + 3),
      };
      const std::uint32_t chi[4] {
        static_cast<std::uint32_t>((counter_base + 0) >> 32),
        static_cast<std::uint32_t>((counter_base + 1) >> 32),
        static_cast<std::uint32_t>((counter_base + 2) >> 32),
        static_cast<std::uint32_t>((counter_base + 3) >> 32),
      };
      const uint32x4_t s12_init = vld1q_u32(clo);
      const uint32x4_t s13_init = vld1q_u32(chi);
      const uint32x4_t s14_init = vdupq_n_u32(static_cast<std::uint32_t>(BLAKE3_BLOCK_LEN));
      const uint32x4_t iv0 = vdupq_n_u32(BLAKE3_IV[0]);
      const uint32x4_t iv1 = vdupq_n_u32(BLAKE3_IV[1]);
      const uint32x4_t iv2 = vdupq_n_u32(BLAKE3_IV[2]);
      const uint32x4_t iv3 = vdupq_n_u32(BLAKE3_IV[3]);

      for (std::size_t blk = 0; blk < 16; ++blk) {
        uint32x4_t m[16];
        const std::size_t blk_off = blk * BLAKE3_BLOCK_LEN;
        const std::uint8_t *b0 = input + 0 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b1 = input + 1 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b2 = input + 2 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b3 = input + 3 * BLAKE3_CHUNK_LEN + blk_off;
        for (std::size_t w = 0; w < 16; w += 4) {
          const uint32x4_t r0 = vreinterpretq_u32_u8(vld1q_u8(b0 + w * 4));
          const uint32x4_t r1 = vreinterpretq_u32_u8(vld1q_u8(b1 + w * 4));
          const uint32x4_t r2 = vreinterpretq_u32_u8(vld1q_u8(b2 + w * 4));
          const uint32x4_t r3 = vreinterpretq_u32_u8(vld1q_u8(b3 + w * 4));
          const uint32x4_t t0 = vtrn1q_u32(r0, r1);
          const uint32x4_t t1 = vtrn2q_u32(r0, r1);
          const uint32x4_t t2 = vtrn1q_u32(r2, r3);
          const uint32x4_t t3 = vtrn2q_u32(r2, r3);
          m[w + 0] = vreinterpretq_u32_u64(vtrn1q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
          m[w + 1] = vreinterpretq_u32_u64(vtrn1q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));
          m[w + 2] = vreinterpretq_u32_u64(vtrn2q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
          m[w + 3] = vreinterpretq_u32_u64(vtrn2q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));
        }

        const std::uint32_t flags = (blk == 0 ? CHUNK_START : 0u) | (blk == 15 ? CHUNK_END : 0u);
        uint32x4_t s[16] {
          cv[0],
          cv[1],
          cv[2],
          cv[3],
          cv[4],
          cv[5],
          cv[6],
          cv[7],
          iv0,
          iv1,
          iv2,
          iv3,
          s12_init,
          s13_init,
          s14_init,
          vdupq_n_u32(flags),
        };

        for (int r = 0; r < 7; ++r) {
          g_neon(s, 0, 4, 8, 12, m[0], m[1]);
          g_neon(s, 1, 5, 9, 13, m[2], m[3]);
          g_neon(s, 2, 6, 10, 14, m[4], m[5]);
          g_neon(s, 3, 7, 11, 15, m[6], m[7]);
          g_neon(s, 0, 5, 10, 15, m[8], m[9]);
          g_neon(s, 1, 6, 11, 12, m[10], m[11]);
          g_neon(s, 2, 7, 8, 13, m[12], m[13]);
          g_neon(s, 3, 4, 9, 14, m[14], m[15]);
          if (r < 6) {
            uint32x4_t perm[16];
            for (std::size_t i = 0; i < 16; ++i) {
              perm[i] = m[MSG_PERMUTATION[i]];
            }
            for (std::size_t i = 0; i < 16; ++i) {
              m[i] = perm[i];
            }
          }
        }

        for (std::size_t i = 0; i < 8; ++i) {
          cv[i] = veorq_u32(s[i], s[i + 8]);
        }
      }

      alignas(16) std::uint32_t tmp[8][4];
      for (std::size_t i = 0; i < 8; ++i) {
        vst1q_u32(tmp[i], cv[i]);
      }
      for (std::size_t k = 0; k < 4; ++k) {
        for (std::size_t i = 0; i < 8; ++i) {
          out_cvs[k][i] = tmp[i][k];
        }
      }
    }
#endif

#ifdef SDS_HAVE_X86_AVX2
    __attribute__((target("xsave"), noinline))
    std::uint64_t read_xcr0_xsave() {
      return static_cast<std::uint64_t>(_xgetbv(0));
    }

    bool cpu_has_avx2() {
      static const bool supported = []() {
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
          return false;
        }
        if ((ecx & (1u << 27)) == 0 || (ecx & (1u << 28)) == 0) {
          return false;
        }
        if ((read_xcr0_xsave() & 0x6u) != 0x6u) {
          return false;
        }
        if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
          return false;
        }
        return (ebx & (1u << 5)) != 0;
      }();
      return supported;
    }

    template<int N>
    __attribute__((target("avx2"))) inline __m256i rotr32_avx2(__m256i x) {
      return _mm256_or_si256(_mm256_srli_epi32(x, N), _mm256_slli_epi32(x, 32 - N));
    }

    __attribute__((target("avx2"))) inline void g_avx2(
      __m256i s[16],
      std::size_t a,
      std::size_t b,
      std::size_t c,
      std::size_t d,
      __m256i mx,
      __m256i my,
      __m256i shuf16,
      __m256i shuf8
    ) {
      s[a] = _mm256_add_epi32(_mm256_add_epi32(s[a], s[b]), mx);
      s[d] = _mm256_shuffle_epi8(_mm256_xor_si256(s[d], s[a]), shuf16);
      s[c] = _mm256_add_epi32(s[c], s[d]);
      s[b] = rotr32_avx2<12>(_mm256_xor_si256(s[b], s[c]));
      s[a] = _mm256_add_epi32(_mm256_add_epi32(s[a], s[b]), my);
      s[d] = _mm256_shuffle_epi8(_mm256_xor_si256(s[d], s[a]), shuf8);
      s[c] = _mm256_add_epi32(s[c], s[d]);
      s[b] = rotr32_avx2<7>(_mm256_xor_si256(s[b], s[c]));
    }

    __attribute__((target("avx2"))) inline __m256i load_pair_avx2(const std::uint8_t *lo_p, const std::uint8_t *hi_p) {
      const __m128i lo = _mm_loadu_si128(reinterpret_cast<const __m128i *>(lo_p));
      const __m128i hi = _mm_loadu_si128(reinterpret_cast<const __m128i *>(hi_p));
      return _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
    }

    /**
     * @brief Compress 8 contiguous 1024-byte BLAKE3 chunks in parallel across 8 AVX2 lanes.
     */
    __attribute__((target("avx2"))) void blake3_compress_8x_avx2(
      const std::uint8_t *input,
      std::uint64_t counter_base,
      std::array<std::array<std::uint32_t, 8>, 8> &out_cvs
    ) {
      __m256i cv[8];
      for (std::size_t i = 0; i < 8; ++i) {
        cv[i] = _mm256_set1_epi32(static_cast<int>(BLAKE3_IV[i]));
      }

      alignas(32) std::uint32_t clo[8];
      alignas(32) std::uint32_t chi[8];
      for (std::size_t k = 0; k < 8; ++k) {
        const std::uint64_t c = counter_base + k;
        clo[k] = static_cast<std::uint32_t>(c);
        chi[k] = static_cast<std::uint32_t>(c >> 32);
      }
      const __m256i s12_init = _mm256_load_si256(reinterpret_cast<const __m256i *>(clo));
      const __m256i s13_init = _mm256_load_si256(reinterpret_cast<const __m256i *>(chi));
      const __m256i s14_init = _mm256_set1_epi32(static_cast<int>(BLAKE3_BLOCK_LEN));
      const __m256i iv0 = _mm256_set1_epi32(static_cast<int>(BLAKE3_IV[0]));
      const __m256i iv1 = _mm256_set1_epi32(static_cast<int>(BLAKE3_IV[1]));
      const __m256i iv2 = _mm256_set1_epi32(static_cast<int>(BLAKE3_IV[2]));
      const __m256i iv3 = _mm256_set1_epi32(static_cast<int>(BLAKE3_IV[3]));
      const __m256i shuf16 = _mm256_set_epi8(
        13,
        12,
        15,
        14,
        9,
        8,
        11,
        10,
        5,
        4,
        7,
        6,
        1,
        0,
        3,
        2,
        13,
        12,
        15,
        14,
        9,
        8,
        11,
        10,
        5,
        4,
        7,
        6,
        1,
        0,
        3,
        2
      );
      const __m256i shuf8 = _mm256_set_epi8(
        12,
        15,
        14,
        13,
        8,
        11,
        10,
        9,
        4,
        7,
        6,
        5,
        0,
        3,
        2,
        1,
        12,
        15,
        14,
        13,
        8,
        11,
        10,
        9,
        4,
        7,
        6,
        5,
        0,
        3,
        2,
        1
      );

      for (std::size_t blk = 0; blk < 16; ++blk) {
        __m256i m[16];
        const std::size_t blk_off = blk * BLAKE3_BLOCK_LEN;
        const std::uint8_t *b0 = input + 0 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b1 = input + 1 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b2 = input + 2 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b3 = input + 3 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b4 = input + 4 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b5 = input + 5 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b6 = input + 6 * BLAKE3_CHUNK_LEN + blk_off;
        const std::uint8_t *b7 = input + 7 * BLAKE3_CHUNK_LEN + blk_off;

        for (std::size_t w = 0; w < 16; w += 4) {
          const std::size_t off = w * 4;
          const __m256i r0 = load_pair_avx2(b0 + off, b4 + off);
          const __m256i r1 = load_pair_avx2(b1 + off, b5 + off);
          const __m256i r2 = load_pair_avx2(b2 + off, b6 + off);
          const __m256i r3 = load_pair_avx2(b3 + off, b7 + off);
          const __m256i t0 = _mm256_unpacklo_epi32(r0, r1);
          const __m256i t1 = _mm256_unpackhi_epi32(r0, r1);
          const __m256i t2 = _mm256_unpacklo_epi32(r2, r3);
          const __m256i t3 = _mm256_unpackhi_epi32(r2, r3);
          m[w + 0] = _mm256_unpacklo_epi64(t0, t2);
          m[w + 1] = _mm256_unpackhi_epi64(t0, t2);
          m[w + 2] = _mm256_unpacklo_epi64(t1, t3);
          m[w + 3] = _mm256_unpackhi_epi64(t1, t3);
        }

        const std::uint32_t flags = (blk == 0 ? CHUNK_START : 0u) | (blk == 15 ? CHUNK_END : 0u);
        __m256i s[16] {
          cv[0],
          cv[1],
          cv[2],
          cv[3],
          cv[4],
          cv[5],
          cv[6],
          cv[7],
          iv0,
          iv1,
          iv2,
          iv3,
          s12_init,
          s13_init,
          s14_init,
          _mm256_set1_epi32(static_cast<int>(flags)),
        };

        for (int r = 0; r < 7; ++r) {
          g_avx2(s, 0, 4, 8, 12, m[0], m[1], shuf16, shuf8);
          g_avx2(s, 1, 5, 9, 13, m[2], m[3], shuf16, shuf8);
          g_avx2(s, 2, 6, 10, 14, m[4], m[5], shuf16, shuf8);
          g_avx2(s, 3, 7, 11, 15, m[6], m[7], shuf16, shuf8);
          g_avx2(s, 0, 5, 10, 15, m[8], m[9], shuf16, shuf8);
          g_avx2(s, 1, 6, 11, 12, m[10], m[11], shuf16, shuf8);
          g_avx2(s, 2, 7, 8, 13, m[12], m[13], shuf16, shuf8);
          g_avx2(s, 3, 4, 9, 14, m[14], m[15], shuf16, shuf8);
          if (r < 6) {
            __m256i perm[16];
            for (std::size_t i = 0; i < 16; ++i) {
              perm[i] = m[MSG_PERMUTATION[i]];
            }
            for (std::size_t i = 0; i < 16; ++i) {
              m[i] = perm[i];
            }
          }
        }

        for (std::size_t i = 0; i < 8; ++i) {
          cv[i] = _mm256_xor_si256(s[i], s[i + 8]);
        }
      }

      alignas(32) std::uint32_t tmp[8][8];
      for (std::size_t i = 0; i < 8; ++i) {
        _mm256_store_si256(reinterpret_cast<__m256i *>(tmp[i]), cv[i]);
      }
      for (std::size_t k = 0; k < 8; ++k) {
        for (std::size_t i = 0; i < 8; ++i) {
          out_cvs[k][i] = tmp[i][k];
        }
      }
    }
#endif

#ifdef SDS_HAVE_X86_AVX512
    bool cpu_has_avx512() {
      static const bool supported = []() {
        if (__get_cpuid_max(0, nullptr) < 7) {
          return false;
        }
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
          return false;
        }
        if ((ecx & (1u << 27)) == 0 || (ecx & (1u << 28)) == 0) {
          return false;
        }
        // Check XMM(1), YMM(2), opmask(5), ZMM_Hi256(6), Hi16_ZMM(7) -> 0xE6.
        if ((read_xcr0_xsave() & 0xE6u) != 0xE6u) {
          return false;
        }
        if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
          return false;
        }
        constexpr unsigned int kAvx512Mask = (1u << 16) | (1u << 30) | (1u << 31);  // AVX512F + BW + VL
        return (ebx & kAvx512Mask) == kAvx512Mask;
      }();
      return supported;
    }

    __attribute__((target("avx512f,avx512bw,avx512vl"))) inline void g_avx512(
      __m512i s[16],
      std::size_t a,
      std::size_t b,
      std::size_t c,
      std::size_t d,
      __m512i mx,
      __m512i my
    ) {
      s[a] = _mm512_add_epi32(_mm512_add_epi32(s[a], s[b]), mx);
      s[d] = _mm512_ror_epi32(_mm512_xor_si512(s[d], s[a]), 16);
      s[c] = _mm512_add_epi32(s[c], s[d]);
      s[b] = _mm512_ror_epi32(_mm512_xor_si512(s[b], s[c]), 12);
      s[a] = _mm512_add_epi32(_mm512_add_epi32(s[a], s[b]), my);
      s[d] = _mm512_ror_epi32(_mm512_xor_si512(s[d], s[a]), 8);
      s[c] = _mm512_add_epi32(s[c], s[d]);
      s[b] = _mm512_ror_epi32(_mm512_xor_si512(s[b], s[c]), 7);
    }

    __attribute__((target("avx512f,avx512bw,avx512vl"))) inline __m512i load_quad_avx512(
      const std::uint8_t *p0,
      const std::uint8_t *p1,
      const std::uint8_t *p2,
      const std::uint8_t *p3
    ) {
      __m512i v = _mm512_castsi128_si512(_mm_loadu_si128(reinterpret_cast<const __m128i *>(p0)));
      v = _mm512_inserti32x4(v, _mm_loadu_si128(reinterpret_cast<const __m128i *>(p1)), 1);
      v = _mm512_inserti32x4(v, _mm_loadu_si128(reinterpret_cast<const __m128i *>(p2)), 2);
      v = _mm512_inserti32x4(v, _mm_loadu_si128(reinterpret_cast<const __m128i *>(p3)), 3);
      return v;
    }

    /**
     * @brief Compress 16 contiguous 1024-byte BLAKE3 chunks in parallel across 16 AVX-512 lanes.
     */
    __attribute__((target("avx512f,avx512bw,avx512vl"))) void blake3_compress_16x_avx512(
      const std::uint8_t *input,
      std::uint64_t counter_base,
      std::array<std::array<std::uint32_t, 8>, 16> &out_cvs
    ) {
      __m512i cv[8];
      for (std::size_t i = 0; i < 8; ++i) {
        cv[i] = _mm512_set1_epi32(static_cast<int>(BLAKE3_IV[i]));
      }

      alignas(64) std::uint32_t clo[16];
      alignas(64) std::uint32_t chi[16];
      for (std::size_t k = 0; k < 16; ++k) {
        const std::uint64_t c = counter_base + k;
        clo[k] = static_cast<std::uint32_t>(c);
        chi[k] = static_cast<std::uint32_t>(c >> 32);
      }
      const __m512i s12_init = _mm512_load_si512(clo);
      const __m512i s13_init = _mm512_load_si512(chi);
      const __m512i s14_init = _mm512_set1_epi32(static_cast<int>(BLAKE3_BLOCK_LEN));
      const __m512i iv0 = _mm512_set1_epi32(static_cast<int>(BLAKE3_IV[0]));
      const __m512i iv1 = _mm512_set1_epi32(static_cast<int>(BLAKE3_IV[1]));
      const __m512i iv2 = _mm512_set1_epi32(static_cast<int>(BLAKE3_IV[2]));
      const __m512i iv3 = _mm512_set1_epi32(static_cast<int>(BLAKE3_IV[3]));

      for (std::size_t blk = 0; blk < 16; ++blk) {
        __m512i m[16];
        const std::size_t blk_off = blk * BLAKE3_BLOCK_LEN;
        const std::uint8_t *b[16];
        for (std::size_t k = 0; k < 16; ++k) {
          b[k] = input + k * BLAKE3_CHUNK_LEN + blk_off;
        }

        for (std::size_t w = 0; w < 16; w += 4) {
          const std::size_t off = w * 4;
          const __m512i r0 = load_quad_avx512(b[0] + off, b[4] + off, b[8] + off, b[12] + off);
          const __m512i r1 = load_quad_avx512(b[1] + off, b[5] + off, b[9] + off, b[13] + off);
          const __m512i r2 = load_quad_avx512(b[2] + off, b[6] + off, b[10] + off, b[14] + off);
          const __m512i r3 = load_quad_avx512(b[3] + off, b[7] + off, b[11] + off, b[15] + off);
          const __m512i t0 = _mm512_unpacklo_epi32(r0, r1);
          const __m512i t1 = _mm512_unpackhi_epi32(r0, r1);
          const __m512i t2 = _mm512_unpacklo_epi32(r2, r3);
          const __m512i t3 = _mm512_unpackhi_epi32(r2, r3);
          m[w + 0] = _mm512_unpacklo_epi64(t0, t2);
          m[w + 1] = _mm512_unpackhi_epi64(t0, t2);
          m[w + 2] = _mm512_unpacklo_epi64(t1, t3);
          m[w + 3] = _mm512_unpackhi_epi64(t1, t3);
        }

        const std::uint32_t flags = (blk == 0 ? CHUNK_START : 0u) | (blk == 15 ? CHUNK_END : 0u);
        __m512i s[16] {
          cv[0],
          cv[1],
          cv[2],
          cv[3],
          cv[4],
          cv[5],
          cv[6],
          cv[7],
          iv0,
          iv1,
          iv2,
          iv3,
          s12_init,
          s13_init,
          s14_init,
          _mm512_set1_epi32(static_cast<int>(flags)),
        };

        for (int r = 0; r < 7; ++r) {
          g_avx512(s, 0, 4, 8, 12, m[0], m[1]);
          g_avx512(s, 1, 5, 9, 13, m[2], m[3]);
          g_avx512(s, 2, 6, 10, 14, m[4], m[5]);
          g_avx512(s, 3, 7, 11, 15, m[6], m[7]);
          g_avx512(s, 0, 5, 10, 15, m[8], m[9]);
          g_avx512(s, 1, 6, 11, 12, m[10], m[11]);
          g_avx512(s, 2, 7, 8, 13, m[12], m[13]);
          g_avx512(s, 3, 4, 9, 14, m[14], m[15]);
          if (r < 6) {
            __m512i perm[16];
            for (std::size_t i = 0; i < 16; ++i) {
              perm[i] = m[MSG_PERMUTATION[i]];
            }
            for (std::size_t i = 0; i < 16; ++i) {
              m[i] = perm[i];
            }
          }
        }

        for (std::size_t i = 0; i < 8; ++i) {
          cv[i] = _mm512_xor_si512(s[i], s[i + 8]);
        }
      }

      alignas(64) std::uint32_t tmp[8][16];
      for (std::size_t i = 0; i < 8; ++i) {
        _mm512_store_si512(tmp[i], cv[i]);
      }
      for (std::size_t k = 0; k < 16; ++k) {
        for (std::size_t i = 0; i < 8; ++i) {
          out_cvs[k][i] = tmp[i][k];
        }
      }
    }
#endif

    struct blake3_output_t {
      std::array<std::uint32_t, 8> input_cv {};
      std::array<std::uint8_t, BLAKE3_BLOCK_LEN> block {};
      std::uint8_t block_len = 0;
      std::uint64_t counter = 0;
      std::uint32_t flags = 0;
      bool has_precomputed_cv = false;

      std::array<std::uint32_t, 8> chaining_value() const {
        if (has_precomputed_cv) {
          return input_cv;
        }
        const auto out = blake3_compress(input_cv, block.data(), block_len, counter, flags);
        std::array<std::uint32_t, 8> cv {};
        std::copy_n(out.begin(), 8, cv.begin());
        return cv;
      }

      std::array<std::uint8_t, 32> root_hash() const {
        const auto out = blake3_compress(input_cv, block.data(), block_len, counter, flags | ROOT);
        std::array<std::uint8_t, 32> digest {};
        for (std::size_t i = 0; i < 8; ++i) {
          write_u32_le(digest.data() + i * 4, out[i]);
        }
        return digest;
      }
    };

    struct blake3_chunk_state_t {
      std::array<std::uint32_t, 8> cv = BLAKE3_IV;
      std::uint64_t chunk_counter = 0;
      std::array<std::uint8_t, BLAKE3_BLOCK_LEN> block {};
      std::uint8_t block_len = 0;
      std::uint8_t blocks_compressed = 0;
      bool has_precomputed_cv = false;

      void reset(std::uint64_t counter) {
        cv = BLAKE3_IV;
        chunk_counter = counter;
        block.fill(0);
        block_len = 0;
        blocks_compressed = 0;
        has_precomputed_cv = false;
      }

      void set_completed(std::uint64_t counter, const std::array<std::uint32_t, 8> &completed_cv) {
        cv = completed_cv;
        chunk_counter = counter;
        block.fill(0);
        block_len = BLAKE3_BLOCK_LEN;
        blocks_compressed = 15;
        has_precomputed_cv = true;
      }

      std::size_t len() const {
        return static_cast<std::size_t>(blocks_compressed) * BLAKE3_BLOCK_LEN + block_len;
      }

      std::uint32_t start_flag() const {
        return blocks_compressed == 0 ? CHUNK_START : 0u;
      }

      void update(const std::uint8_t *input, std::size_t input_len) {
        while (input_len > 0) {
          if (block_len == BLAKE3_BLOCK_LEN) {
            const auto out = blake3_compress(cv, block.data(), BLAKE3_BLOCK_LEN, chunk_counter, start_flag());
            std::copy_n(out.begin(), 8, cv.begin());
            blocks_compressed++;
            block.fill(0);
            block_len = 0;
          }
          const std::size_t want = BLAKE3_BLOCK_LEN - block_len;
          const std::size_t take = std::min(want, input_len);
          std::memcpy(block.data() + block_len, input, take);
          block_len = static_cast<std::uint8_t>(block_len + take);
          input += take;
          input_len -= take;
        }
      }

      blake3_output_t output() const {
        blake3_output_t out;
        out.input_cv = cv;
        out.block = block;
        out.block_len = block_len;
        out.counter = chunk_counter;
        out.flags = start_flag() | CHUNK_END;
        out.has_precomputed_cv = has_precomputed_cv;
        return out;
      }
    };

    blake3_output_t make_parent_output(
      const std::array<std::uint32_t, 8> &left_cv,
      const std::array<std::uint32_t, 8> &right_cv
    ) {
      blake3_output_t out;
      out.input_cv = BLAKE3_IV;
      for (std::size_t i = 0; i < 8; ++i) {
        write_u32_le(out.block.data() + i * 4, left_cv[i]);
        write_u32_le(out.block.data() + 32 + i * 4, right_cv[i]);
      }
      out.block_len = BLAKE3_BLOCK_LEN;
      out.counter = 0;
      out.flags = PARENT;
      return out;
    }

    class blake3_hasher_t {
    public:
      void update(const std::uint8_t *input, std::size_t input_len) {
#ifdef SDS_HAVE_X86_AVX512
        const bool use_avx512 = cpu_has_avx512();
#endif
#ifdef SDS_HAVE_X86_AVX2
        const bool use_avx2 = cpu_has_avx2();
#endif
        while (input_len > 0) {
          if (chunk_state_.len() == BLAKE3_CHUNK_LEN) {
            const auto chunk_cv = chunk_state_.output().chaining_value();
            const std::uint64_t total_chunks = chunk_state_.chunk_counter + 1;
            add_chunk_cv(chunk_cv, total_chunks);
            chunk_state_.reset(total_chunks);
          }

#ifdef SDS_HAVE_NEON
          if (chunk_state_.len() == 0 && input_len >= 4u * BLAKE3_CHUNK_LEN) {
            std::array<std::array<std::uint32_t, 8>, 4> cvs {};
            const std::uint64_t base_counter = chunk_state_.chunk_counter;
            blake3_compress_4x_neon(input, base_counter, cvs);
            commit_simd_batch(cvs, base_counter, input_len > 4u * BLAKE3_CHUNK_LEN);
            input += 4u * BLAKE3_CHUNK_LEN;
            input_len -= 4u * BLAKE3_CHUNK_LEN;
            continue;
          }
#else
  #ifdef SDS_HAVE_X86_AVX512
          if (use_avx512 && chunk_state_.len() == 0 && input_len >= 16u * BLAKE3_CHUNK_LEN) {
            std::array<std::array<std::uint32_t, 8>, 16> cvs {};
            const std::uint64_t base_counter = chunk_state_.chunk_counter;
            blake3_compress_16x_avx512(input, base_counter, cvs);
            commit_simd_batch(cvs, base_counter, input_len > 16u * BLAKE3_CHUNK_LEN);
            input += 16u * BLAKE3_CHUNK_LEN;
            input_len -= 16u * BLAKE3_CHUNK_LEN;
            continue;
          }
  #endif
  #ifdef SDS_HAVE_X86_AVX2
          if (use_avx2 && chunk_state_.len() == 0 && input_len >= 8u * BLAKE3_CHUNK_LEN) {
            std::array<std::array<std::uint32_t, 8>, 8> cvs {};
            const std::uint64_t base_counter = chunk_state_.chunk_counter;
            blake3_compress_8x_avx2(input, base_counter, cvs);
            commit_simd_batch(cvs, base_counter, input_len > 8u * BLAKE3_CHUNK_LEN);
            input += 8u * BLAKE3_CHUNK_LEN;
            input_len -= 8u * BLAKE3_CHUNK_LEN;
            continue;
          }
  #endif
#endif

          const std::size_t want = BLAKE3_CHUNK_LEN - chunk_state_.len();
          const std::size_t take = std::min(want, input_len);
          chunk_state_.update(input, take);
          input += take;
          input_len -= take;
        }
      }

      std::array<std::uint8_t, 32> finalize() const {
        blake3_output_t out = chunk_state_.output();
        std::size_t parent_idx = cv_stack_len_;
        while (parent_idx > 0) {
          --parent_idx;
          out = make_parent_output(cv_stack_[parent_idx], out.chaining_value());
        }
        return out.root_hash();
      }

    private:
      template<std::size_t N>
      void commit_simd_batch(
        const std::array<std::array<std::uint32_t, 8>, N> &cvs,
        std::uint64_t base_counter,
        bool more_bytes_follow
      ) {
        if (more_bytes_follow) {
          for (std::size_t k = 0; k < N; ++k) {
            add_chunk_cv(cvs[k], base_counter + k + 1);
          }
          chunk_state_.reset(base_counter + N);
        } else {
          for (std::size_t k = 0; k + 1 < N; ++k) {
            add_chunk_cv(cvs[k], base_counter + k + 1);
          }
          chunk_state_.set_completed(base_counter + N - 1, cvs[N - 1]);
        }
      }

      void add_chunk_cv(std::array<std::uint32_t, 8> new_cv, std::uint64_t total_chunks) {
        while ((total_chunks & 1u) == 0) {
          --cv_stack_len_;
          new_cv = make_parent_output(cv_stack_[cv_stack_len_], new_cv).chaining_value();
          total_chunks >>= 1;
        }
        cv_stack_[cv_stack_len_++] = new_cv;
      }

      blake3_chunk_state_t chunk_state_;
      std::array<std::array<std::uint32_t, 8>, 54> cv_stack_ {};
      std::size_t cv_stack_len_ = 0;
    };
  }  // namespace

  std::uint32_t crc32c_update(std::uint32_t crc, const std::uint8_t *data, std::size_t len) {
    if (!data || len == 0) {
      return crc;
    }
#ifdef SDS_HAVE_ARM_CRC32
    return crc32c_arm_hw(crc, data, len);
#elif defined(SDS_HAVE_X86_CRC32)
    if (cpu_has_sse42()) {
      return crc32c_x86_hw(crc, data, len);
    }
    return crc32c_sw(crc, data, len);
#else
    return crc32c_sw(crc, data, len);
#endif
  }

  std::uint32_t crc32c_combine(std::uint32_t crc1, std::uint32_t crc2, std::uint64_t len2) {
    if (len2 == 0) {
      return crc1;
    }

    std::array<std::uint32_t, 32> odd {};
    std::array<std::uint32_t, 32> even {};

    odd[0] = CRC32C_POLY;
    std::uint32_t row = 1;
    for (std::size_t n = 1; n < 32; ++n) {
      odd[n] = row;
      row <<= 1;
    }

    gf2_matrix_square(even, odd);
    gf2_matrix_square(odd, even);

    do {
      gf2_matrix_square(even, odd);
      if (len2 & 1ULL) {
        crc1 = gf2_matrix_times(even, crc1);
      }
      len2 >>= 1;
      if (len2 == 0) {
        break;
      }
      gf2_matrix_square(odd, even);
      if (len2 & 1ULL) {
        crc1 = gf2_matrix_times(odd, crc1);
      }
      len2 >>= 1;
    } while (len2 != 0);

    return crc1 ^ crc2;
  }

  std::uint32_t crc32c_combine_rows(const std::uint32_t *row_crcs, std::size_t row_count, std::uint64_t row_len_bytes) {
    if (!row_crcs || row_count == 0) {
      return 0;
    }
    if (row_count == 1) {
      return row_crcs[0];
    }
    const gf2_combiner_t comb(row_len_bytes);
    std::uint32_t combined = row_crcs[0];
    for (std::size_t i = 1; i < row_count; ++i) {
      combined = comb.apply(combined) ^ row_crcs[i];
    }
    return combined;
  }

  std::uint32_t crc32c_combine_row_segments(const std::uint32_t *seg_crcs, int width, int height, int seg_width) {
    if (!seg_crcs || width <= 0 || height <= 0 || seg_width <= 0) {
      return 0;
    }
    const int segs_x = (width + seg_width - 1) / seg_width;
    const int rem = width % seg_width;
    const int last_seg_w = (rem == 0) ? seg_width : rem;
    const gf2_combiner_t full_comb(static_cast<std::uint64_t>(seg_width) * 3ULL);
    const gf2_combiner_t last_comb(static_cast<std::uint64_t>(last_seg_w) * 3ULL);

    std::uint32_t combined = seg_crcs[0];
    for (int y = 0; y < height; ++y) {
      const std::size_t row_base = static_cast<std::size_t>(y) * static_cast<std::size_t>(segs_x);
      const int s_start = (y == 0) ? 1 : 0;
      for (int s = s_start; s < segs_x; ++s) {
        const gf2_combiner_t &comb = (s + 1 < segs_x) ? full_comb : last_comb;
        combined = comb.apply(combined) ^ seg_crcs[row_base + static_cast<std::size_t>(s)];
      }
    }
    return combined;
  }

  std::uint32_t crc32c_rgb24_from_bgra_row(const std::uint8_t *bgra, int width) {
    if (!bgra || width <= 0) {
      return 0;
    }
    std::uint8_t stack_buf[4096 * 3];
    std::vector<std::uint8_t> heap_buf;
    const std::size_t rgb_len = static_cast<std::size_t>(width) * 3u;
    std::uint8_t *dst = stack_buf;
    if (rgb_len > sizeof(stack_buf)) {
      heap_buf.resize(rgb_len);
      dst = heap_buf.data();
    }

    int x = 0;
    for (; x + 4 <= width; x += 4) {
      const std::uint8_t *s = bgra + static_cast<std::size_t>(x) * 4u;
      std::uint8_t *d = dst + static_cast<std::size_t>(x) * 3u;
      d[0] = s[2];
      d[1] = s[1];
      d[2] = s[0];
      d[3] = s[6];
      d[4] = s[5];
      d[5] = s[4];
      d[6] = s[10];
      d[7] = s[9];
      d[8] = s[8];
      d[9] = s[14];
      d[10] = s[13];
      d[11] = s[12];
    }
    for (; x < width; ++x) {
      const std::uint8_t *s = bgra + static_cast<std::size_t>(x) * 4u;
      std::uint8_t *d = dst + static_cast<std::size_t>(x) * 3u;
      d[0] = s[2];
      d[1] = s[1];
      d[2] = s[0];
    }
    return crc32c_update(0, dst, rgb_len);
  }

  std::uint32_t crc32c_rgb24_from_bgra(const std::uint8_t *bgra, int stride, int width, int height) {
    if (!bgra || width <= 0 || height <= 0 || stride < width * 4) {
      return 0;
    }
    std::uint8_t stack_buf[4096 * 3];
    std::vector<std::uint8_t> heap_buf;
    const std::size_t rgb_len = static_cast<std::size_t>(width) * 3u;
    std::uint8_t *dst = stack_buf;
    if (rgb_len > sizeof(stack_buf)) {
      heap_buf.resize(rgb_len);
      dst = heap_buf.data();
    }

    std::uint32_t crc = 0;
    for (int y = 0; y < height; ++y) {
      const std::uint8_t *row = bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride);
      int x = 0;
      for (; x + 4 <= width; x += 4) {
        const std::uint8_t *s = row + static_cast<std::size_t>(x) * 4u;
        std::uint8_t *d = dst + static_cast<std::size_t>(x) * 3u;
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
        d[3] = s[6];
        d[4] = s[5];
        d[5] = s[4];
        d[6] = s[10];
        d[7] = s[9];
        d[8] = s[8];
        d[9] = s[14];
        d[10] = s[13];
        d[11] = s[12];
      }
      for (; x < width; ++x) {
        const std::uint8_t *s = row + static_cast<std::size_t>(x) * 4u;
        std::uint8_t *d = dst + static_cast<std::size_t>(x) * 3u;
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
      }
      crc = crc32c_update(crc, dst, rgb_len);
    }
    return crc;
  }

  std::array<std::uint8_t, 32> blake3_hash(const std::uint8_t *data, std::size_t len) {
    blake3_hasher_t hasher;
    if (data && len > 0) {
      hasher.update(data, len);
    }
    return hasher.finalize();
  }

  std::array<std::uint8_t, 32> blake3_rgb24_from_bgra(const std::uint8_t *bgra, int stride, int width, int height) {
    blake3_hasher_t hasher;
    if (!bgra || width <= 0 || height <= 0 || stride < width * 4) {
      return hasher.finalize();
    }
    std::uint8_t stack_buf[4096 * 3];
    std::vector<std::uint8_t> heap_buf;
    const std::size_t rgb_len = static_cast<std::size_t>(width) * 3u;
    std::uint8_t *dst = stack_buf;
    if (rgb_len > sizeof(stack_buf)) {
      heap_buf.resize(rgb_len);
      dst = heap_buf.data();
    }

    for (int y = 0; y < height; ++y) {
      const std::uint8_t *row = bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride);
      for (int x = 0; x < width; ++x) {
        const std::uint8_t *s = row + static_cast<std::size_t>(x) * 4u;
        std::uint8_t *d = dst + static_cast<std::size_t>(x) * 3u;
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
      }
      hasher.update(dst, rgb_len);
    }
    return hasher.finalize();
  }

  std::array<std::uint8_t, 32> compute_frame_hash_bgra(
    hash_algo_e algo,
    const std::uint8_t *bgra,
    int stride,
    int width,
    int height
  ) {
    std::array<std::uint8_t, 32> out {};
    if (algo == hash_algo_e::crc32c) {
      const std::uint32_t crc = crc32c_rgb24_from_bgra(bgra, stride, width, height);
      write_u32_le(out.data(), crc);
    } else if (algo == hash_algo_e::blake3) {
      out = blake3_rgb24_from_bgra(bgra, stride, width, height);
    }
    return out;
  }

}  // namespace sds::lossless
