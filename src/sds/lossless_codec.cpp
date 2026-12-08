/**
 * @file src/sds/lossless_codec.cpp
 * @brief Bit-exact SDLL v1 lossless desktop codec implementation.
 */

#include "lossless_codec.h"

#include <algorithm>
#include <cstring>

#if (defined(__aarch64__) || defined(_M_ARM64)) && (defined(__GNUC__) || defined(__clang__))
  #include <arm_neon.h>
  #define SDS_HAVE_NEON 1
#elif (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
  #include <cpuid.h>
  #include <immintrin.h>
  #define SDS_HAVE_X86_AVX2 1
  #define SDS_HAVE_X86_AVX512 1
#endif

namespace sds::lossless {
  namespace {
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
  #endif
#endif
    inline std::uint16_t read_u16_le(const std::uint8_t *p) {
      return static_cast<std::uint16_t>(p[0]) |
             (static_cast<std::uint16_t>(p[1]) << 8);
    }

    inline std::uint32_t read_u32_le(const std::uint8_t *p) {
      return static_cast<std::uint32_t>(p[0]) |
             (static_cast<std::uint32_t>(p[1]) << 8) |
             (static_cast<std::uint32_t>(p[2]) << 16) |
             (static_cast<std::uint32_t>(p[3]) << 24);
    }

    inline std::uint64_t read_u64_le(const std::uint8_t *p) {
      return static_cast<std::uint64_t>(read_u32_le(p)) |
             (static_cast<std::uint64_t>(read_u32_le(p + 4)) << 32);
    }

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

    inline void write_u64_le(std::uint8_t *p, std::uint64_t v) {
      write_u32_le(p, static_cast<std::uint32_t>(v & 0xFFFFFFFFu));
      write_u32_le(p + 4, static_cast<std::uint32_t>(v >> 32));
    }

    inline std::uint32_t pack_rgb24_u32(std::uint8_t r, std::uint8_t g, std::uint8_t b) {
      return static_cast<std::uint32_t>(r) |
             (static_cast<std::uint32_t>(g) << 8) |
             (static_cast<std::uint32_t>(b) << 16);
    }

    inline std::int32_t med_predict(std::int32_t a, std::int32_t b, std::int32_t c) {
      const std::int32_t mn = std::min(a, b);
      const std::int32_t mx = std::max(a, b);
      if (c >= mx) {
        return mn;
      }
      if (c <= mn) {
        return mx;
      }
      return a + b - c;
    }

    inline std::uint32_t zigzag_encode(std::int32_t v) {
      return (v >= 0) ? static_cast<std::uint32_t>(v * 2) : static_cast<std::uint32_t>((-v) * 2 - 1);
    }

    inline std::int32_t zigzag_decode(std::uint32_t u) {
      return (u & 1u) ? -static_cast<std::int32_t>((u >> 1) + 1u) : static_cast<std::int32_t>(u >> 1);
    }

    class bit_writer_t {
    public:
      explicit bit_writer_t(std::vector<std::uint8_t> &buf):
          buf_(buf) {}

      void write_bit(std::uint32_t bit) {
        acc_ = (acc_ << 1) | (bit & 1u);
        ++bits_;
        if (bits_ >= 8) {
          flush_bytes();
        }
      }

      void write_bits(std::uint32_t val, int count) {
        if (count <= 0) {
          return;
        }
        const std::uint64_t mask = (count == 32) ? 0xFFFFFFFFULL : ((1ULL << count) - 1ULL);
        acc_ = (acc_ << count) | (static_cast<std::uint64_t>(val) & mask);
        bits_ += count;
        if (bits_ >= 8) {
          flush_bytes();
        }
      }

      void write_zeros(int count) {
        if (count > 0) {
          write_bits(0u, count);
        }
      }

      void align() {
        flush_bytes();
        if (bits_ > 0) {
          buf_.push_back(static_cast<std::uint8_t>((acc_ << (8 - bits_)) & 0xFFu));
          acc_ = 0;
          bits_ = 0;
        }
      }

    private:
      void flush_bytes() {
        while (bits_ >= 8) {
          bits_ -= 8;
          buf_.push_back(static_cast<std::uint8_t>((acc_ >> bits_) & 0xFFu));
        }
        if (bits_ == 0) {
          acc_ = 0;
        } else {
          acc_ &= (1ULL << bits_) - 1ULL;
        }
      }

      std::vector<std::uint8_t> &buf_;
      std::uint64_t acc_ = 0;
      int bits_ = 0;
    };

    class bit_reader_t {
    public:
      bit_reader_t(const std::uint8_t *data, std::size_t len):
          data_(data),
          len_(len) {}

      bool read_bit(std::uint32_t &out_bit) {
        if (bit_pos_ >= len_ * 8u) {
          return false;
        }
        const std::size_t byte_idx = bit_pos_ >> 3;
        const int shift = 7 - static_cast<int>(bit_pos_ & 7u);
        out_bit = (data_[byte_idx] >> shift) & 1u;
        ++bit_pos_;
        return true;
      }

      bool read_bits(int count, std::uint32_t &out_val) {
        if (count == 0) {
          out_val = 0;
          return true;
        }
        if (bit_pos_ + static_cast<std::size_t>(count) > len_ * 8u) {
          return false;
        }
        std::uint32_t v = 0;
        for (int i = 0; i < count; ++i) {
          const std::size_t byte_idx = bit_pos_ >> 3;
          const int shift = 7 - static_cast<int>(bit_pos_ & 7u);
          v = (v << 1) | ((data_[byte_idx] >> shift) & 1u);
          ++bit_pos_;
        }
        out_val = v;
        return true;
      }

    private:
      const std::uint8_t *data_;
      std::size_t len_;
      std::size_t bit_pos_ = 0;
    };

    /**
     * @brief Scalar Rice row zero-check and optimal k (0..7) bit-cost search.
     */
    bool measure_rice_row_scalar(const std::uint16_t *row, int tile_w, int raw_bits, int &out_best_k) {
      bool all_zero = true;
      for (int x = 0; x < tile_w; ++x) {
        if (row[x] != 0) {
          all_zero = false;
          break;
        }
      }
      if (all_zero) {
        return true;
      }

      int best_k = 0;
      int best_bits = 1 << 29;
      for (int k = 0; k < 8; ++k) {
        int bits = 4;  // 1 flag bit + 3 k bits
        for (int x = 0; x < tile_w; ++x) {
          const std::uint32_t q = row[x] >> k;
          if (q < static_cast<std::uint32_t>(RICE_ESCAPE_Q)) {
            bits += static_cast<int>(q) + 1 + k;
          } else {
            bits += RICE_ESCAPE_Q + raw_bits;
          }
        }
        if (bits < best_bits) {
          best_bits = bits;
          best_k = k;
        }
      }
      out_best_k = best_k;
      return false;
    }

#ifdef SDS_HAVE_NEON
    template<int K>
    inline int measure_rice_k_neon(
      uint16x8_t v0,
      uint16x8_t v1,
      uint16x8_t v2,
      uint16x8_t v3,
      uint16x8_t v_esc_q,
      uint16x8_t v_esc_cost
    ) {
      const uint16x8_t v_add_k = vdupq_n_u16(static_cast<std::uint16_t>(1 + K));
      uint16x8_t q0, q1, q2, q3;
      if constexpr (K == 0) {
        q0 = v0;
        q1 = v1;
        q2 = v2;
        q3 = v3;
      } else {
        q0 = vshrq_n_u16(v0, K);
        q1 = vshrq_n_u16(v1, K);
        q2 = vshrq_n_u16(v2, K);
        q3 = vshrq_n_u16(v3, K);
      }
      const uint16x8_t c0 = vbslq_u16(vcltq_u16(q0, v_esc_q), vaddq_u16(q0, v_add_k), v_esc_cost);
      const uint16x8_t c1 = vbslq_u16(vcltq_u16(q1, v_esc_q), vaddq_u16(q1, v_add_k), v_esc_cost);
      const uint16x8_t c2 = vbslq_u16(vcltq_u16(q2, v_esc_q), vaddq_u16(q2, v_add_k), v_esc_cost);
      const uint16x8_t c3 = vbslq_u16(vcltq_u16(q3, v_esc_q), vaddq_u16(q3, v_add_k), v_esc_cost);
      const uint16x8_t sum = vaddq_u16(vaddq_u16(c0, c1), vaddq_u16(c2, c3));
      return 4 + static_cast<int>(vaddvq_u16(sum));
    }

    /**
     * @brief NEON-accelerated Rice row zero-check and k (0..7) bit-cost search.
     */
    bool measure_rice_row_neon(const std::uint16_t *row, int tile_w, int raw_bits, int &out_best_k) {
      if (tile_w != TILE_SIZE) {
        return measure_rice_row_scalar(row, tile_w, raw_bits, out_best_k);
      }
      const uint16x8_t v0 = vld1q_u16(row + 0);
      const uint16x8_t v1 = vld1q_u16(row + 8);
      const uint16x8_t v2 = vld1q_u16(row + 16);
      const uint16x8_t v3 = vld1q_u16(row + 24);
      const uint16x8_t any = vorrq_u16(vorrq_u16(v0, v1), vorrq_u16(v2, v3));
      if (vmaxvq_u16(any) == 0) {
        return true;
      }

      const uint16x8_t v_esc_q = vdupq_n_u16(static_cast<std::uint16_t>(RICE_ESCAPE_Q));
      const uint16x8_t v_esc_cost = vdupq_n_u16(static_cast<std::uint16_t>(RICE_ESCAPE_Q + raw_bits));
      const int costs[8] {
        measure_rice_k_neon<0>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
        measure_rice_k_neon<1>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
        measure_rice_k_neon<2>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
        measure_rice_k_neon<3>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
        measure_rice_k_neon<4>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
        measure_rice_k_neon<5>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
        measure_rice_k_neon<6>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
        measure_rice_k_neon<7>(v0, v1, v2, v3, v_esc_q, v_esc_cost),
      };
      int best_k = 0;
      int best_bits = costs[0];
      for (int k = 1; k < 8; ++k) {
        if (costs[k] < best_bits) {
          best_bits = costs[k];
          best_k = k;
        }
      }
      out_best_k = best_k;
      return false;
    }
#endif

#ifdef SDS_HAVE_X86_AVX2
    template<int K>
    __attribute__((target("avx2"))) inline int measure_rice_k_avx2(
      __m256i v0,
      __m256i v1,
      __m256i v_esc_m1,
      __m256i v_esc_cost,
      __m256i v_ones
    ) {
      const __m256i v_add_k = _mm256_set1_epi16(static_cast<short>(1 + K));
      __m256i q0, q1;
      if constexpr (K == 0) {
        q0 = v0;
        q1 = v1;
      } else {
        q0 = _mm256_srli_epi16(v0, K);
        q1 = _mm256_srli_epi16(v1, K);
      }
      const __m256i r0 = _mm256_cmpeq_epi16(_mm256_min_epu16(q0, v_esc_m1), q0);
      const __m256i r1 = _mm256_cmpeq_epi16(_mm256_min_epu16(q1, v_esc_m1), q1);
      const __m256i c0 = _mm256_blendv_epi8(v_esc_cost, _mm256_add_epi16(q0, v_add_k), r0);
      const __m256i c1 = _mm256_blendv_epi8(v_esc_cost, _mm256_add_epi16(q1, v_add_k), r1);
      const __m256i sum16 = _mm256_add_epi16(c0, c1);
      const __m256i sum32 = _mm256_madd_epi16(sum16, v_ones);
      const __m128i lo = _mm256_castsi256_si128(sum32);
      const __m128i hi = _mm256_extracti128_si256(sum32, 1);
      __m128i s = _mm_add_epi32(lo, hi);
      s = _mm_add_epi32(s, _mm_shuffle_epi32(s, _MM_SHUFFLE(1, 0, 3, 2)));
      s = _mm_add_epi32(s, _mm_shuffle_epi32(s, _MM_SHUFFLE(2, 3, 0, 1)));
      return 4 + _mm_cvtsi128_si32(s);
    }

    /**
     * @brief AVX2-accelerated Rice row zero-check and k (0..7) bit-cost search.
     */
    __attribute__((target("avx2"))) bool measure_rice_row_avx2(const std::uint16_t *row, int tile_w, int raw_bits, int &out_best_k) {
      if (tile_w != TILE_SIZE) {
        return measure_rice_row_scalar(row, tile_w, raw_bits, out_best_k);
      }
      const __m256i v0 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(row + 0));
      const __m256i v1 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(row + 16));
      const __m256i any = _mm256_or_si256(v0, v1);
      if (_mm256_testz_si256(any, any) != 0) {
        return true;
      }

      const __m256i v_esc_m1 = _mm256_set1_epi16(static_cast<short>(RICE_ESCAPE_Q - 1));
      const __m256i v_esc_cost = _mm256_set1_epi16(static_cast<short>(RICE_ESCAPE_Q + raw_bits));
      const __m256i v_ones = _mm256_set1_epi16(1);
      const int costs[8] {
        measure_rice_k_avx2<0>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx2<1>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx2<2>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx2<3>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx2<4>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx2<5>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx2<6>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx2<7>(v0, v1, v_esc_m1, v_esc_cost, v_ones),
      };
      int best_k = 0;
      int best_bits = costs[0];
      for (int k = 1; k < 8; ++k) {
        if (costs[k] < best_bits) {
          best_bits = costs[k];
          best_k = k;
        }
      }
      out_best_k = best_k;
      return false;
    }
#endif

#ifdef SDS_HAVE_X86_AVX512
    template<int K>
    __attribute__((target("avx512f,avx512bw,avx512vl"))) inline int measure_rice_k_avx512(
      __m512i v,
      __m512i v_esc_m1,
      __m512i v_esc_cost,
      __m512i v_ones
    ) {
      const __m512i q = (K == 0) ? v : _mm512_srli_epi16(v, K);
      const __mmask32 is_esc = _mm512_cmpgt_epi16_mask(q, v_esc_m1);
      const __m512i v_kp1 = _mm512_set1_epi16(static_cast<short>(K + 1));
      const __m512i cost16 = _mm512_mask_add_epi16(v_esc_cost, static_cast<__mmask32>(~is_esc), q, v_kp1);
      const __m512i psum = _mm512_madd_epi16(cost16, v_ones);
      const __m256i sum256 = _mm256_add_epi32(
        _mm512_castsi512_si256(psum),
        _mm512_extracti64x4_epi64(psum, 1)
      );
      __m128i s = _mm_add_epi32(_mm256_castsi256_si128(sum256), _mm256_extracti128_si256(sum256, 1));
      s = _mm_add_epi32(s, _mm_shuffle_epi32(s, _MM_SHUFFLE(1, 0, 3, 2)));
      s = _mm_add_epi32(s, _mm_shuffle_epi32(s, _MM_SHUFFLE(2, 3, 0, 1)));
      return 4 + _mm_cvtsi128_si32(s);
    }

    /**
     * @brief AVX-512-accelerated Rice row zero-check and k (0..7) bit-cost search.
     */
    __attribute__((target("avx512f,avx512bw,avx512vl"))) bool measure_rice_row_avx512(const std::uint16_t *row, int tile_w, int raw_bits, int &out_best_k) {
      if (tile_w != TILE_SIZE) {
        return measure_rice_row_scalar(row, tile_w, raw_bits, out_best_k);
      }
      const __m512i v = _mm512_loadu_si512(row);
      if (_mm512_cmpneq_epi16_mask(v, _mm512_setzero_si512()) == 0u) {
        return true;
      }

      const __m512i v_esc_m1 = _mm512_set1_epi16(static_cast<short>(RICE_ESCAPE_Q - 1));
      const __m512i v_esc_cost = _mm512_set1_epi16(static_cast<short>(RICE_ESCAPE_Q + raw_bits));
      const __m512i v_ones = _mm512_set1_epi16(1);
      const int costs[8] {
        measure_rice_k_avx512<0>(v, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx512<1>(v, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx512<2>(v, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx512<3>(v, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx512<4>(v, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx512<5>(v, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx512<6>(v, v_esc_m1, v_esc_cost, v_ones),
        measure_rice_k_avx512<7>(v, v_esc_m1, v_esc_cost, v_ones),
      };
      int best_k = 0;
      int best_bits = costs[0];
      for (int k = 1; k < 8; ++k) {
        if (costs[k] < best_bits) {
          best_bits = costs[k];
          best_k = k;
        }
      }
      out_best_k = best_k;
      return false;
    }
#endif

    void encode_rice_channel(
      const std::uint16_t *symbols,
      int tile_w,
      int tile_h,
      int raw_bits,
      std::vector<std::uint8_t> &out
    ) {
      out.clear();
      bit_writer_t bw(out);
#ifdef SDS_HAVE_X86_AVX512
      const bool use_avx512 = cpu_has_avx512();
#endif
#ifdef SDS_HAVE_X86_AVX2
      const bool use_avx2 = cpu_has_avx2();
#endif
      for (int y = 0; y < tile_h; ++y) {
        const std::uint16_t *row = symbols + y * tile_w;
        int best_k = 0;
#ifdef SDS_HAVE_NEON
        const bool all_zero = measure_rice_row_neon(row, tile_w, raw_bits, best_k);
#else
  #if defined(SDS_HAVE_X86_AVX512) && defined(SDS_HAVE_X86_AVX2)
        const bool all_zero = use_avx512 ? measure_rice_row_avx512(row, tile_w, raw_bits, best_k) : (use_avx2 ? measure_rice_row_avx2(row, tile_w, raw_bits, best_k) : measure_rice_row_scalar(row, tile_w, raw_bits, best_k));
  #elif defined(SDS_HAVE_X86_AVX2)
        const bool all_zero = use_avx2 ? measure_rice_row_avx2(row, tile_w, raw_bits, best_k) : measure_rice_row_scalar(row, tile_w, raw_bits, best_k);
  #else
        const bool all_zero = measure_rice_row_scalar(row, tile_w, raw_bits, best_k);
  #endif
#endif
        if (all_zero) {
          bw.write_bit(0);
          continue;
        }

        bw.write_bit(1);
        bw.write_bits(static_cast<std::uint32_t>(best_k), 3);
        const std::uint32_t rem_mask = (1u << best_k) - 1u;
        const std::uint32_t stop_bit = 1u << best_k;
        for (int x = 0; x < tile_w; ++x) {
          const std::uint32_t u = row[x];
          const std::uint32_t q = u >> best_k;
          if (q < static_cast<std::uint32_t>(RICE_ESCAPE_Q)) {
            bw.write_bits(stop_bit | (u & rem_mask), static_cast<int>(q) + 1 + best_k);
          } else {
            bw.write_bits(u, RICE_ESCAPE_Q + raw_bits);
          }
        }
      }
      bw.align();
    }

    bool decode_rice_channel(
      const std::uint8_t *data,
      std::size_t len,
      int tile_w,
      int tile_h,
      int raw_bits,
      std::uint16_t *out_symbols
    ) {
      bit_reader_t br(data, len);
      for (int y = 0; y < tile_h; ++y) {
        std::uint16_t *row = out_symbols + y * tile_w;
        std::uint32_t non_zero = 0;
        if (!br.read_bit(non_zero)) {
          return false;
        }
        if (non_zero == 0) {
          std::fill_n(row, tile_w, static_cast<std::uint16_t>(0));
          continue;
        }
        std::uint32_t k = 0;
        if (!br.read_bits(3, k)) {
          return false;
        }
        for (int x = 0; x < tile_w; ++x) {
          int q = 0;
          while (q < RICE_ESCAPE_Q) {
            std::uint32_t b = 0;
            if (!br.read_bit(b)) {
              return false;
            }
            if (b != 0) {
              break;
            }
            ++q;
          }
          if (q < RICE_ESCAPE_Q) {
            std::uint32_t rem = 0;
            if (!br.read_bits(static_cast<int>(k), rem)) {
              return false;
            }
            row[x] = static_cast<std::uint16_t>((static_cast<std::uint32_t>(q) << k) | rem);
          } else {
            std::uint32_t raw = 0;
            if (!br.read_bits(raw_bits, raw)) {
              return false;
            }
            row[x] = static_cast<std::uint16_t>(raw);
          }
        }
      }
      return true;
    }

    inline bool rows_equal_rgb24_scalar(const std::uint8_t *row_a, const std::uint8_t *row_b, int width) {
      for (int x = 0; x < width; ++x) {
        if (((read_u32_le(row_a + static_cast<std::size_t>(x) * 4u) ^ read_u32_le(row_b + static_cast<std::size_t>(x) * 4u)) & 0x00FFFFFFu) != 0) {
          return false;
        }
      }
      return true;
    }

#ifdef SDS_HAVE_NEON
    bool rows_equal_rgb24_neon(const std::uint8_t *row_a, const std::uint8_t *row_b, int width) {
      const uint32x4_t mask = vdupq_n_u32(0x00FFFFFFu);
      int x = 0;
      for (; x + 4 <= width; x += 4) {
        const uint32x4_t va = vandq_u32(
          vreinterpretq_u32_u8(vld1q_u8(row_a + static_cast<std::size_t>(x) * 4u)),
          mask
        );
        const uint32x4_t vb = vandq_u32(
          vreinterpretq_u32_u8(vld1q_u8(row_b + static_cast<std::size_t>(x) * 4u)),
          mask
        );
        const uint32x4_t eq = vceqq_u32(va, vb);
        if (vminvq_u32(eq) != 0xFFFFFFFFu) {
          return false;
        }
      }
      return rows_equal_rgb24_scalar(
        row_a + static_cast<std::size_t>(x) * 4u,
        row_b + static_cast<std::size_t>(x) * 4u,
        width - x
      );
    }
#endif

#ifdef SDS_HAVE_X86_AVX2
    __attribute__((target("avx2"))) bool rows_equal_rgb24_avx2(const std::uint8_t *row_a, const std::uint8_t *row_b, int width) {
      const __m256i mask = _mm256_set1_epi32(0x00FFFFFF);
      int x = 0;
      for (; x + 8 <= width; x += 8) {
        const __m256i va = _mm256_and_si256(
          _mm256_loadu_si256(reinterpret_cast<const __m256i *>(row_a + static_cast<std::size_t>(x) * 4u)),
          mask
        );
        const __m256i vb = _mm256_and_si256(
          _mm256_loadu_si256(reinterpret_cast<const __m256i *>(row_b + static_cast<std::size_t>(x) * 4u)),
          mask
        );
        const __m256i eq = _mm256_cmpeq_epi32(va, vb);
        if (_mm256_movemask_epi8(eq) != -1) {
          return false;
        }
      }
      return rows_equal_rgb24_scalar(
        row_a + static_cast<std::size_t>(x) * 4u,
        row_b + static_cast<std::size_t>(x) * 4u,
        width - x
      );
    }
#endif

#ifdef SDS_HAVE_X86_AVX512
    __attribute__((target("avx512f,avx512bw,avx512vl"))) bool rows_equal_rgb24_avx512(const std::uint8_t *row_a, const std::uint8_t *row_b, int width) {
      const __m512i mask = _mm512_set1_epi32(0x00FFFFFF);
      int x = 0;
      for (; x + 16 <= width; x += 16) {
        const __m512i va = _mm512_and_si512(
          _mm512_loadu_si512(row_a + static_cast<std::size_t>(x) * 4u),
          mask
        );
        const __m512i vb = _mm512_and_si512(
          _mm512_loadu_si512(row_b + static_cast<std::size_t>(x) * 4u),
          mask
        );
        if (_mm512_cmpneq_epi32_mask(va, vb) != 0) {
          return false;
        }
      }
      return rows_equal_rgb24_scalar(
        row_a + static_cast<std::size_t>(x) * 4u,
        row_b + static_cast<std::size_t>(x) * 4u,
        width - x
      );
    }
#endif

    /**
     * @brief Compare two BGRA pixel rows ignoring the alpha channel.
     */
    bool rows_equal_rgb24(const std::uint8_t *row_a, const std::uint8_t *row_b, int width) {
#ifdef SDS_HAVE_NEON
      return rows_equal_rgb24_neon(row_a, row_b, width);
#else
  #ifdef SDS_HAVE_X86_AVX512
      if (cpu_has_avx512()) {
        return rows_equal_rgb24_avx512(row_a, row_b, width);
      }
  #endif
  #ifdef SDS_HAVE_X86_AVX2
      if (cpu_has_avx2()) {
        return rows_equal_rgb24_avx2(row_a, row_b, width);
      }
  #endif
      return rows_equal_rgb24_scalar(row_a, row_b, width);
#endif
    }

    bool tiles_equal_rgb24(
      const std::uint8_t *a_bgra,
      int a_stride,
      const std::uint8_t *b_bgra,
      int b_stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h
    ) {
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
#ifdef SDS_HAVE_X86_AVX512
      const bool use_avx512 = cpu_has_avx512();
#endif
#ifdef SDS_HAVE_X86_AVX2
      const bool use_avx2 = cpu_has_avx2();
#endif
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *pa = a_bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(a_stride) + x_off;
        const std::uint8_t *pb = b_bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(b_stride) + x_off;
#ifdef SDS_HAVE_NEON
        if (!rows_equal_rgb24_neon(pa, pb, tile_w)) {
          return false;
        }
#else
  #if defined(SDS_HAVE_X86_AVX512) && defined(SDS_HAVE_X86_AVX2)
        const bool eq = use_avx512 ? rows_equal_rgb24_avx512(pa, pb, tile_w) : (use_avx2 ? rows_equal_rgb24_avx2(pa, pb, tile_w) : rows_equal_rgb24_scalar(pa, pb, tile_w));
  #elif defined(SDS_HAVE_X86_AVX2)
        const bool eq = use_avx2 ? rows_equal_rgb24_avx2(pa, pb, tile_w) : rows_equal_rgb24_scalar(pa, pb, tile_w);
  #else
        const bool eq = rows_equal_rgb24_scalar(pa, pb, tile_w);
  #endif
        if (!eq) {
          return false;
        }
#endif
      }
      return true;
    }

    inline std::uint64_t hash_bgra_row_rgb24_tail(
      std::uint64_t h,
      const std::uint8_t *row,
      int start_x,
      int width
    ) {
      for (int x = start_x; x < width; ++x) {
        const std::uint32_t px = read_u32_le(row + static_cast<std::size_t>(x) * 4u) & 0x00FFFFFFu;
        h ^= px;
        h *= 1099511628211ULL;
      }
      h ^= h >> 33;
      h *= 0xff51afd7ed558ccdULL;
      h ^= h >> 33;
      return h;
    }

#ifdef SDS_HAVE_NEON
    std::uint64_t hash_bgra_row_rgb24_neon(const std::uint8_t *row, int width) {
      const uint32x4_t mask = vdupq_n_u32(0x00FFFFFFu);
      const uint32x4_t mul0 = vdupq_n_u32(0x9E3779B1u);
      const uint32x4_t mul1 = vdupq_n_u32(0x85EBCA77u);
      const std::uint32_t iv0[4] {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au};
      const std::uint32_t iv1[4] {0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};
      uint32x4_t acc0 = vld1q_u32(iv0);
      uint32x4_t acc1 = vld1q_u32(iv1);

      int x = 0;
      for (; x + 8 <= width; x += 8) {
        const uint32x4_t p0 = vandq_u32(
          vreinterpretq_u32_u8(vld1q_u8(row + static_cast<std::size_t>(x) * 4u)),
          mask
        );
        const uint32x4_t p1 = vandq_u32(
          vreinterpretq_u32_u8(vld1q_u8(row + static_cast<std::size_t>(x + 4) * 4u)),
          mask
        );
        acc0 = vmulq_u32(veorq_u32(acc0, p0), mul0);
        acc1 = vmulq_u32(veorq_u32(acc1, p1), mul1);
      }

      const uint64x2_t a0 = vreinterpretq_u64_u32(acc0);
      const uint64x2_t a1 = vreinterpretq_u64_u32(acc1);
      const std::uint64_t h = vgetq_lane_u64(a0, 0) ^
                              (vgetq_lane_u64(a0, 1) * 0xbf58476d1ce4e5b9ULL) ^
                              (vgetq_lane_u64(a1, 0) * 0x94d049bb133111ebULL) ^
                              (vgetq_lane_u64(a1, 1) * 0xff51afd7ed558ccdULL);
      return hash_bgra_row_rgb24_tail(h, row, x, width);
    }
#endif

#ifdef SDS_HAVE_X86_AVX2
    __attribute__((target("avx2")))
    std::uint64_t hash_bgra_row_rgb24_avx2(const std::uint8_t *row, int width) {
      const __m256i mask = _mm256_set1_epi32(0x00FFFFFF);
      const __m256i mul = _mm256_set1_epi32(static_cast<int>(0x9E3779B1u));
      __m256i acc = _mm256_set_epi32(
        static_cast<int>(0x5BE0CD19u),
        static_cast<int>(0x1F83D9ABu),
        static_cast<int>(0x9B05688Cu),
        static_cast<int>(0x510E527Fu),
        static_cast<int>(0xA54FF53Au),
        static_cast<int>(0x3C6EF372u),
        static_cast<int>(0xBB67AE85u),
        static_cast<int>(0x6A09E667u)
      );

      int x = 0;
      for (; x + 8 <= width; x += 8) {
        const __m256i p = _mm256_and_si256(
          _mm256_loadu_si256(reinterpret_cast<const __m256i *>(row + static_cast<std::size_t>(x) * 4u)),
          mask
        );
        acc = _mm256_mullo_epi32(_mm256_xor_si256(acc, p), mul);
      }

      alignas(32) std::uint64_t lanes[4];
      _mm256_store_si256(reinterpret_cast<__m256i *>(lanes), acc);
      const std::uint64_t h = lanes[0] ^
                              (lanes[1] * 0xbf58476d1ce4e5b9ULL) ^
                              (lanes[2] * 0x94d049bb133111ebULL) ^
                              (lanes[3] * 0xff51afd7ed558ccdULL);
      return hash_bgra_row_rgb24_tail(h, row, x, width);
    }
#endif

    [[maybe_unused]] std::uint64_t hash_bgra_row_rgb24_scalar(const std::uint8_t *row, int width) {
      std::uint64_t h0 = 14695981039346656037ULL;
      std::uint64_t h1 = 14695981039346656037ULL ^ 0x9e3779b97f4a7c15ULL;
      std::uint64_t h2 = 14695981039346656037ULL ^ 0xc2b2ae3d27d4eb4fULL;
      std::uint64_t h3 = 14695981039346656037ULL ^ 0x165667b19e3779f9ULL;
      int x = 0;
      for (; x + 4 <= width; x += 4) {
        const std::uint8_t *p = row + static_cast<std::size_t>(x) * 4u;
        h0 = (h0 ^ (read_u32_le(p + 0) & 0x00FFFFFFu)) * 1099511628211ULL;
        h1 = (h1 ^ (read_u32_le(p + 4) & 0x00FFFFFFu)) * 1099511628211ULL;
        h2 = (h2 ^ (read_u32_le(p + 8) & 0x00FFFFFFu)) * 1099511628211ULL;
        h3 = (h3 ^ (read_u32_le(p + 12) & 0x00FFFFFFu)) * 1099511628211ULL;
      }
      const std::uint64_t h = h0 ^ (h1 * 0xbf58476d1ce4e5b9ULL) ^ (h2 * 0x94d049bb133111ebULL) ^ (h3 * 0xff51afd7ed558ccdULL);
      return hash_bgra_row_rgb24_tail(h, row, x, width);
    }

    std::uint64_t hash_bgra_row_rgb24(const std::uint8_t *row, int width) {
#ifdef SDS_HAVE_NEON
      return hash_bgra_row_rgb24_neon(row, width);
#elif defined(SDS_HAVE_X86_AVX2)
      if (cpu_has_avx2()) {
        return hash_bgra_row_rgb24_avx2(row, width);
      }
      return hash_bgra_row_rgb24_scalar(row, width);
#else
      return hash_bgra_row_rgb24_scalar(row, width);
#endif
    }

    bool rows_exact_equal_rgb24(const std::uint8_t *row_a, const std::uint8_t *row_b, int width) {
      return rows_equal_rgb24(row_a, row_b, width);
    }
  }  // namespace

  void write_frame_header(std::uint8_t out[HEADER_SIZE], const frame_header_t &h) {
    std::memset(out, 0, HEADER_SIZE);
    std::memcpy(out, SDLL_MAGIC.data(), 4);
    write_u16_le(out + 4, h.version);
    write_u16_le(out + 6, h.flags);
    write_u64_le(out + 8, h.frame_id);
    write_u64_le(out + 16, h.capture_ts_us);
    write_u16_le(out + 24, h.width);
    write_u16_le(out + 26, h.height);
    out[28] = h.tile_size;
    out[29] = static_cast<std::uint8_t>(h.hash_algo);
    out[30] = h.copy_rect_count;
    out[31] = 0;
    write_u32_le(out + 32, h.dirty_tile_count);
    write_u32_le(out + 36, h.payload_len);
    std::memcpy(out + 40, h.frame_hash.data(), 32);
  }

  bool parse_frame_header(const std::uint8_t *data, std::size_t len, frame_header_t &out) {
    if (!data || len < HEADER_SIZE) {
      return false;
    }
    if (std::memcmp(data, SDLL_MAGIC.data(), 4) != 0) {
      return false;
    }
    out.version = read_u16_le(data + 4);
    out.flags = read_u16_le(data + 6);
    out.frame_id = read_u64_le(data + 8);
    out.capture_ts_us = read_u64_le(data + 16);
    out.width = read_u16_le(data + 24);
    out.height = read_u16_le(data + 26);
    out.tile_size = data[28];
    const std::uint8_t algo = data[29];
    out.copy_rect_count = data[30];
    out.dirty_tile_count = read_u32_le(data + 32);
    out.payload_len = read_u32_le(data + 36);
    std::memcpy(out.frame_hash.data(), data + 40, 32);

    if (out.version != PROTOCOL_VERSION || out.width == 0 || out.width > MAX_FRAME_DIM || out.height == 0 || out.height > MAX_FRAME_DIM || out.tile_size != TILE_SIZE || algo > static_cast<std::uint8_t>(hash_algo_e::blake3) || out.copy_rect_count > MAX_COPY_RECTS || out.payload_len > MAX_PAYLOAD_BYTES) {
      return false;
    }
    out.hash_algo = static_cast<hash_algo_e>(algo);
    return true;
  }

  bool parse_frame_packet(const std::uint8_t *data, std::size_t len, parsed_frame_t &out) {
    out = parsed_frame_t {};
    if (!parse_frame_header(data, len, out.header)) {
      return false;
    }
    if (len != HEADER_SIZE + static_cast<std::size_t>(out.header.payload_len)) {
      return false;
    }

    const int tiles_x = (out.header.width + TILE_SIZE - 1) / TILE_SIZE;
    const int tiles_y = (out.header.height + TILE_SIZE - 1) / TILE_SIZE;
    const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);
    const std::size_t bitmap_bytes = (total_tiles + 7u) / 8u;
    const std::size_t copy_bytes = static_cast<std::size_t>(out.header.copy_rect_count) * COPY_RECT_WIRE_SIZE;

    if (out.header.dirty_tile_count > total_tiles || copy_bytes + bitmap_bytes > out.header.payload_len) {
      return false;
    }

    const std::uint8_t *p = data + HEADER_SIZE;
    out.copy_rects.resize(out.header.copy_rect_count);
    for (std::uint8_t i = 0; i < out.header.copy_rect_count; ++i) {
      copy_rect_t &r = out.copy_rects[i];
      r.src_x = read_u16_le(p + 0);
      r.src_y = read_u16_le(p + 2);
      r.dst_x = read_u16_le(p + 4);
      r.dst_y = read_u16_le(p + 6);
      r.w = read_u16_le(p + 8);
      r.h = read_u16_le(p + 10);
      if (!validate_copy_rect(r, out.header.width, out.header.height)) {
        return false;
      }
      p += COPY_RECT_WIRE_SIZE;
    }

    out.skip_bitmap = p;
    out.skip_bitmap_bytes = bitmap_bytes;
    p += bitmap_bytes;

    std::size_t dirty_bits = 0;
    for (std::size_t idx = 0; idx < total_tiles; ++idx) {
      if ((out.skip_bitmap[idx >> 3] >> (idx & 7u)) & 1u) {
        ++dirty_bits;
      }
    }
    if (dirty_bits != out.header.dirty_tile_count) {
      return false;
    }

    out.tiles_data = p;
    out.tiles_data_bytes = static_cast<std::size_t>((data + len) - p);
    return true;
  }

  bool build_dirty_tile_descs(
    const parsed_frame_t &parsed,
    const std::uint8_t *packet_base,
    std::vector<gpu_tile_desc_t> &out_descs
  ) {
    out_descs.clear();
    if (!packet_base || parsed.header.width == 0 || parsed.header.height == 0) {
      return false;
    }
    const int w = parsed.header.width;
    const int h = parsed.header.height;
    const int tiles_x = (w + TILE_SIZE - 1) / TILE_SIZE;
    const int tiles_y = (h + TILE_SIZE - 1) / TILE_SIZE;
    const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);

    out_descs.reserve(parsed.header.dirty_tile_count);
    std::size_t pos = 0;
    for (std::size_t idx = 0; idx < total_tiles; ++idx) {
      if (((parsed.skip_bitmap[idx >> 3] >> (idx & 7u)) & 1u) == 0u) {
        continue;
      }
      if (pos + TILE_HEADER_SIZE > parsed.tiles_data_bytes) {
        return false;
      }
      const std::uint8_t mode = parsed.tiles_data[pos];
      const std::uint16_t plen = read_u16_le(parsed.tiles_data + pos + 1);
      pos += TILE_HEADER_SIZE;
      if (plen == 0 || plen > MAX_TILE_PAYLOAD || pos + plen > parsed.tiles_data_bytes || mode < static_cast<std::uint8_t>(tile_mode_e::solid) || mode > static_cast<std::uint8_t>(tile_mode_e::raw_rgb24)) {
        return false;
      }
      const int tx = static_cast<int>(idx % static_cast<std::size_t>(tiles_x));
      const int ty = static_cast<int>(idx / static_cast<std::size_t>(tiles_x));
      const int tile_x = tx * TILE_SIZE;
      const int tile_y = ty * TILE_SIZE;

      gpu_tile_desc_t desc;
      desc.tile_x = static_cast<std::uint32_t>(tile_x);
      desc.tile_y = static_cast<std::uint32_t>(tile_y);
      desc.tile_w = static_cast<std::uint32_t>(std::min(TILE_SIZE, w - tile_x));
      desc.tile_h = static_cast<std::uint32_t>(std::min(TILE_SIZE, h - tile_y));
      desc.mode = static_cast<std::uint32_t>(mode);
      desc.payload_offset = static_cast<std::uint32_t>((parsed.tiles_data + pos) - packet_base);
      desc.payload_len = static_cast<std::uint32_t>(plen);
      out_descs.push_back(desc);
      pos += plen;
    }
    return out_descs.size() == parsed.header.dirty_tile_count && pos == parsed.tiles_data_bytes;
  }

  void serialize_control_msg(control_msg_e type, std::uint32_t arg, std::uint8_t out[CONTROL_MSG_SIZE]) {
    std::memcpy(out, SDLC_MAGIC.data(), 4);
    write_u16_le(out + 4, PROTOCOL_VERSION);
    write_u16_le(out + 6, static_cast<std::uint16_t>(type));
    write_u32_le(out + 8, arg);
  }

  bool parse_control_msg(const std::uint8_t *data, std::size_t len, control_msg_t &out) {
    if (!data || len != CONTROL_MSG_SIZE) {
      return false;
    }
    if (std::memcmp(data, SDLC_MAGIC.data(), 4) != 0) {
      return false;
    }
    const std::uint16_t ver = read_u16_le(data + 4);
    const std::uint16_t type = read_u16_le(data + 6);
    if (ver != PROTOCOL_VERSION || type < static_cast<std::uint16_t>(control_msg_e::request_keyframe) || type > static_cast<std::uint16_t>(control_msg_e::set_cursor_mode)) {
      return false;
    }
    out.type = static_cast<control_msg_e>(type);
    out.arg = read_u32_le(data + 8);
    return true;
  }

  bool serialize_cursor_packet(const cursor_packet_t &cursor, std::vector<std::uint8_t> &out) {
    if ((cursor.flags & ~(CURSOR_FLAG_VISIBLE | CURSOR_FLAG_SHAPE)) != 0u) {
      return false;
    }
    std::uint32_t shape_len = 0;
    if ((cursor.flags & CURSOR_FLAG_SHAPE) != 0u) {
      if (cursor.width == 0 || cursor.width > MAX_CURSOR_DIM || cursor.height == 0 || cursor.height > MAX_CURSOR_DIM || cursor.hot_x >= cursor.width || cursor.hot_y >= cursor.height) {
        return false;
      }
      shape_len = static_cast<std::uint32_t>(cursor.width) * static_cast<std::uint32_t>(cursor.height) * 4u;
      if (cursor.bgra.size() != shape_len) {
        return false;
      }
    } else {
      if (cursor.width > MAX_CURSOR_DIM || cursor.height > MAX_CURSOR_DIM || (cursor.width > 0 && cursor.hot_x >= cursor.width) || (cursor.height > 0 && cursor.hot_y >= cursor.height)) {
        return false;
      }
    }

    out.resize(CURSOR_HEADER_SIZE + shape_len);
    std::memcpy(out.data(), SDCU_MAGIC.data(), 4);
    write_u16_le(out.data() + 4, PROTOCOL_VERSION);
    write_u16_le(out.data() + 6, cursor.flags);
    write_u32_le(out.data() + 8, cursor.serial);
    write_u16_le(out.data() + 12, static_cast<std::uint16_t>(cursor.x));
    write_u16_le(out.data() + 14, static_cast<std::uint16_t>(cursor.y));
    write_u16_le(out.data() + 16, cursor.hot_x);
    write_u16_le(out.data() + 18, cursor.hot_y);
    write_u16_le(out.data() + 20, cursor.width);
    write_u16_le(out.data() + 22, cursor.height);
    write_u32_le(out.data() + 24, shape_len);
    if (shape_len > 0) {
      std::memcpy(out.data() + CURSOR_HEADER_SIZE, cursor.bgra.data(), shape_len);
    }
    return true;
  }

  bool parse_cursor_header(
    const std::uint8_t *data,
    std::size_t len,
    cursor_packet_t &out_meta,
    std::uint32_t &out_shape_len
  ) {
    out_meta = cursor_packet_t {};
    out_shape_len = 0;
    if (!data || len < CURSOR_HEADER_SIZE || std::memcmp(data, SDCU_MAGIC.data(), 4) != 0) {
      return false;
    }
    const std::uint16_t ver = read_u16_le(data + 4);
    if (ver != PROTOCOL_VERSION) {
      return false;
    }
    const std::uint16_t flags = read_u16_le(data + 6);
    if ((flags & ~(CURSOR_FLAG_VISIBLE | CURSOR_FLAG_SHAPE)) != 0u) {
      return false;
    }
    out_meta.flags = flags;
    out_meta.serial = read_u32_le(data + 8);
    out_meta.x = static_cast<std::int16_t>(read_u16_le(data + 12));
    out_meta.y = static_cast<std::int16_t>(read_u16_le(data + 14));
    out_meta.hot_x = read_u16_le(data + 16);
    out_meta.hot_y = read_u16_le(data + 18);
    out_meta.width = read_u16_le(data + 20);
    out_meta.height = read_u16_le(data + 22);
    const std::uint32_t shape_len = read_u32_le(data + 24);

    if ((flags & CURSOR_FLAG_SHAPE) != 0u) {
      if (out_meta.width == 0 || out_meta.width > MAX_CURSOR_DIM || out_meta.height == 0 || out_meta.height > MAX_CURSOR_DIM || out_meta.hot_x >= out_meta.width || out_meta.hot_y >= out_meta.height) {
        return false;
      }
      const std::uint32_t expected = static_cast<std::uint32_t>(out_meta.width) *
                                     static_cast<std::uint32_t>(out_meta.height) * 4u;
      if (shape_len != expected) {
        return false;
      }
    } else {
      if (shape_len != 0u || out_meta.width > MAX_CURSOR_DIM || out_meta.height > MAX_CURSOR_DIM || (out_meta.width > 0 && out_meta.hot_x >= out_meta.width) || (out_meta.height > 0 && out_meta.hot_y >= out_meta.height)) {
        return false;
      }
    }
    out_shape_len = shape_len;
    return true;
  }

  bool parse_cursor_packet(const std::uint8_t *data, std::size_t len, cursor_packet_t &out) {
    std::uint32_t shape_len = 0;
    if (!parse_cursor_header(data, len, out, shape_len)) {
      out = cursor_packet_t {};
      return false;
    }
    if (len != CURSOR_HEADER_SIZE + static_cast<std::size_t>(shape_len)) {
      out = cursor_packet_t {};
      return false;
    }
    if (shape_len > 0) {
      out.bgra.assign(data + CURSOR_HEADER_SIZE, data + CURSOR_HEADER_SIZE + shape_len);
    } else {
      out.bgra.clear();
    }
    return true;
  }

  bool validate_copy_rect(const copy_rect_t &r, int width, int height) {
    if (r.w == 0 || r.h == 0) {
      return false;
    }
    if (static_cast<int>(r.src_x) + static_cast<int>(r.w) > width || static_cast<int>(r.src_y) + static_cast<int>(r.h) > height || static_cast<int>(r.dst_x) + static_cast<int>(r.w) > width || static_cast<int>(r.dst_y) + static_cast<int>(r.h) > height) {
      return false;
    }
    return true;
  }

  bool validate_frame_analysis(const frame_analysis_t &a, int width, int height) {
    if (!a.valid || width <= 0 || height <= 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM || a.width != width || a.height != height) {
      return false;
    }
    const std::size_t tiles_x = static_cast<std::size_t>((width + TILE_SIZE - 1) / TILE_SIZE);
    const std::size_t tiles_y = static_cast<std::size_t>((height + TILE_SIZE - 1) / TILE_SIZE);
    const std::size_t total_tiles = tiles_x * tiles_y;
    if (a.dirty_tiles.size() > total_tiles || a.copy_rects.size() > static_cast<std::size_t>(MAX_COPY_RECTS)) {
      return false;
    }
    if (a.is_keyframe && (!a.copy_rects.empty() || a.dirty_tiles.size() != total_tiles)) {
      return false;
    }
    std::size_t next_min = 0;
    for (const std::uint32_t idx : a.dirty_tiles) {
      if (idx < next_min || idx >= total_tiles) {
        return false;
      }
      next_min = static_cast<std::size_t>(idx) + 1u;
    }
    return std::all_of(a.copy_rects.begin(), a.copy_rects.end(), [&](const copy_rect_t &r) {
      return validate_copy_rect(r, width, height);
    });
  }

  std::vector<copy_rect_t> detect_scroll_copy_rects(
    const std::uint8_t *prev_bgra,
    int prev_stride,
    const std::uint8_t *curr_bgra,
    int curr_stride,
    int width,
    int height
  ) {
    std::vector<copy_rect_t> rects;
    if (!prev_bgra || !curr_bgra || width < 64 || height < 128) {
      return rects;
    }

    const int step = std::max(4, height / 96);
    bool in_run = false;
    int cur_first = 0;
    int cur_last = 0;
    bool has_run = false;
    int best_first = 0;
    int best_last = 0;
    for (int y = 32; y < height - 32; y += step) {
      const bool changed = !rows_exact_equal_rgb24(
        curr_bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(curr_stride),
        prev_bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(prev_stride),
        width
      );
      if (changed) {
        if (!in_run) {
          in_run = true;
          cur_first = y;
        }
        cur_last = y;
        if (!has_run || (cur_last - cur_first) > (best_last - best_first)) {
          has_run = true;
          best_first = cur_first;
          best_last = cur_last;
        }
      } else {
        in_run = false;
      }
    }
    if (!has_run || (best_last - best_first) < 64) {
      return rects;
    }

    constexpr int MAX_SHIFT = 512;
    const int win_begin = std::max(0, best_first - MAX_SHIFT - step);
    const int win_end = std::min(height, best_last + MAX_SHIFT + step);

    std::vector<std::uint64_t> prev_h(static_cast<std::size_t>(height));
    std::vector<std::uint64_t> curr_h(static_cast<std::size_t>(height));
    for (int y = win_begin; y < win_end; ++y) {
      prev_h[static_cast<std::size_t>(y)] = hash_bgra_row_rgb24(
        prev_bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(prev_stride),
        width
      );
      curr_h[static_cast<std::size_t>(y)] = hash_bgra_row_rgb24(
        curr_bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(curr_stride),
        width
      );
    }

    // Sample a stride of rows in curr and vote for dominant non-zero vertical shift dy = dst_y - src_y
    std::vector<std::pair<int, int>> candidates;
    const int vote_begin = std::max(32, win_begin);
    const int vote_end = std::min(height - 32, win_end);
    for (int y = vote_begin; y < vote_end; y += step) {
      if (curr_h[y] == prev_h[y]) {
        continue;  // unchanged stationary row
      }
      for (int delta = 1; delta <= MAX_SHIFT; ++delta) {
        const int up_src = y + delta;
        if (up_src < win_end && curr_h[y] == prev_h[up_src]) {
          candidates.emplace_back(-delta, y);
          break;
        }
        const int dn_src = y - delta;
        if (dn_src >= win_begin && curr_h[y] == prev_h[dn_src]) {
          candidates.emplace_back(+delta, y);
          break;
        }
      }
    }

    if (candidates.empty()) {
      return rects;
    }

    // Pick strongest shift dy
    std::sort(candidates.begin(), candidates.end(), [](const auto &a, const auto &b) {
      return a.first < b.first;
    });
    int best_dy = 0;
    int best_votes = 0;
    for (std::size_t i = 0; i < candidates.size();) {
      std::size_t j = i + 1;
      while (j < candidates.size() && candidates[j].first == candidates[i].first) {
        ++j;
      }
      const int votes = static_cast<int>(j - i);
      if (votes > best_votes) {
        best_votes = votes;
        best_dy = candidates[i].first;
      }
      i = j;
    }

    if (best_dy == 0 || best_votes < 3) {
      return rects;
    }

    // Extract contiguous matching vertical bands at shift best_dy (verify exact row match)
    int y = win_begin;
    while (y < win_end && static_cast<int>(rects.size()) < MAX_COPY_RECTS) {
      const int sy = y - best_dy;
      if (sy < win_begin || sy >= win_end || curr_h[y] != prev_h[sy] || !rows_exact_equal_rgb24(curr_bgra + static_cast<std::size_t>(y) * curr_stride, prev_bgra + static_cast<std::size_t>(sy) * prev_stride, width)) {
        ++y;
        continue;
      }
      int band_end = y + 1;
      while (band_end < win_end) {
        const int sy2 = band_end - best_dy;
        if (sy2 < win_begin || sy2 >= win_end || curr_h[band_end] != prev_h[sy2] || !rows_exact_equal_rgb24(curr_bgra + static_cast<std::size_t>(band_end) * curr_stride, prev_bgra + static_cast<std::size_t>(sy2) * prev_stride, width)) {
          break;
        }
        ++band_end;
      }
      const int band_h = band_end - y;
      if (band_h >= 64) {
        // Align dst_y and h down/up nicely? Exact row copy is completely valid!
        rects.push_back(copy_rect_t {
          0,
          static_cast<std::uint16_t>(y - best_dy),
          0,
          static_cast<std::uint16_t>(y),
          static_cast<std::uint16_t>(width),
          static_cast<std::uint16_t>(band_h),
        });
      }
      y = band_end;
    }

    return rects;
  }

  std::vector<copy_rect_t> detect_scroll_copy_rects_from_row_hashes(
    const std::uint64_t *prev_row_hashes,
    const std::uint64_t *curr_row_hashes,
    int width,
    int height
  ) {
    std::vector<copy_rect_t> rects;
    if (!prev_row_hashes || !curr_row_hashes || width < 64 || height < 128) {
      return rects;
    }

    const int step = std::max(4, height / 96);
    bool in_run = false;
    int cur_first = 0;
    int cur_last = 0;
    bool has_run = false;
    int best_first = 0;
    int best_last = 0;
    for (int y = 32; y < height - 32; y += step) {
      const bool changed = (curr_row_hashes[y] != prev_row_hashes[y]);
      if (changed) {
        if (!in_run) {
          in_run = true;
          cur_first = y;
        }
        cur_last = y;
        if (!has_run || (cur_last - cur_first) > (best_last - best_first)) {
          has_run = true;
          best_first = cur_first;
          best_last = cur_last;
        }
      } else {
        in_run = false;
      }
    }
    if (!has_run || (best_last - best_first) < 64) {
      return rects;
    }

    constexpr int MAX_SHIFT = 512;
    const int win_begin = std::max(0, best_first - MAX_SHIFT - step);
    const int win_end = std::min(height, best_last + MAX_SHIFT + step);

    std::vector<std::pair<int, int>> candidates;
    const int vote_begin = std::max(32, win_begin);
    const int vote_end = std::min(height - 32, win_end);
    for (int y = vote_begin; y < vote_end; y += step) {
      if (curr_row_hashes[y] == prev_row_hashes[y]) {
        continue;
      }
      for (int delta = 1; delta <= MAX_SHIFT; ++delta) {
        const int up_src = y + delta;
        if (up_src < win_end && curr_row_hashes[y] == prev_row_hashes[up_src]) {
          candidates.emplace_back(-delta, y);
          break;
        }
        const int dn_src = y - delta;
        if (dn_src >= win_begin && curr_row_hashes[y] == prev_row_hashes[dn_src]) {
          candidates.emplace_back(+delta, y);
          break;
        }
      }
    }

    if (candidates.empty()) {
      return rects;
    }

    std::sort(candidates.begin(), candidates.end(), [](const auto &a, const auto &b) {
      return a.first < b.first;
    });
    int best_dy = 0;
    int best_votes = 0;
    for (std::size_t i = 0; i < candidates.size();) {
      std::size_t j = i + 1;
      while (j < candidates.size() && candidates[j].first == candidates[i].first) {
        ++j;
      }
      const int votes = static_cast<int>(j - i);
      if (votes > best_votes) {
        best_votes = votes;
        best_dy = candidates[i].first;
      }
      i = j;
    }

    if (best_dy == 0 || best_votes < 3) {
      return rects;
    }

    // Extract contiguous matching vertical bands at shift best_dy.
    // Correctness is preserved even on a row-hash collision because the GPU tile dirty check
    // compares exact pixels against the copy-rect prediction and the frame hash is checked end-to-end.
    int y = win_begin;
    while (y < win_end && static_cast<int>(rects.size()) < MAX_COPY_RECTS) {
      const int sy = y - best_dy;
      if (sy < win_begin || sy >= win_end || curr_row_hashes[y] != prev_row_hashes[sy]) {
        ++y;
        continue;
      }
      int band_end = y + 1;
      while (band_end < win_end) {
        const int sy2 = band_end - best_dy;
        if (sy2 < win_begin || sy2 >= win_end || curr_row_hashes[band_end] != prev_row_hashes[sy2]) {
          break;
        }
        ++band_end;
      }
      const int band_h = band_end - y;
      if (band_h >= 64) {
        rects.push_back(copy_rect_t {
          0,
          static_cast<std::uint16_t>(y - best_dy),
          0,
          static_cast<std::uint16_t>(y),
          static_cast<std::uint16_t>(width),
          static_cast<std::uint16_t>(band_h),
        });
      }
      y = band_end;
    }

    return rects;
  }

  void apply_copy_rects_bgra(
    const std::uint8_t *prev_bgra,
    int prev_stride,
    std::uint8_t *dst_bgra,
    int dst_stride,
    int width,
    int height,
    const std::vector<copy_rect_t> &rects
  ) {
    // Copy full prev -> dst first so untouched tiles match prev, then apply CopyRects reading from immutable prev
    if (prev_stride == dst_stride && prev_stride == width * 4) {
      std::memcpy(dst_bgra, prev_bgra, static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 4u);
    } else {
      const std::size_t row_bytes = static_cast<std::size_t>(width) * 4u;
      for (int y = 0; y < height; ++y) {
        std::memcpy(dst_bgra + static_cast<std::size_t>(y) * dst_stride, prev_bgra + static_cast<std::size_t>(y) * prev_stride, row_bytes);
      }
    }

    for (const copy_rect_t &r : rects) {
      if (!validate_copy_rect(r, width, height)) {
        continue;
      }
      const std::size_t row_bytes = static_cast<std::size_t>(r.w) * 4u;
      for (int row = 0; row < r.h; ++row) {
        std::memcpy(
          dst_bgra + static_cast<std::size_t>(r.dst_y + row) * dst_stride + static_cast<std::size_t>(r.dst_x) * 4u,
          prev_bgra + static_cast<std::size_t>(r.src_y + row) * prev_stride + static_cast<std::size_t>(r.src_x) * 4u,
          row_bytes
        );
      }
    }
  }

  namespace {
    struct tile_encode_scratch_t {
      std::array<std::uint8_t, MAX_TILE_PIXELS> indices;
      std::array<std::int32_t, MAX_TILE_PIXELS> curr_y;
      std::array<std::int32_t, MAX_TILE_PIXELS> curr_co;
      std::array<std::int32_t, MAX_TILE_PIXELS> curr_cg;
      std::array<std::uint16_t, MAX_TILE_PIXELS> sym_y;
      std::array<std::uint16_t, MAX_TILE_PIXELS> sym_co;
      std::array<std::uint16_t, MAX_TILE_PIXELS> sym_cg;
      std::vector<std::uint8_t> best_buf;
      std::vector<std::uint8_t> s_y;
      std::vector<std::uint8_t> s_co;
      std::vector<std::uint8_t> s_cg;
    };

    [[maybe_unused]] inline bool is_tile_solid_rgb24_scalar(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::uint32_t ref_bgr
    ) {
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        for (int x = 0; x < tile_w; ++x) {
          if ((read_u32_le(src + static_cast<std::size_t>(x) * 4u) & 0x00FFFFFFu) != ref_bgr) {
            return false;
          }
        }
      }
      return true;
    }

#ifdef SDS_HAVE_NEON
    bool is_tile_solid_rgb24_neon(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::uint32_t ref_bgr
    ) {
      const uint32x4_t mask = vdupq_n_u32(0x00FFFFFFu);
      const uint32x4_t ref = vdupq_n_u32(ref_bgr);
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        int x = 0;
        for (; x + 4 <= tile_w; x += 4) {
          const uint32x4_t v = vandq_u32(
            vreinterpretq_u32_u8(vld1q_u8(src + static_cast<std::size_t>(x) * 4u)),
            mask
          );
          if (vminvq_u32(vceqq_u32(v, ref)) != 0xFFFFFFFFu) {
            return false;
          }
        }
        for (; x < tile_w; ++x) {
          if ((read_u32_le(src + static_cast<std::size_t>(x) * 4u) & 0x00FFFFFFu) != ref_bgr) {
            return false;
          }
        }
      }
      return true;
    }
#endif

#ifdef SDS_HAVE_X86_AVX2
    __attribute__((target("avx2"))) bool is_tile_solid_rgb24_avx2(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::uint32_t ref_bgr
    ) {
      const __m256i mask = _mm256_set1_epi32(0x00FFFFFF);
      const __m256i ref = _mm256_set1_epi32(static_cast<int>(ref_bgr));
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        int x = 0;
        for (; x + 8 <= tile_w; x += 8) {
          const __m256i v = _mm256_and_si256(
            _mm256_loadu_si256(reinterpret_cast<const __m256i *>(src + static_cast<std::size_t>(x) * 4u)),
            mask
          );
          if (_mm256_movemask_epi8(_mm256_cmpeq_epi32(v, ref)) != -1) {
            return false;
          }
        }
        for (; x < tile_w; ++x) {
          if ((read_u32_le(src + static_cast<std::size_t>(x) * 4u) & 0x00FFFFFFu) != ref_bgr) {
            return false;
          }
        }
      }
      return true;
    }
#endif

#ifdef SDS_HAVE_X86_AVX512
    __attribute__((target("avx512f,avx512bw,avx512vl"))) bool is_tile_solid_rgb24_avx512(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::uint32_t ref_bgr
    ) {
      const __m512i mask = _mm512_set1_epi32(0x00FFFFFF);
      const __m512i ref = _mm512_set1_epi32(static_cast<int>(ref_bgr));
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        int x = 0;
        for (; x + 16 <= tile_w; x += 16) {
          const __m512i v = _mm512_and_si512(
            _mm512_loadu_si512(src + static_cast<std::size_t>(x) * 4u),
            mask
          );
          if (_mm512_cmpneq_epi32_mask(v, ref) != 0) {
            return false;
          }
        }
        for (; x < tile_w; ++x) {
          if ((read_u32_le(src + static_cast<std::size_t>(x) * 4u) & 0x00FFFFFFu) != ref_bgr) {
            return false;
          }
        }
      }
      return true;
    }
#endif

    /**
     * @brief Check whether every pixel in a tile has identical RGB24 channels.
     */
    bool is_tile_solid_rgb24(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h
    ) {
      const std::uint8_t *p0 = bgra + static_cast<std::size_t>(tile_y) * static_cast<std::size_t>(stride) + static_cast<std::size_t>(tile_x) * 4u;
      const std::uint32_t ref_bgr = read_u32_le(p0) & 0x00FFFFFFu;
#ifdef SDS_HAVE_NEON
      return is_tile_solid_rgb24_neon(bgra, stride, tile_x, tile_y, tile_w, tile_h, ref_bgr);
#else
  #ifdef SDS_HAVE_X86_AVX512
      if (cpu_has_avx512()) {
        return is_tile_solid_rgb24_avx512(bgra, stride, tile_x, tile_y, tile_w, tile_h, ref_bgr);
      }
  #endif
  #ifdef SDS_HAVE_X86_AVX2
      if (cpu_has_avx2()) {
        return is_tile_solid_rgb24_avx2(bgra, stride, tile_x, tile_y, tile_w, tile_h, ref_bgr);
      }
  #endif
      return is_tile_solid_rgb24_scalar(bgra, stride, tile_x, tile_y, tile_w, tile_h, ref_bgr);
#endif
    }

    [[maybe_unused]] inline void bgra_tile_to_ycocgr_scalar(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::int32_t *out_y,
      std::int32_t *out_co,
      std::int32_t *out_cg
    ) {
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        const int row_off = y * tile_w;
        for (int x = 0; x < tile_w; ++x) {
          rgb8_to_ycocgr(
            src[x * 4 + 2],
            src[x * 4 + 1],
            src[x * 4 + 0],
            out_y[row_off + x],
            out_co[row_off + x],
            out_cg[row_off + x]
          );
        }
      }
    }

#ifdef SDS_HAVE_NEON
    void bgra_tile_to_ycocgr_neon(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::int32_t *out_y,
      std::int32_t *out_co,
      std::int32_t *out_cg
    ) {
      const uint32x4_t mask_ff = vdupq_n_u32(0xFFu);
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        const int row_off = y * tile_w;
        int x = 0;
        for (; x + 4 <= tile_w; x += 4) {
          const uint32x4_t px = vreinterpretq_u32_u8(vld1q_u8(src + static_cast<std::size_t>(x) * 4u));
          const int32x4_t b = vreinterpretq_s32_u32(vandq_u32(px, mask_ff));
          const int32x4_t g = vreinterpretq_s32_u32(vandq_u32(vshrq_n_u32(px, 8), mask_ff));
          const int32x4_t r = vreinterpretq_s32_u32(vandq_u32(vshrq_n_u32(px, 16), mask_ff));
          const int32x4_t co = vsubq_s32(r, b);
          const int32x4_t t = vaddq_s32(b, vshrq_n_s32(co, 1));
          const int32x4_t cg = vsubq_s32(g, t);
          const int32x4_t yv = vaddq_s32(t, vshrq_n_s32(cg, 1));
          vst1q_s32(out_y + row_off + x, yv);
          vst1q_s32(out_co + row_off + x, co);
          vst1q_s32(out_cg + row_off + x, cg);
        }
        for (; x < tile_w; ++x) {
          rgb8_to_ycocgr(
            src[x * 4 + 2],
            src[x * 4 + 1],
            src[x * 4 + 0],
            out_y[row_off + x],
            out_co[row_off + x],
            out_cg[row_off + x]
          );
        }
      }
    }
#endif

#ifdef SDS_HAVE_X86_AVX2
    __attribute__((target("avx2"))) void bgra_tile_to_ycocgr_avx2(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::int32_t *out_y,
      std::int32_t *out_co,
      std::int32_t *out_cg
    ) {
      const __m256i mask_ff = _mm256_set1_epi32(0xFF);
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        const int row_off = y * tile_w;
        int x = 0;
        for (; x + 8 <= tile_w; x += 8) {
          const __m256i px = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(src + static_cast<std::size_t>(x) * 4u));
          const __m256i b = _mm256_and_si256(px, mask_ff);
          const __m256i g = _mm256_and_si256(_mm256_srli_epi32(px, 8), mask_ff);
          const __m256i r = _mm256_and_si256(_mm256_srli_epi32(px, 16), mask_ff);
          const __m256i co = _mm256_sub_epi32(r, b);
          const __m256i t = _mm256_add_epi32(b, _mm256_srai_epi32(co, 1));
          const __m256i cg = _mm256_sub_epi32(g, t);
          const __m256i yv = _mm256_add_epi32(t, _mm256_srai_epi32(cg, 1));
          _mm256_storeu_si256(reinterpret_cast<__m256i *>(out_y + row_off + x), yv);
          _mm256_storeu_si256(reinterpret_cast<__m256i *>(out_co + row_off + x), co);
          _mm256_storeu_si256(reinterpret_cast<__m256i *>(out_cg + row_off + x), cg);
        }
        for (; x < tile_w; ++x) {
          rgb8_to_ycocgr(
            src[x * 4 + 2],
            src[x * 4 + 1],
            src[x * 4 + 0],
            out_y[row_off + x],
            out_co[row_off + x],
            out_cg[row_off + x]
          );
        }
      }
    }
#endif

#ifdef SDS_HAVE_X86_AVX512
    __attribute__((target("avx512f,avx512bw,avx512vl"))) void bgra_tile_to_ycocgr_avx512(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::int32_t *out_y,
      std::int32_t *out_co,
      std::int32_t *out_cg
    ) {
      const __m512i mask_ff = _mm512_set1_epi32(0xFF);
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(stride) + x_off;
        const int row_off = y * tile_w;
        int x = 0;
        for (; x + 16 <= tile_w; x += 16) {
          const __m512i px = _mm512_loadu_si512(src + static_cast<std::size_t>(x) * 4u);
          const __m512i b = _mm512_and_si512(px, mask_ff);
          const __m512i g = _mm512_and_si512(_mm512_srli_epi32(px, 8), mask_ff);
          const __m512i r = _mm512_and_si512(_mm512_srli_epi32(px, 16), mask_ff);
          const __m512i co = _mm512_sub_epi32(r, b);
          const __m512i t = _mm512_add_epi32(b, _mm512_srai_epi32(co, 1));
          const __m512i cg = _mm512_sub_epi32(g, t);
          const __m512i yv = _mm512_add_epi32(t, _mm512_srai_epi32(cg, 1));
          _mm512_storeu_si512(out_y + row_off + x, yv);
          _mm512_storeu_si512(out_co + row_off + x, co);
          _mm512_storeu_si512(out_cg + row_off + x, cg);
        }
        for (; x < tile_w; ++x) {
          rgb8_to_ycocgr(
            src[x * 4 + 2],
            src[x * 4 + 1],
            src[x * 4 + 0],
            out_y[row_off + x],
            out_co[row_off + x],
            out_cg[row_off + x]
          );
        }
      }
    }
#endif

    /**
     * @brief Batch-convert a BGRA tile region into reversible YCoCg-R planes.
     */
    void bgra_tile_to_ycocgr(
      const std::uint8_t *bgra,
      int stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      std::int32_t *out_y,
      std::int32_t *out_co,
      std::int32_t *out_cg
    ) {
#ifdef SDS_HAVE_NEON
      bgra_tile_to_ycocgr_neon(bgra, stride, tile_x, tile_y, tile_w, tile_h, out_y, out_co, out_cg);
#else
  #ifdef SDS_HAVE_X86_AVX512
      if (cpu_has_avx512()) {
        bgra_tile_to_ycocgr_avx512(bgra, stride, tile_x, tile_y, tile_w, tile_h, out_y, out_co, out_cg);
        return;
      }
  #endif
  #ifdef SDS_HAVE_X86_AVX2
      if (cpu_has_avx2()) {
        bgra_tile_to_ycocgr_avx2(bgra, stride, tile_x, tile_y, tile_w, tile_h, out_y, out_co, out_cg);
        return;
      }
  #endif
      bgra_tile_to_ycocgr_scalar(bgra, stride, tile_x, tile_y, tile_w, tile_h, out_y, out_co, out_cg);
#endif
    }

    [[maybe_unused]] inline void compute_temporal_residuals_scalar(
      const std::uint8_t *pred_bgra,
      int pred_stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      const std::int32_t *curr_y,
      const std::int32_t *curr_co,
      const std::int32_t *curr_cg,
      std::uint16_t *sym_y,
      std::uint16_t *sym_co,
      std::uint16_t *sym_cg
    ) {
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *psrc = pred_bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(pred_stride) + x_off;
        const int row_off = y * tile_w;
        for (int x = 0; x < tile_w; ++x) {
          const int i = row_off + x;
          std::int32_t py = 0, pco = 0, pcg = 0;
          rgb8_to_ycocgr(psrc[x * 4 + 2], psrc[x * 4 + 1], psrc[x * 4 + 0], py, pco, pcg);
          const std::int8_t dy = static_cast<std::int8_t>(static_cast<std::uint8_t>(curr_y[i]) - static_cast<std::uint8_t>(py));
          sym_y[i] = static_cast<std::uint16_t>(zigzag_encode(dy));
          sym_co[i] = static_cast<std::uint16_t>(zigzag_encode(curr_co[i] - pco));
          sym_cg[i] = static_cast<std::uint16_t>(zigzag_encode(curr_cg[i] - pcg));
        }
      }
    }

#ifdef SDS_HAVE_NEON
    inline uint16x4_t zigzag_s32_to_u16_neon(int32x4_t v) {
      const uint32x4_t zz = veorq_u32(
        vshlq_n_u32(vreinterpretq_u32_s32(v), 1),
        vreinterpretq_u32_s32(vshrq_n_s32(v, 31))
      );
      return vmovn_u32(zz);
    }

    void compute_temporal_residuals_neon(
      const std::uint8_t *pred_bgra,
      int pred_stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      const std::int32_t *curr_y,
      const std::int32_t *curr_co,
      const std::int32_t *curr_cg,
      std::uint16_t *sym_y,
      std::uint16_t *sym_co,
      std::uint16_t *sym_cg
    ) {
      const uint32x4_t mask_ff = vdupq_n_u32(0xFFu);
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *psrc = pred_bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(pred_stride) + x_off;
        const int row_off = y * tile_w;
        int x = 0;
        for (; x + 4 <= tile_w; x += 4) {
          const int i = row_off + x;
          const uint32x4_t px = vreinterpretq_u32_u8(vld1q_u8(psrc + static_cast<std::size_t>(x) * 4u));
          const int32x4_t pb = vreinterpretq_s32_u32(vandq_u32(px, mask_ff));
          const int32x4_t pg = vreinterpretq_s32_u32(vandq_u32(vshrq_n_u32(px, 8), mask_ff));
          const int32x4_t pr = vreinterpretq_s32_u32(vandq_u32(vshrq_n_u32(px, 16), mask_ff));
          const int32x4_t pco = vsubq_s32(pr, pb);
          const int32x4_t pt = vaddq_s32(pb, vshrq_n_s32(pco, 1));
          const int32x4_t pcg = vsubq_s32(pg, pt);
          const int32x4_t py = vaddq_s32(pt, vshrq_n_s32(pcg, 1));

          const int32x4_t cy = vld1q_s32(curr_y + i);
          const int32x4_t cco = vld1q_s32(curr_co + i);
          const int32x4_t ccg = vld1q_s32(curr_cg + i);

          const int32x4_t dy = vshrq_n_s32(
            vreinterpretq_s32_u32(vshlq_n_u32(vreinterpretq_u32_s32(vsubq_s32(cy, py)), 24)),
            24
          );
          const int32x4_t dco = vsubq_s32(cco, pco);
          const int32x4_t dcg = vsubq_s32(ccg, pcg);

          vst1_u16(sym_y + i, zigzag_s32_to_u16_neon(dy));
          vst1_u16(sym_co + i, zigzag_s32_to_u16_neon(dco));
          vst1_u16(sym_cg + i, zigzag_s32_to_u16_neon(dcg));
        }
        for (; x < tile_w; ++x) {
          const int i = row_off + x;
          std::int32_t py = 0, pco = 0, pcg = 0;
          rgb8_to_ycocgr(psrc[x * 4 + 2], psrc[x * 4 + 1], psrc[x * 4 + 0], py, pco, pcg);
          const std::int8_t dy = static_cast<std::int8_t>(static_cast<std::uint8_t>(curr_y[i]) - static_cast<std::uint8_t>(py));
          sym_y[i] = static_cast<std::uint16_t>(zigzag_encode(dy));
          sym_co[i] = static_cast<std::uint16_t>(zigzag_encode(curr_co[i] - pco));
          sym_cg[i] = static_cast<std::uint16_t>(zigzag_encode(curr_cg[i] - pcg));
        }
      }
    }
#endif

#ifdef SDS_HAVE_X86_AVX2
    __attribute__((target("avx2"))) inline __m128i zigzag_s32_to_u16_avx2(__m256i v, __m256i zeros) {
      const __m256i zz = _mm256_xor_si256(_mm256_slli_epi32(v, 1), _mm256_srai_epi32(v, 31));
      const __m256i packed = _mm256_permute4x64_epi64(_mm256_packus_epi32(zz, zeros), 0xD8);
      return _mm256_castsi256_si128(packed);
    }

    __attribute__((target("avx2"))) void compute_temporal_residuals_avx2(
      const std::uint8_t *pred_bgra,
      int pred_stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      const std::int32_t *curr_y,
      const std::int32_t *curr_co,
      const std::int32_t *curr_cg,
      std::uint16_t *sym_y,
      std::uint16_t *sym_co,
      std::uint16_t *sym_cg
    ) {
      const __m256i mask_ff = _mm256_set1_epi32(0xFF);
      const __m256i zeros = _mm256_setzero_si256();
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *psrc = pred_bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(pred_stride) + x_off;
        const int row_off = y * tile_w;
        int x = 0;
        for (; x + 8 <= tile_w; x += 8) {
          const int i = row_off + x;
          const __m256i px = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(psrc + static_cast<std::size_t>(x) * 4u));
          const __m256i pb = _mm256_and_si256(px, mask_ff);
          const __m256i pg = _mm256_and_si256(_mm256_srli_epi32(px, 8), mask_ff);
          const __m256i pr = _mm256_and_si256(_mm256_srli_epi32(px, 16), mask_ff);
          const __m256i pco = _mm256_sub_epi32(pr, pb);
          const __m256i pt = _mm256_add_epi32(pb, _mm256_srai_epi32(pco, 1));
          const __m256i pcg = _mm256_sub_epi32(pg, pt);
          const __m256i py = _mm256_add_epi32(pt, _mm256_srai_epi32(pcg, 1));

          const __m256i cy = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(curr_y + i));
          const __m256i cco = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(curr_co + i));
          const __m256i ccg = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(curr_cg + i));

          const __m256i dy = _mm256_srai_epi32(_mm256_slli_epi32(_mm256_sub_epi32(cy, py), 24), 24);
          const __m256i dco = _mm256_sub_epi32(cco, pco);
          const __m256i dcg = _mm256_sub_epi32(ccg, pcg);

          _mm_storeu_si128(reinterpret_cast<__m128i *>(sym_y + i), zigzag_s32_to_u16_avx2(dy, zeros));
          _mm_storeu_si128(reinterpret_cast<__m128i *>(sym_co + i), zigzag_s32_to_u16_avx2(dco, zeros));
          _mm_storeu_si128(reinterpret_cast<__m128i *>(sym_cg + i), zigzag_s32_to_u16_avx2(dcg, zeros));
        }
        for (; x < tile_w; ++x) {
          const int i = row_off + x;
          std::int32_t py = 0, pco = 0, pcg = 0;
          rgb8_to_ycocgr(psrc[x * 4 + 2], psrc[x * 4 + 1], psrc[x * 4 + 0], py, pco, pcg);
          const std::int8_t dy = static_cast<std::int8_t>(static_cast<std::uint8_t>(curr_y[i]) - static_cast<std::uint8_t>(py));
          sym_y[i] = static_cast<std::uint16_t>(zigzag_encode(dy));
          sym_co[i] = static_cast<std::uint16_t>(zigzag_encode(curr_co[i] - pco));
          sym_cg[i] = static_cast<std::uint16_t>(zigzag_encode(curr_cg[i] - pcg));
        }
      }
    }
#endif

#ifdef SDS_HAVE_X86_AVX512
    __attribute__((target("avx512f,avx512bw,avx512vl"))) inline __m256i zigzag_s32_to_u16_avx512(__m512i v) {
      const __m512i zz = _mm512_xor_si512(_mm512_slli_epi32(v, 1), _mm512_srai_epi32(v, 31));
      return _mm512_cvtepi32_epi16(zz);
    }

    __attribute__((target("avx512f,avx512bw,avx512vl"))) void compute_temporal_residuals_avx512(
      const std::uint8_t *pred_bgra,
      int pred_stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      const std::int32_t *curr_y,
      const std::int32_t *curr_co,
      const std::int32_t *curr_cg,
      std::uint16_t *sym_y,
      std::uint16_t *sym_co,
      std::uint16_t *sym_cg
    ) {
      const __m512i mask_ff = _mm512_set1_epi32(0xFF);
      const std::size_t x_off = static_cast<std::size_t>(tile_x) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *psrc = pred_bgra + static_cast<std::size_t>(tile_y + y) * static_cast<std::size_t>(pred_stride) + x_off;
        const int row_off = y * tile_w;
        int x = 0;
        for (; x + 16 <= tile_w; x += 16) {
          const int i = row_off + x;
          const __m512i px = _mm512_loadu_si512(psrc + static_cast<std::size_t>(x) * 4u);
          const __m512i pb = _mm512_and_si512(px, mask_ff);
          const __m512i pg = _mm512_and_si512(_mm512_srli_epi32(px, 8), mask_ff);
          const __m512i pr = _mm512_and_si512(_mm512_srli_epi32(px, 16), mask_ff);
          const __m512i pco = _mm512_sub_epi32(pr, pb);
          const __m512i pt = _mm512_add_epi32(pb, _mm512_srai_epi32(pco, 1));
          const __m512i pcg = _mm512_sub_epi32(pg, pt);
          const __m512i py = _mm512_add_epi32(pt, _mm512_srai_epi32(pcg, 1));

          const __m512i cy = _mm512_loadu_si512(curr_y + i);
          const __m512i cco = _mm512_loadu_si512(curr_co + i);
          const __m512i ccg = _mm512_loadu_si512(curr_cg + i);

          const __m512i dy = _mm512_srai_epi32(_mm512_slli_epi32(_mm512_sub_epi32(cy, py), 24), 24);
          const __m512i dco = _mm512_sub_epi32(cco, pco);
          const __m512i dcg = _mm512_sub_epi32(ccg, pcg);

          _mm256_storeu_si256(reinterpret_cast<__m256i *>(sym_y + i), zigzag_s32_to_u16_avx512(dy));
          _mm256_storeu_si256(reinterpret_cast<__m256i *>(sym_co + i), zigzag_s32_to_u16_avx512(dco));
          _mm256_storeu_si256(reinterpret_cast<__m256i *>(sym_cg + i), zigzag_s32_to_u16_avx512(dcg));
        }
        for (; x < tile_w; ++x) {
          const int i = row_off + x;
          std::int32_t py = 0, pco = 0, pcg = 0;
          rgb8_to_ycocgr(psrc[x * 4 + 2], psrc[x * 4 + 1], psrc[x * 4 + 0], py, pco, pcg);
          const std::int8_t dy = static_cast<std::int8_t>(static_cast<std::uint8_t>(curr_y[i]) - static_cast<std::uint8_t>(py));
          sym_y[i] = static_cast<std::uint16_t>(zigzag_encode(dy));
          sym_co[i] = static_cast<std::uint16_t>(zigzag_encode(curr_co[i] - pco));
          sym_cg[i] = static_cast<std::uint16_t>(zigzag_encode(curr_cg[i] - pcg));
        }
      }
    }
#endif

    /**
     * @brief Compute temporal YCoCg-R predictor conversion, residual deltas, and zigzag symbols.
     */
    void compute_temporal_ycocgr_residuals(
      const std::uint8_t *pred_bgra,
      int pred_stride,
      int tile_x,
      int tile_y,
      int tile_w,
      int tile_h,
      const std::int32_t *curr_y,
      const std::int32_t *curr_co,
      const std::int32_t *curr_cg,
      std::uint16_t *sym_y,
      std::uint16_t *sym_co,
      std::uint16_t *sym_cg
    ) {
#ifdef SDS_HAVE_NEON
      compute_temporal_residuals_neon(
        pred_bgra,
        pred_stride,
        tile_x,
        tile_y,
        tile_w,
        tile_h,
        curr_y,
        curr_co,
        curr_cg,
        sym_y,
        sym_co,
        sym_cg
      );
#else
  #ifdef SDS_HAVE_X86_AVX512
      if (cpu_has_avx512()) {
        compute_temporal_residuals_avx512(
          pred_bgra,
          pred_stride,
          tile_x,
          tile_y,
          tile_w,
          tile_h,
          curr_y,
          curr_co,
          curr_cg,
          sym_y,
          sym_co,
          sym_cg
        );
        return;
      }
  #endif
  #ifdef SDS_HAVE_X86_AVX2
      if (cpu_has_avx2()) {
        compute_temporal_residuals_avx2(
          pred_bgra,
          pred_stride,
          tile_x,
          tile_y,
          tile_w,
          tile_h,
          curr_y,
          curr_co,
          curr_cg,
          sym_y,
          sym_co,
          sym_cg
        );
        return;
      }
  #endif
      compute_temporal_residuals_scalar(
        pred_bgra,
        pred_stride,
        tile_x,
        tile_y,
        tile_w,
        tile_h,
        curr_y,
        curr_co,
        curr_cg,
        sym_y,
        sym_co,
        sym_cg
      );
#endif
    }

    inline void pack_rice_channels(
      std::vector<std::uint8_t> &dst,
      const std::vector<std::uint8_t> &s_y,
      const std::vector<std::uint8_t> &s_co,
      const std::vector<std::uint8_t> &s_cg
    ) {
      const std::size_t total = 6u + s_y.size() + s_co.size() + s_cg.size();
      dst.resize(total);
      write_u16_le(dst.data() + 0, static_cast<std::uint16_t>(s_y.size()));
      write_u16_le(dst.data() + 2, static_cast<std::uint16_t>(s_co.size()));
      write_u16_le(dst.data() + 4, static_cast<std::uint16_t>(s_cg.size()));
      std::memcpy(dst.data() + 6, s_y.data(), s_y.size());
      std::memcpy(dst.data() + 6 + s_y.size(), s_co.data(), s_co.size());
      std::memcpy(dst.data() + 6 + s_y.size() + s_co.size(), s_cg.data(), s_cg.size());
    }
  }  // namespace

  tile_mode_e encode_tile_best(
    const std::uint8_t *curr_bgra,
    int curr_stride,
    const std::uint8_t *pred_bgra,
    int pred_stride,
    int tile_x,
    int tile_y,
    int tile_w,
    int tile_h,
    bool allow_temporal,
    std::vector<std::uint8_t> &out_payload
  ) {
    out_payload.clear();
    const int pixels = tile_w * tile_h;
    const std::size_t raw_size = static_cast<std::size_t>(pixels) * 3u;
    if (pixels <= 0) {
      return tile_mode_e::raw_rgb24;
    }

    // 1) Fast SIMD solid-tile check
    if (is_tile_solid_rgb24(curr_bgra, curr_stride, tile_x, tile_y, tile_w, tile_h)) {
      const std::uint8_t *p0 = curr_bgra + static_cast<std::size_t>(tile_y) * curr_stride + static_cast<std::size_t>(tile_x) * 4u;
      out_payload.resize(3);
      out_payload[0] = p0[2];
      out_payload[1] = p0[1];
      out_payload[2] = p0[0];
      return tile_mode_e::solid;
    }

    thread_local tile_encode_scratch_t sc;

    // 2) Collect up to 16 palette colors (early-exit as soon as >16 colors appear)
    std::array<std::uint32_t, 16> palette {};
    int palette_count = 0;
    bool palette_overflow = false;
    auto &indices = sc.indices;
    for (int y = 0; y < tile_h && !palette_overflow; ++y) {
      const std::uint8_t *src = curr_bgra + static_cast<std::size_t>(tile_y + y) * curr_stride + static_cast<std::size_t>(tile_x) * 4u;
      const int row_base = y * tile_w;
      for (int x = 0; x < tile_w; ++x) {
        const std::uint32_t rgb = pack_rgb24_u32(src[x * 4 + 2], src[x * 4 + 1], src[x * 4 + 0]);
        int found = -1;
        for (int p = 0; p < palette_count; ++p) {
          if (palette[p] == rgb) {
            found = p;
            break;
          }
        }
        if (found < 0) {
          if (palette_count < 16) {
            found = palette_count;
            palette[palette_count++] = rgb;
          } else {
            palette_overflow = true;
            break;
          }
        }
        indices[row_base + x] = static_cast<std::uint8_t>(found);
      }
    }

    auto &curr_y = sc.curr_y;
    auto &curr_co = sc.curr_co;
    auto &curr_cg = sc.curr_cg;
    bgra_tile_to_ycocgr(
      curr_bgra,
      curr_stride,
      tile_x,
      tile_y,
      tile_w,
      tile_h,
      curr_y.data(),
      curr_co.data(),
      curr_cg.data()
    );

    tile_mode_e best_mode = tile_mode_e::raw_rgb24;
    std::size_t best_size = raw_size;
    auto &best_buf = sc.best_buf;
    best_buf.clear();

    // 3) Candidate: PALETTE (2..16 colors)
    if (!palette_overflow && palette_count >= 2) {
      const int bpp = (palette_count <= 2) ? 1 : (palette_count <= 4 ? 2 : 4);
      const std::size_t idx_bytes = (static_cast<std::size_t>(pixels) * static_cast<std::size_t>(bpp) + 7u) / 8u;
      const std::size_t pal_size = 1u + static_cast<std::size_t>(palette_count) * 3u + idx_bytes;
      if (pal_size < best_size) {
        best_size = pal_size;
        best_mode = tile_mode_e::palette;
        best_buf.clear();
        best_buf.reserve(pal_size);
        best_buf.push_back(static_cast<std::uint8_t>(palette_count));
        for (int p = 0; p < palette_count; ++p) {
          best_buf.push_back(static_cast<std::uint8_t>(palette[p] & 0xFFu));
          best_buf.push_back(static_cast<std::uint8_t>((palette[p] >> 8) & 0xFFu));
          best_buf.push_back(static_cast<std::uint8_t>((palette[p] >> 16) & 0xFFu));
        }
        bit_writer_t bw(best_buf);
        for (int i = 0; i < pixels; ++i) {
          bw.write_bits(indices[i], bpp);
        }
        bw.align();
      }
    }

    // 4) Candidate: YCOCGR_MED_RICE
    auto &sym_y = sc.sym_y;
    auto &sym_co = sc.sym_co;
    auto &sym_cg = sc.sym_cg;

    for (int y = 0; y < tile_h; ++y) {
      for (int x = 0; x < tile_w; ++x) {
        const int i = y * tile_w + x;
        const std::int32_t ya = (x > 0) ? curr_y[i - 1] : 0;
        const std::int32_t yb = (y > 0) ? curr_y[i - tile_w] : 0;
        const std::int32_t yc = (x > 0 && y > 0) ? curr_y[i - tile_w - 1] : 0;
        const std::int32_t py = med_predict(ya, yb, yc);
        const std::int8_t dy = static_cast<std::int8_t>(static_cast<std::uint8_t>(curr_y[i]) - static_cast<std::uint8_t>(py));
        sym_y[i] = static_cast<std::uint16_t>(zigzag_encode(dy));

        const std::int32_t coa = (x > 0) ? curr_co[i - 1] : 0;
        const std::int32_t cob = (y > 0) ? curr_co[i - tile_w] : 0;
        const std::int32_t coc = (x > 0 && y > 0) ? curr_co[i - tile_w - 1] : 0;
        const std::int32_t pco = med_predict(coa, cob, coc);
        sym_co[i] = static_cast<std::uint16_t>(zigzag_encode(curr_co[i] - pco));

        const std::int32_t cga = (x > 0) ? curr_cg[i - 1] : 0;
        const std::int32_t cgb = (y > 0) ? curr_cg[i - tile_w] : 0;
        const std::int32_t cgc = (x > 0 && y > 0) ? curr_cg[i - tile_w - 1] : 0;
        const std::int32_t pcg = med_predict(cga, cgb, cgc);
        sym_cg[i] = static_cast<std::uint16_t>(zigzag_encode(curr_cg[i] - pcg));
      }
    }

    auto &s_y = sc.s_y;
    auto &s_co = sc.s_co;
    auto &s_cg = sc.s_cg;
    encode_rice_channel(sym_y.data(), tile_w, tile_h, 8, s_y);
    encode_rice_channel(sym_co.data(), tile_w, tile_h, 10, s_co);
    encode_rice_channel(sym_cg.data(), tile_w, tile_h, 10, s_cg);

    const std::size_t med_size = 6u + s_y.size() + s_co.size() + s_cg.size();
    if (med_size < best_size) {
      best_size = med_size;
      best_mode = tile_mode_e::ycocgr_med_rice;
      pack_rice_channels(best_buf, s_y, s_co, s_cg);
    }

    // 5) Candidate: YCOCGR_TEMPORAL_RICE (only on inter frames)
    if (allow_temporal && pred_bgra) {
      compute_temporal_ycocgr_residuals(
        pred_bgra,
        pred_stride,
        tile_x,
        tile_y,
        tile_w,
        tile_h,
        curr_y.data(),
        curr_co.data(),
        curr_cg.data(),
        sym_y.data(),
        sym_co.data(),
        sym_cg.data()
      );

      encode_rice_channel(sym_y.data(), tile_w, tile_h, 8, s_y);
      encode_rice_channel(sym_co.data(), tile_w, tile_h, 10, s_co);
      encode_rice_channel(sym_cg.data(), tile_w, tile_h, 10, s_cg);

      const std::size_t temp_size = 6u + s_y.size() + s_co.size() + s_cg.size();
      if (temp_size < best_size) {
        best_size = temp_size;
        best_mode = tile_mode_e::ycocgr_temporal_rice;
        pack_rice_channels(best_buf, s_y, s_co, s_cg);
      }
    }

    if (best_mode != tile_mode_e::raw_rgb24) {
      out_payload.swap(best_buf);
      return best_mode;
    }

    // 5) Fallback: RAW_RGB24 (guaranteed <= 3072 bytes)
    out_payload.resize(raw_size);
    for (int y = 0; y < tile_h; ++y) {
      const std::uint8_t *src = curr_bgra + static_cast<std::size_t>(tile_y + y) * curr_stride + static_cast<std::size_t>(tile_x) * 4u;
      std::uint8_t *dst = out_payload.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(tile_w) * 3u;
      for (int x = 0; x < tile_w; ++x) {
        dst[x * 3 + 0] = src[x * 4 + 2];
        dst[x * 3 + 1] = src[x * 4 + 1];
        dst[x * 3 + 2] = src[x * 4 + 0];
      }
    }
    return tile_mode_e::raw_rgb24;
  }

  bool decode_tile_to_bgra(
    tile_mode_e mode,
    const std::uint8_t *payload,
    std::size_t payload_len,
    const std::uint8_t *pred_bgra,
    int pred_stride,
    std::uint8_t *dst_bgra,
    int dst_stride,
    int tile_x,
    int tile_y,
    int tile_w,
    int tile_h
  ) {
    if (!payload || !dst_bgra || tile_w <= 0 || tile_w > TILE_SIZE || tile_h <= 0 || tile_h > TILE_SIZE) {
      return false;
    }
    const int pixels = tile_w * tile_h;

    if (mode == tile_mode_e::solid) {
      if (payload_len != 3) {
        return false;
      }
      const std::uint8_t r = payload[0], g = payload[1], b = payload[2];
      for (int y = 0; y < tile_h; ++y) {
        std::uint8_t *dst = dst_bgra + static_cast<std::size_t>(tile_y + y) * dst_stride + static_cast<std::size_t>(tile_x) * 4u;
        for (int x = 0; x < tile_w; ++x) {
          dst[x * 4 + 0] = b;
          dst[x * 4 + 1] = g;
          dst[x * 4 + 2] = r;
          dst[x * 4 + 3] = 255;
        }
      }
      return true;
    }

    if (mode == tile_mode_e::raw_rgb24) {
      if (payload_len != static_cast<std::size_t>(pixels) * 3u) {
        return false;
      }
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *src = payload + static_cast<std::size_t>(y) * static_cast<std::size_t>(tile_w) * 3u;
        std::uint8_t *dst = dst_bgra + static_cast<std::size_t>(tile_y + y) * dst_stride + static_cast<std::size_t>(tile_x) * 4u;
        for (int x = 0; x < tile_w; ++x) {
          dst[x * 4 + 0] = src[x * 3 + 2];
          dst[x * 4 + 1] = src[x * 3 + 1];
          dst[x * 4 + 2] = src[x * 3 + 0];
          dst[x * 4 + 3] = 255;
        }
      }
      return true;
    }

    if (mode == tile_mode_e::palette) {
      if (payload_len < 1) {
        return false;
      }
      const int count = payload[0];
      if (count < 2 || count > 16) {
        return false;
      }
      const int bpp = (count <= 2) ? 1 : (count <= 4 ? 2 : 4);
      const std::size_t idx_bytes = (static_cast<std::size_t>(pixels) * static_cast<std::size_t>(bpp) + 7u) / 8u;
      if (payload_len != 1u + static_cast<std::size_t>(count) * 3u + idx_bytes) {
        return false;
      }
      const std::uint8_t *pal = payload + 1;
      bit_reader_t br(payload + 1 + static_cast<std::size_t>(count) * 3u, idx_bytes);
      for (int y = 0; y < tile_h; ++y) {
        std::uint8_t *dst = dst_bgra + static_cast<std::size_t>(tile_y + y) * dst_stride + static_cast<std::size_t>(tile_x) * 4u;
        for (int x = 0; x < tile_w; ++x) {
          std::uint32_t idx = 0;
          if (!br.read_bits(bpp, idx) || static_cast<int>(idx) >= count) {
            return false;
          }
          dst[x * 4 + 0] = pal[idx * 3 + 2];
          dst[x * 4 + 1] = pal[idx * 3 + 1];
          dst[x * 4 + 2] = pal[idx * 3 + 0];
          dst[x * 4 + 3] = 255;
        }
      }
      return true;
    }

    if (mode == tile_mode_e::ycocgr_med_rice || mode == tile_mode_e::ycocgr_temporal_rice) {
      if (payload_len < 6) {
        return false;
      }
      const std::size_t len_y = read_u16_le(payload + 0);
      const std::size_t len_co = read_u16_le(payload + 2);
      const std::size_t len_cg = read_u16_le(payload + 4);
      if (6u + len_y + len_co + len_cg != payload_len) {
        return false;
      }

      std::array<std::uint16_t, MAX_TILE_PIXELS> sym_y {};
      std::array<std::uint16_t, MAX_TILE_PIXELS> sym_co {};
      std::array<std::uint16_t, MAX_TILE_PIXELS> sym_cg {};
      if (!decode_rice_channel(payload + 6, len_y, tile_w, tile_h, 8, sym_y.data()) || !decode_rice_channel(payload + 6 + len_y, len_co, tile_w, tile_h, 10, sym_co.data()) || !decode_rice_channel(payload + 6 + len_y + len_co, len_cg, tile_w, tile_h, 10, sym_cg.data())) {
        return false;
      }

      if (mode == tile_mode_e::ycocgr_med_rice) {
        std::array<std::int32_t, MAX_TILE_PIXELS> plane_y {};
        std::array<std::int32_t, MAX_TILE_PIXELS> plane_co {};
        std::array<std::int32_t, MAX_TILE_PIXELS> plane_cg {};

        for (int y = 0; y < tile_h; ++y) {
          std::uint8_t *dst = dst_bgra + static_cast<std::size_t>(tile_y + y) * dst_stride + static_cast<std::size_t>(tile_x) * 4u;
          for (int x = 0; x < tile_w; ++x) {
            const int i = y * tile_w + x;
            const std::int32_t py = med_predict(
              (x > 0) ? plane_y[i - 1] : 0,
              (y > 0) ? plane_y[i - tile_w] : 0,
              (x > 0 && y > 0) ? plane_y[i - tile_w - 1] : 0
            );
            const std::int32_t yv = static_cast<std::int32_t>(static_cast<std::uint8_t>((py + zigzag_decode(sym_y[i])) & 0xFF));

            const std::int32_t pco = med_predict(
              (x > 0) ? plane_co[i - 1] : 0,
              (y > 0) ? plane_co[i - tile_w] : 0,
              (x > 0 && y > 0) ? plane_co[i - tile_w - 1] : 0
            );
            const std::int32_t cov = pco + zigzag_decode(sym_co[i]);

            const std::int32_t pcg = med_predict(
              (x > 0) ? plane_cg[i - 1] : 0,
              (y > 0) ? plane_cg[i - tile_w] : 0,
              (x > 0 && y > 0) ? plane_cg[i - tile_w - 1] : 0
            );
            const std::int32_t cgv = pcg + zigzag_decode(sym_cg[i]);

            plane_y[i] = yv;
            plane_co[i] = cov;
            plane_cg[i] = cgv;

            std::uint8_t r = 0, g = 0, b = 0;
            ycocgr_to_rgb8(yv, cov, cgv, r, g, b);
            dst[x * 4 + 0] = b;
            dst[x * 4 + 1] = g;
            dst[x * 4 + 2] = r;
            dst[x * 4 + 3] = 255;
          }
        }
        return true;
      }

      if (!pred_bgra) {
        return false;
      }
      for (int y = 0; y < tile_h; ++y) {
        const std::uint8_t *psrc = pred_bgra + static_cast<std::size_t>(tile_y + y) * pred_stride + static_cast<std::size_t>(tile_x) * 4u;
        std::uint8_t *dst = dst_bgra + static_cast<std::size_t>(tile_y + y) * dst_stride + static_cast<std::size_t>(tile_x) * 4u;
        for (int x = 0; x < tile_w; ++x) {
          const int i = y * tile_w + x;
          std::int32_t py = 0, pco = 0, pcg = 0;
          rgb8_to_ycocgr(psrc[x * 4 + 2], psrc[x * 4 + 1], psrc[x * 4 + 0], py, pco, pcg);
          const std::int32_t yv = static_cast<std::int32_t>(static_cast<std::uint8_t>((py + zigzag_decode(sym_y[i])) & 0xFF));
          const std::int32_t cov = pco + zigzag_decode(sym_co[i]);
          const std::int32_t cgv = pcg + zigzag_decode(sym_cg[i]);
          std::uint8_t r = 0, g = 0, b = 0;
          ycocgr_to_rgb8(yv, cov, cgv, r, g, b);
          dst[x * 4 + 0] = b;
          dst[x * 4 + 1] = g;
          dst[x * 4 + 2] = r;
          dst[x * 4 + 3] = 255;
        }
      }
      return true;
    }

    return false;
  }

  // ---------------------------------------------------------------------------
  // cpu_encoder_t
  // ---------------------------------------------------------------------------
  cpu_encoder_t::cpu_encoder_t(int thread_count):
      requested_threads_(thread_count) {
    if (requested_threads_ <= 0) {
      const unsigned hc = std::thread::hardware_concurrency();
      requested_threads_ = static_cast<int>(std::clamp(hc ? hc : 4u, 2u, 8u));
    }
  }

  cpu_encoder_t::~cpu_encoder_t() {
    stop_workers();
  }

  void cpu_encoder_t::reset() {
    has_prev_ = false;
    row_crc_valid_ = false;
    last_combined_crc_ = 0;
    width_ = 0;
    height_ = 0;
    prev_bgra_.clear();
    pred_bgra_.clear();
  }

  void cpu_encoder_t::ensure_workers(int count) {
    if (!workers_.empty() || count <= 1) {
      return;
    }
    const int spawn = count - 1;
    workers_.reserve(spawn);
    for (int i = 0; i < spawn; ++i) {
      workers_.emplace_back([this, idx = i + 1, total = count]() {
        std::uint64_t seen_epoch = 0;
        while (true) {
          const std::function<void(int, int)> *fn = nullptr;
          int rows = 0;
          {
            std::unique_lock lock {pool_mutex_};
            pool_cv_.wait(lock, [&]() {
              return stopping_ || job_epoch_ != seen_epoch;
            });
            if (stopping_) {
              return;
            }
            seen_epoch = job_epoch_;
            fn = job_fn_;
            rows = job_rows_;
          }
          const int b = (rows * idx) / total;
          const int e = (rows * (idx + 1)) / total;
          if (fn && b < e) {
            (*fn)(b, e);
          }
          {
            std::lock_guard lock {pool_mutex_};
            if (--pending_workers_ == 0) {
              pool_done_cv_.notify_one();
            }
          }
        }
      });
    }
  }

  void cpu_encoder_t::stop_workers() {
    {
      std::lock_guard lock {pool_mutex_};
      stopping_ = true;
    }
    pool_cv_.notify_all();
    for (auto &t : workers_) {
      if (t.joinable()) {
        t.join();
      }
    }
    workers_.clear();
    stopping_ = false;
  }

  void cpu_encoder_t::run_parallel_rows(int rows, const std::function<void(int, int)> &fn) {
    if (rows <= 1 || requested_threads_ <= 1) {
      fn(0, rows);
      return;
    }
    ensure_workers(requested_threads_);
    const int total = static_cast<int>(workers_.size()) + 1;
    {
      std::lock_guard lock {pool_mutex_};
      job_fn_ = &fn;
      job_rows_ = rows;
      pending_workers_ = total - 1;
      ++job_epoch_;
    }
    pool_cv_.notify_all();
    const int b = 0;
    const int e = rows / total;
    if (b < e) {
      fn(b, e);
    }
    {
      std::unique_lock lock {pool_mutex_};
      pool_done_cv_.wait(lock, [&]() {
        return pending_workers_ == 0;
      });
    }
  }

  bool cpu_encoder_t::load_reference(
    const std::uint8_t *bgra,
    int stride,
    int width,
    int height
  ) {
    if (!bgra || width <= 0 || height <= 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM || stride < width * 4) {
      return false;
    }
    const int dst_stride = width * 4;
    const std::size_t frame_bytes = static_cast<std::size_t>(dst_stride) * static_cast<std::size_t>(height);
    if (width != width_ || height != height_) {
      width_ = width;
      height_ = height;
      prev_bgra_.resize(frame_bytes);
      pred_bgra_.resize(frame_bytes);
      row_crcs_.resize(static_cast<std::size_t>(height));
    }
    if (stride == dst_stride) {
      std::memcpy(prev_bgra_.data(), bgra, frame_bytes);
    } else {
      for (int y = 0; y < height; ++y) {
        std::memcpy(
          prev_bgra_.data() + static_cast<std::size_t>(y) * dst_stride,
          bgra + static_cast<std::size_t>(y) * stride,
          static_cast<std::size_t>(dst_stride)
        );
      }
    }
    has_prev_ = true;
    row_crc_valid_ = false;
    last_combined_crc_ = 0;
    return true;
  }

  void cpu_encoder_t::commit_reference(
    const std::uint8_t *bgra,
    int stride,
    const frame_analysis_t &a
  ) {
    const int dst_stride = width_ * 4;
    const std::size_t frame_bytes = static_cast<std::size_t>(dst_stride) * static_cast<std::size_t>(height_);
    const int tiles_x = (width_ + TILE_SIZE - 1) / TILE_SIZE;
    const int tiles_y = (height_ + TILE_SIZE - 1) / TILE_SIZE;
    const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);

    if (a.is_keyframe || a.dirty_tiles.size() == total_tiles) {
      if (stride == dst_stride) {
        std::memcpy(prev_bgra_.data(), bgra, frame_bytes);
      } else {
        for (int y = 0; y < height_; ++y) {
          std::memcpy(
            prev_bgra_.data() + static_cast<std::size_t>(y) * dst_stride,
            bgra + static_cast<std::size_t>(y) * stride,
            static_cast<std::size_t>(dst_stride)
          );
        }
      }
      has_prev_ = true;
      return;
    }

    if (!a.copy_rects.empty()) {
      prev_bgra_.swap(pred_bgra_);
    }

    for (const std::uint32_t idx : a.dirty_tiles) {
      const int tx = static_cast<int>(idx % static_cast<std::uint32_t>(tiles_x));
      const int ty = static_cast<int>(idx / static_cast<std::uint32_t>(tiles_x));
      const int tile_x = tx * TILE_SIZE;
      const int tile_y = ty * TILE_SIZE;
      const int tile_w = std::min(TILE_SIZE, width_ - tile_x);
      const int tile_h = std::min(TILE_SIZE, height_ - tile_y);
      const std::size_t copy_bytes = static_cast<std::size_t>(tile_w) * 4u;
      for (int y = 0; y < tile_h; ++y) {
        std::memcpy(
          prev_bgra_.data() + static_cast<std::size_t>(tile_y + y) * dst_stride + static_cast<std::size_t>(tile_x) * 4u,
          bgra + static_cast<std::size_t>(tile_y + y) * stride + static_cast<std::size_t>(tile_x) * 4u,
          copy_bytes
        );
      }
    }
    has_prev_ = true;
  }

  void cpu_encoder_t::update_row_crcs_and_hash(
    const std::uint8_t *bgra,
    int stride,
    const frame_analysis_t &a,
    hash_algo_e hash_algo,
    std::array<std::uint8_t, 32> &out_hash
  ) {
    out_hash.fill(0);
    if (hash_algo != hash_algo_e::crc32c) {
      row_crc_valid_ = false;
      if (hash_algo == hash_algo_e::blake3) {
        out_hash = blake3_rgb24_from_bgra(bgra, stride, width_, height_);
      }
      return;
    }

    bool can_incremental =
      !a.is_keyframe &&
      row_crc_valid_ &&
      row_crcs_.size() == static_cast<std::size_t>(height_);

    if (can_incremental && !a.copy_rects.empty()) {
      for (const auto &r : a.copy_rects) {
        if (r.src_x != 0 || r.dst_x != 0 || r.w != static_cast<std::uint16_t>(width_)) {
          can_incremental = false;
          break;
        }
      }
    }

    if (!can_incremental) {
      std::function<void(int, int)> hash_job = [&](int y_begin, int y_end) {
        for (int y = y_begin; y < y_end; ++y) {
          row_crcs_[static_cast<std::size_t>(y)] = crc32c_rgb24_from_bgra_row(
            bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride),
            width_
          );
        }
      };
      run_parallel_rows(height_, hash_job);
      last_combined_crc_ = crc32c_combine_rows(
        row_crcs_.data(),
        static_cast<std::size_t>(height_),
        static_cast<std::uint64_t>(width_) * 3ULL
      );
      row_crc_valid_ = true;
      write_u32_le(out_hash.data(), last_combined_crc_);
      return;
    }

    if (a.copy_rects.empty() && a.dirty_tiles.empty()) {
      write_u32_le(out_hash.data(), last_combined_crc_);
      return;
    }

    if (!a.copy_rects.empty()) {
      row_crcs_tmp_ = row_crcs_;
      for (const auto &r : a.copy_rects) {
        for (int i = 0; i < r.h; ++i) {
          row_crcs_[static_cast<std::size_t>(r.dst_y + i)] = row_crcs_tmp_[static_cast<std::size_t>(r.src_y + i)];
        }
      }
    }

    if (!a.dirty_tiles.empty()) {
      const int tiles_x = (width_ + TILE_SIZE - 1) / TILE_SIZE;
      std::vector<int> dirty_tile_rows;
      dirty_tile_rows.reserve(64);
      int last_ty = -1;
      for (const std::uint32_t idx : a.dirty_tiles) {
        const int ty = static_cast<int>(idx / static_cast<std::uint32_t>(tiles_x));
        if (ty != last_ty) {
          dirty_tile_rows.push_back(ty);
          last_ty = ty;
        }
      }

      if (dirty_tile_rows.size() <= 4 || requested_threads_ <= 1) {
        for (const int ty : dirty_tile_rows) {
          const int y0 = ty * TILE_SIZE;
          const int y1 = std::min(height_, y0 + TILE_SIZE);
          for (int y = y0; y < y1; ++y) {
            row_crcs_[static_cast<std::size_t>(y)] = crc32c_rgb24_from_bgra_row(
              bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride),
              width_
            );
          }
        }
      } else {
        std::function<void(int, int)> dirty_hash_job = [&](int b, int e) {
          for (int k = b; k < e; ++k) {
            const int ty = dirty_tile_rows[static_cast<std::size_t>(k)];
            const int y0 = ty * TILE_SIZE;
            const int y1 = std::min(height_, y0 + TILE_SIZE);
            for (int y = y0; y < y1; ++y) {
              row_crcs_[static_cast<std::size_t>(y)] = crc32c_rgb24_from_bgra_row(
                bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride),
                width_
              );
            }
          }
        };
        run_parallel_rows(static_cast<int>(dirty_tile_rows.size()), dirty_hash_job);
      }
    }

    last_combined_crc_ = crc32c_combine_rows(
      row_crcs_.data(),
      static_cast<std::size_t>(height_),
      static_cast<std::uint64_t>(width_) * 3ULL
    );
    row_crc_valid_ = true;
    write_u32_le(out_hash.data(), last_combined_crc_);
  }

  bool cpu_encoder_t::analyze_frame(
    const std::uint8_t *bgra,
    int stride,
    int width,
    int height,
    bool force_keyframe,
    frame_analysis_t &out
  ) {
    out.valid = false;
    out.copy_rects.clear();
    out.dirty_tiles.clear();

    if (!bgra || width <= 0 || height <= 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM || stride < width * 4) {
      return false;
    }

    const bool dims_changed = (width != width_ || height != height_);
    const bool is_keyframe = force_keyframe || !has_prev_ || dims_changed;
    const int dst_stride = width * 4;
    const std::size_t frame_bytes = static_cast<std::size_t>(dst_stride) * static_cast<std::size_t>(height);

    if (dims_changed) {
      width_ = width;
      height_ = height;
      prev_bgra_.resize(frame_bytes);
      pred_bgra_.resize(frame_bytes);
      row_crcs_.resize(static_cast<std::size_t>(height));
      row_crc_valid_ = false;
      last_combined_crc_ = 0;
    }

    const int tiles_x = (width + TILE_SIZE - 1) / TILE_SIZE;
    const int tiles_y = (height + TILE_SIZE - 1) / TILE_SIZE;
    const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);
    tile_slots_.resize(total_tiles);

    out.valid = true;
    out.is_keyframe = is_keyframe;
    out.width = width;
    out.height = height;

    if (is_keyframe) {
      out.dirty_tiles.resize(total_tiles);
      for (std::size_t i = 0; i < total_tiles; ++i) {
        out.dirty_tiles[i] = static_cast<std::uint32_t>(i);
      }
      return true;
    }

    out.copy_rects = detect_scroll_copy_rects(prev_bgra_.data(), dst_stride, bgra, stride, width, height);
    const std::uint8_t *pred_ptr = prev_bgra_.data();
    if (!out.copy_rects.empty()) {
      apply_copy_rects_bgra(prev_bgra_.data(), dst_stride, pred_bgra_.data(), dst_stride, width, height, out.copy_rects);
      pred_ptr = pred_bgra_.data();
    }

    per_row_dirty_.resize(static_cast<std::size_t>(tiles_y));
    std::function<void(int, int)> compare_job = [&](int ty_begin, int ty_end) {
      for (int ty = ty_begin; ty < ty_end; ++ty) {
        auto &row_list = per_row_dirty_[static_cast<std::size_t>(ty)];
        row_list.clear();
        const int tile_y = ty * TILE_SIZE;
        const int tile_h = std::min(TILE_SIZE, height - tile_y);
        for (int tx = 0; tx < tiles_x; ++tx) {
          const int tile_x = tx * TILE_SIZE;
          const int tile_w = std::min(TILE_SIZE, width - tile_x);
          if (!tiles_equal_rgb24(bgra, stride, pred_ptr, dst_stride, tile_x, tile_y, tile_w, tile_h)) {
            row_list.push_back(static_cast<std::uint32_t>(ty) * static_cast<std::uint32_t>(tiles_x) + static_cast<std::uint32_t>(tx));
          }
        }
      }
    };
    run_parallel_rows(tiles_y, compare_job);

    std::size_t dirty_total = 0;
    for (int ty = 0; ty < tiles_y; ++ty) {
      dirty_total += per_row_dirty_[static_cast<std::size_t>(ty)].size();
    }
    out.dirty_tiles.reserve(dirty_total);
    for (int ty = 0; ty < tiles_y; ++ty) {
      const auto &row_list = per_row_dirty_[static_cast<std::size_t>(ty)];
      out.dirty_tiles.insert(out.dirty_tiles.end(), row_list.begin(), row_list.end());
    }
    return true;
  }

  bool cpu_encoder_t::encode_analyzed(
    const std::uint8_t *bgra,
    int stride,
    const frame_analysis_t &a,
    std::uint64_t frame_id,
    std::uint64_t capture_ts_us,
    hash_algo_e hash_algo,
    std::vector<std::uint8_t> &out_packet,
    encode_stats_t *out_stats
  ) {
    // The analysis indexes tile slots and reference rows: it must come from this encoder's
    // analyze_frame for the same frame size.
    if (!bgra || stride < width_ * 4 || !validate_frame_analysis(a, width_, height_) || (!a.is_keyframe && !has_prev_)) {
      return false;
    }

    const int dst_stride = width_ * 4;
    const int tiles_x = (width_ + TILE_SIZE - 1) / TILE_SIZE;
    const int tiles_y = (height_ + TILE_SIZE - 1) / TILE_SIZE;
    const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);
    tile_slots_.resize(total_tiles);

    const std::uint8_t *pred_ptr = a.is_keyframe ? nullptr : (a.copy_rects.empty() ? prev_bgra_.data() : pred_bgra_.data());

    const std::size_t ndirty = a.dirty_tiles.size();
    auto encode_one = [&](std::uint32_t idx) {
      const int tx = static_cast<int>(idx % static_cast<std::uint32_t>(tiles_x));
      const int ty = static_cast<int>(idx / static_cast<std::uint32_t>(tiles_x));
      const int tile_x = tx * TILE_SIZE;
      const int tile_y = ty * TILE_SIZE;
      const int tile_w = std::min(TILE_SIZE, width_ - tile_x);
      const int tile_h = std::min(TILE_SIZE, height_ - tile_y);
      auto &slot = tile_slots_[idx];
      slot.dirty = true;
      slot.mode = encode_tile_best(
        bgra,
        stride,
        pred_ptr,
        dst_stride,
        tile_x,
        tile_y,
        tile_w,
        tile_h,
        !a.is_keyframe,
        slot.payload
      );
    };

    if (ndirty <= 2 || requested_threads_ <= 1) {
      for (const std::uint32_t idx : a.dirty_tiles) {
        encode_one(idx);
      }
    } else {
      std::atomic<std::size_t> next_idx {0};
      const int workers_needed = std::min<int>(requested_threads_, static_cast<int>(ndirty));
      std::function<void(int, int)> encode_job = [&](int, int) {
        while (true) {
          const std::size_t k = next_idx.fetch_add(1, std::memory_order_relaxed);
          if (k >= ndirty) {
            break;
          }
          encode_one(a.dirty_tiles[k]);
        }
      };
      run_parallel_rows(workers_needed, encode_job);
    }

    // Compute canonical RGB24 frame hash (incremental CRC32C when applicable)
    std::array<std::uint8_t, 32> frame_hash {};
    update_row_crcs_and_hash(bgra, stride, a, hash_algo, frame_hash);

    // Commit reference buffer
    commit_reference(bgra, stride, a);

    // Pack output packet iterating only dirty_tiles
    const std::size_t copy_bytes = a.copy_rects.size() * COPY_RECT_WIRE_SIZE;
    const std::size_t bitmap_bytes = (total_tiles + 7u) / 8u;
    std::size_t dirty_bytes = 0;
    encode_stats_t stats {};
    stats.total_tiles = static_cast<std::uint32_t>(total_tiles);
    stats.copy_rects = static_cast<std::uint32_t>(a.copy_rects.size());
    stats.dirty_tiles = static_cast<std::uint32_t>(ndirty);

    for (const std::uint32_t idx : a.dirty_tiles) {
      const auto &slot = tile_slots_[idx];
      dirty_bytes += TILE_HEADER_SIZE + slot.payload.size();
      switch (slot.mode) {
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

    const std::size_t payload_len = copy_bytes + bitmap_bytes + dirty_bytes;
    if (payload_len > MAX_PAYLOAD_BYTES) {
      return false;
    }

    out_packet.resize(HEADER_SIZE + payload_len);
    frame_header_t hdr;
    hdr.version = PROTOCOL_VERSION;
    hdr.flags = a.is_keyframe ? FLAG_KEYFRAME : 0;
    hdr.frame_id = frame_id;
    hdr.capture_ts_us = capture_ts_us;
    hdr.width = static_cast<std::uint16_t>(width_);
    hdr.height = static_cast<std::uint16_t>(height_);
    hdr.tile_size = TILE_SIZE;
    hdr.hash_algo = hash_algo;
    hdr.copy_rect_count = static_cast<std::uint8_t>(a.copy_rects.size());
    hdr.dirty_tile_count = stats.dirty_tiles;
    hdr.payload_len = static_cast<std::uint32_t>(payload_len);
    hdr.frame_hash = frame_hash;
    write_frame_header(out_packet.data(), hdr);

    std::uint8_t *p = out_packet.data() + HEADER_SIZE;
    for (const auto &r : a.copy_rects) {
      write_u16_le(p + 0, r.src_x);
      write_u16_le(p + 2, r.src_y);
      write_u16_le(p + 4, r.dst_x);
      write_u16_le(p + 6, r.dst_y);
      write_u16_le(p + 8, r.w);
      write_u16_le(p + 10, r.h);
      p += COPY_RECT_WIRE_SIZE;
    }

    std::memset(p, 0, bitmap_bytes);
    for (const std::uint32_t idx : a.dirty_tiles) {
      p[idx >> 3] |= static_cast<std::uint8_t>(1u << (idx & 7u));
    }
    p += bitmap_bytes;

    for (const std::uint32_t idx : a.dirty_tiles) {
      const auto &slot = tile_slots_[idx];
      p[0] = static_cast<std::uint8_t>(slot.mode);
      write_u16_le(p + 1, static_cast<std::uint16_t>(slot.payload.size()));
      std::memcpy(p + TILE_HEADER_SIZE, slot.payload.data(), slot.payload.size());
      p += TILE_HEADER_SIZE + slot.payload.size();
    }

    if (out_stats) {
      *out_stats = stats;
    }
    return true;
  }

  bool cpu_encoder_t::commit_analyzed(
    const std::uint8_t *bgra,
    int stride,
    const frame_analysis_t &a,
    hash_algo_e hash_algo
  ) {
    if (!bgra || stride < width_ * 4 || !validate_frame_analysis(a, width_, height_) || (!a.is_keyframe && !has_prev_)) {
      return false;
    }
    std::array<std::uint8_t, 32> dummy_hash {};
    update_row_crcs_and_hash(bgra, stride, a, hash_algo, dummy_hash);
    commit_reference(bgra, stride, a);
    return true;
  }

  bool cpu_encoder_t::encode_frame(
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
  ) {
    if (!analyze_frame(bgra, stride, width, height, force_keyframe, reusable_analysis_)) {
      return false;
    }
    return encode_analyzed(bgra, stride, reusable_analysis_, frame_id, capture_ts_us, hash_algo, out_packet, out_stats);
  }

  // ---------------------------------------------------------------------------
  // cpu_decoder_t
  // ---------------------------------------------------------------------------
  cpu_decoder_t::cpu_decoder_t(int thread_count):
      requested_threads_(thread_count) {
    if (requested_threads_ <= 0) {
      const unsigned hc = std::thread::hardware_concurrency();
      requested_threads_ = static_cast<int>(std::clamp(hc ? hc : 4u, 2u, 8u));
    }
  }

  cpu_decoder_t::~cpu_decoder_t() {
    stop_workers();
  }

  void cpu_decoder_t::reset() {
    has_prev_ = false;
    width_ = 0;
    height_ = 0;
    prev_bgra_.clear();
    curr_bgra_.clear();
  }

  void cpu_decoder_t::ensure_workers(int count) {
    if (!workers_.empty() || count <= 1) {
      return;
    }
    const int spawn = count - 1;
    workers_.reserve(spawn);
    for (int i = 0; i < spawn; ++i) {
      workers_.emplace_back([this, idx = i + 1, total = count]() {
        std::uint64_t seen_epoch = 0;
        while (true) {
          const std::function<void(int, int)> *fn = nullptr;
          int count_items = 0;
          {
            std::unique_lock lock {pool_mutex_};
            pool_cv_.wait(lock, [&]() {
              return stopping_ || job_epoch_ != seen_epoch;
            });
            if (stopping_) {
              return;
            }
            seen_epoch = job_epoch_;
            fn = job_fn_;
            count_items = job_count_;
          }
          const int b = (count_items * idx) / total;
          const int e = (count_items * (idx + 1)) / total;
          if (fn && b < e) {
            (*fn)(b, e);
          }
          {
            std::lock_guard lock {pool_mutex_};
            if (--pending_workers_ == 0) {
              pool_done_cv_.notify_one();
            }
          }
        }
      });
    }
  }

  void cpu_decoder_t::stop_workers() {
    {
      std::lock_guard lock {pool_mutex_};
      stopping_ = true;
    }
    pool_cv_.notify_all();
    for (auto &t : workers_) {
      if (t.joinable()) {
        t.join();
      }
    }
    workers_.clear();
    stopping_ = false;
  }

  void cpu_decoder_t::run_parallel_jobs(int count, const std::function<void(int, int)> &fn) {
    if (count <= 1 || requested_threads_ <= 1) {
      fn(0, count);
      return;
    }
    ensure_workers(requested_threads_);
    const int total = static_cast<int>(workers_.size()) + 1;
    {
      std::lock_guard lock {pool_mutex_};
      job_fn_ = &fn;
      job_count_ = count;
      pending_workers_ = total - 1;
      ++job_epoch_;
    }
    pool_cv_.notify_all();
    const int b = 0;
    const int e = count / total;
    if (b < e) {
      fn(b, e);
    }
    {
      std::unique_lock lock {pool_mutex_};
      pool_done_cv_.wait(lock, [&]() {
        return pending_workers_ == 0;
      });
    }
  }

  bool cpu_decoder_t::decode_frame(
    const std::uint8_t *packet,
    std::size_t packet_len,
    bool verify_hash,
    frame_header_t *out_header,
    decode_stats_t *out_stats
  ) {
    parsed_frame_t parsed;
    if (!parse_frame_packet(packet, packet_len, parsed)) {
      return false;
    }

    const int w = parsed.header.width;
    const int h = parsed.header.height;
    const int stride = w * 4;
    const bool is_keyframe = (parsed.header.flags & FLAG_KEYFRAME) != 0;
    const bool dims_changed = (w != width_ || h != height_);

    if (!is_keyframe && (!has_prev_ || dims_changed)) {
      return false;
    }

    const int tiles_x = (w + TILE_SIZE - 1) / TILE_SIZE;
    const int tiles_y = (h + TILE_SIZE - 1) / TILE_SIZE;
    const std::size_t total_tiles = static_cast<std::size_t>(tiles_x) * static_cast<std::size_t>(tiles_y);

    if (is_keyframe && (parsed.header.copy_rect_count != 0 || parsed.header.dirty_tile_count != total_tiles)) {
      return false;
    }

    dirty_refs_.clear();
    dirty_refs_.reserve(parsed.header.dirty_tile_count);
    std::size_t offset = 0;

    for (std::size_t idx = 0; idx < total_tiles; ++idx) {
      if (!((parsed.skip_bitmap[idx >> 3] >> (idx & 7u)) & 1u)) {
        continue;
      }
      if (offset + TILE_HEADER_SIZE > parsed.tiles_data_bytes) {
        return false;
      }
      const std::uint8_t mode_raw = parsed.tiles_data[offset];
      const std::uint16_t len = read_u16_le(parsed.tiles_data + offset + 1);
      offset += TILE_HEADER_SIZE;
      if (len > MAX_TILE_PAYLOAD || offset + len > parsed.tiles_data_bytes) {
        return false;
      }
      if (mode_raw < static_cast<std::uint8_t>(tile_mode_e::solid) || mode_raw > static_cast<std::uint8_t>(tile_mode_e::raw_rgb24)) {
        return false;
      }
      if (is_keyframe && mode_raw == static_cast<std::uint8_t>(tile_mode_e::ycocgr_temporal_rice)) {
        return false;
      }
      dirty_refs_.push_back(dirty_ref_t {
        static_cast<std::uint16_t>(idx % static_cast<std::size_t>(tiles_x)),
        static_cast<std::uint16_t>(idx / static_cast<std::size_t>(tiles_x)),
        static_cast<tile_mode_e>(mode_raw),
        parsed.tiles_data + offset,
        len,
      });
      offset += len;
    }

    if (offset != parsed.tiles_data_bytes) {
      return false;
    }

    const std::size_t frame_bytes = static_cast<std::size_t>(stride) * static_cast<std::size_t>(h);
    if (dims_changed) {
      width_ = w;
      height_ = h;
      prev_bgra_.resize(frame_bytes);
      curr_bgra_.resize(frame_bytes);
      row_crcs_.resize(static_cast<std::size_t>(h));
    }

    if (!is_keyframe && !parsed.copy_rects.empty()) {
      // Zero-copy ping-pong: previous decoded frame in curr_bgra_ becomes prev_bgra_
      prev_bgra_.swap(curr_bgra_);
      apply_copy_rects_bgra(prev_bgra_.data(), stride, curr_bgra_.data(), stride, w, h, parsed.copy_rects);
    }

    std::atomic_bool decode_ok {true};

    std::function<void(int, int)> decode_job = [&](int begin_idx, int end_idx) {
      for (int i = begin_idx; i < end_idx; ++i) {
        if (!decode_ok.load(std::memory_order_relaxed)) {
          return;
        }
        const dirty_ref_t &ref = dirty_refs_[static_cast<std::size_t>(i)];
        const int tile_x = static_cast<int>(ref.tx) * TILE_SIZE;
        const int tile_y = static_cast<int>(ref.ty) * TILE_SIZE;
        const int tile_w = std::min(TILE_SIZE, w - tile_x);
        const int tile_h = std::min(TILE_SIZE, h - tile_y);
        if (!decode_tile_to_bgra(
              ref.mode,
              ref.payload,
              ref.payload_len,
              curr_bgra_.data(),
              stride,
              curr_bgra_.data(),
              stride,
              tile_x,
              tile_y,
              tile_w,
              tile_h
            )) {
          decode_ok.store(false, std::memory_order_relaxed);
          return;
        }
      }
    };
    run_parallel_jobs(static_cast<int>(dirty_refs_.size()), decode_job);

    if (!decode_ok.load(std::memory_order_acquire)) {
      has_prev_ = false;
      return false;
    }

    decode_stats_t stats {};
    stats.dirty_tiles = parsed.header.dirty_tile_count;
    stats.copy_rects = parsed.header.copy_rect_count;
    if (verify_hash && parsed.header.hash_algo != hash_algo_e::none) {
      const auto hash_t0 = std::chrono::steady_clock::now();
      stats.hash_verified = true;
      if (parsed.header.hash_algo == hash_algo_e::crc32c) {
        std::function<void(int, int)> hash_job = [&](int y_begin, int y_end) {
          for (int y = y_begin; y < y_end; ++y) {
            row_crcs_[static_cast<std::size_t>(y)] = crc32c_rgb24_from_bgra_row(
              curr_bgra_.data() + static_cast<std::size_t>(y) * stride,
              w
            );
          }
        };
        run_parallel_jobs(h, hash_job);
        const std::uint32_t combined = crc32c_combine_rows(
          row_crcs_.data(),
          static_cast<std::size_t>(h),
          static_cast<std::uint64_t>(w) * 3ULL
        );
        write_u32_le(stats.computed_hash.data(), combined);
      } else {
        stats.computed_hash = blake3_rgb24_from_bgra(curr_bgra_.data(), stride, w, h);
      }
      stats.hash_matched = (stats.computed_hash == parsed.header.frame_hash);
      const auto hash_t1 = std::chrono::steady_clock::now();
      stats.hash_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(hash_t1 - hash_t0).count()
      );
    }

    has_prev_ = true;

    if (out_header) {
      *out_header = parsed.header;
    }
    if (out_stats) {
      *out_stats = stats;
    }
    return true;
  }

}  // namespace sds::lossless
