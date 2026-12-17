/**
 * @file src/sds/lossless_stream.cpp
 * @brief Host-side PQ TLS 1.3 upgraded binary stream controller and latest-frame-wins encoder worker.
 */

#include "lossless_stream.h"

#include "src/logging.h"
#include "src/platform/common.h"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace sds::lossless {
  namespace {
    class cpu_backend_adapter_t final: public encoder_backend_t {
    public:
      explicit cpu_backend_adapter_t(int thread_count = 0):
          enc_(thread_count) {}

      std::string name() const override {
        return "cpu-simd";
      }

      bool is_gpu() const override {
        return false;
      }

      void reset() override {
        enc_.reset();
      }

      bool load_reference(
        const std::uint8_t *bgra,
        int stride,
        int width,
        int height
      ) override {
        return enc_.load_reference(bgra, stride, width, height);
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
        return enc_.encode_frame(
          bgra,
          stride,
          width,
          height,
          frame_id,
          capture_ts_us,
          hash_algo,
          force_keyframe,
          out_packet,
          out_stats
        );
      }

    private:
      cpu_encoder_t enc_;
    };

    class hybrid_encoder_backend_t final: public encoder_backend_t {
    public:
      hybrid_encoder_backend_t(
        std::unique_ptr<encoder_backend_t> large_backend,
        int cpu_max_dirty_tiles
      ):
          large_(std::move(large_backend)),
          cpu_max_dirty_tiles_(cpu_max_dirty_tiles >= 0 ? cpu_max_dirty_tiles : -1) {}

      std::string name() const override {
        if (large_) {
          return std::string {"hybrid(cpu+"} + large_->name() + ")";
        }
        return "cpu-simd";
      }

      bool is_gpu() const override {
        return large_ != nullptr && large_->is_gpu();
      }

      std::string device_info() const override {
        return large_ ? large_->device_info() : std::string {};
      }

      bool supports_dmabuf() const override {
        return large_ != nullptr && large_->supports_dmabuf();
      }

      bool supports_d3d11_shared() const override {
        return large_ != nullptr && large_->supports_d3d11_shared();
      }

      void reset() override {
        cpu_.reset();
        if (large_) {
          large_->reset();
        }
        large_ref_valid_ = false;
        reset_adaptive_stats();
      }

      bool load_reference(
        const std::uint8_t *bgra,
        int stride,
        int width,
        int height
      ) override {
        large_ref_valid_ = false;
        if (large_) {
          large_->reset();
        }
        return cpu_.load_reference(bgra, stride, width, height);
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
        if (width != last_width_ || height != last_height_) {
          last_width_ = width;
          last_height_ = height;
          reset_adaptive_stats();
        }
        if (!cpu_.analyze_frame(bgra, stride, width, height, force_keyframe, analysis_)) {
          return false;
        }
        const int tiles_x = (width + TILE_SIZE - 1) / TILE_SIZE;
        const int tiles_y = (height + TILE_SIZE - 1) / TILE_SIZE;
        const int total_tiles = std::max(1, tiles_x * tiles_y);
        const int base_threshold = std::max(96, total_tiles / 6);
        int threshold = cpu_max_dirty_tiles_;
        if (threshold < 0) {
          if (adaptive_threshold_ < 0) {
            adaptive_threshold_ = base_threshold;
          }
          threshold = adaptive_threshold_;
        }

        const int dirty_count = static_cast<int>(analysis_.dirty_tiles.size());
        const bool use_large =
          large_ &&
          (analysis_.is_keyframe || dirty_count > threshold);

        if (use_large) {
          bool can_run_large = true;
          if (!large_ref_valid_ && !analysis_.is_keyframe) {
            const std::uint8_t *ref = cpu_.reference_bgra();
            if (!ref || !large_->load_reference(ref, width * 4, width, height)) {
              can_run_large = false;
            } else {
              large_ref_valid_ = true;
            }
          }
          if (can_run_large) {
            // The CPU reference must follow every frame the large backend encodes; if either
            // step fails, both references are dropped and the frame fails (the stream then
            // forces a keyframe), so the backends never encode against different references.
            // Only the large backend's encode is timed for the adaptive cutoff.
            const auto t0 = std::chrono::steady_clock::now();
            const bool large_ok = large_->encode_frame(
              bgra,
              stride,
              width,
              height,
              frame_id,
              capture_ts_us,
              hash_algo,
              analysis_.is_keyframe,
              out_packet,
              out_stats
            );
            const auto large_elapsed = std::chrono::steady_clock::now() - t0;
            if (!large_ok || !cpu_.commit_analyzed(bgra, stride, analysis_, hash_algo)) {
              large_ref_valid_ = false;
              cpu_.reset();
              large_->reset();
              out_packet.clear();
              return false;
            }
            if (cpu_max_dirty_tiles_ < 0 && !analysis_.is_keyframe && dirty_count > 0) {
              const auto elapsed_us = std::chrono::duration<double, std::micro>(large_elapsed).count();
              update_gpu_ema(elapsed_us, total_tiles);
            }
            large_ref_valid_ = true;
            return true;
          }
        }

        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = cpu_.encode_analyzed(
          bgra,
          stride,
          analysis_,
          frame_id,
          capture_ts_us,
          hash_algo,
          out_packet,
          out_stats
        );
        if (ok && cpu_max_dirty_tiles_ < 0 && !analysis_.is_keyframe && dirty_count >= 16) {
          const auto elapsed_us = std::chrono::duration<double, std::micro>(
                                    std::chrono::steady_clock::now() - t0
          )
                                    .count();
          update_cpu_ema(elapsed_us / static_cast<double>(dirty_count), total_tiles);
        }
        large_ref_valid_ = false;
        return ok;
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
        if (!large_ || !large_->supports_dmabuf()) {
          return false;
        }
        const bool need_keyframe = force_keyframe || !large_ref_valid_;
        const bool ok = large_->encode_frame_dmabuf(
          frame,
          frame_id,
          capture_ts_us,
          hash_algo,
          need_keyframe,
          out_packet,
          out_stats
        );
        // Reset CPU reference so any later RAM-path frame starts with a fresh keyframe.
        cpu_.reset();
        large_ref_valid_ = ok;
        return ok;
      }

      bool encode_frame_d3d11(
        const d3d11_frame_t &frame,
        std::uint64_t frame_id,
        std::uint64_t capture_ts_us,
        hash_algo_e hash_algo,
        bool force_keyframe,
        std::vector<std::uint8_t> &out_packet,
        encode_stats_t *out_stats
      ) override {
        if (!large_ || !large_->supports_d3d11_shared()) {
          return false;
        }
        const bool need_keyframe = force_keyframe || !large_ref_valid_;
        const bool ok = large_->encode_frame_d3d11(
          frame,
          frame_id,
          capture_ts_us,
          hash_algo,
          need_keyframe,
          out_packet,
          out_stats
        );
        // Reset CPU reference so any later RAM-path frame starts with a fresh keyframe.
        cpu_.reset();
        large_ref_valid_ = ok;
        return ok;
      }

    private:
      void reset_adaptive_stats() {
        adaptive_threshold_ = -1;
        cpu_us_per_tile_ema_ = 0.0;
        gpu_delta_us_ema_ = 0.0;
        cpu_samples_ = 0;
        gpu_samples_ = 0;
      }

      void update_adaptive_threshold(int total_tiles) {
        if (cpu_samples_ < 4 || gpu_samples_ < 2) {
          return;
        }
        const double ratio = gpu_delta_us_ema_ / std::max(1.0, cpu_us_per_tile_ema_);
        const int upper = std::max(64, total_tiles / 2);
        adaptive_threshold_ = std::clamp(static_cast<int>(ratio), 32, upper);
      }

      void update_cpu_ema(double us_per_tile, int total_tiles) {
        constexpr double kAlpha = 0.25;
        cpu_us_per_tile_ema_ = (cpu_samples_ == 0) ? us_per_tile : (1.0 - kAlpha) * cpu_us_per_tile_ema_ + kAlpha * us_per_tile;
        ++cpu_samples_;
        update_adaptive_threshold(total_tiles);
      }

      void update_gpu_ema(double delta_us, int total_tiles) {
        constexpr double kAlpha = 0.25;
        gpu_delta_us_ema_ = (gpu_samples_ == 0) ? delta_us : (1.0 - kAlpha) * gpu_delta_us_ema_ + kAlpha * delta_us;
        ++gpu_samples_;
        update_adaptive_threshold(total_tiles);
      }

      cpu_encoder_t cpu_;
      frame_analysis_t analysis_;
      std::unique_ptr<encoder_backend_t> large_;
      int cpu_max_dirty_tiles_ = -1;
      bool large_ref_valid_ = false;
      int last_width_ = 0;
      int last_height_ = 0;
      int adaptive_threshold_ = -1;
      double cpu_us_per_tile_ema_ = 0.0;
      double gpu_delta_us_ema_ = 0.0;
      int cpu_samples_ = 0;
      int gpu_samples_ = 0;
    };
  }  // namespace

  std::unique_ptr<encoder_backend_t> make_cpu_encoder_backend(int thread_count) {
    return std::make_unique<cpu_backend_adapter_t>(thread_count);
  }

  std::unique_ptr<encoder_backend_t> make_hybrid_encoder_backend(
    std::unique_ptr<encoder_backend_t> large_backend,
    int cpu_max_dirty_tiles
  ) {
    return std::make_unique<hybrid_encoder_backend_t>(std::move(large_backend), cpu_max_dirty_tiles);
  }

  std::unique_ptr<encoder_backend_t> select_encoder_backend(
    std::string_view preference,
    int hybrid_max_cpu_tiles
  ) {
    std::unique_ptr<encoder_backend_t> chosen;
    if (preference == "cpu") {
      chosen = make_cpu_encoder_backend();
    } else if (preference == "gpu") {
      if (auto gpu = make_gpu_encoder_backend()) {
        chosen = std::move(gpu);
      } else {
        chosen = make_cpu_encoder_backend();
      }
    } else {
      chosen = make_hybrid_encoder_backend(make_gpu_encoder_backend(), hybrid_max_cpu_tiles);
    }
    BOOST_LOG(info) << "SDLL lossless encoder backend selected: "
                    << (chosen ? chosen->name() : "none")
                    << " (pref=" << preference
                    << ", hybrid_cpu_cutoff=" << hybrid_max_cpu_tiles << ")";
    return chosen;
  }

  // Fallback stub when no platform GPU file is linked (macOS/Linux/Windows each provide real implementation)
#if !defined(__APPLE__) && !defined(_WIN32) && !defined(__linux__)
  std::unique_ptr<encoder_backend_t> make_gpu_encoder_backend() {
    return nullptr;
  }

  std::string available_encoder_backends() {
    return "cpu";
  }
#endif

  cursor_send_budget_t::cursor_send_budget_t(clock::time_point now):
      last_(now) {}

  void cursor_send_budget_t::reset(clock::time_point now) {
    packets_ = kPacketBurst;
    bytes_ = kByteBurst;
    last_ = now;
  }

  void cursor_send_budget_t::refill(clock::time_point now) {
    if (now <= last_) {
      return;
    }
    const double seconds = std::chrono::duration<double>(now - last_).count();
    packets_ = std::min(kPacketBurst, packets_ + seconds * kPacketsPerSecond);
    bytes_ = std::min(kByteBurst, bytes_ + seconds * kBytesPerSecond);
    last_ = now;
  }

  bool cursor_send_budget_t::try_consume(std::size_t bytes, clock::time_point now) {
    refill(now);
    const double cost = static_cast<double>(bytes);
    if (packets_ < 1.0 || bytes_ < cost) {
      return false;
    }
    packets_ -= 1.0;
    bytes_ -= cost;
    return true;
  }

  void cursor_send_budget_t::refund(std::size_t bytes) {
    packets_ = std::min(kPacketBurst, packets_ + 1.0);
    bytes_ = std::min(kByteBurst, bytes_ + static_cast<double>(bytes));
  }

  lossless_stream_t::lossless_stream_t() {
    alive_ = std::make_shared<alive_state_t>();
    alive_->alive = true;
    alive_->owner = this;
    worker_ = std::thread([this]() {
      worker_loop();
    });
  }

  lossless_stream_t::~lossless_stream_t() {
    shutdown();
  }

  void lossless_stream_t::configure_session(
    std::string client_cert,
    hash_algo_e hash_algo,
    std::string encoder_pref,
    int hybrid_max_cpu_tiles
  ) {
    session_epoch_.fetch_add(1, std::memory_order_acq_rel);
    const std::string normalized_pref = encoder_pref.empty() ? std::string {"auto"} : std::move(encoder_pref);
    const int normalized_cutoff = hybrid_max_cpu_tiles >= 0 ? hybrid_max_cpu_tiles : -1;
    const std::string render_dev = platf::resolve_render_device();
    bool cert_changed = false;
    {
      std::lock_guard lock {config_mutex_};
      cert_changed = session_cert_ != client_cert;
      session_cert_ = std::move(client_cert);
      if (encoder_ && encoder_pref_ == normalized_pref && hybrid_max_cpu_tiles_ == normalized_cutoff && encoder_render_device_ == render_dev) {
        encoder_->reset();
      } else {
        encoder_pref_ = normalized_pref;
        hybrid_max_cpu_tiles_ = normalized_cutoff;
        encoder_render_device_ = render_dev;
        encoder_.reset();
      }
    }
    if (cert_changed) {
      // Another client takes the session over. The previous client's stream and frames go now:
      // the new client never receives the previous client's last frame, and the previous
      // stream can no longer change this session's settings (the epoch bump above also keeps
      // a frame being encoded for it from becoming the last frame).
      {
        std::lock_guard lock {stream_mutex_};
        close_raw_stream_locked();
      }
      frame_ref_t old_pending;
      frame_ref_t old_last;
      {
        std::lock_guard lock {slot_mutex_};
        has_pending_ = false;
        resend_last_ = false;
        ack_pacing_enabled_ = false;
        unacked_frame_ids_.clear();
        std::swap(old_pending, pending_frame_);
        std::swap(old_last, last_frame_);
      }
      slot_cv_.notify_all();
    }
    hash_algo_.store(static_cast<std::uint8_t>(hash_algo), std::memory_order_release);
    force_keyframe_.store(true, std::memory_order_release);
    dmabuf_failed_.store(false, std::memory_order_release);
    d3d11_failed_.store(false, std::memory_order_release);
  }

  void lossless_stream_t::set_active(bool active) {
    const bool prev = active_.exchange(active, std::memory_order_acq_rel);
    if (!prev && active) {
      dmabuf_failed_.store(false, std::memory_order_release);
      d3d11_failed_.store(false, std::memory_order_release);
    }
    if (prev && !active) {
      session_epoch_.fetch_add(1, std::memory_order_acq_rel);
      client_cursor_requested_.store(false, std::memory_order_release);
      frame_ref_t old_pending;
      frame_ref_t old_last;
      {
        std::lock_guard lock {slot_mutex_};
        has_pending_ = false;
        resend_last_ = false;
        ack_pacing_enabled_ = false;
        unacked_frame_ids_.clear();
        std::swap(old_pending, pending_frame_);
        std::swap(old_last, last_frame_);
      }
      slot_cv_.notify_all();
      {
        std::lock_guard lock {stream_mutex_};
        close_raw_stream_locked();
      }
      std::lock_guard lock {config_mutex_};
      if (encoder_) {
        encoder_->reset();
      }
    }
  }

  void lossless_stream_t::close_raw_stream_locked() {
    if (active_raw_) {
      if (active_raw_->raw) {
        sds_http_raw_stream_close(active_raw_->raw);
      }
      active_raw_.reset();
    }
    active_stream_id_ = 0;
    active_cert_.clear();
    ctrl_rx_buf_.clear();
    // The cursor negotiation belongs to the stream that made it (send_cursor_packet checks it
    // under the same lock).
    client_cursor_requested_.store(false, std::memory_order_release);
  }

  void lossless_stream_t::cb_client_data(void *user_data, const std::uint8_t *data, std::size_t len) {
    auto *heap_sp = static_cast<std::shared_ptr<callback_ctx_t> *>(user_data);
    if (!heap_sp || !*heap_sp || !data || len == 0) {
      return;
    }
    auto ctx = *heap_sp;
    if (!ctx->state) {
      return;
    }
    std::lock_guard lock {ctx->state->mutex};
    if (!ctx->state->alive || !ctx->state->owner) {
      return;
    }
    if (!ctx->attached) {
      // The upgrade is still being attached (bytes pipelined behind the request arrive right
      // after the 101). Keep them with this stream and apply them once it is attached.
      if (ctx->early_bytes.size() + len > kMaxControlBufferBytes) {
        ctx->early_bytes.clear();
        return;
      }
      ctx->early_bytes.insert(ctx->early_bytes.end(), data, data + len);
      return;
    }
    ctx->state->owner->on_stream_bytes(ctx->id, data, len);
  }

  void lossless_stream_t::cb_stream_closed(void *user_data) {
    auto *heap_sp = static_cast<std::shared_ptr<callback_ctx_t> *>(user_data);
    if (!heap_sp) {
      return;
    }
    auto ctx = *heap_sp;
    delete heap_sp;
    if (!ctx || !ctx->state) {
      return;
    }
    std::lock_guard lock {ctx->state->mutex};
    ctx->closed_before_attach.store(true, std::memory_order_release);
    if (ctx->state->alive && ctx->state->owner && ctx->raw.load(std::memory_order_acquire)) {
      ctx->state->owner->on_raw_stream_closed(ctx->id);
    }
  }

  bool lossless_stream_t::accept_http_upgrade(std::string_view client_cert, const upgrade_invoker_t &do_upgrade) {
    if (!do_upgrade) {
      return false;
    }
    {
      std::lock_guard lock {config_mutex_};
      if (session_cert_.empty() || session_cert_ != client_cert) {
        return false;
      }
    }
    auto ctx = std::make_shared<callback_ctx_t>();
    ctx->state = alive_;
    ctx->id = next_stream_id_.fetch_add(1, std::memory_order_acq_rel) + 1;
    auto *heap_sp = new std::shared_ptr<callback_ctx_t>(ctx);

    SdsHttpRawStream *raw_stream = do_upgrade(&cb_client_data, &cb_stream_closed, heap_sp);
    if (!raw_stream) {
      delete heap_sp;
      return false;
    }

    bool closed_before_attach = false;
    {
      std::lock_guard lock {alive_->mutex};
      ctx->raw.store(raw_stream, std::memory_order_release);
      closed_before_attach = ctx->closed_before_attach.load(std::memory_order_acquire);
    }
    if (closed_before_attach) {
      sds_http_raw_stream_close(raw_stream);
      sds_http_raw_stream_release(raw_stream);
      return false;
    }

    auto raw_handle = std::make_shared<raw_stream_handle_t>(raw_stream);
    {
      std::lock_guard lock {stream_mutex_};
      // Also clears the previous stream's cursor negotiation, under the lock that
      // send_cursor_packet takes, so the new stream never inherits it.
      close_raw_stream_locked();
      active_raw_ = std::move(raw_handle);
      active_stream_id_ = ctx->id;
      active_cert_ = std::string {client_cert};
      ctrl_rx_buf_.clear();
      cursor_budget_.reset(cursor_send_budget_t::clock::now());
    }
    force_keyframe_.store(true, std::memory_order_release);
    {
      std::lock_guard lock {slot_mutex_};
      ack_pacing_enabled_ = false;
      unacked_frame_ids_.clear();
      if (last_frame_.valid()) {
        resend_last_ = true;
      }
    }
    slot_cv_.notify_one();

    // From now on this stream's bytes are applied directly; first apply the ones it sent
    // before it was attached, after the reset above so they are not lost.
    {
      std::lock_guard lock {alive_->mutex};
      ctx->attached = true;
      auto early = std::move(ctx->early_bytes);
      ctx->early_bytes.clear();
      if (!early.empty() && alive_->alive) {
        on_stream_bytes(ctx->id, early.data(), early.size());
      }
    }
    return true;
  }

  void lossless_stream_t::submit_bgra_frame(
    const std::uint8_t *bgra,
    int stride,
    int width,
    int height,
    std::uint64_t capture_ts_us
  ) {
    if (!active_.load(std::memory_order_acquire)) {
      return;
    }
    if (!bgra || width <= 0 || height <= 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM || stride < width * 4) {
      return;
    }

    const std::size_t row_bytes = static_cast<std::size_t>(width) * 4u;
    const std::size_t total_bytes = row_bytes * static_cast<std::size_t>(height);

    auto owned = std::make_shared<std::vector<std::uint8_t>>(total_bytes);
    if (static_cast<std::size_t>(stride) == row_bytes) {
      std::memcpy(owned->data(), bgra, total_bytes);
    } else {
      for (int y = 0; y < height; ++y) {
        std::memcpy(
          owned->data() + static_cast<std::size_t>(y) * row_bytes,
          bgra + static_cast<std::size_t>(y) * static_cast<std::size_t>(stride),
          row_bytes
        );
      }
    }
    const std::uint8_t *ptr = owned->data();
    submit_bgra_frame_shared(std::move(owned), ptr, static_cast<int>(row_bytes), width, height, capture_ts_us);
  }

  void lossless_stream_t::enqueue_frame(frame_ref_t &&next) {
    frame_ref_t displaced;
    {
      std::lock_guard lock {slot_mutex_};
      if (stopping_) {
        return;
      }
      std::swap(displaced, pending_frame_);
      pending_frame_ = std::move(next);
      has_pending_ = true;
    }
    slot_cv_.notify_one();
  }

  void lossless_stream_t::submit_bgra_frame_shared(
    std::shared_ptr<const void> owner,
    const std::uint8_t *bgra,
    int stride,
    int width,
    int height,
    std::uint64_t capture_ts_us
  ) {
    if (!active_.load(std::memory_order_acquire)) {
      return;
    }
    if (!owner || !bgra || width <= 0 || height <= 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM || stride < width * 4) {
      return;
    }

    frame_ref_t next;
    next.owner = std::move(owner);
    next.bgra = bgra;
    next.stride = stride;
    next.w = width;
    next.h = height;
    next.ts_us = capture_ts_us;
    enqueue_frame(std::move(next));
  }

  void lossless_stream_t::submit_dmabuf_frame(
    std::shared_ptr<const void> owner,
    const dmabuf_frame_t &frame,
    std::uint64_t capture_ts_us
  ) {
    if (!active_.load(std::memory_order_acquire)) {
      return;
    }
    if (!owner || frame.fds[0] < 0 || frame.width <= 0 || frame.height <= 0 || frame.width > MAX_FRAME_DIM || frame.height > MAX_FRAME_DIM || frame.pitches[0] < static_cast<std::uint32_t>(frame.width) * 4u) {
      return;
    }

    frame_ref_t next;
    next.owner = std::move(owner);
    next.w = frame.width;
    next.h = frame.height;
    next.ts_us = capture_ts_us;
    next.is_dmabuf = true;
    next.dmabuf = frame;
    enqueue_frame(std::move(next));
  }

  void lossless_stream_t::submit_d3d11_frame(
    std::shared_ptr<const void> owner,
    const d3d11_frame_t &frame,
    std::uint64_t capture_ts_us
  ) {
    if (!active_.load(std::memory_order_acquire)) {
      return;
    }
    if (!owner || !frame.shared_handle || !frame.tex_key || frame.width <= 0 || frame.height <= 0 || frame.width > MAX_FRAME_DIM || frame.height > MAX_FRAME_DIM) {
      return;
    }

    frame_ref_t next;
    next.owner = std::move(owner);
    next.w = frame.width;
    next.h = frame.height;
    next.ts_us = capture_ts_us;
    next.is_d3d11 = true;
    next.d3d11 = frame;
    enqueue_frame(std::move(next));
  }

  bool lossless_stream_t::prefers_cpu() const {
    std::lock_guard lock {config_mutex_};
    return encoder_pref_ == "cpu";
  }

  void lossless_stream_t::on_client_bytes(const std::uint8_t *data, std::size_t len) {
    if (!data || len == 0) {
      return;
    }
    std::lock_guard lock {stream_mutex_};
    consume_control_bytes_locked(data, len);
  }

  void lossless_stream_t::on_stream_bytes(std::uint64_t stream_id, const std::uint8_t *data, std::size_t len) {
    if (stream_id == 0 || !data || len == 0) {
      return;
    }
    std::lock_guard lock {stream_mutex_};
    if (!active_raw_ || active_stream_id_ != stream_id) {
      return;  // A replaced or closed stream has no say over the attached one.
    }
    consume_control_bytes_locked(data, len);
  }

  void lossless_stream_t::consume_control_bytes_locked(const std::uint8_t *data, std::size_t len) {
    if (ctrl_rx_buf_.size() + len > kMaxControlBufferBytes) {
      ctrl_rx_buf_.clear();
      return;
    }
    ctrl_rx_buf_.insert(ctrl_rx_buf_.end(), data, data + len);
    while (ctrl_rx_buf_.size() >= CONTROL_MSG_SIZE) {
      control_msg_t msg;
      if (parse_control_msg(ctrl_rx_buf_.data(), CONTROL_MSG_SIZE, msg)) {
        ctrl_rx_buf_.erase(ctrl_rx_buf_.begin(), ctrl_rx_buf_.begin() + CONTROL_MSG_SIZE);
        if (msg.type == control_msg_e::request_keyframe) {
          force_keyframe_.store(true, std::memory_order_release);
          {
            std::lock_guard slock {slot_mutex_};
            if (last_frame_.valid()) {
              resend_last_ = true;
            }
          }
          slot_cv_.notify_one();
        } else if (msg.type == control_msg_e::set_hash_algo && msg.arg <= static_cast<std::uint32_t>(hash_algo_e::blake3)) {
          hash_algo_.store(static_cast<std::uint8_t>(msg.arg), std::memory_order_release);
          force_keyframe_.store(true, std::memory_order_release);
        } else if (msg.type == control_msg_e::ack_frame) {
          {
            std::lock_guard slock {slot_mutex_};
            ack_pacing_enabled_ = true;
            if (msg.arg != 0) {
              const auto it = std::find(unacked_frame_ids_.begin(), unacked_frame_ids_.end(), msg.arg);
              if (it != unacked_frame_ids_.end()) {
                unacked_frame_ids_.erase(unacked_frame_ids_.begin(), std::next(it));
              }
            }
          }
          slot_cv_.notify_one();
        } else if (msg.type == control_msg_e::set_cursor_mode) {
          const bool enable = (msg.arg != 0u);
          client_cursor_requested_.store(enable, std::memory_order_release);
          if (enable) {
            cursor_generation_.fetch_add(1, std::memory_order_acq_rel);
          }
        }
      } else {
        // Resync on next magic byte if misaligned
        ctrl_rx_buf_.erase(ctrl_rx_buf_.begin());
      }
    }
  }

  void lossless_stream_t::on_raw_stream_closed(std::uint64_t stream_id) {
    bool cleared = false;
    {
      std::lock_guard lock {stream_mutex_};
      if (active_raw_ && stream_id != 0 && active_stream_id_ == stream_id) {
        active_raw_.reset();
        active_stream_id_ = 0;
        active_cert_.clear();
        ctrl_rx_buf_.clear();
        client_cursor_requested_.store(false, std::memory_order_release);
        cleared = true;
      }
    }
    if (cleared) {
      {
        std::lock_guard slock {slot_mutex_};
        ack_pacing_enabled_ = false;
        unacked_frame_ids_.clear();
      }
      slot_cv_.notify_one();
    }
  }

  void lossless_stream_t::end_stream(std::string_view client_cert) {
    bool cleared = false;
    {
      std::lock_guard lock {stream_mutex_};
      if (active_raw_ && (client_cert.empty() || active_cert_ == client_cert)) {
        close_raw_stream_locked();
        cleared = true;
      }
    }
    if (cleared) {
      {
        std::lock_guard slock {slot_mutex_};
        ack_pacing_enabled_ = false;
        unacked_frame_ids_.clear();
      }
      slot_cv_.notify_one();
    }
  }

  void lossless_stream_t::shutdown() {
    client_cursor_requested_.store(false, std::memory_order_release);
    if (alive_) {
      std::lock_guard lock {alive_->mutex};
      alive_->alive = false;
      alive_->owner = nullptr;
    }
    {
      std::lock_guard lock {slot_mutex_};
      stopping_ = true;
      has_pending_ = false;
      resend_last_ = false;
      ack_pacing_enabled_ = false;
      unacked_frame_ids_.clear();
      pending_frame_.reset();
      last_frame_.reset();
    }
    slot_cv_.notify_all();
    {
      std::lock_guard lock {stream_mutex_};
      close_raw_stream_locked();
    }
    if (worker_.joinable()) {
      worker_.join();
    }
  }

  bool lossless_stream_t::send_cursor_packet(const cursor_packet_t &cursor) {
    std::lock_guard lock {stream_mutex_};
    if (!active_.load(std::memory_order_acquire) || !client_cursor_requested_.load(std::memory_order_acquire) || !active_raw_ || !active_raw_->raw || sds_http_raw_stream_is_closed(active_raw_->raw)) {
      return false;
    }
    // Charge the budget before serializing, so a rate-limited caller costs no copy.
    const std::size_t wire_size = CURSOR_HEADER_SIZE + ((cursor.flags & CURSOR_FLAG_SHAPE) != 0u ? cursor.bgra.size() : 0u);
    if (!cursor_budget_.try_consume(wire_size, cursor_send_budget_t::clock::now())) {
      return false;
    }
    if (!serialize_cursor_packet(cursor, cursor_pkt_buf_) || cursor_pkt_buf_.size() != wire_size) {
      cursor_budget_.refund(wire_size);
      return false;
    }
    const std::int32_t rc = sds_http_raw_stream_try_send(
      active_raw_->raw,
      cursor_pkt_buf_.data(),
      cursor_pkt_buf_.size()
    );
    if (rc <= 0) {
      cursor_budget_.refund(wire_size);
      return false;
    }
    return true;
  }

  std::string lossless_stream_t::active_backend_name() const {
    std::lock_guard lock {config_mutex_};
    return encoder_ ? encoder_->name() : std::string {"none"};
  }

  void lossless_stream_t::worker_loop() {
    while (true) {
      work_frame_.reset();
      {
        std::unique_lock lock {slot_mutex_};
        slot_cv_.wait(lock, [this]() {
          return stopping_ ||
                 (active_.load(std::memory_order_acquire) &&
                  (has_pending_ || resend_last_) &&
                  (!ack_pacing_enabled_ || unacked_frame_ids_.size() < kMaxInFlightFrames));
        });
        if (stopping_) {
          return;
        }
        // Check transport capacity BEFORE popping/encoding so we never drop an encoded delta frame!
        lock.unlock();

        std::shared_ptr<raw_stream_handle_t> raw;
        {
          std::lock_guard sl {stream_mutex_};
          if (active_raw_ && active_raw_->raw && !sds_http_raw_stream_is_closed(active_raw_->raw)) {
            raw = active_raw_;
          }
        }
        if (!raw) {
          frame_ref_t dropped;
          {
            std::lock_guard relock {slot_mutex_};
            has_pending_ = false;
            resend_last_ = false;
            std::swap(dropped, pending_frame_);
          }
          continue;
        }
        if (!sds_http_raw_stream_can_send(raw->raw)) {
          sds_http_raw_stream_wait_writable(raw->raw, 16);
          continue;
        }

        lock.lock();
        if (stopping_) {
          return;
        }
        if (!active_.load(std::memory_order_acquire)) {
          continue;
        }
        if (ack_pacing_enabled_ && unacked_frame_ids_.size() >= kMaxInFlightFrames) {
          continue;
        }
        if (has_pending_) {
          std::swap(work_frame_, pending_frame_);
          has_pending_ = false;
          resend_last_ = false;
        } else if (resend_last_ && last_frame_.valid()) {
          std::swap(work_frame_, last_frame_);
          resend_last_ = false;
        } else {
          resend_last_ = false;
          continue;
        }
      }

      const std::uint64_t epoch = session_epoch_.load(std::memory_order_acquire);
      std::unique_ptr<encoder_backend_t> local_enc;
      {
        std::lock_guard lock {config_mutex_};
        if (!encoder_) {
          encoder_ = select_encoder_backend(encoder_pref_, hybrid_max_cpu_tiles_);
          if (encoder_ && encoder_->is_gpu()) {
            const auto dev_info = encoder_->device_info();
            if (!dev_info.empty()) {
              BOOST_LOG(info) << "SDLL Vulkan device: " << dev_info;
            }
          }
        }
        local_enc.swap(encoder_);
      }

      bool has_live_raw = false;
      {
        std::lock_guard sl {stream_mutex_};
        has_live_raw = (active_raw_ != nullptr && active_raw_->raw != nullptr);
      }

      const bool stale_before_encode =
        !active_.load(std::memory_order_acquire) ||
        session_epoch_.load(std::memory_order_acquire) != epoch;

      bool encoded = false;
      bool keyframe = false;
      encode_stats_t encode_stats {};
      const std::uint64_t next_fid = frame_id_counter_ + 1;
      if (local_enc && !stale_before_encode && has_live_raw) {
        keyframe = force_keyframe_.exchange(false, std::memory_order_acq_rel);
        const auto algo = static_cast<hash_algo_e>(hash_algo_.load(std::memory_order_acquire));
        if (work_frame_.is_dmabuf) {
          if (local_enc->supports_dmabuf()) {
            encoded = local_enc->encode_frame_dmabuf(
              work_frame_.dmabuf,
              next_fid,
              work_frame_.ts_us,
              algo,
              keyframe,
              packet_buf_,
              &encode_stats
            );
          } else {
            encoded = false;
          }
          if (!encoded) {
            dmabuf_failed_.store(true, std::memory_order_release);
          }
        } else if (work_frame_.is_d3d11) {
          if (local_enc->supports_d3d11_shared()) {
            encoded = local_enc->encode_frame_d3d11(
              work_frame_.d3d11,
              next_fid,
              work_frame_.ts_us,
              algo,
              keyframe,
              packet_buf_,
              &encode_stats
            );
          } else {
            encoded = false;
          }
          if (!encoded) {
            d3d11_failed_.store(true, std::memory_order_release);
          }
        } else {
          encoded = local_enc->encode_frame(
            work_frame_.bgra,
            work_frame_.stride,
            work_frame_.w,
            work_frame_.h,
            next_fid,
            work_frame_.ts_us,
            algo,
            keyframe,
            packet_buf_,
            &encode_stats
          );
        }
      }

      const bool stale_epoch = (session_epoch_.load(std::memory_order_acquire) != epoch) ||
                               !active_.load(std::memory_order_acquire);
      if (stale_epoch) {
        work_frame_.reset();
        local_enc.reset();
        force_keyframe_.store(true, std::memory_order_release);
        continue;
      }

      {
        frame_ref_t displaced;
        {
          std::lock_guard lock {slot_mutex_};
          if (encoded && !stopping_ && active_.load(std::memory_order_acquire) && session_epoch_.load(std::memory_order_acquire) == epoch) {
            std::swap(displaced, last_frame_);
            std::swap(last_frame_, work_frame_);
          }
        }
        work_frame_.reset();
      }

      {
        std::lock_guard lock {config_mutex_};
        if (!encoder_) {
          encoder_.swap(local_enc);
        }
      }

      if (!has_live_raw) {
        force_keyframe_.store(true, std::memory_order_release);
        continue;
      }

      if (!encoded) {
        force_keyframe_.store(true, std::memory_order_release);
        continue;
      }

      if (!keyframe && encode_stats.dirty_tiles == 0 && encode_stats.copy_rects == 0) {
        // Static screen: nothing changed in RGB24; skip sending & conserve ACK window.
        continue;
      }

      const std::uint32_t wire_fid = static_cast<std::uint32_t>(next_fid);
      {
        std::lock_guard lock {slot_mutex_};
        if (!ack_pacing_enabled_ && unacked_frame_ids_.size() >= 16) {
          unacked_frame_ids_.pop_front();
        }
        unacked_frame_ids_.push_back(wire_fid);
      }

      bool sent_ok = false;
      {
        std::lock_guard sl {stream_mutex_};
        if (active_.load(std::memory_order_acquire) && session_epoch_.load(std::memory_order_acquire) == epoch && active_raw_ && active_raw_->raw && !sds_http_raw_stream_is_closed(active_raw_->raw)) {
          const std::int32_t rc = sds_http_raw_stream_try_send(
            active_raw_->raw,
            packet_buf_.data(),
            packet_buf_.size()
          );
          sent_ok = (rc > 0);
        }
      }
      if (sent_ok) {
        frame_id_counter_ = next_fid;
      } else {
        force_keyframe_.store(true, std::memory_order_release);
        {
          std::lock_guard lock {slot_mutex_};
          const auto it = std::find(unacked_frame_ids_.begin(), unacked_frame_ids_.end(), wire_fid);
          if (it != unacked_frame_ids_.end()) {
            unacked_frame_ids_.erase(it);
          }
        }
        slot_cv_.notify_one();
      }
    }
  }

}  // namespace sds::lossless
