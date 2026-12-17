/**
 * @file src/sds/lossless_stream.h
 * @brief Host-side PQ TLS 1.3 upgraded binary stream controller and latest-frame-wins encoder worker.
 */
#pragma once

#include "lossless_codec.h"
#include "lossless_gpu_encoder.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <sds_http_rs/ffi.h>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace sds::lossless {

  /**
   * @brief Token buckets bounding the `SDCU` cursor packets sent on one upgraded stream.
   *
   * A packet must fit both the packet bucket and the byte bucket. Both start full, so a new
   * stream can send its first shapes at once; after that the rates below apply. Cursor packets
   * share the stream's bounded send queue with frames, so this also keeps them from crowding
   * frames out.
   */
  class cursor_send_budget_t {
  public:
    using clock = std::chrono::steady_clock;  ///< Time source.

    static constexpr double kPacketsPerSecond = 120.0;  ///< Sustained packet rate.
    static constexpr double kPacketBurst = 8.0;  ///< Packets a full bucket allows at once.
    static constexpr double kBytesPerSecond = 4.0 * 1024.0 * 1024.0;  ///< Sustained wire bytes per second.
    static constexpr double kByteBurst = 4.0 * static_cast<double>(CURSOR_HEADER_SIZE + MAX_CURSOR_DIM * MAX_CURSOR_DIM * 4);  ///< Four maximum-size shapes.

    /**
     * @brief Start with full buckets.
     *
     * @param now Current time.
     */
    explicit cursor_send_budget_t(clock::time_point now = clock::now());

    /**
     * @brief Refill both buckets to their burst size.
     *
     * @param now Current time.
     */
    void reset(clock::time_point now);

    /**
     * @brief Take one packet of `bytes` wire bytes if both buckets allow it.
     *
     * @param bytes Wire size of the packet.
     * @param now Current time (a time before the last refill adds nothing).
     * @return `true` when the packet may be sent.
     */
    bool try_consume(std::size_t bytes, clock::time_point now);

    /**
     * @brief Give back a packet that was taken but could not be queued.
     *
     * @param bytes Wire size passed to the matching `try_consume`.
     */
    void refund(std::size_t bytes);

  private:
    /**
     * @brief Add the tokens earned since the last refill, up to the burst sizes.
     *
     * @param now Current time.
     */
    void refill(clock::time_point now);

    double packets_ = kPacketBurst;  ///< Packet tokens.
    double bytes_ = kByteBurst;  ///< Byte tokens.
    clock::time_point last_;  ///< Last refill time.
  };

  class lossless_stream_t {
  public:
    lossless_stream_t();
    ~lossless_stream_t();

    lossless_stream_t(const lossless_stream_t &) = delete;
    lossless_stream_t &operator=(const lossless_stream_t &) = delete;

    void configure_session(
      std::string client_cert,
      hash_algo_e hash_algo,
      std::string encoder_pref,
      int hybrid_max_cpu_tiles = -1
    );

    void set_active(bool active);

    [[nodiscard]] bool active() const {
      return active_.load(std::memory_order_acquire);
    }

    using raw_data_cb_t = void (*)(void *user_data, const std::uint8_t *data, std::size_t len);
    using raw_closed_cb_t = void (*)(void *user_data);
    using upgrade_invoker_t = std::function<SdsHttpRawStream *(raw_data_cb_t, raw_closed_cb_t, void *user_data)>;

    /**
     * @brief Upgrade an HTTP/1.1 connection using lifetime-safe callback state.
     * @return `true` if upgraded and bound cleanly.
     */
    bool accept_http_upgrade(std::string_view client_cert, const upgrade_invoker_t &do_upgrade);

    /**
     * @brief Non-blocking latest-frame-wins BGRA submission from capture/video thread.
     */
    void submit_bgra_frame(
      const std::uint8_t *bgra,
      int stride,
      int width,
      int height,
      std::uint64_t capture_ts_us
    );

    /**
     * @brief Zero-copy latest-frame-wins BGRA submission holding a shared frame owner.
     */
    void submit_bgra_frame_shared(
      std::shared_ptr<const void> owner,
      const std::uint8_t *bgra,
      int stride,
      int width,
      int height,
      std::uint64_t capture_ts_us
    );

    /**
     * @brief Zero-copy latest-frame-wins Linux DMA-BUF submission holding a shared frame owner.
     */
    void submit_dmabuf_frame(
      std::shared_ptr<const void> owner,
      const dmabuf_frame_t &frame,
      std::uint64_t capture_ts_us
    );

    /**
     * @brief Zero-copy latest-frame-wins Windows D3D11 shared-texture submission holding a shared frame owner.
     */
    void submit_d3d11_frame(
      std::shared_ptr<const void> owner,
      const d3d11_frame_t &frame,
      std::uint64_t capture_ts_us
    );

    /**
     * @brief True if the session requested CPU-only lossless encoding.
     */
    [[nodiscard]] bool prefers_cpu() const;

    /**
     * @brief True if a DMA-BUF encode failed so capture should fall back to RAM for this session.
     */
    [[nodiscard]] bool dmabuf_failed() const {
      return dmabuf_failed_.load(std::memory_order_acquire);
    }

    /**
     * @brief True if a D3D11 shared-texture encode failed so capture should fall back to RAM for this session.
     */
    [[nodiscard]] bool d3d11_failed() const {
      return d3d11_failed_.load(std::memory_order_acquire);
    }

    /**
     * @brief Apply control bytes as if they came from the attached stream (in-process callers and tests).
     *
     * Bytes received from an upgraded socket go through `on_stream_bytes`, which ignores
     * streams that are not (or no longer) attached.
     *
     * @param data Control bytes.
     * @param len Byte count.
     */
    void on_client_bytes(const std::uint8_t *data, std::size_t len);

    /**
     * @brief Apply control bytes received on stream `stream_id`, only while that stream is the attached one.
     *
     * A replaced or closed stream (possibly another client's) can therefore never acknowledge
     * frames, request keyframes, change the hash or negotiate the cursor on the attached stream.
     * Streams are told apart by a never-reused id, not by their native handle, whose address a
     * later stream may reuse while a replaced stream's callback is still in flight.
     *
     * @param stream_id Id of the upgraded stream the bytes arrived on (0 never matches).
     * @param data Control bytes.
     * @param len Byte count.
     */
    void on_stream_bytes(std::uint64_t stream_id, const std::uint8_t *data, std::size_t len);

    /**
     * @brief Forget the attached stream if it is stream `stream_id` (its socket closed).
     *
     * @param stream_id Id of the stream that closed (0 never matches).
     */
    void on_raw_stream_closed(std::uint64_t stream_id);

    void end_stream(std::string_view client_cert);
    void shutdown();

    /**
     * @brief Whether the attached stream asked for client-side cursor rendering.
     *
     * @return `true` once the attached stream sent `set_cursor_mode(1)`; reset whenever the
     *         attached stream changes or closes.
     */
    [[nodiscard]] bool client_cursor_requested() const {
      return client_cursor_requested_.load(std::memory_order_acquire);
    }

    /**
     * @brief Counter bumped by every `set_cursor_mode(1)`, so the host re-sends the shape.
     *
     * @return Current generation.
     */
    [[nodiscard]] std::uint64_t cursor_generation() const {
      return cursor_generation_.load(std::memory_order_acquire);
    }

    /**
     * @brief Queue one `SDCU` packet on the attached stream.
     *
     * Sent only when the attached stream negotiated the cursor, the packet is well formed
     * (dimensions and size bounded by `serialize_cursor_packet`) and the stream's
     * `cursor_send_budget_t` allows it. A refused packet is simply retried by the caller with
     * the then-current cursor.
     *
     * @param cursor Cursor state.
     * @return `true` when the packet was queued.
     */
    bool send_cursor_packet(const cursor_packet_t &cursor);

    [[nodiscard]] std::string active_backend_name() const;

  private:
    struct alive_state_t {
      std::mutex mutex;
      bool alive = true;
      lossless_stream_t *owner = nullptr;
    };

    struct callback_ctx_t {
      std::shared_ptr<alive_state_t> state;
      std::atomic<SdsHttpRawStream *> raw {nullptr};
      std::atomic_bool closed_before_attach {false};
      std::uint64_t id = 0;  ///< Never-reused stream id, set before the upgrade and constant after.
      bool attached = false;  ///< Guarded by `state->mutex`: set once this stream is the attached one.
      std::vector<std::uint8_t> early_bytes;  ///< Guarded by `state->mutex`: this stream's control bytes received before it was attached.
    };

    /// Control bytes buffered per stream at most (a larger backlog is dropped).
    static constexpr std::size_t kMaxControlBufferBytes = 4096;

    struct raw_stream_handle_t {
      SdsHttpRawStream *raw = nullptr;

      explicit raw_stream_handle_t(SdsHttpRawStream *r):
          raw(r) {}

      ~raw_stream_handle_t() {
        if (raw) {
          sds_http_raw_stream_close(raw);
          sds_http_raw_stream_release(raw);
        }
      }

      raw_stream_handle_t(const raw_stream_handle_t &) = delete;
      raw_stream_handle_t &operator=(const raw_stream_handle_t &) = delete;
    };

    static void cb_client_data(void *user_data, const std::uint8_t *data, std::size_t len);
    static void cb_stream_closed(void *user_data);

    void worker_loop();
    void close_raw_stream_locked();

    /**
     * @brief Parse buffered control messages and apply them (caller holds `stream_mutex_`).
     *
     * @param data New bytes.
     * @param len Byte count.
     */
    void consume_control_bytes_locked(const std::uint8_t *data, std::size_t len);

    std::shared_ptr<alive_state_t> alive_;
    std::atomic_bool active_ {false};
    std::atomic_bool force_keyframe_ {true};
    std::atomic<std::uint8_t> hash_algo_ {static_cast<std::uint8_t>(hash_algo_e::crc32c)};
    std::atomic_uint64_t session_epoch_ {1};
    std::atomic_bool client_cursor_requested_ {false};
    std::atomic_uint64_t cursor_generation_ {0};
    std::atomic_bool dmabuf_failed_ {false};
    std::atomic_bool d3d11_failed_ {false};

    mutable std::mutex config_mutex_;
    std::string session_cert_;
    std::string encoder_pref_ {"auto"};
    int hybrid_max_cpu_tiles_ = -1;
    std::string encoder_render_device_;
    std::unique_ptr<encoder_backend_t> encoder_;

    // Pre-encode latest-frame-wins staging slot & end-to-end ACK pacing
    static constexpr std::size_t kMaxInFlightFrames = 2;

    struct frame_ref_t {
      std::shared_ptr<const void> owner;
      const std::uint8_t *bgra = nullptr;
      int stride = 0;
      int w = 0;
      int h = 0;
      std::uint64_t ts_us = 0;
      bool is_dmabuf = false;
      dmabuf_frame_t dmabuf {};
      bool is_d3d11 = false;
      d3d11_frame_t d3d11 {};

      [[nodiscard]] bool valid() const {
        if (is_dmabuf) {
          return owner != nullptr &&
                 dmabuf.fds[0] >= 0 &&
                 w > 0 &&
                 h > 0 &&
                 dmabuf.pitches[0] >= static_cast<std::uint32_t>(w) * 4u;
        }
        if (is_d3d11) {
          return owner != nullptr &&
                 d3d11.shared_handle != nullptr &&
                 d3d11.tex_key != nullptr &&
                 w > 0 &&
                 h > 0;
        }
        return bgra != nullptr && w > 0 && h > 0 && stride >= w * 4;
      }

      void reset() {
        owner.reset();
        bgra = nullptr;
        stride = 0;
        w = 0;
        h = 0;
        ts_us = 0;
        is_dmabuf = false;
        dmabuf = dmabuf_frame_t {};
        is_d3d11 = false;
        d3d11 = d3d11_frame_t {};
      }
    };

    void enqueue_frame(frame_ref_t &&next);

    mutable std::mutex slot_mutex_;
    std::condition_variable slot_cv_;
    bool stopping_ = false;
    bool has_pending_ = false;
    bool resend_last_ = false;
    bool ack_pacing_enabled_ = false;
    std::deque<std::uint32_t> unacked_frame_ids_;
    frame_ref_t pending_frame_;
    frame_ref_t work_frame_;
    frame_ref_t last_frame_;

    // Upgraded raw stream ownership
    mutable std::mutex stream_mutex_;
    std::shared_ptr<raw_stream_handle_t> active_raw_;
    std::uint64_t active_stream_id_ = 0;  ///< Guarded by `stream_mutex_`: id of `active_raw_`, 0 when none.
    std::atomic_uint64_t next_stream_id_ {0};  ///< Last stream id handed out.
    std::string active_cert_;
    std::vector<std::uint8_t> ctrl_rx_buf_;
    std::vector<std::uint8_t> packet_buf_;
    std::vector<std::uint8_t> cursor_pkt_buf_;
    cursor_send_budget_t cursor_budget_;  ///< Guarded by `stream_mutex_`; refilled for each attached stream.
    std::uint64_t frame_id_counter_ = 0;

    std::thread worker_;
  };

}  // namespace sds::lossless
