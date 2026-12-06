/** @file src/sds/file_clipboard.h
 *  @brief Bounds and private staging for the native X11 file clipboard and lazy offers.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <nlohmann/json.hpp>

#include "fs.h"

namespace sds::file_clipboard {
  inline constexpr std::size_t file_max = 16;
  inline constexpr std::size_t bytes_max = 8 * 1024 * 1024;
  inline constexpr std::size_t wire_max = 12 * 1024 * 1024;
  inline constexpr std::size_t offer_max = 32 * 1024;
  inline constexpr std::size_t lazy_entry_limit = 64;

  // Enabled when config/env opts in on an active X11 display.
  bool private_x11_enabled();
  std::optional<std::string> new_epoch();

  // Strictly native Copy offers only. Reads explicitly selected, owned regular files without
  // following symlinks. No paths are included in the returned bundle.
  std::optional<nlohmann::json> read_offer(std::string_view offer, const std::function<bool()> &allowed);

  class stage_t;
  // Fully validate and stage into a private, randomized runtime directory. The returned
  // lease controls lifetime and owns the only directory cleanup operation.
  std::shared_ptr<const stage_t> stage(std::string_view body, const std::function<bool()> &allowed);
  std::string_view native_offer(const stage_t &stage);

  /**
   * @brief Create an in-memory lease stage with no filesystem backing (for dispatcher tests).
   *
   * @param offer Native clipboard offer payload.
   * @return Opaque stage lease.
   */
  std::shared_ptr<const stage_t> make_test_stage(std::string offer);

  /**
   * @brief Safe read handle over an opened, mutation-checked source or staged file.
   */
  class source_handle_t {
  public:
    virtual ~source_handle_t() = default;
    virtual bool read_chunk(
      std::uint64_t offset,
      std::size_t length,
      std::vector<char> &out,
      std::string &chunk_sha256_hex
    ) = 0;
    virtual bool finalize_file_sha256(std::string &out_hex) = 0;
  };

  /**
   * @brief Verified metadata + lazy read handle for one copied source entry.
   */
  struct lazy_source_entry_t {
    std::string id;
    std::string name;
    std::uint64_t size = 0;
    std::shared_ptr<source_handle_t> handle;
  };

  /**
   * @brief Stage lease + entry handle for a materialized host PNG offered lazily.
   */
  struct host_image_stage_t {
    std::string entry_id;
    std::string name;
    std::uint64_t size = 0;
    std::shared_ptr<source_handle_t> handle;
    std::shared_ptr<const stage_t> lease;
  };

  /**
   * @brief Private 0700 stage directory holding client-uploaded lazy clipboard or XDND drop files.
   */
  class chunk_stage_t {
  public:
    virtual ~chunk_stage_t() = default;
    [[nodiscard]] virtual std::filesystem::path dir_path() const = 0;
    [[nodiscard]] virtual std::string file_uri_for(std::string_view filename) const = 0;
    [[nodiscard]] virtual std::string native_copy_offer(const std::vector<std::string> &filenames) const = 0;
    [[nodiscard]] virtual std::vector<std::string> uris_for(const std::vector<std::string> &filenames) const = 0;
    virtual std::error_code create_part(std::string_view part_name, std::unique_ptr<fs::file_t> &out) = 0;
    virtual std::error_code commit_part(std::string_view part_name, std::string_view final_name) = 0;
    virtual void remove_file(std::string_view name) = 0;
    /**
     * @brief Free bytes on the stage's filesystem, re-read on every call.
     *
     * @return Free bytes, or no value when they cannot be determined.
     */
    [[nodiscard]] virtual std::optional<std::uint64_t> free_space() const = 0;
  };

  /**
   * @brief Free-space floor kept on the staging filesystem (S11).
   * @details `file_min_free_space`, but never below the 64 MiB staging headroom, so a zero floor
   *          still cannot fill a RAM-backed `$XDG_RUNTIME_DIR`.
   *
   * @param min_free_bytes Configured `file_min_free_space`.
   * @return Bytes that must stay free after every staged write.
   */
  std::uint64_t staging_floor(std::uint64_t min_free_bytes);

  class staging_budget_t;

  /**
   * @brief Declared bytes of one XDND drop or client clipboard offer, charged to the staging budget.
   * @details Held by the drop or offer and released when it completes, is cancelled or retired, or
   *          its stream ends. Bytes not yet written also count against the staging filesystem's
   *          free space for later stages.
   */
  class staging_reservation_t {
  public:
    /**
     * @brief Return the reservation to the budget.
     */
    ~staging_reservation_t();

    /**
     * @brief Record staged bytes that are now on disk (and visible in free space).
     *
     * @param bytes Bytes just written.
     */
    void written(std::uint64_t bytes);

  private:
    friend class staging_budget_t;
    struct state_t;  ///< Counters shared with the budget.
    std::shared_ptr<state_t> state_;  ///< Accounting owner.
    std::string client_;  ///< Charged client.
    std::uint64_t bytes_ = 0;  ///< Declared bytes charged to the budgets.
    std::uint64_t unwritten_ = 0;  ///< Declared bytes not written yet.
  };

  /**
   * @brief Global and per-client budget for declared staging bytes of drops and client offers.
   */
  class staging_budget_t {
  public:
    /**
     * @brief Create a budget.
     *
     * @param global_max Declared bytes across all clients.
     * @param client_max Declared bytes per client.
     */
    staging_budget_t(std::uint64_t global_max, std::uint64_t client_max);

    /**
     * @brief Reserve the declared size of a drop or offer.
     *
     * @param client Client certificate.
     * @param bytes Declared total size.
     * @return Reservation, or null when either budget would be exceeded.
     */
    std::shared_ptr<staging_reservation_t> reserve(const std::string &client, std::uint64_t bytes);

    /**
     * @brief Declared bytes currently reserved.
     *
     * @return Bytes across all clients.
     */
    [[nodiscard]] std::uint64_t reserved() const;

    /**
     * @brief Declared bytes currently reserved by one client.
     *
     * @param client Client certificate.
     * @return Bytes.
     */
    [[nodiscard]] std::uint64_t reserved(const std::string &client) const;

    /**
     * @brief Reserved bytes that are not on disk yet (the free space new stages must leave for them).
     *
     * @return Bytes across all clients.
     */
    [[nodiscard]] std::uint64_t unwritten() const;

  private:
    std::shared_ptr<staging_reservation_t::state_t> state_;  ///< Counters outliving the budget.
  };

#ifdef SUNSHINE_TESTS
  /**
   * @brief Report this many free bytes for every staging filesystem (no value restores real values).
   *
   * @param bytes Simulated free space.
   */
  void set_free_space_override_for_testing(std::optional<std::uint64_t> bytes);
#endif

  /**
   * @brief Capture metadata and pinned descriptors for copied files without reading bytes eagerly.
   */
  std::optional<std::vector<lazy_source_entry_t>> capture_lazy_sources(
    std::string_view offer,
    std::uint64_t max_file_bytes,
    std::size_t max_entries = lazy_entry_limit
  );

  /**
   * @brief Materialize host clipboard PNG into a private 0600 stage file for chunked streaming.
   */
  std::optional<host_image_stage_t> stage_host_image(
    std::span<const std::uint8_t> png_bytes,
    std::uint64_t min_free_bytes
  );

  /**
   * @brief Allocate a private 0700 stage directory under $XDG_RUNTIME_DIR/sds-clipboard-stage or appdata.
   */
  std::shared_ptr<chunk_stage_t> create_chunk_stage(
    std::uint64_t required_bytes,
    std::uint64_t min_free_bytes,
    const std::filesystem::path &override_base = {}
  );
}  // namespace sds::file_clipboard
