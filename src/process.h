/**
 * @file src/process.h
 * @brief Declarations for the startup and shutdown of the apps started by a streaming Session.
 */
#pragma once

#ifndef __kernel_entry
  /**
   * @def __kernel_entry
   * @brief Macro for kernel entry.
   */
  #define __kernel_entry
#endif

// standard includes
#include <chrono>
#include <optional>
#include <unordered_map>

// local includes
#include "config.h"
#include "platform/common.h"
#include "rtsp.h"
#include "src/compat/boost_process.h"
#include "utility.h"

/**
 * @def DEFAULT_APP_IMAGE_PATH
 * @brief Runtime path to the default application cover image.
 */
#define DEFAULT_APP_IMAGE_PATH proc::default_app_image_path()

namespace proc {
  /**
   * @brief Return the default cover image path inside the resolved assets directory.
   *
   * @return Path to `box.png`.
   */
  const std::string &default_app_image_path();
  /**
   * @brief Boost.Process pipe stream used for child-process I/O.
   */
  using file_t = util::safe_ptr_v2<FILE, int, &fclose>;

  /**
   * @brief Parsed command arguments used when launching a child process.
   */
  using cmd_t = config::prep_cmd_t;

  /**
   * pre_cmds -- guaranteed to be executed unless any of the commands fail.
   * detached -- commands detached from Sunshine
   * cmd -- Runs indefinitely until:
   *    No session is running and a different set of commands it to be executed
   *    Command exits
   * working_dir -- the process working directory. This is required for some games to run properly.
   * cmd_output --
   *    empty    -- The output of the commands are appended to the output of sunshine
   *    "null"   -- The output of the commands are discarded
   *    filename -- The output of the commands are appended to filename
   */
  struct ctx_t {
    std::vector<cmd_t> prep_cmds;  ///< Prep cmds.

    /**
     * Some applications, such as Steam, either exit quickly, or keep running indefinitely.
     *
     * Apps that launch normal child processes and terminate will be handled by the process
     * grouping logic (wait_all). However, apps that launch child processes indirectly or
     * into another process group (such as UWP apps) can only be handled by the auto-detach
     * heuristic which catches processes that exit 0 very quickly, but we won't have proper
     * process tracking for those.
     *
     * For cases where users just want to kick off a background process and never manage the
     * lifetime of that process, they can use detached commands for that.
     */
    std::vector<std::string> detached;

    std::string name;  ///< Human-readable name for this item.
    std::string cmd;  ///< Command line used to launch the application.
    std::string working_dir;  ///< Working dir.
    std::string output;  ///< Captured output from the launched process.
    std::string image_path;  ///< Image path.
    std::string id;  ///< Stable identifier for the configured application.
    bool elevated;  ///< Whether the process should be launched elevated.
    bool auto_detach;  ///< Whether the process should detach automatically.
    bool wait_all;  ///< Whether Sunshine waits for all child processes.
    std::chrono::seconds exit_timeout;  ///< Exit timeout.
  };

  /**
   * @brief Tracks launched child processes and terminates them during shutdown.
   */
  /**
   * @brief Longest time a prep or undo command may run before it is terminated.
   * @details They run while `/launch` or `/cancel` hold the host-state lock shared by both
   *          nvhttp servers and the Web UI writers. Long-running helpers belong in `detached`.
   */
  inline constexpr std::chrono::seconds PREP_COMMAND_TIMEOUT {60};

  /**
   * @brief Longest wait for a command to exit after it was killed for running too long.
   * @details A command that still has not exited (for example stuck in the kernel) is abandoned,
   *          so the host-state lock is released in bounded time.
   */
  inline constexpr std::chrono::seconds COMMAND_KILL_WAIT {5};

  /**
   * @brief Wait for a prep or undo command, terminating its process tree after a timeout.
   * @details The command is polled without being reaped (`waitid(WNOWAIT)` on POSIX), so the
   *          pid and process group it is killed by cannot have been reused. On timeout the
   *          whole group (`killpg`, or the job object on Windows) is killed, falling back to the
   *          command itself, and the wait after the kill is bounded by `COMMAND_KILL_WAIT`. The
   *          group is detached afterwards: background helpers of a command that finished by
   *          itself keep running, and a reaped group is never killed later.
   *
   * @param child Running command.
   * @param command Command line used for logging.
   * @param timeout Longest wait.
   * @param ec Wait error, or `timed_out` when the command was terminated.
   * @param group Process group (job object on Windows) the command was started in, or `nullptr`.
   * @return `true` when the command exited by itself and its exit code can be read.
   */
  bool wait_for_command_exit(boost::process::v1::child &child, const std::string &command, std::chrono::milliseconds timeout, std::error_code &ec, boost::process::v1::group *group = nullptr);

  /**
   * @brief Keep a prep or undo command's whole process tree inside its group (call before launching into it).
   * @details On POSIX the group is the command's own process group (`setpgid` at launch) and
   *          nothing needs to change. On Windows it is a job object, on which Boost enables
   *          `JOB_OBJECT_LIMIT_BREAKAWAY_OK`; that would let a descendant started with
   *          `CREATE_BREAKAWAY_FROM_JOB` leave the job and survive a timeout, so it is cleared.
   *          Limitation: such a descendant now fails to start (`ERROR_ACCESS_DENIED`); helpers
   *          that must break away belong in the app's `detached` commands. A failure to change
   *          the limits is logged as a warning, and a command that exits non-zero is logged with
   *          this hint.
   *
   * @param group Freshly constructed group, not used for a launch yet.
   * @param command Command line used for logging.
   */
  void contain_command_tree(boost::process::v1::group &group, const std::string &command);

  class proc_t {
  public:
    KITTY_DEFAULT_CONSTR_MOVE_THROW(proc_t)

    /**
     * @brief Construct a process manager.
     *
     * @param env Environment used when launching processes.
     * @param apps Application launch contexts.
     */
    proc_t(
      boost::process::v1::environment &&env,
      std::vector<ctx_t> &&apps
    ):
        _app_id(0),
        _env(std::move(env)),
        _base_env(_env),
        _apps(std::move(apps)) {
    }

    /**
     * @brief Launch the configured application process.
     *
     * @param app_id App ID.
     * @param launch_session Launch session.
     * @return Process exit code or launch error status.
     */
    int execute(int app_id, std::shared_ptr<rtsp_stream::launch_session_t> launch_session);

    /**
     * @return `_app_id` if a process is running, otherwise returns `0`
     */
    int running();

    ~proc_t();

    /**
     * @brief Return the configured applications.
     *
     * @return Immutable application list owned by the process manager.
     */
    const std::vector<ctx_t> &get_apps() const;
    /**
     * @brief Return the configured applications.
     *
     * @return Mutable application list owned by the process manager.
     */
    std::vector<ctx_t> &get_apps();
    /**
     * @brief Get app image.
     *
     * @param app_id App ID.
     * @return Validated image path for the requested application.
     */
    std::string get_app_image(int app_id);
    /**
     * @brief Get last run app name.
     *
     * @return Name of the most recently launched application.
     */
    std::string get_last_run_app_name();
    /**
     * @brief Terminate the launched application process.
     */
    void terminate();

    /**
     * @brief Update the cached app list and environment without disturbing running process state.
     *
     * This replaces only the application configuration data (_apps and _env) from a newly parsed
     * proc_t, preserving the current _app_id, _process, _process_group, and other fields that
     * track an in-flight streaming session.
     *
     * @param other The newly parsed proc_t whose apps and env will be moved into this instance.
     */
    void update_apps_and_env(proc_t &&other);

#ifdef SUNSHINE_TESTS
    /**
     * @brief Get the current process environment (strictly for unit tests).
     */
    const boost::process::v1::environment &get_env() const {
      return _env;
    }

    /**
     * @brief Shorten the prep/undo command timeout (strictly for unit tests).
     *
     * @param timeout New timeout.
     */
    void set_command_timeout_for_testing(std::chrono::milliseconds timeout) {
      _command_timeout = timeout;
    }
#endif

  private:
    int _app_id;

    boost::process::v1::environment _env;
    boost::process::v1::environment _base_env;
    std::vector<ctx_t> _apps;
    ctx_t _app;
    std::chrono::steady_clock::time_point _app_launch_time;

    // If no command associated with _app_id, yet it's still running
    bool placebo {};

    boost::process::v1::child _process;
    boost::process::v1::group _process_group;

    file_t _pipe;
    std::vector<cmd_t>::const_iterator _app_prep_it;
    std::vector<cmd_t>::const_iterator _app_prep_begin;
    std::chrono::milliseconds _command_timeout {PREP_COMMAND_TIMEOUT};  ///< Prep/undo command timeout.
  };

  /**
   * @brief Calculate a stable id based on name and image data
   * @return Tuple of id calculated without index (for use if no collision) and one with.
   *
   * @param app_name App name.
   * @param app_image_path App image path.
   * @param index Zero-based index of the item being addressed.
   */
  std::tuple<std::string, std::string> calculate_app_id(const std::string &app_name, std::string app_image_path, int index);

  /**
   * @brief Prepare a configured command for execution.
   *
   * @param command Configured command line.
   * @return Command line with any package-specific launcher prefix applied.
   */
  std::string prepare_command(const std::string &command);

  bool check_valid_png(const std::filesystem::path &path);
  /**
   * @brief Validate app image path.
   *
   * @param app_image_path Candidate image path from the application configuration.
   * @return Existing PNG path, or the default application image when validation fails.
   */
  std::string validate_app_image_path(std::string app_image_path);
  /**
   * @brief Refresh cached platform state from the operating system.
   *
   * @param file_name File name.
   */
  void refresh(const std::string &file_name);
  /**
   * @brief Parse serialized text into the corresponding runtime representation.
   *
   * @param file_name File name.
   * @return Parsed value or parse status.
   */
  std::optional<proc::proc_t> parse(const std::string &file_name);

  /**
   * @brief Initialize proc functions
   * @return Unique pointer to `deinit_t` to manage cleanup
   */
  std::unique_ptr<platf::deinit_t> init();

  /**
   * @brief Terminates all child processes in a process group.
   * @param child_process The child process itself.
   * @param group The group of all children in the process tree.
   * @param exit_timeout The timeout to wait for the process group to gracefully exit.
   */
  void terminate_process_group(boost::process::v1::child &child_process, boost::process::v1::group &group, std::chrono::seconds exit_timeout);

  /**
   * @brief Populate per-session GPU render/capture offload environment variables from `adapter`.
   */
  void apply_capture_gpu_env(boost::process::v1::environment &env, const std::optional<platf::render_adapter_t> &adapter);

  extern proc_t proc;
}  // namespace proc
