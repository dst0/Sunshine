/**
 * @file tests/unit/platform/linux/test_misc.cpp
 * @brief Tests for Linux platform utility functions.
 */

#ifdef __linux__

  // test includes
  #include "../../../tests_common.h"
  #include "../../../tests_log_checker.h"

  // standard includes
  #include <algorithm>
  #include <array>
  #include <cstdlib>
  #include <filesystem>
  #include <fstream>
  #include <optional>
  #include <string>
  #include <sys/stat.h>
  #include <unistd.h>

  // local includes
  #include "src/config.h"
  #include "src/logging.h"
  #include "src/platform/common.h"
  #include "src/platform/linux/misc.h"
  #include "src/utility.h"
  #include "src/video.h"

namespace {
  /**
   * @brief Restore one environment variable when a test scope ends.
   */
  class environment_guard_t {
  public:
    /**
     * @brief Save the current value of an environment variable.
     *
     * @param name Environment variable name to restore.
     */
    explicit environment_guard_t(const char *name):
        name_ {name} {
      if (const char *value = std::getenv(name)) {
        value_ = value;
      }
    }

    /**
     * @brief Restore the saved value or remove the variable when it was originally absent.
     */
    ~environment_guard_t() {
      if (value_) {
        setenv(name_.c_str(), value_->c_str(), 1);
      } else {
        unsetenv(name_.c_str());
      }
    }

  private:
    std::string name_;  ///< Environment variable name.
    std::optional<std::string> value_;  ///< Value present before the test changed the environment.
  };

  constexpr std::array unsafe_environment_variables {
    "GDK_PIXBUF_MODULEDIR",
    "GDK_PIXBUF_MODULE_FILE",
    "GIO_EXTRA_MODULES",
    "GTK3_MODULES",
    "GTK_EXE_PREFIX",
    "GTK_IM_MODULE_FILE",
    "GTK_MODULES",
    "GTK_PATH",
    "QML2_IMPORT_PATH",
    "QML_IMPORT_PATH",
    "QT_PLUGIN_PATH",
    "QT_QPA_PLATFORM_PLUGIN_PATH",
  };

  /**
   * @brief Synchronize asynchronous test logging before changing the process environment.
   *
   * GoogleTest emits test-start records before fixture setup. Draining those records prevents the logging formatter
   * from reading environment-dependent state concurrently with `setenv()` or `unsetenv()` on older glibc releases.
   */
  class ProcessEnvironmentSecurity: public testing::Test {
  protected:
    /**
     * @brief Wait for pending test-start log records to finish formatting.
     */
    void SetUp() override {
      logging::log_flush();
    }
  };

  #ifdef SUNSHINE_BUILD_DRM
  /**
   * @brief Capture method choice with KMS selected and the KMS display check replaced.
   *
   * Restores the configured capture method, the real KMS check, and an unchosen capture method afterward.
   */
  class CaptureSources: public testing::Test {
  protected:
    /**
     * @brief Select KMS capture and start with no capture method chosen.
     */
    void SetUp() override {
      saved_capture_ = config::video.capture;
      config::video.capture = "kms";
      platf::reset_capture_sources_for_testing();
    }

    /**
     * @brief Restore the real KMS check, the configured capture method, and an unchosen capture method.
     */
    void TearDown() override {
      platf::set_display_backend_ensurer_for_testing({});
      platf::set_kms_verifier_for_testing({});
      platf::reset_capture_sources_for_testing();
      config::video.capture = saved_capture_;
    }

  private:
    std::string saved_capture_;  ///< Capture method configured before the test.
  };
  #endif
}  // namespace

TEST_F(ProcessEnvironmentSecurity, RemovesModuleLoaders) {
  std::array<std::optional<environment_guard_t>, unsafe_environment_variables.size()> guards;
  for (std::size_t index = 0; index < unsafe_environment_variables.size(); ++index) {
    const auto *variable = unsafe_environment_variables[index];
    guards[index].emplace(variable);
    ASSERT_EQ(setenv(variable, "/tmp/untrusted-module", 1), 0);
  }

  ASSERT_TRUE(platf::sanitize_process_environment());
  for (const auto *variable : unsafe_environment_variables) {
    EXPECT_EQ(std::getenv(variable), nullptr) << variable;
  }
}

TEST_F(ProcessEnvironmentSecurity, PreservesTraySessionVariables) {
  environment_guard_t platform_theme_guard {"QT_QPA_PLATFORMTHEME"};
  environment_guard_t wayland_display_guard {"WAYLAND_DISPLAY"};
  ASSERT_EQ(setenv("QT_QPA_PLATFORMTHEME", "gtk3", 1), 0);
  ASSERT_EQ(setenv("WAYLAND_DISPLAY", "wayland-test", 1), 0);

  ASSERT_TRUE(platf::sanitize_process_environment());
  EXPECT_STREQ(std::getenv("QT_QPA_PLATFORMTHEME"), "gtk3");
  EXPECT_STREQ(std::getenv("WAYLAND_DISPLAY"), "wayland-test");
}

TEST(LinuxCaptureSessionHint, LogsOnlyWithoutSessionVariablesAndWithoutKms) {
  logging::log_flush();
  environment_guard_t wayland_guard {"WAYLAND_DISPLAY"};
  environment_guard_t display_guard {"DISPLAY"};
  const auto original_capture = config::video.capture;
  auto restore_capture = util::fail_guard([&]() {
    config::video.capture = original_capture;
  });

  ASSERT_EQ(unsetenv("WAYLAND_DISPLAY"), 0);
  ASSERT_EQ(unsetenv("DISPLAY"), 0);

  for (const char *capture : {"", "kwin", "kms"}) {
    config::video.capture = capture;
    EXPECT_EQ(platf::log_missing_graphical_session_hint(), config::video.capture != "kms") << capture;
  }
  EXPECT_TRUE(log_checker::line_contains("test_sunshine.log", "Error: Neither WAYLAND_DISPLAY nor DISPLAY is set"));

  config::video.capture = "kwin";
  ASSERT_EQ(setenv("WAYLAND_DISPLAY", "wayland-test", 1), 0);
  EXPECT_FALSE(platf::log_missing_graphical_session_hint());

  ASSERT_EQ(unsetenv("WAYLAND_DISPLAY"), 0);
  ASSERT_EQ(setenv("DISPLAY", ":1", 1), 0);
  EXPECT_FALSE(platf::log_missing_graphical_session_hint());
}

TEST(DisplayBackendSwitcherTest, EnforcesArgumentAllowlistAndCommandValidation) {
  EXPECT_TRUE(platf::is_allowed_display_switch_backend("wayland"));
  EXPECT_TRUE(platf::is_allowed_display_switch_backend("x11"));
  EXPECT_FALSE(platf::is_allowed_display_switch_backend(""));
  EXPECT_FALSE(platf::is_allowed_display_switch_backend("drm"));
  EXPECT_FALSE(platf::is_allowed_display_switch_backend("; rm"));
  EXPECT_FALSE(platf::is_allowed_display_switch_backend("wayland;id"));
  EXPECT_FALSE(platf::is_allowed_display_switch_backend("X11"));

  EXPECT_TRUE(platf::validate_display_switch_cmd_path_syntax("/usr/local/bin/switch-display-backend.sh"));
  EXPECT_FALSE(platf::validate_display_switch_cmd_path_syntax(""));
  EXPECT_FALSE(platf::validate_display_switch_cmd_path_syntax("switch-display-backend.sh"));
  EXPECT_FALSE(platf::validate_display_switch_cmd_path_syntax("/usr/bin/../sbin/switch.sh"));
  EXPECT_FALSE(platf::validate_display_switch_cmd_path_syntax("/usr/bin/switch backend.sh"));
  EXPECT_FALSE(platf::validate_display_switch_cmd_path_syntax("/usr/bin/switch\nbackend.sh"));
  EXPECT_FALSE(platf::validate_display_switch_cmd_path_syntax("/usr/bin/switch\\backend.sh"));

  constexpr uid_t service_uid = 1000;
  struct stat regular_lst {};
  regular_lst.st_mode = S_IFREG | 0755;
  regular_lst.st_uid = 0;
  struct stat regular_st = regular_lst;
  EXPECT_TRUE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));

  regular_st.st_mode = S_IFREG | 0700;
  EXPECT_TRUE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));

  regular_st.st_mode = S_IFREG | 0775;
  EXPECT_FALSE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));

  regular_st.st_mode = S_IFREG | 0757;
  EXPECT_FALSE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));

  regular_st.st_mode = S_IFREG | 0644;
  EXPECT_FALSE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));

  // Owned by the service user itself: accepted (as OpenSSH accepts files owned by root or the user).
  // A systemd user unit that needs a mount namespace (InaccessiblePaths=, PrivateUsers=) runs in a
  // user namespace where root-owned files appear as the overflow uid, so a root-owned script there
  // can never pass; the service user's own script is the only one it can verify.
  regular_st.st_mode = S_IFREG | 0755;
  regular_st.st_uid = service_uid;
  EXPECT_TRUE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));
  EXPECT_EQ(platf::display_switch_cmd_file_problem(regular_lst, regular_st, service_uid), "");

  // Owned by any other user: rejected.
  regular_st.st_uid = 1001;
  EXPECT_FALSE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));
  EXPECT_NE(platf::display_switch_cmd_file_problem(regular_lst, regular_st, service_uid).find("uid 1001"), std::string::npos);

  // Owned by the overflow uid (an unmapped owner inside a user namespace): rejected, with a hint.
  regular_st.st_uid = 65534;
  EXPECT_FALSE(platf::validate_display_switch_cmd_metadata(regular_lst, regular_st, service_uid));
  const auto overflow_problem = platf::display_switch_cmd_file_problem(regular_lst, regular_st, service_uid);
  EXPECT_NE(overflow_problem.find("user namespace"), std::string::npos) << overflow_problem;
  EXPECT_NE(overflow_problem.find("uid 1000"), std::string::npos) << overflow_problem;

  regular_st.st_uid = service_uid;
  regular_st.st_mode = S_IFREG | 0775;
  EXPECT_NE(platf::display_switch_cmd_file_problem(regular_lst, regular_st, service_uid).find("writable"), std::string::npos);
  regular_st.st_mode = S_IFREG | 0644;
  EXPECT_NE(platf::display_switch_cmd_file_problem(regular_lst, regular_st, service_uid).find("executable"), std::string::npos);
  regular_st.st_mode = S_IFREG | 0755;

  struct stat symlink_lst {};
  symlink_lst.st_mode = S_IFLNK | 0777;
  symlink_lst.st_uid = 0;
  regular_st.st_uid = 0;
  EXPECT_FALSE(platf::validate_display_switch_cmd_metadata(symlink_lst, regular_st, service_uid));
  EXPECT_NE(platf::display_switch_cmd_file_problem(symlink_lst, regular_st, service_uid).find("symlink"), std::string::npos);

  struct stat dir_st {};
  dir_st.st_mode = S_IFDIR | 0755;
  dir_st.st_uid = 0;
  EXPECT_FALSE(platf::validate_display_switch_cmd_metadata(dir_st, dir_st, service_uid));

  // Directories on the path: anyone who can write one can replace the script, whoever owns it.
  EXPECT_EQ(platf::display_switch_cmd_dir_problem("/opt", dir_st), "");
  dir_st.st_mode = S_IFDIR | 0775;
  EXPECT_NE(platf::display_switch_cmd_dir_problem("/opt", dir_st).find("/opt"), std::string::npos);
  dir_st.st_mode = S_IFDIR | 01777;
  EXPECT_NE(platf::display_switch_cmd_dir_problem("/tmp", dir_st).find("writable"), std::string::npos);

  const auto tmp_dir = std::filesystem::temp_directory_path() / ("sds_switch_test_" + std::to_string(::getpid()));
  std::filesystem::create_directories(tmp_dir);
  auto cleanup_dir = util::fail_guard([&]() {
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
  });

  const auto link_path = tmp_dir / "switch-link";
  std::filesystem::create_symlink("/usr/bin/true", link_path);
  EXPECT_FALSE(platf::validate_display_switch_cmd(link_path.string()));

  // A world-writable directory right above the script, whatever TMPDIR points at.
  const auto open_dir = tmp_dir / "open";
  std::filesystem::create_directories(open_dir);
  ASSERT_EQ(::chmod(open_dir.c_str(), 0777), 0);
  const auto user_exec = open_dir / "user-exec.sh";
  {
    std::ofstream ofs(user_exec);
    ofs << "#!/bin/sh\nexit 0\n";
  }
  ASSERT_EQ(::chmod(user_exec.c_str(), 0755), 0);
  // Owned by the test user and executable, but the directory above it is world-writable.
  EXPECT_FALSE(platf::validate_display_switch_cmd(user_exec.string()));
  const auto open_problem = platf::display_switch_cmd_problem(user_exec.string());
  EXPECT_NE(open_problem.find(open_dir.string()), std::string::npos) << open_problem;
  EXPECT_NE(open_problem.find("writable"), std::string::npos) << open_problem;
  EXPECT_FALSE(platf::validate_display_switch_cmd((tmp_dir / "missing").string()));
  EXPECT_NE(platf::display_switch_cmd_problem((tmp_dir / "missing").string()), "");
  EXPECT_NE(platf::display_switch_cmd_problem("relative/switch.sh"), "");
}

TEST(DisplayBackendSwitcherTest, ParsesAndValidatesX11EnvFileSafely) {
  const auto parsed = platf::parse_x11_env_content(
    "# Comment line\n"
    "UNRELATED=ignored\n"
    "DISPLAY=\":1\"\n"
    "XAUTHORITY='/run/user/1000/xauth-abc'\n"
  );
  ASSERT_TRUE(parsed.display.has_value());
  EXPECT_EQ(*parsed.display, ":1");
  ASSERT_TRUE(parsed.xauthority.has_value());
  EXPECT_EQ(*parsed.xauthority, "/run/user/1000/xauth-abc");

  const auto unsafe = platf::parse_x11_env_content(
    "DISPLAY=:0;id\n"
    "XAUTHORITY=/tmp/$(whoami)\n"
  );
  EXPECT_FALSE(unsafe.display.has_value());
  EXPECT_FALSE(unsafe.xauthority.has_value());

  const auto unsafe_cmd_sub = platf::parse_x11_env_content(
    "DISPLAY=$(id)\n"
    "XAUTHORITY=`id`\n"
  );
  EXPECT_FALSE(unsafe_cmd_sub.display.has_value());
  EXPECT_FALSE(unsafe_cmd_sub.xauthority.has_value());

  const auto tmp_dir = std::filesystem::temp_directory_path() / ("sds_x11_env_test_" + std::to_string(::getpid()));
  std::filesystem::create_directories(tmp_dir);
  auto cleanup_dir = util::fail_guard([&]() {
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
  });

  const auto env_file = tmp_dir / "x11.env";
  {
    std::ofstream ofs(env_file);
    ofs << "DISPLAY=:2\nXAUTHORITY=/run/user/1000/.Xauthority\n";
  }
  ASSERT_EQ(::chmod(env_file.c_str(), 0600), 0);

  platf::x11_env_vars_t loaded;
  ASSERT_TRUE(platf::load_x11_env_file(env_file, ::geteuid(), loaded));
  ASSERT_TRUE(loaded.display.has_value());
  EXPECT_EQ(*loaded.display, ":2");
  ASSERT_TRUE(loaded.xauthority.has_value());
  EXPECT_EQ(*loaded.xauthority, "/run/user/1000/.Xauthority");

  // Wrong owner uid rejected.
  EXPECT_FALSE(platf::load_x11_env_file(env_file, ::geteuid() + 1, loaded));

  // Symlink rejected.
  const auto env_link = tmp_dir / "x11-link.env";
  std::filesystem::create_symlink(env_file, env_link);
  EXPECT_FALSE(platf::load_x11_env_file(env_link, ::geteuid(), loaded));

  // Group-writable rejected.
  ASSERT_EQ(::chmod(env_file.c_str(), 0660), 0);
  EXPECT_FALSE(platf::load_x11_env_file(env_file, ::geteuid(), loaded));
}

TEST(DisplayBackendSwitcherTest, AdvertisesAllCompiledBackendsWhenSwitchCmdIsValid) {
  logging::log_flush();
  environment_guard_t switch_guard {"SUNSHINE_DISPLAY_SWITCH_CMD"};
  environment_guard_t default_guard {"SUNSHINE_DEFAULT_DISPLAY_BACKEND"};

  ASSERT_EQ(setenv("SUNSHINE_DISPLAY_SWITCH_CMD", "/nonexistent/switch.sh", 1), 0);
  EXPECT_FALSE(platf::ensure_display_backend_ready("x11"));
  EXPECT_FALSE(platf::ensure_display_backend_ready("; rm"));

  if (platf::validate_display_switch_cmd("/usr/bin/true")) {
    ASSERT_EQ(setenv("SUNSHINE_DISPLAY_SWITCH_CMD", "/usr/bin/true", 1), 0);
    const auto backends = platf::available_display_backends();
  #ifdef SUNSHINE_BUILD_WAYLAND
    EXPECT_NE(std::ranges::find(backends, "wayland"), backends.end());
  #endif
  #ifdef SUNSHINE_BUILD_X11
    EXPECT_NE(std::ranges::find(backends, "x11"), backends.end());
    ASSERT_EQ(setenv("SUNSHINE_DEFAULT_DISPLAY_BACKEND", "x11", 1), 0);
    EXPECT_EQ(platf::default_display_backend(), "x11");
  #endif
  }
}

  #ifdef SUNSHINE_BUILD_DRM
// No display lit when the capture method is chosen at startup (every screen blanked by power saving): once a display
// is lit, KMS is chosen instead of keeping no capture method for the life of the process.
TEST_F(CaptureSources, ChoosesKmsOnceADisplayIsLit) {
  platf::set_kms_verifier_for_testing([] {
    return false;
  });
  EXPECT_FALSE(platf::choose_kms_capture_if_none());
  EXPECT_FALSE(platf::kms_capture_chosen_for_testing());

  platf::set_kms_verifier_for_testing([] {
    return true;
  });
  EXPECT_TRUE(platf::choose_kms_capture_if_none());
  EXPECT_TRUE(platf::kms_capture_chosen_for_testing());
}

// Listing displays before a probe is what chooses KMS when nothing is chosen yet.
TEST_F(CaptureSources, DisplayNamesChoosesKmsWhenNoneIsChosen) {
  platf::set_kms_verifier_for_testing([] {
    return true;
  });
  platf::display_names(platf::mem_type_e::unknown);
  EXPECT_TRUE(platf::kms_capture_chosen_for_testing());
}

// Once chosen, the capture method is kept: the displays aren't checked again.
TEST_F(CaptureSources, KeepsTheChoiceOnceMade) {
  int checks = 0;
  platf::set_kms_verifier_for_testing([&checks] {
    ++checks;
    return true;
  });
  EXPECT_TRUE(platf::choose_kms_capture_if_none());
  EXPECT_TRUE(platf::choose_kms_capture_if_none());
  EXPECT_EQ(checks, 1);
}

// Another capture method configured: KMS is never chosen later, and the KMS check isn't even run.
TEST_F(CaptureSources, OnlyKmsOrAutomaticIsCheckedAgain) {
  config::video.capture = "x11";
  int checks = 0;
  platf::set_kms_verifier_for_testing([&checks] {
    ++checks;
    return true;
  });
  EXPECT_FALSE(platf::choose_kms_capture_if_none());
  EXPECT_FALSE(platf::kms_capture_chosen_for_testing());
  EXPECT_EQ(checks, 0);
}

// The encoder probe at launch opens the display directly, without listing displays first: display() checks KMS too.
TEST_F(CaptureSources, DisplayRetriesKmsInAutomaticMode) {
  config::video.capture.clear();
  int checks = 0;
  platf::set_kms_verifier_for_testing([&checks] {
    ++checks;
    return false;
  });

  EXPECT_EQ(platf::display(platf::mem_type_e::unknown, {}, video::config_t {}), nullptr);
  EXPECT_EQ(checks, 1);
}

    #if defined(SUNSHINE_BUILD_X11) || defined(SUNSHINE_BUILD_WAYLAND)
// Automatic capture with no capture source yet and no lit KMS display still invokes the display
// backend switcher before falling back to KMS retry.
TEST_F(CaptureSources, DisplayEnsuresDisplayBackendInAutomaticModeWhenNoKmsDisplayIsLit) {
  config::video.capture.clear();
  int kms_checks = 0;
  int ensurer_calls = 0;
  platf::set_kms_verifier_for_testing([&kms_checks] {
    ++kms_checks;
    return false;
  });
  platf::set_display_backend_ensurer_for_testing([&ensurer_calls] {
    ++ensurer_calls;
    return false;
  });

  EXPECT_EQ(platf::display(platf::mem_type_e::unknown, {}, video::config_t {}), nullptr);
  EXPECT_EQ(kms_checks, 1);
  EXPECT_EQ(ensurer_calls, 1);
}

// Explicit KMS capture does not invoke the X11/Wayland display backend switcher when no display is lit.
TEST_F(CaptureSources, DisplaySkipsDisplayBackendSwitchWhenKmsCaptureSelected) {
  config::video.capture = "kms";
  int kms_checks = 0;
  int ensurer_calls = 0;
  platf::set_kms_verifier_for_testing([&kms_checks] {
    ++kms_checks;
    return false;
  });
  platf::set_display_backend_ensurer_for_testing([&ensurer_calls] {
    ++ensurer_calls;
    return false;
  });

  EXPECT_EQ(platf::display(platf::mem_type_e::unknown, {}, video::config_t {}), nullptr);
  EXPECT_EQ(kms_checks, 1);
  EXPECT_EQ(ensurer_calls, 0);
}
    #endif
  #endif

#endif  // __linux__
