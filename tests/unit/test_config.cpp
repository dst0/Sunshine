/**
 * @file tests/unit/test_config.cpp
 * @brief Tests for Sunshine configuration parsing, range validation, and persistence helpers.
 */

// test includes
#include "../tests_common.h"
#include "../tests_log_checker.h"

// standard includes
#include <array>
#include <filesystem>
#include <format>
#include <string>
#include <utility>

// local includes
#include <src/config.h>
#include <src/file_handler.h>
#include <src/utility.h>

using namespace std::literals;

/**
 * @brief Preparation commands own their command strings and copy privilege settings.
 */
TEST(ConfigPrepCommandTest, PreservesCommandsAndElevationWithBothConstructors) {
  const config::prep_cmd_t paired {"launch"s, "undo"s, true};
  EXPECT_EQ(paired.do_cmd, "launch");
  EXPECT_EQ(paired.undo_cmd, "undo");
  EXPECT_TRUE(paired.elevated);

  const config::prep_cmd_t single {"launch-only"s, false};
  EXPECT_EQ(single.do_cmd, "launch-only");
  EXPECT_TRUE(single.undo_cmd.empty());
  EXPECT_FALSE(single.elevated);
}

TEST(ConfigParsingTest, ParsedEntriesOwnKeysAndSupportStringViewLookup) {
  std::string input = "encoder = software\nencoder = nvenc\n";
  const auto entries = config::parse_config(input);
  input.assign(input.size(), 'x');

  const std::string padded = "__encoder__";
  const auto key = std::string_view {padded}.substr(2, 7);
  const auto found = entries.find(key);
  ASSERT_NE(found, entries.end());
  EXPECT_EQ(found->second, "software");
  EXPECT_FALSE(entries.contains("missing"sv));
  EXPECT_EQ(entries.size(), 1);
}

/**
 * @brief Duplicate configuration keys retain their first nonempty entry.
 */
TEST(ConfigParsingTest, DuplicateKeysPreserveFirstValueAfterIgnoredEmptyEntry) {
  const auto entries = config::parse_config("encoder = software\nencoder = nvenc\noutput_name =\noutput_name = later\noutput_name = ignored\n");
  EXPECT_EQ(entries.at("encoder"), "software");
  EXPECT_EQ(entries.at("output_name"), "later");
  EXPECT_EQ(entries.size(), 2);
}

TEST(ConfigDefaultsTest, UsesAutomaticGamepadSelection) {
  EXPECT_EQ(config::input.gamepad, "auto");
}

TEST(ConfigDefaultsTest, AddressFamilyDefaultsToIpv4) {
  // IPv6 is not reachable unless configured: address-based fairness has a known IPv6 limit.
  EXPECT_EQ(config::sunshine.address_family, "ipv4");
}

TEST(ConfigDefaultsTest, RequiresStreamEncryptionOnLanAndWan) {
  EXPECT_EQ(config::stream.lan_encryption_mode, config::ENCRYPTION_MODE_MANDATORY);
  EXPECT_EQ(config::stream.wan_encryption_mode, config::ENCRYPTION_MODE_MANDATORY);
  EXPECT_EQ(config::ENCRYPTION_MODE_MANDATORY, 2);
}

TEST(ConfigDefaultsTest, RestrictsWebUiToLocalhost) {
  EXPECT_EQ(config::nvhttp.origin_web_ui_allowed, "pc");
}

TEST(ConfigDefaultsTest, DoesNotAdvertiseOrOpenPorts) {
  EXPECT_FALSE(config::sunshine.mdns_advertise);
  EXPECT_FALSE(config::sunshine.flags[config::flag::UPNP]);
}

TEST(ConfigDefaultsTest, TreatsFp16SdrCapturesAsLinear) {
  EXPECT_FALSE(config::video.fp16_sdr_gamma_encoded);
}

TEST(ConfigDefaultsTest, PreservesAmdEncoderNumericDefaults) {
  EXPECT_EQ(config::video.amd.amd_usage_h264, 1);
  EXPECT_EQ(config::video.amd.amd_usage_hevc, 1);
  EXPECT_EQ(config::video.amd.amd_usage_av1, 2);
  EXPECT_EQ(config::video.amd.amd_rc_h264, 3);
  EXPECT_EQ(config::video.amd.amd_rc_hevc, 1);
  EXPECT_EQ(config::video.amd.amd_rc_av1, 1);
  EXPECT_EQ(config::video.amd.amd_quality_h264, 0);
  EXPECT_EQ(config::video.amd.amd_quality_hevc, 5);
  EXPECT_EQ(config::video.amd.amd_quality_av1, 70);
  EXPECT_EQ(config::video.amd.amd_coder, 0);
}

using NvencPresetNameParam = std::pair<int, std::string_view>;

/**
 * @brief Parameterized coverage for FFmpeg's symbolic NVENC preset names.
 */
struct NvencPresetNameTest: testing::TestWithParam<NvencPresetNameParam> {};

TEST_P(NvencPresetNameTest, UsesStableSymbolicName) {
  const auto &[quality_preset, expected] = GetParam();

  EXPECT_EQ(expected, config::nv::ffmpeg_preset_from_quality(quality_preset));
}

INSTANTIATE_TEST_SUITE_P(
  NvencQualityPresets,
  NvencPresetNameTest,
  testing::Values(
    NvencPresetNameParam {1, "p1"sv},
    NvencPresetNameParam {2, "p2"sv},
    NvencPresetNameParam {3, "p3"sv},
    NvencPresetNameParam {4, "p4"sv},
    NvencPresetNameParam {5, "p5"sv},
    NvencPresetNameParam {6, "p6"sv},
    NvencPresetNameParam {7, "p7"sv}
  )
);

namespace {

  /**
   * @brief Fixture that redirects configuration persistence to a temporary file.
   */
  class ConfigPersistenceTest: public testing::Test {
  protected:
    /**
     * @brief Preserve the active config path and prepare an empty temporary path.
     */
    void SetUp() override {
      original_config_file_ = config::sunshine.config_file;
      original_gamepad_driver_ = config::input.gamepad_driver;
      original_gamepad_ = config::input.gamepad;
      original_apps_file_ = config::stream.file_apps;
      config_file_ = std::filesystem::temp_directory_path() / "sunshine_test_config_persistence.conf";  // NOSONAR(cpp:S5443): safe for tests
      std::filesystem::remove(config_file_);
      config::sunshine.config_file = config_file_.string();
      config::input.gamepad_driver.clear();
    }

    /**
     * @brief Remove the temporary file and restore the active config path.
     */
    void TearDown() override {
      config::sunshine.config_file = std::move(original_config_file_);
      config::input.gamepad_driver = std::move(original_gamepad_driver_);
      config::input.gamepad = std::move(original_gamepad_);
      config::stream.file_apps = std::move(original_apps_file_);
      std::filesystem::remove(config_file_.parent_path() / "sunshine_test_config_apps.json");
      std::filesystem::remove(config_file_);
    }

    /**
     * @brief Get the temporary configuration file used by the test.
     *
     * @return Temporary configuration file path.
     */
    const std::filesystem::path &config_file() const {
      return config_file_;
    }

  private:
    std::filesystem::path config_file_;  ///< Temporary configuration file used by the test.
    std::string original_config_file_;  ///< Active configuration path restored after each test.
    std::string original_gamepad_driver_;  ///< Gamepad driver preference restored after each test.
    std::string original_gamepad_;  ///< Gamepad profile restored after each test.
    std::string original_apps_file_;  ///< Applications file path restored after each test.
  };

}  // namespace

TEST_F(ConfigPersistenceTest, AppendsMissingOptionWithoutReplacingExistingText) {
  ASSERT_EQ(file_handler::write_file(config_file().string().c_str(), "# retained comment"), 0);

  EXPECT_TRUE(config::persist_config_option_if_missing("gamepad_driver", "all"));
  EXPECT_EQ(
    file_handler::read_file(config_file().string().c_str()),
    "# retained comment\ngamepad_driver = all\n"
  );

  EXPECT_FALSE(config::persist_config_option_if_missing("gamepad_driver", "virtualhid"));
  EXPECT_EQ(
    file_handler::read_file(config_file().string().c_str()),
    "# retained comment\ngamepad_driver = all\n"
  );
}

TEST_F(ConfigPersistenceTest, DoesNotReplaceAnExistingOption) {
  ASSERT_EQ(file_handler::write_file(config_file().string().c_str(), "gamepad_driver = vigembus\n"), 0);

  EXPECT_FALSE(config::persist_config_option_if_missing("gamepad_driver", "all"));
  EXPECT_EQ(file_handler::read_file(config_file().string().c_str()), "gamepad_driver = vigembus\n");
}

TEST_F(ConfigPersistenceTest, SelectsAllDriversOnlyForLicensedUsersWithoutAPreference) {
  EXPECT_FALSE(config::select_all_gamepad_drivers_if_licensed(false));
  EXPECT_TRUE(config::input.gamepad_driver.empty());
  EXPECT_TRUE(file_handler::read_file(config_file().string().c_str()).empty());

  EXPECT_TRUE(config::select_all_gamepad_drivers_if_licensed(true));
  EXPECT_EQ(config::input.gamepad_driver, config::GAMEPAD_DRIVER_ALL);
  EXPECT_EQ(file_handler::read_file(config_file().string().c_str()), "gamepad_driver = all\n");

  EXPECT_FALSE(config::select_all_gamepad_drivers_if_licensed(true));
  EXPECT_EQ(file_handler::read_file(config_file().string().c_str()), "gamepad_driver = all\n");
}

TEST_F(ConfigPersistenceTest, AcceptsAllGamepadProfilesAcrossRepeatedConfigurationChanges) {
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  constexpr std::array profiles {"generic"sv, "x360"sv, "xone"sv, "xseries"sv, "ds4"sv, "ds5"sv, "switch"sv};
  for (const auto profile : profiles) {
    config::input.gamepad = "auto";
    config::apply_config_for_test(std::string {"gamepad = "} + std::string {profile} + "\n");
    EXPECT_EQ(config::input.gamepad, profile);
  }
}

TEST_F(ConfigPersistenceTest, DualStackLogsTheIpv6FairnessWarning) {
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();
  const auto saved_family = config::sunshine.address_family;
  const auto saved_bind = config::sunshine.bind_address;
  const auto restore = util::fail_guard([&]() {
    config::sunshine.address_family = saved_family;
    config::sunshine.bind_address = saved_bind;
  });

  config::sunshine.bind_address.clear();
  config::apply_config_for_test("address_family = both\n");
  EXPECT_EQ(config::sunshine.address_family, "both");
  EXPECT_TRUE(log_checker::line_contains("test_sunshine.log", "address-based connection and pairing fairness cannot defend"));
}

TEST_F(ConfigPersistenceTest, ParsesFp16SdrGammaEncodedOption) {
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  config::apply_config_for_test("fp16_sdr_gamma_encoded = enabled\n");
  EXPECT_TRUE(config::video.fp16_sdr_gamma_encoded);

  config::apply_config_for_test("fp16_sdr_gamma_encoded = disabled\n");
  EXPECT_FALSE(config::video.fp16_sdr_gamma_encoded);
}

/**
 * @brief Verify the DSCP tagging option parses enabled and disabled values.
 */
TEST_F(ConfigPersistenceTest, ParsesDscpTaggingOption) {
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  config::apply_config_for_test("dscp_tagging = disabled\n");
  EXPECT_FALSE(config::stream.dscp_tagging);

  config::apply_config_for_test("dscp_tagging = enabled\n");
  EXPECT_TRUE(config::stream.dscp_tagging);
}

/**
 * @brief Verify the mDNS advertising option parses enabled and disabled values.
 */
TEST_F(ConfigPersistenceTest, ParsesMdnsAdvertiseOption) {
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();
  const auto restore = util::fail_guard([original = config::sunshine.mdns_advertise]() {
    config::sunshine.mdns_advertise = original;
  });

  config::apply_config_for_test("mdns_advertise = enabled\n");
  EXPECT_TRUE(config::sunshine.mdns_advertise);

  config::apply_config_for_test("mdns_advertise = disabled\n");
  EXPECT_FALSE(config::sunshine.mdns_advertise);
}

/**
 * @brief Verify mixed-case boolean values update configuration correctly.
 */
TEST_F(ConfigPersistenceTest, ParsesBooleanOptionsCaseInsensitively) {
  const auto original_video = config::video;
  const auto restore_video = util::fail_guard([original_video]() {
    config::video = original_video;
  });
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  constexpr std::array cases {
    std::pair {"Enabled"sv, true},
    std::pair {"TRUE"sv, true},
    std::pair {"On"sv, true},
    std::pair {"Yes"sv, true},
    std::pair {"Disabled"sv, false},
    std::pair {"False"sv, false},
    std::pair {"OFF"sv, false},
  };
  for (const auto &[setting, expected] : cases) {
    config::video.fp16_sdr_gamma_encoded = !expected;
    config::apply_config_for_test(std::string {"fp16_sdr_gamma_encoded = "} + std::string {setting} + "\n");
    EXPECT_EQ(config::video.fp16_sdr_gamma_encoded, expected) << setting;
  }
}

TEST_F(ConfigPersistenceTest, ParsesHexIntegersWiderThanAnInt) {
  const auto original_video = config::video;
  const auto restore_video = util::fail_guard([original_video]() {
    config::video = original_video;
  });
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  config::apply_config_for_test("min_threads = 0x1234567890\n");
  EXPECT_EQ(config::video.min_threads, 0x34567890);
}

TEST_F(ConfigPersistenceTest, ParsesFecPercentagesAndRejectsOutOfRangeValues) {
  const auto original_stream = config::stream;
  const auto restore_stream = util::fail_guard([original_stream]() {
    config::stream = original_stream;
  });
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  constexpr std::array cases {
    std::pair {0, 0},
    std::pair {1, 1},
    std::pair {20, 20},
    std::pair {99, 99},
    std::pair {100, 100},
    std::pair {-1, 20},
    std::pair {101, 20},
    std::pair {255, 20},
  };
  for (const auto &[setting, expected] : cases) {
    config::stream.fec_percentage = 20;
    config::apply_config_for_test(std::format("fec_percentage = {}\n", setting));
    EXPECT_EQ(config::stream.fec_percentage, expected) << setting;
  }
}

TEST_F(ConfigPersistenceTest, ParsesNvencTwoPassModesAndDefaultsUnknownValues) {
  using enum nvenc::nvenc_two_pass;
  const auto original_video = config::video;
  const auto restore_video = util::fail_guard([original_video]() {
    config::video = original_video;
  });
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  constexpr std::array cases {
    std::pair {"disabled"sv, disabled},
    std::pair {"quarter_res"sv, quarter_resolution},
    std::pair {"full_res"sv, full_resolution},
    std::pair {"unknown"sv, quarter_resolution},
  };
  for (const auto &[setting, expected] : cases) {
    config::video.nv.two_pass = full_resolution;
    config::apply_config_for_test(std::string {"nvenc_twopass = "} + std::string {setting} + "\n");
    EXPECT_EQ(config::video.nv.two_pass, expected) << setting;
  }
}

/**
 * @brief Verify resolution-cap parsing rejects malformed values without changing the configured dimensions.
 */
TEST_F(ConfigPersistenceTest, ParsesMaxStreamResolutionAndRejectsMalformedValues) {
  const auto original_video = config::video;
  const auto restore_video = util::fail_guard([original_video]() {
    config::video = original_video;
  });
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  config::video.max_stream_width = 0;
  config::video.max_stream_height = 0;
  config::apply_config_for_test("max_stream_resolution = 2560x1440\n");
  EXPECT_EQ(config::video.max_stream_width, 2560);
  EXPECT_EQ(config::video.max_stream_height, 1440);

  constexpr std::array malformed {
    "2560"sv,
    "2560x"sv,
    "x1440"sv,
    "0x1440"sv,
    "2560x0"sv,
    "1x1440"sv,
    "2560x1"sv,
    "-2560x1440"sv,
    "2560x1440x"sv,
    "2560 x 1440"sv,
    "widthxheight"sv,
  };
  for (const auto setting : malformed) {
    config::video.max_stream_width = 1;
    config::video.max_stream_height = 1;
    config::apply_config_for_test(std::string {"max_stream_resolution = "} + std::string {setting} + "\n");
    EXPECT_EQ(config::video.max_stream_width, 1) << setting;
    EXPECT_EQ(config::video.max_stream_height, 1) << setting;
  }
}

/**
 * @brief Expected outcome of capping one client-requested resolution.
 */
struct StreamResolutionCapCase {
  int max_width;  ///< Configured maximum width.
  int max_height;  ///< Configured maximum height.
  int width;  ///< Client-requested width.
  int height;  ///< Client-requested height.
  bool capped;  ///< Whether the cap applies.
  int expected_width;  ///< Width after capping.
  int expected_height;  ///< Height after capping.
};

/**
 * @brief Parameterized fixture for config::cap_stream_resolution.
 */
struct StreamResolutionCapTest: testing::TestWithParam<StreamResolutionCapCase> {};

/**
 * @brief Verify resolution caps preserve aspect ratio and produce even dimensions while leaving uncapped requests unchanged.
 */
TEST_P(StreamResolutionCapTest, CapsPreservingAspectRatioWithEvenDimensions) {
  const auto original_video = config::video;
  const auto restore_video = util::fail_guard([original_video]() {
    config::video = original_video;
  });
  const auto &param = GetParam();
  config::video.max_stream_width = param.max_width;
  config::video.max_stream_height = param.max_height;

  int width = param.width;
  int height = param.height;
  EXPECT_EQ(config::cap_stream_resolution(width, height), param.capped);
  EXPECT_EQ(width, param.expected_width);
  EXPECT_EQ(height, param.expected_height);
}

INSTANTIATE_TEST_SUITE_P(
  ConfigCapStreamResolution,
  StreamResolutionCapTest,
  testing::Values(
    // Disabled cap
    StreamResolutionCapCase {0, 0, 3840, 2160, false, 3840, 2160},
    StreamResolutionCapCase {2560, 0, 3840, 2160, false, 3840, 2160},
    // Requests within the cap are untouched
    StreamResolutionCapCase {2560, 1440, 2560, 1440, false, 2560, 1440},
    StreamResolutionCapCase {2560, 1440, 1920, 1080, false, 1920, 1080},
    // Invalid requests are untouched
    StreamResolutionCapCase {2560, 1440, 0, 2160, false, 0, 2160},
    // Same aspect ratio lands exactly on the cap
    StreamResolutionCapCase {2560, 1440, 3840, 2160, true, 2560, 1440},
    // Width-limited ultrawide: 1440 * 2560 / 3440 = 1071.6, rounded down to even
    StreamResolutionCapCase {2560, 1440, 3440, 1440, true, 2560, 1070},
    // Height-limited portrait request
    StreamResolutionCapCase {2560, 1440, 2160, 3840, true, 810, 1440},
    // A single dimension over the cap still scales both
    StreamResolutionCapCase {1920, 1080, 1920, 1200, true, 1728, 1080},
    // Floating-point scaling used to land two pixels short of the cap here
    StreamResolutionCapCase {1280, 720, 640, 1142, true, 402, 720},
    // Extreme aspect ratios never collapse to zero
    StreamResolutionCapCase {100, 100, 10000, 2, true, 100, 2}
  )
);

TEST_F(ConfigPersistenceTest, EnforcesUnprivilegedBasePortRange) {
  const auto saved_port = config::sunshine.port;
  const auto saved_origins = config::sunshine.csrf_allowed_origins;
  const auto restore = util::fail_guard([&]() {
    config::sunshine.port = saved_port;
    config::sunshine.csrf_allowed_origins = saved_origins;
  });
  const auto apps_file = config_file().parent_path() / "sunshine_test_config_apps.json";
  ASSERT_EQ(file_handler::write_file(apps_file.string().c_str(), "{}"), 0);
  config::stream.file_apps = apps_file.string();

  for (const int rejected : {1019, 1028, 65515}) {
    config::sunshine.port = 47989;
    config::apply_config_for_test(std::format("port = {}\n", rejected));
    EXPECT_EQ(config::sunshine.port, 47989) << rejected;
  }

  for (const int accepted : {1029, 65514}) {
    config::sunshine.port = 47989;
    config::apply_config_for_test(std::format("port = {}\n", accepted));
    EXPECT_EQ(config::sunshine.port, static_cast<std::uint16_t>(accepted)) << accepted;
  }
}

TEST(ConfigAssetsDirTest, ResolvesValidDirectoryAndStripsTrailingSlashes) {
  const auto temp_dir = std::filesystem::temp_directory_path() / "sunshine_assets_dir_test";  // NOSONAR(cpp:S5443): safe for tests
  std::error_code ec;
  std::filesystem::remove_all(temp_dir, ec);
  ASSERT_TRUE(std::filesystem::create_directories(temp_dir, ec));
  const auto cleanup = util::fail_guard([&]() {
    std::filesystem::remove_all(temp_dir, ec);
  });

  const std::string expected = temp_dir.string();
  EXPECT_EQ(config::resolve_assets_dir(expected.c_str()), expected);
  const std::string with_slashes = expected + "///";
  EXPECT_EQ(config::resolve_assets_dir(with_slashes.c_str()), expected);
#ifdef _WIN32
  const std::string with_backslashes = expected + "\\\\\\";
  EXPECT_EQ(config::resolve_assets_dir(with_backslashes.c_str()), expected);
  if (std::filesystem::is_directory("C:\\")) {
    EXPECT_EQ(config::resolve_assets_dir("C:\\"), "C:\\");
    EXPECT_EQ(config::resolve_assets_dir("C:\\\\"), "C:\\");
    EXPECT_EQ(config::resolve_assets_dir("C:/"), "C:/");
  }
#else
  EXPECT_EQ(config::resolve_assets_dir("/"), "/");
  EXPECT_EQ(config::resolve_assets_dir("///"), "/");

  const auto backslash_dir = temp_dir / "literal_backslash\\";
  ASSERT_TRUE(std::filesystem::create_directories(backslash_dir, ec));
  EXPECT_EQ(config::resolve_assets_dir(backslash_dir.string().c_str()), backslash_dir.string());
  EXPECT_EQ(config::resolve_assets_dir((backslash_dir.string() + "//").c_str()), backslash_dir.string());
#endif
  const std::string web = config::web_dir();
#ifdef _WIN32
  EXPECT_TRUE(web.ends_with("/web/") || web.ends_with("\\web/")) << web;
  EXPECT_EQ(web.find("\\/"), std::string::npos) << web;
#else
  EXPECT_FALSE(web.starts_with("//"));
  EXPECT_TRUE(web.ends_with("/web/"));
#endif
}

TEST(ConfigAssetsDirTest, TrimsRedundantSeparatorsWhilePreservingWindowsAndPosixRoots) {
  // Drive roots and non-alpha pseudo-drives under Windows semantics.
  EXPECT_EQ(config::trim_assets_dir_separators("C:\\", true), "C:\\");
  EXPECT_EQ(config::trim_assets_dir_separators("C:\\\\\\", true), "C:\\");
  EXPECT_EQ(config::trim_assets_dir_separators("C:/", true), "C:/");
  EXPECT_EQ(config::trim_assets_dir_separators("C:///", true), "C:/");
  EXPECT_EQ(config::trim_assets_dir_separators("1:\\\\", true), "1:");
  EXPECT_EQ(config::trim_assets_dir_separators("C:\\Program Files\\Sunshine\\assets\\\\", true), "C:\\Program Files\\Sunshine\\assets");

  // Extended-length Windows drive roots (`\\?\C:\`, `//?/C:/`, `\\.\C:\`).
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\?\\C:\\", true), "\\\\?\\C:\\");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\?\\C:\\\\\\", true), "\\\\?\\C:\\");
  EXPECT_EQ(config::trim_assets_dir_separators("//?/C:/", true), "//?/C:/");
  EXPECT_EQ(config::trim_assets_dir_separators("//?/C:///", true), "//?/C:/");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\.\\D:\\\\", true), "\\\\.\\D:\\");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\?\\C:\\assets\\\\", true), "\\\\?\\C:\\assets");

  // UNC and extended-length UNC share roots (`\\server\share\`, `\\?\UNC\server\share\`).
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\", true), "\\\\");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\server\\share\\", true), "\\\\server\\share\\");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\server\\share\\\\\\", true), "\\\\server\\share\\");
  EXPECT_EQ(config::trim_assets_dir_separators("//server/share///", true), "//server/share/");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\server\\share\\assets\\\\", true), "\\\\server\\share\\assets");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\?\\UNC\\server\\share\\", true), "\\\\?\\UNC\\server\\share\\");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\?\\UNC\\server\\share\\\\\\", true), "\\\\?\\UNC\\server\\share\\");
  EXPECT_EQ(config::trim_assets_dir_separators("\\\\?\\UNC\\server\\share\\assets\\", true), "\\\\?\\UNC\\server\\share\\assets");

  // POSIX semantics preserve `/` and never strip literal backslashes.
  EXPECT_EQ(config::trim_assets_dir_separators("/", false), "/");
  EXPECT_EQ(config::trim_assets_dir_separators("////", false), "/");
  EXPECT_EQ(config::trim_assets_dir_separators("/opt/sunshine/back\\", false), "/opt/sunshine/back\\");
  EXPECT_EQ(config::trim_assets_dir_separators("/opt/sunshine/back\\//", false), "/opt/sunshine/back\\");

  // Joining relative assets onto roots never emits `C:\/...` or `//...` double separators.
  EXPECT_EQ(config::join_assets_path("C:\\", "web/", true), "C:\\web/");
  EXPECT_EQ(config::join_assets_path("C:\\", "/cursor_vs.hlsl", true), "C:\\cursor_vs.hlsl");
  EXPECT_EQ(config::join_assets_path("\\\\?\\C:\\", "shaders/directx", true), "\\\\?\\C:\\shaders/directx");
  EXPECT_EQ(config::join_assets_path("\\\\server\\share\\", "box.png", true), "\\\\server\\share\\box.png");
  EXPECT_EQ(config::join_assets_path("C:\\Sunshine\\assets", "box.png", true), "C:\\Sunshine\\assets/box.png");
  EXPECT_EQ(config::join_assets_path("/", "web/", false), "/web/");
  EXPECT_EQ(config::join_assets_path("/usr/share/sunshine", "web/", false), "/usr/share/sunshine/web/");
}

TEST(ConfigAssetsDirTest, FallsBackOnInvalidOrMissingOverride) {
  const auto temp_root = std::filesystem::temp_directory_path() / "sunshine_assets_dir_invalid_test";  // NOSONAR(cpp:S5443): safe for tests
  std::error_code ec;
  std::filesystem::remove_all(temp_root, ec);
  ASSERT_TRUE(std::filesystem::create_directories(temp_root / "nested", ec));
  const auto regular_file = temp_root / "regular.txt";
  ASSERT_EQ(file_handler::write_file(regular_file.string().c_str(), "x"), 0);
  const auto cleanup = util::fail_guard([&]() {
    std::filesystem::remove_all(temp_root, ec);
  });

  const std::string expected_default = config::trim_assets_dir_separators(SUNSHINE_ASSETS_DIR);
  EXPECT_EQ(config::resolve_assets_dir(nullptr), expected_default);
  EXPECT_EQ(config::resolve_assets_dir(""), expected_default);
  EXPECT_EQ(config::resolve_assets_dir("relative/assets"), expected_default);
  const std::string traversal = (temp_root / "nested" / "..").string();
  EXPECT_EQ(config::resolve_assets_dir(traversal.c_str()), expected_default);
  const std::string missing = (temp_root / "does_not_exist").string();
  EXPECT_EQ(config::resolve_assets_dir(missing.c_str()), expected_default);
  EXPECT_EQ(config::resolve_assets_dir(regular_file.string().c_str()), expected_default);
}

TEST(ConfigAssetsDirTest, ResolvesShaderAndAssetPathsUniformly) {
  EXPECT_EQ(config::resolve_shaders_dir("shaders/directx", "C:\\\\", true), "C:\\");
  EXPECT_EQ(config::resolve_shaders_dir("shaders/directx", "C:\\Sunshine\\shaders\\\\", true), "C:\\Sunshine\\shaders");
  EXPECT_EQ(config::resolve_shaders_dir("shaders/opengl", "/usr/share/sunshine/shaders///", false), "/usr/share/sunshine/shaders");

  const std::string expected_opengl = config::join_assets_path(config::assets_dir(), "shaders/opengl");
  EXPECT_EQ(config::resolve_shaders_dir("shaders/opengl", nullptr), expected_opengl);
  EXPECT_EQ(config::resolve_shaders_dir("shaders/opengl", ""), expected_opengl);

  EXPECT_EQ(config::assets_path("box.png"), config::join_assets_path(config::assets_dir(), "box.png"));
  EXPECT_EQ(config::web_dir(), config::assets_path("web/"));
}

TEST(ConfigDefaultsTest, RequireCnsa2DefaultsToEnabled) {
  EXPECT_TRUE(config::nvhttp.require_cnsa2);
}
