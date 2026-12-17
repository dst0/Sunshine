/**
 * @file tests/unit/sds/test_sds_build_info.cpp
 * @brief Tests for `sds::build_info` sanitization, parsing, and paired `/serverinfo` emission.
 */

// test includes
#include "../../tests_common.h"
#include "sds_test_utils.h"

// standard includes
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>
#ifndef _WIN32
  #include <sys/stat.h>
#endif

// lib includes
#include <boost/process/v1.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <Simple-Web-Server/client_http.hpp>
#include <Simple-Web-Server/client_https.hpp>

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/nvhttp.h>
#include <src/sds/build_info.h>

#ifdef SDS_GENERATED_BUILD_INFO_HEADER
  #include "sds_build_info.h"
#elif defined(__has_include)
  #if __has_include("sds_build_info.h")
    #include "sds_build_info.h"
  #endif
#endif

namespace fs = std::filesystem;
namespace pt = boost::property_tree;
using namespace std::literals;

namespace {
  using https_client_t = SimpleWeb::Client<SimpleWeb::HTTPS>;
  using http_client_t = SimpleWeb::Client<SimpleWeb::HTTP>;

  /**
   * @brief RAII guard removing a temporary scratch directory on scope exit.
   */
  struct TempDirGuard {
    fs::path path;  ///< Managed directory path.

    /**
     * @brief Construct a guard owning `dir`.
     *
     * @param dir Directory path to delete on destruction.
     */
    explicit TempDirGuard(fs::path dir):
        path(std::move(dir)) {}

    TempDirGuard(const TempDirGuard &) = delete;
    TempDirGuard &operator=(const TempDirGuard &) = delete;
    TempDirGuard(TempDirGuard &&) = delete;
    TempDirGuard &operator=(TempDirGuard &&) = delete;

    ~TempDirGuard() {
      if (!path.empty()) {
        std::error_code ec;
        fs::remove_all(path, ec);
      }
    }
  };

  /**
   * @brief Credentials written to disk for verifying HTTPS server and client tests.
   */
  struct credential_files_t {
    std::string cert_pem;  ///< Canonical PEM certificate.
    fs::path cert;  ///< Certificate file path.
    fs::path key;  ///< Private key file path.
  };

  /**
   * @brief Fixture exercising paired HTTPS vs plain HTTP `/serverinfo` build telemetry.
   */
  class SdsBuildInfoServerTest: public BaseTest {
  protected:
    void SetUp() override {
      BaseTest::SetUp();
      base_ = test_utils::sds::scratch_dir("sds_build_info");
      saved_state_file_ = config::nvhttp.file_state;
      saved_fresh_state_ = config::sunshine.flags[config::flag::FRESH_STATE];
      config::nvhttp.file_state = (base_ / "state.json").string();
      config::sunshine.flags[config::flag::FRESH_STATE] = false;
      nvhttp::test_support::reset_client_state();

      server_creds_ = write_creds("server", crypto::gen_cnsa2_tls_creds("Sunshine BuildInfo Test Server"));
      client_creds_ = write_creds("client", crypto::gen_cnsa2_tls_creds("Sunshine BuildInfo Test Client"));
      unpaired_creds_ = write_creds("unpaired", crypto::gen_cnsa2_tls_creds("Sunshine BuildInfo Unpaired Client"));
      client_uuid_ = nvhttp::test_support::add_client("test-client", client_creds_.cert_pem, true);
      ASSERT_FALSE(client_uuid_.empty());

      https_server_ = nvhttp::test_support::make_verifying_https_server(
        server_creds_.cert.string(),
        server_creds_.key.string(),
        handler_scope_
      );
      https_server_->config.address = "127.0.0.1";
      https_server_->config.port = 0;
      https_server_->resource["^/serverinfo$"]["GET"] = nvhttp::test_support::serverinfo_https;

      std::promise<unsigned short> https_port_promise;
      auto https_port_future = https_port_promise.get_future();
      https_thread_ = std::jthread([this, promise = std::move(https_port_promise)]() mutable {
        https_server_->start([&promise](unsigned short port) {
          promise.set_value(port);
        });
      });
      ASSERT_EQ(https_port_future.wait_for(10s), std::future_status::ready);
      https_port_ = https_port_future.get();

      http_server_ = nvhttp::test_support::make_http_server();
      http_server_->config.address = "127.0.0.1";
      http_server_->config.port = 0;
      http_server_->resource["^/serverinfo$"]["GET"] = nvhttp::test_support::serverinfo_http;

      std::promise<unsigned short> http_port_promise;
      auto http_port_future = http_port_promise.get_future();
      http_thread_ = std::jthread([this, promise = std::move(http_port_promise)]() mutable {
        http_server_->start([&promise](unsigned short port) {
          promise.set_value(port);
        });
      });
      ASSERT_EQ(http_port_future.wait_for(10s), std::future_status::ready);
      http_port_ = http_port_future.get();
    }

    void TearDown() override {
      sds::set_build_info_override_for_test(std::nullopt);
      if (https_server_) {
        https_server_->stop();
      }
      if (https_thread_.joinable()) {
        https_thread_.join();
      }
      https_server_.reset();

      if (http_server_) {
        http_server_->stop();
      }
      if (http_thread_.joinable()) {
        http_thread_.join();
      }
      http_server_.reset();

      nvhttp::test_support::reset_client_state();
      config::nvhttp.file_state = saved_state_file_;
      config::sunshine.flags[config::flag::FRESH_STATE] = saved_fresh_state_;

      std::error_code ec;
      fs::remove_all(base_, ec);
      BaseTest::TearDown();
    }

    credential_files_t write_creds(const std::string &prefix, const crypto::creds_t &creds) {
      credential_files_t out;
      out.cert_pem = creds.x509;
      out.cert = base_ / (prefix + ".cert.pem");
      out.key = base_ / (prefix + ".key.pem");
      std::ofstream(out.cert) << creds.x509;
      std::ofstream(out.key) << creds.pkey;
      return out;
    }

    fs::path base_;  ///< Scratch directory.
    std::string saved_state_file_;  ///< Restored state file path.
    bool saved_fresh_state_ = false;  ///< Restored fresh-state flag.
    credential_files_t server_creds_;  ///< Server TLS credentials.
    credential_files_t client_creds_;  ///< Client mTLS credentials.
    credential_files_t unpaired_creds_;  ///< Unpaired client TLS credentials.
    std::string client_uuid_;  ///< Paired client UUID.
    std::shared_ptr<SimpleWeb::ScopeRunner> handler_scope_;  ///< Handler lifetime scope.
    std::unique_ptr<SimpleWeb::ServerBase<nvhttp::SunshineHTTPS>> https_server_;  ///< Paired HTTPS server.
    std::jthread https_thread_;  ///< HTTPS server thread.
    unsigned short https_port_ = 0;  ///< Bound HTTPS port.
    std::unique_ptr<SimpleWeb::ServerBase<SimpleWeb::HTTP>> http_server_;  ///< Plain HTTP server.
    std::jthread http_thread_;  ///< HTTP server thread.
    unsigned short http_port_ = 0;  ///< Bound HTTP port.
  };

  pt::ptree parse_xml(const std::string &xml) {
    pt::ptree tree;
    std::istringstream ss(xml);
    pt::read_xml(ss, tree);
    return tree;
  }

  fs::path find_cmake_executable() {
#ifdef SUNSHINE_CMAKE_COMMAND
    std::error_code ec;
    const fs::path configured(SUNSHINE_CMAKE_COMMAND);
    if (!configured.empty() && fs::exists(configured, ec)) {
      return configured;
    }
#endif
    const auto found = boost::process::v1::search_path("cmake");
    return found.empty() ? fs::path {} : fs::path(found.string());
  }

  std::string read_text_file(const fs::path &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
  }

  std::optional<std::string> extract_header_macro_string(const std::string &header, const std::string_view macro) {
    const std::string prefix = std::format("#define {} \"", macro);
    const auto pos = header.find(prefix);
    if (pos == std::string::npos) {
      return std::nullopt;
    }
    const auto value_start = pos + prefix.size();
    const auto value_end = header.find('"', value_start);
    if (value_end == std::string::npos) {
      return std::nullopt;
    }
    return header.substr(value_start, value_end - value_start);
  }
}  // namespace

TEST(SdsBuildInfoTest, SanitizesCommitsAndVersions) {
  EXPECT_EQ(sds::sanitize_build_commit("  49339115AECD34BD7BE802EF7EB6CD69D0D75A64 \n"), "49339115aecd34bd7be802ef7eb6cd69d0d75a64");
  EXPECT_EQ(sds::sanitize_build_commit("abcdef1"), "abcdef1");
  EXPECT_TRUE(sds::sanitize_build_commit("abc123").empty());
  EXPECT_TRUE(sds::sanitize_build_commit("49339115-dirty").empty());
  EXPECT_TRUE(sds::sanitize_build_commit("zzzzzzzz").empty());
  EXPECT_TRUE(sds::sanitize_build_commit(std::string(65, 'a')).empty());

  EXPECT_EQ(sds::sanitize_build_version(" 2026.1207.113000+sds "), "2026.1207.113000+sds");
  EXPECT_EQ(sds::sanitize_build_version("1.2.3-rc1"), "1.2.3-rc1");
  EXPECT_TRUE(sds::sanitize_build_version("").empty());
  EXPECT_TRUE(sds::sanitize_build_version("-1.2.3").empty());
  EXPECT_TRUE(sds::sanitize_build_version("-").empty());
  EXPECT_TRUE(sds::sanitize_build_version("2026.1207 bad").empty());
  EXPECT_TRUE(sds::sanitize_build_version("2026\n1207").empty());
  EXPECT_TRUE(sds::sanitize_build_version(std::string(65, '1')).empty());
}

TEST(SdsBuildInfoTest, ParsesBuildInfoFileContent) {
  const auto parsed = sds::parse_build_info_text(
    "source=dst0/Sunshine main\n"
    "commit=49339115AECD34BD7BE802EF7EB6CD69D0D75A64\n"
    "pr_head=7c174e98\n"
    "build_version=2026.1206.49339115\n"
    "built=2026-12-05T13:39:50Z\n"
  );
  EXPECT_EQ(parsed.commit, "49339115aecd34bd7be802ef7eb6cd69d0d75a64");
  EXPECT_EQ(parsed.version, "2026.1206.49339115");

  const auto crlf_no_nl = sds::parse_build_info_text(
    "commit=ABCDEF0123456789\r\n"
    "build_version=2026.1208.120000-rc1"
  );
  EXPECT_EQ(crlf_no_nl.commit, "abcdef0123456789");
  EXPECT_EQ(crlf_no_nl.version, "2026.1208.120000-rc1");

  const auto invalid = sds::parse_build_info_text(
    "commit=49339115aecd34bd7be802ef7eb6cd69d0d75a64\n"
    "commit=not-hex\n"
    "build_version=bad version\n"
    "build_version=-1.2.3\n"
  );
  EXPECT_EQ(invalid.commit, "49339115aecd34bd7be802ef7eb6cd69d0d75a64");
  EXPECT_TRUE(invalid.version.empty());
}

TEST(SdsBuildInfoTest, ReadsBuildInfoSafelyAndResolvesNonOverrideBuildInfo) {
  const TempDirGuard tmp_guard(test_utils::sds::scratch_dir("sds_build_info_fs"));
  const auto &tmp = tmp_guard.path;
  const auto info_path = tmp / "BUILD-INFO.txt";

  // 1. Valid regular BUILD-INFO.txt
  {
    std::ofstream out(info_path);
    out << "commit=abcdef0123456789abcdef0123456789abcdef01\n"
        << "build_version=2026.1207.234500\n";
  }
  const auto ok = sds::read_build_info_from_dir(tmp);
  EXPECT_EQ(ok.commit, "abcdef0123456789abcdef0123456789abcdef01");
  EXPECT_EQ(ok.version, "2026.1207.234500");

  // 1b. Exact 4096-byte BUILD-INFO.txt must be accepted; 4097 bytes must be rejected
  {
    const std::string header = "commit=abcdef0123456789abcdef0123456789abcdef01\nbuild_version=2026.1207.234500\n# ";
    const std::size_t pad = 4096 - header.size() - 1;
    {
      std::ofstream out(info_path, std::ios::binary | std::ios::trunc);
      out << header << std::string(pad, 'x') << '\n';
    }
    ASSERT_EQ(fs::file_size(info_path), 4096u);
    const auto exact = sds::read_build_info_from_dir(tmp);
    EXPECT_EQ(exact.commit, "abcdef0123456789abcdef0123456789abcdef01");
    EXPECT_EQ(exact.version, "2026.1207.234500");

    {
      std::ofstream out(info_path, std::ios::binary | std::ios::trunc);
      out << header << std::string(pad + 1, 'x') << '\n';
    }
    ASSERT_EQ(fs::file_size(info_path), 4097u);
    const auto too_long = sds::read_build_info_from_dir(tmp);
    EXPECT_TRUE(too_long.commit.empty());
    EXPECT_TRUE(too_long.version.empty());
  }

  // 2. Oversized BUILD-INFO.txt (>4096 bytes) must be rejected
  {
    std::ofstream out(info_path, std::ios::binary);
    out << "commit=abcdef0123456789abcdef0123456789abcdef01\n# ";
    out << std::string(5000, 'x') << '\n';
  }
  const auto big = sds::read_build_info_from_dir(tmp);
  EXPECT_TRUE(big.commit.empty());

  // 3. Symlinked BUILD-INFO.txt must be refused by O_NOFOLLOW
  fs::remove(info_path);
  const auto real_target = tmp / "real.txt";
  {
    std::ofstream out(real_target);
    out << "commit=abcdef0123456789abcdef0123456789abcdef01\n";
  }
  std::error_code ec;
  fs::create_symlink(real_target, info_path, ec);
#ifndef _WIN32
  ASSERT_FALSE(ec);
  {
    const auto sym = sds::read_build_info_from_dir(tmp);
    EXPECT_TRUE(sym.commit.empty());
    EXPECT_TRUE(sym.version.empty());
  }
#else
  if (!ec) {
    const auto sym = sds::read_build_info_from_dir(tmp);
    EXPECT_TRUE(sym.commit.empty());
    EXPECT_TRUE(sym.version.empty());
  }
#endif
  fs::remove(info_path, ec);

#ifndef _WIN32
  // 3b. FIFO / special file must not block and must be refused
  ASSERT_EQ(::mkfifo(info_path.c_str(), 0600), 0);
  {
    const auto fifo_res = sds::read_build_info_from_dir(tmp);
    EXPECT_TRUE(fifo_res.commit.empty());
    EXPECT_TRUE(fifo_res.version.empty());
  }
  fs::remove(info_path, ec);
  ASSERT_FALSE(ec);
#endif

  // 3c. Directory named BUILD-INFO.txt must return empty
  ASSERT_TRUE(fs::create_directory(info_path, ec));
  ASSERT_FALSE(ec);
  {
    const auto dir_res = sds::read_build_info_from_dir(tmp);
    EXPECT_TRUE(dir_res.commit.empty());
    EXPECT_TRUE(dir_res.version.empty());
  }
  fs::remove(info_path, ec);
  ASSERT_FALSE(ec);

  // 4. Non-override build_info() path returns valid sanitized commit & version
  sds::set_build_info_override_for_test(std::nullopt);
  const auto compiled = sds::build_info();
#ifdef SDS_GENERATED_BUILD_INFO_HEADER
  const auto expected_commit = sds::sanitize_build_commit(SDS_BUILD_COMMIT);
  const auto expected_version = sds::sanitize_build_version(SDS_BUILD_VERSION);
  EXPECT_EQ(compiled.commit, expected_commit);
  if (!expected_commit.empty()) {
    EXPECT_FALSE(compiled.commit.empty());
  }
  EXPECT_FALSE(expected_version.empty());
  if (!expected_version.empty()) {
    EXPECT_EQ(compiled.version, expected_version);
  }
#endif
  EXPECT_EQ(sds::sanitize_build_commit(compiled.commit), compiled.commit);
  if (!compiled.version.empty()) {
    EXPECT_EQ(sds::sanitize_build_version(compiled.version), compiled.version);
  }
}

TEST(SdsBuildInfoTest, GeneratesBuildInfoFromVersionFileWithEnvPrecedence) {
  const fs::path test_bin_dir(SUNSHINE_TEST_BIN_DIR);
  const auto repo_version_path = test_bin_dir / "VERSION.txt";
  const auto script_path = test_bin_dir / "cmake" / "prep" / "generate_sds_build_info.cmake";
  ASSERT_TRUE(fs::exists(repo_version_path));
  ASSERT_TRUE(fs::exists(script_path));

  const auto repo_version_raw = read_text_file(repo_version_path);
  EXPECT_EQ(sds::sanitize_build_version(repo_version_raw), "0.1.2");

  const auto cmake_exe = find_cmake_executable();
  if (cmake_exe.empty()) {
    GTEST_SKIP() << "cmake executable is unavailable";
  }

  const TempDirGuard tmp_guard(test_utils::sds::scratch_dir("sds_build_info_cmake"));
  const auto &tmp = tmp_guard.path;
  const auto src_dir = tmp / "src";
  const auto bin_dir = tmp / "bin";
  ASSERT_TRUE(fs::create_directories(src_dir));
  ASSERT_TRUE(fs::create_directories(bin_dir));

  const auto run_generate = [&](
                              const std::string &project_version,
                              const std::optional<std::string> &sds_build_version_env,
                              const std::optional<std::string> &build_version_env,
                              const std::optional<std::string> &configured_version = std::nullopt
                            ) -> std::string {
    boost::process::v1::environment env = boost::this_process::environment();
    env.erase("SDS_BUILD_VERSION");
    env.erase("BUILD_VERSION");
    env.erase("SDS_BUILD_COMMIT");
    env.erase("COMMIT");
    if (sds_build_version_env) {
      env["SDS_BUILD_VERSION"] = *sds_build_version_env;
    }
    if (build_version_env) {
      env["BUILD_VERSION"] = *build_version_env;
    }

    std::vector<std::string> args {
      std::format("-DSDS_SOURCE_DIR={}", src_dir.generic_string()),
      std::format("-DSDS_BINARY_DIR={}", bin_dir.generic_string()),
      std::format("-DSDS_PROJECT_VERSION={}", project_version),
    };
    if (configured_version) {
      args.push_back(std::format("-DSDS_CONFIGURED_VERSION={}", *configured_version));
    }
    args.emplace_back("-P");
    args.push_back(script_path.generic_string());

    std::error_code ec;
    boost::process::v1::child child(
      cmake_exe.string(),
      boost::process::v1::args(args),
      env,
      boost::process::v1::std_out > boost::process::v1::null,
      boost::process::v1::std_err > boost::process::v1::null,
      ec
    );
    EXPECT_FALSE(ec) << ec.message();
    if (ec) {
      return {};
    }
    child.wait(ec);
    EXPECT_FALSE(ec) << ec.message();
    EXPECT_EQ(child.exit_code(), 0);

    const auto header = read_text_file(bin_dir / "generated" / "sds_build_info.h");
    const auto version = extract_header_macro_string(header, "SDS_BUILD_VERSION");
    EXPECT_TRUE(version.has_value());
    return version.value_or("");
  };

  // Repo VERSION.txt file is used when env overrides are unset or empty, before SDS_PROJECT_VERSION.
  const auto tmp_version_path = src_dir / "VERSION.txt";
  ASSERT_TRUE(fs::copy_file(repo_version_path, tmp_version_path, fs::copy_options::overwrite_existing));
  EXPECT_EQ(run_generate("0.0.0-deadbeef", std::nullopt, std::nullopt), "0.1.2");
  EXPECT_EQ(run_generate("0.0.0-deadbeef", "", ""), "0.1.2");

  // Whitespace in VERSION.txt is trimmed before validation.
  {
    std::ofstream out(tmp_version_path, std::ios::binary | std::ios::trunc);
    out << "  0.1.2 \r\n";
  }
  EXPECT_EQ(run_generate("0.0.0-deadbeef", std::nullopt, std::nullopt), "0.1.2");

  // Precedence: ENV{SDS_BUILD_VERSION} > ENV{BUILD_VERSION} > SDS_CONFIGURED_VERSION > VERSION.txt > SDS_PROJECT_VERSION.
  EXPECT_EQ(run_generate("0.0.0-deadbeef", "9.8.7", "v2026.1.1", "0.2.0"), "9.8.7");
  EXPECT_EQ(run_generate("0.0.0-deadbeef", std::nullopt, "v2026.1217.120000", "0.2.0"), "2026.1217.120000");
  EXPECT_EQ(run_generate("0.0.0-deadbeef", std::nullopt, std::nullopt, "0.2.0"), "0.2.0");

  // Invalid VERSION.txt or directory named VERSION.txt falls back cleanly to SDS_PROJECT_VERSION.
  {
    std::ofstream out(tmp_version_path, std::ios::binary | std::ios::trunc);
    out << "-invalid-version\n";
  }
  EXPECT_EQ(run_generate("0.0.0-deadbeef", std::nullopt, std::nullopt), "0.0.0-deadbeef");

  std::error_code ec;
  ASSERT_TRUE(fs::remove(tmp_version_path, ec));
  ASSERT_FALSE(ec);
  EXPECT_EQ(run_generate("0.0.0-deadbeef", std::nullopt, std::nullopt), "0.0.0-deadbeef");

  ASSERT_TRUE(fs::create_directory(tmp_version_path, ec));
  ASSERT_FALSE(ec);
  EXPECT_EQ(run_generate("0.0.0-deadbeef", std::nullopt, std::nullopt), "0.0.0-deadbeef");
  fs::remove_all(tmp_version_path, ec);
}

TEST_F(SdsBuildInfoServerTest, EmitsBuildInfoOnlyOverPairedHttps) {
  sds::set_build_info_override_for_test(sds::build_info_t {
    .commit = "49339115AECD34BD7BE802EF7EB6CD69D0D75A64",
    .version = "2026.1207.113000",
  });

  https_client_t https_client(
    std::format("127.0.0.1:{}", https_port_),
    false,
    client_creds_.cert.string(),
    client_creds_.key.string()
  );
  auto https_res = https_client.request("GET", "/serverinfo?uniqueid=0123456789ABCDEF");
  ASSERT_NE(https_res, nullptr);
  EXPECT_EQ(https_res->status_code, "200 OK");
  const auto https_body = https_res->content.string();
  const auto https_tree = parse_xml(https_body);
  EXPECT_EQ(https_tree.get<std::string>("root.sdsBuildCommit", ""), "49339115aecd34bd7be802ef7eb6cd69d0d75a64");
  EXPECT_EQ(https_tree.get<std::string>("root.sdsBuildVersion", ""), "2026.1207.113000");

  http_client_t http_client(std::format("127.0.0.1:{}", http_port_));
  auto http_res = http_client.request("GET", "/serverinfo");
  ASSERT_NE(http_res, nullptr);
  EXPECT_EQ(http_res->status_code, "403 Forbidden");
  const auto http_body = http_res->content.string();
  const auto http_tree = parse_xml(http_body);
  EXPECT_EQ(http_tree.get<int>("root.<xmlattr>.status_code", 0), 403);
  EXPECT_TRUE(http_tree.get<std::string>("root.sdsBuildCommit", "").empty());
  EXPECT_TRUE(http_tree.get<std::string>("root.sdsBuildVersion", "").empty());
  EXPECT_EQ(http_body.find("sdsBuildCommit"), std::string::npos);
  EXPECT_EQ(http_body.find("sdsBuildVersion"), std::string::npos);

  // Unpaired HTTPS client must receive 401 and no build info tags.
  https_client_t unpaired_client(
    std::format("127.0.0.1:{}", https_port_),
    false,
    unpaired_creds_.cert.string(),
    unpaired_creds_.key.string()
  );
  auto unpaired_res = unpaired_client.request("GET", "/serverinfo?uniqueid=0123456789ABCDEF");
  ASSERT_NE(unpaired_res, nullptr);
  EXPECT_EQ(unpaired_res->status_code, "401 Unauthorized");
  const auto unpaired_body = unpaired_res->content.string();
  EXPECT_EQ(unpaired_body.find("sdsBuildCommit"), std::string::npos);
  EXPECT_EQ(unpaired_body.find("sdsBuildVersion"), std::string::npos);

  // Disabled/revoked paired HTTPS client must receive 401 and no build info tags.
  ASSERT_TRUE(nvhttp::set_client_enabled(client_uuid_, false));
  auto disabled_res = https_client.request("GET", "/serverinfo?uniqueid=0123456789ABCDEF");
  ASSERT_NE(disabled_res, nullptr);
  EXPECT_EQ(disabled_res->status_code, "401 Unauthorized");
  const auto disabled_body = disabled_res->content.string();
  EXPECT_EQ(disabled_body.find("sdsBuildCommit"), std::string::npos);
  EXPECT_EQ(disabled_body.find("sdsBuildVersion"), std::string::npos);
}

TEST_F(SdsBuildInfoServerTest, OmitsEmptyOrInvalidBuildInfoFieldsOverPairedHttps) {
  https_client_t https_client(
    std::format("127.0.0.1:{}", https_port_),
    false,
    client_creds_.cert.string(),
    client_creds_.key.string()
  );

  // Empty commit & version -> both omitted
  sds::set_build_info_override_for_test(sds::build_info_t {"", ""});
  {
    auto res = https_client.request("GET", "/serverinfo?uniqueid=0123456789ABCDEF");
    ASSERT_NE(res, nullptr);
    EXPECT_EQ(res->status_code, "200 OK");
    const auto body = res->content.string();
    EXPECT_EQ(body.find("sdsBuildCommit"), std::string::npos);
    EXPECT_EQ(body.find("sdsBuildVersion"), std::string::npos);
  }

  // Commit-only -> version omitted
  sds::set_build_info_override_for_test(sds::build_info_t {"0123456", ""});
  {
    auto res = https_client.request("GET", "/serverinfo?uniqueid=0123456789ABCDEF");
    ASSERT_NE(res, nullptr);
    EXPECT_EQ(res->status_code, "200 OK");
    const auto body = res->content.string();
    const auto tree = parse_xml(body);
    EXPECT_EQ(tree.get<std::string>("root.sdsBuildCommit", ""), "0123456");
    EXPECT_EQ(body.find("sdsBuildVersion"), std::string::npos);
  }

  // Version-only -> commit omitted
  sds::set_build_info_override_for_test(sds::build_info_t {"", "1.0"});
  {
    auto res = https_client.request("GET", "/serverinfo?uniqueid=0123456789ABCDEF");
    ASSERT_NE(res, nullptr);
    EXPECT_EQ(res->status_code, "200 OK");
    const auto body = res->content.string();
    const auto tree = parse_xml(body);
    EXPECT_EQ(body.find("sdsBuildCommit"), std::string::npos);
    EXPECT_EQ(tree.get<std::string>("root.sdsBuildVersion", ""), "1.0");
  }

  // Invalid commit & version -> sanitized away and both omitted
  sds::set_build_info_override_for_test(sds::build_info_t {"<bad>", "a&b"});
  {
    auto res = https_client.request("GET", "/serverinfo?uniqueid=0123456789ABCDEF");
    ASSERT_NE(res, nullptr);
    EXPECT_EQ(res->status_code, "200 OK");
    const auto body = res->content.string();
    EXPECT_EQ(body.find("sdsBuildCommit"), std::string::npos);
    EXPECT_EQ(body.find("sdsBuildVersion"), std::string::npos);
  }
}
