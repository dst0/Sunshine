/**
 * @file tests/unit/sds/test_sds_metrics.cpp
 * @brief Unit tests for `sds::process_metrics_sampler_t`, Linux procfs/DRM parsers,
 *        and `op_e::metrics` authorization rules.
 */

// test includes
#include "../../tests_common.h"

// standard includes
#include <chrono>
#include <set>
#include <string>
#include <thread>
#include <vector>

// local includes
#include <src/sds/auth.h>
#include <src/sds/metrics.h>

using namespace std::literals;

TEST(SdsMetricsTest, ParsesProcStatusVmRssUnitsAndHandlesMalformed) {
  EXPECT_EQ(sds::parse_proc_status_rss_bytes("Name:\tsunshine\nVmRSS:\t  123456 kB\nThreads:\t8\n"), 123456ULL * 1024ULL);
  EXPECT_EQ(sds::parse_proc_status_rss_bytes("VmRSS: 64 MiB\n"), 64ULL * 1024ULL * 1024ULL);
  EXPECT_EQ(sds::parse_proc_status_rss_bytes("VmRSS: 2048 B\n"), 2048ULL);
  EXPECT_EQ(sds::parse_proc_status_rss_bytes("VmSize: 1000 kB\n"), std::nullopt);
  EXPECT_EQ(sds::parse_proc_status_rss_bytes("VmRSS: notanumber kB\n"), std::nullopt);
}

TEST(SdsMetricsTest, ParsesDrmFdinfoAndDeduplicatesSharedClientIds) {
  const std::string fd_a1 =
    "pos:\t0\n"
    "drm-driver:\tamdgpu\n"
    "drm-client-id:\t42\n"
    "drm-resident-vram:\t128 MiB\n"
    "drm-engine-gfx:\t1000000 ns\n"
    "drm-engine-dec:\t250000 ns\n";
  // Duplicate fd pointing to the same drm-client-id (must not double count).
  const std::string fd_a2 = fd_a1;
  // Separate client ID on another fd / driver.
  const std::string fd_b =
    "drm-driver:\ti915\n"
    "drm-client-id:\t7\n"
    "drm-memory-vram:\t2048 KiB\n"
    "drm-engine-video:\t500000 ns\n"
    "drm-engine-capacity-video:\t2\n";
  const std::string malformed =
    "drm-client-id:\t99\n"
    "drm-resident-vram:\tinvalid MiB\n"
    "drm-engine-gfx:\tNaN\n";

  const auto sample = sds::parse_linux_drm_fdinfo_entries({fd_a1, fd_a2, fd_b, malformed});
  ASSERT_TRUE(sample.vram_bytes.has_value());
  EXPECT_EQ(*sample.vram_bytes, 128ULL * 1024ULL * 1024ULL + 2048ULL * 1024ULL);
  ASSERT_TRUE(sample.engine_time_ns.has_value());
  EXPECT_EQ(*sample.engine_time_ns, 1750000ULL);
}

TEST(SdsMetricsTest, SamplerReturnsBoundedSelfMetricsAndRespectsCacheTtl) {
  sds::process_metrics_sampler_t sampler(std::chrono::milliseconds {2000});
  std::this_thread::sleep_for(60ms);

  const auto first = sampler.sample();
  ASSERT_TRUE(first.ram_bytes.has_value());
  EXPECT_GT(*first.ram_bytes, 0ULL);
  if (first.cpu_percent.has_value()) {
    EXPECT_GE(*first.cpu_percent, 0.0);
    EXPECT_LE(*first.cpu_percent, 100.0);
  }
  if (first.gpu_percent.has_value()) {
    EXPECT_GE(*first.gpu_percent, 0.0);
    EXPECT_LE(*first.gpu_percent, 100.0);
  }

  // Subsequent sample within cache TTL must return the identical cached snapshot.
  const auto cached = sampler.sample();
  EXPECT_EQ(cached.ram_bytes, first.ram_bytes);
  EXPECT_EQ(cached.cpu_percent, first.cpu_percent);
}

TEST(SdsMetricsAuthTest, EnforcesMtlsPairedActiveStreamAndRateLimitWithoutOptionalFeatures) {
  sds::rate_limiter_t metrics_rate(1.0);
  sds::client_t client;
  client.cert = "paired-cert";
  client.uuid = "uuid-1";
  client.name = "mac";
  // Explicitly clear all optional permissions & disable all optional features:
  // GET /sds/v1/metrics still requires mTLS + paired client + active stream + rate limit.
  std::set<std::string, std::less<>> streaming {"paired-cert"};

  sds::auth_context_t ctx;
  ctx.find_client = [&](std::string_view cert) -> std::optional<sds::client_t> {
    return cert == client.cert ? std::optional<sds::client_t> {client} : std::nullopt;
  };
  ctx.feature_available = [](sds::feature_e) {
    return false;
  };
  ctx.stream_active = [&](std::string_view cert) {
    return streaming.contains(cert);
  };
  ctx.metrics_rate = &metrics_rate;

  sds::request_view_t req;
  // 1. Missing TLS client cert -> 401
  EXPECT_EQ(sds::authorize(ctx, req, sds::op_e::metrics).status, 401);

  // 2. Unpaired TLS cert -> 401
  req.cert_pem = "stranger";
  EXPECT_EQ(sds::authorize(ctx, req, sds::op_e::metrics).status, 401);

  // 3. Paired cert without active stream -> 409
  req.cert_pem = "paired-cert";
  streaming.clear();
  EXPECT_EQ(sds::authorize(ctx, req, sds::op_e::metrics).status, 409);

  // 4. Valid request succeeds once (bucket rate=1.0), second immediate request hits 429 + Retry-After
  streaming.insert("paired-cert");
  req.body_size = 0;
  const auto ok_res = sds::authorize(ctx, req, sds::op_e::metrics);
  EXPECT_TRUE(ok_res.ok());
  const auto limited = sds::authorize(ctx, req, sds::op_e::metrics);
  EXPECT_EQ(limited.status, 429);
  EXPECT_TRUE(limited.retry_after.has_value());

  // 5. After resetting bucket, oversized body is rejected with 413
  metrics_rate.forget("paired-cert");
  req.body_size = sds::SMALL_BODY_MAX + 1;
  EXPECT_EQ(sds::authorize(ctx, req, sds::op_e::metrics).status, 413);
}
