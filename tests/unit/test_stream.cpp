/**
 * @file tests/unit/test_stream.cpp
 * @brief Test src/stream.*
 */

// local includes
#include <src/compat/moonlight.h>

// test includes
#include "../tests_common.h"

// standard includes
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// lib includes
extern "C" {
#include <moonlight-common-c/src/Limelight.h>
}
#include <rs.h>

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/network.h>
#include <src/utility.h>

namespace stream {
  std::vector<uint8_t> concat_and_insert(uint64_t insert_size, uint64_t slice_size, const std::string_view &data1, const std::string_view &data2);
  bool test_control_seal_and_unseal_aad(
    const crypto::aes_t &key,
    bool use_v2_iv,
    bool use_gcm_aad,
    std::uint32_t seq,
    std::uint16_t type,
    std::string_view payload,
    crypto::replay_window_t &rx_window,
    bool corrupt_aad_before_decrypt,
    std::uint16_t &out_type,
    std::vector<std::uint8_t> &out_plain
  );
  bool test_jumbo_control_seal_and_unseal_aad(
    const crypto::aes_t &key,
    bool use_v2_iv,
    bool use_gcm_aad,
    std::uint32_t seq,
    std::uint16_t type,
    std::string_view payload,
    crypto::replay_window_t &rx_window,
    bool corrupt_aad_before_decrypt,
    std::uint16_t &out_type,
    std::vector<std::uint8_t> &out_plain
  );
  bool test_encode_control_accepts_plaintext_without_proto13(bool require_cnsa2, std::uint32_t encryption_flags, int control_protocol_type);
  bool test_control_server_accepts_plaintext_when_required(bool require_cnsa2, std::uint32_t encryption_flags, int control_protocol_type, std::uint16_t packet_type);
  std::optional<std::pair<std::uint16_t, std::string_view>> parse_control_packet(const ENetPacket &packet);
  bool test_receive_ping_endpoints(bool session_id_pings);
  std::optional<std::pair<std::uint32_t, std::uint32_t>> test_accepted_peer_timeout();

  namespace fec {
    /**
     * @brief Return the production video FEC data-shard limit.
     *
     * @param percentage Recovery-shard percentage between 0 and 100.
     * @return Maximum data shards in one 8-bit Reed-Solomon block.
     */
    int max_data_shards(int percentage);
  }  // namespace fec
}  // namespace stream

/**
 * @brief Preserve the 8-bit shard limits for disabled, default, and maximum FEC.
 */
TEST(StreamFecTests, PreservesVideoShardLimits) {
  EXPECT_EQ(stream::fec::max_data_shards(0), 255);
  EXPECT_EQ(stream::fec::max_data_shards(20), 212);
  EXPECT_EQ(stream::fec::max_data_shards(100), 127);
}

/**
 * @brief Every supported FEC percentage fills the encoder without exceeding its shard limit.
 */
TEST(StreamFecTests, FitsDataAndRoundedParityWithinEncoderLimit) {
  for (int percentage = 1; percentage <= 100; ++percentage) {
    SCOPED_TRACE(percentage);
    const auto data_shards = stream::fec::max_data_shards(percentage);
    const auto parity_shards = (data_shards * percentage + 99) / 100;
    auto encoder = reed_solomon_new(data_shards, parity_shards);
    ASSERT_NE(encoder, nullptr);
    reed_solomon_release(encoder);

    const auto next_data_shards = data_shards + 1;
    const auto next_parity_shards = (next_data_shards * percentage + 99) / 100;
    EXPECT_GT(next_data_shards + next_parity_shards, RS8_DATA_SHARDS_MAX);
  }
}

TEST(StreamPingTests, KeepsLegacyAudioAndVideoSenderEndpointsSeparate) {
  for (int attempt = 0; attempt < 20; ++attempt) {
    ASSERT_TRUE(stream::test_receive_ping_endpoints(false)) << "Attempt " << attempt;
  }
}

TEST(StreamPingTests, KeepsSessionIdAudioAndVideoSenderEndpointsSeparate) {
  for (int attempt = 0; attempt < 20; ++attempt) {
    ASSERT_TRUE(stream::test_receive_ping_endpoints(true)) << "Attempt " << attempt;
  }
}

/**
 * @brief The accepted control peer's ENet retry window is extended to ping_timeout but never shortened below
 * ENet's default minimum and maximum.
 */
TEST(StreamControlTests, ConfiguresPeerTimeoutOnConnect) {
  using namespace std::chrono_literals;
  const auto original = config::stream.ping_timeout;
  auto restore = util::fail_guard([original] {
    config::stream.ping_timeout = original;
  });

  struct expected_t {
    std::chrono::milliseconds ping_timeout;
    std::uint32_t minimum;
    std::uint32_t maximum;
  };

  for (const auto &[ping_timeout, minimum, maximum] : {
         expected_t {1000ms, 5000, 30000},
         expected_t {10000ms, 10000, 30000},
         expected_t {45000ms, 45000, 45000},
       }) {
    SCOPED_TRACE(ping_timeout.count());
    config::stream.ping_timeout = ping_timeout;
    const auto timeout = stream::test_accepted_peer_timeout();
    config::stream.ping_timeout = original;
    ASSERT_TRUE(timeout.has_value());
    EXPECT_EQ(timeout->first, minimum);
    EXPECT_EQ(timeout->second, maximum);
  }
}

TEST(ConcatAndInsertTests, ConcatNoInsertionTest) {
  std::array<char, 2> b1 = {'a', 'b'};
  std::array<char, 3> b2 = {'c', 'd', 'e'};
  auto res = stream::concat_and_insert(0, 2, std::string_view {b1.data(), b1.size()}, std::string_view {b2.data(), b2.size()});
  auto expected = std::vector<uint8_t> {'a', 'b', 'c', 'd', 'e'};
  ASSERT_EQ(res, expected);
}

TEST(ConcatAndInsertTests, ConcatLargeStrideTest) {
  std::array<char, 2> b1 = {'a', 'b'};
  std::array<char, 3> b2 = {'c', 'd', 'e'};
  auto res = stream::concat_and_insert(1, b1.size() + b2.size() + 1, std::string_view {b1.data(), b1.size()}, std::string_view {b2.data(), b2.size()});
  auto expected = std::vector<uint8_t> {0, 'a', 'b', 'c', 'd', 'e'};
  ASSERT_EQ(res, expected);
}

TEST(ConcatAndInsertTests, ConcatSmallStrideTest) {
  std::array<char, 2> b1 = {'a', 'b'};
  std::array<char, 3> b2 = {'c', 'd', 'e'};
  auto res = stream::concat_and_insert(1, 1, std::string_view {b1.data(), b1.size()}, std::string_view {b2.data(), b2.size()});
  auto expected = std::vector<uint8_t> {0, 'a', 0, 'b', 0, 'c', 0, 'd', 0, 'e'};
  ASSERT_EQ(res, expected);
}

TEST(ControlPacketTests, RejectsZeroLengthPacket) {
  net::packet_t packet {enet_packet_create(nullptr, 0, 0)};

  ASSERT_NE(packet, nullptr);
  EXPECT_EQ(packet->data, nullptr);
  EXPECT_EQ(stream::parse_control_packet(*packet), std::nullopt);
}

TEST(ControlPacketTests, RejectsOneBytePacket) {
  const std::uint8_t data {0x06};
  net::packet_t packet {enet_packet_create(&data, sizeof(data), 0)};

  ASSERT_NE(packet, nullptr);
  EXPECT_EQ(stream::parse_control_packet(*packet), std::nullopt);
}

TEST(ControlPacketTests, AcceptsTypeWithoutPayload) {
  const std::array<std::uint8_t, 2> data {0x06, 0x02};
  net::packet_t packet {enet_packet_create(data.data(), data.size(), 0)};

  ASSERT_NE(packet, nullptr);
  auto message = stream::parse_control_packet(*packet);
  ASSERT_TRUE(message);
  EXPECT_EQ(message->first, 0x0206);
  EXPECT_TRUE(message->second.empty());
}

TEST(ControlPacketTests, AcceptsTypeAndPayload) {
  const std::array<std::uint8_t, 5> data {0x06, 0x02, 'a', 'b', 'c'};
  net::packet_t packet {enet_packet_create(data.data(), data.size(), 0)};

  ASSERT_NE(packet, nullptr);
  auto message = stream::parse_control_packet(*packet);
  ASSERT_TRUE(message);
  EXPECT_EQ(message->first, 0x0206);
  EXPECT_EQ(message->second, "abc");
}

TEST(ControlSecurityTests, EnforcesAadAnd512WindowAntiReplay) {
  crypto::aes_t key(32, 0x7E);
  crypto::replay_window_t rx_window {false};
  std::uint16_t out_type = 0;
  std::vector<std::uint8_t> out_plain;

  // 1. AAD tamper fails before recording sequence number
  EXPECT_FALSE(stream::test_control_seal_and_unseal_aad(key, true, true, 1, 0x0206, "input", rx_window, true, out_type, out_plain));
  EXPECT_FALSE(rx_window.is_replayed(1));

  // 2. Valid AAD unseals seq=1 and blocks replay
  EXPECT_TRUE(stream::test_control_seal_and_unseal_aad(key, true, true, 1, 0x0206, "input", rx_window, false, out_type, out_plain));
  EXPECT_EQ(out_type, 0x0206);
  EXPECT_FALSE(stream::test_control_seal_and_unseal_aad(key, true, true, 1, 0x0206, "input", rx_window, false, out_type, out_plain));

  // 3. Advance window to 550; seq=40 passes once and then fails; seq=38 stale
  EXPECT_TRUE(stream::test_control_seal_and_unseal_aad(key, true, true, 550, 0x0206, "hi", rx_window, false, out_type, out_plain));
  EXPECT_TRUE(stream::test_control_seal_and_unseal_aad(key, true, true, 40, 0x0206, "ooo", rx_window, false, out_type, out_plain));
  EXPECT_FALSE(stream::test_control_seal_and_unseal_aad(key, true, true, 40, 0x0206, "ooo", rx_window, false, out_type, out_plain));
  EXPECT_FALSE(stream::test_control_seal_and_unseal_aad(key, true, true, 38, 0x0206, "old", rx_window, false, out_type, out_plain));
}

TEST(ControlSecurityTests, JumboControlEnforcesAadAnd512WindowAntiReplay) {
  crypto::aes_t key(32, 0x5A);
  crypto::replay_window_t rx_window {false};
  std::uint16_t out_type = 0;
  std::vector<std::uint8_t> out_plain;
  const std::string large_payload(70000, 'J');

  // 1. AAD tamper fails before advancing replay window
  EXPECT_FALSE(stream::test_jumbo_control_seal_and_unseal_aad(key, true, true, 1, 0x0207, large_payload, rx_window, true, out_type, out_plain));
  EXPECT_FALSE(rx_window.is_replayed(1));

  // 2. Valid 70 KiB jumbo encrypted control frame unseals cleanly and blocks replay
  EXPECT_TRUE(stream::test_jumbo_control_seal_and_unseal_aad(key, true, true, 1, 0x0207, large_payload, rx_window, false, out_type, out_plain));
  EXPECT_EQ(out_type, 0x0207);
  EXPECT_EQ(out_plain.size(), large_payload.size());
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(out_plain.data()), out_plain.size()), large_payload);
  EXPECT_FALSE(stream::test_jumbo_control_seal_and_unseal_aad(key, true, true, 1, 0x0207, large_payload, rx_window, false, out_type, out_plain));

  // 3. Out-of-order window checks work identically for jumbo frames
  EXPECT_TRUE(stream::test_jumbo_control_seal_and_unseal_aad(key, true, true, 550, 0x0207, large_payload, rx_window, false, out_type, out_plain));
  EXPECT_TRUE(stream::test_jumbo_control_seal_and_unseal_aad(key, true, true, 40, 0x0207, "jumbo-ooo", rx_window, false, out_type, out_plain));
  EXPECT_FALSE(stream::test_jumbo_control_seal_and_unseal_aad(key, true, true, 40, 0x0207, "jumbo-ooo", rx_window, false, out_type, out_plain));
  EXPECT_FALSE(stream::test_jumbo_control_seal_and_unseal_aad(key, true, true, 38, 0x0207, "jumbo-old", rx_window, false, out_type, out_plain));
}

TEST(ControlSecurityTests, FailClosedPlaintextControlEnforcedWhenRequired) {
  // require_cnsa2=true always rejects plaintext control even if SS_ENC_CONTROL_V2 is omitted
  EXPECT_FALSE(stream::test_encode_control_accepts_plaintext_without_proto13(true, 0, 1));
  EXPECT_FALSE(stream::test_control_server_accepts_plaintext_when_required(true, 0, 1, 0x0206));
  EXPECT_FALSE(stream::test_control_server_accepts_plaintext_when_required(true, SS_ENC_CONTROL_V2, 13, 0x0206));

  // require_cnsa2=false + SS_ENC_CONTROL_V2 still refuses plaintext control
  EXPECT_FALSE(stream::test_encode_control_accepts_plaintext_without_proto13(false, SS_ENC_CONTROL_V2, 1));
  EXPECT_FALSE(stream::test_control_server_accepts_plaintext_when_required(false, SS_ENC_CONTROL_V2, 13, 0x0206));

  // Explicit legacy non-encrypted mode (require_cnsa2=false AND SS_ENC_CONTROL_V2=0 AND proto!=13) allows plaintext
  EXPECT_TRUE(stream::test_encode_control_accepts_plaintext_without_proto13(false, 0, 1));
  EXPECT_TRUE(stream::test_control_server_accepts_plaintext_when_required(false, 0, 1, 0x0206));
}
