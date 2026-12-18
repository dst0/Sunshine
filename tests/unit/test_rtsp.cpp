/**
 * @file tests/unit/test_rtsp.cpp
 * @brief Verify RTSP response handlers through their common dispatcher signature.
 */

// local includes
// Include before test helpers so transitive atomic includes cannot hide C++ templates inside C linkage.
#include <src/compat/moonlight.h>

// test includes
#include "../tests_common.h"

// standard includes
#include <array>
#include <string>
#include <utility>
#include <vector>

// lib includes
#include <boost/asio.hpp>
extern "C" {
#include <moonlight-common-c/src/Limelight.h>
#include <moonlight-common-c/src/Rtsp.h>
}

// local includes
#include <src/audio.h>
#include <src/config.h>
#include <src/rtsp.h>

/**
 * @brief The Moonlight compatibility header can be included first before using the C RTSP parser.
 */
TEST(RtspHeaderTest, MoonlightCompatibilityHeaderCanPrecedeRtspParser) {
  char request[] = "OPTIONS rtsp://localhost RTSP/1.0\r\nCSeq: 42\r\n\r\n";
  RTSP_MESSAGE message {};
  ASSERT_EQ(parseRtspMessage(&message, request, sizeof(request) - 1), RTSP_ERROR_SUCCESS);
  const auto cleanup = util::fail_guard([&message]() {
    freeMessage(&message);
  });

  EXPECT_EQ(message.type, TYPE_REQUEST);
  EXPECT_EQ(message.sequenceNumber, 42);
  EXPECT_STREQ(message.message.request.command, "OPTIONS");
}

/**
 * @brief Const RTSP wire headers decode network-order lengths independently of encryption flags.
 */
TEST(RtspHeaderTest, ConstAccessorsPreserveTheSerializedHeader) {
  using rtsp_stream::encrypted_rtsp_header_t;
  for (const auto length : {0U, 1U, 0x7fffffffU}) {
    for (const bool encrypted : {false, true}) {
      const auto flags = encrypted ? encrypted_rtsp_header_t::ENCRYPTED_MESSAGE_TYPE_BIT : 0U;
      const encrypted_rtsp_header_t header {util::endian::big(length | flags), 0, {}};
      EXPECT_EQ(header.payload_length(), length);
      EXPECT_EQ(header.is_encrypted(), encrypted);
      EXPECT_EQ(header.typeAndLength, util::endian::big(length | flags));
    }
  }
}

namespace rtsp_stream {
  class rtsp_server_t;

  /**
   * @brief Release a parsed RTSP message and its allocation.
   * @param message Message to release.
   */
  void free_msg(PRTSP_MESSAGE message);

  /**
   * @brief Owning RTSP message type used by the dispatcher.
   */
  using msg_t = util::safe_ptr<RTSP_MESSAGE, &free_msg>;

  /**
   * @brief Respond to OPTIONS through the common dispatcher signature.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param req Request to handle.
   */
  void cmd_option(rtsp_server_t *, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);

  /**
   * @brief Respond to DESCRIBE through the common dispatcher signature.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param req Request to handle.
   */
  void cmd_describe(rtsp_server_t *, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);

  /**
   * @brief Respond to PLAY through the common dispatcher signature.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param req Request to handle.
   */
  void cmd_play(rtsp_server_t *, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);
  void cmd_announce(rtsp_server_t *, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);
}  // namespace rtsp_stream

/**
 * @brief All three handlers respond with the request's sequence even without a server instance.
 */
TEST(RtspResponseTest, CommonDispatcherPreservesResponsesWithoutServerContext) {
  using boost::asio::ip::tcp;
  const std::array handlers {
    &rtsp_stream::cmd_option,
    &rtsp_stream::cmd_describe,
    &rtsp_stream::cmd_play,
  };

  for (const auto handler : handlers) {
    boost::asio::io_context io;
    tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
    tcp::socket client {io};
    client.connect(acceptor.local_endpoint());
    auto server_socket = acceptor.accept();

    rtsp_stream::launch_session_t session {};
    rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
    request->sequenceNumber = 42;
    handler(nullptr, server_socket, session, std::move(request));
    server_socket.shutdown(tcp::socket::shutdown_send);

    std::string response;
    boost::system::error_code read_error;
    boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
    ASSERT_EQ(read_error, boost::asio::error::eof);
    EXPECT_TRUE(response.starts_with("RTSP/1.0 200 OK\r\n"));
    EXPECT_NE(response.find("CSeq: 42\r\n"), std::string::npos);

    if (handler == &rtsp_stream::cmd_describe) {
      constexpr std::string_view feature_attribute = "a=x-ss-general.featureFlags:";
      const auto feature_offset = response.find(feature_attribute);
      ASSERT_NE(feature_offset, std::string::npos);
      const auto features = std::stoul(response.substr(feature_offset + feature_attribute.size()));
      EXPECT_NE(features & platf::platform_caps::controller_model, 0U);
      EXPECT_NE(response.find("a=x-ss-general.encryptionSupported:"), std::string::npos);
      EXPECT_NE(response.find("a=fmtp:97 surround-params="), std::string::npos);
    } else {
      EXPECT_TRUE(response.ends_with("\r\n\r\n"));
    }
  }
}

/**
 * @brief Surround mappings compensate for the client swap over the channels of each layout, so every
 * speaker lands on its own position once the client applies its rotation.
 */
TEST(RtspDescribeTest, SurroundParamsCompensateClientRotationForEveryStreamConfig) {
  using boost::asio::ip::tcp;

  boost::asio::io_context io;
  tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
  tcp::socket client {io};
  client.connect(acceptor.local_endpoint());
  auto server_socket = acceptor.accept();

  rtsp_stream::launch_session_t session {};
  rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
  rtsp_stream::cmd_describe(nullptr, server_socket, session, std::move(request));
  server_socket.shutdown(tcp::socket::shutdown_send);

  std::string response;
  boost::system::error_code read_error;
  boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
  ASSERT_EQ(read_error, boost::asio::error::eof);

  const std::string params_prefix = "a=fmtp:97 surround-params=";
  std::vector<std::string> advertised;
  for (auto start = response.find(params_prefix); start != std::string::npos;
       start = response.find(params_prefix, start + params_prefix.size())) {
    const auto end = response.find('\n', start);
    advertised.push_back(response.substr(start + params_prefix.size(), end - start - params_prefix.size()));
  }

  // moonlight-common-c moves the last speaker of a surround layout to index 3 and shifts the rest up,
  // so the compensation must cover the channels of the layout being advertised rather than a fixed range.
  const std::vector<std::pair<int, std::string>> expected {
    {audio::STEREO, "21101"},
    {audio::HIGH_STEREO, "21101"},
    {audio::SURROUND51, "642012453"},
    {audio::HIGH_SURROUND51, "660012345"},
    {audio::SURROUND71, "85301245673"},
    {audio::HIGH_SURROUND71, "88001234567"},
  };

  ASSERT_EQ(advertised.size(), expected.size());
  for (std::size_t x = 0; x < expected.size(); ++x) {
    EXPECT_EQ(advertised[x], expected[x].second) << "stream config " << expected[x].first;
  }
}

TEST(RtspSecurityTest, DescribeAdvertisesAndRequestsGcmAadWhenEnabled) {
  using boost::asio::ip::tcp;
  const bool prev_cnsa2 = config::nvhttp.require_cnsa2;
  const auto restore = util::fail_guard([&]() {
    config::nvhttp.require_cnsa2 = prev_cnsa2;
  });
  config::nvhttp.require_cnsa2 = true;

  boost::asio::io_context io;
  tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
  tcp::socket client {io};
  client.connect(acceptor.local_endpoint());
  auto server_socket = acceptor.accept();

  rtsp_stream::launch_session_t session {};
  session.rtsp_gcm_aad = true;
  session.gcm_key.assign(32, 0x42);

  rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
  request->sequenceNumber = 2;
  rtsp_stream::cmd_describe(nullptr, server_socket, session, std::move(request));
  server_socket.shutdown(tcp::socket::shutdown_send);

  boost::asio::streambuf buf;
  boost::system::error_code ec;
  boost::asio::read(client, buf, ec);
  const std::string resp {
    boost::asio::buffers_begin(buf.data()),
    boost::asio::buffers_end(buf.data())
  };

  auto extract_val = [&](std::string_view prefix) -> std::uint32_t {
    const auto pos = resp.find(prefix);
    if (pos == std::string::npos) {
      return 0;
    }
    const auto start = pos + prefix.size();
    const auto end = resp.find_first_of("\r\n", start);
    return static_cast<std::uint32_t>(std::stoul(resp.substr(start, end - start)));
  };

  const std::uint32_t supported = extract_val("a=x-ss-general.encryptionSupported:");
  const std::uint32_t requested = extract_val("a=x-ss-general.encryptionRequested:");
  EXPECT_NE(supported & SS_ENC_GCM_AAD, 0u);
  EXPECT_NE(requested & SS_ENC_GCM_AAD, 0u);
  EXPECT_NE(requested & SS_ENC_AES_256_GCM, 0u);
}

TEST(RtspSecurityTest, EncryptedRtspRejectsReplayAndAadTamper) {
  crypto::aes_t key(32, 0x24);
  rtsp_stream::launch_session_t session {};
  session.gcm_key = key;
  session.rtsp_gcm_aad = true;
  session.rtsp_cipher = crypto::cipher::gcm_t {key, false};

  // Host seals outgoing frame and detects sequence counter wrap guard
  const auto sealed_host = rtsp_stream::test_support::seal_rtsp_frame_for_test(session, "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
  ASSERT_TRUE(sealed_host.has_value());
  EXPECT_EQ(session.rtsp_iv_counter, 1u);

  session.rtsp_iv_counter = std::numeric_limits<std::uint32_t>::max();
  EXPECT_FALSE(rtsp_stream::test_support::seal_rtsp_frame_for_test(session, "wrap").has_value());

  // Build valid client-originated (C,R) encrypted frame with 22-byte AAD
  auto make_client_frame = [&](std::uint32_t seq, std::string_view pt) {
    crypto::cipher::gcm_t cli_gcm {key, false};
    crypto::aes_t iv(12, 0);
    std::copy_n(reinterpret_cast<const std::uint8_t *>(&seq), sizeof(seq), iv.begin());
    iv[10] = 'C';
    iv[11] = 'R';
    const std::uint32_t wire_tl = rtsp_stream::encrypted_rtsp_header_t::ENCRYPTED_MESSAGE_TYPE_BIT + static_cast<std::uint32_t>(pt.size());
    const auto aad = crypto::build_gcm_aad('C', 'R', 0, seq, wire_tl);
    const std::string_view aad_view {reinterpret_cast<const char *>(aad.data()), aad.size()};
    std::vector<std::uint8_t> ct(pt.size());
    std::array<std::uint8_t, 16> tag {};
    EXPECT_EQ(cli_gcm.encrypt(pt, tag.data(), ct.data(), &iv, aad_view), static_cast<int>(pt.size()));
    return std::tuple {util::endian::big(wire_tl), util::endian::big(seq), tag, std::string(reinterpret_cast<const char *>(ct.data()), ct.size())};
  };

  auto [tl1, seq1, tag1, ct1] = make_client_frame(1, "OPTIONS rtsp://127.0.0.1 RTSP/1.0\r\nCSeq: 1\r\n\r\n");
  std::vector<std::uint8_t> out;

  // 1. Tampered ciphertext / wrong AAD fails and does NOT advance RX replay window
  std::string bad_ct1 = ct1;
  bad_ct1[0] ^= 0x01;
  EXPECT_FALSE(rtsp_stream::test_support::handle_encrypted_rtsp_frame_for_test(session, tl1, seq1, tag1, bad_ct1, out));

  // 2. Valid seq=1 decrypts cleanly, then replay of seq=1 fails
  EXPECT_TRUE(rtsp_stream::test_support::handle_encrypted_rtsp_frame_for_test(session, tl1, seq1, tag1, ct1, out));
  EXPECT_FALSE(rtsp_stream::test_support::handle_encrypted_rtsp_frame_for_test(session, tl1, seq1, tag1, ct1, out));

  // 3. Advancing to seq=3 then sending older seq=2 fails strict monotonic check
  auto [tl3, seq3, tag3, ct3] = make_client_frame(3, "DESCRIBE rtsp://127.0.0.1 RTSP/1.0\r\nCSeq: 3\r\n\r\n");
  auto [tl2, seq2, tag2, ct2] = make_client_frame(2, "DESCRIBE rtsp://127.0.0.1 RTSP/1.0\r\nCSeq: 2\r\n\r\n");
  EXPECT_TRUE(rtsp_stream::test_support::handle_encrypted_rtsp_frame_for_test(session, tl3, seq3, tag3, ct3, out));
  EXPECT_FALSE(rtsp_stream::test_support::handle_encrypted_rtsp_frame_for_test(session, tl2, seq2, tag2, ct2, out));

  // 4. AAD mismatch (session.rtsp_gcm_aad=false against AAD-sealed frame) fails
  auto [tl4, seq4, tag4, ct4] = make_client_frame(4, "PLAY rtsp://127.0.0.1 RTSP/1.0\r\nCSeq: 4\r\n\r\n");
  session.rtsp_gcm_aad = false;
  EXPECT_FALSE(rtsp_stream::test_support::handle_encrypted_rtsp_frame_for_test(session, tl4, seq4, tag4, ct4, out));
}

TEST(RtspResponseTest, CmdAnnounceRejectsNonEncryptedControlProtocolWhenRequired) {
  using boost::asio::ip::tcp;
  const bool prev_cnsa2 = config::nvhttp.require_cnsa2;
  const auto restore = util::fail_guard([&]() {
    config::nvhttp.require_cnsa2 = prev_cnsa2;
  });

  auto run_announce = [&](bool require_cnsa2, int encryption_flags) {
    config::nvhttp.require_cnsa2 = require_cnsa2;
    boost::asio::io_context io;
    tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
    tcp::socket client {io};
    client.connect(acceptor.local_endpoint());
    auto server_socket = acceptor.accept();

    rtsp_stream::launch_session_t session {};
    const std::string sdp = std::format(
      "a=x-nv-audio.surround.numChannels:2\r\n"
      "a=x-nv-audio.surround.channelMask:3\r\n"
      "a=x-nv-audio.surround.AudioQuality:1\r\n"
      "a=x-nv-general.useReliableUdp:1\r\n"
      "a=x-nv-video[0].packetSize:1024\r\n"
      "a=x-nv-general.featureFlags:135\r\n"
      "a=x-nv-aqos.qosTrafficType:4\r\n"
      "a=x-nv-vqos[0].qosTrafficType:5\r\n"
      "a=x-ss-general.encryptionEnabled:{}\r\n"
      "a=x-nv-video[0].clientViewportHt:1080\r\n"
      "a=x-nv-video[0].clientViewportWd:1920\r\n"
      "a=x-nv-video[0].maxFPS:60\r\n"
      "a=x-nv-vqos[0].bw.maximumBitrateKbps:20000\r\n"
      "a=x-nv-video[0].videoEncoderSlicesPerFrame:1\r\n"
      "a=x-nv-video[0].maxNumReferenceFrames:1\r\n",
      encryption_flags
    );
    std::string raw = std::format(
      "ANNOUNCE rtsp://127.0.0.1:48010 RTSP/1.0\r\nCSeq: 7\r\nContent-length: {}\r\n\r\n{}",
      sdp.size(),
      sdp
    );
    rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
    EXPECT_EQ(parseRtspMessage(request.get(), raw.data(), static_cast<int>(raw.size())), RTSP_ERROR_SUCCESS);
    rtsp_stream::cmd_announce(nullptr, server_socket, session, std::move(request));
    server_socket.shutdown(tcp::socket::shutdown_send);

    std::string response;
    boost::system::error_code read_error;
    boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
    EXPECT_EQ(read_error, boost::asio::error::eof);
    return response;
  };

  EXPECT_TRUE(run_announce(true, 0).starts_with("RTSP/1.0 403 Forbidden\r\n"));
  EXPECT_TRUE(run_announce(false, SS_ENC_CONTROL_V2).starts_with("RTSP/1.0 403 Forbidden\r\n"));
}
