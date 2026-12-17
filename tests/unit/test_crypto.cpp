/**
 * @file tests/unit/test_crypto.cpp
 * @brief Test src/crypto.*.
 */
// test includes
#include "../certificate_test_utils.h"
#include "../tests_common.h"

// standard includes
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// lib includes
#include <openssl/evp.h>
#include <openssl/x509.h>

// local includes
#include <src/crypto.h>

TEST(CryptoTest, GeneratedCredentialsExposeSubjectAndVerifySignatures) {
  constexpr std::string_view common_name = "Sunshine Test Host";
  constexpr std::string_view payload = "payload";

  auto creds = crypto::gen_creds(common_name, 2048);
  ASSERT_FALSE(creds.x509.empty());
  ASSERT_FALSE(creds.pkey.empty());

  auto cert = crypto::x509(creds.x509);
  auto pkey = crypto::pkey(creds.pkey);
  ASSERT_NE(cert.get(), nullptr);
  ASSERT_NE(pkey.get(), nullptr);

  const auto subject = X509_get_subject_name(cert.get());
  ASSERT_NE(subject, nullptr);

  const auto common_name_index = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
  ASSERT_GE(common_name_index, 0);
  const auto common_name_entry = X509_NAME_get_entry(subject, common_name_index);
  ASSERT_NE(common_name_entry, nullptr);
  const auto common_name_data = X509_NAME_ENTRY_get_data(common_name_entry);
  ASSERT_NE(common_name_data, nullptr);

  unsigned char *common_name_utf8 = nullptr;
  const auto free_common_name = util::fail_guard([&common_name_utf8] {
    OPENSSL_free(common_name_utf8);
  });
  const auto common_name_length = ASN1_STRING_to_UTF8(&common_name_utf8, common_name_data);
  ASSERT_GE(common_name_length, 0);
  ASSERT_NE(common_name_utf8, nullptr);
  const std::string_view parsed_common_name {
    reinterpret_cast<const char *>(common_name_utf8),
    static_cast<std::size_t>(common_name_length)
  };
  ASSERT_EQ(parsed_common_name, common_name);

  ASSERT_FALSE(crypto::signature(cert).empty());

  const auto signature = crypto::sign256(pkey, payload);
  ASSERT_FALSE(signature.empty());
  ASSERT_TRUE(crypto::verify256(cert, payload, {reinterpret_cast<const char *>(signature.data()), signature.size()}));
}

TEST(CryptoTest, CertificateSignaturePreservesBinaryBytes) {
  constexpr std::uint32_t key_bits = 2048;
  const auto creds = crypto::gen_creds("Sunshine Signature Test", key_bits);
  const auto cert = crypto::x509(creds.x509);
  ASSERT_NE(cert.get(), nullptr);

  const auto der_size = i2d_X509(cert.get(), nullptr);
  ASSERT_GT(der_size, 0);
  std::vector<unsigned char> der(static_cast<std::size_t>(der_size));
  auto *write_cursor = der.data();
  ASSERT_EQ(i2d_X509(cert.get(), &write_cursor), der_size);

  // The final DER field contains the RSA signature. Include every byte value,
  // including embedded NULs, to verify that extraction preserves binary data.
  constexpr std::size_t signature_size = key_bits / 8;
  ASSERT_GT(der.size(), signature_size);
  for (std::size_t i = 0; i < signature_size; ++i) {
    der[der.size() - signature_size + i] = static_cast<unsigned char>(i);
  }

  const auto *read_cursor = der.data();
  const crypto::x509_t binary_cert {d2i_X509(nullptr, &read_cursor, der_size)};
  ASSERT_NE(binary_cert.get(), nullptr);
  const std::string_view expected_signature {
    reinterpret_cast<const char *>(der.data() + der.size() - signature_size),
    signature_size
  };
  EXPECT_EQ(crypto::signature(binary_cert), expected_signature);
}

TEST(CryptoTest, CertificateChainRequiresExactPairedIdentity) {
  const auto issuer_credentials = test_utils::certificates::generate_ca_credentials();
  const auto derived_credentials = test_utils::certificates::generate_derived_leaf(issuer_credentials);
  const auto unpaired_rsa_credentials = crypto::gen_creds("Sunshine Unpaired RSA", 2048);
  const auto paired_p384_credentials = crypto::gen_cnsa2_tls_creds("Sunshine Paired P384");
  const auto unpaired_p384_credentials = crypto::gen_cnsa2_tls_creds("Sunshine Unpaired P384");

  auto paired_certificate = crypto::x509(issuer_credentials.x509);
  auto derived_certificate = crypto::x509(derived_credentials.x509);
  auto unpaired_rsa_certificate = crypto::x509(unpaired_rsa_credentials.x509);
  auto paired_p384_certificate = crypto::x509(paired_p384_credentials.x509);
  auto unpaired_p384_certificate = crypto::x509(unpaired_p384_credentials.x509);

  crypto::cert_chain_t certificate_chain;
  certificate_chain.add(crypto::x509(issuer_credentials.x509));
  certificate_chain.add(crypto::x509(paired_p384_credentials.x509));

  EXPECT_EQ(certificate_chain.verify(paired_certificate.get()), nullptr);
  EXPECT_EQ(certificate_chain.verify(paired_p384_certificate.get()), nullptr);
  EXPECT_STREQ(certificate_chain.verify(nullptr), crypto::UNPAIRED_CERTIFICATE_ERROR);
  EXPECT_STREQ(certificate_chain.verify(derived_certificate.get()), crypto::UNPAIRED_CERTIFICATE_ERROR);
  EXPECT_STREQ(certificate_chain.verify(unpaired_rsa_certificate.get()), crypto::UNPAIRED_CERTIFICATE_ERROR);
  EXPECT_STREQ(certificate_chain.verify(unpaired_p384_certificate.get()), crypto::UNPAIRED_CERTIFICATE_ERROR);
}

TEST(CryptoTest, Cnsa2TlsCredsAndSha384SignVerify) {
  const auto creds = crypto::gen_cnsa2_tls_creds("Sunshine CNSA2 Host");
  const auto cert = crypto::x509(creds.x509);
  const auto pkey = crypto::pkey(creds.pkey);
  ASSERT_NE(cert.get(), nullptr);
  ASSERT_NE(pkey.get(), nullptr);

  const std::string_view msg = "cnsa2-ecdsa-p384-sha384-payload";
  const auto sig = crypto::sign384(pkey, msg);
  ASSERT_FALSE(sig.empty());
  const std::string_view sig_view {reinterpret_cast<const char *>(sig.data()), sig.size()};
  EXPECT_TRUE(crypto::verify384(cert, msg, sig_view));
  EXPECT_FALSE(crypto::verify384(cert, "tampered", sig_view));
}

TEST(CryptoTest, Aes256GcmRoundTripAndFailClosedKeySizes) {
  crypto::aes_t key256(32);
  for (std::size_t i = 0; i < key256.size(); ++i) {
    key256[i] = static_cast<std::uint8_t>(0xA0 + i);
  }
  crypto::aes_t iv(12, 0x07);
  crypto::cipher::gcm_t gcm {key256, false};

  const std::string_view plaintext = "secure-desktop-stream-aes256-gcm-payload";
  const std::string_view aad = "header-aad";
  std::vector<std::uint8_t> tagged(crypto::cipher::tag_size + plaintext.size());
  ASSERT_EQ(
    gcm.encrypt(plaintext, tagged.data(), tagged.data() + crypto::cipher::tag_size, &iv, aad),
    static_cast<int>(plaintext.size())
  );

  std::vector<std::uint8_t> recovered;
  ASSERT_EQ(gcm.decrypt(std::string_view {reinterpret_cast<const char *>(tagged.data()), tagged.size()}, recovered, &iv, aad), 0);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(recovered.data()), recovered.size()), plaintext);

  // Tamper tag -> must fail authentication
  tagged[0] ^= 0xFF;
  EXPECT_NE(gcm.decrypt(std::string_view {reinterpret_cast<const char *>(tagged.data()), tagged.size()}, recovered, &iv, aad), 0);

  // CBC must refuse 32-byte keys (legacy 128-bit only)
  crypto::cipher::cbc_t cbc {key256, true};
  std::vector<std::uint8_t> cbc_out(plaintext.size() + 32);
  EXPECT_LT(cbc.encrypt(plaintext, cbc_out.data(), &iv), 0);
}

namespace {
  /**
   * @brief Whether the OpenSSL in use provides ML-KEM-1024, ML-DSA-87 and SLH-DSA (OpenSSL 3.5+).
   */
  bool openssl_has_pqc() {
    bool available = true;
    for (const char *name : {"ML-KEM-1024", "ML-DSA-87", "SLH-DSA-SHA2-256f"}) {
      EVP_KEYMGMT *keymgmt = EVP_KEYMGMT_fetch(nullptr, name, nullptr);
      available = available && keymgmt != nullptr;
      EVP_KEYMGMT_free(keymgmt);
    }
    return available;
  }
}  // namespace

TEST(CryptoTest, PostQuantumPrimitivesFailClosedWithoutOpenSslSupport) {
  if (openssl_has_pqc()) {
    // Covered by HybridKemMlKem1024X25519AndHybridSigAndSlhDsa on this OpenSSL.
    EXPECT_TRUE(crypto::gen_hybrid_kem().has_value());
    return;
  }
  // OpenSSL older than 3.5 (for example Ubuntu 22.04): nothing may fall back to a weaker scheme.
  EXPECT_FALSE(crypto::gen_hybrid_kem().has_value());
  EXPECT_FALSE(crypto::gen_hybrid_sig().has_value());
  EXPECT_FALSE(crypto::gen_slh_dsa().has_value());
  EXPECT_FALSE(crypto::slh_dsa_verify(std::vector<std::uint8_t>(64, 1), "manifest", std::vector<std::uint8_t>(64, 2)));
  EXPECT_FALSE(crypto::hybrid_kem_encapsulate(std::vector<std::uint8_t>(1568, 1), std::vector<std::uint8_t>(32, 2)).has_value());
}

TEST(CryptoTest, HybridKemMlKem1024X25519AndHybridSigAndSlhDsa) {
  if (!openssl_has_pqc()) {
    // Checked by PostQuantumPrimitivesFailClosedWithoutOpenSslSupport on this OpenSSL.
    EXPECT_FALSE(crypto::gen_hybrid_kem().has_value());
    return;
  }
  const auto kem_keys = crypto::gen_hybrid_kem();
  ASSERT_TRUE(kem_keys.has_value());
  const auto encap = crypto::hybrid_kem_encapsulate(kem_keys->ml_kem_1024.public_key, kem_keys->x25519.public_key);
  ASSERT_TRUE(encap.has_value());
  EXPECT_EQ(encap->shared_secret.size(), 32u);

  const auto decap = crypto::hybrid_kem_decapsulate(*kem_keys, encap->ciphertext);
  ASSERT_TRUE(decap.has_value());
  EXPECT_EQ(*decap, encap->shared_secret);

  // Corrupted X25519 ephemeral key must change derived shared secret (ML-KEM-1024 + X25519 binding)
  auto bad_ct = encap->ciphertext;
  bad_ct.x25519_eph_pub[0] ^= 0x55;
  const auto bad_decap = crypto::hybrid_kem_decapsulate(*kem_keys, bad_ct);
  if (bad_decap.has_value()) {
    EXPECT_NE(*bad_decap, encap->shared_secret);
  }

  // Hybrid signature (ML-DSA-87 + Ed25519): both components must verify
  const auto sig_keys = crypto::gen_hybrid_sig();
  ASSERT_TRUE(sig_keys.has_value());
  const std::string_view msg = "cnsa2-pairing-manifest-v2";
  const auto sig = crypto::hybrid_sign(*sig_keys, msg);
  ASSERT_TRUE(sig.has_value());
  EXPECT_TRUE(crypto::hybrid_verify(sig_keys->ml_dsa_87.public_key, sig_keys->ed25519.public_key, msg, *sig));

  auto bad_ed = *sig;
  bad_ed.ed25519_sig[0] ^= 0x01;
  EXPECT_FALSE(crypto::hybrid_verify(sig_keys->ml_dsa_87.public_key, sig_keys->ed25519.public_key, msg, bad_ed));

  auto bad_ml = *sig;
  bad_ml.ml_dsa_sig[0] ^= 0x01;
  EXPECT_FALSE(crypto::hybrid_verify(sig_keys->ml_dsa_87.public_key, sig_keys->ed25519.public_key, msg, bad_ml));

  // SLH-DSA (FIPS 205) stateless root redundancy
  const auto slh = crypto::gen_slh_dsa();
  ASSERT_TRUE(slh.has_value());
  const auto slh_sig = crypto::slh_dsa_sign(slh->secret_key, msg);
  ASSERT_TRUE(slh_sig.has_value());
  EXPECT_TRUE(crypto::slh_dsa_verify(slh->public_key, msg, *slh_sig));
  EXPECT_FALSE(crypto::slh_dsa_verify(slh->public_key, "tampered-manifest", *slh_sig));

  // Per-channel HKDF-SHA384 key derivation (domain separation across channels)
  const auto channel_keys = crypto::derive_session_stream_keys(*decap, "salt-01");
  ASSERT_TRUE(channel_keys.has_value());
  EXPECT_EQ(channel_keys->control_key.size(), 32u);
  EXPECT_NE(channel_keys->control_key, channel_keys->video_key);
  EXPECT_NE(channel_keys->video_key, channel_keys->audio_key);
  EXPECT_NE(channel_keys->audio_key, channel_keys->mic_key);
  EXPECT_NE(channel_keys->mic_key, channel_keys->rtsp_key);
}

namespace {
  std::string bytes_from(int first, int count) {
    std::string out;
    for (int i = 0; i < count; ++i) {
      out.push_back(static_cast<char>(first + i));
    }
    return out;
  }

  std::vector<std::uint8_t> from_hex(std::string_view hex) {
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
      out.push_back(static_cast<std::uint8_t>(std::stoi(std::string {hex.substr(i, 2)}, nullptr, 16)));
    }
    return out;
  }

  std::vector<std::uint8_t> bytes_of(const crypto::aes_t &key) {
    return {key.begin(), key.end()};
  }
}  // namespace

TEST(CryptoTest, HkdfSha384MatchesReferenceAndFailsClosed) {
  // Reference values from an independent RFC 5869 HKDF implementation over HMAC-SHA384.
  const auto okm = crypto::hkdf_sha384(bytes_from(0x00, 22), bytes_from(0x00, 13), bytes_from(0xf0, 10), 42);
  EXPECT_EQ(bytes_of(okm), from_hex("3013dab1c29108038a86a8f75fc96317cdee1fed005487310c8575e9f2c1e0d07d047ab84d0e8332e13f"));

  const auto no_salt = crypto::hkdf_sha384("sds-ikm", "", "sds-info", 32);
  EXPECT_EQ(bytes_of(no_salt), from_hex("4ced1b72a825f39f787953da71ddbf4e9b726a6285f70f9a6e9823496c84c9e0"));

  EXPECT_TRUE(crypto::hkdf_sha384("sds-ikm", "salt", "info", 0).empty());

  crypto::aes_t master;
  master.assign(32, 0x42);
  const auto keys = crypto::derive_session_stream_keys(master, "salt-01");
  ASSERT_TRUE(keys.has_value());
  EXPECT_EQ(keys->rtsp_key.size(), 32u);
  EXPECT_NE(bytes_of(keys->control_key), bytes_of(keys->video_key));
  EXPECT_NE(bytes_of(keys->audio_key), bytes_of(keys->mic_key));
  crypto::aes_t short_master;
  short_master.assign(16, 0x42);
  EXPECT_FALSE(crypto::derive_session_stream_keys(short_master, "salt-01").has_value());
  EXPECT_NE(bytes_of(crypto::hkdf_sha384("sds-ikm", "salt", "info-a", 32)), bytes_of(crypto::hkdf_sha384("sds-ikm", "salt", "info-b", 32)));
}

TEST(CryptoTest, BuildGcmAadAndSealOpenRejectsTampering) {
  const auto aad = crypto::build_gcm_aad('H', 'C', 1, 0x0102030405060708ULL, 0x11223344u);
  const std::array<std::uint8_t, 22> expected {
    'S',
    'D',
    'S',
    'A',
    'A',
    'D',
    crypto::GCM_AAD_VERSION,
    'H',
    'C',
    1,
    0x01,
    0x02,
    0x03,
    0x04,
    0x05,
    0x06,
    0x07,
    0x08,
    0x11,
    0x22,
    0x33,
    0x44
  };
  EXPECT_EQ(aad, expected);

  crypto::aes_t key(32, 0x3A);
  const std::array<std::uint8_t, 12> iv {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
  const std::string_view aad_view {reinterpret_cast<const char *>(aad.data()), aad.size()};
  const auto sealed = crypto::seal_aes256_gcm(key, iv, aad_view, "cnsa2-payload");
  ASSERT_TRUE(sealed.has_value());

  const std::string_view sealed_view {reinterpret_cast<const char *>(sealed->data()), sealed->size()};
  const auto opened = crypto::open_aes256_gcm(key, iv, aad_view, sealed_view);
  ASSERT_TRUE(opened.has_value());
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(opened->data()), opened->size()), "cnsa2-payload");

  // Empty AAD rejected fail-closed
  EXPECT_FALSE(crypto::seal_aes256_gcm(key, iv, "", "abc").has_value());
  EXPECT_FALSE(crypto::open_aes256_gcm(key, iv, "", sealed_view).has_value());

  // Any flipped AAD byte fails decryption
  for (std::size_t i = 0; i < aad.size(); ++i) {
    auto bad_aad = aad;
    bad_aad[i] ^= 0x01;
    const std::string_view bad_view {reinterpret_cast<const char *>(bad_aad.data()), bad_aad.size()};
    EXPECT_FALSE(crypto::open_aes256_gcm(key, iv, bad_view, sealed_view).has_value());
  }
}

TEST(CryptoTest, ReplayWindowEnforcesSlidingAndStrictMonotonicPolicies) {
  crypto::replay_window_t win {false};
  EXPECT_FALSE(win.is_replayed(1));
  win.record(1);
  EXPECT_TRUE(win.is_replayed(1));

  EXPECT_FALSE(win.is_replayed(550));
  win.record(550);
  // 550 - 40 = 510 < 512 -> accepted once, then rejected
  EXPECT_FALSE(win.is_replayed(40));
  win.record(40);
  EXPECT_TRUE(win.is_replayed(40));
  // 550 - 38 = 512 >= 512 -> stale
  EXPECT_TRUE(win.is_replayed(38));

  // Non-wrapping check: seq=1 after 0xFFFFFFFC must be rejected
  crypto::replay_window_t wrap_win {false};
  wrap_win.record(0xFFFFFFFCu);
  EXPECT_TRUE(wrap_win.is_replayed(1));

  // Strict monotonic mode (RTSP)
  crypto::replay_window_t mono {true};
  EXPECT_FALSE(mono.is_replayed(1));
  mono.record(1);
  EXPECT_TRUE(mono.is_replayed(1));
  EXPECT_FALSE(mono.is_replayed(3));
  mono.record(3);
  EXPECT_TRUE(mono.is_replayed(2));
  EXPECT_TRUE(mono.is_replayed(3));
  EXPECT_FALSE(mono.is_replayed(4));
}

TEST(CryptoTest, Cnsa2CertPolicyAndPairV2KdfBindPinAndTranscript) {
  const auto p384 = crypto::gen_cnsa2_tls_creds("p384-test");
  const auto rsa2048 = crypto::gen_creds("rsa2048-test", 2048);
  EXPECT_TRUE(crypto::is_cnsa2_compliant_cert(crypto::x509(p384.x509)));
  EXPECT_FALSE(crypto::is_cnsa2_compliant_cert(crypto::x509(rsa2048.x509)));

  const std::array<std::uint8_t, 32> salt {1};
  const std::array<std::uint8_t, 32> cnonce {2};
  const std::array<std::uint8_t, 32> snonce {3};
  const auto cfp = crypto::cert_sha384(crypto::x509(p384.x509));
  const auto sfp = crypto::cert_sha384(crypto::x509(p384.x509));
  ASSERT_TRUE(cfp && sfp);

  const auto h1 = crypto::compute_pair_v2_transcript_hash(salt, cnonce, snonce, *cfp, *sfp, "uid-1");
  const auto h2 = crypto::compute_pair_v2_transcript_hash(salt, cnonce, snonce, *cfp, *sfp, "uid-2");
  EXPECT_NE(h1, h2);

  const auto k1 = crypto::derive_pair_v2_keys("1234", h1);
  const auto k2 = crypto::derive_pair_v2_keys("1235", h1);
  const auto k3 = crypto::derive_pair_v2_keys("1234", h2);
  ASSERT_TRUE(k1 && k2 && k3);
  EXPECT_NE(k1->k_s2c, k1->k_c2s);
  EXPECT_NE(k1->k_s2c, k2->k_s2c);
  EXPECT_NE(k1->k_c2s, k3->k_c2s);
}
