/**
 * @file tests/tls_test_utils.h
 * @brief Capability checks for tests that connect to the sds-http-rs server with an OpenSSL client.
 */
#pragma once

// lib includes
#include <gtest/gtest.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

namespace test_utils::tls {
  /**
   * @brief Whether the OpenSSL in use can offer the X25519MLKEM768 hybrid key exchange.
   *
   * The sds-http-rs server accepts only X25519MLKEM768 (third-party/sds-http-rs/src/tls.rs). OpenSSL added it in
   * 3.5, so an OpenSSL client on older releases (Ubuntu 22.04 and 24.04 ship 3.0) cannot complete a handshake.
   *
   * @return True when OpenSSL accepts the group name.
   */
  inline bool client_supports_x25519mlkem768() {
    static const bool supported = []() {
      SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
      if (!ctx) {
        ERR_clear_error();
        return false;
      }
      const bool accepted = SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") == 1;
      SSL_CTX_free(ctx);
      ERR_clear_error();
      return accepted;
    }();
    return supported;
  }
}  // namespace test_utils::tls

/**
 * @brief Skip the current test when the OpenSSL client cannot negotiate the server's post-quantum key exchange.
 */
#define SDS_SKIP_WITHOUT_PQ_TLS_CLIENT() \
  if (!test_utils::tls::client_supports_x25519mlkem768()) \
  GTEST_SKIP() << OPENSSL_VERSION_TEXT " cannot offer X25519MLKEM768, the only key exchange the sds-http-rs server accepts"
