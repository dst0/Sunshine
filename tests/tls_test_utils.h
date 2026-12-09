/**
 * @file tests/tls_test_utils.h
 * @brief Capability checks for tests that connect to the sds-http-rs server with an OpenSSL client.
 */
#pragma once

// test includes
#include "tests_common.h"

// lib includes
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

namespace test_utils::tls {
  /**
   * @brief Uncached probe checking whether the loaded OpenSSL supports X25519MLKEM768 without leaking probe errors.
   *
   * Uses `ERR_set_mark` / `ERR_pop_to_mark` so any error recorded by the probe on pre-3.5 OpenSSL is popped
   * without disturbing errors already present on the caller's OpenSSL error queue.
   *
   * @return True when OpenSSL accepts the `X25519MLKEM768` group name.
   */
  inline bool probe_client_x25519mlkem768() {
    ERR_set_mark();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
      ERR_pop_to_mark();
      return false;
    }
    const bool accepted = SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") == 1;
    SSL_CTX_free(ctx);
    ERR_pop_to_mark();
    return accepted;
  }

  /**
   * @brief Whether the OpenSSL in use can offer the X25519MLKEM768 hybrid key exchange.
   *
   * The sds-http-rs server accepts only X25519MLKEM768 (third-party/sds-http-rs/src/tls.rs). OpenSSL added it in
   * 3.5, so an OpenSSL client on older releases (Ubuntu 22.04 and 24.04 ship 3.0) cannot complete a handshake.
   *
   * @return True when OpenSSL accepts the group name.
   */
  inline bool client_supports_x25519mlkem768() {
    static const bool supported = probe_client_x25519mlkem768();
    return supported;
  }
}  // namespace test_utils::tls

/**
 * @brief Skip the current test when the OpenSSL client cannot negotiate the server's post-quantum key exchange.
 */
#define SDS_SKIP_WITHOUT_PQ_TLS_CLIENT() \
  if (!test_utils::tls::client_supports_x25519mlkem768()) \
  GTEST_SKIP() << OPENSSL_VERSION_TEXT " cannot offer X25519MLKEM768, the only key exchange the sds-http-rs server accepts"
