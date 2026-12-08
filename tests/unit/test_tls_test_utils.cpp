/**
 * @file tests/unit/test_tls_test_utils.cpp
 * @brief Guard the OpenSSL capability probe that decides whether TLS end-to-end tests run.
 */
// test includes
#include "../tests_common.h"
#include "../tls_test_utils.h"

TEST(TlsTestUtilsTest, PostQuantumGroupProbeMatchesTheOpenSslVersion) {
  // OpenSSL 3.5 added X25519MLKEM768. A probe that wrongly returned false would skip every TLS end-to-end test
  // even on a current OpenSSL, so it must agree with the library version that is actually loaded.
  EXPECT_EQ(test_utils::tls::client_supports_x25519mlkem768(), OpenSSL_version_num() >= 0x30500000UL);
}

TEST(TlsTestUtilsTest, PostQuantumGroupProbeLeavesNoOpenSslErrors) {
  ERR_clear_error();
  static_cast<void>(test_utils::tls::client_supports_x25519mlkem768());
  EXPECT_EQ(ERR_peek_error(), 0UL);
}
