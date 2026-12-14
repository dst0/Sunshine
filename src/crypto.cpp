/**
 * @file src/crypto.cpp
 * @brief Definitions for cryptography functions.
 */
// lib includes
#include <openssl/pem.h>
#include <openssl/rsa.h>

// local includes
#include "crypto.h"

namespace crypto {
  /**
   * @brief OpenSSL ASN.1 string pointer with automatic release.
   */
  using asn1_string_t = util::safe_ptr<ASN1_STRING, &ASN1_STRING_free>;
  /**
   * @brief OpenSSL X.509 subject/issuer name pointer with automatic release.
   */
  using x509_name_t = util::safe_ptr<X509_NAME, &X509_NAME_free>;
  constexpr char UNPAIRED_CERTIFICATE_ERROR[] = "Client certificate identity is not paired";  ///< Error returned when no exact stored certificate matches.

  cert_chain_t::cert_chain_t() = default;

  void cert_chain_t::add(x509_t &&cert) {
    x509_store_t x509_store {X509_STORE_new()};

    X509_STORE_add_cert(x509_store.get(), cert.get());
    _certs.emplace_back(std::make_pair(std::move(cert), std::move(x509_store)));
  }

  void cert_chain_t::clear() {
    _certs.clear();
  }

  static int openssl_verify_cb(int ok, X509_STORE_CTX *ctx) {
    int err_code = X509_STORE_CTX_get_error(ctx);

    switch (err_code) {
      // Expired or not-yet-valid certificates are fine. Sometimes Moonlight is running on embedded devices
      // that don't have accurate clocks (or haven't yet synchronized by the time Moonlight first runs).
      // This behavior also matches what GeForce Experience does.
      case X509_V_ERR_CERT_NOT_YET_VALID:
      case X509_V_ERR_CERT_HAS_EXPIRED:
        return 1;

      default:
        return ok;
    }
  }

  const char *cert_chain_t::verify(x509_t::element_type *cert) {
    int err_code = 0;
    for (auto &[trusted_cert, x509_store] : _certs) {
      auto fg = util::fail_guard([this]() {
        X509_STORE_CTX_cleanup(_cert_ctx.get());
      });

      X509_STORE_CTX_init(_cert_ctx.get(), x509_store.get(), cert, nullptr);
      X509_STORE_CTX_set_verify_cb(_cert_ctx.get(), openssl_verify_cb);

      // We don't care to validate the entire chain for the purposes of client auth.
      // Some versions of clients forked from Moonlight Embedded produce client certs
      // that OpenSSL doesn't detect as self-signed due to some X509v3 extensions.
      X509_STORE_CTX_set_flags(_cert_ctx.get(), X509_V_FLAG_PARTIAL_CHAIN);

      if (auto err = X509_verify_cert(_cert_ctx.get()); err == 1) {
        if (X509_cmp(trusted_cert.get(), cert) == 0) {
          return nullptr;
        }

        err_code = X509_V_ERR_CERT_REJECTED;
        continue;
      }

      err_code = X509_STORE_CTX_get_error(_cert_ctx.get());

      if (err_code != X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT && err_code != X509_V_ERR_INVALID_CA) {
        return X509_verify_cert_error_string(err_code);
      }
    }

    return err_code == 0 ? UNPAIRED_CERTIFICATE_ERROR : X509_verify_cert_error_string(err_code);
  }

  namespace cipher {

    static const EVP_CIPHER *select_gcm_cipher(const aes_t *key) {
      if (key == nullptr) {
        return nullptr;
      }
      if (key->size() == 32) {
        return EVP_aes_256_gcm();
      }
      if (key->size() == 16) {
        return EVP_aes_128_gcm();
      }
      return nullptr;
    }

    static int init_decrypt_gcm(cipher_ctx_t &ctx, aes_t *key, aes_t *iv, bool padding) {
      const EVP_CIPHER *cipher = select_gcm_cipher(key);
      if (cipher == nullptr) {
        return -1;
      }
      ctx.reset(EVP_CIPHER_CTX_new());

      if (!ctx) {
        return -1;
      }

      if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1) {
        return -1;
      }

      if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, (int) iv->size(), nullptr) != 1) {
        return -1;
      }

      if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key->data(), iv->data()) != 1) {
        return -1;
      }
      EVP_CIPHER_CTX_set_padding(ctx.get(), padding);

      return 0;
    }

    static int init_encrypt_gcm(cipher_ctx_t &ctx, aes_t *key, aes_t *iv, bool padding) {
      const EVP_CIPHER *cipher = select_gcm_cipher(key);
      if (cipher == nullptr) {
        return -1;
      }
      ctx.reset(EVP_CIPHER_CTX_new());

      if (!ctx) {
        return -1;
      }

      if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1) {
        return -1;
      }

      if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, (int) iv->size(), nullptr) != 1) {
        return -1;
      }

      if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key->data(), iv->data()) != 1) {
        return -1;
      }
      EVP_CIPHER_CTX_set_padding(ctx.get(), padding);

      return 0;
    }

    static int init_encrypt_cbc(cipher_ctx_t &ctx, aes_t *key, aes_t *iv, bool padding) {
      if (key == nullptr || key->size() != 16) {
        return -1;
      }
      ctx.reset(EVP_CIPHER_CTX_new());

      if (!ctx) {
        return -1;
      }

      if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_cbc(), nullptr, key->data(), iv->data()) != 1) {
        return -1;
      }

      EVP_CIPHER_CTX_set_padding(ctx.get(), padding);

      return 0;
    }

    int gcm_t::decrypt(const std::string_view &tagged_cipher, std::vector<std::uint8_t> &plaintext, aes_t *iv) {
      if (tagged_cipher.size() < tag_size) {
        return -1;
      }

      if (!decrypt_ctx && init_decrypt_gcm(decrypt_ctx, &key, iv, padding)) {
        return -1;
      }

      // Calling with cipher == nullptr results in a parameter change
      // without requiring a reallocation of the internal cipher ctx.
      if (EVP_DecryptInit_ex(decrypt_ctx.get(), nullptr, nullptr, nullptr, iv->data()) != 1) {
        return -1;
      }

      auto cipher = tagged_cipher.substr(tag_size);
      auto tag = tagged_cipher.substr(0, tag_size);

      plaintext.resize(round_to_pkcs7_padded(cipher.size()));

      int final_outlen;
      int update_outlen;

      if (EVP_DecryptUpdate(decrypt_ctx.get(), plaintext.data(), &update_outlen, (const std::uint8_t *) cipher.data(), (int) cipher.size()) != 1) {
        return -1;
      }

      if (EVP_CIPHER_CTX_ctrl(decrypt_ctx.get(), EVP_CTRL_GCM_SET_TAG, (int) tag.size(), const_cast<char *>(tag.data())) != 1) {
        return -1;
      }

      if (EVP_DecryptFinal_ex(decrypt_ctx.get(), plaintext.data() + update_outlen, &final_outlen) != 1) {
        return -1;
      }

      plaintext.resize(update_outlen + final_outlen);
      return 0;
    }

    /**
     * This function encrypts the given plaintext using the AES key in GCM mode. The initialization vector (IV) is also provided.
     * The function handles the creation and initialization of the encryption context, and manages the encryption process.
     * The resulting ciphertext and the GCM tag are written into the tagged_cipher buffer.
     */
    int gcm_t::encrypt(const std::string_view &plaintext, std::uint8_t *tag, std::uint8_t *ciphertext, aes_t *iv) {
      if (!encrypt_ctx && init_encrypt_gcm(encrypt_ctx, &key, iv, padding)) {
        return -1;
      }

      // Calling with cipher == nullptr results in a parameter change
      // without requiring a reallocation of the internal cipher ctx.
      if (EVP_EncryptInit_ex(encrypt_ctx.get(), nullptr, nullptr, nullptr, iv->data()) != 1) {
        return -1;
      }

      int final_outlen;
      int update_outlen;

      // Encrypt into the caller's buffer
      if (EVP_EncryptUpdate(encrypt_ctx.get(), ciphertext, &update_outlen, (const std::uint8_t *) plaintext.data(), (int) plaintext.size()) != 1) {
        return -1;
      }

      // GCM encryption won't ever fill ciphertext here but we have to call it anyway
      if (EVP_EncryptFinal_ex(encrypt_ctx.get(), ciphertext + update_outlen, &final_outlen) != 1) {
        return -1;
      }

      if (EVP_CIPHER_CTX_ctrl(encrypt_ctx.get(), EVP_CTRL_GCM_GET_TAG, tag_size, tag) != 1) {
        return -1;
      }

      return update_outlen + final_outlen;
    }

    int gcm_t::encrypt(const std::string_view &plaintext, std::uint8_t *tagged_cipher, aes_t *iv) {
      // This overload handles the common case of [GCM tag][cipher text] buffer layout
      return encrypt(plaintext, tagged_cipher, tagged_cipher + tag_size, iv);
    }

    int gcm_t::encrypt(const std::string_view &plaintext, std::uint8_t *tag, std::uint8_t *ciphertext, aes_t *iv, const std::string_view &aad) {
      if (!encrypt_ctx && init_encrypt_gcm(encrypt_ctx, &key, iv, padding)) {
        return -1;
      }

      if (EVP_EncryptInit_ex(encrypt_ctx.get(), nullptr, nullptr, nullptr, iv->data()) != 1) {
        return -1;
      }

      int aad_outlen;
      if (!aad.empty() && EVP_EncryptUpdate(encrypt_ctx.get(), nullptr, &aad_outlen, (const std::uint8_t *) aad.data(), (int) aad.size()) != 1) {
        return -1;
      }

      int update_outlen = 0;
      if (!plaintext.empty() && EVP_EncryptUpdate(encrypt_ctx.get(), ciphertext, &update_outlen, (const std::uint8_t *) plaintext.data(), (int) plaintext.size()) != 1) {
        return -1;
      }

      int final_outlen;
      if (EVP_EncryptFinal_ex(encrypt_ctx.get(), ciphertext + update_outlen, &final_outlen) != 1) {
        return -1;
      }

      if (EVP_CIPHER_CTX_ctrl(encrypt_ctx.get(), EVP_CTRL_GCM_GET_TAG, tag_size, tag) != 1) {
        return -1;
      }

      return update_outlen + final_outlen;
    }

    int gcm_t::encrypt(const std::string_view &plaintext, std::uint8_t *tagged_cipher, aes_t *iv, const std::string_view &aad) {
      return encrypt(plaintext, tagged_cipher, tagged_cipher + tag_size, iv, aad);
    }

    int gcm_t::decrypt(const std::string_view &tagged_cipher, std::vector<std::uint8_t> &plaintext, aes_t *iv, const std::string_view &aad) {
      if (tagged_cipher.size() < tag_size) {
        return -1;
      }

      if (!decrypt_ctx && init_decrypt_gcm(decrypt_ctx, &key, iv, padding)) {
        return -1;
      }

      if (EVP_DecryptInit_ex(decrypt_ctx.get(), nullptr, nullptr, nullptr, iv->data()) != 1) {
        return -1;
      }

      int aad_outlen;
      if (!aad.empty() && EVP_DecryptUpdate(decrypt_ctx.get(), nullptr, &aad_outlen, (const std::uint8_t *) aad.data(), (int) aad.size()) != 1) {
        return -1;
      }

      auto cipher = tagged_cipher.substr(tag_size);
      auto tag = tagged_cipher.substr(0, tag_size);

      plaintext.resize(round_to_pkcs7_padded(cipher.size()));

      int update_outlen = 0;
      if (!cipher.empty() && EVP_DecryptUpdate(decrypt_ctx.get(), plaintext.data(), &update_outlen, (const std::uint8_t *) cipher.data(), (int) cipher.size()) != 1) {
        return -1;
      }

      if (EVP_CIPHER_CTX_ctrl(decrypt_ctx.get(), EVP_CTRL_GCM_SET_TAG, (int) tag.size(), const_cast<char *>(tag.data())) != 1) {
        return -1;
      }

      int final_outlen;
      if (EVP_DecryptFinal_ex(decrypt_ctx.get(), plaintext.data() + update_outlen, &final_outlen) != 1) {
        plaintext.clear();
        return -1;
      }

      plaintext.resize(update_outlen + final_outlen);
      return 0;
    }

    int ecb_t::decrypt(const std::string_view &cipher, std::vector<std::uint8_t> &plaintext) {
      auto fg = util::fail_guard([this]() {
        EVP_CIPHER_CTX_reset(decrypt_ctx.get());
      });

      // Gen 7 servers use 128-bit AES ECB
      if (EVP_DecryptInit_ex(decrypt_ctx.get(), EVP_aes_128_ecb(), nullptr, key.data(), nullptr) != 1) {
        return -1;
      }

      EVP_CIPHER_CTX_set_padding(decrypt_ctx.get(), padding);
      plaintext.resize(round_to_pkcs7_padded(cipher.size()));

      int final_outlen;
      int update_outlen;

      if (EVP_DecryptUpdate(decrypt_ctx.get(), plaintext.data(), &update_outlen, (const std::uint8_t *) cipher.data(), (int) cipher.size()) != 1) {
        return -1;
      }

      if (EVP_DecryptFinal_ex(decrypt_ctx.get(), plaintext.data() + update_outlen, &final_outlen) != 1) {
        return -1;
      }

      plaintext.resize(update_outlen + final_outlen);
      return 0;
    }

    int ecb_t::encrypt(const std::string_view &plaintext, std::vector<std::uint8_t> &cipher) {
      auto fg = util::fail_guard([this]() {
        EVP_CIPHER_CTX_reset(encrypt_ctx.get());
      });

      // Gen 7 servers use 128-bit AES ECB
      if (EVP_EncryptInit_ex(encrypt_ctx.get(), EVP_aes_128_ecb(), nullptr, key.data(), nullptr) != 1) {
        return -1;
      }

      EVP_CIPHER_CTX_set_padding(encrypt_ctx.get(), padding);
      cipher.resize(round_to_pkcs7_padded(plaintext.size()));

      int final_outlen;
      int update_outlen;

      // Encrypt into the caller's buffer
      if (EVP_EncryptUpdate(encrypt_ctx.get(), cipher.data(), &update_outlen, (const std::uint8_t *) plaintext.data(), (int) plaintext.size()) != 1) {
        return -1;
      }

      if (EVP_EncryptFinal_ex(encrypt_ctx.get(), cipher.data() + update_outlen, &final_outlen) != 1) {
        return -1;
      }

      cipher.resize(update_outlen + final_outlen);
      return 0;
    }

    /**
     * This function encrypts the given plaintext using the AES key in CBC mode. The initialization vector (IV) is also provided.
     * The function handles the creation and initialization of the encryption context, and manages the encryption process.
     * The resulting ciphertext is written into the cipher buffer.
     */
    int cbc_t::encrypt(const std::string_view &plaintext, std::uint8_t *cipher, aes_t *iv) {
      if (!encrypt_ctx && init_encrypt_cbc(encrypt_ctx, &key, iv, padding)) {
        return -1;
      }

      // Calling with cipher == nullptr results in a parameter change
      // without requiring a reallocation of the internal cipher ctx.
      if (EVP_EncryptInit_ex(encrypt_ctx.get(), nullptr, nullptr, nullptr, iv->data()) != 1) {
        return -1;
      }

      int final_outlen;
      int update_outlen;

      // Encrypt into the caller's buffer
      if (EVP_EncryptUpdate(encrypt_ctx.get(), cipher, &update_outlen, (const std::uint8_t *) plaintext.data(), (int) plaintext.size()) != 1) {
        return -1;
      }

      if (EVP_EncryptFinal_ex(encrypt_ctx.get(), cipher + update_outlen, &final_outlen) != 1) {
        return -1;
      }

      return update_outlen + final_outlen;
    }

    ecb_t::ecb_t(const aes_t &key_material, bool use_padding):
        cipher_t {cipher_ctx_t {EVP_CIPHER_CTX_new()}, cipher_ctx_t {EVP_CIPHER_CTX_new()}, key_material, use_padding} {
    }

    cbc_t::cbc_t(const aes_t &key_material, bool use_padding):
        cipher_t {nullptr, nullptr, key_material, use_padding} {
    }

    gcm_t::gcm_t(const crypto::aes_t &key_material, bool use_padding):
        cipher_t {nullptr, nullptr, key_material, use_padding} {
    }

  }  // namespace cipher

  /**
   * @brief Derive the AES key used by the pairing protocol.
   */
  aes_t gen_aes_key(const std::array<uint8_t, 16> &salt, const std::string_view &pin) {
    aes_t key(16);

    std::string salt_pin;
    salt_pin.reserve(salt.size() + pin.size());

    salt_pin.insert(std::end(salt_pin), std::begin(salt), std::end(salt));
    salt_pin.insert(std::end(salt_pin), std::begin(pin), std::end(pin));

    auto hsh = hash(salt_pin);

    std::copy(std::begin(hsh), std::begin(hsh) + key.size(), std::begin(key));

    return key;
  }

  sha256_t hash(const std::string_view &plaintext) {
    sha256_t hsh;
    EVP_Digest(plaintext.data(), plaintext.size(), hsh.data(), nullptr, EVP_sha256(), nullptr);
    return hsh;
  }

  sha384_t hash384(const std::string_view &plaintext) {
    sha384_t hsh;
    EVP_Digest(plaintext.data(), plaintext.size(), hsh.data(), nullptr, EVP_sha384(), nullptr);
    return hsh;
  }

  aes_t hkdf_sha384(const std::string_view &ikm, const std::string_view &salt, const std::string_view &info, std::size_t out_len) {
    aes_t out;
    if (out_len == 0) {
      return out;
    }
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (!kdf) {
      return out;
    }
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) {
      return out;
    }

    char digest_name[] = "SHA384";
    OSSL_PARAM params[5];
    std::size_t idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(
      OSSL_KDF_PARAM_KEY,
      const_cast<char *>(ikm.data()),
      ikm.size()
    );
    if (!salt.empty()) {
      params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT,
        const_cast<char *>(salt.data()),
        salt.size()
      );
    }
    if (!info.empty()) {
      params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO,
        const_cast<char *>(info.data()),
        info.size()
      );
    }
    params[idx] = OSSL_PARAM_construct_end();

    out.resize(out_len);
    if (EVP_KDF_derive(kctx, out.data(), out.size(), params) != 1) {
      out.cleanse();
    }
    EVP_KDF_CTX_free(kctx);
    return out;
  }

  std::optional<session_stream_keys_t> derive_session_stream_keys(
    const aes_t &master_secret,
    const std::string_view &session_salt
  ) {
    if (master_secret.size() != 32) {
      return std::nullopt;
    }
    const std::string_view ikm {
      reinterpret_cast<const char *>(master_secret.data()),
      master_secret.size()
    };
    session_stream_keys_t keys;
    keys.control_key = hkdf_sha384(ikm, session_salt, "sds-stream-control-v2", 32);
    keys.video_key = hkdf_sha384(ikm, session_salt, "sds-stream-video-v2", 32);
    keys.audio_key = hkdf_sha384(ikm, session_salt, "sds-stream-audio-v2", 32);
    keys.mic_key = hkdf_sha384(ikm, session_salt, "sds-stream-mic-v2", 32);
    keys.rtsp_key = hkdf_sha384(ikm, session_salt, "sds-stream-rtsp-v2", 32);
    if (keys.control_key.size() != 32 || keys.video_key.size() != 32 || keys.audio_key.size() != 32 || keys.mic_key.size() != 32 || keys.rtsp_key.size() != 32) {
      return std::nullopt;
    }
    return keys;
  }

  /**
   * @brief Parse PEM text into an X.509 certificate object.
   */
  x509_t x509(const std::string_view &x) {
    bio_t io {BIO_new(BIO_s_mem())};

    BIO_write(io.get(), x.data(), (int) x.size());

    x509_t p;
    PEM_read_bio_X509(io.get(), &p, nullptr, nullptr);

    return p;
  }

  /**
   * @brief Parse PEM text into an OpenSSL private key object.
   */
  pkey_t pkey(const std::string_view &k) {
    bio_t io {BIO_new(BIO_s_mem())};

    BIO_write(io.get(), k.data(), (int) k.size());

    pkey_t p = nullptr;
    PEM_read_bio_PrivateKey(io.get(), &p, nullptr, nullptr);

    return p;
  }

  /**
   * @brief Serialize an OpenSSL object to PEM text.
   */
  std::string pem(x509_t &x509) {
    bio_t bio {BIO_new(BIO_s_mem())};

    PEM_write_bio_X509(bio.get(), x509.get());
    BUF_MEM *mem_ptr;
    BIO_get_mem_ptr(bio.get(), &mem_ptr);

    return {mem_ptr->data, mem_ptr->length};
  }

  /**
   * @brief Serialize an OpenSSL object to PEM text.
   */
  std::string pem(pkey_t &pkey) {
    bio_t bio {BIO_new(BIO_s_mem())};

    PEM_write_bio_PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr);
    BUF_MEM *mem_ptr;
    BIO_get_mem_ptr(bio.get(), &mem_ptr);

    return {mem_ptr->data, mem_ptr->length};
  }

  /**
   * @brief Return the certificate signature bytes.
   */
  std::string_view signature(const x509_t &x) {
    const ASN1_BIT_STRING *asn1 = nullptr;
    X509_get0_signature(&asn1, nullptr, x.get());

#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    const auto length = ASN1_STRING_get_length(asn1);
#else
    const auto length = static_cast<std::size_t>(ASN1_STRING_length(asn1));
#endif

    return {
      reinterpret_cast<const char *>(ASN1_STRING_get0_data(asn1)),
      length
    };
  }

  /**
   * @brief Generate cryptographically secure random bytes.
   */
  std::string rand(std::size_t bytes) {
    std::string r;
    r.resize(bytes);

    RAND_bytes((uint8_t *) r.data(), (int) r.size());

    return r;
  }

  /**
   * @brief Sign data with the requested OpenSSL digest.
   *
   * @param pkey Private key PEM data or private key file path.
   * @param data Payload or state data to serialize, deserialize, or forward.
   * @param md OpenSSL message digest algorithm used for signing or verification.
   * @return Number of bytes written, signature bytes, or an error status depending on the overload.
   */
  std::vector<uint8_t> sign(const pkey_t &pkey, const std::string_view &data, const EVP_MD *md) {
    md_ctx_t ctx {EVP_MD_CTX_create()};

    if (EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, (EVP_PKEY *) pkey.get()) != 1) {
      return {};
    }

    if (EVP_DigestSignUpdate(ctx.get(), data.data(), data.size()) != 1) {
      return {};
    }

    std::size_t slen;
    if (EVP_DigestSignFinal(ctx.get(), nullptr, &slen) != 1) {
      return {};
    }

    std::vector<uint8_t> digest(slen);
    if (EVP_DigestSignFinal(ctx.get(), digest.data(), &slen) != 1) {
      return {};
    }
    digest.resize(slen);

    return digest;
  }

  /**
   * @brief Generate a self-signed certificate and private key for Sunshine pairing.
   */
  creds_t gen_creds(const std::string_view &cn, std::uint32_t key_bits) {
    x509_t x509 {X509_new()};
    pkey_ctx_t ctx {EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
    pkey_t pkey;

    EVP_PKEY_keygen_init(ctx.get());
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), key_bits);
    EVP_PKEY_keygen(ctx.get(), &pkey);

    X509_set_version(x509.get(), 2);

    // Generate a real serial number to avoid SEC_ERROR_REUSED_ISSUER_AND_SERIAL with Firefox
    bignum_t serial {BN_new()};
    BN_rand(serial.get(), 159, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY);  // 159 bits to fit in 20 bytes in DER format
    BN_set_negative(serial.get(), 0);  // Serial numbers must be positive
    BN_to_ASN1_INTEGER(serial.get(), X509_get_serialNumber(x509.get()));

    constexpr auto year = 60 * 60 * 24 * 365;
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    X509_gmtime_adj(X509_get_notBefore(x509.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(x509.get()), 20 * year);
#else
    asn1_string_t not_before {ASN1_STRING_dup(X509_get0_notBefore(x509.get()))};
    asn1_string_t not_after {ASN1_STRING_dup(X509_get0_notAfter(x509.get()))};

    X509_gmtime_adj(not_before.get(), 0);
    X509_gmtime_adj(not_after.get(), 20 * year);

    X509_set1_notBefore(x509.get(), not_before.get());
    X509_set1_notAfter(x509.get(), not_after.get());
#endif

    X509_set_pubkey(x509.get(), pkey.get());

    x509_name_t name {X509_NAME_new()};
    X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const std::uint8_t *>(cn.data()), (int) cn.size(), -1, 0);

    X509_set_subject_name(x509.get(), name.get());
    X509_set_issuer_name(x509.get(), name.get());
    X509_sign(x509.get(), pkey.get(), EVP_sha256());

    return {pem(x509), pem(pkey)};
  }

  std::array<std::uint8_t, GCM_AAD_LEN> build_gcm_aad(
    char direction,
    char channel,
    std::uint8_t hdr_type,
    std::uint64_t seq,
    std::uint32_t wire_len
  ) noexcept {
    std::array<std::uint8_t, GCM_AAD_LEN> out {
      static_cast<std::uint8_t>('S'),
      static_cast<std::uint8_t>('D'),
      static_cast<std::uint8_t>('S'),
      static_cast<std::uint8_t>('A'),
      static_cast<std::uint8_t>('A'),
      static_cast<std::uint8_t>('D'),
      GCM_AAD_VERSION,
      static_cast<std::uint8_t>(direction),
      static_cast<std::uint8_t>(channel),
      hdr_type,
    };
    for (std::size_t i = 0; i < 8; ++i) {
      out[10 + i] = static_cast<std::uint8_t>((seq >> (56 - i * 8)) & 0xFFu);
    }
    out[18] = static_cast<std::uint8_t>((wire_len >> 24) & 0xFFu);
    out[19] = static_cast<std::uint8_t>((wire_len >> 16) & 0xFFu);
    out[20] = static_cast<std::uint8_t>((wire_len >> 8) & 0xFFu);
    out[21] = static_cast<std::uint8_t>((wire_len >> 0) & 0xFFu);
    return out;
  }

  bool replay_window_t::is_replayed(std::uint32_t seq) const noexcept {
    if (!initialized_) {
      return false;
    }
    if (strict_monotonic_) {
      return seq <= max_seq_;
    }
    if (seq > max_seq_) {
      return false;
    }
    const std::uint32_t offset = max_seq_ - seq;
    if (offset >= WINDOW_SIZE) {
      return true;
    }
    return (bitmap_[offset / 64] & (std::uint64_t {1} << (offset % 64))) != 0;
  }

  void replay_window_t::record(std::uint32_t seq) noexcept {
    if (!initialized_) {
      initialized_ = true;
      max_seq_ = seq;
      bitmap_.fill(0);
      bitmap_[0] = 1;
      return;
    }
    if (seq > max_seq_) {
      const std::uint32_t shift = seq - max_seq_;
      if (shift >= WINDOW_SIZE) {
        bitmap_.fill(0);
        bitmap_[0] = 1;
      } else {
        const std::size_t word_shift = shift / 64;
        const std::size_t bit_shift = shift % 64;
        for (std::size_t i = bitmap_.size(); i-- > 0;) {
          std::uint64_t val = 0;
          if (i >= word_shift) {
            val = bitmap_[i - word_shift] << bit_shift;
            if (bit_shift > 0 && i > word_shift) {
              val |= bitmap_[i - word_shift - 1] >> (64 - bit_shift);
            }
          }
          bitmap_[i] = val;
        }
        bitmap_[0] |= 1;
      }
      max_seq_ = seq;
      return;
    }
    if (!strict_monotonic_) {
      const std::uint32_t offset = max_seq_ - seq;
      if (offset < WINDOW_SIZE) {
        bitmap_[offset / 64] |= (std::uint64_t {1} << (offset % 64));
      }
    }
  }

  std::optional<std::vector<std::uint8_t>> x509_der(const x509_t &cert) {
    if (!cert) {
      return std::nullopt;
    }
    const int len = i2d_X509(cert.get(), nullptr);
    if (len <= 0) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> der(static_cast<std::size_t>(len));
    unsigned char *out = der.data();
    if (i2d_X509(cert.get(), &out) != len) {
      return std::nullopt;
    }
    return der;
  }

  std::optional<sha384_t> cert_sha384(const x509_t &cert) {
    const auto der = x509_der(cert);
    if (!der || der->empty()) {
      return std::nullopt;
    }
    return hash384(std::string_view {reinterpret_cast<const char *>(der->data()), der->size()});
  }

  bool is_cnsa2_compliant_cert(const x509_t &cert) {
    if (!cert) {
      return false;
    }
    auto *pk = X509_get0_pubkey(cert.get());
    if (!pk) {
      return false;
    }
    const bool is_ec384_plus = EVP_PKEY_is_a(pk, "EC") && EVP_PKEY_get_bits(pk) >= 384;
    const bool is_rsa3072_plus = EVP_PKEY_is_a(pk, "RSA") && EVP_PKEY_get_bits(pk) >= 3072;
    const bool is_pqc_sig = EVP_PKEY_is_a(pk, "ML-DSA-65") ||
                            EVP_PKEY_is_a(pk, "ML-DSA-87") ||
                            EVP_PKEY_is_a(pk, "SLH-DSA-SHAKE-256f");
    return is_ec384_plus || is_rsa3072_plus || is_pqc_sig;
  }

  bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
      return false;
    }
    if (a.empty()) {
      return true;
    }
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
  }

  std::optional<std::vector<std::uint8_t>> seal_aes256_gcm(
    const aes_t &key,
    std::span<const std::uint8_t, 12> iv,
    std::string_view aad,
    std::string_view plaintext
  ) {
    if (key.size() != 32 || aad.empty()) {
      return std::nullopt;
    }
    cipher::gcm_t gcm {key, false};
    aes_t iv_vec(iv.begin(), iv.end());
    std::vector<std::uint8_t> out(cipher::tag_size + plaintext.size());
    const int ct_len = gcm.encrypt(plaintext, out.data(), &iv_vec, aad);
    if (ct_len < 0 || static_cast<std::size_t>(ct_len) != plaintext.size()) {
      return std::nullopt;
    }
    return out;
  }

  std::optional<std::vector<std::uint8_t>> open_aes256_gcm(
    const aes_t &key,
    std::span<const std::uint8_t, 12> iv,
    std::string_view aad,
    std::string_view tagged_cipher
  ) {
    if (key.size() != 32 || aad.empty() || tagged_cipher.size() < cipher::tag_size) {
      return std::nullopt;
    }
    cipher::gcm_t gcm {key, false};
    aes_t iv_vec(iv.begin(), iv.end());
    std::vector<std::uint8_t> pt;
    if (gcm.decrypt(tagged_cipher, pt, &iv_vec, aad) != 0) {
      return std::nullopt;
    }
    return pt;
  }

  sha384_t compute_pair_v2_transcript_hash(
    std::span<const std::uint8_t, 32> salt,
    std::span<const std::uint8_t, 32> client_nonce,
    std::span<const std::uint8_t, 32> server_nonce,
    std::span<const std::uint8_t, 48> client_fp,
    std::span<const std::uint8_t, 48> server_fp,
    std::string_view unique_id
  ) {
    using namespace std::literals;
    constexpr std::string_view label = "SDS-PAIR-V2\0"sv;
    std::string buf;
    buf.reserve(label.size() + 32 + 32 + 32 + 48 + 48 + 4 + unique_id.size());
    buf.append(label);
    buf.append(reinterpret_cast<const char *>(salt.data()), salt.size());
    buf.append(reinterpret_cast<const char *>(client_nonce.data()), client_nonce.size());
    buf.append(reinterpret_cast<const char *>(server_nonce.data()), server_nonce.size());
    buf.append(reinterpret_cast<const char *>(client_fp.data()), client_fp.size());
    buf.append(reinterpret_cast<const char *>(server_fp.data()), server_fp.size());
    const auto uid_len = static_cast<std::uint32_t>(unique_id.size());
    const std::array<std::uint8_t, 4> len_be {
      static_cast<std::uint8_t>((uid_len >> 24) & 0xFFu),
      static_cast<std::uint8_t>((uid_len >> 16) & 0xFFu),
      static_cast<std::uint8_t>((uid_len >> 8) & 0xFFu),
      static_cast<std::uint8_t>((uid_len >> 0) & 0xFFu),
    };
    buf.append(reinterpret_cast<const char *>(len_be.data()), len_be.size());
    buf.append(unique_id);
    return hash384(buf);
  }

  std::optional<pair_v2_keys_t> derive_pair_v2_keys(std::string_view pin, const sha384_t &transcript_hash) {
    if (pin.empty()) {
      return std::nullopt;
    }
    const std::string_view salt_view {
      reinterpret_cast<const char *>(transcript_hash.data()),
      transcript_hash.size()
    };
    auto build_info = [&](std::string_view label) {
      std::string info;
      info.reserve(label.size() + transcript_hash.size());
      info.append(label);
      info.append(salt_view);
      return info;
    };
    pair_v2_keys_t keys;
    using namespace std::literals;
    keys.k_s2c = hkdf_sha384(pin, salt_view, build_info("SDS-PAIR-V2-S2C\0"sv), 32);
    keys.k_c2s = hkdf_sha384(pin, salt_view, build_info("SDS-PAIR-V2-C2S\0"sv), 32);
    keys.k_receipt = hkdf_sha384(pin, salt_view, build_info("SDS-PAIR-V2-RECEIPT\0"sv), 32);
    if (keys.k_s2c.size() != 32 || keys.k_c2s.size() != 32 || keys.k_receipt.size() != 32) {
      keys.cleanse();
      return std::nullopt;
    }
    return keys;
  }

  creds_t gen_cnsa2_tls_creds(const std::string_view &cn) {
    x509_t x509 {X509_new()};
    pkey_t pkey {EVP_EC_gen("P-384")};
    bignum_t serial {BN_new()};
    x509_name_t name {X509_NAME_new()};
    if (!x509 || !pkey || !serial || !name) {
      return {};
    }

    if (X509_set_version(x509.get(), 2) != 1) {
      return {};
    }

    if (BN_rand(serial.get(), 159, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) != 1) {
      return {};
    }
    BN_set_negative(serial.get(), 0);
    if (BN_to_ASN1_INTEGER(serial.get(), X509_get_serialNumber(x509.get())) == nullptr) {
      return {};
    }

    constexpr auto year = 60 * 60 * 24 * 365;
    asn1_string_t not_before {ASN1_STRING_dup(X509_get0_notBefore(x509.get()))};
    asn1_string_t not_after {ASN1_STRING_dup(X509_get0_notAfter(x509.get()))};
    if (!not_before || !not_after || X509_gmtime_adj(not_before.get(), 0) == nullptr || X509_gmtime_adj(not_after.get(), 20 * year) == nullptr || X509_set1_notBefore(x509.get(), not_before.get()) != 1 || X509_set1_notAfter(x509.get(), not_after.get()) != 1) {
      return {};
    }

    if (X509_set_pubkey(x509.get(), pkey.get()) != 1) {
      return {};
    }

    if (X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const std::uint8_t *>(cn.data()), (int) cn.size(), -1, 0) != 1 || X509_set_subject_name(x509.get(), name.get()) != 1 || X509_set_issuer_name(x509.get(), name.get()) != 1) {
      return {};
    }

    if (X509_sign(x509.get(), pkey.get(), EVP_sha384()) <= 0) {
      return {};
    }

    return {pem(x509), pem(pkey)};
  }

  /**
   * @brief Sign data with SHA-256.
   */
  std::vector<uint8_t> sign256(const pkey_t &pkey, const std::string_view &data) {
    return sign(pkey, data, EVP_sha256());
  }

  std::vector<uint8_t> sign384(const pkey_t &pkey, const std::string_view &data) {
    return sign(pkey, data, EVP_sha384());
  }

  /**
   * @brief Verify a signature against certificate public key data.
   *
   * @param x509 X.509 certificate object or PEM data.
   * @param data Payload or state data to serialize, deserialize, or forward.
   * @param signature Signature bytes to verify or encode.
   * @param md OpenSSL message digest algorithm used for signing or verification.
   * @return True when OpenSSL verifies the signature with the supplied digest.
   */
  bool verify(const x509_t &x509, const std::string_view &data, const std::string_view &signature, const EVP_MD *md) {
    auto pkey = X509_get0_pubkey(x509.get());

    md_ctx_t ctx {EVP_MD_CTX_create()};

    if (EVP_DigestVerifyInit(ctx.get(), nullptr, md, nullptr, pkey) != 1) {
      return false;
    }

    if (EVP_DigestVerifyUpdate(ctx.get(), data.data(), data.size()) != 1) {
      return false;
    }

    if (EVP_DigestVerifyFinal(ctx.get(), (const uint8_t *) signature.data(), signature.size()) != 1) {
      return false;
    }

    return true;
  }

  /**
   * @brief Verify a SHA-256 signature with the certificate public key.
   */
  bool verify256(const x509_t &x509, const std::string_view &data, const std::string_view &signature) {
    return verify(x509, data, signature, EVP_sha256());
  }

  bool verify384(const x509_t &x509, const std::string_view &data, const std::string_view &signature) {
    return verify(x509, data, signature, EVP_sha384());
  }

  namespace {
    // Must match installer/src/pqc.rs HYBRID_SIG_DOMAIN and SLH_DSA_CONTEXT byte-for-byte.
    constexpr std::string_view HYBRID_SIG_DOMAIN {"sds-cnsa2-hybrid-sig-v2\0", 24};
    constexpr std::string_view SLH_DSA_CONTEXT {"sds-cnsa2-root-v2"};

    std::string domain_separated_message(const std::string_view domain, const std::string_view msg) {
      std::string out;
      out.reserve(domain.size() + msg.size());
      out.append(domain.data(), domain.size());
      out.append(msg.data(), msg.size());
      return out;
    }

    std::optional<raw_keypair_t> export_raw_keypair(EVP_PKEY *pkey) {
      if (!pkey) {
        return std::nullopt;
      }
      std::size_t pub_len = 0;
      if (EVP_PKEY_get_raw_public_key(pkey, nullptr, &pub_len) != 1 || pub_len == 0) {
        return std::nullopt;
      }
      std::vector<std::uint8_t> pub(pub_len);
      if (EVP_PKEY_get_raw_public_key(pkey, pub.data(), &pub_len) != 1) {
        return std::nullopt;
      }
      pub.resize(pub_len);

      int sk_len = i2d_PrivateKey(pkey, nullptr);
      if (sk_len <= 0) {
        return std::nullopt;
      }
      std::vector<std::uint8_t> sk(static_cast<std::size_t>(sk_len));
      unsigned char *p = sk.data();
      if (i2d_PrivateKey(pkey, &p) != sk_len) {
        OPENSSL_cleanse(sk.data(), sk.size());
        return std::nullopt;
      }
      return raw_keypair_t {std::move(pub), std::move(sk)};
    }

    pkey_t import_private_key_der(const char *alg, const std::vector<std::uint8_t> &der) {
      if (der.empty()) {
        return nullptr;
      }
      const unsigned char *p = der.data();
      EVP_PKEY *raw = nullptr;
      if (d2i_PrivateKey_ex(EVP_PKEY_NONE, &raw, &p, static_cast<long>(der.size()), nullptr, nullptr) != nullptr) {
        return pkey_t {raw};
      }
      // Fallback: try algorithm-specific d2i_PrivateKey if PKCS#8 generic decode needs name hint
      (void) alg;
      return nullptr;
    }

    std::optional<std::vector<std::uint8_t>> sign_evp_raw(
      EVP_PKEY *pkey,
      const std::string_view &msg,
      const std::string_view context_string = {}
    ) {
      if (!pkey) {
        return std::nullopt;
      }
      md_ctx_t ctx {EVP_MD_CTX_new()};
      const OSSL_PARAM *params_ptr = nullptr;
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
      OSSL_PARAM params[2];
      if (!context_string.empty()) {
        params[0] = OSSL_PARAM_construct_octet_string(
          OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
          const_cast<char *>(context_string.data()),
          context_string.size()
        );
        params[1] = OSSL_PARAM_construct_end();
        params_ptr = params;
      }
#else
      if (!context_string.empty()) {
        // OpenSSL before 3.5 has no signature context strings (and no ML-DSA or SLH-DSA): fail closed.
        return std::nullopt;
      }
#endif
      if (!ctx || EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, pkey, params_ptr) != 1) {
        return std::nullopt;
      }
      std::size_t sig_len = 0;
      if (EVP_DigestSign(ctx.get(), nullptr, &sig_len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size()) != 1 || sig_len == 0) {
        return std::nullopt;
      }
      std::vector<std::uint8_t> sig(sig_len);
      if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size()) != 1) {
        return std::nullopt;
      }
      sig.resize(sig_len);
      return sig;
    }

    bool verify_evp_raw(
      const char *alg,
      const std::vector<std::uint8_t> &pub,
      const std::string_view &msg,
      const std::vector<std::uint8_t> &sig,
      const std::string_view context_string = {}
    ) {
      if (pub.empty() || sig.empty()) {
        return false;
      }
      pkey_t pko {EVP_PKEY_new_raw_public_key_ex(nullptr, alg, nullptr, pub.data(), pub.size())};
      if (!pko) {
        return false;
      }
      md_ctx_t ctx {EVP_MD_CTX_new()};
      const OSSL_PARAM *params_ptr = nullptr;
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
      OSSL_PARAM params[2];
      if (!context_string.empty()) {
        params[0] = OSSL_PARAM_construct_octet_string(
          OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
          const_cast<char *>(context_string.data()),
          context_string.size()
        );
        params[1] = OSSL_PARAM_construct_end();
        params_ptr = params;
      }
#else
      if (!context_string.empty()) {
        // OpenSSL before 3.5 has no signature context strings (and no ML-DSA or SLH-DSA): fail closed.
        return false;
      }
#endif
      if (!ctx || EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, pko.get(), params_ptr) != 1) {
        return false;
      }
      return EVP_DigestVerify(
               ctx.get(),
               sig.data(),
               sig.size(),
               reinterpret_cast<const unsigned char *>(msg.data()),
               msg.size()
             ) == 1;
    }
  }  // namespace

  std::optional<hybrid_kem_keypair_t> gen_hybrid_kem() {
    pkey_t mlkem {EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024")};
    pkey_t x25519 {EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519")};
    auto ml = export_raw_keypair(mlkem.get());
    auto x = export_raw_keypair(x25519.get());
    if (!ml || !x) {
      return std::nullopt;
    }
    return hybrid_kem_keypair_t {std::move(*ml), std::move(*x)};
  }

  std::optional<hybrid_kem_encap_t> hybrid_kem_encapsulate(
    const std::vector<std::uint8_t> &ml_kem_pub,
    const std::vector<std::uint8_t> &x25519_pub
  ) {
    if (ml_kem_pub.empty() || x25519_pub.empty()) {
      return std::nullopt;
    }
    pkey_t peer_mlkem {EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-1024", nullptr, ml_kem_pub.data(), ml_kem_pub.size())};
    pkey_t peer_x25519 {EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, x25519_pub.data(), x25519_pub.size())};
    if (!peer_mlkem || !peer_x25519) {
      return std::nullopt;
    }

    pkey_ctx_t enc_ctx {EVP_PKEY_CTX_new_from_pkey(nullptr, peer_mlkem.get(), nullptr)};
    if (!enc_ctx || EVP_PKEY_encapsulate_init(enc_ctx.get(), nullptr) != 1) {
      return std::nullopt;
    }
    std::size_t ct_len = 0;
    std::size_t ml_ss_len = 0;
    if (EVP_PKEY_encapsulate(enc_ctx.get(), nullptr, &ct_len, nullptr, &ml_ss_len) != 1 || ct_len == 0 || ml_ss_len == 0) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> ct(ct_len);
    std::vector<std::uint8_t> ml_ss(ml_ss_len);
    if (EVP_PKEY_encapsulate(enc_ctx.get(), ct.data(), &ct_len, ml_ss.data(), &ml_ss_len) != 1) {
      return std::nullopt;
    }
    ct.resize(ct_len);
    ml_ss.resize(ml_ss_len);

    pkey_t eph_x25519 {EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519")};
    if (!eph_x25519) {
      return std::nullopt;
    }
    std::size_t eph_pub_len = 0;
    if (EVP_PKEY_get_raw_public_key(eph_x25519.get(), nullptr, &eph_pub_len) != 1 || eph_pub_len == 0) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> eph_pub(eph_pub_len);
    if (EVP_PKEY_get_raw_public_key(eph_x25519.get(), eph_pub.data(), &eph_pub_len) != 1) {
      return std::nullopt;
    }
    eph_pub.resize(eph_pub_len);

    pkey_ctx_t dctx {EVP_PKEY_CTX_new_from_pkey(nullptr, eph_x25519.get(), nullptr)};
    if (!dctx || EVP_PKEY_derive_init(dctx.get()) != 1 || EVP_PKEY_derive_set_peer(dctx.get(), peer_x25519.get()) != 1) {
      return std::nullopt;
    }
    std::size_t x_ss_len = 0;
    if (EVP_PKEY_derive(dctx.get(), nullptr, &x_ss_len) != 1 || x_ss_len == 0) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> x_ss(x_ss_len);
    if (EVP_PKEY_derive(dctx.get(), x_ss.data(), &x_ss_len) != 1) {
      return std::nullopt;
    }
    x_ss.resize(x_ss_len);

    std::string ikm;
    ikm.reserve(ml_ss.size() + x_ss.size() + ct.size() + eph_pub.size() + ml_kem_pub.size() + x25519_pub.size());
    ikm.append(reinterpret_cast<const char *>(ml_ss.data()), ml_ss.size());
    ikm.append(reinterpret_cast<const char *>(x_ss.data()), x_ss.size());
    ikm.append(reinterpret_cast<const char *>(ct.data()), ct.size());
    ikm.append(reinterpret_cast<const char *>(eph_pub.data()), eph_pub.size());
    ikm.append(reinterpret_cast<const char *>(ml_kem_pub.data()), ml_kem_pub.size());
    ikm.append(reinterpret_cast<const char *>(x25519_pub.data()), x25519_pub.size());

    auto derived = hkdf_sha384(ikm, std::string_view {"sds-cnsa2-hybrid-kem-v2"}, std::string_view {"ML-KEM-1024+X25519"}, 32);
    OPENSSL_cleanse(ml_ss.data(), ml_ss.size());
    OPENSSL_cleanse(x_ss.data(), x_ss.size());
    OPENSSL_cleanse(ikm.data(), ikm.size());
    if (derived.size() != 32) {
      return std::nullopt;
    }

    return hybrid_kem_encap_t {
      hybrid_kem_ciphertext_t {std::move(ct), std::move(eph_pub)},
      std::move(derived)
    };
  }

  std::optional<aes_t> hybrid_kem_decapsulate(
    const hybrid_kem_keypair_t &keys,
    const hybrid_kem_ciphertext_t &ct
  ) {
    if (ct.ml_kem_ct.empty() || ct.x25519_eph_pub.empty()) {
      return std::nullopt;
    }
    pkey_t sk_mlkem = import_private_key_der("ML-KEM-1024", keys.ml_kem_1024.secret_key);
    pkey_t sk_x25519 = import_private_key_der("X25519", keys.x25519.secret_key);
    pkey_t eph_x25519 {EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, ct.x25519_eph_pub.data(), ct.x25519_eph_pub.size())};
    if (!sk_mlkem || !sk_x25519 || !eph_x25519) {
      return std::nullopt;
    }

    pkey_ctx_t dec_ctx {EVP_PKEY_CTX_new_from_pkey(nullptr, sk_mlkem.get(), nullptr)};
    if (!dec_ctx || EVP_PKEY_decapsulate_init(dec_ctx.get(), nullptr) != 1) {
      return std::nullopt;
    }
    std::size_t ml_ss_len = 0;
    if (EVP_PKEY_decapsulate(dec_ctx.get(), nullptr, &ml_ss_len, ct.ml_kem_ct.data(), ct.ml_kem_ct.size()) != 1 || ml_ss_len == 0) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> ml_ss(ml_ss_len);
    if (EVP_PKEY_decapsulate(dec_ctx.get(), ml_ss.data(), &ml_ss_len, ct.ml_kem_ct.data(), ct.ml_kem_ct.size()) != 1) {
      return std::nullopt;
    }
    ml_ss.resize(ml_ss_len);

    pkey_ctx_t dctx {EVP_PKEY_CTX_new_from_pkey(nullptr, sk_x25519.get(), nullptr)};
    if (!dctx || EVP_PKEY_derive_init(dctx.get()) != 1 || EVP_PKEY_derive_set_peer(dctx.get(), eph_x25519.get()) != 1) {
      return std::nullopt;
    }
    std::size_t x_ss_len = 0;
    if (EVP_PKEY_derive(dctx.get(), nullptr, &x_ss_len) != 1 || x_ss_len == 0) {
      return std::nullopt;
    }
    std::vector<std::uint8_t> x_ss(x_ss_len);
    if (EVP_PKEY_derive(dctx.get(), x_ss.data(), &x_ss_len) != 1) {
      return std::nullopt;
    }
    x_ss.resize(x_ss_len);

    std::string ikm;
    ikm.reserve(
      ml_ss.size() + x_ss.size() + ct.ml_kem_ct.size() + ct.x25519_eph_pub.size() +
      keys.ml_kem_1024.public_key.size() + keys.x25519.public_key.size()
    );
    ikm.append(reinterpret_cast<const char *>(ml_ss.data()), ml_ss.size());
    ikm.append(reinterpret_cast<const char *>(x_ss.data()), x_ss.size());
    ikm.append(reinterpret_cast<const char *>(ct.ml_kem_ct.data()), ct.ml_kem_ct.size());
    ikm.append(reinterpret_cast<const char *>(ct.x25519_eph_pub.data()), ct.x25519_eph_pub.size());
    ikm.append(reinterpret_cast<const char *>(keys.ml_kem_1024.public_key.data()), keys.ml_kem_1024.public_key.size());
    ikm.append(reinterpret_cast<const char *>(keys.x25519.public_key.data()), keys.x25519.public_key.size());

    auto derived = hkdf_sha384(ikm, std::string_view {"sds-cnsa2-hybrid-kem-v2"}, std::string_view {"ML-KEM-1024+X25519"}, 32);
    OPENSSL_cleanse(ml_ss.data(), ml_ss.size());
    OPENSSL_cleanse(x_ss.data(), x_ss.size());
    OPENSSL_cleanse(ikm.data(), ikm.size());
    if (derived.size() != 32) {
      return std::nullopt;
    }
    return derived;
  }

  std::optional<hybrid_sig_keypair_t> gen_hybrid_sig() {
    pkey_t mldsa {EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87")};
    pkey_t ed {EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519")};
    auto ml = export_raw_keypair(mldsa.get());
    auto e = export_raw_keypair(ed.get());
    if (!ml || !e) {
      return std::nullopt;
    }
    return hybrid_sig_keypair_t {std::move(*ml), std::move(*e)};
  }

  std::optional<hybrid_signature_t> hybrid_sign(
    const hybrid_sig_keypair_t &keys,
    const std::string_view &message
  ) {
    pkey_t sk_ml = import_private_key_der("ML-DSA-87", keys.ml_dsa_87.secret_key);
    pkey_t sk_ed = import_private_key_der("ED25519", keys.ed25519.secret_key);
    if (!sk_ml || !sk_ed) {
      return std::nullopt;
    }
    const auto domain_msg = domain_separated_message(HYBRID_SIG_DOMAIN, message);
    auto s_ml = sign_evp_raw(sk_ml.get(), domain_msg);
    auto s_ed = sign_evp_raw(sk_ed.get(), domain_msg);
    if (!s_ml || !s_ed) {
      return std::nullopt;
    }
    return hybrid_signature_t {std::move(*s_ml), std::move(*s_ed)};
  }

  bool hybrid_verify(
    const std::vector<std::uint8_t> &ml_dsa_pub,
    const std::vector<std::uint8_t> &ed25519_pub,
    const std::string_view &message,
    const hybrid_signature_t &sig
  ) {
    // Fail-closed: BOTH ML-DSA-87 and Ed25519 must succeed.
    const auto domain_msg = domain_separated_message(HYBRID_SIG_DOMAIN, message);
    return verify_evp_raw("ML-DSA-87", ml_dsa_pub, domain_msg, sig.ml_dsa_sig) &&
           verify_evp_raw("ED25519", ed25519_pub, domain_msg, sig.ed25519_sig);
  }

  std::optional<raw_keypair_t> gen_slh_dsa() {
    pkey_t slh {EVP_PKEY_Q_keygen(nullptr, nullptr, "SLH-DSA-SHA2-256f")};
    return export_raw_keypair(slh.get());
  }

  std::optional<std::vector<std::uint8_t>> slh_dsa_sign(
    const std::vector<std::uint8_t> &secret_key_pkcs8,
    const std::string_view &message
  ) {
    pkey_t sk = import_private_key_der("SLH-DSA-SHA2-256f", secret_key_pkcs8);
    return sign_evp_raw(sk.get(), message, SLH_DSA_CONTEXT);
  }

  bool slh_dsa_verify(
    const std::vector<std::uint8_t> &public_key,
    const std::string_view &message,
    const std::vector<std::uint8_t> &signature
  ) {
    return verify_evp_raw("SLH-DSA-SHA2-256f", public_key, message, signature, SLH_DSA_CONTEXT);
  }

  /**
   * @brief Destroy an OpenSSL message digest context.
   */
  void md_ctx_destroy(EVP_MD_CTX *ctx) {
    EVP_MD_CTX_destroy(ctx);
  }

  /**
   * @brief Generate random text from the supplied alphabet.
   */
  std::string rand_alphabet(std::size_t bytes, const std::string_view &alphabet) {
    auto value = rand(bytes);

    for (std::size_t i = 0; i != value.size(); ++i) {
      value[i] = alphabet[value[i] % alphabet.length()];
    }
    return value;
  }

}  // namespace crypto
