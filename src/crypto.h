/**
 * @file src/crypto.h
 * @brief Declarations for cryptography functions.
 */
#pragma once

// standard includes
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// lib includes
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

// local includes
#include "utility.h"

namespace crypto {
  /**
   * @brief PEM-encoded certificate and private key pair.
   */
  struct creds_t {
    std::string x509;  ///< PEM-encoded X.509 certificate.
    std::string pkey;  ///< Private key PEM string or path.
  };

  /**
   * @brief Destroy an OpenSSL message digest context.
   *
   * @param ctx Message digest context.
   */
  void md_ctx_destroy(EVP_MD_CTX *ctx);

  /**
   * @brief Fixed-size SHA-256 digest byte array.
   */
  using sha256_t = std::array<std::uint8_t, SHA256_DIGEST_LENGTH>;

  /**
   * @brief Fixed-size SHA-384 digest byte array (CNSA 2.0 digest).
   */
  using sha384_t = std::array<std::uint8_t, SHA384_DIGEST_LENGTH>;

  /**
   * @brief Zeroizing byte buffer containing AES / KDF key material.
   */
  struct aes_t: public std::vector<std::uint8_t> {
    using std::vector<std::uint8_t>::vector;

    aes_t() = default;
    aes_t(const aes_t &) = default;
    aes_t(aes_t &&) noexcept = default;

    aes_t &operator=(const aes_t &other) {
      if (this != &other) {
        cleanse();
        std::vector<std::uint8_t>::operator=(other);
      }
      return *this;
    }

    aes_t &operator=(aes_t &&other) noexcept {
      if (this != &other) {
        cleanse();
        std::vector<std::uint8_t>::operator=(std::move(other));
      }
      return *this;
    }

    ~aes_t() {
      cleanse();
    }

    void cleanse() noexcept {
      if (!empty()) {
        OPENSSL_cleanse(data(), size());
        clear();
      }
    }
  };

  /**
   * @brief Owning pointer for an OpenSSL X.509 certificate.
   */
  using x509_t = util::safe_ptr<X509, &X509_free>;
  /**
   * @brief Owning pointer for an OpenSSL certificate store.
   */
  using x509_store_t = util::safe_ptr<X509_STORE, &X509_STORE_free>;
  /**
   * @brief Owning pointer for an OpenSSL certificate verification context.
   */
  using x509_store_ctx_t = util::safe_ptr<X509_STORE_CTX, &X509_STORE_CTX_free>;
  /**
   * @brief Owning pointer for an OpenSSL cipher context.
   */
  using cipher_ctx_t = util::safe_ptr<EVP_CIPHER_CTX, &EVP_CIPHER_CTX_free>;
  /**
   * @brief Owning pointer for an OpenSSL message digest context.
   */
  using md_ctx_t = util::safe_ptr<EVP_MD_CTX, &md_ctx_destroy>;
  /**
   * @brief Owning pointer for an OpenSSL BIO chain.
   */
  using bio_t = util::safe_ptr<BIO, &BIO_free_all>;
  /**
   * @brief Owning pointer for an OpenSSL public or private key.
   */
  using pkey_t = util::safe_ptr<EVP_PKEY, &EVP_PKEY_free>;
  /**
   * @brief Owning pointer for an OpenSSL key-generation context.
   */
  using pkey_ctx_t = util::safe_ptr<EVP_PKEY_CTX, &EVP_PKEY_CTX_free>;
  /**
   * @brief Owning pointer for an OpenSSL BIGNUM.
   */
  using bignum_t = util::safe_ptr<BIGNUM, &BN_free>;

  /**
   * @brief Hashes the given plaintext using SHA-256.
   * @param plaintext
   * @return The SHA-256 hash of the plaintext.
   */
  sha256_t hash(const std::string_view &plaintext);

  /**
   * @brief Hashes the given plaintext using SHA-384.
   * @param plaintext Input byte string.
   * @return The SHA-384 digest of the plaintext.
   */
  sha384_t hash384(const std::string_view &plaintext);

  /**
   * @brief Derive key material using HKDF-SHA384.
   * @param ikm Input keying material.
   * @param salt Optional salt.
   * @param info Context/domain separation info.
   * @param out_len Desired output length in bytes.
   * @return Derived bytes, or empty vector on error.
   */
  aes_t hkdf_sha384(const std::string_view &ikm, const std::string_view &salt, const std::string_view &info, std::size_t out_len);

  /**
   * @brief Per-channel 256-bit AES-GCM keys derived via HKDF-SHA384 domain separation.
   */
  struct session_stream_keys_t {
    aes_t control_key;
    aes_t video_key;
    aes_t audio_key;
    aes_t mic_key;
    aes_t rtsp_key;
  };

  /**
   * @brief Derive independent 256-bit AES-GCM keys for control, video, audio, mic, and RTSP.
   */
  std::optional<session_stream_keys_t> derive_session_stream_keys(
    const aes_t &master_secret,
    const std::string_view &session_salt
  );

  /**
   * @brief Derive the AES key used by the pairing protocol.
   *
   * @param salt Random salt used when deriving the pairing secret.
   * @param pin PIN supplied by the client during pairing.
   * @return Parsed or generated OpenSSL object or PEM data.
   */
  aes_t gen_aes_key(const std::array<uint8_t, 16> &salt, const std::string_view &pin);
  /**
   * @brief Parse PEM text into an X.509 certificate object.
   *
   * @param x Certificate object or PEM text, depending on the overload.
   * @return Parsed or generated OpenSSL object or PEM data.
   */
  x509_t x509(const std::string_view &x);
  /**
   * @brief Parse PEM text into an OpenSSL private key object.
   *
   * @param k PEM text containing a private key.
   * @return Parsed or generated OpenSSL object or PEM data.
   */
  pkey_t pkey(const std::string_view &k);
  /**
   * @brief Serialize an OpenSSL object to PEM text.
   *
   * @param x509 X.509 certificate object or PEM data.
   * @return Parsed or generated OpenSSL object or PEM data.
   */
  std::string pem(x509_t &x509);
  /**
   * @brief Serialize an OpenSSL object to PEM text.
   *
   * @param pkey Private key PEM data or private key file path.
   * @return Parsed or generated OpenSSL object or PEM data.
   */
  std::string pem(pkey_t &pkey);

  /**
   * @brief Sign data with SHA-256.
   *
   * @param pkey Private key PEM data or private key file path.
   * @param data Payload or state data to serialize, deserialize, or forward.
   * @return Number of bytes written, signature bytes, or an error status depending on the overload.
   */
  std::vector<uint8_t> sign256(const pkey_t &pkey, const std::string_view &data);
  /**
   * @brief Sign data with SHA-384.
   */
  std::vector<uint8_t> sign384(const pkey_t &pkey, const std::string_view &data);
  /**
   * @brief Verify a SHA-256 signature with the certificate public key.
   *
   * @param x509 X.509 certificate object or PEM data.
   * @param data Payload or state data to serialize, deserialize, or forward.
   * @param signature Signature bytes to verify or encode.
   * @return True when the signature is valid for the supplied data.
   */
  bool verify256(const x509_t &x509, const std::string_view &data, const std::string_view &signature);
  /**
   * @brief Verify a SHA-384 signature with the certificate public key.
   */
  bool verify384(const x509_t &x509, const std::string_view &data, const std::string_view &signature);

  /**
   * @brief Generate a self-signed certificate and private key for Sunshine pairing.
   *
   * @param cn Common name to place in the generated certificate.
   * @param key_bits Size in bits of the generated RSA key.
   * @return Parsed or generated OpenSSL object or PEM data.
   */
  creds_t gen_creds(const std::string_view &cn, std::uint32_t key_bits);

  /**
   * @brief Domain-separated non-empty GCM AAD byte length and protocol version.
   */
  inline constexpr std::size_t GCM_AAD_LEN = 22;
  inline constexpr std::uint8_t GCM_AAD_VERSION = 2;

  /**
   * @brief Construct the 22-byte domain-separated AAD matching moonlight-common-c `PltBuildGcmAad`.
   */
  std::array<std::uint8_t, GCM_AAD_LEN> build_gcm_aad(
    char direction,
    char channel,
    std::uint8_t hdr_type,
    std::uint64_t seq,
    std::uint32_t wire_len
  ) noexcept;

  /**
   * @brief Replay window enforcing monotonic or 512-packet sliding-window sequence validation without wraparound.
   */
  class replay_window_t {
  public:
    static constexpr std::size_t WINDOW_SIZE = 512;

    explicit replay_window_t(bool strict_monotonic = false) noexcept:
        strict_monotonic_(strict_monotonic) {}

    bool is_replayed(std::uint32_t seq) const noexcept;
    void record(std::uint32_t seq) noexcept;

  private:
    bool strict_monotonic_ = false;
    bool initialized_ = false;
    std::uint32_t max_seq_ = 0;
    std::array<std::uint64_t, WINDOW_SIZE / 64> bitmap_ {};
  };

  /**
   * @brief Serialize an X.509 certificate to DER bytes.
   */
  std::optional<std::vector<std::uint8_t>> x509_der(const x509_t &cert);

  /**
   * @brief Compute the SHA-384 digest of an X.509 certificate in DER encoding.
   */
  std::optional<sha384_t> cert_sha384(const x509_t &cert);

  /**
   * @brief Return true if the X.509 public key satisfies CNSA 2.0 floor (EC>=384, RSA>=3072, ML-DSA, SLH-DSA).
   */
  bool is_cnsa2_compliant_cert(const x509_t &cert);

  /**
   * @brief Constant-time byte comparison.
   */
  bool constant_time_eq(std::string_view a, std::string_view b) noexcept;

  /**
   * @brief Seal plaintext with one-shot AES-256-GCM producing `[16B tag][ciphertext]`.
   */
  std::optional<std::vector<std::uint8_t>> seal_aes256_gcm(
    const aes_t &key,
    std::span<const std::uint8_t, 12> iv,
    std::string_view aad,
    std::string_view plaintext
  );

  /**
   * @brief Open `[16B tag][ciphertext]` using one-shot AES-256-GCM.
   */
  std::optional<std::vector<std::uint8_t>> open_aes256_gcm(
    const aes_t &key,
    std::span<const std::uint8_t, 12> iv,
    std::string_view aad,
    std::string_view tagged_cipher
  );

  /**
   * @brief HKDF-SHA384 subkeys derived for `/pair-v2`.
   */
  struct pair_v2_keys_t {
    aes_t k_s2c;
    aes_t k_c2s;
    aes_t k_receipt;

    void cleanse() noexcept {
      k_s2c.cleanse();
      k_c2s.cleanse();
      k_receipt.cleanse();
    }
  };

  /**
   * @brief Compute transcript hash `H_t` binding TLS certificates, nonces, salt, and `uniqueid`.
   */
  sha384_t compute_pair_v2_transcript_hash(
    std::span<const std::uint8_t, 32> salt,
    std::span<const std::uint8_t, 32> client_nonce,
    std::span<const std::uint8_t, 32> server_nonce,
    std::span<const std::uint8_t, 48> client_fp,
    std::span<const std::uint8_t, 48> server_fp,
    std::string_view unique_id
  );

  /**
   * @brief Derive directional AES-256-GCM pairing keys via HKDF-SHA384.
   */
  std::optional<pair_v2_keys_t> derive_pair_v2_keys(std::string_view pin, const sha384_t &transcript_hash);

  /**
   * @brief Generate a CNSA-aligned ECDSA P-384 + SHA-384 TLS certificate and private key pair.
   *
   * @param cn Common name to place in the generated certificate.
   * @return PEM-encoded X.509 certificate and ECDSA P-384 private key.
   */
  creds_t gen_cnsa2_tls_creds(const std::string_view &cn);

  /**
   * @brief Raw public/private keypair bytes for PQC and hybrid primitives (cleanses secret key on destruction).
   */
  struct raw_keypair_t {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> secret_key;

    raw_keypair_t() = default;

    raw_keypair_t(std::vector<std::uint8_t> pub, std::vector<std::uint8_t> sec):
        public_key(std::move(pub)),
        secret_key(std::move(sec)) {
    }

    raw_keypair_t(const raw_keypair_t &) = default;
    raw_keypair_t(raw_keypair_t &&) noexcept = default;

    raw_keypair_t &operator=(const raw_keypair_t &other) {
      if (this != &other) {
        cleanse();
        public_key = other.public_key;
        secret_key = other.secret_key;
      }
      return *this;
    }

    raw_keypair_t &operator=(raw_keypair_t &&other) noexcept {
      if (this != &other) {
        cleanse();
        public_key = std::move(other.public_key);
        secret_key = std::move(other.secret_key);
      }
      return *this;
    }

    ~raw_keypair_t() {
      cleanse();
    }

    void cleanse() noexcept {
      if (!secret_key.empty()) {
        OPENSSL_cleanse(secret_key.data(), secret_key.size());
        secret_key.clear();
      }
    }
  };

  /**
   * @brief Hybrid KEM keypair combining ML-KEM-1024 and X25519.
   */
  struct hybrid_kem_keypair_t {
    raw_keypair_t ml_kem_1024;
    raw_keypair_t x25519;
  };

  /**
   * @brief Hybrid KEM ciphertext bundle (ML-KEM-1024 ciphertext + ephemeral X25519 public key).
   */
  struct hybrid_kem_ciphertext_t {
    std::vector<std::uint8_t> ml_kem_ct;
    std::vector<std::uint8_t> x25519_eph_pub;
  };

  /**
   * @brief Hybrid KEM encapsulation result containing ciphertext and 32-byte HKDF-SHA384 shared secret.
   */
  struct hybrid_kem_encap_t {
    hybrid_kem_ciphertext_t ciphertext;
    aes_t shared_secret;
  };

  /**
   * @brief Hybrid signature keypair combining ML-DSA-87 and Ed25519.
   */
  struct hybrid_sig_keypair_t {
    raw_keypair_t ml_dsa_87;
    raw_keypair_t ed25519;
  };

  /**
   * @brief Hybrid signature bundle requiring both ML-DSA-87 and Ed25519 signatures to verify.
   */
  struct hybrid_signature_t {
    std::vector<std::uint8_t> ml_dsa_sig;
    std::vector<std::uint8_t> ed25519_sig;
  };

  /** @brief Generate an ML-KEM-1024 + X25519 hybrid KEM keypair. */
  std::optional<hybrid_kem_keypair_t> gen_hybrid_kem();

  /** @brief Encapsulate to a peer's ML-KEM-1024 + X25519 public keys, deriving 32-byte HKDF-SHA384 secret. */
  std::optional<hybrid_kem_encap_t> hybrid_kem_encapsulate(
    const std::vector<std::uint8_t> &ml_kem_pub,
    const std::vector<std::uint8_t> &x25519_pub
  );

  /** @brief Decapsulate a hybrid KEM ciphertext bundle, reproducing the 32-byte HKDF-SHA384 secret. */
  std::optional<aes_t> hybrid_kem_decapsulate(
    const hybrid_kem_keypair_t &keys,
    const hybrid_kem_ciphertext_t &ct
  );

  /** @brief Generate an ML-DSA-87 + Ed25519 hybrid signing keypair. */
  std::optional<hybrid_sig_keypair_t> gen_hybrid_sig();

  /** @brief Sign a message with both ML-DSA-87 and Ed25519. */
  std::optional<hybrid_signature_t> hybrid_sign(
    const hybrid_sig_keypair_t &keys,
    const std::string_view &message
  );

  /** @brief Verify a hybrid signature; returns true only if BOTH ML-DSA-87 and Ed25519 verify. */
  bool hybrid_verify(
    const std::vector<std::uint8_t> &ml_dsa_pub,
    const std::vector<std::uint8_t> &ed25519_pub,
    const std::string_view &message,
    const hybrid_signature_t &sig
  );

  /** @brief Generate an SLH-DSA-SHA2-256f (FIPS 205) stateless hash-based root signing keypair. */
  std::optional<raw_keypair_t> gen_slh_dsa();

  /** @brief Sign a message with SLH-DSA-SHA2-256f (FIPS 205). */
  std::optional<std::vector<std::uint8_t>> slh_dsa_sign(
    const std::vector<std::uint8_t> &secret_key_pkcs8,
    const std::string_view &message
  );

  /** @brief Verify an SLH-DSA-SHA2-256f (FIPS 205) signature. */
  bool slh_dsa_verify(
    const std::vector<std::uint8_t> &public_key,
    const std::string_view &message,
    const std::vector<std::uint8_t> &signature
  );

  /**
   * @brief Return the certificate signature bytes using the available OpenSSL length API.
   *
   * @param x Certificate containing the signature.
   * @return A view of the binary signature owned by the certificate.
   */
  std::string_view signature(const x509_t &x);

  /**
   * @brief Generate cryptographically secure random bytes.
   *
   * @param bytes Number of random bytes to generate.
   * @return Random bytes or text generated by OpenSSL.
   */
  std::string rand(std::size_t bytes);
  /**
   * @brief Generate random text from the supplied alphabet.
   *
   * @param bytes Number of random bytes to generate.
   * @param alphabet Allowed characters used for random string generation.
   * @return Random bytes or text generated by OpenSSL.
   */
  std::string rand_alphabet(std::size_t bytes, const std::string_view &alphabet = std::string_view {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!%&()=-"});

  /**
   * @brief Error returned when a presented client certificate does not match any paired identity.
   */
  inline constexpr const char UNPAIRED_CERTIFICATE_ERROR[] = "Client certificate identity is not paired";

  /**
   * @brief Owns trusted certificates and a verification context initialized for each chain.
   */
  class cert_chain_t {
  public:
    KITTY_DECL_CONSTR(cert_chain_t)

    /**
     * @brief Add a certificate to the verification chain.
     *
     * @param cert Certificate data or object used by the operation.
     */
    void add(x509_t &&cert);

    /**
     * @brief Remove all certificates from the verification chain.
     */
    void clear();

    /**
     * @brief Verify that a certificate exactly matches one stored trust anchor.
     *
     * @param cert Client certificate to verify.
     * @return `nullptr` when the exact certificate is trusted, otherwise an OpenSSL error string.
     */
    const char *verify(x509_t::element_type *cert);

  private:
    std::vector<std::pair<x509_t, x509_store_t>> _certs;
    x509_store_ctx_t _cert_ctx {X509_STORE_CTX_new()};  ///< Verification context created for each certificate chain.
  };

  namespace cipher {
    constexpr std::size_t tag_size = 16;  ///< Tag size.

    /**
     * @brief Round a byte count up to the next PKCS#7 padding boundary.
     *
     * @param size Number of bytes or elements requested.
     * @return `size` rounded up to the next PKCS#7 block boundary.
     */
    constexpr std::size_t round_to_pkcs7_padded(std::size_t size) {
      return ((size + 15) / 16) * 16;
    }

    /**
     * @brief AES-GCM encrypt/decrypt context pair used for GameStream messages.
     */
    class cipher_t {
    public:
      cipher_t() = default;

      /**
       * @brief Construct a cipher context pair with key material and padding mode.
       *
       * @param decrypt Decryption context.
       * @param encrypt Encryption context.
       * @param key_material AES key bytes.
       * @param use_padding Whether block padding is enabled.
       */
      cipher_t(cipher_ctx_t decrypt, cipher_ctx_t encrypt, aes_t key_material, bool use_padding):
          decrypt_ctx {std::move(decrypt)},
          encrypt_ctx {std::move(encrypt)},
          key {std::move(key_material)},
          padding {use_padding} {
      }

      /**
       * @brief Move-construct a cipher context pair.
       */
      cipher_t(cipher_t &&) noexcept = default;

      /**
       * @brief Move-assign a cipher context pair after cleansing any previous key material.
       *
       * @param other Source cipher state.
       * @return This cipher.
       */
      cipher_t &operator=(cipher_t &&other) noexcept {
        if (this != &other) {
          cleanse_key();
          decrypt_ctx = std::move(other.decrypt_ctx);
          encrypt_ctx = std::move(other.encrypt_ctx);
          key = std::move(other.key);
          padding = other.padding;
        }
        return *this;
      }

      /**
       * @brief Cleanse any retained AES key material on destruction.
       */
      ~cipher_t() {
        cleanse_key();
      }

      /**
       * @brief Zero and clear any retained AES key material.
       */
      void cleanse_key() noexcept {
        if (!key.empty()) {
          OPENSSL_cleanse(key.data(), key.size());
          key.clear();
        }
      }

      cipher_ctx_t decrypt_ctx;  ///< Decrypt ctx.
      cipher_ctx_t encrypt_ctx;  ///< Encrypt ctx.

      aes_t key;  ///< AES key used by the cipher context.

      bool padding {};  ///< Enables block padding for the cipher.
    };

    /**
     * @brief AES-ECB cipher helper used by pairing and stream encryption code.
     */
    class ecb_t: public cipher_t {
    public:
      ecb_t() = default;
      /**
       * @brief Construct an AES-ECB cipher helper with key material.
       */
      ecb_t(ecb_t &&) noexcept = default;
      /**
       * @brief Assign state from another instance while preserving ownership semantics.
       *
       * @return Reference or value produced by the operator.
       */
      ecb_t &operator=(ecb_t &&) noexcept = default;

      /**
       * @brief Explicitly construct an AES-ECB cipher helper with key material.
       *
       * @param key_material AES key material used to initialize the cipher.
       * @param use_padding Whether the cipher should use block padding.
       */
      explicit ecb_t(const aes_t &key_material, bool use_padding = true);

      /**
       * @brief Encrypt plaintext into the supplied ciphertext buffer.
       *
       * @param plaintext Plaintext bytes to encrypt.
       * @param cipher Ciphertext bytes to decrypt or output buffer for encryption.
       * @return Number of bytes written, signature bytes, or an error status depending on the overload.
       */
      int encrypt(const std::string_view &plaintext, std::vector<std::uint8_t> &cipher);
      /**
       * @brief Decrypt ciphertext into the supplied plaintext buffer.
       *
       * @param cipher Ciphertext bytes to decrypt or output buffer for encryption.
       * @param plaintext Plaintext bytes to encrypt.
       * @return Number of bytes written, signature bytes, or an error status depending on the overload.
       */
      int decrypt(const std::string_view &cipher, std::vector<std::uint8_t> &plaintext);
    };

    /**
     * @brief AES-GCM cipher helper that encrypts and authenticates payloads.
     */
    class gcm_t: public cipher_t {
    public:
      gcm_t() = default;
      /**
       * @brief Construct an AES-GCM cipher helper with key material and IV state.
       */
      gcm_t(gcm_t &&) noexcept = default;
      /**
       * @brief Assign state from another instance while preserving ownership semantics.
       *
       * @return Reference or value produced by the operator.
       */
      gcm_t &operator=(gcm_t &&) noexcept = default;

      /**
       * @brief Explicitly construct an AES-GCM cipher helper with key material and IV state.
       *
       * @param key_material AES key material used to initialize the cipher.
       * @param use_padding Whether the cipher should use block padding.
       */
      explicit gcm_t(const crypto::aes_t &key_material, bool use_padding = true);

      /**
       * @brief Encrypts the plaintext using AES GCM mode.
       * @param plaintext The plaintext data to be encrypted.
       * @param tag The buffer where the GCM tag will be written.
       * @param ciphertext The buffer where the resulting ciphertext will be written.
       * @param iv The initialization vector to be used for the encryption.
       * @return The total length of the ciphertext and GCM tag. Returns -1 in case of an error.
       */
      int encrypt(const std::string_view &plaintext, std::uint8_t *tag, std::uint8_t *ciphertext, aes_t *iv);

      /**
       * @brief Encrypts the plaintext using AES GCM mode.
       * length of cipher must be at least: round_to_pkcs7_padded(plaintext.size()) + crypto::cipher::tag_size
       * @param plaintext The plaintext data to be encrypted.
       * @param tagged_cipher The buffer where the resulting ciphertext and GCM tag will be written.
       * @param iv The initialization vector to be used for the encryption.
       * @return The total length of the ciphertext and GCM tag written into tagged_cipher. Returns -1 in case of an error.
       */
      int encrypt(const std::string_view &plaintext, std::uint8_t *tagged_cipher, aes_t *iv);

      /**
       * @brief Decrypt ciphertext into the supplied plaintext buffer.
       *
       * @param cipher Ciphertext bytes to decrypt or output buffer for encryption.
       * @param plaintext Plaintext bytes to encrypt.
       * @param iv Initialization vector for the cipher operation.
       * @return Number of bytes written, signature bytes, or an error status depending on the overload.
       */
      int decrypt(const std::string_view &cipher, std::vector<std::uint8_t> &plaintext, aes_t *iv);

      /**
       * @brief Encrypt with additional authenticated data (AAD) that is authenticated but not encrypted.
       * @param plaintext The plaintext data to be encrypted.
       * @param tag The buffer where the 16-byte GCM tag will be written.
       * @param ciphertext The buffer where the ciphertext (same length as the plaintext) will be written.
       * @param iv The initialization vector to be used for the encryption.
       * @param aad Additional authenticated data.
       * @return The ciphertext length, or -1 in case of an error.
       */
      int encrypt(const std::string_view &plaintext, std::uint8_t *tag, std::uint8_t *ciphertext, aes_t *iv, const std::string_view &aad);

      /**
       * @brief Encrypt with AAD writing `[16-byte tag][ciphertext]` into `tagged_cipher`.
       */
      int encrypt(const std::string_view &plaintext, std::uint8_t *tagged_cipher, aes_t *iv, const std::string_view &aad);

      /**
       * @brief Authenticate and decrypt `[tag][ciphertext]` with additional authenticated data (AAD).
       * @param tagged_cipher GCM tag followed by the ciphertext; must be at least `tag_size` bytes.
       * @param plaintext Receives the plaintext.
       * @param iv The initialization vector used for the encryption.
       * @param aad Additional authenticated data.
       * @return 0 on success, or -1 when the input is too short or authentication fails.
       */
      int decrypt(const std::string_view &tagged_cipher, std::vector<std::uint8_t> &plaintext, aes_t *iv, const std::string_view &aad);
    };

    /**
     * @brief AES-CBC cipher helper used for block-mode encryption and decryption.
     */
    class cbc_t: public cipher_t {
    public:
      cbc_t() = default;
      /**
       * @brief Construct an AES-CBC cipher helper with key material and IV state.
       */
      cbc_t(cbc_t &&) noexcept = default;
      /**
       * @brief Assign state from another instance while preserving ownership semantics.
       *
       * @return Reference or value produced by the operator.
       */
      cbc_t &operator=(cbc_t &&) noexcept = default;

      /**
       * @brief Explicitly construct an AES-CBC cipher helper with key material and IV state.
       *
       * @param key_material AES key material used to initialize the cipher.
       * @param use_padding Whether the cipher should use block padding.
       */
      explicit cbc_t(const crypto::aes_t &key_material, bool use_padding = true);

      /**
       * @brief Encrypts the plaintext using AES CBC mode.
       * length of cipher must be at least: round_to_pkcs7_padded(plaintext.size())
       * @param plaintext The plaintext data to be encrypted.
       * @param cipher The buffer where the resulting ciphertext will be written.
       * @param iv The initialization vector to be used for the encryption.
       * @return The total length of the ciphertext written into cipher. Returns -1 in case of an error.
       */
      int encrypt(const std::string_view &plaintext, std::uint8_t *cipher, aes_t *iv);
    };
  }  // namespace cipher
}  // namespace crypto
