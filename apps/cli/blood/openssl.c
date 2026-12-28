// Blood 0.0.25's AES-GCM API only supports 12-byte IVs. Vaultly uses 16.
// Keep the OpenSSL context and unauthenticated plaintext inside this adapter.
#include <limits.h>
#include <openssl/opensslconf.h>
#ifndef OPENSSL_THREADS
#error "Vaultly requires OpenSSL with thread support"
#endif
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <string.h>

int vaultly_derive(const unsigned char *password, size_t n,
                   const unsigned char *salt, size_t s, uint32_t rounds,
                   unsigned char *key, size_t k) {
    if (n > INT_MAX || s != 32 || k != 32 ||
        rounds < 600000 || rounds > 50000000) return 0;
    int ok = PKCS5_PBKDF2_HMAC((const char *)password, (int)n, salt, 32,
                                (int)rounds, EVP_sha256(), 32, key);
    if (ok != 1) OPENSSL_cleanse(key, k);
    return ok == 1;
}

// Wire buffer is IV || ciphertext || authentication tag.
int vaultly_seal(const unsigned char *key, size_t k,
                 const unsigned char *aad, size_t a,
                 const unsigned char *plain, size_t n,
                 unsigned char *out, size_t size) {
    if (k != 32 || n > INT_MAX || a > INT_MAX || size != n + 32) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int count = 0, final = 0;
    int ok = ctx && RAND_bytes(out, 16) == 1 &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, out) == 1 &&
        (!a || EVP_EncryptUpdate(ctx, NULL, &count, aad, (int)a) == 1) &&
        (!n || (EVP_EncryptUpdate(ctx, out + 16, &count, plain, (int)n) == 1 && count == (int)n)) &&
        EVP_EncryptFinal_ex(ctx, out + 16 + n, &final) == 1 && final == 0 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + 16 + n) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int vaultly_open(const unsigned char *key, size_t k,
                 const unsigned char *aad, size_t a,
                 const unsigned char *wire, size_t size,
                 unsigned char *out, size_t n) {
    if (k != 32 || n > INT_MAX || a > INT_MAX || size != n + 32) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *tmp = OPENSSL_malloc(n + 16);
    int count = 0, final = 0;
    int ok = ctx && tmp &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, wire) == 1 &&
        (!a || EVP_DecryptUpdate(ctx, NULL, &count, aad, (int)a) == 1) &&
        (!n || (EVP_DecryptUpdate(ctx, tmp, &count, wire + 16, (int)n) == 1 && count == (int)n)) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(wire + 16 + n)) == 1 &&
        EVP_DecryptFinal_ex(ctx, tmp + n, &final) == 1 && final == 0;
    if (ok && n) memcpy(out, tmp, n);
    OPENSSL_clear_free(tmp, n + 16);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// Use a discrete HMAC key per purpose. Never return the derived key to a
// caller or use it as an identifier.
int vaultly_mac(const unsigned char *key, size_t k,
                const unsigned char *purpose, size_t p,
                const unsigned char *body, size_t n,
                unsigned char *tag, size_t m) {
    if (k != 32 || !p || m != 32) return 0;
    unsigned char derived[32];
    unsigned int len = 0;
    int ok = HMAC(EVP_sha256(), key, 32, purpose, p, derived, &len) && len == 32 &&
        HMAC(EVP_sha256(), derived, 32, body, n, tag, &len) && len == 32;
    OPENSSL_cleanse(derived, sizeof(derived));
    if (!ok) OPENSSL_cleanse(tag, m);
    return ok;
}

int vaultly_equal(const unsigned char *a, size_t m,
                  const unsigned char *b, size_t n) {
    return m == n && (!n || CRYPTO_memcmp(a, b, n) == 0);
}

// WebAuthn ES256 uses a SEC1 uncompressed P-256 public point and a DER
// ECDSA signature. Bind that point to the named curve before verification.
#include <openssl/x509.h>

static EVP_PKEY *passkey(const unsigned char *point, size_t n) {
    if (n != 65 || point[0] != 4) return NULL;
    unsigned char spki[91] = {
        0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,
        0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00
    };
    memcpy(spki + 26, point, n);
    const unsigned char *p = spki;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &p, sizeof spki);
    if (!key) return NULL;
    EVP_PKEY_CTX *check = EVP_PKEY_CTX_new(key, NULL);
    int ok = check && EVP_PKEY_public_check(check) == 1;
    EVP_PKEY_CTX_free(check);
    if (!ok) { EVP_PKEY_free(key); return NULL; }
    return key;
}

int vaultly_passkey_valid(const unsigned char *point, size_t n) {
    EVP_PKEY *key = passkey(point, n);
    if (!key) return 0;
    EVP_PKEY_free(key);
    return 1;
}

int vaultly_verify_passkey(const unsigned char *point, size_t n,
                           const unsigned char *data, size_t len,
                           const unsigned char *signature, size_t sig_len) {
    EVP_PKEY *key = passkey(point, n);
    if (!key) return 0;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = md && EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, key) == 1 &&
        EVP_DigestVerify(md, signature, sig_len, data, len) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return ok;
}
