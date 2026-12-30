/*
 * Blueblood MTProto 2.0 cryptographic C shim (AWS-LC EVP/AEAD/BN + x86-64 AES-NI).
 *
 * EXPERIMENTAL / UNAUDITED: This code—including the custom x86-64 AES-NI
 * AES-256-IGE implementation (`ige_ni`)—has not undergone an independent
 * security audit. Treat it as testing-only until reviewed.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/base.h>
#include <openssl/bn.h>
#include <openssl/cipher.h>
#include <openssl/crypto.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#ifndef OPENSSL_IS_AWSLC
#error "mtproto_crypto.c requires AWS-LC headers"
#endif
#ifndef BORINGSSL_PREFIX
#error "mtproto_crypto.c requires symbol-prefixed AWS-LC headers"
#endif
#ifndef OPENSSL_THREADS
#error "mtproto_crypto.c requires AWS-LC built with thread support"
#endif

/* Refuse accidental variable-time modular exponentiation in this translation unit. */
#undef BN_mod_exp

#if defined(__x86_64__) || defined(_M_X64)
#define BB_X86 1
#include <cpuid.h>
#include <immintrin.h>
#endif

enum { BB_OK = 1, BB_TRAP = 0, BB_E_ARG = -1, BB_E_AUTH = -2, BB_E_BACKEND = -3 };
/* bb_dh_validate and bb_srp_answer: which Telegram group security check failed. */
enum { BB_E_DH_PRIME = -10, BB_E_DH_G = -11, BB_E_DH_PUBLIC = -12 };
/* bb_srp_answer only: A or u came out zero, so draw a new `a`. */
enum { BB_E_SRP_RETRY = -13 };
enum { BB_KERNEL_EVP = 1, BB_KERNEL_AESNI = 2 };

static const uint8_t BB_EMPTY = 0;
static inline const uint8_t *bb_nonnull(const uint8_t *p, size_t n) { return n ? p : &BB_EMPTY; }

typedef struct bb_key {
    uint8_t auth_key[256];
    EVP_MD_CTX *md;
    EVP_CIPHER_CTX *cc;
    uint32_t kernel;
} bb_key;

typedef struct bb_ctr {
    EVP_CIPHER_CTX *ctx;
} bb_ctr;

static uint32_t detect_kernel(void) {
#ifdef BB_X86
    unsigned a, b, c, d;
    if (__get_cpuid(1, &a, &b, &c, &d) && (c & bit_AES)) return BB_KERNEL_AESNI;
#endif
    return BB_KERNEL_EVP;
}

void bb_key_free(bb_key *k) {
    if (!k) return;
    EVP_CIPHER_CTX_free(k->cc);
    EVP_MD_CTX_free(k->md);
    OPENSSL_clear_free(k, sizeof *k);
}

/* force_kernel: 0 = auto; 1 = portable EVP; 2 = x86 AES-NI (if CPU supports it). */
bb_key *bb_key_new(const uint8_t *ak, size_t n, uint32_t force, uint8_t key_id[8], uint8_t aux_hash[8]) {
    uint8_t sha1[20];
    uint32_t best = detect_kernel();
    if (!ak || n != 256 || !key_id || !aux_hash || force > best) return NULL;
    bb_key *k = OPENSSL_zalloc(sizeof *k);
    if (!k) return NULL;
    k->md = EVP_MD_CTX_new();
    k->cc = EVP_CIPHER_CTX_new();
    if (!k->md || !k->cc ||
        !EVP_Digest(ak, 256, sha1, NULL, EVP_sha1(), NULL) ||
        !EVP_DigestInit_ex(k->md, EVP_sha256(), NULL)) {
        OPENSSL_cleanse(sha1, sizeof sha1);
        bb_key_free(k);
        ERR_clear_error();
        return NULL;
    }
    memcpy(k->auth_key, ak, 256);
    memcpy(aux_hash, sha1, 8);
    memcpy(key_id, sha1 + 12, 8);
    OPENSSL_cleanse(sha1, sizeof sha1);
    k->kernel = force ? force : best;
    return k;
}

uint32_t bb_key_kernel(const bb_key *k) { return k ? k->kernel : 0; }

/* Internal clone for C-ABI sessions: copies key C-heap to C-heap with fresh EVP contexts. */
__attribute__((visibility("hidden")))
bb_key *bb_key_clone(const bb_key *src, uint8_t key_id[8], uint8_t aux_hash[8]) {
    if (!src) return NULL;
    return bb_key_new(src->auth_key, sizeof src->auth_key, src->kernel, key_id, aux_hash);
}

/* Only for the session store. The caller wipes its transient plaintext. */
__attribute__((visibility("hidden")))
int bb_store_key_bytes(const bb_key *k, uint8_t *out, size_t len) {
    if (!k || !out || len != sizeof k->auth_key) return BB_E_ARG;
    memcpy(out, k->auth_key, len);
    return BB_OK;
}

static int sha2(bb_key *k, const uint8_t *a, size_t al, const uint8_t *b, size_t bl, uint8_t out[32]) {
    return EVP_DigestInit_ex(k->md, EVP_sha256(), NULL)
        && EVP_DigestUpdate(k->md, a, al)
        && EVP_DigestUpdate(k->md, b, bl)
        && EVP_DigestFinal_ex(k->md, out, NULL);
}

/* out = AES key (32) || IGE iv (32) */
static int kdf(bb_key *k, uint32_t x, const uint8_t mk[16], uint8_t out[64]) {
    uint8_t a[32], b[32];
    const uint8_t *ak = k->auth_key;
    int ok = sha2(k, mk, 16, ak + x, 36, a) && sha2(k, ak + 40 + x, 36, mk, 16, b);
    if (ok) {
        memcpy(out, a, 8);
        memcpy(out + 8, b + 8, 16);
        memcpy(out + 24, a + 24, 8);
        memcpy(out + 32, b, 8);
        memcpy(out + 40, a + 8, 16);
        memcpy(out + 56, b + 24, 8);
    }
    OPENSSL_cleanse(a, sizeof a);
    OPENSSL_cleanse(b, sizeof b);
    return ok;
}

static inline void x16(uint8_t *d, const uint8_t *a, const uint8_t *b) {
    uint64_t p[2], q[2];
    memcpy(p, a, 16);
    memcpy(q, b, 16);
    p[0] ^= q[0];
    p[1] ^= q[1];
    memcpy(d, p, 16);
}

/* Portable IGE-encrypt via single CBC pass: q[i] = p[i] ^ p[i-2], c[i] = cbc[i] ^ p[i-1]. */
static int ige_enc_evp(bb_key *k, uint8_t *buf, size_t len, const uint8_t kv[64]) {
    enum { CH = 4096 };
    uint8_t q[CH], p1[16], p2[16] = {0}, t[16];
    int n = 0;
    int ok = EVP_EncryptInit_ex(k->cc, EVP_aes_256_cbc(), NULL, kv, kv + 32)
          && EVP_CIPHER_CTX_set_padding(k->cc, 0);
    memcpy(p1, kv + 48, 16);
    for (size_t off = 0; ok && off < len;) {
        size_t m = len - off < CH ? len - off : CH;
        uint8_t s1[16], s2[16];
        memcpy(s1, p1, 16);
        memcpy(s2, p2, 16);
        for (size_t i = 0; i < m; i += 16) {
            x16(q + i, buf + off + i, s2);
            memcpy(s2, s1, 16);
            memcpy(s1, buf + off + i, 16);
        }
        ok = EVP_EncryptUpdate(k->cc, q, &n, q, (int)m) && (size_t)n == m;
        for (size_t i = 0; ok && i < m; i += 16) {
            memcpy(t, buf + off + i, 16);
            x16(buf + off + i, q + i, p1);
            memcpy(p1, t, 16);
        }
        memcpy(p2, s2, 16);
        OPENSSL_cleanse(s1, sizeof s1);
        OPENSSL_cleanse(s2, sizeof s2);
        off += m;
    }
    OPENSSL_cleanse(q, sizeof q);
    OPENSSL_cleanse(p1, sizeof p1);
    OPENSSL_cleanse(p2, sizeof p2);
    OPENSSL_cleanse(t, sizeof t);
    EVP_CIPHER_CTX_reset(k->cc);
    return ok;
}

static int ige_dec_evp(bb_key *k, uint8_t *buf, size_t len, const uint8_t kv[64]) {
    uint8_t c1[16], c[16], p1[16], t[16];
    int n = 0;
    int ok = EVP_DecryptInit_ex(k->cc, EVP_aes_256_ecb(), NULL, kv, NULL)
          && EVP_CIPHER_CTX_set_padding(k->cc, 0);
    memcpy(c1, kv + 32, 16);
    memcpy(p1, kv + 48, 16);
    for (size_t off = 0; ok && off < len; off += 16) {
        memcpy(c, buf + off, 16);
        x16(t, c, p1);
        ok = EVP_DecryptUpdate(k->cc, t, &n, t, 16) && n == 16;
        x16(p1, t, c1);
        memcpy(buf + off, p1, 16);
        memcpy(c1, c, 16);
    }
    OPENSSL_cleanse(p1, sizeof p1);
    OPENSSL_cleanse(t, sizeof t);
    EVP_CIPHER_CTX_reset(k->cc);
    return ok;
}

#ifdef BB_X86
#define NI __attribute__((target("aes,sse2")))
NI static inline __m128i xs(__m128i a) {
    a = _mm_xor_si128(a, _mm_slli_si128(a, 4));
    return _mm_xor_si128(a, _mm_slli_si128(a, 8));
}
NI static void expand(const uint8_t *key, __m128i r[15]) {
    r[0] = _mm_loadu_si128((const void *)key);
    r[1] = _mm_loadu_si128((const void *)(key + 16));
#define EV(i, rc) r[i] = _mm_xor_si128(xs(r[i - 2]), _mm_shuffle_epi32(_mm_aeskeygenassist_si128(r[i - 1], rc), 0xff))
#define OD(i)     r[i] = _mm_xor_si128(xs(r[i - 2]), _mm_shuffle_epi32(_mm_aeskeygenassist_si128(r[i - 1], 0), 0xaa))
    EV(2, 1); OD(3); EV(4, 2); OD(5); EV(6, 4); OD(7); EV(8, 8);
    OD(9); EV(10, 16); OD(11); EV(12, 32); OD(13); EV(14, 64);
#undef EV
#undef OD
}
NI static void ige_ni(int enc, uint8_t *buf, size_t len, const uint8_t kv[64]) {
    __m128i e[15], r[15];
    expand(kv, e);
    __m128i a = _mm_loadu_si128((const void *)(kv + 32));
    __m128i b = _mm_loadu_si128((const void *)(kv + 48));
    if (enc) {
        for (size_t o = 0; o < len; o += 16) {
            __m128i p = _mm_loadu_si128((const void *)(buf + o));
            __m128i s = _mm_xor_si128(_mm_xor_si128(p, a), e[0]);
            for (int i = 1; i < 14; i++) s = _mm_aesenc_si128(s, e[i]);
            a = _mm_xor_si128(_mm_aesenclast_si128(s, e[14]), b);
            b = p;
            _mm_storeu_si128((void *)(buf + o), a);
        }
    } else {
        r[0] = e[14];
        r[14] = e[0];
        for (int i = 1; i < 14; i++) r[i] = _mm_aesimc_si128(e[14 - i]);
        for (size_t o = 0; o < len; o += 16) {
            __m128i c = _mm_loadu_si128((const void *)(buf + o));
            __m128i s = _mm_xor_si128(_mm_xor_si128(c, b), r[0]);
            for (int i = 1; i < 14; i++) s = _mm_aesdec_si128(s, r[i]);
            b = _mm_xor_si128(_mm_aesdeclast_si128(s, r[14]), a);
            a = c;
            _mm_storeu_si128((void *)(buf + o), b);
        }
        OPENSSL_cleanse(r, sizeof r);
    }
    OPENSSL_cleanse(e, sizeof e);
}
#endif

static int ige(bb_key *k, int enc, uint8_t *buf, size_t len, const uint8_t kv[64]) {
#ifdef BB_X86
    if (k->kernel == BB_KERNEL_AESNI) {
        ige_ni(enc, buf, len, kv);
        return 1;
    }
#endif
    return enc ? ige_enc_evp(k, buf, len, kv) : ige_dec_evp(k, buf, len, kv);
}

static int args_ok(uint32_t x, size_t len) {
    return (x == 0 || x == 8) && len > 0 && (len & 15) == 0;
}

/* Failure postcondition: buf is all zero so neither plaintext nor partial ciphertext leaks. */
int32_t bb_seal(bb_key *k, uint32_t x, uint8_t *buf, size_t len, uint8_t *mk) {
    if (!k || !buf || !mk || !args_ok(x, len)) return BB_E_ARG;
    uint8_t h[32], kv[64];
    int ok = sha2(k, k->auth_key + 88 + x, 32, buf, len, h)
          && kdf(k, x, h + 8, kv)
          && ige(k, 1, buf, len, kv);
    if (ok) {
        memcpy(mk, h + 8, 16);
    } else {
        OPENSSL_cleanse(buf, len);
        memset(mk, 0, 16);
        ERR_clear_error();
    }
    OPENSSL_cleanse(kv, sizeof kv);
    OPENSSL_cleanse(h, sizeof h);
    return ok ? BB_OK : BB_E_BACKEND;
}

/* Failure postcondition on BB_E_AUTH / BB_E_BACKEND: buf is zeroed. BB_E_ARG leaves buf untouched. */
int32_t bb_open(bb_key *k, uint32_t x, const uint8_t *mk, uint8_t *buf, size_t len) {
    if (!k || !mk || !buf || !args_ok(x, len)) return BB_E_ARG;
    uint8_t h[32], kv[64];
    int ok = kdf(k, x, mk, kv)
          && ige(k, 0, buf, len, kv)
          && sha2(k, k->auth_key + 88 + x, 32, buf, len, h);
    int rc = !ok ? BB_E_BACKEND : (CRYPTO_memcmp(h + 8, mk, 16) != 0 ? BB_E_AUTH : BB_OK);
    if (rc != BB_OK) {
        OPENSSL_cleanse(buf, len);
        if (!ok) ERR_clear_error();
    }
    OPENSSL_cleanse(kv, sizeof kv);
    OPENSSL_cleanse(h, sizeof h);
    return rc;
}

/* Streaming in-place AWS-LC EVP AES-256-CTR for Telegram Obfuscated transport. */
void bb_ctr_free(bb_ctr *c) {
    if (!c) return;
    EVP_CIPHER_CTX_free(c->ctx);
    OPENSSL_clear_free(c, sizeof *c);
}

bb_ctr *bb_ctr_new(const uint8_t *key, size_t klen, const uint8_t *iv, size_t ivlen) {
    if (!key || klen != 32 || !iv || ivlen != 16) return NULL;
    bb_ctr *c = OPENSSL_zalloc(sizeof *c);
    if (!c) return NULL;
    c->ctx = EVP_CIPHER_CTX_new();
    if (!c->ctx || !EVP_EncryptInit_ex(c->ctx, EVP_aes_256_ctr(), NULL, key, iv)) {
        bb_ctr_free(c);
        ERR_clear_error();
        return NULL;
    }
    return c;
}

int32_t bb_ctr_apply(bb_ctr *c, uint8_t *buf, size_t len) {
    if (!c || (!buf && len > 0)) return BB_E_ARG;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > (1u << 30)) chunk = (1u << 30);
        int outl = 0;
        if (!EVP_EncryptUpdate(c->ctx, buf + off, &outl, buf + off, (int)chunk) ||
            (size_t)outl != chunk) {
            ERR_clear_error();
            return BB_E_BACKEND;
        }
        off += chunk;
    }
    return BB_OK;
}

/* ------------------------------------------------------------------------- */
/* Authorization-key exchange primitives (one-shot EVP hashes, raw IGE, BN). */
/* All big integers are big-endian. AWS-LC zeroes allocations on free.       */
/* Hash, IGE and modexp failures, bad arguments included, zero the output.   */
/* ------------------------------------------------------------------------- */

static int32_t digest(const EVP_MD *md, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    if (!out || (!data && len > 0) || out_len != EVP_MD_size(md)) {
        if (out && out_len) OPENSSL_cleanse(out, out_len);
        return BB_E_ARG;
    }
    if (EVP_Digest(bb_nonnull(data, len), len, out, NULL, md, NULL)) return BB_OK;
    OPENSSL_cleanse(out, out_len);
    ERR_clear_error();
    return BB_E_BACKEND;
}

int32_t bb_sha1(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    return digest(EVP_sha1(), data, len, out, out_len);
}

int32_t bb_sha256(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    return digest(EVP_sha256(), data, len, out, out_len);
}

/* Only for the legacy InputFile.md5_checksum field. MD5 protects nothing. */
int32_t bb_md5(const uint8_t *data, size_t len, uint8_t out[16]) {
    return digest(EVP_md5(), data, len, out, 16);
}

enum { BB_GCM_KEY = 32, BB_GCM_NONCE = 12, BB_GCM_TAG = 16, BB_GCM_MAX = 1 << 30 };

/* AES-256-GCM via AWS-LC EVP_AEAD. out = ciphertext || tag, so out_len == len + 16.
 * On failure out is zeroed. */
int32_t bb_gcm_seal(const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len,
                    const uint8_t *aad, size_t aad_len, const uint8_t *data, size_t len,
                    uint8_t *out, size_t out_len) {
    if (!key || key_len != BB_GCM_KEY || !nonce || nonce_len != BB_GCM_NONCE || (!aad && aad_len) ||
        aad_len > BB_GCM_MAX || !data || !len || len > BB_GCM_MAX || !out || out_len != len + BB_GCM_TAG) {
        if (out && out_len) OPENSSL_cleanse(out, out_len);
        return BB_E_ARG;
    }
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    size_t written = 0;
    int ok = EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, key_len, BB_GCM_TAG, NULL) == 1
          && EVP_AEAD_CTX_seal(&ctx, out, &written, out_len, nonce, nonce_len,
                               data, len, bb_nonnull(aad, aad_len), aad_len) == 1
          && written == out_len;
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(&ctx, sizeof ctx);
    if (!ok) {
        OPENSSL_cleanse(out, out_len);
        ERR_clear_error();
    }
    return ok ? BB_OK : BB_E_BACKEND;
}

/* Inverse of bb_gcm_seal: data = ciphertext || tag. Unverified plaintext never leaves: any failure
 * zeroes out. */
int32_t bb_gcm_open(const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len,
                    const uint8_t *aad, size_t aad_len, const uint8_t *data, size_t len,
                    uint8_t *out, size_t out_len) {
    if (!key || key_len != BB_GCM_KEY || !nonce || nonce_len != BB_GCM_NONCE || (!aad && aad_len) ||
        aad_len > BB_GCM_MAX || !data || !out || !out_len || out_len > BB_GCM_MAX ||
        len != out_len + BB_GCM_TAG) {
        if (out && out_len) OPENSSL_cleanse(out, out_len);
        return BB_E_ARG;
    }
    ERR_clear_error();
    int32_t rc = BB_E_BACKEND;
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, key_len, BB_GCM_TAG, NULL) == 1) {
        if (EVP_AEAD_CTX_open_gather(&ctx, out, nonce, nonce_len, data, out_len,
                                     data + out_len, BB_GCM_TAG,
                                     bb_nonnull(aad, aad_len), aad_len) == 1) {
            rc = BB_OK;
        } else {
            uint32_t err = ERR_peek_last_error();
            rc = (ERR_GET_LIB(err) == ERR_LIB_CIPHER && ERR_GET_REASON(err) == CIPHER_R_BAD_DECRYPT)
               ? BB_E_AUTH
               : BB_E_BACKEND;
        }
    }
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(&ctx, sizeof ctx);
    if (rc != BB_OK) OPENSSL_cleanse(out, out_len);
    ERR_clear_error();
    return rc;
}

/* In-place AES-256-IGE with an explicit key (32B) and iv (32B). On failure buf is zeroed. */
static int32_t ige_raw(int enc, const uint8_t *key, size_t key_len, const uint8_t *iv, size_t iv_len,
                       uint8_t *buf, size_t len) {
    if (!key || key_len != 32 || !iv || iv_len != 32 || !buf || !args_ok(0, len)) {
        if (buf && len) OPENSSL_cleanse(buf, len);
        return BB_E_ARG;
    }
    uint8_t kv[64];
#ifdef BB_X86
    if (detect_kernel() == BB_KERNEL_AESNI) {
        memcpy(kv, key, 32);
        memcpy(kv + 32, iv, 32);
        ige_ni(enc, buf, len, kv);
        OPENSSL_cleanse(kv, sizeof kv);
        return BB_OK;
    }
#endif
    bb_key *k = OPENSSL_zalloc(sizeof *k);
    int ok = 0;
    if (k) {
        k->kernel = BB_KERNEL_EVP;
        k->cc = EVP_CIPHER_CTX_new();
        memcpy(kv, key, 32);
        memcpy(kv + 32, iv, 32);
        ok = k->cc && ige(k, enc, buf, len, kv);
        OPENSSL_cleanse(kv, sizeof kv);
        bb_key_free(k);
    }
    if (!ok) {
        OPENSSL_cleanse(buf, len);
        ERR_clear_error();
    }
    return ok ? BB_OK : BB_E_BACKEND;
}

int32_t bb_ige_encrypt_raw(const uint8_t *key, size_t key_len, const uint8_t *iv, size_t iv_len,
                           uint8_t *buf, size_t len) {
    return ige_raw(1, key, key_len, iv, iv_len, buf, len);
}

int32_t bb_ige_decrypt_raw(const uint8_t *key, size_t key_len, const uint8_t *iv, size_t iv_len,
                           uint8_t *buf, size_t len) {
    return ige_raw(0, key, key_len, iv, iv_len, buf, len);
}

enum { BB_MODEXP_MAX = 1024, BB_DH_BYTES = 256, BB_DH_MARGIN_BITS = 2048 - 64 };

/*
 * out = base^exp mod m, left-padded with zeros to out_len. m must be odd and > 1.
 * AWS-LC requires calling BN_mod_exp_mont_consttime explicitly (BN_FLG_CONSTTIME is a no-op)
 * and requires 0 <= base < m, so unreduced bases are reduced before exponentiation.
 */
int32_t bb_modexp(const uint8_t *base, size_t base_len, const uint8_t *exp, size_t exp_len,
                  const uint8_t *mod, size_t mod_len, uint8_t *out, size_t out_len) {
    if (!base || !exp || !mod || !out || !base_len || !exp_len || !mod_len || !out_len ||
        base_len > BB_MODEXP_MAX || exp_len > BB_MODEXP_MAX || mod_len > BB_MODEXP_MAX ||
        out_len > BB_MODEXP_MAX) {
        if (out && out_len) OPENSSL_cleanse(out, out_len);
        return BB_E_ARG;
    }
    int32_t rc = BB_E_BACKEND;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *b = BN_new(), *e = BN_new(), *r = BN_new(), *m = BN_new();
    if (ctx && b && e && r && m && BN_bin2bn(base, base_len, b) &&
        BN_bin2bn(exp, exp_len, e) && BN_bin2bn(mod, mod_len, m)) {
        if (!BN_is_odd(m) || BN_is_one(m) || BN_num_bytes(m) > out_len) {
            rc = BB_E_ARG;
        } else {
            int reduced = BN_cmp(b, m) < 0 || BN_nnmod(b, b, m, ctx);
            if (reduced && BN_mod_exp_mont_consttime(r, b, e, m, ctx, NULL) &&
                BN_bn2bin_padded(out, out_len, r)) {
                rc = BB_OK;
            }
        }
    }
    if (rc != BB_OK) {
        OPENSSL_cleanse(out, out_len);
        ERR_clear_error();
    }
    BN_clear_free(b);
    BN_clear_free(e);
    BN_clear_free(r);
    BN_free(m);
    BN_CTX_free(ctx);
    return rc;
}

/* 1 if 2^(2048-64) <= x <= p - 2^(2048-64), 0 if outside, -1 on backend error. */
static int public_in_range(const BIGNUM *p, const BIGNUM *x) {
    int in = -1;
    BIGNUM *lo = BN_new(), *hi = BN_new();
    if (lo && hi && BN_set_bit(lo, BB_DH_MARGIN_BITS) && BN_sub(hi, p, lo)) {
        in = BN_cmp(x, lo) >= 0 && BN_cmp(x, hi) <= 0;
    }
    BN_free(lo);
    BN_free(hi);
    return in;
}

/* Range check for a DH public value (g_a or g_b) against an already validated 2048-bit prime. */
int32_t bb_dh_check_public(const uint8_t *prime, size_t prime_len, const uint8_t *x, size_t x_len) {
    if (!prime || prime_len != BB_DH_BYTES || !x || !x_len || x_len > BB_DH_BYTES) return BB_E_ARG;
    int in = -1;
    BIGNUM *p = BN_bin2bn(prime, prime_len, NULL), *v = BN_bin2bn(x, x_len, NULL);
    if (p && v) in = public_in_range(p, v);
    BN_free(p);
    BN_free(v);
    if (in < 0) ERR_clear_error();
    return in < 0 ? BB_E_BACKEND : in ? BB_OK : BB_E_DH_PUBLIC;
}

/* The safe prime every Telegram DC, production and test, sends. Matching it skips only the
 * primality proof (several hundred ms). Any other prime is proved in full. */
static const uint8_t TELEGRAM_PRIME[BB_DH_BYTES] = {
    0xc7, 0x1c, 0xae, 0xb9, 0xc6, 0xb1, 0xc9, 0x04, 0x8e, 0x6c, 0x52, 0x2f, 0x70, 0xf1, 0x3f, 0x73,
    0x98, 0x0d, 0x40, 0x23, 0x8e, 0x3e, 0x21, 0xc1, 0x49, 0x34, 0xd0, 0x37, 0x56, 0x3d, 0x93, 0x0f,
    0x48, 0x19, 0x8a, 0x0a, 0xa7, 0xc1, 0x40, 0x58, 0x22, 0x94, 0x93, 0xd2, 0x25, 0x30, 0xf4, 0xdb,
    0xfa, 0x33, 0x6f, 0x6e, 0x0a, 0xc9, 0x25, 0x13, 0x95, 0x43, 0xae, 0xd4, 0x4c, 0xce, 0x7c, 0x37,
    0x20, 0xfd, 0x51, 0xf6, 0x94, 0x58, 0x70, 0x5a, 0xc6, 0x8c, 0xd4, 0xfe, 0x6b, 0x6b, 0x13, 0xab,
    0xdc, 0x97, 0x46, 0x51, 0x29, 0x69, 0x32, 0x84, 0x54, 0xf1, 0x8f, 0xaf, 0x8c, 0x59, 0x5f, 0x64,
    0x24, 0x77, 0xfe, 0x96, 0xbb, 0x2a, 0x94, 0x1d, 0x5b, 0xcd, 0x1d, 0x4a, 0xc8, 0xcc, 0x49, 0x88,
    0x07, 0x08, 0xfa, 0x9b, 0x37, 0x8e, 0x3c, 0x4f, 0x3a, 0x90, 0x60, 0xbe, 0xe6, 0x7c, 0xf9, 0xa4,
    0xa4, 0xa6, 0x95, 0x81, 0x10, 0x51, 0x90, 0x7e, 0x16, 0x27, 0x53, 0xb5, 0x6b, 0x0f, 0x6b, 0x41,
    0x0d, 0xba, 0x74, 0xd8, 0xa8, 0x4b, 0x2a, 0x14, 0xb3, 0x14, 0x4e, 0x0e, 0xf1, 0x28, 0x47, 0x54,
    0xfd, 0x17, 0xed, 0x95, 0x0d, 0x59, 0x65, 0xb4, 0xb9, 0xdd, 0x46, 0x58, 0x2d, 0xb1, 0x17, 0x8d,
    0x16, 0x9c, 0x6b, 0xc4, 0x65, 0xb0, 0xd6, 0xff, 0x9c, 0xa3, 0x92, 0x8f, 0xef, 0x5b, 0x9a, 0xe4,
    0xe4, 0x18, 0xfc, 0x15, 0xe8, 0x3e, 0xbe, 0xa0, 0xf8, 0x7f, 0xa9, 0xff, 0x5e, 0xed, 0x70, 0x05,
    0x0d, 0xed, 0x28, 0x49, 0xf4, 0x7b, 0xf9, 0x59, 0xd9, 0x56, 0x85, 0x0c, 0xe9, 0x29, 0x85, 0x1f,
    0x0d, 0x81, 0x15, 0xf6, 0x35, 0xb1, 0x05, 0xee, 0x2e, 0x4e, 0x15, 0xd0, 0x4b, 0x24, 0x54, 0xbf,
    0x6f, 0x4f, 0xad, 0xf0, 0x34, 0xb1, 0x04, 0x03, 0x11, 0x9c, 0xd8, 0xe3, 0xb9, 0x2f, 0xcc, 0x5b,
};

/* The checks on (p, g) that need no big-number work. */
static int32_t group_shape(const uint8_t *prime, size_t prime_len, uint32_t g) {
    if (!prime || prime_len != BB_DH_BYTES || !(prime[0] & 0x80) || !(prime[prime_len - 1] & 1)) {
        return BB_E_DH_PRIME;
    }
    return g < 2 || g > 7 ? BB_E_DH_G : BB_OK;
}

/* 1 if probably prime (<= 2^-128 false-positive rate), 0 if composite, -1 on backend error. */
static int is_probable_prime(const BIGNUM *n, BN_CTX *ctx) {
    int yes = 0;
    return BN_primality_test(&yes, n, BN_prime_checks_for_validation, ctx, 1, NULL) ? yes : -1;
}

/*
 * Telegram's quadratic-residue check for g in 2..7 against a proved 2048-bit safe prime p.
 * For any safe prime p = 2q + 1 with odd prime q > 3, p === 3 (mod 4), so quadratic reciprocity
 * makes this residue table exact for Legendre symbol (g / p) == 1. Must run AFTER the safe-prime
 * check.
 */
static int32_t generator_check(const BIGNUM *p, uint32_t g) {
    BN_ULONG r = BN_mod_word(p, 840); /* lcm(8, 3, 5, 24, 7) */
    if (r == (BN_ULONG)-1) return BB_E_BACKEND;
    int ok = 0;
    switch (g) {
        case 2: ok = (r % 8 == 7); break;
        case 3: ok = (r % 3 == 2); break;
        case 4: ok = 1; break;
        case 5: ok = (r % 5 == 1 || r % 5 == 4); break;
        case 6: ok = (r % 24 == 19 || r % 24 == 23); break;
        case 7: ok = (r % 7 == 3 || r % 7 == 5 || r % 7 == 6); break;
        default: ok = 0; break;
    }
    return ok ? BB_OK : BB_E_DH_G;
}

/*
 * Telegram's checks on the group, shared by DH and SRP. `prime` must have passed group_shape.
 *   - p is a 2048-bit safe prime: p and (p-1)/2 are both prime.
 *   - g is one of 2..7 and generates the subgroup of prime order (p-1)/2 (checked after primality).
 */
static int32_t group_check(const uint8_t *prime, const BIGNUM *p, uint32_t g, BN_CTX *ctx) {
    int32_t rc = BB_E_BACKEND;
    BIGNUM *q = BN_new();
    if (q && BN_rshift1(q, p)) {
        int prime_ok = memcmp(prime, TELEGRAM_PRIME, BB_DH_BYTES) == 0;
        if (!prime_ok) {
            prime_ok = is_probable_prime(p, ctx);
            if (prime_ok == 1) prime_ok = is_probable_prime(q, ctx);
        }
        if (prime_ok == 0) {
            rc = BB_E_DH_PRIME;
        } else if (prime_ok == 1) {
            rc = generator_check(p, g);
        }
    }
    BN_free(q);
    return rc;
}

/*
 * Telegram's client-side DH checks (core.telegram.org/mtproto/auth_key, "DH key exchange complete"):
 * the group checks above, and 2^(2048-64) <= g_a <= p - 2^(2048-64), which implies 1 < g_a < p - 1.
 * The range check always runs, and runs first because proving a prime is slow.
 */
int32_t bb_dh_validate(const uint8_t *prime, size_t prime_len, uint32_t g,
                       const uint8_t *g_a, size_t g_a_len) {
    if (!prime || !g_a || !prime_len || !g_a_len) return BB_E_ARG;
    int32_t rc = group_shape(prime, prime_len, g);
    if (rc != BB_OK) return rc;
    if (g_a_len > prime_len) return BB_E_DH_PUBLIC;

    rc = BB_E_BACKEND;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_bin2bn(prime, prime_len, NULL), *ga = BN_bin2bn(g_a, g_a_len, NULL);
    if (ctx && p && ga) {
        int in = public_in_range(p, ga);
        if (in == 0) rc = BB_E_DH_PUBLIC;
        if (in == 1) rc = group_check(prime, p, g, ctx);
    }
    BN_free(p);
    BN_free(ga);
    BN_CTX_free(ctx);
    if (rc != BB_OK) ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Two-step verification: core.telegram.org/api/srp                          */
/* ------------------------------------------------------------------------- */

enum { BB_SRP_ITERATIONS = 100000, BB_SRP_A_BYTES = 256 };

/* out = SHA-256(a || b || c) */
static int h3(EVP_MD_CTX *md, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
              const uint8_t *c, size_t cl, uint8_t out[32]) {
    return EVP_DigestInit_ex(md, EVP_sha256(), NULL)
        && (!al || EVP_DigestUpdate(md, a, al))
        && (!bl || EVP_DigestUpdate(md, b, bl))
        && (!cl || EVP_DigestUpdate(md, c, cl))
        && EVP_DigestFinal_ex(md, out, NULL);
}

/* x = PH2(password, salt1, salt2), where SH(data, salt) = H(salt || data || salt):
 * SH(PBKDF2-HMAC-SHA512(SH(SH(password, salt1), salt2), salt1, 100000), salt2) */
static int srp_password_hash(EVP_MD_CTX *md, const uint8_t *salt1, size_t salt1_len,
                             const uint8_t *salt2, size_t salt2_len,
                             const uint8_t *password, size_t password_len, uint8_t x[32]) {
    uint8_t h[32], dk[64];
    int ok = h3(md, salt1, salt1_len, password, password_len, salt1, salt1_len, h)
          && h3(md, salt2, salt2_len, h, sizeof h, salt2, salt2_len, h)
          && PKCS5_PBKDF2_HMAC((const char *)h, sizeof h, bb_nonnull(salt1, salt1_len), salt1_len,
                               BB_SRP_ITERATIONS, EVP_sha512(), sizeof dk, dk)
          && h3(md, salt2, salt2_len, dk, sizeof dk, salt2, salt2_len, x);
    OPENSSL_cleanse(h, sizeof h);
    OPENSSL_cleanse(dk, sizeof dk);
    return ok;
}

/* r = base^e mod m in constant time over base, e, and m (caller ensures 0 <= base < m). */
static int secret_exp(BIGNUM *r, const BIGNUM *base, const BIGNUM *e, const BIGNUM *m,
                      BN_CTX *ctx, const BN_MONT_CTX *mont) {
    return BN_mod_exp_mont_consttime(r, base, e, m, ctx, mont);
}

/*
 * Answers an SRP challenge. Writes A (256 bytes) and M1 (32 bytes); any failure zeroes both.
 * srp_b is only required to satisfy 0 < B < p, which is looser than the DH margin.
 * BB_E_SRP_RETRY asks for another a_rand.
 */
int32_t bb_srp_answer(const uint8_t *p, size_t p_len, uint32_t g, const uint8_t *srp_b, size_t srp_b_len,
                      const uint8_t *salt1, size_t salt1_len, const uint8_t *salt2, size_t salt2_len,
                      const uint8_t *password, size_t password_len, const uint8_t *a_rand, size_t a_len,
                      uint8_t out_a[256], uint8_t out_m1[32]) {
    if (!out_a || !out_m1) return BB_E_ARG;
    OPENSSL_cleanse(out_a, BB_DH_BYTES);
    OPENSSL_cleanse(out_m1, 32);
    if (!a_rand || a_len != BB_SRP_A_BYTES || (!srp_b && srp_b_len) || (!salt1 && salt1_len) ||
        (!salt2 && salt2_len) || (!password && password_len)) {
        return BB_E_ARG;
    }
    int32_t rc = group_shape(p, p_len, g);
    if (rc != BB_OK) return rc;
    if (!srp_b_len || srp_b_len > BB_DH_BYTES) return BB_E_DH_PUBLIC;

    /* Secret bytes. */
    uint8_t x[32], s[BB_DH_BYTES], k_a[32];
    /* Public bytes. */
    uint8_t gp[BB_DH_BYTES] = {0}, bp[BB_DH_BYTES], ap[BB_DH_BYTES], k[32], u[32], hp[32], hs1[32], hs2[32], m1[32];
    gp[BB_DH_BYTES - 1] = (uint8_t)g;

    BN_CTX *ctx = BN_CTX_new();
    BN_MONT_CTX *mont = NULL;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    BIGNUM *pn = BN_bin2bn(p, p_len, NULL), *bn = BN_bin2bn(srp_b, srp_b_len, NULL);
    BIGNUM *gn = BN_new(), *an = BN_new(), *kn = BN_new(), *k_mont = BN_new(), *un = BN_new();
    /* a, x, v = g^x, t = B - k*v, e = a + u*x, S = t^e */
    BIGNUM *a = BN_new(), *xn = BN_new(), *v = BN_new();
    BIGNUM *t = BN_new(), *e = BN_new(), *sn = BN_new();

    rc = BB_E_BACKEND;
    if (!ctx || !md || !pn || !bn || !gn || !an || !kn || !k_mont || !un || !a || !xn || !v || !t || !e || !sn) goto done;
    if (BN_is_zero(bn) || BN_cmp(bn, pn) >= 0) {
        rc = BB_E_DH_PUBLIC;
        goto done;
    }
    rc = group_check(p, pn, g, ctx);
    if (rc != BB_OK) goto done;
    rc = BB_E_BACKEND;

    mont = BN_MONT_CTX_new_for_modulus(pn, ctx);
    if (!mont) goto done;

    if (!BN_set_word(gn, g) || !BN_bin2bn(a_rand, a_len, a) || !secret_exp(an, gn, a, pn, ctx, mont) ||
        !BN_bn2bin_padded(ap, sizeof ap, an) || !BN_bn2bin_padded(bp, sizeof bp, bn) ||
        !h3(md, ap, sizeof ap, bp, sizeof bp, NULL, 0, u) || !BN_bin2bn(u, sizeof u, un)) {
        goto done;
    }
    if (BN_is_zero(an) || BN_is_zero(un)) {
        rc = BB_E_SRP_RETRY;
        goto done;
    }
    /* Both kn (< 2^256) and v (< pn) are in [0, pn), so (k*R) * v * R^-1 = k*v mod pn
     * via Montgomery multiplication avoids variable-time division on the verifier v. */
    if (!h3(md, p, p_len, gp, sizeof gp, NULL, 0, k) || !BN_bin2bn(k, sizeof k, kn) ||
        !srp_password_hash(md, salt1, salt1_len, salt2, salt2_len, password, password_len, x) ||
        !BN_bin2bn(x, sizeof x, xn) || !secret_exp(v, gn, xn, pn, ctx, mont) ||
        !BN_to_montgomery(k_mont, kn, mont, ctx) ||
        !BN_mod_mul_montgomery(t, k_mont, v, mont, ctx) ||
        !BN_mod_sub_quick(t, bn, t, pn) ||
        /* e is never reduced: the order of t is (p-1)/2 or p-1, not p. */
        !BN_mul(e, un, xn, ctx) || !BN_add(e, e, a) || !secret_exp(sn, t, e, pn, ctx, mont) ||
        !BN_bn2bin_padded(s, sizeof s, sn) || !h3(md, s, sizeof s, NULL, 0, NULL, 0, k_a)) {
        goto done;
    }
    /* M1 = H(H(p) ^ H(g) || H(salt1) || H(salt2) || A || B || K) */
    if (!h3(md, p, p_len, NULL, 0, NULL, 0, hp) || !h3(md, gp, sizeof gp, NULL, 0, NULL, 0, m1) ||
        !h3(md, salt1, salt1_len, NULL, 0, NULL, 0, hs1) || !h3(md, salt2, salt2_len, NULL, 0, NULL, 0, hs2)) {
        goto done;
    }
    for (size_t i = 0; i < sizeof hp; i++) hp[i] ^= m1[i];
    if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) && EVP_DigestUpdate(md, hp, sizeof hp) &&
        EVP_DigestUpdate(md, hs1, sizeof hs1) && EVP_DigestUpdate(md, hs2, sizeof hs2) &&
        EVP_DigestUpdate(md, ap, sizeof ap) && EVP_DigestUpdate(md, bp, sizeof bp) &&
        EVP_DigestUpdate(md, k_a, sizeof k_a) && EVP_DigestFinal_ex(md, m1, NULL)) {
        memcpy(out_a, ap, sizeof ap);
        memcpy(out_m1, m1, sizeof m1);
        rc = BB_OK;
    }
done:
    OPENSSL_cleanse(x, sizeof x);
    OPENSSL_cleanse(s, sizeof s);
    OPENSSL_cleanse(k_a, sizeof k_a);
    BN_clear_free(a);
    BN_clear_free(xn);
    BN_clear_free(v);
    BN_clear_free(t);
    BN_clear_free(e);
    BN_clear_free(sn);
    BN_free(pn);
    BN_free(bn);
    BN_free(gn);
    BN_free(an);
    BN_free(kn);
    BN_free(k_mont);
    BN_free(un);
    BN_MONT_CTX_free(mont);
    EVP_MD_CTX_free(md);
    BN_CTX_free(ctx);
    if (rc != BB_OK) ERR_clear_error();
    return rc;
}
