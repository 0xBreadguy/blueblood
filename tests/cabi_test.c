/*
 * Blueblood v0.2.0 external C11 integration test.
 *
 * Compiled in CI against the freshly generated `blueblood.h`, `include/blueblood_abi.h`,
 * and `libblueblood.{so,dylib}` with `-std=c11 -O2 -Wall -Wextra -Werror -pthread`
 * and zero OpenSSL dependency.
 */
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blueblood_abi.h"

_Static_assert(sizeof(blueblood_Direction) == 4, "Direction size");
_Static_assert(sizeof(blueblood_SessionInfo) == 48, "SessionInfo size");
_Static_assert(sizeof(blueblood_SessionEventInfo) == 80, "SessionEventInfo size");

/* --------------------------------------------------------------------------
 * Tiny test-only AES-256-CTR (FIPS 197) so C tests can verify obfuscated
 * transport streams end-to-end with zero external crypto libraries.
 * -------------------------------------------------------------------------- */

static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1bu)); }

typedef struct {
    uint8_t rk[240];
    uint8_t iv[16];
    uint8_t ks[16];
    size_t used;
} test_ctr;

static void test_ctr_init(test_ctr *c, const uint8_t key[32], const uint8_t iv[16]) {
    static const uint8_t rcon[7] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40 };
    memcpy(c->rk, key, 32);
    size_t ri = 0;
    for (size_t pos = 32; pos < 240; pos += 4) {
        uint8_t t[4];
        memcpy(t, c->rk + pos - 4, 4);
        if (pos % 32 == 0) {
            uint8_t a = AES_SBOX[t[1]] ^ rcon[ri++];
            uint8_t b = AES_SBOX[t[2]];
            uint8_t d = AES_SBOX[t[3]];
            uint8_t e = AES_SBOX[t[0]];
            t[0] = a; t[1] = b; t[2] = d; t[3] = e;
        } else if (pos % 32 == 16) {
            for (int i = 0; i < 4; i++) t[i] = AES_SBOX[t[i]];
        }
        for (int i = 0; i < 4; i++) c->rk[pos + i] = c->rk[pos - 32 + i] ^ t[i];
    }
    memcpy(c->iv, iv, 16);
    c->used = 16;
}

static void test_aes_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int round = 1; round < 14; round++) {
        uint8_t t[16] = {
            AES_SBOX[s[0]],  AES_SBOX[s[5]],  AES_SBOX[s[10]], AES_SBOX[s[15]],
            AES_SBOX[s[4]],  AES_SBOX[s[9]],  AES_SBOX[s[14]], AES_SBOX[s[3]],
            AES_SBOX[s[8]],  AES_SBOX[s[13]], AES_SBOX[s[2]],  AES_SBOX[s[7]],
            AES_SBOX[s[12]], AES_SBOX[s[1]],  AES_SBOX[s[6]],  AES_SBOX[s[11]]
        };
        const uint8_t *k = rk + round * 16;
        for (int col = 0; col < 4; col++) {
            uint8_t a = t[col * 4 + 0], b = t[col * 4 + 1], c = t[col * 4 + 2], d = t[col * 4 + 3];
            uint8_t x = a ^ b ^ c ^ d;
            s[col * 4 + 0] = a ^ x ^ xtime(a ^ b) ^ k[col * 4 + 0];
            s[col * 4 + 1] = b ^ x ^ xtime(b ^ c) ^ k[col * 4 + 1];
            s[col * 4 + 2] = c ^ x ^ xtime(c ^ d) ^ k[col * 4 + 2];
            s[col * 4 + 3] = d ^ x ^ xtime(d ^ a) ^ k[col * 4 + 3];
        }
    }
    const uint8_t *k = rk + 224;
    out[0]  = AES_SBOX[s[0]]  ^ k[0];  out[1]  = AES_SBOX[s[5]]  ^ k[1];
    out[2]  = AES_SBOX[s[10]] ^ k[2];  out[3]  = AES_SBOX[s[15]] ^ k[3];
    out[4]  = AES_SBOX[s[4]]  ^ k[4];  out[5]  = AES_SBOX[s[9]]  ^ k[5];
    out[6]  = AES_SBOX[s[14]] ^ k[6];  out[7]  = AES_SBOX[s[3]]  ^ k[7];
    out[8]  = AES_SBOX[s[8]]  ^ k[8];  out[9]  = AES_SBOX[s[13]] ^ k[9];
    out[10] = AES_SBOX[s[2]]  ^ k[10]; out[11] = AES_SBOX[s[7]]  ^ k[11];
    out[12] = AES_SBOX[s[12]] ^ k[12]; out[13] = AES_SBOX[s[1]]  ^ k[13];
    out[14] = AES_SBOX[s[6]]  ^ k[14]; out[15] = AES_SBOX[s[11]] ^ k[15];
}

static void test_ctr_apply(test_ctr *c, uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (c->used == 16) {
            test_aes_block(c->rk, c->iv, c->ks);
            for (int j = 15; j >= 0; j--) {
                if (++c->iv[j] != 0) break;
            }
            c->used = 0;
        }
        buf[i] ^= c->ks[c->used++];
    }
}

/* --------------------------------------------------------------------------
 * Little-endian & MTProto packet helpers (built purely via v0.1.0 seal/open)
 * -------------------------------------------------------------------------- */

static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void put_u64(uint8_t *p, uint64_t v) {
    put_u32(p, (uint32_t)(v & 0xffffffffu));
    put_u32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get_u64(const uint8_t *p) {
    return (uint64_t)get_u32(p) | ((uint64_t)get_u32(p + 4) << 32);
}

static size_t put_tl_str(uint8_t *out, const char *s) {
    size_t len = strlen(s);
    assert(len < 254);
    out[0] = (uint8_t)len;
    memcpy(out + 1, s, len);
    size_t total = 1 + len;
    while (total % 4 != 0) out[total++] = 0;
    return total;
}

static size_t build_server_pkt(
    uint64_t srv_key,
    int64_t salt,
    int64_t session_id,
    uint64_t msg_id,
    int32_t seq_no,
    const uint8_t *body,
    size_t body_len,
    uint8_t *out,
    size_t out_cap
) {
    uint8_t kid[8];
    assert(blueblood_key_id(srv_key, kid, sizeof kid) == BB_OK);
    size_t inner_len = 32 + body_len;
    size_t pad = 16 + (16 - (inner_len % 16));
    size_t enc_len = inner_len + pad;
    assert(24 + enc_len <= out_cap);

    memcpy(out, kid, 8);
    uint8_t *plain = out + 24;
    put_u64(plain + 0, (uint64_t)salt);
    put_u64(plain + 8, (uint64_t)session_id);
    put_u64(plain + 16, msg_id);
    put_u32(plain + 24, (uint32_t)seq_no);
    put_u32(plain + 28, (uint32_t)body_len);
    memcpy(plain + 32, body, body_len);
    memset(plain + 32 + body_len, 0x3c, pad);

    uint8_t mk[16];
    assert(blueblood_seal(srv_key, blueblood_Direction_ServerToClient, plain, enc_len, mk, sizeof mk) == BB_OK);
    memcpy(out + 8, mk, 16);
    return 24 + enc_len;
}

static void open_client_pkt(
    uint64_t srv_key,
    const uint8_t *pkt,
    size_t pkt_len,
    int64_t *salt,
    int64_t *session_id,
    uint64_t *msg_id,
    int32_t *seq_no,
    uint8_t *body_out,
    size_t *body_len
) {
    uint8_t kid[8];
    assert(blueblood_key_id(srv_key, kid, sizeof kid) == BB_OK);
    assert(pkt_len >= 72 && memcmp(pkt, kid, 8) == 0);
    size_t enc_len = pkt_len - 24;
    uint8_t *buf = malloc(enc_len);
    assert(buf != NULL);
    memcpy(buf, pkt + 24, enc_len);
    assert(blueblood_open(srv_key, blueblood_Direction_ClientToServer, pkt + 8, 16, buf, enc_len) == BB_OK);
    *salt = (int64_t)get_u64(buf + 0);
    *session_id = (int64_t)get_u64(buf + 8);
    *msg_id = get_u64(buf + 16);
    *seq_no = (int32_t)get_u32(buf + 24);
    uint32_t blen = get_u32(buf + 28);
    assert(32u + blen <= enc_len && blen <= *body_len);
    memcpy(body_out, buf + 32, blen);
    *body_len = blen;
    free(buf);
}

/* --------------------------------------------------------------------------
 * Test 1: v0.1.0 backwards compatibility
 * -------------------------------------------------------------------------- */

static void test_v010_compat(void) {
    assert(blueblood_factorize_p(1470626929934143021ULL) == 1206429347ULL);
    const uint8_t crc_in[] = "123456789";
    assert(blueblood_crc32(crc_in, 9) == 0xcbf43926u);

    uint8_t base[1] = {4};
    uint8_t exp[1] = {13};
    uint8_t mod[2] = {0x01, 0xf1};
    uint8_t out[4];
    assert(blueblood_dh_modexp(base, sizeof base, exp, sizeof exp, mod, sizeof mod, out, sizeof out) == BB_OK);
    assert(out[0] == 0 && out[1] == 0 && out[2] == 0x01 && out[3] == 0xbd);

    uint8_t req[512];
    uint64_t written = 0;
    uint64_t ah = blueblood_auth_new(2, req, sizeof req, &written);
    assert(ah != 0 && written == 40);
    assert(blueblood_auth_free(ah) == BB_OK);
    assert(blueblood_auth_free(ah) == BB_E_HANDLE);

    uint8_t raw[256];
    for (int i = 0; i < 256; i++) raw[i] = (uint8_t)i;
    uint64_t k = blueblood_key_new(raw, sizeof raw);
    assert(k != 0);
    uint8_t body[32];
    memset(body, 0x5a, sizeof body);
    uint8_t mk[16];
    assert(blueblood_seal(k, blueblood_Direction_ClientToServer, body, sizeof body, mk, sizeof mk) == BB_OK);
    assert(blueblood_open(k, blueblood_Direction_ClientToServer, mk, sizeof mk, body, sizeof body) == BB_OK);
    for (int i = 0; i < 32; i++) assert(body[i] == 0x5a);
    assert(blueblood_key_free(k) == BB_OK);
}

/* --------------------------------------------------------------------------
 * Test 2: Key persistence & cross-handle ownership
 * -------------------------------------------------------------------------- */

static void test_key_persistence_and_ownership(void) {
    uint8_t raw[256], wrap[32], wrong_wrap[32];
    for (int i = 0; i < 256; i++) raw[i] = (uint8_t)(i * 7 + 3);
    for (int i = 0; i < 32; i++) {
        wrap[i] = (uint8_t)(0xa0 + i);
        wrong_wrap[i] = (uint8_t)(0x50 + i);
    }

    uint64_t k1 = blueblood_key_new(raw, sizeof raw);
    assert(k1 != 0);
    uint8_t kid1[8], kid2[8];
    assert(blueblood_key_id(k1, kid1, sizeof kid1) == BB_OK);

    /* (NULL, 0) probe + 1-byte-short probe */
    uint64_t written = 999;
    assert(blueblood_key_export(k1, wrap, sizeof wrap, NULL, 0, &written) == BB_E_SMALL_BUF);
    assert(written == BB_KEY_BLOB_LEN);

    uint8_t short_buf[BB_KEY_BLOB_LEN - 1];
    memset(short_buf, 0xcc, sizeof short_buf);
    assert(blueblood_key_export(k1, wrap, sizeof wrap, short_buf, sizeof short_buf, &written) == BB_E_SMALL_BUF);
    assert(written == BB_KEY_BLOB_LEN && short_buf[0] == 0xcc && short_buf[sizeof short_buf - 1] == 0xcc);

    /* Export & import round-trip */
    uint8_t blob[BB_KEY_BLOB_LEN];
    assert(blueblood_key_export(k1, wrap, sizeof wrap, blob, sizeof blob, &written) == BB_OK);
    assert(written == BB_KEY_BLOB_LEN);

    uint64_t k2 = 0;
    assert(blueblood_key_import(wrap, sizeof wrap, blob, sizeof blob, &k2) == BB_OK && k2 != 0);
    assert(blueblood_key_id(k2, kid2, sizeof kid2) == BB_OK);
    assert(memcmp(kid1, kid2, 8) == 0);

    /* Wrong wrap key, tampered byte, newer schema epoch, bad magic */
    uint64_t kbad = 77;
    assert(blueblood_key_import(wrong_wrap, sizeof wrong_wrap, blob, sizeof blob, &kbad) == BB_E_AUTH && kbad == 0);

    uint8_t bad[BB_KEY_BLOB_LEN];
    memcpy(bad, blob, sizeof blob);
    bad[50] ^= 0x80;
    assert(blueblood_key_import(wrap, sizeof wrap, bad, sizeof bad, &kbad) == BB_E_AUTH && kbad == 0);

    memcpy(bad, blob, sizeof blob);
    put_u32(bad + 4, 2u); /* newer epoch */
    assert(blueblood_key_import(wrap, sizeof wrap, bad, sizeof bad, &kbad) == BB_E_NEWER && kbad == 0);

    memcpy(bad, blob, sizeof blob);
    put_u32(bad + 4, 0u);
    assert(blueblood_key_import(wrap, sizeof wrap, bad, sizeof bad, &kbad) == BB_E_ARG);

    /* Two sessions cloned from one key; free key first; wrong-type handles rejected */
    uint64_t s1 = 0, s2 = 0;
    assert(blueblood_session_new(k2, 11, 0, &s1) == BB_OK);
    assert(blueblood_session_new(k2, 22, 0, &s2) == BB_OK);
    assert(blueblood_key_free(k2) == BB_OK);
    assert(blueblood_key_free(k2) == BB_E_HANDLE);

    blueblood_SessionInfo info;
    assert(blueblood_session_info(s1, &info) == BB_OK && info.salt == 11);
    assert(blueblood_session_info(s2, &info) == BB_OK && info.salt == 22);
    assert(blueblood_session_info(k1, &info) == BB_E_HANDLE); /* wrong handle type */
    assert(blueblood_transport_free(s1) == BB_E_HANDLE);      /* wrong handle type */

    assert(blueblood_session_free(s1) == BB_OK);
    assert(blueblood_session_free(s2) == BB_OK);
    assert(blueblood_key_free(k1) == BB_OK);
}

/* --------------------------------------------------------------------------
 * Test 3: All transports + independent AES-256-CTR obfuscated verification
 * -------------------------------------------------------------------------- */

static void test_transports(void) {
    /* Abridged: 126-word (<127 -> 1B hdr) and 127-word (>=127 -> 4B hdr) + bytewise feed */
    uint64_t ta = 0;
    assert(blueblood_transport_new(BB_TRANSPORT_ABRIDGED, BB_TRANSPORT_FLAG_NONE, 0, &ta) == BB_OK);
    uint8_t p126[126 * 4], p127[127 * 4];
    for (size_t i = 0; i < sizeof p126; i++) p126[i] = (uint8_t)(i & 0xffu);
    for (size_t i = 0; i < sizeof p127; i++) p127[i] = (uint8_t)((i * 3) & 0xffu);

    uint64_t n = 0;
    assert(blueblood_transport_pack(ta, p126, sizeof p126, NULL, 0, &n) == BB_E_SMALL_BUF);
    assert(n == 1 + 1 + sizeof p126); /* 0xef + 1B len + payload */
    uint8_t wa1[1 + 1 + sizeof p126];
    assert(blueblood_transport_pack(ta, p126, sizeof p126, wa1, sizeof wa1, &n) == BB_OK && n == sizeof wa1);
    assert(wa1[0] == 0xef && wa1[1] == 126);

    assert(blueblood_transport_pack(ta, p127, sizeof p127, NULL, 0, &n) == BB_E_SMALL_BUF);
    assert(n == 4 + sizeof p127); /* 0x7f + 3B len + payload */
    uint8_t wa2[4 + sizeof p127];
    assert(blueblood_transport_pack(ta, p127, sizeof p127, wa2, sizeof wa2, &n) == BB_OK && n == sizeof wa2);
    assert(wa2[0] == 0x7f && wa2[1] == 127 && wa2[2] == 0 && wa2[3] == 0);

    /* Feed byte-by-byte (skipping client 0xef init byte which server strips) */
    uint64_t consumed = 0;
    int32_t st = 0;
    uint8_t out_buf[1024];
    for (size_t i = 1; i < sizeof wa1; i++) {
        assert(blueblood_transport_feed(ta, wa1 + i, 1, &consumed) == BB_OK && consumed == 1);
        if (i + 1 < sizeof wa1) {
            assert(blueblood_transport_next_frame(ta, out_buf, sizeof out_buf, &n, &st) == BB_EMPTY);
        }
    }
    assert(blueblood_transport_next_frame(ta, out_buf, sizeof out_buf, &n, &st) == BB_OK);
    assert(n == sizeof p126 && memcmp(out_buf, p126, sizeof p126) == 0);

    /* Feed second frame + unsolicited QuickAck -> frame delivered, then BB_E_PROTOCOL */
    uint8_t qa[4] = { 0x80, 0x01, 0x02, 0x03 };
    assert(blueblood_transport_feed(ta, wa2, sizeof wa2, &consumed) == BB_OK && consumed == sizeof wa2);
    assert(blueblood_transport_feed(ta, qa, sizeof qa, &consumed) == BB_OK && consumed == 4);
    assert(blueblood_transport_next_frame(ta, out_buf, sizeof out_buf, &n, &st) == BB_OK);
    assert(n == sizeof p127 && memcmp(out_buf, p127, sizeof p127) == 0);
    assert(blueblood_transport_next_frame(ta, out_buf, sizeof out_buf, &n, &st) == BB_E_PROTOCOL && st == 0);
    assert(blueblood_transport_free(ta) == BB_OK);

    /* Obfuscated Intermediate verified independently with test_ctr */
    uint64_t to = 0;
    assert(blueblood_transport_new(BB_TRANSPORT_INTERMEDIATE, BB_TRANSPORT_FLAG_OBFUSCATED, 0, &to) == BB_OK);
    uint8_t msg1[12] = { 1,2,3,4, 5,6,7,8, 9,10,11,12 };
    uint8_t msg2[8]  = { 21,22,23,24, 25,26,27,28 };

    /* Lossless small-buf probes on first obfuscated pack */
    assert(blueblood_transport_pack(to, msg1, sizeof msg1, NULL, 0, &n) == BB_E_SMALL_BUF && n == 64 + 4 + 12);
    uint8_t short_obf[79];
    memset(short_obf, 0xdd, sizeof short_obf);
    assert(blueblood_transport_pack(to, msg1, sizeof msg1, short_obf, sizeof short_obf, &n) == BB_E_SMALL_BUF);
    assert(n == 80 && short_obf[0] == 0xdd);

    uint8_t obf1[80], obf2[12];
    assert(blueblood_transport_pack(to, msg1, sizeof msg1, obf1, sizeof obf1, &n) == BB_OK && n == 80);
    assert(blueblood_transport_pack(to, msg2, sizeof msg2, obf2, sizeof obf2, &n) == BB_OK && n == 12);

    /* Derive server RX (client TX) and server TX (client RX) CTR from wire preamble */
    uint8_t srv_rx_key[32], srv_rx_iv[16], srv_tx_key[32], srv_tx_iv[16];
    memcpy(srv_rx_key, obf1 + 8, 32);
    memcpy(srv_rx_iv, obf1 + 40, 16);
    for (int i = 0; i < 32; i++) srv_tx_key[i] = obf1[55 - i];
    for (int i = 0; i < 16; i++) srv_tx_iv[i] = obf1[23 - i];

    test_ctr srv_rx, srv_tx;
    test_ctr_init(&srv_rx, srv_rx_key, srv_rx_iv);
    test_ctr_init(&srv_tx, srv_tx_key, srv_tx_iv);

    uint8_t dec_hdr[64];
    memcpy(dec_hdr, obf1, 64);
    test_ctr_apply(&srv_rx, dec_hdr, 64);
    assert(get_u32(dec_hdr + 56) == 0xeeeeeeeeu);

    uint8_t dec1[16], dec2[12];
    memcpy(dec1, obf1 + 64, 16);
    memcpy(dec2, obf2, 12);
    test_ctr_apply(&srv_rx, dec1, 16);
    test_ctr_apply(&srv_rx, dec2, 12);
    assert(get_u32(dec1) == 12u && memcmp(dec1 + 4, msg1, 12) == 0);
    assert(get_u32(dec2) == 8u && memcmp(dec2 + 4, msg2, 8) == 0);

    /* Server sends encrypted frame + encrypted -404 status back */
    uint8_t srv_wire[4 + 8 + 4 + 4];
    put_u32(srv_wire + 0, 8u);
    memcpy(srv_wire + 4, msg2, 8);
    put_u32(srv_wire + 12, 4u);
    put_u32(srv_wire + 16, (uint32_t)(-404));
    test_ctr_apply(&srv_tx, srv_wire, sizeof srv_wire);

    assert(blueblood_transport_feed(to, srv_wire, sizeof srv_wire, &consumed) == BB_OK && consumed == sizeof srv_wire);
    assert(blueblood_transport_next_frame(to, out_buf, 7, &n, &st) == BB_E_SMALL_BUF && n == 8 && st == 0);
    assert(blueblood_transport_next_frame(to, out_buf, sizeof out_buf, &n, &st) == BB_OK && n == 8);
    assert(memcmp(out_buf, msg2, 8) == 0);
    assert(blueblood_transport_next_frame(to, out_buf, sizeof out_buf, &n, &st) == BB_E_TRANSPORT && st == -404);
    assert(blueblood_transport_next_frame(to, out_buf, sizeof out_buf, &n, &st) == BB_E_TRANSPORT && st == -404);
    assert(blueblood_transport_feed(to, srv_wire, 1, &consumed) == BB_E_TRANSPORT && consumed == 0);
    assert(blueblood_transport_free(to) == BB_OK);

    /* Full transport: small-buf retry preserves recv_seq + bad CRC poisons + BB_DRAIN backpressure */
    uint64_t tf = 0;
    assert(blueblood_transport_new(BB_TRANSPORT_FULL, BB_TRANSPORT_FLAG_NONE, 64, &tf) == BB_OK);
    uint8_t fp1[24], fp2[20];
    assert(blueblood_transport_pack(tf, msg1, sizeof msg1, fp1, sizeof fp1, &n) == BB_OK && n == 24);
    assert(blueblood_transport_pack(tf, msg2, sizeof msg2, fp2, sizeof fp2, &n) == BB_OK && n == 20);
    assert(blueblood_transport_feed(tf, fp1, sizeof fp1, &consumed) == BB_OK && consumed == 24);
    assert(blueblood_transport_feed(tf, fp2, sizeof fp2, &consumed) == BB_OK && consumed == 20);

    assert(blueblood_transport_next_frame(tf, NULL, 0, &n, &st) == BB_E_SMALL_BUF && n == 12);
    assert(blueblood_transport_next_frame(tf, out_buf, 11, &n, &st) == BB_E_SMALL_BUF && n == 12);
    assert(blueblood_transport_next_frame(tf, out_buf, sizeof out_buf, &n, &st) == BB_OK && n == 12);
    assert(memcmp(out_buf, msg1, 12) == 0);
    assert(blueblood_transport_next_frame(tf, out_buf, sizeof out_buf, &n, &st) == BB_OK && n == 8);
    assert(memcmp(out_buf, msg2, 8) == 0);

    /* Intentional overlapping-buffer trap returns 0 (BB_TRAP) and leaves handle usable! */
    assert(blueblood_transport_pack(tf, fp2, 8, fp2, sizeof fp2, &n) == BB_TRAP);
    assert(blood_last_trap_code() != 0);
    assert(blood_last_trap_msg() != NULL);

    /* Backpressure test with small max_payload (cap = 64 + 12 + 65536 = 65612) */
    uint8_t big_stream[70000];
    memset(big_stream, 0, sizeof big_stream);
    /* Put valid Intermediate frames into a small-cap transport to verify BB_DRAIN */
    uint64_t td = 0;
    assert(blueblood_transport_new(BB_TRANSPORT_INTERMEDIATE, BB_TRANSPORT_FLAG_NONE, 64, &td) == BB_OK);
    size_t off = 0;
    for (int i = 0; i < 6000; i++) {
        put_u32(big_stream + off, 4u);
        put_u32(big_stream + off + 4, (uint32_t)(i + 1));
        off += 8; /* 48000 bytes; let's feed twice to exceed 65612 */
    }
    assert(blueblood_transport_feed(td, big_stream, off, &consumed) == BB_OK && consumed == off);
    assert(blueblood_transport_feed(td, big_stream, off, &consumed) == BB_DRAIN && consumed > 0 && consumed < off);
    size_t rem_off = consumed;
    size_t drained = 0;
    while (blueblood_transport_next_frame(td, out_buf, sizeof out_buf, &n, &st) == BB_OK) {
        assert(n == 4);
        drained++;
    }
    assert(drained > 0);
    assert(blueblood_transport_feed(td, big_stream + rem_off, off - rem_off, &consumed) == BB_OK);
    assert(consumed == off - rem_off);
    while (blueblood_transport_next_frame(td, out_buf, sizeof out_buf, &n, &st) == BB_OK) {
        drained++;
    }
    assert(drained == 12000);
    assert(blueblood_transport_free(td) == BB_OK);

    /* Corrupt CRC on a fresh third Full frame (matching recv_seq == 2) -> BB_E_PROTOCOL */
    uint8_t fp3[20];
    assert(blueblood_transport_pack(tf, msg2, sizeof msg2, fp3, sizeof fp3, &n) == BB_OK && n == 20);
    fp3[19] ^= 1u;
    assert(blueblood_transport_feed(tf, fp3, sizeof fp3, &consumed) == BB_OK);
    assert(blueblood_transport_next_frame(tf, out_buf, sizeof out_buf, &n, &st) == BB_E_PROTOCOL && st == 0);
    assert(blueblood_transport_free(tf) == BB_OK);
}

/* --------------------------------------------------------------------------
 * Test 4: Full encrypted MTProto 2.0 session (all 10 events + edge cases)
 * -------------------------------------------------------------------------- */

static void test_session_full(void) {
    uint8_t raw[256];
    for (int i = 0; i < 256; i++) raw[i] = (uint8_t)(0x33u ^ i);
    uint64_t cli_key = blueblood_key_new(raw, sizeof raw);
    uint64_t srv_key = blueblood_key_new(raw, sizeof raw);
    assert(cli_key != 0 && srv_key != 0);

    const int64_t init_salt = 0x1122334455667788LL;
    uint64_t sess = 0;
    assert(blueblood_session_new(cli_key, init_salt, 0, &sess) == BB_OK);
    assert(blueblood_key_free(cli_key) == BB_OK);

    blueblood_SessionInfo info;
    assert(blueblood_session_info(sess, &info) == BB_OK);
    assert(info.salt == init_salt && info.time_offset_s == 0 && info.in_flight == 0);
    const int64_t sid = info.session_id;
    const int64_t t0_s = 1750000000LL;
    const int64_t t0_ns = t0_s * 1000000000LL;

    /* 1. pack_request + lossless BB_E_SMALL_BUF retry + Result event */
    uint8_t req_body[8] = { 0x48, 0xa5, 0x91, 0x0d, 0x3f, 0xb1, 0xc1, 0xf7 };
    uint64_t written = 0, req1 = 0;
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, NULL, 0, &written, &req1) == BB_E_SMALL_BUF);
    assert(written == 1088 && req1 == 0);
    uint8_t short_pkt[1087];
    memset(short_pkt, 0xab, sizeof short_pkt);
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, short_pkt, sizeof short_pkt, &written, &req1) == BB_E_SMALL_BUF);
    assert(written == 1088 && short_pkt[0] == 0xab && short_pkt[1086] == 0xab);
    assert(blueblood_session_info(sess, &info) == BB_OK && info.in_flight == 0);

    uint8_t pkt[4096];
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, pkt, sizeof pkt, &written, &req1) == BB_OK);
    assert(req1 != 0 && written >= 64 && written <= 1088);

    uint32_t present = 0;
    assert(blueblood_session_in_flight(sess, req1, &present) == BB_OK && present == 1);

    /* Decrypt outgoing client packet with server key */
    int64_t got_salt = 0, got_sid = 0;
    uint64_t got_mid = 0;
    int32_t got_seq = 0;
    uint8_t dec_body[2048];
    size_t dec_len = sizeof dec_body;
    open_client_pkt(srv_key, pkt, (size_t)written, &got_salt, &got_sid, &got_mid, &got_seq, dec_body, &dec_len);
    assert(got_salt == init_salt && got_sid == sid && got_mid == req1 && got_seq == 1);
    assert(dec_len == sizeof req_body && memcmp(dec_body, req_body, sizeof req_body) == 0);

    /* Deliver Result (content-related, so it queues 1 ACK) + verify lossless next_event retry */
    uint8_t res_body[20];
    put_u32(res_body + 0, 0xf35c6d01u); /* rpc_result */
    put_u64(res_body + 4, req1);
    put_u32(res_body + 12, 0x997275b5u); /* boolTrue */
    put_u32(res_body + 16, 0x12345678u);
    uint8_t srv_pkt[4096];
    uint64_t srv_mid = ((uint64_t)(t0_s + 1) << 32) | 1u;
    size_t srv_len = build_server_pkt(srv_key, init_salt, sid, srv_mid, 1, res_body, sizeof res_body, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);

    /* Replay & wrong-session -> BB_E_STALE; tamper -> BB_E_AUTH; clock edges -> BB_E_PROTOCOL / BB_E_ARG */
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_E_STALE);
    assert(blueblood_session_receive(sess, -1, srv_pkt, srv_len) == BB_E_ARG);
    srv_pkt[30] ^= 1u;
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_E_AUTH);
    srv_pkt[30] ^= 1u;
    size_t wrong_sid_len = build_server_pkt(srv_key, init_salt, sid + 1, srv_mid + 4, 3, res_body, sizeof res_body, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, wrong_sid_len) == BB_E_STALE);

    /* Explicitly fill ev with 0xff garbage to prove uninitialized out-structs never trap */
    blueblood_SessionEventInfo ev;
    memset(&ev, 0xff, sizeof ev);
    uint8_t ev_buf[256];
    assert(blueblood_session_next_event(sess, &ev, NULL, 0) == BB_E_SMALL_BUF);
    assert(ev.kind == BB_EVENT_RESULT && ev.request_id == req1 && ev.payload_len == 8);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.payload_len == 8 && get_u32(ev_buf) == 0x997275b5u && get_u32(ev_buf + 4) == 0x12345678u);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_EMPTY);
    assert(blueblood_session_info(sess, &info) == BB_OK && info.pending_acks == 1 && info.in_flight == 0);

    /* 2. Next request piggybacks the pending ACK in a msg_container! */
    uint64_t req2 = 0;
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, pkt, sizeof pkt, &written, &req2) == BB_OK);
    assert(blueblood_session_info(sess, &info) == BB_OK && info.pending_acks == 0 && info.in_flight == 1);
    dec_len = sizeof dec_body;
    open_client_pkt(srv_key, pkt, (size_t)written, &got_salt, &got_sid, &got_mid, &got_seq, dec_body, &dec_len);
    assert(get_u32(dec_body) == 0x73f1f8dcu && get_u32(dec_body + 4) == 2u); /* msg_container with 2 entries */
    assert(got_mid == req2 + 8);

    /* 3. Deliver RpcError (420 FLOOD_WAIT_5) */
    uint8_t err_body[64];
    put_u32(err_body + 0, 0xf35c6d01u);
    put_u64(err_body + 4, req2);
    put_u32(err_body + 12, 0x2144ca19u); /* rpc_error */
    put_u32(err_body + 16, 420u);
    size_t slen = put_tl_str(err_body + 20, "FLOOD_WAIT_5");
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, init_salt, sid, srv_mid, 2, err_body, 20 + slen, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_RPC_ERROR);
    assert(ev.error_kind == BB_RPC_ERROR_FLOOD_WAIT);
    assert(ev.code == 420 && ev.value == 5 && ev.request_id == req2);
    assert(ev.payload_len == 12 && memcmp(ev_buf, "FLOOD_WAIT_5", 12) == 0);

    /* 4. pack_ping (with delay) -> Pong, plus server Ping -> pack_pong */
    uint64_t ping_req = 0;
    assert(blueblood_session_pack_ping(sess, t0_ns, 0x7777LL, 60, pkt, sizeof pkt, &written, &ping_req) == BB_OK);
    uint8_t pong_body[20];
    put_u32(pong_body + 0, 0x347773c5u); /* pong */
    put_u64(pong_body + 4, ping_req);
    put_u64(pong_body + 8 + 4, 0x7777ULL);
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, init_salt, sid, srv_mid, 2, pong_body, 20, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_PONG && ev.request_id == ping_req && ev.ping_id == 0x7777LL);

    uint8_t srv_ping[16];
    put_u32(srv_ping + 0, 0xf3427b8cu); /* ping_delay_disconnect */
    put_u64(srv_ping + 4, 0x9999ULL);
    put_u32(srv_ping + 12, 45u);
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, init_salt, sid, srv_mid, 2, srv_ping, 16, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_PING && ev.message_id == srv_mid);
    assert(ev.ping_id == 0x9999LL && (ev.flags & BB_EVENT_HAS_DELAY) != 0 && ev.disconnect_delay_s == 45);
    assert(blueblood_session_pack_pong(sess, t0_ns, ev.message_id, ev.ping_id, pkt, sizeof pkt, &written) == BB_OK && written >= 64);

    /* 5. NewSession + Acknowledged + Message + FutureSalts + Resend (bad_server_salt) + BadMessage */
    uint8_t ns_body[28];
    put_u32(ns_body + 0, 0x9ec20908u); /* new_session_created */
    put_u64(ns_body + 4, req1);
    put_u64(ns_body + 12, 0xdeadbeefULL);
    put_u64(ns_body + 20, 0x2222333344445555ULL);
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, init_salt, sid, srv_mid, 3, ns_body, 28, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_NEW_SESSION && ev.message_id == req1 && ev.unique_id == 0xdeadbeefULL);
    assert(ev.salt == 0x2222333344445555LL);
    assert(blueblood_session_info(sess, &info) == BB_OK && info.salt == 0x2222333344445555LL && info.pending_acks == 1);

    /* Standalone pack_acks flush */
    assert(blueblood_session_pack_acks(sess, t0_ns, NULL, 0, &written) == BB_E_SMALL_BUF && written == 1100);
    assert(blueblood_session_pack_acks(sess, t0_ns, pkt, sizeof pkt, &written) == BB_OK && written >= 64);
    assert(blueblood_session_pack_acks(sess, t0_ns, pkt, sizeof pkt, &written) == BB_EMPTY);

    /* Acknowledged */
    uint8_t ack_body[28];
    put_u32(ack_body + 0, 0x62d6b459u); /* msgs_ack */
    put_u32(ack_body + 4, 0x1cb5c415u); /* vector */
    put_u32(ack_body + 8, 2u);
    put_u64(ack_body + 12, req1);
    put_u64(ack_body + 20, req2);
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, info.salt, sid, srv_mid, 4, ack_body, 28, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_ACKNOWLEDGED && ev.count == 2 && ev.payload_len == 16);
    assert(get_u64(ev_buf) == req1 && get_u64(ev_buf + 8) == req2);

    /* FutureSalts */
    uint8_t gfs_req[8];
    put_u32(gfs_req + 0, 0xb921bd04u); /* get_future_salts */
    put_u32(gfs_req + 4, 2u);
    uint64_t gfs_id = 0;
    assert(blueblood_session_pack_request(sess, t0_ns, gfs_req, sizeof gfs_req, pkt, sizeof pkt, &written, &gfs_id) == BB_OK);
    uint8_t fs_body[20 + 32];
    put_u32(fs_body + 0, 0xae500895u); /* future_salts */
    put_u64(fs_body + 4, gfs_id);
    put_u32(fs_body + 12, (uint32_t)t0_s);
    put_u32(fs_body + 16, 2u);
    put_u32(fs_body + 20, (uint32_t)(t0_s - 10));
    put_u32(fs_body + 24, (uint32_t)(t0_s + 1800));
    put_u64(fs_body + 28, 0xaaaa0001ULL);
    put_u32(fs_body + 36, (uint32_t)(t0_s + 1800));
    put_u32(fs_body + 40, (uint32_t)(t0_s + 3600));
    put_u64(fs_body + 44, 0xaaaa0002ULL);
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, info.salt, sid, srv_mid, 4, fs_body, sizeof fs_body, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_FUTURE_SALTS && ev.request_id == gfs_id && ev.count == 2 && ev.payload_len == 32);
    assert(get_u64(ev_buf + 8) == 0xaaaa0001ULL && get_u64(ev_buf + 24) == 0xaaaa0002ULL);

    /* Unsolicited Message */
    uint8_t msg_body[8] = { 0xfe, 0xed, 0xfa, 0xce, 1, 2, 3, 4 };
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, info.salt, sid, srv_mid, 4, msg_body, sizeof msg_body, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_MESSAGE && ev.message_id == srv_mid && ev.payload_len == 8);
    assert(memcmp(ev_buf, msg_body, 8) == 0);

    /* Resend (bad_server_salt) + BadMessage (code 32) + forget_request + renew */
    uint64_t req3 = 0, req4 = 0, req5 = 0;
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, pkt, sizeof pkt, &written, &req3) == BB_OK);
    dec_len = sizeof dec_body;
    open_client_pkt(srv_key, pkt, (size_t)written, &got_salt, &got_sid, &got_mid, &got_seq, dec_body, &dec_len);
    int32_t req3_seq = got_seq;

    uint8_t bss[28];
    put_u32(bss + 0, 0xedab447bu); /* bad_server_salt */
    put_u64(bss + 4, req3);
    put_u32(bss + 12, (uint32_t)req3_seq);
    put_u32(bss + 16, 48u);
    put_u64(bss + 20, 0x777788889999aaaaULL);
    srv_mid += 4;
    srv_len = build_server_pkt(srv_key, got_salt, sid, srv_mid, 4, bss, 28, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_RESEND && ev.request_id == req3 && ev.code == 48);
    assert(blueblood_session_info(sess, &info) == BB_OK && info.salt == 0x777788889999aaaaLL);

    /* bad_msg_notification code 16 (clock repair!) */
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, pkt, sizeof pkt, &written, &req4) == BB_OK);
    dec_len = sizeof dec_body;
    open_client_pkt(srv_key, pkt, (size_t)written, &got_salt, &got_sid, &got_mid, &got_seq, dec_body, &dec_len);
    uint8_t bmn[20];
    put_u32(bmn + 0, 0xa7eff811u); /* bad_msg_notification */
    put_u64(bmn + 4, req4);
    put_u32(bmn + 12, (uint32_t)got_seq);
    put_u32(bmn + 16, 16u);
    /* Server clock is +600s ahead of client */
    uint64_t ahead_mid = ((uint64_t)(t0_s + 600) << 32) | 1u;
    srv_len = build_server_pkt(srv_key, info.salt, sid, ahead_mid, 4, bmn, 20, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_RESEND && ev.request_id == req4 && ev.code == 16);
    assert(blueblood_session_info(sess, &info) == BB_OK && info.time_offset_s == 600);

    /* BadMessage (code 32) + forget_request + renew */
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, pkt, sizeof pkt, &written, &req5) == BB_OK);
    dec_len = sizeof dec_body;
    open_client_pkt(srv_key, pkt, (size_t)written, &got_salt, &got_sid, &got_mid, &got_seq, dec_body, &dec_len);
    put_u64(bmn + 4, req5);
    put_u32(bmn + 12, (uint32_t)got_seq);
    put_u32(bmn + 16, 32u);
    ahead_mid += 4;
    srv_len = build_server_pkt(srv_key, info.salt, sid, ahead_mid, 4, bmn, 20, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(ev.kind == BB_EVENT_BAD_MESSAGE && ev.request_id == req5 && ev.code == 32);

    uint64_t req6 = 0;
    assert(blueblood_session_pack_request(sess, t0_ns, req_body, sizeof req_body, pkt, sizeof pkt, &written, &req6) == BB_OK);
    assert(blueblood_session_forget_request(sess, req6) == BB_OK);
    assert(blueblood_session_forget_request(sess, req6) == BB_EMPTY);

    /* Container atomicity: valid Message + malformed entry -> zero state change, retry succeeds */
    uint8_t bad_cont[64];
    put_u32(bad_cont + 0, 0x73f1f8dcu); /* msg_container */
    put_u32(bad_cont + 4, 2u);
    /* Entry 1: valid message */
    put_u64(bad_cont + 8, ahead_mid + 4);
    put_u32(bad_cont + 16, 4u);
    put_u32(bad_cont + 20, 4u);
    put_u32(bad_cont + 24, 0x11112222u);
    /* Entry 2: invalid even server msg_id */
    put_u64(bad_cont + 28, ahead_mid + 5); /* even! */
    put_u32(bad_cont + 36, 4u);
    put_u32(bad_cont + 40, 4u);
    put_u32(bad_cont + 44, 0x33334444u);
    uint64_t cont_outer = ahead_mid + 12;
    srv_len = build_server_pkt(srv_key, info.salt, sid, cont_outer, 4, bad_cont, 48, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_E_PROTOCOL);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_EMPTY);
    /* Fix entry 2 msg_id to odd and retry with the EXACT same cont_outer (proving replay didn't advance) */
    put_u64(bad_cont + 28, ahead_mid + 8);
    srv_len = build_server_pkt(srv_key, info.salt, sid, cont_outer, 4, bad_cont, 48, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK && ev.kind == BB_EVENT_MESSAGE);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK && ev.kind == BB_EVENT_MESSAGE);
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_EMPTY);

    /* Renew session: fresh session_id, keeps salt & clock offset */
    assert(blueblood_session_renew(sess) == BB_OK);
    blueblood_SessionInfo renewed;
    assert(blueblood_session_info(sess, &renewed) == BB_OK);
    assert(renewed.session_id != sid && renewed.salt == info.salt && renewed.time_offset_s == 600);

    /* Backpressure: fill event queue to 4095, then test a 2-event container (needs 2 slots -> BB_E_LIMIT
     * without committing replay state!), drain 1 event so 2 slots exist, and retry exact same packet */
    uint64_t bp_mid = ((uint64_t)(t0_s + 601) << 32) | 1u;
    for (int i = 0; i < 4095; i++) {
        srv_len = build_server_pkt(srv_key, renewed.salt, renewed.session_id, bp_mid, 0, msg_body, 8, srv_pkt, sizeof srv_pkt);
        assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
        bp_mid += 4;
    }
    uint8_t two_cont[48];
    put_u32(two_cont + 0, 0x73f1f8dcu); /* msg_container */
    put_u32(two_cont + 4, 2u);
    put_u64(two_cont + 8, bp_mid);
    put_u32(two_cont + 16, 0u);
    put_u32(two_cont + 20, 4u);
    put_u32(two_cont + 24, 0xaaaa1111u);
    put_u64(two_cont + 28, bp_mid + 4);
    put_u32(two_cont + 36, 0u);
    put_u32(two_cont + 40, 4u);
    put_u32(two_cont + 44, 0xbbbb2222u);
    uint64_t bp_outer = bp_mid + 8;
    srv_len = build_server_pkt(srv_key, renewed.salt, renewed.session_id, bp_outer, 0, two_cont, sizeof two_cont, srv_pkt, sizeof srv_pkt);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_E_LIMIT);
    /* Drain 1 event (now 4094 queued -> 2 slots free) and retry exact same container packet -> succeeds! */
    assert(blueblood_session_next_event(sess, &ev, ev_buf, sizeof ev_buf) == BB_OK);
    assert(blueblood_session_receive(sess, t0_ns, srv_pkt, srv_len) == BB_OK);
    assert(blueblood_session_info(sess, &renewed) == BB_OK && renewed.pending_events == 4096);

    assert(blueblood_session_free(sess) == BB_OK);
    assert(blueblood_key_free(srv_key) == BB_OK);
}

/* --------------------------------------------------------------------------
 * Test 5: Cross-thread safety (only BB_OK or BB_E_BUSY under contention)
 * -------------------------------------------------------------------------- */

typedef struct {
    uint64_t sess;
    int iterations;
} thread_arg;

static void *contend_worker(void *p) {
    thread_arg *a = (thread_arg *)p;
    assert(blood_thread_enter() == 0);
    blueblood_SessionInfo info;
    for (int i = 0; i < a->iterations; i++) {
        int32_t rc = blueblood_session_info(a->sess, &info);
        assert(rc == BB_OK || rc == BB_E_BUSY);
    }
    blood_thread_leave();
    return NULL;
}

static void test_threads(void) {
    uint8_t raw[256];
    memset(raw, 0x99, sizeof raw);
    uint64_t k = blueblood_key_new(raw, sizeof raw);
    uint64_t s = 0;
    assert(blueblood_session_new(k, 42, 0, &s) == BB_OK);
    assert(blueblood_key_free(k) == BB_OK);

    thread_arg arg = { .sess = s, .iterations = 2000 };
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, contend_worker, &arg) == 0);
    assert(pthread_create(&t2, NULL, contend_worker, &arg) == 0);
    assert(pthread_join(t1, NULL) == 0);
    assert(pthread_join(t2, NULL) == 0);

    blueblood_SessionInfo info;
    assert(blueblood_session_info(s, &info) == BB_OK && info.salt == 42);
    assert(blueblood_session_free(s) == BB_OK);
}

int main(void) {
    assert(blood_thread_enter() == 0);
    test_v010_compat();
    test_key_persistence_and_ownership();
    test_transports();
    test_session_full();
    test_threads();
    blood_thread_leave();
    printf("cabi_test ok\n");
    return 0;
}
