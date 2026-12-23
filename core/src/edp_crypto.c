#include "edp_crypto.h"

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <string.h>

/* ---- Secure Zero ---- */

void edp_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/* ---- Non-inverted CRC32 (poly 0xEDB88320, init=0, no final XOR) ---- */

static uint32_t g_crc32_tab[256];
static bool g_crc32_ready = false;

static void init_crc32_table(void) {
    if (g_crc32_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) {
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        }
        g_crc32_tab[i] = c;
    }
    g_crc32_ready = true;
}

uint32_t edp_crc32(uint32_t init, const uint8_t *data, size_t len) {
    if (!data || len == 0) return init;
    init_crc32_table();
    uint32_t crc = init;
    for (size_t i = 0; i < len; i++) {
        crc = (crc >> 8) ^ g_crc32_tab[(crc ^ data[i]) & 0xFFu];
    }
    return crc;
}

/* ---- MD5 via macOS CommonCrypto ---- */

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
void edp_md5(const uint8_t *data, size_t len, uint8_t out_digest[16]) {
    CC_MD5(data, (CC_LONG)len, out_digest);
}
#pragma clang diagnostic pop

/* ---- Dynamic GF(2^8) AES-128 (needed for tweaked round keys) ---- */

static uint8_t g_sbox[256];
static uint8_t g_inv_sbox[256];
static bool g_aes_tables_ready = false;

static inline uint8_t rotl8(uint8_t x, int n) {
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

static inline uint8_t gf_xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
}

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t res = 0;
    while (b) {
        if (b & 1u) res ^= a;
        a = gf_xtime(a);
        b >>= 1;
    }
    return res;
}

static void init_aes_sboxes(void) {
    if (g_aes_tables_ready) return;
    uint8_t p = 1, q = 1;
    g_sbox[0] = 0x63u;
    do {
        p = (uint8_t)(p ^ gf_xtime(p));
        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80u) q ^= 0x09u;
        uint8_t xf = (uint8_t)(q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63u);
        g_sbox[p] = xf;
    } while (p != 1);
    for (int i = 0; i < 256; i++) {
        g_inv_sbox[g_sbox[i]] = (uint8_t)i;
    }
    g_aes_tables_ready = true;
}

void edp_aes128_init(edp_aes128_ctx_t *ctx, const uint8_t key[16]) {
    init_aes_sboxes();
    memcpy(ctx->rk, key, 16);
    uint8_t rcon = 1;
    for (int w = 4; w < 44; w++) {
        uint8_t tmp[4];
        memcpy(tmp, &ctx->rk[(w - 1) * 4], 4);
        if ((w & 3) == 0) {
            uint8_t t = tmp[0];
            tmp[0] = g_sbox[tmp[1]] ^ rcon;
            tmp[1] = g_sbox[tmp[2]];
            tmp[2] = g_sbox[tmp[3]];
            tmp[3] = g_sbox[t];
            rcon = gf_xtime(rcon);
        }
        for (int i = 0; i < 4; i++) {
            ctx->rk[w * 4 + i] = ctx->rk[(w - 4) * 4 + i] ^ tmp[i];
        }
    }
}

static void aes_add_rk(uint8_t st[16], const uint8_t *rk) {
    for (int i = 0; i < 16; i++) st[i] ^= rk[i];
}

static void aes_shift_rows(uint8_t s[16]) {
    uint8_t t;
    t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

static void aes_inv_shift_rows(uint8_t s[16]) {
    uint8_t t;
    t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
}

static void aes_mix_columns(uint8_t s[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t *col = &s[c * 4];
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        col[0] ^= (uint8_t)(all ^ gf_xtime((uint8_t)(a0 ^ a1)));
        col[1] ^= (uint8_t)(all ^ gf_xtime((uint8_t)(a1 ^ a2)));
        col[2] ^= (uint8_t)(all ^ gf_xtime((uint8_t)(a2 ^ a3)));
        col[3] ^= (uint8_t)(all ^ gf_xtime((uint8_t)(a3 ^ a0)));
    }
}

static void aes_inv_mix_columns(uint8_t s[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t *col = &s[c * 4];
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        col[0] = (uint8_t)(gf_mul(a0, 0x0e) ^ gf_mul(a1, 0x0b) ^ gf_mul(a2, 0x0d) ^ gf_mul(a3, 0x09));
        col[1] = (uint8_t)(gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0e) ^ gf_mul(a2, 0x0b) ^ gf_mul(a3, 0x0d));
        col[2] = (uint8_t)(gf_mul(a0, 0x0d) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0e) ^ gf_mul(a3, 0x0b));
        col[3] = (uint8_t)(gf_mul(a0, 0x0b) ^ gf_mul(a1, 0x0d) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0e));
    }
}

static void aes128_encrypt_with_rk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    init_aes_sboxes();
    uint8_t st[16];
    memcpy(st, in, 16);
    aes_add_rk(st, rk);
    for (int r = 1; r < 10; r++) {
        for (int i = 0; i < 16; i++) st[i] = g_sbox[st[i]];
        aes_shift_rows(st);
        aes_mix_columns(st);
        aes_add_rk(st, rk + r * 16);
    }
    for (int i = 0; i < 16; i++) st[i] = g_sbox[st[i]];
    aes_shift_rows(st);
    aes_add_rk(st, rk + 160);
    memcpy(out, st, 16);
}

static void aes128_decrypt_with_rk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    init_aes_sboxes();
    uint8_t st[16];
    memcpy(st, in, 16);
    aes_add_rk(st, rk + 160);
    for (int r = 9; r >= 1; r--) {
        aes_inv_shift_rows(st);
        for (int i = 0; i < 16; i++) st[i] = g_inv_sbox[st[i]];
        aes_add_rk(st, rk + r * 16);
        aes_inv_mix_columns(st);
    }
    aes_inv_shift_rows(st);
    for (int i = 0; i < 16; i++) st[i] = g_inv_sbox[st[i]];
    aes_add_rk(st, rk);
    memcpy(out, st, 16);
}

void edp_aes128_encrypt_block(const edp_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]) {
    aes128_encrypt_with_rk(ctx->rk, in, out);
}

void edp_aes128_decrypt_block(const edp_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]) {
    aes128_decrypt_with_rk(ctx->rk, in, out);
}

bool edp_aes128_ecb_encrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out) {
    if (!in || !out || !key || (len & 0xFu) != 0) return false;
    if (len == 0) return true;
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES128, kCCOptionECBMode,
                                 key, 16, NULL, in, len, out, len, &moved);
    return st == kCCSuccess && moved == len;
}

bool edp_aes128_ecb_decrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out) {
    if (!in || !out || !key || (len & 0xFu) != 0) return false;
    if (len == 0) return true;
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES128, kCCOptionECBMode,
                                 key, 16, NULL, in, len, out, len, &moved);
    return st == kCCSuccess && moved == len;
}

/* ---- EdpEDisk legacy tweaked AES-128 ---- */

static const char EDP_SALT_MAGIC[16] = {
    'E','D','P','S','E','C','D','I','S','K','2','0','0','7','0','9'
};

static bool edp_tweaked_aes_run(bool encrypt,
                                uint64_t byte_offset,
                                const uint8_t *in,
                                size_t len,
                                const uint8_t *key,
                                size_t key_len,
                                uint8_t *out) {
    if (!in || !out || !key || key_len == 0 || (len & 0xFu) != 0) return false;
    uint8_t k16[16];
    for (size_t i = 0; i < 16; i++) {
        k16[i] = key[i % key_len] ^ (uint8_t)EDP_SALT_MAGIC[i];
    }
    edp_aes128_ctx_t base;
    edp_aes128_init(&base, k16);

    uint8_t rk_tweak[176];
    size_t blocks = len >> 4;
    uint64_t off = byte_offset;
    for (size_t b = 0; b < blocks; b++) {
        uint8_t off_le[8];
        for (int k = 0; k < 8; k++) off_le[k] = (uint8_t)((off >> (k * 8)) & 0xFFu);
        for (int j = 0; j < 176; j++) {
            rk_tweak[j] = base.rk[j] ^ off_le[j & 7];
        }
        if (encrypt) {
            aes128_encrypt_with_rk(rk_tweak, in + b * 16, out + b * 16);
        } else {
            aes128_decrypt_with_rk(rk_tweak, in + b * 16, out + b * 16);
        }
        off += 16;
    }

    edp_secure_zero(k16, sizeof(k16));
    edp_secure_zero(&base, sizeof(base));
    edp_secure_zero(rk_tweak, sizeof(rk_tweak));
    return true;
}

bool edp_tweaked_aes_encrypt(uint64_t byte_offset, const uint8_t *in, size_t len,
                             const uint8_t *key, size_t key_len, uint8_t *out) {
    return edp_tweaked_aes_run(true, byte_offset, in, len, key, key_len, out);
}

bool edp_tweaked_aes_decrypt(uint64_t byte_offset, const uint8_t *in, size_t len,
                             const uint8_t *key, size_t key_len, uint8_t *out) {
    return edp_tweaked_aes_run(false, byte_offset, in, len, key, key_len, out);
}

/* ---- Standard GM/T 0002-2012 SM4 (computed algebraically over GF(2^8)) ---- */

static uint8_t g_sm4_sbox[256];
static bool g_sm4_ready = false;

static uint8_t sm4_gf_mul(uint8_t a, uint8_t b) {
    /* Irreducible polynomial x^8 + x^7 + x^6 + x^5 + x^4 + x^2 + 1 (0x1F5) */
    uint8_t res = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1u) res ^= a;
        bool hi = (a & 0x80u) != 0;
        a <<= 1;
        if (hi) a ^= 0xF5u;
        b >>= 1;
    }
    return res;
}

static uint8_t sm4_gf_inv(uint8_t a) {
    if (a == 0) return 0;
    uint8_t r = 1, base = a;
    uint8_t exp = 254;
    while (exp) {
        if (exp & 1u) r = sm4_gf_mul(r, base);
        base = sm4_gf_mul(base, base);
        exp >>= 1;
    }
    return r;
}

static uint8_t sm4_affine(uint8_t x) {
    /* Standard SM4 affine map A1 * x + C1 (row0 = 0xD3 rotated right, C1 = 0xD3) */
    uint8_t out = 0;
    uint8_t r = 0xD3u;
    for (int i = 0; i < 8; i++) {
        uint8_t v = (uint8_t)(x & r);
        uint8_t parity = 0;
        while (v) { parity ^= (v & 1u); v >>= 1; }
        out = (uint8_t)((out << 1) | parity);
        r = (uint8_t)((r >> 1) | ((r & 1u) << 7));
    }
    return (uint8_t)(out ^ 0xD3u);
}

static void init_sm4_sbox(void) {
    if (g_sm4_ready) return;
    for (int i = 0; i < 256; i++) {
        uint8_t a = sm4_affine((uint8_t)i);
        uint8_t inv = sm4_gf_inv(a);
        g_sm4_sbox[i] = sm4_affine(inv);
    }
    g_sm4_ready = true;
}

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline uint32_t sm4_tau(uint32_t a) {
    return ((uint32_t)g_sm4_sbox[(a >> 24) & 0xFFu] << 24) |
           ((uint32_t)g_sm4_sbox[(a >> 16) & 0xFFu] << 16) |
           ((uint32_t)g_sm4_sbox[(a >>  8) & 0xFFu] <<  8) |
           ((uint32_t)g_sm4_sbox[ a        & 0xFFu]);
}

static inline uint32_t sm4_ck(int i) {
    uint32_t c0 = (uint32_t)(((4 * i + 0) * 7) & 0xFF);
    uint32_t c1 = (uint32_t)(((4 * i + 1) * 7) & 0xFF);
    uint32_t c2 = (uint32_t)(((4 * i + 2) * 7) & 0xFF);
    uint32_t c3 = (uint32_t)(((4 * i + 3) * 7) & 0xFF);
    return (c0 << 24) | (c1 << 16) | (c2 << 8) | c3;
}

void edp_sm4_init(edp_sm4_ctx_t *ctx, const uint8_t key[16]) {
    init_sm4_sbox();
    uint32_t k[4];
    k[0] = load_be32(key + 0)  ^ 0xA3B1BAC6u;
    k[1] = load_be32(key + 4)  ^ 0x56AA3350u;
    k[2] = load_be32(key + 8)  ^ 0x677D9197u;
    k[3] = load_be32(key + 12) ^ 0xB27022DCu;

    for (int i = 0; i < 32; i++) {
        uint32_t b = sm4_tau(k[(i + 1) & 3] ^ k[(i + 2) & 3] ^ k[(i + 3) & 3] ^ sm4_ck(i));
        uint32_t lp = b ^ rotl32(b, 13) ^ rotl32(b, 23);
        k[i & 3] ^= lp;
        ctx->rk[i] = k[i & 3];
    }
}

static void sm4_crypt_block(const uint32_t rk[32], bool decrypt, const uint8_t in[16], uint8_t out[16]) {
    uint32_t x[4];
    x[0] = load_be32(in + 0);
    x[1] = load_be32(in + 4);
    x[2] = load_be32(in + 8);
    x[3] = load_be32(in + 12);

    for (int i = 0; i < 32; i++) {
        uint32_t rki = decrypt ? rk[31 - i] : rk[i];
        uint32_t b = sm4_tau(x[(i + 1) & 3] ^ x[(i + 2) & 3] ^ x[(i + 3) & 3] ^ rki);
        uint32_t l = b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24);
        x[i & 3] ^= l;
    }
    store_be32(out + 0,  x[3]);
    store_be32(out + 4,  x[2]);
    store_be32(out + 8,  x[1]);
    store_be32(out + 12, x[0]);
}

void edp_sm4_encrypt_block(const edp_sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]) {
    sm4_crypt_block(ctx->rk, false, in, out);
}

void edp_sm4_decrypt_block(const edp_sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]) {
    sm4_crypt_block(ctx->rk, true, in, out);
}

bool edp_sm4_ecb_encrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out) {
    if (!in || !out || !key || (len & 0xFu) != 0) return false;
    edp_sm4_ctx_t ctx;
    edp_sm4_init(&ctx, key);
    for (size_t off = 0; off < len; off += 16) {
        edp_sm4_encrypt_block(&ctx, in + off, out + off);
    }
    edp_secure_zero(&ctx, sizeof(ctx));
    return true;
}

bool edp_sm4_ecb_decrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out) {
    if (!in || !out || !key || (len & 0xFu) != 0) return false;
    edp_sm4_ctx_t ctx;
    edp_sm4_init(&ctx, key);
    for (size_t off = 0; off < len; off += 16) {
        edp_sm4_decrypt_block(&ctx, in + off, out + off);
    }
    edp_secure_zero(&ctx, sizeof(ctx));
    return true;
}

void edp_default_pwd_transform(char out_pwd[16]) {
    /* EdpEDisk v0x206 default password internal derivation string */
    static const uint8_t k_default_derived[10] = {
        0x4Cu, 0x74u, 0x53u, 0x57u, 0x69u, 0x5Bu, 0x32u, 0x66u, 0x29u, 0x6Au
    };
    memset(out_pwd, 0, 16);
    memcpy(out_pwd, k_default_derived, sizeof(k_default_derived));
}
