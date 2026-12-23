#ifndef EDP_CRYPTO_H
#define EDP_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Cryptographic primitives matching VRV EdpEDisk (State Grid edition).
 * Zero third-party dependencies, portable C11 for macOS arm64 & x86_64.
 */

/* Non-inverted CRC32 (init=0, poly=0xEDB88320, no final XOR) used by EdpEDisk. */
uint32_t edp_crc32(uint32_t init, const uint8_t *data, size_t len);

/* Standard RFC 1321 MD5 (16-byte digest). */
void edp_md5(const uint8_t *data, size_t len, uint8_t out_digest[16]);

/* Standard AES-128 block cipher (ECB). */
typedef struct {
    uint8_t rk[176]; /* 11 round keys * 16 bytes */
} edp_aes128_ctx_t;

void edp_aes128_init(edp_aes128_ctx_t *ctx, const uint8_t key[16]);
void edp_aes128_encrypt_block(const edp_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void edp_aes128_decrypt_block(const edp_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
bool edp_aes128_ecb_encrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out);
bool edp_aes128_ecb_decrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out);

/*
 * EdpEDisk legacy tweaked AES-128 (EncryptMode 0/1 & metadata sectors):
 *  - key16[i] = key[i % keylen] ^ "EDPSECDISK200709"[i]
 *  - expand AES-128 round keys (176 bytes)
 *  - for each 16-byte block at byte offset `off` (advancing by +16 per block):
 *      rk_tweak[j] = rk[j] ^ ((uint8_t *)&off_le64)[j & 7]
 *      AES-128 encrypt/decrypt with rk_tweak
 */
bool edp_tweaked_aes_encrypt(uint64_t byte_offset,
                             const uint8_t *in,
                             size_t len,
                             const uint8_t *key,
                             size_t key_len,
                             uint8_t *out);

bool edp_tweaked_aes_decrypt(uint64_t byte_offset,
                             const uint8_t *in,
                             size_t len,
                             const uint8_t *key,
                             size_t key_len,
                             uint8_t *out);

/* Standard GM/T 0002-2012 SM4-128 block cipher (ECB, used by EncryptMode 2 & 4). */
typedef struct {
    uint32_t rk[32];
} edp_sm4_ctx_t;

void edp_sm4_init(edp_sm4_ctx_t *ctx, const uint8_t key[16]);
void edp_sm4_encrypt_block(const edp_sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void edp_sm4_decrypt_block(const edp_sm4_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
bool edp_sm4_ecb_encrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out);
bool edp_sm4_ecb_decrypt(const uint8_t *in, size_t len, const uint8_t key[16], uint8_t *out);

/*
 * EdpEDisk v0x206 default password ("0000aaaa") internal key-string substitution
 * (reproduced from EdpEDiskCtrl.dll 0x10029e70). Writes 10-byte NUL-terminated string.
 */
void edp_default_pwd_transform(char out_pwd[16]);

/* Securely zero memory so compilers do not optimize it away. */
void edp_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* EDP_CRYPTO_H */
