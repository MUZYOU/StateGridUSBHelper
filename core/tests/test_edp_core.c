#include "edp_crypto.h"
#include "edp_disk.h"
#include "edp_shadow.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        sscanf(hex + i * 2, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
}

static void test_aes128_nist(void) {
    uint8_t key[16], pt[16], ct_exp[16], ct[16], rt[16];
    hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    hex_to_bytes("6bc1bee22e409f96e93d7e117393172a", pt, 16);
    hex_to_bytes("3ad77bb40d7a3660a89ecaf32466ef97", ct_exp, 16);

    assert(edp_aes128_ecb_encrypt(pt, 16, key, ct));
    assert(memcmp(ct, ct_exp, 16) == 0);
    assert(edp_aes128_ecb_decrypt(ct, 16, key, rt));
    assert(memcmp(rt, pt, 16) == 0);
    printf("[PASS] AES-128-ECB NIST FIPS-197 vector\n");
}

static void test_sm4_gmt(void) {
    uint8_t key[16], pt[16], ct_exp[16], ct[16], rt[16];
    hex_to_bytes("0123456789abcdeffedcba9876543210", key, 16);
    hex_to_bytes("0123456789abcdeffedcba9876543210", pt, 16);
    hex_to_bytes("681edf34d206965e86b3e94f536e4246", ct_exp, 16);

    assert(edp_sm4_ecb_encrypt(pt, 16, key, ct));
    assert(memcmp(ct, ct_exp, 16) == 0);
    assert(edp_sm4_ecb_decrypt(ct, 16, key, rt));
    assert(memcmp(rt, pt, 16) == 0);
    printf("[PASS] SM4-ECB GM/T 0002-2012 official vector\n");
}

static void test_tweaked_aes(void) {
    const uint8_t key[] = "TestUniqueID_325D_6410";
    uint8_t plain[512], enc[512], dec[512], enc2[512];
    for (int i = 0; i < 512; i++) plain[i] = (uint8_t)((i * 37 + 11) & 0xFF);

    assert(edp_tweaked_aes_encrypt(12u * 512u, plain, 512, key, sizeof(key) - 1, enc));
    assert(memcmp(plain, enc, 512) != 0);
    /* Different offset must produce different ciphertext */
    assert(edp_tweaked_aes_encrypt(13u * 512u, plain, 512, key, sizeof(key) - 1, enc2));
    assert(memcmp(enc, enc2, 512) != 0);

    assert(edp_tweaked_aes_decrypt(12u * 512u, enc, 512, key, sizeof(key) - 1, dec));
    assert(memcmp(plain, dec, 512) == 0);
    printf("[PASS] EdpEDisk tweaked AES-128 offset-dependent round-trip\n");
}

static void test_default_pwd_and_crc(void) {
    char sub[16];
    edp_default_pwd_transform(sub);
    assert(strlen(sub) == 10);

    uint32_t c1 = edp_crc32(0, (const uint8_t *)"0000aaaa", 8);
    uint32_t c2 = edp_crc32(0, (const uint8_t *)"0000aaaa", 8);
    uint32_t c3 = edp_crc32(0, (const uint8_t *)"wrongpwd", 8);
    assert(c1 == c2);
    assert(c1 != c3);
    printf("[PASS] Non-inverted CRC32 and v0x0206 default password transform\n");
}

static void test_synthetic_v0206_sm4_disk(void) {
    char tmpl[] = "/tmp/edp-unit-XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);

    const uint64_t total_sectors = 4096; /* 2 MB */
    const uint64_t total_bytes = total_sectors * 512ULL;
    assert(ftruncate(fd, (off_t)total_bytes) == 0);

    const char *uid = "0123456789ABCDEF&0";
    const size_t uid_len = strlen(uid);

    /* Sector 4: Tag index ("$$$<seed>$$$" + XOR stream + "LLGB" + part_sec=12) */
    uint8_t sec4[512];
    memset(sec4, 0, sizeof(sec4));
    const uint32_t seed = 123456789u;
    snprintf((char *)sec4, 24, "$$$%u$$$", seed);
    uint8_t payload4[0xF4 * 2];
    memset(payload4, 0, sizeof(payload4));
    put_le32(payload4 + 0x00, seed ^ 0x88888888u);
    put_le32(payload4 + 0x21, 0x42474C4Cu); /* "LLGB" */
    payload4[0x2b] = 12;
    payload4[0x2c] = 1;
    uint16_t k = (uint16_t)((seed & 0xFFFFu) ^ ((seed >> 16) & 0xFFFFu));
    for (int i = 0; i < 0xF4; i++) {
        uint16_t w = (uint16_t)payload4[i * 2] | ((uint16_t)payload4[i * 2 + 1] << 8);
        w ^= k;
        put_le16(payload4 + i * 2, w);
        k = (uint16_t)(k + 0x100u - (uint16_t)i - 1u);
    }
    memcpy(sec4 + 0x18, payload4, sizeof(payload4));
    assert(pwrite(fd, sec4, 512, 4 * 512) == 512);

    /* Build v0x0206 partition table at Sector 12 */
    const char *user_pwd = "0000aaaa";
    char internal_pwd[16];
    edp_default_pwd_transform(internal_pwd);
    uint8_t pwd_md5[16];
    edp_md5((const uint8_t *)internal_pwd, strlen(internal_pwd), pwd_md5);

    uint8_t file_key[16];
    for (int i = 0; i < 16; i++) file_key[i] = (uint8_t)(0xA1u + i * 7u);
    uint8_t enc_file_key[16];
    assert(edp_sm4_ecb_encrypt(file_key, 16, pwd_md5, enc_file_key));

    uint32_t pwd_crc = edp_crc32(0, (const uint8_t *)user_pwd, strlen(user_pwd));
    uint32_t fk_crc = edp_crc32(0, file_key, 16);

    uint8_t sec12_plain[512];
    memset(sec12_plain, 0, sizeof(sec12_plain));
    uint8_t *p0 = sec12_plain;
    /* Partition 0 = Exchange Area (type 2, SM4-ECB mode 2, start=64, size=2048*512) */
    memcpy(p0 + 0x00, "EDPF", 4);
    put_le32(p0 + 0x0C, EDP_PART_TYPE_SHARE);
    put_le32(p0 + 0x14, 1); /* encrypted */
    put_le64(p0 + 0x18, 64);
    put_le32(p0 + 0x20, 512);
    put_le64(p0 + 0x28, 2048ULL * 512ULL);
    put_le32(p0 + 0x30, pwd_crc);
    put_le32(p0 + 0x34, fk_crc);
    memcpy(p0 + 0x38, enc_file_key, 16);
    p0[0x58] = EDP_ENC_MODE_SM4_V1;
    /* Format version 0x0206 XOR 0x88 at offset 0x120 */
    put_le16(sec12_plain + 0x120, (uint16_t)(0x0206u ^ 0x88u));

    uint32_t uid_crc = edp_crc32(0, (const uint8_t *)uid, uid_len);
    uint8_t uid_crc_le[4];
    put_le32(uid_crc_le, uid_crc);

    uint8_t sec12_enc[512];
    assert(edp_tweaked_aes_encrypt(0, sec12_plain, 512, uid_crc_le, 4, sec12_enc));
    assert(pwrite(fd, sec12_enc, 512, 12 * 512) == 512);

    /* Write encrypted fake exFAT VBR at Exchange Area sector 0 (physical sector 64) */
    uint8_t vbr_plain[512];
    memset(vbr_plain, 0, sizeof(vbr_plain));
    vbr_plain[0] = 0xEB; vbr_plain[1] = 0x76; vbr_plain[2] = 0x90;
    memcpy(vbr_plain + 3, "EXFAT   ", 8);
    vbr_plain[510] = 0x55; vbr_plain[511] = 0xAA;

    uint8_t vbr_enc[512];
    assert(edp_sm4_ecb_encrypt(vbr_plain, 512, file_key, vbr_enc));
    assert(pwrite(fd, vbr_enc, 512, 64 * 512) == 512);

    /* Probe & unlock */
    edp_disk_meta_t meta;
    char err[256] = {0};
    assert(edp_probe_disk(fd, tmpl, "325d", "6410", "0123456789ABCDEF", &meta, err, sizeof(err)));
    assert(meta.format_version == 0x0206);
    assert(meta.share_index == 0);

    /* Wrong password must be rejected */
    edp_session_t bad_sess;
    assert(!edp_unlock_exchange(fd, &meta, "wrong123", &bad_sess, err, sizeof(err)));

    /* Right password must succeed and sniff exFAT */
    edp_session_t sess;
    assert(edp_unlock_exchange(fd, &meta, user_pwd, &sess, err, sizeof(err)));
    assert(sess.fs_type == EDP_FS_EXFAT);

    uint8_t read_vbr[512];
    assert(edp_session_pread_decrypted(&sess, 0, read_vbr, 512));
    assert(memcmp(read_vbr, vbr_plain, 512) == 0);

    edp_session_wipe(&sess);
    close(fd);
    unlink(tmpl);
    printf("[PASS] Synthetic v0x0206 SM4-ECB probe, password check, and decrypted read\n");
}

int main(void) {
    test_aes128_nist();
    test_sm4_gmt();
    test_tweaked_aes();
    test_default_pwd_and_crc();
    test_synthetic_v0206_sm4_disk();
    printf("All EdpEDisk core unit tests passed!\n");
    return 0;
}
