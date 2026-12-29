#include "edp_crypto.h"
#include "edp_disk.h"
#include "edp_hdiutil_util.h"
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

static void build_synthetic_sec4(uint8_t sec4[512], uint32_t seed, uint8_t part_sec) {
    memset(sec4, 0, 512);
    snprintf((char *)sec4, 24, "$$$%u$$$", seed);
    uint8_t payload4[0xF4 * 2];
    memset(payload4, 0, sizeof(payload4));
    put_le32(payload4 + 0x00, seed ^ 0x88888888u);
    put_le32(payload4 + 0x21, 0x42474C4Cu); /* "LLGB" */
    payload4[0x2b] = part_sec;
    payload4[0x2c] = 1;
    uint16_t k = (uint16_t)((seed & 0xFFFFu) ^ ((seed >> 16) & 0xFFFFu));
    for (int i = 0; i < 0xF4; i++) {
        uint16_t w = (uint16_t)payload4[i * 2] | ((uint16_t)payload4[i * 2 + 1] << 8);
        w ^= k;
        put_le16(payload4 + i * 2, w);
        k = (uint16_t)(k + 0x100u - (uint16_t)i - 1u);
    }
    memcpy(sec4 + 0x18, payload4, sizeof(payload4));
}

static void test_probe_variants_backup_and_pwd_fallback(void) {
    char tmpl[] = "/tmp/edp-unit-var-XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);

    const uint64_t total_sectors = 4096; /* 2 MB */
    const uint64_t total_bytes = total_sectors * 512ULL;
    assert(ftruncate(fd, (off_t)total_bytes) == 0);

    uint8_t sec4[512];
    build_synthetic_sec4(sec4, 987654321u, 12);
    assert(pwrite(fd, sec4, 512, 4 * 512) == 512);

    /* Case 1: Multi-LUN "&1" serial + raw "0000aaaa" MD5 key (manually reset default password) */
    const char *uid_lun1 = "E0D55EA57491E3C1691A0045&1";
    const char *user_pwd = "0000aaaa";
    uint8_t raw_md5[16];
    edp_md5((const uint8_t *)user_pwd, strlen(user_pwd), raw_md5);

    uint8_t file_key[16];
    for (int i = 0; i < 16; i++) file_key[i] = (uint8_t)(0x33u + i * 13u);
    uint8_t enc_file_key[16];
    assert(edp_sm4_ecb_encrypt(file_key, 16, raw_md5, enc_file_key));

    uint8_t sec12_plain[512];
    memset(sec12_plain, 0, sizeof(sec12_plain));
    memcpy(sec12_plain + 0x00, "EDPF", 4);
    put_le32(sec12_plain + 0x0C, EDP_PART_TYPE_SHARE);
    put_le32(sec12_plain + 0x14, 1);
    put_le64(sec12_plain + 0x18, 64);
    put_le32(sec12_plain + 0x20, 512);
    put_le64(sec12_plain + 0x28, 1024ULL * 512ULL);
    put_le32(sec12_plain + 0x30, edp_crc32(0, (const uint8_t *)user_pwd, strlen(user_pwd)));
    put_le32(sec12_plain + 0x34, edp_crc32(0, file_key, 16));
    memcpy(sec12_plain + 0x38, enc_file_key, 16);
    sec12_plain[0x58] = EDP_ENC_MODE_SM4_V1;
    put_le16(sec12_plain + 0x120, (uint16_t)(0x0206u ^ 0x88u));

    uint8_t uid_crc_le[4];
    put_le32(uid_crc_le, edp_crc32(0, (const uint8_t *)uid_lun1, strlen(uid_lun1)));
    uint8_t sec12_enc[512];
    assert(edp_tweaked_aes_encrypt(0, sec12_plain, 512, uid_crc_le, 4, sec12_enc));
    assert(pwrite(fd, sec12_enc, 512, 12 * 512) == 512);

    uint8_t vbr_plain[512], vbr_enc[512];
    memset(vbr_plain, 0, sizeof(vbr_plain));
    memcpy(vbr_plain + 3, "EXFAT   ", 8);
    vbr_plain[510] = 0x55; vbr_plain[511] = 0xAA;
    assert(edp_sm4_ecb_encrypt(vbr_plain, 512, file_key, vbr_enc));
    assert(pwrite(fd, vbr_enc, 512, 64 * 512) == 512);

    edp_disk_meta_t meta;
    char err[256] = {0};
    assert(edp_probe_disk(fd, tmpl, "0951", "1666", "e0d55ea57491e3c1691a0045", &meta, err, sizeof(err)));
    assert(strcmp(meta.unique_id, uid_lun1) == 0);
    assert(!meta.used_backup_meta);

    /* Unlock must succeed via raw "0000aaaa" fallback when factory transform doesn't match FileKeyCRC */
    edp_session_t sess;
    assert(edp_unlock_exchange(fd, &meta, "0000aaaa", &sess, err, sizeof(err)));
    assert(sess.fs_type == EDP_FS_EXFAT);
    edp_session_wipe(&sess);

    /* Case 2: Primary Sector 12 corrupted while primary Sector 4 is intact -> fallback to end-of-disk backup! */
    uint64_t bkp_base = total_bytes - 0x80000u;
    assert(pwrite(fd, sec4, 512, (off_t)bkp_base) == 512);
    /* Write Sector 11 ("DRKB") with mixed-case VID/PID recovery in backup region */
    uint8_t sec11[512];
    memset(sec11, 0, sizeof(sec11));
    memcpy(sec11, "DRKB", 4);
    uint8_t pdkb_plain[256];
    memset(pdkb_plain, 0, sizeof(pdkb_plain));
    memcpy(pdkb_plain, "PDKB", 4);
    const char *uid_bkp = "CUSTOM_BKP_UID&0";
    memcpy(pdkb_plain + 4, uid_bkp, strlen(uid_bkp));

    uint8_t concat_buf[256 + 4 + 4 + 8];
    memcpy(concat_buf, sec11, 256);
    memcpy(concat_buf + 256, "0951", 4);
    memcpy(concat_buf + 260, "AbCd", 4); /* mixed case won't match; use "0951" + "ABCD" (v_lo + p_up) */
    memcpy(concat_buf + 260, "ABCD", 4);
    put_le64(concat_buf + 264, total_bytes);
    uint8_t s11_crc_le[4];
    put_le32(s11_crc_le, edp_crc32(0, concat_buf, sizeof(concat_buf)));
    assert(edp_tweaked_aes_encrypt(0, pdkb_plain, 256, s11_crc_le, 4, sec11 + 256));
    assert(pwrite(fd, sec11, 512, (off_t)(bkp_base + (11u - 4u) * 512u)) == 512);

    put_le32(uid_crc_le, edp_crc32(0, (const uint8_t *)uid_bkp, strlen(uid_bkp)));
    assert(edp_tweaked_aes_encrypt(0, sec12_plain, 512, uid_crc_le, 4, sec12_enc));
    assert(pwrite(fd, sec12_enc, 512, (off_t)(bkp_base + (12u - 4u) * 512u)) == 512);

    /* Corrupt primary Sector 12 */
    uint8_t garbage[512];
    memset(garbage, 0xFF, sizeof(garbage));
    assert(pwrite(fd, garbage, 512, 12 * 512) == 512);

    assert(edp_probe_disk(fd, tmpl, "0951", "abcd", "UNRELATED_SERIAL", &meta, err, sizeof(err)));
    assert(meta.used_backup_meta);
    assert(meta.diag_tried_backup);
    assert(meta.diag_has_sec11_drkb);
    assert(meta.diag_sec11_recovered);
    assert(strcmp(meta.unique_id, uid_bkp) == 0);

    close(fd);
    unlink(tmpl);
    printf("[PASS] Multi-LUN &1, raw 0000aaaa fallback, Sector 11 mixed-case & backup fallback\n");
}

static void write_synth_v0206_file(int fd,
                                   uint64_t total_bytes,
                                   const char *uid,
                                   const char *user_pwd,
                                   uint8_t key_seed) {
    assert(ftruncate(fd, (off_t)total_bytes) == 0);

    uint8_t sec4[512];
    build_synthetic_sec4(sec4, 123456789u, 12);
    assert(pwrite(fd, sec4, 512, 4 * 512) == 512);

    uint8_t raw_md5[16];
    edp_md5((const uint8_t *)user_pwd, strlen(user_pwd), raw_md5);
    uint8_t file_key[16];
    for (int i = 0; i < 16; i++) file_key[i] = (uint8_t)(key_seed + i * 7u);
    uint8_t enc_file_key[16];
    assert(edp_sm4_ecb_encrypt(file_key, 16, raw_md5, enc_file_key));

    uint8_t sec12_plain[512];
    memset(sec12_plain, 0, sizeof(sec12_plain));
    memcpy(sec12_plain + 0x00, "EDPF", 4);
    put_le32(sec12_plain + 0x0C, EDP_PART_TYPE_SHARE);
    put_le32(sec12_plain + 0x14, 1);
    put_le64(sec12_plain + 0x18, 64);
    put_le32(sec12_plain + 0x20, 512);
    put_le64(sec12_plain + 0x28, 1024ULL * 512ULL);
    put_le32(sec12_plain + 0x30, edp_crc32(0, (const uint8_t *)user_pwd, strlen(user_pwd)));
    put_le32(sec12_plain + 0x34, edp_crc32(0, file_key, 16));
    memcpy(sec12_plain + 0x38, enc_file_key, 16);
    sec12_plain[0x58] = EDP_ENC_MODE_SM4_V1;
    put_le16(sec12_plain + 0x120, (uint16_t)(0x0206u ^ 0x88u));

    uint8_t uid_crc_le[4];
    put_le32(uid_crc_le, edp_crc32(0, (const uint8_t *)uid, strlen(uid)));
    uint8_t sec12_enc[512];
    assert(edp_tweaked_aes_encrypt(0, sec12_plain, 512, uid_crc_le, 4, sec12_enc));
    assert(pwrite(fd, sec12_enc, 512, 12 * 512) == 512);

    uint8_t vbr_plain[512], vbr_enc[512];
    memset(vbr_plain, 0, sizeof(vbr_plain));
    memcpy(vbr_plain + 3, "EXFAT   ", 8);
    vbr_plain[510] = 0x55; vbr_plain[511] = 0xAA;
    assert(edp_sm4_ecb_encrypt(vbr_plain, 512, file_key, vbr_enc));
    assert(pwrite(fd, vbr_enc, 512, 64 * 512) == 512);
}

static void test_verify_disk_identity(void) {
    char t_orig[] = "/tmp/edp-id-orig-XXXXXX";
    char t_size[] = "/tmp/edp-id-size-XXXXXX";
    char t_key[]  = "/tmp/edp-id-key-XXXXXX";
    char t_uid[]  = "/tmp/edp-id-uid-XXXXXX";

    int fd_orig = mkstemp(t_orig);
    int fd_size = mkstemp(t_size);
    int fd_key  = mkstemp(t_key);
    int fd_uid  = mkstemp(t_uid);
    assert(fd_orig >= 0 && fd_size >= 0 && fd_key >= 0 && fd_uid >= 0);

    const uint64_t disk_bytes = 4096ULL * 512ULL;
    write_synth_v0206_file(fd_orig, disk_bytes, "IDTEST_SERIAL&0", "Pass1234", 0x21u);
    write_synth_v0206_file(fd_size, disk_bytes + 512ULL, "IDTEST_SERIAL&0", "Pass1234", 0x21u);
    write_synth_v0206_file(fd_key,  disk_bytes, "IDTEST_SERIAL&0", "Pass1234", 0x77u);
    write_synth_v0206_file(fd_uid,  disk_bytes, "OTHER_SERIAL&0",  "Pass1234", 0x21u);

    edp_disk_meta_t meta;
    edp_session_t sess;
    char err[256] = {0};
    assert(edp_probe_disk(fd_orig, t_orig, "325d", "6410", "IDTEST_SERIAL", &meta, err, sizeof(err)));
    assert(edp_unlock_exchange(fd_orig, &meta, "Pass1234", &sess, err, sizeof(err)));

    /* Matching disk succeeds */
    assert(edp_verify_disk_identity(fd_orig, &sess, err, sizeof(err)));
    /* Different size fails */
    assert(!edp_verify_disk_identity(fd_size, &sess, err, sizeof(err)));
    /* Same size, different file_key_crc fails */
    assert(!edp_verify_disk_identity(fd_key, &sess, err, sizeof(err)));
    /* Same size, different unique_id fails */
    assert(!edp_verify_disk_identity(fd_uid, &sess, err, sizeof(err)));

    edp_session_wipe(&sess);
    close(fd_orig); close(fd_size); close(fd_key); close(fd_uid);
    unlink(t_orig); unlink(t_size); unlink(t_key); unlink(t_uid);
    printf("[PASS] Disk identity verification (match, size mismatch, key CRC, unique_id)\n");
}

static void test_hdiutil_info_parser_and_candidates(void) {
    const char *sample =
        "framework       : 683.100.3\n"
        "driver          : 683.100.3\n"
        "================================================\n"
        "image-path      : http://127.0.0.1:50123/aaaa1111bbbb2222/exchange.img\n"
        "image-alias     : http://127.0.0.1:50123/aaaa1111bbbb2222/exchange.img\n"
        "shadow-path     : /tmp/edp-session-100/exchange.shadow\n"
        "icon-path       : /System/Library/CoreServices/CoreTypes.bundle\n"
        "/dev/disk5\t\t\t\n"
        "/dev/disk5s1\tWindows_NTFS\t/Volumes/交换区 1   \n"
        "================================================\n"
        "image-path      : http://127.0.0.1:50456/cccc3333dddd4444/exchange.img\n"
        "/dev/disk6\t\t\t\n"
        "/dev/disk6s1\tMicrosoft Basic Data\t\n";

    char dev[64], mnt[256];
    assert(edp_parse_hdiutil_info(sample, "aaaa1111bbbb2222", dev, sizeof(dev), mnt, sizeof(mnt)));
    assert(strcmp(dev, "/dev/disk5") == 0);
    assert(strcmp(mnt, "/Volumes/交换区 1") == 0);

    assert(edp_parse_hdiutil_info(sample, "cccc3333dddd4444", dev, sizeof(dev), mnt, sizeof(mnt)));
    assert(strcmp(dev, "/dev/disk6") == 0);
    assert(mnt[0] == '\0');

    assert(!edp_parse_hdiutil_info(sample, "nonexistent9999", dev, sizeof(dev), mnt, sizeof(mnt)));
    assert(dev[0] == '\0' && mnt[0] == '\0');

    char norm[64];
    assert(edp_normalize_candidate_disk("/dev/rdisk4", norm, sizeof(norm)));
    assert(strcmp(norm, "/dev/rdisk4") == 0);
    assert(edp_normalize_candidate_disk("/dev/disk12", norm, sizeof(norm)));
    assert(strcmp(norm, "/dev/rdisk12") == 0);

    assert(!edp_normalize_candidate_disk("/dev/rdisk4s1", norm, sizeof(norm)));
    assert(!edp_normalize_candidate_disk("/dev/rdisk4;rm", norm, sizeof(norm)));
    assert(!edp_normalize_candidate_disk("../etc", norm, sizeof(norm)));
    assert(!edp_normalize_candidate_disk("", norm, sizeof(norm)));
    assert(!edp_normalize_candidate_disk("/dev/disk", norm, sizeof(norm)));
    printf("[PASS] hdiutil info parser and candidate disk validator\n");
}

static bool is_valid_utf8(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (p[0] < 0x80u) {
            p += 1;
        } else if (p[0] >= 0xC2u && p[0] <= 0xDFu && (p[1] & 0xC0u) == 0x80u) {
            p += 2;
        } else if (p[0] >= 0xE0u && p[0] <= 0xEFu &&
                   (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u &&
                   !(p[0] == 0xE0u && p[1] < 0xA0u) &&
                   !(p[0] == 0xEDu && p[1] >= 0xA0u)) {
            p += 3;
        } else if (p[0] >= 0xF0u && p[0] <= 0xF4u &&
                   (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u &&
                   !(p[0] == 0xF0u && p[1] < 0x90u) &&
                   !(p[0] == 0xF4u && p[1] >= 0x90u)) {
            p += 4;
        } else {
            return false;
        }
    }
    return true;
}

static void test_utf8_safe_truncation_and_json_escape(void) {
    const char *zh = "挂载虚拟卷失败：资源忙\"路径\\测试\n换行\t\x01!";
    char dst[512];

    for (size_t cap = 1; cap <= 48; cap++) {
        memset(dst, 0xAA, sizeof(dst));
        edp_utf8_safe_copy(zh, dst, cap);
        assert(strlen(dst) < cap);
        assert(is_valid_utf8(dst));

        memset(dst, 0xAA, sizeof(dst));
        edp_json_escape(zh, dst, cap);
        assert(strlen(dst) < cap);
        assert(is_valid_utf8(dst));
    }

    /* Long 507-byte valid UTF-8 Chinese string (169 * 3 bytes) into 512-byte buffer */
    char long_zh[600];
    size_t pos = 0;
    for (int i = 0; i < 180; i++) {
        memcpy(long_zh + pos, "盘", 3);
        pos += 3;
    }
    long_zh[pos] = '\0';
    edp_json_escape(long_zh, dst, sizeof(dst));
    assert(strlen(dst) == 510); /* 170 complete 3-byte UTF-8 chars fit in 511 bytes */
    assert(is_valid_utf8(dst));

    /* Exact 507 bytes with leading quote/backslash that would otherwise split a 3-byte char */
    char tricky[540];
    tricky[0] = '"';
    for (int i = 0; i < 175; i++) {
        memcpy(tricky + 1 + i * 3, "中", 3);
    }
    tricky[1 + 175 * 3] = '\0';
    edp_json_escape(tricky, dst, sizeof(dst));
    assert(strlen(dst) < sizeof(dst));
    assert(dst[0] == '\\' && dst[1] == '"');
    assert(is_valid_utf8(dst));

    /* Invalid lone UTF-8 bytes replaced with '?' */
    const char bad[] = {'A', (char)0xE7, (char)0x94, 'B', (char)0xFF, '\0'};
    edp_utf8_safe_copy(bad, dst, sizeof(dst));
    assert(strcmp(dst, "A??B?") == 0);
    assert(is_valid_utf8(dst));
    edp_json_escape(bad, dst, sizeof(dst));
    assert(strcmp(dst, "A??B?") == 0);
    assert(is_valid_utf8(dst));

    printf("[PASS] UTF-8-safe truncation and JSON escaping\n");
}

static void test_sector11_chs_aligned_size(void) {
    char tmpl[] = "/tmp/edp-unit-chs-XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);

    /* Non-CHS-aligned total size: 2 cylinders + 1000 extra sectors */
    const uint64_t chs_unit = 255ULL * 63ULL * 512ULL; /* 8,225,280 bytes */
    const uint64_t chs_bytes = 2ULL * chs_unit;
    const uint64_t total_bytes = chs_bytes + 1000ULL * 512ULL;
    assert(ftruncate(fd, (off_t)total_bytes) == 0);

    uint8_t sec4[512];
    build_synthetic_sec4(sec4, 555666777u, 12);
    assert(pwrite(fd, sec4, 512, 4 * 512) == 512);

    /* Encrypt Sector 11 ("DRKB") using the CHS-aligned size instead of total_bytes,
     * and store a synthetic UniqueID that differs from the USB serial number. */
    const char *uid_chs = "disk&ven_mock&prod_usb_disk";
    uint8_t sec11[512];
    memset(sec11, 0, sizeof(sec11));
    memcpy(sec11, "DRKB", 4);
    uint8_t pdkb_plain[256];
    memset(pdkb_plain, 0, sizeof(pdkb_plain));
    memcpy(pdkb_plain, "PDKB", 4);
    memcpy(pdkb_plain + 4, uid_chs, strlen(uid_chs));

    uint8_t concat_buf[256 + 4 + 4 + 8];
    memcpy(concat_buf, sec11, 256);
    memcpy(concat_buf + 256, "090c", 4);
    memcpy(concat_buf + 260, "1000", 4);
    put_le64(concat_buf + 264, chs_bytes);
    uint8_t s11_crc_le[4];
    put_le32(s11_crc_le, edp_crc32(0, concat_buf, sizeof(concat_buf)));
    assert(edp_tweaked_aes_encrypt(0, pdkb_plain, 256, s11_crc_le, 4, sec11 + 256));
    assert(pwrite(fd, sec11, 512, 11 * 512) == 512);

    /* Encrypt Sector 12 ("EDPF") with uid_chs */
    uint8_t sec12_plain[512];
    memset(sec12_plain, 0, sizeof(sec12_plain));
    memcpy(sec12_plain + 0x00, "EDPF", 4);
    put_le32(sec12_plain + 0x0C, EDP_PART_TYPE_SHARE);
    put_le32(sec12_plain + 0x14, 1);
    put_le64(sec12_plain + 0x18, 64);
    put_le32(sec12_plain + 0x20, 512);
    put_le64(sec12_plain + 0x28, 1024ULL * 512ULL);
    put_le32(sec12_plain + 0x30, edp_crc32(0, (const uint8_t *)"Pass1234", 8));
    sec12_plain[0x58] = EDP_ENC_MODE_SM4_V1;
    put_le16(sec12_plain + 0x120, (uint16_t)(0x0206u ^ 0x88u));

    uint8_t uid_crc_le[4];
    put_le32(uid_crc_le, edp_crc32(0, (const uint8_t *)uid_chs, strlen(uid_chs)));
    uint8_t sec12_enc[512];
    assert(edp_tweaked_aes_encrypt(0, sec12_plain, 512, uid_crc_le, 4, sec12_enc));
    assert(pwrite(fd, sec12_enc, 512, 12 * 512) == 512);

    edp_disk_meta_t meta;
    char err[256] = {0};
    assert(edp_probe_disk(fd, tmpl, "090c", "1000", "MOCK_USB_SERIAL_001", &meta, err, sizeof(err)));
    assert(meta.diag_has_sec11_drkb);
    assert(meta.diag_sec11_recovered);
    assert(strcmp(meta.unique_id, uid_chs) == 0);
    assert(meta.format_version == 0x0206u);
    assert(meta.share_index == 0);

    close(fd);
    unlink(tmpl);
    printf("[PASS] Sector 11 DRKB recovery with CHS 255x63 aligned disk size\n");
}

int main(void) {
    test_aes128_nist();
    test_sm4_gmt();
    test_tweaked_aes();
    test_default_pwd_and_crc();
    test_synthetic_v0206_sm4_disk();
    test_probe_variants_backup_and_pwd_fallback();
    test_verify_disk_identity();
    test_hdiutil_info_parser_and_candidates();
    test_utf8_safe_truncation_and_json_escape();
    test_sector11_chs_aligned_size();
    printf("All EdpEDisk core unit tests passed!\n");
    return 0;
}
