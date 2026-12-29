#include "edp_disk.h"
#include "edp_crypto.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#include <sys/disk.h>
#endif

static inline uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

static void set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf && err_cap > 0) {
        snprintf(err_buf, err_cap, "%s", msg ? msg : "Unknown error");
    }
}

static bool pread_exact(int fd, void *buf, size_t len, uint64_t offset) {
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, len - done, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += (size_t)n;
    }
    return true;
}

bool edp_get_device_geometry(int fd, uint64_t *out_disk_bytes, uint32_t *out_sector_size) {
    if (fd < 0 || !out_disk_bytes || !out_sector_size) return false;
    struct stat st;
    if (fstat(fd, &st) != 0) return false;

    if (S_ISREG(st.st_mode)) {
        *out_disk_bytes = (uint64_t)st.st_size;
        *out_sector_size = 512u;
        return true;
    }

#ifdef __APPLE__
    uint32_t blk_size = 0;
    uint64_t blk_cnt = 0;
    if (ioctl(fd, DKIOCGETBLOCKSIZE, &blk_size) == 0 &&
        ioctl(fd, DKIOCGETBLOCKCOUNT, &blk_cnt) == 0 &&
        blk_size >= 512 && blk_cnt > 0) {
        *out_sector_size = blk_size;
        *out_disk_bytes = blk_cnt * (uint64_t)blk_size;
        return true;
    }
#endif
    return false;
}

/* Parse Sector 4 ("$$$<seed>$$$") tag index block */
static bool parse_tag_index_sector(const uint8_t *sec, size_t sec_sz,
                                   uint8_t *out_part_sector, uint8_t *out_part_count) {
    if (sec_sz < 512) return false;
    if (memcmp(sec, "$$$", 3) != 0) return false;

    /* Find closing "$$$" within first 24 bytes */
    const uint8_t *end = NULL;
    for (size_t i = 3; i + 3 <= 24; i++) {
        if (sec[i] == '$' && sec[i + 1] == '$' && sec[i + 2] == '$') {
            end = sec + i;
            break;
        }
    }
    if (!end || end == sec + 3) return false;

    char num_str[32];
    size_t nlen = (size_t)(end - (sec + 3));
    if (nlen >= sizeof(num_str)) return false;
    memcpy(num_str, sec + 3, nlen);
    num_str[nlen] = '\0';

    char *ep = NULL;
    unsigned long seed_ul = strtoul(num_str, &ep, 10);
    if (!ep || *ep != '\0') return false;
    uint32_t seed = (uint32_t)seed_ul;

    uint8_t dec[512];
    memcpy(dec, sec + 0x18, 0xF4 * 2);

    uint16_t k = (uint16_t)((seed & 0xFFFFu) ^ ((seed >> 16) & 0xFFFFu));
    for (int i = 0; i < 0xF4; i++) {
        uint16_t w = rd_le16(dec + i * 2);
        w ^= k;
        wr_le16(dec + i * 2, w);
        k = (uint16_t)(k + 0x100u - (uint16_t)i - 1u);
    }

    if (rd_le32(dec + 0) != (seed ^ 0x88888888u)) return false;
    if (rd_le32(dec + 0x21) != 0x42474C4Cu) return false; /* "LLGB" */

    uint8_t ps = dec[0x2b];
    uint8_t pc = dec[0x2c];
    *out_part_sector = ps ? ps : 12u;
    *out_part_count = pc ? pc : 1u;
    return true;
}

static void format_hex4(const char *src, bool upper, char out[5]) {
    /* Strip optional "0x" prefix */
    if (src[0] == '0' && (src[1] == 'x' || src[1] == 'X')) src += 2;
    size_t len = strlen(src);
    char tmp[5] = {'0', '0', '0', '0', '\0'};
    if (len > 4) {
        src += (len - 4);
        len = 4;
    }
    memcpy(tmp + (4 - len), src, len);
    for (int i = 0; i < 4; i++) {
        out[i] = (char)(upper ? toupper((unsigned char)tmp[i]) : tolower((unsigned char)tmp[i]));
    }
    out[4] = '\0';
}

/* Try decrypting Sector 11 ("DRKB" + encrypted "PDKB") to recover exact Windows UniqueID */
static bool try_recover_sector11_unique_id(const uint8_t *sec11,
                                           const char *usb_vid,
                                           const char *usb_pid,
                                           uint64_t disk_size_bytes,
                                           uint32_t sec_sz,
                                           char out_uid[256]) {
    if (!sec11 || !usb_vid || !usb_pid || !usb_vid[0] || !usb_pid[0]) return false;
    if (rd_le32(sec11) != 0x424B5244u) return false; /* "DRKB" */

    char v_lo[5], v_up[5], p_lo[5], p_up[5];
    format_hex4(usb_vid, false, v_lo);
    format_hex4(usb_vid, true, v_up);
    format_hex4(usb_pid, false, p_lo);
    format_hex4(usb_pid, true, p_up);

    const char *pairs[8][2] = {
        {v_lo, p_lo},
        {v_up, p_up},
        {v_lo, p_up},
        {v_up, p_lo},
        {p_lo, v_lo},
        {p_up, v_up},
        {p_lo, v_up},
        {p_up, v_lo},
    };

    /* Some Windows USB drivers / legacy IOCTL_DISK_GET_DRIVE_GEOMETRY report
     * CHS (255 heads * 63 sectors/track) cylinder-aligned DiskSize instead of
     * the exact raw LBA capacity reported by macOS DKIOCGETBLOCKCOUNT. */
    uint64_t size_cands[2] = {disk_size_bytes, 0};
    int nsizes = 1;
    uint64_t chs_unit = 255ULL * 63ULL * (uint64_t)(sec_sz ? sec_sz : 512u);
    uint64_t chs_size = (chs_unit > 0) ? ((disk_size_bytes / chs_unit) * chs_unit) : 0;
    if (chs_size > 0 && chs_size != disk_size_bytes) {
        size_cands[nsizes++] = chs_size;
    }

    uint8_t concat_buf[256 + 4 + 4 + 8];
    uint8_t dec[256];

    for (int s = 0; s < nsizes; s++) {
        for (int c = 0; c < 8; c++) {
            memcpy(concat_buf, sec11, 256);
            memcpy(concat_buf + 256, pairs[c][0], 4);
            memcpy(concat_buf + 260, pairs[c][1], 4);
            wr_le64(concat_buf + 264, size_cands[s]);

            uint32_t crc = edp_crc32(0, concat_buf, sizeof(concat_buf));
            uint8_t crc_le[4];
            wr_le32(crc_le, crc);

            if (!edp_tweaked_aes_decrypt(0, sec11 + 256, 256, crc_le, 4, dec)) continue;
            if (rd_le32(dec) == 0x424B4450u) { /* "PDKB" */
                size_t slen = strnlen((const char *)(dec + 4), 251);
                if (slen > 0) {
                    memcpy(out_uid, dec + 4, slen);
                    out_uid[slen] = '\0';
                    return true;
                }
            }
        }
    }
    return false;
}

static bool try_decrypt_part_sector(const uint8_t *sec12,
                                    const char *uid_candidate,
                                    uint8_t out_dec[512],
                                    uint16_t *out_ver) {
    if (!uid_candidate || !uid_candidate[0]) return false;
    uint32_t crc = edp_crc32(0, (const uint8_t *)uid_candidate, strlen(uid_candidate));
    uint8_t crc_le[4];
    wr_le32(crc_le, crc);

    if (!edp_tweaked_aes_decrypt(0, sec12, 512, crc_le, 4, out_dec)) return false;
    if (rd_le32(out_dec) != 0x46504445u) return false; /* "EDPF" */

    uint16_t v206 = rd_le16(out_dec + 0x120) ^ 0x88u;
    if (v206 == 0x0206u) {
        *out_ver = 0x0206u;
        return true;
    }
    uint16_t v202 = rd_le16(out_dec + 0x0C0) ^ 0x88u;
    if (v202 == 0x0202u) {
        *out_ver = 0x0202u;
        return true;
    }
    /* Accept other known versions if magic matches */
    *out_ver = v206;
    return true;
}

static void parse_partitions_v206(const uint8_t dec[512], edp_disk_meta_t *meta) {
    meta->partition_count = 0;
    meta->share_index = -1;
    for (int i = 0; i < 3; i++) {
        const uint8_t *p = dec + i * 0x60;
        edp_partition_info_t *dst = &meta->partitions[i];
        memset(dst, 0, sizeof(*dst));
        dst->magic = rd_le32(p + 0x00);
        dst->part_type = rd_le32(p + 0x0C);
        dst->is_encrypted = rd_le32(p + 0x14);
        dst->start_sector = rd_le64(p + 0x18);
        dst->bytes_per_sector = rd_le32(p + 0x20);
        if (dst->bytes_per_sector < 512) dst->bytes_per_sector = 512;
        dst->partition_size = rd_le64(p + 0x28);
        dst->pwd_crc = rd_le32(p + 0x30);
        dst->file_key_crc = rd_le32(p + 0x34);
        memcpy(dst->enc_file_key, p + 0x38, 16);
        dst->encrypt_mode = p[0x58];

        if (dst->part_type != 0 && dst->partition_size > 0) {
            meta->partition_count++;
            if (dst->part_type == EDP_PART_TYPE_SHARE && meta->share_index < 0) {
                meta->share_index = i;
            }
        }
    }
}

static void parse_partitions_v202(const uint8_t dec[512], edp_disk_meta_t *meta) {
    meta->partition_count = 0;
    meta->share_index = -1;
    for (int i = 0; i < 3; i++) {
        const uint8_t *p = dec + i * 0x40;
        edp_partition_info_t *dst = &meta->partitions[i];
        memset(dst, 0, sizeof(*dst));
        dst->magic = rd_le32(p + 0x00);
        dst->part_type = rd_le32(p + 0x0C);
        dst->is_encrypted = rd_le32(p + 0x14);
        dst->start_sector = rd_le64(p + 0x18);
        dst->bytes_per_sector = rd_le32(p + 0x20);
        if (dst->bytes_per_sector < 512) dst->bytes_per_sector = 512;
        dst->partition_size = rd_le64(p + 0x28);
        dst->pwd_crc = rd_le32(p + 0x30);
        dst->file_key_crc = rd_le32(p + 0x34);
        memcpy(dst->enc_file_key, p + 0x38, 8);
        dst->encrypt_mode = EDP_ENC_MODE_LEGACY_0;

        if (dst->part_type != 0 && dst->partition_size > 0) {
            meta->partition_count++;
            if (dst->part_type == EDP_PART_TYPE_SHARE && meta->share_index < 0) {
                meta->share_index = i;
            }
        }
    }
}

static void make_case_variant(const char *src, bool upper, char *dst, size_t cap) {
    size_t i = 0;
    for (; src[i] && i + 1 < cap; i++) {
        dst[i] = (char)(upper ? toupper((unsigned char)src[i]) : tolower((unsigned char)src[i]));
    }
    dst[i] = '\0';
}

#define EDP_MAX_UID_CANDIDATES 36

static void add_uid_candidate(char candidates[EDP_MAX_UID_CANDIDATES][256],
                              int *ncand,
                              const char *val) {
    if (!val || !val[0] || *ncand >= EDP_MAX_UID_CANDIDATES) return;
    for (int i = 0; i < *ncand; i++) {
        if (strcmp(candidates[i], val) == 0) return;
    }
    snprintf(candidates[*ncand], 256, "%s", val);
    (*ncand)++;
}

static void add_uid_with_cases(char candidates[EDP_MAX_UID_CANDIDATES][256],
                               int *ncand,
                               const char *base) {
    if (!base || !base[0]) return;
    char lo[256], up[256];
    add_uid_candidate(candidates, ncand, base);
    make_case_variant(base, false, lo, sizeof(lo));
    make_case_variant(base, true, up, sizeof(up));
    add_uid_candidate(candidates, ncand, lo);
    add_uid_candidate(candidates, ncand, up);
}

static void add_serial_variants(char candidates[EDP_MAX_UID_CANDIDATES][256],
                                int *ncand,
                                const char *raw_serial) {
    if (!raw_serial || !raw_serial[0]) return;

    /* Trim leading/trailing ASCII whitespace and control characters */
    while (*raw_serial && (unsigned char)*raw_serial <= 0x20u) raw_serial++;
    size_t len = strlen(raw_serial);
    while (len > 0 && (unsigned char)raw_serial[len - 1] <= 0x20u) len--;
    if (len == 0) return;

    char clean[240];
    if (len >= sizeof(clean)) len = sizeof(clean) - 1;
    memcpy(clean, raw_serial, len);
    clean[len] = '\0';

    add_uid_with_cases(candidates, ncand, clean);

    /* Windows USBSTOR appends "&0" (or "&1"/"&2"/"&3" for multi-LUN composite drives) */
    char lo_ser[240], up_ser[240], tmp[256];
    make_case_variant(clean, false, lo_ser, sizeof(lo_ser));
    make_case_variant(clean, true, up_ser, sizeof(up_ser));

    static const char *lun_suffixes[] = {"&0", "&1", "&2", "&3"};
    for (size_t s = 0; s < sizeof(lun_suffixes) / sizeof(lun_suffixes[0]); s++) {
        snprintf(tmp, sizeof(tmp), "%s%s", clean, lun_suffixes[s]);
        add_uid_candidate(candidates, ncand, tmp);
        snprintf(tmp, sizeof(tmp), "%s%s", lo_ser, lun_suffixes[s]);
        add_uid_candidate(candidates, ncand, tmp);
        snprintf(tmp, sizeof(tmp), "%s%s", up_ser, lun_suffixes[s]);
        add_uid_candidate(candidates, ncand, tmp);
    }

    /* If serial already contains '&', also try the prefix before '&' (and with &0/&1) */
    const char *amp = strchr(clean, '&');
    if (amp && amp > clean) {
        char prefix[240];
        size_t plen = (size_t)(amp - clean);
        if (plen >= sizeof(prefix)) plen = sizeof(prefix) - 1;
        memcpy(prefix, clean, plen);
        prefix[plen] = '\0';
        add_uid_with_cases(candidates, ncand, prefix);
        char lo_p[240], up_p[240];
        make_case_variant(prefix, false, lo_p, sizeof(lo_p));
        make_case_variant(prefix, true, up_p, sizeof(up_p));
        for (size_t s = 0; s < 2; s++) {
            snprintf(tmp, sizeof(tmp), "%s%s", prefix, lun_suffixes[s]);
            add_uid_candidate(candidates, ncand, tmp);
            snprintf(tmp, sizeof(tmp), "%s%s", lo_p, lun_suffixes[s]);
            add_uid_candidate(candidates, ncand, tmp);
            snprintf(tmp, sizeof(tmp), "%s%s", up_p, lun_suffixes[s]);
            add_uid_candidate(candidates, ncand, tmp);
        }
    }

    /* Also try stripping leading zeros if serial is zero-padded */
    const char *nz = clean;
    while (*nz == '0') nz++;
    if (nz > clean && *nz != '\0') {
        add_uid_with_cases(candidates, ncand, nz);
        snprintf(tmp, sizeof(tmp), "%s&0", nz);
        add_uid_with_cases(candidates, ncand, tmp);
    }
}

static bool try_decrypt_part_at_region(int fd,
                                       uint64_t disk_bytes,
                                       uint32_t sec_sz,
                                       uint64_t base_byte_off,
                                       bool using_backup,
                                       uint8_t part_sec,
                                       const char *usb_vid,
                                       const char *usb_pid,
                                       const char *usb_serial,
                                       edp_disk_meta_t *out_meta,
                                       uint8_t out_dec12[512],
                                       uint16_t *out_ver) {
    uint64_t off11 = using_backup ? (base_byte_off + (uint64_t)(11u - 4u) * sec_sz)
                                  : (base_byte_off + 11u * sec_sz);
    uint64_t off12 = using_backup ? (base_byte_off + (uint64_t)(part_sec - 4u) * sec_sz)
                                  : (base_byte_off + (uint64_t)part_sec * sec_sz);

    uint8_t sec11[4096], sec12[4096];
    if (off12 + sec_sz > disk_bytes || !pread_exact(fd, sec12, sec_sz, off12)) {
        return false;
    }
    bool has_sec11 = (off11 + sec_sz <= disk_bytes) && pread_exact(fd, sec11, sec_sz, off11);

    char candidates[EDP_MAX_UID_CANDIDATES][256];
    int ncand = 0;

    if (has_sec11) {
        if (rd_le32(sec11) == 0x424B5244u) { /* "DRKB" */
            out_meta->diag_has_sec11_drkb = true;
        }
        char uid11[256];
        if (try_recover_sector11_unique_id(sec11, usb_vid, usb_pid, disk_bytes, sec_sz, uid11)) {
            out_meta->diag_sec11_recovered = true;
            add_uid_with_cases(candidates, &ncand, uid11);
        }
    }
    add_serial_variants(candidates, &ncand, usb_serial);

    out_meta->diag_candidates_tried += ncand;

    for (int i = 0; i < ncand; i++) {
        if (try_decrypt_part_sector(sec12, candidates[i], out_dec12, out_ver)) {
            snprintf(out_meta->unique_id, sizeof(out_meta->unique_id), "%s", candidates[i]);
            return true;
        }
    }
    return false;
}

bool edp_probe_disk(int fd,
                    const char *device_path,
                    const char *usb_vid,
                    const char *usb_pid,
                    const char *usb_serial,
                    edp_disk_meta_t *out_meta,
                    char *err_buf,
                    size_t err_cap) {
    if (fd < 0 || !out_meta) {
        set_err(err_buf, err_cap, "Invalid arguments to edp_probe_disk");
        return false;
    }
    memset(out_meta, 0, sizeof(*out_meta));
    out_meta->share_index = -1;
    if (device_path) {
        snprintf(out_meta->device_path, sizeof(out_meta->device_path), "%s", device_path);
    }

    uint64_t disk_bytes = 0;
    uint32_t sec_sz = 512;
    if (!edp_get_device_geometry(fd, &disk_bytes, &sec_sz)) {
        set_err(err_buf, err_cap, "Failed to query disk geometry");
        return false;
    }
    if (sec_sz < 512 || sec_sz > 4096 || (sec_sz & (sec_sz - 1)) != 0) {
        set_err(err_buf, err_cap, "Unsupported sector size");
        return false;
    }
    out_meta->disk_size_bytes = disk_bytes;
    out_meta->sector_size = sec_sz;

    /* Try primary location (offset=0, and GPT offset=33 if GPT header detected) then backup */
    uint8_t sec0[4096];
    uint32_t candidate_offsets[3] = {0, 33, 0};
    int num_offsets = 1;
    if (pread_exact(fd, sec0, sec_sz, 0) && pread_exact(fd, sec0, sec_sz, sec_sz)) {
        if (memcmp(sec0, "EFI PART", 8) == 0) {
            num_offsets = 2; /* Check both 0 and 33 for GPT */
        }
    }

    uint8_t sec4[4096];
    bool found_primary_tag = false;
    uint8_t part_sec = 12, part_cnt = 1;
    uint64_t base_byte_off = 0;

    for (int oi = 0; oi < num_offsets; oi++) {
        uint64_t off4 = (uint64_t)(candidate_offsets[oi] + 4u) * sec_sz;
        if (off4 + sec_sz <= disk_bytes && pread_exact(fd, sec4, sec_sz, off4)) {
            if (parse_tag_index_sector(sec4, sec_sz, &part_sec, &part_cnt)) {
                out_meta->sector_offset = candidate_offsets[oi];
                base_byte_off = (uint64_t)candidate_offsets[oi] * sec_sz;
                found_primary_tag = true;
                break;
            }
        }
    }

    uint8_t dec12[512];
    uint16_t ver = 0;
    bool ok12 = false;
    bool found_any_tag = found_primary_tag;

    if (found_primary_tag) {
        out_meta->part_info_sector = part_sec;
        out_meta->part_info_count = part_cnt;
        out_meta->used_backup_meta = false;
        ok12 = try_decrypt_part_at_region(fd, disk_bytes, sec_sz, base_byte_off, false,
                                          part_sec, usb_vid, usb_pid, usb_serial,
                                          out_meta, dec12, &ver);
    }

    /* Fallback: try end-of-disk backup sectors (disk_size - 0x80000, mirrors sectors 4..12)
     * whenever primary tag wasn't found OR primary Sector 12 failed to decrypt. */
    if (!ok12 && disk_bytes > 0x80000u + 9u * sec_sz) {
        uint64_t bkp_base = disk_bytes - 0x80000u;
        uint8_t bkp_part_sec = part_sec, bkp_part_cnt = part_cnt;
        if (pread_exact(fd, sec4, sec_sz, bkp_base) &&
            parse_tag_index_sector(sec4, sec_sz, &bkp_part_sec, &bkp_part_cnt)) {
            found_any_tag = true;
            out_meta->diag_tried_backup = true;
            if (try_decrypt_part_at_region(fd, disk_bytes, sec_sz, bkp_base, true,
                                           bkp_part_sec, usb_vid, usb_pid, usb_serial,
                                           out_meta, dec12, &ver)) {
                out_meta->part_info_sector = bkp_part_sec;
                out_meta->part_info_count = bkp_part_cnt;
                out_meta->used_backup_meta = true;
                ok12 = true;
            }
        }
    }

    if (!found_any_tag) {
        set_err(err_buf, err_cap, "未检测到国网安全U盘特征标识（Sector 4 Tag Index 不匹配）");
        return false;
    }

    if (!ok12) {
        set_err(err_buf, err_cap, "无法使用设备标识解密分区表（请确认 USB 序列号与 VID/PID 正确）");
        return false;
    }

    out_meta->format_version = ver;
    if (ver == 0x0202u) {
        parse_partitions_v202(dec12, out_meta);
    } else {
        parse_partitions_v206(dec12, out_meta);
    }

    if (out_meta->share_index < 0) {
        set_err(err_buf, err_cap, "未在设备分区表中找到「交换区」");
        return false;
    }
    return true;
}

static void detect_fs_from_vbr(const uint8_t sec[512], edp_fs_type_t *out_fs, char label[64]) {
    if (memcmp(sec + 3, "EXFAT   ", 8) == 0) {
        *out_fs = EDP_FS_EXFAT;
        snprintf(label, 64, "交换区");
        return;
    }
    if (memcmp(sec + 3, "NTFS    ", 8) == 0) {
        *out_fs = EDP_FS_NTFS;
        snprintf(label, 64, "交换区");
        return;
    }
    if (memcmp(sec + 0x52, "FAT32   ", 8) == 0 ||
        memcmp(sec + 0x36, "FAT16   ", 8) == 0 ||
        memcmp(sec + 0x36, "FAT12   ", 8) == 0 ||
        memcmp(sec + 0x36, "FAT", 3) == 0) {
        *out_fs = EDP_FS_FAT;
        snprintf(label, 64, "交换区");
        return;
    }
    *out_fs = EDP_FS_UNKNOWN;
}

static bool try_decrypt_file_key(uint8_t mode,
                                 const uint8_t enc_file_key[16],
                                 const char *key_pwd,
                                 size_t key_len,
                                 uint32_t expected_crc,
                                 uint8_t out_fkey[16]) {
    uint8_t md5_key[16];
    edp_md5((const uint8_t *)key_pwd, strlen(key_pwd), md5_key);

    uint8_t fkey[16];
    memset(fkey, 0, sizeof(fkey));

    bool dec_ok = false;
    if (mode == EDP_ENC_MODE_SM4_V1 || mode == EDP_ENC_MODE_SM4_ECB) {
        dec_ok = edp_sm4_ecb_decrypt(enc_file_key, 16, md5_key, fkey);
    } else if (mode == EDP_ENC_MODE_AES_ECB) {
        dec_ok = edp_aes128_ecb_decrypt(enc_file_key, 16, md5_key, fkey);
        if (dec_ok && edp_crc32(0, fkey, key_len) != expected_crc) {
            /* Match EdpEDiskCtrl.dll fallback: try legacy tweaked AES if AES-ECB CRC mismatches */
            dec_ok = edp_tweaked_aes_decrypt(0, enc_file_key, 16, md5_key, 16, fkey);
        }
    } else {
        dec_ok = edp_tweaked_aes_decrypt(0, enc_file_key, 16, md5_key, 16, fkey);
    }
    edp_secure_zero(md5_key, sizeof(md5_key));

    if (dec_ok && edp_crc32(0, fkey, key_len) == expected_crc) {
        memcpy(out_fkey, fkey, 16);
        edp_secure_zero(fkey, sizeof(fkey));
        return true;
    }
    edp_secure_zero(fkey, sizeof(fkey));
    return false;
}

bool edp_unlock_exchange(int fd,
                         const edp_disk_meta_t *meta,
                         const char *password,
                         edp_session_t *out_session,
                         char *err_buf,
                         size_t err_cap) {
    if (fd < 0 || !meta || !password || !out_session || meta->share_index < 0) {
        set_err(err_buf, err_cap, "无效的解锁参数");
        return false;
    }

    memset(out_session, 0, sizeof(*out_session));
    out_session->fd = fd;
    out_session->meta = *meta;
    out_session->share = meta->partitions[meta->share_index];

    /* Step 1: Strictly verify user password CRC32 against stored PwdCRC */
    uint32_t pwd_crc = edp_crc32(0, (const uint8_t *)password, strlen(password));
    if (pwd_crc != out_session->share.pwd_crc) {
        edp_session_wipe(out_session);
        set_err(err_buf, err_cap, "交换区密码错误，请重新输入");
        return false;
    }

    /* Step 2 & 3: Derive MD5 key and decrypt FileKey according to EncryptMode.
     * For v0x0206 default password "0000aaaa", try factory derived string first,
     * and fall back to raw "0000aaaa" if user manually reset password back to it. */
    uint8_t fkey[16];
    memset(fkey, 0, sizeof(fkey));
    size_t key_len = (meta->format_version == 0x0206u) ? 16u : 8u;
    uint8_t mode = out_session->share.encrypt_mode;
    bool key_ok = false;

    if (meta->format_version == 0x0206u && strcmp(password, "0000aaaa") == 0) {
        char derived[16];
        edp_default_pwd_transform(derived);
        key_ok = try_decrypt_file_key(mode, out_session->share.enc_file_key,
                                      derived, key_len, out_session->share.file_key_crc, fkey);
        edp_secure_zero(derived, sizeof(derived));
        if (!key_ok) {
            key_ok = try_decrypt_file_key(mode, out_session->share.enc_file_key,
                                          password, key_len, out_session->share.file_key_crc, fkey);
        }
    } else {
        key_ok = try_decrypt_file_key(mode, out_session->share.enc_file_key,
                                      password, key_len, out_session->share.file_key_crc, fkey);
    }

    if (!key_ok) {
        edp_secure_zero(fkey, sizeof(fkey));
        edp_session_wipe(out_session);
        set_err(err_buf, err_cap, "交换区密钥校验失败（FileKeyCRC 不匹配）");
        return false;
    }

    memcpy(out_session->file_key, fkey, 16);
    out_session->file_key_len = key_len;
    edp_secure_zero(fkey, sizeof(fkey));

    /* Step 4: Decrypt sector 0 of Exchange Area to verify & identify filesystem */
    uint8_t vbr[512];
    if (!edp_session_pread_decrypted(out_session, 0, vbr, sizeof(vbr))) {
        edp_session_wipe(out_session);
        set_err(err_buf, err_cap, "读取交换区引导扇区失败");
        return false;
    }

    detect_fs_from_vbr(vbr, &out_session->fs_type, out_session->volume_label);
    if (out_session->fs_type == EDP_FS_UNKNOWN && vbr[510] == 0x55 && vbr[511] == 0xAA) {
        /* Exchange area might contain an MBR partition table; peek partition 0 VBR */
        uint32_t part0_lba = rd_le32(vbr + 446 + 8);
        if (part0_lba > 0 && (uint64_t)part0_lba * 512u + 512u <= out_session->share.partition_size) {
            uint8_t p_vbr[512];
            if (edp_session_pread_decrypted(out_session, (uint64_t)part0_lba * 512u, p_vbr, sizeof(p_vbr))) {
                detect_fs_from_vbr(p_vbr, &out_session->fs_type, out_session->volume_label);
            }
        }
    }

    return true;
}

static bool session_crypt(const edp_session_t *sess,
                          bool encrypt,
                          uint64_t rel_byte_offset,
                          const uint8_t *in,
                          size_t len,
                          uint8_t *out) {
    if (!sess || !in || !out || (len & 0xFu) != 0) return false;
    if (len == 0) return true;

    if (!sess->share.is_encrypted) {
        if (in != out) memcpy(out, in, len);
        return true;
    }

    uint64_t phys_off = sess->share.start_sector * (uint64_t)sess->share.bytes_per_sector + rel_byte_offset;

    if (sess->meta.format_version == 0x0206u) {
        switch (sess->share.encrypt_mode) {
            case EDP_ENC_MODE_SM4_V1:
            case EDP_ENC_MODE_SM4_ECB:
                return encrypt
                    ? edp_sm4_ecb_encrypt(in, len, sess->file_key, out)
                    : edp_sm4_ecb_decrypt(in, len, sess->file_key, out);
            case EDP_ENC_MODE_AES_ECB:
                return encrypt
                    ? edp_aes128_ecb_encrypt(in, len, sess->file_key, out)
                    : edp_aes128_ecb_decrypt(in, len, sess->file_key, out);
            default:
                return encrypt
                    ? edp_tweaked_aes_encrypt(phys_off, in, len, sess->file_key, 16, out)
                    : edp_tweaked_aes_decrypt(phys_off, in, len, sess->file_key, 16, out);
        }
    } else {
        return encrypt
            ? edp_tweaked_aes_encrypt(phys_off, in, len, sess->file_key, 8, out)
            : edp_tweaked_aes_decrypt(phys_off, in, len, sess->file_key, 8, out);
    }
}

bool edp_session_decrypt(const edp_session_t *sess,
                         uint64_t rel_byte_offset,
                         const uint8_t *in,
                         size_t len,
                         uint8_t *out) {
    return session_crypt(sess, false, rel_byte_offset, in, len, out);
}

bool edp_session_encrypt(const edp_session_t *sess,
                         uint64_t rel_byte_offset,
                         const uint8_t *in,
                         size_t len,
                         uint8_t *out) {
    return session_crypt(sess, true, rel_byte_offset, in, len, out);
}

bool edp_session_pread_decrypted(const edp_session_t *sess,
                                 uint64_t rel_offset,
                                 uint8_t *out_buf,
                                 size_t len) {
    if (!sess || sess->fd < 0 || !out_buf) return false;
    if (len == 0) return true;
    if (rel_offset > sess->share.partition_size || len > sess->share.partition_size - rel_offset) {
        return false;
    }

    uint64_t sec_sz = sess->meta.sector_size ? (uint64_t)sess->meta.sector_size : 512u;
    uint64_t part_base = sess->share.start_sector * (uint64_t)sess->share.bytes_per_sector;

    uint64_t aligned_start = (rel_offset / sec_sz) * sec_sz;
    uint64_t aligned_end = ((rel_offset + len + sec_sz - 1u) / sec_sz) * sec_sz;
    size_t aligned_len = (size_t)(aligned_end - aligned_start);

    /* Fast path for small reads on stack; heap for large reads */
    uint8_t stack_buf[8192];
    uint8_t *tmp = (aligned_len <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(aligned_len);
    if (!tmp) return false;

    bool ok = pread_exact(sess->fd, tmp, aligned_len, part_base + aligned_start);
    if (ok) {
        ok = edp_session_decrypt(sess, aligned_start, tmp, aligned_len, tmp);
    }
    if (ok) {
        memcpy(out_buf, tmp + (rel_offset - aligned_start), len);
    }

    if (tmp != stack_buf) {
        edp_secure_zero(tmp, aligned_len);
        free(tmp);
    } else {
        edp_secure_zero(stack_buf, aligned_len);
    }
    return ok;
}

const char *edp_fs_type_name(edp_fs_type_t fs) {
    switch (fs) {
        case EDP_FS_EXFAT: return "exFAT";
        case EDP_FS_NTFS:  return "NTFS";
        case EDP_FS_FAT:   return "FAT";
        default:           return "未知";
    }
}

const char *edp_encrypt_mode_name(uint8_t mode) {
    switch (mode) {
        case EDP_ENC_MODE_LEGACY_0: return "Legacy-AES-64";
        case EDP_ENC_MODE_LEGACY_1: return "Tweaked-AES-128";
        case EDP_ENC_MODE_SM4_V1:   return "SM4-ECB-v1";
        case EDP_ENC_MODE_AES_ECB:  return "AES-128-ECB";
        case EDP_ENC_MODE_SM4_ECB:  return "SM4-ECB";
        default:                    return "Unknown";
    }
}

bool edp_verify_disk_identity(int fd,
                              const edp_session_t *sess,
                              char *err_buf,
                              size_t err_cap) {
    if (fd < 0 || !sess) {
        set_err(err_buf, err_cap, "无效的身份校验参数");
        return false;
    }

    uint64_t disk_bytes = 0;
    uint32_t disk_sec_sz = 0;
    if (!edp_get_device_geometry(fd, &disk_bytes, &disk_sec_sz) ||
        disk_bytes != sess->meta.disk_size_bytes ||
        disk_sec_sz != sess->meta.sector_size) {
        set_err(err_buf, err_cap, "安全中止：目标 U 盘容量/扇区信息与解锁时不一致，拒绝写入");
        return false;
    }

    edp_disk_meta_t recheck;
    char probe_err[128] = {0};
    if (!edp_probe_disk(fd, sess->meta.device_path, NULL, NULL,
                        sess->meta.unique_id, &recheck, probe_err, sizeof(probe_err)) ||
        recheck.share_index < 0 ||
        recheck.partitions[recheck.share_index].start_sector != sess->share.start_sector ||
        recheck.partitions[recheck.share_index].partition_size != sess->share.partition_size ||
        recheck.partitions[recheck.share_index].file_key_crc != sess->share.file_key_crc ||
        recheck.partitions[recheck.share_index].pwd_crc != sess->share.pwd_crc ||
        recheck.partitions[recheck.share_index].encrypt_mode != sess->share.encrypt_mode) {
        set_err(err_buf, err_cap, "安全中止：目标设备身份校验不匹配（可能被拔插更换），拒绝写入");
        return false;
    }

    return true;
}

void edp_session_wipe(edp_session_t *sess) {
    if (!sess) return;
    edp_secure_zero(sess->file_key, sizeof(sess->file_key));
    edp_secure_zero(sess->share.enc_file_key, sizeof(sess->share.enc_file_key));
    edp_secure_zero(sess->meta.unique_id, sizeof(sess->meta.unique_id));
}
