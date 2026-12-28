#ifndef EDP_DISK_H
#define EDP_DISK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDP_PART_TYPE_BOOT    1u
#define EDP_PART_TYPE_SHARE   2u /* 交换区 (Exchange Area) */
#define EDP_PART_TYPE_ENCRYPT 4u /* 保密区 (Intranet Encrypted Area) */

#define EDP_ENC_MODE_LEGACY_0 0u /* Legacy tweaked AES */
#define EDP_ENC_MODE_LEGACY_1 1u /* Tweaked AES-128 */
#define EDP_ENC_MODE_SM4_V1   2u /* SM4-ECB */
#define EDP_ENC_MODE_AES_ECB  3u /* AES-128-ECB (OpenSSL) */
#define EDP_ENC_MODE_SM4_ECB  4u /* SM4-ECB (OpenSSL) */

typedef enum {
    EDP_FS_UNKNOWN = 0,
    EDP_FS_EXFAT   = 1,
    EDP_FS_NTFS    = 2,
    EDP_FS_FAT     = 3
} edp_fs_type_t;

typedef struct {
    uint32_t magic;            /* "EDPF" = 0x46504445 */
    uint32_t part_type;        /* 1=Boot, 2=Share(Exchange), 4=Encrypt */
    uint32_t is_encrypted;     /* 1=encrypted, 0=plaintext */
    uint64_t start_sector;     /* Starting physical sector */
    uint32_t bytes_per_sector; /* Usually 512 */
    uint64_t partition_size;   /* Partition byte length */
    uint32_t pwd_crc;          /* Non-inverted CRC32 of user password */
    uint32_t file_key_crc;     /* Non-inverted CRC32 of decrypted FileKey */
    uint8_t  enc_file_key[16]; /* Encrypted FileKey bytes */
    uint8_t  encrypt_mode;     /* EDP_ENC_MODE_* */
} edp_partition_info_t;

typedef struct {
    char     device_path[256];
    uint64_t disk_size_bytes;
    uint32_t sector_size;
    uint32_t sector_offset;     /* Usually 0 */
    uint16_t format_version;    /* 0x0206 or 0x0202 */
    uint8_t  part_info_sector;  /* From Sector 4 tag index (usually 12) */
    uint8_t  part_info_count;   /* Sector count (usually 1) */
    bool     used_backup_meta;  /* True if loaded from end-of-disk backup */
    bool     diag_has_sec11_drkb;   /* Sanitized diag: Sector 11 starts with "DRKB" */
    bool     diag_sec11_recovered;  /* Sanitized diag: Sector 11 PDKB decrypted */
    bool     diag_tried_backup;     /* Sanitized diag: end-of-disk backup area probed */
    int      diag_candidates_tried; /* Sanitized diag: count of UniqueID candidates tried */
    char     unique_id[256];    /* Resolved UniqueID used to decrypt metadata */
    int      partition_count;
    edp_partition_info_t partitions[3];
    int      share_index;       /* Index in partitions[] for Exchange Area, or -1 */
} edp_disk_meta_t;

typedef struct {
    int      fd;                /* Open file descriptor to raw disk/image */
    bool     writable;
    edp_disk_meta_t meta;
    edp_partition_info_t share; /* Active Exchange Area partition */
    uint8_t  file_key[16];      /* Decrypted FileKey (zeroed on close) */
    size_t   file_key_len;      /* 16 for v0x206, 8 for v0x202 */
    edp_fs_type_t fs_type;      /* Detected Exchange Area filesystem */
    char     volume_label[64];  /* Optional detected label */
} edp_session_t;

/* Query total size and sector size of a raw macOS disk or regular image file. */
bool edp_get_device_geometry(int fd, uint64_t *out_disk_bytes, uint32_t *out_sector_size);

/* Verify an open raw disk fd matches the geometry and EDP metadata of `sess`. */
bool edp_verify_disk_identity(int fd,
                              const edp_session_t *sess,
                              char *err_buf,
                              size_t err_cap);

/*
 * Probe and parse EdpEDisk metadata from an already-opened read-only fd.
 * usb_vid / usb_pid: 4-hex-char strings like "325D" / "6410" (optional, may be NULL).
 * usb_serial: hardware USB serial string from IOKit (optional, may be NULL).
 */
bool edp_probe_disk(int fd,
                    const char *device_path,
                    const char *usb_vid,
                    const char *usb_pid,
                    const char *usb_serial,
                    edp_disk_meta_t *out_meta,
                    char *err_buf,
                    size_t err_cap);

/*
 * Verify user password and derive decrypted FileKey for the Exchange Area.
 * Also reads & decrypts sector 0 of the Exchange Area to detect exFAT/NTFS/FAT.
 */
bool edp_unlock_exchange(int fd,
                         const edp_disk_meta_t *meta,
                         const char *password,
                         edp_session_t *out_session,
                         char *err_buf,
                         size_t err_cap);

/* Decrypt or encrypt a sector-aligned buffer at relative byte offset inside Exchange Area. */
bool edp_session_decrypt(const edp_session_t *sess,
                         uint64_t rel_byte_offset,
                         const uint8_t *in,
                         size_t len,
                         uint8_t *out);

bool edp_session_encrypt(const edp_session_t *sess,
                         uint64_t rel_byte_offset,
                         const uint8_t *in,
                         size_t len,
                         uint8_t *out);

/* Read and decrypt arbitrary byte range [rel_offset, rel_offset + len) from Exchange Area. */
bool edp_session_pread_decrypted(const edp_session_t *sess,
                                 uint64_t rel_offset,
                                 uint8_t *out_buf,
                                 size_t len);

/* Human-readable helpers */
const char *edp_fs_type_name(edp_fs_type_t fs);
const char *edp_encrypt_mode_name(uint8_t mode);

/* Wipe secrets in edp_session_t (does not close fd). */
void edp_session_wipe(edp_session_t *sess);

#ifdef __cplusplus
}
#endif

#endif /* EDP_DISK_H */
