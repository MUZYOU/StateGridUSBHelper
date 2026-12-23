#include "edp_shadow.h"
#include "edp_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static inline uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline uint64_t rd_be64(const uint8_t *p) {
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void set_err(char *buf, size_t cap, const char *msg) {
    if (buf && cap > 0) snprintf(buf, cap, "%s", msg ? msg : "Unknown error");
}

static bool pread_all(int fd, void *buf, size_t len, uint64_t off) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, p + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += (size_t)n;
    }
    return true;
}

static bool pwrite_all(int fd, const void *buf, size_t len, uint64_t off) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, p + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += (size_t)n;
    }
    return true;
}

typedef struct {
    uint32_t version;
    uint32_t sector_size;
    uint32_t band_mult;
    uint64_t sectors_per_band;
    uint64_t band_bytes;
    uint64_t total_sectors;
    uint64_t data_offset;
    uint64_t first_overflow;
    uint64_t file_size;
} shdw_hdr_t;

static bool parse_shdw_header(int fd, shdw_hdr_t *out, uint8_t hdr512[512]) {
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 512) return false;
    if (!pread_all(fd, hdr512, 512, 0)) return false;
    if (memcmp(hdr512, "shdw", 4) != 0) return false;

    uint32_t ver = rd_be32(hdr512 + 0x04);
    uint32_t sec_sz = rd_be32(hdr512 + 0x08);
    uint32_t band_mult = rd_be32(hdr512 + 0x0C);
    if (ver != 4 || sec_sz < 512 || sec_sz > 4096 || band_mult == 0) return false;

    uint64_t total_sectors = rd_be64(hdr512 + 0xA4);
    if (total_sectors == 0) {
        total_sectors = (uint64_t)rd_be32(hdr512 + 0x10);
    }
    uint64_t data_off = rd_be64(hdr512 + 0xAC);
    if (total_sectors == 0 || data_off < 0x200) return false;

    out->version = ver;
    out->sector_size = sec_sz;
    out->band_mult = band_mult;
    out->sectors_per_band = 512u * (uint64_t)band_mult;
    out->band_bytes = out->sectors_per_band * (uint64_t)sec_sz;
    out->total_sectors = total_sectors;
    out->data_offset = data_off;
    out->first_overflow = rd_be64(hdr512 + 0x14);
    out->file_size = (uint64_t)st.st_size;
    return true;
}

typedef struct {
    uint64_t band_id;
    uint64_t file_off;
} band_map_entry_t;

static int cmp_band_entry(const void *a, const void *b) {
    uint64_t ba = ((const band_map_entry_t *)a)->band_id;
    uint64_t bb = ((const band_map_entry_t *)b)->band_id;
    if (ba < bb) return -1;
    if (ba > bb) return 1;
    return 0;
}

static bool load_band_map(int fd,
                          const shdw_hdr_t *hdr,
                          const uint8_t hdr512[512],
                          band_map_entry_t **out_entries,
                          size_t *out_count) {
    size_t cap = 256;
    size_t cnt = 0;
    band_map_entry_t *arr = (band_map_entry_t *)malloc(cap * sizeof(*arr));
    if (!arr) return false;

    /* Primary band table: 80 entries at 0x00C0..0x01FF, band data at hdr->data_offset */
    for (size_t i = 0; i < 80; i++) {
        uint32_t val = rd_be32(hdr512 + 0x00C0 + i * 4);
        if (val != 0) {
            if (cnt == cap) {
                cap *= 2;
                band_map_entry_t *na = (band_map_entry_t *)realloc(arr, cap * sizeof(*arr));
                if (!na) { free(arr); return false; }
                arr = na;
            }
            arr[cnt].band_id = (uint64_t)(val - 1u);
            arr[cnt].file_off = hdr->data_offset + i * hdr->band_bytes;
            cnt++;
        }
    }

    /* Follow overflow chain: each 512-byte overflow header has "shdw", next u64 BE at +0x08,
     * and 112 u32 BE band IDs at +0x40..+0x1FF, followed immediately by band data at ov + 0x200. */
    uint64_t next_ov = hdr->first_overflow;
    size_t max_hops = 100000;
    uint8_t ov_buf[512];
    while (next_ov != 0 && max_hops-- > 0) {
        if (next_ov + 512 > hdr->file_size) { free(arr); return false; }
        if (!pread_all(fd, ov_buf, 512, next_ov)) { free(arr); return false; }
        if (memcmp(ov_buf, "shdw", 4) != 0) { free(arr); return false; }

        uint64_t nxt = rd_be64(ov_buf + 0x08);
        for (size_t i = 0; i < 112; i++) {
            uint32_t val = rd_be32(ov_buf + 0x40 + i * 4);
            if (val != 0) {
                if (cnt == cap) {
                    cap *= 2;
                    band_map_entry_t *na = (band_map_entry_t *)realloc(arr, cap * sizeof(*arr));
                    if (!na) { free(arr); return false; }
                    arr = na;
                }
                arr[cnt].band_id = (uint64_t)(val - 1u);
                arr[cnt].file_off = next_ov + 0x200u + i * hdr->band_bytes;
                cnt++;
            }
        }
        next_ov = nxt;
    }

    if (cnt > 1) {
        qsort(arr, cnt, sizeof(*arr), cmp_band_entry);
    }
    *out_entries = arr;
    *out_count = cnt;
    return true;
}

/* Check sector `s` in Apple shdw v4 bitmap: LE u32 word, MSB (bit 31) = first sector in 32-sector group */
static inline bool bitmap_is_dirty(const uint8_t *bm_chunk, uint64_t base_word_idx, uint64_t sector) {
    uint64_t word_idx = sector >> 5;
    uint32_t w = rd_le32(bm_chunk + (word_idx - base_word_idx) * 4u);
    return (w & (0x80000000u >> (sector & 31u))) != 0;
}

bool edp_shadow_get_stats(const char *shadow_path, edp_shadow_stats_t *out_stats) {
    if (!shadow_path || !out_stats) return false;
    memset(out_stats, 0, sizeof(*out_stats));

    int fd = open(shadow_path, O_RDONLY);
    if (fd < 0) return false;

    shdw_hdr_t hdr;
    uint8_t hdr512[512];
    if (!parse_shdw_header(fd, &hdr, hdr512)) {
        close(fd);
        return false;
    }

    /* Count set bits in bitmap [0x200 .. 0x200 + ceil(total_sectors/32)*4) */
    uint64_t total_words = (hdr.total_sectors + 31u) >> 5;
    uint64_t bm_bytes = total_words * 4u;
    if (0x200u + bm_bytes > hdr.data_offset || 0x200u + bm_bytes > hdr.file_size) {
        close(fd);
        return false;
    }

    const size_t buf_sz = 65536;
    uint8_t *buf = (uint8_t *)malloc(buf_sz);
    if (!buf) {
        close(fd);
        return false;
    }

    uint64_t dirty_secs = 0;
    uint64_t rem = bm_bytes;
    uint64_t off = 0x200u;
    while (rem > 0) {
        size_t take = (rem > buf_sz) ? buf_sz : (size_t)rem;
        if (!pread_all(fd, buf, take, off)) {
            free(buf);
            close(fd);
            return false;
        }
        size_t words = take >> 2;
        for (size_t i = 0; i < words; i++) {
            uint32_t w = rd_le32(buf + i * 4);
            if (w) dirty_secs += (uint64_t)__builtin_popcount(w);
        }
        off += take;
        rem -= take;
    }
    free(buf);

    /* Clamp against total_sectors in case trailing bits exist */
    if (dirty_secs > hdr.total_sectors) dirty_secs = hdr.total_sectors;

    out_stats->dirty_sectors = dirty_secs;
    out_stats->dirty_bytes = dirty_secs * (uint64_t)hdr.sector_size;
    out_stats->total_sectors = hdr.total_sectors;
    out_stats->sector_size = hdr.sector_size;
    close(fd);
    return true;
}

bool edp_shadow_commit_to_disk(const char *shadow_path,
                               int disk_rw_fd,
                               const edp_session_t *sess,
                               edp_commit_progress_cb progress_cb,
                               void *user_ctx,
                               uint64_t *out_committed_bytes,
                               char *err_buf,
                               size_t err_cap) {
    if (out_committed_bytes) *out_committed_bytes = 0;
    if (!shadow_path || disk_rw_fd < 0 || !sess) {
        set_err(err_buf, err_cap, "无效的落盘参数");
        return false;
    }

    /* Safety check: verify target disk still has matching geometry and EDP metadata! */
    uint64_t disk_bytes = 0;
    uint32_t disk_sec_sz = 0;
    if (!edp_get_device_geometry(disk_rw_fd, &disk_bytes, &disk_sec_sz) ||
        disk_bytes != sess->meta.disk_size_bytes ||
        disk_sec_sz != sess->meta.sector_size) {
        set_err(err_buf, err_cap, "安全中止：目标 U 盘容量/扇区信息与解锁时不一致，拒绝写入");
        return false;
    }

    edp_disk_meta_t recheck;
    char probe_err[128] = {0};
    if (!edp_probe_disk(disk_rw_fd, sess->meta.device_path, NULL, NULL,
                        sess->meta.unique_id, &recheck, probe_err, sizeof(probe_err)) ||
        recheck.share_index < 0 ||
        recheck.partitions[recheck.share_index].start_sector != sess->share.start_sector ||
        recheck.partitions[recheck.share_index].partition_size != sess->share.partition_size ||
        recheck.partitions[recheck.share_index].file_key_crc != sess->share.file_key_crc) {
        set_err(err_buf, err_cap, "安全中止：目标设备身份校验不匹配（可能被拔插更换），拒绝写入");
        return false;
    }

    int sfd = open(shadow_path, O_RDONLY);
    if (sfd < 0) {
        set_err(err_buf, err_cap, "无法打开临时缓存文件（shadow）");
        return false;
    }

    shdw_hdr_t hdr;
    uint8_t hdr512[512];
    if (!parse_shdw_header(sfd, &hdr, hdr512)) {
        close(sfd);
        set_err(err_buf, err_cap, "临时缓存文件格式校验失败（非 shdw v4）");
        return false;
    }

    if (hdr.sector_size != sess->share.bytes_per_sector) {
        close(sfd);
        set_err(err_buf, err_cap, "缓存扇区大小与交换区扇区大小不匹配");
        return false;
    }

    edp_shadow_stats_t stats;
    if (!edp_shadow_get_stats(shadow_path, &stats)) {
        close(sfd);
        set_err(err_buf, err_cap, "统计待同步扇区数量失败");
        return false;
    }
    if (stats.dirty_sectors == 0) {
        close(sfd);
        if (progress_cb) progress_cb(0, 0, user_ctx);
        return true;
    }

    band_map_entry_t *bands = NULL;
    size_t band_cnt = 0;
    if (!load_band_map(sfd, &hdr, hdr512, &bands, &band_cnt)) {
        close(sfd);
        set_err(err_buf, err_cap, "解析 shadow 块映射表失败");
        return false;
    }

    /* Stream through dirty bands in ascending order and commit contiguous runs (up to 1 band = 256KB) */
    uint64_t part_base = sess->share.start_sector * (uint64_t)sess->share.bytes_per_sector;
    uint64_t max_part_sectors = sess->share.partition_size / hdr.sector_size;

    uint8_t *band_plain = (uint8_t *)malloc((size_t)hdr.band_bytes);
    uint8_t *run_enc    = (uint8_t *)malloc((size_t)hdr.band_bytes);
    size_t bm_band_bytes = (size_t)((hdr.sectors_per_band + 31u) >> 5) * 4u;
    uint8_t *bm_band    = (uint8_t *)malloc(bm_band_bytes);

    if (!band_plain || !run_enc || !bm_band) {
        free(band_plain); free(run_enc); free(bm_band); free(bands); close(sfd);
        set_err(err_buf, err_cap, "内存分配失败");
        return false;
    }

    uint64_t committed = 0;
    bool ok = true;

    for (size_t bi = 0; bi < band_cnt && ok; bi++) {
        uint64_t band_id = bands[bi].band_id;
        uint64_t band_file_off = bands[bi].file_off;
        uint64_t band_start_sec = band_id * hdr.sectors_per_band;
        if (band_start_sec >= max_part_sectors) continue;

        uint64_t base_word = band_start_sec >> 5;
        uint64_t bm_off = 0x200u + base_word * 4u;
        if (bm_off >= hdr.data_offset) {
            set_err(err_buf, err_cap, "shadow 位图偏移越界");
            ok = false;
            break;
        }
        size_t bm_read = bm_band_bytes;
        if (bm_off + bm_read > hdr.data_offset) {
            bm_read = (size_t)(hdr.data_offset - bm_off);
        }
        memset(bm_band, 0, bm_band_bytes);
        if (!pread_all(sfd, bm_band, bm_read, bm_off)) {
            set_err(err_buf, err_cap, "读取 shadow 位图失败");
            ok = false;
            break;
        }

        /* Quick check whether any sector in this band is dirty */
        bool any_dirty = false;
        for (size_t wi = 0; wi < bm_band_bytes / 4u; wi++) {
            if (rd_le32(bm_band + wi * 4u) != 0) { any_dirty = true; break; }
        }
        if (!any_dirty) continue;

        /* Read the entire 256KB band from shadow once */
        size_t to_read = (size_t)hdr.band_bytes;
        if (band_file_off + to_read > hdr.file_size) {
            to_read = (size_t)(hdr.file_size - band_file_off);
        }
        if (!pread_all(sfd, band_plain, to_read, band_file_off)) {
            set_err(err_buf, err_cap, "读取 shadow 块数据失败");
            ok = false;
            break;
        }

        /* Group consecutive dirty sectors within this band into contiguous runs */
        uint64_t limit_in_band = hdr.sectors_per_band;
        if (band_start_sec + limit_in_band > max_part_sectors) {
            limit_in_band = max_part_sectors - band_start_sec;
        }

        uint64_t s = 0;
        while (s < limit_in_band) {
            if (!bitmap_is_dirty(bm_band, base_word, band_start_sec + s)) {
                s++;
                continue;
            }
            uint64_t run_start = s;
            while (s < limit_in_band && bitmap_is_dirty(bm_band, base_word, band_start_sec + s)) {
                s++;
            }
            uint64_t run_secs = s - run_start;
            size_t run_bytes = (size_t)(run_secs * hdr.sector_size);
            size_t in_band_off = (size_t)(run_start * hdr.sector_size);
            if (in_band_off + run_bytes > to_read) {
                set_err(err_buf, err_cap, "shadow 文件截断异常");
                ok = false;
                break;
            }

            uint64_t rel_off = (band_start_sec + run_start) * hdr.sector_size;
            if (!edp_session_encrypt(sess, rel_off, band_plain + in_band_off, run_bytes, run_enc)) {
                set_err(err_buf, err_cap, "回写扇区加密失败");
                ok = false;
                break;
            }
            if (!pwrite_all(disk_rw_fd, run_enc, run_bytes, part_base + rel_off)) {
                snprintf(err_buf, err_cap, "写入物理 U 盘失败 (offset=%llu, errno=%d: %s)",
                         (unsigned long long)(part_base + rel_off), errno, strerror(errno));
                ok = false;
                break;
            }
            committed += run_bytes;
            if (progress_cb) {
                progress_cb(committed, stats.dirty_bytes, user_ctx);
            }
        }
    }

    if (ok) {
#ifdef F_FULLFSYNC
        fcntl(disk_rw_fd, F_FULLFSYNC);
#endif
        fsync(disk_rw_fd);
        if (out_committed_bytes) *out_committed_bytes = committed;
    }

    edp_secure_zero(band_plain, (size_t)hdr.band_bytes);
    edp_secure_zero(run_enc, (size_t)hdr.band_bytes);
    free(band_plain);
    free(run_enc);
    free(bm_band);
    free(bands);
    close(sfd);
    return ok;
}

void edp_shadow_secure_delete(const char *shadow_path) {
    if (!shadow_path || !shadow_path[0]) return;
    int fd = open(shadow_path, O_WRONLY);
    if (fd >= 0) {
        uint8_t zeros[4096];
        memset(zeros, 0, sizeof(zeros));
        (void)pwrite(fd, zeros, sizeof(zeros), 0);
        fsync(fd);
        close(fd);
    }
    unlink(shadow_path);
}
