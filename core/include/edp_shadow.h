#ifndef EDP_SHADOW_H
#define EDP_SHADOW_H

#include "edp_disk.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t dirty_sectors;
    uint64_t dirty_bytes;
    uint64_t total_sectors;
    uint32_t sector_size;
    uint32_t mapped_bands;
} edp_shadow_stats_t;

typedef void (*edp_commit_progress_cb)(uint64_t done_bytes,
                                       uint64_t total_bytes,
                                       void *user_ctx);

/*
 * Fast read-only inspection of an Apple `shdw` v4 shadow file to count
 * currently modified (dirty) sectors and bytes. Safe to call while mounted.
 */
bool edp_shadow_get_stats(const char *shadow_path, edp_shadow_stats_t *out_stats);

/*
 * Commit all dirty sectors from a detached Apple `shdw` v4 shadow file back
 * to `disk_rw_fd` (opened O_RDWR), encrypting each contiguous sector run with
 * `sess`. Verifies sector 4/12 identity against `sess->meta` before writing
 * a single byte!
 */
bool edp_shadow_commit_to_disk(const char *shadow_path,
                               int disk_rw_fd,
                               const edp_session_t *sess,
                               edp_commit_progress_cb progress_cb,
                               void *user_ctx,
                               uint64_t *out_committed_bytes,
                               char *err_buf,
                               size_t err_cap);

/* Overwrite header and remove temporary shadow file. */
void edp_shadow_secure_delete(const char *shadow_path);

#ifdef __cplusplus
}
#endif

#endif /* EDP_SHADOW_H */
