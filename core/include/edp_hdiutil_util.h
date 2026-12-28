#ifndef EDP_HDIUTIL_UTIL_H
#define EDP_HDIUTIL_UTIL_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Parse the text output of `hdiutil info` to locate the image section matching
 * `match_token`. If found, populates `out_dev` with the first `/dev/disk...`
 * node and `out_mnt` with the mounted `/Volumes/...` path (if any).
 * Returns true if a section containing `match_token` was found.
 */
bool edp_parse_hdiutil_info(const char *info_text,
                            const char *match_token,
                            char *out_dev,
                            size_t dev_cap,
                            char *out_mnt,
                            size_t mnt_cap);

/*
 * Strictly validate a whole-disk BSD path (`/dev/rdisk<digits>` or
 * `/dev/disk<digits>`, rejecting partition slices or metacharacters) and
 * normalize it to `/dev/rdisk<digits>`.
 */
bool edp_normalize_candidate_disk(const char *raw_in,
                                  char *out_rdisk,
                                  size_t out_cap);

/*
 * Copy a NUL-terminated UTF-8 string into `dst` (capacity `cap`) without
 * splitting any multi-byte UTF-8 sequence. Invalid lone bytes are replaced
 * with '?'. Always NUL-terminates when `cap > 0`.
 */
void edp_utf8_safe_copy(const char *src, char *dst, size_t cap);

/*
 * JSON-escape a NUL-terminated UTF-8 string into `dst` (capacity `cap`)
 * without splitting multi-byte UTF-8 sequences or escape sequences.
 * Invalid lone UTF-8 bytes are replaced with '?'. Always NUL-terminates
 * when `cap > 0`.
 */
void edp_json_escape(const char *src, char *dst, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* EDP_HDIUTIL_UTIL_H */
