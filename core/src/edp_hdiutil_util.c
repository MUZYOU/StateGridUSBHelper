#include "edp_hdiutil_util.h"

#include <stdio.h>
#include <string.h>

static const char *find_substr_bounded(const char *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || !needle[0]) return NULL;
    size_t nlen = strlen(needle);
    if (nlen > hay_len) return NULL;
    size_t limit = hay_len - nlen;
    for (size_t i = 0; i <= limit; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

static bool is_section_delim(const char *line, size_t len) {
    return len >= 4 && memcmp(line, "====", 4) == 0;
}

static void parse_matching_section(const char *sec,
                                   size_t sec_len,
                                   char *out_dev,
                                   size_t dev_cap,
                                   char *out_mnt,
                                   size_t mnt_cap) {
    size_t pos = 0;
    while (pos < sec_len) {
        const char *line = sec + pos;
        const char *nl = (const char *)memchr(line, '\n', sec_len - pos);
        size_t line_len = nl ? (size_t)(nl - line) : (sec_len - pos);

        if (line_len >= 9 && memcmp(line, "/dev/disk", 9) == 0) {
            if (out_dev && dev_cap > 0 && out_dev[0] == '\0') {
                size_t tok_len = 0;
                while (tok_len < line_len &&
                       line[tok_len] != ' ' &&
                       line[tok_len] != '\t' &&
                       line[tok_len] != '\r') {
                    tok_len++;
                }
                if (tok_len >= dev_cap) tok_len = dev_cap - 1;
                memcpy(out_dev, line, tok_len);
                out_dev[tok_len] = '\0';
            }

            if (out_mnt && mnt_cap > 0 && out_mnt[0] == '\0') {
                const char *vol = find_substr_bounded(line, line_len, "/Volumes/");
                if (vol) {
                    size_t vlen = line_len - (size_t)(vol - line);
                    while (vlen > 0 &&
                           (vol[vlen - 1] == '\r' ||
                            vol[vlen - 1] == ' ' ||
                            vol[vlen - 1] == '\t')) {
                        vlen--;
                    }
                    if (vlen >= mnt_cap) vlen = mnt_cap - 1;
                    memcpy(out_mnt, vol, vlen);
                    out_mnt[vlen] = '\0';
                }
            }
        }

        if (!nl) break;
        pos += line_len + 1;
    }
}

bool edp_parse_hdiutil_info(const char *info_text,
                            const char *match_token,
                            char *out_dev,
                            size_t dev_cap,
                            char *out_mnt,
                            size_t mnt_cap) {
    if (out_dev && dev_cap > 0) out_dev[0] = '\0';
    if (out_mnt && mnt_cap > 0) out_mnt[0] = '\0';
    if (!info_text || !match_token || !match_token[0]) return false;

    const char *p = info_text;
    const char *sec_start = p;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t line_len = nl ? (size_t)(nl - p) : strlen(p);
        if (is_section_delim(p, line_len)) {
            size_t sec_len = (size_t)(p - sec_start);
            if (sec_len > 0 && find_substr_bounded(sec_start, sec_len, match_token)) {
                parse_matching_section(sec_start, sec_len, out_dev, dev_cap, out_mnt, mnt_cap);
                return true;
            }
            if (!nl) return false;
            sec_start = nl + 1;
            p = sec_start;
            continue;
        }
        if (!nl) break;
        p = nl + 1;
    }

    size_t tail_len = strlen(sec_start);
    if (tail_len > 0 && find_substr_bounded(sec_start, tail_len, match_token)) {
        parse_matching_section(sec_start, tail_len, out_dev, dev_cap, out_mnt, mnt_cap);
        return true;
    }
    return false;
}

bool edp_normalize_candidate_disk(const char *raw_in,
                                  char *out_rdisk,
                                  size_t out_cap) {
    if (!raw_in || !out_rdisk || out_cap == 0) return false;
    out_rdisk[0] = '\0';

    const char *digits = NULL;
    if (strncmp(raw_in, "/dev/rdisk", 10) == 0) {
        digits = raw_in + 10;
    } else if (strncmp(raw_in, "/dev/disk", 9) == 0) {
        digits = raw_in + 9;
    } else {
        return false;
    }

    if (!digits[0]) return false;
    for (size_t i = 0; digits[i]; i++) {
        if (digits[i] < '0' || digits[i] > '9') {
            return false;
        }
    }

    int n = snprintf(out_rdisk, out_cap, "/dev/rdisk%s", digits);
    return n > 0 && (size_t)n < out_cap;
}

static size_t utf8_seq_len(const unsigned char *s) {
    if (s[0] < 0x80u) return 1;
    if (s[0] >= 0xC2u && s[0] <= 0xDFu) {
        if ((s[1] & 0xC0u) == 0x80u) return 2;
        return 0;
    }
    if (s[0] >= 0xE0u && s[0] <= 0xEFu) {
        if ((s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u) {
            if (s[0] == 0xE0u && s[1] < 0xA0u) return 0;
            if (s[0] == 0xEDu && s[1] >= 0xA0u) return 0;
            return 3;
        }
        return 0;
    }
    if (s[0] >= 0xF0u && s[0] <= 0xF4u) {
        if ((s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u && (s[3] & 0xC0u) == 0x80u) {
            if (s[0] == 0xF0u && s[1] < 0x90u) return 0;
            if (s[0] == 0xF4u && s[1] >= 0x90u) return 0;
            return 4;
        }
        return 0;
    }
    return 0;
}

void edp_utf8_safe_copy(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    size_t o = 0;
    if (src) {
        const unsigned char *s = (const unsigned char *)src;
        while (*s) {
            size_t clen = utf8_seq_len(s);
            if (clen == 0) {
                if (o + 1 >= cap) break;
                dst[o++] = '?';
                s++;
            } else {
                if (o + clen >= cap) break;
                memcpy(dst + o, s, clen);
                o += clen;
                s += clen;
            }
        }
    }
    dst[o] = '\0';
}

void edp_json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    size_t o = 0;
    if (src) {
        const unsigned char *s = (const unsigned char *)src;
        while (*s) {
            unsigned char c = *s;
            if (c == '"' || c == '\\') {
                if (o + 2 >= cap) break;
                dst[o++] = '\\';
                dst[o++] = (char)c;
                s++;
            } else if (c == '\n') {
                if (o + 2 >= cap) break;
                dst[o++] = '\\';
                dst[o++] = 'n';
                s++;
            } else if (c == '\r') {
                if (o + 2 >= cap) break;
                dst[o++] = '\\';
                dst[o++] = 'r';
                s++;
            } else if (c == '\t') {
                if (o + 2 >= cap) break;
                dst[o++] = '\\';
                dst[o++] = 't';
                s++;
            } else if (c < 0x20u) {
                if (o + 6 >= cap) break;
                o += (size_t)snprintf(dst + o, cap - o, "\\u%04x", c);
                s++;
            } else {
                size_t clen = utf8_seq_len(s);
                if (clen == 0) {
                    if (o + 1 >= cap) break;
                    dst[o++] = '?';
                    s++;
                } else {
                    if (o + clen >= cap) break;
                    memcpy(dst + o, s, clen);
                    o += clen;
                    s += clen;
                }
            }
        }
    }
    dst[o] = '\0';
}
