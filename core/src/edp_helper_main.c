#include "edp_crypto.h"
#include "edp_disk.h"
#include "edp_hdiutil_util.h"
#include "edp_http_server.h"
#include "edp_shadow.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_term_requested = 0;

static void on_term_sig(int sig) {
    (void)sig;
    g_term_requested = 1;
}

/* ---- Logging (strictly sanitized, never logs passwords or raw keys) ---- */

static FILE *g_log_fp = NULL;

static void log_msg(const char *level, const char *fmt, ...) {
    if (!g_log_fp) return;
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
    fprintf(g_log_fp, "[%s] [%s] ", ts, level);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log_fp, fmt, ap);
    va_end(ap);
    fprintf(g_log_fp, "\n");
    fflush(g_log_fp);
}

/* ---- JSON string escaping helper ---- */

static void json_escape(const char *src, char *dst, size_t cap) {
    edp_json_escape(src, dst, cap);
}

/* ---- Subprocess helpers (with optional privilege drop, timeout & cancel-file) ---- */

#define CMD_RC_CANCELED (-2)
#define CMD_RC_TIMEOUT  (-3)

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool is_cancel_triggered(bool abort_on_term, const char *cancel_file, pid_t parent_pid) {
    if (abort_on_term && g_term_requested) return true;
    if (cancel_file && cancel_file[0] && access(cancel_file, F_OK) == 0) return true;
    if (parent_pid > 1 && kill(parent_pid, 0) != 0 && errno == ESRCH) return true;
    return false;
}

static int run_cmd_capture_ex(char *const argv[],
                              bool drop_priv,
                              uid_t uid,
                              gid_t gid,
                              int timeout_sec,
                              bool abort_on_term,
                              const char *cancel_file,
                              pid_t parent_pid,
                              char *out_buf,
                              size_t out_cap);

static int run_cmd_capture(char *const argv[],
                           bool drop_priv,
                           uid_t uid,
                           gid_t gid,
                           char *out_buf,
                           size_t out_cap) {
    return run_cmd_capture_ex(argv, drop_priv, uid, gid, 0, false, NULL, 0, out_buf, out_cap);
}

/* ---- NTFS writable driver detection (Legacy .fs bundles + macOS 15.4+ FSKit) ---- */

static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool has_writable_ntfs_driver(uid_t uid, gid_t gid) {
    /* 1. Classic /Library/Filesystems NTFS .fs drivers (Paragon, Tuxera, NTFS-3G, Mounty, etc.) */
    static const char *known_paths[] = {
        "/Library/Filesystems/ufsd_NTFS.fs",
        "/Library/Filesystems/tuxera_ntfs.fs",
        "/Library/Filesystems/ntfs_3g.fs",
        "/Library/Filesystems/mounty_ntfs.fs",
        "/Applications/NTFSTool.app/Contents/Extensions/NTFSProFS.appex",
        NULL
    };
    struct stat st;
    for (int i = 0; known_paths[i]; i++) {
        if (stat(known_paths[i], &st) == 0 && S_ISDIR(st.st_mode)) {
            log_msg("INFO", "Detected NTFS writable driver at %s", known_paths[i]);
            return true;
        }
    }

    /* Scan /Library/Filesystems for any third-party NTFS .fs bundle */
    DIR *fs_dir = opendir("/Library/Filesystems");
    if (fs_dir) {
        struct dirent *ent;
        while ((ent = readdir(fs_dir)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            if (str_contains_ci(ent->d_name, "ntfs") && str_contains_ci(ent->d_name, ".fs")) {
                log_msg("INFO", "Detected NTFS filesystem bundle: /Library/Filesystems/%s", ent->d_name);
                closedir(fs_dir);
                return true;
            }
        }
        closedir(fs_dir);
    }

    /* 2. macOS 15.4+ FSKit third-party NTFS extensions via pluginkit */
    char *pk_argv[] = {"/usr/bin/pluginkit", "-m", "-p", "com.apple.fskit.fsmodule", NULL};
    char pk_out[4096];
    int rc = run_cmd_capture(pk_argv, true, uid, gid, pk_out, sizeof(pk_out));
    if (rc != 0 && geteuid() == 0 && uid != 0) {
        rc = run_cmd_capture(pk_argv, false, 0, 0, pk_out, sizeof(pk_out));
    }
    if (rc == 0 && pk_out[0]) {
        char *line = pk_out;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (str_contains_ci(line, "ntfs") && !str_contains_ci(line, "com.apple.fskit.")) {
                log_msg("INFO", "Detected FSKit NTFS module: %s", line);
                return true;
            }
            line = nl ? (nl + 1) : NULL;
        }
    }

    return false;
}

static void kill_child_process(pid_t pid, bool use_pgroup) {
    if (pid <= 0) return;
    if (use_pgroup) {
        (void)kill(-pid, SIGTERM);
    } else {
        (void)kill(pid, SIGTERM);
    }
    int status = 0;
    for (int i = 0; i < 10; i++) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid || (w < 0 && errno == ECHILD)) return;
        usleep(100000);
    }
    if (use_pgroup) {
        (void)kill(-pid, SIGKILL);
    } else {
        (void)kill(pid, SIGKILL);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
}

static int run_cmd_capture_ex(char *const argv[],
                              bool drop_priv,
                              uid_t uid,
                              gid_t gid,
                              int timeout_sec,
                              bool abort_on_term,
                              const char *cancel_file,
                              pid_t parent_pid,
                              char *out_buf,
                              size_t out_cap) {
    if (out_buf && out_cap > 0) out_buf[0] = '\0';

    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;

    bool use_pgroup = (timeout_sec > 0 || abort_on_term || (cancel_file && cancel_file[0]) || parent_pid > 1);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        if (use_pgroup) {
            (void)setpgid(0, 0);
        }
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        if (drop_priv && geteuid() == 0 && uid != 0) {
            if (setgid(gid) != 0 || setuid(uid) != 0) {
                _exit(126);
            }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    }

    uint64_t start_ms = monotonic_ms();
    uint64_t timeout_ms = (timeout_sec > 0) ? ((uint64_t)timeout_sec * 1000ULL) : 0;

    size_t used = 0;
    char tmp[512];
    int status = 0;
    bool child_reaped = false;
    int abort_rc = 0;

    while (1) {
        if (is_cancel_triggered(abort_on_term, cancel_file, parent_pid)) {
            abort_rc = CMD_RC_CANCELED;
            break;
        }
        if (timeout_ms > 0 && monotonic_ms() - start_ms >= timeout_ms) {
            abort_rc = CMD_RC_TIMEOUT;
            break;
        }

        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 200);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }

        bool eof_reached = false;
        if (prc > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
            while (1) {
                ssize_t n = read(pipefd[0], tmp, sizeof(tmp));
                if (n > 0) {
                    if (out_buf && used + 1 < out_cap) {
                        size_t avail = out_cap - 1 - used;
                        size_t take = ((size_t)n < avail) ? (size_t)n : avail;
                        memcpy(out_buf + used, tmp, take);
                        used += take;
                        out_buf[used] = '\0';
                    }
                    continue;
                }
                if (n == 0) {
                    eof_reached = true;
                    break;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                eof_reached = true;
                break;
            }
        }
        if (eof_reached) break;

        if (!child_reaped) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                child_reaped = true;
                /* Drain any buffered pipe data after child exit */
                while (1) {
                    ssize_t n = read(pipefd[0], tmp, sizeof(tmp));
                    if (n > 0) {
                        if (out_buf && used + 1 < out_cap) {
                            size_t avail = out_cap - 1 - used;
                            size_t take = ((size_t)n < avail) ? (size_t)n : avail;
                            memcpy(out_buf + used, tmp, take);
                            used += take;
                            out_buf[used] = '\0';
                        }
                        continue;
                    }
                    break;
                }
                break;
            }
        }
    }
    close(pipefd[0]);

    if (abort_rc != 0) {
        if (!child_reaped) {
            kill_child_process(pid, use_pgroup);
        }
        return abort_rc;
    }

    if (!child_reaped) {
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) return -1;
        }
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static bool hdiutil_attach(const char *url,
                           bool readonly,
                           const char *shadow_path,
                           uid_t uid,
                           gid_t gid,
                           const char *cancel_file,
                           pid_t parent_pid,
                           bool *out_used_root,
                           char out_dev[64],
                           char out_mnt[256],
                           char err_buf[512]) {
    out_dev[0] = '\0';
    out_mnt[0] = '\0';
    if (out_used_root) *out_used_root = false;

    char *argv[16];
    int n = 0;
    argv[n++] = "/usr/bin/hdiutil";
    argv[n++] = "attach";
    argv[n++] = "-noautoopen";
    argv[n++] = "-noautofsck";
    argv[n++] = "-noverify";
    if (readonly) {
        argv[n++] = "-readonly";
    } else if (shadow_path && shadow_path[0]) {
        argv[n++] = "-shadow";
        argv[n++] = (char *)shadow_path;
    }
    argv[n++] = "-imagekey";
    argv[n++] = "diskimage-class=CRawDiskImage";
    argv[n++] = (char *)url;
    argv[n] = NULL;

    char output[4096];
    int rc = run_cmd_capture_ex(argv, true, uid, gid, 45, true, cancel_file, parent_pid,
                                output, sizeof(output));
    if (rc == CMD_RC_CANCELED) {
        snprintf(err_buf, 512, "挂载操作已取消");
        log_msg("WARN", "hdiutil attach canceled by caller/signal");
        return false;
    }
    if (rc != 0 && geteuid() == 0 && uid != 0) {
        char short_retry[161];
        edp_utf8_safe_copy(output, short_retry, sizeof(short_retry));
        log_msg("WARN", "hdiutil attach as uid=%u failed (rc=%d): %s; retrying as root",
                (unsigned)uid, rc, short_retry);
        /* Remove any partial shadow file left by the failed uid attempt before retrying as root */
        if (!readonly && shadow_path && shadow_path[0]) {
            unlink(shadow_path);
        }
        if (out_used_root) *out_used_root = true;
        rc = run_cmd_capture_ex(argv, false, 0, 0, 45, true, cancel_file, parent_pid,
                                output, sizeof(output));
    }
    if (rc == CMD_RC_CANCELED) {
        snprintf(err_buf, 512, "挂载操作已取消");
        log_msg("WARN", "hdiutil attach (root retry) canceled by caller/signal");
        return false;
    }
    if (rc == CMD_RC_TIMEOUT) {
        snprintf(err_buf, 512, "挂载虚拟卷超时（hdiutil 响应超时），请确认 U 盘连接稳定后重试");
        log_msg("ERROR", "hdiutil attach timed out after 45s");
        return false;
    }
    if (rc != 0) {
        char short_out[161];
        edp_utf8_safe_copy(output, short_out, sizeof(short_out));
        snprintf(err_buf, 512, "挂载虚拟卷失败 (hdiutil rc=%d): %s", rc, short_out);
        log_msg("ERROR", "hdiutil attach failed rc=%d out=%s", rc, output);
        return false;
    }

    char *line = output;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strncmp(line, "/dev/disk", 9) == 0) {
            if (out_dev[0] == '\0') {
                sscanf(line, "%63s", out_dev);
            }
            char *vol = strstr(line, "/Volumes/");
            if (vol && out_mnt[0] == '\0') {
                size_t vlen = strlen(vol);
                while (vlen > 0 && (vol[vlen - 1] == '\r' || vol[vlen - 1] == ' ' || vol[vlen - 1] == '\t')) {
                    vol[--vlen] = '\0';
                }
                snprintf(out_mnt, 256, "%s", vol);
            }
        }
        line = nl ? (nl + 1) : NULL;
    }

    if (out_dev[0] == '\0' || out_mnt[0] == '\0') {
        snprintf(err_buf, 256, "已挂载虚拟磁盘，但系统未分配访达卷路径");
        if (out_dev[0]) {
            char *dargv[] = {"/usr/bin/hdiutil", "detach", out_dev, NULL};
            run_cmd_capture_ex(dargv, true, uid, gid, 10, false, NULL, 0, NULL, 0);
        }
        return false;
    }
    return true;
}

static void disable_spotlight_for_volume(const char *mount_point) {
    if (!mount_point || !mount_point[0]) return;
    char *argv[] = {"/usr/bin/mdutil", "-i", "off", (char *)mount_point, NULL};
    char out[256];
    int rc = run_cmd_capture_ex(argv, false, 0, 0, 3, false, NULL, 0, out, sizeof(out));
    log_msg("INFO", "mdutil -i off %s -> rc=%d", mount_point, rc);
}

static void detect_busy_processes(const char *mount_point, char *out_names, size_t cap) {
    if (!out_names || cap == 0) return;
    out_names[0] = '\0';
    if (!mount_point || !mount_point[0]) return;

    char *argv[] = {"/usr/sbin/lsof", "-F", "c", "--", (char *)mount_point, NULL};
    char raw[2048];
    int rc = run_cmd_capture_ex(argv, false, 0, 0, 3, false, NULL, 0, raw, sizeof(raw));
    if (rc != 0 || !raw[0]) return;

    char seen[3][64];
    int nseen = 0;
    char *line = raw;
    while (line && *line && nseen < 3) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (line[0] == 'c' && line[1] != '\0') {
            const char *name = line + 1;
            bool dup = false;
            for (int i = 0; i < nseen; i++) {
                if (strcmp(seen[i], name) == 0) { dup = true; break; }
            }
            if (!dup) {
                snprintf(seen[nseen], sizeof(seen[nseen]), "%s", name);
                nseen++;
            }
        }
        line = nl ? (nl + 1) : NULL;
    }
    size_t pos = 0;
    for (int i = 0; i < nseen; i++) {
        pos += (size_t)snprintf(out_names + pos, (pos < cap) ? (cap - pos) : 0,
                                "%s%s", (i > 0) ? ", " : "", seen[i]);
    }
}

enum {
    HDI_IMAGE_UNKNOWN  = -1,
    HDI_IMAGE_DETACHED = 0,
    HDI_IMAGE_ATTACHED = 1
};

static int query_hdiutil_image_state(const char *match_token,
                                     bool attached_as_root,
                                     uid_t uid,
                                     gid_t gid,
                                     char *out_dev,
                                     size_t dev_cap,
                                     char *out_mnt,
                                     size_t mnt_cap) {
    if (out_dev && dev_cap > 0) out_dev[0] = '\0';
    if (out_mnt && mnt_cap > 0) out_mnt[0] = '\0';
    if (!match_token || !match_token[0]) return HDI_IMAGE_UNKNOWN;

    const size_t buf_cap = 65536;
    char *buf = (char *)malloc(buf_cap);
    if (!buf) return HDI_IMAGE_UNKNOWN;

    char *argv[] = {"/usr/bin/hdiutil", "info", NULL};
    int rc = run_cmd_capture_ex(argv, !attached_as_root, uid, gid, 5, false, NULL, 0, buf, buf_cap);
    if (rc == 0 && edp_parse_hdiutil_info(buf, match_token, out_dev, dev_cap, out_mnt, mnt_cap)) {
        free(buf);
        return HDI_IMAGE_ATTACHED;
    }
    bool primary_ok = (rc == 0 && strlen(buf) < buf_cap - 2);

    if (geteuid() == 0 && uid != 0) {
        int rc2 = run_cmd_capture_ex(argv, attached_as_root, uid, gid, 5, false, NULL, 0, buf, buf_cap);
        if (rc2 == 0 && edp_parse_hdiutil_info(buf, match_token, out_dev, dev_cap, out_mnt, mnt_cap)) {
            free(buf);
            return HDI_IMAGE_ATTACHED;
        }
        bool alt_ok = (rc2 == 0 && strlen(buf) < buf_cap - 2);
        free(buf);
        if (!primary_ok || !alt_ok) return HDI_IMAGE_UNKNOWN;
        return HDI_IMAGE_DETACHED;
    }

    free(buf);
    return primary_ok ? HDI_IMAGE_DETACHED : HDI_IMAGE_UNKNOWN;
}

static void extract_url_token(const char *url, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!url || !url[0]) return;

    const char *scheme = strstr(url, "://");
    const char *slash = scheme ? strchr(scheme + 3, '/') : NULL;
    if (slash && slash[1] != '\0') {
        const char *tok_start = slash + 1;
        const char *tok_end = strchr(tok_start, '/');
        if (tok_end && tok_end > tok_start) {
            size_t len = (size_t)(tok_end - tok_start);
            if (len < cap) {
                memcpy(out, tok_start, len);
                out[len] = '\0';
                return;
            }
        }
    }
    snprintf(out, cap, "%s", url);
}

static void format_bytes_human(uint64_t bytes, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (bytes == 0) {
        snprintf(out, cap, "0 B");
        return;
    }
    static const char *units[] = {"B", "KB", "MB", "GB", "TB"};
    double v = (double)bytes;
    int idx = 0;
    while (v >= 1024.0 && idx < 4) {
        v /= 1024.0;
        idx++;
    }
    if (idx == 0) {
        snprintf(out, cap, "%llu B", (unsigned long long)bytes);
    } else {
        snprintf(out, cap, "%.1f %s", v, units[idx]);
    }
}

/* Unmount any sibling partitions on the same physical disk (e.g. /dev/disk5s1 启动区) before O_RDWR */
static void unmount_physical_siblings(const char *rdisk_path) {
    /* Convert /dev/rdisk5 -> /dev/disk5 */
    char whole[128];
    const char *p = strstr(rdisk_path, "/dev/rdisk");
    if (p) {
        snprintf(whole, sizeof(whole), "/dev/disk%s", p + 10);
    } else if (strncmp(rdisk_path, "/dev/disk", 9) == 0) {
        snprintf(whole, sizeof(whole), "%s", rdisk_path);
    } else {
        return; /* Regular test image file, nothing to unmount */
    }
    if (access(whole, F_OK) != 0) {
        log_msg("INFO", "Physical disk %s already absent; skipping diskutil unmountDisk", whole);
        return;
    }
    char out[512];
    char *argv[] = {"/usr/sbin/diskutil", "unmountDisk", whole, NULL};
    int rc = run_cmd_capture_ex(argv, false, 0, 0, 10, false, NULL, 0, out, sizeof(out));
    log_msg("INFO", "diskutil unmountDisk %s -> rc=%d", whole, rc);
}

/* ---- macOS hidden dotfile cleanup before safe eject (bounded time & depth) ---- */

typedef struct {
    uint64_t deadline_ms;
    int dirs_visited;
    int max_dirs;
    bool budget_exceeded;
} dotfile_clean_budget_t;

static void remove_tree_recursive(const char *path, int depth, dotfile_clean_budget_t *budget) {
    if (!path || depth > 8) return;
    if (budget && monotonic_ms() >= budget->deadline_ms) {
        budget->budget_exceeded = true;
        return;
    }
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            char child[1024];
            while ((ent = readdir(d)) != NULL) {
                if (budget && monotonic_ms() >= budget->deadline_ms) {
                    budget->budget_exceeded = true;
                    break;
                }
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                if (ent->d_type != DT_DIR && ent->d_type != DT_UNKNOWN) {
                    unlink(child);
                } else {
                    remove_tree_recursive(child, depth + 1, budget);
                }
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

static void clean_macos_dotfiles_dir(const char *dir_path, int depth, dotfile_clean_budget_t *budget) {
    if (!dir_path || depth > 2 || !budget) return;
    if (depth > 0) {
        if (budget->dirs_visited >= budget->max_dirs || monotonic_ms() >= budget->deadline_ms) {
            budget->budget_exceeded = true;
            return;
        }
        budget->dirs_visited++;
    }

    DIR *d = opendir(dir_path);
    if (!d) return;

    struct dirent *ent;
    char child[1024];
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", dir_path, name);

        if (strcmp(name, ".DS_Store") == 0 || strncmp(name, "._", 2) == 0) {
            unlink(child);
            continue;
        }
        if (depth == 0 && (strcmp(name, ".Spotlight-V100") == 0 ||
                           strcmp(name, ".Trashes") == 0 ||
                           strcmp(name, ".fseventsd") == 0 ||
                           strcmp(name, ".TemporaryItems") == 0)) {
            remove_tree_recursive(child, 0, budget);
            continue;
        }
        if (depth >= 2) continue;
        if (budget->dirs_visited >= budget->max_dirs || monotonic_ms() >= budget->deadline_ms) {
            budget->budget_exceeded = true;
            continue;
        }

        /* Fast-path using d_type so regular files never trigger extra lstat() I/O over HTTP */
        bool is_dir = false;
        if (ent->d_type == DT_DIR) {
            is_dir = true;
        } else if (ent->d_type == DT_UNKNOWN) {
            struct stat st;
            if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
                is_dir = true;
            }
        }
        if (is_dir) {
            clean_macos_dotfiles_dir(child, depth + 1, budget);
        }
    }
    closedir(d);
}

static void clean_macos_dotfiles(const char *mount_point) {
    if (!mount_point || !mount_point[0]) return;
    uint64_t t0 = monotonic_ms();
    dotfile_clean_budget_t budget;
    budget.deadline_ms = t0 + 2500ULL; /* Hard 2.5s cap so large drives never stall eject */
    budget.dirs_visited = 0;
    budget.max_dirs = 64;
    budget.budget_exceeded = false;
    clean_macos_dotfiles_dir(mount_point, 0, &budget);
    log_msg("INFO", "Dotfile cleanup finished in %llums (dirs=%d, capped=%d)",
            (unsigned long long)(monotonic_ms() - t0),
            budget.dirs_visited,
            budget.budget_exceeded ? 1 : 0);
}

/* ---- Password file reader (reads, zeros, unlinks immediately) ---- */

static bool read_and_burn_pwd_file(const char *path, char *out_pwd, size_t cap) {
    if (!path || !out_pwd || cap == 0) return false;
    out_pwd[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, out_pwd, cap - 1);
    close(fd);

    /* Overwrite & unlink immediately */
    int wfd = open(path, O_WRONLY);
    if (wfd >= 0) {
        uint8_t zeros[256] = {0};
        (void)write(wfd, zeros, sizeof(zeros));
        close(wfd);
    }
    unlink(path);

    if (n <= 0) return false;
    out_pwd[n] = '\0';
    while (n > 0 && (out_pwd[n - 1] == '\n' || out_pwd[n - 1] == '\r')) {
        out_pwd[--n] = '\0';
    }
    return n > 0;
}

static void write_file_owned(const char *path, const char *content, uid_t uid, gid_t gid) {
    if (!path || !content) return;
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    (void)write(fd, content, strlen(content));
    close(fd);
    if (geteuid() == 0 && uid != 0) {
        (void)chown(tmp_path, uid, gid);
    }
    (void)rename(tmp_path, path);
}

/* ---- Daemon session state ---- */

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t eject_cond;
    edp_session_t sess;
    edp_http_server_t *http;
    char disk_path[256];
    char virtual_dev[64];
    char mount_point[256];
    char image_url[256];
    char image_token[80];
    char shadow_dir[256];
    char shadow_path[300];
    bool effective_readonly;
    bool attached_as_root;
    bool hdiutil_info_verified;
    bool externally_ejected;
    bool physical_missing;
    char ro_reason[192];
    uid_t caller_uid;
    gid_t caller_gid;

    char state[32]; /* "mounted", "ejecting", "committing", "commit_failed", "ejected", "aborted", "error" */
    char last_error[512];
    uint64_t initial_free_bytes;
    uint64_t peak_written_bytes;
    uint64_t last_dirty_bytes;
    uint64_t commit_done_bytes;
    uint64_t commit_total_bytes;
    uint64_t committed_bytes;
    uint64_t auto_ejected_at_ms;
    uint64_t ejected_delivered_at_ms;
    bool ejected_delivered;
    bool aborted;
    bool virtual_detached;
    bool eject_in_progress;
    int active_workers;
    bool should_exit;
} daemon_ctx_t;

static bool detach_virtual_image(daemon_ctx_t *ctx,
                                 bool force,
                                 bool *out_already_detached,
                                 char err_buf[512]) {
    if (out_already_detached) *out_already_detached = false;
    if (err_buf) err_buf[0] = '\0';

    char vdev[64], mnt[256], token[80];
    bool attached_as_root, info_verified;
    uid_t uid;
    gid_t gid;

    pthread_mutex_lock(&ctx->mu);
    snprintf(vdev, sizeof(vdev), "%s", ctx->virtual_dev);
    snprintf(mnt, sizeof(mnt), "%s", ctx->mount_point);
    snprintf(token, sizeof(token), "%s", ctx->image_token);
    attached_as_root = ctx->attached_as_root;
    info_verified = ctx->hdiutil_info_verified;
    uid = ctx->caller_uid;
    gid = ctx->caller_gid;
    pthread_mutex_unlock(&ctx->mu);

    char target_dev[64];
    char target_mnt[256];
    snprintf(target_dev, sizeof(target_dev), "%s", vdev);
    snprintf(target_mnt, sizeof(target_mnt), "%s", mnt);

    if (info_verified && token[0]) {
        char info_dev[64] = {0};
        char info_mnt[256] = {0};
        int st = query_hdiutil_image_state(token, attached_as_root, uid, gid,
                                           info_dev, sizeof(info_dev), info_mnt, sizeof(info_mnt));
        if (st == HDI_IMAGE_DETACHED) {
            log_msg("INFO", "Virtual image already detached according to hdiutil info (skipping detach of %s)", vdev);
            if (out_already_detached) *out_already_detached = true;
            return true;
        }
        if (st == HDI_IMAGE_ATTACHED) {
            if (info_dev[0]) snprintf(target_dev, sizeof(target_dev), "%s", info_dev);
            snprintf(target_mnt, sizeof(target_mnt), "%s", info_mnt);
        }
    } else if (vdev[0] && access(vdev, F_OK) != 0 && errno == ENOENT) {
        log_msg("INFO", "Virtual device %s no longer exists (ENOENT); treating as already detached", vdev);
        if (out_already_detached) *out_already_detached = true;
        return true;
    }

    if (!target_dev[0]) {
        return true;
    }

    char output[1024];
    int max_attempts = force ? 2 : 6;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        sync();
        char *argv[] = {"/usr/bin/hdiutil", "detach", target_dev, NULL};
        int rc = run_cmd_capture_ex(argv, !attached_as_root, uid, gid, 15, false, NULL, 0,
                                    output, sizeof(output));
        if (rc != 0 && geteuid() == 0 && uid != 0) {
            rc = run_cmd_capture_ex(argv, attached_as_root, uid, gid, 15, false, NULL, 0,
                                    output, sizeof(output));
        }
        if (rc == 0) return true;
        log_msg("WARN", "hdiutil detach %s attempt %d failed (rc=%d): %s",
                target_dev, attempt + 1, rc, output);

        if (info_verified && token[0]) {
            int st = query_hdiutil_image_state(token, attached_as_root, uid, gid,
                                               NULL, 0, NULL, 0);
            if (st == HDI_IMAGE_DETACHED) {
                log_msg("INFO", "Virtual image detached externally during retry");
                if (out_already_detached) *out_already_detached = true;
                return true;
            }
        } else if (access(target_dev, F_OK) != 0 && errno == ENOENT) {
            log_msg("INFO", "Virtual device %s disappeared during retry", target_dev);
            if (out_already_detached) *out_already_detached = true;
            return true;
        }

        if (attempt == 0 && target_mnt[0] && !force) {
            disable_spotlight_for_volume(target_mnt);
        }
        usleep(500000);
    }

    if (force) {
        char *fargv[] = {"/usr/bin/hdiutil", "detach", "-force", target_dev, NULL};
        int rc = run_cmd_capture_ex(fargv, !attached_as_root, uid, gid, 15, false, NULL, 0,
                                    output, sizeof(output));
        if (rc != 0 && geteuid() == 0 && uid != 0) {
            rc = run_cmd_capture_ex(fargv, attached_as_root, uid, gid, 15, false, NULL, 0,
                                    output, sizeof(output));
        }
        if (rc == 0) return true;
        log_msg("WARN", "hdiutil detach -force %s failed (rc=%d): %s", target_dev, rc, output);
        if (info_verified && token[0]) {
            if (query_hdiutil_image_state(token, attached_as_root, uid, gid,
                                          NULL, 0, NULL, 0) == HDI_IMAGE_DETACHED) {
                if (out_already_detached) *out_already_detached = true;
                return true;
            }
        } else if (access(target_dev, F_OK) != 0 && errno == ENOENT) {
            if (out_already_detached) *out_already_detached = true;
            return true;
        }
    }

    char busy[128] = {0};
    detect_busy_processes(target_mnt, busy, sizeof(busy));
    if (err_buf) {
        if (busy[0]) {
            log_msg("WARN", "Volume %s busy processes: %s", target_mnt, busy);
            snprintf(err_buf, 512,
                     "卸载交换区失败（卷正被占用，可能占用进程：%s），请先关闭相关窗口或文件后再重试",
                     busy);
        } else {
            snprintf(err_buf, 512, "卸载交换区失败，请先关闭正在使用交换区文件的应用后再重试");
        }
    }
    return false;
}

static void on_commit_progress(uint64_t done, uint64_t total, void *arg) {
    daemon_ctx_t *ctx = (daemon_ctx_t *)arg;
    pthread_mutex_lock(&ctx->mu);
    ctx->commit_done_bytes = done;
    ctx->commit_total_bytes = total;
    ctx->last_dirty_bytes = total;
    pthread_mutex_unlock(&ctx->mu);
}

static void format_status_json(daemon_ctx_t *ctx, char *out, size_t cap) {
    pthread_mutex_lock(&ctx->mu);
    uint64_t total_bytes = ctx->sess.share.partition_size;
    uint64_t free_bytes = 0;
    uint64_t written_bytes = ctx->committed_bytes;
    uint64_t dirty_bytes = ctx->last_dirty_bytes;
    uint64_t read_bytes = ctx->http ? edp_http_server_bytes_read(ctx->http) : 0;

    if (strcmp(ctx->state, "mounted") == 0 && ctx->mount_point[0]) {
        struct statvfs vfs;
        if (statvfs(ctx->mount_point, &vfs) == 0) {
            total_bytes = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;
            free_bytes = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
            if (!ctx->effective_readonly && ctx->initial_free_bytes > free_bytes) {
                uint64_t delta = ctx->initial_free_bytes - free_bytes;
                if (delta > written_bytes) written_bytes = delta;
            }
        }
        if (!ctx->effective_readonly && ctx->shadow_path[0]) {
            edp_shadow_stats_t st;
            if (edp_shadow_get_stats(ctx->shadow_path, &st)) {
                ctx->last_dirty_bytes = st.dirty_bytes;
                dirty_bytes = st.dirty_bytes;
                if (st.dirty_bytes > written_bytes) {
                    written_bytes = st.dirty_bytes;
                }
            }
        }
        if (written_bytes > ctx->peak_written_bytes) {
            ctx->peak_written_bytes = written_bytes;
        } else {
            written_bytes = ctx->peak_written_bytes;
        }
    } else if (strcmp(ctx->state, "ejecting") == 0 ||
               strcmp(ctx->state, "committing") == 0 ||
               strcmp(ctx->state, "commit_failed") == 0) {
        uint64_t pending = ctx->commit_total_bytes ? ctx->commit_total_bytes : ctx->last_dirty_bytes;
        if (pending == 0 && !ctx->effective_readonly && ctx->shadow_path[0]) {
            edp_shadow_stats_t st;
            if (edp_shadow_get_stats(ctx->shadow_path, &st)) {
                pending = st.dirty_bytes;
                ctx->last_dirty_bytes = pending;
            }
        }
        dirty_bytes = pending;
        written_bytes = (pending > ctx->peak_written_bytes) ? pending : ctx->peak_written_bytes;
    }

    char esc_mnt[512], esc_dev[128], esc_err[1024], esc_ro[384], esc_disk[512];
    json_escape(ctx->mount_point, esc_mnt, sizeof(esc_mnt));
    json_escape(ctx->virtual_dev, esc_dev, sizeof(esc_dev));
    json_escape(ctx->last_error, esc_err, sizeof(esc_err));
    json_escape(ctx->ro_reason, esc_ro, sizeof(esc_ro));
    json_escape(ctx->disk_path, esc_disk, sizeof(esc_disk));

    bool is_ok = (strcmp(ctx->state, "error") != 0 && strcmp(ctx->state, "commit_failed") != 0);
    snprintf(out, cap,
             "{\"ok\":%s,\"state\":\"%s\",\"disk\":\"%s\",\"virtual_dev\":\"%s\","
             "\"mount_point\":\"%s\",\"fs_type\":\"%s\",\"encrypt_mode\":\"%s\","
             "\"format_version\":\"0x%04x\",\"read_only\":%s,\"ro_reason\":\"%s\","
             "\"externally_ejected\":%s,\"physical_missing\":%s,\"dirty_bytes\":%llu,"
             "\"total_bytes\":%llu,\"free_bytes\":%llu,\"written_bytes\":%llu,"
             "\"read_bytes\":%llu,\"commit_done_bytes\":%llu,\"commit_total_bytes\":%llu,"
             "\"committed_bytes\":%llu,\"error\":\"%s\"}\n",
             is_ok ? "true" : "false",
             ctx->state,
             esc_disk,
             esc_dev,
             esc_mnt,
             edp_fs_type_name(ctx->sess.fs_type),
             edp_encrypt_mode_name(ctx->sess.share.encrypt_mode),
             ctx->sess.meta.format_version,
             ctx->effective_readonly ? "true" : "false",
             esc_ro,
             ctx->externally_ejected ? "true" : "false",
             ctx->physical_missing ? "true" : "false",
             (unsigned long long)dirty_bytes,
             (unsigned long long)total_bytes,
             (unsigned long long)free_bytes,
             (unsigned long long)written_bytes,
             (unsigned long long)read_bytes,
             (unsigned long long)ctx->commit_done_bytes,
             (unsigned long long)ctx->commit_total_bytes,
             (unsigned long long)ctx->committed_bytes,
             esc_err);
    pthread_mutex_unlock(&ctx->mu);
}

static bool perform_safe_eject(daemon_ctx_t *ctx,
                               char (*candidates)[256],
                               int num_candidates,
                               bool is_auto,
                               char err_buf[512]) {
    if (err_buf) err_buf[0] = '\0';

    char orig_disk_path[256];
    char vdev[64];
    char mnt[256];
    char token[80];
    char shadow_path[300];
    char shadow_dir[256];
    bool effective_ro;
    bool already_detached;
    bool attached_as_root;
    bool info_verified;
    uid_t uid;
    gid_t gid;

    pthread_mutex_lock(&ctx->mu);
    if (strcmp(ctx->state, "ejected") == 0 || strcmp(ctx->state, "aborted") == 0) {
        pthread_mutex_unlock(&ctx->mu);
        return true;
    }
    if (ctx->eject_in_progress) {
        pthread_mutex_unlock(&ctx->mu);
        if (err_buf) snprintf(err_buf, 512, "正在安全退出中，请稍候...");
        return false;
    }
    ctx->eject_in_progress = true;
    already_detached = ctx->virtual_detached;
    snprintf(orig_disk_path, sizeof(orig_disk_path), "%s", ctx->disk_path);
    snprintf(vdev, sizeof(vdev), "%s", ctx->virtual_dev);
    snprintf(mnt, sizeof(mnt), "%s", ctx->mount_point);
    snprintf(token, sizeof(token), "%s", ctx->image_token);
    snprintf(shadow_path, sizeof(shadow_path), "%s", ctx->shadow_path);
    snprintf(shadow_dir, sizeof(shadow_dir), "%s", ctx->shadow_dir);
    effective_ro = ctx->effective_readonly;
    attached_as_root = ctx->attached_as_root;
    info_verified = ctx->hdiutil_info_verified;
    uid = ctx->caller_uid;
    gid = ctx->caller_gid;
    snprintf(ctx->state, sizeof(ctx->state), already_detached ? "committing" : "ejecting");
    ctx->last_error[0] = '\0';
    pthread_mutex_unlock(&ctx->mu);

    log_msg("INFO", "Safe eject requested (auto=%d, ro=%d, detached=%d, mnt=%s, vdev=%s)",
            is_auto ? 1 : 0, effective_ro ? 1 : 0, already_detached ? 1 : 0, mnt, vdev);

    /* Phase A: Verify attachment state, clean dotfiles (only if mounted & physical disk present),
     * detach virtual hdiutil disk, and stop HTTP server. */
    if (!already_detached) {
        bool was_already_detached = false;
        char active_mnt[256];
        snprintf(active_mnt, sizeof(active_mnt), "%s", mnt);

        if (info_verified && token[0]) {
            char info_dev[64] = {0};
            char info_mnt[256] = {0};
            int st = query_hdiutil_image_state(token, attached_as_root, uid, gid,
                                               info_dev, sizeof(info_dev), info_mnt, sizeof(info_mnt));
            if (st == HDI_IMAGE_DETACHED) {
                was_already_detached = true;
                log_msg("INFO", "Virtual image already detached before Phase A cleanup");
            } else if (st == HDI_IMAGE_ATTACHED) {
                snprintf(active_mnt, sizeof(active_mnt), "%s", info_mnt);
            }
        } else {
            struct statfs sfs;
            bool mnt_ok = (active_mnt[0] != '\0' &&
                           statfs(active_mnt, &sfs) == 0 &&
                           strcmp(sfs.f_mntonname, active_mnt) == 0);
            bool dev_ok = (vdev[0] != '\0' && access(vdev, F_OK) == 0);
            if (!mnt_ok && !dev_ok) {
                was_already_detached = true;
                log_msg("INFO", "Virtual mount and dev node absent before Phase A cleanup");
            } else if (!mnt_ok) {
                active_mnt[0] = '\0';
            }
        }

        if (!was_already_detached) {
            bool phys_ok = (strncmp(orig_disk_path, "/dev/", 5) != 0 ||
                            access(orig_disk_path, F_OK) == 0);
            if (!effective_ro && active_mnt[0] != '\0' && phys_ok) {
                log_msg("INFO", "Cleaning macOS dotfiles from %s", active_mnt);
                clean_macos_dotfiles(active_mnt);
                sync();
            } else if (!phys_ok) {
                log_msg("WARN", "Physical disk %s absent; skipping dotfile cleanup on %s",
                        orig_disk_path, active_mnt);
            }

            if (!detach_virtual_image(ctx, false, &was_already_detached, err_buf)) {
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->state, sizeof(ctx->state), "mounted");
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
                ctx->eject_in_progress = false;
                pthread_cond_broadcast(&ctx->eject_cond);
                pthread_mutex_unlock(&ctx->mu);
                return false;
            }
        }

        edp_http_server_t *http_to_stop = NULL;
        pthread_mutex_lock(&ctx->mu);
        if (was_already_detached) {
            ctx->externally_ejected = true;
        }
        ctx->virtual_detached = true;
        ctx->virtual_dev[0] = '\0';
        ctx->mount_point[0] = '\0';
        http_to_stop = ctx->http;
        ctx->http = NULL;
        pthread_mutex_unlock(&ctx->mu);

        if (http_to_stop) {
            edp_http_server_stop(http_to_stop);
        }
    }

    /* Phase B: Commit encrypted dirty sectors back to physical USB if writable */
    uint64_t committed = 0;
    bool siblings_unmounted = false;
    if (!effective_ro && shadow_path[0]) {
        edp_shadow_stats_t st;
        bool has_stats = edp_shadow_get_stats(shadow_path, &st);
        log_msg("INFO", "Shadow stats after detach: ok=%d dirty_sectors=%llu dirty_bytes=%llu",
                has_stats ? 1 : 0,
                (unsigned long long)st.dirty_sectors,
                (unsigned long long)st.dirty_bytes);

        if (!has_stats) {
            if (access(shadow_path, F_OK) == 0) {
                snprintf(err_buf, 512,
                         "临时缓存文件（exchange.shadow）无法读取或校验失败，已保留现场未删除。请导出诊断包排查，或确认无需保留改动后点击「放弃缓存并结束」。");
                log_msg("ERROR", "Shadow file exists but edp_shadow_get_stats failed: %s", shadow_path);
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->state, sizeof(ctx->state), "commit_failed");
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
                ctx->eject_in_progress = false;
                pthread_cond_broadcast(&ctx->eject_cond);
                pthread_mutex_unlock(&ctx->mu);
                return false;
            }
            log_msg("INFO", "Shadow file %s does not exist; proceeding as zero dirty data", shadow_path);
        }

        if (has_stats && st.dirty_sectors > 0) {
            edp_session_t sess_snap;
            pthread_mutex_lock(&ctx->mu);
            snprintf(ctx->state, sizeof(ctx->state), "committing");
            ctx->commit_done_bytes = 0;
            ctx->commit_total_bytes = st.dirty_bytes;
            ctx->last_dirty_bytes = st.dirty_bytes;
            if (ctx->sess.fd >= 0) {
                close(ctx->sess.fd);
                ctx->sess.fd = -1;
            }
            sess_snap = ctx->sess;
            pthread_cond_broadcast(&ctx->eject_cond);
            pthread_mutex_unlock(&ctx->mu);

            /* Build deduplicated candidate list: original path first, then caller-supplied candidates */
            char cands[9][256];
            int ncand = 0;
            if (orig_disk_path[0]) {
                snprintf(cands[ncand++], 256, "%s", orig_disk_path);
            }
            if (candidates) {
                for (int i = 0; i < num_candidates && ncand < 9; i++) {
                    if (!candidates[i][0]) continue;
                    bool dup = false;
                    for (int j = 0; j < ncand; j++) {
                        if (strcmp(cands[j], candidates[i]) == 0) { dup = true; break; }
                    }
                    if (!dup) {
                        snprintf(cands[ncand++], 256, "%s", candidates[i]);
                    }
                }
            }

            char matched_path[256] = {0};
            bool saw_eperm = false;
            bool saw_mismatch = false;
            int last_open_errno = ENOENT;

            for (int i = 0; i < ncand; i++) {
                int ro_fd = open(cands[i], O_RDONLY);
                if (ro_fd < 0) {
                    int e = errno;
                    if (e == EPERM) saw_eperm = true;
                    last_open_errno = e;
                    log_msg("WARN", "Candidate %s open(O_RDONLY) failed: %s", cands[i], strerror(e));
                    continue;
                }
                char id_err[256] = {0};
                bool match = edp_verify_disk_identity(ro_fd, &sess_snap, id_err, sizeof(id_err));
                close(ro_fd);
                if (match) {
                    snprintf(matched_path, sizeof(matched_path), "%s", cands[i]);
                    break;
                }
                saw_mismatch = true;
                log_msg("WARN", "Candidate %s rejected by identity check: %s", cands[i], id_err);
            }

            if (!matched_path[0]) {
                char human[64];
                format_bytes_human(st.dirty_bytes, human, sizeof(human));
                if (saw_eperm) {
                    snprintf(err_buf, 512,
                             "系统拦截了物理 U 盘读取权限（Operation not permitted）。仍有 %s 未同步修改保留在本地加密缓存中；请在「完全磁盘访问权限」重新确认授权后点击「重试同步落盘」。",
                             human);
                } else if (saw_mismatch) {
                    snprintf(err_buf, 512,
                             "未找到与当前会话匹配的原物理 U 盘（已拒绝写入其他 U 盘）。仍有 %s 未同步数据保留在本地缓存中；请重新插回原 U 盘后点击「重试同步落盘」，或点击「放弃缓存并结束」。",
                             human);
                } else {
                    snprintf(err_buf, 512,
                             "物理 U 盘已被推出或拔出（%s），仍有 %s 待同步数据保留在本地加密缓存中（若未改动文件可能仅含系统元数据）。请重新插入该 U 盘后点击「重试同步落盘」，或点击「放弃缓存并结束」。",
                             strerror(last_open_errno), human);
                }
                log_msg("ERROR", "No matching physical disk found for commit (%s)", err_buf);
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->state, sizeof(ctx->state), "commit_failed");
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
                ctx->physical_missing = !saw_eperm;
                ctx->eject_in_progress = false;
                pthread_cond_broadcast(&ctx->eject_cond);
                pthread_mutex_unlock(&ctx->mu);
                return false;
            }

            if (strcmp(matched_path, orig_disk_path) != 0) {
                log_msg("INFO", "Relocated physical disk for commit: %s -> %s", orig_disk_path, matched_path);
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->disk_path, sizeof(ctx->disk_path), "%s", matched_path);
                snprintf(ctx->sess.meta.device_path, sizeof(ctx->sess.meta.device_path), "%s", matched_path);
                ctx->physical_missing = false;
                sess_snap = ctx->sess;
                pthread_mutex_unlock(&ctx->mu);
            } else {
                pthread_mutex_lock(&ctx->mu);
                ctx->physical_missing = false;
                pthread_mutex_unlock(&ctx->mu);
            }

            /* Unmount sibling partitions (e.g. 启动区) to avoid EBUSY before O_RDWR */
            unmount_physical_siblings(matched_path);
            siblings_unmounted = true;

            int rw_fd = open(matched_path, O_RDWR);
            if (rw_fd < 0) {
                int saved_errno = errno;
                if (saved_errno == EPERM) {
                    snprintf(err_buf, 512,
                             "系统拦截了物理 U 盘写入权限（Operation not permitted）。您的修改仍保留在本地加密缓存中尚未丢失；请在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」重新确认授权后，再次点击「重试同步落盘」。");
                } else {
                    snprintf(err_buf, 512,
                             "以写入模式打开物理设备失败 (%s): %s。修改仍保留在本地缓存中，请检查连接后重试同步落盘。",
                             matched_path, strerror(saved_errno));
                }
                log_msg("ERROR", "open(%s, O_RDWR) failed: %s", matched_path, strerror(saved_errno));
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->state, sizeof(ctx->state), "commit_failed");
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
                ctx->physical_missing = (saved_errno == ENOENT || saved_errno == ENXIO || saved_errno == ENODEV);
                ctx->eject_in_progress = false;
                pthread_cond_broadcast(&ctx->eject_cond);
                pthread_mutex_unlock(&ctx->mu);
                return false;
            }

            bool ok = edp_shadow_commit_to_disk(shadow_path, rw_fd, &sess_snap,
                                                on_commit_progress, ctx,
                                                &committed, err_buf, 512);
            close(rw_fd);
            if (!ok) {
                log_msg("ERROR", "Shadow commit failed: %s", err_buf);
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->state, sizeof(ctx->state), "commit_failed");
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
                ctx->eject_in_progress = false;
                pthread_cond_broadcast(&ctx->eject_cond);
                pthread_mutex_unlock(&ctx->mu);
                return false;
            }
            log_msg("INFO", "Committed %llu encrypted bytes back to %s",
                    (unsigned long long)committed, matched_path);
        }
    }

    /* Phase C: Always unmount physical sibling partitions (e.g. FAT 启动区) if still present,
     * keeping /dev/diskN attached for instant re-unlock without replugging. */
    char final_disk_path[256];
    pthread_mutex_lock(&ctx->mu);
    if (ctx->sess.fd >= 0) {
        close(ctx->sess.fd);
        ctx->sess.fd = -1;
    }
    snprintf(final_disk_path, sizeof(final_disk_path), "%s", ctx->disk_path);
    pthread_mutex_unlock(&ctx->mu);

    if (!siblings_unmounted) {
        unmount_physical_siblings(final_disk_path);
    }

    /* Securely delete shadow file & temp dir once commit succeeded (or nothing to commit) */
    if (shadow_path[0]) {
        edp_shadow_secure_delete(shadow_path);
    }
    if (shadow_dir[0]) {
        rmdir(shadow_dir);
    }

    pthread_mutex_lock(&ctx->mu);
    edp_session_wipe(&ctx->sess);
    ctx->committed_bytes = committed;
    ctx->last_dirty_bytes = 0;
    ctx->last_error[0] = '\0';
    snprintf(ctx->state, sizeof(ctx->state), "ejected");
    ctx->eject_in_progress = false;
    if (is_auto && ctx->auto_ejected_at_ms == 0) {
        ctx->auto_ejected_at_ms = monotonic_ms();
    }
    pthread_cond_broadcast(&ctx->eject_cond);
    pthread_mutex_unlock(&ctx->mu);
    log_msg("INFO", "Safe eject completed cleanly (auto=%d, committed=%llu)",
            is_auto ? 1 : 0, (unsigned long long)committed);
    return true;
}

static bool perform_force_abort(daemon_ctx_t *ctx, char err_buf[512]) {
    if (err_buf) err_buf[0] = '\0';

    char disk_path[256], shadow_path[300], shadow_dir[256];
    bool already_detached;

    pthread_mutex_lock(&ctx->mu);
    while (ctx->eject_in_progress) {
        if (strcmp(ctx->state, "committing") == 0) {
            pthread_mutex_unlock(&ctx->mu);
            if (err_buf) {
                snprintf(err_buf, 512,
                         "当前正在向物理 U 盘写入加密数据，请等待落盘完成以免损坏 U 盘数据。");
            }
            return false;
        }
        pthread_cond_wait(&ctx->eject_cond, &ctx->mu);
    }
    if (strcmp(ctx->state, "ejected") == 0 || strcmp(ctx->state, "aborted") == 0) {
        pthread_mutex_unlock(&ctx->mu);
        return true;
    }
    ctx->eject_in_progress = true;
    already_detached = ctx->virtual_detached;
    snprintf(disk_path, sizeof(disk_path), "%s", ctx->disk_path);
    snprintf(shadow_path, sizeof(shadow_path), "%s", ctx->shadow_path);
    snprintf(shadow_dir, sizeof(shadow_dir), "%s", ctx->shadow_dir);
    pthread_mutex_unlock(&ctx->mu);

    log_msg("WARN", "Force abort requested (already_detached=%d, disk=%s)",
            already_detached ? 1 : 0, disk_path);

    if (!already_detached) {
        char det_err[512] = {0};
        bool was_det = false;
        (void)detach_virtual_image(ctx, true, &was_det, det_err);

        edp_http_server_t *http_to_stop = NULL;
        pthread_mutex_lock(&ctx->mu);
        ctx->virtual_detached = true;
        ctx->virtual_dev[0] = '\0';
        ctx->mount_point[0] = '\0';
        http_to_stop = ctx->http;
        ctx->http = NULL;
        pthread_mutex_unlock(&ctx->mu);

        if (http_to_stop) {
            edp_http_server_stop(http_to_stop);
        }
    }

    pthread_mutex_lock(&ctx->mu);
    if (ctx->sess.fd >= 0) {
        close(ctx->sess.fd);
        ctx->sess.fd = -1;
    }
    pthread_mutex_unlock(&ctx->mu);

    unmount_physical_siblings(disk_path);

    if (shadow_path[0]) {
        edp_shadow_secure_delete(shadow_path);
    }
    if (shadow_dir[0]) {
        rmdir(shadow_dir);
    }

    pthread_mutex_lock(&ctx->mu);
    edp_session_wipe(&ctx->sess);
    ctx->aborted = true;
    ctx->last_dirty_bytes = 0;
    ctx->last_error[0] = '\0';
    snprintf(ctx->state, sizeof(ctx->state), "aborted");
    ctx->eject_in_progress = false;
    pthread_cond_broadcast(&ctx->eject_cond);
    pthread_mutex_unlock(&ctx->mu);

    log_msg("INFO", "Force abort completed; temporary shadow cache removed");
    return true;
}

typedef struct {
    daemon_ctx_t *ctx;
    int client_fd;
    char candidates[8][256];
    int num_candidates;
} eject_req_t;

static void mark_worker_done(daemon_ctx_t *ctx) {
    pthread_mutex_lock(&ctx->mu);
    if (ctx->active_workers > 0) ctx->active_workers--;
    pthread_cond_broadcast(&ctx->eject_cond);
    pthread_mutex_unlock(&ctx->mu);
}

static void *eject_worker_main(void *arg) {
    eject_req_t *er = (eject_req_t *)arg;
    daemon_ctx_t *ctx = er->ctx;

    /* Coalesce with any in-flight auto-eject or duplicate eject command */
    pthread_mutex_lock(&ctx->mu);
    while (ctx->eject_in_progress) {
        pthread_cond_wait(&ctx->eject_cond, &ctx->mu);
    }
    bool already_finished = (strcmp(ctx->state, "ejected") == 0 || strcmp(ctx->state, "aborted") == 0);
    pthread_mutex_unlock(&ctx->mu);

    char resp[3072];
    bool ok = true;
    if (already_finished) {
        format_status_json(ctx, resp, sizeof(resp));
    } else {
        char ej_err[512] = {0};
        ok = perform_safe_eject(ctx, er->candidates, er->num_candidates, false, ej_err);
        if (ok) {
            format_status_json(ctx, resp, sizeof(resp));
        } else {
            pthread_mutex_lock(&ctx->mu);
            if (ej_err[0] && ctx->last_error[0] == '\0') {
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", ej_err);
            }
            char st_copy[32];
            snprintf(st_copy, sizeof(st_copy), "%s", ctx->state);
            pthread_mutex_unlock(&ctx->mu);

            char esc[1024];
            json_escape(ej_err, esc, sizeof(esc));
            snprintf(resp, sizeof(resp), "{\"ok\":false,\"state\":\"%s\",\"error\":\"%s\"}\n", st_copy, esc);
        }
    }
    (void)write(er->client_fd, resp, strlen(resp));
    close(er->client_fd);
    if (ok) {
        pthread_mutex_lock(&ctx->mu);
        ctx->ejected_delivered = true;
        if (ctx->ejected_delivered_at_ms == 0) {
            ctx->ejected_delivered_at_ms = monotonic_ms();
        }
        ctx->should_exit = true;
        pthread_mutex_unlock(&ctx->mu);
    }
    free(er);
    mark_worker_done(ctx);
    return NULL;
}

static void *abort_worker_main(void *arg) {
    eject_req_t *er = (eject_req_t *)arg;
    daemon_ctx_t *ctx = er->ctx;
    char ab_err[512] = {0};
    bool ok = perform_force_abort(ctx, ab_err);
    char resp[3072];
    if (ok) {
        format_status_json(ctx, resp, sizeof(resp));
    } else {
        pthread_mutex_lock(&ctx->mu);
        char st_copy[32];
        snprintf(st_copy, sizeof(st_copy), "%s", ctx->state);
        pthread_mutex_unlock(&ctx->mu);

        char esc[1024];
        json_escape(ab_err, esc, sizeof(esc));
        snprintf(resp, sizeof(resp), "{\"ok\":false,\"state\":\"%s\",\"error\":\"%s\"}\n", st_copy, esc);
    }
    (void)write(er->client_fd, resp, strlen(resp));
    close(er->client_fd);
    if (ok) {
        pthread_mutex_lock(&ctx->mu);
        ctx->ejected_delivered = true;
        if (ctx->ejected_delivered_at_ms == 0) {
            ctx->ejected_delivered_at_ms = monotonic_ms();
        }
        ctx->should_exit = true;
        pthread_mutex_unlock(&ctx->mu);
    }
    free(er);
    mark_worker_done(ctx);
    return NULL;
}

static void *auto_eject_worker_main(void *arg) {
    daemon_ctx_t *ctx = (daemon_ctx_t *)arg;
    char ej_err[512] = {0};
    bool ok = perform_safe_eject(ctx, NULL, 0, true, ej_err);
    if (!ok) {
        log_msg("WARN", "Auto-eject did not complete: %s", ej_err);
    }
    mark_worker_done(ctx);
    return NULL;
}

static int cmd_probe(const char *disk, const char *vid, const char *pid_str,
                     const char *serial, const char *pwd_file) {
    char err[256] = {0};
    int fd = open(disk, O_RDONLY);
    if (fd < 0) {
        char esc[256];
        json_escape(strerror(errno), esc, sizeof(esc));
        printf("{\"ok\":false,\"error\":\"打开设备失败: %s\"}\n", esc);
        return 1;
    }

    edp_disk_meta_t meta;
    if (!edp_probe_disk(fd, disk, vid, pid_str, serial, &meta, err, sizeof(err))) {
        char esc[1024];
        json_escape(err, esc, sizeof(esc));
        printf("{\"ok\":false,\"error\":\"%s\"}\n", esc);
        close(fd);
        return 1;
    }

    const edp_partition_info_t *sp = &meta.partitions[meta.share_index];
    if (pwd_file) {
        char pwd[128];
        if (!read_and_burn_pwd_file(pwd_file, pwd, sizeof(pwd))) {
            printf("{\"ok\":false,\"error\":\"读取密码文件失败\"}\n");
            close(fd);
            return 1;
        }
        edp_session_t sess;
        bool ok = edp_unlock_exchange(fd, &meta, pwd, &sess, err, sizeof(err));
        edp_secure_zero(pwd, sizeof(pwd));
        if (!ok) {
            char esc[1024];
            json_escape(err, esc, sizeof(esc));
            printf("{\"ok\":false,\"error\":\"%s\"}\n", esc);
            close(fd);
            return 1;
        }
        bool ntfs_rw = has_writable_ntfs_driver(getuid(), getgid());
        printf("{\"ok\":true,\"format_version\":\"0x%04x\",\"encrypt_mode\":\"%s\","
               "\"fs_type\":\"%s\",\"ntfs_writable\":%s,\"partition_bytes\":%llu,"
               "\"start_sector\":%llu}\n",
               meta.format_version,
               edp_encrypt_mode_name(sp->encrypt_mode),
               edp_fs_type_name(sess.fs_type),
               ntfs_rw ? "true" : "false",
               (unsigned long long)sp->partition_size,
               (unsigned long long)sp->start_sector);
        edp_session_wipe(&sess);
        close(fd);
        return 0;
    }

    printf("{\"ok\":true,\"format_version\":\"0x%04x\",\"encrypt_mode\":\"%s\","
           "\"partition_bytes\":%llu,\"start_sector\":%llu,\"backup_meta\":%s}\n",
           meta.format_version,
           edp_encrypt_mode_name(sp->encrypt_mode),
           (unsigned long long)sp->partition_size,
           (unsigned long long)sp->start_sector,
           meta.used_backup_meta ? "true" : "false");
    close(fd);
    return 0;
}

static int cmd_serve(const char *disk, const char *vid, const char *pid_str,
                     const char *serial, const char *pwd_file,
                     const char *sock_path, const char *ready_file,
                     const char *cancel_file, pid_t parent_pid,
                     uid_t uid, gid_t gid, bool force_ro) {
    char err[512] = {0};
    char ready_json[3072];

    signal(SIGINT, on_term_sig);
    signal(SIGTERM, on_term_sig);
    signal(SIGPIPE, SIG_IGN);

    log_msg("INFO", "serve start: disk=%s vid=%s pid=%s has_serial=%d serial_len=%zu uid=%u euid=%u ro=%d",
            disk ? disk : "", vid ? vid : "", pid_str ? pid_str : "",
            (serial && serial[0]) ? 1 : 0,
            serial ? strlen(serial) : (size_t)0,
            (unsigned)uid, (unsigned)geteuid(), force_ro ? 1 : 0);

    char pwd[128];
    if (!read_and_burn_pwd_file(pwd_file, pwd, sizeof(pwd))) {
        log_msg("ERROR", "failed to read pwd_file");
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"读取交换区密码失败\"}\n");
        write_file_owned(ready_file, ready_json, uid, gid);
        return 1;
    }

    if (is_cancel_triggered(true, cancel_file, parent_pid)) {
        edp_secure_zero(pwd, sizeof(pwd));
        log_msg("WARN", "serve canceled before disk open");
        return 1;
    }

    int fd = open(disk, O_RDONLY);
    if (fd < 0) {
        int saved_errno = errno;
        edp_secure_zero(pwd, sizeof(pwd));
        log_msg("ERROR", "open(%s) failed: %s", disk, strerror(saved_errno));
        if (saved_errno == EPERM) {
            snprintf(ready_json, sizeof(ready_json),
                     "{\"ok\":false,\"error\":\"系统拦截了底层磁盘访问权限（Operation not permitted）。请在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中添加并开启「国网U盘助手」，然后重新点击解锁。\"}\n");
        } else {
            char esc[256];
            json_escape(strerror(saved_errno), esc, sizeof(esc));
            snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"打开设备失败: %s\"}\n", esc);
        }
        write_file_owned(ready_file, ready_json, uid, gid);
        return 1;
    }

    edp_disk_meta_t meta;
    if (!edp_probe_disk(fd, disk, vid, pid_str, serial, &meta, err, sizeof(err))) {
        edp_secure_zero(pwd, sizeof(pwd));
        close(fd);
        log_msg("ERROR",
                "edp_probe_disk failed: %s (disk_bytes=%llu sec_sz=%u sec_off=%u part_sec=%u drkb=%d sec11_ok=%d tried_bkp=%d cands=%d serial_len=%zu has_amp=%d)",
                err,
                (unsigned long long)meta.disk_size_bytes,
                meta.sector_size,
                meta.sector_offset,
                meta.part_info_sector,
                meta.diag_has_sec11_drkb ? 1 : 0,
                meta.diag_sec11_recovered ? 1 : 0,
                meta.diag_tried_backup ? 1 : 0,
                meta.diag_candidates_tried,
                serial ? strlen(serial) : (size_t)0,
                (serial && strchr(serial, '&') != NULL) ? 1 : 0);
        char esc[1024];
        json_escape(err, esc, sizeof(esc));
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
        write_file_owned(ready_file, ready_json, uid, gid);
        return 1;
    }

    daemon_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.eject_cond, NULL);
    snprintf(ctx.disk_path, sizeof(ctx.disk_path), "%s", disk);
    ctx.caller_uid = uid;
    ctx.caller_gid = gid;

    if (!edp_unlock_exchange(fd, &meta, pwd, &ctx.sess, err, sizeof(err))) {
        edp_secure_zero(pwd, sizeof(pwd));
        close(fd);
        log_msg("ERROR", "edp_unlock_exchange failed: %s", err);
        char esc[1024];
        json_escape(err, esc, sizeof(esc));
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
        write_file_owned(ready_file, ready_json, uid, gid);
        pthread_cond_destroy(&ctx.eject_cond);
        pthread_mutex_destroy(&ctx.mu);
        return 1;
    }
    edp_secure_zero(pwd, sizeof(pwd));

    /* Decide effective read-only vs read-write mode */
    ctx.effective_readonly = force_ro;
    if (force_ro) {
        snprintf(ctx.ro_reason, sizeof(ctx.ro_reason), "已开启只读保护模式");
    } else if (ctx.sess.fs_type == EDP_FS_NTFS && !has_writable_ntfs_driver(uid, gid)) {
        ctx.effective_readonly = true;
        snprintf(ctx.ro_reason, sizeof(ctx.ro_reason),
                 "交换区为 NTFS 格式且未检测到 NTFS 可写驱动，已自动安全只读打开");
    }

    log_msg("INFO", "Unlocked %s (ver=0x%04x, mode=%s, fs=%s, ro=%d)",
            disk, meta.format_version,
            edp_encrypt_mode_name(ctx.sess.share.encrypt_mode),
            edp_fs_type_name(ctx.sess.fs_type),
            ctx.effective_readonly ? 1 : 0);

    /* Create per-session shadow directory owned by caller_uid if RW */
    if (!ctx.effective_readonly) {
        snprintf(ctx.shadow_dir, sizeof(ctx.shadow_dir), "/tmp/edp-session-%d", (int)getpid());
        if (mkdir(ctx.shadow_dir, 0700) != 0 && errno != EEXIST) {
            snprintf(err, sizeof(err), "创建临时缓存目录失败: %s", strerror(errno));
            edp_session_wipe(&ctx.sess);
            close(fd);
            char esc[1024];
            json_escape(err, esc, sizeof(esc));
            snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
            write_file_owned(ready_file, ready_json, uid, gid);
            pthread_cond_destroy(&ctx.eject_cond);
            pthread_mutex_destroy(&ctx.mu);
            return 1;
        }
        if (geteuid() == 0 && uid != 0) {
            (void)chown(ctx.shadow_dir, uid, gid);
        }
        snprintf(ctx.shadow_path, sizeof(ctx.shadow_path), "%s/exchange.shadow", ctx.shadow_dir);
    }

    /* Start localhost HTTP Range decryption server */
    ctx.http = edp_http_server_start(&ctx.sess, err, sizeof(err));
    if (!ctx.http) {
        edp_session_wipe(&ctx.sess);
        close(fd);
        if (ctx.shadow_dir[0]) rmdir(ctx.shadow_dir);
        char esc[1024];
        json_escape(err, esc, sizeof(esc));
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
        write_file_owned(ready_file, ready_json, uid, gid);
        pthread_cond_destroy(&ctx.eject_cond);
        pthread_mutex_destroy(&ctx.mu);
        return 1;
    }

    char url[256];
    edp_http_server_get_url(ctx.http, url, sizeof(url));
    snprintf(ctx.image_url, sizeof(ctx.image_url), "%s", url);
    extract_url_token(url, ctx.image_token, sizeof(ctx.image_token));

    bool attached_as_root = false;
    if (!hdiutil_attach(url, ctx.effective_readonly,
                        ctx.effective_readonly ? NULL : ctx.shadow_path,
                        uid, gid, cancel_file, parent_pid,
                        &attached_as_root,
                        ctx.virtual_dev, ctx.mount_point, err)) {
        edp_http_server_stop(ctx.http);
        edp_session_wipe(&ctx.sess);
        close(fd);
        if (ctx.shadow_path[0]) edp_shadow_secure_delete(ctx.shadow_path);
        if (ctx.shadow_dir[0]) rmdir(ctx.shadow_dir);
        if (!is_cancel_triggered(true, cancel_file, parent_pid)) {
            char esc[1024];
            json_escape(err, esc, sizeof(esc));
            snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
            write_file_owned(ready_file, ready_json, uid, gid);
        }
        if (cancel_file && cancel_file[0]) unlink(cancel_file);
        pthread_cond_destroy(&ctx.eject_cond);
        pthread_mutex_destroy(&ctx.mu);
        return 1;
    }
    ctx.attached_as_root = attached_as_root;

    /* Self-verify that `hdiutil info` reports this session's unique image token */
    {
        char verify_dev[64] = {0};
        char verify_mnt[256] = {0};
        int vst = query_hdiutil_image_state(ctx.image_token, ctx.attached_as_root, uid, gid,
                                            verify_dev, sizeof(verify_dev),
                                            verify_mnt, sizeof(verify_mnt));
        ctx.hdiutil_info_verified = (vst == HDI_IMAGE_ATTACHED);
        log_msg("INFO", "hdiutil info self-verify: verified=%d state=%d dev=%s mnt=%s as_root=%d",
                ctx.hdiutil_info_verified ? 1 : 0, vst, verify_dev, verify_mnt,
                ctx.attached_as_root ? 1 : 0);
    }

    /* If caller canceled right as hdiutil returned, detach cleanly rather than leaving an orphan mount */
    if (is_cancel_triggered(true, cancel_file, parent_pid)) {
        log_msg("WARN", "Mount completed after caller canceled; detaching orphan volume %s", ctx.virtual_dev);
        char det_err[512] = {0};
        bool was_det = false;
        (void)detach_virtual_image(&ctx, false, &was_det, det_err);
        edp_http_server_stop(ctx.http);
        edp_session_wipe(&ctx.sess);
        close(fd);
        if (ctx.shadow_path[0]) edp_shadow_secure_delete(ctx.shadow_path);
        if (ctx.shadow_dir[0]) rmdir(ctx.shadow_dir);
        if (cancel_file && cancel_file[0]) unlink(cancel_file);
        pthread_cond_destroy(&ctx.eject_cond);
        pthread_mutex_destroy(&ctx.mu);
        return 1;
    }

    snprintf(ctx.state, sizeof(ctx.state), "mounted");
    struct statfs sfs;
    if (statfs(ctx.mount_point, &sfs) == 0) {
        bool actual_ro = (sfs.f_flags & MNT_RDONLY) != 0;
        log_msg("INFO", "Mounted %s at %s (fstype=%s, flags=0x%x, rdonly=%d)",
                ctx.virtual_dev, ctx.mount_point, sfs.f_fstypename,
                (unsigned)sfs.f_flags, actual_ro ? 1 : 0);
        if (!ctx.effective_readonly && actual_ro) {
            ctx.effective_readonly = true;
            snprintf(ctx.ro_reason, sizeof(ctx.ro_reason),
                     "检测到 NTFS 扩展（%s），但系统仍以只读挂载，请检查「系统设置 → 通用 → 登录项与扩展 → 文件系统扩展」或驱动授权",
                     sfs.f_fstypename);
            log_msg("WARN", "Volume mounted MNT_RDONLY despite RW shadow attach; downgrading session to read-only");
        }
    } else {
        log_msg("INFO", "Mounted %s at %s", ctx.virtual_dev, ctx.mount_point);
    }
    struct statvfs init_vfs;
    if (statvfs(ctx.mount_point, &init_vfs) == 0) {
        ctx.initial_free_bytes = (uint64_t)init_vfs.f_bavail * (uint64_t)init_vfs.f_frsize;
    }

    /* Create Unix domain control socket owned by caller_uid (0600) */
    unlink(sock_path);
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) {
        bool was_det = false;
        (void)detach_virtual_image(&ctx, false, &was_det, err);
        edp_http_server_stop(ctx.http);
        edp_session_wipe(&ctx.sess);
        close(fd);
        pthread_cond_destroy(&ctx.eject_cond);
        pthread_mutex_destroy(&ctx.mu);
        return 1;
    }
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    if (bind(sfd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(sfd, 8) != 0) {
        close(sfd);
        bool was_det = false;
        (void)detach_virtual_image(&ctx, false, &was_det, err);
        edp_http_server_stop(ctx.http);
        edp_session_wipe(&ctx.sess);
        close(fd);
        pthread_cond_destroy(&ctx.eject_cond);
        pthread_mutex_destroy(&ctx.mu);
        return 1;
    }
    chmod(sock_path, 0600);
    if (geteuid() == 0 && uid != 0) {
        (void)chown(sock_path, uid, gid);
    }

    /* Signal readiness to SwiftUI app */
    format_status_json(&ctx, ready_json, sizeof(ready_json));
    write_file_owned(ready_file, ready_json, uid, gid);

    signal(SIGINT, on_term_sig);
    signal(SIGTERM, on_term_sig);
    signal(SIGPIPE, SIG_IGN);

    uint64_t last_check_ms = monotonic_ms();
    int detach_strikes = 0;

    /* Control socket event loop using poll() so exit/signals/monitoring are responsive */
    while (!g_term_requested) {
        pthread_mutex_lock(&ctx.mu);
        bool done = ctx.should_exit;
        pthread_mutex_unlock(&ctx.mu);
        if (done) break;

        uint64_t now_ms = monotonic_ms();
        if (now_ms - last_check_ms >= 1000ULL) {
            last_check_ms = now_ms;

            /* 1. Parent PID watchdog to prevent orphaned root helpers */
            if (parent_pid > 1 && kill(parent_pid, 0) != 0 && errno == ESRCH) {
                log_msg("WARN", "Parent PID %ld exited; shutting down helper", (long)parent_pid);
                break;
            }

            char state_copy[32], disk_copy[256], vdev_copy[64], mnt_copy[256], tok_copy[80];
            bool ej_busy, vdet, as_root, info_ver, delivered;
            uint64_t auto_at, deliv_at;
            pthread_mutex_lock(&ctx.mu);
            snprintf(state_copy, sizeof(state_copy), "%s", ctx.state);
            snprintf(disk_copy, sizeof(disk_copy), "%s", ctx.disk_path);
            snprintf(vdev_copy, sizeof(vdev_copy), "%s", ctx.virtual_dev);
            snprintf(mnt_copy, sizeof(mnt_copy), "%s", ctx.mount_point);
            snprintf(tok_copy, sizeof(tok_copy), "%s", ctx.image_token);
            ej_busy = ctx.eject_in_progress;
            vdet = ctx.virtual_detached;
            as_root = ctx.attached_as_root;
            info_ver = ctx.hdiutil_info_verified;
            auto_at = ctx.auto_ejected_at_ms;
            delivered = ctx.ejected_delivered;
            deliv_at = ctx.ejected_delivered_at_ms;
            pthread_mutex_unlock(&ctx.mu);

            /* 2. Physical disk presence tracking */
            if (strncmp(disk_copy, "/dev/", 5) == 0 && !ej_busy) {
                bool missing = (access(disk_copy, F_OK) != 0);
                pthread_mutex_lock(&ctx.mu);
                ctx.physical_missing = missing;
                pthread_mutex_unlock(&ctx.mu);
            }

            /* 3. Graceful exit after auto-eject once app observed status (or 10s timeout) */
            if (auto_at > 0) {
                if ((delivered && now_ms - deliv_at >= 300ULL) || (now_ms - auto_at >= 10000ULL)) {
                    log_msg("INFO", "Exiting after auto-eject delivery (delivered=%d)", delivered ? 1 : 0);
                    break;
                }
            }

            /* 4. External Finder detach detection while mounted */
            if (strcmp(state_copy, "mounted") == 0 && !ej_busy && !vdet) {
                struct statfs sfs;
                bool mnt_ok = (mnt_copy[0] != '\0' &&
                               statfs(mnt_copy, &sfs) == 0 &&
                               strcmp(sfs.f_mntonname, mnt_copy) == 0);
                bool dev_ok = (vdev_copy[0] != '\0' && access(vdev_copy, F_OK) == 0);

                if (mnt_ok && dev_ok) {
                    detach_strikes = 0;
                } else {
                    bool detached_now = false;
                    if (info_ver && tok_copy[0]) {
                        int st = query_hdiutil_image_state(tok_copy, as_root, uid, gid,
                                                           NULL, 0, NULL, 0);
                        detached_now = (st == HDI_IMAGE_DETACHED);
                    } else {
                        detached_now = (!mnt_ok && !dev_ok);
                    }

                    if (detached_now) {
                        detach_strikes++;
                        log_msg("INFO", "Detected possible external detach (strike=%d/2)", detach_strikes);
                        if (detach_strikes >= 2) {
                            detach_strikes = 0;
                            bool spawn_auto = false;
                            pthread_mutex_lock(&ctx.mu);
                            if (strcmp(ctx.state, "mounted") == 0 &&
                                !ctx.eject_in_progress && !ctx.virtual_detached) {
                                ctx.externally_ejected = true;
                                ctx.active_workers++;
                                spawn_auto = true;
                            }
                            pthread_mutex_unlock(&ctx.mu);
                            if (spawn_auto) {
                                log_msg("INFO", "External Finder eject confirmed; starting auto safe-eject");
                                pthread_t ath;
                                pthread_attr_t aattr;
                                pthread_attr_init(&aattr);
                                pthread_attr_setdetachstate(&aattr, PTHREAD_CREATE_DETACHED);
                                if (pthread_create(&ath, &aattr, auto_eject_worker_main, &ctx) != 0) {
                                    mark_worker_done(&ctx);
                                }
                                pthread_attr_destroy(&aattr);
                            }
                        }
                    } else {
                        detach_strikes = 0;
                    }
                }
            } else {
                detach_strikes = 0;
            }
        }

        struct pollfd pfd;
        pfd.fd = sfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 150);
        if (prc <= 0) continue;

        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }

        char cmd[512] = {0};
        ssize_t n = read(cfd, cmd, sizeof(cmd) - 1);
        if (n > 0) {
            cmd[n] = '\0';
            /* Trim trailing CR/LF/whitespace */
            while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r' ||
                             cmd[n - 1] == ' ' || cmd[n - 1] == '\t')) {
                cmd[--n] = '\0';
            }

            if (strncmp(cmd, "eject", 5) == 0 && (cmd[5] == '\0' || cmd[5] == ' ' || cmd[5] == '\t')) {
                eject_req_t *er = (eject_req_t *)calloc(1, sizeof(*er));
                if (er) {
                    er->ctx = &ctx;
                    er->client_fd = cfd;
                    char *saveptr = NULL;
                    char *tok = strtok_r(cmd + 5, " \t", &saveptr);
                    while (tok && er->num_candidates < 8) {
                        char norm[256];
                        if (edp_normalize_candidate_disk(tok, norm, sizeof(norm))) {
                            snprintf(er->candidates[er->num_candidates++], 256, "%s", norm);
                        }
                        tok = strtok_r(NULL, " \t", &saveptr);
                    }
                    pthread_mutex_lock(&ctx.mu);
                    ctx.active_workers++;
                    pthread_mutex_unlock(&ctx.mu);
                    pthread_t eth;
                    pthread_attr_t eattr;
                    pthread_attr_init(&eattr);
                    pthread_attr_setdetachstate(&eattr, PTHREAD_CREATE_DETACHED);
                    if (pthread_create(&eth, &eattr, eject_worker_main, er) != 0) {
                        mark_worker_done(&ctx);
                        free(er);
                        close(cfd);
                    }
                    pthread_attr_destroy(&eattr);
                } else {
                    close(cfd);
                }
                continue;
            } else if (strncmp(cmd, "abort", 5) == 0 && (cmd[5] == '\0' || cmd[5] == ' ' || cmd[5] == '\t')) {
                eject_req_t *er = (eject_req_t *)calloc(1, sizeof(*er));
                if (er) {
                    er->ctx = &ctx;
                    er->client_fd = cfd;
                    pthread_mutex_lock(&ctx.mu);
                    ctx.active_workers++;
                    pthread_mutex_unlock(&ctx.mu);
                    pthread_t ath;
                    pthread_attr_t aattr;
                    pthread_attr_init(&aattr);
                    pthread_attr_setdetachstate(&aattr, PTHREAD_CREATE_DETACHED);
                    if (pthread_create(&ath, &aattr, abort_worker_main, er) != 0) {
                        mark_worker_done(&ctx);
                        free(er);
                        close(cfd);
                    }
                    pthread_attr_destroy(&aattr);
                } else {
                    close(cfd);
                }
                continue;
            } else {
                char resp[3072];
                format_status_json(&ctx, resp, sizeof(resp));
                (void)write(cfd, resp, strlen(resp));
                pthread_mutex_lock(&ctx.mu);
                if (strcmp(ctx.state, "ejected") == 0 || strcmp(ctx.state, "aborted") == 0) {
                    ctx.ejected_delivered = true;
                    if (ctx.ejected_delivered_at_ms == 0) {
                        ctx.ejected_delivered_at_ms = monotonic_ms();
                    }
                }
                pthread_mutex_unlock(&ctx.mu);
            }
        }
        close(cfd);
    }

    /* Post-loop cleanup: wait for any in-flight eject/abort workers before deciding final action */
    pthread_mutex_lock(&ctx.mu);
    while (ctx.eject_in_progress || ctx.active_workers > 0) {
        pthread_cond_wait(&ctx.eject_cond, &ctx.mu);
    }
    bool needs_cleanup = (strcmp(ctx.state, "mounted") == 0 || strcmp(ctx.state, "commit_failed") == 0);
    pthread_mutex_unlock(&ctx.mu);

    if (needs_cleanup) {
        char sig_err[512] = {0};
        if (!perform_safe_eject(&ctx, NULL, 0, true, sig_err)) {
            log_msg("WARN", "Shutdown safe eject failed (%s); forcing abort cleanup", sig_err);
            char ab_err[512] = {0};
            (void)perform_force_abort(&ctx, ab_err);
        }
    }

    close(sfd);
    unlink(sock_path);
    if (cancel_file && cancel_file[0]) unlink(cancel_file);
    pthread_cond_destroy(&ctx.eject_cond);
    pthread_mutex_destroy(&ctx.mu);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <probe|serve> [options]\n", argv[0]);
        return 2;
    }

    const char *subcmd = argv[1];
    const char *disk = NULL;
    const char *vid = NULL;
    const char *pid_str = NULL;
    const char *serial = NULL;
    const char *pwd_file = NULL;
    const char *sock_path = NULL;
    const char *ready_file = NULL;
    const char *cancel_file = NULL;
    const char *log_file = NULL;
    pid_t parent_pid = 0;
    uid_t uid = getuid();
    gid_t gid = getgid();
    bool force_ro = false;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc) disk = argv[++i];
        else if (strcmp(argv[i], "--vid") == 0 && i + 1 < argc) vid = argv[++i];
        else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) pid_str = argv[++i];
        else if (strcmp(argv[i], "--serial") == 0 && i + 1 < argc) serial = argv[++i];
        else if (strcmp(argv[i], "--pwd-file") == 0 && i + 1 < argc) pwd_file = argv[++i];
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_path = argv[++i];
        else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) ready_file = argv[++i];
        else if (strcmp(argv[i], "--cancel-file") == 0 && i + 1 < argc) cancel_file = argv[++i];
        else if (strcmp(argv[i], "--parent-pid") == 0 && i + 1 < argc) parent_pid = (pid_t)strtol(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--log-file") == 0 && i + 1 < argc) log_file = argv[++i];
        else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) uid = (uid_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--gid") == 0 && i + 1 < argc) gid = (gid_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--readonly") == 0) force_ro = true;
    }

    if (log_file && log_file[0]) {
        g_log_fp = fopen(log_file, "a");
        if (g_log_fp) {
            (void)chmod(log_file, 0644);
            if (geteuid() == 0 && uid != 0) {
                (void)chown(log_file, uid, gid);
            }
        }
    }

    int rc = 2;
    if (strcmp(subcmd, "probe") == 0 && disk) {
        rc = cmd_probe(disk, vid, pid_str, serial, pwd_file);
    } else if (strcmp(subcmd, "serve") == 0 && disk && pwd_file && sock_path && ready_file) {
        rc = cmd_serve(disk, vid, pid_str, serial, pwd_file, sock_path, ready_file,
                       cancel_file, parent_pid, uid, gid, force_ro);
    } else {
        fprintf(stderr, "Invalid arguments for %s\n", subcmd);
    }

    if (g_log_fp) fclose(g_log_fp);
    return rc;
}
