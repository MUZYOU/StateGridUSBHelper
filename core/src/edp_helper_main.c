#include "edp_crypto.h"
#include "edp_disk.h"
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
    if (!dst || cap == 0) return;
    size_t o = 0;
    if (src) {
        for (size_t i = 0; src[i] && o + 6 < cap; i++) {
            unsigned char c = (unsigned char)src[i];
            if (c == '"' || c == '\\') {
                dst[o++] = '\\';
                dst[o++] = (char)c;
            } else if (c == '\n') {
                dst[o++] = '\\';
                dst[o++] = 'n';
            } else if (c == '\r') {
                dst[o++] = '\\';
                dst[o++] = 'r';
            } else if (c == '\t') {
                dst[o++] = '\\';
                dst[o++] = 't';
            } else if (c < 0x20) {
                o += (size_t)snprintf(dst + o, cap - o, "\\u%04x", c);
            } else {
                dst[o++] = (char)c;
            }
        }
    }
    dst[o] = '\0';
}

/* ---- Subprocess helpers (with optional privilege drop to caller UID/GID) ---- */

static int run_cmd_capture(char *const argv[],
                           bool drop_priv,
                           uid_t uid,
                           gid_t gid,
                           char *out_buf,
                           size_t out_cap);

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

static int run_cmd_capture(char *const argv[],
                           bool drop_priv,
                           uid_t uid,
                           gid_t gid,
                           char *out_buf,
                           size_t out_cap) {
    if (out_buf && out_cap > 0) out_buf[0] = '\0';

    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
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

    size_t used = 0;
    char tmp[512];
    while (1) {
        ssize_t n = read(pipefd[0], tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (out_buf && used + 1 < out_cap) {
            size_t avail = out_cap - 1 - used;
            size_t take = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(out_buf + used, tmp, take);
            used += take;
            out_buf[used] = '\0';
        }
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static bool hdiutil_attach(const char *url,
                           bool readonly,
                           const char *shadow_path,
                           uid_t uid,
                           gid_t gid,
                           char out_dev[64],
                           char out_mnt[256],
                           char err_buf[256]) {
    out_dev[0] = '\0';
    out_mnt[0] = '\0';

    char *argv[16];
    int n = 0;
    argv[n++] = "/usr/bin/hdiutil";
    argv[n++] = "attach";
    argv[n++] = "-noautoopen";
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
    int rc = run_cmd_capture(argv, true, uid, gid, output, sizeof(output));
    if (rc != 0 && geteuid() == 0 && uid != 0) {
        log_msg("WARN", "hdiutil attach as uid=%u failed (rc=%d): %.160s; retrying as root",
                (unsigned)uid, rc, output);
        rc = run_cmd_capture(argv, false, 0, 0, output, sizeof(output));
    }
    if (rc != 0) {
        snprintf(err_buf, 256, "挂载虚拟卷失败 (hdiutil rc=%d): %.160s", rc, output);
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
            run_cmd_capture(dargv, true, uid, gid, NULL, 0);
        }
        return false;
    }
    return true;
}

static bool hdiutil_detach_with_retry(const char *dev, uid_t uid, gid_t gid, char err_buf[256]) {
    if (!dev || !dev[0]) return true;
    char output[1024];
    for (int attempt = 0; attempt < 4; attempt++) {
        sync();
        char *argv[] = {"/usr/bin/hdiutil", "detach", (char *)dev, NULL};
        int rc = run_cmd_capture(argv, true, uid, gid, output, sizeof(output));
        if (rc != 0 && geteuid() == 0 && uid != 0) {
            rc = run_cmd_capture(argv, false, 0, 0, output, sizeof(output));
        }
        if (rc == 0) return true;
        log_msg("WARN", "hdiutil detach attempt %d failed (rc=%d): %s", attempt + 1, rc, output);
        usleep(500000);
    }
    snprintf(err_buf, 256, "卸载交换区失败，请先关闭正在使用交换区文件的应用后再重试");
    return false;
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
    char out[512];
    char *argv[] = {"/usr/sbin/diskutil", "unmountDisk", whole, NULL};
    int rc = run_cmd_capture(argv, false, 0, 0, out, sizeof(out));
    log_msg("INFO", "diskutil unmountDisk %s -> rc=%d", whole, rc);
}

/* ---- macOS hidden dotfile cleanup before safe eject ---- */

static void remove_tree_recursive(const char *path, int depth) {
    if (!path || depth > 12) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            char child[1024];
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                remove_tree_recursive(child, depth + 1);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

static void clean_macos_dotfiles_dir(const char *dir_path, int depth) {
    if (!dir_path || depth > 16) return;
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
            remove_tree_recursive(child, 0);
            continue;
        }
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_macos_dotfiles_dir(child, depth + 1);
        }
    }
    closedir(d);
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
    edp_session_t sess;
    edp_http_server_t *http;
    char disk_path[256];
    char virtual_dev[64];
    char mount_point[256];
    char shadow_dir[256];
    char shadow_path[300];
    bool effective_readonly;
    char ro_reason[192];
    uid_t caller_uid;
    gid_t caller_gid;

    char state[32]; /* "mounted", "ejecting", "committing", "ejected", "error" */
    char last_error[256];
    uint64_t initial_free_bytes;
    uint64_t peak_written_bytes;
    uint64_t commit_done_bytes;
    uint64_t commit_total_bytes;
    uint64_t committed_bytes;
    bool should_exit;
} daemon_ctx_t;

static void on_commit_progress(uint64_t done, uint64_t total, void *arg) {
    daemon_ctx_t *ctx = (daemon_ctx_t *)arg;
    pthread_mutex_lock(&ctx->mu);
    ctx->commit_done_bytes = done;
    ctx->commit_total_bytes = total;
    pthread_mutex_unlock(&ctx->mu);
}

static void format_status_json(daemon_ctx_t *ctx, char *out, size_t cap) {
    pthread_mutex_lock(&ctx->mu);
    uint64_t total_bytes = ctx->sess.share.partition_size;
    uint64_t free_bytes = 0;
    uint64_t written_bytes = ctx->committed_bytes;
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
            if (edp_shadow_get_stats(ctx->shadow_path, &st) && st.dirty_bytes > written_bytes) {
                written_bytes = st.dirty_bytes;
            }
        }
        if (written_bytes > ctx->peak_written_bytes) {
            ctx->peak_written_bytes = written_bytes;
        } else {
            written_bytes = ctx->peak_written_bytes;
        }
    }

    char esc_mnt[512], esc_dev[128], esc_err[512], esc_ro[384], esc_disk[512];
    json_escape(ctx->mount_point, esc_mnt, sizeof(esc_mnt));
    json_escape(ctx->virtual_dev, esc_dev, sizeof(esc_dev));
    json_escape(ctx->last_error, esc_err, sizeof(esc_err));
    json_escape(ctx->ro_reason, esc_ro, sizeof(esc_ro));
    json_escape(ctx->disk_path, esc_disk, sizeof(esc_disk));

    snprintf(out, cap,
             "{\"ok\":%s,\"state\":\"%s\",\"disk\":\"%s\",\"virtual_dev\":\"%s\","
             "\"mount_point\":\"%s\",\"fs_type\":\"%s\",\"encrypt_mode\":\"%s\","
             "\"format_version\":\"0x%04x\",\"read_only\":%s,\"ro_reason\":\"%s\","
             "\"total_bytes\":%llu,\"free_bytes\":%llu,\"written_bytes\":%llu,"
             "\"read_bytes\":%llu,\"commit_done_bytes\":%llu,\"commit_total_bytes\":%llu,"
             "\"committed_bytes\":%llu,\"error\":\"%s\"}\n",
             (strcmp(ctx->state, "error") == 0) ? "false" : "true",
             ctx->state,
             esc_disk,
             esc_dev,
             esc_mnt,
             edp_fs_type_name(ctx->sess.fs_type),
             edp_encrypt_mode_name(ctx->sess.share.encrypt_mode),
             ctx->sess.meta.format_version,
             ctx->effective_readonly ? "true" : "false",
             esc_ro,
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

static bool perform_safe_eject(daemon_ctx_t *ctx, char err_buf[256]) {
    pthread_mutex_lock(&ctx->mu);
    if (strcmp(ctx->state, "ejected") == 0) {
        pthread_mutex_unlock(&ctx->mu);
        return true;
    }
    snprintf(ctx->state, sizeof(ctx->state), "ejecting");
    ctx->last_error[0] = '\0';
    pthread_mutex_unlock(&ctx->mu);

    log_msg("INFO", "Safe eject requested (ro=%d, mnt=%s, vdev=%s)",
            ctx->effective_readonly ? 1 : 0, ctx->mount_point, ctx->virtual_dev);

    /* 1. Clean macOS hidden dotfiles if writable */
    if (!ctx->effective_readonly && ctx->mount_point[0]) {
        log_msg("INFO", "Cleaning macOS dotfiles from %s", ctx->mount_point);
        clean_macos_dotfiles_dir(ctx->mount_point, 0);
        sync();
    }

    /* 2. Detach virtual hdiutil disk so macOS flushes everything into .shadow */
    if (!hdiutil_detach_with_retry(ctx->virtual_dev, ctx->caller_uid, ctx->caller_gid, err_buf)) {
        pthread_mutex_lock(&ctx->mu);
        snprintf(ctx->state, sizeof(ctx->state), "mounted");
        snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
        pthread_mutex_unlock(&ctx->mu);
        return false;
    }

    /* 3. Stop HTTP server now that hdiutil is detached */
    if (ctx->http) {
        edp_http_server_stop(ctx->http);
        ctx->http = NULL;
    }

    /* 4. Commit encrypted dirty sectors back to physical USB if writable */
    uint64_t committed = 0;
    if (!ctx->effective_readonly && ctx->shadow_path[0]) {
        edp_shadow_stats_t st;
        bool has_stats = edp_shadow_get_stats(ctx->shadow_path, &st);
        log_msg("INFO", "Shadow stats after detach: ok=%d dirty_sectors=%llu dirty_bytes=%llu",
                has_stats ? 1 : 0,
                (unsigned long long)st.dirty_sectors,
                (unsigned long long)st.dirty_bytes);

        if (has_stats && st.dirty_sectors > 0) {
            pthread_mutex_lock(&ctx->mu);
            snprintf(ctx->state, sizeof(ctx->state), "committing");
            ctx->commit_done_bytes = 0;
            ctx->commit_total_bytes = st.dirty_bytes;
            pthread_mutex_unlock(&ctx->mu);

            /* Close RO fd and unmount sibling partitions (e.g. 启动区) to avoid EBUSY */
            if (ctx->sess.fd >= 0) {
                close(ctx->sess.fd);
                ctx->sess.fd = -1;
            }
            unmount_physical_siblings(ctx->disk_path);

            int rw_fd = open(ctx->disk_path, O_RDWR);
            if (rw_fd < 0) {
                snprintf(err_buf, 256, "以写入模式打开物理设备失败 (%s): %s",
                         ctx->disk_path, strerror(errno));
                log_msg("ERROR", "%s", err_buf);
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->state, sizeof(ctx->state), "error");
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
                pthread_mutex_unlock(&ctx->mu);
                return false;
            }

            bool ok = edp_shadow_commit_to_disk(ctx->shadow_path, rw_fd, &ctx->sess,
                                                on_commit_progress, ctx,
                                                &committed, err_buf, 256);
            close(rw_fd);
            if (!ok) {
                log_msg("ERROR", "Shadow commit failed: %s", err_buf);
                pthread_mutex_lock(&ctx->mu);
                snprintf(ctx->state, sizeof(ctx->state), "error");
                snprintf(ctx->last_error, sizeof(ctx->last_error), "%s", err_buf);
                pthread_mutex_unlock(&ctx->mu);
                return false;
            }
            log_msg("INFO", "Committed %llu encrypted bytes back to %s",
                    (unsigned long long)committed, ctx->disk_path);
        }
    }

    /* Always securely delete shadow file & temp dir if they were created */
    if (ctx->shadow_path[0]) {
        edp_shadow_secure_delete(ctx->shadow_path);
    }
    if (ctx->shadow_dir[0]) {
        rmdir(ctx->shadow_dir);
    }

    if (ctx->sess.fd >= 0) {
        close(ctx->sess.fd);
        ctx->sess.fd = -1;
    }
    edp_session_wipe(&ctx->sess);

    pthread_mutex_lock(&ctx->mu);
    ctx->committed_bytes = committed;
    snprintf(ctx->state, sizeof(ctx->state), "ejected");
    ctx->should_exit = true;
    pthread_mutex_unlock(&ctx->mu);
    log_msg("INFO", "Safe eject completed cleanly");
    return true;
}

typedef struct {
    daemon_ctx_t *ctx;
    int client_fd;
} eject_req_t;

static void *eject_worker_main(void *arg) {
    eject_req_t *er = (eject_req_t *)arg;
    char ej_err[256] = {0};
    bool ok = perform_safe_eject(er->ctx, ej_err);
    char resp[2048];
    if (ok) {
        format_status_json(er->ctx, resp, sizeof(resp));
    } else {
        char esc[512];
        json_escape(ej_err, esc, sizeof(esc));
        snprintf(resp, sizeof(resp), "{\"ok\":false,\"state\":\"mounted\",\"error\":\"%s\"}\n", esc);
    }
    (void)write(er->client_fd, resp, strlen(resp));
    close(er->client_fd);
    free(er);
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
        char esc[512];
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
            char esc[512];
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
                     uid_t uid, gid_t gid, bool force_ro) {
    char err[256] = {0};
    char ready_json[2048];

    log_msg("INFO", "serve start: disk=%s vid=%s pid=%s has_serial=%d uid=%u euid=%u ro=%d",
            disk ? disk : "", vid ? vid : "", pid_str ? pid_str : "",
            (serial && serial[0]) ? 1 : 0, (unsigned)uid, (unsigned)geteuid(), force_ro ? 1 : 0);

    char pwd[128];
    if (!read_and_burn_pwd_file(pwd_file, pwd, sizeof(pwd))) {
        log_msg("ERROR", "failed to read pwd_file");
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"读取交换区密码失败\"}\n");
        write_file_owned(ready_file, ready_json, uid, gid);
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
        log_msg("ERROR", "edp_probe_disk failed: %s", err);
        char esc[512];
        json_escape(err, esc, sizeof(esc));
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
        write_file_owned(ready_file, ready_json, uid, gid);
        return 1;
    }

    daemon_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    snprintf(ctx.disk_path, sizeof(ctx.disk_path), "%s", disk);
    ctx.caller_uid = uid;
    ctx.caller_gid = gid;

    if (!edp_unlock_exchange(fd, &meta, pwd, &ctx.sess, err, sizeof(err))) {
        edp_secure_zero(pwd, sizeof(pwd));
        close(fd);
        log_msg("ERROR", "edp_unlock_exchange failed: %s", err);
        char esc[512];
        json_escape(err, esc, sizeof(esc));
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
        write_file_owned(ready_file, ready_json, uid, gid);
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
            char esc[512];
            json_escape(err, esc, sizeof(esc));
            snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
            write_file_owned(ready_file, ready_json, uid, gid);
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
        char esc[512];
        json_escape(err, esc, sizeof(esc));
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
        write_file_owned(ready_file, ready_json, uid, gid);
        return 1;
    }

    char url[256];
    edp_http_server_get_url(ctx.http, url, sizeof(url));

    if (!hdiutil_attach(url, ctx.effective_readonly,
                        ctx.effective_readonly ? NULL : ctx.shadow_path,
                        uid, gid, ctx.virtual_dev, ctx.mount_point, err)) {
        edp_http_server_stop(ctx.http);
        edp_session_wipe(&ctx.sess);
        close(fd);
        if (ctx.shadow_path[0]) edp_shadow_secure_delete(ctx.shadow_path);
        if (ctx.shadow_dir[0]) rmdir(ctx.shadow_dir);
        char esc[512];
        json_escape(err, esc, sizeof(esc));
        snprintf(ready_json, sizeof(ready_json), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
        write_file_owned(ready_file, ready_json, uid, gid);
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
        hdiutil_detach_with_retry(ctx.virtual_dev, uid, gid, err);
        edp_http_server_stop(ctx.http);
        edp_session_wipe(&ctx.sess);
        close(fd);
        return 1;
    }
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    if (bind(sfd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(sfd, 8) != 0) {
        close(sfd);
        hdiutil_detach_with_retry(ctx.virtual_dev, uid, gid, err);
        edp_http_server_stop(ctx.http);
        edp_session_wipe(&ctx.sess);
        close(fd);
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

    /* Control socket event loop using poll() so exit/signals are responsive */
    while (!g_term_requested) {
        pthread_mutex_lock(&ctx.mu);
        bool done = ctx.should_exit;
        pthread_mutex_unlock(&ctx.mu);
        if (done) break;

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

        char cmd[128] = {0};
        ssize_t n = read(cfd, cmd, sizeof(cmd) - 1);
        if (n > 0) {
            cmd[n] = '\0';
            if (strstr(cmd, "eject") != NULL) {
                eject_req_t *er = (eject_req_t *)malloc(sizeof(*er));
                if (er) {
                    er->ctx = &ctx;
                    er->client_fd = cfd;
                    pthread_t eth;
                    pthread_attr_t eattr;
                    pthread_attr_init(&eattr);
                    pthread_attr_setdetachstate(&eattr, PTHREAD_CREATE_DETACHED);
                    if (pthread_create(&eth, &eattr, eject_worker_main, er) != 0) {
                        free(er);
                        close(cfd);
                    }
                    pthread_attr_destroy(&eattr);
                } else {
                    close(cfd);
                }
                continue;
            } else {
                char resp[2048];
                format_status_json(&ctx, resp, sizeof(resp));
                (void)write(cfd, resp, strlen(resp));
            }
        }
        close(cfd);
    }

    /* If terminated by signal while still mounted, attempt clean safe eject */
    pthread_mutex_lock(&ctx.mu);
    bool still_mounted = (strcmp(ctx.state, "mounted") == 0);
    pthread_mutex_unlock(&ctx.mu);
    if (still_mounted) {
        char sig_err[256] = {0};
        perform_safe_eject(&ctx, sig_err);
    }

    close(sfd);
    unlink(sock_path);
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
    const char *log_file = NULL;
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
        rc = cmd_serve(disk, vid, pid_str, serial, pwd_file, sock_path, ready_file, uid, gid, force_ro);
    } else {
        fprintf(stderr, "Invalid arguments for %s\n", subcmd);
    }

    if (g_log_fp) fclose(g_log_fp);
    return rc;
}
