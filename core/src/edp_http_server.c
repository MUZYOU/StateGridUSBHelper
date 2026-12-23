#include "edp_http_server.h"
#include "edp_crypto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

struct edp_http_server {
    const edp_session_t *sess;
    int listen_fd;
    uint16_t port;
    char token[65];
    char expected_path[96];
    _Atomic bool stop_flag;
    _Atomic uint64_t bytes_read;
    _Atomic int active_workers;
    pthread_t accept_thread;
    bool thread_started;
};

typedef struct {
    edp_http_server_t *srv;
    int client_fd;
} worker_arg_t;

static void gen_token_hex(char out[65]) {
    uint8_t rnd[32];
    arc4random_buf(rnd, sizeof(rnd));
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[i * 2]     = hex[rnd[i] >> 4];
        out[i * 2 + 1] = hex[rnd[i] & 0x0Fu];
    }
    out[64] = '\0';
}

static bool send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += (size_t)n;
    }
    return true;
}

/* Read until "\r\n\r\n" into header buffer; returns header length or 0 on EOF/error. */
static size_t recv_http_headers(int fd, char *buf, size_t cap) {
    size_t used = 0;
    while (used + 1 < cap) {
        ssize_t n = recv(fd, buf + used, cap - 1 - used, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (n == 0) return 0;
        used += (size_t)n;
        buf[used] = '\0';
        char *end = strstr(buf, "\r\n\r\n");
        if (end) {
            return (size_t)((end + 4) - buf);
        }
    }
    return 0;
}

static bool send_error(int fd, int code, const char *reason, bool keep_alive) {
    char resp[256];
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Length: 0\r\n"
                     "Connection: %s\r\n\r\n",
                     code, reason, keep_alive ? "keep-alive" : "close");
    return n > 0 && send_all(fd, resp, (size_t)n);
}

static void *worker_main(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    edp_http_server_t *srv = wa->srv;
    int fd = wa->client_fd;
    free(wa);

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    struct timeval tv;
    tv.tv_sec = 30;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    const size_t chunk_cap = 262144; /* 256 KB streaming chunk */
    uint8_t *chunk = (uint8_t *)malloc(chunk_cap);
    char req[4096];

    if (chunk) {
        uint64_t total_size = srv->sess->share.partition_size;

        while (!atomic_load(&srv->stop_flag)) {
            size_t hlen = recv_http_headers(fd, req, sizeof(req));
            if (hlen == 0) break;

            /* Parse request line: METHOD PATH HTTP/1.x */
            char method[16] = {0};
            char path[256] = {0};
            char proto[16] = {0};
            if (sscanf(req, "%15s %255s %15s", method, path, proto) != 3) {
                send_error(fd, 400, "Bad Request", false);
                break;
            }

            bool keep_alive = (strcmp(proto, "HTTP/1.1") == 0);
            bool has_range = false;
            uint64_t range_start = 0;
            uint64_t range_end = (total_size > 0) ? (total_size - 1u) : 0;

            /* Parse headers line by line */
            char *line = strstr(req, "\r\n");
            while (line) {
                line += 2;
                if (line[0] == '\r' && line[1] == '\n') break;
                char *next = strstr(line, "\r\n");
                if (!next) break;

                if (strncasecmp(line, "Connection:", 11) == 0) {
                    const char *v = line + 11;
                    while (*v == ' ' || *v == '\t') v++;
                    if (strncasecmp(v, "close", 5) == 0) keep_alive = false;
                    else if (strncasecmp(v, "keep-alive", 10) == 0) keep_alive = true;
                } else if (strncasecmp(line, "Range:", 6) == 0) {
                    const char *v = line + 6;
                    while (*v == ' ' || *v == '\t') v++;
                    if (strncasecmp(v, "bytes=", 6) == 0) {
                        const char *p = v + 6;
                        char *dash = strchr(p, '-');
                        if (dash && dash < next) {
                            has_range = true;
                            if (dash == p) {
                                /* Suffix range: bytes=-N */
                                unsigned long long suffix = strtoull(dash + 1, NULL, 10);
                                if (suffix >= total_size) range_start = 0;
                                else range_start = total_size - suffix;
                                range_end = (total_size > 0) ? (total_size - 1u) : 0;
                            } else {
                                range_start = strtoull(p, NULL, 10);
                                if (dash + 1 < next && dash[1] >= '0' && dash[1] <= '9') {
                                    range_end = strtoull(dash + 1, NULL, 10);
                                } else {
                                    range_end = (total_size > 0) ? (total_size - 1u) : 0;
                                }
                            }
                        }
                    }
                }
                line = next;
            }

            /* Strict path token check */
            if (strcmp(path, srv->expected_path) != 0) {
                send_error(fd, 403, "Forbidden", false);
                break;
            }

            bool is_head = (strcmp(method, "HEAD") == 0);
            bool is_get  = (strcmp(method, "GET") == 0);
            if (!is_head && !is_get) {
                send_error(fd, 405, "Method Not Allowed", keep_alive);
                if (!keep_alive) break;
                continue;
            }

            if (has_range) {
                if (total_size == 0 || range_start >= total_size) {
                    char r416[256];
                    int n = snprintf(r416, sizeof(r416),
                                     "HTTP/1.1 416 Range Not Satisfiable\r\n"
                                     "Content-Range: bytes */%llu\r\n"
                                     "Content-Length: 0\r\n"
                                     "Connection: %s\r\n\r\n",
                                     (unsigned long long)total_size,
                                     keep_alive ? "keep-alive" : "close");
                    if (!send_all(fd, r416, (size_t)n) || !keep_alive) break;
                    continue;
                }
                if (range_end >= total_size) range_end = total_size - 1u;
                if (range_end < range_start) {
                    send_error(fd, 416, "Range Not Satisfiable", keep_alive);
                    if (!keep_alive) break;
                    continue;
                }
            }

            uint64_t resp_len = has_range ? (range_end - range_start + 1u) : total_size;
            char hdr[512];
            int hsz = 0;
            if (has_range) {
                hsz = snprintf(hdr, sizeof(hdr),
                               "HTTP/1.1 206 Partial Content\r\n"
                               "Content-Type: application/octet-stream\r\n"
                               "Accept-Ranges: bytes\r\n"
                               "Content-Range: bytes %llu-%llu/%llu\r\n"
                               "Content-Length: %llu\r\n"
                               "Connection: %s\r\n\r\n",
                               (unsigned long long)range_start,
                               (unsigned long long)range_end,
                               (unsigned long long)total_size,
                               (unsigned long long)resp_len,
                               keep_alive ? "keep-alive" : "close");
            } else {
                hsz = snprintf(hdr, sizeof(hdr),
                               "HTTP/1.1 200 OK\r\n"
                               "Content-Type: application/octet-stream\r\n"
                               "Accept-Ranges: bytes\r\n"
                               "Content-Length: %llu\r\n"
                               "Connection: %s\r\n\r\n",
                               (unsigned long long)resp_len,
                               keep_alive ? "keep-alive" : "close");
            }
            if (hsz <= 0 || !send_all(fd, hdr, (size_t)hsz)) break;

            if (is_get && resp_len > 0) {
                uint64_t cur = has_range ? range_start : 0;
                uint64_t rem = resp_len;
                bool io_ok = true;
                while (rem > 0 && !atomic_load(&srv->stop_flag)) {
                    size_t take = (rem > chunk_cap) ? chunk_cap : (size_t)rem;
                    if (!edp_session_pread_decrypted(srv->sess, cur, chunk, take)) {
                        io_ok = false;
                        break;
                    }
                    if (!send_all(fd, chunk, take)) {
                        io_ok = false;
                        break;
                    }
                    atomic_fetch_add(&srv->bytes_read, (uint64_t)take);
                    cur += take;
                    rem -= take;
                }
                if (!io_ok) break;
            }

            if (!keep_alive) break;
        }

        edp_secure_zero(chunk, chunk_cap);
        free(chunk);
    }

    close(fd);
    atomic_fetch_sub(&srv->active_workers, 1);
    return NULL;
}

static void *accept_loop(void *arg) {
    edp_http_server_t *srv = (edp_http_server_t *)arg;
    while (!atomic_load(&srv->stop_flag)) {
        struct sockaddr_in caddr;
        socklen_t clen = sizeof(caddr);
        int cfd = accept(srv->listen_fd, (struct sockaddr *)&caddr, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (atomic_load(&srv->stop_flag)) break;
            usleep(10000);
            continue;
        }

        /* Double-check loopback peer */
        if (caddr.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
            close(cfd);
            continue;
        }

        worker_arg_t *wa = (worker_arg_t *)malloc(sizeof(*wa));
        if (!wa) {
            close(cfd);
            continue;
        }
        wa->srv = srv;
        wa->client_fd = cfd;

        atomic_fetch_add(&srv->active_workers, 1);
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, worker_main, wa) != 0) {
            atomic_fetch_sub(&srv->active_workers, 1);
            free(wa);
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

edp_http_server_t *edp_http_server_start(const edp_session_t *sess,
                                         char *err_buf,
                                         size_t err_cap) {
    if (!sess) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "Invalid session");
        return NULL;
    }

    signal(SIGPIPE, SIG_IGN);

    edp_http_server_t *srv = (edp_http_server_t *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    srv->sess = sess;
    srv->listen_fd = -1;
    gen_token_hex(srv->token);
    snprintf(srv->expected_path, sizeof(srv->expected_path), "/%s/exchange.img", srv->token);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "socket() failed: %s", strerror(errno));
        free(srv);
        return NULL;
    }

    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; /* ephemeral */

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "bind() failed: %s", strerror(errno));
        close(lfd);
        free(srv);
        return NULL;
    }

    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "getsockname() failed");
        close(lfd);
        free(srv);
        return NULL;
    }
    srv->port = ntohs(addr.sin_port);

    if (listen(lfd, 32) != 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "listen() failed: %s", strerror(errno));
        close(lfd);
        free(srv);
        return NULL;
    }
    srv->listen_fd = lfd;

    if (pthread_create(&srv->accept_thread, NULL, accept_loop, srv) != 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "pthread_create() failed");
        close(lfd);
        free(srv);
        return NULL;
    }
    srv->thread_started = true;
    return srv;
}

bool edp_http_server_get_url(const edp_http_server_t *srv, char *out_url, size_t cap) {
    if (!srv || !out_url || cap == 0) return false;
    int n = snprintf(out_url, cap, "http://127.0.0.1:%u%s",
                     (unsigned)srv->port, srv->expected_path);
    return n > 0 && (size_t)n < cap;
}

uint64_t edp_http_server_bytes_read(const edp_http_server_t *srv) {
    return srv ? atomic_load(&srv->bytes_read) : 0;
}

void edp_http_server_stop(edp_http_server_t *srv) {
    if (!srv) return;
    atomic_store(&srv->stop_flag, true);
    if (srv->listen_fd >= 0) {
        shutdown(srv->listen_fd, SHUT_RDWR);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    if (srv->thread_started) {
        pthread_join(srv->accept_thread, NULL);
        srv->thread_started = false;
    }
    /* Wait briefly for active workers to finish */
    for (int i = 0; i < 50 && atomic_load(&srv->active_workers) > 0; i++) {
        usleep(20000);
    }
    edp_secure_zero(srv->token, sizeof(srv->token));
    free(srv);
}
