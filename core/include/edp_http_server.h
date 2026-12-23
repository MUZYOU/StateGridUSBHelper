#ifndef EDP_HTTP_SERVER_H
#define EDP_HTTP_SERVER_H

#include "edp_disk.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct edp_http_server edp_http_server_t;

/*
 * Start a multi-threaded, HTTP/1.1 keep-alive Range server bound strictly to
 * 127.0.0.1 on an ephemeral port, serving decrypted bytes of `sess` at a
 * cryptographically random URL path `/<64hex>/exchange.img`.
 */
edp_http_server_t *edp_http_server_start(const edp_session_t *sess,
                                         char *err_buf,
                                         size_t err_cap);

/* Get full localhost URL suitable for `hdiutil attach`. */
bool edp_http_server_get_url(const edp_http_server_t *srv, char *out_url, size_t cap);

/* Get total bytes served over HTTP (diagnostic metric). */
uint64_t edp_http_server_bytes_read(const edp_http_server_t *srv);

/* Stop server and release resources. */
void edp_http_server_stop(edp_http_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif /* EDP_HTTP_SERVER_H */
