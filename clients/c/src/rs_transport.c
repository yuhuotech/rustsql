#define _POSIX_C_SOURCE 200809L

#include "rustsql_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * DSN parsing
 * ========================================================================= */
static int rs_validate_port(const char *s, size_t len) {
    if (len == 0 || len > 5u) return 0;
    unsigned long val = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return 0;
        val = val * 10u + (unsigned long)(s[i] - '0');
    }
    return (val >= 1u && val <= 65535u);
}

static int rs_parse_dsn_query(const char *qmark, const char *dsn_end, rs_dsn *d,
                              char *errbuf, size_t errbuf_len) {
    int tls_explicit = 0;
    const char *qp = qmark + 1;
    while (qp < dsn_end) {
        const char *amp = memchr(qp, '&', (size_t)(dsn_end - qp));
        size_t pair_len = amp ? (size_t)(amp - qp) : (size_t)(dsn_end - qp);
        const char *eq = memchr(qp, '=', pair_len);
        if (eq) {
            char k[64], v[512];
            if (!rs_url_decode(qp, (size_t)(eq - qp), k, sizeof(k)) ||
                !rs_url_decode(eq + 1, pair_len - (size_t)(eq - qp) - 1, v, sizeof(v))) {
                rs_write_errbuf(errbuf, errbuf_len, "invalid percent-encoding in DSN query parameter");
                return 0;
            }
            if (strcmp(k, "timeout_ms") == 0) {
                char *endp = NULL;
                errno = 0;
                long ms = strtol(v, &endp, 10);
                if (errno != 0 || !endp || *endp != '\0' || ms <= 0 || ms > INT_MAX) {
                    rs_write_errbuf(errbuf, errbuf_len, "invalid timeout_ms in RustSQL DSN");
                    return 0;
                }
                d->timeout_ms = (int)ms;
            } else if (strcmp(k, "engine") == 0) {
                if (v[0] == '\0' || strcasecmp(v, "auto") == 0) d->engine_hint = RUSTSQL_HINT_AUTO;
                else if (strcasecmp(v, "olap") == 0) d->engine_hint = RUSTSQL_HINT_OLAP;
                else if (strcasecmp(v, "sqlite") == 0) d->engine_hint = RUSTSQL_HINT_SQLITE;
                else {
                    rs_write_errbuf(errbuf, errbuf_len, "invalid engine hint in RustSQL DSN");
                    return 0;
                }
            } else if (strcmp(k, "tls") == 0) {
                tls_explicit = 1;
                if (v[0] == '\0' || strcasecmp(v, "off") == 0 || strcasecmp(v, "false") == 0 || strcmp(v, "0") == 0) {
                    d->tls_mode = 0;
                } else if (strcasecmp(v, "require") == 0 || strcasecmp(v, "on") == 0 ||
                           strcasecmp(v, "true") == 0 || strcmp(v, "1") == 0) {
                    d->tls_mode = 1;
                } else if (strcasecmp(v, "prefer") == 0) {
                    d->tls_mode = 3;
                } else if (strcasecmp(v, "insecure") == 0) {
                    d->tls_mode = 2;
                } else {
                    rs_write_errbuf(errbuf, errbuf_len, "invalid tls mode in RustSQL DSN");
                    return 0;
                }
            } else if (strcmp(k, "ca_pem") == 0) {
                if (v[0] == '\0' || strlen(v) >= sizeof(d->ca_pem)) {
                    rs_write_errbuf(errbuf, errbuf_len, "invalid ca_pem path in RustSQL DSN");
                    return 0;
                }
                snprintf(d->ca_pem, sizeof(d->ca_pem), "%s", v);
                if (!tls_explicit) d->tls_mode = 1;
            }
        }
        if (!amp) break;
        qp = amp + 1;
    }
    return 1;
}

static int rs_parse_single_endpoint(const char *start, const char *end, rs_dsn_endpoint *ep,
                                    char *errbuf, size_t errbuf_len) {
    while (start < end && (*start == ' ' || *start == '\t')) start++;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
    if (start >= end) {
        rs_write_errbuf(errbuf, errbuf_len, "missing host in RustSQL DSN");
        return 0;
    }
    snprintf(ep->port, sizeof(ep->port), "6330");
    if (*start == '[') {
        const char *rbr = memchr(start + 1, ']', (size_t)(end - start - 1));
        if (!rbr) {
            rs_write_errbuf(errbuf, errbuf_len, "unterminated IPv6 host in RustSQL DSN");
            return 0;
        }
        size_t hlen = (size_t)(rbr - (start + 1));
        if (hlen == 0 || hlen >= sizeof(ep->host)) {
            rs_write_errbuf(errbuf, errbuf_len, "invalid IPv6 host length in RustSQL DSN");
            return 0;
        }
        memcpy(ep->host, start + 1, hlen);
        ep->host[hlen] = '\0';
        const char *after = rbr + 1;
        if (after < end) {
            if (*after != ':') {
                rs_write_errbuf(errbuf, errbuf_len, "unexpected characters after IPv6 host in RustSQL DSN");
                return 0;
            }
            size_t plen = (size_t)(end - (after + 1));
            if (!rs_validate_port(after + 1, plen) || plen >= sizeof(ep->port)) {
                rs_write_errbuf(errbuf, errbuf_len, "invalid port in RustSQL DSN (must be 1..65535)");
                return 0;
            }
            memcpy(ep->port, after + 1, plen);
            ep->port[plen] = '\0';
        }
    } else {
        const char *colon = memchr(start, ':', (size_t)(end - start));
        size_t hlen = colon ? (size_t)(colon - start) : (size_t)(end - start);
        if (hlen == 0 || hlen >= sizeof(ep->host)) {
            rs_write_errbuf(errbuf, errbuf_len, "invalid host in RustSQL DSN");
            return 0;
        }
        memcpy(ep->host, start, hlen);
        ep->host[hlen] = '\0';
        if (colon) {
            size_t plen = (size_t)(end - colon - 1);
            if (!rs_validate_port(colon + 1, plen) || plen >= sizeof(ep->port)) {
                rs_write_errbuf(errbuf, errbuf_len, "invalid port in RustSQL DSN (must be 1..65535)");
                return 0;
            }
            memcpy(ep->port, colon + 1, plen);
            ep->port[plen] = '\0';
        }
    }
    return 1;
}

static int rs_parse_dsn(const char *raw, rs_dsn *d, char *errbuf, size_t errbuf_len) {
    memset(d, 0, sizeof(*d));
    snprintf(d->port, sizeof(d->port), "6330");
    snprintf(d->user, sizeof(d->user), "root");
    snprintf(d->db, sizeof(d->db), "default");
    d->timeout_ms = 10000;

    if (!raw || strncasecmp(raw, "rustsql://", 10) != 0) {
        rs_write_errbuf(errbuf, errbuf_len, "invalid RustSQL DSN: expected rustsql:// scheme");
        return 0;
    }
    const char *p = raw + 10;
    const char *hash = strchr(p, '#');
    const char *dsn_end = hash ? hash : p + strlen(p);
    const char *qmark = memchr(p, '?', (size_t)(dsn_end - p));
    const char *authority_end = qmark ? qmark : dsn_end;
    const char *slash = memchr(p, '/', (size_t)(authority_end - p));
    const char *hostport_end = slash ? slash : authority_end;

    /* Optional user:pass@ — find LAST '@' so passwords containing '@' work */
    const char *at = NULL;
    for (const char *cur = hostport_end; cur > p; --cur) {
        if (cur[-1] == '@') {
            at = cur - 1;
            break;
        }
    }
    const char *host_start = p;
    if (at) {
        const char *colon = memchr(p, ':', (size_t)(at - p));
        if (colon) {
            if (colon > p && !rs_url_decode(p, (size_t)(colon - p), d->user, sizeof(d->user))) {
                rs_write_errbuf(errbuf, errbuf_len, "invalid percent-encoding in DSN username");
                return 0;
            }
            if (!rs_url_decode(colon + 1, (size_t)(at - colon - 1), d->pass, sizeof(d->pass))) {
                rs_write_errbuf(errbuf, errbuf_len, "invalid percent-encoding in DSN password");
                return 0;
            }
        } else if (at > p && !rs_url_decode(p, (size_t)(at - p), d->user, sizeof(d->user))) {
            rs_write_errbuf(errbuf, errbuf_len, "invalid percent-encoding in DSN username");
            return 0;
        }
        host_start = at + 1;
    }

    if (host_start >= hostport_end) {
        rs_write_errbuf(errbuf, errbuf_len, "missing host in RustSQL DSN");
        return 0;
    }

    const char *ep_cur = host_start;
    while (1) {
        const char *comma = memchr(ep_cur, ',', (size_t)(hostport_end - ep_cur));
        const char *ep_end = comma ? comma : hostport_end;
        if (d->endpoint_count >= RS_MAX_DSN_ENDPOINTS) {
            rs_write_errbuf(errbuf, errbuf_len, "too many endpoints in RustSQL DSN (max 16)");
            return 0;
        }
        if (!rs_parse_single_endpoint(ep_cur, ep_end, &d->endpoints[d->endpoint_count], errbuf, errbuf_len)) {
            return 0;
        }
        d->endpoint_count++;
        if (!comma) break;
        ep_cur = comma + 1;
    }
    snprintf(d->host, sizeof(d->host), "%s", d->endpoints[0].host);
    snprintf(d->port, sizeof(d->port), "%s", d->endpoints[0].port);

    if (slash && slash + 1 < authority_end) {
        const char *db_start = slash + 1;
        const char *next_slash = memchr(db_start, '/', (size_t)(authority_end - db_start));
        size_t dlen = next_slash ? (size_t)(next_slash - db_start) : (size_t)(authority_end - db_start);
        if (dlen > 0 && !rs_url_decode(db_start, dlen, d->db, sizeof(d->db))) {
            rs_write_errbuf(errbuf, errbuf_len, "invalid percent-encoding in DSN database name");
            return 0;
        }
    }

    if (qmark && !rs_parse_dsn_query(qmark, dsn_end, d, errbuf, errbuf_len)) {
        return 0;
    }
    return 1;
}

/* Non-blocking connect() with monotonic poll() timeout (works on both macOS and Linux). */
static int rs_connect_with_timeout(int fd, const struct sockaddr *addr, socklen_t addrlen, int timeout_ms) {
    int orig_flags = fcntl(fd, F_GETFL, 0);
    if (orig_flags < 0) return -1;
    if (fcntl(fd, F_SETFL, orig_flags | O_NONBLOCK) < 0) return -1;

    int rc = connect(fd, addr, addrlen);
    if (rc < 0 && errno == EINPROGRESS) {
        struct timespec start;
        clock_gettime(CLOCK_MONOTONIC, &start);
        for (;;) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t elapsed_ms = (int64_t)(now.tv_sec - start.tv_sec) * 1000 +
                                 (int64_t)(now.tv_nsec - start.tv_nsec) / 1000000;
            int64_t rem = (int64_t)timeout_ms - elapsed_ms;
            if (rem <= 0) {
                errno = ETIMEDOUT;
                rc = -1;
                break;
            }
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, rem > INT_MAX ? INT_MAX : (int)rem);
            if (prc < 0) {
                if (errno == EINTR) continue;
                rc = -1;
                break;
            }
            if (prc == 0) {
                errno = ETIMEDOUT;
                rc = -1;
                break;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0) {
                rc = -1;
            } else if (so_err != 0) {
                errno = so_err;
                rc = -1;
            } else {
                rc = 0;
            }
            break;
        }
    }

    int saved_err = errno;
    if (fcntl(fd, F_SETFL, orig_flags) < 0 && rc == 0) {
        return -1;
    }
    errno = saved_err;
    return rc;
}

static int rs_tcp_connect(const rs_dsn *d, int *out_fd, char *errbuf, size_t errbuf_len) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gai_rc = getaddrinfo(d->host, d->port, &hints, &res);
    if (gai_rc != 0 || !res) {
        if (errbuf && errbuf_len > 0) {
            snprintf(errbuf, errbuf_len, "DNS resolution failed for %s:%s: %s",
                     d->host, d->port, gai_strerror(gai_rc));
        }
        return RUSTSQL_ERROR;
    }

    int fd = -1;
    int last_errno = 0;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        if (rs_connect_with_timeout(fd, ai->ai_addr, ai->ai_addrlen, d->timeout_ms) == 0) {
            struct timeval tv;
            tv.tv_sec = d->timeout_ms / 1000;
            tv.tv_usec = (d->timeout_ms % 1000) * 1000;
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            break;
        }
        last_errno = errno;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (errbuf && errbuf_len > 0) {
            char ebuf[128];
            if (last_errno) rs_strerror_r(last_errno, ebuf, sizeof(ebuf));
            snprintf(errbuf, errbuf_len, "TCP connect to %s:%s failed: %s",
                     d->host, d->port, last_errno ? ebuf : "unreachable");
        }
        return RUSTSQL_ERROR;
    }

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    *out_fd = fd;
    return RUSTSQL_OK;
}

static int rs_tls_handshake(rustsql_conn *c, const rs_dsn *d, const char *effective_ca,
                            int verify_peer, int *out_allow_fallback, int *out_fatal_tls,
                            char *errbuf, size_t errbuf_len) {
    if (out_allow_fallback) *out_allow_fallback = 0;
    if (out_fatal_tls) *out_fatal_tls = 0;
#ifdef RUSTSQL_ENABLE_TLS
    ERR_clear_error();
    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ssl_ctx || SSL_CTX_set_min_proto_version(c->ssl_ctx, TLS1_2_VERSION) != 1) {
        if (out_fatal_tls) *out_fatal_tls = 1;
        if (errbuf && errbuf_len > 0) rs_format_tls_err("TLS context initialization failed", 0, errbuf, errbuf_len);
        return RUSTSQL_ERROR;
    }
    SSL_CTX_set_mode(c->ssl_ctx, SSL_MODE_AUTO_RETRY);
    int do_verify = (verify_peer >= 0) ? verify_peer : (d->tls_mode != 2);
    if (do_verify) {
        SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_PEER, NULL);
        ERR_clear_error();
        if (effective_ca) {
            if (SSL_CTX_load_verify_locations(c->ssl_ctx, effective_ca, NULL) != 1) {
                if (out_fatal_tls) *out_fatal_tls = 1;
                if (errbuf && errbuf_len > 0) rs_format_tls_err("failed loading CA PEM", 0, errbuf, errbuf_len);
                return RUSTSQL_ERROR;
            }
        } else if (SSL_CTX_set_default_verify_paths(c->ssl_ctx) != 1) {
            if (out_fatal_tls) *out_fatal_tls = 1;
            if (errbuf && errbuf_len > 0) rs_format_tls_err("failed loading default system CAs", 0, errbuf, errbuf_len);
            return RUSTSQL_ERROR;
        }
    } else {
        SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_NONE, NULL);
    }

    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl) {
        if (out_fatal_tls) *out_fatal_tls = 1;
        if (errbuf && errbuf_len > 0) rs_format_tls_err("SSL_new failed", 0, errbuf, errbuf_len);
        return RUSTSQL_ERROR;
    }

    struct in_addr ipv4;
    struct in6_addr ipv6;
    int is_ip = (inet_pton(AF_INET, d->host, &ipv4) == 1) || (inet_pton(AF_INET6, d->host, &ipv6) == 1);
    if (!is_ip && SSL_set_tlsext_host_name(c->ssl, d->host) != 1) {
        if (out_fatal_tls) *out_fatal_tls = 1;
        if (errbuf && errbuf_len > 0) rs_format_tls_err("TLS SNI setup failed", 0, errbuf, errbuf_len);
        return RUSTSQL_ERROR;
    }
    if (do_verify) {
        X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
        if (!param) {
            if (out_fatal_tls) *out_fatal_tls = 1;
            rs_write_errbuf(errbuf, errbuf_len, "TLS verify param unavailable");
            return RUSTSQL_ERROR;
        }
        int vok = is_ip
            ? X509_VERIFY_PARAM_set1_ip_asc(param, d->host)
            : X509_VERIFY_PARAM_set1_host(param, d->host, strlen(d->host));
        if (vok != 1) {
            if (out_fatal_tls) *out_fatal_tls = 1;
            if (errbuf && errbuf_len > 0) rs_format_tls_err("TLS hostname/IP verify param setup failed", 0, errbuf, errbuf_len);
            return RUSTSQL_ERROR;
        }
    }
    if (!rs_attach_tls_bio(c, errbuf, errbuf_len)) {
        if (out_fatal_tls) *out_fatal_tls = 1;
        return RUSTSQL_ERROR;
    }

    ERR_clear_error();
    errno = 0;
    int crc = SSL_connect(c->ssl);
    if (crc != 1) {
        int ssl_err = SSL_get_error(c->ssl, crc);
        int saved_errno = errno;
        long vr = SSL_get_verify_result(c->ssl);
        unsigned long oerr = ERR_peek_error();
        int is_cert_err = (vr != X509_V_OK) ||
                          (oerr != 0 &&
                           ERR_GET_LIB(oerr) == ERR_LIB_SSL &&
                           ERR_GET_REASON(oerr) == SSL_R_CERTIFICATE_VERIFY_FAILED);
        /* Custom BIO maps SO_RCVTIMEO/SO_SNDTIMEO EAGAIN to BIO_set_retry_{read,write},
         * producing SSL_ERROR_WANT_READ/WRITE in addition to SSL_ERROR_SYSCALL. */
        int is_timeout = (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) ||
                         (ssl_err == SSL_ERROR_SYSCALL &&
                          (saved_errno == ETIMEDOUT || saved_errno == EAGAIN || saved_errno == EWOULDBLOCK));
        /* Allow tls=prefer plaintext fallback ONLY when the peer rejected ClientHello as a
         * plaintext listener (raw TCP EOF/reset with no OpenSSL error, or ERR_LIB_SSL non-TLS
         * record header), never on TLS alerts (including close_notify / SSL_ERROR_ZERO_RETURN),
         * non-SSL crypto errors (e.g. EC_R_BAD_SIGNATURE), cert errors, or timeouts. */
        int is_plaintext_rejection = 0;
        if (!is_cert_err && !is_timeout) {
            if (ssl_err == SSL_ERROR_SYSCALL && oerr == 0 &&
                (saved_errno == 0 ||
                 saved_errno == ECONNRESET ||
                 saved_errno == EPIPE ||
                 saved_errno == ECONNABORTED)) {
                is_plaintext_rejection = 1;
            } else if (ssl_err == SSL_ERROR_SSL && oerr != 0 && ERR_GET_LIB(oerr) == ERR_LIB_SSL) {
                int reason = ERR_GET_REASON(oerr);
                if (reason == SSL_R_WRONG_VERSION_NUMBER ||
                    reason == SSL_R_HTTP_REQUEST ||
                    reason == SSL_R_PACKET_LENGTH_TOO_LONG ||
                    reason == SSL_R_UNKNOWN_PROTOCOL
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
                    || reason == SSL_R_UNEXPECTED_EOF_WHILE_READING
#endif
                ) {
                    is_plaintext_rejection = 1;
                }
            }
        }
        if (out_fatal_tls && is_cert_err) {
            *out_fatal_tls = 1;
        }
        if (out_allow_fallback && is_plaintext_rejection) {
            *out_allow_fallback = 1;
        }
        if (errbuf && errbuf_len > 0) rs_format_tls_err("TLS handshake failed", ssl_err, errbuf, errbuf_len);
        return RUSTSQL_ERROR;
    }
    c->tls_connected = 1;
    return RUSTSQL_OK;
#else
    (void)c; (void)d; (void)effective_ca; (void)verify_peer;
    if (out_fatal_tls) *out_fatal_tls = 1;
    rs_write_errbuf(errbuf, errbuf_len, "TLS requested but library was built without OpenSSL");
    return RUSTSQL_ERROR;
#endif
}

static void rs_reset_tls_state(rustsql_conn *c) {
#ifdef RUSTSQL_ENABLE_TLS
    if (c->ssl) {
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->bio_meth) {
        BIO_meth_free(c->bio_meth);
        c->bio_meth = NULL;
    }
    if (c->ssl_ctx) {
        SSL_CTX_free(c->ssl_ctx);
        c->ssl_ctx = NULL;
    }
    c->tls_connected = 0;
#else
    (void)c;
#endif
}

static int rs_auth_handshake(rustsql_conn *c, const rs_dsn *d, char *errbuf, size_t errbuf_len) {
    /* 1. AuthHello (client_caps = 0 -> uncompressed pure stdlib) */
    rs_buf hello = {0};
    if (!rs_buf_u16(&hello, RS_PROTO_VERSION) ||
        !rs_buf_str(&hello, d->user, strlen(d->user)) ||
        !rs_buf_str(&hello, d->db, strlen(d->db)) ||
        !rs_buf_u32(&hello, 0u) ||
        !rs_write_frame(c, RS_MSG_AUTH_HELLO, 0, hello.data, hello.len)) {
        rs_write_errbuf(errbuf, errbuf_len, c->errmsg[0] ? c->errmsg : "failed sending AuthHello");
        rs_buf_free(&hello);
        return RUSTSQL_ERROR;
    }
    rs_buf_free(&hello);

    /* 2. AuthChallenge */
    uint8_t mt = 0, flags = 0;
    uint8_t *payload = NULL;
    uint32_t plen = 0;
    if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
        rs_write_errbuf(errbuf, errbuf_len, c->errmsg[0] ? c->errmsg : "failed reading AuthChallenge");
        return RUSTSQL_ERROR;
    }
    if (mt == RS_MSG_ERROR) {
        int rc = rs_decode_server_error(c, payload, plen);
        rs_write_errbuf(errbuf, errbuf_len, c->errmsg);
        free(payload);
        return rc;
    }
    if (mt != RS_MSG_AUTH_CHALLENGE || plen < 32u) {
        rs_write_errbuf(errbuf, errbuf_len, "unexpected AuthChallenge frame");
        free(payload);
        return RUSTSQL_ERROR;
    }
    uint8_t nonce[32];
    memcpy(nonce, payload, 32);
    free(payload);

    /* 3. AuthResponse = HMAC-SHA256(SHA256(password), nonce) */
    uint8_t key[32], mac[32];
    rs_sha256((const uint8_t *)d->pass, strlen(d->pass), key);
    rs_hmac_sha256(key, 32, nonce, 32, mac);
    rs_secure_zero(key, sizeof(key));
    if (!rs_write_frame(c, RS_MSG_AUTH_RESPONSE, 0, mac, 32)) {
        rs_write_errbuf(errbuf, errbuf_len, c->errmsg[0] ? c->errmsg : "failed sending AuthResponse");
        rs_secure_zero(mac, sizeof(mac));
        return RUSTSQL_ERROR;
    }
    rs_secure_zero(mac, sizeof(mac));

    /* 4. AuthOk */
    if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
        rs_write_errbuf(errbuf, errbuf_len, c->errmsg[0] ? c->errmsg : "failed reading AuthOk");
        return RUSTSQL_ERROR;
    }
    if (mt == RS_MSG_ERROR) {
        int rc = rs_decode_server_error(c, payload, plen);
        rs_write_errbuf(errbuf, errbuf_len, c->errmsg);
        free(payload);
        return rc;
    }
    if (mt != RS_MSG_AUTH_OK || plen < 12u) {
        rs_write_errbuf(errbuf, errbuf_len, "unexpected AuthOk frame");
        free(payload);
        return RUSTSQL_ERROR;
    }
    c->session_id = rs_read_u64(payload);
    uint32_t db_len = rs_read_u32(payload + 8);
    if (db_len <= plen - 12u) {
        c->database = rs_strdup_n((const char *)(payload + 12), db_len);
    } else {
        c->database = rs_strdup_n(d->db, strlen(d->db));
    }
    free(payload);
    if (!c->database) {
        rs_write_errbuf(errbuf, errbuf_len, "out of memory");
        return RUSTSQL_NOMEM;
    }
    return RUSTSQL_OK;
}

/* =========================================================================
 * Public Connection API
 * ========================================================================= */
int rustsql_open(const char *dsn, rustsql_conn **out_conn) {
    return rustsql_open_tls_ex(dsn, NULL, -1, out_conn, NULL, 0);
}

int rustsql_open_ex(const char *dsn, rustsql_conn **out_conn, char *errbuf, size_t errbuf_len) {
    return rustsql_open_tls_ex(dsn, NULL, -1, out_conn, errbuf, errbuf_len);
}

int rustsql_open_tls(const char *dsn_str, const char *ca_pem_path, int verify_peer, rustsql_conn **out_conn) {
    return rustsql_open_tls_ex(dsn_str, ca_pem_path, verify_peer, out_conn, NULL, 0);
}

static int rs_open_single_endpoint(rs_dsn *d, const char *ca_pem_path, int verify_peer,
                                   rustsql_conn **out_conn, char *errbuf, size_t errbuf_len,
                                   int *out_fatal) {
    *out_fatal = 0;
    int fd = -1;
    int rc = rs_tcp_connect(d, &fd, errbuf, errbuf_len);
    if (rc != RUSTSQL_OK) {
        return rc;
    }

    rustsql_conn *c = (rustsql_conn *)calloc(1, sizeof(rustsql_conn));
    if (!c) {
        close(fd);
        rs_write_errbuf(errbuf, errbuf_len, "out of memory");
        *out_fatal = 1;
        return RUSTSQL_NOMEM;
    }
    c->fd = fd;
    c->default_hint = d->engine_hint;
    snprintf(c->last_engine, sizeof(c->last_engine), "SQLITE");

    const char *effective_ca = (ca_pem_path && *ca_pem_path) ? ca_pem_path : (d->ca_pem[0] ? d->ca_pem : NULL);
    int want_tls = (d->tls_mode != 0) || (ca_pem_path && *ca_pem_path) || (verify_peer >= 0);
    int prefer_fallback = (d->tls_mode == 3) && !(ca_pem_path && *ca_pem_path) && (verify_peer < 0);
    if (want_tls) {
        int allow_fallback = 0;
        int fatal_tls = 0;
        rc = rs_tls_handshake(c, d, effective_ca, verify_peer, &allow_fallback, &fatal_tls, errbuf, errbuf_len);
        if (rc != RUSTSQL_OK) {
            if (prefer_fallback && allow_fallback) {
                rs_reset_tls_state(c);
                if (c->fd >= 0) {
                    close(c->fd);
                    c->fd = -1;
                }
                if (errbuf && errbuf_len > 0) errbuf[0] = '\0';
                int plain_fd = -1;
                rc = rs_tcp_connect(d, &plain_fd, errbuf, errbuf_len);
                if (rc != RUSTSQL_OK) {
                    rustsql_close(c);
                    return rc;
                }
                c->fd = plain_fd;
            } else {
                if (fatal_tls) *out_fatal = 1;
                rustsql_close(c);
                return rc;
            }
        }
    }

    rc = rs_auth_handshake(c, d, errbuf, errbuf_len);
    if (rc != RUSTSQL_OK) {
        /* Auth(1004), Permission(1005), DatabaseNotFound(1006), Config(1007) fail fast without failover. */
        if (rc == 1004 || rc == 1005 || rc == 1006 || rc == 1007) *out_fatal = 1;
        rustsql_close(c);
        return rc;
    }

    *out_conn = c;
    return RUSTSQL_OK;
}

int rustsql_open_tls_ex(const char *dsn_str, const char *ca_pem_path, int verify_peer,
                        rustsql_conn **out_conn, char *errbuf, size_t errbuf_len) {
    if (errbuf && errbuf_len > 0) errbuf[0] = '\0';
    if (!out_conn) {
        rs_write_errbuf(errbuf, errbuf_len, "out_conn is NULL");
        return RUSTSQL_MISUSE;
    }
    *out_conn = NULL;

    rs_dsn d;
    if (!rs_parse_dsn(dsn_str, &d, errbuf, errbuf_len)) {
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }

    /* Pre-validate TLS CA file BEFORE dialing any endpoint so broken local config never leaks dials. */
    const char *effective_ca = (ca_pem_path && *ca_pem_path) ? ca_pem_path : (d.ca_pem[0] ? d.ca_pem : NULL);
    int want_tls = (d.tls_mode != 0) || (ca_pem_path && *ca_pem_path) || (verify_peer >= 0);
    if (want_tls && effective_ca) {
#ifdef RUSTSQL_ENABLE_TLS
        SSL_CTX *probe_ctx = SSL_CTX_new(TLS_client_method());
        if (!probe_ctx) {
            rs_write_errbuf(errbuf, errbuf_len, "SSL_CTX_new failed during ca_pem pre-validation");
            rs_secure_zero(&d, sizeof(d));
            return RUSTSQL_ERROR;
        }
        if (SSL_CTX_load_verify_locations(probe_ctx, effective_ca, NULL) != 1) {
            SSL_CTX_free(probe_ctx);
            rs_write_errbuf(errbuf, errbuf_len, "failed loading TLS ca_pem file");
            rs_secure_zero(&d, sizeof(d));
            return RUSTSQL_ERROR;
        }
        SSL_CTX_free(probe_ctx);
#else
        rs_write_errbuf(errbuf, errbuf_len, "TLS requested but C client was compiled without OpenSSL");
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
#endif
    }

    int last_rc = RUSTSQL_ERROR;
    size_t count = d.endpoint_count > 0 ? d.endpoint_count : 1;
    for (size_t i = 0; i < count; ++i) {
        if (d.endpoint_count > 0) {
            snprintf(d.host, sizeof(d.host), "%s", d.endpoints[i].host);
            snprintf(d.port, sizeof(d.port), "%s", d.endpoints[i].port);
        }
        if (errbuf && errbuf_len > 0) errbuf[0] = '\0';
        int fatal = 0;
        last_rc = rs_open_single_endpoint(&d, ca_pem_path, verify_peer, out_conn, errbuf, errbuf_len, &fatal);
        if (last_rc == RUSTSQL_OK || fatal) {
            break;
        }
    }
    rs_secure_zero(&d, sizeof(d));
    return last_rc;
}

int rustsql_close(rustsql_conn *c) {
    if (!c) return RUSTSQL_OK;
    /* Detach all active statements so subsequent rustsql_finalize() never triggers Heap UAF. */
    rustsql_stmt *cur = c->stmts_head;
    while (cur) {
        rustsql_stmt *next = cur->next;
        cur->conn = NULL;
        cur->prev = NULL;
        cur->next = NULL;
        cur = next;
    }
    c->stmts_head = NULL;
    c->active_stmt_count = 0;

#ifdef RUSTSQL_ENABLE_TLS
    if (c->ssl) {
        if (c->tls_connected) {
            ERR_clear_error();
            (void)SSL_shutdown(c->ssl);
        }
        SSL_free(c->ssl);
        c->ssl = NULL;
        c->tls_connected = 0;
    }
    if (c->bio_meth) {
        BIO_meth_free(c->bio_meth);
        c->bio_meth = NULL;
    }
    if (c->ssl_ctx) {
        SSL_CTX_free(c->ssl_ctx);
        c->ssl_ctx = NULL;
    }
#endif
    if (c->fd >= 0) close(c->fd);
    rs_clear_savepoints(c);
    free(c->database);
    free(c);
    return RUSTSQL_OK;
}

size_t      rustsql_active_stmt_count(const rustsql_conn *c) { return c ? c->active_stmt_count : 0; }
uint64_t    rustsql_session_id(const rustsql_conn *c)      { return c ? c->session_id : 0; }
const char *rustsql_database(const rustsql_conn *c)        { return (c && c->database) ? c->database : ""; }
int         rustsql_errcode(const rustsql_conn *c)         { return c ? c->errcode : RUSTSQL_MISUSE; }
int         rustsql_extended_errcode(const rustsql_conn *c) { return c ? c->extended_errcode : RUSTSQL_MISUSE; }
const char *rustsql_errmsg(const rustsql_conn *c)          { return c ? c->errmsg : "NULL connection"; }
int64_t     rustsql_changes(const rustsql_conn *c)         { return c ? c->changes : 0; }
int64_t     rustsql_total_changes(const rustsql_conn *c)   { return c ? c->total_changes : 0; }
int64_t     rustsql_last_insert_rowid(const rustsql_conn *c) { return c ? c->last_insert_rowid : 0; }
const char *rustsql_last_engine(const rustsql_conn *c)     { return c ? c->last_engine : "SQLITE"; }
uint64_t    rustsql_last_elapsed_us(const rustsql_conn *c) { return c ? c->last_elapsed_us : 0; }
int         rustsql_in_transaction(const rustsql_conn *c)  { return c ? c->in_transaction : 0; }

int rustsql_ping(rustsql_conn *c) {
    if (!c) return RUSTSQL_MISUSE;
    if (!rs_write_frame(c, RS_MSG_PING, 0, NULL, 0)) return RUSTSQL_ERROR;
    uint8_t mt = 0, flags = 0;
    uint8_t *payload = NULL;
    uint32_t plen = 0;
    if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) return RUSTSQL_ERROR;
    int rc = RUSTSQL_OK;
    if (mt == RS_MSG_ERROR) rc = rs_decode_server_error(c, payload, plen);
    else if (mt != RS_MSG_PONG) { rs_set_err(c, RUSTSQL_ERROR, "unexpected ping reply"); rs_mark_broken(c); rc = RUSTSQL_ERROR; }
    free(payload);
    return rc;
}

int rustsql_use_database(rustsql_conn *c, const char *database) {
    if (!c || !database) return RUSTSQL_MISUSE;
    rs_buf b = {0};
    if (!rs_buf_str(&b, database, strlen(database)) ||
        !rs_write_frame(c, RS_MSG_USE_DB, 0, b.data, b.len)) {
        rs_buf_free(&b);
        return RUSTSQL_ERROR;
    }
    rs_buf_free(&b);
    uint8_t mt = 0, flags = 0;
    uint8_t *payload = NULL;
    uint32_t plen = 0;
    if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) return RUSTSQL_ERROR;
    int rc = RUSTSQL_OK;
    if (mt == RS_MSG_ERROR) {
        rc = rs_decode_server_error(c, payload, plen);
    } else if (mt == RS_MSG_AUTH_OK && plen >= 12u) {
        uint32_t n = rs_read_u32(payload + 8);
        if (n <= plen - 12u) {
            char *ndb = rs_strdup_n((const char *)(payload + 12), n);
            if (!ndb) {
                rs_set_err(c, RUSTSQL_ERROR, "out of memory");
                rc = RUSTSQL_ERROR;
            } else {
                free(c->database);
                c->database = ndb;
            }
        } else {
            rs_set_err(c, RUSTSQL_ERROR, "malformed UseDb reply");
            rs_mark_broken(c);
            rc = RUSTSQL_ERROR;
        }
    } else {
        rs_set_err(c, RUSTSQL_ERROR, "unexpected UseDb reply");
        rs_mark_broken(c);
        rc = RUSTSQL_ERROR;
    }
    free(payload);
    return rc;
}

int rustsql_exec(rustsql_conn *c, const char *sql, int64_t *out_rows_affected, int64_t *out_last_insert_rowid) {
    if (!c || !sql) return RUSTSQL_MISUSE;
    rs_buf b = {0};
    if (!rs_buf_u8(&b, (uint8_t)c->default_hint) ||
        !rs_buf_str(&b, sql, strlen(sql)) ||
        !rs_buf_u8(&b, 0) ||
        !rs_write_frame(c, RS_MSG_QUERY, 0, b.data, b.len)) {
        rs_buf_free(&b);
        return RUSTSQL_ERROR;
    }
    rs_buf_free(&b);
    int has_rs = 0;
    int rc = rs_read_result_into(c, NULL, &has_rs);
    if (rc == RUSTSQL_OK) {
        rs_update_tx_state(c, sql);
        if (out_rows_affected) *out_rows_affected = has_rs ? 0 : c->changes;
        if (out_last_insert_rowid) *out_last_insert_rowid = has_rs ? 0 : c->last_insert_rowid;
    } else if (c->fd >= 0) {
        rs_mark_tx_if_failed_multi_stmt(c, sql);
    }
    return rc;
}

int rustsql_begin(rustsql_conn *c)           { return rustsql_exec(c, "BEGIN", NULL, NULL); }
int rustsql_begin_immediate(rustsql_conn *c) { return rustsql_exec(c, "BEGIN IMMEDIATE", NULL, NULL); }
int rustsql_commit(rustsql_conn *c)          { return rustsql_exec(c, "COMMIT", NULL, NULL); }

static int rs_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        if (strncasecmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

int rustsql_rollback(rustsql_conn *c) {
    int rc = rustsql_exec(c, "ROLLBACK", NULL, NULL);
    if (rc != RUSTSQL_OK && c && rs_contains_ci(c->errmsg, "no transaction is active")) {
        c->in_transaction = 0;
        c->tx_explicit = 0;
        rs_clear_savepoints(c);
        rs_set_err(c, RUSTSQL_OK, "");
        return RUSTSQL_OK;
    }
    return rc;
}

static int rs_exec_savepoint_cmd(rustsql_conn *c, const char *prefix, const char *name) {
    if (!c || !name || !*name) return RUSTSQL_MISUSE;
    size_t plen = strlen(prefix);
    size_t nlen = strlen(name);
    size_t quotes = 0;
    for (size_t i = 0; i < nlen; ++i) {
        if (name[i] == '"') quotes++;
    }
    if (nlen > SIZE_MAX - quotes - plen - 4u) return RUSTSQL_ERROR;
    size_t total = plen + 1u + nlen + quotes + 2u;
    char *sql = (char *)malloc(total);
    if (!sql) {
        rs_set_err(c, RUSTSQL_ERROR, "out of memory");
        return RUSTSQL_ERROR;
    }
    size_t pos = 0;
    memcpy(sql + pos, prefix, plen);
    pos += plen;
    sql[pos++] = '"';
    for (size_t i = 0; i < nlen; ++i) {
        if (name[i] == '"') sql[pos++] = '"';
        sql[pos++] = name[i];
    }
    sql[pos++] = '"';
    sql[pos] = '\0';
    int rc = rustsql_exec(c, sql, NULL, NULL);
    free(sql);
    return rc;
}

int rustsql_savepoint(rustsql_conn *c, const char *name) {
    return rs_exec_savepoint_cmd(c, "SAVEPOINT ", name);
}

int rustsql_release_savepoint(rustsql_conn *c, const char *name) {
    return rs_exec_savepoint_cmd(c, "RELEASE SAVEPOINT ", name);
}

int rustsql_rollback_to_savepoint(rustsql_conn *c, const char *name) {
    return rs_exec_savepoint_cmd(c, "ROLLBACK TO SAVEPOINT ", name);
}
