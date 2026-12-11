#define _POSIX_C_SOURCE 200809L

#include "rustsql_internal.h"

#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif
#include <sys/socket.h>
#include <unistd.h>

/* =========================================================================
 * Dynamic byte buffer & value representation
 * ========================================================================= */
void rs_buf_free(rs_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

int rs_buf_reserve(rs_buf *b, size_t extra) {
    if (extra > SIZE_MAX - b->len) return 0;
    size_t need = b->len + extra;
    if (need <= b->cap) return 1;
    size_t ncap = b->cap ? b->cap : 256u;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = need;
            break;
        }
        ncap *= 2u;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) return 0;
    b->data = nd;
    b->cap = ncap;
    return 1;
}

int rs_buf_u8(rs_buf *b, uint8_t v) {
    if (!rs_buf_reserve(b, 1)) return 0;
    b->data[b->len++] = v;
    return 1;
}

int rs_buf_u16(rs_buf *b, uint16_t v) {
    if (!rs_buf_reserve(b, 2)) return 0;
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)(v & 0xFFu);
    return 1;
}

int rs_buf_u32(rs_buf *b, uint32_t v) {
    if (!rs_buf_reserve(b, 4)) return 0;
    b->data[b->len++] = (uint8_t)((v >> 24) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 16) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)(v & 0xFFu);
    return 1;
}

int rs_buf_u64(rs_buf *b, uint64_t v) {
    if (!rs_buf_reserve(b, 8)) return 0;
    for (int s = 56; s >= 0; s -= 8) {
        b->data[b->len++] = (uint8_t)((v >> s) & 0xFFu);
    }
    return 1;
}

int rs_buf_bytes(rs_buf *b, const void *p, size_t n) {
    if (!rs_buf_reserve(b, n)) return 0;
    if (n > 0) memcpy(b->data + b->len, p, n);
    b->len += n;
    return 1;
}

int rs_buf_str(rs_buf *b, const char *s, size_t n) {
    if (n > RS_MAX_PAYLOAD_LEN) return 0;
    return rs_buf_u32(b, (uint32_t)n) && rs_buf_bytes(b, s, n);
}

uint32_t rs_read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

uint64_t rs_read_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

void rs_val_clear(rs_val *v) {
    free(v->bytes);
    v->bytes = NULL;
    v->len = 0;
    v->num_text[0] = '\0';
    v->num_text_len = 0;
    v->type = RUSTSQL_NULL;
    v->i64 = 0;
    v->f64 = 0.0;
}

void rs_val_format_num(rs_val *v) {
    v->num_text[0] = '\0';
    v->num_text_len = 0;
    if (v->type == RUSTSQL_INTEGER) {
        int n = snprintf(v->num_text, sizeof(v->num_text), "%lld", (long long)v->i64);
        if (n > 0) {
            v->num_text_len = (uint8_t)((size_t)n < sizeof(v->num_text) ? (size_t)n : sizeof(v->num_text) - 1u);
        }
    } else if (v->type == RUSTSQL_FLOAT) {
        int n = snprintf(v->num_text, sizeof(v->num_text), "%.15g", v->f64);
        if (n > 0) {
            size_t len = (size_t)n < sizeof(v->num_text) ? (size_t)n : sizeof(v->num_text) - 1u;
            /* Normalize locale decimal comma (e.g. de_DE/fr_FR) to canonical SQLite '.' */
            for (size_t k = 0; k < len; ++k) {
                if (v->num_text[k] == ',') v->num_text[k] = '.';
            }
            if (isfinite(v->f64) && !strchr(v->num_text, '.') && !strchr(v->num_text, 'e') && !strchr(v->num_text, 'E')) {
                if (len + 2u < sizeof(v->num_text)) {
                    v->num_text[len++] = '.';
                    v->num_text[len++] = '0';
                    v->num_text[len] = '\0';
                }
            }
            v->num_text_len = (uint8_t)len;
        }
    }
}

void rs_set_err_ext(rustsql_conn *c, int code, int ext_code, const char *msg) {
    if (!c) return;
    c->errcode = code;
    c->extended_errcode = ext_code;
    snprintf(c->errmsg, sizeof(c->errmsg), "%s", msg ? msg : "unknown error");
}

void rs_set_err(rustsql_conn *c, int code, const char *msg) {
    rs_set_err_ext(c, code, code, msg);
}

void rs_write_errbuf(char *errbuf, size_t errbuf_len, const char *msg) {
    if (errbuf && errbuf_len > 0) {
        snprintf(errbuf, errbuf_len, "%s", msg ? msg : "unknown error");
    }
}

void rs_strerror_r(int errnum, char *buf, size_t sz) {
    if (!buf || sz == 0) return;
    buf[0] = '\0';
    if (strerror_r(errnum, buf, sz) != 0 || buf[0] == '\0') {
        snprintf(buf, sz, "errno %d", errnum);
    }
}

double rs_strtod_c(const char *s) {
    if (!s) return 0.0;
    locale_t c_loc = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
    if (!c_loc) return strtod(s, NULL);
    locale_t prev = uselocale(c_loc);
    double val = strtod(s, NULL);
    uselocale(prev);
    freelocale(c_loc);
    return val;
}

void rs_mark_broken(rustsql_conn *c) {
    if (!c) return;
#ifdef RUSTSQL_ENABLE_TLS
    c->tls_connected = 0;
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
#endif
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

char *rs_strdup_n(const char *s, size_t n) {
    if (n == SIZE_MAX) return NULL;
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    if (n > 0) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static int rs_hex_val(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Pure RFC 3986 percent-decoding (preserves literal '+', rejects %00 NUL). Returns 1 on success. */
int rs_url_decode(const char *src, size_t len, char *dst, size_t dst_sz) {
    if (dst_sz == 0) return 0;
    size_t di = 0;
    for (size_t i = 0; i < len; ++i) {
        if (di + 1 >= dst_sz) return 0;
        if (src[i] == '%') {
            if (i + 2 >= len) return 0;
            int hi = rs_hex_val(src[i + 1]);
            int lo = rs_hex_val(src[i + 2]);
            if (hi < 0 || lo < 0) return 0;
            if (hi == 0 && lo == 0) return 0; /* Reject embedded NUL byte */
            dst[di++] = (char)((hi << 4) | lo);
            i += 2;
        } else {
            dst[di++] = src[i];
        }
    }
    dst[di] = '\0';
    return 1;
}

/* =========================================================================
 * Socket & TLS transport I/O
 * ========================================================================= */
#ifdef RUSTSQL_ENABLE_TLS
static int rs_bio_create(BIO *b) {
    BIO_set_init(b, 0);
    BIO_set_data(b, NULL);
    BIO_set_shutdown(b, BIO_NOCLOSE);
    return 1;
}

static int rs_bio_destroy(BIO *b) {
    if (!b) return 0;
    BIO_set_init(b, 0);
    BIO_set_data(b, NULL);
    return 1;
}

static int rs_bio_write(BIO *b, const char *in, int inl) {
    if (!in || inl <= 0) return 0;
    int *pfd = (int *)BIO_get_data(b);
    if (!pfd || *pfd < 0) return -1;
    int send_flags = 0;
#ifdef MSG_NOSIGNAL
    send_flags = MSG_NOSIGNAL;
#endif
    BIO_clear_retry_flags(b);
    for (;;) {
        errno = 0;
        ssize_t n = send(*pfd, in, (size_t)inl, send_flags);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                BIO_set_retry_write(b);
            }
            return -1;
        }
        return (int)n;
    }
}

static int rs_bio_read(BIO *b, char *out, int outl) {
    if (!out || outl <= 0) return 0;
    int *pfd = (int *)BIO_get_data(b);
    if (!pfd || *pfd < 0) return -1;
    BIO_clear_retry_flags(b);
    for (;;) {
        errno = 0;
        ssize_t n = recv(*pfd, out, (size_t)outl, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                BIO_set_retry_read(b);
            }
            return -1;
        }
        return (int)n;
    }
}

static long rs_bio_ctrl(BIO *b, int cmd, long num, void *ptr) {
    int *pfd = (int *)BIO_get_data(b);
    (void)num;
    switch (cmd) {
        case BIO_CTRL_FLUSH:
        case BIO_CTRL_DUP:
            return 1;
        case BIO_CTRL_GET_CLOSE:
            return BIO_NOCLOSE;
        case BIO_CTRL_SET_CLOSE:
            return 1;
        case BIO_C_GET_FD:
            if (pfd) {
                if (ptr) *(int *)ptr = *pfd;
                return *pfd;
            }
            return -1;
        default:
            return 0;
    }
}

void rs_format_tls_err(const char *prefix, int ssl_err, char *out, size_t out_sz) {
    unsigned long e = ERR_get_error();
    if (e != 0) {
        char ebuf[256];
        ERR_error_string_n(e, ebuf, sizeof(ebuf));
        snprintf(out, out_sz, "%s: %s", prefix, ebuf);
    } else if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
        snprintf(out, out_sz, "%s: timed out", prefix);
    } else if (ssl_err == SSL_ERROR_SYSCALL && errno != 0) {
        char ebuf[128];
        rs_strerror_r(errno, ebuf, sizeof(ebuf));
        snprintf(out, out_sz, "%s: %s", prefix, ebuf);
    } else {
        snprintf(out, out_sz, "%s", prefix);
    }
}

static void rs_set_tls_err(rustsql_conn *c, const char *prefix, int ssl_err) {
    char msg[480];
    rs_format_tls_err(prefix, ssl_err, msg, sizeof(msg));
    rs_set_err(c, RUSTSQL_ERROR, msg);
}

int rs_attach_tls_bio(rustsql_conn *c, char *errbuf, size_t errbuf_len) {
    c->bio_meth = BIO_meth_new(BIO_TYPE_SOCKET, "rustsql_nosigpipe_sock");
    if (!c->bio_meth ||
        !BIO_meth_set_write(c->bio_meth, rs_bio_write) ||
        !BIO_meth_set_read(c->bio_meth, rs_bio_read) ||
        !BIO_meth_set_ctrl(c->bio_meth, rs_bio_ctrl) ||
        !BIO_meth_set_create(c->bio_meth, rs_bio_create) ||
        !BIO_meth_set_destroy(c->bio_meth, rs_bio_destroy)) {
        rs_write_errbuf(errbuf, errbuf_len, "TLS BIO_METHOD setup failed");
        return 0;
    }
    BIO *bio = BIO_new(c->bio_meth);
    if (!bio) {
        rs_write_errbuf(errbuf, errbuf_len, "TLS BIO allocation failed");
        return 0;
    }
    BIO_set_data(bio, &c->fd);
    BIO_set_init(bio, 1);
    SSL_set_bio(c->ssl, bio, bio);
    return 1;
}
#endif

static int rs_write_all(rustsql_conn *c, const uint8_t *buf, size_t len) {
    if (c->fd < 0) {
        rs_set_err(c, RUSTSQL_ERROR, "connection is closed");
        return 0;
    }
    int send_flags = 0;
#ifdef MSG_NOSIGNAL
    send_flags = MSG_NOSIGNAL;
#endif
    size_t sent = 0;
    while (sent < len) {
        ssize_t n;
#ifdef RUSTSQL_ENABLE_TLS
        if (c->ssl) {
            size_t rem = len - sent;
            int chunk = rem > (size_t)INT_MAX ? INT_MAX : (int)rem;
            ERR_clear_error();
            errno = 0;
            n = SSL_write(c->ssl, buf + sent, chunk);
            if (n <= 0) {
                int err = SSL_get_error(c->ssl, (int)n);
                if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
                rs_set_tls_err(c, "TLS write failed", err);
                rs_mark_broken(c);
                return 0;
            }
        } else
#endif
        {
            errno = 0;
            n = send(c->fd, buf + sent, len - sent, send_flags);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                rs_set_err(c, RUSTSQL_ERROR, "TCP write failed");
                rs_mark_broken(c);
                return 0;
            }
        }
        sent += (size_t)n;
    }
    return 1;
}

static int rs_read_all(rustsql_conn *c, uint8_t *buf, size_t len) {
    if (c->fd < 0) {
        rs_set_err(c, RUSTSQL_ERROR, "connection is closed");
        return 0;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t n;
#ifdef RUSTSQL_ENABLE_TLS
        if (c->ssl) {
            size_t rem = len - got;
            int chunk = rem > (size_t)INT_MAX ? INT_MAX : (int)rem;
            ERR_clear_error();
            errno = 0;
            n = SSL_read(c->ssl, buf + got, chunk);
            if (n <= 0) {
                int err = SSL_get_error(c->ssl, (int)n);
                if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
                rs_set_tls_err(c, "TLS read failed / connection closed", err);
                rs_mark_broken(c);
                return 0;
            }
        } else
#endif
        {
            errno = 0;
            n = recv(c->fd, buf + got, len - got, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                rs_set_err(c, RUSTSQL_ERROR, "TCP read failed / connection closed");
                rs_mark_broken(c);
                return 0;
            }
        }
        got += (size_t)n;
    }
    return 1;
}

int rs_write_frame(rustsql_conn *c, uint8_t msg_type, uint8_t flags, const uint8_t *payload, size_t len) {
    if (len > RS_MAX_PAYLOAD_LEN) {
        rs_set_err(c, RUSTSQL_ERROR, "outbound RustSQL frame payload too large");
        return 0;
    }
    uint32_t ulen = (uint32_t)len;
    uint8_t hdr[8];
    hdr[0] = 0x52u;
    hdr[1] = 0x53u;
    hdr[2] = msg_type;
    hdr[3] = flags;
    hdr[4] = (uint8_t)((ulen >> 24) & 0xFFu);
    hdr[5] = (uint8_t)((ulen >> 16) & 0xFFu);
    hdr[6] = (uint8_t)((ulen >> 8) & 0xFFu);
    hdr[7] = (uint8_t)(ulen & 0xFFu);
    /* Coalesce header + small payload into a single TCP/TLS write */
    if (len > 0 && len <= 4088u) {
        uint8_t stack_buf[4096];
        memcpy(stack_buf, hdr, 8u);
        memcpy(stack_buf + 8u, payload, len);
        return rs_write_all(c, stack_buf, 8u + len);
    }
    if (!rs_write_all(c, hdr, 8u)) return 0;
    if (len > 0 && !rs_write_all(c, payload, len)) return 0;
    return 1;
}

int rs_read_frame(rustsql_conn *c, uint8_t *out_type, uint8_t *out_flags, uint8_t **out_payload, uint32_t *out_len) {
    uint8_t hdr[8];
    if (!rs_read_all(c, hdr, 8)) return 0;
    if (hdr[0] != 0x52u || hdr[1] != 0x53u) {
        rs_set_err(c, RUSTSQL_ERROR, "invalid RustSQL frame magic");
        rs_mark_broken(c);
        return 0;
    }
    if ((hdr[3] & (RS_FLAG_COMPRESSED | RS_FLAG_ARROW_IPC)) != 0) {
        rs_set_err(c, RUSTSQL_ERROR, "unsupported RustSQL server frame flags");
        rs_mark_broken(c);
        return 0;
    }
    uint32_t len = rs_read_u32(hdr + 4);
    if (len > RS_MAX_PAYLOAD_LEN) {
        rs_set_err(c, RUSTSQL_ERROR, "RustSQL frame payload too large");
        rs_mark_broken(c);
        return 0;
    }
    uint8_t *payload = NULL;
    if (len > 0) {
        payload = (uint8_t *)malloc(len);
        if (!payload) {
            rs_set_err(c, RUSTSQL_ERROR, "out of memory");
            rs_mark_broken(c);
            return 0;
        }
        if (!rs_read_all(c, payload, len)) {
            free(payload);
            return 0;
        }
    }
    *out_type = hdr[2];
    *out_flags = hdr[3];
    *out_payload = payload;
    *out_len = len;
    return 1;
}

int rs_decode_server_error(rustsql_conn *c, const uint8_t *payload, uint32_t len) {
    if (len < 8u) {
        rs_set_err(c, RUSTSQL_ERROR, "server error");
        return RUSTSQL_ERROR;
    }
    uint32_t code = rs_read_u32(payload);
    int32_t sqlite_code = (int32_t)rs_read_u32(payload + 4);
    char msg[480] = "server error";
    if (len >= 12u) {
        uint32_t slen = rs_read_u32(payload + 8);
        if (slen <= len - 12u) {
            size_t cp = slen < sizeof(msg) - 1 ? slen : sizeof(msg) - 1;
            memcpy(msg, payload + 12, cp);
            msg[cp] = '\0';
        }
    }
    int ext_rc = sqlite_code != 0 ? (int)sqlite_code : (code != 0 ? (int)code : RUSTSQL_ERROR);
    int rc = sqlite_code != 0 ? (sqlite_code & 0xFF) : (code != 0 ? (int)code : RUSTSQL_ERROR);
    if (rc == RUSTSQL_OK) rc = RUSTSQL_ERROR;
    rs_set_err_ext(c, rc, ext_rc, msg);
    return rc;
}

int rs_pack_val(rs_buf *b, const rs_val *v) {
    switch (v->type) {
        case RUSTSQL_NULL:
            return rs_buf_u8(b, 0);
        case RUSTSQL_INTEGER:
            return rs_buf_u8(b, 1) && rs_buf_u64(b, (uint64_t)v->i64);
        case RUSTSQL_FLOAT: {
            uint64_t bits = 0;
            memcpy(&bits, &v->f64, 8);
            return rs_buf_u8(b, 2) && rs_buf_u64(b, bits);
        }
        case RUSTSQL_TEXT:
            return rs_buf_u8(b, 3) && rs_buf_str(b, (const char *)(v->bytes ? v->bytes : (const uint8_t *)""), v->len);
        case RUSTSQL_BLOB:
            if (v->len > RS_MAX_PAYLOAD_LEN) return 0;
            return rs_buf_u8(b, 4) && rs_buf_u32(b, (uint32_t)v->len) && rs_buf_bytes(b, v->bytes, v->len);
        default:
            return rs_buf_u8(b, 0);
    }
}

int rs_unpack_val(const uint8_t *buf, uint32_t len, uint32_t *pos, rs_val *out) {
    memset(out, 0, sizeof(*out));
    out->type = RUSTSQL_NULL;
    if (*pos >= len) return 0;
    uint8_t tag = buf[(*pos)++];
    switch (tag) {
        case 0:
            out->type = RUSTSQL_NULL;
            return 1;
        case 1:
            if (len - *pos < 8u) return 0;
            out->type = RUSTSQL_INTEGER;
            out->i64 = (int64_t)rs_read_u64(buf + *pos);
            *pos += 8u;
            rs_val_format_num(out);
            return 1;
        case 2: {
            if (len - *pos < 8u) return 0;
            uint64_t bits = rs_read_u64(buf + *pos);
            *pos += 8u;
            out->type = RUSTSQL_FLOAT;
            memcpy(&out->f64, &bits, 8);
            rs_val_format_num(out);
            return 1;
        }
        case 3:
        case 4: {
            if (len - *pos < 4u) return 0;
            uint32_t n = rs_read_u32(buf + *pos);
            *pos += 4u;
            if (n > len - *pos) return 0;
            if ((size_t)n == SIZE_MAX) return 0;
            out->type = (tag == 3) ? RUSTSQL_TEXT : RUSTSQL_BLOB;
            out->len = n;
            out->bytes = (uint8_t *)malloc((size_t)n + 1u);
            if (!out->bytes) return 0;
            if (n > 0) memcpy(out->bytes, buf + *pos, n);
            out->bytes[n] = '\0';
            *pos += n;
            return 1;
        }
        default:
            return 0;
    }
}
