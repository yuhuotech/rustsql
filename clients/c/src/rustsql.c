#define _POSIX_C_SOURCE 200809L

#include "rustsql.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef RUSTSQL_ENABLE_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

/* Wire protocol v1 constants */
#define RS_PROTO_VERSION    1u
#define RS_MAX_PAYLOAD_LEN  (64u * 1024u * 1024u)
#define RS_FLAG_COMPRESSED  0x01u
#define RS_FLAG_ARROW_IPC   0x02u
#define RS_FLAG_MORE        0x04u

static void rs_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

#define RS_MSG_AUTH_HELLO     0x01u
#define RS_MSG_AUTH_CHALLENGE 0x02u
#define RS_MSG_AUTH_RESPONSE  0x03u
#define RS_MSG_AUTH_OK        0x04u
#define RS_MSG_QUERY          0x10u
#define RS_MSG_PREPARE        0x11u
#define RS_MSG_PREPARE_OK     0x12u
#define RS_MSG_EXECUTE        0x13u
#define RS_MSG_CLOSE_STMT     0x14u
#define RS_MSG_RESULT_HEADER  0x20u
#define RS_MSG_ROW_CHUNK      0x21u
#define RS_MSG_RESULT_END     0x22u
#define RS_MSG_ERROR          0x30u
#define RS_MSG_PING           0x40u
#define RS_MSG_PONG           0x41u
#define RS_MSG_USE_DB         0x42u
#define RS_MSG_DUMP_DB        0x43u
#define RS_MSG_DUMP_CHUNK     0x44u

/* =========================================================================
 * Self-contained SHA-256 & HMAC-SHA256 (FIPS 180-4 / RFC 2104, zero deps)
 * ========================================================================= */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} rs_sha256_ctx;

static const uint32_t rs_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rs_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void rs_sha256_transform(rs_sha256_ctx *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = ((uint32_t)data[i * 4] << 24) | ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) | (uint32_t)data[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rs_rotr32(m[i - 15], 7) ^ rs_rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rs_rotr32(m[i - 2], 17) ^ rs_rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rs_rotr32(e, 6) ^ rs_rotr32(e, 11) ^ rs_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + rs_sha256_k[i] + m[i];
        uint32_t S0 = rs_rotr32(a, 2) ^ rs_rotr32(a, 13) ^ rs_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void rs_sha256_init(rs_sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

static void rs_sha256_update(rs_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            rs_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void rs_sha256_final(rs_sha256_ctx *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[i++] = 0x80u;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0x00u;
        rs_sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0x00u;
    for (int j = 7; j >= 0; --j) {
        ctx->data[56 + (7 - j)] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xFFu);
    }
    rs_sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; ++j) {
        hash[j * 4]     = (uint8_t)((ctx->state[j] >> 24) & 0xFFu);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xFFu);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xFFu);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xFFu);
    }
}

static void rs_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    rs_sha256_ctx ctx;
    rs_sha256_init(&ctx);
    rs_sha256_update(&ctx, data, len);
    rs_sha256_final(&ctx, out);
}

static void rs_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        rs_sha256(key, key_len, k_block);
    } else {
        memcpy(k_block, key, key_len);
    }
    uint8_t o_key_pad[64], i_key_pad[64];
    for (int i = 0; i < 64; ++i) {
        o_key_pad[i] = k_block[i] ^ 0x5cu;
        i_key_pad[i] = k_block[i] ^ 0x36u;
    }
    uint8_t inner[32];
    rs_sha256_ctx ctx;
    rs_sha256_init(&ctx);
    rs_sha256_update(&ctx, i_key_pad, 64);
    rs_sha256_update(&ctx, msg, msg_len);
    rs_sha256_final(&ctx, inner);

    rs_sha256_init(&ctx);
    rs_sha256_update(&ctx, o_key_pad, 64);
    rs_sha256_update(&ctx, inner, 32);
    rs_sha256_final(&ctx, out);

    rs_secure_zero(k_block, sizeof(k_block));
    rs_secure_zero(o_key_pad, sizeof(o_key_pad));
    rs_secure_zero(i_key_pad, sizeof(i_key_pad));
    rs_secure_zero(inner, sizeof(inner));
    rs_secure_zero(&ctx, sizeof(ctx));
}

/* =========================================================================
 * Dynamic byte buffer & value representation
 * ========================================================================= */
typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} rs_buf;

static void rs_buf_free(rs_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int rs_buf_reserve(rs_buf *b, size_t extra) {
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

static int rs_buf_u8(rs_buf *b, uint8_t v) {
    if (!rs_buf_reserve(b, 1)) return 0;
    b->data[b->len++] = v;
    return 1;
}

static int rs_buf_u16(rs_buf *b, uint16_t v) {
    if (!rs_buf_reserve(b, 2)) return 0;
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)(v & 0xFFu);
    return 1;
}

static int rs_buf_u32(rs_buf *b, uint32_t v) {
    if (!rs_buf_reserve(b, 4)) return 0;
    b->data[b->len++] = (uint8_t)((v >> 24) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 16) & 0xFFu);
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)(v & 0xFFu);
    return 1;
}

static int rs_buf_u64(rs_buf *b, uint64_t v) {
    if (!rs_buf_reserve(b, 8)) return 0;
    for (int s = 56; s >= 0; s -= 8) {
        b->data[b->len++] = (uint8_t)((v >> s) & 0xFFu);
    }
    return 1;
}

static int rs_buf_bytes(rs_buf *b, const void *p, size_t n) {
    if (!rs_buf_reserve(b, n)) return 0;
    if (n > 0) memcpy(b->data + b->len, p, n);
    b->len += n;
    return 1;
}

static int rs_buf_str(rs_buf *b, const char *s, size_t n) {
    if (n > RS_MAX_PAYLOAD_LEN) return 0;
    return rs_buf_u32(b, (uint32_t)n) && rs_buf_bytes(b, s, n);
}

static uint32_t rs_read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rs_read_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

typedef struct {
    int      type; /* RUSTSQL_NULL / INTEGER / FLOAT / TEXT / BLOB */
    int64_t  i64;
    double   f64;
    uint8_t *bytes;
    size_t   len;
    char    *text_cache;
    size_t   text_cache_len;
} rs_val;

static void rs_val_clear(rs_val *v) {
    free(v->bytes);
    v->bytes = NULL;
    v->len = 0;
    free(v->text_cache);
    v->text_cache = NULL;
    v->text_cache_len = 0;
    v->type = RUSTSQL_NULL;
    v->i64 = 0;
    v->f64 = 0.0;
}

typedef struct {
    char  *name;
    rs_val val;
} rs_named_param;

typedef struct {
    char *name;
    char *decl_type;
} rs_col_def;

struct rustsql_conn {
    int       fd;
#ifdef RUSTSQL_ENABLE_TLS
    SSL_CTX  *ssl_ctx;
    SSL      *ssl;
#endif
    uint64_t  session_id;
    char     *database;
    int       default_hint;
    int       errcode;
    int       extended_errcode;
    char      errmsg[512];
    int64_t   changes;
    int64_t   last_insert_rowid;
    char      last_engine[16];
    uint64_t  last_elapsed_us;
    int       in_transaction;
};

struct rustsql_stmt {
    rustsql_conn   *conn;
    char           *sql;
    uint32_t        stmt_id;
    int             param_count;
    int             hint;
    /* Positional bindings */
    rs_val         *pos_params;
    size_t          pos_count;
    /* Named bindings */
    rs_named_param *named_params;
    size_t          named_count;
    int             use_named;
    /* Result set cache for stepping */
    int             executed;
    rs_col_def     *cols;
    size_t          col_count;
    rs_val         *cells; /* row_count * col_count */
    size_t          row_count;
    size_t          row_cap;
    size_t          row_idx;
};

static void rs_set_err_ext(rustsql_conn *c, int code, int ext_code, const char *msg) {
    if (!c) return;
    c->errcode = code;
    c->extended_errcode = ext_code;
    snprintf(c->errmsg, sizeof(c->errmsg), "%s", msg ? msg : "unknown error");
}

static void rs_set_err(rustsql_conn *c, int code, const char *msg) {
    rs_set_err_ext(c, code, code, msg);
}

static void rs_mark_broken(rustsql_conn *c) {
    if (!c) return;
#ifdef RUSTSQL_ENABLE_TLS
    if (c->ssl) {
        SSL_free(c->ssl);
        c->ssl = NULL;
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

static char *rs_strdup_n(const char *s, size_t n) {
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

/* Pure RFC 3986 percent-decoding (preserves literal '+'). Returns 1 on success. */
static int rs_url_decode(const char *src, size_t len, char *dst, size_t dst_sz) {
    if (dst_sz == 0) return 0;
    size_t di = 0;
    for (size_t i = 0; i < len; ++i) {
        if (di + 1 >= dst_sz) return 0;
        if (src[i] == '%') {
            if (i + 2 >= len) return 0;
            int hi = rs_hex_val(src[i + 1]);
            int lo = rs_hex_val(src[i + 2]);
            if (hi < 0 || lo < 0) return 0;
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
static void rs_set_tls_err(rustsql_conn *c, const char *prefix, int ssl_err) {
    unsigned long e = ERR_get_error();
    if (e != 0) {
        char ebuf[256];
        ERR_error_string_n(e, ebuf, sizeof(ebuf));
        char msg[480];
        snprintf(msg, sizeof(msg), "%s: %s", prefix, ebuf);
        rs_set_err(c, RUSTSQL_ERROR, msg);
    } else if (ssl_err == SSL_ERROR_SYSCALL && errno != 0) {
        char msg[480];
        snprintf(msg, sizeof(msg), "%s: %s", prefix, strerror(errno));
        rs_set_err(c, RUSTSQL_ERROR, msg);
    } else {
        rs_set_err(c, RUSTSQL_ERROR, prefix);
    }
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
            n = SSL_write(c->ssl, buf + sent, chunk);
            if (n <= 0) {
                int err = SSL_get_error(c->ssl, (int)n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
                if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
                rs_set_tls_err(c, "TLS write failed", err);
                rs_mark_broken(c);
                return 0;
            }
        } else
#endif
        {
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
            n = SSL_read(c->ssl, buf + got, chunk);
            if (n <= 0) {
                int err = SSL_get_error(c->ssl, (int)n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
                if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
                rs_set_tls_err(c, "TLS read failed / connection closed", err);
                rs_mark_broken(c);
                return 0;
            }
        } else
#endif
        {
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

static int rs_write_frame(rustsql_conn *c, uint8_t msg_type, uint8_t flags, const uint8_t *payload, size_t len) {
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
    if (!rs_write_all(c, hdr, 8)) return 0;
    if (len > 0 && !rs_write_all(c, payload, len)) return 0;
    return 1;
}

static int rs_read_frame(rustsql_conn *c, uint8_t *out_type, uint8_t *out_flags, uint8_t **out_payload, uint32_t *out_len) {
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

static int rs_decode_server_error(rustsql_conn *c, const uint8_t *payload, uint32_t len) {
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
    int ext_rc = sqlite_code != 0 ? (int)sqlite_code : (code ? (int)code : RUSTSQL_ERROR);
    int rc = sqlite_code != 0 ? (sqlite_code & 0xFF) : (code ? (int)code : RUSTSQL_ERROR);
    rs_set_err_ext(c, rc, ext_rc, msg);
    return rc;
}

static int rs_pack_val(rs_buf *b, const rs_val *v) {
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

static int rs_unpack_val(const uint8_t *buf, uint32_t len, uint32_t *pos, rs_val *out) {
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
            return 1;
        case 2: {
            if (len - *pos < 8u) return 0;
            uint64_t bits = rs_read_u64(buf + *pos);
            *pos += 8u;
            out->type = RUSTSQL_FLOAT;
            memcpy(&out->f64, &bits, 8);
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

/* =========================================================================
 * DSN parsing
 * ========================================================================= */
typedef struct {
    char host[256];
    char port[16];
    char user[128];
    char pass[256];
    char db[128];
    char ca_pem[512];
    int  timeout_ms;
    int  engine_hint;
    int  tls_mode; /* 0=off, 1=require, 2=insecure */
} rs_dsn;

static int rs_parse_dsn(const char *raw, rs_dsn *d) {
    memset(d, 0, sizeof(*d));
    snprintf(d->port, sizeof(d->port), "6330");
    snprintf(d->user, sizeof(d->user), "root");
    snprintf(d->db, sizeof(d->db), "default");
    d->timeout_ms = 10000;

    if (!raw || strncmp(raw, "rustsql://", 10) != 0) return 0;
    const char *p = raw + 10;
    const char *qmark = strchr(p, '?');
    const char *authority_end = qmark ? qmark : p + strlen(p);
    const char *slash = memchr(p, '/', (size_t)(authority_end - p));
    const char *hostport_end = slash ? slash : authority_end;

    /* Optional user:pass@ */
    const char *at = memchr(p, '@', (size_t)(hostport_end - p));
    const char *host_start = p;
    if (at) {
        const char *colon = memchr(p, ':', (size_t)(at - p));
        if (colon) {
            if (colon > p && !rs_url_decode(p, (size_t)(colon - p), d->user, sizeof(d->user))) return 0;
            if (!rs_url_decode(colon + 1, (size_t)(at - colon - 1), d->pass, sizeof(d->pass))) return 0;
        } else {
            if (at > p && !rs_url_decode(p, (size_t)(at - p), d->user, sizeof(d->user))) return 0;
        }
        host_start = at + 1;
    }

    /* Host[:port] including IPv6 [::1]:port */
    if (host_start >= hostport_end) return 0;
    if (*host_start == '[') {
        const char *rbr = memchr(host_start + 1, ']', (size_t)(hostport_end - host_start - 1));
        if (!rbr) return 0;
        size_t hlen = (size_t)(rbr - (host_start + 1));
        if (hlen == 0 || hlen >= sizeof(d->host)) return 0;
        memcpy(d->host, host_start + 1, hlen);
        d->host[hlen] = '\0';
        const char *after = rbr + 1;
        if (after < hostport_end) {
            if (*after != ':') return 0;
            size_t plen = (size_t)(hostport_end - (after + 1));
            if (plen == 0 || plen >= sizeof(d->port)) return 0;
            memcpy(d->port, after + 1, plen);
            d->port[plen] = '\0';
        }
    } else {
        const char *colon = memchr(host_start, ':', (size_t)(hostport_end - host_start));
        if (colon) {
            size_t hlen = (size_t)(colon - host_start);
            size_t plen = (size_t)(hostport_end - colon - 1);
            if (hlen == 0 || hlen >= sizeof(d->host) || plen >= sizeof(d->port)) return 0;
            memcpy(d->host, host_start, hlen);
            d->host[hlen] = '\0';
            if (plen > 0) {
                memcpy(d->port, colon + 1, plen);
                d->port[plen] = '\0';
            }
        } else {
            size_t hlen = (size_t)(hostport_end - host_start);
            if (hlen == 0 || hlen >= sizeof(d->host)) return 0;
            memcpy(d->host, host_start, hlen);
            d->host[hlen] = '\0';
        }
    }

    /* /database */
    if (slash && slash + 1 < authority_end) {
        const char *db_start = slash + 1;
        const char *next_slash = memchr(db_start, '/', (size_t)(authority_end - db_start));
        size_t dlen = next_slash ? (size_t)(next_slash - db_start) : (size_t)(authority_end - db_start);
        if (dlen > 0) {
            if (!rs_url_decode(db_start, dlen, d->db, sizeof(d->db))) return 0;
        }
    }

    /* Query string parameters */
    if (qmark) {
        const char *qp = qmark + 1;
        while (*qp) {
            const char *amp = strchr(qp, '&');
            size_t pair_len = amp ? (size_t)(amp - qp) : strlen(qp);
            const char *eq = memchr(qp, '=', pair_len);
            if (eq) {
                char k[64], v[512];
                if (!rs_url_decode(qp, (size_t)(eq - qp), k, sizeof(k))) return 0;
                if (!rs_url_decode(eq + 1, pair_len - (size_t)(eq - qp) - 1, v, sizeof(v))) return 0;
                if (strcmp(k, "timeout_ms") == 0) {
                    char *endp = NULL;
                    errno = 0;
                    long ms = strtol(v, &endp, 10);
                    if (errno != 0 || !endp || *endp != '\0' || ms <= 0 || ms > INT_MAX) return 0;
                    d->timeout_ms = (int)ms;
                } else if (strcmp(k, "engine") == 0) {
                    if (v[0] == '\0' || strcasecmp(v, "auto") == 0) d->engine_hint = RUSTSQL_HINT_AUTO;
                    else if (strcasecmp(v, "olap") == 0) d->engine_hint = RUSTSQL_HINT_OLAP;
                    else if (strcasecmp(v, "sqlite") == 0) d->engine_hint = RUSTSQL_HINT_SQLITE;
                    else return 0;
                } else if (strcmp(k, "tls") == 0) {
                    if (v[0] == '\0' || strcasecmp(v, "off") == 0 || strcasecmp(v, "false") == 0 || strcmp(v, "0") == 0) {
                        d->tls_mode = 0;
                    } else if (strcasecmp(v, "require") == 0 || strcasecmp(v, "on") == 0 ||
                               strcasecmp(v, "true") == 0 || strcmp(v, "1") == 0 || strcasecmp(v, "prefer") == 0) {
                        d->tls_mode = 1;
                    } else if (strcasecmp(v, "insecure") == 0) {
                        d->tls_mode = 2;
                    } else {
                        return 0;
                    }
                } else if (strcmp(k, "ca_pem") == 0) {
                    if (strlen(v) >= sizeof(d->ca_pem)) return 0;
                    snprintf(d->ca_pem, sizeof(d->ca_pem), "%s", v);
                    if (v[0] != '\0' && d->tls_mode == 0) d->tls_mode = 1;
                }
            }
            if (!amp) break;
            qp = amp + 1;
        }
    }
    return 1;
}

/* =========================================================================
 * Connection open / handshake / close
 * ========================================================================= */
int rustsql_open(const char *dsn, rustsql_conn **out_conn) {
    return rustsql_open_tls(dsn, NULL, -1, out_conn);
}

int rustsql_open_tls(const char *dsn_str, const char *ca_pem_path, int verify_peer, rustsql_conn **out_conn) {
    if (!out_conn) return RUSTSQL_MISUSE;
    *out_conn = NULL;

    rs_dsn d;
    if (!rs_parse_dsn(dsn_str, &d)) {
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(d.host, d.port, &hints, &res) != 0 || !res) {
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv;
        tv.tv_sec = d.timeout_ms / 1000;
        tv.tv_usec = (d.timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    rustsql_conn *c = (rustsql_conn *)calloc(1, sizeof(rustsql_conn));
    if (!c) {
        close(fd);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }
    c->fd = fd;
    c->default_hint = d.engine_hint;
    snprintf(c->last_engine, sizeof(c->last_engine), "SQLITE");

    const char *effective_ca = (ca_pem_path && *ca_pem_path) ? ca_pem_path : (d.ca_pem[0] ? d.ca_pem : NULL);
    int want_tls = (d.tls_mode != 0) || (effective_ca != NULL) || (verify_peer >= 0);
    if (want_tls) {
#ifdef RUSTSQL_ENABLE_TLS
        c->ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!c->ssl_ctx || SSL_CTX_set_min_proto_version(c->ssl_ctx, TLS1_2_VERSION) != 1) {
            rustsql_close(c);
            rs_secure_zero(&d, sizeof(d));
            return RUSTSQL_ERROR;
        }
        SSL_CTX_set_mode(c->ssl_ctx, SSL_MODE_AUTO_RETRY);
        int do_verify = (verify_peer >= 0) ? verify_peer : (d.tls_mode != 2);
        if (do_verify) {
            SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_PEER, NULL);
            if (effective_ca) {
                if (SSL_CTX_load_verify_locations(c->ssl_ctx, effective_ca, NULL) != 1) {
                    rustsql_close(c);
                    rs_secure_zero(&d, sizeof(d));
                    return RUSTSQL_ERROR;
                }
            } else {
                if (SSL_CTX_set_default_verify_paths(c->ssl_ctx) != 1) {
                    rustsql_close(c);
                    rs_secure_zero(&d, sizeof(d));
                    return RUSTSQL_ERROR;
                }
            }
        } else {
            SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_NONE, NULL);
        }
        c->ssl = SSL_new(c->ssl_ctx);
        if (!c->ssl) {
            rustsql_close(c);
            rs_secure_zero(&d, sizeof(d));
            return RUSTSQL_ERROR;
        }
        struct in_addr ipv4;
        struct in6_addr ipv6;
        int is_ip = (inet_pton(AF_INET, d.host, &ipv4) == 1) || (inet_pton(AF_INET6, d.host, &ipv6) == 1);
        if (!is_ip) {
            if (SSL_set_tlsext_host_name(c->ssl, d.host) != 1) {
                rustsql_close(c);
                rs_secure_zero(&d, sizeof(d));
                return RUSTSQL_ERROR;
            }
        }
        if (do_verify) {
            X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
            if (!param) {
                rustsql_close(c);
                rs_secure_zero(&d, sizeof(d));
                return RUSTSQL_ERROR;
            }
            int vok = is_ip
                ? X509_VERIFY_PARAM_set1_ip_asc(param, d.host)
                : X509_VERIFY_PARAM_set1_host(param, d.host, strlen(d.host));
            if (vok != 1) {
                rustsql_close(c);
                rs_secure_zero(&d, sizeof(d));
                return RUSTSQL_ERROR;
            }
        }
        if (SSL_set_fd(c->ssl, c->fd) != 1 || SSL_connect(c->ssl) != 1) {
            rustsql_close(c);
            rs_secure_zero(&d, sizeof(d));
            return RUSTSQL_ERROR;
        }
#else
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
#endif
    }

    /* 1. AuthHello (client_caps = 0 -> uncompressed pure stdlib) */
    rs_buf hello = {0};
    if (!rs_buf_u16(&hello, RS_PROTO_VERSION) ||
        !rs_buf_str(&hello, d.user, strlen(d.user)) ||
        !rs_buf_str(&hello, d.db, strlen(d.db)) ||
        !rs_buf_u32(&hello, 0u) ||
        !rs_write_frame(c, RS_MSG_AUTH_HELLO, 0, hello.data, hello.len)) {
        rs_buf_free(&hello);
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }
    rs_buf_free(&hello);

    /* 2. AuthChallenge */
    uint8_t mt = 0, flags = 0;
    uint8_t *payload = NULL;
    uint32_t plen = 0;
    if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }
    if (mt == RS_MSG_ERROR) {
        int rc = rs_decode_server_error(c, payload, plen);
        free(payload);
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return rc;
    }
    if (mt != RS_MSG_AUTH_CHALLENGE || plen < 32u) {
        free(payload);
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }
    uint8_t nonce[32];
    memcpy(nonce, payload, 32);
    free(payload);

    /* 3. AuthResponse = HMAC-SHA256(SHA256(password), nonce) */
    uint8_t key[32], mac[32];
    rs_sha256((const uint8_t *)d.pass, strlen(d.pass), key);
    rs_hmac_sha256(key, 32, nonce, 32, mac);
    rs_secure_zero(key, sizeof(key));
    rs_secure_zero(d.pass, sizeof(d.pass));
    if (!rs_write_frame(c, RS_MSG_AUTH_RESPONSE, 0, mac, 32)) {
        rs_secure_zero(mac, sizeof(mac));
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }
    rs_secure_zero(mac, sizeof(mac));

    /* 4. AuthOk */
    if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }
    if (mt == RS_MSG_ERROR) {
        int rc = rs_decode_server_error(c, payload, plen);
        free(payload);
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return rc;
    }
    if (mt != RS_MSG_AUTH_OK || plen < 12u) {
        free(payload);
        rustsql_close(c);
        rs_secure_zero(&d, sizeof(d));
        return RUSTSQL_ERROR;
    }
    c->session_id = rs_read_u64(payload);
    uint32_t db_len = rs_read_u32(payload + 8);
    if (db_len <= plen - 12u) {
        c->database = rs_strdup_n((const char *)(payload + 12), db_len);
    } else {
        c->database = rs_strdup_n(d.db, strlen(d.db));
    }
    free(payload);
    rs_secure_zero(&d, sizeof(d));
    if (!c->database) {
        rustsql_close(c);
        return RUSTSQL_ERROR;
    }

    *out_conn = c;
    return RUSTSQL_OK;
}

int rustsql_close(rustsql_conn *c) {
    if (!c) return RUSTSQL_OK;
#ifdef RUSTSQL_ENABLE_TLS
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
    }
    if (c->ssl_ctx) {
        SSL_CTX_free(c->ssl_ctx);
    }
#endif
    if (c->fd >= 0) close(c->fd);
    free(c->database);
    free(c);
    return RUSTSQL_OK;
}

uint64_t    rustsql_session_id(const rustsql_conn *c)      { return c ? c->session_id : 0; }
const char *rustsql_database(const rustsql_conn *c)        { return (c && c->database) ? c->database : ""; }
int         rustsql_errcode(const rustsql_conn *c)         { return c ? c->errcode : RUSTSQL_MISUSE; }
int         rustsql_extended_errcode(const rustsql_conn *c) { return c ? c->extended_errcode : RUSTSQL_MISUSE; }
const char *rustsql_errmsg(const rustsql_conn *c)          { return c ? c->errmsg : "NULL connection"; }
int64_t     rustsql_changes(const rustsql_conn *c)         { return c ? c->changes : 0; }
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

/* =========================================================================
 * Result reader & Statement implementation
 * ========================================================================= */
static void rs_stmt_clear_result(rustsql_stmt *s) {
    if (s->cols) {
        for (size_t i = 0; i < s->col_count; ++i) {
            free(s->cols[i].name);
            free(s->cols[i].decl_type);
        }
        free(s->cols);
        s->cols = NULL;
    }
    if (s->cells) {
        size_t total = s->row_count * s->col_count;
        for (size_t i = 0; i < total; ++i) rs_val_clear(&s->cells[i]);
        free(s->cells);
        s->cells = NULL;
    }
    s->col_count = 0;
    s->row_count = 0;
    s->row_cap = 0;
    s->row_idx = 0;
    s->executed = 0;
}

static int rs_read_result_into(rustsql_conn *c, rustsql_stmt *stmt) {
    if (stmt) rs_stmt_clear_result(stmt);
    int has_result_set = 0;
    for (;;) {
        uint8_t mt = 0, flags = 0;
        uint8_t *payload = NULL;
        uint32_t plen = 0;
        if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
            if (stmt) rs_stmt_clear_result(stmt);
            return RUSTSQL_ERROR;
        }

        if (mt == RS_MSG_RESULT_HEADER) {
            if (plen < 5u) {
                free(payload);
                if (stmt) rs_stmt_clear_result(stmt);
                rs_set_err(c, RUSTSQL_ERROR, "malformed ResultHeader");
                rs_mark_broken(c);
                return RUSTSQL_ERROR;
            }
            has_result_set = 1;
            snprintf(c->last_engine, sizeof(c->last_engine), "%s", payload[0] == 1 ? "OLAP" : "SQLITE");
            uint32_t cc = rs_read_u32(payload + 1);
            if (cc > (plen - 5u) / 8u) {
                free(payload);
                if (stmt) rs_stmt_clear_result(stmt);
                rs_set_err(c, RUSTSQL_ERROR, "invalid ResultHeader column count");
                rs_mark_broken(c);
                return RUSTSQL_ERROR;
            }
            uint32_t pos = 5u;
            if (stmt && cc > 0) {
                if (stmt->cols != NULL) {
                    rs_stmt_clear_result(stmt);
                }
                stmt->cols = (rs_col_def *)calloc(cc, sizeof(rs_col_def));
                if (!stmt->cols) {
                    free(payload);
                    rs_set_err(c, RUSTSQL_ERROR, "out of memory");
                    rs_mark_broken(c);
                    return RUSTSQL_ERROR;
                }
                stmt->col_count = cc;
                for (uint32_t i = 0; i < cc; ++i) {
                    if (plen - pos < 4u) goto bad_header;
                    uint32_t nl = rs_read_u32(payload + pos);
                    pos += 4u;
                    if (nl > plen - pos) goto bad_header;
                    stmt->cols[i].name = rs_strdup_n((const char *)(payload + pos), nl);
                    if (!stmt->cols[i].name) goto bad_header;
                    pos += nl;

                    if (plen - pos < 4u) goto bad_header;
                    uint32_t dl = rs_read_u32(payload + pos);
                    pos += 4u;
                    if (dl > plen - pos) goto bad_header;
                    stmt->cols[i].decl_type = rs_strdup_n((const char *)(payload + pos), dl);
                    if (!stmt->cols[i].decl_type) goto bad_header;
                    pos += dl;
                }
            }
            free(payload);
            continue;
bad_header:
            free(payload);
            rs_stmt_clear_result(stmt);
            rs_set_err(c, RUSTSQL_ERROR, "malformed ResultHeader column metadata");
            rs_mark_broken(c);
            return RUSTSQL_ERROR;
        } else if (mt == RS_MSG_ROW_CHUNK) {
            if (plen < 8u) {
                free(payload);
                if (stmt) rs_stmt_clear_result(stmt);
                rs_set_err(c, RUSTSQL_ERROR, "malformed RowChunk");
                rs_mark_broken(c);
                return RUSTSQL_ERROR;
            }
            uint32_t rc_n = rs_read_u32(payload);
            uint32_t cc_n = rs_read_u32(payload + 4);
            uint32_t pos = 8u;
            if (stmt && rc_n > 0) {
                if (!has_result_set || (size_t)cc_n != stmt->col_count) {
                    free(payload);
                    rs_stmt_clear_result(stmt);
                    rs_set_err(c, RUSTSQL_ERROR, "RowChunk column count mismatch");
                    rs_mark_broken(c);
                    return RUSTSQL_ERROR;
                }
                if (cc_n > 0) {
                    if ((uint64_t)rc_n > (uint64_t)(plen - 8u) / (uint64_t)cc_n) {
                        free(payload);
                        rs_stmt_clear_result(stmt);
                        rs_set_err(c, RUSTSQL_ERROR, "RowChunk exceeds payload size");
                        rs_mark_broken(c);
                        return RUSTSQL_ERROR;
                    }
                    if ((size_t)rc_n > SIZE_MAX - stmt->row_count) {
                        free(payload);
                        rs_stmt_clear_result(stmt);
                        rs_set_err(c, RUSTSQL_ERROR, "RowChunk row count overflow");
                        rs_mark_broken(c);
                        return RUSTSQL_ERROR;
                    }
                    size_t needed_rows = stmt->row_count + (size_t)rc_n;
                    if (needed_rows > stmt->row_cap) {
                        size_t ncap = stmt->row_cap ? stmt->row_cap : 64u;
                        while (ncap < needed_rows) {
                            if (ncap > SIZE_MAX / 2u) {
                                ncap = needed_rows;
                                break;
                            }
                            ncap *= 2u;
                        }
                        if (ncap > SIZE_MAX / (size_t)cc_n || (ncap * (size_t)cc_n) > SIZE_MAX / sizeof(rs_val)) {
                            free(payload);
                            rs_stmt_clear_result(stmt);
                            rs_set_err(c, RUSTSQL_ERROR, "RowChunk allocation overflow");
                            rs_mark_broken(c);
                            return RUSTSQL_ERROR;
                        }
                        rs_val *nc = (rs_val *)realloc(stmt->cells, ncap * (size_t)cc_n * sizeof(rs_val));
                        if (!nc) {
                            free(payload);
                            rs_stmt_clear_result(stmt);
                            rs_set_err(c, RUSTSQL_ERROR, "OOM reading rows");
                            rs_mark_broken(c);
                            return RUSTSQL_ERROR;
                        }
                        stmt->cells = nc;
                        stmt->row_cap = ncap;
                    }
                    size_t start_cell = stmt->row_count * (size_t)cc_n;
                    size_t added_cells = 0;
                    for (uint32_t r = 0; r < rc_n; ++r) {
                        size_t base = (stmt->row_count + (size_t)r) * (size_t)cc_n;
                        for (uint32_t col = 0; col < cc_n; ++col) {
                            if (!rs_unpack_val(payload, plen, &pos, &stmt->cells[base + col])) {
                                for (size_t k = 0; k < added_cells; ++k) {
                                    rs_val_clear(&stmt->cells[start_cell + k]);
                                }
                                free(payload);
                                rs_stmt_clear_result(stmt);
                                rs_set_err(c, RUSTSQL_ERROR, "truncated row value");
                                rs_mark_broken(c);
                                return RUSTSQL_ERROR;
                            }
                            added_cells++;
                        }
                    }
                    stmt->row_count += (size_t)rc_n;
                }
            }
            free(payload);
        } else if (mt == RS_MSG_RESULT_END) {
            if (plen < 33u) {
                free(payload);
                if (stmt) rs_stmt_clear_result(stmt);
                rs_set_err(c, RUSTSQL_ERROR, "malformed ResultEnd");
                rs_mark_broken(c);
                return RUSTSQL_ERROR;
            }
            snprintf(c->last_engine, sizeof(c->last_engine), "%s", payload[0] == 1 ? "OLAP" : "SQLITE");
            if (!has_result_set) {
                c->changes = (int64_t)rs_read_u64(payload + 1);
                c->last_insert_rowid = (int64_t)rs_read_u64(payload + 9);
            }
            c->last_elapsed_us = rs_read_u64(payload + 25);
            c->errcode = RUSTSQL_OK;
            c->extended_errcode = RUSTSQL_OK;
            c->errmsg[0] = '\0';
            free(payload);
            if (stmt) {
                stmt->executed = 1;
                stmt->row_idx = 0;
            }
            return RUSTSQL_OK;
        } else if (mt == RS_MSG_ERROR) {
            int rc = rs_decode_server_error(c, payload, plen);
            free(payload);
            if (stmt) rs_stmt_clear_result(stmt);
            return rc;
        } else {
            free(payload);
            if (stmt) rs_stmt_clear_result(stmt);
            rs_set_err(c, RUSTSQL_ERROR, "unexpected message in result stream");
            rs_mark_broken(c);
            return RUSTSQL_ERROR;
        }
    }
}

static const char *rs_skip_leading_comments(const char *sql) {
    while (sql && *sql) {
        while (*sql && isspace((unsigned char)*sql)) sql++;
        if (sql[0] == '-' && sql[1] == '-') {
            sql += 2;
            while (*sql && *sql != '\n') sql++;
        } else if (sql[0] == '/' && sql[1] == '*') {
            sql += 2;
            while (sql[0] && !(sql[0] == '*' && sql[1] == '/')) sql++;
            if (sql[0]) sql += 2;
        } else {
            break;
        }
    }
    return sql ? sql : "";
}

static void rs_update_tx_state(rustsql_conn *c, const char *sql) {
    if (!c || !sql) return;
    sql = rs_skip_leading_comments(sql);
    if (strncasecmp(sql, "BEGIN", 5) == 0 && (sql[5] == '\0' || isspace((unsigned char)sql[5]) || sql[5] == ';')) {
        c->in_transaction = 1;
    } else if ((strncasecmp(sql, "COMMIT", 6) == 0 && (sql[6] == '\0' || isspace((unsigned char)sql[6]) || sql[6] == ';')) ||
               (strncasecmp(sql, "END", 3) == 0 && (sql[3] == '\0' || isspace((unsigned char)sql[3]) || sql[3] == ';'))) {
        c->in_transaction = 0;
    } else if (strncasecmp(sql, "ROLLBACK", 8) == 0 && (sql[8] == '\0' || isspace((unsigned char)sql[8]) || sql[8] == ';')) {
        const char *rest = rs_skip_leading_comments(sql + 8);
        if (!(strncasecmp(rest, "TO", 2) == 0 && (rest[2] == '\0' || isspace((unsigned char)rest[2])))) {
            c->in_transaction = 0;
        }
    }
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
    int rc = rs_read_result_into(c, NULL);
    if (rc == RUSTSQL_OK) {
        rs_update_tx_state(c, sql);
        if (out_rows_affected) *out_rows_affected = c->changes;
        if (out_last_insert_rowid) *out_last_insert_rowid = c->last_insert_rowid;
    }
    return rc;
}

int rustsql_begin(rustsql_conn *c)           { return rustsql_exec(c, "BEGIN", NULL, NULL); }
int rustsql_begin_immediate(rustsql_conn *c) { return rustsql_exec(c, "BEGIN IMMEDIATE", NULL, NULL); }
int rustsql_commit(rustsql_conn *c)          { return rustsql_exec(c, "COMMIT", NULL, NULL); }
int rustsql_rollback(rustsql_conn *c)        { return rustsql_exec(c, "ROLLBACK", NULL, NULL); }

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

int rustsql_prepare(rustsql_conn *c, const char *sql, rustsql_stmt **out_stmt) {
    if (!c || !sql || !out_stmt) return RUSTSQL_MISUSE;
    *out_stmt = NULL;
    rs_buf b = {0};
    if (!rs_buf_str(&b, sql, strlen(sql)) ||
        !rs_write_frame(c, RS_MSG_PREPARE, 0, b.data, b.len)) {
        rs_buf_free(&b);
        return RUSTSQL_ERROR;
    }
    rs_buf_free(&b);

    uint8_t mt = 0, flags = 0;
    uint8_t *payload = NULL;
    uint32_t plen = 0;
    if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) return RUSTSQL_ERROR;
    if (mt == RS_MSG_ERROR) {
        int rc = rs_decode_server_error(c, payload, plen);
        free(payload);
        return rc;
    }
    if (mt != RS_MSG_PREPARE_OK || plen < 8u) {
        free(payload);
        rs_set_err(c, RUSTSQL_ERROR, "unexpected PrepareOk reply");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }
    uint32_t stmt_id = rs_read_u32(payload);
    uint32_t pcount_u32 = rs_read_u32(payload + 4);
    free(payload);
    if (pcount_u32 > 1000000u) {
        rs_set_err(c, RUSTSQL_ERROR, "invalid prepared parameter count");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }

    rustsql_stmt *s = (rustsql_stmt *)calloc(1, sizeof(rustsql_stmt));
    if (!s) {
        rs_set_err(c, RUSTSQL_ERROR, "out of memory");
        return RUSTSQL_ERROR;
    }
    s->conn = c;
    s->sql = rs_strdup_n(sql, strlen(sql));
    if (!s->sql) {
        free(s);
        rs_set_err(c, RUSTSQL_ERROR, "out of memory");
        return RUSTSQL_ERROR;
    }
    s->stmt_id = stmt_id;
    s->param_count = (int)pcount_u32;
    s->hint = c->default_hint;

    if (s->param_count > 0) {
        s->pos_params = (rs_val *)calloc((size_t)s->param_count, sizeof(rs_val));
        if (!s->pos_params) {
            free(s->sql);
            free(s);
            rs_set_err(c, RUSTSQL_ERROR, "out of memory");
            return RUSTSQL_ERROR;
        }
        s->pos_count = (size_t)s->param_count;
        for (size_t i = 0; i < s->pos_count; ++i) s->pos_params[i].type = RUSTSQL_NULL;
    }
    *out_stmt = s;
    return RUSTSQL_OK;
}

int rustsql_stmt_set_hint(rustsql_stmt *s, int hint) {
    if (!s) return RUSTSQL_MISUSE;
    s->hint = hint;
    return RUSTSQL_OK;
}

int rustsql_bind_parameter_count(const rustsql_stmt *s) {
    return s ? s->param_count : 0;
}

int rustsql_clear_bindings(rustsql_stmt *s) {
    if (!s) return RUSTSQL_MISUSE;
    for (size_t i = 0; i < s->pos_count; ++i) rs_val_clear(&s->pos_params[i]);
    for (size_t i = 0; i < s->named_count; ++i) {
        free(s->named_params[i].name);
        rs_val_clear(&s->named_params[i].val);
    }
    free(s->named_params);
    s->named_params = NULL;
    s->named_count = 0;
    s->use_named = 0;
    return RUSTSQL_OK;
}

static rs_val *rs_ensure_pos_slot(rustsql_stmt *s, int idx) {
    if (!s || idx < 1) return NULL;
    size_t i = (size_t)(idx - 1);
    if (i >= s->pos_count) {
        size_t nc = i + 1;
        rs_val *np = (rs_val *)realloc(s->pos_params, nc * sizeof(rs_val));
        if (!np) return NULL;
        for (size_t k = s->pos_count; k < nc; ++k) {
            memset(&np[k], 0, sizeof(rs_val));
            np[k].type = RUSTSQL_NULL;
        }
        s->pos_params = np;
        s->pos_count = nc;
    }
    s->use_named = 0;
    rs_val_clear(&s->pos_params[i]);
    return &s->pos_params[i];
}

static rs_val *rs_ensure_named_slot(rustsql_stmt *s, const char *name) {
    if (!s || !name || !*name) return NULL;
    s->use_named = 1;
    for (size_t i = 0; i < s->named_count; ++i) {
        if (strcmp(s->named_params[i].name, name) == 0) {
            rs_val_clear(&s->named_params[i].val);
            return &s->named_params[i].val;
        }
    }
    char *dup = rs_strdup_n(name, strlen(name));
    if (!dup) return NULL;
    rs_named_param *np = (rs_named_param *)realloc(s->named_params, (s->named_count + 1u) * sizeof(rs_named_param));
    if (!np) {
        free(dup);
        return NULL;
    }
    s->named_params = np;
    rs_named_param *slot = &s->named_params[s->named_count++];
    memset(slot, 0, sizeof(*slot));
    slot->name = dup;
    slot->val.type = RUSTSQL_NULL;
    return &slot->val;
}

int rustsql_bind_null(rustsql_stmt *s, int idx) {
    rs_val *v = rs_ensure_pos_slot(s, idx);
    return v ? RUSTSQL_OK : RUSTSQL_MISUSE;
}

int rustsql_bind_int64(rustsql_stmt *s, int idx, int64_t val) {
    rs_val *v = rs_ensure_pos_slot(s, idx);
    if (!v) return RUSTSQL_MISUSE;
    v->type = RUSTSQL_INTEGER;
    v->i64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_double(rustsql_stmt *s, int idx, double val) {
    rs_val *v = rs_ensure_pos_slot(s, idx);
    if (!v) return RUSTSQL_MISUSE;
    v->type = RUSTSQL_FLOAT;
    v->f64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_text(rustsql_stmt *s, int idx, const char *val, int nbytes) {
    rs_val *v = rs_ensure_pos_slot(s, idx);
    if (!v) return RUSTSQL_MISUSE;
    if (!val) { v->type = RUSTSQL_NULL; return RUSTSQL_OK; }
    size_t len = (nbytes < 0) ? strlen(val) : (size_t)nbytes;
    v->bytes = (uint8_t *)malloc(len + 1);
    if (!v->bytes) return RUSTSQL_ERROR;
    if (len > 0) memcpy(v->bytes, val, len);
    v->bytes[len] = '\0';
    v->len = len;
    v->type = RUSTSQL_TEXT;
    return RUSTSQL_OK;
}

int rustsql_bind_blob(rustsql_stmt *s, int idx, const void *val, int nbytes) {
    if (nbytes < 0 || (!val && nbytes > 0)) return RUSTSQL_MISUSE;
    rs_val *v = rs_ensure_pos_slot(s, idx);
    if (!v) return RUSTSQL_MISUSE;
    if (!val && nbytes == 0) { v->type = RUSTSQL_NULL; return RUSTSQL_OK; }
    size_t len = (size_t)nbytes;
    v->bytes = (uint8_t *)malloc(len + 1u);
    if (!v->bytes) return RUSTSQL_ERROR;
    if (len > 0) memcpy(v->bytes, val, len);
    v->bytes[len] = '\0';
    v->len = len;
    v->type = RUSTSQL_BLOB;
    return RUSTSQL_OK;
}

int rustsql_bind_named_null(rustsql_stmt *s, const char *name) {
    return rs_ensure_named_slot(s, name) ? RUSTSQL_OK : RUSTSQL_MISUSE;
}

int rustsql_bind_named_int64(rustsql_stmt *s, const char *name, int64_t val) {
    rs_val *v = rs_ensure_named_slot(s, name);
    if (!v) return RUSTSQL_MISUSE;
    v->type = RUSTSQL_INTEGER;
    v->i64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_named_double(rustsql_stmt *s, const char *name, double val) {
    rs_val *v = rs_ensure_named_slot(s, name);
    if (!v) return RUSTSQL_MISUSE;
    v->type = RUSTSQL_FLOAT;
    v->f64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_named_text(rustsql_stmt *s, const char *name, const char *val, int nbytes) {
    rs_val *v = rs_ensure_named_slot(s, name);
    if (!v) return RUSTSQL_MISUSE;
    if (!val) { v->type = RUSTSQL_NULL; return RUSTSQL_OK; }
    size_t len = (nbytes < 0) ? strlen(val) : (size_t)nbytes;
    v->bytes = (uint8_t *)malloc(len + 1);
    if (!v->bytes) return RUSTSQL_ERROR;
    if (len > 0) memcpy(v->bytes, val, len);
    v->bytes[len] = '\0';
    v->len = len;
    v->type = RUSTSQL_TEXT;
    return RUSTSQL_OK;
}

int rustsql_bind_named_blob(rustsql_stmt *s, const char *name, const void *val, int nbytes) {
    if (nbytes < 0 || (!val && nbytes > 0)) return RUSTSQL_MISUSE;
    rs_val *v = rs_ensure_named_slot(s, name);
    if (!v) return RUSTSQL_MISUSE;
    if (!val && nbytes == 0) { v->type = RUSTSQL_NULL; return RUSTSQL_OK; }
    size_t len = (size_t)nbytes;
    v->bytes = (uint8_t *)malloc(len + 1u);
    if (!v->bytes) return RUSTSQL_ERROR;
    if (len > 0) memcpy(v->bytes, val, len);
    v->bytes[len] = '\0';
    v->len = len;
    v->type = RUSTSQL_BLOB;
    return RUSTSQL_OK;
}

int rustsql_step(rustsql_stmt *s) {
    if (!s || !s->conn) return RUSTSQL_MISUSE;
    if (!s->executed) {
        rs_buf b = {0};
        if (!rs_buf_u32(&b, s->stmt_id) || !rs_buf_u8(&b, (uint8_t)s->hint)) {
            rs_buf_free(&b);
            rs_set_err(s->conn, RUSTSQL_ERROR, "out of memory");
            return RUSTSQL_ERROR;
        }
        if (s->use_named && s->named_count > 0) {
            if (!rs_buf_u8(&b, 2) || !rs_buf_u32(&b, (uint32_t)s->named_count)) {
                rs_buf_free(&b);
                rs_set_err(s->conn, RUSTSQL_ERROR, "out of memory");
                return RUSTSQL_ERROR;
            }
            for (size_t i = 0; i < s->named_count; ++i) {
                if (!rs_buf_str(&b, s->named_params[i].name, strlen(s->named_params[i].name)) ||
                    !rs_pack_val(&b, &s->named_params[i].val)) {
                    rs_buf_free(&b);
                    rs_set_err(s->conn, RUSTSQL_ERROR, "failed encoding named parameters");
                    return RUSTSQL_ERROR;
                }
            }
        } else if (s->pos_count > 0) {
            if (!rs_buf_u8(&b, 1) || !rs_buf_u32(&b, (uint32_t)s->pos_count)) {
                rs_buf_free(&b);
                rs_set_err(s->conn, RUSTSQL_ERROR, "out of memory");
                return RUSTSQL_ERROR;
            }
            for (size_t i = 0; i < s->pos_count; ++i) {
                if (!rs_pack_val(&b, &s->pos_params[i])) {
                    rs_buf_free(&b);
                    rs_set_err(s->conn, RUSTSQL_ERROR, "failed encoding positional parameters");
                    return RUSTSQL_ERROR;
                }
            }
        } else {
            if (!rs_buf_u8(&b, 0)) {
                rs_buf_free(&b);
                rs_set_err(s->conn, RUSTSQL_ERROR, "out of memory");
                return RUSTSQL_ERROR;
            }
        }
        int ok = rs_write_frame(s->conn, RS_MSG_EXECUTE, 0, b.data, b.len);
        rs_buf_free(&b);
        if (!ok) return RUSTSQL_ERROR;
        int rc = rs_read_result_into(s->conn, s);
        if (rc != RUSTSQL_OK) return rc;
        rs_update_tx_state(s->conn, s->sql);
    } else {
        s->row_idx++;
    }
    if (s->row_idx < s->row_count) return RUSTSQL_ROW;
    return RUSTSQL_DONE;
}

int rustsql_reset(rustsql_stmt *s) {
    if (!s) return RUSTSQL_MISUSE;
    rs_stmt_clear_result(s);
    return RUSTSQL_OK;
}

int rustsql_finalize(rustsql_stmt *s) {
    if (!s) return RUSTSQL_OK;
    if (s->conn && s->conn->fd >= 0) {
        uint8_t p[4] = {
            (uint8_t)((s->stmt_id >> 24) & 0xFFu),
            (uint8_t)((s->stmt_id >> 16) & 0xFFu),
            (uint8_t)((s->stmt_id >> 8) & 0xFFu),
            (uint8_t)(s->stmt_id & 0xFFu)
        };
        (void)rs_write_frame(s->conn, RS_MSG_CLOSE_STMT, 0, p, 4);
    }
    rs_stmt_clear_result(s);
    rustsql_clear_bindings(s);
    free(s->pos_params);
    free(s->sql);
    free(s);
    return RUSTSQL_OK;
}

static const rs_val *rs_cur_cell(const rustsql_stmt *s, int col) {
    if (!s || !s->executed || s->row_idx >= s->row_count) return NULL;
    if (col < 0 || (size_t)col >= s->col_count) return NULL;
    return &s->cells[s->row_idx * s->col_count + (size_t)col];
}

int rustsql_column_count(const rustsql_stmt *s) {
    return s ? (int)s->col_count : 0;
}

const char *rustsql_column_name(const rustsql_stmt *s, int col) {
    if (!s || col < 0 || (size_t)col >= s->col_count) return NULL;
    return s->cols[col].name;
}

const char *rustsql_column_decltype(const rustsql_stmt *s, int col) {
    if (!s || col < 0 || (size_t)col >= s->col_count) return NULL;
    return s->cols[col].decl_type;
}

int rustsql_column_type(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    return v ? v->type : RUSTSQL_NULL;
}

int64_t rustsql_column_int64(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v) return 0;
    if (v->type == RUSTSQL_INTEGER) return v->i64;
    if (v->type == RUSTSQL_FLOAT) return (int64_t)v->f64;
    if (v->type == RUSTSQL_TEXT && v->bytes) return strtoll((const char *)v->bytes, NULL, 10);
    return 0;
}

double rustsql_column_double(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v) return 0.0;
    if (v->type == RUSTSQL_FLOAT) return v->f64;
    if (v->type == RUSTSQL_INTEGER) return (double)v->i64;
    if (v->type == RUSTSQL_TEXT && v->bytes) return strtod((const char *)v->bytes, NULL);
    return 0.0;
}

static const char *rs_val_ensure_text(rs_val *v) {
    if (!v || v->type == RUSTSQL_NULL) return NULL;
    if (v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) return (const char *)v->bytes;
    if (!v->text_cache) {
        char buf[64];
        int n = 0;
        if (v->type == RUSTSQL_INTEGER) {
            n = snprintf(buf, sizeof(buf), "%lld", (long long)v->i64);
        } else if (v->type == RUSTSQL_FLOAT) {
            n = snprintf(buf, sizeof(buf), "%.17g", v->f64);
        }
        if (n < 0) return NULL;
        size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1u;
        v->text_cache = rs_strdup_n(buf, len);
        if (!v->text_cache) return NULL;
        v->text_cache_len = len;
    }
    return v->text_cache;
}

const char *rustsql_column_text(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    return rs_val_ensure_text((rs_val *)v);
}

const void *rustsql_column_blob(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v || v->type == RUSTSQL_NULL) return NULL;
    if (v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) return v->bytes;
    return rs_val_ensure_text((rs_val *)v);
}

int rustsql_column_bytes(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v || v->type == RUSTSQL_NULL) return 0;
    if (v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) return (int)v->len;
    if (rs_val_ensure_text((rs_val *)v)) return (int)v->text_cache_len;
    return 0;
}

/* =========================================================================
 * Online Snapshot & Backup (DumpDb / DumpChunk)
 * ========================================================================= */
int rustsql_serialize(rustsql_conn *c, uint8_t **out_bytes, size_t *out_len) {
    if (!c || !out_bytes || !out_len) return RUSTSQL_MISUSE;
    *out_bytes = NULL;
    *out_len = 0;

    if (!rs_write_frame(c, RS_MSG_DUMP_DB, 0, NULL, 0)) return RUSTSQL_ERROR;
    rs_buf all = {0};
    for (;;) {
        uint8_t mt = 0, flags = 0;
        uint8_t *payload = NULL;
        uint32_t plen = 0;
        if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
            rs_buf_free(&all);
            return RUSTSQL_ERROR;
        }
        if (mt == RS_MSG_ERROR) {
            int rc = rs_decode_server_error(c, payload, plen);
            free(payload);
            rs_buf_free(&all);
            return rc;
        }
        if (mt != RS_MSG_DUMP_CHUNK) {
            free(payload);
            rs_buf_free(&all);
            rs_set_err(c, RUSTSQL_ERROR, "unexpected message during DumpDb");
            rs_mark_broken(c);
            return RUSTSQL_ERROR;
        }
        if (plen > 0 && !rs_buf_bytes(&all, payload, plen)) {
            free(payload);
            rs_buf_free(&all);
            rs_set_err(c, RUSTSQL_ERROR, "OOM during DumpDb");
            rs_mark_broken(c);
            return RUSTSQL_ERROR;
        }
        free(payload);
        if ((flags & RS_FLAG_MORE) == 0) break;
    }
    *out_bytes = all.data;
    *out_len = all.len;
    return RUSTSQL_OK;
}

int rustsql_backup(rustsql_conn *c, const char *dest_path) {
    if (!c || !dest_path || !*dest_path) return RUSTSQL_MISUSE;

    static unsigned long backup_seq = 0;
    size_t dlen = strlen(dest_path);
    char *tmp_path = (char *)malloc(dlen + 64u);
    if (!tmp_path) {
        rs_set_err(c, RUSTSQL_ERROR, "out of memory");
        return RUSTSQL_ERROR;
    }
    snprintf(tmp_path, dlen + 64u, "%s.rustsql.%ld.%lu.tmp",
             dest_path, (long)getpid(), ++backup_seq);

    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) {
        free(tmp_path);
        rs_set_err(c, RUSTSQL_ERROR, "failed opening backup temp file");
        return RUSTSQL_ERROR;
    }

    if (!rs_write_frame(c, RS_MSG_DUMP_DB, 0, NULL, 0)) {
        fclose(fp);
        remove(tmp_path);
        free(tmp_path);
        return RUSTSQL_ERROR;
    }

    int rc = RUSTSQL_OK;
    for (;;) {
        uint8_t mt = 0, flags = 0;
        uint8_t *payload = NULL;
        uint32_t plen = 0;
        if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
            rc = RUSTSQL_ERROR;
            break;
        }
        if (mt == RS_MSG_ERROR) {
            rc = rs_decode_server_error(c, payload, plen);
            free(payload);
            break;
        }
        if (mt != RS_MSG_DUMP_CHUNK) {
            free(payload);
            rs_set_err(c, RUSTSQL_ERROR, "unexpected message during DumpDb");
            rs_mark_broken(c);
            rc = RUSTSQL_ERROR;
            break;
        }
        if (plen > 0 && fwrite(payload, 1, plen, fp) != plen) {
            free(payload);
            rs_set_err(c, RUSTSQL_ERROR, "failed writing backup file");
            /* Drain or close connection since remaining DumpChunks may still be in flight */
            if ((flags & RS_FLAG_MORE) != 0) rs_mark_broken(c);
            rc = RUSTSQL_ERROR;
            break;
        }
        free(payload);
        if ((flags & RS_FLAG_MORE) == 0) break;
    }

    if (rc != RUSTSQL_OK) {
        fclose(fp);
        remove(tmp_path);
        free(tmp_path);
        return rc;
    }

    if (fflush(fp) != 0 || fsync(fileno(fp)) != 0 || fclose(fp) != 0) {
        remove(tmp_path);
        free(tmp_path);
        rs_set_err(c, RUSTSQL_ERROR, "failed flushing/closing backup file");
        return RUSTSQL_ERROR;
    }

    if (rename(tmp_path, dest_path) != 0) {
        remove(tmp_path);
        free(tmp_path);
        rs_set_err(c, RUSTSQL_ERROR, "failed renaming backup file");
        return RUSTSQL_ERROR;
    }
    free(tmp_path);
    return RUSTSQL_OK;
}

void rustsql_free(void *ptr) {
    free(ptr);
}
