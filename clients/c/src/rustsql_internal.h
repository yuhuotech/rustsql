#ifndef RUSTSQL_INTERNAL_H
#define RUSTSQL_INTERNAL_H

#include "rustsql.h"

#include <stddef.h>
#include <stdint.h>

#ifdef RUSTSQL_ENABLE_TLS
#include <openssl/bio.h>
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

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} rs_buf;

typedef struct {
    int      type; /* RUSTSQL_NULL / INTEGER / FLOAT / TEXT / BLOB */
    int64_t  i64;
    double   f64;
    uint8_t *bytes;
    size_t   len;
    char     num_text[32];
    uint8_t  num_text_len;
} rs_val;

typedef struct {
    char  *name;
    rs_val val;
} rs_named_param;

typedef struct {
    char *name;
    char *decl_type;
} rs_col_def;

#define RS_MAX_DSN_ENDPOINTS 16

typedef struct {
    char host[256];
    char port[16];
} rs_dsn_endpoint;

typedef struct {
    char host[256];
    char port[16];
    rs_dsn_endpoint endpoints[RS_MAX_DSN_ENDPOINTS];
    size_t endpoint_count;
    char user[128];
    char pass[256];
    char db[128];
    char ca_pem[512];
    int  timeout_ms;
    int  engine_hint;
    int  tls_mode; /* 0=off, 1=require, 2=insecure, 3=prefer */
} rs_dsn;

struct rustsql_conn {
    int            fd;
#ifdef RUSTSQL_ENABLE_TLS
    SSL_CTX       *ssl_ctx;
    SSL           *ssl;
    BIO_METHOD    *bio_meth;
    int            tls_connected;
#endif
    uint64_t       session_id;
    char          *database;
    int            default_hint;
    int            errcode;
    int            extended_errcode;
    char           errmsg[512];
    int64_t        changes;
    int64_t        total_changes;
    int64_t        last_insert_rowid;
    char           last_engine[16];
    uint64_t       last_elapsed_us;
    int            in_transaction;
    int            tx_explicit;
    char         **savepoints;
    size_t         savepoint_count;
    size_t         savepoint_cap;
    rustsql_stmt  *stmts_head;
    size_t         active_stmt_count;
};

struct rustsql_stmt {
    rustsql_conn   *conn;
    rustsql_stmt   *prev;
    rustsql_stmt   *next;
    char           *sql;
    uint32_t        stmt_id;
    int             param_count;
    char          **param_names;
    size_t          param_name_count;
    int             hint;
    /* Positional bindings */
    rs_val         *pos_params;
    size_t          pos_count;
    size_t          pos_cap;
    int             pos_bound;
    /* Named bindings */
    rs_named_param *named_params;
    size_t          named_count;
    int             use_named;
    /* Result set cache for stepping */
    int             executed;
    int             done;
    rs_col_def     *cols;
    size_t          col_count;
    rs_val         *cells; /* row_count * col_count */
    size_t          row_count;
    size_t          row_cap;
    size_t          row_idx;
};

/* rs_crypto.c */
void rs_secure_zero(void *ptr, size_t len);
void rs_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void rs_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]);

/* rs_wire.c */
void     rs_buf_free(rs_buf *b);
int      rs_buf_reserve(rs_buf *b, size_t extra);
int      rs_buf_u8(rs_buf *b, uint8_t v);
int      rs_buf_u16(rs_buf *b, uint16_t v);
int      rs_buf_u32(rs_buf *b, uint32_t v);
int      rs_buf_u64(rs_buf *b, uint64_t v);
int      rs_buf_bytes(rs_buf *b, const void *p, size_t n);
int      rs_buf_str(rs_buf *b, const char *s, size_t n);
uint32_t rs_read_u32(const uint8_t *p);
uint64_t rs_read_u64(const uint8_t *p);

void     rs_val_clear(rs_val *v);
void     rs_val_format_num(rs_val *v);
void     rs_set_err_ext(rustsql_conn *c, int code, int ext_code, const char *msg);
void     rs_set_err(rustsql_conn *c, int code, const char *msg);
void     rs_mark_broken(rustsql_conn *c);
char    *rs_strdup_n(const char *s, size_t n);
int      rs_url_decode(const char *src, size_t len, char *dst, size_t dst_sz);
void     rs_write_errbuf(char *errbuf, size_t errbuf_len, const char *msg);
void     rs_strerror_r(int errnum, char *buf, size_t sz);
double   rs_strtod_c(const char *s);

#ifdef RUSTSQL_ENABLE_TLS
void     rs_format_tls_err(const char *prefix, int ssl_err, char *out, size_t out_sz);
int      rs_attach_tls_bio(rustsql_conn *c, char *errbuf, size_t errbuf_len);
#endif

int      rs_write_frame(rustsql_conn *c, uint8_t msg_type, uint8_t flags, const uint8_t *payload, size_t len);
int      rs_read_frame(rustsql_conn *c, uint8_t *out_type, uint8_t *out_flags, uint8_t **out_payload, uint32_t *out_len);
int      rs_decode_server_error(rustsql_conn *c, const uint8_t *payload, uint32_t len);
int      rs_pack_val(rs_buf *b, const rs_val *v);
int      rs_unpack_val(const uint8_t *buf, uint32_t len, uint32_t *pos, rs_val *out);

/* rs_sql.c */
size_t   rs_skip_ws_comments_n(const char *sql, size_t pos, size_t len);
size_t   rs_skip_quoted(const char *sql, size_t pos, size_t len);
size_t   rs_stmt_span(const char *sql, size_t len);
int      rs_is_empty_stmt(const char *sql, size_t len);
void     rs_clear_savepoints(rustsql_conn *c);
void     rs_update_tx_state(rustsql_conn *c, const char *sql);
void     rs_mark_tx_if_failed_multi_stmt(rustsql_conn *c, const char *sql);
void     rs_collect_stmt_params(rustsql_stmt *s);

/* rs_stmt.c */
void     rs_stmt_clear_result(rustsql_stmt *s);
int      rs_read_result_into(rustsql_conn *c, rustsql_stmt *stmt, int *out_has_result_set);

#endif /* RUSTSQL_INTERNAL_H */
