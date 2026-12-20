#ifndef RUSTSQL_H
#define RUSTSQL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes aligned with SQLite C API conventions */
#define RUSTSQL_OK         0
#define RUSTSQL_ERROR      1
#define RUSTSQL_BUSY       5
#define RUSTSQL_NOMEM      7
#define RUSTSQL_READONLY   8
#define RUSTSQL_CONSTRAINT 19
#define RUSTSQL_MISUSE     21
#define RUSTSQL_RANGE      25
#define RUSTSQL_ROW        100
#define RUSTSQL_DONE       101

/* Storage value types aligned with SQLite C API */
#define RUSTSQL_INTEGER    1
#define RUSTSQL_FLOAT      2
#define RUSTSQL_TEXT       3
#define RUSTSQL_BLOB       4
#define RUSTSQL_NULL       5

/* Engine routing hints */
#define RUSTSQL_HINT_AUTO   0
#define RUSTSQL_HINT_OLAP   1
#define RUSTSQL_HINT_SQLITE 2

typedef struct rustsql_conn rustsql_conn;
typedef struct rustsql_stmt rustsql_stmt;

/* --- Connection lifecycle --- */
int rustsql_open(const char *dsn, rustsql_conn **out_conn);
int rustsql_open_ex(const char *dsn, rustsql_conn **out_conn, char *errbuf, size_t errbuf_len);
int rustsql_open_tls(const char *dsn, const char *ca_pem_path, int verify_peer, rustsql_conn **out_conn);
int rustsql_open_tls_ex(const char *dsn, const char *ca_pem_path, int verify_peer, rustsql_conn **out_conn, char *errbuf, size_t errbuf_len);
int rustsql_close(rustsql_conn *conn);
size_t rustsql_active_stmt_count(const rustsql_conn *conn);

int rustsql_ping(rustsql_conn *conn);
int rustsql_use_database(rustsql_conn *conn, const char *database);

uint64_t    rustsql_session_id(const rustsql_conn *conn);
const char *rustsql_database(const rustsql_conn *conn);
int         rustsql_errcode(const rustsql_conn *conn);
int         rustsql_extended_errcode(const rustsql_conn *conn);
const char *rustsql_errmsg(const rustsql_conn *conn);
int64_t     rustsql_changes(const rustsql_conn *conn);
int64_t     rustsql_total_changes(const rustsql_conn *conn);
int64_t     rustsql_last_insert_rowid(const rustsql_conn *conn);
const char *rustsql_last_engine(const rustsql_conn *conn);
uint64_t    rustsql_last_elapsed_us(const rustsql_conn *conn);
int         rustsql_in_transaction(const rustsql_conn *conn);

/* --- Direct SQL execution --- */
int rustsql_exec(rustsql_conn *conn, const char *sql, int64_t *out_rows_affected, int64_t *out_last_insert_rowid);

/* --- Transactions & Savepoints --- */
int rustsql_begin(rustsql_conn *conn);
int rustsql_begin_immediate(rustsql_conn *conn);
int rustsql_commit(rustsql_conn *conn);
int rustsql_rollback(rustsql_conn *conn);
int rustsql_savepoint(rustsql_conn *conn, const char *name);
int rustsql_release_savepoint(rustsql_conn *conn, const char *name);
int rustsql_rollback_to_savepoint(rustsql_conn *conn, const char *name);

/* --- Prepared Statements --- */
int         rustsql_prepare(rustsql_conn *conn, const char *sql, rustsql_stmt **out_stmt);
int         rustsql_stmt_set_hint(rustsql_stmt *stmt, int hint);
int         rustsql_bind_parameter_count(const rustsql_stmt *stmt);
int         rustsql_bind_parameter_index(const rustsql_stmt *stmt, const char *name);
const char *rustsql_bind_parameter_name(const rustsql_stmt *stmt, int idx);
const char *rustsql_stmt_sql(const rustsql_stmt *stmt);
int         rustsql_stmt_readonly(const rustsql_stmt *stmt);
int         rustsql_is_readonly_sql(const char *sql);
int         rustsql_clear_bindings(rustsql_stmt *stmt);

/* 1-based positional parameter binding (matches sqlite3_bind_*) */
int rustsql_bind_null(rustsql_stmt *stmt, int idx);
int rustsql_bind_int64(rustsql_stmt *stmt, int idx, int64_t val);
int rustsql_bind_double(rustsql_stmt *stmt, int idx, double val);
int rustsql_bind_text(rustsql_stmt *stmt, int idx, const char *val, int nbytes);
int rustsql_bind_blob(rustsql_stmt *stmt, int idx, const void *val, int nbytes);

/* Named parameter binding (e.g. "id" or ":id") */
int rustsql_bind_named_null(rustsql_stmt *stmt, const char *name);
int rustsql_bind_named_int64(rustsql_stmt *stmt, const char *name, int64_t val);
int rustsql_bind_named_double(rustsql_stmt *stmt, const char *name, double val);
int rustsql_bind_named_text(rustsql_stmt *stmt, const char *name, const char *val, int nbytes);
int rustsql_bind_named_blob(rustsql_stmt *stmt, const char *name, const void *val, int nbytes);

/* Stepping & resetting */
int         rustsql_step(rustsql_stmt *stmt);
int         rustsql_reset(rustsql_stmt *stmt);
int         rustsql_finalize(rustsql_stmt *stmt);
rustsql_conn *rustsql_stmt_conn(const rustsql_stmt *stmt);
const char *rustsql_stmt_errmsg(const rustsql_stmt *stmt);

/* 0-based result column inspection (matches sqlite3_column_*) */
int         rustsql_column_count(const rustsql_stmt *stmt);
const char *rustsql_column_name(const rustsql_stmt *stmt, int col);
const char *rustsql_column_decltype(const rustsql_stmt *stmt, int col);
int         rustsql_column_type(const rustsql_stmt *stmt, int col);
int64_t     rustsql_column_int64(const rustsql_stmt *stmt, int col);
double      rustsql_column_double(const rustsql_stmt *stmt, int col);
const char *rustsql_column_text(const rustsql_stmt *stmt, int col);
const void *rustsql_column_blob(const rustsql_stmt *stmt, int col);
int         rustsql_column_bytes(const rustsql_stmt *stmt, int col);

/* --- Online SQLite Snapshot & Backup (DumpDb) --- */
int  rustsql_serialize(rustsql_conn *conn, uint8_t **out_bytes, size_t *out_len);
int  rustsql_backup(rustsql_conn *conn, const char *dest_path);
void rustsql_free(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* RUSTSQL_H */
