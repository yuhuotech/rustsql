#ifndef RUSTSQL_SQLITE3_H
#define RUSTSQL_SQLITE3_H

#include "rustsql.h"
#include <sqlite3.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Dual-mode SQLite3 C API drop-in:
 * - Local paths / ":memory:" -> delegates transparently to real libsqlite3.
 * - "rustsql://user:pass@host:6330/db" -> connects remotely to RustSQL over TCP/TLS.
 *
 * Define `#define RUSTSQL_DROPIN_SQLITE3` before including this header to transparently
 * redirect standard `sqlite3_*` calls in existing C codebases.
 */
typedef struct rsqlite3      rsqlite3;
typedef struct rsqlite3_stmt rsqlite3_stmt;

typedef int (*rsqlite3_callback)(void *, int, char **, char **);

int rsqlite3_open(const char *filename, rsqlite3 **ppDb);
int rsqlite3_open_v2(const char *filename, rsqlite3 **ppDb, int flags, const char *zVfs);
int rsqlite3_close(rsqlite3 *db);
int rsqlite3_close_v2(rsqlite3 *db);
int rsqlite3_is_remote(const rsqlite3 *db);

int rsqlite3_exec(rsqlite3 *db, const char *sql, rsqlite3_callback callback, void *arg, char **errmsg);

int rsqlite3_prepare_v2(rsqlite3 *db, const char *zSql, int nByte, rsqlite3_stmt **ppStmt, const char **pzTail);
int rsqlite3_prepare_v3(rsqlite3 *db, const char *zSql, int nByte, unsigned int prepFlags, rsqlite3_stmt **ppStmt, const char **pzTail);

int rsqlite3_bind_parameter_count(rsqlite3_stmt *stmt);
int rsqlite3_bind_parameter_index(rsqlite3_stmt *stmt, const char *zName);
const char *rsqlite3_bind_parameter_name(rsqlite3_stmt *stmt, int idx);
int rsqlite3_stmt_readonly(rsqlite3_stmt *stmt);
const char *rsqlite3_sql(rsqlite3_stmt *stmt);
int rsqlite3_clear_bindings(rsqlite3_stmt *stmt);
int rsqlite3_bind_null(rsqlite3_stmt *stmt, int idx);
int rsqlite3_bind_int(rsqlite3_stmt *stmt, int idx, int val);
int rsqlite3_bind_int64(rsqlite3_stmt *stmt, int idx, sqlite3_int64 val);
int rsqlite3_bind_double(rsqlite3_stmt *stmt, int idx, double val);
int rsqlite3_bind_text(rsqlite3_stmt *stmt, int idx, const char *val, int nbytes, void (*dtor)(void *));
int rsqlite3_bind_blob(rsqlite3_stmt *stmt, int idx, const void *val, int nbytes, void (*dtor)(void *));

int rsqlite3_step(rsqlite3_stmt *stmt);
int rsqlite3_reset(rsqlite3_stmt *stmt);
int rsqlite3_finalize(rsqlite3_stmt *stmt);

int                  rsqlite3_column_count(rsqlite3_stmt *stmt);
const char          *rsqlite3_column_name(rsqlite3_stmt *stmt, int col);
const char          *rsqlite3_column_decltype(rsqlite3_stmt *stmt, int col);
int                  rsqlite3_column_type(rsqlite3_stmt *stmt, int col);
int                  rsqlite3_column_int(rsqlite3_stmt *stmt, int col);
sqlite3_int64        rsqlite3_column_int64(rsqlite3_stmt *stmt, int col);
double               rsqlite3_column_double(rsqlite3_stmt *stmt, int col);
const unsigned char *rsqlite3_column_text(rsqlite3_stmt *stmt, int col);
const void          *rsqlite3_column_blob(rsqlite3_stmt *stmt, int col);
int                  rsqlite3_column_bytes(rsqlite3_stmt *stmt, int col);

int           rsqlite3_changes(rsqlite3 *db);
int           rsqlite3_total_changes(rsqlite3 *db);
sqlite3_int64 rsqlite3_last_insert_rowid(rsqlite3 *db);
int           rsqlite3_errcode(rsqlite3 *db);
int           rsqlite3_extended_errcode(rsqlite3 *db);
const char   *rsqlite3_errmsg(rsqlite3 *db);
int           rsqlite3_get_autocommit(rsqlite3 *db);
int           rsqlite3_busy_timeout(rsqlite3 *db, int ms);
void          rsqlite3_free(void *ptr);

/* Online snapshot & backup working identically in BOTH local and remote modes */
int rsqlite3_serialize_db(rsqlite3 *db, uint8_t **out_bytes, size_t *out_len);
int rsqlite3_backup_to_file(rsqlite3 *db, const char *dest_path);

#ifdef __cplusplus
}
#endif

/* Optional drop-in macro layer for existing C code using standard sqlite3_* symbols */
#ifdef RUSTSQL_DROPIN_SQLITE3
#define sqlite3                     rsqlite3
#define sqlite3_stmt                rsqlite3_stmt
#define sqlite3_open                rsqlite3_open
#define sqlite3_open_v2             rsqlite3_open_v2
#define sqlite3_close               rsqlite3_close
#define sqlite3_close_v2            rsqlite3_close_v2
#define sqlite3_exec                rsqlite3_exec
#define sqlite3_prepare_v2          rsqlite3_prepare_v2
#define sqlite3_prepare_v3          rsqlite3_prepare_v3
#define sqlite3_bind_parameter_count rsqlite3_bind_parameter_count
#define sqlite3_bind_parameter_index rsqlite3_bind_parameter_index
#define sqlite3_bind_parameter_name  rsqlite3_bind_parameter_name
#define sqlite3_stmt_readonly        rsqlite3_stmt_readonly
#define sqlite3_sql                  rsqlite3_sql
#define sqlite3_clear_bindings      rsqlite3_clear_bindings
#define sqlite3_bind_null           rsqlite3_bind_null
#define sqlite3_bind_int            rsqlite3_bind_int
#define sqlite3_bind_int64          rsqlite3_bind_int64
#define sqlite3_bind_double         rsqlite3_bind_double
#define sqlite3_bind_text           rsqlite3_bind_text
#define sqlite3_bind_blob           rsqlite3_bind_blob
#define sqlite3_step                rsqlite3_step
#define sqlite3_reset               rsqlite3_reset
#define sqlite3_finalize            rsqlite3_finalize
#define sqlite3_column_count        rsqlite3_column_count
#define sqlite3_column_name         rsqlite3_column_name
#define sqlite3_column_decltype     rsqlite3_column_decltype
#define sqlite3_column_type         rsqlite3_column_type
#define sqlite3_column_int          rsqlite3_column_int
#define sqlite3_column_int64        rsqlite3_column_int64
#define sqlite3_column_double       rsqlite3_column_double
#define sqlite3_column_text         rsqlite3_column_text
#define sqlite3_column_blob         rsqlite3_column_blob
#define sqlite3_column_bytes        rsqlite3_column_bytes
#define sqlite3_changes             rsqlite3_changes
#define sqlite3_total_changes       rsqlite3_total_changes
#define sqlite3_last_insert_rowid   rsqlite3_last_insert_rowid
#define sqlite3_errcode             rsqlite3_errcode
#define sqlite3_extended_errcode    rsqlite3_extended_errcode
#define sqlite3_errmsg              rsqlite3_errmsg
#define sqlite3_get_autocommit      rsqlite3_get_autocommit
#define sqlite3_busy_timeout        rsqlite3_busy_timeout
#define sqlite3_free                rsqlite3_free
#endif

#endif /* RUSTSQL_SQLITE3_H */
