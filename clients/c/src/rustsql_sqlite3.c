#define _POSIX_C_SOURCE 200809L

#include "rustsql_sqlite3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct rsqlite3 {
    int           is_remote;
    sqlite3      *local;
    rustsql_conn *remote;
};

struct rsqlite3_stmt {
    int           is_remote;
    sqlite3_stmt *local;
    rustsql_stmt *remote;
};

static int is_rustsql_dsn(const char *filename) {
    return filename && strncmp(filename, "rustsql://", 10) == 0;
}

int rsqlite3_open(const char *filename, rsqlite3 **ppDb) {
    return rsqlite3_open_v2(filename, ppDb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
}

int rsqlite3_open_v2(const char *filename, rsqlite3 **ppDb, int flags, const char *zVfs) {
    if (!ppDb) return SQLITE_MISUSE;
    *ppDb = NULL;
    rsqlite3 *db = (rsqlite3 *)calloc(1, sizeof(rsqlite3));
    if (!db) return SQLITE_NOMEM;

    if (is_rustsql_dsn(filename)) {
        db->is_remote = 1;
        int rc = rustsql_open(filename, &db->remote);
        if (rc != RUSTSQL_OK) {
            free(db);
            return rc;
        }
    } else {
        db->is_remote = 0;
        int rc = sqlite3_open_v2(filename, &db->local, flags, zVfs);
        if (rc != SQLITE_OK) {
            if (db->local) sqlite3_close(db->local);
            free(db);
            return rc;
        }
    }
    *ppDb = db;
    return SQLITE_OK;
}

int rsqlite3_close(rsqlite3 *db) {
    if (!db) return SQLITE_OK;
    int rc = db->is_remote ? rustsql_close(db->remote) : sqlite3_close(db->local);
    free(db);
    return rc;
}

int rsqlite3_close_v2(rsqlite3 *db) {
    if (!db) return SQLITE_OK;
    int rc = db->is_remote ? rustsql_close(db->remote) : sqlite3_close_v2(db->local);
    free(db);
    return rc;
}

int rsqlite3_is_remote(const rsqlite3 *db) {
    return db ? db->is_remote : 0;
}

int rsqlite3_exec(rsqlite3 *db, const char *sql, rsqlite3_callback callback, void *arg, char **errmsg) {
    if (!db || !sql) return SQLITE_MISUSE;
    if (errmsg) *errmsg = NULL;
    if (!db->is_remote) {
        return sqlite3_exec(db->local, sql, callback, arg, errmsg);
    }
    if (!callback) {
        int rc = rustsql_exec(db->remote, sql, NULL, NULL);
        if (rc != RUSTSQL_OK && errmsg) {
            const char *m = rustsql_errmsg(db->remote);
            size_t n = strlen(m);
            *errmsg = (char *)malloc(n + 1);
            if (*errmsg) memcpy(*errmsg, m, n + 1);
        }
        return rc;
    }

    rustsql_stmt *stmt = NULL;
    int rc = rustsql_prepare(db->remote, sql, &stmt);
    if (rc != RUSTSQL_OK) {
        if (errmsg) {
            const char *m = rustsql_errmsg(db->remote);
            size_t n = strlen(m);
            *errmsg = (char *)malloc(n + 1);
            if (*errmsg) memcpy(*errmsg, m, n + 1);
        }
        return rc;
    }
    while ((rc = rustsql_step(stmt)) == RUSTSQL_ROW) {
        int ncols = rustsql_column_count(stmt);
        char **vals = (char **)calloc((size_t)ncols, sizeof(char *));
        char **cols = (char **)calloc((size_t)ncols, sizeof(char *));
        for (int i = 0; i < ncols; ++i) {
            cols[i] = (char *)rustsql_column_name(stmt, i);
            int t = rustsql_column_type(stmt, i);
            if (t == RUSTSQL_NULL) {
                vals[i] = NULL;
            } else if (t == RUSTSQL_INTEGER) {
                char buf[64];
                snprintf(buf, sizeof(buf), "%lld", (long long)rustsql_column_int64(stmt, i));
                vals[i] = strdup(buf);
            } else if (t == RUSTSQL_FLOAT) {
                char buf[64];
                snprintf(buf, sizeof(buf), "%.17g", rustsql_column_double(stmt, i));
                vals[i] = strdup(buf);
            } else {
                const char *txt = rustsql_column_text(stmt, i);
                vals[i] = txt ? strdup(txt) : strdup("");
            }
        }
        int cb_rc = callback(arg, ncols, vals, cols);
        for (int i = 0; i < ncols; ++i) free(vals[i]);
        free(vals);
        free(cols);
        if (cb_rc != 0) {
            rustsql_finalize(stmt);
            return SQLITE_ABORT;
        }
    }
    rustsql_finalize(stmt);
    return (rc == RUSTSQL_DONE) ? SQLITE_OK : rc;
}

int rsqlite3_prepare_v2(rsqlite3 *db, const char *zSql, int nByte, rsqlite3_stmt **ppStmt, const char **pzTail) {
    if (!db || !zSql || !ppStmt) return SQLITE_MISUSE;
    *ppStmt = NULL;
    if (pzTail) *pzTail = NULL;

    rsqlite3_stmt *s = (rsqlite3_stmt *)calloc(1, sizeof(rsqlite3_stmt));
    if (!s) return SQLITE_NOMEM;

    if (!db->is_remote) {
        s->is_remote = 0;
        int rc = sqlite3_prepare_v2(db->local, zSql, nByte, &s->local, pzTail);
        if (rc != SQLITE_OK) {
            free(s);
            return rc;
        }
    } else {
        s->is_remote = 1;
        char *owned = NULL;
        const char *sql_ptr = zSql;
        if (nByte >= 0) {
            owned = (char *)malloc((size_t)nByte + 1);
            if (!owned) { free(s); return SQLITE_NOMEM; }
            memcpy(owned, zSql, (size_t)nByte);
            owned[nByte] = '\0';
            sql_ptr = owned;
            if (pzTail) *pzTail = zSql + nByte;
        } else if (pzTail) {
            *pzTail = zSql + strlen(zSql);
        }
        int rc = rustsql_prepare(db->remote, sql_ptr, &s->remote);
        free(owned);
        if (rc != RUSTSQL_OK) {
            free(s);
            return rc;
        }
    }
    *ppStmt = s;
    return SQLITE_OK;
}

int rsqlite3_prepare_v3(rsqlite3 *db, const char *zSql, int nByte, unsigned int prepFlags, rsqlite3_stmt **ppStmt, const char **pzTail) {
    if (db && !db->is_remote) {
        if (!ppStmt) return SQLITE_MISUSE;
        rsqlite3_stmt *s = (rsqlite3_stmt *)calloc(1, sizeof(rsqlite3_stmt));
        if (!s) return SQLITE_NOMEM;
        int rc = sqlite3_prepare_v3(db->local, zSql, nByte, prepFlags, &s->local, pzTail);
        if (rc != SQLITE_OK) { free(s); return rc; }
        *ppStmt = s;
        return SQLITE_OK;
    }
    (void)prepFlags;
    return rsqlite3_prepare_v2(db, zSql, nByte, ppStmt, pzTail);
}

int rsqlite3_bind_parameter_count(rsqlite3_stmt *s) {
    if (!s) return 0;
    return s->is_remote ? rustsql_bind_parameter_count(s->remote) : sqlite3_bind_parameter_count(s->local);
}

int rsqlite3_clear_bindings(rsqlite3_stmt *s) {
    if (!s) return SQLITE_MISUSE;
    return s->is_remote ? rustsql_clear_bindings(s->remote) : sqlite3_clear_bindings(s->local);
}

int rsqlite3_bind_null(rsqlite3_stmt *s, int idx) {
    if (!s) return SQLITE_MISUSE;
    return s->is_remote ? rustsql_bind_null(s->remote, idx) : sqlite3_bind_null(s->local, idx);
}

int rsqlite3_bind_int(rsqlite3_stmt *s, int idx, int val) {
    if (!s) return SQLITE_MISUSE;
    return s->is_remote ? rustsql_bind_int64(s->remote, idx, (int64_t)val) : sqlite3_bind_int(s->local, idx, val);
}

int rsqlite3_bind_int64(rsqlite3_stmt *s, int idx, sqlite3_int64 val) {
    if (!s) return SQLITE_MISUSE;
    return s->is_remote ? rustsql_bind_int64(s->remote, idx, (int64_t)val) : sqlite3_bind_int64(s->local, idx, val);
}

int rsqlite3_bind_double(rsqlite3_stmt *s, int idx, double val) {
    if (!s) return SQLITE_MISUSE;
    return s->is_remote ? rustsql_bind_double(s->remote, idx, val) : sqlite3_bind_double(s->local, idx, val);
}

int rsqlite3_bind_text(rsqlite3_stmt *s, int idx, const char *val, int nbytes, void (*dtor)(void *)) {
    if (!s) return SQLITE_MISUSE;
    if (!s->is_remote) return sqlite3_bind_text(s->local, idx, val, nbytes, dtor);
    int rc = rustsql_bind_text(s->remote, idx, val, nbytes);
    if (dtor && dtor != SQLITE_STATIC && dtor != SQLITE_TRANSIENT && val) dtor((void *)val);
    return rc;
}

int rsqlite3_bind_blob(rsqlite3_stmt *s, int idx, const void *val, int nbytes, void (*dtor)(void *)) {
    if (!s) return SQLITE_MISUSE;
    if (!s->is_remote) return sqlite3_bind_blob(s->local, idx, val, nbytes, dtor);
    int rc = rustsql_bind_blob(s->remote, idx, val, nbytes);
    if (dtor && dtor != SQLITE_STATIC && dtor != SQLITE_TRANSIENT && val) dtor((void *)val);
    return rc;
}

int rsqlite3_step(rsqlite3_stmt *s) {
    if (!s) return SQLITE_MISUSE;
    return s->is_remote ? rustsql_step(s->remote) : sqlite3_step(s->local);
}

int rsqlite3_reset(rsqlite3_stmt *s) {
    if (!s) return SQLITE_MISUSE;
    return s->is_remote ? rustsql_reset(s->remote) : sqlite3_reset(s->local);
}

int rsqlite3_finalize(rsqlite3_stmt *s) {
    if (!s) return SQLITE_OK;
    int rc = s->is_remote ? rustsql_finalize(s->remote) : sqlite3_finalize(s->local);
    free(s);
    return rc;
}

int rsqlite3_column_count(rsqlite3_stmt *s) {
    return s ? (s->is_remote ? rustsql_column_count(s->remote) : sqlite3_column_count(s->local)) : 0;
}

const char *rsqlite3_column_name(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? rustsql_column_name(s->remote, col) : sqlite3_column_name(s->local, col)) : NULL;
}

const char *rsqlite3_column_decltype(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? rustsql_column_decltype(s->remote, col) : sqlite3_column_decltype(s->local, col)) : NULL;
}

int rsqlite3_column_type(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? rustsql_column_type(s->remote, col) : sqlite3_column_type(s->local, col)) : SQLITE_NULL;
}

int rsqlite3_column_int(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? (int)rustsql_column_int64(s->remote, col) : sqlite3_column_int(s->local, col)) : 0;
}

sqlite3_int64 rsqlite3_column_int64(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? (sqlite3_int64)rustsql_column_int64(s->remote, col) : sqlite3_column_int64(s->local, col)) : 0;
}

double rsqlite3_column_double(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? rustsql_column_double(s->remote, col) : sqlite3_column_double(s->local, col)) : 0.0;
}

const unsigned char *rsqlite3_column_text(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? (const unsigned char *)rustsql_column_text(s->remote, col) : sqlite3_column_text(s->local, col)) : NULL;
}

const void *rsqlite3_column_blob(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? rustsql_column_blob(s->remote, col) : sqlite3_column_blob(s->local, col)) : NULL;
}

int rsqlite3_column_bytes(rsqlite3_stmt *s, int col) {
    return s ? (s->is_remote ? rustsql_column_bytes(s->remote, col) : sqlite3_column_bytes(s->local, col)) : 0;
}

int rsqlite3_changes(rsqlite3 *db) {
    return db ? (db->is_remote ? (int)rustsql_changes(db->remote) : sqlite3_changes(db->local)) : 0;
}

sqlite3_int64 rsqlite3_last_insert_rowid(rsqlite3 *db) {
    return db ? (db->is_remote ? (sqlite3_int64)rustsql_last_insert_rowid(db->remote) : sqlite3_last_insert_rowid(db->local)) : 0;
}

int rsqlite3_errcode(rsqlite3 *db) {
    return db ? (db->is_remote ? rustsql_errcode(db->remote) : sqlite3_errcode(db->local)) : SQLITE_MISUSE;
}

int rsqlite3_extended_errcode(rsqlite3 *db) {
    return db ? (db->is_remote ? rustsql_errcode(db->remote) : sqlite3_extended_errcode(db->local)) : SQLITE_MISUSE;
}

const char *rsqlite3_errmsg(rsqlite3 *db) {
    return db ? (db->is_remote ? rustsql_errmsg(db->remote) : sqlite3_errmsg(db->local)) : "NULL database";
}

int rsqlite3_get_autocommit(rsqlite3 *db) {
    if (!db) return 1;
    return db->is_remote ? (!rustsql_in_transaction(db->remote)) : sqlite3_get_autocommit(db->local);
}

int rsqlite3_busy_timeout(rsqlite3 *db, int ms) {
    if (!db) return SQLITE_MISUSE;
    return db->is_remote ? SQLITE_OK : sqlite3_busy_timeout(db->local, ms);
}

void rsqlite3_free(void *ptr) {
    free(ptr);
}

int rsqlite3_serialize_db(rsqlite3 *db, uint8_t **out_bytes, size_t *out_len) {
    if (!db || !out_bytes || !out_len) return SQLITE_MISUSE;
    if (db->is_remote) {
        return rustsql_serialize(db->remote, out_bytes, out_len);
    }
    sqlite3_int64 sz = 0;
    unsigned char *raw = sqlite3_serialize(db->local, "main", &sz, 0);
    if (!raw || sz <= 0) return SQLITE_ERROR;
    uint8_t *copy = (uint8_t *)malloc((size_t)sz);
    if (!copy) { sqlite3_free(raw); return SQLITE_NOMEM; }
    memcpy(copy, raw, (size_t)sz);
    sqlite3_free(raw);
    *out_bytes = copy;
    *out_len = (size_t)sz;
    return SQLITE_OK;
}

int rsqlite3_backup_to_file(rsqlite3 *db, const char *dest_path) {
    if (!db || !dest_path) return SQLITE_MISUSE;
    if (db->is_remote) {
        return rustsql_backup(db->remote, dest_path);
    }
    sqlite3 *dst = NULL;
    int rc = sqlite3_open(dest_path, &dst);
    if (rc != SQLITE_OK) {
        if (dst) sqlite3_close(dst);
        return rc;
    }
    sqlite3_backup *bk = sqlite3_backup_init(dst, "main", db->local, "main");
    if (!bk) {
        rc = sqlite3_errcode(dst);
        sqlite3_close(dst);
        return rc;
    }
    rc = sqlite3_backup_step(bk, -1);
    int fin = sqlite3_backup_finish(bk);
    sqlite3_close(dst);
    return (rc == SQLITE_DONE && fin == SQLITE_OK) ? SQLITE_OK : (fin != SQLITE_OK ? fin : rc);
}
