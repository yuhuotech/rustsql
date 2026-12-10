#define _POSIX_C_SOURCE 200809L

#include "rustsql_sqlite3.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

struct rsqlite3 {
    int           is_remote;
    int           readonly;
    sqlite3      *local;
    rustsql_conn *remote;
};

struct rsqlite3_stmt {
    int           is_remote;
    int           readonly_db;
    sqlite3_stmt *local;
    rustsql_stmt *remote;
};

static int is_rustsql_dsn(const char *filename) {
    return filename && strncasecmp(filename, "rustsql://", 10) == 0;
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
        db->readonly = ((flags & SQLITE_OPEN_READONLY) != 0 && (flags & SQLITE_OPEN_READWRITE) == 0);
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

static char *rs_dup_errmsg(const char *m) {
    if (!m) return NULL;
    size_t n = strlen(m);
    char *copy = (char *)malloc(n + 1u);
    if (copy) memcpy(copy, m, n + 1u);
    return copy;
}

static int rs_drop_is_ident_start(unsigned char ch) {
    return isalpha(ch) || ch == '_' || ch >= 0x80u;
}

static int rs_drop_is_ident_cont(unsigned char ch) {
    return isalnum(ch) || ch == '_' || ch == '$' || ch >= 0x80u;
}

static size_t rs_drop_skip_ws_comments(const char *sql, size_t pos, size_t avail) {
    while (pos < avail) {
        while (pos < avail && isspace((unsigned char)sql[pos])) pos++;
        if (pos + 1u < avail && sql[pos] == '-' && sql[pos + 1u] == '-') {
            pos += 2u;
            while (pos < avail && sql[pos] != '\n') pos++;
        } else if (pos + 1u < avail && sql[pos] == '/' && sql[pos + 1u] == '*') {
            pos += 2u;
            while (pos + 1u < avail && !(sql[pos] == '*' && sql[pos + 1u] == '/')) pos++;
            pos = (pos + 1u < avail) ? (pos + 2u) : avail;
        } else {
            break;
        }
    }
    return pos;
}

static int rs_drop_next_word(const char *sql, size_t *pos, size_t avail, char *buf, size_t buf_sz) {
    size_t p = rs_drop_skip_ws_comments(sql, *pos, avail);
    if (p >= avail || !rs_drop_is_ident_start((unsigned char)sql[p])) {
        *pos = p;
        return 0;
    }
    size_t start = p++;
    while (p < avail && rs_drop_is_ident_cont((unsigned char)sql[p])) p++;
    size_t n = p - start;
    size_t cp = n < buf_sz - 1u ? n : buf_sz - 1u;
    memcpy(buf, sql + start, cp);
    buf[cp] = '\0';
    *pos = p;
    return 1;
}

static int rs_drop_is_empty_stmt(const char *sql, size_t len) {
    size_t p = rs_drop_skip_ws_comments(sql, 0, len);
    while (p < len && sql[p] == ';') {
        p = rs_drop_skip_ws_comments(sql, p + 1u, len);
    }
    return p >= len;
}

/* Find byte offset of end of first SQL statement (inclusive of ';') within zSql[0..avail),
 * respecting string/identifier quotes, comments, and CREATE TRIGGER BEGIN...END blocks. */
static size_t rs_first_stmt_len(const char *zSql, size_t avail) {
    size_t p = rs_drop_skip_ws_comments(zSql, 0, avail);
    int is_trigger = 0;
    {
        size_t probe = p;
        char w1[32], w2[32], w3[32];
        if (rs_drop_next_word(zSql, &probe, avail, w1, sizeof(w1)) && strcasecmp(w1, "CREATE") == 0 &&
            rs_drop_next_word(zSql, &probe, avail, w2, sizeof(w2))) {
            if (strcasecmp(w2, "TRIGGER") == 0) {
                is_trigger = 1;
            } else if ((strcasecmp(w2, "TEMP") == 0 || strcasecmp(w2, "TEMPORARY") == 0) &&
                       rs_drop_next_word(zSql, &probe, avail, w3, sizeof(w3)) &&
                       strcasecmp(w3, "TRIGGER") == 0) {
                is_trigger = 1;
            }
        }
    }

    int in_trigger_body = 0;
    int case_depth = 0;
    size_t i = p;
    while (i < avail) {
        char ch = zSql[i];
        if (ch == '\'' || ch == '"' || ch == '`') {
            char q = ch;
            i++;
            while (i < avail) {
                if (zSql[i] == q) {
                    if (i + 1u < avail && zSql[i + 1u] == q) {
                        i += 2u;
                        continue;
                    }
                    i++;
                    break;
                }
                i++;
            }
        } else if (ch == '[') {
            i++;
            while (i < avail && zSql[i] != ']') i++;
            if (i < avail) i++;
        } else if (ch == '-' && i + 1u < avail && zSql[i + 1u] == '-') {
            i += 2u;
            while (i < avail && zSql[i] != '\n') i++;
        } else if (ch == '/' && i + 1u < avail && zSql[i + 1u] == '*') {
            i += 2u;
            while (i + 1u < avail && !(zSql[i] == '*' && zSql[i + 1u] == '/')) i++;
            i = (i + 1u < avail) ? (i + 2u) : avail;
        } else if (rs_drop_is_ident_start((unsigned char)ch)) {
            size_t start = i++;
            while (i < avail && rs_drop_is_ident_cont((unsigned char)zSql[i])) i++;
            if (is_trigger) {
                size_t wlen = i - start;
                if (!in_trigger_body && wlen == 5u && strncasecmp(zSql + start, "BEGIN", 5) == 0) {
                    in_trigger_body = 1;
                    case_depth = 0;
                } else if (in_trigger_body) {
                    if (wlen == 4u && strncasecmp(zSql + start, "CASE", 4) == 0) {
                        case_depth++;
                    } else if (wlen == 3u && strncasecmp(zSql + start, "END", 3) == 0) {
                        if (case_depth > 0) case_depth--;
                        else in_trigger_body = 0;
                    }
                }
            }
        } else if (ch == ';' && !in_trigger_body) {
            return i + 1u;
        } else {
            i++;
        }
    }
    return avail;
}

int rsqlite3_close(rsqlite3 *db) {
    if (!db) return SQLITE_OK;
    if (db->is_remote) {
        if (rustsql_active_stmt_count(db->remote) > 0) {
            return SQLITE_BUSY;
        }
        int rc = rustsql_close(db->remote);
        if (rc == RUSTSQL_OK) {
            free(db);
        }
        return rc;
    }
    int rc = sqlite3_close(db->local);
    if (rc == SQLITE_OK) {
        free(db);
    }
    return rc;
}

int rsqlite3_close_v2(rsqlite3 *db) {
    if (!db) return SQLITE_OK;
    int rc = db->is_remote ? rustsql_close(db->remote) : sqlite3_close_v2(db->local);
    if (rc == SQLITE_OK) {
        free(db);
    }
    return rc;
}

int rsqlite3_is_remote(const rsqlite3 *db) {
    return db ? db->is_remote : 0;
}

int rsqlite3_exec(rsqlite3 *db, const char *sql, rsqlite3_callback callback, void *arg, char **errmsg) {
    if (!db || !sql) return SQLITE_MISUSE;
    if (errmsg) *errmsg = NULL;
    if (!db->is_remote) {
        /* Copy SQLite's sqlite3_malloc() errmsg into libc malloc() so rsqlite3_free() safely calls free(). */
        char *local_err = NULL;
        int rc = sqlite3_exec(db->local, sql, callback, arg, errmsg ? &local_err : NULL);
        if (local_err) {
            if (errmsg) *errmsg = rs_dup_errmsg(local_err);
            sqlite3_free(local_err);
        }
        return rc;
    }
    if (db->readonly && !rustsql_is_readonly_sql(sql)) {
        if (errmsg) *errmsg = rs_dup_errmsg("attempt to write a readonly database");
        return SQLITE_READONLY;
    }
    if (!callback) {
        int rc = rustsql_exec(db->remote, sql, NULL, NULL);
        if (rc != RUSTSQL_OK && errmsg) {
            *errmsg = rs_dup_errmsg(rustsql_errmsg(db->remote));
        }
        return rc;
    }

    size_t total = strlen(sql);
    size_t offset = 0;
    while (offset < total) {
        size_t span = rs_first_stmt_len(sql + offset, total - offset);
        if (span == 0) break;
        const char *seg = sql + offset;
        offset += span;
        if (rs_drop_is_empty_stmt(seg, span)) continue;

        char *owned = (char *)malloc(span + 1u);
        if (!owned) return SQLITE_NOMEM;
        memcpy(owned, seg, span);
        owned[span] = '\0';

        rustsql_stmt *stmt = NULL;
        int rc = rustsql_prepare(db->remote, owned, &stmt);
        free(owned);
        if (rc != RUSTSQL_OK) {
            if (errmsg) *errmsg = rs_dup_errmsg(rustsql_errmsg(db->remote));
            return rc;
        }
        while ((rc = rustsql_step(stmt)) == RUSTSQL_ROW) {
            int ncols = rustsql_column_count(stmt);
            size_t alloc_n = ncols > 0 ? (size_t)ncols : 1u;
            char **vals = (char **)calloc(alloc_n, sizeof(char *));
            char **cols = (char **)calloc(alloc_n, sizeof(char *));
            if (!vals || !cols) {
                free(vals);
                free(cols);
                rustsql_finalize(stmt);
                return SQLITE_NOMEM;
            }
            int oom = 0;
            for (int i = 0; i < ncols; ++i) {
                cols[i] = (char *)rustsql_column_name(stmt, i);
                int t = rustsql_column_type(stmt, i);
                if (t == RUSTSQL_NULL) {
                    vals[i] = NULL;
                } else {
                    const char *txt = rustsql_column_text(stmt, i);
                    vals[i] = strdup(txt ? txt : "");
                    if (!vals[i]) {
                        oom = 1;
                        break;
                    }
                }
            }
            if (oom) {
                for (int i = 0; i < ncols; ++i) free(vals[i]);
                free(vals);
                free(cols);
                rustsql_finalize(stmt);
                return SQLITE_NOMEM;
            }
            int cb_rc = callback(arg, ncols, vals, cols);
            for (int i = 0; i < ncols; ++i) free(vals[i]);
            free(vals);
            free(cols);
            if (cb_rc != 0) {
                rustsql_finalize(stmt);
                if (errmsg) *errmsg = rs_dup_errmsg("query aborted");
                return SQLITE_ABORT;
            }
        }
        if (rc != RUSTSQL_DONE) {
            if (errmsg) *errmsg = rs_dup_errmsg(rustsql_errmsg(db->remote));
            rustsql_finalize(stmt);
            return rc;
        }
        rustsql_finalize(stmt);
    }
    return SQLITE_OK;
}

int rsqlite3_prepare_v2(rsqlite3 *db, const char *zSql, int nByte, rsqlite3_stmt **ppStmt, const char **pzTail) {
    if (!db || !zSql || !ppStmt) return SQLITE_MISUSE;
    *ppStmt = NULL;
    if (pzTail) *pzTail = NULL;

    if (!db->is_remote) {
        rsqlite3_stmt *s = (rsqlite3_stmt *)calloc(1, sizeof(rsqlite3_stmt));
        if (!s) return SQLITE_NOMEM;
        s->is_remote = 0;
        int rc = sqlite3_prepare_v2(db->local, zSql, nByte, &s->local, pzTail);
        if (rc != SQLITE_OK || !s->local) {
            free(s);
            return rc;
        }
        *ppStmt = s;
        return SQLITE_OK;
    }

    size_t avail = (nByte < 0) ? strlen(zSql) : strnlen(zSql, (size_t)nByte);
    size_t stmt_len = rs_first_stmt_len(zSql, avail);
    if (pzTail) *pzTail = zSql + stmt_len;
    if (rs_drop_is_empty_stmt(zSql, stmt_len)) {
        return SQLITE_OK;
    }

    rsqlite3_stmt *s = (rsqlite3_stmt *)calloc(1, sizeof(rsqlite3_stmt));
    if (!s) return SQLITE_NOMEM;
    s->is_remote = 1;
    s->readonly_db = db->readonly;

    char *owned = (char *)malloc(stmt_len + 1u);
    if (!owned) {
        free(s);
        return SQLITE_NOMEM;
    }
    memcpy(owned, zSql, stmt_len);
    owned[stmt_len] = '\0';
    int rc = rustsql_prepare(db->remote, owned, &s->remote);
    free(owned);
    if (rc != RUSTSQL_OK) {
        free(s);
        return rc;
    }
    *ppStmt = s;
    return SQLITE_OK;
}

int rsqlite3_prepare_v3(rsqlite3 *db, const char *zSql, int nByte, unsigned int prepFlags, rsqlite3_stmt **ppStmt, const char **pzTail) {
    if (!db || !zSql || !ppStmt) return SQLITE_MISUSE;
    *ppStmt = NULL;
    if (pzTail) *pzTail = NULL;

    if (!db->is_remote) {
        rsqlite3_stmt *s = (rsqlite3_stmt *)calloc(1, sizeof(rsqlite3_stmt));
        if (!s) return SQLITE_NOMEM;
        s->is_remote = 0;
        int rc = sqlite3_prepare_v3(db->local, zSql, nByte, prepFlags, &s->local, pzTail);
        if (rc != SQLITE_OK || !s->local) {
            free(s);
            return rc;
        }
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

int rsqlite3_bind_parameter_index(rsqlite3_stmt *s, const char *zName) {
    if (!s || !zName) return 0;
    return s->is_remote ? rustsql_bind_parameter_index(s->remote, zName) : sqlite3_bind_parameter_index(s->local, zName);
}

const char *rsqlite3_bind_parameter_name(rsqlite3_stmt *s, int idx) {
    if (!s) return NULL;
    return s->is_remote ? rustsql_bind_parameter_name(s->remote, idx) : sqlite3_bind_parameter_name(s->local, idx);
}

int rsqlite3_stmt_readonly(rsqlite3_stmt *s) {
    if (!s) return 1;
    return s->is_remote ? rustsql_stmt_readonly(s->remote) : sqlite3_stmt_readonly(s->local);
}

const char *rsqlite3_sql(rsqlite3_stmt *s) {
    if (!s) return NULL;
    return s->is_remote ? rustsql_stmt_sql(s->remote) : sqlite3_sql(s->local);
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
    if (s->is_remote) {
        if (s->readonly_db && !rustsql_stmt_readonly(s->remote)) {
            return SQLITE_READONLY;
        }
        return rustsql_step(s->remote);
    }
    return sqlite3_step(s->local);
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

int rsqlite3_total_changes(rsqlite3 *db) {
    return db ? (db->is_remote ? (int)rustsql_total_changes(db->remote) : sqlite3_total_changes(db->local)) : 0;
}

sqlite3_int64 rsqlite3_last_insert_rowid(rsqlite3 *db) {
    return db ? (db->is_remote ? (sqlite3_int64)rustsql_last_insert_rowid(db->remote) : sqlite3_last_insert_rowid(db->local)) : 0;
}

int rsqlite3_errcode(rsqlite3 *db) {
    return db ? (db->is_remote ? rustsql_errcode(db->remote) : sqlite3_errcode(db->local)) : SQLITE_MISUSE;
}

int rsqlite3_extended_errcode(rsqlite3 *db) {
    return db ? (db->is_remote ? rustsql_extended_errcode(db->remote) : sqlite3_extended_errcode(db->local)) : SQLITE_MISUSE;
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
    *out_bytes = NULL;
    *out_len = 0;
    if (db->is_remote) {
        return rustsql_serialize(db->remote, out_bytes, out_len);
    }
    sqlite3_int64 sz = 0;
    unsigned char *raw = sqlite3_serialize(db->local, "main", &sz, 0);
    if (!raw || sz <= 0) {
        if (raw) sqlite3_free(raw);
        return SQLITE_ERROR;
    }
    uint8_t *copy = (uint8_t *)malloc((size_t)sz);
    if (!copy) {
        sqlite3_free(raw);
        return SQLITE_NOMEM;
    }
    memcpy(copy, raw, (size_t)sz);
    sqlite3_free(raw);
    *out_bytes = copy;
    *out_len = (size_t)sz;
    return SQLITE_OK;
}

int rsqlite3_backup_to_file(rsqlite3 *db, const char *dest_path) {
    if (!db || !dest_path || !*dest_path) return SQLITE_MISUSE;
    if (db->is_remote) {
        return rustsql_backup(db->remote, dest_path);
    }
    static atomic_uint_fast64_t local_bk_seq = 0;
    uint64_t seq = (uint64_t)atomic_fetch_add(&local_bk_seq, 1u) + 1u;
    size_t dlen = strlen(dest_path);
    if (dlen > SIZE_MAX - 80u) return SQLITE_ERROR;
    char *tmp_path = (char *)malloc(dlen + 80u);
    if (!tmp_path) return SQLITE_NOMEM;
    snprintf(tmp_path, dlen + 80u, "%s.rsqlite3.%ld.%llu.tmp",
             dest_path, (long)getpid(), (unsigned long long)seq);

    int tfd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (tfd < 0) {
        free(tmp_path);
        return SQLITE_CANTOPEN;
    }
    close(tfd);

    sqlite3 *dst = NULL;
    int rc = sqlite3_open(tmp_path, &dst);
    if (rc != SQLITE_OK) {
        if (dst) sqlite3_close(dst);
        remove(tmp_path);
        free(tmp_path);
        return rc;
    }
    sqlite3_backup *bk = sqlite3_backup_init(dst, "main", db->local, "main");
    if (!bk) {
        rc = sqlite3_errcode(dst);
        sqlite3_close(dst);
        remove(tmp_path);
        free(tmp_path);
        return rc;
    }
    rc = sqlite3_backup_step(bk, -1);
    int fin = sqlite3_backup_finish(bk);
    int close_rc = sqlite3_close(dst);
    if (rc != SQLITE_DONE || fin != SQLITE_OK || close_rc != SQLITE_OK) {
        remove(tmp_path);
        free(tmp_path);
        return fin != SQLITE_OK ? fin : (close_rc != SQLITE_OK ? close_rc : rc);
    }
    if (rename(tmp_path, dest_path) != 0) {
        remove(tmp_path);
        free(tmp_path);
        return SQLITE_IOERR;
    }
    free(tmp_path);
    return SQLITE_OK;
}
