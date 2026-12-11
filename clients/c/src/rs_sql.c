#define _POSIX_C_SOURCE 200809L

#include "rustsql_internal.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* =========================================================================
 * Lexical SQL helpers (statement splitting, tx state, readonly, parameters)
 * ========================================================================= */
static int rs_is_ident_start(unsigned char ch) {
    return isalpha(ch) || ch == '_' || ch >= 0x80u;
}

static int rs_is_ident_cont(unsigned char ch) {
    return isalnum(ch) || ch == '_' || ch == '$' || ch >= 0x80u;
}

static int rs_tok_eq(const char *tok, size_t len, const char *kw) {
    return strlen(kw) == len && strncasecmp(tok, kw, len) == 0;
}

size_t rs_skip_ws_comments_n(const char *sql, size_t pos, size_t len) {
    while (pos < len) {
        while (pos < len && isspace((unsigned char)sql[pos])) pos++;
        if (pos + 1u < len && sql[pos] == '-' && sql[pos + 1u] == '-') {
            pos += 2u;
            while (pos < len && sql[pos] != '\n') pos++;
        } else if (pos + 1u < len && sql[pos] == '/' && sql[pos + 1u] == '*') {
            pos += 2u;
            while (pos + 1u < len && !(sql[pos] == '*' && sql[pos + 1u] == '/')) pos++;
            pos = (pos + 1u < len) ? (pos + 2u) : len;
        } else {
            break;
        }
    }
    return pos;
}

/* Skip one quoted literal/identifier starting at pos ('...', "...", `...`, [...]). */
size_t rs_skip_quoted(const char *sql, size_t pos, size_t len) {
    char ch = sql[pos];
    if (ch == '[') {
        pos++;
        while (pos < len && sql[pos] != ']') pos++;
        return (pos < len) ? (pos + 1u) : len;
    }
    pos++;
    while (pos < len) {
        if (sql[pos] == ch) {
            if (pos + 1u < len && sql[pos + 1u] == ch) {
                pos += 2u;
                continue;
            }
            return pos + 1u;
        }
        pos++;
    }
    return len;
}

/* Read next SQL word or quoted identifier token (unquoting quotes when unquote != 0). */
static int rs_next_ident_token(const char *sql, size_t *pos, size_t len,
                               char *buf, size_t buf_sz, int unquote) {
    size_t p = rs_skip_ws_comments_n(sql, *pos, len);
    if (p >= len) { *pos = p; return 0; }
    unsigned char ch = (unsigned char)sql[p];
    if (rs_is_ident_start(ch)) {
        size_t start = p++;
        while (p < len && rs_is_ident_cont((unsigned char)sql[p])) p++;
        size_t n = p - start;
        if (buf && buf_sz > 0) {
            size_t cp = n < buf_sz - 1u ? n : buf_sz - 1u;
            memcpy(buf, sql + start, cp);
            buf[cp] = '\0';
        }
        *pos = p;
        return 1;
    }
    if (unquote && (ch == '"' || ch == '\'' || ch == '`' || ch == '[')) {
        size_t end = rs_skip_quoted(sql, p, len);
        if (buf && buf_sz > 0) {
            size_t di = 0;
            if (ch == '[') {
                size_t inner_end = (end > p + 1u && sql[end - 1u] == ']') ? (end - 1u) : end;
                for (size_t i = p + 1u; i < inner_end && di + 1u < buf_sz; ++i) {
                    buf[di++] = sql[i];
                }
            } else {
                size_t inner_end = (end > p + 1u && sql[end - 1u] == (char)ch) ? (end - 1u) : end;
                for (size_t i = p + 1u; i < inner_end && di + 1u < buf_sz; ++i) {
                    if (sql[i] == (char)ch && i + 1u < inner_end && sql[i + 1u] == (char)ch) {
                        buf[di++] = (char)ch;
                        i++;
                    } else {
                        buf[di++] = sql[i];
                    }
                }
            }
            buf[di] = '\0';
        }
        *pos = end;
        return 1;
    }
    return 0;
}

/* Return length of first statement (inclusive of ';'), correctly handling CREATE TRIGGER BEGIN...END blocks. */
size_t rs_stmt_span(const char *sql, size_t len) {
    size_t p = rs_skip_ws_comments_n(sql, 0, len);
    int is_trigger = 0;
    {
        size_t probe = p;
        char w1[32], w2[32], w3[32];
        if (rs_next_ident_token(sql, &probe, len, w1, sizeof(w1), 0) && strcasecmp(w1, "CREATE") == 0 &&
            rs_next_ident_token(sql, &probe, len, w2, sizeof(w2), 0)) {
            if (strcasecmp(w2, "TRIGGER") == 0) {
                is_trigger = 1;
            } else if ((strcasecmp(w2, "TEMP") == 0 || strcasecmp(w2, "TEMPORARY") == 0) &&
                       rs_next_ident_token(sql, &probe, len, w3, sizeof(w3), 0) &&
                       strcasecmp(w3, "TRIGGER") == 0) {
                is_trigger = 1;
            }
        }
    }

    int in_trigger_body = 0;
    int case_depth = 0;
    size_t i = p;
    while (i < len) {
        char ch = sql[i];
        if (ch == '\'' || ch == '"' || ch == '`' || ch == '[') {
            i = rs_skip_quoted(sql, i, len);
        } else if (ch == '-' && i + 1u < len && sql[i + 1u] == '-') {
            i += 2u;
            while (i < len && sql[i] != '\n') i++;
        } else if (ch == '/' && i + 1u < len && sql[i + 1u] == '*') {
            i += 2u;
            while (i + 1u < len && !(sql[i] == '*' && sql[i + 1u] == '/')) i++;
            i = (i + 1u < len) ? (i + 2u) : len;
        } else if (rs_is_ident_start((unsigned char)ch)) {
            size_t start = i++;
            while (i < len && rs_is_ident_cont((unsigned char)sql[i])) i++;
            if (is_trigger) {
                size_t wlen = i - start;
                if (!in_trigger_body && rs_tok_eq(sql + start, wlen, "BEGIN")) {
                    in_trigger_body = 1;
                    case_depth = 0;
                } else if (in_trigger_body) {
                    if (rs_tok_eq(sql + start, wlen, "CASE")) {
                        case_depth++;
                    } else if (rs_tok_eq(sql + start, wlen, "END")) {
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
    return len;
}

int rs_is_empty_stmt(const char *sql, size_t len) {
    size_t p = rs_skip_ws_comments_n(sql, 0, len);
    while (p < len && sql[p] == ';') {
        p = rs_skip_ws_comments_n(sql, p + 1u, len);
    }
    return p >= len;
}

void rs_clear_savepoints(rustsql_conn *c) {
    if (!c) return;
    for (size_t i = 0; i < c->savepoint_count; ++i) {
        free(c->savepoints[i]);
    }
    free(c->savepoints);
    c->savepoints = NULL;
    c->savepoint_count = 0;
    c->savepoint_cap = 0;
}

static void rs_push_savepoint(rustsql_conn *c, const char *name) {
    char *dup = rs_strdup_n(name, strlen(name));
    if (!dup) return;
    if (c->savepoint_count == c->savepoint_cap) {
        size_t ncap = c->savepoint_cap ? c->savepoint_cap * 2u : 8u;
        if (ncap > SIZE_MAX / sizeof(char *)) { free(dup); return; }
        char **np = (char **)realloc(c->savepoints, ncap * sizeof(char *));
        if (!np) { free(dup); return; }
        c->savepoints = np;
        c->savepoint_cap = ncap;
    }
    c->savepoints[c->savepoint_count++] = dup;
}

static void rs_pop_savepoint(rustsql_conn *c, const char *name, int keep_target) {
    if (c->savepoint_count == 0) return;
    size_t idx = c->savepoint_count;
    for (size_t i = c->savepoint_count; i > 0; --i) {
        if (strcasecmp(c->savepoints[i - 1u], name) == 0) {
            idx = i - 1u;
            break;
        }
    }
    if (idx == c->savepoint_count) {
        if (!keep_target && c->savepoint_count > 0) {
            free(c->savepoints[--c->savepoint_count]);
        }
        return;
    }
    size_t new_count = keep_target ? (idx + 1u) : idx;
    for (size_t i = new_count; i < c->savepoint_count; ++i) {
        free(c->savepoints[i]);
    }
    c->savepoint_count = new_count;
}

static void rs_update_tx_state_one(rustsql_conn *c, const char *sql, size_t len) {
    size_t pos = 0;
    char w1[32], w2[128], w3[128], w4[128];
    if (!rs_next_ident_token(sql, &pos, len, w1, sizeof(w1), 0)) return;
    if (strcasecmp(w1, "BEGIN") == 0) {
        c->tx_explicit = 1;
    } else if (strcasecmp(w1, "COMMIT") == 0 || strcasecmp(w1, "END") == 0) {
        c->tx_explicit = 0;
        rs_clear_savepoints(c);
    } else if (strcasecmp(w1, "SAVEPOINT") == 0) {
        if (rs_next_ident_token(sql, &pos, len, w2, sizeof(w2), 1)) {
            rs_push_savepoint(c, w2);
        }
    } else if (strcasecmp(w1, "RELEASE") == 0) {
        if (rs_next_ident_token(sql, &pos, len, w2, sizeof(w2), 1)) {
            if (strcasecmp(w2, "SAVEPOINT") == 0) {
                if (rs_next_ident_token(sql, &pos, len, w3, sizeof(w3), 1)) {
                    rs_pop_savepoint(c, w3, 0);
                }
            } else {
                rs_pop_savepoint(c, w2, 0);
            }
        }
    } else if (strcasecmp(w1, "ROLLBACK") == 0) {
        int is_to = 0;
        const char *sp_name = NULL;
        if (rs_next_ident_token(sql, &pos, len, w2, sizeof(w2), 0)) {
            if (strcasecmp(w2, "TO") == 0) {
                is_to = 1;
            } else if (strcasecmp(w2, "TRANSACTION") == 0 &&
                       rs_next_ident_token(sql, &pos, len, w3, sizeof(w3), 0) &&
                       strcasecmp(w3, "TO") == 0) {
                is_to = 1;
            }
        }
        if (is_to) {
            if (rs_next_ident_token(sql, &pos, len, w3, sizeof(w3), 1)) {
                if (strcasecmp(w3, "SAVEPOINT") == 0) {
                    if (rs_next_ident_token(sql, &pos, len, w4, sizeof(w4), 1)) sp_name = w4;
                } else {
                    sp_name = w3;
                }
            }
            if (sp_name) rs_pop_savepoint(c, sp_name, 1);
        } else {
            c->tx_explicit = 0;
            rs_clear_savepoints(c);
        }
    }
    c->in_transaction = (c->tx_explicit || c->savepoint_count > 0) ? 1 : 0;
}

void rs_update_tx_state(rustsql_conn *c, const char *sql) {
    if (!c || !sql) return;
    size_t total = strlen(sql);
    size_t offset = 0;
    while (offset < total) {
        size_t span = rs_stmt_span(sql + offset, total - offset);
        if (span == 0) break;
        rs_update_tx_state_one(c, sql + offset, span);
        offset += span;
    }
}

void rs_mark_tx_if_failed_multi_stmt(rustsql_conn *c, const char *sql) {
    if (!c || !sql) return;
    size_t total = strlen(sql);
    size_t offset = 0;
    size_t stmt_count = 0;
    while (offset < total) {
        size_t span = rs_stmt_span(sql + offset, total - offset);
        if (span == 0) break;
        if (!rs_is_empty_stmt(sql + offset, span)) stmt_count++;
        offset += span;
    }
    if (stmt_count <= 1u) return;
    offset = 0;
    while (offset < total) {
        size_t span = rs_stmt_span(sql + offset, total - offset);
        if (span == 0) break;
        size_t pos = 0;
        char w1[32];
        if (rs_next_ident_token(sql + offset, &pos, span, w1, sizeof(w1), 0)) {
            if (strcasecmp(w1, "BEGIN") == 0) {
                c->tx_explicit = 1;
                c->in_transaction = 1;
            } else if (strcasecmp(w1, "SAVEPOINT") == 0) {
                c->in_transaction = 1;
            }
        }
        offset += span;
    }
}

static int rs_is_readonly_pragma(const char *name, int has_paren) {
    static const char *const inspect_pragmas[] = {
        "table_info", "table_xinfo", "table_list", "index_list", "index_info",
        "index_xinfo", "foreign_key_list", "foreign_key_check", "integrity_check", "quick_check"
    };
    static const char *const query_pragmas[] = {
        "database_list", "collation_list", "function_list", "module_list", "pragma_list",
        "compile_options", "data_version", "schema_version", "user_version", "application_id",
        "encoding", "page_count", "page_size", "freelist_count", "journal_mode", "synchronous",
        "foreign_keys", "busy_timeout", "cache_size", "temp_store", "wal_autocheckpoint",
        "read_only", "query_only"
    };
    for (size_t i = 0; i < sizeof(inspect_pragmas) / sizeof(inspect_pragmas[0]); ++i) {
        if (strcasecmp(name, inspect_pragmas[i]) == 0) return 1;
    }
    if (has_paren) return 0; /* PRAGMA setting(val) mutates! */
    for (size_t i = 0; i < sizeof(query_pragmas) / sizeof(query_pragmas[0]); ++i) {
        if (strcasecmp(name, query_pragmas[i]) == 0) return 1;
    }
    return 0;
}

static int rs_stmt_is_readonly_one(const char *sql, size_t len) {
    size_t pos = rs_skip_ws_comments_n(sql, 0, len);
    if (pos >= len || sql[pos] == ';') return 1;
    char w1[32], w2[64];
    if (!rs_next_ident_token(sql, &pos, len, w1, sizeof(w1), 0)) return 0;

    if (strcasecmp(w1, "SELECT") == 0 || strcasecmp(w1, "VALUES") == 0 || strcasecmp(w1, "EXPLAIN") == 0) {
        return 1;
    }
    if (strcasecmp(w1, "COMMIT") == 0 || strcasecmp(w1, "END") == 0 ||
        strcasecmp(w1, "ROLLBACK") == 0 || strcasecmp(w1, "SAVEPOINT") == 0 ||
        strcasecmp(w1, "RELEASE") == 0) {
        return 1;
    }
    if (strcasecmp(w1, "BEGIN") == 0) {
        size_t p2 = pos;
        if (rs_next_ident_token(sql, &p2, len, w2, sizeof(w2), 0)) {
            if (strcasecmp(w2, "IMMEDIATE") == 0 || strcasecmp(w2, "EXCLUSIVE") == 0) return 0;
        }
        return 1;
    }
    if (strcasecmp(w1, "PRAGMA") == 0) {
        char pname[64];
        if (!rs_next_ident_token(sql, &pos, len, pname, sizeof(pname), 1)) return 0;
        pos = rs_skip_ws_comments_n(sql, pos, len);
        if (pos < len && sql[pos] == '.') {
            pos++;
            if (!rs_next_ident_token(sql, &pos, len, pname, sizeof(pname), 1)) return 0;
            pos = rs_skip_ws_comments_n(sql, pos, len);
        }
        if (pos < len && sql[pos] == '=') return 0;
        int has_paren = (pos < len && sql[pos] == '(');
        return rs_is_readonly_pragma(pname, has_paren);
    }
    if (strcasecmp(w1, "WITH") == 0) {
        int depth = 0;
        size_t i = pos;
        while (i < len) {
            i = rs_skip_ws_comments_n(sql, i, len);
            if (i >= len) break;
            char ch = sql[i];
            if (ch == '\'' || ch == '"' || ch == '`' || ch == '[') {
                i = rs_skip_quoted(sql, i, len);
            } else if (ch == '(') {
                depth++;
                i++;
            } else if (ch == ')') {
                if (depth > 0) depth--;
                i++;
            } else if (depth == 0 && rs_is_ident_start((unsigned char)ch)) {
                size_t start = i++;
                while (i < len && rs_is_ident_cont((unsigned char)sql[i])) i++;
                size_t wlen = i - start;
                if (rs_tok_eq(sql + start, wlen, "SELECT") || rs_tok_eq(sql + start, wlen, "VALUES")) {
                    return 1;
                }
                if (rs_tok_eq(sql + start, wlen, "INSERT") || rs_tok_eq(sql + start, wlen, "UPDATE") ||
                    rs_tok_eq(sql + start, wlen, "DELETE") || rs_tok_eq(sql + start, wlen, "REPLACE")) {
                    return 0;
                }
            } else {
                i++;
            }
        }
        return 0;
    }
    return 0;
}

int rustsql_is_readonly_sql(const char *sql) {
    if (!sql) return 1;
    size_t total = strlen(sql);
    size_t offset = 0;
    while (offset < total) {
        size_t span = rs_stmt_span(sql + offset, total - offset);
        if (span == 0) break;
        if (!rs_stmt_is_readonly_one(sql + offset, span)) return 0;
        offset += span;
    }
    return 1;
}

/* Lexically scan SQL parameters (?, ?NNN, :name, @name, $name) matching SQLite's numbering rules. */
void rs_collect_stmt_params(rustsql_stmt *s) {
    if (!s || !s->sql || s->param_count <= 0) return;
    size_t cap = (size_t)s->param_count;
    if (cap > SIZE_MAX / sizeof(char *)) return;
    s->param_names = (char **)calloc(cap, sizeof(char *));
    if (!s->param_names) return;
    s->param_name_count = cap;

    const char *sql = s->sql;
    size_t len = strlen(sql);
    size_t next_idx = 1;
    size_t i = 0;
    while (i < len) {
        char ch = sql[i];
        if (ch == '\'' || ch == '"' || ch == '`' || ch == '[') {
            i = rs_skip_quoted(sql, i, len);
        } else if (ch == '-' && i + 1u < len && sql[i + 1u] == '-') {
            i += 2u;
            while (i < len && sql[i] != '\n') i++;
        } else if (ch == '/' && i + 1u < len && sql[i + 1u] == '*') {
            i += 2u;
            while (i + 1u < len && !(sql[i] == '*' && sql[i + 1u] == '/')) i++;
            i = (i + 1u < len) ? (i + 2u) : len;
        } else if (ch == '?') {
            size_t start = i++;
            size_t num = 0;
            int has_digits = 0;
            while (i < len && isdigit((unsigned char)sql[i])) {
                has_digits = 1;
                if (num <= cap) num = num * 10u + (size_t)(sql[i] - '0');
                i++;
            }
            if (has_digits && num >= 1u && num <= cap) {
                if (!s->param_names[num - 1u]) {
                    s->param_names[num - 1u] = rs_strdup_n(sql + start, i - start);
                }
                if (num + 1u > next_idx) next_idx = num + 1u;
            } else {
                next_idx++;
            }
        } else if ((ch == ':' || ch == '@' || ch == '$') && i + 1u < len &&
                   (isalnum((unsigned char)sql[i + 1u]) || sql[i + 1u] == '_' || (unsigned char)sql[i + 1u] >= 0x80u)) {
            size_t start = i++;
            while (i < len) {
                if (ch == '$' && sql[i] == ':' && i + 1u < len && sql[i + 1u] == ':') {
                    i += 2u;
                } else if (isalnum((unsigned char)sql[i]) || sql[i] == '_' || sql[i] == '$' ||
                           (unsigned char)sql[i] >= 0x80u) {
                    i++;
                } else {
                    break;
                }
            }
            size_t tlen = i - start;
            int found = 0;
            for (size_t k = 0; k < cap; ++k) {
                if (s->param_names[k] && strlen(s->param_names[k]) == tlen &&
                    memcmp(s->param_names[k], sql + start, tlen) == 0) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                if (next_idx >= 1u && next_idx <= cap && !s->param_names[next_idx - 1u]) {
                    s->param_names[next_idx - 1u] = rs_strdup_n(sql + start, tlen);
                }
                next_idx++;
            }
        } else {
            i++;
        }
    }
}
