#define _POSIX_C_SOURCE 200809L

#include "rustsql_internal.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Result reader & Statement implementation
 * ========================================================================= */
void rs_stmt_clear_result(rustsql_stmt *s) {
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
    s->done = 0;
}

static int rs_handle_result_header(rustsql_conn *c, rustsql_stmt *stmt,
                                   const uint8_t *payload, uint32_t plen,
                                   uint32_t *out_col_count) {
    if (plen < 5u) {
        rs_set_err(c, RUSTSQL_ERROR, "malformed ResultHeader");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }
    snprintf(c->last_engine, sizeof(c->last_engine), "%s", payload[0] == 1 ? "OLAP" : "SQLITE");
    uint32_t cc = rs_read_u32(payload + 1);
    if (cc > (plen - 5u) / 8u) {
        rs_set_err(c, RUSTSQL_ERROR, "invalid ResultHeader column count");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }
    *out_col_count = cc;
    uint32_t pos = 5u;
    if (stmt && cc > 0) {
        if (stmt->cols != NULL) {
            rs_stmt_clear_result(stmt);
        }
        stmt->cols = (rs_col_def *)calloc(cc, sizeof(rs_col_def));
        if (!stmt->cols) {
            rs_set_err(c, RUSTSQL_NOMEM, "out of memory");
            rs_mark_broken(c);
            return RUSTSQL_NOMEM;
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
    return RUSTSQL_OK;

bad_header:
    rs_stmt_clear_result(stmt);
    rs_set_err(c, RUSTSQL_ERROR, "malformed ResultHeader column metadata");
    rs_mark_broken(c);
    return RUSTSQL_ERROR;
}

static int rs_handle_row_chunk(rustsql_conn *c, rustsql_stmt *stmt,
                               const uint8_t *payload, uint32_t plen,
                               int has_result_set, uint32_t header_col_count) {
    if (plen < 8u) {
        rs_set_err(c, RUSTSQL_ERROR, "malformed RowChunk");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }
    uint32_t rc_n = rs_read_u32(payload);
    uint32_t cc_n = rs_read_u32(payload + 4);
    uint32_t pos = 8u;
    if (!has_result_set || (rc_n > 0 && cc_n == 0) || cc_n != header_col_count) {
        rs_set_err(c, RUSTSQL_ERROR, "RowChunk protocol violation");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }
    if (!stmt || rc_n == 0 || cc_n == 0) {
        return RUSTSQL_OK;
    }
    if ((size_t)cc_n != stmt->col_count) {
        rs_set_err(c, RUSTSQL_ERROR, "RowChunk column count mismatch");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }
    if ((uint64_t)rc_n > (uint64_t)(plen - 8u) / (uint64_t)cc_n) {
        rs_set_err(c, RUSTSQL_ERROR, "RowChunk exceeds payload size");
        rs_mark_broken(c);
        return RUSTSQL_ERROR;
    }
    if ((size_t)rc_n > SIZE_MAX - stmt->row_count) {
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
            rs_set_err(c, RUSTSQL_ERROR, "RowChunk allocation overflow");
            rs_mark_broken(c);
            return RUSTSQL_ERROR;
        }
        rs_val *nc = (rs_val *)realloc(stmt->cells, ncap * (size_t)cc_n * sizeof(rs_val));
        if (!nc) {
            rs_set_err(c, RUSTSQL_NOMEM, "OOM reading rows");
            rs_mark_broken(c);
            return RUSTSQL_NOMEM;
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
                rs_set_err(c, RUSTSQL_ERROR, "truncated row value");
                rs_mark_broken(c);
                return RUSTSQL_ERROR;
            }
            added_cells++;
        }
    }
    stmt->row_count += (size_t)rc_n;
    return RUSTSQL_OK;
}

int rs_read_result_into(rustsql_conn *c, rustsql_stmt *stmt, int *out_has_result_set) {
    if (stmt) rs_stmt_clear_result(stmt);
    if (out_has_result_set) *out_has_result_set = 0;
    int has_result_set = 0;
    uint32_t header_col_count = 0;
    for (;;) {
        uint8_t mt = 0, flags = 0;
        uint8_t *payload = NULL;
        uint32_t plen = 0;
        if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
            if (stmt) rs_stmt_clear_result(stmt);
            return RUSTSQL_ERROR;
        }

        if (mt == RS_MSG_RESULT_HEADER) {
            has_result_set = 1;
            int rc = rs_handle_result_header(c, stmt, payload, plen, &header_col_count);
            free(payload);
            if (rc != RUSTSQL_OK) {
                if (stmt) rs_stmt_clear_result(stmt);
                return rc;
            }
        } else if (mt == RS_MSG_ROW_CHUNK) {
            int rc = rs_handle_row_chunk(c, stmt, payload, plen, has_result_set, header_col_count);
            free(payload);
            if (rc != RUSTSQL_OK) {
                if (stmt) rs_stmt_clear_result(stmt);
                return rc;
            }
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
                int64_t chg = (int64_t)rs_read_u64(payload + 1);
                c->changes = chg;
                if (chg > 0) c->total_changes += chg;
                c->last_insert_rowid = (int64_t)rs_read_u64(payload + 9);
            }
            c->last_elapsed_us = rs_read_u64(payload + 25);
            c->errcode = RUSTSQL_OK;
            c->extended_errcode = RUSTSQL_OK;
            c->errmsg[0] = '\0';
            free(payload);
            if (out_has_result_set) *out_has_result_set = has_result_set;
            if (stmt) {
                stmt->executed = 1;
                stmt->done = 0;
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
        rs_set_err(c, RUSTSQL_NOMEM, "out of memory");
        return RUSTSQL_NOMEM;
    }
    s->conn = c;
    s->sql = rs_strdup_n(sql, strlen(sql));
    if (!s->sql) {
        free(s);
        rs_set_err(c, RUSTSQL_NOMEM, "out of memory");
        return RUSTSQL_NOMEM;
    }
    s->stmt_id = stmt_id;
    s->param_count = (int)pcount_u32;
    s->hint = c->default_hint;

    if (s->param_count > 0) {
        s->pos_params = (rs_val *)calloc((size_t)s->param_count, sizeof(rs_val));
        if (!s->pos_params) {
            free(s->sql);
            free(s);
            rs_set_err(c, RUSTSQL_NOMEM, "out of memory");
            return RUSTSQL_NOMEM;
        }
        s->pos_count = (size_t)s->param_count;
        s->pos_cap = (size_t)s->param_count;
        for (size_t i = 0; i < s->pos_count; ++i) s->pos_params[i].type = RUSTSQL_NULL;
        rs_collect_stmt_params(s);
    }

    s->prev = NULL;
    s->next = c->stmts_head;
    if (c->stmts_head) c->stmts_head->prev = s;
    c->stmts_head = s;
    c->active_stmt_count++;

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

int rustsql_bind_parameter_index(const rustsql_stmt *s, const char *name) {
    if (!s || !name || !*name || !s->param_names) return 0;
    for (size_t i = 0; i < s->param_name_count; ++i) {
        if (s->param_names[i] && strcmp(s->param_names[i], name) == 0) {
            return (int)(i + 1u);
        }
    }
    return 0;
}

const char *rustsql_bind_parameter_name(const rustsql_stmt *s, int idx) {
    if (!s || idx < 1 || !s->param_names || (size_t)idx > s->param_name_count) return NULL;
    return s->param_names[(size_t)(idx - 1)];
}

const char *rustsql_stmt_sql(const rustsql_stmt *s) {
    return s ? s->sql : NULL;
}

int rustsql_stmt_readonly(const rustsql_stmt *s) {
    if (!s || !s->sql) return 1;
    return rustsql_is_readonly_sql(s->sql);
}

int rustsql_clear_bindings(rustsql_stmt *s) {
    if (!s) return RUSTSQL_MISUSE;
    for (size_t i = 0; i < s->pos_count; ++i) rs_val_clear(&s->pos_params[i]);
    s->pos_count = (s->param_count > 0 && (size_t)s->param_count <= s->pos_cap)
        ? (size_t)s->param_count
        : 0;
    for (size_t i = 0; i < s->named_count; ++i) {
        free(s->named_params[i].name);
        rs_val_clear(&s->named_params[i].val);
    }
    free(s->named_params);
    s->named_params = NULL;
    s->named_count = 0;
    s->pos_bound = 0;
    s->use_named = 0;
    return RUSTSQL_OK;
}

static int rs_is_param_prefix(char ch) {
    return ch == ':' || ch == '@' || ch == '$';
}

static int rs_named_keys_match(const char *existing, const char *incoming) {
    if (strcmp(existing, incoming) == 0) return 1;
    int e_pref = rs_is_param_prefix(existing[0]);
    int i_pref = rs_is_param_prefix(incoming[0]);
    if (e_pref && !i_pref) return strcmp(existing + 1, incoming) == 0;
    if (!e_pref && i_pref) return strcmp(existing, incoming + 1) == 0;
    return 0;
}

static int rs_ensure_pos_slot(rustsql_stmt *s, int idx, rs_val **out) {
    if (!s || idx < 1) return RUSTSQL_MISUSE;
    if (s->use_named && s->named_count > 0) {
        if (s->conn) rs_set_err(s->conn, RUSTSQL_MISUSE, "cannot mix positional and named parameter bindings");
        return RUSTSQL_MISUSE;
    }
    size_t i = (size_t)(idx - 1);
    if (i >= s->pos_cap) {
        if (i == SIZE_MAX || (i + 1u) > SIZE_MAX / sizeof(rs_val)) {
            if (s->conn) rs_set_err(s->conn, RUSTSQL_NOMEM, "parameter index allocation overflow");
            return RUSTSQL_NOMEM;
        }
        size_t nc = i + 1u;
        rs_val *np = (rs_val *)realloc(s->pos_params, nc * sizeof(rs_val));
        if (!np) {
            if (s->conn) rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
            return RUSTSQL_NOMEM;
        }
        for (size_t k = s->pos_cap; k < nc; ++k) {
            memset(&np[k], 0, sizeof(rs_val));
            np[k].type = RUSTSQL_NULL;
        }
        s->pos_params = np;
        s->pos_cap = nc;
    }
    if (i >= s->pos_count) {
        for (size_t k = s->pos_count; k <= i; ++k) {
            rs_val_clear(&s->pos_params[k]);
        }
        s->pos_count = i + 1u;
    }
    s->pos_bound = 1;
    s->use_named = 0;
    rs_val_clear(&s->pos_params[i]);
    *out = &s->pos_params[i];
    return RUSTSQL_OK;
}

static int rs_ensure_named_slot(rustsql_stmt *s, const char *name, rs_val **out) {
    if (!s || !name || !*name) return RUSTSQL_MISUSE;
    if (s->pos_bound) {
        if (s->conn) rs_set_err(s->conn, RUSTSQL_MISUSE, "cannot mix positional and named parameter bindings");
        return RUSTSQL_MISUSE;
    }
    for (size_t i = 0; i < s->named_count; ++i) {
        if (rs_named_keys_match(s->named_params[i].name, name)) {
            /* Prefer explicit prefix if the existing key was bare and incoming has a prefix */
            if (!rs_is_param_prefix(s->named_params[i].name[0]) && rs_is_param_prefix(name[0])) {
                char *pref_dup = rs_strdup_n(name, strlen(name));
                if (!pref_dup) {
                    if (s->conn) rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
                    return RUSTSQL_NOMEM;
                }
                free(s->named_params[i].name);
                s->named_params[i].name = pref_dup;
            }
            s->use_named = 1;
            rs_val_clear(&s->named_params[i].val);
            *out = &s->named_params[i].val;
            return RUSTSQL_OK;
        }
    }
    if (s->named_count == SIZE_MAX || (s->named_count + 1u) > SIZE_MAX / sizeof(rs_named_param)) {
        if (s->conn) rs_set_err(s->conn, RUSTSQL_NOMEM, "named parameter allocation overflow");
        return RUSTSQL_NOMEM;
    }
    char *dup = rs_strdup_n(name, strlen(name));
    if (!dup) {
        if (s->conn) rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
        return RUSTSQL_NOMEM;
    }
    rs_named_param *np = (rs_named_param *)realloc(s->named_params, (s->named_count + 1u) * sizeof(rs_named_param));
    if (!np) {
        free(dup);
        if (s->conn) rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
        return RUSTSQL_NOMEM;
    }
    s->named_params = np;
    rs_named_param *slot = &s->named_params[s->named_count++];
    memset(slot, 0, sizeof(*slot));
    slot->name = dup;
    slot->val.type = RUSTSQL_NULL;
    s->use_named = 1;
    *out = &slot->val;
    return RUSTSQL_OK;
}

static int rs_assign_text(rs_val *v, const char *val, int nbytes) {
    if (!val) { v->type = RUSTSQL_NULL; return RUSTSQL_OK; }
    size_t len = (nbytes < 0) ? strlen(val) : (size_t)nbytes;
    if (len == SIZE_MAX) return RUSTSQL_NOMEM;
    v->bytes = (uint8_t *)malloc(len + 1u);
    if (!v->bytes) return RUSTSQL_NOMEM;
    if (len > 0) memcpy(v->bytes, val, len);
    v->bytes[len] = '\0';
    v->len = len;
    v->type = RUSTSQL_TEXT;
    return RUSTSQL_OK;
}

static int rs_assign_blob(rs_val *v, const void *val, int nbytes) {
    if (!val && nbytes == 0) { v->type = RUSTSQL_NULL; return RUSTSQL_OK; }
    size_t len = (size_t)nbytes;
    if (len == SIZE_MAX) return RUSTSQL_NOMEM;
    v->bytes = (uint8_t *)malloc(len + 1u);
    if (!v->bytes) return RUSTSQL_NOMEM;
    if (len > 0) memcpy(v->bytes, val, len);
    v->bytes[len] = '\0';
    v->len = len;
    v->type = RUSTSQL_BLOB;
    return RUSTSQL_OK;
}

int rustsql_bind_null(rustsql_stmt *s, int idx) {
    rs_val *v = NULL;
    return rs_ensure_pos_slot(s, idx, &v);
}

int rustsql_bind_int64(rustsql_stmt *s, int idx, int64_t val) {
    rs_val *v = NULL;
    int rc = rs_ensure_pos_slot(s, idx, &v);
    if (rc != RUSTSQL_OK) return rc;
    v->type = RUSTSQL_INTEGER;
    v->i64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_double(rustsql_stmt *s, int idx, double val) {
    rs_val *v = NULL;
    int rc = rs_ensure_pos_slot(s, idx, &v);
    if (rc != RUSTSQL_OK) return rc;
    v->type = RUSTSQL_FLOAT;
    v->f64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_text(rustsql_stmt *s, int idx, const char *val, int nbytes) {
    rs_val *v = NULL;
    int rc = rs_ensure_pos_slot(s, idx, &v);
    if (rc != RUSTSQL_OK) return rc;
    return rs_assign_text(v, val, nbytes);
}

int rustsql_bind_blob(rustsql_stmt *s, int idx, const void *val, int nbytes) {
    if (nbytes < 0 || (!val && nbytes > 0)) return RUSTSQL_MISUSE;
    rs_val *v = NULL;
    int rc = rs_ensure_pos_slot(s, idx, &v);
    if (rc != RUSTSQL_OK) return rc;
    return rs_assign_blob(v, val, nbytes);
}

int rustsql_bind_named_null(rustsql_stmt *s, const char *name) {
    rs_val *v = NULL;
    return rs_ensure_named_slot(s, name, &v);
}

int rustsql_bind_named_int64(rustsql_stmt *s, const char *name, int64_t val) {
    rs_val *v = NULL;
    int rc = rs_ensure_named_slot(s, name, &v);
    if (rc != RUSTSQL_OK) return rc;
    v->type = RUSTSQL_INTEGER;
    v->i64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_named_double(rustsql_stmt *s, const char *name, double val) {
    rs_val *v = NULL;
    int rc = rs_ensure_named_slot(s, name, &v);
    if (rc != RUSTSQL_OK) return rc;
    v->type = RUSTSQL_FLOAT;
    v->f64 = val;
    return RUSTSQL_OK;
}

int rustsql_bind_named_text(rustsql_stmt *s, const char *name, const char *val, int nbytes) {
    rs_val *v = NULL;
    int rc = rs_ensure_named_slot(s, name, &v);
    if (rc != RUSTSQL_OK) return rc;
    return rs_assign_text(v, val, nbytes);
}

int rustsql_bind_named_blob(rustsql_stmt *s, const char *name, const void *val, int nbytes) {
    if (nbytes < 0 || (!val && nbytes > 0)) return RUSTSQL_MISUSE;
    rs_val *v = NULL;
    int rc = rs_ensure_named_slot(s, name, &v);
    if (rc != RUSTSQL_OK) return rc;
    return rs_assign_blob(v, val, nbytes);
}

int rustsql_step(rustsql_stmt *s) {
    if (!s || !s->conn) return RUSTSQL_MISUSE;
    if (s->executed && s->done) {
        rs_stmt_clear_result(s);
    }
    if (!s->executed) {
        rs_buf b = {0};
        if (!rs_buf_u32(&b, s->stmt_id) || !rs_buf_u8(&b, (uint8_t)s->hint)) {
            rs_buf_free(&b);
            rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
            return RUSTSQL_NOMEM;
        }
        if (s->use_named && s->named_count > 0) {
            if (!rs_buf_u8(&b, 2) || !rs_buf_u32(&b, (uint32_t)s->named_count)) {
                rs_buf_free(&b);
                rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
                return RUSTSQL_NOMEM;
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
                rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
                return RUSTSQL_NOMEM;
            }
            for (size_t i = 0; i < s->pos_count; ++i) {
                if (!rs_pack_val(&b, &s->pos_params[i])) {
                    rs_buf_free(&b);
                    rs_set_err(s->conn, RUSTSQL_ERROR, "failed encoding positional parameters");
                    return RUSTSQL_ERROR;
                }
            }
        } else if (!rs_buf_u8(&b, 0)) {
            rs_buf_free(&b);
            rs_set_err(s->conn, RUSTSQL_NOMEM, "out of memory");
            return RUSTSQL_NOMEM;
        }
        int ok = rs_write_frame(s->conn, RS_MSG_EXECUTE, 0, b.data, b.len);
        rs_buf_free(&b);
        if (!ok) return RUSTSQL_ERROR;
        int rc = rs_read_result_into(s->conn, s, NULL);
        if (rc != RUSTSQL_OK) return rc;
        rs_update_tx_state(s->conn, s->sql);
    } else {
        s->row_idx++;
    }
    if (s->row_idx < s->row_count) return RUSTSQL_ROW;
    s->done = 1;
    return RUSTSQL_DONE;
}

int rustsql_reset(rustsql_stmt *s) {
    if (!s) return RUSTSQL_MISUSE;
    rs_stmt_clear_result(s);
    return RUSTSQL_OK;
}

rustsql_conn *rustsql_stmt_conn(const rustsql_stmt *s) {
    return s ? s->conn : NULL;
}

const char *rustsql_stmt_errmsg(const rustsql_stmt *s) {
    if (!s) return "invalid statement handle";
    if (!s->conn) return "statement connection is closed";
    return rustsql_errmsg(s->conn);
}

int rustsql_finalize(rustsql_stmt *s) {
    if (!s) return RUSTSQL_OK;
    if (s->conn) {
        rustsql_conn *c = s->conn;
        if (s->prev) s->prev->next = s->next;
        else if (c->stmts_head == s) c->stmts_head = s->next;
        if (s->next) s->next->prev = s->prev;
        if (c->active_stmt_count > 0) c->active_stmt_count--;
        s->prev = NULL;
        s->next = NULL;

        if (c->fd >= 0) {
            uint8_t p[4] = {
                (uint8_t)((s->stmt_id >> 24) & 0xFFu),
                (uint8_t)((s->stmt_id >> 16) & 0xFFu),
                (uint8_t)((s->stmt_id >> 8) & 0xFFu),
                (uint8_t)(s->stmt_id & 0xFFu)
            };
            (void)rs_write_frame(c, RS_MSG_CLOSE_STMT, 0, p, 4);
        }
        s->conn = NULL;
    }
    rs_stmt_clear_result(s);
    for (size_t i = 0; i < s->pos_cap; ++i) rs_val_clear(&s->pos_params[i]);
    free(s->pos_params);
    for (size_t i = 0; i < s->named_count; ++i) {
        free(s->named_params[i].name);
        rs_val_clear(&s->named_params[i].val);
    }
    free(s->named_params);
    if (s->param_names) {
        for (size_t i = 0; i < s->param_name_count; ++i) free(s->param_names[i]);
        free(s->param_names);
    }
    free(s->sql);
    free(s);
    return RUSTSQL_OK;
}

static const rs_val *rs_cur_cell(const rustsql_stmt *s, int col) {
    if (!s || !s->executed || s->done || s->row_idx >= s->row_count) return NULL;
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

static int64_t rs_double_to_i64_safe(double d) {
    if (!isfinite(d)) {
        if (d > 0.0) return INT64_MAX;
        if (d < 0.0) return INT64_MIN;
        return 0;
    }
    if (d >= 9223372036854775808.0) return INT64_MAX;
    if (d < -9223372036854775808.0) return INT64_MIN;
    return (int64_t)d;
}

int64_t rustsql_column_int64(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v) return 0;
    if (v->type == RUSTSQL_INTEGER) return v->i64;
    if (v->type == RUSTSQL_FLOAT) return rs_double_to_i64_safe(v->f64);
    if ((v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) && v->bytes) {
        char *endp = NULL;
        errno = 0;
        long long iv = strtoll((const char *)v->bytes, &endp, 10);
        if (endp && (*endp == '.' || *endp == 'e' || *endp == 'E')) {
            return rs_double_to_i64_safe(rs_strtod_c((const char *)v->bytes));
        }
        return (int64_t)iv;
    }
    return 0;
}

double rustsql_column_double(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v) return 0.0;
    if (v->type == RUSTSQL_FLOAT) return v->f64;
    if (v->type == RUSTSQL_INTEGER) return (double)v->i64;
    if ((v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) && v->bytes) {
        return rs_strtod_c((const char *)v->bytes);
    }
    return 0.0;
}

const char *rustsql_column_text(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v || v->type == RUSTSQL_NULL) return NULL;
    if (v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) return (const char *)v->bytes;
    return v->num_text;
}

const void *rustsql_column_blob(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v || v->type == RUSTSQL_NULL) return NULL;
    if (v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) return v->bytes;
    return v->num_text;
}

int rustsql_column_bytes(const rustsql_stmt *s, int col) {
    const rs_val *v = rs_cur_cell(s, col);
    if (!v || v->type == RUSTSQL_NULL) return 0;
    if (v->type == RUSTSQL_TEXT || v->type == RUSTSQL_BLOB) return (int)v->len;
    return (int)v->num_text_len;
}
