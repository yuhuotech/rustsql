#include "rustsql.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); return 1; } } while (0)

int main(void) {
    const char *dsn = getenv("RUSTSQL_TEST_DSN");
    if (!dsn || !*dsn) {
        printf("RUSTSQL_TEST_DSN not set, skipping C test\n");
        return 0;
    }

    rustsql_conn *conn = NULL;
    CHECK(rustsql_open(dsn, &conn) == RUSTSQL_OK);
    CHECK(conn != NULL);
    CHECK(rustsql_ping(conn) == RUSTSQL_OK);
    CHECK(strcmp(rustsql_database(conn), "default") == 0);
    CHECK(rustsql_session_id(conn) > 0);

    CHECK(rustsql_exec(conn, "DROP TABLE IF EXISTS c_metrics", NULL, NULL) == RUSTSQL_OK);
    CHECK(rustsql_exec(conn,
        "CREATE TABLE c_metrics (id INTEGER PRIMARY KEY, svc TEXT, val REAL, raw BLOB)",
        NULL, NULL) == RUSTSQL_OK);

    /* Transaction + PreparedStatement + Savepoint rollback */
    CHECK(rustsql_begin_immediate(conn) == RUSTSQL_OK);
    CHECK(rustsql_in_transaction(conn) == 1);

    rustsql_stmt *ins = NULL;
    CHECK(rustsql_prepare(conn, "INSERT INTO c_metrics (id, svc, val, raw) VALUES (?, ?, ?, ?)", &ins) == RUSTSQL_OK);
    CHECK(rustsql_bind_parameter_count(ins) == 4);

    const uint8_t blob[4] = {0xCA, 0xFE, 0xBA, 0xBE};
    for (int i = 1; i <= 40; ++i) {
        const char *svc = (i % 2 == 0) ? "auth" : "billing";
        CHECK(rustsql_bind_int64(ins, 1, i) == RUSTSQL_OK);
        CHECK(rustsql_bind_text(ins, 2, svc, -1) == RUSTSQL_OK);
        CHECK(rustsql_bind_double(ins, 3, (double)i * 1.25) == RUSTSQL_OK);
        CHECK(rustsql_bind_blob(ins, 4, blob, 4) == RUSTSQL_OK);
        CHECK(rustsql_step(ins) == RUSTSQL_DONE);
        CHECK(rustsql_reset(ins) == RUSTSQL_OK);
    }

    /* Savepoint rollback inside tx */
    CHECK(rustsql_savepoint(conn, "sp_c") == RUSTSQL_OK);
    CHECK(rustsql_bind_int64(ins, 1, 999) == RUSTSQL_OK);
    CHECK(rustsql_bind_text(ins, 2, "ghost", -1) == RUSTSQL_OK);
    CHECK(rustsql_bind_double(ins, 3, 999.0) == RUSTSQL_OK);
    CHECK(rustsql_bind_null(ins, 4) == RUSTSQL_OK);
    CHECK(rustsql_step(ins) == RUSTSQL_DONE);
    CHECK(rustsql_rollback_to_savepoint(conn, "sp_c") == RUSTSQL_OK);
    CHECK(rustsql_release_savepoint(conn, "sp_c") == RUSTSQL_OK);

    CHECK(rustsql_finalize(ins) == RUSTSQL_OK);
    CHECK(rustsql_commit(conn) == RUSTSQL_OK);
    CHECK(rustsql_in_transaction(conn) == 0);

    /* Constraint error code check */
    int dup_rc = rustsql_exec(conn, "INSERT INTO c_metrics VALUES (1, 'dup', 0.0, NULL)", NULL, NULL);
    CHECK(dup_rc == RUSTSQL_CONSTRAINT);

    /* Named parameters + OLAP aggregation */
    rustsql_stmt *q = NULL;
    CHECK(rustsql_prepare(conn,
        "SELECT svc, COUNT(*) AS cnt, SUM(val) AS total FROM c_metrics WHERE id <= :max_id GROUP BY svc ORDER BY svc",
        &q) == RUSTSQL_OK);
    CHECK(rustsql_bind_named_int64(q, "max_id", 40) == RUSTSQL_OK);
    CHECK(rustsql_step(q) == RUSTSQL_ROW);
    CHECK(rustsql_column_count(q) == 3);
    CHECK(strcmp(rustsql_column_name(q, 0), "svc") == 0);
    CHECK(strcmp(rustsql_column_text(q, 0), "auth") == 0);
    CHECK(rustsql_column_int64(q, 1) == 20);
    CHECK(rustsql_step(q) == RUSTSQL_ROW);
    CHECK(strcmp(rustsql_column_text(q, 0), "billing") == 0);
    CHECK(rustsql_column_int64(q, 1) == 20);
    CHECK(rustsql_step(q) == RUSTSQL_DONE);
    CHECK(rustsql_finalize(q) == RUSTSQL_OK);

    /* Forced OLAP check */
    rustsql_stmt *olap = NULL;
    CHECK(rustsql_prepare(conn, "SELECT COUNT(*) FROM c_metrics", &olap) == RUSTSQL_OK);
    CHECK(rustsql_stmt_set_hint(olap, RUSTSQL_HINT_OLAP) == RUSTSQL_OK);
    CHECK(rustsql_step(olap) == RUSTSQL_ROW);
    CHECK(rustsql_column_int64(olap, 0) == 40);
    CHECK(strcmp(rustsql_last_engine(conn), "OLAP") == 0);
    CHECK(rustsql_finalize(olap) == RUSTSQL_OK);

    /* Regression: unknown tls / invalid timeout_ms / Round 2 DSN & errbuf checks */
    {
        rustsql_conn *bad = NULL;
        char errbuf[256] = {0};
        CHECK(rustsql_open_ex("rustsql://127.0.0.1:6330/default?tls=bogus", &bad, errbuf, sizeof(errbuf)) != RUSTSQL_OK);
        CHECK(strlen(errbuf) > 0);
        CHECK(rustsql_open("rustsql://127.0.0.1:6330/default?timeout_ms=0", &bad) != RUSTSQL_OK);
        CHECK(rustsql_open("rustsql://127.0.0.1:0/default", &bad) != RUSTSQL_OK);
        CHECK(rustsql_open("rustsql://127.0.0.1:65536/default", &bad) != RUSTSQL_OK);
        CHECK(rustsql_open("rustsql://127.0.0.1:6330/bad%00db", &bad) != RUSTSQL_OK);
        CHECK(rustsql_open("rustsql://127.0.0.1:6330/default?ca_pem=", &bad) != RUSTSQL_OK);
    }

    /* Round 2 regressions: C2-02 active stmt detach, C2-04 auto-reset/UB/BLOB, C2-05 tx/changes/DSN, C2-06 params/float format */
    {
        /* #fragment stripping and explicit tls=off precedence over ca_pem= */
        char dsn_frag[512];
        const char *sep = strchr(dsn, '?') ? "&" : "?";
        snprintf(dsn_frag, sizeof(dsn_frag), "%s%stls=off&ca_pem=/nonexistent.pem#ignored_frag", dsn, sep);
        if (!strstr(dsn, "tls=require") && !strstr(dsn, "tls=insecure") && !strstr(dsn, "tls=on")) {
            rustsql_conn *c2 = NULL;
            CHECK(rustsql_open(dsn_frag, &c2) == RUSTSQL_OK);
            /* C2-02: close connection while statement is still live, then step & finalize without UAF */
            rustsql_stmt *dangling = NULL;
            CHECK(rustsql_prepare(c2, "SELECT 1", &dangling) == RUSTSQL_OK);
            CHECK(rustsql_active_stmt_count(c2) == 1);
            CHECK(rustsql_close(c2) == RUSTSQL_OK);
            CHECK(rustsql_step(dangling) == RUSTSQL_MISUSE);
            CHECK(rustsql_finalize(dangling) == RUSTSQL_OK);
        }

        /* C2-04: step() after DONE auto-resets and re-executes */
        rustsql_stmt *reexec = NULL;
        CHECK(rustsql_prepare(conn, "SELECT 77", &reexec) == RUSTSQL_OK);
        CHECK(rustsql_step(reexec) == RUSTSQL_ROW);
        CHECK(rustsql_column_int64(reexec, 0) == 77);
        CHECK(rustsql_step(reexec) == RUSTSQL_DONE);
        CHECK(rustsql_step(reexec) == RUSTSQL_ROW);
        CHECK(rustsql_column_int64(reexec, 0) == 77);
        CHECK(rustsql_step(reexec) == RUSTSQL_DONE);
        CHECK(rustsql_finalize(reexec) == RUSTSQL_OK);

        /* C2-04 & C2-06: float->int64 UB guard, BLOB numeric coercion, SQLite %.15g float text format */
        rustsql_stmt *conv = NULL;
        CHECK(rustsql_prepare(conn, "SELECT 1e30, -1e30, CAST('42' AS BLOB), 0.1 + 0.2, 2.0", &conv) == RUSTSQL_OK);
        CHECK(rustsql_step(conv) == RUSTSQL_ROW);
        CHECK(rustsql_column_int64(conv, 0) == INT64_MAX);
        CHECK(rustsql_column_int64(conv, 1) == INT64_MIN);
        CHECK(rustsql_column_int64(conv, 2) == 42);
        CHECK(rustsql_column_double(conv, 2) == 42.0);
        CHECK(strcmp(rustsql_column_text(conv, 3), "0.3") == 0);
        CHECK(strcmp(rustsql_column_text(conv, 4), "2.0") == 0);
        CHECK(rustsql_finalize(conv) == RUSTSQL_OK);

        /* C2-05: lexical tx state (SAVEPOINT, ROLLBACK TRANSACTION TO, RELEASE, multi-statement) */
        CHECK(rustsql_in_transaction(conn) == 0);
        CHECK(rustsql_exec(conn, "SAVEPOINT sp_top", NULL, NULL) == RUSTSQL_OK);
        CHECK(rustsql_in_transaction(conn) == 1);
        CHECK(rustsql_exec(conn, "ROLLBACK TRANSACTION TO SAVEPOINT sp_top", NULL, NULL) == RUSTSQL_OK);
        CHECK(rustsql_in_transaction(conn) == 1);
        CHECK(rustsql_exec(conn, "RELEASE sp_top", NULL, NULL) == RUSTSQL_OK);
        CHECK(rustsql_in_transaction(conn) == 0);
        CHECK(rustsql_exec(conn, "/* comment */ BEGIN; SELECT 1; COMMIT;", NULL, NULL) == RUSTSQL_OK);
        CHECK(rustsql_in_transaction(conn) == 0);

        /* C2-05: rustsql_exec on SELECT returns 0 affected rows without wiping rustsql_changes(conn) */
        int64_t aff = -1;
        CHECK(rustsql_exec(conn, "INSERT INTO c_metrics (id, svc, val, raw) VALUES (2000, 't', 1.0, NULL)", &aff, NULL) == RUSTSQL_OK);
        CHECK(aff == 1);
        CHECK(rustsql_exec(conn, "SELECT 1", &aff, NULL) == RUSTSQL_OK);
        CHECK(aff == 0);
        CHECK(rustsql_changes(conn) == 1);
        CHECK(rustsql_total_changes(conn) >= 41);
        CHECK(rustsql_exec(conn, "DELETE FROM c_metrics WHERE id = 2000", NULL, NULL) == RUSTSQL_OK);

        /* C2-06: parameter metadata + clear_bindings restoring pos_count + readonly check */
        rustsql_stmt *pm = NULL;
        CHECK(rustsql_prepare(conn, "SELECT :alpha, :beta", &pm) == RUSTSQL_OK);
        CHECK(rustsql_stmt_readonly(pm) == 1);
        CHECK(rustsql_bind_parameter_index(pm, ":alpha") == 1);
        CHECK(rustsql_bind_parameter_index(pm, ":beta") == 2);
        CHECK(strcmp(rustsql_bind_parameter_name(pm, 1), ":alpha") == 0);
        CHECK(strcmp(rustsql_bind_parameter_name(pm, 2), ":beta") == 0);
        CHECK(rustsql_bind_int64(pm, 0, 999) == RUSTSQL_RANGE);
        CHECK(rustsql_bind_int64(pm, 5, 999) == RUSTSQL_RANGE);
        CHECK(rustsql_bind_int64(pm, 1000000000, 999) == RUSTSQL_RANGE);
        CHECK(rustsql_clear_bindings(pm) == RUSTSQL_OK);
        CHECK(rustsql_bind_int64(pm, 1, 11) == RUSTSQL_OK);
        CHECK(rustsql_bind_int64(pm, 2, 22) == RUSTSQL_OK);
        CHECK(rustsql_step(pm) == RUSTSQL_ROW);
        CHECK(rustsql_column_int64(pm, 0) == 11 && rustsql_column_int64(pm, 1) == 22);
        CHECK(rustsql_finalize(pm) == RUSTSQL_OK);
        CHECK(rustsql_is_readonly_sql("WITH c AS (SELECT 1) SELECT * FROM c") == 1);
        CHECK(rustsql_is_readonly_sql("WITH c AS (SELECT 1) INSERT INTO c_metrics(id) SELECT * FROM c") == 0);
    }

    /* Regression: quoted savepoint name must not inject SQL, bind_blob(NULL, >0) must return MISUSE,
       column_text must format numeric columns, SELECT must not clear changes/last_insert_rowid */
    {
        CHECK(rustsql_begin(conn) == RUSTSQL_OK);
        CHECK(rustsql_savepoint(conn, "sp\"inject; DROP TABLE c_metrics; --") == RUSTSQL_OK);
        CHECK(rustsql_rollback_to_savepoint(conn, "sp\"inject; DROP TABLE c_metrics; --") == RUSTSQL_OK);
        CHECK(rustsql_release_savepoint(conn, "sp\"inject; DROP TABLE c_metrics; --") == RUSTSQL_OK);
        CHECK(rustsql_commit(conn) == RUSTSQL_OK);

        rustsql_stmt *chk = NULL;
        CHECK(rustsql_prepare(conn, "SELECT COUNT(*) FROM c_metrics", &chk) == RUSTSQL_OK);
        CHECK(rustsql_bind_blob(chk, 1, NULL, 10) == RUSTSQL_MISUSE);
        CHECK(rustsql_step(chk) == RUSTSQL_ROW);
        const char *cnt_txt = rustsql_column_text(chk, 0);
        CHECK(cnt_txt != NULL && strcmp(cnt_txt, "40") == 0);
        CHECK(rustsql_finalize(chk) == RUSTSQL_OK);

        CHECK(rustsql_exec(conn, "INSERT INTO c_metrics (id, svc, val, raw) VALUES (1000, 'keep', 1.0, NULL)", NULL, NULL) == RUSTSQL_OK);
        CHECK(rustsql_changes(conn) == 1 && rustsql_last_insert_rowid(conn) == 1000);
        rustsql_stmt *sel = NULL;
        CHECK(rustsql_prepare(conn, "SELECT 1", &sel) == RUSTSQL_OK);
        CHECK(rustsql_step(sel) == RUSTSQL_ROW);
        CHECK(rustsql_finalize(sel) == RUSTSQL_OK);
        CHECK(rustsql_changes(conn) == 1 && rustsql_last_insert_rowid(conn) == 1000);
        CHECK(rustsql_exec(conn, "DELETE FROM c_metrics WHERE id = 1000", NULL, NULL) == RUSTSQL_OK);

        /* FIX-15: reject mixing positional & named bindings, deduplicate bare/prefixed named params, scan $ns::var */
        rustsql_stmt *mix = NULL;
        CHECK(rustsql_prepare(conn, "SELECT :a + :b", &mix) == RUSTSQL_OK);
        CHECK(rustsql_bind_int64(mix, 1, 10) == RUSTSQL_OK);
        CHECK(rustsql_bind_named_int64(mix, ":b", 20) == RUSTSQL_MISUSE);
        CHECK(rustsql_clear_bindings(mix) == RUSTSQL_OK);
        CHECK(rustsql_bind_named_int64(mix, ":a", 10) == RUSTSQL_OK);
        CHECK(rustsql_bind_int64(mix, 2, 20) == RUSTSQL_MISUSE);
        CHECK(rustsql_bind_named_int64(mix, "a", 15) == RUSTSQL_OK);
        CHECK(rustsql_bind_named_int64(mix, ":b", 27) == RUSTSQL_OK);
        CHECK(rustsql_step(mix) == RUSTSQL_ROW);
        CHECK(rustsql_column_int64(mix, 0) == 42);
        CHECK(rustsql_finalize(mix) == RUSTSQL_OK);

        rustsql_stmt *tcl = NULL;
        CHECK(rustsql_prepare(conn, "SELECT $ns::var", &tcl) == RUSTSQL_OK);
        CHECK(rustsql_bind_parameter_index(tcl, "$ns::var") == 1);
        const char *tcl_name = rustsql_bind_parameter_name(tcl, 1);
        CHECK(tcl_name != NULL && strcmp(tcl_name, "$ns::var") == 0);
        CHECK(rustsql_finalize(tcl) == RUSTSQL_OK);

        /* Failed multi-statement BEGIN + invalid stmt still tracks active tx; rollback cleans up */
        CHECK(rustsql_exec(conn, "BEGIN; INSERT INTO no_such_table_xyz VALUES (1)", NULL, NULL) != RUSTSQL_OK);
        CHECK(rustsql_in_transaction(conn) == 1);
        CHECK(rustsql_rollback(conn) == RUSTSQL_OK);
        CHECK(rustsql_in_transaction(conn) == 0);
        /* Rollback after SQLite ON CONFLICT ROLLBACK auto-rollback succeeds cleanly */
        CHECK(rustsql_exec(conn, "CREATE TABLE IF NOT EXISTS c_ar_t (id INTEGER PRIMARY KEY)", NULL, NULL) == RUSTSQL_OK);
        CHECK(rustsql_exec(conn, "DELETE FROM c_ar_t; INSERT INTO c_ar_t VALUES (1)", NULL, NULL) == RUSTSQL_OK);
        CHECK(rustsql_begin(conn) == RUSTSQL_OK);
        CHECK(rustsql_exec(conn, "INSERT OR ROLLBACK INTO c_ar_t VALUES (1)", NULL, NULL) != RUSTSQL_OK);
        CHECK(rustsql_rollback(conn) == RUSTSQL_OK);
        CHECK(rustsql_in_transaction(conn) == 0);
    }

    /* Online serialize() & backup() */
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    CHECK(rustsql_serialize(conn, &raw, &raw_len) == RUSTSQL_OK);
    CHECK(raw_len > 100 && memcmp(raw, "SQLite format 3\0", 16) == 0);
    rustsql_free(raw);

    const char *backup_path = getenv("RUSTSQL_TEST_C_BACKUP");
    if (backup_path && *backup_path) {
        CHECK(rustsql_backup(conn, backup_path) == RUSTSQL_OK);
    }
    CHECK(rustsql_close(conn) == RUSTSQL_OK);

    /* Real CA-verified TLS test if env vars are provided */
    const char *tls_dsn = getenv("RUSTSQL_TEST_TLS_DSN");
    const char *ca_pem = getenv("RUSTSQL_TEST_CA_PEM");
    if (tls_dsn && *tls_dsn) {
        rustsql_conn *tconn = NULL;
        CHECK(rustsql_open_tls(tls_dsn, ca_pem, 1, &tconn) == RUSTSQL_OK);
        CHECK(rustsql_ping(tconn) == RUSTSQL_OK);
        rustsql_stmt *ts = NULL;
        CHECK(rustsql_prepare(tconn, "SELECT 2026", &ts) == RUSTSQL_OK);
        CHECK(rustsql_step(ts) == RUSTSQL_ROW);
        CHECK(rustsql_column_int64(ts, 0) == 2026);
        CHECK(rustsql_finalize(ts) == RUSTSQL_OK);
        CHECK(rustsql_close(tconn) == RUSTSQL_OK);
        printf("C11 OpenSSL CA-verified TLS PASSED!\n");
    }

    printf("Exhaustive C11 RustSQL SDK suite PASSED!\n");
    return 0;
}
