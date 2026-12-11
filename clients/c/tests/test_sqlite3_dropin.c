#define RUSTSQL_DROPIN_SQLITE3
#include "rustsql_sqlite3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); exit(1); } } while (0)

static int count_cb(void *userdata, int argc, char **argv, char **col_names) {
    int *sum = (int *)userdata;
    CHECK(argc == 2);
    CHECK(strcmp(col_names[0], "id") == 0);
    *sum += atoi(argv[0]);
    return 0;
}

static int abort_cb(void *userdata, int argc, char **argv, char **col_names) {
    (void)userdata;
    (void)argc;
    (void)argv;
    (void)col_names;
    return 1;
}

static void run_sqlite3_dropin_suite(const char *target, int expect_remote) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(target, &db) == SQLITE_OK);
    CHECK(rsqlite3_is_remote(db) == expect_remote);

    char *errmsg = NULL;
    CHECK(sqlite3_exec(db, "DROP TABLE IF EXISTS dropin_t; CREATE TABLE dropin_t (id INTEGER PRIMARY KEY, label TEXT, score REAL);", NULL, NULL, &errmsg) == SQLITE_OK);

    CHECK(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_get_autocommit(db) == 0);

    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO dropin_t (id, label, score) VALUES (?, ?, ?)", -1, &ins, NULL) == SQLITE_OK);
    for (int i = 1; i <= 5; ++i) {
        char buf[32];
        snprintf(buf, sizeof(buf), "item_%d", i);
        CHECK(sqlite3_bind_int(ins, 1, i) == SQLITE_OK);
        CHECK(sqlite3_bind_text(ins, 2, buf, -1, SQLITE_TRANSIENT) == SQLITE_OK);
        CHECK(sqlite3_bind_double(ins, 3, i * 2.5) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(ins) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_get_autocommit(db) == 1);

    /* sqlite3_exec with callback */
    int id_sum = 0;
    CHECK(sqlite3_exec(db, "SELECT id, label FROM dropin_t ORDER BY id", count_cb, &id_sum, &errmsg) == SQLITE_OK);
    CHECK(id_sum == 15);

    /* Prepared SELECT with column metadata */
    sqlite3_stmt *sel = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT id, label, score FROM dropin_t WHERE id = ?", -1, &sel, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_int(sel, 1, 3) == SQLITE_OK);
    CHECK(sqlite3_step(sel) == SQLITE_ROW);
    CHECK(sqlite3_column_count(sel) == 3);
    CHECK(sqlite3_column_int(sel, 0) == 3);
    CHECK(strcmp((const char *)sqlite3_column_text(sel, 1), "item_3") == 0);
    CHECK(sqlite3_column_double(sel, 2) == 7.5);
    CHECK(sqlite3_step(sel) == SQLITE_DONE);
    CHECK(sqlite3_finalize(sel) == SQLITE_OK);

    /* Regression: errmsg freed via sqlite3_free (both local and remote) + prepare_v2 nByte/pzTail safety */
    {
        char *err = NULL;
        int bad_rc = sqlite3_exec(db, "SELECT * FROM nonexistent_table_xyz", NULL, NULL, &err);
        CHECK(bad_rc != SQLITE_OK);
        CHECK(err != NULL && strlen(err) > 0);
        sqlite3_free(err);

        const char *multi = "SELECT 10; SELECT 20;";
        const char *tail = NULL;
        sqlite3_stmt *s1 = NULL;
        CHECK(sqlite3_prepare_v2(db, multi, 1000, &s1, &tail) == SQLITE_OK);
        CHECK(tail != NULL && strstr(tail, "SELECT 20") != NULL);
        CHECK(sqlite3_step(s1) == SQLITE_ROW);
        CHECK(sqlite3_column_int(s1, 0) == 10);
        /* C2-02: sqlite3_close with unfinalized stmt must return SQLITE_BUSY */
        CHECK(sqlite3_close(db) == SQLITE_BUSY);
        CHECK(sqlite3_finalize(s1) == SQLITE_OK);

        /* C2-03: prepare_v3 NULL SQL -> MISUSE; comment-only/empty SQL -> OK + NULL stmt */
        sqlite3_stmt *empty_stmt = (sqlite3_stmt *)0x1;
        CHECK(sqlite3_prepare_v3(db, NULL, -1, 0, &empty_stmt, NULL) == SQLITE_MISUSE);
        CHECK(sqlite3_prepare_v3(db, "   -- only comment\n  ", -1, 0, &empty_stmt, &tail) == SQLITE_OK);
        CHECK(empty_stmt == NULL);

        /* C2-03: CREATE TRIGGER with inner semicolons + CASE...END must not be split mid-trigger */
        const char *trig_sql =
            "CREATE TEMP TRIGGER IF NOT EXISTS tr_r2 AFTER INSERT ON dropin_t "
            "BEGIN SELECT CASE WHEN NEW.id > 0 THEN 1 ELSE 0 END; END; SELECT 99;";
        sqlite3_stmt *tr = NULL;
        const char *tr_tail = NULL;
        CHECK(sqlite3_prepare_v2(db, trig_sql, -1, &tr, &tr_tail) == SQLITE_OK);
        CHECK(tr != NULL);
        CHECK(tr_tail != NULL && strstr(tr_tail, "SELECT 99") != NULL);
        CHECK(sqlite3_step(tr) == SQLITE_DONE);
        CHECK(sqlite3_finalize(tr) == SQLITE_OK);

        /* C2-05: sqlite3_exec with callback handles multi-statement SQL and sets errmsg on SQLITE_ABORT */
        int multi_sum = 0;
        CHECK(sqlite3_exec(db, "SELECT 3 AS id, 'a' AS label; SELECT 4 AS id, 'b' AS label;", count_cb, &multi_sum, &err) == SQLITE_OK);
        CHECK(multi_sum == 7);
        err = NULL;
        CHECK(sqlite3_exec(db, "SELECT 1 AS id, 'x' AS label", abort_cb, NULL, &err) == SQLITE_ABORT);
        CHECK(err != NULL && strstr(err, "abort") != NULL);
        CHECK(sqlite3_errcode(db) == SQLITE_ABORT);
        sqlite3_free(err);

        /* C2-06: bind_parameter_index/name, stmt_readonly, total_changes, sql */
        sqlite3_stmt *named = NULL;
        CHECK(sqlite3_prepare_v2(db, "SELECT :x + :y", -1, &named, NULL) == SQLITE_OK);
        CHECK(sqlite3_stmt_readonly(named) == 1);
        CHECK(sqlite3_sql(named) != NULL && strstr(sqlite3_sql(named), ":x") != NULL);
        int ix = sqlite3_bind_parameter_index(named, ":x");
        int iy = sqlite3_bind_parameter_index(named, ":y");
        CHECK(ix == 1 && iy == 2);
        CHECK(strcmp(sqlite3_bind_parameter_name(named, 1), ":x") == 0);
        CHECK(sqlite3_bind_int(named, ix, 10) == SQLITE_OK);
        CHECK(sqlite3_bind_int(named, iy, 32) == SQLITE_OK);
        CHECK(sqlite3_step(named) == SQLITE_ROW);
        CHECK(sqlite3_column_int(named, 0) == 42);
        CHECK(sqlite3_finalize(named) == SQLITE_OK);
        CHECK(sqlite3_total_changes(db) >= 5);
    }

    /* C2-05: remote SQLITE_OPEN_READONLY enforcement */
    if (expect_remote) {
        sqlite3 *ro = NULL;
        CHECK(sqlite3_open_v2(target, &ro, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
        char *ro_err = NULL;
        CHECK(sqlite3_exec(ro, "SELECT 1", NULL, NULL, &ro_err) == SQLITE_OK);
        CHECK(sqlite3_exec(ro, "INSERT INTO dropin_t VALUES (9999, 'ro', 1.0)", NULL, NULL, &ro_err) == SQLITE_READONLY);
        CHECK(ro_err != NULL);
        CHECK(sqlite3_errcode(ro) == SQLITE_READONLY);
        CHECK(strstr(sqlite3_errmsg(ro), "readonly") != NULL);
        sqlite3_free(ro_err);
        sqlite3_stmt *ro_stmt = NULL;
        CHECK(sqlite3_prepare_v2(ro, "DELETE FROM dropin_t WHERE id = 9999", -1, &ro_stmt, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(ro_stmt) == SQLITE_READONLY);
        CHECK(sqlite3_errcode(ro) == SQLITE_READONLY);
        CHECK(strstr(sqlite3_errmsg(ro), "readonly") != NULL);
        CHECK(sqlite3_finalize(ro_stmt) == SQLITE_OK);
        CHECK(sqlite3_close(ro) == SQLITE_OK);
    }

    /* Online serialize works in BOTH local :memory: and remote rustsql:// */
    uint8_t *raw = NULL;
    size_t len = 0;
    CHECK(rsqlite3_serialize_db(db, &raw, &len) == SQLITE_OK);
    CHECK(len > 100 && memcmp(raw, "SQLite format 3\0", 16) == 0);
    sqlite3_free(raw);

    CHECK(sqlite3_close(db) == SQLITE_OK);
}

int main(void) {
    run_sqlite3_dropin_suite(":memory:", 0);
    printf("C sqlite3 drop-in suite (local :memory:) PASSED!\n");

    const char *dsn = getenv("RUSTSQL_TEST_DSN");
    if (dsn && *dsn) {
        run_sqlite3_dropin_suite(dsn, 1);
        printf("C sqlite3 drop-in suite (remote rustsql://) PASSED!\n");
    }
    return 0;
}
