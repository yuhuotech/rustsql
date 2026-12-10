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
        CHECK(sqlite3_finalize(s1) == SQLITE_OK);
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
