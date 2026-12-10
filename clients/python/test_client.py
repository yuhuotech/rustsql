import os
import sqlite3
import sys
import tempfile

import rustsql


def run_exhaustive_suite(target: str, expect_remote: bool) -> None:
    traced = []
    conn = rustsql.connect(target)
    assert conn.is_remote is expect_remote
    assert rustsql.apilevel == "2.0"
    assert rustsql.paramstyle == "qmark"
    assert hasattr(rustsql, "SQLITE_OK")

    conn.set_trace_callback(lambda s: traced.append(s))

    # 1. executescript + implicit transaction handling
    conn.executescript(
        """
        DROP TABLE IF EXISTS py_full;
        CREATE TABLE py_full (
            id INTEGER PRIMARY KEY,
            service TEXT,
            latency_ms REAL,
            raw BLOB
        );
        """
    )
    assert len(traced) >= 1

    # 2. conn.executemany + in_transaction + with conn: auto-commit + total_changes
    with conn:
        conn.executemany(
            "INSERT INTO py_full (id, service, latency_ms, raw) VALUES (?, ?, ?, ?)",
            [
                (i, "api" if i % 3 == 0 else "worker", float(i) * 0.5, b"\xde\xad\xbe\xef")
                for i in range(1, 121)
            ],
        )
        assert conn.in_transaction is True
    assert conn.in_transaction is False
    assert conn.total_changes >= 120

    # 3. Auto-rollback on exception inside `with conn:` + IntegrityError check
    try:
        with conn:
            conn.execute("INSERT INTO py_full VALUES (999, 'tmp', 1.0, NULL)")
            raise RuntimeError("abort_tx")
    except RuntimeError:
        pass
    assert conn.execute("SELECT * FROM py_full WHERE id = 999").fetchone() is None

    try:
        conn.execute("INSERT INTO py_full VALUES (1, 'dup', 1.0, NULL)")
        assert False, "expected IntegrityError"
    except rustsql.IntegrityError:
        conn.rollback()

    # 4. rustsql.Row (case-insensitive column name + index + slice + keys())
    conn.row_factory = rustsql.Row
    cur = conn.execute(
        "SELECT service, COUNT(*) AS cnt, ROUND(AVG(latency_ms), 2) AS avg_ms "
        "FROM py_full GROUP BY service ORDER BY service",
        engine="olap" if expect_remote else None,
    )
    assert cur.connection is conn
    if expect_remote:
        assert cur.last_engine == "OLAP"
    rows = cur.fetchall()
    assert len(rows) == 2
    assert rows[0]["service"] == "api" and rows[0]["CNT"] == 40
    assert rows[0][0] == "api" and rows[0].keys() == ["service", "cnt", "avg_ms"]

    # 5. Cursor iterator (__iter__/__next__), arraysize, fetchmany(), named params, text_factory
    conn.row_factory = None
    cur2 = conn.cursor()
    cur2.arraysize = 2
    cur2.execute("SELECT id, service FROM py_full WHERE id <= :max_id ORDER BY id", {"max_id": 5})
    first_batch = cur2.fetchmany()
    assert first_batch == [(1, "worker"), (2, "worker")]
    remaining = list(cur2)
    assert remaining == [(3, "api"), (4, "worker"), (5, "worker")]

    conn.text_factory = bytes
    b_row = conn.execute("SELECT service FROM py_full WHERE id = 3").fetchone()
    assert b_row == (b"api",)
    conn.text_factory = str

    # 6. serialize(), backup() to sqlite3.Connection, and iterdump() — BOTH local AND remote!
    raw_db = conn.serialize()
    assert raw_db[:16] == b"SQLite format 3\x00"

    dst_mem = sqlite3.connect(":memory:")
    conn.backup(dst_mem)
    assert dst_mem.execute("SELECT COUNT(*) FROM py_full").fetchone()[0] == 120
    dst_mem.close()

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        tmp_path = tf.name
    try:
        conn.backup(tmp_path)
        check_c = sqlite3.connect(tmp_path)
        assert check_c.execute("SELECT COUNT(*) FROM py_full").fetchone()[0] == 120
        check_c.close()
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

    dump_sql = "\n".join(conn.iterdump())
    assert "CREATE TABLE py_full" in dump_sql and "COMMIT;" in dump_sql

    # 7. getlimit + local-only callbacks vs explicit remote NotSupportedError
    assert conn.getlimit(rustsql.SQLITE_LIMIT_COLUMN) >= 100
    if not expect_remote:
        conn.create_function("py_double", 1, lambda x: x * 2)
        assert conn.execute("SELECT py_double(21)").fetchone() == (42,)
    else:
        try:
            conn.create_function("py_double", 1, lambda x: x * 2)
            assert False, "expected NotSupportedError"
        except rustsql.NotSupportedError:
            pass

    conn.close()

    # 8. Regression checks: isolation_level whitelist, TLS/timeout validation,
    #    Cursor.row_factory=None override, fetchmany(<=0), check_same_thread, date/OverflowError
    try:
        rustsql.connect(target, isolation_level="DEFERRED; DROP TABLE py_full")
        assert False, "expected ValueError on SQL-injected isolation_level"
    except ValueError:
        pass

    if expect_remote:
        try:
            rustsql.connect("rustsql://127.0.0.1:1/default?tls=bogus")
            assert False, "expected ProgrammingError on unknown tls mode"
        except rustsql.ProgrammingError:
            pass
        try:
            rustsql.connect("rustsql://127.0.0.1:1/default?timeout_ms=0")
            assert False, "expected ProgrammingError on timeout_ms=0"
        except rustsql.ProgrammingError:
            pass

        import datetime
        import threading

        c_reg = rustsql.connect(target, check_same_thread=True)
        err_box = []

        def _other_thread() -> None:
            try:
                c_reg.execute("SELECT 1")
            except rustsql.ProgrammingError as e:
                err_box.append(e)

        t = threading.Thread(target=_other_thread)
        t.start()
        t.join()
        assert len(err_box) == 1, "check_same_thread=True must reject cross-thread access"

        c_reg.row_factory = rustsql.Row
        cur_none = c_reg.cursor()
        cur_none.row_factory = None
        row_t = cur_none.execute("SELECT 1 AS a, 2 AS b").fetchone()
        assert isinstance(row_t, tuple), "cur.row_factory=None must override conn.row_factory"
        assert cur_none.fetchmany(0) == [] and cur_none.fetchmany(-5) == []

        d_row = c_reg.execute("SELECT ?", [datetime.date(2026, 6, 15)]).fetchone()
        assert d_row[0] == "2026-06-15"
        try:
            c_reg.execute("SELECT ?", [1 << 100])
            assert False, "expected OverflowError for >int64"
        except OverflowError:
            pass
        c_reg.close()


def main() -> None:
    run_exhaustive_suite(":memory:", expect_remote=False)
    print("Exhaustive Python sqlite3 suite (local :memory:) PASSED!")

    dsn = os.environ.get("RUSTSQL_TEST_DSN")
    if not dsn:
        print("RUSTSQL_TEST_DSN not set, skipping remote Python tests")
        sys.exit(0)

    run_exhaustive_suite(dsn, expect_remote=True)
    print("Exhaustive Python sqlite3 suite (remote rustsql://) PASSED!")


if __name__ == "__main__":
    main()
