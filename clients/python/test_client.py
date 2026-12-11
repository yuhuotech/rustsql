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

        # 9. Round 2 regressions (PY2-01..PY2-06)
        from collections import OrderedDict

        # PY2-04: extra unused named keys allowed (matches stdlib sqlite3), Mapping accepted,
        #         executemany clears stale description & rejects SELECT
        cur_em = c_reg.cursor()
        cur_em.execute("SELECT :a AS x", OrderedDict([("a", 42), ("unused_extra", 99)]))
        em_row = cur_em.fetchone()
        assert em_row["x"] == 42 and tuple(em_row) == (42,)
        cur_em.executemany("INSERT INTO py_full (id, service, latency_ms, raw) VALUES (?, ?, ?, ?)", [])
        assert cur_em.description is None and cur_em.fetchall() == []
        try:
            cur_em.executemany("SELECT ?", [(1,)])
            assert False, "PY2-04 expected ProgrammingError on executemany(SELECT)"
        except rustsql.ProgrammingError:
            pass

        # PY2-05: non-DML rowcount == -1, top-level SAVEPOINT/RELEASE & ROLLBACK /* c */ TO tracking
        cur_ddl = c_reg.execute("CREATE TABLE IF NOT EXISTS py_r2 (id INTEGER PRIMARY KEY)")
        assert cur_ddl.rowcount == -1
        c_reg.commit()
        assert c_reg.in_transaction is False
        c_reg.execute("SAVEPOINT sp1")
        assert c_reg.in_transaction is True
        c_reg.execute("ROLLBACK /* keep */ TO sp1")
        assert c_reg.in_transaction is True
        c_reg.execute("RELEASE sp1")
        assert c_reg.in_transaction is False

        # PY2-02: executescript with autocommit=False must NOT silently auto-commit
        c_ac = rustsql.connect(target, autocommit=False)
        try:
            c_ac.execute("DELETE FROM py_r2")
            c_ac.execute("INSERT INTO py_r2 VALUES (1)")
            c_ac.executescript("INSERT INTO py_r2 VALUES (2);")
            c_ac.rollback()
            assert c_ac.execute("SELECT COUNT(*) FROM py_r2").fetchone() == (0,)
        finally:
            c_ac.close()

        # PY2-01: custom text_factory exception must mark connection broken instead of desync
        c_tf = rustsql.connect(target)
        def _boom(_raw: bytes) -> str:
            raise ValueError("boom_tf")
        c_tf.text_factory = _boom
        try:
            c_tf.execute("SELECT 'hello'")
            assert False, "expected ValueError from text_factory"
        except ValueError:
            pass
        try:
            c_tf.execute("SELECT 1")
            assert False, "PY2-01 expected OperationalError on broken connection after text_factory crash"
        except rustsql.OperationalError:
            pass
        c_tf.close()

        # PY2-06: missing host, invalid port, empty timeout_ms, invalid engine hint
        for bad_dsn in (
            "rustsql:///default",
            "rustsql://127.0.0.1:0/default",
            "rustsql://127.0.0.1:99999/default",
            "rustsql://127.0.0.1:6330/default?timeout_ms=",
            "rustsql://127.0.0.1:6330/default?ca_pem=",
        ):
            try:
                rustsql.connect(bad_dsn)
                assert False, f"PY2-06 expected ProgrammingError for {bad_dsn}"
            except rustsql.ProgrammingError:
                pass
        try:
            c_reg.execute("SELECT 1", engine="bogus")
            assert False, "PY2-06 expected ProgrammingError for invalid engine"
        except rustsql.ProgrammingError:
            pass

        c_reg.close()
    else:
        # PY2-05: local set_trace_callback must not double-fire
        local_traces = []
        c_loc = rustsql.connect(":memory:")
        c_loc.set_trace_callback(lambda s: local_traces.append(s))
        c_loc.execute("SELECT 1")
        assert len(local_traces) == 1, f"PY2-05 expected 1 trace callback, got {len(local_traces)}"
        c_loc.close()

    # FIX-14: custom Cursor subclass factory, strict autocommit validation,
    #         detect_types + register_adapter/converter, executescript rowcount/total_changes,
    #         and non-sequence parameter validation (both local & remote!)
    class CustomCursor(rustsql.Cursor):
        pass

    class Point:
        def __init__(self, x: int, y: int) -> None:
            self.x = x
            self.y = y

        def __eq__(self, other: object) -> bool:
            return isinstance(other, Point) and (self.x, self.y) == (other.x, other.y)

    rustsql.register_adapter(Point, lambda p: f"{p.x};{p.y}".encode("utf-8"))
    rustsql.register_converter("POINT", lambda b: Point(*map(int, b.decode("utf-8").split(";"))))

    c14 = rustsql.connect(target, detect_types=rustsql.PARSE_DECLTYPES | rustsql.PARSE_COLNAMES)
    # 1. Custom Cursor subclass works in both local and remote modes
    cc = c14.cursor(CustomCursor)
    assert isinstance(cc, CustomCursor)
    assert cc.execute("SELECT 123").fetchone() == (123,)

    # 2. autocommit must reject int 0/1 (not bool) with ValueError
    for bad_ac in (0, 1, "yes"):
        try:
            c14.autocommit = bad_ac  # type: ignore[assignment]
            assert False, f"FIX-14: autocommit={bad_ac!r} should raise ValueError"
        except ValueError:
            pass

    # 3. detect_types (PARSE_DECLTYPES + PARSE_COLNAMES) + register_adapter/converter
    c14.execute("DROP TABLE IF EXISTS py_fix14_pts")
    c14.execute("CREATE TABLE py_fix14_pts (id INTEGER PRIMARY KEY, pt POINT)")
    c14.execute("INSERT INTO py_fix14_pts VALUES (1, ?)", (Point(3, 4),))
    c14.commit()
    got_decl = c14.execute("SELECT pt FROM py_fix14_pts WHERE id = 1").fetchone()[0]
    assert got_decl == Point(3, 4), f"FIX-14 PARSE_DECLTYPES expected Point(3, 4), got {got_decl!r}"
    cur_col = c14.execute('SELECT pt AS "p [POINT]" FROM py_fix14_pts WHERE id = 1')
    assert cur_col.description is not None and cur_col.description[0][0] == "p", (
        f"FIX-14 PARSE_COLNAMES must strip [TYPE] suffix, got {cur_col.description}"
    )
    assert cur_col.fetchone()[0] == Point(3, 4)

    # 4. executescript total_changes increments & rowcount is -1
    before_tc = c14.total_changes
    sc = c14.executescript(
        "DROP TABLE IF EXISTS py_fix14_sc; "
        "CREATE TABLE py_fix14_sc (id INT); "
        "INSERT INTO py_fix14_sc VALUES (1), (2);"
    )
    assert sc.rowcount == -1, f"FIX-14 executescript rowcount expected -1, got {sc.rowcount}"
    assert c14.total_changes >= before_tc + 2, (
        f"FIX-14 executescript must increment total_changes by >=2: before={before_tc}, after={c14.total_changes}"
    )

    # 5. Non-sequence / bare-str params raise ProgrammingError
    for bad_params in (123, "hello"):
        try:
            c14.execute("SELECT ?", bad_params)  # type: ignore[arg-type]
            assert False, f"FIX-14: params={bad_params!r} must raise ProgrammingError"
        except rustsql.ProgrammingError:
            pass

    c14.close()


def main() -> None:
    # Offline sql_lexer unit regressions (FIX-05)
    from rustsql.sql_lexer import (
        _is_dml_or_with_dml,
        _is_insert_or_replace,
        _split_sql_statements,
    )

    assert len(_split_sql_statements("SELECT create, trigger, begin FROM t; BEGIN")) == 2, (
        "FIX-05: loose CREATE/TRIGGER/BEGIN words must not swallow following statement"
    )
    assert not _is_dml_or_with_dml("WITH c AS (SELECT 'a' AS s) SELECT REPLACE(s, 'a', 'b') FROM c"), (
        "FIX-05: WITH ... SELECT REPLACE(...) must not be classified as DML"
    )
    assert not _is_insert_or_replace("WITH c AS (SELECT 'a' AS s) SELECT REPLACE(s, 'a', 'b') FROM c"), (
        "FIX-05: WITH ... SELECT REPLACE(...) must not be classified as INSERT/REPLACE"
    )
    assert _is_dml_or_with_dml("WITH c AS (SELECT 1) DELETE FROM t")
    assert _is_insert_or_replace("WITH c AS (SELECT 1) INSERT INTO t VALUES (1)")
    assert _is_insert_or_replace("WITH c AS (SELECT 1) REPLACE INTO t VALUES (1)")

    # Offline DSN parser regressions (FIX-06a)
    from rustsql.wire import _parse_dsn

    parsed_ca = _parse_dsn("rustsql://127.0.0.1/default?ca_pem=/tmp/ca.pem", 10.0)
    assert parsed_ca.use_tls is True, "FIX-06a: ca_pem without explicit tls must default to TLS require"
    parsed_off = _parse_dsn("rustsql://127.0.0.1/default?tls=off&ca_pem=/tmp/ca.pem", 10.0)
    assert parsed_off.use_tls is False, "FIX-06a: explicit tls=off must be respected"

    # Offline FIX-07 regressions: code 1999 -> InternalError, cross-thread close, KeyboardInterrupt desync guard
    from rustsql.errors import _map_remote_error

    mapped_internal = _map_remote_error("internal boom", code=1999, sqlite_code=0)
    assert isinstance(mapped_internal, rustsql.InternalError), (
        f"FIX-07: code 1999 must map to InternalError, got {type(mapped_internal).__name__}"
    )

    import threading

    local_c = rustsql.connect(":memory:", check_same_thread=True)
    thread_err = []

    def _try_close() -> None:
        try:
            local_c.close()
        except Exception as exc:
            thread_err.append(exc)

    t = threading.Thread(target=_try_close)
    t.start()
    t.join()
    assert len(thread_err) == 1 and isinstance(thread_err[0], rustsql.ProgrammingError)
    # Owner thread must still be able to use and cleanly close local_c
    assert local_c.execute("SELECT 7").fetchone() == (7,)
    local_c.close()

    class _InterruptSock:
        def __init__(self) -> None:
            self.closed = False

        def sendall(self, _data: bytes) -> None:
            raise KeyboardInterrupt("simulated ctrl-c during write")

        def recv(self, _n: int) -> bytes:
            raise KeyboardInterrupt("simulated ctrl-c during read")

        def close(self) -> None:
            self.closed = True

    fake_conn = rustsql.Connection.__new__(rustsql.Connection)
    fake_conn._closed = False
    fake_conn._broken = False
    fake_conn._sock = _InterruptSock()
    try:
        fake_conn._write_frame(0x40, 0, b"")
        assert False, "expected KeyboardInterrupt"
    except KeyboardInterrupt:
        pass
    assert fake_conn._broken is True and fake_conn._sock is None, (
        "FIX-07: KeyboardInterrupt during _write_frame must mark connection broken"
    )

    fake_conn2 = rustsql.Connection.__new__(rustsql.Connection)
    fake_conn2._closed = False
    fake_conn2._broken = False
    fake_conn2._sock = _InterruptSock()
    try:
        fake_conn2._read_frame()
        assert False, "expected KeyboardInterrupt"
    except KeyboardInterrupt:
        pass
    assert fake_conn2._broken is True and fake_conn2._sock is None, (
        "FIX-07: KeyboardInterrupt during _read_frame must mark connection broken"
    )

    # Offline FIX-09 savepoint name stack regression
    sp_conn = rustsql.Connection.__new__(rustsql.Connection)
    sp_conn._in_transaction = False
    sp_conn._explicit_tx = False
    sp_conn._savepoints = []
    sp_conn._update_tx_state_after_sql("SAVEPOINT sp1; SAVEPOINT sp2; RELEASE sp1")
    assert sp_conn._in_transaction is False, (
        "FIX-09: RELEASE outer sp1 must pop nested sp2 and clear _in_transaction"
    )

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
