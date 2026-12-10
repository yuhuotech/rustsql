import os
import sys

from rustsql import connect


def main() -> None:
    dsn = os.environ.get("RUSTSQL_TEST_DSN")
    if not dsn:
        print("RUSTSQL_TEST_DSN not set, skipping")
        sys.exit(0)

    with connect(dsn) as conn:
        conn.ping()
        cur = conn.cursor()
        cur.execute(
            """CREATE TABLE IF NOT EXISTS py_metrics (
                id INTEGER PRIMARY KEY,
                service TEXT,
                latency_ms REAL,
                raw BLOB
            )"""
        )

        cur.execute("BEGIN")
        cur.executemany(
            "INSERT INTO py_metrics (id, service, latency_ms, raw) VALUES (?, ?, ?, ?)",
            [
                (i, "api" if i % 3 == 0 else "worker", float(i) * 0.5, b"\xde\xad\xbe\xef")
                for i in range(1, 121)
            ],
        )
        conn.commit()

        cur.execute(
            "SELECT service, COUNT(*) AS cnt, ROUND(AVG(latency_ms), 2) AS avg_ms "
            "FROM py_metrics GROUP BY service ORDER BY service",
            engine="olap",
        )
        rows = cur.fetchall()
        assert cur.last_engine == "OLAP", f"expected OLAP, got {cur.last_engine}"
        assert len(rows) == 2, f"expected 2 groups, got {rows}"
        assert rows[0][0] == "api" and rows[0][1] == 40
        assert rows[1][0] == "worker" and rows[1][1] == 80

        # Verify named parameters and BLOB fidelity
        cur.execute(
            "SELECT id, raw FROM py_metrics WHERE id = :target",
            {"target": 5},
        )
        row = cur.fetchone()
        assert row == (5, b"\xde\xad\xbe\xef"), f"unexpected row: {row}"
        print(f"Python SDK passed! OLAP query returned {rows} in {cur.last_elapsed_us} us")


if __name__ == "__main__":
    main()
