#!/usr/bin/env python3
"""Long-running stability (soak) load generator for RustSQL.

Exercises all major RustSQL code paths continuously under bounded data volume
so memory leaks, CPU anomalies, FD/connection leaks, WAL/Parquet bloat, and
latency degradation are clearly distinguishable from unbounded dataset growth.
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import os
import random
import signal
import socket
import sqlite3 as std_sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple


def load_env_file(path: Optional[str]) -> Dict[str, str]:
    env: Dict[str, str] = {}
    if not path:
        return env
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"env file not found: {path}")
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def percentile(values: List[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (len(s) - 1) * (p / 100.0)
    lo = int(math.floor(idx))
    hi = min(len(s) - 1, lo + 1)
    frac = idx - lo
    return s[lo] + (s[hi] - s[lo]) * frac


class MetricsWindow:
    """Bounded per-workload metrics accumulator (zero unbounded growth)."""

    MAX_LATENCY_SAMPLES = 4096

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ops: Dict[str, int] = collections.defaultdict(int)
        self._errors: Dict[str, int] = collections.defaultdict(int)
        self._olap_hits: Dict[str, int] = collections.defaultdict(int)
        self._sqlite_hits: Dict[str, int] = collections.defaultdict(int)
        self._latencies: Dict[str, Deque[float]] = collections.defaultdict(
            lambda: collections.deque(maxlen=self.MAX_LATENCY_SAMPLES)
        )
        self._error_samples: Dict[str, List[str]] = collections.defaultdict(list)
        self._window_start = time.monotonic()

    def record_ok(self, category: str, elapsed_ms: float, engine: Optional[str] = None) -> None:
        with self._lock:
            self._ops[category] += 1
            self._latencies[category].append(elapsed_ms)
            if engine:
                e = engine.upper()
                if e == "OLAP":
                    self._olap_hits[category] += 1
                else:
                    self._sqlite_hits[category] += 1

    def record_err(self, category: str, err: BaseException) -> None:
        msg = f"{type(err).__name__}: {err}"
        if len(msg) > 240:
            msg = msg[:240] + "..."
        with self._lock:
            self._errors[category] += 1
            samples = self._error_samples[category]
            if len(samples) < 5:
                samples.append(msg)

    def snapshot_and_reset(self) -> Dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            dur = max(0.001, now - self._window_start)
            categories = sorted(set(self._ops.keys()) | set(self._errors.keys()))
            workloads: Dict[str, Any] = {}
            total_ops = 0
            total_errors = 0
            for cat in categories:
                ops = self._ops[cat]
                errs = self._errors[cat]
                lats = list(self._latencies[cat])
                total_ops += ops
                total_errors += errs
                workloads[cat] = {
                    "ops": ops,
                    "qps": round(ops / dur, 2),
                    "errors": errs,
                    "olap_hits": self._olap_hits[cat],
                    "sqlite_hits": self._sqlite_hits[cat],
                    "p50_ms": round(percentile(lats, 50), 2),
                    "p95_ms": round(percentile(lats, 95), 2),
                    "p99_ms": round(percentile(lats, 99), 2),
                    "max_ms": round(max(lats) if lats else 0.0, 2),
                    "error_samples": list(self._error_samples[cat]),
                }
            self._ops.clear()
            self._errors.clear()
            self._olap_hits.clear()
            self._sqlite_hits.clear()
            self._latencies.clear()
            self._error_samples.clear()
            self._window_start = now
            return {
                "ts": utc_iso(),
                "epoch": int(time.time()),
                "window_sec": round(dur, 2),
                "total_ops": total_ops,
                "total_qps": round(total_ops / dur, 2),
                "total_errors": total_errors,
                "workloads": workloads,
            }


REGIONS = ("APAC", "EMEA", "NA", "LATAM", "MEA", "CN", "JP", "EU")
CATEGORIES = ("Electronics", "Apparel", "Home", "Books", "Sports", "Food", "Health", "Toys")
CHANNELS = ("web", "ios", "android", "pos")
STATUSES = ("paid", "shipped", "completed", "refunded")
TIERS = ("bronze", "silver", "gold", "platinum")
TAG_NAMES = ("vip", "promo", "churn_risk", "high_ltv", "mobile_first", "b2b", "new_user", "active_30d")


class SoakRunner:
    def __init__(self, args: argparse.Namespace, env: Dict[str, str], rustsql_mod: Any) -> None:
        self.args = args
        self.rustsql = rustsql_mod
        self.host = env.get("SOAK_HOST", args.host)
        self.native_port = int(env.get("SOAK_NATIVE_PORT", args.native_port))
        self.mysql_port = int(env.get("SOAK_MYSQL_PORT", args.mysql_port))
        self.user = env.get("SOAK_USER", args.user)
        self.password = env.get("SOAK_PASS", args.password)
        self.main_db = env.get("SOAK_MAIN_DB", "soak_main")
        self.aux_db = env.get("SOAK_AUX_DB", "soak_aux")
        self.metrics_path = Path(args.metrics_jsonl)
        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        self.stop_event = threading.Event()
        self.metrics = MetricsWindow()
        self._id_lock = threading.Lock()
        self._next_order_id = 1
        self._next_event_id = 1
        self._log_lock = threading.Lock()

    def log(self, level: str, msg: str) -> None:
        with self._log_lock:
            print(f"{utc_iso()} [{level}] {msg}", flush=True)

    def dsn(self, db: str, timeout_ms: int = 15000, engine: str = "auto") -> str:
        from urllib.parse import quote

        u = quote(self.user, safe="")
        p = quote(self.password, safe="")
        return (
            f"rustsql://{u}:{p}@{self.host}:{self.native_port}/{db}"
            f"?timeout_ms={timeout_ms}&engine={engine}&tls=off"
        )

    def connect(self, db: str, timeout_ms: int = 15000, engine: str = "auto") -> Any:
        # isolation_level=None keeps autocommit unless worker explicitly runs BEGIN
        return self.rustsql.connect(
            self.dsn(db, timeout_ms=timeout_ms, engine=engine),
            timeout=timeout_ms / 1000.0,
            isolation_level=None,
        )

    def alloc_order_ids(self, count: int) -> int:
        with self._id_lock:
            start = self._next_order_id
            self._next_order_id += count
            return start

    def alloc_event_ids(self, count: int) -> int:
        with self._id_lock:
            start = self._next_event_id
            self._next_event_id += count
            return start

    def init_databases(self) -> None:
        self.log("INFO", f"Initializing soak databases ({self.main_db}, {self.aux_db})...")
        admin = self.connect("default", timeout_ms=60000)
        try:
            admin.execute(f"CREATE DATABASE IF NOT EXISTS {self.main_db}")
            admin.execute(f"CREATE DATABASE IF NOT EXISTS {self.aux_db}")
        finally:
            admin.close()

        conn = self.connect(self.main_db, timeout_ms=120000)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS customers (
                    id INTEGER PRIMARY KEY,
                    region TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    balance REAL NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS orders (
                    id INTEGER PRIMARY KEY,
                    customer_id INTEGER NOT NULL,
                    region TEXT NOT NULL,
                    category TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    qty INTEGER NOT NULL,
                    price REAL NOT NULL,
                    discount REAL NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_orders_customer ON orders(customer_id);
                CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at);

                CREATE TABLE IF NOT EXISTS user_tags (
                    user_id INTEGER NOT NULL,
                    tag TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, tag)
                ) WITHOUT ROWID;

                CREATE TABLE IF NOT EXISTS dirty_metrics (
                    id INTEGER PRIMARY KEY,
                    bucket TEXT NOT NULL,
                    clean_val INTEGER NOT NULL,
                    dirty_val INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS parity_ref (
                    id INTEGER PRIMARY KEY,
                    region TEXT NOT NULL,
                    category TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    qty INTEGER NOT NULL,
                    price REAL NOT NULL,
                    discount REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

            # Seed customers (50,000 rows)
            cust_cnt = conn.execute("SELECT COUNT(*) FROM customers", engine="sqlite").fetchone()[0]
            target_cust = self.args.init_customers
            if cust_cnt < target_cust:
                self.log("INFO", f"Seeding customers: {cust_cnt} -> {target_cust}")
                batch = 2000
                for start in range(cust_cnt + 1, target_cust + 1, batch):
                    end = min(target_cust, start + batch - 1)
                    rows = [
                        (
                            i,
                            REGIONS[i % len(REGIONS)],
                            TIERS[(i // 3) % len(TIERS)],
                            round(((i * 37) % 10000) + 12.5, 2),
                            f"2026-{(i % 12) + 1:02d}-{(i % 28) + 1:02d} 08:00:00",
                        )
                        for i in range(start, end + 1)
                    ]
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(
                            "INSERT OR IGNORE INTO customers (id, region, tier, balance, updated_at) VALUES (?, ?, ?, ?, ?)",
                            rows,
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise

            # Seed orders (default 300,000 rows)
            ord_cnt, max_oid = conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM orders", engine="sqlite"
            ).fetchone()
            target_orders = self.args.init_orders
            if ord_cnt < target_orders:
                need = target_orders - ord_cnt
                self.log("INFO", f"Seeding orders: {ord_cnt} -> {target_orders} (+{need})")
                batch = 5000
                cur_id = max_oid
                while need > 0:
                    n = min(batch, need)
                    rows = []
                    for _ in range(n):
                        cur_id += 1
                        i = cur_id
                        rows.append(
                            (
                                i,
                                (i % target_cust) + 1,
                                REGIONS[i % len(REGIONS)],
                                CATEGORIES[(i // 7) % len(CATEGORIES)],
                                CHANNELS[(i // 3) % len(CHANNELS)],
                                (i % 10) + 1,
                                round(((i * 19) % 500) + 9.99, 2),
                                round(((i % 20) / 100.0), 2),
                                STATUSES[i % len(STATUSES)],
                                json.dumps({"src": CHANNELS[i % 4], "vip": (i % 5 == 0), "v": i % 100}),
                                f"2026-{(i % 12) + 1:02d}-{(i % 28) + 1:02d} {(i % 24):02d}:{(i % 60):02d}:00",
                            )
                        )
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(
                            "INSERT INTO orders (id, customer_id, region, category, channel, qty, price, discount, status, payload_json, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            rows,
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
                    need -= n
                max_oid = cur_id
            with self._id_lock:
                self._next_order_id = int(max_oid) + 1

            # Seed WITHOUT ROWID user_tags (100,000 rows)
            tag_cnt = conn.execute("SELECT COUNT(*) FROM user_tags", engine="sqlite").fetchone()[0]
            target_tags = self.args.init_tags
            if tag_cnt < target_tags:
                self.log("INFO", f"Seeding user_tags (WITHOUT ROWID): {tag_cnt} -> {target_tags}")
                batch = 5000
                inserted = tag_cnt
                while inserted < target_tags:
                    n = min(batch, target_tags - inserted)
                    rows = []
                    for k in range(inserted, inserted + n):
                        uid = (k // len(TAG_NAMES)) + 1
                        tag = TAG_NAMES[k % len(TAG_NAMES)]
                        rows.append((uid, tag, (k % 100) + 1, "2026-12-01 00:00:00"))
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(
                            "INSERT OR IGNORE INTO user_tags (user_id, tag, score, updated_at) VALUES (?, ?, ?, ?)",
                            rows,
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
                    inserted += n

            # Seed dirty_metrics (20,000 rows, intentionally mixing TEXT into dirty_val)
            dirty_cnt = conn.execute("SELECT COUNT(*) FROM dirty_metrics", engine="sqlite").fetchone()[0]
            if dirty_cnt < 20000:
                self.log("INFO", f"Seeding dirty_metrics: {dirty_cnt} -> 20000")
                batch = 4000
                for start in range(dirty_cnt + 1, 20001, batch):
                    end = min(20000, start + batch - 1)
                    rows = [
                        (
                            i,
                            f"B{i % 16}",
                            (i % 1000) + 1,
                            "N/A_TEXT" if (i % 97 == 0) else ((i % 500) + 1),
                        )
                        for i in range(start, end + 1)
                    ]
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(
                            "INSERT OR IGNORE INTO dirty_metrics (id, bucket, clean_val, dirty_val) VALUES (?, ?, ?, ?)",
                            rows,
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise

            # Seed immutable parity_ref (30,000 rows for exact OLAP vs SQLite checks)
            ref_cnt = conn.execute("SELECT COUNT(*) FROM parity_ref", engine="sqlite").fetchone()[0]
            if ref_cnt < 30000:
                self.log("INFO", f"Seeding parity_ref: {ref_cnt} -> 30000")
                batch = 5000
                for start in range(ref_cnt + 1, 30001, batch):
                    end = min(30000, start + batch - 1)
                    rows = [
                        (
                            i,
                            REGIONS[i % len(REGIONS)],
                            CATEGORIES[(i // 7) % len(CATEGORIES)],
                            CHANNELS[(i // 3) % len(CHANNELS)],
                            (i % 10) + 1,
                            round(((i * 13) % 500) + 9.99, 2),
                            round(((i % 20) / 100.0), 2),
                            f"2026-{(i % 12) + 1:02d}-{(i % 28) + 1:02d} 12:00:00",
                        )
                        for i in range(start, end + 1)
                    ]
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(
                            "INSERT OR IGNORE INTO parity_ref (id, region, category, channel, qty, price, discount, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            rows,
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise

            conn.execute("OPTIMIZE TABLE orders")
            conn.execute("OPTIMIZE TABLE customers")
            conn.execute("OPTIMIZE TABLE user_tags")
            conn.execute("OPTIMIZE TABLE parity_ref")
        finally:
            conn.close()

        # Init soak_aux
        aux = self.connect(self.aux_db, timeout_ms=60000)
        try:
            aux.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY,
                    service TEXT NOT NULL,
                    level TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            ev_cnt, max_eid = aux.execute(
                "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM events", engine="sqlite"
            ).fetchone()
            if ev_cnt < 30000:
                self.log("INFO", f"Seeding soak_aux.events: {ev_cnt} -> 30000")
                batch = 5000
                cur_id = max_eid
                need = 30000 - ev_cnt
                svcs = ("auth", "billing", "search", "ingest", "report")
                lvls = ("INFO", "INFO", "INFO", "WARN", "ERROR")
                while need > 0:
                    n = min(batch, need)
                    rows = []
                    for _ in range(n):
                        cur_id += 1
                        rows.append(
                            (
                                cur_id,
                                svcs[cur_id % len(svcs)],
                                lvls[cur_id % len(lvls)],
                                round((cur_id % 350) + 0.5, 2),
                                f"2026-12-{(cur_id % 28) + 1:02d} 10:00:00",
                            )
                        )
                    aux.execute("BEGIN IMMEDIATE")
                    try:
                        aux.executemany(
                            "INSERT INTO events (id, service, level, latency_ms, created_at) VALUES (?, ?, ?, ?, ?)",
                            rows,
                        )
                        aux.execute("COMMIT")
                    except Exception:
                        aux.execute("ROLLBACK")
                        raise
                    need -= n
                max_eid = cur_id
            with self._id_lock:
                self._next_event_id = int(max_eid) + 1
            aux.execute("OPTIMIZE TABLE events")
        finally:
            aux.close()

        self.log(
            "INFO",
            f"Initialization complete. next_order_id={self._next_order_id}, next_event_id={self._next_event_id}",
        )

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------
    def _ensure_conn(self, conn: Any, db: str, timeout_ms: int = 15000) -> Any:
        if conn is not None:
            return conn
        return self.connect(db, timeout_ms=timeout_ms)

    def _safe_close(self, conn: Any) -> None:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def worker_oltp_write(self, wid: int) -> None:
        rng = random.Random(1000 + wid)
        conn = None
        ops_done = 0
        target_cust = self.args.init_customers
        while not self.stop_event.is_set():
            try:
                conn = self._ensure_conn(conn, self.main_db)
                action = rng.random()
                t0 = time.perf_counter()
                if action < 0.45:
                    # Single-row INSERT into orders (exercises Group Commit)
                    oid = self.alloc_order_ids(1)
                    cid = rng.randint(1, target_cust)
                    ch = rng.choice(CHANNELS)
                    cur = conn.execute(
                        "INSERT INTO orders (id, customer_id, region, category, channel, qty, price, discount, status, payload_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            oid,
                            cid,
                            rng.choice(REGIONS),
                            rng.choice(CATEGORIES),
                            ch,
                            rng.randint(1, 10),
                            round(rng.uniform(10.0, 520.0), 2),
                            round(rng.uniform(0.0, 0.2), 2),
                            rng.choice(STATUSES),
                            json.dumps({"src": ch, "vip": (oid % 5 == 0), "v": oid % 100}),
                            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                        ),
                    )
                    self.metrics.record_ok("oltp_insert", (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                elif action < 0.65:
                    # Batch executemany (exercises MSG_PREPARE / MSG_EXECUTE / MSG_CLOSE_STMT)
                    n = 10
                    base_id = self.alloc_order_ids(n)
                    now_s = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                    rows = [
                        (
                            base_id + k,
                            rng.randint(1, target_cust),
                            rng.choice(REGIONS),
                            rng.choice(CATEGORIES),
                            rng.choice(CHANNELS),
                            rng.randint(1, 10),
                            round(rng.uniform(10.0, 520.0), 2),
                            round(rng.uniform(0.0, 0.2), 2),
                            rng.choice(STATUSES),
                            '{"src":"batch","vip":false,"v":1}',
                            now_s,
                        )
                        for k in range(n)
                    ]
                    cur = conn.executemany(
                        "INSERT INTO orders (id, customer_id, region, category, channel, qty, price, discount, status, payload_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        rows,
                    )
                    self.metrics.record_ok("oltp_batch_insert", (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                elif action < 0.82:
                    # UPDATE recent order + customer (generates delete+insert delta in columnar)
                    with self._id_lock:
                        hi = max(2, self._next_order_id - 1)
                    lo = max(1, hi - self.args.max_orders_rows)
                    oid = rng.randint(lo, hi)
                    cur = conn.execute(
                        "UPDATE orders SET status = ?, qty = ? WHERE id = ?",
                        (rng.choice(STATUSES), rng.randint(1, 12), oid),
                    )
                    self.metrics.record_ok("oltp_update", (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                elif action < 0.92:
                    # UPDATE customers
                    cid = rng.randint(1, target_cust)
                    cur = conn.execute(
                        "UPDATE customers SET balance = balance + ?, updated_at = ? WHERE id = ?",
                        (round(rng.uniform(-5.0, 25.0), 2), utc_iso(), cid),
                    )
                    self.metrics.record_ok("oltp_update_cust", (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                else:
                    # WITHOUT ROWID upsert / delete cycle
                    uid = rng.randint(1, max(1000, self.args.init_tags // len(TAG_NAMES)))
                    tag = rng.choice(TAG_NAMES)
                    if rng.random() < 0.7:
                        cur = conn.execute(
                            "INSERT OR REPLACE INTO user_tags (user_id, tag, score, updated_at) VALUES (?, ?, ?, ?)",
                            (uid, tag, rng.randint(1, 100), utc_iso()),
                        )
                    else:
                        cur = conn.execute(
                            "DELETE FROM user_tags WHERE user_id = ? AND tag = ?",
                            (uid, tag),
                        )
                    self.metrics.record_ok("oltp_without_rowid", (time.perf_counter() - t0) * 1000.0, cur.last_engine)

                ops_done += 1
                # Worker 0 handles rolling-window retention so row count stays bounded & triggers compaction
                if wid == 0 and ops_done % 120 == 0:
                    t_del = time.perf_counter()
                    cnt_row = conn.execute(
                        "SELECT COUNT(*), COALESCE(MIN(id), 0) FROM orders", engine="sqlite"
                    ).fetchone()
                    cur_cnt, min_oid = int(cnt_row[0]), int(cnt_row[1])
                    if cur_cnt > self.args.max_orders_rows:
                        cutoff = min_oid + 15000
                        conn.execute("DELETE FROM orders WHERE id < ?", (cutoff,))
                        self.metrics.record_ok("oltp_retention_delete", (time.perf_counter() - t_del) * 1000.0, "SQLITE")

                if self.args.write_sleep_ms > 0:
                    time.sleep(self.args.write_sleep_ms / 1000.0)
            except Exception as exc:
                self.metrics.record_err("oltp_write", exc)
                self._safe_close(conn)
                conn = None
                time.sleep(0.5)
        self._safe_close(conn)

    def worker_tx(self, wid: int) -> None:
        rng = random.Random(2000 + wid)
        conn = None
        step = 0
        target_cust = self.args.init_customers
        while not self.stop_event.is_set():
            try:
                conn = self._ensure_conn(conn, self.main_db)
                step += 1
                t0 = time.perf_counter()
                cid = rng.randint(1, target_cust)
                oid1 = self.alloc_order_ids(1)
                oid2 = self.alloc_order_ids(1)
                now_s = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "UPDATE customers SET balance = balance + 1.0, updated_at = ? WHERE id = ?",
                        (now_s, cid),
                    )
                    conn.execute(
                        "INSERT INTO orders (id, customer_id, region, category, channel, qty, price, discount, status, payload_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (oid1, cid, "APAC", "Electronics", "web", 1, 99.5, 0.05, "paid", '{"tx":1}', now_s),
                    )
                    conn.execute("SAVEPOINT sp_soak")
                    conn.execute(
                        "INSERT INTO orders (id, customer_id, region, category, channel, qty, price, discount, status, payload_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (oid2, cid, "EU", "Books", "ios", 2, 29.0, 0.0, "paid", '{"tx":2}', now_s),
                    )
                    if step % 3 == 0:
                        conn.execute("ROLLBACK TO SAVEPOINT sp_soak")
                    conn.execute("RELEASE SAVEPOINT sp_soak")

                    # Periodically trigger intentional UNIQUE/PK constraint violation inside savepoint
                    if step % 10 == 0:
                        conn.execute("SAVEPOINT sp_err")
                        try:
                            conn.execute(
                                "INSERT INTO customers (id, region, tier, balance, updated_at) VALUES (?, 'APAC', 'gold', 0.0, ?)",
                                (cid, now_s),
                            )
                        except self.rustsql.IntegrityError:
                            conn.execute("ROLLBACK TO SAVEPOINT sp_err")
                        conn.execute("RELEASE SAVEPOINT sp_err")

                    if step % 5 == 0:
                        conn.execute("ROLLBACK")
                    else:
                        conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
                self.metrics.record_ok("tx_savepoint", (time.perf_counter() - t0) * 1000.0, "SQLITE")
                time.sleep(max(0.02, self.args.write_sleep_ms / 1000.0 * 2))
            except Exception as exc:
                self.metrics.record_err("tx_savepoint", exc)
                self._safe_close(conn)
                conn = None
                time.sleep(0.5)
        self._safe_close(conn)

    def worker_point_read(self, wid: int) -> None:
        rng = random.Random(3000 + wid)
        conn = None
        target_cust = self.args.init_customers
        while not self.stop_event.is_set():
            try:
                conn = self._ensure_conn(conn, self.main_db)
                t0 = time.perf_counter()
                mode = rng.random()
                if mode < 0.45:
                    cid = rng.randint(1, target_cust)
                    cur = conn.execute(
                        "SELECT id, region, tier, balance FROM customers WHERE id = ?",
                        (cid,),
                    )
                    _ = cur.fetchone()
                    self.metrics.record_ok("point_read_pk", (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                elif mode < 0.80:
                    cid = rng.randint(1, target_cust)
                    cur = conn.execute(
                        "SELECT id, status, price, qty FROM orders WHERE customer_id = ? ORDER BY id DESC LIMIT 10",
                        (cid,),
                    )
                    _ = cur.fetchall()
                    self.metrics.record_ok("point_read_idx", (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                else:
                    # Query dirty column (must safely fall back to SQLite without crashing)
                    b = f"B{rng.randint(0, 15)}"
                    cur = conn.execute(
                        "SELECT bucket, COUNT(*), MAX(dirty_val) FROM dirty_metrics WHERE bucket = ? GROUP BY bucket",
                        (b,),
                    )
                    _ = cur.fetchall()
                    self.metrics.record_ok("dirty_col_read", (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                if self.args.read_sleep_ms > 0:
                    time.sleep(self.args.read_sleep_ms / 1000.0)
            except Exception as exc:
                self.metrics.record_err("point_read", exc)
                self._safe_close(conn)
                conn = None
                time.sleep(0.5)
        self._safe_close(conn)

    def worker_olap(self, wid: int) -> None:
        rng = random.Random(4000 + wid)
        conn = None
        queries: List[Tuple[str, str, str]] = [
            (
                "olap_global_agg",
                "SELECT COUNT(*), SUM(qty), ROUND(SUM(qty * price * (1.0 - discount)), 2), ROUND(AVG(price), 2) FROM orders",
                "olap",
            ),
            (
                "olap_groupby_top",
                "SELECT region, category, COUNT(*) AS cnt, SUM(qty) AS units, ROUND(SUM(qty * price), 2) AS gmv "
                "FROM orders GROUP BY region, category ORDER BY gmv DESC LIMIT 15",
                "auto",
            ),
            (
                "olap_case_distinct",
                "SELECT region, COUNT(DISTINCT customer_id) AS uniq_cust, "
                "SUM(CASE WHEN status = 'completed' THEN qty * price ELSE 0 END) AS comp_gmv, "
                "SUM(status = 'refunded') AS refund_cnt "
                "FROM orders WHERE price > 120.0 GROUP BY region ORDER BY uniq_cust DESC",
                "auto",
            ),
            (
                "olap_join_cust",
                "SELECT c.tier, o.channel, COUNT(*) AS orders, ROUND(SUM(o.qty * o.price), 2) AS gmv "
                "FROM orders o INNER JOIN customers c ON o.customer_id = c.id "
                "GROUP BY c.tier, o.channel ORDER BY gmv DESC LIMIT 20",
                "auto",
            ),
            (
                "olap_udfs",
                "SELECT strftime('%Y-%m', created_at) AS ym, "
                "COUNT(*) AS cnt, "
                "ROUND(SUM(MAX(0, qty * price - 5.0)), 2) AS adj_gmv, "
                "SUM(CASE WHEN json_extract(payload_json, '$.vip') = 1 THEN 1 ELSE 0 END) AS vip_cnt "
                "FROM orders GROUP BY ym ORDER BY ym",
                "auto",
            ),
            (
                "olap_without_rowid",
                "SELECT tag, COUNT(*) AS cnt, AVG(score) AS avg_score FROM user_tags GROUP BY tag ORDER BY cnt DESC",
                "auto",
            ),
            (
                "olap_clean_col_on_dirty_tbl",
                "SELECT bucket, COUNT(*) AS cnt, SUM(clean_val) AS total_clean FROM dirty_metrics GROUP BY bucket ORDER BY total_clean DESC",
                "auto",
            ),
        ]
        while not self.stop_event.is_set():
            try:
                conn = self._ensure_conn(conn, self.main_db, timeout_ms=30000)
                qname, sql, eng = rng.choice(queries)
                t0 = time.perf_counter()
                cur = conn.execute(sql, engine=eng)
                _ = cur.fetchall()
                self.metrics.record_ok(qname, (time.perf_counter() - t0) * 1000.0, cur.last_engine)
                if self.args.olap_sleep_ms > 0:
                    time.sleep(self.args.olap_sleep_ms / 1000.0)
            except Exception as exc:
                self.metrics.record_err("olap_query", exc)
                self._safe_close(conn)
                conn = None
                time.sleep(1.0)
        self._safe_close(conn)

    def worker_conn_churn(self, wid: int) -> None:
        rng = random.Random(5000 + wid)
        cycle = 0
        while not self.stop_event.is_set():
            cycle += 1
            conn = None
            t0 = time.perf_counter()
            try:
                db = self.main_db if (cycle % 2 == 0) else self.aux_db
                conn = self.connect(db, timeout_ms=10000)
                conn.ping()
                cur = conn.execute("SELECT 1")
                _ = cur.fetchone()
                if cycle % 4 == 0:
                    db = self.aux_db if db == self.main_db else self.main_db
                    conn.use_database(db)
                    conn.execute("SELECT 1").fetchone()
                if cycle % 25 == 0 and db == self.main_db:
                    # Simulate abrupt client disconnect mid-transaction to verify SessionGuard rollback & cleanup
                    conn.execute("BEGIN IMMEDIATE")
                    cid = rng.randint(1, self.args.init_customers)
                    conn.execute("UPDATE customers SET balance = balance + 0.01 WHERE id = ?", (cid,))
                    sock = getattr(conn, "_sock", None)
                    if sock is not None:
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        sock.close()
                        conn._sock = None
                        conn._closed = True
                    self.metrics.record_ok("conn_abrupt_drop", (time.perf_counter() - t0) * 1000.0, "SQLITE")
                else:
                    conn.close()
                    conn = None
                    self.metrics.record_ok("conn_churn", (time.perf_counter() - t0) * 1000.0, "SQLITE")
            except Exception as exc:
                self.metrics.record_err("conn_churn", exc)
            finally:
                self._safe_close(conn)
            time.sleep(max(0.05, self.args.churn_sleep_ms / 1000.0))

    def worker_mysql(self) -> None:
        env = os.environ.copy()
        env["MYSQL_PWD"] = self.password
        queries = [
            "SHOW TABLES;",
            "SELECT COUNT(*) FROM customers;",
            "SELECT region, COUNT(*) AS cnt FROM orders GROUP BY region ORDER BY cnt DESC LIMIT 5;",
            "SHOW RUSTSQL STATUS;",
        ]
        idx = 0
        while not self.stop_event.is_set():
            sql = queries[idx % len(queries)]
            idx += 1
            t0 = time.perf_counter()
            try:
                proc = subprocess.run(
                    [
                        "mysql",
                        "--protocol=TCP",
                        "-h",
                        self.host,
                        "-P",
                        str(self.mysql_port),
                        "-u",
                        self.user,
                        "-D",
                        self.main_db,
                        "--batch",
                        "--skip-column-names",
                        "-e",
                        sql,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode != 0:
                    raise RuntimeError(proc.stderr.strip() or f"mysql exit={proc.returncode}")
                self.metrics.record_ok("mysql_proto", (time.perf_counter() - t0) * 1000.0, "MYSQL")
            except Exception as exc:
                self.metrics.record_err("mysql_proto", exc)
            self.stop_event.wait(10.0)

    def worker_ddl_ops(self) -> None:
        """Exercises table create/drop, ALTER TABLE, OPTIMIZE TABLE, and online backup()."""
        cycle = 0
        while not self.stop_event.is_set():
            # Wait a bit before first DDL cycle so baseline settles
            if cycle == 0:
                self.stop_event.wait(30.0)
                if self.stop_event.is_set():
                    break
            cycle += 1
            conn = None
            try:
                conn = self.connect(self.aux_db, timeout_ms=60000)
                t0 = time.perf_counter()
                # Append a small batch to soak_aux.events and keep it bounded
                base_eid = self.alloc_event_ids(500)
                rows = [
                    (base_eid + i, "soak", "INFO", float((i % 100) + 1), utc_iso())
                    for i in range(500)
                ]
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.executemany(
                        "INSERT INTO events (id, service, level, latency_ms, created_at) VALUES (?, ?, ?, ?, ?)",
                        rows,
                    )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
                ev_cnt, min_eid = conn.execute(
                    "SELECT COUNT(*), COALESCE(MIN(id), 0) FROM events", engine="sqlite"
                ).fetchone()
                if ev_cnt > 60000:
                    conn.execute("DELETE FROM events WHERE id < ?", (int(min_eid) + 15000,))

                # Temp table full lifecycle: CREATE -> 6000 rows -> OLAP -> ALTER ADD COLUMN -> OLAP -> DROP
                tbl = f"tmp_soak_{cycle % 1000}"
                conn.execute(f"DROP TABLE IF EXISTS {tbl}")
                conn.execute(
                    f"CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, grp TEXT NOT NULL, val REAL NOT NULL)"
                )
                trows = [(i, f"g{i % 16}", float((i % 500) + 0.25)) for i in range(1, 6001)]
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.executemany(f"INSERT INTO {tbl} (id, grp, val) VALUES (?, ?, ?)", trows)
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
                cur = conn.execute(
                    f"SELECT grp, COUNT(*), SUM(val) FROM {tbl} GROUP BY grp ORDER BY grp",
                    engine="olap",
                )
                res = cur.fetchall()
                if len(res) != 16:
                    raise RuntimeError(f"unexpected group count {len(res)} on {tbl}")
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN tag TEXT DEFAULT 'v1'")
                conn.execute(f"UPDATE {tbl} SET tag = 'v2' WHERE id <= 1000")
                _ = conn.execute(
                    f"SELECT tag, COUNT(*) FROM {tbl} GROUP BY tag", engine="auto"
                ).fetchall()
                conn.execute(f"DROP TABLE {tbl}")
                self.metrics.record_ok("ddl_lifecycle", (time.perf_counter() - t0) * 1000.0, "OLAP")

                # Every 3rd cycle (~15 min): OPTIMIZE TABLE + online backup integrity check
                if cycle % 3 == 0:
                    t_op = time.perf_counter()
                    conn.execute("OPTIMIZE TABLE events")
                    self.metrics.record_ok("ops_optimize", (time.perf_counter() - t_op) * 1000.0, "OLAP")

                    t_bk = time.perf_counter()
                    with tempfile.NamedTemporaryFile(prefix="rustsql_soak_bk_", suffix=".db", delete=False) as tf:
                        bk_path = tf.name
                    try:
                        conn.backup(bk_path)
                        local_db = std_sqlite3.connect(bk_path)
                        try:
                            chk = local_db.execute("PRAGMA integrity_check").fetchone()
                            if not chk or chk[0] != "ok":
                                raise RuntimeError(f"backup integrity_check failed: {chk}")
                        finally:
                            local_db.close()
                    finally:
                        try:
                            os.unlink(bk_path)
                        except OSError:
                            pass
                    self.metrics.record_ok("ops_backup", (time.perf_counter() - t_bk) * 1000.0, "SQLITE")
            except Exception as exc:
                self.metrics.record_err("ddl_ops", exc)
            finally:
                self._safe_close(conn)
            self.stop_event.wait(300.0)

    def reporter_loop(self) -> None:
        while not self.stop_event.wait(60.0):
            snap = self.metrics.snapshot_and_reset()
            with self.metrics_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(snap, ensure_ascii=False) + "\n")
            wl_summary = " ".join(
                f"{k}={v['ops']}(p95={v['p95_ms']}ms,err={v['errors']})"
                for k, v in snap["workloads"].items()
            )
            self.log(
                "STAT",
                f"window={snap['window_sec']}s total_ops={snap['total_ops']} qps={snap['total_qps']} "
                f"errors={snap['total_errors']} | {wl_summary}",
            )
            for k, v in snap["workloads"].items():
                if v["error_samples"]:
                    self.log("WARN", f"errors in {k} ({v['errors']}): {v['error_samples']}")

    def run(self) -> None:
        def handle_sig(signum: int, _frame: Any) -> None:
            self.log("INFO", f"Received signal {signum}, stopping soak loadgen...")
            self.stop_event.set()

        signal.signal(signal.SIGTERM, handle_sig)
        signal.signal(signal.SIGINT, handle_sig)

        # Wait until RustSQL server is ready
        for attempt in range(1, 31):
            try:
                c = self.connect("default", timeout_ms=5000)
                c.ping()
                c.close()
                break
            except Exception as exc:
                if attempt == 30:
                    raise RuntimeError(f"RustSQL server not reachable after 30 attempts: {exc}") from exc
                self.log("WARN", f"Waiting for RustSQL server ({attempt}/30): {exc}")
                time.sleep(2.0)

        self.init_databases()

        threads: List[threading.Thread] = []
        for i in range(self.args.write_workers):
            threads.append(threading.Thread(target=self.worker_oltp_write, args=(i,), name=f"oltp-w-{i}", daemon=True))
        for i in range(self.args.tx_workers):
            threads.append(threading.Thread(target=self.worker_tx, args=(i,), name=f"tx-w-{i}", daemon=True))
        for i in range(self.args.read_workers):
            threads.append(threading.Thread(target=self.worker_point_read, args=(i,), name=f"read-w-{i}", daemon=True))
        for i in range(self.args.olap_workers):
            threads.append(threading.Thread(target=self.worker_olap, args=(i,), name=f"olap-w-{i}", daemon=True))
        for i in range(self.args.churn_workers):
            threads.append(threading.Thread(target=self.worker_conn_churn, args=(i,), name=f"churn-w-{i}", daemon=True))
        if not self.args.disable_mysql:
            threads.append(threading.Thread(target=self.worker_mysql, name="mysql-w", daemon=True))
        threads.append(threading.Thread(target=self.worker_ddl_ops, name="ddl-ops-w", daemon=True))
        threads.append(threading.Thread(target=self.reporter_loop, name="reporter", daemon=True))

        self.log(
            "INFO",
            f"Starting {len(threads)} soak threads: write={self.args.write_workers}, tx={self.args.tx_workers}, "
            f"read={self.args.read_workers}, olap={self.args.olap_workers}, churn={self.args.churn_workers}, "
            f"mysql={not self.args.disable_mysql}, ddl_ops=1",
        )
        for t in threads:
            t.start()

        while not self.stop_event.is_set():
            self.stop_event.wait(1.0)

        for t in threads:
            t.join(timeout=5.0)
        # Flush final partial window
        snap = self.metrics.snapshot_and_reset()
        if snap["total_ops"] > 0 or snap["total_errors"] > 0:
            with self.metrics_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(snap, ensure_ascii=False) + "\n")
        self.log("INFO", "Soak loadgen stopped cleanly.")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="RustSQL long-running soak test load generator")
    p.add_argument("--env-file", default="/data/rustsql-soak/config/.soak_env")
    p.add_argument("--python-sdk", default="/data/rustsql-soak/src/clients/python")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--native-port", type=int, default=16330)
    p.add_argument("--mysql-port", type=int, default=13307)
    p.add_argument("--user", default="soak_admin")
    p.add_argument("--password", default="")
    p.add_argument("--metrics-jsonl", default="/data/rustsql-soak/logs/loadgen_metrics.jsonl")
    p.add_argument("--init-customers", type=int, default=50000)
    p.add_argument("--init-orders", type=int, default=300000)
    p.add_argument("--init-tags", type=int, default=100000)
    p.add_argument("--max-orders-rows", type=int, default=450000)
    p.add_argument("--write-workers", type=int, default=4)
    p.add_argument("--tx-workers", type=int, default=2)
    p.add_argument("--read-workers", type=int, default=4)
    p.add_argument("--olap-workers", type=int, default=3)
    p.add_argument("--churn-workers", type=int, default=2)
    p.add_argument("--write-sleep-ms", type=int, default=15)
    p.add_argument("--read-sleep-ms", type=int, default=10)
    p.add_argument("--olap-sleep-ms", type=int, default=120)
    p.add_argument("--churn-sleep-ms", type=int, default=250)
    p.add_argument("--disable-mysql", action="store_true")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    env = load_env_file(args.env_file) if args.env_file and Path(args.env_file).exists() else {}
    sdk_dir = os.path.abspath(args.python_sdk)
    if sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)
    import rustsql  # type: ignore

    runner = SoakRunner(args, env, rustsql)
    runner.run()


if __name__ == "__main__":
    main()
