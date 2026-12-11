#!/usr/bin/env python3
"""Periodic full-spectrum collector & anomaly detector for RustSQL soak testing.

Collects:
- Every 30s: Linux /proc process memory (VmRSS, Pss, Pss_Anon, Pss_File, VmSize, VmData,
  VmSwap), CPU (user/sys/total %), threads, context switches, open FDs (incl. deleted FDs),
  TCP socket states on RustSQL ports, disk I/O rates, host load/mem/cpu, and loadgen health.
- Every 60s: RustSQL internal SHOW RUSTSQL STATUS / SHOW RUSTSQL TABLES for soak_main &
  soak_aux, plus exact data/WAL/columnar/parquet/spill directory footprints.
- Every 5m: OLAP vs SQLite exact row-by-row parity checks on static parity_ref table +
  dynamic OLAP route latency probe.
- Every 30m: Deep /proc/<pid>/smaps_rollup + status + FD breakdown + per-thread CPU ranking
  snapshot saved to logs/smaps_snapshots/ (7-day retention).
- Every 10m: Safe copytruncate gzip rotation for large server/loadgen logs (>200MB).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import os
import shutil
import signal
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote


CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_env_file(path: Optional[str]) -> Dict[str, str]:
    env: Dict[str, str] = {}
    if not path:
        return env
    p = Path(path)
    if not p.exists():
        return env
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def read_pid(pid_file: Path) -> Optional[int]:
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        if pid > 0 and Path(f"/proc/{pid}").exists():
            return pid
    except Exception:
        pass
    return None


def parse_kv_kb_file(path: Path) -> Dict[str, int]:
    out: Dict[str, int] = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            toks = v.strip().split()
            if toks and toks[0].isdigit():
                out[k.strip()] = int(toks[0])
    except Exception:
        pass
    return out


def read_proc_stat(pid: int) -> Optional[Dict[str, float]]:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        fields = raw[rparen + 2 :].split()
        # fields[0] is state (field 3 in proc(5)), utime is field 14 -> index 11, stime -> 12, starttime -> 19
        utime = int(fields[11]) / CLK_TCK
        stime = int(fields[12]) / CLK_TCK
        starttime_ticks = int(fields[19])
        uptime = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
        proc_uptime = max(0.0, uptime - (starttime_ticks / CLK_TCK))
        return {"utime": utime, "stime": stime, "proc_uptime": proc_uptime}
    except Exception:
        return None


def read_proc_io(pid: int) -> Dict[str, int]:
    out: Dict[str, int] = {}
    try:
        for line in Path(f"/proc/{pid}/io").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                v = v.strip()
                if v.isdigit():
                    out[k.strip()] = int(v)
    except Exception:
        pass
    return out


def read_fd_stats(pid: int) -> Tuple[int, int, int, int, List[str]]:
    total = sockets = files = deleted = 0
    deleted_samples: List[str] = []
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        for entry in fd_dir.iterdir():
            total += 1
            try:
                target = os.readlink(entry)
            except OSError:
                continue
            if target.startswith("socket:"):
                sockets += 1
            elif "(deleted)" in target:
                deleted += 1
                if len(deleted_samples) < 20:
                    deleted_samples.append(target)
            elif target.startswith("/"):
                files += 1
    except Exception:
        pass
    return total, sockets, files, deleted, deleted_samples


def read_tcp_states(ports: Tuple[int, ...]) -> Dict[str, int]:
    # /proc/net/tcp state codes: 01=ESTABLISHED, 06=TIME_WAIT, 08=CLOSE_WAIT
    wanted = {f"{p:04X}" for p in ports}
    counts = {"established": 0, "time_wait": 0, "close_wait": 0}
    for netfile in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        try:
            lines = netfile.read_text(encoding="utf-8").splitlines()[1:]
            for ln in lines:
                cols = ln.split()
                if len(cols) < 4:
                    continue
                lport = cols[1].split(":")[1].upper()
                rport = cols[2].split(":")[1].upper()
                if lport not in wanted and rport not in wanted:
                    continue
                st = cols[3].upper()
                if st == "01":
                    counts["established"] += 1
                elif st == "06":
                    counts["time_wait"] += 1
                elif st == "08":
                    counts["close_wait"] += 1
        except Exception:
            pass
    return counts


def read_host_stats() -> Dict[str, Any]:
    load1 = load5 = 0.0
    try:
        toks = Path("/proc/loadavg").read_text(encoding="utf-8").split()
        load1, load5 = float(toks[0]), float(toks[1])
    except Exception:
        pass
    mem = parse_kv_kb_file(Path("/proc/meminfo"))
    mem_avail_mb = round(mem.get("MemAvailable", 0) / 1024.0, 1)
    cpu_total = cpu_idle = 0
    try:
        first = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()
        vals = [int(x) for x in first[1:]]
        cpu_total = sum(vals)
        cpu_idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    except Exception:
        pass
    return {
        "load1": load1,
        "load5": load5,
        "mem_avail_mb": mem_avail_mb,
        "cpu_total": cpu_total,
        "cpu_idle": cpu_idle,
    }


def scan_data_dir(data_dir: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {"total_bytes": 0, "spill_bytes": 0, "spill_files": 0, "dbs": {}}
    if not data_dir.exists():
        return res
    spill_dir = data_dir / ".spill"
    if spill_dir.exists():
        for root, _dirs, files in os.walk(spill_dir):
            for fn in files:
                try:
                    sz = (Path(root) / fn).stat().st_size
                    res["spill_bytes"] += sz
                    res["spill_files"] += 1
                except OSError:
                    pass
    for entry in sorted(data_dir.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        db_info = {
            "main_db_bytes": 0,
            "wal_bytes": 0,
            "shm_bytes": 0,
            "columnar_bytes": 0,
            "parquet_files": 0,
            "columnar_other_files": 0,
        }
        for fname, key in (
            ("main.db", "main_db_bytes"),
            ("main.db-wal", "wal_bytes"),
            ("main.db-shm", "shm_bytes"),
        ):
            p = entry / fname
            if p.exists():
                try:
                    db_info[key] = p.stat().st_size
                except OSError:
                    pass
        col_dir = entry / "columnar"
        if col_dir.exists():
            for root, _dirs, files in os.walk(col_dir):
                for fn in files:
                    try:
                        sz = (Path(root) / fn).stat().st_size
                        db_info["columnar_bytes"] += sz
                        if fn.endswith(".parquet"):
                            db_info["parquet_files"] += 1
                        else:
                            db_info["columnar_other_files"] += 1
                    except OSError:
                        pass
        db_total = (
            db_info["main_db_bytes"]
            + db_info["wal_bytes"]
            + db_info["shm_bytes"]
            + db_info["columnar_bytes"]
        )
        res["total_bytes"] += db_total
        res["dbs"][entry.name] = db_info
    res["total_bytes"] += res["spill_bytes"]
    return res


def rotate_log_if_large(log_path: Path, max_bytes: int = 200 * 1024 * 1024, keep: int = 10) -> bool:
    try:
        if not log_path.exists() or log_path.stat().st_size < max_bytes:
            return False
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        gz_path = log_path.parent / f"{log_path.name}.{ts}.gz"
        with log_path.open("rb") as src, gzip.open(gz_path, "wb", compresslevel=6) as dst:
            shutil.copyfileobj(src, dst)
        # copytruncate so open file descriptors in running processes keep writing cleanly
        with log_path.open("r+b") as f:
            f.truncate(0)
        archives = sorted(log_path.parent.glob(f"{log_path.name}.*.gz"))
        for old in archives[:-keep]:
            try:
                old.unlink()
            except OSError:
                pass
        return True
    except Exception:
        return False


class SoakMonitor:
    CSV_FIELDS = [
        "ts",
        "epoch",
        "pid",
        "alive",
        "uptime_sec",
        "rss_kb",
        "pss_kb",
        "pss_anon_kb",
        "pss_file_kb",
        "rss_anon_kb",
        "rss_file_kb",
        "vms_kb",
        "vm_data_kb",
        "vm_swap_kb",
        "cpu_pct_total",
        "cpu_pct_user",
        "cpu_pct_sys",
        "utime_sec",
        "stime_sec",
        "threads",
        "voluntary_ctxt_switches",
        "nonvoluntary_ctxt_switches",
        "fd_count",
        "fd_sockets",
        "fd_files",
        "fd_deleted",
        "tcp_established",
        "tcp_time_wait",
        "tcp_close_wait",
        "io_read_kbps",
        "io_write_kbps",
        "io_rchar_kbps",
        "io_wchar_kbps",
        "host_load1",
        "host_load5",
        "host_mem_avail_mb",
        "host_cpu_idle_pct",
        "loadgen_pid",
        "loadgen_alive",
        "loadgen_rss_kb",
        "loadgen_cpu_pct",
    ]

    def __init__(self, args: argparse.Namespace, env: Dict[str, str], rustsql_mod: Any) -> None:
        self.args = args
        self.rustsql = rustsql_mod
        self.base_dir = Path(args.base_dir)
        self.logs_dir = self.base_dir / "logs"
        self.smaps_dir = self.logs_dir / "smaps_snapshots"
        self.smaps_dir.mkdir(parents=True, exist_ok=True)
        self.run_dir = self.base_dir / "run"
        self.data_dir = self.base_dir / "data"

        self.host = env.get("SOAK_HOST", "127.0.0.1")
        self.native_port = int(env.get("SOAK_NATIVE_PORT", "16330"))
        self.mysql_port = int(env.get("SOAK_MYSQL_PORT", "13307"))
        self.user = env.get("SOAK_USER", "soak_admin")
        self.password = env.get("SOAK_PASS", "")
        self.main_db = env.get("SOAK_MAIN_DB", "soak_main")
        self.aux_db = env.get("SOAK_AUX_DB", "soak_aux")

        self.csv_path = self.logs_dir / "metrics_process.csv"
        self.rustsql_jsonl = self.logs_dir / "metrics_rustsql.jsonl"
        self.consistency_jsonl = self.logs_dir / "metrics_consistency.jsonl"
        self.alerts_log = self.logs_dir / "alerts.log"

        self.stop_event = False
        self._last_pid: Optional[int] = None
        self._prev_ts: Optional[float] = None
        self._prev_cpu: Optional[Tuple[float, float]] = None
        self._prev_io: Optional[Dict[str, int]] = None
        self._prev_host_cpu: Optional[Tuple[int, int]] = None
        self._prev_lg_cpu: Optional[Tuple[int, float]] = None
        self._high_cpu_streak = 0
        self._last_alert_ts: Dict[str, float] = {}

        if not self.csv_path.exists():
            with self.csv_path.open("w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(self.CSV_FIELDS)

    def log(self, level: str, msg: str) -> None:
        print(f"{utc_iso()} [{level}] {msg}", flush=True)

    def alert(self, key: str, msg: str, cooldown_sec: float = 300.0) -> None:
        now = time.monotonic()
        if now - self._last_alert_ts.get(key, -1e9) < cooldown_sec:
            return
        self._last_alert_ts[key] = now
        line = f"{utc_iso()} [ALERT][{key}] {msg}\n"
        with self.alerts_log.open("a", encoding="utf-8") as f:
            f.write(line)
        self.log("ALERT", f"[{key}] {msg}")

    def dsn(self, db: str, timeout_ms: int = 15000) -> str:
        u = quote(self.user, safe="")
        p = quote(self.password, safe="")
        return f"rustsql://{u}:{p}@{self.host}:{self.native_port}/{db}?timeout_ms={timeout_ms}&tls=off"

    def collect_process(self) -> None:
        now = time.monotonic()
        srv_pid = read_pid(self.run_dir / "rustsql.pid")
        lg_pid = read_pid(self.run_dir / "loadgen.pid")
        host = read_host_stats()

        host_idle_pct = 0.0
        if self._prev_host_cpu is not None:
            dtot = host["cpu_total"] - self._prev_host_cpu[0]
            didle = host["cpu_idle"] - self._prev_host_cpu[1]
            if dtot > 0:
                host_idle_pct = round(100.0 * didle / dtot, 2)
        self._prev_host_cpu = (host["cpu_total"], host["cpu_idle"])

        lg_rss_kb = 0
        lg_cpu_pct = 0.0
        if lg_pid is not None:
            lg_status = parse_kv_kb_file(Path(f"/proc/{lg_pid}/status"))
            lg_rss_kb = lg_status.get("VmRSS", 0)
            lg_st = read_proc_stat(lg_pid)
            if lg_st is not None:
                tot_cpu = lg_st["utime"] + lg_st["stime"]
                if self._prev_lg_cpu is not None and self._prev_lg_cpu[0] == lg_pid and self._prev_ts is not None:
                    dt = max(0.001, now - self._prev_ts)
                    lg_cpu_pct = round(100.0 * max(0.0, tot_cpu - self._prev_lg_cpu[1]) / dt, 2)
                self._prev_lg_cpu = (lg_pid, tot_cpu)
        else:
            self.alert("loadgen_down", "soak_loadgen.py process is not running!", cooldown_sec=180)

        row: Dict[str, Any] = {k: 0 for k in self.CSV_FIELDS}
        row["ts"] = utc_iso()
        row["epoch"] = int(time.time())
        row["pid"] = srv_pid or 0
        row["alive"] = 1 if srv_pid else 0
        row["host_load1"] = host["load1"]
        row["host_load5"] = host["load5"]
        row["host_mem_avail_mb"] = host["mem_avail_mb"]
        row["host_cpu_idle_pct"] = host_idle_pct
        row["loadgen_pid"] = lg_pid or 0
        row["loadgen_alive"] = 1 if lg_pid else 0
        row["loadgen_rss_kb"] = lg_rss_kb
        row["loadgen_cpu_pct"] = lg_cpu_pct

        tcp = read_tcp_states((self.native_port, self.mysql_port))
        row["tcp_established"] = tcp["established"]
        row["tcp_time_wait"] = tcp["time_wait"]
        row["tcp_close_wait"] = tcp["close_wait"]

        if srv_pid is None:
            self.alert("rustsql_down", "rustsql server process is NOT running!", cooldown_sec=120)
            self._prev_cpu = None
            self._prev_io = None
            self._prev_ts = now
            with self.csv_path.open("a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow([row[k] for k in self.CSV_FIELDS])
            return

        if self._last_pid is not None and srv_pid != self._last_pid:
            self.alert("rustsql_pid_changed", f"rustsql PID changed: {self._last_pid} -> {srv_pid}", cooldown_sec=60)
            self._prev_cpu = None
            self._prev_io = None
        self._last_pid = srv_pid

        status = parse_kv_kb_file(Path(f"/proc/{srv_pid}/status"))
        smaps = parse_kv_kb_file(Path(f"/proc/{srv_pid}/smaps_rollup"))
        stat = read_proc_stat(srv_pid)
        io_now = read_proc_io(srv_pid)
        fd_total, fd_sock, fd_file, fd_del, _ = read_fd_stats(srv_pid)

        row["rss_kb"] = status.get("VmRSS", 0)
        row["rss_anon_kb"] = status.get("RssAnon", 0)
        row["rss_file_kb"] = status.get("RssFile", 0)
        row["vms_kb"] = status.get("VmSize", 0)
        row["vm_data_kb"] = status.get("VmData", 0)
        row["vm_swap_kb"] = status.get("VmSwap", 0)
        row["pss_kb"] = smaps.get("Pss", 0)
        row["pss_anon_kb"] = smaps.get("Pss_Anon", 0)
        row["pss_file_kb"] = smaps.get("Pss_File", 0)
        row["threads"] = status.get("Threads", 0)
        row["voluntary_ctxt_switches"] = status.get("voluntary_ctxt_switches", 0)
        row["nonvoluntary_ctxt_switches"] = status.get("nonvoluntary_ctxt_switches", 0)
        row["fd_count"] = fd_total
        row["fd_sockets"] = fd_sock
        row["fd_files"] = fd_file
        row["fd_deleted"] = fd_del

        if stat is not None:
            row["uptime_sec"] = round(stat["proc_uptime"], 1)
            row["utime_sec"] = round(stat["utime"], 2)
            row["stime_sec"] = round(stat["stime"], 2)
            if self._prev_cpu is not None and self._prev_ts is not None:
                dt = max(0.001, now - self._prev_ts)
                du = max(0.0, stat["utime"] - self._prev_cpu[0])
                ds = max(0.0, stat["stime"] - self._prev_cpu[1])
                row["cpu_pct_user"] = round(100.0 * du / dt, 2)
                row["cpu_pct_sys"] = round(100.0 * ds / dt, 2)
                row["cpu_pct_total"] = round(100.0 * (du + ds) / dt, 2)
            self._prev_cpu = (stat["utime"], stat["stime"])

        if self._prev_io is not None and self._prev_ts is not None and io_now:
            dt = max(0.001, now - self._prev_ts)
            row["io_read_kbps"] = round(max(0, io_now.get("read_bytes", 0) - self._prev_io.get("read_bytes", 0)) / 1024.0 / dt, 2)
            row["io_write_kbps"] = round(max(0, io_now.get("write_bytes", 0) - self._prev_io.get("write_bytes", 0)) / 1024.0 / dt, 2)
            row["io_rchar_kbps"] = round(max(0, io_now.get("rchar", 0) - self._prev_io.get("rchar", 0)) / 1024.0 / dt, 2)
            row["io_wchar_kbps"] = round(max(0, io_now.get("wchar", 0) - self._prev_io.get("wchar", 0)) / 1024.0 / dt, 2)
        self._prev_io = io_now
        self._prev_ts = now

        with self.csv_path.open("a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow([row[k] for k in self.CSV_FIELDS])

        # Threshold anomaly alerts
        if row["rss_kb"] > 4 * 1024 * 1024:
            self.alert("high_rss", f"rustsql VmRSS={row['rss_kb']/1024:.1f} MiB, Pss_Anon={row['pss_anon_kb']/1024:.1f} MiB")
        if row["fd_count"] > 1000:
            self.alert("high_fd", f"rustsql fd_count={row['fd_count']} (sockets={fd_sock}, files={fd_file}, deleted={fd_del})")
        if row["fd_deleted"] > 50:
            self.alert("deleted_fd_leak", f"rustsql has {row['fd_deleted']} open deleted FDs!")
        if row["tcp_close_wait"] > 32:
            self.alert("tcp_close_wait", f"tcp_close_wait={row['tcp_close_wait']} on RustSQL ports")
        if row["cpu_pct_total"] > 1200.0:
            self._high_cpu_streak += 1
            if self._high_cpu_streak >= 5:
                self.alert("high_cpu", f"rustsql CPU sustained at {row['cpu_pct_total']}% for {self._high_cpu_streak} intervals")
        else:
            self._high_cpu_streak = 0

    def collect_rustsql_internal(self) -> None:
        entry: Dict[str, Any] = {
            "ts": utc_iso(),
            "epoch": int(time.time()),
            "disk": scan_data_dir(self.data_dir),
            "databases": {},
            "errors": [],
        }
        for db in (self.main_db, self.aux_db):
            conn = None
            try:
                conn = self.rustsql.connect(self.dsn(db, timeout_ms=15000), timeout=15.0, isolation_level=None)
                status_rows = conn.execute("SHOW RUSTSQL STATUS").fetchall()
                status_map: Dict[str, Any] = {}
                for k, v in status_rows:
                    status_map[str(k)] = v
                tbl_cur = conn.execute("SHOW RUSTSQL TABLES")
                cols = [d[0] for d in (tbl_cur.description or [])]
                tables = [dict(zip(cols, r)) for r in tbl_cur.fetchall()]
                entry["databases"][db] = {"status": status_map, "tables": tables}

                # Check WAL/segment/connection anomalies
                db_disk = entry["disk"]["dbs"].get(db, {})
                if db_disk.get("wal_bytes", 0) > 512 * 1024 * 1024:
                    self.alert("wal_bloat", f"{db} WAL size={db_disk['wal_bytes']/1024/1024:.1f} MiB")
                for t in tables:
                    if int(t.get("segments", 0)) > 100:
                        self.alert(
                            "segment_bloat",
                            f"{db}.{t.get('table_name')} has {t.get('segments')} Parquet segments (compaction stalled?)",
                        )
            except Exception as exc:
                entry["errors"].append(f"{db}: {type(exc).__name__}: {exc}")
                self.alert("rustsql_probe_err", f"Failed SHOW RUSTSQL on {db}: {exc}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        if entry["disk"].get("spill_bytes", 0) > 500 * 1024 * 1024:
            self.alert(
                "spill_bloat",
                f".spill directory is {entry['disk']['spill_bytes']/1024/1024:.1f} MiB ({entry['disk']['spill_files']} files)",
            )

        with self.rustsql_jsonl.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def collect_consistency(self) -> None:
        """Exact OLAP vs SQLite parity checks on static parity_ref + dynamic orders route probe."""
        checks = [
            (
                "parity_global",
                "SELECT COUNT(*), SUM(qty), ROUND(SUM(qty * price * (1.0 - discount)), 2), ROUND(AVG(price), 2) FROM parity_ref",
            ),
            (
                "parity_groupby",
                "SELECT region, category, COUNT(*) AS cnt, SUM(qty) AS units, ROUND(SUM(qty * price), 2) AS gmv "
                "FROM parity_ref GROUP BY region, category ORDER BY region, category",
            ),
            (
                "parity_strftime",
                "SELECT strftime('%Y-%m', created_at) AS ym, COUNT(*) AS cnt, ROUND(SUM(qty * price), 2) AS gmv "
                "FROM parity_ref GROUP BY ym ORDER BY ym",
            ),
        ]
        record: Dict[str, Any] = {
            "ts": utc_iso(),
            "epoch": int(time.time()),
            "all_passed": True,
            "checks": [],
            "dynamic_orders_probe": {},
        }
        conn = None
        try:
            conn = self.rustsql.connect(self.dsn(self.main_db, timeout_ms=30000), timeout=30.0, isolation_level=None)
            for name, sql in checks:
                t0 = time.perf_counter()
                c_olap = conn.execute(sql, engine="olap")
                rows_olap = c_olap.fetchall()
                olap_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                olap_eng = c_olap.last_engine

                t1 = time.perf_counter()
                c_sql = conn.execute(sql, engine="sqlite")
                rows_sql = c_sql.fetchall()
                sql_ms = round((time.perf_counter() - t1) * 1000.0, 2)
                sql_eng = c_sql.last_engine

                matched = rows_olap == rows_sql and olap_eng.upper() == "OLAP"
                if not matched:
                    record["all_passed"] = False
                    self.alert(
                        f"parity_fail_{name}",
                        f"Parity mismatch on {name}: olap_eng={olap_eng} rows_olap={len(rows_olap)} rows_sql={len(rows_sql)}",
                        cooldown_sec=60,
                    )
                record["checks"].append(
                    {
                        "name": name,
                        "passed": matched,
                        "olap_engine": olap_eng,
                        "sqlite_engine": sql_eng,
                        "olap_ms": olap_ms,
                        "sqlite_ms": sql_ms,
                        "speedup": round(sql_ms / max(0.01, olap_ms), 2),
                        "row_count": len(rows_olap),
                    }
                )

            # Dynamic orders OLAP probe
            t2 = time.perf_counter()
            c_dyn = conn.execute(
                "SELECT region, COUNT(*) AS cnt, ROUND(SUM(qty * price), 2) FROM orders GROUP BY region ORDER BY region",
                engine="auto",
            )
            dyn_rows = c_dyn.fetchall()
            dyn_ms = round((time.perf_counter() - t2) * 1000.0, 2)
            record["dynamic_orders_probe"] = {
                "engine": c_dyn.last_engine,
                "elapsed_ms": dyn_ms,
                "groups": len(dyn_rows),
                "total_orders": sum(int(r[1]) for r in dyn_rows),
            }
            if c_dyn.last_engine.upper() != "OLAP" and record["dynamic_orders_probe"]["total_orders"] >= 5000:
                self.alert(
                    "olap_route_fallback",
                    f"Dynamic orders probe fell back to {c_dyn.last_engine} instead of OLAP!",
                )
        except Exception as exc:
            record["all_passed"] = False
            record["error"] = f"{type(exc).__name__}: {exc}"
            self.alert("consistency_probe_err", f"Consistency probe failed: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        with self.consistency_jsonl.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def capture_deep_snapshot(self) -> None:
        srv_pid = read_pid(self.run_dir / "rustsql.pid")
        if srv_pid is None:
            return
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out_path = self.smaps_dir / f"snapshot_{ts}_pid{srv_pid}.txt"
        lines: List[str] = [f"=== Snapshot {utc_iso()} PID={srv_pid} ===\n"]

        for title, p in (
            ("PROC STATUS", Path(f"/proc/{srv_pid}/status")),
            ("SMAPS ROLLUP", Path(f"/proc/{srv_pid}/smaps_rollup")),
            ("PROC IO", Path(f"/proc/{srv_pid}/io")),
            ("PROC LIMITS", Path(f"/proc/{srv_pid}/limits")),
        ):
            lines.append(f"\n--- {title} ---\n")
            try:
                lines.append(p.read_text(encoding="utf-8", errors="replace"))
            except Exception as exc:
                lines.append(f"<error: {exc}>\n")

        # Per-thread CPU time ranking
        lines.append("\n--- TOP THREADS BY CUMULATIVE CPU (sec) ---\n")
        thread_rows: List[Tuple[float, float, float, str, str]] = []
        task_dir = Path(f"/proc/{srv_pid}/task")
        try:
            for tid_dir in task_dir.iterdir():
                try:
                    comm = (tid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip()
                    raw = (tid_dir / "stat").read_text(encoding="utf-8")
                    rp = raw.rfind(")")
                    flds = raw[rp + 2 :].split()
                    u = int(flds[11]) / CLK_TCK
                    s = int(flds[12]) / CLK_TCK
                    thread_rows.append((u + s, u, s, tid_dir.name, comm))
                except Exception:
                    continue
        except Exception:
            pass
        thread_rows.sort(reverse=True)
        for tot, u, s, tid, comm in thread_rows[:35]:
            lines.append(f"tid={tid:<8} comm={comm:<20} total={tot:10.2f}s user={u:9.2f}s sys={s:9.2f}s\n")

        # FD category summary + deleted FDs
        lines.append("\n--- FD SUMMARY ---\n")
        fd_total, fd_sock, fd_file, fd_del, del_samples = read_fd_stats(srv_pid)
        lines.append(f"total={fd_total} sockets={fd_sock} files={fd_file} deleted={fd_del}\n")
        prefix_counts: Counter[str] = Counter()
        try:
            for entry in Path(f"/proc/{srv_pid}/fd").iterdir():
                try:
                    t = os.readlink(entry)
                    if t.startswith("socket:"):
                        prefix_counts["socket"] += 1
                    elif t.startswith("anon_inode:"):
                        prefix_counts[t] += 1
                    elif t.startswith("/"):
                        prefix_counts[str(Path(t).parent)] += 1
                    else:
                        prefix_counts[t.split(":")[0]] += 1
                except OSError:
                    pass
        except Exception:
            pass
        for k, v in prefix_counts.most_common(25):
            lines.append(f"  {v:5d}  {k}\n")
        if del_samples:
            lines.append("deleted FD samples:\n")
            for s in del_samples:
                lines.append(f"  {s}\n")

        out_path.write_text("".join(lines), encoding="utf-8")

        # Retention: keep latest 336 snapshots (7 days at 30m interval)
        snaps = sorted(self.smaps_dir.glob("snapshot_*.txt"))
        for old in snaps[:-336]:
            try:
                old.unlink()
            except OSError:
                pass

    def run(self) -> None:
        def handle_sig(signum: int, _frame: Any) -> None:
            self.log("INFO", f"Received signal {signum}, stopping monitor...")
            self.stop_event = True

        signal.signal(signal.SIGTERM, handle_sig)
        signal.signal(signal.SIGINT, handle_sig)

        self.log("INFO", f"Soak monitor started (base_dir={self.base_dir}, interval={self.args.interval}s)")
        tick = 0
        start_mono = time.monotonic()
        next_rustsql = start_mono + 5.0
        next_consistency = start_mono + 45.0
        next_deep = start_mono + 60.0
        next_rotate = start_mono + 600.0

        while not self.stop_event:
            now = time.monotonic()
            try:
                self.collect_process()
            except Exception as exc:
                self.log("ERROR", f"collect_process failed: {exc}")

            if now >= next_rustsql:
                try:
                    self.collect_rustsql_internal()
                except Exception as exc:
                    self.log("ERROR", f"collect_rustsql_internal failed: {exc}")
                next_rustsql = now + 60.0

            if now >= next_consistency:
                try:
                    self.collect_consistency()
                except Exception as exc:
                    self.log("ERROR", f"collect_consistency failed: {exc}")
                next_consistency = now + 300.0

            if now >= next_deep:
                try:
                    self.capture_deep_snapshot()
                except Exception as exc:
                    self.log("ERROR", f"capture_deep_snapshot failed: {exc}")
                next_deep = now + 1800.0

            if now >= next_rotate:
                for fn in ("rustsql-server.log", "loadgen.log", "monitor.log"):
                    if rotate_log_if_large(self.logs_dir / fn):
                        self.log("INFO", f"Rotated large log file: {fn}")
                next_rotate = now + 600.0

            tick += 1
            # Interruptible sleep
            deadline = time.monotonic() + self.args.interval
            while not self.stop_event and time.monotonic() < deadline:
                time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))

        self.log("INFO", "Soak monitor stopped cleanly.")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="RustSQL soak test monitor")
    p.add_argument("--base-dir", default="/data/rustsql-soak")
    p.add_argument("--env-file", default="/data/rustsql-soak/config/.soak_env")
    p.add_argument("--python-sdk", default="/data/rustsql-soak/src/clients/python")
    p.add_argument("--interval", type=int, default=30)
    return p.parse_args()


def main() -> None:
    args = parse_args()
    env = load_env_file(args.env_file)
    sdk_dir = os.path.abspath(args.python_sdk)
    if sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)
    import rustsql  # type: ignore

    mon = SoakMonitor(args, env, rustsql)
    mon.run()


if __name__ == "__main__":
    main()
