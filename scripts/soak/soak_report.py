#!/usr/bin/env python3
"""Diagnostic & leak-analysis report generator for RustSQL soak testing.

Reads collected CSV/JSONL metrics and deep snapshots from /data/rustsql-soak/logs
and outputs a concise, evidence-based health verdict covering:
- Process uptime, restarts, and crash detection
- Memory growth & OLS linear slope (VmRSS, Pss, Pss_Anon, Pss_File, columnar cache)
- CPU usage distribution & top threads from latest snapshot
- FD / deleted FD / TCP CLOSE_WAIT / active_connections leak indicators
- Storage footprint (main.db, WAL, columnar Parquet segments, .spill)
- Workload QPS, latency percentiles (early vs recent drift), OLAP hit rate, errors
- OLAP vs SQLite exact parity results & recent alerts
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def fmt_mb(kb: float) -> str:
    return f"{kb / 1024.0:.1f} MiB"


def fmt_bytes_mb(b: float) -> str:
    return f"{b / (1024.0 * 1024.0):.1f} MiB"


def fmt_duration(sec: float) -> str:
    sec = int(max(0, sec))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d > 0:
        return f"{d}d {h}h {m}m"
    if h > 0:
        return f"{h}h {m}m {s}s"
    return f"{m}m {s}s"


def ols_slope_per_hour(points: List[Tuple[float, float]]) -> Tuple[Optional[float], Optional[float]]:
    """Return (slope_per_hour, r_squared) for (epoch_sec, value) points."""
    n = len(points)
    if n < 3:
        return None, None
    t0 = points[0][0]
    xs = [(p[0] - t0) / 3600.0 for p in points]
    ys = [p[1] for p in points]
    span_h = xs[-1] - xs[0]
    if span_h < 0.05:  # < 3 minutes: slope is too noisy
        return None, None
    mx = sum(xs) / n
    my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx <= 1e-12:
        return 0.0, 0.0
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    syy = sum((y - my) ** 2 for y in ys)
    slope = sxy / sxx
    r2 = (sxy * sxy) / (sxx * syy) if syy > 1e-12 else 0.0
    return slope, r2


def percentile(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = (len(s) - 1) * (p / 100.0)
    lo = int(math.floor(idx))
    hi = min(len(s) - 1, lo + 1)
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def load_process_csv(path: Path, since_epoch: int) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            try:
                ep = int(r["epoch"])
                if ep < since_epoch:
                    continue
                parsed: Dict[str, Any] = {"ts": r["ts"], "epoch": ep}
                for k, v in r.items():
                    if k in ("ts", "epoch"):
                        continue
                    try:
                        parsed[k] = float(v) if "." in v else int(v)
                    except ValueError:
                        parsed[k] = 0
                rows.append(parsed)
            except Exception:
                continue
    return rows


def load_jsonl(path: Path, since_epoch: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not path.exists():
        return out
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if int(obj.get("epoch", 0)) >= since_epoch:
                    out.append(obj)
            except Exception:
                continue
    return out


def analyze(base_dir: Path, hours: Optional[float], warmup_min: float) -> Dict[str, Any]:
    logs = base_dir / "logs"
    since_epoch = int(time.time() - hours * 3600) if hours else 0

    proc_rows = load_process_csv(logs / "metrics_process.csv", since_epoch)
    rs_rows = load_jsonl(logs / "metrics_rustsql.jsonl", since_epoch)
    lg_rows = load_jsonl(logs / "loadgen_metrics.jsonl", since_epoch)
    cons_rows = load_jsonl(logs / "metrics_consistency.jsonl", since_epoch)

    alerts_path = logs / "alerts.log"
    recent_alerts: List[str] = []
    total_alerts = 0
    if alerts_path.exists():
        all_alerts = [ln.strip() for ln in alerts_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        total_alerts = len(all_alerts)
        recent_alerts = all_alerts[-15:]

    result: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "base_dir": str(base_dir),
        "window_hours": hours,
        "process": {},
        "memory": {},
        "cpu": {},
        "fds_tcp": {},
        "rustsql_internal": {},
        "loadgen": {},
        "consistency": {},
        "alerts": {"total": total_alerts, "recent": recent_alerts},
        "verdict": "INSUFFICIENT_DATA",
        "findings": [],
    }

    if not proc_rows:
        result["findings"].append("No process metrics collected yet.")
        return result

    alive_rows = [r for r in proc_rows if int(r.get("alive", 0)) == 1]
    down_samples = len(proc_rows) - len(alive_rows)
    pids = []
    for r in alive_rows:
        p = int(r["pid"])
        if not pids or pids[-1] != p:
            pids.append(p)

    first_ep = proc_rows[0]["epoch"]
    last_ep = proc_rows[-1]["epoch"]
    span_sec = max(0, last_ep - first_ep)
    latest = proc_rows[-1]

    result["process"] = {
        "samples": len(proc_rows),
        "first_ts": proc_rows[0]["ts"],
        "last_ts": latest["ts"],
        "span_sec": span_sec,
        "span_human": fmt_duration(span_sec),
        "current_pid": int(latest["pid"]),
        "current_alive": bool(latest["alive"]),
        "current_uptime_sec": latest["uptime_sec"],
        "current_uptime_human": fmt_duration(latest["uptime_sec"]),
        "distinct_pid_transitions": len(pids),
        "pids": pids,
        "down_samples": down_samples,
        "loadgen_alive": bool(latest["loadgen_alive"]),
        "loadgen_rss_mib": round(latest["loadgen_rss_kb"] / 1024.0, 1),
        "loadgen_cpu_pct": latest["loadgen_cpu_pct"],
    }

    findings: List[str] = []
    severity = 0  # 0=HEALTHY, 1=WATCH, 2=SUSPECT/CRITICAL

    if not latest["alive"]:
        severity = 2
        findings.append("CRITICAL: rustsql server process is currently DOWN.")
    if down_samples > 0:
        severity = max(severity, 2)
        findings.append(f"CRITICAL: rustsql had {down_samples} down sample(s) in window.")
    if len(pids) > 1:
        severity = max(severity, 2)
        findings.append(f"CRITICAL: rustsql PID changed during window ({pids}); possible crash/restart.")
    if not latest["loadgen_alive"]:
        severity = max(severity, 1)
        findings.append("WARN: soak_loadgen.py is currently NOT running.")

    # Memory analysis (use steady-state window after warmup if span > 2*warmup)
    if alive_rows:
        cutoff_ep = alive_rows[0]["epoch"] + int(warmup_min * 60)
        steady = [r for r in alive_rows if r["epoch"] >= cutoff_ep]
        used_warmup = len(steady) >= 6
        eval_rows = steady if used_warmup else alive_rows

        def mem_metric(key: str) -> Dict[str, Any]:
            pts = [(float(r["epoch"]), float(r[key]) / 1024.0) for r in eval_rows]
            vals = [p[1] for p in pts]
            slope_h, r2 = ols_slope_per_hour(pts)
            return {
                "start_mib": round(vals[0], 1),
                "current_mib": round(vals[-1], 1),
                "min_mib": round(min(vals), 1),
                "max_mib": round(max(vals), 1),
                "delta_mib": round(vals[-1] - vals[0], 1),
                "slope_mib_per_hour": round(slope_h, 3) if slope_h is not None else None,
                "slope_mib_per_day": round(slope_h * 24.0, 2) if slope_h is not None else None,
                "r_squared": round(r2, 3) if r2 is not None else None,
            }

        mem = {
            "steady_window_applied": used_warmup,
            "steady_span_human": fmt_duration(eval_rows[-1]["epoch"] - eval_rows[0]["epoch"]),
            "rss": mem_metric("rss_kb"),
            "pss": mem_metric("pss_kb"),
            "pss_anon": mem_metric("pss_anon_kb"),
            "pss_file": mem_metric("pss_file_kb"),
            "vm_data": mem_metric("vm_data_kb"),
            "vm_swap": mem_metric("vm_swap_kb"),
        }
        result["memory"] = mem

        # Leak judgment on Pss_Anon (immune to SQLite mmap page cache) when steady span >= 1 hour
        steady_hours = (eval_rows[-1]["epoch"] - eval_rows[0]["epoch"]) / 3600.0
        pa = mem["pss_anon"]
        if steady_hours >= 1.0 and pa["slope_mib_per_hour"] is not None:
            slope = pa["slope_mib_per_hour"]
            r2 = pa["r_squared"] or 0.0
            if slope > 10.0 and r2 >= 0.65:
                severity = 2
                findings.append(
                    f"SUSPECT MEMORY LEAK: Pss_Anon growing at +{slope:.2f} MiB/h "
                    f"(+{slope*24:.1f} MiB/day, R²={r2:.2f}, current={pa['current_mib']} MiB)."
                )
            elif slope > 2.0 and r2 >= 0.50:
                severity = max(severity, 1)
                findings.append(
                    f"WATCH MEMORY: Pss_Anon gentle upward trend +{slope:.2f} MiB/h "
                    f"(+{slope*24:.1f} MiB/day, R²={r2:.2f})."
                )
        if mem["vm_swap"]["current_mib"] > 50.0:
            severity = max(severity, 1)
            findings.append(f"WARN: rustsql swap usage is {mem['vm_swap']['current_mib']} MiB.")

        # CPU & threads
        cpus = [float(r["cpu_pct_total"]) for r in alive_rows[1:]] or [float(alive_rows[0]["cpu_pct_total"])]
        cpu_user = [float(r["cpu_pct_user"]) for r in alive_rows[1:]] or [0.0]
        cpu_sys = [float(r["cpu_pct_sys"]) for r in alive_rows[1:]] or [0.0]
        threads = [int(r["threads"]) for r in alive_rows]
        result["cpu"] = {
            "avg_pct": round(sum(cpus) / len(cpus), 2),
            "p95_pct": round(percentile(cpus, 95), 2),
            "max_pct": round(max(cpus), 2),
            "avg_user_pct": round(sum(cpu_user) / len(cpu_user), 2),
            "avg_sys_pct": round(sum(cpu_sys) / len(cpu_sys), 2),
            "current_pct": latest["cpu_pct_total"],
            "threads_min": min(threads),
            "threads_current": threads[-1],
            "threads_max": max(threads),
            "host_load1_current": latest["host_load1"],
            "host_mem_avail_mb": latest["host_mem_avail_mb"],
            "host_cpu_idle_pct": latest["host_cpu_idle_pct"],
        }
        if threads[-1] - threads[0] > 30:
            severity = max(severity, 1)
            findings.append(f"WATCH THREADS: thread count grew from {threads[0]} to {threads[-1]}.")
        if result["cpu"]["p95_pct"] > 900.0:
            severity = max(severity, 1)
            findings.append(f"WATCH CPU: p95 CPU usage is high ({result['cpu']['p95_pct']}%).")

        # FDs & TCP
        fds = [int(r["fd_count"]) for r in alive_rows]
        fd_del = [int(r["fd_deleted"]) for r in alive_rows]
        cw = [int(r["tcp_close_wait"]) for r in alive_rows]
        est = [int(r["tcp_established"]) for r in alive_rows]
        result["fds_tcp"] = {
            "fd_min": min(fds),
            "fd_current": fds[-1],
            "fd_max": max(fds),
            "fd_deleted_current": fd_del[-1],
            "fd_deleted_max": max(fd_del),
            "tcp_established_current": est[-1],
            "tcp_established_max": max(est),
            "tcp_close_wait_current": cw[-1],
            "tcp_close_wait_max": max(cw),
            "tcp_time_wait_current": int(latest["tcp_time_wait"]),
        }
        if max(fd_del) > 20 or fd_del[-1] > 5:
            severity = max(severity, 2)
            findings.append(f"SUSPECT FD LEAK: deleted open FDs current={fd_del[-1]}, max={max(fd_del)}.")
        if max(cw) > 16:
            severity = max(severity, 2)
            findings.append(f"SUSPECT SOCKET LEAK: tcp_close_wait max={max(cw)}, current={cw[-1]}.")
        if fds[-1] - fds[0] > 100:
            severity = max(severity, 2)
            findings.append(f"SUSPECT FD LEAK: open FDs rose from {fds[0]} to {fds[-1]}.")

    # RustSQL internal metrics & storage
    if rs_rows:
        first_rs = rs_rows[0]
        last_rs = rs_rows[-1]
        disk_first = first_rs.get("disk", {})
        disk_last = last_rs.get("disk", {})
        max_wal = 0
        max_segs = 0
        for r in rs_rows:
            for dinfo in r.get("disk", {}).get("dbs", {}).values():
                max_wal = max(max_wal, int(dinfo.get("wal_bytes", 0)))
            for db_obj in r.get("databases", {}).values():
                for tbl in db_obj.get("tables", []):
                    max_segs = max(max_segs, int(tbl.get("segments", 0)))
        result["rustsql_internal"] = {
            "samples": len(rs_rows),
            "latest_ts": last_rs.get("ts"),
            "disk_start_mib": round(disk_first.get("total_bytes", 0) / 1048576.0, 1),
            "disk_current_mib": round(disk_last.get("total_bytes", 0) / 1048576.0, 1),
            "spill_current_mib": round(disk_last.get("spill_bytes", 0) / 1048576.0, 1),
            "spill_files_current": disk_last.get("spill_files", 0),
            "max_wal_mib": round(max_wal / 1048576.0, 1),
            "max_parquet_segments": max_segs,
            "latest_dbs_disk": disk_last.get("dbs", {}),
            "latest_databases": last_rs.get("databases", {}),
            "probe_errors": sum(len(r.get("errors", [])) for r in rs_rows),
        }
        if max_wal > 512 * 1024 * 1024:
            severity = max(severity, 1)
            findings.append(f"WARN WAL: peak WAL reached {max_wal/1048576.0:.1f} MiB.")
        if disk_last.get("spill_files", 0) > 0:
            severity = max(severity, 1)
            findings.append(f"WATCH SPILL: {disk_last['spill_files']} file(s) currently in .spill.")

    # Loadgen summary & latency drift (compare first 25% vs last 25% of windows)
    if lg_rows:
        total_ops = sum(int(r.get("total_ops", 0)) for r in lg_rows)
        total_errs = sum(int(r.get("total_errors", 0)) for r in lg_rows)
        avg_qps = round(sum(float(r.get("total_qps", 0.0)) for r in lg_rows) / len(lg_rows), 2)
        wl_agg: Dict[str, Dict[str, Any]] = {}
        per_wl_p95: Dict[str, List[float]] = defaultdict(list)
        for r in lg_rows:
            for k, v in r.get("workloads", {}).items():
                a = wl_agg.setdefault(
                    k,
                    {"ops": 0, "errors": 0, "olap_hits": 0, "sqlite_hits": 0, "max_ms": 0.0, "samples": []},
                )
                a["ops"] += int(v.get("ops", 0))
                a["errors"] += int(v.get("errors", 0))
                a["olap_hits"] += int(v.get("olap_hits", 0))
                a["sqlite_hits"] += int(v.get("sqlite_hits", 0))
                a["max_ms"] = max(a["max_ms"], float(v.get("max_ms", 0.0)))
                if v.get("ops", 0) > 0:
                    per_wl_p95[k].append(float(v.get("p95_ms", 0.0)))
                for s in v.get("error_samples", []):
                    if len(a["samples"]) < 5:
                        a["samples"].append(s)

        wl_summary: Dict[str, Any] = {}
        for k, a in sorted(wl_agg.items()):
            p95s = per_wl_p95[k]
            q = max(1, len(p95s) // 4)
            early_p95 = round(sum(p95s[:q]) / len(p95s[:q]), 2) if p95s else 0.0
            recent_p95 = round(sum(p95s[-q:]) / len(p95s[-q:]), 2) if p95s else 0.0
            wl_summary[k] = {
                "ops": a["ops"],
                "errors": a["errors"],
                "olap_hits": a["olap_hits"],
                "sqlite_hits": a["sqlite_hits"],
                "early_p95_ms": early_p95,
                "recent_p95_ms": recent_p95,
                "max_ms": round(a["max_ms"], 2),
                "error_samples": a["samples"],
            }
        err_rate_pct = round(100.0 * total_errs / max(1, total_ops + total_errs), 4)
        result["loadgen"] = {
            "windows": len(lg_rows),
            "total_ops": total_ops,
            "total_errors": total_errs,
            "error_rate_pct": err_rate_pct,
            "avg_qps": avg_qps,
            "workloads": wl_summary,
        }
        if total_errs > 0:
            if err_rate_pct > 0.5:
                severity = max(severity, 2)
                findings.append(f"HIGH ERROR RATE: {total_errs} errors ({err_rate_pct}% of ops).")
            else:
                severity = max(severity, 1)
                findings.append(f"NOTE ERRORS: {total_errs} error(s) observed ({err_rate_pct}%).")

    # Consistency summary
    if cons_rows:
        passed = sum(1 for r in cons_rows if r.get("all_passed"))
        failed = len(cons_rows) - passed
        last_c = cons_rows[-1]
        result["consistency"] = {
            "runs": len(cons_rows),
            "passed": passed,
            "failed": failed,
            "latest_ts": last_c.get("ts"),
            "latest_checks": last_c.get("checks", []),
            "latest_dynamic_probe": last_c.get("dynamic_orders_probe", {}),
        }
        if failed > 0:
            severity = 2
            findings.append(f"CRITICAL PARITY: {failed}/{len(cons_rows)} OLAP-vs-SQLite parity checks FAILED!")

    # Latest deep snapshot top threads
    smaps_dir = logs / "smaps_snapshots"
    if smaps_dir.exists():
        snaps = sorted(smaps_dir.glob("snapshot_*.txt"))
        if snaps:
            result["latest_snapshot_file"] = str(snaps[-1])
            txt = snaps[-1].read_text(encoding="utf-8", errors="replace")
            marker = "--- TOP THREADS BY CUMULATIVE CPU (sec) ---"
            if marker in txt:
                block = txt.split(marker, 1)[1].split("\n--- ", 1)[0]
                top_threads = [ln.strip() for ln in block.splitlines() if ln.strip()][:10]
                result["cpu"]["top_threads_latest_snapshot"] = top_threads

    if span_sec < 300:
        result["verdict"] = "WARMING_UP" if severity == 0 else ("WATCH" if severity == 1 else "CRITICAL")
    else:
        result["verdict"] = ["HEALTHY", "WATCH", "SUSPECT_ISSUE"][severity]
    if not findings:
        findings.append("All stability indicators are within expected bounds.")
    result["findings"] = findings
    return result


def print_human(rep: Dict[str, Any]) -> None:
    print("=" * 78)
    print(f"RustSQL Long-Term Soak Health Report   [{rep['verdict']}]")
    print(f"Generated: {rep['generated_at']}   Base: {rep['base_dir']}")
    print("=" * 78)

    p = rep.get("process", {})
    if not p:
        print("No data collected yet.")
        return

    print(
        f"\n[1] Process & Runtime\n"
        f"  Window:  {p['first_ts']} -> {p['last_ts']}  (span={p['span_human']}, samples={p['samples']})\n"
        f"  Server:  PID={p['current_pid']} alive={p['current_alive']} uptime={p['current_uptime_human']} "
        f"pid_transitions={p['distinct_pid_transitions']} down_samples={p['down_samples']}\n"
        f"  Loadgen: alive={p['loadgen_alive']} rss={p['loadgen_rss_mib']} MiB cpu={p['loadgen_cpu_pct']}%"
    )

    m = rep.get("memory", {})
    if m:
        print(
            f"\n[2] Memory & Leak Trend (steady_window={m['steady_window_applied']}, span={m['steady_span_human']})"
        )
        print(f"  {'Metric':<12} {'Start':>9} {'Current':>9} {'Min':>9} {'Max':>9} {'Delta':>9} {'Slope/h':>10} {'Slope/d':>10} {'R2':>6}")
        for label, key in (
            ("VmRSS", "rss"),
            ("Pss", "pss"),
            ("Pss_Anon*", "pss_anon"),
            ("Pss_File", "pss_file"),
            ("VmData", "vm_data"),
            ("VmSwap", "vm_swap"),
        ):
            d = m[key]
            sh = f"{d['slope_mib_per_hour']:+.2f}" if d["slope_mib_per_hour"] is not None else "n/a"
            sd = f"{d['slope_mib_per_day']:+.1f}" if d["slope_mib_per_day"] is not None else "n/a"
            r2 = f"{d['r_squared']:.2f}" if d["r_squared"] is not None else "n/a"
            print(
                f"  {label:<12} {d['start_mib']:>8.1f}M {d['current_mib']:>8.1f}M "
                f"{d['min_mib']:>8.1f}M {d['max_mib']:>8.1f}M {d['delta_mib']:>+8.1f}M "
                f"{sh:>9}M {sd:>9}M {r2:>6}"
            )
        print("  (* Pss_Anon excludes mmap/file cache and is the primary heap-leak indicator)")

    c = rep.get("cpu", {})
    if c:
        print(
            f"\n[3] CPU, Threads & Host\n"
            f"  RustSQL CPU: current={c['current_pct']}% avg={c['avg_pct']}% (user={c['avg_user_pct']}%, sys={c['avg_sys_pct']}%) "
            f"p95={c['p95_pct']}% max={c['max_pct']}%\n"
            f"  Threads:     min={c['threads_min']} current={c['threads_current']} max={c['threads_max']}\n"
            f"  Host:        load1={c['host_load1_current']} avail_mem={c['host_mem_avail_mb']} MiB cpu_idle={c['host_cpu_idle_pct']}%"
        )
        if c.get("top_threads_latest_snapshot"):
            print("  Top threads (latest deep snapshot):")
            for ln in c["top_threads_latest_snapshot"][:6]:
                print(f"    {ln}")

    ft = rep.get("fds_tcp", {})
    if ft:
        print(
            f"\n[4] FDs & TCP Connections\n"
            f"  FDs:  min={ft['fd_min']} current={ft['fd_current']} max={ft['fd_max']} | "
            f"deleted_fds current={ft['fd_deleted_current']} max={ft['fd_deleted_max']}\n"
            f"  TCP:  ESTABLISHED={ft['tcp_established_current']} (max={ft['tcp_established_max']}) "
            f"TIME_WAIT={ft['tcp_time_wait_current']} CLOSE_WAIT={ft['tcp_close_wait_current']} (max={ft['tcp_close_wait_max']})"
        )

    rs = rep.get("rustsql_internal", {})
    if rs:
        print(
            f"\n[5] RustSQL Internal & Storage (latest={rs['latest_ts']})\n"
            f"  Data dir: {rs['disk_start_mib']} MiB -> {rs['disk_current_mib']} MiB | "
            f"peak_WAL={rs['max_wal_mib']} MiB | max_segments={rs['max_parquet_segments']} | "
            f"spill={rs['spill_current_mib']} MiB ({rs['spill_files_current']} files)"
        )
        for db, dobj in rs.get("latest_databases", {}).items():
            st = dobj.get("status", {})
            dsk = rs.get("latest_dbs_disk", {}).get(db, {})
            cache_mb = round(int(st.get("columnar_cache_bytes", 0)) / 1048576.0, 1)
            print(
                f"  DB [{db}]: conns={st.get('active_connections', '?')} sqlite_q={st.get('sqlite_queries', 0)} "
                f"olap_q={st.get('olap_queries', 0)} write_ops={st.get('write_ops', 0)} "
                f"write_batches={st.get('write_batches', 0)} col_cache={cache_mb} MiB | "
                f"db={fmt_bytes_mb(dsk.get('main_db_bytes', 0))} wal={fmt_bytes_mb(dsk.get('wal_bytes', 0))} "
                f"col={fmt_bytes_mb(dsk.get('columnar_bytes', 0))} ({dsk.get('parquet_files', 0)} parquet)"
            )
            for t in dobj.get("tables", []):
                lag = int(t.get("committed_seq", 0)) - int(t.get("flushed_seq", 0))
                print(
                    f"    table={t['table_name']:<14} rows={t['total_rows']:<7} segs={t['segments']:<3} "
                    f"delta={t['delta_rows']:<6} del={t['deleted_rows']:<6} lag={lag:<4} "
                    f"ready={t['columnar_ready']} dirty='{t['dirty_columns']}'"
                )

    lg = rep.get("loadgen", {})
    if lg:
        print(
            f"\n[6] Workload Throughput, Latency Drift & Errors\n"
            f"  Windows={lg['windows']} total_ops={lg['total_ops']} avg_qps={lg['avg_qps']} "
            f"errors={lg['total_errors']} ({lg['error_rate_pct']}%)"
        )
        print(f"  {'Workload':<26} {'Ops':>9} {'Err':>5} {'OLAP':>7} {'SQLite':>7} {'EarlyP95':>9} {'RecP95':>9} {'Max':>9}")
        for k, v in lg.get("workloads", {}).items():
            print(
                f"  {k:<26} {v['ops']:>9} {v['errors']:>5} {v['olap_hits']:>7} {v['sqlite_hits']:>7} "
                f"{v['early_p95_ms']:>8.1f}m {v['recent_p95_ms']:>8.1f}m {v['max_ms']:>8.1f}m"
            )
            if v["error_samples"]:
                print(f"    err_sample: {v['error_samples'][0]}")

    cs = rep.get("consistency", {})
    if cs:
        print(
            f"\n[7] OLAP vs SQLite Parity & Probe (latest={cs['latest_ts']})\n"
            f"  Parity runs: {cs['passed']}/{cs['runs']} passed (failed={cs['failed']})"
        )
        for ch in cs.get("latest_checks", []):
            print(
                f"    {ch['name']:<16} pass={ch['passed']} olap={ch['olap_ms']}ms sqlite={ch['sqlite_ms']}ms "
                f"speedup={ch['speedup']}x rows={ch['row_count']}"
            )
        dp = cs.get("latest_dynamic_probe", {})
        if dp:
            print(
                f"    dynamic_orders   engine={dp.get('engine')} elapsed={dp.get('elapsed_ms')}ms "
                f"orders={dp.get('total_orders')} groups={dp.get('groups')}"
            )

    al = rep.get("alerts", {})
    print(f"\n[8] Alerts & Findings (total_alerts={al.get('total', 0)})")
    for f in rep.get("findings", []):
        print(f"  * {f}")
    if al.get("recent"):
        print("  Recent alerts:")
        for ln in al["recent"][-5:]:
            print(f"    {ln}")
    print("=" * 78)


def main() -> None:
    p = argparse.ArgumentParser(description="Analyze RustSQL soak test metrics")
    p.add_argument("--base-dir", default="/data/rustsql-soak")
    p.add_argument("--hours", type=float, default=None, help="Only inspect last N hours (default: all)")
    p.add_argument("--warmup-min", type=float, default=15.0, help="Warmup minutes to exclude from leak slope")
    p.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = p.parse_args()

    rep = analyze(Path(args.base_dir), args.hours, args.warmup_min)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print_human(rep)


if __name__ == "__main__":
    main()
