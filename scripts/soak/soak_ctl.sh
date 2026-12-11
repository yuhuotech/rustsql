#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="/data/rustsql-soak"
BIN_DIR="$BASE_DIR/bin"
CFG_FILE="$BASE_DIR/config/rustsql.toml"
ENV_FILE="$BASE_DIR/config/.soak_env"
SCRIPTS_DIR="$BASE_DIR/scripts"
LOGS_DIR="$BASE_DIR/logs"
RUN_DIR="$BASE_DIR/run"
PY_SDK="$BASE_DIR/src/clients/python"

mkdir -p "$LOGS_DIR/smaps_snapshots" "$RUN_DIR"

load_env() {
    if [[ -f "$ENV_FILE" ]]; then
        # shellcheck disable=SC1090
        source "$ENV_FILE"
    fi
}

is_running() {
    local pid_file="$1"
    if [[ -f "$pid_file" ]]; then
        local pid
        pid=$(cat "$pid_file" 2>/dev/null || true)
        if [[ -n "$pid" && -d "/proc/$pid" ]]; then
            return 0
        fi
    fi
    return 1
}

stop_proc() {
    local name="$1"
    local pid_file="$2"
    local wait_sec="${3:-20}"
    if ! is_running "$pid_file"; then
        rm -f "$pid_file"
        echo "[$name] already stopped"
        return 0
    fi
    local pid
    pid=$(cat "$pid_file")
    echo "[$name] stopping PID=$pid..."
    kill -TERM "$pid" 2>/dev/null || true
    for ((i=0; i<wait_sec; i++)); do
        if [[ ! -d "/proc/$pid" ]]; then
            rm -f "$pid_file"
            echo "[$name] stopped cleanly"
            return 0
        fi
        sleep 1
    done
    echo "[$name] did not stop within ${wait_sec}s, sending SIGKILL to PID=$pid"
    kill -KILL "$pid" 2>/dev/null || true
    rm -f "$pid_file"
}

start_server() {
    if is_running "$RUN_DIR/rustsql.pid"; then
        echo "[rustsql] already running (PID=$(cat "$RUN_DIR/rustsql.pid"))"
        return 0
    fi
    echo "[rustsql] starting server..."
    RUST_LOG="${RUST_LOG:-info}" setsid nohup "$BIN_DIR/rustsql" -c "$CFG_FILE" \
        </dev/null >>"$LOGS_DIR/rustsql-server.log" 2>&1 &
    local pid=$!
    echo "$pid" > "$RUN_DIR/rustsql.pid"

    load_env
    local port="${SOAK_NATIVE_PORT:-16330}"
    for ((i=0; i<30; i++)); do
        if [[ ! -d "/proc/$pid" ]]; then
            echo "[rustsql] ERROR: exited prematurely! Check $LOGS_DIR/rustsql-server.log"
            tail -n 30 "$LOGS_DIR/rustsql-server.log" || true
            return 1
        fi
        if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', $port), 1); s.close()" 2>/dev/null; then
            echo "[rustsql] started (PID=$pid, native=127.0.0.1:$port)"
            return 0
        fi
        sleep 1
    done
    echo "[rustsql] ERROR: port $port not listening after 30s"
    return 1
}

start_loadgen() {
    if is_running "$RUN_DIR/loadgen.pid"; then
        echo "[loadgen] already running (PID=$(cat "$RUN_DIR/loadgen.pid"))"
        return 0
    fi
    echo "[loadgen] starting soak_loadgen.py..."
    setsid nohup python3 "$SCRIPTS_DIR/soak_loadgen.py" \
        --env-file "$ENV_FILE" \
        --python-sdk "$PY_SDK" \
        --metrics-jsonl "$LOGS_DIR/loadgen_metrics.jsonl" \
        </dev/null >>"$LOGS_DIR/loadgen.log" 2>&1 &
    local pid=$!
    echo "$pid" > "$RUN_DIR/loadgen.pid"
    sleep 1
    if is_running "$RUN_DIR/loadgen.pid"; then
        echo "[loadgen] started (PID=$pid)"
    else
        echo "[loadgen] ERROR: failed to start! Check $LOGS_DIR/loadgen.log"
        tail -n 30 "$LOGS_DIR/loadgen.log" || true
        return 1
    fi
}

start_monitor() {
    if is_running "$RUN_DIR/monitor.pid"; then
        echo "[monitor] already running (PID=$(cat "$RUN_DIR/monitor.pid"))"
        return 0
    fi
    echo "[monitor] starting soak_monitor.py..."
    setsid nohup python3 "$SCRIPTS_DIR/soak_monitor.py" \
        --base-dir "$BASE_DIR" \
        --env-file "$ENV_FILE" \
        --python-sdk "$PY_SDK" \
        --interval 30 \
        </dev/null >>"$LOGS_DIR/monitor.log" 2>&1 &
    local pid=$!
    echo "$pid" > "$RUN_DIR/monitor.pid"
    sleep 1
    if is_running "$RUN_DIR/monitor.pid"; then
        echo "[monitor] started (PID=$pid)"
    else
        echo "[monitor] ERROR: failed to start! Check $LOGS_DIR/monitor.log"
        tail -n 30 "$LOGS_DIR/monitor.log" || true
        return 1
    fi
}

cmd_status() {
    for pair in "rustsql:$RUN_DIR/rustsql.pid" "loadgen:$RUN_DIR/loadgen.pid" "monitor:$RUN_DIR/monitor.pid"; do
        name="${pair%%:*}"
        pf="${pair#*:}"
        if is_running "$pf"; then
            pid=$(cat "$pf")
            ps -p "$pid" -o pid=,etimes=,pcpu=,pmem=,rss=,nlwp=,cmd= | sed "s/^/[$name] UP   /"
        else
            echo "[$name] DOWN"
        fi
    done
    echo ""
    echo "Log sizes:"
    du -sh "$LOGS_DIR" "$BASE_DIR/data" 2>/dev/null || true
    ls -lh "$LOGS_DIR"/*.log "$LOGS_DIR"/*.csv "$LOGS_DIR"/*.jsonl 2>/dev/null || true
}

cmd_sql() {
    local db="${1:-soak_main}"
    shift || true
    local query="${*:-SHOW RUSTSQL STATUS;}"
    python3 - "$PY_SDK" "$ENV_FILE" "$db" "$query" <<'PY'
import sys
from pathlib import Path
from urllib.parse import quote
sdk, env_path, db, sql = sys.argv[1:5]
env = {}
for raw in Path(env_path).read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if line and not line.startswith("#") and "=" in line:
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
sys.path.insert(0, sdk)
import rustsql
dsn = (
    f"rustsql://{quote(env['SOAK_USER'], safe='')}:{quote(env['SOAK_PASS'], safe='')}"
    f"@{env['SOAK_HOST']}:{env['SOAK_NATIVE_PORT']}/{db}?timeout_ms=15000&tls=off"
)
conn = rustsql.connect(dsn, isolation_level=None)
try:
    cur = conn.execute(sql)
    if cur.description:
        print("\t".join(d[0] for d in cur.description))
        for row in cur.fetchall():
            print("\t".join(str(x) for x in row))
    else:
        print(f"OK (engine={cur.last_engine}, elapsed_us={cur.last_elapsed_us})")
finally:
    conn.close()
PY
}

case "${1:-status}" in
    start)
        start_server
        start_loadgen
        start_monitor
        ;;
    stop)
        stop_proc "loadgen" "$RUN_DIR/loadgen.pid" 15
        stop_proc "monitor" "$RUN_DIR/monitor.pid" 10
        stop_proc "rustsql" "$RUN_DIR/rustsql.pid" 45
        ;;
    restart)
        "$0" stop
        "$0" start
        ;;
    status)
        cmd_status
        ;;
    report)
        shift || true
        python3 "$SCRIPTS_DIR/soak_report.py" --base-dir "$BASE_DIR" "$@"
        ;;
    sql)
        shift || true
        cmd_sql "$@"
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|report [--hours N --json]|sql [db] [SQL]}"
        exit 2
        ;;
esac
