#!/usr/bin/env bash
set -euo pipefail

# RustSQL 每日不停机无感全量备份脚本
# 原理：
#   1. 以 rustsql 用户、最低 CPU/IO 优先级（nice 19 / ionice idle）逐库调用 SQLite Online Backup API
#      单次 WAL 快照复制每个业务库 main.db 与安全治理目录 .security/security.db（零停机、零写阻塞、事务级一致）；
#   2. 每个库切换为独立 DELETE 模式并通过 PRAGMA quick_check 校验完整性；
#   3. 打包为纯净 <db>/main.db（及可选 .security/security.db）结构的 .tar.zst（不打包可重建列存与瞬态 CDC），
#      下载解压至指定目录即可直接起服；
#   4. 并发分片上传至 COS，校验远端大小后按保留天数（默认 7 天）自动清理过期备份。

INSTALL_DIR="${RUSTSQL_INSTALL_DIR:-/opt/rustsql}"
COS_TOOL="${RUSTSQL_COS_TOOL:-${INSTALL_DIR}/cos_tool.py}"
COS_ENV="${RUSTSQL_COS_ENV:-/etc/rustsql/cos.env}"
DATA_DIR="${RUSTSQL_DATA_DIR:-/data/rustsql/data}"
WORK_ROOT="${RUSTSQL_BACKUP_WORK_DIR:-/data/rustsql/backups}"
LOG_FILE="${RUSTSQL_BACKUP_LOG:-/data/rustsql/logs/backup.log}"
RUN_USER="${RUSTSQL_RUN_USER:-rustsql}"
LOCK_FILE="${RUSTSQL_BACKUP_LOCK:-/run/rustsql-backup.lock}"

ZSTD_THREADS="${RUSTSQL_BACKUP_ZSTD_THREADS:-2}"
ZSTD_LEVEL="${RUSTSQL_BACKUP_ZSTD_LEVEL:-3}"
UPLOAD_WORKERS="${RUSTSQL_BACKUP_UPLOAD_WORKERS:-4}"
PART_SIZE_MB="${RUSTSQL_BACKUP_PART_SIZE_MB:-32}"
RETENTION_DAYS_OVERRIDE=""
DRY_RUN=0
KEEP_LOCAL_STAGE=""
STAGE_DIR=""

usage() {
  cat <<'EOF'
用法: sudo rustsql-backup [选项]

选项:
  --cos-env <path>         指定 COS 配置文件路径（默认: /etc/rustsql/cos.env）
  --retention-days <N>     覆盖 COS 备份保留天数（默认读取配置或 7 天）
  --dry-run                仅执行在线快照、校验与本地打包，不上传 COS、不清理旧备份
  --keep-dry-run <dir>     配合 --dry-run，将生成的 .tar.zst/.sha256/.manifest.json 输出到指定目录
  -h, --help               显示本帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cos-env) COS_ENV="${2:-}"; shift 2 ;;
    --retention-days) RETENTION_DAYS_OVERRIDE="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --keep-dry-run) KEEP_LOCAL_STAGE="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
done

mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
log()  { printf '[%s] [INFO] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE" 2>/dev/null || printf '[%s] [INFO] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }
warn() { printf '[%s] [WARN] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE" >&2 2>/dev/null || printf '[%s] [WARN] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }
err()  { printf '[%s] [ERROR] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE" >&2 2>/dev/null || printf '[%s] [ERROR] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }

cleanup() {
  if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup EXIT

# 同目录自动定位 cos_tool.py
if [[ ! -f "$COS_TOOL" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "${SCRIPT_DIR}/cos_tool.py" ]]; then
    COS_TOOL="${SCRIPT_DIR}/cos_tool.py"
  fi
fi

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  err "执行线上备份需要 root 权限，请使用: sudo rustsql-backup"
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 && ! -f "$COS_TOOL" ]]; then
  err "缺少 COS 工具脚本: $COS_TOOL"
  exit 1
fi

if [[ ! -d "$DATA_DIR" ]]; then
  err "数据目录不存在: $DATA_DIR"
  exit 1
fi

if ! command -v zstd >/dev/null 2>&1; then
  err "缺少 zstd 工具，请先安装: sudo apt-get install -y zstd"
  exit 1
fi

# 防止定时任务与手动任务并发冲突（Linux flock 可用时启用）
if command -v flock >/dev/null 2>&1; then
  mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    err "已有另一个 rustsql-backup 任务正在运行，退出本次调度"
    exit 1
  fi
fi

# 加载 COS 凭据（静默加载，绝不输出任何配置值）
if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ ! -f "$COS_ENV" ]]; then
    err "COS 配置文件不存在: $COS_ENV"
    exit 1
  fi
  set -a
  # shellcheck disable=SC1090
  source "$COS_ENV"
  set +a
  : "${COS_HOST:?COS_HOST 未配置}"
  : "${COS_SECRET_ID:?COS_SECRET_ID 未配置}"
  : "${COS_SECRET_KEY:?COS_SECRET_KEY 未配置}"
fi

COS_PREFIX="${COS_PREFIX:-rustsql-backups}"
COS_PREFIX="${COS_PREFIX#/}"
COS_PREFIX="${COS_PREFIX%/}"
RETENTION_DAYS="${RETENTION_DAYS_OVERRIDE:-${COS_RETENTION_DAYS:-7}}"
if ! [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] || [[ "$RETENTION_DAYS" -lt 1 ]]; then
  err "非法保留天数: $RETENTION_DAYS"
  exit 1
fi

RUSTSQL_BIN=""
if [[ -x "${INSTALL_DIR}/bin/rustsql" ]]; then
  RUSTSQL_BIN="${INSTALL_DIR}/bin/rustsql"
elif [[ -x "${INSTALL_DIR}/rustsql" ]]; then
  RUSTSQL_BIN="${INSTALL_DIR}/rustsql"
elif command -v rustsql >/dev/null 2>&1; then
  RUSTSQL_BIN="$(command -v rustsql)"
fi

RUSTSQL_VERSION="unknown"
if [[ -n "$RUSTSQL_BIN" ]]; then
  RUSTSQL_VERSION="$("$RUSTSQL_BIN" --version 2>/dev/null | awk '{print $2}' || echo unknown)"
fi

T_START="$(date +%s)"
TS="$(date '+%Y%m%d-%H%M%S')"
BACKUP_ID="rustsql-full-${TS}"
ARCHIVE_NAME="${BACKUP_ID}.tar.zst"
SHA_NAME="${BACKUP_ID}.sha256"
MANIFEST_NAME="${BACKUP_ID}.manifest.json"

mkdir -p "$WORK_ROOT"
STAGE_DIR="${WORK_ROOT}/.work-${BACKUP_ID}.$$"
mkdir -p "${STAGE_DIR}/data"
chmod 700 "$STAGE_DIR" "${STAGE_DIR}/data"
if [[ "$(id -u)" -eq 0 ]] && id "$RUN_USER" >/dev/null 2>&1; then
  chown "${RUN_USER}:${RUN_USER}" "$STAGE_DIR" "${STAGE_DIR}/data"
fi

LOW_PRIO=()
if command -v ionice >/dev/null 2>&1; then
  LOW_PRIO+=(ionice -c 3)
fi
LOW_PRIO+=(nice -n 19)

log "开始在线全量备份: ${BACKUP_ID} (RustSQL ${RUSTSQL_VERSION}, 保留策略=${RETENTION_DAYS}天)"

# 1. 低优先级逐库在线快照（含 .security/security.db；以 rustsql 用户运行避免改变 -shm/-wal 属主）
SNAP_CMD=(
  "${LOW_PRIO[@]}"
  python3 - "$DATA_DIR" "${STAGE_DIR}/data" "${STAGE_DIR}/dbs_meta.json" "$RUSTSQL_BIN"
)
if [[ "$(id -u)" -eq 0 ]] && id "$RUN_USER" >/dev/null 2>&1; then
  SNAP_RUNNER=(sudo -u "$RUN_USER" "${SNAP_CMD[@]}")
else
  SNAP_RUNNER=("${SNAP_CMD[@]}")
fi

"${SNAP_RUNNER[@]}" <<'PY'
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time

data_dir, out_dir, meta_out, rustsql_bin = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
os.makedirs(out_dir, exist_ok=True)


def run_quick_check(db_file: str, label: str) -> None:
    # 优先调用内置注册了 rustsql_zh 分词器与 UDF 的 `rustsql check-db`，完整校验 FTS5 与 B-tree
    if rustsql_bin and os.path.isfile(rustsql_bin) and os.access(rustsql_bin, os.X_OK):
        proc = subprocess.run(
            [rustsql_bin, "check-db", db_file],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return
        err_out = (proc.stderr or proc.stdout or "").strip()
        if "unrecognized subcommand" not in err_out and "unexpected argument" not in err_out:
            raise RuntimeError(f"数据库 {label} rustsql check-db 校验失败: {err_out}")

    chk = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
    try:
        try:
            res = chk.execute("PRAGMA quick_check;").fetchall()
            if res != [("ok",)]:
                raise RuntimeError(f"数据库 {label} quick_check 校验失败: {res[:5]}")
        except sqlite3.OperationalError:
            # 兼容不含 rustsql_zh 分词器的裸 Python sqlite3：对所有非虚拟物理/影子表逐表 B-tree 校验
            tbl_rows = chk.execute("PRAGMA table_list;").fetchall()
            has_virtual = any(r[0] == "main" and r[2] == "virtual" for r in tbl_rows)
            if not has_virtual:
                raise
            sys.stderr.write(
                f"WARN: {label} 包含自定义 FTS5 虚拟表且未找到支持 check-db 的 rustsql 二进制，降级为逐表 B-tree quick_check\n"
            )
            for schema, name, ttype, *_ in tbl_rows:
                if schema != "main" or ttype not in ("table", "shadow") or name.startswith("sqlite_"):
                    continue
                esc = name.replace('"', '""')
                res = chk.execute(f'PRAGMA quick_check("{esc}");').fetchall()
                if res != [("ok",)]:
                    raise RuntimeError(f"数据库 {label} 表 {name} quick_check 校验失败: {res[:5]}")
    finally:
        chk.close()


def online_snapshot_sqlite(src_db: str, dst_db: str, label: str) -> tuple[int, str, int, float]:
    t0 = time.monotonic()
    os.makedirs(os.path.dirname(dst_db), exist_ok=True)

    # 单次 WAL MVCC 一致性快照：不阻塞在线写入，也不会因并发写入触发重启循环
    src = sqlite3.connect(src_db, timeout=30.0)
    try:
        src.execute("PRAGMA query_only = ON;")
        src.execute("PRAGMA busy_timeout = 30000;")
        dst = sqlite3.connect(dst_db)
        try:
            src.backup(dst, pages=-1)
        finally:
            dst.close()
    finally:
        src.close()

    # 转为独立 DELETE 模式，确保单文件可脱离 -wal/-shm 直接启动
    dst = sqlite3.connect(dst_db)
    try:
        dst.execute("PRAGMA journal_mode = DELETE;")
        dst.execute("PRAGMA synchronous = NORMAL;")
        dst.commit()
    finally:
        dst.close()

    for suffix in ("-wal", "-shm", "-journal"):
        side = dst_db + suffix
        if os.path.exists(side):
            os.remove(side)

    # 完整性校验 + 表数量统计
    run_quick_check(dst_db, label)
    chk = sqlite3.connect(f"file:{dst_db}?mode=ro", uri=True)
    try:
        tbl_cnt = chk.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
    finally:
        chk.close()

    h = hashlib.sha256()
    sz = 0
    with open(dst_db, "rb") as f:
        while True:
            b = f.read(4 * 1024 * 1024)
            if not b:
                break
            h.update(b)
            sz += len(b)

    return sz, h.hexdigest(), int(tbl_cnt), round(time.monotonic() - t0, 2)


db_names = sorted(
    name for name in os.listdir(data_dir)
    if not name.startswith(".") and os.path.isfile(os.path.join(data_dir, name, "main.db"))
)
if not db_names:
    sys.stderr.write("ERROR: 未在数据目录中发现任何包含 main.db 的数据库\n")
    sys.exit(1)

records = []
total_bytes = 0

for db in db_names:
    src_db = os.path.join(data_dir, db, "main.db")
    if not os.path.isfile(src_db):
        continue
    dst_db = os.path.join(out_dir, db, "main.db")
    sz, digest, tbl_cnt, elapsed = online_snapshot_sqlite(src_db, dst_db, db)
    total_bytes += sz
    records.append({
        "name": db,
        "size_bytes": sz,
        "sha256": digest,
        "table_count": tbl_cnt,
        "snapshot_secs": elapsed,
    })

# 在线热备原生安全治理目录 (.security/security.db)
security_meta = None
sec_src = os.path.join(data_dir, ".security", "security.db")
if os.path.isfile(sec_src):
    sec_dst_dir = os.path.join(out_dir, ".security")
    os.makedirs(sec_dst_dir, exist_ok=True)
    os.chmod(sec_dst_dir, 0o700)
    sec_dst = os.path.join(sec_dst_dir, "security.db")
    sz, digest, tbl_cnt, elapsed = online_snapshot_sqlite(sec_src, sec_dst, ".security/security.db")
    os.chmod(sec_dst, 0o600)
    total_bytes += sz
    security_meta = {
        "path": ".security/security.db",
        "size_bytes": sz,
        "sha256": digest,
        "table_count": tbl_cnt,
        "snapshot_secs": elapsed,
    }

with open(meta_out, "w", encoding="utf-8") as f:
    json.dump(
        {
            "db_count": len(records),
            "has_security_db": security_meta is not None,
            "security_db": security_meta,
            "total_sqlite_bytes": total_bytes,
            "databases": records,
        },
        f,
        indent=2,
    )
PY

DB_COUNT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["db_count"])' "${STAGE_DIR}/dbs_meta.json")"
HAS_SEC="$(python3 -c 'import json,sys; print("含安全目录" if json.load(open(sys.argv[1]))["has_security_db"] else "无安全目录")' "${STAGE_DIR}/dbs_meta.json")"
TOTAL_SQLITE_MB="$(python3 -c 'import json,sys; print(round(json.load(open(sys.argv[1]))["total_sqlite_bytes"]/1048576, 1))' "${STAGE_DIR}/dbs_meta.json")"
T_SNAP="$(date +%s)"
log "在线快照与 quick_check 全部通过: ${DB_COUNT} 个库 (${HAS_SEC}), 原始 SQLite ${TOTAL_SQLITE_MB} MB (耗时 $((T_SNAP - T_START))s)"

# 2. 低优先级压缩为可直接解压启服的 .tar.zst（归档根直接是 <db>/main.db 与可选 .security/security.db）
ARCHIVE_PATH="${STAGE_DIR}/${ARCHIVE_NAME}"
SHA_PATH="${STAGE_DIR}/${SHA_NAME}"
MANIFEST_PATH="${STAGE_DIR}/${MANIFEST_NAME}"

"${LOW_PRIO[@]}" tar -C "${STAGE_DIR}/data" -cf - . \
  | "${LOW_PRIO[@]}" zstd -T"${ZSTD_THREADS}" -"${ZSTD_LEVEL}" -q -o "${ARCHIVE_PATH}"

# 校验压缩包流完整性并生成标准 sha256sum 文件
"${LOW_PRIO[@]}" zstd -t -q "${ARCHIVE_PATH}"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "${STAGE_DIR}" && sha256sum "${ARCHIVE_NAME}" > "${SHA_NAME}")
else
  (cd "${STAGE_DIR}" && shasum -a 256 "${ARCHIVE_NAME}" > "${SHA_NAME}")
fi

ARCHIVE_SIZE="$(python3 -c 'import os,sys; print(os.path.getsize(sys.argv[1]))' "${ARCHIVE_PATH}")"
ARCHIVE_SHA="$(awk '{print $1}' "${SHA_PATH}")"
ARCHIVE_MB="$(python3 -c "print(round(${ARCHIVE_SIZE}/1048576, 1))")"
T_COMP="$(date +%s)"
log "压缩与归档校验完成: ${ARCHIVE_NAME} (${ARCHIVE_MB} MB, 耗时 $((T_COMP - T_SNAP))s)"

# 提前清理已打包的临时未压缩副本，释放数据盘空间
rm -rf "${STAGE_DIR}/data"

# 生成 manifest.json
python3 - "${STAGE_DIR}/dbs_meta.json" "${MANIFEST_PATH}" \
  "${BACKUP_ID}" "${RUSTSQL_VERSION}" "${ARCHIVE_NAME}" "${ARCHIVE_SIZE}" "${ARCHIVE_SHA}" <<'PY'
import datetime, json, sys
dbs_meta_path, out_path, backup_id, ver, arch_name, arch_sz, arch_sha = sys.argv[1:8]
dbs = json.load(open(dbs_meta_path, encoding="utf-8"))
manifest = {
    "format_version": 2 if dbs.get("has_security_db") else 1,
    "backup_id": backup_id,
    "created_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "rustsql_version": ver,
    "archive_name": arch_name,
    "archive_size_bytes": int(arch_sz),
    "archive_sha256": arch_sha,
    "db_count": dbs["db_count"],
    "has_security_db": bool(dbs.get("has_security_db")),
    "security_db": dbs.get("security_db"),
    "total_sqlite_bytes": dbs["total_sqlite_bytes"],
    "databases": dbs["databases"],
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
PY

if [[ "$DRY_RUN" -eq 1 ]]; then
  if [[ -n "$KEEP_LOCAL_STAGE" ]]; then
    mkdir -p "$KEEP_LOCAL_STAGE"
    mv "${ARCHIVE_PATH}" "${SHA_PATH}" "${MANIFEST_PATH}" "${KEEP_LOCAL_STAGE}/"
    log "(--dry-run) 已导出本地备份产物到: ${KEEP_LOCAL_STAGE}/${BACKUP_ID}.*"
  else
    log "(--dry-run) 本地快照与打包校验已完成，跳过 COS 上传与清理。"
  fi
  exit 0
fi

# 3. 上传至 COS（先数据归档，再校验文件，最后 manifest 保证远端原子可见）
log "开始上传备份至 COS (${COS_PREFIX}/${BACKUP_ID}.*) ..."
"${LOW_PRIO[@]}" python3 "$COS_TOOL" upload "${ARCHIVE_PATH}" "${COS_PREFIX}/${ARCHIVE_NAME}" \
  --part-size-mb "${PART_SIZE_MB}" --workers "${UPLOAD_WORKERS}" >/dev/null
python3 "$COS_TOOL" upload "${SHA_PATH}" "${COS_PREFIX}/${SHA_NAME}" >/dev/null
python3 "$COS_TOOL" upload "${MANIFEST_PATH}" "${COS_PREFIX}/${MANIFEST_NAME}" >/dev/null
T_UP="$(date +%s)"
log "COS 上传并长度校验完成 (耗时 $((T_UP - T_COMP))s)"

# 4. 清理超过 RETENTION_DAYS 天的旧备份（始终保留本次最新成功备份）
PRUNED_SUMMARY="$(python3 - "$COS_TOOL" "$COS_PREFIX" "$RETENTION_DAYS" "$BACKUP_ID" <<'PY'
import datetime
import json
import re
import subprocess
import sys

cos_tool, prefix, retention_days, current_id = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
raw = subprocess.check_output(["python3", cos_tool, "list", f"{prefix}/"], text=True)
objects = json.loads(raw)

pat = re.compile(r"^" + re.escape(prefix) + r"/(rustsql-full-(\d{8})-(\d{6}))\.(tar\.zst|sha256|manifest\.json)$")
groups: dict[str, list[str]] = {}
stems_ts: dict[str, datetime.datetime] = {}

for obj in objects:
    k = obj["key"]
    m = pat.match(k)
    if not m:
        continue
    stem, d_str, t_str = m.group(1), m.group(2), m.group(3)
    groups.setdefault(stem, []).append(k)
    if stem not in stems_ts:
        stems_ts[stem] = datetime.datetime.strptime(d_str + t_str, "%Y%m%d%H%M%S")

now = datetime.datetime.now()
cutoff = now - datetime.timedelta(days=retention_days)
sorted_stems = sorted(stems_ts.keys(), reverse=True)
deleted_stems = 0
deleted_objs = 0

for stem in sorted_stems:
    if stem == current_id:
        continue
    # 安全兜底：至少保留最新 1 份备份
    if len(sorted_stems) - deleted_stems <= 1:
        break
    if stems_ts[stem] < cutoff:
        for k in groups.get(stem, []):
            subprocess.check_call(["python3", cos_tool, "delete", k], stdout=subprocess.DEVNULL)
            deleted_objs += 1
        deleted_stems += 1

kept = len(sorted_stems) - deleted_stems
print(f"kept={kept} deleted_backups={deleted_stems} deleted_objects={deleted_objs}")
PY
)"

T_END="$(date +%s)"
log "备份流程全部完成: ${BACKUP_ID} | 总耗时 $((T_END - T_START))s | 保留清理结果: ${PRUNED_SUMMARY}"
