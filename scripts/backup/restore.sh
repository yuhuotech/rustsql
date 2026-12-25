#!/usr/bin/env bash
set -euo pipefail

# RustSQL COS 全量备份恢复脚本
# 特性：
#   1. 从 COS 列出或下载指定/最新备份包 (.tar.zst + .sha256 + .manifest.json)，亦支持 --local-dir 离线演练恢复；
#   2. 校验整包 SHA256、逐库 SHA256 与 SQLite PRAGMA quick_check（自动校验并还原 .security/security.db，兼容旧版无安全目录备份）；
#   3. 内置安全保护：默认禁止覆盖非空目录，且严格禁止覆盖正在被运行中 rustsql 进程占用的数据目录；
#   4. 恢复完成后目录即纯净的 <db>/main.db（及可选 .security/security.db）结构，指向该目录启动 rustsql 会自动重建列存与 CDC。

INSTALL_DIR="${RUSTSQL_INSTALL_DIR:-/opt/rustsql}"
COS_TOOL="${RUSTSQL_COS_TOOL:-${INSTALL_DIR}/cos_tool.py}"
COS_ENV="${RUSTSQL_COS_ENV:-/etc/rustsql/cos.env}"

LIST_ONLY=0
BACKUP_ID="latest"
LOCAL_DIR=""
TARGET_DIR=""
OWNER=""
FORCE=0
WORK_DIR=""

usage() {
  cat <<'EOF'
用法:
  rustsql-restore --list [--cos-env <path>]
  rustsql-restore --target-dir <目录> [选项]

选项:
  --list                   仅列出 COS 上可用的全量备份列表
  --backup <ID|latest>     指定要恢复的备份 ID（默认: latest，例如 rustsql-full-20261221-033000）
  --local-dir <dir>        从本地目录读取 .tar.zst/.sha256/.manifest.json（用于离线校验或本地恢复，无需 COS 凭据）
  --target-dir <dir>       恢复目标数据目录（例如 /data/rustsql/data 或 /tmp/test-restore/data）
  --owner <user:group>     恢复后递归设置属主（例如 rustsql:rustsql，需 root 权限）
  --force                  允许覆盖非空目标目录（仍禁止覆盖运行中 rustsql 正在使用的数据目录）
  --cos-env <path>         指定 COS 配置文件路径（默认: /etc/rustsql/cos.env）
  -h, --help               显示本帮助信息

示例:
  sudo rustsql-restore --list
  sudo rustsql-restore --target-dir /data/rustsql-verify/data
  sudo rustsql-restore --backup rustsql-full-20261221-033000 --target-dir /data/rustsql/data --owner rustsql:rustsql --force
EOF
}

log()  { printf '[%s] [INFO] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }
warn() { printf '[%s] [WARN] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }
err()  { printf '[%s] [ERROR] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }

cleanup() {
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --list) LIST_ONLY=1; shift ;;
    --backup) BACKUP_ID="${2:-}"; shift 2 ;;
    --local-dir) LOCAL_DIR="${2:-}"; shift 2 ;;
    --target-dir) TARGET_DIR="${2:-}"; shift 2 ;;
    --owner) OWNER="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --cos-env) COS_ENV="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) err "未知参数: $1"; usage; exit 2 ;;
  esac
done

if [[ -z "$LOCAL_DIR" ]]; then
  # 支持同目录自动定位 cos_tool.py（便于独立复制到任意恢复机）
  if [[ ! -f "$COS_TOOL" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [[ -f "${SCRIPT_DIR}/cos_tool.py" ]]; then
      COS_TOOL="${SCRIPT_DIR}/cos_tool.py"
    else
      err "未找到 cos_tool.py（已检查 $COS_TOOL 与 ${SCRIPT_DIR}/cos_tool.py）"
      exit 1
    fi
  fi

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

if [[ "$LIST_ONLY" -eq 1 ]]; then
  if [[ -n "$LOCAL_DIR" ]]; then
    err "--list 仅适用于 COS 远端列表，请去掉 --local-dir"
    exit 2
  fi
  python3 - "$COS_TOOL" "$COS_PREFIX" <<'PY'
import json, re, subprocess, sys
cos_tool, prefix = sys.argv[1], sys.argv[2]
raw = subprocess.check_output(["python3", cos_tool, "list", f"{prefix}/"], text=True)
objs = json.loads(raw)
pat = re.compile(r"^" + re.escape(prefix) + r"/(rustsql-full-\d{8}-\d{6})\.(tar\.zst|sha256|manifest\.json)$")
groups = {}
for o in objs:
    m = pat.match(o["key"])
    if not m:
        continue
    stem, ext = m.group(1), m.group(2)
    g = groups.setdefault(stem, {"ext": set(), "size": 0, "last_modified": ""})
    g["ext"].add(ext)
    if ext == "tar.zst":
        g["size"] = o["size"]
        g["last_modified"] = o["last_modified"]

stems = sorted(groups.keys(), reverse=True)
if not stems:
    print("COS 上暂无可用 RustSQL 全量备份。")
    sys.exit(0)

print(f"{'BACKUP_ID':<30} {'SIZE(MB)':>10} {'STATUS':<12} {'UPLOADED_UTC'}")
print("-" * 78)
for s in stems:
    g = groups[s]
    ok = {"tar.zst", "sha256", "manifest.json"}.issubset(g["ext"])
    status = "COMPLETE" if ok else "INCOMPLETE"
    print(f"{s:<30} {g['size']/1048576:10.1f} {status:<12} {g['last_modified']}")
PY
  exit 0
fi

if [[ -z "$TARGET_DIR" ]]; then
  err "必须指定 --target-dir <目标数据目录>（或使用 --list 查看可用备份）"
  usage
  exit 2
fi

if ! command -v zstd >/dev/null 2>&1; then
  err "缺少 zstd 工具，请先安装: sudo apt-get install -y zstd"
  exit 1
fi

# 规范化目标路径（跨 Linux/macOS 兼容）
TARGET_PARENT="$(dirname "$TARGET_DIR")"
mkdir -p "$TARGET_PARENT"
TARGET_ABS="$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$TARGET_DIR")"
TARGET_PARENT_ABS="$(dirname "$TARGET_ABS")"

# 安全保护 1：检查目标目录是否被运行中的 rustsql 进程占用（Linux /proc 句柄与配置检查）
if [[ -d /proc ]]; then
  python3 - "$TARGET_ABS" <<'PY'
import os, re, sys

target = os.path.realpath(sys.argv[1]).rstrip("/")
target_prefix = target + "/"

for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    pid = entry
    try:
        comm = open(f"/proc/{pid}/comm", encoding="utf-8", errors="ignore").read().strip()
    except OSError:
        continue
    if comm != "rustsql":
        continue

    # 1) 检查进程打开的任意文件句柄是否位于目标目录内
    fd_dir = f"/proc/{pid}/fd"
    try:
        for fd in os.listdir(fd_dir):
            try:
                link = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if link == target or link.startswith(target_prefix):
                sys.stderr.write(
                    f"检测到运行中的 rustsql 进程 (PID={pid}) 正在使用目录 {target}！请先停止服务再执行覆盖恢复。\n"
                )
                sys.exit(1)
    except OSError:
        pass

    # 2) 检查命令行参数 --data-dir 或 --config 指向的 data_dir
    try:
        argv = open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", errors="ignore").split("\0")
    except OSError:
        argv = []
    for idx, arg in enumerate(argv):
        if arg == "--data-dir" and idx + 1 < len(argv):
            if os.path.realpath(argv[idx + 1]).rstrip("/") == target:
                sys.stderr.write(
                    f"检测到运行中的 rustsql 进程 (PID={pid}) 配置了数据目录 {target}！请先停止服务再执行覆盖恢复。\n"
                )
                sys.exit(1)
        elif arg == "--config" and idx + 1 < len(argv):
            cfg_path = argv[idx + 1]
            try:
                txt = open(cfg_path, encoding="utf-8", errors="ignore").read()
                m = re.search(r'^\s*data_dir\s*=\s*"([^"]+)"', txt, re.M)
                if m and os.path.realpath(m.group(1)).rstrip("/") == target:
                    sys.stderr.write(
                        f"检测到运行中的 rustsql 进程 (PID={pid}) 的配置文件指向目录 {target}！请先停止服务再执行覆盖恢复。\n"
                    )
                    sys.exit(1)
            except OSError:
                pass
PY
fi

# 安全保护 2：默认拒绝覆盖非空目标目录
if [[ -d "$TARGET_ABS" ]] && [[ -n "$(ls -A "$TARGET_ABS" 2>/dev/null || true)" ]]; then
  if [[ "$FORCE" -ne 1 ]]; then
    err "目标目录非空: ${TARGET_ABS}。如确认覆盖请先停止相关服务并追加 --force 参数。"
    exit 1
  fi
fi

# 解析 latest -> 最新完整备份 ID
if [[ "$BACKUP_ID" == "latest" ]]; then
  if [[ -n "$LOCAL_DIR" ]]; then
    BACKUP_ID="$(python3 - "$LOCAL_DIR" <<'PY'
import os, re, sys
pat = re.compile(r"^(rustsql-full-\d{8}-\d{6})\.(tar\.zst|sha256|manifest\.json)$")
groups = {}
for name in os.listdir(sys.argv[1]):
    m = pat.match(name)
    if m:
        groups.setdefault(m.group(1), set()).add(m.group(2))
complete = sorted((s for s, exts in groups.items() if {"tar.zst", "sha256", "manifest.json"}.issubset(exts)), reverse=True)
if not complete:
    sys.stderr.write("ERROR: 本地目录中未找到完整可用的备份\n")
    sys.exit(1)
print(complete[0])
PY
)"
  else
    BACKUP_ID="$(python3 - "$COS_TOOL" "$COS_PREFIX" <<'PY'
import json, re, subprocess, sys
cos_tool, prefix = sys.argv[1], sys.argv[2]
raw = subprocess.check_output(["python3", cos_tool, "list", f"{prefix}/"], text=True)
objs = json.loads(raw)
pat = re.compile(r"^" + re.escape(prefix) + r"/(rustsql-full-\d{8}-\d{6})\.(tar\.zst|sha256|manifest\.json)$")
groups = {}
for o in objs:
    m = pat.match(o["key"])
    if m:
        groups.setdefault(m.group(1), set()).add(m.group(2))
complete = sorted((s for s, exts in groups.items() if {"tar.zst", "sha256", "manifest.json"}.issubset(exts)), reverse=True)
if not complete:
    sys.stderr.write("ERROR: COS 上未找到完整可用的备份\n")
    sys.exit(1)
print(complete[0])
PY
)"
  fi
fi

ARCHIVE_NAME="${BACKUP_ID}.tar.zst"
SHA_NAME="${BACKUP_ID}.sha256"
MANIFEST_NAME="${BACKUP_ID}.manifest.json"

WORK_DIR="${TARGET_PARENT_ABS}/.rustsql-restore-work.${BACKUP_ID}.$$"
STAGE_DATA="${WORK_DIR}/data"
mkdir -p "${STAGE_DATA}"

T_START="$(date +%s)"
log "开始恢复备份: ${BACKUP_ID} -> ${TARGET_ABS}"

# 1. 获取 manifest / sha256 / 归档包
if [[ -n "$LOCAL_DIR" ]]; then
  log "从本地目录加载备份产物: ${LOCAL_DIR} ..."
  cp "${LOCAL_DIR}/${MANIFEST_NAME}" "${WORK_DIR}/${MANIFEST_NAME}"
  cp "${LOCAL_DIR}/${SHA_NAME}" "${WORK_DIR}/${SHA_NAME}"
  cp "${LOCAL_DIR}/${ARCHIVE_NAME}" "${WORK_DIR}/${ARCHIVE_NAME}"
else
  log "从 COS 下载元数据与归档包..."
  python3 "$COS_TOOL" download "${COS_PREFIX}/${MANIFEST_NAME}" "${WORK_DIR}/${MANIFEST_NAME}" >/dev/null
  python3 "$COS_TOOL" download "${COS_PREFIX}/${SHA_NAME}" "${WORK_DIR}/${SHA_NAME}" >/dev/null
  python3 "$COS_TOOL" download "${COS_PREFIX}/${ARCHIVE_NAME}" "${WORK_DIR}/${ARCHIVE_NAME}" >/dev/null
fi

# 2. 校验整包 SHA256
log "校验归档包 SHA256..."
if command -v sha256sum >/dev/null 2>&1; then
  (cd "${WORK_DIR}" && sha256sum -c "${SHA_NAME}")
else
  (cd "${WORK_DIR}" && shasum -a 256 -c "${SHA_NAME}")
fi

# 3. 解压到隔离暂存目录
log "解压备份包到暂存目录..."
zstd -d -c "${WORK_DIR}/${ARCHIVE_NAME}" | tar -xf - -C "${STAGE_DATA}"

# 4. 逐库（及可选 .security/security.db）校验 SHA256 与 SQLite PRAGMA quick_check
log "逐库执行 SHA256 与 SQLite quick_check 完整性校验..."
RUSTSQL_BIN=""
if [[ -x "${INSTALL_DIR}/bin/rustsql" ]]; then
  RUSTSQL_BIN="${INSTALL_DIR}/bin/rustsql"
elif [[ -x "${INSTALL_DIR}/rustsql" ]]; then
  RUSTSQL_BIN="${INSTALL_DIR}/rustsql"
elif command -v rustsql >/dev/null 2>&1; then
  RUSTSQL_BIN="$(command -v rustsql)"
fi
python3 - "${WORK_DIR}/${MANIFEST_NAME}" "${STAGE_DATA}" "${RUSTSQL_BIN}" <<'PY'
import hashlib, json, os, sqlite3, subprocess, sys

manifest_path, data_dir, rustsql_bin = sys.argv[1], sys.argv[2], sys.argv[3]
m = json.load(open(manifest_path, encoding="utf-8"))
dbs = m.get("databases", [])
if not dbs:
    raise RuntimeError("manifest 中数据库列表为空")


def run_quick_check(db_file: str, label: str) -> None:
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
            raise RuntimeError(f"{label} rustsql check-db 校验失败: {err_out}")

    conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
    try:
        try:
            res = conn.execute("PRAGMA quick_check;").fetchall()
            if res != [("ok",)]:
                raise RuntimeError(f"{label} quick_check 失败: {res[:5]}")
        except sqlite3.OperationalError:
            tbl_rows = conn.execute("PRAGMA table_list;").fetchall()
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
                res = conn.execute(f'PRAGMA quick_check("{esc}");').fetchall()
                if res != [("ok",)]:
                    raise RuntimeError(f"{label} 表 {name} quick_check 失败: {res[:5]}")
    finally:
        conn.close()


def verify_sqlite(db_file: str, label: str, expected_sz: int, expected_sha: str) -> None:
    if not os.path.isfile(db_file):
        raise RuntimeError(f"缺少恢复文件: {db_file}")
    actual_sz = os.path.getsize(db_file)
    if actual_sz != expected_sz:
        raise RuntimeError(f"{label} 大小不一致: actual={actual_sz}, expected={expected_sz}")
    h = hashlib.sha256()
    with open(db_file, "rb") as f:
        while True:
            b = f.read(4 * 1024 * 1024)
            if not b:
                break
            h.update(b)
    if h.hexdigest() != expected_sha:
        raise RuntimeError(f"{label} SHA256 校验失败")
    run_quick_check(db_file, label)


for item in dbs:
    name = item["name"]
    verify_sqlite(
        os.path.join(data_dir, name, "main.db"),
        f"库 {name}",
        int(item["size_bytes"]),
        item["sha256"],
    )

sec = m.get("security_db")
if sec:
    verify_sqlite(
        os.path.join(data_dir, sec.get("path", ".security/security.db")),
        "安全目录 .security/security.db",
        int(sec["size_bytes"]),
        sec["sha256"],
    )

print(
    f"VERIFIED_ALL_DBS count={len(dbs)} security_db={bool(sec)} total_mb={round(m['total_sqlite_bytes']/1048576, 1)}"
)
PY

# 5. 设置标准目录权限与属主（安全目录严格保持 0700 / 0600）
chmod 750 "${STAGE_DATA}"
find "${STAGE_DATA}" -mindepth 1 -maxdepth 1 -type d ! -name '.security' -exec chmod 750 {} +
find "${STAGE_DATA}" -mindepth 2 -maxdepth 2 -type f -name 'main.db' -exec chmod 640 {} +
if [[ -d "${STAGE_DATA}/.security" ]]; then
  chmod 700 "${STAGE_DATA}/.security"
  if [[ -f "${STAGE_DATA}/.security/security.db" ]]; then
    chmod 600 "${STAGE_DATA}/.security/security.db"
  fi
fi
if [[ -n "$OWNER" ]]; then
  chown -R "$OWNER" "${STAGE_DATA}"
fi

# 6. 原子切换至目标目录
PREV_BACKUP=""
if [[ -e "$TARGET_ABS" ]]; then
  PREV_BACKUP="${TARGET_ABS}.pre-restore.$(date '+%Y%m%d-%H%M%S').$$"
  mv "$TARGET_ABS" "$PREV_BACKUP"
fi

if mv "${STAGE_DATA}" "$TARGET_ABS"; then
  if [[ -n "$PREV_BACKUP" && -d "$PREV_BACKUP" ]]; then
    rm -rf "$PREV_BACKUP"
  fi
else
  err "目录切换失败，正在回退原目标目录..."
  if [[ -n "$PREV_BACKUP" && -d "$PREV_BACKUP" ]]; then
    mv "$PREV_BACKUP" "$TARGET_ABS" || true
  fi
  exit 1
fi

T_END="$(date +%s)"
log "恢复完成！备份 ${BACKUP_ID} 已就绪于 ${TARGET_ABS}（总耗时 $((T_END - T_START))s）。"
log "提示：将 rustsql.toml 的 [server].data_dir 指向 ${TARGET_ABS} 启动服务即可自动重建列存与 CDC。"
