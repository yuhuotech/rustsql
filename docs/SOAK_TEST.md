# RustSQL 长期稳定性压测（Soak Test）部署与巡检手册

> 本文档用于记录 RustSQL 长期稳定性压测的服务器位置、部署结构、日志路径、一键巡检命令及异常判定标准。后续只需直接要求“检查 RustSQL 压测数据”，即可按本手册快速连接并诊断。

---

## 1. 部署总览

| 项目 | 信息 |
| :--- | :--- |
| **压测服务器** | `ssh ubuntu@172.17.32.251`（AMD RYZEN AI MAX+ 395, 32 核 x86_64, 61 GiB RAM, 915G NVMe） |
| **远程部署根目录** | `/data/rustsql-soak` |
| **压测构建版本** | Git commit `13071dd7e250eae25ef245000f4c988d4cc3a5fb` (`13071dd`, `cargo build --release`) |
| **本次压测启动时间** | `2026-12-11 09:33:54 +08:00` (`2026-12-11T01:33:54Z`) |
| **监听端口（仅本机回环）** | 原生协议 `127.0.0.1:16330` / MySQL 兼容协议 `127.0.0.1:13307`（均未对外暴露） |
| **凭证与配置路径** | `/data/rustsql-soak/config/rustsql.toml`、`/data/rustsql-soak/config/.soak_env`（权限 `600`，密码不入库） |
| **本地同步脚本目录** | [scripts/soak/](file:///data/www/rustsql/scripts/soak) |

### 远程目录结构

```text
/data/rustsql-soak/
├── src/                        # 同步的 rustsql 源码（含 clients/python 原生 SDK）
├── bin/
│   ├── rustsql                 # release 服务端单二进制 (119 MiB)
│   └── rustsql-cli             # release 原生 CLI (8.5 MiB)
├── config/
│   ├── rustsql.toml            # 压测服务端配置（权限 600）
│   └── .soak_env               # 压测连接凭证与端口环境变量（权限 600）
├── data/                       # RustSQL 数据目录（default, soak_main, soak_aux, .spill）
├── scripts/
│   ├── soak_ctl.sh             # 一键启停 / 状态 / 报告 / SQL 巡检入口
│   ├── soak_loadgen.py         # 长期混合压测负载生成器
│   ├── soak_monitor.py         # 定期全维度资源与内部指标采集器
│   └── soak_report.py          # 趋势分析与内存泄漏线性回归诊断脚本
├── logs/                       # 全部运行日志与时序指标（详见第 4 节）
├── run/                        # PID 文件 (rustsql.pid, loadgen.pid, monitor.pid)
└── DEPLOY_INFO.md              # 本文档的远程副本
```

---

## 2. 服务端资源配置（有界稳态设计）

为了把**真实内存泄漏**与**正常缓存/数据增长**清晰区分开，服务端和数据集都设置了明确上限：

- **SQLite**：`read_pool_size = 16`, `synchronous = "NORMAL"`, `mmap_size_mb = 256`, `cache_size_kb = 65536`, `group_commit_max_batch = 128`, `group_commit_max_wait_us = 2000`, `tx_timeout_ms = 15000`
- **Columnar 列存**：`enabled = true`, `flush_max_rows = 32768`, `flush_interval_ms = 2000`, `compression = "zstd"`, `compact_min_segments = 6`, `compact_delete_ratio = 0.15`, `cache_memory_mb = 512`
- **OLAP DataFusion**：`worker_threads = 6`（限制最多用 6 核，避免干扰宿主机其他服务）, `memory_limit_mb = 1024`, `min_rows_for_olap = 5000`
- **有界数据集**：
  - `soak_main.orders`：初始 300,000 行，滚动窗口上限 450,000 行（超出即分批删除最旧 15,000 行，持续制造删除位图与 Parquet Compaction）
  - `soak_main.customers`：50,000 行维度表，持续更新并参与 JOIN
  - `soak_main.user_tags`：100,000 行 `WITHOUT ROWID` 表，持续 upsert/delete/聚合
  - `soak_main.dirty_metrics`：20,000 行弱类型脏列测试表（`dirty_val` 混入文本，验证脏列安全回退与非脏列 OLAP 加速）
  - `soak_main.parity_ref`：30,000 行只读静态对照表，供监控每 5 分钟做 OLAP vs SQLite 精确逐行对账
  - `soak_aux.events`：~30,000~60,000 行，用于多库隔离、临时表 DDL 周期、`OPTIMIZE TABLE` 和在线 `backup()` 完整性校验

### 并发压测负载清单（`soak_loadgen.py`，共 17 个工作线程 + 1 上报线程）

1. `oltp_writer` × 4：单条 INSERT、批量 `executemany`（走服务端 `MSG_PREPARE/EXECUTE/CLOSE_STMT`）、UPDATE `orders`/`customers`、`WITHOUT ROWID` 增删改、以及滚动窗口 DELETE。
2. `tx_worker` × 2：`BEGIN IMMEDIATE` + `SAVEPOINT` + `ROLLBACK TO` / `RELEASE` + 随机 `COMMIT`/`ROLLBACK` + 定期故意触发主键冲突验证错误隔离。
3. `point_reader` × 4：主键点查、索引范围查、脏列回退 SQLite 查。
4. `olap_worker` × 3：并发执行 7 类 OLAP SQL（全局聚合、多维 GROUP BY TopN、`CASE WHEN` + `COUNT(DISTINCT)`、跨表 `orders JOIN customers`、`strftime`/`MAX(a,b)`/`json_extract` 自定义 UDF、`WITHOUT ROWID` 聚合、脏表非脏列聚合）。
5. `conn_churn` × 2：高频短连接建连/鉴权/`ping`/`use_database`/关闭；每 25 次模拟一次事务中途强制断开 TCP（排查 `SessionGuard`、事务回滚、`active_connections` 和 FD 泄漏）。
6. `mysql_worker` × 1：每 10 秒用本机 `mysql 8.4` 客户端直连 `:13307` 执行 `SHOW TABLES`、聚合查询与 `SHOW RUSTSQL STATUS`。
7. `ddl_ops_worker` × 1：每 5 分钟在 `soak_aux` 做一次临时表完整生命周期（`CREATE TABLE` → 6000 行插入 → OLAP 查询 → `ALTER TABLE ADD COLUMN` → 更新查询 → `DROP TABLE`）；每 15 分钟做一次 `OPTIMIZE TABLE` 和在线 `backup()` + `PRAGMA integrity_check`。

---

## 3. 一键巡检与常用运维命令

### 快速全面体检（首选）

```bash
# 查看全周期完整健康报告（含内存线性斜率、CPU、线程、FD/TCP、WAL/Parquet、吞吐延迟漂移、一致性与告警）
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh report'

# 仅看最近 24 小时（或最近 6 小时）的趋势
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh report --hours 24'

# 输出 JSON 供脚本或 AI 精确解析
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh report --json'
```

### 进程与实时状态检查

```bash
# 查看 3 个常驻进程 (rustsql / loadgen / monitor) 状态与日志体积
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh status'

# 直接对运行中的 RustSQL 执行运维 SQL（默认查 soak_main 的 SHOW RUSTSQL STATUS）
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh sql soak_main "SHOW RUSTSQL STATUS;"'
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh sql soak_main "SHOW RUSTSQL TABLES;"'
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh sql soak_aux "SHOW RUSTSQL TABLES;"'

# 查看告警与最近日志
ssh ubuntu@172.17.32.251 'cat /data/rustsql-soak/logs/alerts.log 2>/dev/null || echo "(no alerts)"'
ssh ubuntu@172.17.32.251 'tail -n 30 /data/rustsql-soak/logs/loadgen.log'
ssh ubuntu@172.17.32.251 'tail -n 50 /data/rustsql-soak/logs/rustsql-server.log'

# 查看最新一份进程深度快照（含 /proc/<pid>/smaps_rollup、线程 CPU 排行、FD 分类）
ssh ubuntu@172.17.32.251 'ls -t /data/rustsql-soak/logs/smaps_snapshots/ | head -n 1 | xargs -I{} cat /data/rustsql-soak/logs/smaps_snapshots/{}'
```

### 启停控制

```bash
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh start'
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh stop'
ssh ubuntu@172.17.32.251 '/data/rustsql-soak/scripts/soak_ctl.sh restart'
```

---

## 4. 采集日志文件清单与字段说明

所有日志位于远程 `/data/rustsql-soak/logs/`：

| 文件 | 采样周期 | 内容与排障用途 |
| :--- | :---: | :--- |
| `metrics_process.csv` | 每 30 秒 | `VmRSS`, `Pss`, `Pss_Anon`（核心堆泄漏指标，剔除 mmap 页缓存）, `Pss_File`, `VmSize`, `VmData`, `VmSwap`, `cpu_pct_total/user/sys`, `threads`, 上下文切换, `fd_count`, `fd_deleted`（未释放的已删文件句柄）, `tcp_established/time_wait/close_wait`, 磁盘 IO 速率, 宿主机 load/mem/cpu 及 loadgen 自身资源占用 |
| `metrics_rustsql.jsonl` | 每 60 秒 | `soak_main` / `soak_aux` 的 `SHOW RUSTSQL STATUS`、`SHOW RUSTSQL TABLES`（行数、Parquet 段数、delta 行、删除行、dirty 列、`committed_seq`/`flushed_seq` 滞后）、以及各库 `main.db` / `main.db-wal` / `columnar/` / `.spill/` 磁盘大小与文件数 |
| `loadgen_metrics.jsonl` | 每 60 秒 | 20 类细分负载的窗口 `ops`、`qps`、`errors`、`olap_hits`、`sqlite_hits`、`p50/p95/p99/max` 延迟与错误样本 |
| `metrics_consistency.jsonl` | 每 5 分钟 | 静态 `parity_ref` 表 3 条 SQL 的 `OLAP` vs `SQLite` 精确逐行一致性比对与加速比 + 动态 `orders` 表的 OLAP 路由探针 |
| `smaps_snapshots/snapshot_*.txt` | 每 30 分钟 | `/proc/<pid>/status`、`smaps_rollup`、`io`、`limits`、累计 CPU Top 35 线程清单（含线程名 `comm`）、FD 路径分组统计与 deleted FD 清单（保留最近 7 天 / 336 份） |
| `alerts.log` | 事件触发 | 自动异常告警：进程宕机/PID 变化、RSS > 4 GiB、FD > 1000、`fd_deleted` > 50、`CLOSE_WAIT` > 32、CPU 持续 > 1200%、WAL > 512 MiB、单表 Parquet 段数 > 100、`.spill` > 500 MiB、OLAP 对账失败或意外回退 |
| `rustsql-server.log` | 实时 | 服务端 `tracing` 日志（`RUST_LOG=info`，含慢查询 > 200ms、建删表、Compaction、MySQL 会话日志；超 200 MiB 自动 `copytruncate` gzip 轮转保留 10 份） |
| `loadgen.log` / `monitor.log` | 实时 | 压测器每分钟汇总日志 / 监控器运行日志（同样自动轮转） |

---

## 5. 如何判断内存泄漏、CPU 异常与存储隐患

1. **内存泄漏判断（核心看稳态期 `Pss_Anon`）**
   - 跳过前 15 分钟预热后，观察 `soak_report.py` 的 `Pss_Anon` 线性回归斜率（`Slope/h`, `Slope/d`, `R2`）：
     - **正常平台期**：`Pss_Anon` 围绕固定水位波动，`Slope/h` 接近 `0`（< 2 MiB/h）或 `R2 < 0.5`。
     - **需警惕 (`WATCH`)**：连续数小时以上 `Slope/h > 2 MiB/h` 且 `R2 >= 0.5`。
     - **高度疑似泄漏 (`SUSPECT_ISSUE`)**：连续多小时 `Slope/h > 10 MiB/h` 且 `R2 >= 0.65`，或持续突破配置上限（`columnar.cache_memory_mb=512` + `olap.memory_limit_mb=1024` + SQLite 缓存）无回落。
   - 区分真堆泄漏 vs SQLite mmap：对比 `Pss_Anon` 与 `Pss_File`；同时对比 `columnar_cache_bytes` 判断是列存缓存未淘汰、DataFusion/Arrow 未释放、还是 glibc malloc arena 碎片。
2. **CPU 异常判断**
   - 正常稳态基线：`rustsql` 约 `120%~180%`（1.2~1.8 核，主要消耗在 `rustsql-writer-` 和 `tokio-rt-worker`）。
   - 如果平均 CPU 持续攀升（例如在同样 QPS 下从 140% 涨到 400%+）或单线程占满 100% 且吞吐下降，查看最新 `smaps_snapshots` 的 `TOP THREADS BY CUMULATIVE CPU`，区分是 `rustsql-col-*`（Compaction 循环）、`rustsql-writer-*` 还是 `tokio-rt-worker` 异常。
3. **句柄 / 连接泄漏判断**
   - 正常稳态：`fd_count` ~125–140、`fd_deleted = 0`、`tcp_close_wait = 0`、`active_connections` ~14–16。
   - 任何单调上涨（尤其是 `fd_deleted > 0` 或 `CLOSE_WAIT > 0`）都直接指向文件句柄或连接清理缺陷。
4. **WAL / Parquet / Spill 膨胀判断**
   - 正常稳态：`soak_main` WAL < 50 MiB、单表 Parquet `segments` <= 10、`.spill` = 0 files、`committed_seq - flushed_seq` 滞后维持低位。
   - 若 `WAL` 持续上涨不收缩，说明只读长查询或事务阻塞了 SQLite WAL checkpoint；若 `segments` 持续上涨，说明后台 Compaction 未生效或报错。

---

## 6. 初始启动基线（2026-12-11 09:33–09:36）

- **进程**：`rustsql` PID `3887029` / `loadgen` PID `3887073` / `monitor` PID `3887127`
- **吞吐与正确性**：平均 **~602 QPS**（首 2 分钟 72,507 ops），**0 错误 (0.0%)**，**0 告警**，OLAP vs SQLite 精确对账 `1/1 passed`
- **CPU / 线程 / 句柄**：`rustsql` CPU `~138%`（宿主机 94.9% idle），线程 `65`，`FDs = 129`（`deleted_fds = 0`），`CLOSE_WAIT = 0`，`active_connections = 14`
- **数据与列存**：磁盘 `107 MiB`（`soak_main` db `77.8 MiB` + wal `19.8 MiB` + columnar `7.2 MiB` / 13 parquet），`columnar_cache_bytes = 73.0 MiB`
- **首轮需重点跟踪的早期观察点**：
  1. **匿名内存水位偏高**：在仅 107 MiB 磁盘数据与 73 MiB 列存缓存的情况下，重启后 2.5 分钟内 `Pss_Anon` 从 `498 MiB` 上升到 `1,683 MiB`（随后略有回落至 `~1,670 MiB`）。后续巡检首要关注 `Pss_Anon` 是在 `1.5–2.0 GiB` 附近稳定持平（可能为 SQLite 16×64 MiB 连接缓存 + glibc 多线程 arena 保留），还是继续单调攀升（真实堆泄漏）。
  2. **MySQL 8.4 CLI 握手探测警告**：`rustsql-server.log` 中 `mysql 8.4` 客户端每次建连会触发一条 `WARN rustsql_mysql::server::session: mysql query error: SQLite error (1): Wrong number of parameters passed to query. Got 0, needed 1`（业务查询本身正常成功），可后续排查兼容细节。
