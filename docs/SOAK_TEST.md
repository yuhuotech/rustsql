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

---

## 7. 生产级高熵反缓存 24 小时压测与 `v0.1.4` / `v0.1.5` 根因修复复盘（2026-12-12 ~ 12-13）

在 `8 vCPU / 15 GiB RAM` Linux 云主机（Ubuntu 24.04 x86_64，数据盘独立挂载，原生协议 `rustsql://` + MySQL 协议 `:3307`，`columnar.enabled = true`，`olap.memory_limit_mb = 4096`，`max_connections = 2000`）上完成了系统性基准压测，并针对“小数据/重复内容容易全命中缓存与索引”的盲区，开展了 **5+ GiB 高熵不可压缩大数据 + 39 并发高压长稳压测**，直接定位并连续发布了 `v0.1.4` 与 `v0.1.5` 两轮架构级修复。

### 7.1 OLTP / OLAP / HTAP 性能基准压测（20 万行订单表，原生协议）

使用多进程驱动（消除 Python 客户端 GIL 瓶颈）对含主键与 2 个二级索引的 200,000 行订单表实测（全部场景 **0 错误**）：

| 压测场景 | 并发 | QPS / TPS | 吞吐 (rows/s) | 平均延迟 | P50 | P95 | P99 | 平均批大小 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 主键点查 (`WHERE id = ?`) | 1 | 6,499.0 | 6,499 | 0.15 ms | 0.15 ms | 0.21 ms | 0.23 ms | — |
| 主键点查 | 16 | 28,712.5 | 28,713 | 0.56 ms | 0.51 ms | 0.98 ms | 1.30 ms | — |
| 主键点查 | 32 | **30,978.4** | 30,978 | 1.03 ms | 0.94 ms | 1.87 ms | 2.62 ms | — |
| 主键点查 | 64 | 30,743.2 | 30,743 | 2.08 ms | 1.97 ms | 3.62 ms | 4.84 ms | — |
| 二级索引范围读 (`LIMIT 20`) | 16 | 25,276.1 | 252,784 | 0.63 ms | 0.58 ms | 1.11 ms | 1.47 ms | — |
| 二级索引范围读 (`LIMIT 20`) | 32 | **27,453.3** | **274,358** | 1.16 ms | 1.06 ms | 2.14 ms | 3.07 ms | — |
| 自动提交写 (`INSERT`，组提交) | 1 | 417.7 | 418 | 2.39 ms | 2.36 ms | 2.48 ms | 2.54 ms | 1.0 |
| 自动提交写（组提交） | 16 | 5,891.1 | 5,891 | 2.72 ms | 2.67 ms | 2.94 ms | 3.11 ms | 16.0 |
| 自动提交写（组提交） | 32 | **10,822.4** | **10,822** | 2.96 ms | 2.89 ms | 3.45 ms | 3.72 ms | 32.0 |
| 显式批量事务 (100行/tx) | 1 / 8 / 16 | 81.5 ~ 83.6 TPS | 8,150 ~ 8,360 | 12.3 ~ 193.3 ms | — | — | — | 102.0 |
| 主键点更新 (`UPDATE`) | 16 | **5,203.4** | 5,203 | 3.07 ms | 2.85 ms | 3.15 ms | 3.56 ms | 16.0 |

- **20 万行 OLAP vs SQLite 分析聚合对比（15 轮均值，数值 100% 精确一致）**：
  - 多维分组聚合（`region, category`）：SQLite `101.20 ms` → OLAP `8.94 ms` / AUTO **`7.99 ms`**（`OLAP` 15/15），加速 **11.32x**
  - 条件过滤聚合（`WHERE + GROUP BY`）：SQLite `83.27 ms` → OLAP `4.39 ms` / AUTO **`4.33 ms`**（`OLAP` 15/15），加速 **18.97x**
  - 高基数 Top-20（20,000 用户分组）：SQLite `101.85 ms` → OLAP `5.06 ms` / AUTO **`4.91 ms`**（`OLAP` 15/15），加速 **20.13x**
- **HTAP 混合并发（32 点查 + 16 写 + 4 OLAP 同时运行 15s）**：全程 0 错误；读 **11,446.5 QPS**（P99 `6.98 ms`）、写 **2,789.3 TPS**（P99 `10.77 ms`）、OLAP **227.5 QPS**（P95 `22.39 ms`，3,413 次全命中 OLAP）。
- **120 秒强一致账务稳定性压测（42 并发）**：累计 **468,392 ops / 0 错误**，含 27,705 次短连接建连/认证/断开风暴（FD 81→122→81、线程 13→32→13 冷却后精确归零回落），11,341 次 `COMMIT` + 2,360 次 `ROLLBACK` + 2,832 次 `SAVEPOINT` 结束后账本行数（`14,173`）与金额总额（`35,618,577`）100% 精准吻合、回滚脏数据残留 `0`。
- **业务写入模式建议**：自动提交高频小写入走 Group Commit 可随并发线性扩展 25.9x（达 `10,822 TPS`）；显式 `BEGIN ... COMMIT` 持锁期间如逐条网络往返 `executemany` 会在单写锁上串行排队（封顶 `~8,200 rows/s`），批量导入建议使用单条多值 `INSERT INTO ... VALUES (...), (...)` 减少持锁网络往返。

### 7.2 高熵反缓存大数据集设计（5.2+ GiB / 160 万+ 行 / 39 并发）

为彻底打破缓存与索引命中，构造不可压缩的高熵随机负载持续满载压测（6 独立子进程共 39 并发线程，服务端 CPU 稳态压至 `650%~700%`）：

- **高熵变长数据**：`orders`（100 万~140 万行滚动窗口，每行含 256B~2.5KB 不可压缩随机 JSON + 随机 `BLOB`）、`doc_store`（12 万行 1KB~6KB 变长文档，持续在 256B↔6KB 间反转重写以触发 B-Tree 页分裂与 freelist 回收）、`customers`（20 万行）、`user_tags`（20 万行 `WITHOUT ROWID`）、`dirty_metrics`（5 万行脏列）、`parity_ref`（5 万行静态对账表）、`soak_aux.events`（10 万~14 万行跨库事件表），数据目录实占 **5.2~5.8 GiB**。
- **反缓存混合查询**：全域均匀随机冷点查 + Zipf 热点更新 + 非索引列 `LIKE` 穿透过滤 + 7 类动态随机条件 OLAP（随机价格/时间区间、多表 `JOIN`、高基数 Top-N、`COUNT(DISTINCT)`、`json_extract` + `strftime`）+ 显式事务/Savepoint/异常断连 + 每 15 分钟在线 `OPTIMIZE TABLE` + 每小时 5 分钟突发脉冲。

### 7.3 两轮发现的真实生产隐患与根因修复

#### 第一轮修复 — `v0.1.4`（commit `a8d97f0`）：根治 10.4 GiB 堆内存雪崩与 9.0 GiB Compaction 峰值

- **压测暴露现象（`v0.1.3`）**：配置 `olap.memory_limit_mb = 4096` 且 `col_cache` 仅 `484.7 MiB`，但在 4 并发宽表 OLAP 下 `Pss_Anon` 锯齿状飙至 **`10,373.9 MiB`（10.1 GiB）**；单线程执行百万行 `OPTIMIZE TABLE orders` 时 `VmRSS` 亦飙至 **`9.0 GiB`**。
- **定位根因**：
  1. `RustSqlColumnarExec` 虽建了有界通道，但 `SegmentEntry::read_projected()` 先将整段 Parquet 全部 `collect` 到 `Vec<RecordBatch>` 再返回，形成“假流式”绕过 DataFusion 内存池。
  2. 冷段缓存回填无单飞锁且无单段体积上限，多并发查询同时重复全列解码宽段（含未引用的大 `BLOB`/`JSON` 列）并做 `concat_batches` 二次拷贝。
  3. `compact()` 与 `rebuild_from_sqlite()` 将整表所有段全部读入 `Vec<RecordBatch>` 后 `concat_batches` 再切片写盘，且后台自动压缩未区分健康满载大段与小碎段。
- **根治措施**：
  1. **真流式惰性读取 + 无死锁扫描信号量**（`columnar/segment.rs`, `olap/provider.rs`, `olap/context.rs`）：以按需拉取迭代器 `ProjectedSegmentIter` 取代整段预加载，按段行宽动态计算批行数（窄表 `16,384` 行，宽表自动收敛至每批 `~4 MiB`）；全局 `scan_permits` 信号量仅包裹单次 batch 解码并立即释放，数学保证高并发多表 `JOIN` 零死锁。
  2. **非阻塞单飞缓存 + 单段硬上限**（`columnar/segment.rs`）：跨快照共享 `SegmentCacheSlot` 与原子单飞标志，避免并发重复解码；单段超过 `64 MiB` 未压缩 / `32 MiB` 文件 / `262,144` 行时直接走列裁剪真流式读取。
  3. **O(1) 内存流式 Compaction / Flush / Rebuild + 局部碎段合并**（`columnar/table/storage.rs`）：引入 `StreamingSegmentWriter`（32 MiB 自动刷写 RowGroup、达到 `128 MiB` 或 `262k` 行自动滚动切段），后台自动压缩只合并小碎段与高删除率段，不再反复重写已满载的健康大段。
  4. **Linux glibc 堆页回收**（`columnar/mod.rs`）：在 `linux-gnu` 上于 Compaction 与维护后调用 `malloc_trim(0)` 及时归还空闲页。

#### 第二轮修复 — `v0.1.5`（commit `5781357`）：消除 `OPTIMIZE TABLE` 30s 全库写阻塞与 152 线程 / Arena 碎片上涨

- **压测暴露现象（`v0.1.4` 运行 1 小时，631.8 万 ops 复检）**：
  1. 每 15 分钟执行一次的 `online_optimize`（耗时 `26.8~30.2 s`）导致全库所有表（包括不相关的 `customers`/`doc_store`/`user_tags`）的 OLTP 写入 `Max` 延迟全部卡在 **`23.2~30.5 s`**（险些撞破 30s 超时）。
  2. 深度快照显示线程数一路涨至 **`152`**（其中 `145` 个为 `tokio-rt-worker`），伴随 `VmData` 以 **`+1,268.7 MiB/h`（`R²=0.88`）** 线性上涨。
- **定位根因**：
  1. `Database::execute_admin` 将 `AdminCommand::OptimizeTable` 发往唯一 SQLite 写者线程 `rustsql-writer` 同步执行（尽管 `on_optimize_table` 完全未用到 SQLite 连接 `_conn`），导致全库写队列被重 Parquet 压缩卡死 30 秒。
  2. `#[tokio::main]` 默认 `max_blocking_threads = 512`，高频阻塞任务驱动线程池不断扩张，叠加 Linux glibc 默认最多创建 `8 × 核数 = 64` 个 64 MiB arena，造成大量堆碎片滞留。
- **根治措施**：
  1. **非阻塞 `OPTIMIZE TABLE`**（`manager.rs`, `writer/mod.rs`, `writer/loop_runner.rs`）：以微秒级写栅栏 `WriterCmd::FlushFence` 替代 `WriterCmd::Optimize`，确保先序写提交可见后立即释放写者线程，将重 Parquet 压缩交由 `spawn_blocking` 并发执行。
  2. **有界阻塞线程池 + Linux glibc Arena 调优**（`rustsql-server/src/main.rs`）：显式构造 Tokio Runtime 将 `max_blocking_threads` 封顶为 `5 × 核数`（clamp `24..64`，8 核封顶 `40`）；在 `linux-gnu` 启动线程前调用 `mallopt(M_ARENA_MAX=核数, M_MMAP_THRESHOLD=128KiB, M_TRIM_THRESHOLD=128KiB)`，使大临时 Arrow/Parquet 缓冲释放时直接归还内核。

### 7.4 `v0.1.3` → `v0.1.4` → `v0.1.5` 同负载实测对比

均在同一台 `8 vCPU / 15 GiB RAM` Linux 主机、同一套 5.2+ GiB 高熵反缓存 39 并发高压下采集（`v0.1.5` 为完整 **24 小时连续满载压测 + 120s 冷却期**，`2,859` 次采样、`1.11 亿` 次操作，含 **88 次**满载在线 `OPTIMIZE TABLE`）：

| 实测指标 | `v0.1.3`（初始基线） | `v0.1.4`（1h / 631.8 万 ops） | **`v0.1.5`（24h 满载 / 1.11 亿 ops）** | 累计改善 |
| :--- | ---: | ---: | ---: | :--- |
| **匿名堆内存 `Pss_Anon`（冷却 / 峰值）** | 峰值 10,373.9 MiB | 2.4~3.2 GiB / 峰 3,714.5 MiB | **峰 1,148.2 MiB / 冷却 472.6 MiB** | **峰值直降 88.9%（省 9.0 GiB）** |
| **堆内存回归走势（23h48m `Pss_Anon`）** | 剧烈锯齿冲顶 | 波动上升 | **斜率 `-0.81 MiB/h`（`-19.5 M/d`），`R² = 0.00`** | **24h 确证零堆泄漏** |
| **常驻内存 `VmRSS`（冷却 / 峰值）** | 峰值 10,407.4 MiB | 2.7~3.5 GiB / 峰 5,996.4 MiB | **峰 2,513.5 MiB / 冷却 1,649.0 MiB**（含 1.15 GiB mmap） | **峰值直降 75.8%，`VmSwap = 0`** |
| **堆数据段 `VmData` 与小时斜率** | 11,110.1 MiB | 4,146.5 MiB (`+1,268.7 M/h`, `R²=0.88`) | **1,234.3 MiB（峰 1,650.7 M，斜率 `-2.70 M/h`）** | **碎片完全收敛** |
| **宿主机空闲内存 `MemAvailable`** | 最低 4,385 MiB | 11,205 MiB | **冷却后 14,210.2 MiB（92%+ 空闲）** | **安全余量 +9.8 GiB** |
| **进程总线程数（满载峰值 → 冷却）** | 80（持续爬升） | 152（持续爬升） | **全程封顶 `55` → 空载回落 `15`** | **彻底封顶且可回收** |
| **百万行 `OPTIMIZE TABLE` 跨表写 Max 延迟** | 单线程 9.0 GiB RSS | 23,245 ~ 24,673 ms（全库卡死） | **`<= 3,231.7 ms`（88 次 28~34s 压缩无阻塞）** | **消除 24~30s 全库卡顿** |
| **`olap_json_strftime` P95（138 万行 JSON）** | 2,485.3 ms（100万行） | 1,485.5 ms | **前 6h `1,433.7 ms` → 后 6h `1,389.9 ms`** | **更快且 24h 零衰减** |
| **稳定性 / 告警 / FD 泄漏 / OLAP 一致性** | 持续 `high_rss` 告警 | 0 错误 / 0 告警 / 12/12 通过 | **0 崩溃 / 0 告警 / `deleted_fds=0` / 286/286 通过** | **24h 全面健康** |

### 7.5 `v0.1.5` 24 小时满载压测完整报告（2026-12-12 14:24 ~ 12-13 14:27）

- **运行总览**：连续满载运行 `24h 00m` + 停压冷却 `2m`（共 `1,440` 个吞吐窗口、`2,859` 次 30s 资源采样），单进程零重启（`pid_transitions = 1`、`down_samples = 0`），累计完成 **`111,264,766` 次操作**（24h 均速 **`1,287.7 QPS`**），其中写入 **`13,372,710` 次**、OLAP 列存查询 **`747,739` 次**（业务 746,595 + 对账探针 1,144）、短连接风暴 **`2,686,060` 次**、事务中强制断连 **`45,526` 次**。
- **服务端日志与告警审计（27 小时 `journalctl`）**：`alerts.log` **0 条告警**；排除常规慢查询日志外，**0 条 `ERROR`、`panic`、`OOM` 或 `SQLITE_BUSY` 锁冲突**。

#### 1) 24 小时内存、CPU、句柄与磁盘回收表现

| 指标 | 起始 | 24h 峰值 / 均值 | 停压冷却后 | 23h48m 稳态趋势 / 判定 |
| :--- | ---: | ---: | ---: | :--- |
| **`Pss_Anon`（真实堆内存）** | `1,041.1 MiB` | 峰 `1,148.2 MiB` / 谷 `314.5 MiB` | **`472.6 MiB`** | **`-0.81 MiB/h`（`R² = 0.00`）— 零堆泄漏** |
| **`VmData`（进程堆段）** | `1,401.8 MiB` | 峰 `1,650.7 MiB` | **`1,234.3 MiB`** | **`-2.70 MiB/h`（`R² = 0.19`）— 负斜率收敛** |
| **`Pss_File`（SQLite mmap 等）** | `430.2 MiB` | 峰 `1,193.3 MiB` | `1,150.8 MiB` | 按 `mmap_size_mb=1024` 上限平滑封顶 |
| **`VmRSS` / `VmSwap`** | `1,491.6 MiB` / `0` | 峰 `2,513.5 MiB` / `0` | `1,649.0 MiB` / **`0`** | 删库清理并重启后回落至 `23.7 MiB` |
| **进程 CPU（8 核）** | — | 均 **`662.7%`**（P95 `680.9%` / 峰 `700.6%`） | **`0.03%`** | 持续 83% 满载 24h，停压瞬时归零 |
| **线程数** | `15` | 恒定封顶 **`55`** | **`15`** | 阻塞池严格受控，无线程泄漏 |
| **文件句柄 FD / TCP** | `116` | FD 峰 `226` / `ESTABLISHED` 峰 `110` | FD **`116`** / `ESTAB=0` / `CLOSE_WAIT=0` | **`deleted_fds = 0`（峰 `0`）— 零句柄/连接泄漏** |
| **数据目录 / WAL / Spill** | `5,224.5 MiB` | WAL 峰 `64.1 MiB` / 单表最多 `30` 段 | **`4,993.8 MiB`** / `spill = 0 MiB` | 1,337 万次写入后体积不增反降；全部表 `delta=0`、`lag=0` |

#### 2) 24 小时核心负载吞吐与延迟漂移（前 6h `EarlyP95` vs 后 6h `RecP95`）

| 负载类别 | 24h 累计次数 | 错误数 | OLAP 命中 | 前 6h P95 | 后 6h P95 | 24h Max | 趋势判定 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `olap_global_agg`（百万行全局聚合） | 106,599 | 0 | 100% | 530.5 ms | **495.5 ms** | 1,428.1 ms | 持平略优 |
| `olap_high_card_topn`（高基数 Top-N） | 106,885 | 0 | 100% | 566.8 ms | **525.0 ms** | 1,401.7 ms | 持平略优 |
| `olap_rand_range_agg`（随机区间聚合） | 106,576 | 0 | 100% | 627.5 ms | **598.9 ms** | 1,456.0 ms | 持平略优 |
| `olap_distinct_date`（去重 + 日期过滤） | 106,590 | 0 | 100% | 700.5 ms | **638.2 ms** | 1,454.2 ms | 持平略优 |
| `olap_join_cust`（百万行 JOIN 维度表） | 106,874 | 0 | 100% | 1,011.8 ms | **1,010.7 ms** | 2,307.7 ms | 零衰减 |
| `olap_json_strftime`（JSON + 时间函数） | 106,781 | 0 | 100% | 1,433.7 ms | **1,389.9 ms** | 5,126.9 ms | 持平略优 |
| `olap_without_rowid`（`WITHOUT ROWID` 聚合） | 106,290 | 0 | 100% | 312.5 ms | **291.2 ms** | 758.3 ms | 持平略优 |
| `read_cold_order_pk` / `read_cold_doc_large` | 57,636,473 | 0 | — | 28.3 ~ 28.7 ms | **30.1 ~ 30.5 ms** | 2,708.2 ms | 极平稳 |
| `read_idx_cust_orders` / `read_aux_events` | 27,240,322 | 0 | — | 21.9 ~ 29.8 ms | **23.0 ~ 32.0 ms** | 2,403.8 ms | 极平稳 |
| `read_unindexed_like` / `read_dirty_col` | 19,911,897 | 0 | — | 66.2 ~ 68.8 ms | **71.3 ~ 74.5 ms** | 2,766.6 ms | 极平稳 |
| `oltp_cust_update` / `doc_var_rewrite` / `without_rowid` | 693,753 | 0 | — | 482.1 ~ 621.6 ms | **471.6 ~ 609.9 ms** | **3,231.7 ms** | 非阻塞 `OPTIMIZE` 生效 |
| `oltp_insert_entropy` / `order_update` / `tx_savepoint_mix` | 1,980,799 | 0 | — | 487.9 ~ 553.1 ms | **477.0 ~ 535.7 ms** | 14,288.6 ms | 零衰减 |
| `oltp_batch10_insert`（10 条批量写） | 297,577 | 0 | — | 2,818.0 ms | **2,838.8 ms** | 17,755.8 ms | 平稳 |
| `oltp_retention_delete`（4 万行滚动清理） | 138 | 0 | — | 3,195.8 ms | **2,386.4 ms** | 14,690.2 ms | 更平稳 |
| `online_optimize`（百万行在线列存整理） | 88 | 0 | — | 29.40 s | **28.06 s** | 34.49 s | 零阻塞跨表写 |
| `ddl_lifecycle` / `mysql_port_probe` | 17,525 | 0 | — | 22.4 ms (MySQL) | **22.4 ms (MySQL)** | 162.7 ms | 双协议零错误 |
| `conn_churn` / `conn_abrupt_drop` | 2,731,586 | 0 | — | 71.1 ms (churn) | **69.9 ms (churn)** | 631.3 ms | 零连接/句柄泄漏 |

#### 3) OLAP 一致性校验、空载探针与唯一超时说明

- **OLAP vs SQLite 逐行一致性**：24 小时共执行 **`286 / 286` 次全部一致（0 失败）**；停压空载后单条 138.8 万行 `orders` 全表多维聚合探针仅耗时 **`35.6 ms`**（`engine=OLAP`）。
- **唯一 1 次客户端超时（`1 / 111,264,766 = 0.0000009%`）**：发生于 `ddl_aux`（触发 `OPTIMIZE TABLE`），报错 `Socket read failed: timed out`，对应服务端唯一一条非人工触发的 `Broken pipe (os error 32)` `WARN`。根因是压测客户端给该任务设了 **30 秒**读超时，而 89 次全表列存重写中有 1 次在并发写高峰耗时略超 30s（实测峰值 `34.49s`），服务端本身未发生任何异常。**运维建议**：生产环境对百万行级大表执行同步 `OPTIMIZE TABLE` 时，客户端连接超时建议配置为 `>= 60s`（或安排在低峰期执行）。

