<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo.svg">
  <img alt="RustSQL — Remote SQLite &amp; Columnar OLAP" src="assets/logo.svg" width="380">
</picture>

<br/>

**单二进制、零外部依赖（零 Java）的远程 SQLite + 高性能列存分析数据库服务**

[![Release](https://img.shields.io/github/v/release/yuhuotech/rustsql?include_prereleases&style=flat-square)](https://github.com/yuhuotech/rustsql/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/yuhuotech/rustsql/release.yml?style=flat-square)](https://github.com/yuhuotech/rustsql/actions)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange?style=flat-square)](https://www.rust-lang.org/)

*本地开发直接用 SQLite，生产环境物理机单二进制部署 `rustsql` —— 业务 SQL 零改写，千万行多核列存向量化分析性能**超越 ClickHouse**，较原生 SQLite 提速高达 **244x**。*

</div>

---

## 为什么做 RustSQL？

SQLite 在本地开发与中小型项目中极其优雅，但一旦进入生产环境、需要多应用节点（如 K8s Pod / 多台虚拟机）远程共享访问并承担大表统计汇总时，会遇到三个经典瓶颈：

1. **只能本地文件访问**：无法像 MySQL 一样通过网络远程连接，难以支撑多副本应用部署。
2. **多连接写锁冲突**：并发写入容易触发 `SQLITE_BUSY`（`database is locked`）。
3. **大表统计汇总慢**：行存 B-Tree + 单核逐行解释执行，在百万至千万行明细表的 `GROUP BY` / 多表 `JOIN` 汇总上往往耗时数秒甚至数十秒。

**RustSQL 的解法**：在一个纯原生编译的单一二进制服务进程中，将 **真实 SQLite（WAL 事务引擎）** 与 **纯 Rust 列存向量化引擎（Apache Arrow + Parquet + Apache DataFusion）** 无缝融合：

- **写入与兼容**：静态内嵌真实 SQLite 负责 ACID 事务、组提交写入与 100% SQLite 方言兜底；
- **统计与汇总**：进程内零拷贝实时同步行变更到内存/NVMe 列存，跑满物理机多核与 SIMD 向量化加速，写入后**毫秒级强一致可见**；
- **连接与管理**：同时提供高性能原生 `rustsql://` 协议（零依赖 Go / Python / Node / Rust 客户端）与 **MySQL Wire Protocol v10** 兼容端口（直接使用 Navicat / DBeaver / DataGrip / `mysql 8.0` 管理）。

---

## 核心特性

- **100% SQLite 方言与事务语义兼容**
  - 内嵌真实 SQLite（WAL 模式）作为唯一真相源，支持显式事务、触发器、外键、`PRAGMA`、动态弱类型与 `WITHOUT ROWID` 表。
  - **动态弱类型安全保护**：按列粒度自动检测混杂类型污染（如 `INTEGER` 列写入文本），仅在查询涉及脏列时无感回退 SQLite 执行，保证结果绝不失真。
  - **高频 SQLite 语义自动对齐**：支持 `SUM(布尔表达式)`、`MAX(a, b)` / `MIN(a, b)` 多参数标量函数、`strftime`/`date`/`unixepoch`/`ifnull`/`iif`/`typeof`/`instr`/`json_extract`/`json_array_length`/`json_valid`/`total`/`group_concat`、默认大小写不敏感 `LIKE`、`LIMIT offset, count` 以及 SQLite 默认 `ORDER BY` `NULL` 排位。
- **极致统计汇总性能（单机多核 + SIMD，千万行分析超越 ClickHouse）**
  - 进程内通过 `preupdate_hook` + `commit_hook` 零拷贝同步变更到内存 Arrow Delta Buffer，**写完即查、强一致零延迟**；并原生支持服务端流式 `COPY FROM` / `LOAD DATA INFILE` 批量导入（千万行 CSV 仅 **`13.4s` / `76.1 万行/秒`**，直通列存 Parquet）。
  - 使用 64 位 `RoaringTreemap` 追踪删改行，支持 `WITHOUT ROWID` 表（主键 64 位 FNV-1a 哈希），后台自动刷盘为 `ZSTD(1)` + Page Index（8,192 行/页）压缩 Parquet 段，并支持基于二级索引自动推断排序键或显式 `OPTIMIZE TABLE tbl ORDER BY (c1, c2)` 的有界内存外部 K-way 排序聚类。
  - 列存引擎采用按列热缓存（Clock 二次机会驱逐）、`Utf8View` 内联短字符串、Morsel 段内行切片负载均衡、`memchr` SIMD ASCII `LIKE`、`LogicalPlan` 模板缓存、DataFusion 动态过滤下推与精确元数据统计裁剪；二级索引高选择性小 `LIMIT` 查询自动路由 SQLite 毫秒级返回，宽表大查询与长期高压下内存严格有界、不 OOM。
- **高并发远程写无锁冲突**
  - 单库专用 Writer 线程 + **Group Commit 组提交**，合并并发小写入，带 `SAVEPOINT` 单条错误隔离（单条约束报错不影响同批其他正常请求）。
- **单二进制、零外部中间件、零 Java**
  - 编译产物为唯一的可执行文件 `./rustsql`，无需部署 JVM、对象存储、消息队列或协调服务；列存目录可随时从主库追平或一键重建，断电不丢数。
- **双协议 + 多语言零依赖 SDK**
  - 原生二进制协议：`rustsql://user:pass@host1:6330,host2:6330/db`（固定 8 字节帧头、HMAC-SHA256 挑战认证、Zstd 可选压缩、原生多节点自动故障切换、无损传输 SQLite 5 大存储类型）。
  - MySQL 兼容端口（默认 `:3307`）：兼容 MySQL 8 认证、`COM_QUERY` 与二进制预处理语句、`SHOW`/`DESCRIBE` 翻译与**虚拟 `information_schema` 视图**（集群模式下同样支持 Follower 透明转发写入）。
  - 内置零三方依赖的 **7 语言** 原生客户端：**Node.js**（100% 平替 `better-sqlite3` & `node:sqlite` + 异步）、**Python**（100% 平替标准库 `sqlite3`）、**Go**（全量 `database/sql/driver`）、**Rust**（异步 SDK + 连接池 + RAII 事务/Savepoint）、**Java**（JDBC 4.3 + `DataSource`）、**PHP**（PDO & `SQLite3` 双模式平替）、**C / C++**（纯 C11 + C++17 RAII + `sqlite3` C API 双模式平替）。
- **单机 / 高可用集群双模一体（内置 OpenRaft 2+1）**
  - 默认 `cluster.enabled = false` 保持零开销单机模式；开启 `cluster.enabled = true` 即可组成多节点高可用集群，无需部署 etcd/ZooKeeper 等任何外部协调组件。
  - 原生支持 **2+1 低成本高可用拓扑**（2 台高配 `data` 节点 + 1 台独立低配 `voter` 仲裁节点）：`voter` 自动关闭列存/OLAP 以省资源并在意外当选主节点时自动让位给健康 `data` 节点；任意单机宕机秒级自动选主且不丢已提交数据。
  - 集群下各 `data` 节点本地实时维护独立列存并直接承载多核 DataFusion OLAP 查询，默认 `session` 级读己之写（RYW）一致性，**读分析性能不降反升**。

---

## 系统架构

```text
[ Go / Python / Node / Rust / Java / PHP / C++ 应用 ]   [ Navicat / DBeaver / DataGrip / mysql CLI ]
                   │                                              │
     rustsql://user:pass@host:6330/db                  MySQL Wire Protocol :3307
                   └──────────────────────┬───────────────────────┘
                                          ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│                       rustsql 单二进制原生服务进程 (物理机)                         │
│                                                                                 │
│  [1. 异步网络与鉴权层] (tokio + rustls)                                          │
│   - 长连接管理、TLS 加密、账号库级 RBAC 权限、慢查询日志、优雅停机                   │
│                                                                                 │
│  [2. 智能 SQL 路由与改写层] (sqlparser - SQLiteDialect)                          │
│   ├─ 写请求 / DDL / 显式事务 ────▶ [3. Writer 线程 + Group Commit 队列]           │
│   ├─ 点查 / 脏列 / 冷门方言 ─────▶ [4. SQLite WAL 只读连接池 (微秒级)]            │
│   └─ 统计汇总 / JOIN / 大扫描 ───▶ [5. DataFusion 多核向量化列存引擎]             │
│                                                                                 │
│  ┌──────────────────────────────┐        ┌───────────────────────────────────┐  │
│  │ SQLite 主写引擎 (静态内嵌 WAL)│ 进程内  │ 进程内列存引擎 (Arrow + Parquet)   │  │
│  │ - Group Commit + SAVEPOINT   │───────▶│ - 内存 Delta Buffer (强一致热区)   │  │
│  │ - preupdate / commit 钩子    │ 零拷贝  │ - 64 位 RoaringTreemap 删改位图   │  │
│  │ - 唯一真相源 (ACID 崩溃安全)  │ 实时同步│ - 热列存内存缓存 + 后台 Compactor  │  │
│  └──────────────┬───────────────┘        └─────────────────┬─────────────────┘  │
└─────────────────┼──────────────────────────────────────────┼────────────────────┘
                  ▼                                          ▼
        本地 NVMe 数据目录: /var/lib/rustsql/data/<db_name>/
        ├── main.db & main.db-wal        # SQLite 主库（唯一真相源）
        └── columnar/                    # 派生列存加速目录（Parquet + manifest）
```

详细架构、协议字节布局与设计取舍见 [docs/DESIGN.md](docs/DESIGN.md)，内置 2+1 OpenRaft 高可用集群架构与一致性设计见 [docs/CLUSTER_DESIGN.md](docs/CLUSTER_DESIGN.md)，原生多用户与行列级数据安全治理见 [docs/SECURITY_GOVERNANCE_DESIGN.md](docs/SECURITY_GOVERNANCE_DESIGN.md) 与定制 SQL 使用手册 [docs/SECURITY_GOVERNANCE_GUIDE.md](docs/SECURITY_GOVERNANCE_GUIDE.md)。

---

## 性能压测数据（脱敏）

测试环境：单台 Apple Silicon 物理机（Release 优化构建），所有测试均在**保留原生 SQLite 全部业务索引**的前提下进行对比，并对每条查询做**逐行精确结果一致性校验**。

### 1. 百万行合成订单表标准压测（可一键复现）

复现命令：`cargo run --release -p rustsql-engine --example bench_olap -- 1000000`

| 查询场景（100 万行订单明细） | 原生 SQLite | RustSQL OLAP | 加速比 |
| :--- | ---: | ---: | ---: |
| 全局 `COUNT / SUM / AVG` | 75.94 ms | **1.81 ms** | **42.0x** |
| 多维 `GROUP BY` + `ORDER BY LIMIT 10` | 891.88 ms | **11.48 ms** | **77.7x** |
| 多条件过滤 + `GROUP BY` | 261.82 ms | **10.18 ms** | **25.7x** |
| `strftime('%Y-%m', ts)` 按月趋势统计 | 761.72 ms | **135.56 ms** | **5.6x** |

### 2. 多业务真实大表脱敏验证（5 库 3.7 GB / 1,300 万+ 行，23 条真实分析 SQL）

- **全量结果一致性**：`23 / 23`（100% 逐行精确一致，全部直接命中 OLAP 加速，无报错、无回退）
- **冷启动全量建列存（3.7 GB / 1,300 万+ 行）**：`29.39 s`
- **热重启加载持久化列存**：`2.66 s`

| 脱敏业务场景 | 数据规模与特征 | 原生 SQLite | RustSQL OLAP | 加速比 |
| :--- | :--- | ---: | ---: | ---: |
| 订单 SKU Top20 业绩聚合 | 500 万行明细表，高基数 `GROUP BY` + `LIMIT 20` | 2,831.7 ms | **16.40 ms** | **172.7x** |
| 人员核心/非核心业绩条件聚合 | 500 万行明细表，多 `SUM(CASE WHEN)` | 2,313.3 ms | **28.37 ms** | **81.5x** |
| 月度品类订单去重与汇总 | 500 万行明细表，`COUNT(DISTINCT)` + 多列 `SUM` | 2,935.2 ms | **39.99 ms** | **73.4x** |
| 客户宽表按部门分组统计 | 20.8 万行宽表，条件过滤 + `GROUP BY` | 255.8 ms | **6.43 ms** | **39.8x** |
| 用户标签交集与排除去重计数 | 347 万行 `WITHOUT ROWID` 表 + `NOT IN` 子查询 | 453.8 ms | **26.66 ms** | **17.0x** |
| 业务事件多维去重统计 | 68.9 万行事件表，`COUNT(DISTINCT)` | 394.3 ms | **31.53 ms** | **12.5x** |
| 外呼记录坐席月度综合统计 | 101 万行明细，多个 `SUM(布尔)` + 3×`COUNT(DISTINCT)` | 656.6 ms | **60.78 ms** | **10.8x** |
| 投放明细标量 `MAX(0, ...)` 统计 | 9.7 万行表，双参数标量 `MAX` + 默认 `NULL` 排序 | 42.9 ms | **4.76 ms** | **9.0x** |
| 双百万表关联聚合（外呼 JOIN 标签） | 101 万行 JOIN 133 万行，按客户聚合 | 350.1 ms | **42.89 ms** | **8.2x** |
| 月度客户特征分档聚合 | 61.4 万行宽表，嵌套 `CASE` + `GROUP BY 1, ym` | 572.0 ms | **74.69 ms** | **7.7x** |
| 3 表 `LEFT JOIN` 前后道指标看板 | 9.7 万 + 4.4 万 + 1.4 万行，多指标 `SUM/COALESCE` | 76.4 ms | **12.93 ms** | **5.9x** |
| 画像表关联特征宽表（含脏列保护） | 21.1 万行 LEFT JOIN 21.1 万行（自动隔离未引用脏列） | 38.0 ms | **6.67 ms** | **5.7x** |

### 3. Linux 云主机并发 OLTP / HTAP 与 24 小时 5+ GiB 高熵满载压测（`v0.1.5`）

测试环境：`8 vCPU / 15 GiB RAM` Linux 云主机（Ubuntu 24.04 x86_64，独立云盘 SSD，原生 `rustsql://` + MySQL `:3307` 双协议），验证远程高并发读写、读写分析混合以及 **24 小时连续高熵不可压缩大数据集** 满载运行下的内存、资源回收与稳定性表现：

| 并发基准场景（20 万行订单表，0 错误） | 并发 | 实测吞吐 | P50 延迟 | P99 延迟 | 备注 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| 主键点查 (`WHERE id = ?`) | 32 | **30,978 QPS** | 0.94 ms | 2.62 ms | 单连接 6,499 QPS / P99 0.23 ms |
| 二级索引范围读 (`LIMIT 20`) | 32 | **27,453 QPS** | 1.06 ms | 3.07 ms | 274,358 rows/s |
| 自动提交写入（Group Commit） | 32 | **10,822 TPS** | 2.89 ms | 3.72 ms | 较单连接（418 TPS）线性扩展 **25.9x** |
| 主键点更新 (`UPDATE`) | 16 | **5,203 TPS** | 2.85 ms | 3.56 ms | 组提交平均批大小 16 |
| OLAP 聚合对比 SQLite（3 类聚合） | 1 | **4.3 ~ 8.0 ms** | — | — | 较 SQLite（83~102 ms）加速 **11.3x ~ 20.1x**，结果 100% 一致 |
| HTAP 混合并发（32 读 + 16 写 + 4 OLAP） | 52 | **11,447 QPS 读 + 2,789 TPS 写 + 228 QPS OLAP** | — | 读 6.98 ms / 写 10.77 ms | 15s 并发零报错，OLAP 100% 命中列存 |

**24 小时高熵反缓存满载长稳压测（5.2+ GiB / 160 万+ 行不可压缩随机 JSON & BLOB / 39 并发 / 8 核 83% 持续满载）**：

针对宽表高熵数据容易暴露的真实内存与阻塞隐患，连续完成 `v0.1.4`（惰性流式 Parquet 扫描、非阻塞单飞缓存上限、流式分片 Compaction）与 `v0.1.5`（`OPTIMIZE TABLE` 移出单写者线程、有界阻塞线程池、Linux glibc arena 调优）两轮根因修复，并在 `v0.1.5` 上跑满 **24 小时（累计 1.11 亿次操作）** 完成闭环验收：

| 长稳关键指标（8 vCPU / 15 GiB RAM，CPU 均 662.7% 满载） | `v0.1.3`（优化前） | `v0.1.4`（1h / 631 万 ops） | **`v0.1.5`（24h 满载 / 1.11 亿 ops）** | 24h 实测改善 |
| :--- | ---: | ---: | ---: | :--- |
| 匿名堆内存 `Pss_Anon`（峰值 / 停压冷却） | 峰 10.1 GiB | 峰 3.63 GiB | **峰 1.12 GiB / 冷却 473 MiB** | **峰值直降 88.9%，`-0.81 MiB/h` (`R²=0.00`) 零泄漏** |
| 常驻内存 `VmRSS` / 堆段 `VmData` | 峰 10.2 GiB / 10.8 GiB | 峰 5.86 GiB / +1.27 GiB/h | **峰 2.45 GiB / `VmData` 1.21 GiB (`-2.70 M/h`)** | **宿主机余量 13.9 GiB（92%+ 空闲），`Swap=0`** |
| 进程总线程数 / FD 句柄回收 | 80 线程（爬升） | 152 线程（爬升） | **线程封顶 `55` → 空载 `15`；FD 峰 `226` → `116`** | **零线程/句柄/TCP 泄漏（`deleted_fds=0`）** |
| 在线 `OPTIMIZE TABLE` 期间跨表写 Max 延迟 | 单线程 9.0 GiB RSS | 23.2 ~ 24.7 s（全库卡顿） | **`<= 3.23 s`（24h 共 88 次全表重写无阻塞）** | **彻底消除 24~30s 写卡顿** |
| 稳定性 / 存储 / OLAP 一致性 | 触发高内存告警 | 0 错误 / 12/12 对账通过 | **0 崩溃 / 0 告警 / 0 服务端错误 / 286/286 通过** | **1,337 万次写入零磁盘膨胀（5.10 → 4.88 GiB）** |

- **24 小时零性能衰减**：7 类复杂 OLAP 共执行 **74.66 万次**（100% 命中列存、0 错误），后 6 小时 P95 全部持平或优于前 6 小时；停压空载后 138.8 万行全表聚合探针仅 **`35.6 ms`**；**1.048 亿次**随机冷读 P95 全程稳定在 `22 ~ 32 ms`。
- **抗极端连接与写入风暴**：24 小时承受 **268.6 万次**短连接建断 + **4.55 万次**事务中强制断网 + **1,337 万次**持续写入后，CPU 瞬时回落至 `0.03%`，`ESTABLISHED=0`、`CLOSE_WAIT=0`、`WAL` 峰值仅 `64.1 MiB`、`spill=0`，全部表 `delta=0 / lag=0`。
- **全周期日志与边界说明**：27 小时服务端日志 `0 ERROR / 0 panic / 0 OOM / 0 SQLITE_BUSY`；1.11 亿次操作中唯一 1 次报错（`0.0000009%`）为压测客户端对百万行 `OPTIMIZE TABLE` 配置了 30s 读超时（实测峰值 34.5s），建议生产侧对该运维命令设置 `>= 60s` 超时。

完整压测方案、24 小时全分项数据明细及两轮根因排查复盘见 [docs/SOAK_TEST.md](docs/SOAK_TEST.md)（第 7 节）。

### 4. 千万行六大数据库横向全维度压测

测试环境：单台 `16C/32T` AMD Ryzen AI MAX+ 395 物理机 / `61 GiB RAM` / 独立 `1.8 TB NVMe SSD`（Ubuntu 26.04）。使用统一 **1,000 万行订单 + 20 万客户 + 2 万商品**（共 1,022 万行，CSV `1.1 GiB`），统一限制 **8 线程 / ~8 GiB 内存上限 / 对齐异步落盘**，6 款引擎严格串行隔离执行（每轮前强制 `drop_caches` 冷却 10s），12 条分析 SQL（Q1–Q12）在全部 6 款引擎上 **100% 校验和精确一致**：

| 引擎（版本 / 架构） | 导入 + 建索引 (s) | 落盘体积 (MB) | 冷 / 热 OLAP Q1–Q12 合计 (ms) | 纯 OLTP 点查 / 单行写峰值 | HTAP 混合并发（读 / 写 / OLAP） | 内存稳态 / 峰值 | 长稳表现 |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | :--- |
| **RustSQL** *(C/S)* | **13.4** + 55.7 | 1,839 | **775 / 297.8** | `21,739 QPS` / `3,015 TPS` | **`9,348 QPS` / `1,308 TPS` / `40.12 QPS`** | **3.5 / 4.8 GiB** *(RSS)* | **极稳、0 错**（读 P99 `2.3ms`） |
| **ClickHouse `27.1`** *(C/S)* | 7.0 + 5.4 | **801** | **511 / 348.1** | `751 QPS` / `2.6 TPS` (UPD) | `493 QPS` / `37 批(702万行)` / **`62.45 QPS`** | 2.2 / 11.1 GiB *(cgroup)* | 0 错，批插 `155.7k/s`，不适合点查/行更新 |
| **DuckDB `2.0.1`** *(嵌入)* | **4.0 + 3.7** | 1,259 | **311 / 248.6** | `24,742 QPS` / `510 TPS` | `727 QPS` / `371 TPS` / **`64.65 QPS`** | 2.3 / 5.9 GiB *(RSS)* | 0 错，纯分析最快，不适合并发点写 |
| **PostgreSQL `18.7`** *(C/S)* | 11.6 + 10.5 | 4,310 | 8,000 / 7,222.0 | `22,555 QPS` / `36,681 TPS` | **`14,174 QPS` / `7,218 TPS`** / `4.01 QPS` | 7.0 / 10.3 GiB *(cgroup)* | 0 错，OLAP 后段缓降 `-31%` |
| **MySQL `8.4.13`** *(C/S)* | 24.1 + 28.5 | 4,785* | 76,840 / 71,898.4 | `18,018 QPS` / **`52,798 TPS`** | `10,867 QPS` / `5,754 TPS` / `0.39 QPS` | 6.1 / 8.1 GiB *(cgroup)* | 0 错，OLAP 尾延迟飙至 `46s` |
| **SQLite `3.46.1`** *(嵌入)* | 11.4 + 43.2 | 1,401 | 71,901 / 72,675.9 | **`51,181 QPS`** / **`101,565 TPS`** | `4,426 QPS` / `6,761 TPS` / `0.08 QPS` | 5.9 / 6.4 GiB *(RSS)* | **WAL 饿死膨胀至 `205 GB`**，点查跌 `83%` 并报错 |

> `*` MySQL 落盘含 `2 GiB` 预分配 Redo Log；`SQLite` 与 `DuckDB` 为进程内嵌入式（零 TCP 开销），其余 4 款为 C/S TCP 架构；RustSQL 混压阶段为 `300s`（首末 1/4 零衰减、RSS 稳态 `3.4–3.6 GiB`），其余 5 款为 `1,800s` 混压。

**核心横向对比发现**：
- **千万行热分析正式超越 ClickHouse**：RustSQL 12 条分析查询总耗时仅 **`297.8 ms`**（12/12 与 PostgreSQL 校验和完全一致），**领先 ClickHouse（`348.1 ms`）`16.9%`**（在 Q1/Q2/Q7/Q9/Q10/Q11/Q12 共 **7 项反超 ClickHouse**，其中模糊匹配 `Q11` 快 `2.40x`、全表聚合 `Q1` 快 `2.33x`、Top-100 `Q12` 快 `1.45x`），同时逼近嵌入式引擎 DuckDB（`248.6 ms`），比 **PostgreSQL 快 `24.3x`**、比 **MySQL 快 `241.4x`**、比 **原生 SQLite 快 `244.0x`**。
- **兼得极速导入与强一致 HTAP**：服务端原生 `COPY FROM` 导入 1,022 万行仅 **`13.4s`（`76.1 万行/秒`）**，领先 MySQL（`24.1s`）并逼近 PostgreSQL（`11.6s`），双引擎落盘总计仅 **`1,839 MB`**（不到 PostgreSQL 的一半）；同时纯 OLTP 点查与范围读（`21.7k / 11.9k QPS`）全面超越 MySQL 且领先 ClickHouse `29x / 10x`，混压下 `9,348 QPS 读 + 1,308 TPS 写 + 40.12 QPS 随机 OLAP` 并行零错误。
- **彻底规避 SQLite 千万行 HTAP 的 WAL 雪崩**：同负载下原生 SQLite 因长耗时 OLAP 钉住 WAL 读快照，WAL 膨胀至 **`205 GB`** 并拖垮点查；RustSQL 将分析卸载至不可变 Parquet 列存，期末盘占仅 `2.13 GB`、读 P99 稳守 `2.3 ms`、并发分析吞吐是原生 SQLite 的 **500 倍**。
- **客观物理边界**：受 SQLite 单写通道架构约束，纯并发单行写上限（`~3k TPS`）低于多线程行锁的 PostgreSQL / MySQL（`30k–53k TPS`），适合读多写少、报表分析密集与轻量 HTAP 业务场景。

完整五阶段明细、Q1–Q12 逐条对比与架构复盘见 [docs/BENCHMARK_6ENGINES.md](docs/BENCHMARK_6ENGINES.md)。

---

## 快速开始

### 方式一：下载预编译单二进制

前往 [GitHub Releases](https://github.com/yuhuotech/rustsql/releases) 下载对应平台压缩包（Linux x86_64 / Linux ARM64 / macOS ARM64 / macOS x86_64 / Windows x86_64），解压即可运行，无任何外部运行时依赖。

### 方式二：从源码构建

前置条件：Rust `1.95+`（Edition 2024）。

```bash
git clone https://github.com/yuhuotech/rustsql.git
cd rustsql
cargo build --release --bin rustsql --bin rustsql-cli
```

### 启动服务

```bash
# 1. 复制配置模板
cp config/rustsql.example.toml rustsql.toml

# 2. 生成安全密码哈希（同时兼容原生 HMAC-SHA256 与 MySQL 认证，不存明文）
./target/release/rustsql hash-password 'your-strong-password'
# 将输出的 `rustsql:...` 填入 rustsql.toml 的 [[users]].password_hash

# 3. 启动单二进制服务端
./target/release/rustsql -c rustsql.toml
```

### 命令行与管理工具连接

```bash
# 使用内置原生 CLI（自动显示执行引擎 [OLAP]/[SQLITE] 与耗时）
./target/release/rustsql-cli rustsql://root:root@127.0.0.1:6330/default

# 使用 MySQL 8 客户端直连管理（Navicat / DBeaver / DataGrip 配置相同端口即可）
mysql -h 127.0.0.1 -P 3307 -u root -proot -D default
```

### 内置运维指令与 Hint

双协议（原生 `rustsql://` 与 MySQL 端口）均支持：

```sql
SHOW RUSTSQL STATUS;                    -- 查看连接数、OLAP/SQLite 路由比例、写队列与列存缓存占用
SHOW RUSTSQL TABLES;                    -- 查看各表行数、Parquet 段数、增量行数、删除数、脏列清单
SHOW RUSTSQL CLUSTER;                   -- 查看当前运行模式（standalone/cluster）、节点角色、Leader 与复制延迟
OPTIMIZE TABLE orders;                  -- 后台非阻塞触发列存刷盘与按自动推断排序键的外部 K-way 聚类 Compaction
OPTIMIZE TABLE orders ORDER BY (dt, region_id); -- 显式指定并持久化列存排序键，优化日期/维度范围剪枝
COPY orders FROM '/data/orders.csv' WITH (FORMAT csv, HEADER true); -- 服务端高速流式导入（仅 admin 单机模式，亦兼容 LOAD DATA INFILE）
/*+ ENGINE(OLAP) */   SELECT ...;       -- 强制指定走 DataFusion 列存引擎（便于压测与排障）
/*+ ENGINE(SQLITE) */ SELECT ...;       -- 强制指定走 SQLite 只读池
/*+ CONSISTENCY(STRONG) */ SELECT ...;  -- 集群模式下按语句覆盖读一致性（LOCAL / SESSION / STRONG）
```

---

## 高可用集群部署（单机 / 2+1 双模一体）

同一个 `rustsql` 二进制同时支持**单机部署**（默认 `cluster.enabled = false`，零 Raft 开销）和**高可用集群部署**（`cluster.enabled = true`，内置 OpenRaft 共识 + 确定性时间/随机 VFS 状态机复制 + HMAC-SHA256 内部 RPC 鉴权），无需引入任何外部中间件。

### 推荐 2+1 拓扑（两台业务物理机 + 一台轻量仲裁机）

| 节点 | 角色 (`cluster.role`) | 建议硬件 | 职责与行为 |
| :--- | :--- | :--- | :--- |
| Node 1 | `"data"` | 高配物理机 A（多核 + NVMe） | 完整 SQLite + 实时列存 + DataFusion OLAP；对外开放 `:6330` / `:3307` |
| Node 2 | `"data"` | 高配物理机 B（多核 + NVMe） | 完整 SQLite + 实时列存 + DataFusion OLAP；对外开放 `:6330` / `:3307` |
| Node 3 | `"voter"` | 独立低配机器 / 小规格云主机（1C1G 起） | 仅保存 SQLite + Raft 日志参与选主仲裁；自动关闭列存/OLAP、可不监听业务端口，并在健康 `data` 节点追平时自动让位 Leader |

> 任意一台机器（哪怕是主 Data 节点或 Voter 节点）宕机，剩余 2 节点仍满足多数派（2/3），秒级自动选主并持续提供读写与 OLAP 查询服务。

### 集群快速启动

仓库 `config/` 目录已提供开箱即用的 2+1 模板：

```bash
# 物理机 A (10.0.0.1) — Data 节点 1
cp config/cluster-node1.example.toml rustsql.toml && ./target/release/rustsql -c rustsql.toml

# 物理机 B (10.0.0.2) — Data 节点 2
cp config/cluster-node2.example.toml rustsql.toml && ./target/release/rustsql -c rustsql.toml

# 独立轻量机器 C (10.0.0.3) — Voter 仲裁节点 3
cp config/cluster-voter.example.toml rustsql.toml && ./target/release/rustsql -c rustsql.toml
```

所有节点配置相同的 `cluster.auth_secret` 与 `[[cluster.peers]]` 列表即可自动完成首次初始化与选主。日常扩缩容与主从切换可直接通过 SQL 完成（仅 `admin` 账号）：

```sql
SHOW RUSTSQL CLUSTER;
ALTER CLUSTER ADD NODE 4 '10.0.0.4:6331' DATA;   -- 动态扩容新节点（自动走 zstd+SHA-256 快照追平）
ALTER CLUSTER REMOVE NODE 4;                     -- 安全下线节点
ALTER CLUSTER TRANSFER LEADER TO 2;              -- 计划维护前平滑切主
```

### 业务接入与读性能表现

- **原生多节点自动切流**：全部 7 语言原生 SDK 均支持逗号分隔多节点 DSN，遇到宕机/超时节点自动故障切换至健康节点，鉴权失败（密码/权限/库不存在）则立即报错不盲目重试：
  ```text
  rustsql://root:your-pass@10.0.0.1:6330,10.0.0.2:6330/default?timeout_ms=5000
  ```
- **MySQL 协议同样完整可用**：通过任意一个 `data` 节点的 `:3307`（或在其前挂 VIP / HAProxy / Keepalived）连接 Navicat / DBeaver / `mysql` CLI，落到 Follower 的写操作与显式事务会自动透明转发至 Leader 经 Raft 提交。
- **查询性能不降反升**：每个 `data` 节点本地均持有完整 SQLite 与实时同步的 Arrow/Parquet 列存，OLAP 统计汇总直接在本地多核执行，可把报表读分摊到多台机器；默认 `read_consistency = "session"` 保证同一连接写后立即可见（Read-Your-Writes），需要跨连接绝对强一致时可在单条查询前加 `/*+ CONSISTENCY(STRONG) */`。

完整集群设计与容灾矩阵详见 [docs/CLUSTER_DESIGN.md](docs/CLUSTER_DESIGN.md)。

---

## 多语言原生客户端与兼容度总览（零三方依赖）

连接串统一格式：`rustsql://[user[:password]@]host1[:port][,host2[:port],...]/database[?timeout_ms=5000&engine=auto|olap|sqlite&tls=off|require|insecure]`（单机填 1 个地址，集群填多个 `data` 节点地址自动故障切换）。

### 生态兼容度总览表

| 语言 / 协议 | 对标标准 / 现有生态 | 本地 + 远程双模式（仅改连接串） | 事务 & 嵌套 Savepoint | 预处理 / 命名参数 / 类型元数据 | 在线快照与备份 (`DumpDb`) | TLS 加密 | 兼容度评价 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Node.js / TS** (`clients/node`) | `better-sqlite3` + `node:sqlite` (`DatabaseSync`) + 异步 `RustSqlClient` | ✅ 本地路径走 `node:sqlite`，`rustsql://` 走远程 | ✅ `db.transaction()`（`.deferred`/`.immediate`/`.exclusive` + 嵌套 Savepoint） | ✅ `prepare`/`bind`/`pluck`/`raw`/`expand`/`iterate`/`columns`/`safeIntegers`/`createTagStore` | ✅ `serialize()` / `backup()` | ✅ `node:tls` | **SQL 与常规 API 100% 兼容**（本地模式 100%，远程仅不支持进程内 JS 回调扩展，详见下表） |
| **Python** (`clients/python`) | 标准库 `sqlite3`（PEP 249 DB-API 2.0） | ✅ 本地路径走标准库 `sqlite3`，`rustsql://` 走远程 | ✅ `with conn:`、隐式事务、`in_transaction`、`isolation_level`、`autocommit` | ✅ `Cursor` 迭代、`Row` 大小写无关取值、`executemany`/`executescript`/`text_factory` | ✅ `serialize()` / `backup()` / `iterdump()` | ✅ `ssl` | **SQL 与常规 API 100% 兼容**（异常类直接复用 `sqlite3.*`，本地模式 100%，远程仅不支持进程内 Python 回调扩展） |
| **Go** (`clients/go`) | 标准库 `database/sql` + 全部 `database/sql/driver` 可选接口 | ⚪ 通过 `sql.Open("rustsql", dsn)` 一行切换驱动（兼容 `sqlx`/`GORM`/`ent`） | ✅ `Begin` / `BeginTx`（含 `ReadOnly` & 隔离级别）+ 连接池 `ResetSession` 自动清理 | ✅ `PrepareContext`、`sql.Named`、全数值与 `driver.Valuer`、`ColumnTypes()` (`DatabaseTypeName`/`ScanType`/`Nullable`) | ✅ `conn.Raw()` → `Serialize()` / `Backup()` | ✅ `crypto/tls` + `WithTLSConfig` | **标准 `database/sql/driver` 100% 兼容**（含编译期 24 项接口断言与结构化 `*rustsql.Error`） |
| **Rust** (`crates/rustsql-client`) | 异步原生 SDK（贴合 `rusqlite` / `sqlx` 习惯） | ⚪ 专注零 C 依赖纯 Rust 远程客户端与连接池 | ✅ RAII `Transaction` & 嵌套 `Savepoint`（未提交 Drop 自动确定性 `ROLLBACK`） | ✅ `params![]`、`Row` + `FromSqlValue`、`query_row`/`query_optional`/`query_map`/`query_scalar`/`execute_batch` | ✅ `serialize()` / `backup()` | ✅ `tokio-rustls` (`connect_with_ca_pem` / 自定义 `ClientConfig`) | **全功能原生异步客户端 100% 完备**（含 Zstd 帧压缩与连接池健康复位） |
| **Java** (`clients/java`) | 标准 JDBC 4.3 (`java.sql.*` / `javax.sql.DataSource`，兼容 Spring / MyBatis / Hibernate / HikariCP) | ⚪ `DriverManager` SPI 自动发现，`jdbc:sqlite:...` 改 `jdbc:rustsql://...` 即可切换 | ✅ `setAutoCommit(false)`、`commit`/`rollback`、命名与匿名 `Savepoint` | ✅ `PreparedStatement` + `executeBatch` + `getGeneratedKeys()` + `ResultSetMetaData` + 实时 `DatabaseMetaData` | ✅ `conn.unwrap()` → `serialize()` / `backup()` | ✅ `javax.net.ssl` (`ca_pem` / 自定义 `SSLContext`) | **标准 JDBC 4.3 核心生态 100% 兼容**（纯 JDK 11+，零第三方 JAR 依赖） |
| **PHP** (`clients/php`) | 标准 `PDO` / `PDOStatement` + 原生 `SQLite3` 扩展（纯 PHP 8.0+，无需编译 C 扩展） | ✅ 本地路径走内置 `\PDO` / `\SQLite3`，`rustsql://` 自动走远程 | ✅ `beginTransaction`/`commit`/`rollBack`/`inTransaction` + `PDOException` 互通 | ✅ `bindValue`/`bindParam`/`bindColumn`、全 `FETCH_*` 模式（含 `KEY_PAIR`/`CLASS`/`GROUP`/`FUNC`）与 `foreach` 迭代 | ✅ `serialize()` / `backup()` | ✅ `stream_socket_client` (`tls://` + `ca_pem`) | **SQL 与常规 PDO / SQLite3 API 100% 兼容**（本地模式 100%，远程仅不支持进程内 PHP 回调 UDF） |
| **C / C++** (`clients/c`) | 纯 C11 SDK + 现代 C++17 RAII 头文件 + `sqlite3` C API 双模式平替 | ✅ `rustsql_sqlite3.h` 支持本地走 `libsqlite3`、`rustsql://` 走远程（可 `#define RUSTSQL_DROPIN_SQLITE3`） | ✅ `rustsql_begin`/`commit`/`rollback`/`savepoint`；C++ `Transaction` / `Savepoint` RAII 析构自动回滚 | ✅ 位置/命名参数绑定、`rustsql_step`/`column_*`；C++ `Row::get<T>(col)` 强类型提取 | ✅ `rustsql_serialize()` / `rustsql_backup()` | ✅ 可选 OpenSSL TLS（明文版内置 SHA-256/HMAC，零外部依赖） | **C11 / C++17 与 `sqlite3_*` 核心 API 100% 兼容**（`-Wall -Wextra -Werror` 零警告通过） |
| **MySQL 8 协议** (`:3307`) | MySQL Wire Protocol v10（Navicat / DBeaver / DataGrip / `mysql 8.0`） | — | ✅ `BEGIN` / `COMMIT` / `ROLLBACK` | ✅ 文本协议 + 二进制预处理语句、`SHOW`/`DESCRIBE`、虚拟 `information_schema` | — | ✅ 服务端统一 TLS | **管理工具与只读 BI 兼容**（内核仍执行 SQLite 方言） |

<details>
<summary><b>展开查看各语言详细 API 覆盖清单与远程边界说明</b></summary>

- **Node.js (`better-sqlite3` & `node:sqlite`)**：
  - **本地 + 远程全支持**：`new Database()` / `Database()`（可省略 `new`）、`DatabaseSync`、`open`/`isOpen`/`isTransaction`/`inTransaction`/`memory`/`readonly`/`name`/`location()`、`exec()`、`prepare()`、`pragma()`、`transaction()`（`.deferred`/`.immediate`/`.exclusive` + 嵌套 Savepoint）、`createTagStore()`、`serialize()`、`backup()`、`defaultSafeIntegers()`、`enableDefensive()`、`enableLoadExtension(false)`、`unsafeMode()`、`close()`、`Symbol.dispose`、`Database.SqliteError`、`constants`；`Statement` 的 `run()`/`get()`/`all()`/`iterate()`/`bind()`/`pluck()`/`raw()`/`expand()`/`safeIntegers()`/`setReadBigInts()`/`setReturnArrays()`/`setAllowBareNamedParameters()`/`setAllowUnknownNamedParameters()`/`columns()`/`sourceSQL`/`expandedSQL`/`reader`/`readonly`/`busy`/`database`。
  - **仅本地 SQLite 进程内支持（远程模式显式抛 `SqliteError`，避免静默失效）**：`function()`、`aggregate()`、`table()`、`loadExtension()`、`createSession()`、`applyChangeset()`、`setAuthorizer()`（远程请使用 `rustsql.toml` RBAC 权限控制）。
- **Python (`sqlite3` / DB-API 2.0)**：
  - **本地 + 远程全支持**：模块级 `connect()`、`Connection`、`Cursor`、`Row`、`apilevel`/`threadsafety`/`paramstyle`/`sqlite_version`/`complete_statement`/`register_adapter`/`register_converter`、全部 `SQLITE_*` 常量、100% 复用标准库 `sqlite3.Error`/`IntegrityError`/`OperationalError` 等完整异常体系；`Connection` 的 `cursor()`、`execute()`、`executemany()`、`executescript()`、`commit()`、`rollback()`、`close()`、`with conn:`、`row_factory`/`text_factory`/`in_transaction`/`total_changes`/`isolation_level`/`autocommit`、`serialize()`、`backup()`（支持本地文件与 `sqlite3.Connection` 目标）、`iterdump()`、`set_trace_callback()`、`getlimit()`；`Cursor` 的 `execute()`、`executemany()`、`executescript()`、`fetchone()`、`fetchmany()`、`fetchall()`、`__iter__`/`__next__`、`arraysize`/`connection`/`description`/`rowcount`/`lastrowid`/`row_factory`/`setinputsizes()`/`setoutputsize()`。
  - **仅本地 SQLite 进程内支持（远程模式显式抛 `NotSupportedError`）**：`create_function()`、`create_aggregate()`、`create_window_function()`、`create_collation()`、`set_authorizer()`、`set_progress_handler()`、`enable_load_extension(True)`、`load_extension()`、`blobopen()`、`deserialize()`、`setlimit()`/`setconfig()`。
- **Go (`database/sql/driver`)**：
  - 完整实现并经编译期断言校验全部 24 项驱动接口：`Driver`、`DriverContext`、`Connector`（`OpenConnector` + `sql.OpenDB`）、`Conn`、`Pinger`、`ConnBeginTx`、`ConnPrepareContext`、`Execer`/`ExecerContext`、`Queryer`/`QueryerContext`、`SessionResetter`、`Validator`、`NamedValueChecker`（支持全部有符号/无符号整型、`float32/64`、`bool`、`string`、`[]byte`、`time.Time`、`driver.Valuer`、`sql.Named`）、`Stmt`/`StmtExecContext`/`StmtQueryContext`、`Tx`、`Result`、`Rows`、`RowsColumnTypeDatabaseTypeName`、`RowsColumnTypeScanType`、`RowsColumnTypeNullable`；另通过 `conn.Raw()` 暴露 `Serialize()`、`Backup()`、`UseDatabase()`、`SessionID()`、`LastEngine()`、`LastElapsedUs()`。
- **Rust (`crates/rustsql-client`)**：
  - `Client::connect` / `connect_with_ca_pem` / `connect_with_tls_config`、`ClientPool::new` / `new_with_ca_pem` / `new_with_tls_config`、`query` / `query_with_hint` / `execute` / `execute_batch`、`query_rows` / `query_row` / `query_optional` / `query_map` / `query_scalar`、`Row::get` / `Row::get_by_name`、`FromSqlValue`、`params![]`、`prepare` / `execute_prepared` / `close_prepared`、RAII `begin` / `begin_immediate` / `begin_exclusive` / `Transaction::savepoint`、`serialize` / `backup`、`use_database` / `ping` / `last_engine` / `last_elapsed_us`。
- **Java (`clients/java` — JDBC 4.3)**：
  - `RustSqlDriver`（通过 `META-INF/services/java.sql.Driver` SPI 自动注册，支持 `jdbc:rustsql://` 与 `rustsql://`）、`RustSqlDataSource`（`javax.sql.DataSource`，支持 `setCaPemPath` / 自定义 `SSLContext`）、`RustSqlConnection`（`createStatement`、`prepareStatement`、`setAutoCommit`、`commit`、`rollback`、`setSavepoint`/`rollback(Savepoint)`/`releaseSavepoint`、`isValid`、`setCatalog`/`getCatalog`、`unwrap` 扩展 `serialize()`/`backup(Path)`/`getLastEngine()`）、`RustSqlStatement` / `RustSqlPreparedStatement`（`executeQuery`/`executeUpdate`/`executeBatch`/`getGeneratedKeys()`/`getParameterMetaData()` 及全部 `set*` 绑定）、`RustSqlResultSet`（滚动游标、按列号/大小写无关列名取值、`LocalDate`/`LocalDateTime`/`Instant`/`BigDecimal` 转换）、`RustSqlResultSetMetaData` 与基于实时 `sqlite_master` / `PRAGMA` 的 `RustSqlDatabaseMetaData`（`getTables`/`getColumns`/`getPrimaryKeys`/`getTypeInfo`）；约束冲突自动映射为标准 `SQLIntegrityConstraintViolationException`（SQLState `23000`）。
- **PHP (`clients/php` — 纯 PHP 8.0+ PDO & SQLite3 双模式)**：
  - **PDO 模式 (`RustSql\PDO` / `PDOStatement`)**：本地路径/`sqlite:` 自动走内置 `\PDO`，`rustsql://` 走原生二进制客户端；完整覆盖 `prepare`/`query`/`exec`/`beginTransaction`/`commit`/`rollBack`/`inTransaction`/`lastInsertId`/`quote`/`errorCode`/`errorInfo`/`getAttribute`/`setAttribute`、`bindValue`/`bindParam`/`bindColumn`/`execute`/`fetch`/`fetchAll`/`fetchColumn`/`fetchObject`/`setFetchMode`（`ASSOC`/`NUM`/`BOTH`/`OBJ`/`COLUMN`/`KEY_PAIR`/`CLASS`/`GROUP`/`UNIQUE`/`FUNC`/`BOUND`）/`getColumnMeta`/`foreach` 迭代，异常继承自 `\PDOException`；并扩展 `ping()`/`useDatabase()`/`serialize()`/`backup()`/`lastEngine()`。
  - **SQLite3 模式 (`RustSql\SQLite3` / `SQLite3Stmt` / `SQLite3Result`)**：完整覆盖 `open`/`close`/`exec`/`query`/`querySingle`/`prepare`/`changes`/`lastInsertRowID`/`lastErrorCode`/`lastErrorMsg`/`backup`/`serialize`/`fetchArray`/`numColumns`/`columnName`/`columnType`。仅本地进程内回调（`sqliteCreateFunction`/`createFunction`/`createAggregate`/`createCollation`/`loadExtension`）在本地模式委托原生引擎、远程模式显式抛出 `RustSql\Exception`。
- **C / C++ (`clients/c` — C11 + C++17 RAII + `sqlite3` 双模式平替)**：
  - **C11 核心库 (`rustsql.h` / `rustsql.c`)**：内置纯 C SHA-256 & HMAC-SHA256，明文零三方依赖、可选 OpenSSL TLS（支持 CA PEM 校验与 IP/主机名 SAN 验证）；完整支持连接/心跳/切库、预处理与位置/命名参数绑定、`rustsql_step` & `rustsql_column_*`、事务与 Savepoint、`rustsql_serialize` / `rustsql_backup`。
  - **C `sqlite3` 双模式平替 (`rustsql_sqlite3.h` / `rustsql_sqlite3.c`)**：本地路径/`:memory:` 走 `libsqlite3`，`rustsql://` 走远程 RustSQL；定义 `#define RUSTSQL_DROPIN_SQLITE3` 可直接接管存量 C 代码中的 `sqlite3_open`/`sqlite3_exec`/`sqlite3_prepare_v2`/`sqlite3_bind_*`/`sqlite3_step`/`sqlite3_column_*`/`sqlite3_finalize`/`sqlite3_close`。
  - **C++17 RAII 封装 (`rustsql.hpp`)**：单头文件 `rustsql::Connection`、`Statement`（流式 `.bind()` 支持 `std::optional`、`std::string_view`、`std::vector<uint8_t>`）、`Row::get<T>(name)`、RAII `Transaction` & `Savepoint`（未显式提交析构自动回滚）及在线 `serialize()` / `backup()`。

</details>

### Rust (`crates/rustsql-client`)

```rust
use rustsql_client::{Client, params};

let mut client = Client::connect("rustsql://root:root@172.16.1.1:6330/default").await?;
// 生产 TLS：Client::connect_with_ca_pem("rustsql://root:root@172.16.1.1:6330/default?tls=require", "ca.crt").await?

// 1. rusqlite / sqlx 风格查询与类型提取
let rows: Vec<(String, i64, f64)> = client.query_map(
    "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = ? GROUP BY region",
    params![2026i64],
    |row| Ok((row.get_by_name("region")?, row.get(1)?, row.get(2)?)),
).await?;

// 2. RAII 事务与嵌套 Savepoint（未显式 commit 在 Drop 时自动安全 ROLLBACK）
let mut tx = client.begin_immediate().await?;
tx.execute("INSERT INTO logs (msg) VALUES (?)", params!["hello"]).await?;
tx.commit().await?;

// 3. 在线备份远程 SQLite 快照到本地
client.backup("./snapshot.db").await?;
```

### Go (`clients/go` — 全量标准 `database/sql/driver`)

```go
import (
    "context"
    "database/sql"
    rustsql "github.com/yuhuotech/rustsql/clients/go"
)

// 原使用 sql.Open("sqlite3", "./local.db") 的业务代码只需改驱动名与 DSN，其余一行不改
db, err := sql.Open("rustsql", "rustsql://root:root@172.16.1.1:6330/default")
rows, err := db.QueryContext(ctx,
    "SELECT region, COUNT(*), SUM(amount) FROM orders WHERE year = :y GROUP BY region",
    sql.Named("y", 2026),
)

// 需要在线备份时，通过标准库 conn.Raw 获取底层 *rustsql.Conn
conn, _ := db.Conn(ctx)
_ = conn.Raw(func(dc any) error {
    return dc.(*rustsql.Conn).Backup(ctx, "./snapshot.db")
})
```

### Python (`clients/python` — 100% 平替标准库 `sqlite3`)

```python
import os
import rustsql as sqlite3  # 仅改这一行 import 与连接串，其余标准库 sqlite3 代码零改动

# 本地开发传 "./local.db"（自动走内置 sqlite3），生产改环境变量为 "rustsql://..."
conn = sqlite3.connect(os.getenv("DB_URL", "./local.db"))
conn.row_factory = sqlite3.Row

with conn:
    conn.executemany("INSERT INTO orders (region, amount, year) VALUES (?, ?, ?)", [("APAC", 99.5, 2026)])

cur = conn.execute(
    "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = :y GROUP BY region",
    {"y": 2026},
)
for row in cur:
    print(row["region"], row["cnt"], row["total"])

# 本地与远程均支持在线快照与热备
conn.backup("./snapshot.db")
conn.close()
```

### Node.js / TypeScript (`clients/node` — 纯标准库，同步零改动平替 + 异步双模式)

**方式 A：同步平替模式（兼容 `better-sqlite3` 与 `node:sqlite` `DatabaseSync`，业务代码一行不改）**

```js
import Database from "./clients/node/index.mjs";
// 也可按 node:sqlite 习惯导入：import { DatabaseSync } from "./clients/node/index.mjs";

// 本地开发传本地路径（自动走内置 node:sqlite），生产只改连接串为 rustsql://...
const db = new Database(process.env.DB_URL || "./local.sqlite");
// 例如生产环境变量：DB_URL="rustsql://root:root@172.16.1.1:6330/default"

// 以下 better-sqlite3 / node:sqlite 代码完全不用改：
db.pragma("journal_mode = WAL");
const rows = db
  .prepare("SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = ? GROUP BY region")
  .all(2026);
const one = db.prepare("SELECT * FROM orders WHERE id = :id").get({ id: 42 });
const info = db.prepare("INSERT INTO logs (msg) VALUES (?)").run("hello");
db.transaction(() => { /* 多语句原子事务，异常自动 ROLLBACK */ })();
db.close();
```

**方式 B：异步非阻塞模式（高并发 API 网关推荐，不阻塞事件循环）**

```js
import { RustSqlClient } from "./clients/node/index.mjs";

const client = await RustSqlClient.connect("rustsql://root:root@172.16.1.1:6330/default");
const res = await client.query(
  "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders GROUP BY region"
);
console.log(res.engine, res.elapsedUs, res.rows);
await client.close();
```

### Java (`clients/java` — 零依赖 JDBC 4.3 驱动)

```java
// 原使用 jdbc:sqlite:./local.db 的 JDBC / Spring / MyBatis 代码只需改 URL（SPI 自动加载驱动）
String url = "jdbc:rustsql://root:root@172.16.1.1:6330/default";
try (Connection conn = DriverManager.getConnection(url);
     PreparedStatement ps = conn.prepareStatement(
         "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = ? GROUP BY region")) {
    ps.setInt(1, 2026);
    try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
            System.out.println(rs.getString("region") + " -> " + rs.getLong("cnt") + ", " + rs.getDouble("total"));
        }
    }
    // 在线备份远程数据库快照到本地
    conn.unwrap(com.yuhuotech.rustsql.RustSqlConnection.class).backup(Path.of("./snapshot.db"));
}
```

### PHP (`clients/php` — 纯 PHP 8.0+，PDO & SQLite3 双模式平替)

```php
use RustSql\PDO;

// 本地开发传 "sqlite:./local.db"（走原生 PDO），生产改 DSN 为 "rustsql://..." 即可零改业务代码
$pdo = new PDO(getenv('DB_URL') ?: 'sqlite:./local.db');
$stmt = $pdo->prepare('SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = :y GROUP BY region');
$stmt->execute([':y' => 2026]);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

// 同样提供 RustSql\SQLite3 双模式平替类，且本地/远程均支持在线热备
$pdo->backup('./snapshot.db');
```

### C / C++ (`clients/c` — C11 原生库 + C++17 RAII + `sqlite3` 双模式平替)

```cpp
// 方式 A：现代 C++17 单头文件 RAII 封装（支持 TLS 与 RAII 自动回滚事务）
#include "rustsql.hpp"

rustsql::Connection conn("rustsql://root:root@172.16.1.1:6330/default");
auto rows = conn.prepare("SELECT region, COUNT(*) AS cnt FROM orders WHERE year = ? GROUP BY region")
                .bind(1, 2026)
                .query_all();
for (const auto& row : rows) {
    std::cout << row.get<std::string>("region") << ": " << row.get<int64_t>("cnt") << "\n";
}
conn.backup("./snapshot.db");
```

```c
/* 方式 B：存量 C 代码零改动平替 sqlite3（本地路径走 libsqlite3，rustsql:// 走远程） */
#define RUSTSQL_DROPIN_SQLITE3
#include "rustsql_sqlite3.h"

sqlite3 *db = NULL;
sqlite3_open("rustsql://root:root@172.16.1.1:6330/default", &db);
sqlite3_stmt *stmt = NULL;
sqlite3_prepare_v2(db, "SELECT region, COUNT(*) FROM orders GROUP BY region", -1, &stmt, NULL);
while (sqlite3_step(stmt) == SQLITE_ROW) {
    printf("%s -> %lld\n", sqlite3_column_text(stmt, 0), (long long)sqlite3_column_int64(stmt, 1));
}
sqlite3_finalize(stmt);
sqlite3_close(db);
```

---

## 全文检索（中文 FTS5）与向量存储检索

RustSQL 原生内置**零外部词典依赖、确定性一致**的中文+英文 FTS5 分词器（`rustsql_zh`）与稠密向量计算 UDF（SQLite 与 DataFusion OLAP 引擎共用同一套数值核）：

1. **中文全文检索（`tokenize = 'rustsql_zh'`）**
   - 采用位置严格对齐的 CJK 单字 + 同位 2-gram + 完整 ASCII/数字词模型，原生支持中文多词连写（`MATCH '高净值客户'`）、短语查询（`MATCH '"中华 人民"'`）、专有名词任意 2 字子串召回、中英混排（`MATCH '腾讯云COS'`）、前缀匹配（`MATCH '预警*'`）、`bm25()` 排序及 `highlight()` / `snippet()` 高亮。
   - FTS5 内部影子表（`*_data` / `*_idx` / `*_content` / `*_docsize` / `*_config`）会自动从列存镜像、CDC binlog 与 `SHOW TABLES` 中隔离，并对受限用户禁止直接访问；单表 FTS5 查询支持结合行级权限（RLS）。
   - 离线备份/恢复校验可使用内置子命令 `rustsql check-db <path>`（已内置注册 `rustsql_zh` 与全部 UDF，`scripts/backup/backup.sh` 和 `restore.sh` 会自动优先调用）。

   ```sql
   CREATE VIRTUAL TABLE kb_chunk_fts USING fts5(
     chunk_id UNINDEXED,
     kb_id UNINDEXED,
     title,
     content,
     tokenize = 'rustsql_zh'
   );

   SELECT chunk_id, title, bm25(kb_chunk_fts) AS rank,
          snippet(kb_chunk_fts, 3, '[', ']', '...', 16) AS hit
     FROM kb_chunk_fts
    WHERE kb_chunk_fts MATCH '高净值客户 净ROI'
      AND kb_id = 'team_a'
    ORDER BY rank ASC
    LIMIT 20;
   ```

2. **稠密向量存储与检索（`vec_*`）**
   - 向量以紧凑 little-endian IEEE-754 `f32` BLOB 存储（`4 * dims` 字节，单向量上限 `65,536` 维 / 256 KiB，与 `Float32Array` / Arrow `Binary` 零拷贝对齐）。
   - 支持函数（SQLite 与 DataFusion OLAP 双引擎语义一致）：
     - `vec_cosine_similarity(a, b)` / `vec_cosine_distance(a, b)`
     - `vec_l2_distance(a, b)` / `vec_dot(a, b)`
     - `vec_norm(a)` / `vec_dims(a)` / `vec_from_json(json_str)` / `vec_to_json(blob)`
   - **排序注意点**：SQLite 与 RustSQL OLAP 对 `ORDER BY ... ASC` 均遵循 **`NULLS FIRST`**；当表中存在空向量、零向量或维度不匹配行（函数返回 `NULL`）时，按距离升序取 Top-K 请显式过滤 `WHERE vec_cosine_distance(emb, ?1) IS NOT NULL` 或改用 `ORDER BY vec_cosine_similarity(emb, ?1) DESC`。大表过滤扫描可配合 `OPTIMIZE TABLE tbl ORDER BY (kb_id)` 及 `/*+ ENGINE(OLAP) */` 提示充分利用多核列存扫描。

---

## 物理机生产调优建议

在物理机部署时，建议重点关注 `rustsql.toml` 与系统参数的以下 4 项：

1. **列存内存缓存 (`columnar.cache_memory_mb`)**：建议设为物理机可用内存的 `40%~50%`（例如 64 GB 物理机配置 `24576`~`32768`），让热点大表列存常驻内存，统计延迟从几十毫秒压到毫秒级。
2. **文件句柄上限 (`ulimit -n`)**：建议在 systemd Service 中配置 `LimitNOFILE=65536`，避免多库高并发扫描受限于系统默认句柄数。
3. **写组提交参数 (`sqlite.group_commit_max_batch` / `group_commit_max_wait_us`)**：默认 `128` 条 / `2000 us`（2ms）；偏重吞吐可调大至 `5000 us`，偏重低写延迟可调低至 `500 us`。
4. **传输加密与权限**：公网或跨机房访问建议开启 `[tls]`，并为报表/大屏分配 `role = "readonly"` 的只读账号。

---

## 适用边界与说明

- **定位清晰**：RustSQL 面向**读多写少、需要远程多节点连接、高统计汇总性能且希望保持 SQLite 开发体验**的业务场景；并不试图替代需要分布式多主写入或 PB 级集群调度的分布式数据库。
- **MySQL 协议定位**：MySQL 端口主要用于管理工具（Navicat / DBeaver / DataGrip / `mysql` CLI）和只读 BI 接入，内核执行的业务 SQL 始终遵循 **SQLite 方言**；业务应用建议使用原生 `rustsql://` 协议，避免 MySQL ORM 自动生成 MySQL 专有写语法。
- **`json_extract` 静态类型**：OLAP 模式下 `json_extract` 返回 `TEXT`，提取 JSON 数值建议配合 `CAST(json_extract(...) AS INTEGER|REAL)` 与 SQLite 保持严格一致的类型表现。

---

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 开源许可协议。
