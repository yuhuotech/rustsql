# RustSQL 架构与详细设计方案

## 1. 项目定位与核心目标

RustSQL 是一个面向物理机部署的**单二进制、纯原生、零外部中间件（零 Java）**的远程关系型分析数据库服务：

- **100% SQLite 方言兼容**：本地开发直接使用 SQLite，生产环境切到远程 `rustsql`，SQL 语法与语义保持一致。
- **极致查询统计与汇总性能**：利用物理机多核 CPU、大内存与 NVMe SSD，通过列式存储与向量化并行计算，实现比原生 SQLite 快 **10~100 倍**的统计汇总能力。
- **远程服务化与多语言接入**：
  - 原生高性能二进制协议：`rustsql://user:pass@host:6330/db`（面向 Go / Python / Node / Rust 客户端，无损传输 SQLite 原生类型）。
  - MySQL 兼容协议端口（默认 `3307`）：开箱支持 Navicat、DBeaver、DataGrip、`mysql` 命令行及 BI 工具进行运维与查询管理。
- **工程取舍**：允许略微牺牲单条写入延迟（毫秒级组提交），换取高并发远程写入无锁冲突与极致分析性能；单机运行时外部组件依赖数为 **0**。

---

## 2. 总体架构（单进程 HTAP 双引擎）

所有组件静态编译进**唯一的可执行文件 `./rustsql`**，在同一个操作系统进程内通过内存零拷贝与本地 NVMe 目录协作：

```text
  [ Go / Python / Node / Rust 应用 ]        [ Navicat / DBeaver / mysql CLI / BI ]
                  │                                           │
    rustsql://user:pass@host:6330/db                 MySQL Wire Protocol :3307
                  └─────────────────────┬─────────────────────┘
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│                         rustsql 单二进制进程 (物理机)                           │
│                                                                               │
│  [1. 异步网络与会话层] (tokio + rustls)                                        │
│   - TCP 长连接管理、TLS 加密、账号与库级权限鉴权、连接会话与显式事务绑定            │
│                                                                               │
│  [2. SQL 路由层] (sqlparser - SQLiteDialect)                                  │
│   ├─ 写语句 / DDL / 显式事务内 SQL ──▶ [3. Writer 线程 + Group Commit 队列]     │
│   ├─ 主键点查 / 冷门方言 / 混杂列 ───▶ [4. SQLite WAL 只读连接池 (微秒级)]      │
│   └─ 统计汇总 / 聚合 / 大范围扫描 ───▶ [5. DataFusion 多核向量化列存引擎]        │
│                                                                               │
│  ┌──────────────────────────────┐        ┌─────────────────────────────────┐  │
│  │ SQLite 主写引擎 (静态内嵌 WAL)│ 进程内  │ 进程内列存引擎 (Arrow + Parquet) │  │
│  │ - 单库专用写线程 (零锁冲突)    │───────▶│ - 内存 Delta Buffer (强一致热区) │  │
│  │ - Group Commit 批量合并提交   │ 零拷贝  │ - RoaringTreemap (64位删改位图) │  │
│  │ - preupdate + commit 钩子    │ 实时同步│ - 热列存页内存 LRU 缓存          │  │
│  │ - 唯一真相源 (ACID 崩溃安全)  │        │ - 后台异步刷盘与段合并 Compactor │  │
│  └──────────────┬───────────────┘        └────────────────┬────────────────┘  │
└─────────────────┼─────────────────────────────────────────┼───────────────────┘
                  ▼                                         ▼
        本地 NVMe 数据目录: /var/lib/rustsql/data/<db_name>/
        ├── main.db & main.db-wal     # SQLite 行存主库 (唯一真相源)
        └── columnar/                 # 派生列存加速目录 (可随时从主库重建)
            ├── manifest.json         # 列存快照元数据与同步序号 (flushed_seq)
            ├── delta.wal             # (进阶) 轻量列存增量日志，加速崩溃秒恢复
            └── <table_name>/
                ├── seg_000001.parquet
                └── seg_000002.parquet
```

---

## 3. Cargo Workspace 目录规划

基于当前环境 Rust `1.99.1`（Edition 2024），按高内聚模块划分 Workspace：

```text
rustsql/
├── Cargo.toml                      # Workspace 根配置 (resolver = "3", edition = "2024")
├── config/
│   └── rustsql.example.toml        # 物理机部署配置模板
├── docs/
│   └── DESIGN.md                   # 本文档
├── crates/
│   ├── rustsql-common/             # 共享核心类型：SqlValue(5大类型)、Error、Schema、Config
│   ├── rustsql-engine/             # 核心双引擎实现
│   │   └── src/
│   │       ├── manager.rs          # 多库生命周期管理 (DatabaseManager)
│   │       ├── writer.rs           # Writer 线程、Group Commit、显式事务独占、CDC 钩子
│   │       ├── reader_pool.rs      # SQLite WAL 只读连接池与性能 PRAGMA 调优
│   │       ├── router.rs           # AST 解析、白名单校验、路由分流与 Hint 支持
│   │       ├── columnar/
│   │       │   ├── snapshot.rs     # 无锁 TableSnapshot (ArcSwap)
│   │       │   ├── delta.rs        # 内存 Arrow Delta Buffer + RoaringTreemap
│   │       │   ├── segment.rs      # 本地 Parquet 读写、Min-Max 统计、内存热缓存
│   │       │   ├── compactor.rs    # 后台刷盘与小段合并清理任务
│   │       │   ├── schema_sync.rs  # Type Affinity 映射、混杂列检测、DDL 热兼容
│   │       │   └── recovery.rs     # 启动校验与差异追平/重建
│   │       └── olap/
│   │           ├── context.rs      # DataFusion SessionContext、并发核数与内存溢出配置
│   │           ├── provider.rs     # 自定义 TableProvider (Merge-on-Read 合并段+增量)
│   │           └── sqlite_udfs.rs  # 高频 SQLite 统计函数 UDF/UDAF 实现
│   ├── rustsql-proto/              # 原生 rustsql:// 二进制线协议编解码 (服务端与客户端共用)
│   ├── rustsql-mysql/              # MySQL Wire Protocol 兼容层 + information_schema 虚拟视图
│   ├── rustsql-server/             # 服务端主二进制入口 (`rustsql`)
│   ├── rustsql-cli/                # 命令行交互工具 (`rustsql-cli`)
│   └── rustsql-client/             # 官方 Rust 异步驱动
└── clients/                        # 多语言极薄原生 SDK (零 C 依赖，复用原生二进制协议)
    ├── go/                         # Go database/sql/driver 驱动
    ├── python/                     # Python DB-API 2.0 + asyncio 驱动
    └── node/                       # Node.js / TypeScript 驱动
```

---

## 4. 核心引擎详细设计

### 4.1 写引擎与 Group Commit（消除锁冲突，换取高稳定吞吐）

每个数据库拥有 1 个专用 Writer 操作系统线程（独占 `rusqlite::Connection`，避免跨线程锁竞争），支持两类写入模式：

1. **隐式自动提交写（Auto-commit）—— 组提交（Group Commit）**：
   - 客户端并发写请求进入有界无锁队列。
   - Writer 每次批量拉取最多 `group_commit_max_batch`（默认 `128`）条写请求，或在首条到达后最多等待 `group_commit_max_wait_us`（默认 `2000` 微秒，即 2ms）。
   - Writer 将这批写请求打包进同一个 `BEGIN IMMEDIATE ... COMMIT` 事务提交，一次性合并磁盘 WAL 刷盘成本。
   - **单条错误处理（故障隔离）**：若批内某条 SQL 触发约束错误（如 `UNIQUE` 冲突）或语法错误，Writer 在该条执行前使用轻量 `SAVEPOINT` 或自动降级为单批拆包重放，确保**出错语句精准返回原始 SQLite 错误，不影响同批次其他正常请求提交**。

2. **显式事务（`BEGIN ... COMMIT / ROLLBACK`）**：
   - 客户端进入显式事务后，会话在事务期间直接绑定 Writer 写权（配置 `tx_timeout_ms` 防止僵尸连接长占写锁）。
   - 事务期间该连接的所有读写全部直走同一 SQLite 连接，严格保证 ACID 隔离性；提交或回滚后立即释放。

3. **SQLite 物理机调优默认参数**：
   - `PRAGMA journal_mode = WAL;`（读写完全并发）
   - `PRAGMA synchronous = NORMAL;`（WAL 模式下安全且大幅提升写吞吐，可配置切换 `FULL`）
   - `PRAGMA temp_store = MEMORY;`
   - `PRAGMA mmap_size = <配置值>;`（将热行存页直接映射至物理机内存）
   - `PRAGMA busy_timeout = 5000;`

### 4.2 进程内行级同步（天然强一致，零网络延迟）

SQLite 每张常规表自带 64 位整数 `rowid`（`i64`），这是实现超轻量增量同步的天然主键：

- **捕获与原子提交**：
  - 在 Writer 连接上注册 SQLite 内置 `preupdate_hook`、`commit_hook` 与 `rollback_hook`。
  - 事务执行时，`preupdate_hook` 将 `(table, INSERT|UPDATE|DELETE, old_rowid, new_rowid, row_values)` 暂存至当前事务的线程本地缓冲 `tx_changes`。
  - 事务 `ROLLBACK` 时直接丢弃 `tx_changes`，绝不污染列存。
  - 事务 `COMMIT` 时，同事务内递增系统表 `_rustsql_meta(table_name, committed_seq)`，并在 `commit_hook` 中将 `tx_changes` 原子发布到对应表的内存 `DeltaBuffer`。
  - **强一致保证**：当写请求向客户端返回“成功”的那一刻，变更已进入内存列存，下一微秒发起的 DataFusion 汇总查询即可立刻查到最新结果。

- **64 位 `rowid` 删除位图**：
  - SQLite 的 `rowid` 是有符号 64 位整数（`i64`），不能直接塞进 32 位位图。
  - 使用 `roaring::RoaringTreemap`（原生支持 64 位 `u64`），通过翻转符号位映射 `fn encode_rowid(id: i64) -> u64 { (id as u64) ^ (1u64 << 63) }`，保序且无损支持任意正负 `rowid`。

### 4.3 进程内列存引擎与 DataFusion 融合

每张可加速的表维护一个无锁切换的快照对象 `Arc<TableSnapshot>`：

```rust
pub struct TableSnapshot {
    pub schema_version: i64,
    pub arrow_schema: arrow::datatypes::SchemaRef,
    /// 记录运行期出现“与声明类型不兼容值”的列（动态弱类型保护）
    pub dirty_columns: HashSet<String>,
    /// 已落盘的不可变 Parquet 段（含文件名、行数、各列 Min/Max 统计）
    pub segments: Vec<Arc<SegmentMeta>>,
    /// 旧段中已被 UPDATE/DELETE 覆盖的 rowid 位图：seg_id -> RoaringTreemap
    pub segment_deletes: HashMap<u64, Arc<RoaringTreemap>>,
    /// 内存中尚未刷盘的最新热增量（Arrow RecordBatch）
    pub delta_batches: Vec<Arc<DeltaBatch>>,
    /// 内存热增量中被后续同事务/新事务再次删改的 rowid 位图
    pub delta_deletes: Arc<RoaringTreemap>,
}
```

- **自定义 DataFusion `TableProvider`（Merge-on-Read）**：
  1. 查询启动时原子克隆 `Arc<TableSnapshot>`（零锁、天然快照隔离）。
  2. **投影裁剪**：只读取 SQL 涉及的列及隐藏 `_rowid` 列，磁盘/内存 IO 降低 10~50 倍。
  3. **谓词裁剪**：比对过滤条件与每个 Parquet 段的 RowGroup Min/Max 统计信息，直接整块跳过无关数据段。
  4. **向量化过滤失效行**：对读取的每个 `RecordBatch`，按 `segment_deletes` 位图批量生成布尔掩码并调用 Arrow `filter_record_batch` 瞬间过滤旧版本行。
  5. **惰性流式合并执行**：通过按需拉取迭代器 `ProjectedSegmentIter` 与全局无死锁扫描信号量 `scan_permits` 逐批解码 Parquet（窄表 16,384 行/批，宽表自适应收敛至 ~4 MiB/批），与内存 `delta_batches` 组成多分区并行流，交由 DataFusion 跑满多核 SIMD 执行聚合、排序、窗口函数和 Join。
  6. **单飞热缓存与严格内存控制**：热段缓存通过跨快照共享 `SegmentCacheSlot` 非阻塞单飞回填，并限制单段入缓存上限（`<= 64 MiB` 未压缩 / `<= 32 MiB` 文件 / `<= 262k` 行），超宽段直接走列裁剪真流式扫描；配合 DataFusion 内存上限与磁盘溢出（Spill-to-Disk）、有界 Tokio 阻塞线程池及 Linux glibc `mallopt`/`malloc_trim` 回收，持续高压下无 OOM 与堆碎片膨胀。

- **后台刷盘与流式合并（Compactor）**：
  - 当某表 `delta_batches` 总行数达到阈值（默认 `65,536` 行）或滞留超过 `2s`，后台线程池通过 `StreamingSegmentWriter` 流式将其按配置压缩（默认 `Zstd` 或 `LZ4`）写成新的不可变 Parquet 段并更新 `manifest.json`。
  - 当小碎段数量超过阈值或某段删除率超过 `20%` 时，后台自动触发 O(1) 内存流式 Compaction（仅合并碎段与高删除率段，保留已满载健康大段，按 `128 MiB` / `262k` 行滚动切段），物理剔除已删除旧行并原子切换快照，旧段待现有查询句柄释放后自动删盘。
  - 在线 `OPTIMIZE TABLE` 先经写者线程微秒级 `FlushFence` 保证先序提交可见，再将重压缩移出单写者线程在阻塞池执行，**不阻塞全库并发 OLTP 写入**。

### 4.4 100% SQLite 兼容保障与智能路由策略

#### 类型映射与“动态弱类型”安全兜底

| SQLite 声明类型 (Type Affinity) | Arrow 列存类型 | 动态混杂值保护机制 |
| :--- | :--- | :--- |
| `INTEGER` / `INT` / `BIGINT` | `Int64` | 同步捕获时若某列实际写入了非整数（如字符串 `'abc'`），自动标记该列为 `dirty_columns`；后续查询凡涉及该列，路由器自动回退 SQLite 执行 |
| `REAL` / `DOUBLE` / `FLOAT` | `Float64` | 同上 |
| `TEXT` / `VARCHAR` / `DATETIME` | `Utf8View` / `Utf8` | 同上 |
| `BLOB` | `Binary` | 同上 |
| `NUMERIC` / 未声明类型 | `Float64` 或不列化 | 保守优先正确性，必要时回退 SQLite |

#### 查询路由器（`router.rs`）白名单分流规则

使用 `sqlparser`（`SQLiteDialect`）解析只读 SQL，遵循**“白名单加速、其余一律回退 SQLite”**铁律：

1. **必走 Writer**：写语句、`DDL`、`VACUUM`、`ATTACH` 或处于显式事务内的任何语句。
2. **必走 SQLite 只读池**：
   - `PRAGMA`、`EXPLAIN`、查询 `sqlite_master` / `sqlite_schema`。
   - 涉及 `WITHOUT ROWID` 表、虚拟表（如 FTS5/RTree）、触发器或当前包含 `dirty_columns` 的列。
   - 使用了尚未在 DataFusion 注册等价 UDF 的函数或特殊 `COLLATE` 排序规则。
   - **纯点查/极小表**：无聚合、无大范围扫描，且命主键/唯一索引（例如 `WHERE id = ?`）或总行数 `< 5,000`，SQLite B-Tree 微秒级反而更快。
3. **走 DataFusion 列存向量化引擎**：
   - 纯 `SELECT` 查询，且包含 `SUM / COUNT / AVG / MIN / MAX / TOTAL / GROUP_CONCAT`、`GROUP BY`、窗口函数、分析型多表 `JOIN` 或大表条件扫描，且全部列与函数通过白名单校验。
4. **支持 SQL Hint 强制指定（便于排障与压测）**：
   - `/*+ ENGINE(OLAP) */ SELECT ...`
   - `/*+ ENGINE(SQLITE) */ SELECT ...`

#### 首批内置 DataFusion SQLite 高频统计 UDF（覆盖 95%+ 报表 SQL）

- **时间函数**：`strftime`, `date`, `time`, `datetime`, `julianday`, `unixepoch`
- **聚合函数**：`group_concat`, `total`（严格对齐 SQLite：空集返回 `0.0` 而非 `NULL`）
- **空值与逻辑**：`ifnull`, `nullif`, `coalesce`, `iif`, `typeof`
- **字符串**：`substr`/`substring`, `instr`, `length`, `lower`, `upper`, `trim`/`ltrim`/`rtrim`, `replace`, `printf`/`format`, `glob`, `like`（对齐 SQLite 默认 ASCII 大小写不敏感行为）
- **JSON**：`json_extract`, `json_type`, `json_array_length`, `json_valid` 及 `->` / `->>` 语法改写
- **数学**：`round`, `abs`

#### DDL 与崩溃恢复处理

- **DDL 热兼容**：监测 `PRAGMA schema_version` 变更：
  - `ALTER TABLE ADD COLUMN`：旧 Parquet 段读取时按该列默认值（或 `NULL`）虚拟补齐，**零历史数据重写**。
  - `DROP TABLE`：作废快照并异步清理列存目录。
  - 复杂改表/重命名列：立即标记该表列存为“重建中”，期间查询自动回退 SQLite 零中断，后台导出新列存后无缝切回加速。
- **掉电恢复**：
  - 启动时对比各表 `main.db._rustsql_meta.committed_seq` 与 `columnar/manifest.json.flushed_seq`。
  - 正常关机时两者相等，**秒级启动**。
  - 异常掉电存在差值时：服务立刻对外开放（差异表先走 SQLite 只读池保证业务不中断），后台自动补齐差异（MVP 阶段重导差异表列存；进阶阶段通过 `columnar/delta.wal` 仅重放掉电前最后几秒变更）。

---

## 5. 双网络协议规范

### 5.1 原生 `rustsql://` 高性能二进制协议（默认端口 `6330`）

- **连接串规范**：
  ```text
  rustsql://[user[:password]@]host[:port]/database[?tls=off|prefer|require&timeout_ms=5000&engine=auto]
  ```
- **固定 8 字节帧头（大端序）**：
  ```text
  +---------------+-----------+-----------+-------------------+
  | Magic (2B)    | Type (1B) | Flags(1B) | PayloadLen (4B)   |
  | 0x52 0x53     | MsgType   | BitFlags  | u32 (最大 64MB)    |
  +---------------+-----------+-----------+-------------------+
  | Payload (PayloadLen bytes)                                |
  +-----------------------------------------------------------+
  ```
  - `Flags` 位定义：`bit 0 = Zstd 压缩`、`bit 1 = Arrow IPC 载荷`、`bit 2 = 流式分块后续还有帧`。
- **核心消息类型**：
  - `0x01 AuthHello / 0x02 AuthChallenge / 0x03 AuthResponse / 0x04 AuthOk`：基于随机盐的 HMAC-SHA256 挑战认证（绝不明文传密码），同时协商协议版本、默认库与能力标记。
  - `0x10 Query`：SQL 文本 + 强类型参数数组（支持 `?`、`?1`、`:name` 原生 SQLite 绑定）。
  - `0x11 Prepare / 0x12 PrepareOk / 0x13 Execute / 0x14 CloseStmt`：服务端预编译语句，高频点查/写入省去重复解析。
  - `0x20 ResultHeader`：返回列元信息 + 实际执行路径（`OLAP` / `SQLITE`）。
  - `0x21 RowChunk`：按块流式返回结果；小结果集用极简紧凑二进制行编码（每值 1 字节类型标签 `0=Null,1=Int64,2=Float64,3=Text,4=Blob`），大批量统计结果可选直接回传 **Arrow IPC 流**（Python/Rust 客户端可零拷贝直接转 Polars/Pandas）。
  - `0x22 ResultEnd`：`rows_affected`、`last_insert_rowid`、总行数、服务端耗时（微秒）。
  - `0x30 Error`：RustSQL 错误码 + SQLite 原始错误码 + 详情文本。
  - `0x40 Ping / 0x41 Pong`：连接探活。

- **多语言极薄客户端 SDK（纯各语言原生实现，无 CGo/C 扩展依赖）**：
  - **Rust (`rustsql-client`)**：原生 `tokio` 异步客户端 + 连接池。
  - **Go (`clients/go`)**：标准 `database/sql/driver` 接口，`sql.Open("rustsql", "rustsql://...")`。
  - **Python (`clients/python`)**：标准 DB-API 2.0 + `asyncio`，支持可选 `pyarrow` 零拷贝读 Arrow 流。
  - **Node.js (`clients/node`)**：TypeScript 编写，Promise / async-await API。

### 5.2 MySQL Wire Protocol 兼容层（默认端口 `3307`，可开关）

定位：让 **Navicat、DBeaver、DataGrip、`mysql` CLI、Grafana/Metabase/Superset** 等主流工具开箱管理与查询。

- **认证兼容**：同时支持 `mysql_native_password` 与 `caching_sha2_password`（兼容 MySQL 8.0+ 客户端默认配置）。
- **协议模式**：同时支持文本协议（`COM_QUERY`）和服务端预处理协议（`COM_STMT_PREPARE` / `COM_STMT_EXECUTE`）。
- **驱动握手与会话探测拦截**：
  - 响应 `SELECT @@version`、`@@version_comment`、`@@max_allowed_packet`、`@@transaction_isolation`、`SELECT DATABASE()` 等探测语句。
  - 接受并记录/平滑忽略 `SET NAMES`、`SET autocommit`、`SET sql_mode`、`SET time_zone` 等初始化语句。
- **管理工具核心元数据翻译（保证 GUI 左侧库表树顺滑展开）**：
  - `SHOW DATABASES` → 返回数据目录下所有库
  - `USE <db>` → 切换会话当前库
  - `SHOW [FULL] TABLES` → 查询 `sqlite_master`
  - `DESCRIBE <table>` / `SHOW [FULL] COLUMNS FROM <table>` → 翻译为 `PRAGMA table_info(<table>)`
  - `SHOW INDEX FROM <table>` → 翻译为 `PRAGMA index_list` + `PRAGMA index_info`
  - `SHOW CREATE TABLE <table>` → 查询 `sqlite_master.sql`
  - **虚拟 `information_schema` 视图层**：拦截对 `information_schema.schemata`、`tables`、`columns`、`statistics`、`key_column_usage` 的查询，实时映射到 SQLite 元数据。
- **内置运维管理指令（双协议均支持）**：
  - `SHOW RUSTSQL STATUS;` — 查看各库连接数、写队列状态、OLAP/SQLite 命中比例、列存内存缓存占用
  - `SHOW RUSTSQL TABLES;` — 查看各表列存段数、总行数、删除率、脏列清单、同步延迟
  - `OPTIMIZE TABLE <table>;` — 后台非阻塞触发列存流式刷盘与 Compaction（不阻塞并发 OLTP 写入）

---

## 6. 物理机部署配置示例（`rustsql.toml`）

```toml
[server]
data_dir = "/var/lib/rustsql/data"
native_listen = "0.0.0.0:6330"      # 原生 rustsql:// 协议端口
mysql_listen = "0.0.0.0:3307"       # MySQL 兼容管理端口（留空则关闭）
max_connections = 2000
slow_query_ms = 200

[tls]
enabled = false
cert_path = "/etc/rustsql/server.crt"
key_path = "/etc/rustsql/server.key"

[sqlite]
read_pool_size = 16                 # 每库只读并发连接池大小
synchronous = "NORMAL"              # NORMAL | FULL
mmap_size_mb = 4096                 # SQLite 内存映射上限
group_commit_max_batch = 128        # 组提交最大合并条数
group_commit_max_wait_us = 2000     # 组提交最大等待微秒 (2ms)
tx_timeout_ms = 30000               # 显式事务最长占用时间

[columnar]
enabled = true
flush_max_rows = 65536              # 内存增量达到此行数触发刷 Parquet
flush_interval_ms = 2000            # 内存增量最长驻留时间
compression = "zstd"                # zstd | lz4 | snappy
compact_delete_ratio = 0.20         # 段删除率超 20% 触发后台合并
cache_memory_mb = 8192              # 物理机列存热缓存上限

[olap]
worker_threads = 0                  # 0 表示自动使用物理机全部 CPU 核心
memory_limit_mb = 16384             # DataFusion 最大查询内存，超出自动溢出临时盘
spill_dir = "/var/lib/rustsql/spill"
min_rows_for_olap = 5000            # 低于此行数的表默认直接走 SQLite

[[users]]
username = "admin"
password_hash = "scram-sha256:..."  # 配置文件仅存哈希，不存明文
role = "admin"                      # admin | readwrite | readonly
databases = ["*"]
```

---

## 7. 精简依赖清单（全部静态编入单二进制，零 Java）

| 层级 | Rust Crate | 职责说明 |
| :--- | :--- | :--- |
| 异步运行时 | `tokio` | 高并发网络 IO 与定时/后台任务 |
| SQLite 内核 | `rusqlite`（`bundled`, `hooks`） | 静态编译最新 C SQLite，零 `.so` 外部依赖 |
| 列存与向量化 | `datafusion`（自带 `arrow` / `parquet` / `sqlparser`） | 100% 纯 Rust 工业级向量化查询与列存生态 |
| 64 位删除位图 | `roaring` (`RoaringTreemap`) | 纳秒级过滤已删改的 `rowid` |
| 无锁快照切换 | `arc-swap` | 读查询零锁获取 `TableSnapshot` |
| MySQL 协议 | `opensrv-mysql`（或自研极简帧层） | MySQL Wire Protocol 服务端协议支持 |
| 加密与压缩 | `rustls`、`hmac`/`sha2`、`zstd` | TLS 传输、安全认证、协议与列存压缩 |
| 配置与日志 | `serde`、`toml`、`tracing` | 配置文件解析与结构化慢查询日志 |

---

## 8. 分阶段落地里程碑与验收标准

| 阶段 | 交付内容 | 硬性验收指标 |
| :--- | :--- | :--- |
| **M1：骨架与远程 SQLite 闭环** | Workspace 搭建、多库管理、Writer（Group Commit + 错误隔离）+ SQLite WAL 只读池、原生 `rustsql://` 协议、`rustsql-cli` 与 Rust 驱动 | 100 并发远程读写零 `SQLITE_BUSY`；原生协议支持预编译参数与显式事务；基础 SQLite 语法兼容性测试 100% 通过 |
| **M2：进程内列存与极速统计** | `preupdate/commit` 变更捕获、Arrow Delta Buffer、`RoaringTreemap`、Parquet 落盘与 Compactor、DataFusion `TableProvider`、白名单路由器与 25+ SQLite UDF、混杂列回退 | 1,000 万行明细表多维 `GROUP BY` 聚合汇总，对比原生 SQLite 提速 **15~50 倍+**；写入后毫秒级强一致可见；模拟 `kill -9` 重启零丢数 |
| **M3：MySQL 管理兼容层** | MySQL 协议端口（`:3307`）、MySQL 8 认证、`SHOW/DESCRIBE` 翻译、`information_schema` 虚拟视图、`SHOW RUSTSQL STATUS/TABLES` | Navicat / DBeaver / DataGrip / `mysql` CLI 无报错直连，可顺滑展开库表字段、执行 SQLite 方言查询与统计 |
| **M4：多语言 SDK 与生产加固** | Go (`database/sql`)、Python (DB-API 2.0)、Node.js 客户端；TLS 加密、账号库级权限、慢查询日志、`delta.wal` 崩溃秒级恢复与长稳压测 | 4 种客户端通过 `rustsql://` 全量跑通 CRUD + 事务 + 大结果汇总；连续高负载混合读写压测内存平稳无泄漏 |
