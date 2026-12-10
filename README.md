<div align="center">

# RustSQL

**单二进制、零外部依赖（零 Java）的远程 SQLite + 高性能列存分析数据库服务**

[![Release](https://img.shields.io/github/v/release/yuhuotech/rustsql?include_prereleases&style=flat-square)](https://github.com/yuhuotech/rustsql/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/yuhuotech/rustsql/release.yml?style=flat-square)](https://github.com/yuhuotech/rustsql/actions)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange?style=flat-square)](https://www.rust-lang.org/)

*本地开发直接用 SQLite，生产环境物理机单二进制部署 `rustsql` —— 业务 SQL 零改写，同时获得多核列存向量化 **5x ~ 170x** 的统计汇总加速。*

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
- **极致统计汇总性能（单机多核 + SIMD）**
  - 进程内通过 `preupdate_hook` + `commit_hook` 零拷贝同步变更到内存 Arrow Delta Buffer，**写完即查、强一致零延迟**。
  - 使用 64 位 `RoaringTreemap` 追踪删改行，支持 `WITHOUT ROWID` 表（主键 64 位 FNV-1a 哈希），后台自动刷盘为 Zstd/LZ4 压缩 Parquet 段并定期 Compaction。
  - 物理机热列存常驻内存缓存，配合列投影裁剪、Min-Max 段裁剪、多核并行执行与超限磁盘溢出（Spill-to-Disk），大查询不 OOM。
- **高并发远程写无锁冲突**
  - 单库专用 Writer 线程 + **Group Commit 组提交**，合并并发小写入，带 `SAVEPOINT` 单条错误隔离（单条约束报错不影响同批其他正常请求）。
- **单二进制、零外部中间件、零 Java**
  - 编译产物为唯一的可执行文件 `./rustsql`，无需部署 JVM、对象存储、消息队列或协调服务；列存目录可随时从主库追平或一键重建，断电不丢数。
- **双协议 + 多语言零依赖 SDK**
  - 原生二进制协议：`rustsql://user:pass@host:6330/db`（固定 8 字节帧头、HMAC-SHA256 挑战认证、Zstd 可选压缩、无损传输 SQLite 5 大存储类型）。
  - MySQL 兼容端口（默认 `:3307`）：兼容 MySQL 8 认证、`COM_QUERY` 与二进制预处理语句、`SHOW`/`DESCRIBE` 翻译与**虚拟 `information_schema` 视图**。
  - 内置零三方依赖的原生客户端：**Rust**、**Go**（标准 `database/sql`）、**Python**（标准 DB-API 2.0）、**Node.js**（ESM + TypeScript 类型定义）。

---

## 系统架构

```text
   [ Go / Python / Node / Rust 应用 ]        [ Navicat / DBeaver / DataGrip / mysql CLI ]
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

详细架构、协议字节布局与设计取舍见 [docs/DESIGN.md](docs/DESIGN.md)。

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

---

## 快速开始

### 方式一：下载预编译单二进制

前往 [GitHub Releases](https://github.com/yuhuotech/rustsql/releases) 下载对应平台压缩包（Linux x86_64 / Linux ARM64 / macOS ARM64），解压即可运行，无任何外部运行时依赖。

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
OPTIMIZE TABLE orders;                  -- 手动触发列存立即刷盘与 Compaction
/*+ ENGINE(OLAP) */   SELECT ...;       -- 强制指定走 DataFusion 列存引擎（便于压测与排障）
/*+ ENGINE(SQLITE) */ SELECT ...;       -- 强制指定走 SQLite 只读池
```

---

## 多语言原生客户端（零三方依赖）

连接串统一格式：`rustsql://[user[:password]@]host[:port]/database[?timeout_ms=5000&engine=auto|olap|sqlite]`

### Rust (`crates/rustsql-client`)

```rust
use rustsql_client::{Client, ClientPool};
use rustsql_common::{QueryParams, SqlValue};

let mut client = Client::connect("rustsql://root:root@172.16.1.1:6330/default").await?;
let res = client.query(
    "SELECT region, COUNT(*), SUM(amount) FROM orders WHERE year = ? GROUP BY region",
    QueryParams::Positional(vec![SqlValue::Integer(2026)]),
).await?;
```

### Go (`clients/go` — 标准 `database/sql` 驱动)

```go
import (
    "database/sql"
    _ "github.com/yuhuotech/rustsql/clients/go"
)

db, err := sql.Open("rustsql", "rustsql://root:root@172.16.1.1:6330/default")
rows, err := db.Query("SELECT region, COUNT(*), SUM(amount) FROM orders GROUP BY region")
```

### Python (`clients/python` — 标准 DB-API 2.0)

```python
from rustsql import connect

with connect("rustsql://root:root@172.16.1.1:6330/default") as conn:
    cur = conn.execute(
        "SELECT region, COUNT(*), SUM(amount) FROM orders WHERE year = :y GROUP BY region",
        {"y": 2026},
    )
    print(cur.last_engine, cur.last_elapsed_us, cur.fetchall())
```

### Node.js / TypeScript (`clients/node` — 纯标准库 ESM)

```js
import { RustSqlClient } from "./clients/node/index.mjs";

const client = await RustSqlClient.connect("rustsql://root:root@172.16.1.1:6330/default");
const res = await client.query(
  "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders GROUP BY region"
);
console.log(res.engine, res.elapsedUs, res.rows);
await client.close();
```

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
