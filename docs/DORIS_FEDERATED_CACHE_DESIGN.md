# RustSQL 库级 Doris 联邦只读缓存网关架构设计（`TYPE DORIS_CACHE`）

> **适用版本**：RustSQL `v0.2.x / v0.3.0`（100% 向后兼容存量本地 SQLite/HTAP 数据库、安全治理引擎 RBAC/RLS/CLS、MySQL/Native 双协议与 2+1 OpenRaft 集群）  
> **设计目标**：让 RustSQL 支持创建专用于对接上游只读 Apache Doris 数仓的**库级联邦只读缓存数据库（`TYPE DORIS_CACHE`）**，通过 **「安全治理前置 + `SHOW PARTITIONS` 版本感知 + L1 结果缓存 + L2 分区级纯 Parquet 列存按需缓存 + 部分命中代价门控混合执行」**，在不搬运全量冷数据、不依赖主键、不冲击 Doris FE 的前提下，将热点查询彻底卸载到 RustSQL 本地 DataFusion 多核列存引擎。

---

## 一、核心设计原则与边界

1. **库级物理隔离（零回归存量库）**：
   - 在 RustSQL 中新建独立逻辑库（如 `dw`）声明 `TYPE DORIS_CACHE` 并绑定 `rustsql.toml` 中的命名上游 Doris 数据源；
   - 存量业务库（`platform`、`meris`、`huifu`、`kezi` 等）完全走原 SQLite + Columnar 路径，零性能损耗、零行为变化；
   - 联邦库本身强制只读（禁止 `INSERT/UPDATE/DELETE/COPY`），暂不做跨库本地表↔Doris 联邦表 JOIN；需要联查的维度/配置可直接在 Doris 侧建模后纳入联邦库，或建于同一联邦库内通过共享视图组织。
2. **凭据零明文进 SQL 与审计日志**：
   - 上游 Doris 地址、只读账号密码以及可选内网 COS/S3 导出凭证统一配置在 `rustsql.toml` 的 `[[upstreams]]` 命名数据源段落；
   - 管理 SQL 仅引用名称（如 `upstream = 'doris_prod_ro'`），绝不在 DDL、Raft 日志或 `audit.log` 中出现明文密钥。
3. **轻量零行元数据存根 + 纯列存本地缓存**：
   - 联邦库仅在 `<data_dir>/<db>/main.db` 保存极轻量的表结构存根（0 行表 DDL）、用户 `CREATE VIEW` 定义与 `_rustsql_federated_*` 元数据表（< 1 MB）；
   - **所有真实数据绝不写入 SQLite 行存**，从而 100% 原生复用现有 `SecurityManager`（`DbSchemaProvider`）、`DESCRIBE`、`SHOW TABLES`、`information_schema`、`PREPARE` 与 OpenRaft 集群元数据快照，同时彻底消除 SQLite B-Tree 写入与 WAL 膨胀瓶颈。
4. **统一 RustSQL SQL 语法入口**：
   - 上层 AI / BI / SDK 统一使用 RustSQL 既有 SQL 语法；本地 L2 命中直接由 DataFusion 执行，透传上游时通过确定性 `RustSQL(SQLite) AST → Doris(MySQL)` 单向翻译器覆盖全部业务分析高频 SQL 用法。

---

## 二、总体架构

```mermaid
flowchart TB
    CLIENT["客户端统一入口（零改造）\nAI CLI / MCP / API / Navicat / BI\nNative :6330 · MySQL :3307"]

    subgraph RUSTSQL["RustSQL 进程（DatabaseManager 按库分流）"]
        LOCAL["存量本地库（Local）\nSQLite WAL + 实时 Parquet"]

        subgraph FED["Doris 联邦缓存库（TYPE DORIS_CACHE，如 dw）"]
            SEC["1. SecurityManager 安全治理前置\nRBAC 表权 / 视图递归展开 / RLS 行过滤 / CLS 脱敏\nCURRENT_USER() / CURRENT_ATTR() 折叠为常量"]
            META["轻量元数据存根 (main.db < 1MB)\n白名单映射 · 列结构快照 · 分区 VisibleVersion\n(2+1 集群由 OpenRaft 复制元数据，不复制缓存数据)"]
            ROUTE{"2. 智能路由与代价门控"}

            L1["L1 查询结果缓存\nKey = 改写SQL + 参数 + 涉及分区版本\nValue = ZSTD Arrow IPC (≤10MB)"]
            L2["L2 分区级纯 Parquet 列存缓存\n直挂 DataFusion ColumnarStore\n(本地 NVMe · W-TinyLFU/热度准入 + LRU 水位淘汰)"]
            TRANS["RustSQL AST → Doris SQL 翻译器\n表名映射 + 函数改写 + 分区/谓词下推"]
            HYBRID["DataFusion HybridTableProvider\nUnionExec(本地 ParquetExec + 远端精准分区下推)"]
            SF["Single-Flight 单飞合并 + 上游并发限流熔断"]

            BG["后台协同守护\n① VersionWatcher (10~30s SHOW PARTITIONS)\n② SchemaWatcher (自动同步上游表结构)\n③ CacheLoader (热分区错峰加载 · 流式/COS EXPORT)\n④ CacheGC (磁盘水位 LRU + TTL + 引用回收)"]
        end
    end

    subgraph DORIS["上游只读 Doris 3.0.9 集群"]
        FE["Doris FE\nSHOW PARTITIONS (<10ms) / information_schema"]
        BE["Doris BE\n透传 SQL 执行 / 并行 EXPORT Parquet → COS"]
    end

    CLIENT --> LOCAL
    CLIENT --> SEC --> ROUTE
    META -.-> SEC & ROUTE & BG
    ROUTE -->|"L1 命中 (<1ms)"| L1
    ROUTE -->|"100% L2 命中"| L2
    ROUTE -->|"部分命中且缺口可控"| HYBRID
    HYBRID --> L2
    HYBRID --> TRANS
    ROUTE -->|"未命中 / 大缺口聚合适配"| TRANS
    TRANS --> SF --> BE
    BG --> FE & BE
    BG -.-> L1 & L2
```

---

## 三、配置文件与动态管理 DDL 规范

### 3.1 `rustsql.toml` 命名上游数据源配置

```toml
[[upstreams]]
name = "doris_prod_ro"
kind = "doris"                        # 目前支持 doris
host = "10.0.0.10"
port = 9030
username = "doris_readonly"
password = "your-readonly-password"   # 或通过 env:DORIS_RO_PASS 环境变量注入
tls = false
connect_timeout_ms = 5000
query_timeout_ms = 30000
max_pool_size = 16
# 可选：启用 Doris BE 并行 EXPORT Parquet 到内网 COS/S3 加速大分区 L2 拉取
[upstreams.cos_export]
enabled = false
endpoint = "https://cos.ap-shanghai.myqcloud.com"
region = "ap-shanghai"
bucket = "rustsql-doris-cache"
prefix = "doris-cache/"
access_key = "env:COS_AK"
secret_key = "env:COS_SK"
```

### 3.2 联邦库与动态表管理 DDL（管理员权限）

```sql
-- 1. 创建 Doris 联邦缓存库（仅引用 rustsql.toml 中的命名上游）
CREATE DATABASE IF NOT EXISTS dw TYPE DORIS_CACHE WITH (
    upstream = 'doris_prod_ro',
    version_poll_secs = 15,            -- 分区 VisibleVersion 探针间隔
    schema_sync_secs = 300,            -- 自动表结构同步间隔
    max_upstream_concurrency = 16,     -- 透传上游最大并发数
    l1_max_memory_mb = 512,            -- L1 结果缓存内存上限
    l1_max_result_mb = 10,             -- 单条结果进 L1 的最大体积
    l2_max_disk_gb = 200,              -- L2 分区 Parquet 磁盘硬上限
    partial_hit_max_rows = 500000,     -- 部分命中走混合执行的最大未命中估算行数
    partial_hit_max_partitions = 3     -- 部分命中走混合执行的最大缺口分区数
);

-- 2. 动态调整库级参数（热生效）
ALTER DATABASE dw SET (
    version_poll_secs = 10,
    l2_max_disk_gb = 300,
    max_upstream_concurrency = 24
);

-- 3. 动态添加联邦映射表（白名单，支持不同 Doris 库映射到同一 RustSQL 联邦库）
-- 3a. 分区大事实表（按月分区自动热度晋升进 L2）
ALTER DATABASE dw ADD TABLE IF NOT EXISTS dwd_order_sku_sale_detail_1h
FROM dw_dwd.dwd_order_detail
WITH (
    cache_mode = 'l2_partition',       -- l1_only | l2_full | l2_partition | l2_latest_snapshot
    admit_hits = 2,                    -- 24h 内命中满 2 次晋升 L2
    max_partition_gb = 2.0,            -- 单分区超限拒绝进 L2
    refresh_policy = 'hot_async',      -- hot_async | lazy
    hot_partitions = 3,                -- 最近 3 个非空分区视为热区
    ttl_days = 7                       -- 温分区 7 天无人查自动淘汰
);

-- 3b. 小维表/轻宽表（首次查询即整表缓存，常驻免淘汰）
ALTER DATABASE dw ADD TABLE IF NOT EXISTS dim_org_department
FROM dw_dim.dim_department
WITH (
    cache_mode = 'l2_full',
    pinned = true,
    refresh_policy = 'hot_async'
);

-- 3c. 每日全量切片快照表（仅缓存最新 dt 切片，历史日期查询直通 Doris）
ALTER DATABASE dw ADD TABLE IF NOT EXISTS dwd_org_employee_df
FROM dw_dwd.dwd_employee_df
WITH (
    cache_mode = 'l2_latest_snapshot',
    snapshot_column = 'dt',
    refresh_policy = 'hot_async'
);

-- 3d. 超大原文表 / 无分区冷表（仅启用 L1 结果缓存，绝不拉底表）
ALTER DATABASE dw ADD TABLE IF NOT EXISTS call_transcript_hist
FROM ai_inspector_hist.call_transcript_hist
WITH (cache_mode = 'l1_only');

-- 4. 动态修改表策略 / 移除表（移除时自动清理 L1/L2 缓存与元数据存根）
ALTER DATABASE dw ALTER TABLE dwd_customer_df SET (cache_mode = 'l2_full', pinned = false);
ALTER DATABASE dw DROP TABLE IF EXISTS call_transcript_hist;

-- 5. 运维观测与即时触发
SHOW RUSTSQL FEDERATED STATUS;
SHOW RUSTSQL FEDERATED TABLES;
SHOW RUSTSQL FEDERATED PARTITIONS dwd_order_sku_sale_detail_1h;
REFRESH DORIS SCHEMA dw [dwd_order_sku_sale_detail_1h];
REFRESH DORIS VERSION dw [dwd_order_sku_sale_detail_1h];
WARMUP TABLE dw.dwd_order_sku_sale_detail_1h [PARTITION (p202612, p202611)];
EVICT CACHE dw [dwd_order_sku_sale_detail_1h [PARTITION (p202601)]];
```

---

## 四、六大核心缓存机制与自动表结构同步

### 4.1 上游刷新感知（`VersionWatcher`）
- 每 `version_poll_secs` 对联邦库白名单表批量执行 `SHOW PARTITIONS FROM <src_db>.<src_table>`（纯 FE 内存，单表 `< 10ms`，0 BE 扫描）。
- 提取每个分区的 `(partition_name, range_lo, range_hi, visible_version, visible_version_time, row_count, data_size_bytes)`，无锁原子更新 `ArcSwap<FederatedRuntimeState>`。
- 对 `l2_latest_snapshot` 表，仅在 `visible_version` 变化时查询一次 `SELECT CAST(MAX(<snapshot_col>) AS STRING)` 锁定最新快照值 `latest_snapshot_val`。
- 带 `/*+ CONSISTENCY(STRONG) */` 的查询在路由前实时核验涉及表的 `SHOW PARTITIONS`，保证零延迟强一致。

### 4.2 自动同步表结构（`SchemaWatcher`）
- 每 `schema_sync_secs`（及添加表或遇上游列不匹配时即时触发）批量读取 Doris `information_schema.columns`（按上游库分批）与 `SHOW CREATE TABLE`（获取分区键及模型）：
  1. **新增列**：原地重建零行 SQLite 存根表 + 更新内存列清单，已有未过期 L2 Parquet 分区读新列自动补 `NULL`（上游刷新分区时 `VisibleVersion` 变更自然补齐）；
  2. **兼容类型扩宽**（`INT → BIGINT`、`VARCHAR` 变长等）：更新存根列类型，DataFusion 读取旧 Parquet 自动安全 Cast；
  3. **删列 / 改列名 / 不兼容改类型**：递增 `schema_epoch`，立即清空该表 L1 缓存与旧 `schema_epoch` 的 L2 分区；若被删列挂有 RLS/CLS 策略，既有 `SHOW RUSTSQL ORPHAN POLICIES` 自动检出，查询按 **Fail-Closed** 拦截；
  4. **上游删表或暂时失联**：**绝不自动删除本地注册表与安全策略**，仅标记 `status = UPSTREAM_MISSING / UNREACHABLE` 并告警。

### 4.3 L1 + L2 缓存准入、更新与淘汰闭环
- **L1（结果缓存）**：键 = `(normalized_governed_sql, canonical_params, sorted[(table, partition_versions_digest)])`；支持内存 LRU + 磁盘溢写，内置 **Single-Flight** 合并并发相同查询，杜绝缓存击穿。
- **L2（纯 Parquet 分区列存缓存）**：
  - 每个分区目录 `<data_dir>/<db>/cache/l2/<table>/<partition>/v<ver>/` 存放标准 ZSTD Parquet 段文件（含 PageIndex 与 Min/Max ZoneMap），**不写入 SQLite `main.db`**；
  - 仅加载**完整分区、全列**（绝不把带 `WHERE` 过滤的在线透传结果错写进 L2）；
  - 加载通道支持 **通用流式通道（MySQL 流式读 → `StreamingSegmentWriter` 写 Parquet）** 与 **COS 并行 `EXPORT` 快通道（配置 `cos_export` 时大分区优先走 Doris BE 并行直写 Parquet）**；
  - **失效 vs 更新分离**：版本递增瞬间逻辑标 `STALE` 并清相关 L1（绝不脏读）；仅对 `hot_async` 热分区/常驻表加入后台有界错峰队列（带 `refresh_cooldown_secs` 防抖与 Single-Flight）；温/冷历史分区实行 `lazy` 策略，只标失效不盲目重拉；
  - **淘汰与 GC**：全局监控 `l2_max_disk_gb`，超 85% 按 `LRU + 热度` 淘汰非 `pinned` 分区至 70%；超过 `ttl_days` 无人访问或 `STALE` 超过 24h 的物理文件自动清理；旧版本 Parquet 通过 `Arc` 引用计数安全 `unlink`。

### 4.4 路由与「部分命中」代价门控执行
1. **安全治理前置**：所有 SQL 必须先经 `SecurityManager::govern_and_rewrite_sql` 校验表权、展开视图、注入 RLS/CLS 并将 `CURRENT_USER()`/`CURRENT_ATTR()` 折叠为静态常量。
2. **L1 结果缓存命中** → `< 1ms` 直接返回。
3. **AST 分区裁剪**：从 `WHERE` 谓词中提取分区列（通常为 `dt`）的范围条件（`=`, `IN`, `BETWEEN`, `>=`, `>`, `<=`, `<`, `AND/OR`），精确计算出命中的 Doris 分区集合 `P_hit`（对于 `l2_latest_snapshot` 表，仅当谓词静态等价于 `snapshot_col = latest_snapshot_val` 时判定可命中本地）。
4. **三路分流**：
   - **100% 命中 L2**：所有涉及表和 `P_hit` 分区均 `CACHED & FRESH` → **100% 走本地 DataFusion 执行**（0 压 Doris）；
   - **部分命中且满足代价门控**（未命中分区估算总行数 ≤ `partial_hit_max_rows` 且缺口分区数 ≤ `partial_hit_max_partitions`）→ 构造 DataFusion **`HybridFederatedTableProvider`**：本地分区走 `ParquetExec`，缺口分区走 `DorisRemotePartitionExec`（带列裁剪 + 谓词下推 + `PARTITION(...)` 限定），底层通过 **`UnionExec`** 合并后再统一执行 `GROUP BY` / `COUNT(DISTINCT)` / `JOIN` / 窗口函数，保证口径 100% 精确；
   - **全部未命中 / 含 `l1_only` 表 / 缺口过大超过代价门控** → 整条已安全改写的 SQL 经 AST 翻译器转成 Doris SQL，经 **Single-Flight + 上游并发信号量限流** 透传给 Doris 执行，结果 ≤ `l1_max_result_mb` 时写入 L1，同时给命中分区热度 `+1`。

---

## 五、RustSQL → Doris AST 语法翻译白名单

覆盖高频分析函数与 SQLite/MySQL 兼容语法：

| 类别 | RustSQL (SQLite) 语法 | Doris SQL 翻译结果 |
| :--- | :--- | :--- |
| 表名与引号 | 逻辑表 `tbl`、双引号 `"col"` | `` `src_db`.`src_tbl` ``、反引号 `` `col` `` |
| 字符串拼接 | `a \|\| b`（连续拼接展开） | `CONCAT(a, b, ...)` |
| 条件与空值 | `IFNULL(a, b)`、`IIF(c, a, b)`、`COALESCE`、`NULLIF`、`IF`、`GREATEST`、`LEAST`、`MAX(a,b)`/`MIN(a,b)`（多参标量） | `IFNULL` / `IF` / `COALESCE` / `NULLIF` / `GREATEST` / `LEAST` |
| 布尔聚合 | `SUM(expr = val)` / `SUM(a > 0 AND b = 1)`、`TOTAL(x)`、`COUNT(DISTINCT ...)`、`agg(...) FILTER (WHERE cond)` | `SUM(IF(cond, 1, 0))`、`COALESCE(SUM(x), 0.0)`、`agg(CASE WHEN cond THEN ... END)` |
| 日期与时间 | `strftime(fmt, expr)`、`date('now', ...)`、`date(expr)`、`datetime(expr)`、`unixepoch(expr)`、`julianday(expr)`、`DATE_FORMAT`、`DATE_ADD`、`DATE_SUB`、`DATEDIFF`、`TIMESTAMPDIFF`、`NOW()`、`CURDATE()`、`CURRENT_DATE` | `DATE_FORMAT`（映射 `%f`→`%f`、`%Y-%m-%d` 等）、`DATE_ADD`/`DATE_SUB`/`CURDATE()`/`TO_DATE`/`UNIX_TIMESTAMP`/(东八区对齐) |
| 字符串与正则 | `SUBSTR`/`SUBSTRING`、`INSTR`、`REPLACE`、`TRIM`/`LTRIM`/`RTRIM`、`LOWER`/`UPPER`、`LENGTH`、`LEFT`/`RIGHT`、`LPAD`/`RPAD`、`REVERSE`、`CONCAT`/`CONCAT_WS`、`SPLIT_PART`、`GROUP_CONCAT(x, sep)`、`REGEXP`/`REGEXP_EXTRACT`/`REGEXP_REPLACE`、`GLOB`、`COLLATE NOCASE` | 对应 Doris 原生函数（`GROUP_CONCAT(x SEPARATOR sep)`、`GLOB` 转正则、`COLLATE NOCASE` 剥离或 `LOWER` 对齐） |
| JSON | `json_extract(doc, path)`、`doc -> path`、`doc ->> path`、`json_valid`、`json_array_length`、`json_type` | `json_extract` / `json_extract_string` / `json_valid` / `json_length` / `json_type` |
| 数值与窗口 | `ROUND`/`FLOOR`/`CEIL`/`ABS`/`LOG`/`SQRT`/`POW`/`RANDOM()`、`ROW_NUMBER`/`RANK`/`DENSE_RANK`/`LAG`/`LEAD` | 原生透传（`RANDOM()`→`RAND()`） |
| 类型转换 | `CAST(x AS INTEGER/INT/BIGINT/REAL/DOUBLE/FLOAT/TEXT/VARCHAR/CHAR/STRING/DECIMAL/DATE/DATETIME)` | 映射为 Doris 类型（`INTEGER→BIGINT`、`REAL→DOUBLE`、`TEXT/CHAR→STRING`） |
| 分页与子句 | `LIMIT n OFFSET m` / `LIMIT m, n`、`WITH [RECURSIVE]` | Doris 3.0 原生支持 |
| 不可等价翻译 | `FTS5 MATCH`、`vec_cosine_similarity`、SQLite 独有扩展 | **Fail-Fast 明确报错**，绝不静默返回偏差口径 |

---

## 六、集群与代码模块组织

- **OpenRaft 2+1 集群兼容**：
  - `ClusterCommand` 新增 `CreateFederatedDatabase` 与 `ExecFederatedAdmin`（复制联邦库创建、动态表增删改与参数调整），经 Raft 确定性重放到全部节点；
  - `voter` 节点只保存元数据存根，不连接 Doris、不启动后台拉取线程、不建 L1/L2 缓存；
  - 各 `data` 节点独立运行本地 L1/L2 缓存与 `VersionWatcher`/`SchemaWatcher`。
- **代码模块划分（`crates/rustsql-engine/src/federated/`）**：
  - `mod.rs`：联邦库主协调器 `DorisFederatedDatabase`（查询执行、状态统计、优雅关闭）
  - `ddl.rs`：联邦库/表管理 DDL 与运维命令解析器
  - `catalog.rs`：`_rustsql_federated_*` 元数据持久化、零行 SQLite 存根维护、表结构 Diff
  - `doris_client.rs`：基于 `mysql_async` 的只读 Doris 客户端、连接池、`SHOW PARTITIONS` / `information_schema` / 流式导出 / 可选 COS `EXPORT`
  - `doris_sql.rs`：RustSQL → Doris AST 翻译器与分区裁剪分析器
  - `l1_cache.rs`：L1 结果缓存（Arrow/SqlValue 序列化 + Zstd + Single-Flight + 版本失效）
  - `l2_cache.rs`：L2 分区级纯 Parquet 缓存管理、热度准入、`CacheLoader`、LRU/TTL 淘汰 GC
  - `hybrid_provider.rs`：DataFusion `HybridFederatedTableProvider`（本地 `ParquetExec` + 远端 `DorisRemotePartitionExec` 的 `UnionExec` 混合执行）
  - `watcher.rs`：`VersionWatcher` + `SchemaWatcher` + `CacheGC` 后台任务
