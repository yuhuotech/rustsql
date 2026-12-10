# RustSQL 全面代码审查报告（Code Review）

> **审查范围**：全仓库 7 个 Rust Workspace Crate（`rustsql-common`、`rustsql-proto`、`rustsql-engine`、`rustsql-mysql`、`rustsql-server`、`rustsql-client`、`rustsql-cli`）、6 套多语言零依赖客户端 SDK（Go、Python、Node.js、Java、PHP、C/C++）以及配置、文档与 CI 发布流程（约 26,200 行源码）。  
> **审查维度**：目标实现完整度、正确性、安全与明显缺陷、性能问题、稳定性问题。  
> **状态**：全部 32 项审查发现（含 21 项 P0、10 项 P1/P2 及 1 项 Clippy 告警清零）已完成修复；Rust Workspace 与 5 套可运行多语言 SDK（Go / Python / Node.js / Java / C/C++）的明文与 CA 签名 TLS 端到端回归测试已全部通过（PHP SDK 因本机未安装 `php` 运行时，仅完成代码静态审查与用例补齐）。

---

## 1. 总体评估与目标实现完整度

RustSQL 的整体工程架构设计紧凑且定位清晰：单二进制内嵌真实 SQLite WAL 引擎负责 ACID 事务与 100% 方言兜底，进程内通过 `preupdate_hook` 同步至 Arrow Delta Buffer / Parquet 段并由 DataFusion 提供多核向量化分析加速，同时提供 `rustsql://` 原生二进制协议、MySQL Wire Protocol v10 兼容层以及 7 语言零外部依赖 SDK。现有 Rust 测试与 5 套可运行多语言基线测试（Go / Python / Node / Java / C/C++）在常规路径下均可编译通过。

对照 [README.md](../README.md) 与 [docs/DESIGN.md](./DESIGN.md) 的设计目标，完整度评估如下：

| 目标模块 | 初审状态 | 修复后达成状态与说明 |
| :--- | :--- | :--- |
| 单二进制 HTAP 双引擎（SQLite + Arrow/Parquet/DataFusion） | 存在多处 P0 正确性缺陷 | **已修复闭环**：修复 `WITHOUT ROWID`/非连续 rowid 幽灵删除、`ADD COLUMN DEFAULT` 补空、`VACUUM` 未重建、`SELECT *` 绕过脏列保护、0 行 batch 崩溃及多项 SQLite 语义偏差 |
| 并发写 Group Commit + 显式事务 + CDC | 存在死锁与 CDC 分裂隐患 | **已修复闭环**：新增高优控制通道消除 `session_closed` 死锁、引入 RAII `SessionGuard` 断连即时释放写锁、多语句逐条安全执行并修复显式事务/Savepoint/`ON CONFLICT ROLLBACK` 一致性 |
| 原生 `rustsql://` 协议与认证 / TLS | 存在 OOM DoS 与 DSN 缺陷 | **已修复闭环**：Zstd 解压与预分配增加 64 MiB 安全上界、支持 `tls=insecure` 与严格参数校验、`RowChunk` 增加 8 MiB 字节预算分块 |
| MySQL Wire Protocol v10 兼容层 | 缺 TLS 与库级隔离 | **已修复闭环**：接入 `CLIENT_SSL`/`SSLRequest` TLS 升级、`SHOW`/`information_schema` 全面按库级 RBAC 过滤并移入 `spawn_blocking`、多段包限长 64 MiB、补齐二进制混杂列编码与 `SERVER_STATUS_IN_TRANS` |
| 权限与安全（RBAC / 密码哈希） | 存在高危漏洞 | **已修复闭环**：禁止未知哈希前缀退化明文、基于 `sqlparser` AST + 写 `PRAGMA` 白名单统一拦截只读绕过、`CREATE/DROP DATABASE` 严格校验 `Admin` 与库级权限 |
| 7 语言零依赖客户端 SDK | 多端存在安全/内存/并发缺陷 | **已修复闭环**：逐端修复 Java TLS 主机名校验、Node 并发队列与 Worker 死锁、Python `isolation_level` 注入与线程安全、C/C++ 整数回绕/堆破坏/SQL 注入、PHP `FETCH_UNIQUE` 与 `fetchColumn(NULL)`、Go `withContext` 竞态等全部问题 |
| 进阶规划项（`delta.wal`、Arrow IPC 线传输） | 规划未落地 | 仍作为 `DESIGN.md` 规划演进项保留（当前掉电恢复通过重导差异表保障零丢数，各端均已显式拒收未协商的压缩/Arrow 帧标志防协议错乱） |

---

## 2. 审查发现清单（按模块与严重等级）

严重等级定义：
- **P0（阻断级）**：静默数据丢失/错误、越权/注入/MITM 等高危安全漏洞、内存破坏/Crash、OOM DoS 或永久死锁。
- **P1（高危级）**：协议失步、连接/锁/句柄泄漏、严重契约违规、高并发下明显稳定性或性能退化。
- **P2（中低危）**：边界瑕疵、诊断性不足、打包/类型声明不一致、静态检查告警。

---

### 2.1 服务端、协议与认证安全（`rustsql-common` / `rustsql-proto` / `rustsql-server` / `rustsql-mysql`）

| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **SRV-01** | **P0** | `crates/rustsql-common/src/auth.rs:19-140`<br>`config/rustsql.example.toml:40` | 1. `verify_mysql_native_password` 未识别 `sha256:` 前缀，落入 `else` 明文兜底分支，攻击者可直接把哈希字符串 `"sha256:..."` 当密码登录 MySQL；同理 `password_sha256_key` 将 `mysql_sha1:` 误作明文。<br>2. `rustsql:` 格式在空密码时 MySQL 客户端发 0 字节响应会被 `client_response.len() != 20` 误拒。<br>3. 示例配置注释仍写旧格式 `sha256:<hex>`。 | 显式拒绝跨协议未知哈希前缀（禁止退化明文）；`rustsql:` 校验支持识别空密码 SHA-1 双哈希；同步修正示例配置注释并补充单元测试。 | 已修复 |
| **SRV-02** | **P0** | `crates/rustsql-server/src/native.rs:298,424-435`<br>`crates/rustsql-mysql/src/server.rs:369-385`<br>`crates/rustsql-engine/src/manager.rs:389-429` | 1. 原生与 MySQL 的只读权限判断均基于简单前缀匹配，允许 `WITH cte AS (...) DELETE/INSERT/UPDATE`、`SELECT 1; DROP TABLE ...` 多语句、带注释写 SQL、以及无 `=` 的写 `PRAGMA`（如 `PRAGMA wal_checkpoint(TRUNCATE)`、`PRAGMA optimize`）绕过 `readonly` 限制。<br>2. `DatabaseManager::execute` 对 `CREATE DATABASE` / `DROP DATABASE` 未校验 `user.role.is_admin()` 与 `can_access_db()`，普通 `readwrite` 用户可越权删除任意数据库！ | 抽离统一的 SQL 权限分析函数（依托 `sqlparser` AST + 多语句检测 + 白名单只读 `PRAGMA`），原生与 MySQL 端口共用；将 `CREATE/DROP DATABASE` 严格限制为 `Admin` 且具备目标库权限；`OPTIMIZE TABLE` 限制非只读用户。 | 已修复 |
| **SRV-03** | **P0** | `crates/rustsql-proto/src/codec.rs:93-98,300-326,509-526`<br>`crates/rustsql-mysql/src/packet.rs:76-104` | 1. `codec.rs` 使用 `zstd::stream::decode_all` 解压无上限，几十 KB 恶意 Zstd 帧可膨胀至数 GB 导致服务端 OOM。<br>2. `decode_payload` 直接用不可信 `u32` 调用 `Vec::with_capacity`，20 字节帧可触发超大分配 Panic。<br>3. MySQL `PacketStream::read_packet` 对连续 `0xFFFFFF` 多段包无总大小上限，可被恶意客户端打爆内存。 | Zstd 解压增加严格 `MAX_PAYLOAD_LEN`（64 MiB）上限（`take(MAX_PAYLOAD_LEN + 1)`）；所有 `Vec::with_capacity` 按剩余字节数计算安全上界；MySQL 读包限制总长 `<= 64 MiB`（与 `@@max_allowed_packet` 一致）。 | 已修复 |
| **SRV-04** | **P0** | `crates/rustsql-server/src/native.rs:18-283`<br>`crates/rustsql-mysql/src/server.rs:29-327` | 1. 原生与 MySQL 连接处理仅在函数末尾调用 `mgr.session_closed(session_id)`；若连接在显式事务中因网络断连/I/O 错误提前 `?` 返回，事务不会立刻回滚，持续霸占单库 Writer 锁直至 `tx_timeout_ms`（默认 30s）。<br>2. 认证握手阶段无超时，慢连接可永久占满 `max_connections`。 | 引入 RAII `SessionGuard`（`Drop` 必调 `mgr.session_closed(session_id)`）；为连接认证握手及 TLS 握手增加固定超时（如 15s）。 | 已修复 |
| **SRV-05** | **P1** | `crates/rustsql-mysql/src/compat.rs:15-282,631-765`<br>`crates/rustsql-mysql/src/server.rs:153,338` | 1. `SHOW DATABASES`、`SHOW TABLES/COLUMNS/CREATE TABLE/INDEX/TABLE STATUS FROM <other_db>` 与虚拟 `information_schema` 均未检查 `user.can_access_db()`，受限账号可窥探其他库的库表元信息。<br>2. `query_virtual_information_schema` 在 Tokio async 线程同步打开磁盘 SQLite 执行，阻塞异步运行时。<br>3. `CONNECTION_ID()` 硬编码为 `1`，未返回真实 `session_id`。 | 向 `intercept_mysql_compat` 传入 `&UserConfig` 与 `session_id`，所有 `SHOW` 与 `information_schema` 严格按 `user.can_access_db` 过滤/校验；`query_virtual_information_schema` 移入 `spawn_blocking` 执行；返回真实 `session_id`。 | 已修复 |
| **SRV-06** | **P1** | `crates/rustsql-server/src/lib.rs:32-172`<br>`crates/rustsql-server/src/native.rs:15,136,177-220,374-390`<br>`crates/rustsql-common/src/config.rs:44-62` | 1. MySQL 监听器未接入 `tls_acceptor`（不支持 MySQL `CLIENT_SSL`/`SSLRequest` 升级），与 README 宣称的“服务端统一 TLS”不符。<br>2. `send_query_result` 仅按 `ROW_CHUNK_SIZE=4096` 行切块，单块大 TEXT/BLOB 易超 64 MiB 帧上限导致报错。<br>3. 连接级 `prepared` map（原生与 MySQL）无数量上限，`UseDb` 切库未清理旧库预编译语句。<br>4. `Config::validate()` 遗漏对 `group_commit_max_batch`、`flush_max_rows`、`compact_delete_ratio`、`default_database` 等关键参数合法性校验。<br>5. `RunningServer::shutdown()` 未通知/等待活跃连接退出。 | 在 `rustsql-mysql` 实现 `CLIENT_SSL`/`SSLRequest` TLS 升级并在 `rustsql-server` 接入 `tls_acceptor`；`RowChunk` 增加字节预算分块（如每块上限 8 MiB 且单行超大保护）；限制单连接最大预处理句柄数（如 1024）并在 `UseDb`/`COM_INIT_DB` 清理；补齐 `Config::validate()`；`shutdown` 广播并短时排空活跃连接。 | 已修复 |
| **SRV-07** | **P1** | `crates/rustsql-proto/src/dsn.rs:4-105`<br>`crates/rustsql-mysql/src/binary_result.rs:155-189`<br>`crates/rustsql-mysql/src/server.rs:402` | 1. `Dsn::parse` 将 `?tls=insecure` 静默解析为 `TlsMode::Off`（与 README 冲突），且未知 `tls` 值静默变明文，`database` 未做 percent-decode。<br>2. MySQL 二进制结果集在列亲和为 `INTEGER`/`REAL` 但行值为弱类型 `Text`/`Blob` 时写出变长字符串，与列定义固定 8 字节冲突导致客户端流错位。<br>3. MySQL 响应未根据事务状态设置 `SERVER_STATUS_IN_TRANS`（`0x0001`）。 | `TlsMode` 增加 `Insecure` 枚举，拒绝未知 `tls` 取值并对 `database` 解码；`binary_result` 严格按列声明的二进制布局编码或对混杂列使用 `MYSQL_TYPE_VAR_STRING`；正确设置 `SERVER_STATUS_IN_TRANS`。 | 已修复 |

---

### 2.2 核心引擎、列存与 OLAP（`rustsql-engine`）

| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **ENG-01** | **P0** | `crates/rustsql-engine/src/columnar/table.rs:414-434`<br>`crates/rustsql-engine/src/columnar/segment.rs:150,160` | **静默数据丢失**：`apply_changes` 仅凭 `enc >= seg_min && enc <= seg_max` 就往旧 Segment 的 `deleted` 位图插入已删 rowid，未校验该 rowid 是否真的属于该段。在 `WITHOUT ROWID` 表（FNV-1a 哈希几乎铺满全 64 位区间）或非连续 rowid 段上，其他段的删除会不断塞进 `seg.deleted`，一旦 `seg.deleted.len() >= seg.meta.row_count`，`seg.live_rows()` 归零，`read_projected` 直接跳过该段——**整段存活数据从 OLAP 查询中凭空消失**！ | 为 `SegmentEntry` 增加精确的 `rowids: OnceLock<Arc<RoaringTreemap>>`（写段/重建/合并时直接填充，冷重启仅当删除范围命中 `[min, max]` 时懒加载该段单列 `__rustsql_rowid__`），删除标记只取 `&seg_rowids & &deleted_old_rowids` 精确交集，确保 `seg.deleted` 永远是 `seg.rowids` 的真子集。 | 已修复 |
| **ENG-02** | **P0** | `crates/rustsql-engine/src/columnar/mod.rs:239-265`<br>`crates/rustsql-engine/src/columnar/segment.rs:377-378`<br>`crates/rustsql-engine/src/sqlite_util.rs:346-391` | **静默数据错误**：<br>1. `ALTER TABLE ADD COLUMN ... DEFAULT <非 NULL>` 走热路径 `apply_add_columns`，但旧 Parquet 段读取时固定用 `new_null_array` 填 `NULL`，导致 OLAP 与 SQLite 结果不一致。<br>2. `VACUUM`（会重排非 `INTEGER PRIMARY KEY` 表 `_rowid_`）或同事务 `DROP TABLE` + 同结构 `CREATE TABLE` 均不改变列清单，`is_same_columns` 返回 `true` 跳过重建，导致列存保留幽灵旧行或 rowid 错位。 | 在 `TableSchemaInfo` 增加 `rootpage: i64`；`is_pure_append_columns` 仅当新增列无非空 `DEFAULT` 且 `rootpage` 未变时允许零重写热同步，否则触发安全重建；Writer 执行 `VACUUM` 后强制触发全库列存重建。 | 已修复 |
| **ENG-03** | **P0** | `crates/rustsql-engine/src/router.rs:176-188,343-360,578-590` | **脏列保护绕过**：`analyze_and_rewrite_for_olap` 用 `visitor.referenced_cols.is_empty()` 判断是否 `SELECT *`。当查询为 `SELECT * FROM mixed WHERE id > 1` 时，`referenced_cols` 为 `{"id"}`（非空）且不含脏列 `score`，从而绕过脏列回退直接走 OLAP，对 `score` 返回错误的 `NULL`！ | 在 `OlapRewriteVisitor` 中通过访问 `SelectItem::Wildcard` / `QualifiedWildcard` 显式追踪 `has_wildcard: bool`；当 `has_wildcard` 为真或 `referenced_cols.is_empty()` 时，若引用表存在任何脏列立即回退 SQLite。 | 已修复 |
| **ENG-04** | **P0** | `crates/rustsql-engine/src/writer.rs:173-177,421-472,576-688,721-775` | **Writer 死锁与 CDC 一致性缺陷**：<br>1. `WriterHandle::session_closed` 在 async 任务里对有界队列同步调用 `self.tx.send()`，写队列满时会阻塞 Tokio worker 线程甚至引发死锁。<br>2. `execute_standalone` 执行多语句（非显式事务）中途失败时，`staged.clear()` 会丢弃前序已自动提交语句的 CDC，导致 SQLite 与列存永久不一致。<br>3. 显式事务中多语句提交（`INSERT ...; COMMIT;`）或 `SAVEPOINT` 开启的顶层事务经 `RELEASE` 提交时，因 `is_commit_sql` 为假漏更新 `committed_seq`；反之 `COMMIT` 失败时 `current_seq` 已提前自增。<br>4. `update_savepoint_marks` 用 `sql.split(';')` 未跳过字符串/注释且多语句共享 `pre_exec_mark`。<br>5. `execute_group_commit` 未检测批内语句触发 `ON CONFLICT ROLLBACK` 提前结束整批事务。 | 1. 增加独立无界高优先级控制通道或原子中止集合供 `session_closed` 非阻塞唤醒 Writer。<br>2. `execute_standalone` 遇到无显式 `BEGIN` 的多语句报错且处于 autocommit 时，将已触发的 `staged` 或受影响表标记重建（或按语句拆分安全执行），杜绝静默分裂。<br>3. 在事务真正提交后（`conn.is_autocommit()` 由 `false` 变为 `true` 且 `res.is_ok()`）才安全落盘 `committed_seq`（或在提交前用独立逻辑保证失败不污染 `current_seq`），并处理顶层 `SAVEPOINT`/`RELEASE`。<br>4. 词法级扫描 `SAVEPOINT`/`ROLLBACK TO`/`RELEASE`（跳过引号与注释）。<br>5. `execute_group_commit` 每条语句后检查 `conn.is_autocommit()`，若被 `ON CONFLICT ROLLBACK` 中止则安全重启剩余批或降级单条回放。 | 已修复 |
| **ENG-05** | **P0** | `crates/rustsql-engine/src/olap/sqlite_udfs.rs:120-126,160-172,340-428,1011-1030`<br>`crates/rustsql-engine/src/router.rs:143-157,372-378,403-420`<br>`crates/rustsql-engine/src/sqlite_util.rs:176-227` | **OLAP 崩溃与 SQLite 语义偏差**：<br>1. `to_arrays` 在 `args.number_rows == 0` 时取 `.max(1)`，使标量参数展开为长度 1、列参数长度为 0，遍历直接越界 Panic。<br>2. 标量 `MAX(a, b)`/`MIN(a, b)` 改写为 `GREATEST`/`LEAST`，但 SQLite `MAX(0, NULL) = NULL` 而 DataFusion 返回 `0`。<br>3. `LIKE ... ESCAPE` 跳过 `ILIKE` 改写导致大小写敏感；`substr`/`substring` 负起点与 SQLite 语义相反；`parse_sqlite_datetime` 静默忽略未知修饰符（如 `+1 month`、`localtime`）且 `%W` 误用 `iso_week()`、负小数 `unixepoch` 截断错误。<br>4. `fallback_keyword_route` 将解析失败的 `WITH ... INSERT/UPDATE/DELETE` 及无 `=` 的写 `PRAGMA` 路由到只读池。<br>5. `sqlite_util` 绑定裸命名参数时硬加 `:`，导致 `@name`/`$name` 失败。 | 1. `to_arrays` 直接使用 `args.number_rows` 并正确处理 0 行 batch。<br>2. 注册精确对齐 SQLite NULL 传播语义的 `sqlite_scalar_max` / `sqlite_scalar_min` 与 `sqlite_substr` UDF。<br>3. `LIKE ... ESCAPE` 回退 SQLite；`parse_sqlite_datetime` 补全 `months`/`years` 及精确 `%W`/负小数 `unixepoch`，任何未支持修饰符返回 `Err` 触发 Auto 回退；补全 `value_is_truthy` 类型覆盖。<br>4. 修正 `fallback_keyword_route`（与统一写操作检测一致）。<br>5. `sqlite_util` 通过 `stmt.parameter_index` 自动匹配 `:k`/`@k`/`$k`。 | 已修复 |
| **ENG-06** | **P1** | `crates/rustsql-engine/src/columnar/segment.rs:108-147`<br>`crates/rustsql-engine/src/columnar/table.rs:261,517-643,739-826`<br>`crates/rustsql-engine/src/olap/provider.rs:59-121,184-281`<br>`crates/rustsql-engine/src/olap/context.rs:19-105`<br>`crates/rustsql-engine/src/manager.rs:70-102,274-278`<br>`crates/rustsql-engine/src/reader_pool.rs:26-111` | **性能与稳定性隐患**：<br>1. `SegmentEntry::with_deleted` 对共享 `Arc<RecordBatch>` 重复扣减缓存预算，单行更新即可驱逐热缓存。<br>2. `compact()` 全程持 `mutate_lock` 做磁盘读写压缩，阻塞全库写入数秒。<br>3. `rebuild_from_sqlite()` 在切换快照前即 `remove_dir_all`，破坏并发冷读。<br>4. `manifest.json` 绑定全库 `schema_version`，建任意无关表/索引导致大表重启全量重建。<br>5. `RustSqlColumnarExec` 整分区物化进 `Vec<RecordBatch>` 绕过内存上限，且含 `Inexact` filters 时不应下推 `limit`。<br>6. 驼峰/大写列名表在 DataFusion 下标识符归一化失败导致无法命中 OLAP；每次查询重复构造 UDF。<br>7. 后台维护线程 `JoinHandle` 未在 `shutdown`/`drop_database` 中 join。<br>8. `ReaderPool` panic 泄漏连接，`dump_sqlite_bytes` 纳秒文件名有碰撞风险。 | 1. 抽出引用计数 `CachedBatch`（Drop 时统一归还一次预算），`with_deleted` 零开销共享 `Arc`。<br>2. `compact()` 拆出 `compact_lock`，IO 与压缩在无 `mutate_lock` 下完成，最终提交瞬间合并期间增量删除。<br>3. `rebuild_from_sqlite()` 采用新段号写盘 + 原子切快照后再删旧段。<br>4. `TableManifest` 改存单表 schema 指纹（列定义 + `has_rowid` + `rootpage`）。<br>5. `provider.rs` 改为有界 `mpsc` 流式读取并仅在 `filters.is_empty()` 时下推 `limit`。<br>6. `OlapEngine` 缓存 UDF 实例，规范大小写列名映射（对齐 SQLite 大小写不敏感）。<br>7. 保存维护线程 `JoinHandle` 并在 `shutdown` 中 join。<br>8. `ReaderPool` 用 RAII Guard 归还连接，`dump_sqlite_bytes` 使用 `AtomicU64` 唯一命名。 | 已修复 |

---

### 2.3 Rust 客户端与 CLI（`rustsql-client` / `rustsql-cli`）

| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **CLI-01** | **P1** | `crates/rustsql-client/src/lib.rs:322-458,690-708,770-850,1091-1189`<br>`crates/rustsql-cli/src/main.rs:12-170` | 1. `ClientPool` 的 `PooledClient::drop` 用 `tokio::spawn` 异步归还连接，但 `_permit` 同步释放导致连接复用竞态、空闲池超限，且带未完成/待回滚事务的连接归还池会持续霸占服务端写锁。<br>2. `Client` 建连后所有读写无超时控制；`Message::Error` 忽略服务端 `code` 全映射为 `Sqlite`；不支持 `tls=insecure`。<br>3. `rustsql-cli` 不支持 `USE <db>` 切库、缺 `--ca-pem` 选项、表格列宽按字节计导致中文错位。 | `ClientPool.idle` 改用 `parking_lot::Mutex` 同步归还并丢弃脏事务/损坏连接；读写支持超时与 `TlsMode::Insecure`；按错误码精确映射 `RustSqlError`；改进 `update_tx_state`；`rustsql-cli` 支持 `USE <db>`、`--ca-pem` 与字符宽度对齐。 | 已修复 |

---

### 2.4 多语言客户端 SDK（Go / Python / Node.js / Java / PHP / C/C++）

#### Go SDK（`clients/go`）
| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **GO-01** | **P0** | `clients/go/driver.go:770-798` | `withContext` 取消监听 goroutine 未等待退出且无 deadline 时不清理 `SetDeadline(time.Time{})`，取消竞态可永久污染池中连接。 | 引入 `stopped` channel 同步等待监听 goroutine 退出，且退出前始终清理 deadline。 | 已修复 |
| **GO-02** | **P0** | `clients/go/driver.go:717-752,1103-1154` | 解包未校验 `colCount`/`rowCount` 上界，32 位平台 `int(uint32)` 负值绕过切片检查触发 OOM/Panic。 | 按剩余字节校验所有计数和长度，采用 `uint64` 无溢出比较。 | 已修复 |
| **GO-03** | **P0** | `clients/go/driver.go:190-202,241-259` | TLS DSN 漏 `tls=1`，对未知 `tls` 值静默降级明文；非法 `timeout_ms` 静默忽略且未用于 Auth 握手。 | 支持 `tls=1`，未知 `tls` 或非法 `timeout_ms` 显式报错；握手阶段自动应用 `cfg.timeout`。 | 已修复 |
| **GO-04** | **P1** | `clients/go/driver.go:362-488,704-768,805-845,980-1101` | 非 I/O 协议错误未置 `c.bad=true`；未拒收 `FLAG_COMPRESSED`/`FLAG_ARROW_IPC`、发帧未验 64 MiB 上限；`tx.Commit/Rollback` 先清 `inTx` 且 `ResetSession` 未复位 `UseDatabase`；`appendParams` 混用位置/命名参数静默错编、`time.Time` 丢亚秒精度；`stmt.Close` 无超时且 `stmt.execute` 未判 `closed`；`ColumnTypeNullable` 契约错与负索引 panic；`Backup` 整库入内存且缺 `Sync()`。 | 逐项加固：协议异常置 `c.bad=true`、校验 flags 与发帧长度、修正事务与 `ResetSession`、严格校验参数模式、保留 `time.Time` 亚秒精度、修复 `ColumnType*` 与 `stmt` 守卫、`Backup` 改为流式写盘并 `Sync()`。 | 已修复 |

#### Python SDK（`clients/python`）
| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **PY-01** | **P0** | `clients/python/rustsql/client.py:551,656-660,699-700` | `isolation_level` 未经白名单校验直接拼入 `f"BEGIN {self._isolation_level}"`，存在 SQL 注入漏洞。 | 在 `__init__` 与 setter 严格白名单校验（仅允许 `None`/`""`/`DEFERRED`/`IMMEDIATE`/`EXCLUSIVE`），非法抛 `ValueError`。 | 已修复 |
| **PY-02** | **P0** | `clients/python/rustsql/client.py:22,539,561-566,1007-1021` | 远程连接忽略 `check_same_thread=True` 且无并发锁，多线程共享直接撕裂协议帧。 | 记录创建线程 ID 在 `check_same_thread=True` 时严格校验；`check_same_thread=False` 时以 `threading.RLock` 串行化远程请求响应。 | 已修复 |
| **PY-03** | **P0** | `clients/python/rustsql/client.py:590-606` | TLS DSN 漏 `tls=1` 且未知 `tls` 值静默降级明文；`timeout_ms=0` 导致非阻塞崩溃。 | 支持 `tls=1` 与 `ca_pem`，未知 `tls` 或非法 `timeout_ms` 显式报错。 | 已修复 |
| **PY-04** | **P1/P2** | `clients/python/rustsql/client.py:120-248,297-487,561-633,668-872,1007-1027`<br>`clients/python/pyproject.toml:9` | 超时/异常后未关闭损坏连接致流错位；解包切片无边界校验、未验 `flags`/发帧上限；建连失败漏关 socket；`executemany` `finally` 覆盖原始异常；事务状态机多处失步（多语句、`ROLLBACK TO`、CTE、`autocommit.setter`）；`fetchmany` 负值倒退游标；`_pack_value` 不支持 `date`/`datetime` 及超大 `int` 抛 `struct.error`；`backup` 非原子覆盖且全量入内存；`iterdump` 过宽过滤；`Row` 重名列与 `__hash__` 契约缺陷；`Cursor.row_factory=None` 覆盖失效；`pyproject.toml` 声明 Python 版本偏低。 | 逐项修复所有连接失效清理、解包边界/flags 校验、事务状态词法追踪、`fetchmany`、日期/大整数处理、流式原子 `backup`、`Row` 与 `Cursor` 契约，并更新 `pyproject.toml`。 | 已修复 |

#### Node.js SDK（`clients/node`）
| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **NODE-01** | **P0** | `clients/node/index.mjs:154-238,346-423` | 异步 `RustSqlClient` 并发请求无串行队列，`Promise.all` 导致多帧交错与跨查询静默串数据。 | 引入串行 Promise 链锁，将每个“发帧 + 完整读响应”原子排队。 | 已修复 |
| **NODE-02** | **P0** | `clients/node/sync.mjs:1105-1179` | 嵌套事务回滚时 `exec("ROLLBACK TO SAVEPOINT ...")` 与 catch 块双重递减 `_txDepth`，破坏外层事务状态；且 `exec` 先改 `_txDepth` 后执行、`transaction(async)` 未拦截。 | 仅在 SQL 执行成功后按词法更新 `_txDepth`（排除 `ROLLBACK TO`），统一由 `transaction` 管理嵌套深度并拒绝返回 Promise 的事务函数。 | 已修复 |
| **NODE-03** | **P0** | `clients/node/sync.mjs:384-399,980-1003,1073-1095,1364-1383` | Worker `_rpc` 仅 `connect` 有超时、查询无限 `Atomics.wait`，且未监听 Worker `exit`/`error` 触发 `Atomics.notify`，异常时主线程永久死锁。 | 监听 `worker.on('exit'/'error')` 写 signal 并唤醒主线程；为 `_rpc` 增加超时控制并在超时后销毁连接；`close()` 安全限时退出。 | 已修复 |
| **NODE-04** | **P0** | `clients/node/index.mjs:161-208,261-262`<br>`clients/node/sync.mjs:174-212,290-291` | `FrameReader` 无 `MAX_PAYLOAD_LEN` 上限、每次 `data` 全量 `Buffer.concat`（O(n²) 拷贝）、魔数错只拒一个 waiter 且滞留大缓冲；TLS DSN 漏 `tls=1` 且未知值静默降级明文。 | 改用分片队列 + 首帧头校验魔数与 `<= 64 MiB` + 拒收 `FLAG_COMPRESSED`/`FLAG_ARROW_IPC` + 异常拒绝全部 waiters 并销毁 socket；严格校验 TLS DSN（支持 `tls=1` 与 `ca_pem`）。 | 已修复 |
| **NODE-05** | **P1/P2** | `clients/node/index.mjs` & `sync.mjs` & `index.d.ts` & `package.json` | IPv6 方括号致连接/SNI 失败；远程 BLOB 经 `postMessage` 退化为 `Uint8Array` 非 `Buffer`；`Date`/`Map`/`Set` 被当命名参数静默绑 `NULL`；本地 `returnArrays` 与 `.raw(false)`/`.expand(true)` 冲突；`lastInsertRowid` 超过 `2^53-1` 丢精度；解包缺边界校验；握手超时/socket 泄露与 `timeout_ms` 忽略；远程忽略 `readonly` 与 `unsafeMode` 误关外键；错误码混淆；`columns()` 失败永久缓存 `[]`；`backup` 临时文件碰撞；`RustSqlClient` 缺 `serialize()`；`index.d.ts` 与 `package.json` 声明不一致。 | 全面逐项修复并同步补齐 `index.d.ts` 与 `package.json`。 | 已修复 |

#### Java JDBC SDK（`clients/java`）
| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **JAVA-01** | **P0** | `clients/java/src/main/java/com/yuhuotech/rustsql/WireProtocol.java:264-279` | `SSLSocket` 未调用 `setEndpointIdentificationAlgorithm("HTTPS")`，**完全关闭服务端主机名/IP 校验**，存在 MITM 漏洞。 | 非 `insecure` 模式强制开启 `"HTTPS"` 端点标识校验，并剥离 IPv6 方括号。 | 已修复 |
| **JAVA-02** | **P1** | `WireProtocol.java` & `RustSqlConnection.java` & `RustSqlStatement.java` & `RustSqlPreparedStatement.java` & `RustSqlResultSet.java` & `RustSqlDatabaseMetaData.java` & `RustSqlDataSource.java` | TLS DSN 静默降级明文；未设 `SO_TIMEOUT` 与 `queryTimeout`/`networkTimeout`；反序列化缺边界校验与 `flags` 校验、I/O 异常后不关闭损坏连接；`urlDecode` 误将密码 `+` 变空格；`backup()` 写盘失败反而将半截文件覆盖目标且非流式；连接事务状态与 `WireProtocol` 元数据线程不安全；`setAsciiStream` 存成 BLOB、`ResultSet` 抛未检查异常、`sqlLikeMatch` 正则注入崩溃、`DataSource` 覆盖 URL `timeout_ms`、旧 `ResultSet` 未关、`getGeneratedKeys` 漏负 rowid、`DatabaseMetaData` 声明不一致及 URL 密码暴露。 | 全面逐项修复：`SO_TIMEOUT` 与超时断连、纯 RFC 3986 `%XX` 解码、流式原子 `backup`、事务状态加锁与 `volatile`、严格边界/flags 校验、完整修复 JDBC 契约与元数据列清单。 | 已修复 |

#### PHP PDO & SQLite3 SDK（`clients/php`）
| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **PHP-01** | **P0** | `clients/php/src/PDOStatement.php:216-226,234-244` | 1. PHP 中 `PDO::FETCH_UNIQUE (0x30000)` 包含 `PDO::FETCH_GROUP (0x10000)` 位，导致 `FETCH_UNIQUE` 分支永远不可达，且两者均未剥离第 0 列。<br>2. `fetchColumn()` 用 `$raw[$column] ?? false`，遇到 SQL `NULL` 返回 `false` 导致遍历提前截断丢行。 | 先判 `FETCH_UNIQUE` 再判 `FETCH_GROUP` 并剥离第 0 列（同步裁剪列元信息）；`fetchColumn` 改用 `array_key_exists`。 | 已修复（静态审查） |
| **PHP-02** | **P1/P2** | `WireClient.php` & `PDO.php` & `PDOStatement.php` & `SQLite3.php` & `SQLite3Stmt.php` & `SQLite3Result.php` & `composer.json` | `writeFrame` 每次循环 `substr($frame, $sent)` 引发 O(n²) 拷贝；解包缺边界/flags 校验且异常不断连；TLS DSN 静默降级明文、IPv6 `peer_name` 带方括号、`@stream_socket_client` 吞错、未限 TLS 1.2+；`bindParam`/`bindValue` 覆盖错乱与稀疏位置参数前移；预处理不更新事务状态；`SQLite3Result::columnType` 丢失 `BLOB` 类型；`SQLite3::open` 泄漏旧连接；本地 `PDO` 含 `:` 路径解析缺陷与本地 `backup` 遇已存在文件报错；流式原子 `backup`、超时区分与 64 位声明。 | 逐项修复固定块发送、边界/flags 校验与失败断连、TLS 校验与报错、绑定互斥与空槽补 `null`、保留单元格 wire type 供 `columnType` 使用、修复 `open()`/`PDO` 路径/流式备份等全部问题。 | 已修复（静态审查） |

#### C / C++ SDK（`clients/c`）
| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **C-01** | **P0** | `clients/c/src/rustsql.c:192-201,462,503-529,798,868,918-962,1024-1043,1081-1085,1142-1149,1187-1273` | 1. `rustsql_savepoint`/`release`/`rollback_to` 存在 SQL 注入与 256B 缓冲区截断。<br>2. 协议解码多处 `uint32_t` 加法回绕（`*pos + n > len`），恶意帧可触发超大堆越界读。<br>3. `rs_read_result_into` 存在 `calloc` NULL 解引用、列数不匹配堆越界写/释放、乘法溢出及半程内存泄漏。<br>4. `rustsql_bind_blob(NULL, >0)` 触发 `memcpy(NULL)` 崩溃。<br>5. `rustsql_step` 忽略全部 `rs_buf_*` 返回值，`rs_buf_reserve` 无溢出检查可死循环，`rs_ensure_named_slot` OOM 留空指针。 | 全部改用无回绕减法校验与 `SIZE_MAX` 溢出保护；动态转义构造 savepoint SQL；严格校验 `calloc`/`realloc`/`rs_buf_*` 与列数一致并在失败时彻底清理；修复 `bind_blob(NULL, >0)` 判空。 | 已修复 |
| **C-02** | **P0** | `clients/c/src/rustsql_sqlite3.c:55-60,76-134,155-164,323-325` | 1. `rsqlite3_free` 直接调 libc `free()`，但本地 `sqlite3_exec` 用 `sqlite3_malloc()` 分配 `*errmsg`，触发堆破坏 `SIGABRT`。<br>2. `rsqlite3_prepare_v2` 忽略 NUL 终止符无条件 `memcpy(..., nByte)` 导致越界读。<br>3. `rsqlite3_close` 在本地返回 `SQLITE_BUSY` 时仍 `free(db)` 引发泄漏与 UAF。 | `rsqlite3_exec` 本地分支转存 libc 拷贝并立即 `sqlite3_free` 原串（或统一分配器）；`rsqlite3_prepare_v2` 使用 `strnlen` 并扫描首语句 `pzTail`；`rsqlite3_close` 仅在关闭成功时 `free(db)`。 | 已修复 |
| **C-03** | **P1/P2** | `clients/c/src/rustsql.c:342,354-450,579-634,686-807,966-997,1249-1369,1415-1445`<br>`clients/c/include/rustsql.hpp:131-382` | 1. 写断连 socket 未屏蔽 `SIGPIPE` 可直接杀死进程。<br>2. OpenSSL `X509_VERIFY_PARAM_set1_*` 等返回值未查、未限 TLS 1.2+、缺 `SSL_MODE_AUTO_RETRY`、`ca_pem=` 与 IPv6 不支持、TLS DSN 静默降级明文、密码未清零。<br>3. `rs_url_decode` 误把密码 `+` 转空格；`rustsql_column_text` 对数值列返回 `NULL`；`SELECT` 清零 `changes`/`last_insert_rowid`；`rustsql_step` 不更新事务状态；`rustsql_backup` 固定路径/截断且未查 `fclose`、非流式；丢扩展错误码。<br>4. `rustsql.hpp` 异常暴露明文密码、空 `string_view`/`vector` 变 NULL、缺命名 `bind(const char*)`/`optional`、`commit()` 失败漏回滚、`serialize()` 异常泄漏。 | 全量修复 `SO_NOSIGPIPE`/`MSG_NOSIGNAL`、OpenSSL 严格校验与错误提取、IPv6/RFC3986 解析、数值转文本缓存、事务状态与 `last_insert_rowid` 保护、流式安全备份、栈密码擦除及 `rustsql.hpp` 全部缺陷。 | 已修复 |

---

### 2.5 工程规范与静态检查（Clippy / 配置）

| 编号 | 级别 | 位置 | 问题描述与根因 | 计划修复方案 | 修复状态 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **ENG-CLIPPY** | **P2** | `rustsql-proto` / `rustsql-engine` / `rustsql-mysql` | `cargo clippy --workspace --all-targets` 报告 10 处告警（`collapsible_if`、`unnecessary_lazy_evaluations`、`needless_borrows_for_generic_args`、`redundant_closure_call`、`manual_div_ceil`、`get_first`）。 | 顺手全部清零，保证 `cargo clippy --workspace --all-targets` 零警告。 | 已修复 |

---

## 3. 修复方案与实施记录

### 3.1 服务端、协议与认证安全（`SRV-01` ~ `SRV-07`）
- **认证与配置（`crates/rustsql-common/src/{auth.rs,config.rs}`、`config/rustsql.example.toml`）**：
  - 拒绝跨协议哈希前缀（MySQL 认证拒绝 `sha256:`/`scram-sha256:`，原生认证拒绝 `mysql_sha1:`/`scram-sha256:`），杜绝未知前缀退化明文比对；`rustsql:` 哈希支持识别空密码的 0 字节 MySQL 响应；同步更新示例配置注释。
  - 补全 `Config::validate()` 对 `max_connections`、`default_database`、`group_commit_max_batch`、`synchronous`、`flush_max_rows`、`compact_delete_ratio`、`compression` 的合法性校验。
- **协议编解码与 DSN（`crates/rustsql-proto/src/{codec.rs,dsn.rs}`）**：
  - Zstd 解压改用 `zstd::stream::Decoder::new(...)` + `Read::take(MAX_PAYLOAD_LEN + 1)` 硬限 64 MiB；所有 `Vec::with_capacity` 按剩余字节计算安全上界，补充防 Zstd 炸弹与恶意计数单元测试。
  - `TlsMode` 新增 `Insecure`，支持 `tls=1`/`true`/`on`/`require`/`prefer`/`insecure`/`off`/`false`/`0`，拒绝未知 `tls`/`engine` 及 `timeout_ms == 0`，并对 `database` 做 percent-decode。
- **统一 SQL 权限分析与隔离（`crates/rustsql-engine/src/{router.rs,manager.rs}`、`crates/rustsql-server/src/native.rs`、`crates/rustsql-mysql/src/{server.rs,compat.rs}`）**：
  - 抽出 `classify_sql_access` 与 `parse_db_admin_sql`：借助 `sqlparser`（`SQLiteDialect`）递归检查 `Statement::Query` 中的 `With` CTE 与 `SetExpr`（拦住 `WITH ... DELETE/INSERT/UPDATE`）、拒放多语句、仅对只读 `PRAGMA` 白名单放行；原生与 MySQL 端口共用该校验；`CREATE/DROP DATABASE` 严格校验 `Admin` 角色与 `can_access_db()`。
  - 向 `intercept_mysql_compat` 传入 `&UserConfig` 与真实 `session_id`，所有 `SHOW DATABASES/TABLES/COLUMNS/CREATE TABLE/INDEX/TABLE STATUS` 与虚拟 `information_schema` 均按库级权限过滤并将 SQLite 探测移入 `spawn_blocking`。
- **连接稳定性、MySQL TLS 与协议细节（`crates/rustsql-server/src/{lib.rs,native.rs}`、`crates/rustsql-mysql/src/{lib.rs,packet.rs,binary_result.rs,server.rs}`）**：
  - 原生与 MySQL 均引入 RAII `SessionGuard`（断连即刻回滚并释放写锁）、15s TLS 与认证握手超时、单连接预编译语句上限 1024 并在切库时清理；`RowChunk` 按 4096 行 / 8 MiB 双预算切块；`RunningServer::shutdown()` 广播退出并 2s 优雅排空活跃连接。
  - `rustsql-mysql` 新增 `handle_mysql_connection_with_tls` 实现 `CLIENT_SSL`/`SSLRequest` TLS 升级并在 `rustsql-server` 接入 `tls_acceptor`；`PacketStream::read_packet` 限制总包长 `<= 64 MiB`；`binary_result` 对混杂列回退 `MYSQL_TYPE_VAR_STRING` 避免流错位；按真实事务状态设置 `SERVER_STATUS_IN_TRANS`。

### 3.2 核心引擎、列存与 OLAP（`ENG-01` ~ `ENG-06`）
- **精确段内删除位图（`crates/rustsql-engine/src/columnar/{segment.rs,table.rs}`）**：为 `SegmentEntry` 引入 `rowids: OnceLock<Arc<RoaringTreemap>>`（写段/重建/合并直接构建，冷重启命中 `[min, max]` 时单列懒加载 `__rustsql_rowid__`），删除只取 `&seg_rowids & &deleted_old_rowids` 精确交集，根除 `WITHOUT ROWID`/非连续 rowid 幽灵删除丢行；补充 `committed_seq <= old.flushed_seq` 幂等守卫。
- **Schema 指纹与安全重建（`crates/rustsql-engine/src/{sqlite_util.rs,columnar/mod.rs,columnar/table.rs}`）**：`TableSchemaInfo` 新增 `rootpage` 与单表 `schema_fingerprint()`；零重写 `ADD COLUMN` 仅限无非空 `DEFAULT` 且 `rootpage` 未变场景，含非空默认值或 `DROP+CREATE`/`VACUUM` 均触发原子重建；`TableManifest` 改存单表指纹避免无关 DDL 触发全库重建。
- **脏列保护与 OLAP 语义对齐（`crates/rustsql-engine/src/{router.rs,olap/sqlite_udfs.rs,sqlite_util.rs}`）**：
  - `OlapRewriteVisitor` 显式追踪 `has_wildcard`（覆盖 `SELECT * WHERE ...`），命中脏列强制回退 SQLite；标识符归一化并保留带引号别名，支持驼峰/大写列名表走 OLAP。
  - 修复 `to_arrays` 0 行 batch Panic；新增 `sqlite_scalar_max`/`sqlite_scalar_min`（NULL 传播）与 `sqlite_substr`（同时改写 `Expr::Function` 与 `Expr::Substring`，精确支持 0/负起点和负长度）；`LIKE ... ESCAPE` 回退 SQLite；修复 `parse_sqlite_datetime`（`months`/`years`、周一基准 `%W`、`%f`、负小数 `unixepoch`、不支持修饰符显式报错触发 Auto 回退）与 `group_concat(x, NULL)` 空串分隔；`sqlite_util` 裸命名参数自动探测 `:k`/`@k`/`$k`。
- **Writer 并发控制与 CDC 一致性（`crates/rustsql-engine/src/writer.rs`）**：增加独立无界高优控制通道 `ctrl_tx`/`ctrl_rx` 彻底避免 `session_closed`/`shutdown` 阻塞 Tokio worker；多语句脚本通过引号/注释感知词法拆分为逐条执行并正确同步 CDC、Savepoint 标记、`VACUUM` 重建与顶层 `SAVEPOINT`/`RELEASE` 提交；Group Commit 检测 `ON CONFLICT ROLLBACK`（`conn.is_autocommit()`）并单条安全回放同批受影响语句。
- **性能与资源收敛（`columnar/{segment.rs,table.rs}`、`olap/{provider.rs,context.rs}`、`reader_pool.rs`、`manager.rs`）**：引入引用计数 `CachedBatch` 修复 `with_deleted` 重复扣减缓存预算；`compact()` 拆出 `compact_lock` 在无 `mutate_lock` 下执行磁盘 I/O 并于提交瞬间合并并发删除/落盘；`rebuild_from_sqlite()` 写新段原子切快照后再删旧文件；`provider.rs` 改用有界 `mpsc(4)` 流式扫描且仅在 `filters.is_empty()` 下推 `limit`；`OlapEngine` 缓存 UDF 实例；`ReaderPool` 引入 RAII `PooledConn` 与 `AtomicU64` 唯一导出文件名；`Database::shutdown()` 通过 `Condvar` 唤醒并 join 后台维护线程。

### 3.3 Rust 客户端与 CLI（`CLI-01`）
- **`crates/rustsql-client/src/lib.rs`**：实现 `TlsMode::Insecure` 校验器、握手与全帧 I/O 超时、故障置 `broken` 标记、按服务端错误码精确映射 `RustSqlError`、`ClientPool` 改用 `parking_lot::Mutex` 同步归还并丢弃脏事务/损坏连接、完善事务状态追踪与原子递增备份临时文件名。
- **`crates/rustsql-cli/src/main.rs`**：新增 `--ca-pem` 选项、REPL 支持 `USE <db>;`、表格列宽按 UTF-8 字符数计算。

### 3.4 多语言客户端 SDK（`GO` / `PY` / `NODE` / `JAVA` / `PHP` / `C/C++`）
- **Go（`clients/go/{driver.go,driver_test.go}`）**：`withContext` 引入 `stopped` channel 同步退出并始终清 deadline；全量 `uint64` 无溢出解包边界校验；支持 `tls=1`/`ca_pem`、拒绝未知 `tls`/`engine`/非法 `timeout_ms` 并应用握手超时；协议异常置 `c.bad=true`、拒收压缩/Arrow 标志并校验 64 MiB 发帧上限；修复 `tx.Commit/Rollback`/`ResetSession`、`appendParams` 混用校验、`time.Time` 亚秒精度、`stmt.closed`、`ColumnTypeNullable` 及流式 `Backup` + `Sync()`。
- **Python（`clients/python/{rustsql/client.py,pyproject.toml,test_client.py}`）**：`isolation_level` 严格白名单拦截注入；落实 `check_same_thread` 校验与 `threading.RLock` 串行化；支持 `tls=1`/`ca_pem` 并对非法参数 fail-fast；I/O 与协议错误自动 `_mark_broken()` 关闭连接；补全解包边界与 flags/发帧校验；修复 `executemany` 异常吞噬、词法级事务状态机、`autocommit.setter`、`fetchmany(<=0)`、`date`/`datetime` 与超 64 位整数 `OverflowError`、流式原子 `backup()` + `fsync`、`Row`/`Cursor.row_factory=None` 契约及 `requires-python = ">=3.11"`。
- **Node.js（`clients/node/{index.mjs,sync.mjs,index.d.ts,package.json,test.mjs}`）**：异步 `RustSqlClient` 引入串行请求队列与 `serialize()`；`sync.mjs` 改为执行后词法更新 `_txDepth`（排除 `ROLLBACK TO`）并拒绝 `async` 事务回调；监听 Worker `exit`/`error` 安全唤醒 `Atomics.wait`（闭包捕获 `signal` 避免关闭后空引用）并增加 `_rpc` 超时；`FrameReader` 改分片队列 + 64 MiB/flags 校验 + 全量失败销毁 socket；修复 IPv6 方括号、远程 BLOB 转 `Buffer`、纯对象命名参数识别、本地 `returnArrays` 与 `.raw`/`.expand` 兼容、`BigInt` 精度、远程 `readonly`/`unsafeMode`、`columns()` 非粘滞错误、原子唯一临时 `backup()` 及类型/版本声明。
- **Java（`clients/java/src/main/java/com/yuhuotech/rustsql/*.java`、`RustSqlJdbcTest.java`）**：非 `insecure` 模式强制开启 `"HTTPS"` 主机名校验与 TLS 1.2+ 并剥离 IPv6 方括号；纯 RFC 3986 `%XX` 解码保留密码 `+`；接入 `SO_TIMEOUT`/`networkTimeout`/`queryTimeout`；严格校验 DSN/帧长/flags/解包边界并在异常时断连；加锁保护事务状态与 `volatile` 元数据；流式原子 `backup()` + `FileChannel.force(true)`；修复旧 `ResultSet` 释放、负/零 rowid `getGeneratedKeys`、`setAsciiStream`/`setUnicodeStream` 按文本绑定、`Calendar` 时区、`ResultSet` 统一抛 `SQLException`、`sqlLikeMatch` 转义正则、`DatabaseMetaData` 密码脱敏与标准列清单、`DataSource` 不覆盖 URL `timeout_ms`。
- **PHP（`clients/php/{composer.json,src/*.php,tests/test_client.php}`）**：`PDOStatement::fetchAll` 先判 `FETCH_UNIQUE` 再判 `FETCH_GROUP` 并剥离第 0 列、`fetchColumn` 改用 `array_key_exists` 保留 `NULL`、补齐 `FETCH_INTO`、修复 `bindParam`/`bindValue` 互斥与稀疏位置参数；`WireClient` 改为 64 KiB 分片发帧、严格边界/flags 校验与失败断连、加固 TLS（`tls=1`/TLS 1.2+/IPv6 `peer_name`/错误透出）、流式原子 `backup()` 并保留单元格 wire type 供 `SQLite3Result::columnType()` 精确区分 `BLOB`/`TEXT`；修复 `SQLite3::open()` 连接泄漏、本地 `PDO` 含 `:` 路径解析与原子覆盖式 `backup()`；`composer.json` 声明 `php-64bit`。
- **C / C++（`clients/c/{include/rustsql.h,include/rustsql.hpp,src/rustsql.c,src/rustsql_sqlite3.c,tests/*}`）**：动态转义构造 savepoint SQL 根除注入与截断；全量改用无回绕减法校验与 `SIZE_MAX` 溢出保护、校验 `cc_n == col_count` 及全部 `calloc`/`realloc`/`rs_buf_*` 返回值并清理半程分配；修复 `bind_blob(NULL, >0)` 崩溃；屏蔽 `SIGPIPE`（`SO_NOSIGPIPE`/`MSG_NOSIGNAL`）；OpenSSL 强制 TLS 1.2+/`SSL_MODE_AUTO_RETRY` 并检查全部返回值、支持 `ca_pem=`/IPv6/`tls=1`/RFC 3986 解码与密码栈擦除；保留 `extended_errcode`、数值列按需转文本缓存、保护 `SELECT` 不清 `changes`/`last_insert_rowid`、流式唯一临时 `rustsql_backup`；`rustsql_sqlite3.c` 修复本地 `errmsg` 分配器错配、`strnlen`+首语句 `pzTail` 扫描与 `SQLITE_BUSY` UAF；`rustsql.hpp` 脱敏 DSN 异常、空 `string_view`/`vector` 绑定空值而非 NULL、补齐命名重载、修正 `commit()` 失败回滚及 `serialize()` RAII 保护。

### 3.5 静态检查清零（`ENG-CLIPPY`）
- 清零 `rustsql-proto`、`rustsql-engine`、`rustsql-mysql`、`rustsql-client` 全部 Clippy 告警，`cargo clippy --workspace --all-targets -- -D warnings` 零警告通过。

---

## 4. 回归测试与验证结果

| 验证项 | 执行命令 / 范围 | 结果 |
| :--- | :--- | :---: |
| **Rust 静态检查** | `cargo clippy --workspace --all-targets -- -D warnings` | **通过（0 警告）** |
| **Rust 单元与集成测试** | `cargo test --workspace`（`rustsql-common` 2 项、`rustsql-proto` 3 项、`rustsql-engine` 3 项含 `regression_eng01_to_eng06_and_sql_access_classifier`、`rustsql-server/tests/integration.rs` 3 项含原生+MySQL TLS 升级、RBAC 隔离与断连写锁释放） | **11 / 11 通过** |
| **Go SDK（明文 + CA 签名 TLS）** | `cd clients/go && go test -v -count=1 ./...`（分别直连本地明文服务与 `?tls=1&ca_pem=...` CA 签名 TLS 服务） | **2 / 2 全通过** |
| **Python SDK（本地 + 明文 + CA 签名 TLS）** | `cd clients/python && python3 test_client.py`（Python 3.14 严格 X.509 校验证书，覆盖 `:memory:`、明文远程、CA 签名 TLS 远程） | **全通过** |
| **Node.js SDK（本地 + 明文 + CA 签名 TLS）** | `cd clients/node && node test.mjs`（覆盖 `node:sqlite`、同步 Worker + 异步 `RustSqlClient` 并发队列、明文及 CA 签名 TLS 远程） | **全通过** |
| **Java JDBC SDK（编译检查 + 明文 + CA 签名 TLS）** | `javac -Xlint:all` + `java com.yuhuotech.rustsql.RustSqlJdbcTest`（含 `"HTTPS"` 端点标识校验的 `DataSource` CA TLS 测试） | **0 警告，全通过** |
| **C / C++ SDK（编译检查 + 明文 + CA 签名 TLS + Drop-in）** | `cmake`（`-Wall -Wextra -Werror`）+ `test_c` + `test_cpp` + `test_sqlite3_dropin`（AppleClang C11/C++17 + OpenSSL CA TLS） | **0 警告，3 / 3 全通过** |
| **PHP SDK** | 本机环境未安装 `php` CLI，无法执行运行时测试；已完成 `clients/php/src/*.php`、`composer.json`、`tests/test_client.php` 逐行静态审查与回归用例补齐 | **静态审查通过（待有 PHP 8.0+ 环境时运行 `php clients/php/tests/test_client.php`）** |
