# RustSQL 软件工程架构与可维护性系统评估报告

> **评估基线**：基于提交 `8888b97`（完成前两轮全量 Code Review 与缺陷清零之后），覆盖全部 7 个 Rust Workspace Crate、6 套多语言零依赖客户端 SDK（Go、Python、Node.js、Java JDBC、PHP PDO/SQLite3、C/C++）及构建配置（共 83 个源码与配置文件，40,479 行）。  
> **评估准则**：依据软件工程最佳实践，围绕以下 7 个维度开展系统性评估与改造：
> 1. **文件规模纪律**：原则上单文件 ≤ 1,000 行，绝对严禁 > 2,000 行；核心模块建议控制在 200–750 行以保证认知负荷可控。
> 2. **高内聚、低耦合（SRP / Modularity）**：单一职责拆分，明确区分传输层、二进制线协议编解码、DSN/安全配置、词法分析器、核心执行引擎、外部 API 门面与测试代码。
> 3. **高复用原则（DRY & Single Source of Truth）**：消除跨 crate、跨模块复制粘贴的复杂状态机与编解码逻辑，避免“修一处漏三处”的回归风险；同时遵循 YAGNI/极简原则，不为单次逻辑制造伪抽象。
> 4. **函数复杂度控制（Clean Functions / 平坦控制流）**：拆分 250–450 行巨型调度/循环函数，提取职责单一、早返回的子函数，降低圈复杂度与嵌套深度。
> 5. **分层架构与依赖单向性（Layered Architecture / DIP）**：基础工具（如 SQL 词法分句器、共享线协议）下沉至公共底包，上层模块单向依赖下层，杜绝循环耦合。
> 6. **测试与生产代码分离（Separation of Test & Production Code）**：剥离混入生产入口文件（如 `lib.rs`）的千行测试套件，保持入口文件纯粹清晰。
> 7. **零破坏兼容与封装（Encapsulation & Backward Compatibility）**：所有内部重组通过 `pub use` / 桶文件导出 / 内部私有头 / 同包多文件保持 100% 公开 API、ABI、包导入路径与零外部依赖约束不变。
>
> **当前状态**：全部 15 项架构与模块化改造（`ARCH-01` – `ARCH-15`）已完成并验证闭环。

---

## 1. 改造前定量基线

### 1.1 文件规模分布（基线 `8888b97`）
- **总计**：83 个源码/配置文件，**40,479 行**
- **突破 2,000 行红线（阻断级）**：**2 个文件**
- **1,001 – 2,000 行超标文件**：**11 个文件**
- **601 – 1,000 行关注文件**：**10 个文件**

| 排名 | 文件路径 | 改造前行数 | 等级 | 主要工程问题 |
| :---: | :--- | :---: | :---: | :--- |
| 1 | `clients/c/src/rustsql.c` | **2,881** | **红线 (>2000)** | 单文件混杂加密、线协议、DSN、TCP/OpenSSL BIO、词法分析、语句/列读取、原子备份 7 大职责 |
| 2 | `clients/node/sync.mjs` | **2,363** | **红线 (>2000)** | 单文件混杂主线程 + Worker 双角色，并从 `index.mjs` 复制粘贴 300+ 行线协议编解码与 `FrameReader` |
| 3 | `crates/rustsql-client/src/lib.rs` | **1,853** | **超标 (>1000)** | 混杂公开类型、TLS 传输、词法事务状态机、Client/Prepared、Transaction/Savepoint 与连接池 |
| 4 | `clients/go/driver.go` | **1,718** | **超标 (>1000)** | 混杂 DSN/TLS、二进制帧编解码、词法状态机、Driver/Conn 与 Statement/Tx/Rows |
| 5 | `crates/rustsql-engine/src/olap/sqlite_udfs.rs` | **1,696** | **超标 (>1000)** | 将日期时间、JSON、标量字符串/数学、条件函数、聚合 UDAF 全部堆入单文件 |
| 6 | `clients/python/rustsql/client.py` | **1,674** | **超标 (>1000)** | 混杂 DB-API 异常体系、`Row`、线协议编解码、词法扫描器、`Cursor`、`Connection` 与 `connect()` |
| 7 | `crates/rustsql-engine/src/writer.rs` | **1,604** | **超标 (>1000)** | 混杂对外句柄 API、442 行主事件循环/组提交调度器、单句/多句执行与 CDC 提交 |
| 8 | `crates/rustsql-engine/src/lib.rs` | **1,503** | **超标 (>1000)** | 仅 14 行生产导出代码，却内嵌 1,488 行单元测试（含 527 行与 444 行巨型测试函数） |
| 9 | `clients/php/src/WireClient.php` | **1,295** | **超标 (>1000)** | God Class：单类承载 DSN 解析、二进制编解码、参数归一化、词法状态机、Socket/TLS 传输与备份 |
| 10 | `crates/rustsql-engine/src/router.rs` | **1,194** | **超标 (>1000)** | 混杂安全访问分类器/RBAC、SQLite→DataFusion AST 重写访问者与路由决策编排 |
| 11 | `crates/rustsql-engine/src/columnar/table.rs` | **1,191** | **超标 (>1000)** | 混杂 `DeltaEntry`/`TableSnapshot`/主键哈希、表内存写路径、Parquet 段存储/压缩与 Manifest 持久化 |
| 12 | `crates/rustsql-mysql/src/compat.rs` | **1,059** | **超标 (>1000)** | 混杂 `SHOW`/`SET`/系统变量拦截与 500 行虚拟 `information_schema` 内存库构建器 |
| 13 | `clients/java/src/main/java/com/yuhuotech/rustsql/WireProtocol.java` | **1,038** | **超标 (>1000)** | 混杂 DSN 解析/脱敏/TLS 工厂、二进制帧与 `BigDecimal` 编解码、Socket 状态机与备份 |

### 1.2 核心巨型生产函数清单（复杂度热点）
- `crates/rustsql-mysql/src/server.rs:288` — `run_mysql_authenticated_loop`（**443 行**）：在单个 `match` 中内联全部 MySQL 命令处理逻辑。
- `crates/rustsql-engine/src/writer.rs:305` — `run_writer_loop`（**442 行**）：混合通道接收、显式事务超时、控制命令、组提交批处理与关闭清理。
- `crates/rustsql-server/src/native.rs:49` — `handle_native_connection_with_shutdown`（**378 行**）：混合认证握手、帧读取循环与 7 种消息分发实现。
- `crates/rustsql-mysql/src/compat.rs:305` — `handle_show_command`（**318 行**）：在单函数内堆砌全部 `SHOW` 变体分支。
- `clients/c/src/rustsql.c:1092` — `rustsql_open_tls_ex`（**290 行**）：串联 DSN 解析、DNS+非阻塞 TCP 建连、OpenSSL BIO 配置与 4 步挑战响应认证。
- `clients/node/sync.mjs:457` — `handleRequest`（**276 行**）：Worker RPC 调度与流式备份、事务检查混写。

### 1.3 跨模块代码重复清单（DRY 违背）
1. **Rust Workspace SQL 词法分句器 3 份重复（~490 行）**：`rustsql-engine/src/sqlite_util.rs`（`split_sql_statements`）、`rustsql-client/src/lib.rs`（`split_sql_statements_lexical`）与 `rustsql-cli/src/main.rs`（`is_statement_complete`）各自维护独立的引号/注释/触发器 `BEGIN...END` 状态机，而三者均已直接依赖 `rustsql-common`。
2. **Node.js 线协议编解码与 `FrameReader` 双份重复（~310 行）**：`clients/node/sync.mjs` 与 `clients/node/index.mjs` 复制粘贴了 `packStr`/`packBytes`/`packValue`/`packParams`/`readStr`/`readValue`/`decodeError`/`stripIpv6Brackets`/`safeDecodeURIComponent`/`FrameReader`，且 `isPlainObject` 在 `sync.mjs` 内甚至重复定义了两次。
3. **C SDK 触发器感知 SQL 切分器双份重复（~130 行）**：`clients/c/src/rustsql.c` 的 `rs_stmt_span` 与 `clients/c/src/rustsql_sqlite3.c` 的 `rs_first_stmt_len` 逻辑高度重复。

---

## 2. 系统性工程审计与改造清单

| 编号 | 模块 / 文件 | 违反原则 | 现状与问题 | 改造方案 | 状态 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **ARCH-01** | `crates/rustsql-common` + `engine` / `client` / `cli` | DRY、分层下沉 | 3 个 crate 各自实现触发器感知 SQL 词法分句器与完整性检查（~490 行重复） | 新增 `crates/rustsql-common/src/sql_lexer.rs`（303 行，含 `strip_leading_comments`、`leading_words`、`split_sql_statements`、`has_multiple_statements`、`is_statement_complete` 及单测），`engine`/`client`/`cli` 三处统一复用 | 已完成 |
| **ARCH-02** | `crates/rustsql-engine/src/lib.rs`（1,503 行） | 生产/测试分离、单文件 ≤1000 | 14 行生产导出与 1,488 行集成测试混处一文件 | 保留纯粹 `lib.rs`（16 行），测试按主题拆分为 `src/tests/{mod.rs(33),writer_tests.rs(112),olap_tests.rs(366),regression_round1_tests.rs(323),regression_round2_tests.rs(320)}` | 已完成 |
| **ARCH-03** | `crates/rustsql-engine/src/olap/sqlite_udfs.rs`（1,696 行） | SRP、高内聚、单文件 ≤1000 | 5 大类 SQLite UDF/UDAF 混写于单文件 | 拆分为目录模块 `olap/sqlite_udfs/{mod.rs(284),scalar.rs(522),datetime.rs(331),json.rs(293),aggregate.rs(201)}` 并移除旧单文件 | 已完成 |
| **ARCH-04** | `crates/rustsql-engine/src/writer.rs`（1,604 行） | SRP、函数复杂度、单文件 ≤1000 | 含 442 行 `run_writer_loop`、12 参函数且句柄/循环/执行三层耦合 | 拆分为 `writer/{mod.rs(298),loop_runner.rs(482),exec.rs(686)}`，引入内聚结构体 `WriterRuntime` 分解主循环，彻底消除 `clippy::too_many_arguments` | 已完成 |
| **ARCH-05** | `crates/rustsql-engine/src/router.rs`（1,194 行） | SRP、高内聚、单文件 ≤1000 | 安全访问分类、AST 重写访问者与路由编排耦合 | 拆分为 `router/{mod.rs(161),access.rs(277),rewrite.rs(725)}` 并移除旧单文件 | 已完成 |
| **ARCH-06** | `crates/rustsql-engine/src/columnar/table.rs`（1,191 行） | SRP、关注点分离、单文件 ≤1000 | 内存快照、写路径应用、Parquet 存储与 Manifest 持久化耦合 | 拆分为 `columnar/table/{mod.rs(302),snapshot.rs(314),storage.rs(565)}` 并移除旧单文件 | 已完成 |
| **ARCH-07** | `crates/rustsql-mysql/src/compat.rs`（1,059 行） & `server.rs`（915 行） | SRP、函数复杂度、单文件 ≤1000 | `compat.rs` 混杂虚拟 `information_schema` 与 318 行 `handle_show_command`；`server.rs` 含 443 行认证后主循环 | `compat` 拆分为 `compat/{mod.rs(345),show.rs(486),info_schema.rs(258)}` 并清理无效变量；`server` 拆分为 `server/{mod.rs(380),session.rs(615)}`（以 `MysqlSession` 分解主循环与共享认证切换，消除多参数告警） | 已完成 |
| **ARCH-08** | `crates/rustsql-server/src/native.rs`（675 行） & `tests/integration.rs`（968 行） | 函数复杂度、测试组织 | `handle_native_connection_with_shutdown` 达 378 行且含 10 参函数；集成测试接近千行 | 重构 `native.rs`（702 行）为 `perform_native_auth` + `NativeSession` 按消息类型分发；集成测试拆分为 `tests/integration/{main.rs(4),e2e_native_mysql.rs(204),client_tx_tls.rs(382),security_rbac.rs(176),regression_round2.rs(246)}` | 已完成 |
| **ARCH-09** | `crates/rustsql-client/src/lib.rs`（1,853 行） | SRP、分层清晰、单文件 ≤1000 | 6 大职责全部堆入 `lib.rs`，且复制 190 行 SQL 词法器 | 拆分为 `{lib.rs(31),transport.rs(219),row.rs(164),client.rs(748),backup.rs(155),tx.rs(242),pool.rs(126)}`，复用 `rustsql_common::sql_lexer` 并完整保留所有公开导出与 `params!` 宏 | 已完成 |
| **ARCH-10** | `clients/go/driver.go`（1,718 行） | SRP、高内聚、单文件 ≤1000 | DSN、线协议、词法状态、Driver/Conn 与 Stmt/Tx/Rows 混写 | 同包拆分为 `{dsn.go(180),wire.go(324),sql_state.go(305),stmt.go(221),driver.go(726)}`（零 API 变更） | 已完成 |
| **ARCH-11** | `clients/python/rustsql/client.py`（1,674 行） | SRP、高内聚、单文件 ≤1000 | 异常、`Row`、线协议、词法器、`Cursor`、`Connection` 混写 | 包内拆分为 `{errors.py(146),wire.py(251),sql_lexer.py(244),cursor.py(351),client.py(844)}`，合并重复 CTE 关键字扫描为 `_with_has_top_level_keyword`，保持 `__init__.py` 与 `client.py` 全量兼容导出 | 已完成 |
| **ARCH-12** | `clients/node/sync.mjs`（2,363 行） & `index.mjs`（808 行） | **红线 (>2000)**、DRY、SRP | 2,363 行巨型双角色文件含 700 行内联字符串 Worker，且与 `index.mjs` 重复 310+ 行线协议 | 抽离共享 `{wire.mjs(638),sql_utils.mjs(457),sync_worker.mjs(257),sync_statement.mjs(413)}`，精简 `sync.mjs`(654) 与 `index.mjs`(225)，消除 450+ 行重复代码并改为独立 ESM Worker 模块 | 已完成 |
| **ARCH-13** | `clients/java/.../WireProtocol.java`（1,038 行） | SRP、高内聚、单文件 ≤1000 | DSN/TLS 配置、二进制编解码与 Socket 生命周期耦合 | 拆分为包私有 `DsnParser.java`(230)、`WireCodec.java`(243) 与精简 `WireProtocol.java`(616)，保留原包内转发入口零破坏兼容 | 已完成 |
| **ARCH-14** | `clients/php/src/WireClient.php`（1,295 行） | God Class、SRP、单文件 ≤1000 | 单类 1,295 行包揽 DSN、编解码、词法器与网络传输 | 按 PSR-4 拆分为 `DsnParser.php`(193)、`WireCodec.php`(151)、`SqlLexer.php`(338) 与 `WireClient.php`(697)，保留静态兼容转发方法 | 已完成 |
| **ARCH-15** | `clients/c/src/rustsql.c`（2,881 行） & `rustsql_sqlite3.c`（639 行） | **红线 (>2000)**、DRY、SRP、函数复杂度 | 2,881 行 7 合 1 单文件、`rustsql_open_tls_ex` 290 行，且与 `rustsql_sqlite3.c` 重复 SQL 切分器 | 拆分为 `rustsql_internal.h`(187) + `rs_crypto.c`(146) / `rs_wire.c`(563) / `rs_sql.c`(460) / `rs_transport.c`(718) / `rs_stmt.c`(724) / `rs_backup.c`(159)，分解连接与结果读取巨型函数；更新 `CMakeLists.txt`；`rustsql_sqlite3.c`(514) 复用 `rs_stmt_span`/`rs_is_empty_stmt` 删除 124 行重复逻辑 | 已完成 |

---

## 3. 验收目标与零破坏约束

1. **规模红线**：全仓库 **0 个文件 > 1,000 行**（绝不存在 > 2,000 行文件），所有新增/拆分文件定位清晰、命名直白。
2. **复用与复杂度**：消除上述 3 处跨文件复杂重复逻辑，拆分所有 >250 行的生产函数。
3. **100% 向后兼容**：所有 Rust Crate 公开导出、Go 包符号、Python `import rustsql` / `from rustsql.client import ...`、Node.js `index.mjs`/`sync.mjs`/`index.d.ts`、Java JDBC SPI 与公共类、PHP PSR-4 `RustSql\*`、C/C++ `rustsql.h`/`rustsql.hpp`/`rustsql_sqlite3.h` ABI/API 保持零破坏。
4. **全量真机验证**：重构后完整运行 `cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 以及 Go / Python / Node.js / Java JDBC / C11 / C++17 / SQLite3 Drop-in 的明文 + CA 签名 TLS 端到端回归测试，加 PHP PSR-4 与词法静态核查。

---

## 4. 改造后定量成果对比

### 4.1 全局核心指标对比

| 指标 | 改造前（`8888b97`） | 改造后 | 变化 / 达标情况 |
| :--- | :---: | :---: | :--- |
| 源码与配置文件总数 | 83 | **124** | 模块职责清晰拆分 |
| 全仓总代码行数（LOC） | 40,479 | **39,151** | **净减少 1,328 行**（通过跨模块 DRY 去重实现） |
| 突破 2,000 行红线文件数 | 2 | **0** | 达标（彻底清零） |
| 突破 1,000 行超标文件数 | 13 | **0** | 达标（彻底清零） |
| 超过 800 行文件数 | 22 | **1** | 仅剩 `clients/python/rustsql/client.py`（844 行） |
| 单文件最大行数 | 2,881 | **844** | **下降 70.7%** |
| ≥ 250 行巨型生产函数数 | 6 | **0** | 达标（全仓 ≥ 200 行生产函数为 **0**，最长为 `start_server` 192 行） |
| Rust `#[allow(clippy::too_many_arguments)]` | 多处 | **0** | 全部通过内聚上下文结构体消除 |

### 4.2 改造后全仓最大文件 Top 10（全部 ≤ 844 行）

| 排名 | 文件路径 | 行数 | 说明 |
| :---: | :--- | :---: | :--- |
| 1 | `clients/python/rustsql/client.py` | **844** | Python `Connection` 与本地/远端兼容入口 |
| 2 | `crates/rustsql-client/src/client.rs` | **748** | Rust 原生客户端会话与预处理语句 |
| 3 | `clients/go/driver.go` | **726** | Go `database/sql` Driver 与 Conn |
| 4 | `crates/rustsql-engine/src/router/rewrite.rs` | **725** | SQLite→DataFusion AST 重写访问者 |
| 5 | `clients/c/src/rs_stmt.c` | **724** | C SDK 语句绑定、步进与列值提取 |
| 6 | `clients/c/src/rs_transport.c` | **718** | C SDK DSN 解析、TCP/OpenSSL BIO 与认证握手 |
| 7 | `crates/rustsql-engine/src/columnar/segment.rs` | **708** | 列存 Parquet 段读写器 |
| 8 | `crates/rustsql-proto/src/codec.rs` | **706** | 原生二进制线协议帧编解码 |
| 9 | `crates/rustsql-server/src/native.rs` | **702** | 服务端原生协议会话与消息分发 |
| 10 | `clients/php/src/WireClient.php` | **697** | PHP 传输层与原生协议客户端 |

---

## 5. 全量回归验证与零破坏兼容结果

重构完成后，在不修改既有公共契约与测试用例断言的前提下，启动真实 `rustsql` 服务端（分别开启明文端口与 CA 签名 TLS 端口），完成全技术栈验证：

| 技术栈 / 组件 | 验证命令与覆盖范围 | 结果 |
| :--- | :--- | :---: |
| **Rust Workspace（7 crates）** | `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace` + `cargo build --bin rustsql` | **通过**（0 warnings，15/15 测试全部通过） |
| **Go SDK（`clients/go`）** | `go vet ./...` + `go test -v -count=1 ./...`（实连明文 & CA 签名 TLS 服务端） | **通过** |
| **Python SDK（`clients/python`）** | `python3 clients/python/test_client.py`（本地 `:memory:` + 远端明文 + 远端 CA 签名 TLS） | **通过** |
| **Node.js SDK（`clients/node`）** | `node clients/node/test.mjs`（本地 SQLite + 远端明文 + 远端 CA 签名 TLS；同步 Worker + 异步客户端） | **通过** |
| **Java JDBC（`clients/java`）** | `javac -Xlint:all -Werror` + `RustSqlJdbcTest`（实连明文 & CA 签名 TLS 服务端） | **通过**（0 warnings） |
| **C11 / C++17 / SQLite3 Drop-in（`clients/c`）** | CMake 构建（`-Wall -Wextra -Werror`）+ `test_c` + `test_cpp` + `test_sqlite3_dropin`（本地 + 远端明文 + 远端 CA 签名 TLS） | **通过**（0 warnings） |
| **PHP SDK（`clients/php`）** | 全 12 个 PHP 文件与 `composer.json` 的静态语法、定界符配对及 PSR-4 类/文件名映射核查 | **静态核查通过**（注：本机未安装 `php` CLI，未执行运行时测试，需在具备 PHP 运行时的环境补跑 `clients/php/test_pdo.php`） |
