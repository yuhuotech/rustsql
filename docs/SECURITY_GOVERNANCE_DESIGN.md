# RustSQL 原生数据治理与安全架构设计（表级 RBAC / 行级 RLS / 列级脱敏 CLS / 视图 OLAP 展开）

> 目标版本：`v0.2.0`（向后 100% 兼容 `v0.1.x` 现有 `rustsql.toml`、存储格式、Native 协议与 MySQL 协议）
>
> 面向日常运维与管理平台对接的完整定制 SQL 语法、返回字段定义及调用范式见使用手册：[SECURITY_GOVERNANCE_GUIDE.md](SECURITY_GOVERNANCE_GUIDE.md)。

## 1. 背景与设计目标

在企业级 AI 数据基建与多协议分析场景中，通常由数据团队治理出 **40~50 张核心明细表与维表**（以及少量共享业务宽表视图），并同时服务于：

- **AI 工具**（CLI / MCP / Agent 问答）
- **通用数据库客户端与 BI 工具**（Navicat / DBeaver / Tableau / Superset，走 MySQL `:3307` 或 Native `:6330`）
- **开放平台 API / 多语言 SDK**（Node.js / Python / Go / Java / Rust）

如果采用“每人复制一套静态视图（500 人 × 50 表 = 25,000 视图）”的方案，会撞上 SQLite `sqlite_master` 全量重解析瓶颈、Navicat 元数据卡顿、OLAP 路由失效与组织变更运维灾难。

本设计将**表级、行级（RLS）、列级/脱敏（CLS）权限控制与动态账号管理**彻底下沉至 RustSQL 引擎层，实现：

1. **全协议统一生效**：MySQL 协议（`:3307`）、RustSQL Native 协议（`:6330`）、预处理语句（`PREPARE`/`EXECUTE`）、元数据自省（`SHOW`/`information_schema`）全部走同一套引擎安全策略，上层业务与客户端**零 AST 注入改造**。
2. **零破坏现有生产配置**：现有 `rustsql.toml` 的 `[[users]]` 引导账号与库级权限 100% 保持原样；对未配置动态策略的账号走 O(1) 原子快路径，**零性能损耗、零行为变化**。
3. **100% 保留 OLAP 列存加速**：物理表 RLS/CLS 与共享视图展开后，查询依然直接命中 `ColumnarStore` + DataFusion 多核向量化引擎 + Parquet ZoneMap / PageIndex 剪枝。
4. **默认拒绝与防绕过（Fail-Closed）**：权限规则锁定在物理表扫描最内层派生子查询中，抵御 `OR 1=1`、子查询/CTE、脱敏列侧信道探测、`PREPARE`、`EXPLAIN`、`DumpDb`、`CDC`、`sqlite_master` 等绕过路径。
5. **动态热更新与连接池代查**：支持在线管理几百上千个员工账号、角色、属性与策略（毫秒生效、无需重启），并提供受控的 `SET SESSION AUTHORIZATION` 支持开放平台 API 共享连接池按员工身份安全查数。

---

## 2. 总体架构

```mermaid
flowchart TD
    C1["MySQL 协议客户端 (:3307)\nNavicat / BI / JDBC / PyMySQL"] --> S1["MysqlSession\n(auth_user + effective_user)"]
    C2["RustSQL Native 客户端 (:6330)\nAI CLI / MCP / Open API / SDK"] --> S2["NativeSession\n(auth_user + effective_user)"]

    S1 --> AUTH["SecurityManager\n(ArcSwap&lt;SecuritySnapshot&gt; + .security/security.db)"]
    S2 --> AUTH

    S1 --> GOV["Governance Pipeline\n1. 表/视图级 RBAC 校验\n2. 视图递归展开 (View Expansion)\n3. 物理表行级 RLS + 列级 CLS/脱敏改写\n4. CURRENT_USER() / CURRENT_ATTR() 折叠"]
    S2 --> GOV

    GOV --> ROUTER["router::route_sql"]
    ROUTER --> OLAP["DataFusion OLAP 引擎\n(Arrow/Parquet + ZoneMap 剪枝)"]
    ROUTER --> SQLITE["SQLite ReaderPool / Writer\n(内置 CURRENT_USER / CURRENT_ATTR UDF)"]
```

### 模块分层

| Crate | 新增 / 改造模块 | 职责 |
|---|---|---|
| `rustsql-common` | `config.rs`, `error.rs` | 复用 `UserRole` / `UserConfig` / `auth::hash_password` 认证格式，新增 `SECURITY_AUDIT_LOG_TARGET` 独立审计日志路由标识 |
| `rustsql-engine` | `security/mod.rs` | 对外暴露 `SecurityManager`、`SecuritySnapshot`、`SessionAuthContext`、双层审计记录（`record_audit`/`log_audit_stream`）、密码脱敏、孤儿策略巡检与角色继承闭包 |
| `rustsql-engine` | `security/store.rs` | `<data_dir>/.security/security.db` 持久化（含向后兼容列迁移、`sec_role_grants`、`sec_audit_log` 5 万条滚动留存）、ACID 事务更新与 `ArcSwap` 无锁热快照 |
| `rustsql-engine` | `security/admin.rs` | 安全治理 DDL/DCL/SHOW 解析与执行（含 `COMMENT`、角色继承、`WITH CHECK`、`ALTER CURRENT USER`、`SHOW RUSTSQL AUDIT`、`SHOW/PURGE RUSTSQL ORPHAN POLICIES`） |
| `rustsql-engine` | `security/rewrite.rs` | SQL AST 安全校验、视图递归展开与 `DENY` 污染列自动裁剪、物理表与视图级 RLS/CLS 改写、`CURRENT_ATTR_LIST` 多值折叠、`WITH CHECK` 行级受控写（`INSERT/UPDATE/DELETE`） |
| `rustsql-engine` | `manager.rs`, `mysql_udfs.rs`, `sqlite_util.rs`, `columnar/mod.rs` | 会话级 `execute_for_user`/`prepare_for_user`、确定性 `_rustsql_rls_check` 原子校验 UDF、视图列清单缓存与 `ALTER CURRENT USER` / 孤儿策略入口 |
| `rustsql-cluster` | `types.rs`, `state_machine.rs`, `coordinator/` | OpenRaft 复制 `ExecSecurityAdmin` 与 `PurgeOrphanSecurityPolicies`，Leader/Follower 透明转发与快照打包 `.security/security.db` |
| `rustsql-mysql` | `server/{mod,session}.rs`, `compat/{mod,show,info_schema}.rs` | 动态认证与审计、`SET/RESET SESSION AUTHORIZATION`、`COM_RESET_CONNECTION` 复位、表/列/视图/触发器/外键元数据严格收口 |
| `rustsql-server` | `native.rs`, `logging.rs` | Native 协议动态认证与双层审计、`audit.log` 第 4 独立按日轮转日志通道、`DumpDb`/`CDC`/`PREPARE` 门禁 |

---

## 3. 安全目录持久化与热加载模型

### 3.1 存储位置与隔离

- 持久化文件：`<data_dir>/.security/security.db`（SQLite WAL 模式，目录权限 `0700`）。
- 点号前缀 `.security` 已被 `DatabaseManager::open` 与 `replace_all_databases_from_snapshot` 自动忽略，**永远不会作为用户数据库暴露**，也不会出现在 `SHOW DATABASES` 中。
- 内存读路径：`SecurityManager` 持有 `ArcSwap<SecuritySnapshot>`。每次查询读权限仅做一次无锁原子 `load()`（纳秒级）；每次管理变更先提交 `security.db` 事务，再原子替换新快照，**立即全连接生效、零重启**。

### 3.2 系统表结构

```sql
-- 动态用户（引导配置 rustsql.toml 中的 [[users]] 作为只读基线加载，不可被 DROP）
CREATE TABLE IF NOT EXISTS sec_users (
    username        TEXT PRIMARY KEY,          -- 小写归一化 [a-zA-Z0-9_.-]
    password_hash   TEXT NOT NULL,             -- rustsql:<sha256>:<mysql_sha1>
    base_role       TEXT NOT NULL,             -- 'admin' | 'readwrite' | 'readonly'
    databases_json  TEXT NOT NULL,             -- JSON 数组，如 '["bi"]' 或 '["*"]' 或 '[]'
    default_deny    INTEGER NOT NULL DEFAULT 1,-- 1=未授权表默认拒绝；0=兼容库级全表访问
    can_impersonate INTEGER NOT NULL DEFAULT 0,-- 1=允许执行 SET SESSION AUTHORIZATION
    enabled         INTEGER NOT NULL DEFAULT 1,
    comment         TEXT NOT NULL DEFAULT '',
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sec_roles (
    role_name       TEXT PRIMARY KEY,
    description     TEXT NOT NULL DEFAULT '',
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL DEFAULT 0
);

-- 角色继承（有向无环图，写入时校验防环）
CREATE TABLE IF NOT EXISTS sec_role_grants (
    parent_role     TEXT NOT NULL,
    child_role      TEXT NOT NULL,
    PRIMARY KEY (parent_role, child_role)
);

CREATE TABLE IF NOT EXISTS sec_user_roles (
    username        TEXT NOT NULL,
    role_name       TEXT NOT NULL,
    PRIMARY KEY (username, role_name)
);

CREATE TABLE IF NOT EXISTS sec_user_attrs (
    username        TEXT NOT NULL,
    attr_key        TEXT NOT NULL,
    attr_value      TEXT NOT NULL,
    PRIMARY KEY (username, attr_key)
);

-- 表 / 视图级 RBAC 授权
CREATE TABLE IF NOT EXISTS sec_table_grants (
    grantee_type    TEXT NOT NULL,             -- 'user' | 'role'
    grantee_name    TEXT NOT NULL,
    db_name         TEXT NOT NULL,
    object_name     TEXT NOT NULL,             -- '*' 或具体表/视图名（小写）
    privileges      TEXT NOT NULL,             -- 逗号分隔: SELECT,INSERT,UPDATE,DELETE
    PRIMARY KEY (grantee_type, grantee_name, db_name, object_name)
);

-- 行级安全策略（RLS，支持可选 WITH CHECK 写校验与备注）
CREATE TABLE IF NOT EXISTS sec_row_policies (
    db_name         TEXT NOT NULL,
    table_name      TEXT NOT NULL,             -- 小写表/视图名
    policy_name     TEXT NOT NULL,             -- 小写策略名
    grantee_type    TEXT NOT NULL,             -- 'all' | 'role' | 'user'
    grantee_name    TEXT NOT NULL,             -- '*' 或角色/用户名
    mode            TEXT NOT NULL,             -- 'permissive' | 'restrictive'
    filter_expr     TEXT NOT NULL,             -- 经 sqlparser 预校验的 USING 布尔 SQL 表达式
    check_expr      TEXT,                      -- 可选 WITH CHECK 布尔表达式（非空时允许受控写）
    comment         TEXT NOT NULL DEFAULT '',
    created_at_ms   INTEGER NOT NULL DEFAULT 0,
    updated_at_ms   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (db_name, table_name, policy_name)
);

-- 列级权限与动态脱敏策略（CLS，同时支持物理表与共享视图列）
CREATE TABLE IF NOT EXISTS sec_column_policies (
    db_name         TEXT NOT NULL,
    table_name      TEXT NOT NULL,             -- 小写表/视图名
    column_name     TEXT NOT NULL,             -- 小写列名
    policy_name     TEXT NOT NULL,
    grantee_type    TEXT NOT NULL,             -- 'all' | 'role' | 'user'
    grantee_name    TEXT NOT NULL,
    action          TEXT NOT NULL,             -- 'deny' | 'allow' | 'mask_null' | 'mask_redact'
                                               -- | 'mask_phone' | 'mask_email' | 'mask_hash' | 'mask_expr'
    mask_expr       TEXT,                      -- 仅 action='mask_expr' 时非空
    comment         TEXT NOT NULL DEFAULT '',
    created_at_ms   INTEGER NOT NULL DEFAULT 0,
    updated_at_ms   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (db_name, table_name, column_name, policy_name)
);

-- 持久化安全审计日志表（自动滚动保留最近 50,000 条关键事件，配合独立 audit.log 文件通道）
CREATE TABLE IF NOT EXISTS sec_audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms           INTEGER NOT NULL,
    event_type      TEXT NOT NULL,             -- AUTH_FAIL | ADMIN_SQL | PASSWORD_CHANGE | IMPERSONATE_* | ACCESS_DENIED
    protocol        TEXT NOT NULL,             -- native | mysql | engine | cluster
    auth_user       TEXT NOT NULL,
    effective_user  TEXT NOT NULL,
    db_name         TEXT NOT NULL,
    target          TEXT NOT NULL,
    status          TEXT NOT NULL,             -- OK | DENY | FAIL
    detail          TEXT NOT NULL              -- 经 redact_sensitive_sql 自动脱敏，绝不落明文密码
);
```

### 3.3 向后兼容与默认拒绝（Default-Deny）语义

1. **`rustsql.toml` 引导用户（`is_bootstrap = true`）**：
   - 启动时自动载入 `SecuritySnapshot`（`default_deny = false`），且管理员（`base_role == Admin`）天然允许 `can_impersonate = true`。
   - 若没有任何针对该用户（或其角色）的 `sec_table_grants`、且目标表无 RLS/CLS 策略，则行为与 `v0.1.16` **100% 一致**。
   - 不允许通过 `DROP USER` 删除或覆盖引导用户密码（避免锁死运维入口），但允许为引导用户绑定角色、属性或精细授权。
2. **动态创建用户（`CREATE USER`）**：
   - 未指定 `DATABASES (...)` 时，默认 `base_role = readonly`、`databases = []`、`default_deny = true`（严格最小权限：新建账号看到 0 个库、0 张表）。
   - 一旦通过 `GRANT SELECT ON bi.dwd_orders TO ROLE sales_rep; GRANT ROLE sales_rep TO emp_10086;` 授权，该用户自动获得对 `bi` 库的可见性以及**仅限已授权表/视图**的访问权限；撤销最后一条授权后自动回到 0 表可见，绝不会回退放开全库。
3. **管理员豁免与代理审计**：
   - `effective_user.base_role == Admin`（未处于代理身份状态）绕过表级/行级/列级限制，确保 ETL 与 DBA 运维畅通。
   - 拥有 `can_impersonate = true`（或 `Admin`）的服务账号执行 `SET SESSION AUTHORIZATION 'emp_10086'` 后，当前会话的 `effective_user` 变为 `emp_10086`，**严格受 `emp_10086` 的全部表/行/列策略约束**，方便管理员验证策略与开放平台 API 复用连接池。

---

## 4. SQL 管理语法规范（仅 Admin 可执行，Native 与 MySQL 双协议通用）

### 4.1 用户、角色与属性管理

```sql
-- 创建/修改/删除用户（密码自动生成 rustsql:<sha256>:<mysql_sha1>，双协议即刻可用）
CREATE USER [IF NOT EXISTS] emp_10086 IDENTIFIED BY 'StrongPass#123'
  [ROLE readonly|readwrite|admin]
  [DATABASES ('bi', 'fangan') | DATABASES ('*')]
  [ALLOW IMPERSONATE];

ALTER USER emp_10086
  [IDENTIFIED BY 'NewPass#456']
  [ROLE readonly|readwrite|admin]
  [DATABASES ('bi')]
  [ALLOW IMPERSONATE | DENY IMPERSONATE]
  [ENABLE | DISABLE];

DROP USER [IF EXISTS] emp_10086;

-- 用户扩展属性（供 RLS 策略 CURRENT_ATTR('key') 无 JOIN 极速下推）
SET USER ATTRIBUTE emp_10086 dept_id = 'D01';
DROP USER ATTRIBUTE emp_10086 dept_id;

-- 角色与分配
CREATE ROLE [IF NOT EXISTS] sales_rep;
DROP ROLE [IF EXISTS] sales_rep;
GRANT ROLE sales_rep TO emp_10086;
REVOKE ROLE sales_rep FROM emp_10086;
```

### 4.2 表 / 视图级 RBAC

```sql
GRANT SELECT ON bi.dwd_orders TO ROLE sales_rep;
GRANT SELECT, INSERT ON bi.v_dept_kpi TO USER emp_10086;
GRANT ALL ON bi.* TO ROLE bi_owner;

REVOKE SELECT ON bi.dwd_orders FROM ROLE sales_rep;
```

### 4.3 行级安全策略（RLS，兼容 PostgreSQL Permissive/Restrictive 语义）

```sql
-- 方式 1：按登录工号/属性直接过滤（零 JOIN，Parquet ZoneMap 直接剪枝）
CREATE [OR REPLACE] ROW POLICY rls_orders_self ON bi.dwd_orders
  FOR ROLE sales_rep
  USING (rep_account = CURRENT_USER() AND dept_id = CURRENT_ATTR('dept_id'));

-- 方式 2：关联权限映射表（SECURITY DEFINER：用户无需拥有 _user_dept_scope 表权限）
CREATE [OR REPLACE] ROW POLICY rls_orders_dept ON bi.dwd_orders
  AS PERMISSIVE
  FOR ROLE dept_mgr
  USING (dept_id IN (SELECT dept_id FROM _user_dept_scope WHERE emp_no = CURRENT_USER()));

-- 方式 3：强制租户隔离（RESTRICTIVE：与所有 PERMISSIVE 策略做 AND）
CREATE [OR REPLACE] ROW POLICY rls_tenant_lock ON bi.dwd_orders
  AS RESTRICTIVE
  FOR ALL
  USING (tenant_id = CURRENT_ATTR('tenant_id'));

DROP ROW POLICY [IF EXISTS] rls_orders_self ON bi.dwd_orders;
```

**多策略合并规则（与 PostgreSQL 完全一致）**：
- 若 `(db, table)` 上存在任意行级策略，则该表进入 RLS 保护态：
  - 匹配当前用户的 `PERMISSIVE` 策略做逻辑 `OR`；若无任何匹配的 `PERMISSIVE` 策略，则默认求值为 `1 = 0`（返回 0 行，Fail-Closed）。
  - 匹配当前用户的 `RESTRICTIVE` 策略全部做逻辑 `AND`：`(perm_1 OR perm_2) AND restr_1 AND restr_2`。

### 4.4 列级权限与动态脱敏（CLS）

```sql
-- 禁查列（SELECT * 自动隐藏，显式引用报错 1005 Permission denied）
CREATE [OR REPLACE] COLUMN POLICY cls_cost_deny ON bi.dwd_orders.cost_amt
  FOR ALL DENY;

-- 动态脱敏（手机号 / 邮箱 / NULL / 固定星号 / SHA256 哈希 / 自定义表达式）
CREATE [OR REPLACE] COLUMN POLICY cls_phone_mask ON bi.dwd_orders.phone
  FOR ALL MASK PHONE;

-- 特定角色放行明文（优先级：USER > ROLE > ALL；同级 ALLOW 优先于 MASK/DENY）
CREATE [OR REPLACE] COLUMN POLICY cls_phone_hr_allow ON bi.dwd_orders.phone
  FOR ROLE hr_sensitive ALLOW;

CREATE [OR REPLACE] COLUMN POLICY cls_email_mask ON bi.dwd_orders.email
  FOR ROLE sales_rep MASK EMAIL;

CREATE [OR REPLACE] COLUMN POLICY cls_custom_mask ON bi.dwd_orders.salary
  FOR ROLE analyst MASK EXPR (CASE WHEN salary > 50000 THEN NULL ELSE salary END);

DROP COLUMN POLICY [IF EXISTS] cls_phone_mask ON bi.dwd_orders.phone;
```

### 4.5 会话身份切换与自省命令

```sql
-- 连接池服务账号按需切换有效身份（不可在显式事务中执行，切换时自动清空本连接 Prepared Statements）
SET SESSION AUTHORIZATION 'emp_10086';
RESET SESSION AUTHORIZATION;

-- 查询当前有效身份与属性（Native 与 MySQL 双协议、SQLite 与 DataFusion 均生效）
SELECT CURRENT_USER(), SESSION_USER(), CURRENT_ATTR('dept_id');

-- 管理自省（仅 Admin）
SHOW RUSTSQL USERS;
SHOW RUSTSQL ROLES;
SHOW RUSTSQL GRANTS [FOR USER emp_10086 | FOR ROLE sales_rep];
SHOW RUSTSQL POLICIES [ON bi | ON bi.dwd_orders];
```

---

## 5. AST 安全改写与视图 OLAP 展开管道（核心安全引擎）

对每一条进入执行的查询 SQL，若当前有效用户为非 Admin（或查询命中共享视图需要 OLAP 展开），在 `security::rewrite` 中按严格 5 阶段执行：

### Stage 1：顶层表/视图 RBAC 鉴权与禁查列校验（在策略注入前完成）
1. 用 `sqlparser::SQLiteDialect` 解析 AST（保留原始 `/*+ ENGINE(...) */` / `/*+ CONSISTENCY(...) */` Hint 前缀）。
2. 提取用户原始 SQL 中引用的所有表/视图（排除当前作用域内 CTE 名称）。
3. **禁止直接访问系统元表**：对受治理的非 Admin 用户，拦截对 `sqlite_master` / `sqlite_schema` / `sqlite_temp_master` 的直接查询及 `EXPLAIN`。
4. **表/视图权限与受控写校验**：
   - `SELECT` 需拥有对应表/视图的 `SELECT` 权限；
   - `INSERT`/`UPDATE`/`DELETE` 需拥有对应写权限；
   - **默认 Fail-Closed 与可选 `WITH CHECK` 受控写**：若目标表配置了任意列级策略（`DENY`/`MASK_*`），或配置了行级策略但未显式定义 `WITH CHECK (...)`，非 Admin 写操作直接拒绝（防盲注与脱敏列写回污染）；若目标表仅受 RLS 保护且匹配了含 `WITH CHECK` 的策略，则允许受控写：
     - `INSERT`（`VALUES` 与 `INSERT ... SELECT`）改写为 `SELECT` 包裹确定性 SQLite UDF `_rustsql_rls_check(<check_expr>, msg)`，任意一行越权立即触发原子回滚并返回 `RustSqlError::Permission`（同时保证 Raft 集群重放完全确定性）；
     - `UPDATE` 自动收窄 `WHERE` 到 `USING` 可见行，并对 `SET` 后新值通过 `_rustsql_rls_check` 校验 `WITH CHECK`；
     - `DELETE` 自动收窄 `WHERE` 到 `USING` 可见行；
     - 原始用户子查询（如 `INSERT ... SELECT`、`UPDATE/DELETE ... WHERE IN (SELECT ...)`）在注入管理员 `SECURITY DEFINER` 策略前先完成治理改写。
5. **禁查列（`DENY`）校验（物理表 + 共享视图）**：
   - 扫描顶层 SQL 中的所有 `Identifier` / `CompoundIdentifier`（涵盖 `SELECT`、`WHERE`、`GROUP BY`、`HAVING`、`ORDER BY`、`JOIN ON`）；若显式引用了物理表或视图自身的 `DENY` 列，或引用了视图中依赖底层 `DENY` 列的派生计算列（如 `order_amt - cost_amt AS profit`），立即返回 `RustSqlError::Permission`。
   - 若存在 `SELECT *` 或 `SELECT alias.*`，记录需要基于可见列集合安全展开。

### Stage 2：共享视图递归展开与视图级 CLS 包装（View Expansion -> 直通 OLAP）
1. 维护每个数据库的轻量视图定义与输出列缓存（从 `sqlite_master WHERE type = 'view'` + `PRAGMA table_info` 加载，随 `schema_version` 自动刷新）。
2. 当查询引用到视图 `v_name` 时，递归解析其 `CREATE VIEW ... AS <select>` 体（深度上限 8，循环引用直接报错）：
   - **显式/派生列 `DENY` 优雅裁剪**：若视图自身含显式列或计算列引用了底层物理表的 `DENY` 列，自动仅裁剪被污染的输出投影项，其余正常列（含 `SELECT id FROM v` 与 `SELECT * FROM v`）正常放行，不再误报 `no such column`；
   - **视图级策略叠加**：支持在视图自身叠加 `ROW POLICY` 与 `COLUMN POLICY`（`DENY`/`MASK_*`），外层再包裹视图级安全派生子查询；
   - **直通 OLAP**：展开后的查询只剩真实 `ColumnarStore` 物理表，路由层自动命中 DataFusion OLAP 向量化执行。

### Stage 3：物理表内层子查询包裹（RLS + CLS 统一封装）
对 AST 中（含顶层 `FROM`、`JOIN`、CTE、子查询、集合运算及已展开视图内的）每一个物理表扫描 `TableFactor::Table { name, alias, .. }`，若当前用户对该物理表存在有效 RLS 过滤或 CLS（`DENY` / `MASK_*`）策略，则将其原子替换为内层派生表：

```sql
-- 原始物理表引用
FROM dwd_orders AS o

-- 改写后（仅保留允许列；脱敏列在内层即替换为脱敏表达式；RLS 锁死在内层 WHERE）
FROM (
  SELECT
    "id",
    "dept_id",
    CASE
      WHEN "phone" IS NULL THEN NULL
      WHEN length(CAST("phone" AS TEXT)) >= 7
        THEN substr(CAST("phone" AS TEXT), 1, 3) || '****' || substr(CAST("phone" AS TEXT), -4)
      ELSE '***'
    END AS "phone",
    "order_amt"
  FROM "dwd_orders"
  WHERE (<合并后的 RLS 布尔表达式>)
) AS o
```

**四大安全与性能保证**：
- **免疫 `OR 1=1` 注入**：用户条件在派生表外层，无法突破内层 `WHERE (<RLS>)`。
- **免疫脱敏列侧信道探测**：外层 `WHERE phone LIKE '1381234%'` 作用在已脱敏后的 `phone` 列上，无法反推明文。
- **`SELECT *` 自动安全裁剪**：`DENY` 列根本不在内层投影中，外层 `SELECT *` 自动跳过禁查列且不报错。
- **DataFusion 优化器自动下推**：`PushDownFilter` 与 `PushDownProjection` 会将内层 RLS 谓词与外层非脱敏列条件一并下推到 `RustSqlTableProvider::scan` 触发 Parquet ZoneMap / PageIndex 剪枝，且未被引用的脱敏列会被列裁剪完全跳过计算。

### Stage 4：会话函数常量折叠（`CURRENT_USER()` / `SESSION_USER()` / `CURRENT_ATTR('k')` / `CURRENT_ATTR_LIST('k')`）
- 在 AST 中将 `CURRENT_USER()` 折叠为有效用户名字符串字面量（如 `'emp_10086'`），`SESSION_USER()` 折叠为认证登录名，`CURRENT_ATTR('key')` 折叠为对应属性值字面量或 `NULL`。
- 对于多部门/多区域逗号分隔属性，支持在 `IN (...)` 中使用 `CURRENT_ATTR_LIST('dept_ids')`（如 `dept_id IN (CURRENT_ATTR_LIST('dept_ids'))`）：自动展开为 `dept_id IN ('D01', 'D02')` 字面量列表直推 Parquet ZoneMap；属性缺失或为空时折叠为 `IN (NULL)`（Fail-Closed 返回 0 行）。
- 折叠后既不需要在 SQLite 连接池里维护线程局部状态污染缓存，也能让 DataFusion `plan_cache` 天然按不同改写 SQL 隔离（零跨用户缓存串用），且常量值直接参与 Parquet ZoneMap 剪枝！
- 同时在无改写快路径（如直接执行 `SELECT CURRENT_USER()`）上也在协议层/改写层统一折叠，保证 Native 与 MySQL 双协议表现 100% 一致。

### Stage 5：防绕过外围门禁与双层安全审计

| 入口 | 治理约束 |
|---|---|
| `Native Message::Prepare` & `MySQL COM_STMT_PREPARE` | 按有效用户先执行安全校验与改写，再做 SQLite `prepare`，防止通过 `PREPARE` 探测无权表/禁查列元数据 |
| `Native Message::DumpDb` | 受表/行/列治理限制的非 Admin 用户**直接拒绝**（防止下载整库 `main.db` 绕过行列隔离） |
| `Native Message::CdcStatus` / `CdcFetch` | 受 RLS/CLS 限制的用户拒绝拉取整表 CDC；表级 RBAC 用户仅允许订阅已授权表 |
| `SHOW TABLES` / `SHOW FULL TABLES` / `SHOW RUSTSQL TABLES` | 按有效用户可见表/视图列表实时过滤 |
| `SHOW COLUMNS` / `DESCRIBE` / `COM_FIELD_LIST` | 先验表权限，再剔除 `DENY` 列 |
| `SHOW CREATE TABLE` / `SHOW CREATE VIEW` / `SHOW CREATE TRIGGER` | 先验对象权限；表存在 `DENY` 列时拒绝 `SHOW CREATE TABLE`；受限非管理员拒绝 `SHOW CREATE VIEW`（防暴露底表结构）；`SHOW CREATE TRIGGER` 校验目标表可见性 |
| `information_schema` (`TABLES`/`VIEWS`/`COLUMNS`/`STATISTICS`/`KEY_COLUMN_USAGE`/`TABLE_CONSTRAINTS`/`REFERENTIAL_CONSTRAINTS`) | 过滤无权表/视图与 `DENY` 列；受限非管理员隐藏 `VIEWS.VIEW_DEFINITION`；外键约束自动跳过指向 `DENY` 列或无权表的引用 |
| `MySQL COM_RESET_CONNECTION` | 自动执行 `RESET SESSION AUTHORIZATION` 恢复为登录认证用户，防止连接池复用串身份 |
| **双层安全审计（`audit.log` + `sec_audit_log`）** | 第 4 独立按日轮转日志通道 `<log_dir>/audit.log`（与 `rustsql.log`/`slow.log`/`error.log` 完全解耦）：高频常规事件（`AUTH_OK`、代理 `DATA_QUERY`）仅流式写 `audit.log` 零写锁开销；关键事件（`AUTH_FAIL`、`ADMIN_SQL`、`PASSWORD_CHANGE`、`IMPERSONATE_*`、`ACCESS_DENIED`）同步持久化到 `.security/security.db` 的 `sec_audit_log`（滚动 5 万条）供 `SHOW RUSTSQL AUDIT` 查询；入库与落盘前均经 `redact_sensitive_sql` 强制抹除明文密码。 |

---

## 6. 集群模式（OpenRaft）自动同步与高可用架构

安全治理目录已原生接入 RustSQL 的 **OpenRaft 集群状态机**，在单机与 2+1 / 多节点高可用集群下行为完全一致：

1. **Raft 日志确定性复制（`ExecSecurityAdmin` & `PurgeOrphanSecurityPolicies`）**：
   - 所有安全变更 DDL/DCL（`CREATE/ALTER/DROP USER|ROLE|ROW POLICY|COLUMN POLICY`、`GRANT/REVOKE`、`SET/DROP USER ATTRIBUTE`）、用户自助改密（`ALTER CURRENT USER`，在转发前已脱敏重写为 `ALTER USER <self> IDENTIFIED BY HASH '<hash>'` 确保明文密码不落 Raft 日志）以及 `PURGE RUSTSQL ORPHAN POLICIES` 在入口节点完成鉴权与校验后，统一由 Leader 写入 OpenRaft 日志并复制到所有 Data 与 Voter 节点。
   - **Follower 透明转发**：管理员（或自助改密用户）连到任意 Follower 节点执行变更，Coordinator 通过内部 HMAC 认证 RPC（`ForwardExec`）透明转发至 Leader 提交，并等待本 Follower 应用至对应 `committed_log_index` 后返回，实现同节点立即可见（Read-After-Write）。
2. **崩溃恢复单事务幂等水位（`sec_meta.last_raft_index`）**：
   - 每个节点在应用 `ExecSecurityAdmin` 时，在同一 SQLite 事务内原子写入安全表变更与 `sec_meta.last_raft_index` 水位，并随后刷新内存 `ArcSwap<SecuritySnapshot>`。
   - 若节点在落盘 `sm_meta.json` 前意外宕机，重启后 OpenRaft 重放历史日志时对 `log_index <= last_raft_index` 自动幂等跳过，绝不会因重复创建用户/角色报错或导致状态分叉。
3. **快照打包与扩容节点自动同步（`RSSNAP01` 向后兼容）**：
   - `SnapshotArchiveHeader` 新增向后兼容字段 `has_security_db`（旧快照默认 `false`）。`build_snapshot` 在 `sm_op_lock` 下通过 SQLite Online Backup API 与业务库在同一 `last_applied_log_id` 时间点一致导出 `.security/security.db`；
   - 新扩容节点（`ALTER CLUSTER ADD NODE ...`）或滞后节点执行 `install_snapshot` 时自动还原全量动态用户、角色、属性、授权与行列策略，并保留本节点 `rustsql.toml` 中的静态引导账号。
4. **从节点读一致性与登录鉴权追平**：
   - `SHOW RUSTSQL USERS|ROLES|GRANTS|POLICIES` 及所有受控业务查询在读取 `SecuritySnapshot` 之前先执行 `ensure_read_consistency`（`Session` 等待会话写 LSN，`Linearizable` 经 quorum `ReadIndex` 追平）。
   - Native / MySQL 协议在从节点登录鉴权或执行 `SET SESSION AUTHORIZATION` 时，若本地尚未命中新用户或密码刚轮换，自动触发一次 `sync_read` 追平再复验；在 `Linearizable` 一致性模式下，动态账号的每次登录与查询前均执行线性一致追平，确保 `ALTER USER ... DISABLE` 在全集群即时封禁。

---

## 7. 分阶段实现与验证计划

1. **Phase 1（安全目录与动态 RBAC）**：实现 `crates/rustsql-engine/src/security/{mod,store,admin}.rs`，落地 `.security/security.db` 持久化、`ArcSwap` 热快照、`CREATE/ALTER/DROP USER/ROLE/POLICY`、`GRANT/REVOKE`、`SHOW RUSTSQL USERS/ROLES/GRANTS/POLICIES` 与单元测试。
2. **Phase 2（AST 治理改写与视图 OLAP 展开）**：实现 `crates/rustsql-engine/src/security/rewrite.rs`，落地表/视图 RBAC、视图递归展开直通 OLAP、RLS（`PERMISSIVE`/`RESTRICTIVE`/Fail-Closed/`SECURITY DEFINER` 子查询）、CLS（`DENY`/`ALLOW`/`MASK_NULL`/`MASK_REDACT`/`MASK_PHONE`/`MASK_EMAIL`/`MASK_HASH`/`MASK_EXPR`）以及 `CURRENT_USER()`/`CURRENT_ATTR()` 折叠，并在 `DatabaseManager` 中接入 `execute_for_user` / `prepare_for_user`。
3. **Phase 3（双协议全量集成）**：在 `rustsql-server/src/native.rs` 与 `rustsql-mysql/src/{server,compat}` 接入动态认证、`SET/RESET SESSION AUTHORIZATION`、`COM_RESET_CONNECTION` 身份复位、`DumpDb`/`CDC` 门禁、`SHOW`/`information_schema` 表列过滤。
4. **Phase 4（全量单测、多协议端到端集成测试与覆盖率验证）**：
   - 单元测试覆盖所有正常路径、边界与攻击绕过用例（`OR 1=1`、子查询/CTE、脱敏列 `WHERE` 侧信道、视图继承底表策略与 OLAP 路由验证、权限热更新、代理身份事务拦截），实测新增安全模块行覆盖率 **`>= 85%`**；
   - 端到端集成测试同时通过真实 **Native Client** 与 **MySQL 协议客户端** 验证完整治理闭环，并跑通全 workspace 既有测试与 Clippy（`-D warnings`）确保零回归。
