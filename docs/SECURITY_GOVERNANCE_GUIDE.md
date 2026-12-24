# RustSQL 数据安全治理与定制 SQL 使用手册

> **适用对象**：数据治理工程师、DBA，以及后续基于 RustSQL 二次开发**权限管理平台 / 开放平台 API** 的前后端研发人员。
>
> 本文档严格对应当前代码实现，完整列出 RustSQL 定制的安全治理 SQL 语法、返回结果集结构、生效规则与平台对接范式。底层架构设计与安全边界论证另见 [SECURITY_GOVERNANCE_DESIGN.md](SECURITY_GOVERNANCE_DESIGN.md)。

---

## 目录

1. [适用范围与生效特性](#1-适用范围与生效特性)
2. [通用词法与管理平台拼接规范](#2-通用词法与管理平台拼接规范)
3. [定制 SQL 语法完全参考](#3-定制-sql-语法完全参考)
   - [3.1 用户管理（CREATE / ALTER / DROP USER / ALTER CURRENT USER）](#31-用户管理create--alter--drop-user--alter-current-user)
   - [3.2 用户属性 ABAC（SET / DROP USER ATTRIBUTE）](#32-用户属性-abacset--drop-user-attribute)
   - [3.3 角色与角色继承（CREATE / DROP / GRANT / REVOKE ROLE）](#33-角色与角色继承create--drop--grant--revoke-role)
   - [3.4 表与视图授权（GRANT / REVOKE）](#34-表与视图授权grant--revoke)
   - [3.5 行级安全策略 RLS 与受控写（CREATE / DROP ROW POLICY）](#35-行级安全策略-rls-与受控写create--drop-row-policy)
   - [3.6 列级安全与动态脱敏 CLS（物理表 + 视图）](#36-列级安全与动态脱敏-cls物理表--视图)
   - [3.7 会话身份内置函数（CURRENT_USER / SESSION_USER / CURRENT_ATTR / CURRENT_ATTR_LIST）](#37-会话身份内置函数)
   - [3.8 连接池受控身份切换（SET / RESET SESSION AUTHORIZATION）](#38-连接池受控身份切换set--reset-session-authorization)
   - [3.9 管理元数据、审计日志与孤儿策略巡检（SHOW / PURGE RUSTSQL ...）](#39-管理元数据审计日志与孤儿策略巡检show--purge-rustsql-)
4. [权限判定、合并与绕过防御规则](#4-权限判定合并与绕过防御规则)
5. [典型业务落地完整脚本（50 张核心表 + 500 名员工）](#5-典型业务落地完整脚本50-张核心表--500-名员工)
6. [管理平台、审计通道与安全目录备份最佳实践](#6-管理平台审计通道与安全目录备份最佳实践)
7. [常见报错与排查速查表](#7-常见报错与排查速查表)

---

## 1. 适用范围与生效特性

| 维度 | 说明 |
|---|---|
| **全协议统一生效** | 同时覆盖 RustSQL 原生协议（默认 `:6330`）和 MySQL 协议（默认 `:3307`），Navicat / DBeaver / BI 工具 / 官方 SDK / AI CLI / MCP / 开放平台 API 走同一套内核判定与改写。 |
| **执行权限要求** | 安全管理命令（用户/角色/属性/授权/行列策略/`SHOW/PURGE RUSTSQL ...`）**仅限 `admin` 角色账号**执行；普通动态用户仅允许执行 `ALTER CURRENT USER` 修改自身密码。 |
| **持久化、审计与热生效** | 持久化在 `<data_dir>/.security/security.db`（权限 `0600`），每次变更原子落盘并刷新内存 `ArcSwap` 快照，**立即热生效，无需重启服务**；同时支持独立按日轮转文件 `<log_dir>/audit.log` 与库内 `sec_audit_log` 双层审计日志（全自动密码脱敏）。 |
| **向后兼容 `rustsql.toml`** | 配置文件 `[[users]]` 中声明的静态引导账号继续有效，且**不可通过 SQL `ALTER USER` / `DROP USER` 修改或删除**；未配置任何对象级授权/行列策略的既有账号保持原样零开销运行。 |
| **集群模式自动同步** | 原生接入 OpenRaft 状态机：在 Leader 或任意 Follower 执行安全变更命令均自动经 Raft 复制到全集群并热生效；滞后节点与 `ALTER CLUSTER ADD NODE` 新扩容节点通过 Raft 快照（`InstallSnapshot`）自动同步全量动态账号、角色、属性与行列策略；`rustsql.toml` 静态引导账号仍以各节点本地配置为准。 |

---

## 2. 通用词法与管理平台拼接规范

管理平台后台拼装定制 SQL 时，务必遵守以下规则：

1. **标识符白名单（强校验）**
   - 用户名、角色名、属性键名、表/视图名、列名、策略名均须满足：`^[a-zA-Z0-9_.-]{1,64}$`。
   - **统一按小写存储与匹配**：例如 `CREATE USER Emp_001` 与 `GRANT ... TO USER emp_001` 指向同一账号 `emp_001`。
   - 库名按 RustSQL 库名规则校验（不可为空或包含路径穿越字符）。
2. **字符串转义**
   - 密码、属性值、策略表达式里的字符串字面量使用单引号 `'...'`，内部单引号按标准 SQL 规则写成两个单引号 `''`（例如 `'O''Reilly'`）。
3. **严禁多语句拼接**
   - 所有安全管理命令与 `SET/RESET SESSION AUTHORIZATION` 均**禁止单次请求包含多条语句**（例如 `CREATE USER ...; DROP TABLE ...` 或策略表达式里混入 `;`），服务端会直接返回 `Protocol` 错误，不会落入 SQLite。
4. **显式声明授权主体类型（管理平台强烈推荐）**
   - 语法虽然兼容省略 `USER` / `ROLE`（系统自动按已存在的用户名/角色名推断），但当系统中同时存在同名的用户与角色时会报歧义错误。**管理平台生成 SQL 时请始终显式写出 `USER <name>` 或 `ROLE <name>`**。
5. **密码哈希免明文传输（可选）**
   - `IDENTIFIED BY '<明文>'` 会在服务端自动计算双协议哈希；若管理平台不希望在 SQL 审计日志中出现明文密码，可先在平台侧生成哈希再调用 `IDENTIFIED BY HASH '<hash>'`。
   - 双协议哈希格式（同时支持 Native 和 MySQL 登录）：
     ```text
     rustsql:<64位小写hex(SHA256(password))>:<40位小写hex(SHA1(SHA1(password)))>
     ```

---

## 3. 定制 SQL 语法完全参考

> 约定：`[...]` 表示可选项，`<...>` 表示参数占位符，`|` 表示多选一，关键字大小写不敏感。所有变更类命令成功时返回 `QueryResult::Exec { rows_affected: 1 }`（MySQL 协议下返回 `OK` 包）。

### 3.1 用户管理（`CREATE / ALTER / DROP USER` / `ALTER CURRENT USER`）

#### 创建用户

```sql
CREATE USER [IF NOT EXISTS] <username>
    IDENTIFIED BY '<plain_password>' | IDENTIFIED BY HASH '<rustsql_hash>'
    [ROLE admin | readwrite | readonly]
    [DATABASES ('<db1>', '<db2>', ...)]
    [ALLOW IMPERSONATE]
    [COMMENT '<description>']
```

**参数与默认行为**：
- `IF NOT EXISTS`：用户已存在（含静态引导账号）时静默成功，推荐管理平台幂等同步时使用。
- `ROLE`：基础系统角色，**默认 `readonly`**。
  - `readonly`：只读用户，**永远无法执行任何写操作或开启 `BEGIN` 写事务**（即使被授予了表级 `INSERT/UPDATE/DELETE`，基础角色仍作为硬天花板拦截写操作）。
  - `readwrite`：具备写能力，可对**未受 RLS/CLS 约束且已授权**的表执行写操作。
  - `admin`：超级管理员，绕过所有表/行/列策略，可执行安全治理命令，默认自带 `ALLOW IMPERSONATE`。
- `DATABASES (...)`：
  - **省略 `DATABASES (...)` 或传空列表 `DATABASES ()`**（推荐给受控员工使用）：自动开启 **`default_deny = 1`（白名单治理模式）**——该用户默认看不见任何库和表，只能访问显式 `GRANT` 给自己或所属角色的库与表/视图。
  - **显式指定 `DATABASES ('default')` 或 `DATABASES ('*')`**：`default_deny = 0`，可访问指定库（其中若该库无任何表级授权或策略，则保持库级全可见；一旦该用户获得任意表级授权或目标表配置了策略，即切入细粒度表/行/列管控）。
- `ALLOW IMPERSONATE`：允许该账号通过 `SET SESSION AUTHORIZATION` 切换为其他用户身份（专为开放平台 API 网关连接池设计）。

**示例**：
```sql
-- 创建普通受控员工（默认 readonly + 白名单默认拒绝）
CREATE USER IF NOT EXISTS emp_1001 IDENTIFIED BY 'Init@2026';

-- 使用预计算哈希创建可写分析账号
CREATE USER analyst_a IDENTIFIED BY HASH 'rustsql:5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8:...' ROLE readwrite;

-- 创建开放平台 API 连接池专用网关账号（只读 + 仅限 default 库 + 允许身份切换）
CREATE USER api_gw IDENTIFIED BY 'GwSecret#99' ROLE readonly DATABASES ('default') ALLOW IMPERSONATE;
```

#### 修改用户

```sql
ALTER USER <username>
    [IDENTIFIED BY '<plain_password>' | IDENTIFIED BY HASH '<rustsql_hash>']
    [ROLE admin | readwrite | readonly]
    [DATABASES ('<db1>', ...)]
    [ALLOW IMPERSONATE | DENY IMPERSONATE]
    [ENABLE | DISABLE]
    [COMMENT '<description>']
```

**说明**：
- 多个子句可按任意顺序组合，未指定的字段保持原值。
- `DISABLE` 会**立即拦截**该账号的新登录，并使其已在线长连接以及被 `api_gw` 代理的会话在下一次查询时立即返回 `Permission` 错误，适合员工离职/风控紧急封禁。
- 修改 `rustsql.toml` 中定义的引导账号会返回 `Permission` 错误。

**示例**：
```sql
-- 员工离职立即禁用
ALTER USER emp_1001 DISABLE;

-- 重置密码并恢复启用
ALTER USER emp_1001 IDENTIFIED BY 'NewPass@2026' ENABLE;

-- 收回连接池身份切换能力
ALTER USER api_gw DENY IMPERSONATE;
```

#### 用户自助修改密码（无需 Admin 权限）

```sql
ALTER CURRENT USER
    IDENTIFIED BY '<new_password>' | IDENTIFIED BY HASH '<rustsql_hash>'
    [OLD PASSWORD '<old_password>']
```

**说明**：
- 任何已启用的动态用户（含 `readonly` 普通员工）在 Native 或 MySQL 协议下均可自助轮换自己的密码；在集群模式下从任意 Follower 执行也会自动通过 OpenRaft 同步全集群。
- 指定 `OLD PASSWORD` 时会先校验原密码，错误返回 `Auth` 异常。
- 禁止在 `SET SESSION AUTHORIZATION` 代理切换状态下执行（必须先 `RESET SESSION AUTHORIZATION`），且禁止修改 `rustsql.toml` 静态引导账号密码。
- 内部自动转为 `ALTER USER <self> IDENTIFIED BY HASH '<hash>'` 后再入审计与 Raft 复制，明文密码绝不落盘。

#### 删除用户

```sql
DROP USER [IF EXISTS] <username>
```

**级联清理行为**：原子事务内同步删除该用户在 `sec_users`、`sec_user_roles`（角色关系）、`sec_user_attrs`（用户属性）、`sec_table_grants`（用户直授表权限）、`sec_row_policies`（`FOR USER` 行策略）、`sec_column_policies`（`FOR USER` 列策略）中的全部记录。不可删除 `rustsql.toml` 引导账号。

---

### 3.2 用户属性 ABAC（`SET / DROP USER ATTRIBUTE`）

用于为员工绑定工号、部门、区域、门店、业务线等动态标签，供行级策略中的 `CURRENT_ATTR('<key>')` 引用。

```sql
-- 新增或覆盖属性（Upsert 幂等，要求用户已存在）
SET USER ATTRIBUTE <username> <attr_key> = '<attr_value>'

-- 删除属性（属性不存在时也静默成功）
DROP USER ATTRIBUTE <username> <attr_key>
```

**说明**：
- 静态引导账号也可以绑定属性，但仅当用户非 `admin` 时才会参与 RLS 过滤。
- 修改属性后**无需重连**，下一条 SQL 查询立即按新属性值生效。

**示例**：
```sql
SET USER ATTRIBUTE emp_1001 dept_id = 'D01';
SET USER ATTRIBUTE emp_1001 region = 'east';
SET USER ATTRIBUTE emp_1001 emp_no = '1001';
DROP USER ATTRIBUTE emp_1001 region;
```

---

### 3.3 角色与角色继承（`CREATE / DROP / GRANT / REVOKE ROLE`）

```sql
CREATE ROLE [IF NOT EXISTS] <role_name> [COMMENT '<description>']

DROP ROLE [IF EXISTS] <role_name>

-- 将角色授予用户
GRANT ROLE <role_name> TO [USER] <username>
REVOKE ROLE <role_name> FROM [USER] <username>

-- 角色继承（子角色自动继承父角色的全部表授权与行列策略，支持多层传递且自动检测防环）
GRANT ROLE <parent_role> TO ROLE <child_role>
REVOKE ROLE <parent_role> FROM ROLE <child_role>
```

**说明**：
- 一个用户可同时拥有多个角色，且子角色自动传递继承父角色及其祖先角色的全部权限与策略（`GRANT ROLE base_bi TO ROLE sales_mgr` 后，拥有 `sales_mgr` 的员工自动继承 `base_bi` 的所有授权）。
- 若角色继承形成直接自环或间接闭环（如 `A -> B -> A`），系统立即返回 `Protocol` 错误拒绝写入。
- `GRANT ROLE` 幂等（重复授予不报错），要求角色和目标主体均已存在。
- `DROP ROLE` 会原子级联删除该角色的所有用户成员关系、角色继承关系、表授权及 `FOR ROLE` 行/列策略。

**示例**：
```sql
CREATE ROLE IF NOT EXISTS bi_base COMMENT '基础公共只读维度角色';
CREATE ROLE IF NOT EXISTS bi_sales COMMENT '销售部角色，继承基础角色';
GRANT ROLE bi_base TO ROLE bi_sales;
GRANT ROLE bi_sales TO USER emp_1001;
REVOKE ROLE bi_base FROM ROLE bi_sales;
DROP ROLE IF EXISTS temp_audit_role;
```

---

### 3.4 表与视图授权（`GRANT / REVOKE`）

```sql
GRANT <priv_list> ON [TABLE | VIEW] [<db_name>.]<object_name>
    TO [USER <username> | ROLE <role_name>]

REVOKE <priv_list> ON [TABLE | VIEW] [<db_name>.]<object_name>
    FROM [USER <username> | ROLE <role_name>]
```

**参数说明**：
- `<priv_list>`：逗号分隔的权限组合，可选值：`SELECT`、`INSERT`、`UPDATE`、`DELETE`、`ALL`（`ALL` 等价于四者全选；兼容写法 `ALL PRIVILEGES`）。
- `[TABLE | VIEW]`：可选修饰词，表和视图共享同一命名空间。
- `[<db_name>.]<object_name>`：
  - 省略 `<db_name>.` 时默认取当前会话所在库（建议管理平台始终传全限定名 `<db>.<table>`）。
  - 支持库级或对象级通配符 `*`，例如 `GRANT SELECT ON default.* TO ROLE bi_sales` 或 `GRANT SELECT ON *.* TO ROLE auditor`。
  - 重复 `GRANT` 按位合并权限（幂等）；`REVOKE` 按位扣减权限，扣减至空时自动移除该授权记录。

**示例**：
```sql
-- 将核心宽表与共享视图只读权授予角色
GRANT SELECT ON default.dwd_orders TO ROLE bi_sales;
GRANT SELECT ON VIEW default.v_sales_summary TO ROLE bi_sales;

-- 授予普通工作表读写权给指定用户
GRANT SELECT, INSERT, UPDATE, DELETE ON default.user_notes TO USER analyst_a;

-- 回收写权限（保留 SELECT）
REVOKE INSERT, UPDATE, DELETE ON default.user_notes FROM USER analyst_a;
```

---

### 3.5 行级安全策略 RLS 与受控写（`CREATE / DROP ROW POLICY`）

```sql
CREATE [OR REPLACE] ROW POLICY <policy_name>
    ON [<db_name>.]<table_or_view_name>
    [AS PERMISSIVE | AS RESTRICTIVE]
    FOR ALL | FOR ROLE <role_name> | FOR USER <username>
    USING (<boolean_sql_expr>)
    [WITH CHECK (<boolean_sql_expr>)]
    [COMMENT '<description>']

DROP ROW POLICY [IF EXISTS] <policy_name>
    ON [<db_name>.]<table_or_view_name>
```

**关键参数说明**：
- `OR REPLACE`：同 `(db_name, table_name, policy_name)` 已存在时原子更新，管理平台编辑策略时推荐使用；不带 `OR REPLACE` 时重名会报错。
- `ON [<db_name>.]<table_or_view_name>`：**必须为具体库名和表/视图名，禁止使用 `*` 通配符**。既可以挂在物理表上（所有引用该物理表的查询和共享视图自动继承），也可以直接挂在共享视图上（对视图输出列做二次行过滤）。
- `AS PERMISSIVE | AS RESTRICTIVE`：**默认 `PERMISSIVE`**。
  - 同一张表对同一用户命中的所有 `PERMISSIVE` 策略用 **`OR`** 合并；
  - 命中的所有 `RESTRICTIVE` 策略用 **`AND`** 强制叠加；
  - **Fail-Closed（默认全拒绝）**：只要表上存在至少一条行策略，如果当前非管理员用户一条 `PERMISSIVE` 策略都没命中，系统自动注入 `WHERE 1 = 0`（返回 0 行），绝不会泄露全表数据。
- `USING (<boolean_sql_expr>)`：
  - 控制读可见性（以及受控 `UPDATE`/`DELETE` 的目标行范围）。写入时会做 SQL 表达式语法与多语句防注入校验。
  - **支持 `SECURITY DEFINER` 权限映射子查询**：`USING (...)` 中引用的辅助权限表（如 `_user_dept_scope`）**不需要对普通员工授予 `SELECT` 权限**；员工直接查 `_user_dept_scope` 会被拒，但由管理员写入行策略的子查询可由引擎安全执行。
- `WITH CHECK (<boolean_sql_expr>)`（可选，开启 RLS 表的安全行级写入）：
  - **省略 `WITH CHECK`**：保持最高安全级别（Fail-Closed），非管理员禁止对该 RLS 表执行 `INSERT` / `UPDATE` / `DELETE`。
  - **声明 `WITH CHECK`（且目标表未配置任何列级 `DENY`/`MASK` 策略）**：具备 `readwrite` 基础角色及对应表写权限的用户可执行受控写：
    - `INSERT`（含多行 `VALUES` 与 `INSERT ... SELECT`）：每一行写入前经确定性 UDF 原子校验 `WITH CHECK`，任一行越权立即整体回滚并返回 `Permission` 错误；
    - `UPDATE`：自动仅作用于 `USING` 可见行（不可见行静默影响 0 行），且修改后的新列值必须通过 `WITH CHECK` 校验，否则回滚报错（防止将自己部门的数据篡改到其他部门）；
    - `DELETE`：自动仅删除 `USING` 可见行；
    - 多策略合并规则与 PostgreSQL 一致：命中多条 `PERMISSIVE` 时 `WITH CHECK` 取 `OR`，命中 `RESTRICTIVE` 时取 `AND`（若 `RESTRICTIVE` 省略 `WITH CHECK` 则回退复用其 `USING`）。
  - **MySQL 连接执行 DDL 注意**：通过 MySQL 协议执行 `CREATE ROW POLICY` 时，引擎已自动跳过会话函数预处理，策略内的 `CURRENT_USER()` 会原样保留并按查询者动态求值。

**示例**：
```sql
-- 1) 组织属性直推（性能最优，自动下推 Parquet ZoneMap）
CREATE OR REPLACE ROW POLICY rls_dept ON default.dwd_orders
    AS PERMISSIVE FOR ROLE bi_sales
    USING (dept_id = CURRENT_ATTR('dept_id'))
    COMMENT '销售只读本部门订单';

-- 2) 多值部门属性直推（无需权限映射表，直接折叠为 IN ('D01', 'D02')）
CREATE OR REPLACE ROW POLICY rls_multi_dept ON default.dwd_orders
    AS PERMISSIVE FOR ROLE regional_mgr
    USING (dept_id IN (CURRENT_ATTR_LIST('dept_ids')))
    COMMENT '大区经理按多部门属性过滤';

-- 3) 启用受控行级写入（仅允许操作本部门且非已关闭状态的工单）
CREATE OR REPLACE ROW POLICY rls_tickets_rw ON default.tickets
    AS PERMISSIVE FOR ROLE ops_team
    USING (dept_id = CURRENT_ATTR('dept_id'))
    WITH CHECK (dept_id = CURRENT_ATTR('dept_id') AND status != 'closed')
    COMMENT '工单表按部门行级隔离写入';

-- 4) 多对多权限映射表（SECURITY DEFINER，员工无需 _user_dept_scope 的查询权）
CREATE OR REPLACE ROW POLICY rls_scope_map ON default.dwd_orders
    AS PERMISSIVE FOR ROLE regional_mgr
    USING (dept_id IN (SELECT dept_id FROM _user_dept_scope WHERE emp_no = CURRENT_USER()));

-- 5) 强制叠加租户隔离边界（所有非管理员必须同时满足）
CREATE OR REPLACE ROW POLICY rls_tenant ON default.dwd_orders
    AS RESTRICTIVE FOR ALL
    USING (tenant_id = CURRENT_ATTR('tenant_id'));

-- 6) 删除策略
DROP ROW POLICY IF EXISTS rls_scope_map ON default.dwd_orders;
```

---

### 3.6 列级安全与动态脱敏 CLS（物理表 + 视图）

```sql
CREATE [OR REPLACE] COLUMN POLICY <policy_name>
    ON [<db_name>.]<table_or_view_name>.<column_name>
    FOR ALL | FOR ROLE <role_name> | FOR USER <username>
    <action>
    [COMMENT '<description>']

DROP COLUMN POLICY [IF EXISTS] <policy_name>
    ON [<db_name>.]<table_or_view_name>.<column_name>
```

> **视图级 CLS 与底层 `DENY` 列优雅兼容**：
> - 支持直接将列策略挂在共享视图的输出列上（如 `ON default.v_sales.phone FOR ROLE bi_sales MASK PHONE`），SQLite 与 DataFusion OLAP 均自动生效。
> - 当共享视图中包含显式列或派生计算列引用了底层物理表的 `DENY` 列（例如 `CREATE VIEW v AS SELECT id, cost_amt, order_amt - cost_amt AS profit, order_amt FROM dwd_orders` 且 `cost_amt` 为 `DENY`）时：
>   - 查询 `SELECT id, order_amt FROM v` 或 `SELECT * FROM v` 会**自动静默裁剪被污染的 `cost_amt` 与 `profit` 投影项**并正常返回其余列；
>   - 显式查询 `SELECT cost_amt FROM v` 或 `SELECT profit FROM v` 会返回明确的 `Permission` 拒绝错误。

**支持的 `<action>` 与实测输出效果**：

| Action | 行为说明 | 示例输入 → 输出 | OLAP 兼容 |
|---|---|---|---|
| `DENY` | **彻底隐藏并禁止访问**：`SELECT *` 自动剔除该列；`SHOW COLUMNS` / `information_schema.COLUMNS` 隐藏该列；在 `SELECT`/`WHERE`/`JOIN ON`/`GROUP BY`/`HAVING`/`ORDER BY`/子查询中显式引用均直接报 `Permission` 错误；禁止 `SHOW CREATE TABLE`。 | 禁止读取 | 完全支持 |
| `ALLOW` | 显式放行明文（用于高优先级角色/用户覆盖低优先级的 `DENY` 或 `MASK`）。 | `'13812345678'` → `'13812345678'` | 完全支持 |
| `MASK NULL` | 整列置为真正的 SQL `NULL`（保留列名）。 | `'secret'` → `NULL` | 完全支持 |
| `MASK REDACT` | 非空值统一替换为 `'***'`，`NULL` 保持 `NULL`。 | `'abc'` → `'***'`；`NULL` → `NULL` | 完全支持 |
| `MASK PHONE` | 长度 `>= 7` 保留前 3 后 4，中间替换为 `****`；短于 7 位返回 `'***'`；`NULL` 保持 `NULL`。 | `'13812345678'` → `'138****5678'`；`'12345'` → `'***'` | 完全支持 |
| `MASK EMAIL` | `@` 位于第 2 位及以后时保留首字符与 `@域名`，中间替换为 `***`；无效邮箱返回 `'***'`；`NULL` 保持 `NULL`。 | `'alice@xjjk.com'` → `'a***@xjjk.com'`；`'bad'` → `'***'` | 完全支持 |
| `MASK HASH` | 非空值计算 32 位小写 MD5（支持脱敏后仍做等值 `JOIN` / 去重 `COUNT(DISTINCT)`）；`NULL` 保持 `NULL`。 | `'310101...'` → `'e10adc39...'` | 完全支持 |
| `MASK EXPR (<sql_expr>)` | 自定义 SQL 脱敏表达式（如封顶、分段、自定义截取）。为确保不回退 SQLite，建议使用 OLAP 与 SQLite 双引擎均支持的标量函数（`CASE WHEN`、`CAST`、`substr`、`length`、`instr`、`md5`、`||`、`COALESCE`）。 | 如 `CASE WHEN bonus > 100 THEN 100.0 ELSE bonus END` | 取决于表达式 |

**列策略优先级与冲突裁决**：
1. 作用域精确度优先：**`FOR USER`（3） > `FOR ROLE`（2） > `FOR ALL`（1）**。
2. 同一精确度层级若命中多条策略（例如员工同时属于两个角色，一个 `ALLOW` 一个 `MASK PHONE`）：
   - `ALLOW` 优先于限制策略；
   - 否则按严格度取最严：`DENY` > `MASK NULL` > `MASK REDACT` > `MASK HASH` > `MASK PHONE` / `MASK EMAIL` > `MASK EXPR`。
3. **防侧信道保证**：脱敏表达式在物理表最内层派生子查询内完成，用户外层 `WHERE phone = '13812345678'` 看到的已经是脱敏后的 `'138****5678'`，无法通过二分或等值枚举反推原值。

**示例**：
```sql
-- 全局隐藏成本列，全局脱敏手机号，HR 角色看明文手机号，自定义封顶奖金列
CREATE OR REPLACE COLUMN POLICY cls_cost ON default.dwd_orders.cost_amt FOR ALL DENY;
CREATE OR REPLACE COLUMN POLICY cls_phone_all ON default.dwd_orders.phone FOR ALL MASK PHONE;
CREATE OR REPLACE COLUMN POLICY cls_phone_hr ON default.dwd_orders.phone FOR ROLE hr_clear ALLOW;
CREATE OR REPLACE COLUMN POLICY cls_bonus ON default.dwd_orders.bonus FOR ALL
    MASK EXPR (CASE WHEN bonus > 100 THEN 100.0 ELSE bonus END);

DROP COLUMN POLICY IF EXISTS cls_bonus ON default.dwd_orders.bonus;
```

---

### 3.7 会话身份内置函数

可在行级策略 `USING (...)`、视图定义或普通业务 SQL 中调用（在执行前被 AST 常量折叠为字符串字面量或 `NULL`）：

| 函数 | 返回值 | 说明 |
|---|---|---|
| `CURRENT_USER()` | 当前**有效执行用户**（小写用户名） | 若连接池执行了 `SET SESSION AUTHORIZATION 'emp_1001'`，返回 `'emp_1001'`；否则返回登录用户名。 |
| `SESSION_USER()` | 当前连接**最初认证的物理登录用户** | 即使执行了 `SET SESSION AUTHORIZATION 'emp_1001'`，仍返回网关账号 `'api_gw'`（常用于审计追踪）。 |
| `CURRENT_ATTR('<key>')` | 当前**有效执行用户**的对应属性值；属性不存在返回 `NULL` | 键名不区分大小写；折叠为常量后可直接下推 Parquet 索引与 ZoneMap 过滤。 |
| `CURRENT_ATTR_LIST('<key>')` | 仅限 `IN (CURRENT_ATTR_LIST('<key>'))` 使用：将逗号分隔的多值属性（如 `'D01, D02'`）直接折叠为字面量列表 `IN ('D01', 'D02')` | 无需额外建权限映射表即可实现多部门/多区域 OLAP 极速下推；属性缺失或为空时折叠为 `IN (NULL)`（Fail-Closed 返回 0 行）。 |

> **MySQL 协议细节提示**：为 100% 兼容 MySQL 生态客户端（Navicat/驱动探测），MySQL 协议下直接执行顶层 `SELECT CURRENT_USER()` 返回 `'<effective_user>@%'`；而在策略 `USING (...)`、共享视图、或 RustSQL 原生协议下 `CURRENT_USER()` 返回纯用户名 `'<effective_user>'`。

---

### 3.8 连接池受控身份切换（`SET / RESET SESSION AUTHORIZATION`）

专为**开放平台 API / BI 中台后端连接池**设计：无需为几百名员工各自维护数据库连接，只用 1 个拥有 `ALLOW IMPERSONATE` 的网关账号维护连接池，每次请求按真实操作人切换上下文。

```sql
-- 切换当前连接的有效身份（支持带或不带 '='）
SET SESSION AUTHORIZATION '<target_username>'
SET SESSION AUTHORIZATION = '<target_username>'

-- 恢复为物理登录身份（两种等价写法）
RESET SESSION AUTHORIZATION
SET SESSION AUTHORIZATION DEFAULT
```

**强安全约束**：
1. 物理登录账号（`SESSION_USER`）必须具备 `ALLOW IMPERSONATE`（或 `admin` 角色），且目标账号必须存在且处于 `ENABLE` 状态。
2. **禁止在活跃事务（`BEGIN` 未 `COMMIT/ROLLBACK`）内切换身份**，否则直接返回 `Protocol` 错误。
3. 每次 `SET` / `RESET` 切换身份后，服务端**自动清空当前连接缓存的所有 Prepared Statements**，彻底防止跨用户复用已编译执行计划。
4. 切换身份后，所有 RBAC、写权限、RLS、CLS 均严格按目标用户生效（不会继承网关账号的 `readwrite` 或其他权限）。
5. **MySQL 协议连接池归还自动复位**：标准 MySQL 驱动（如 mysql2 / PyMySQL / Go sql-driver / HikariCP）归还连接时发送 `COM_RESET_CONNECTION`，RustSQL 会**自动将有效身份复位回物理登录账号并清空预处理语句**。

---

### 3.9 管理元数据、审计日志与孤儿策略巡检（`SHOW / PURGE RUSTSQL ...`）

供**管理平台前端列表回显、对账同步、运维清理与安全审计**使用（仅 `admin` 可执行，Native 与 MySQL 协议通用）。

#### 1) 查看全部用户

```sql
SHOW RUSTSQL USERS
```

| 列名 | 类型 | 含义与取值说明 |
|---|---|---|
| `username` | `TEXT` | 用户名（小写，按字典序排列） |
| `base_role` | `TEXT` | `admin` / `readwrite` / `readonly` |
| `databases` | `TEXT` | 逗号分隔的库列表（如 `default,bi` 或 `*`；空串表示未配置库白名单） |
| `roles` | `TEXT` | 逗号分隔的所属有效角色列表（含传递继承的父角色，已排序） |
| `default_deny` | `INTEGER` | `1` = 白名单默认拒绝治理模式；`0` = 库级兼容模式 |
| `can_impersonate` | `INTEGER` | `1` = 允许 `SET SESSION AUTHORIZATION`；`0` = 禁止 |
| `enabled` | `INTEGER` | `1` = 启用；`0` = 已禁用 |
| `source` | `TEXT` | `config`（来自 `rustsql.toml` 只读引导用户）/ `dynamic`（SQL 动态管理用户） |
| `attributes` | `TEXT` | 逗号分隔的 `key=value` 属性列表（如 `dept_id=D01,region=east`） |
| `comment` | `TEXT` | 用户备注说明 |
| `created_at` | `TEXT` | 创建时间（UTC ISO-8601，静态引导用户为空串） |
| `updated_at` | `TEXT` | 最近更新时间（UTC ISO-8601） |

#### 2) 查看全部角色

```sql
SHOW RUSTSQL ROLES
```

| 列名 | 类型 | 含义与取值说明 |
|---|---|---|
| `role_name` | `TEXT` | 角色名（小写） |
| `members` | `TEXT` | 逗号分隔的直属成员用户名列表 |
| `parent_roles` | `TEXT` | 逗号分隔的直接父角色列表 |
| `comment` | `TEXT` | 角色备注说明 |
| `created_at` | `TEXT` | 创建时间（UTC ISO-8601） |
| `updated_at` | `TEXT` | 最近更新时间（UTC ISO-8601） |

#### 3) 查看表/视图授权

```sql
SHOW RUSTSQL GRANTS
SHOW RUSTSQL GRANTS FOR USER <username>
SHOW RUSTSQL GRANTS FOR ROLE <role_name>
```

| 列名 | 类型 | 含义与取值说明 |
|---|---|---|
| `grantee_type` | `TEXT` | `user` 或 `role` |
| `grantee_name` | `TEXT` | 用户名或角色名 |
| `db_name` | `TEXT` | 数据库名或 `*` |
| `object_name` | `TEXT` | 表/视图名或 `*` |
| `privileges` | `TEXT` | `ALL` 或逗号分隔的 `SELECT,INSERT,UPDATE,DELETE` |

#### 4) 查看行级与列级策略

```sql
SHOW RUSTSQL POLICIES
SHOW RUSTSQL POLICIES ON <db_name>
SHOW RUSTSQL POLICIES ON <db_name>.<table_or_view_name>
```

| 列名 | 类型 | 含义与取值说明 |
|---|---|---|
| `policy_type` | `TEXT` | `ROW` 或 `COLUMN` |
| `db_name` | `TEXT` | 数据库名 |
| `table_name` | `TEXT` | 表名或视图名 |
| `column_name` | `TEXT` | 行策略固定为 `*`；列策略为具体列名 |
| `policy_name` | `TEXT` | 策略名 |
| `grantee` | `TEXT` | 格式 `<kind>:<name>`，如 `all:*`、`role:bi_sales`、`user:emp_1001` |
| `mode_or_action` | `TEXT` | 行策略为 `PERMISSIVE` / `RESTRICTIVE`；列策略为 `ALLOW` / `DENY` / `MASK NULL` / `MASK REDACT` / `MASK PHONE` / `MASK EMAIL` / `MASK HASH` / `MASK EXPR (...)` |
| `expression` | `TEXT` | 行策略为 `USING` 条件表达式原文；列策略为空串（`MASK EXPR` 表达式已体现在 `mode_or_action` 中） |
| `check_expression` | `TEXT` | 行策略为 `WITH CHECK` 表达式原文（未配置或列策略为空串） |
| `comment` | `TEXT` | 策略备注说明 |
| `created_at` | `TEXT` | 创建时间（UTC ISO-8601） |
| `updated_at` | `TEXT` | 最近更新时间（UTC ISO-8601） |

#### 5) 查询持久化安全审计日志

```sql
SHOW RUSTSQL AUDIT
    [FOR USER <username>]
    [TYPE <event_type>]
    [LIMIT <n>]
```

- `FOR USER <username>`：匹配 `auth_user` 或 `effective_user`（方便同时追踪某员工直连与通过网关代查的全部事件）。
- `TYPE <event_type>`：按事件类型过滤，支持 `AUTH_FAIL`、`ADMIN_SQL`、`PASSWORD_CHANGE`、`IMPERSONATE_SET`、`IMPERSONATE_RESET`、`IMPERSONATE_DENY`、`ACCESS_DENIED`。
- `LIMIT <n>`：默认返回最新 100 条（倒序排列），库内滚动保留最新 50,000 条；全量流式记录（含高频 `AUTH_OK` 与代理 `DATA_QUERY`）同时落在 `<log_dir>/audit.log`。

| 列名 | 类型 | 含义与取值说明 |
|---|---|---|
| `id` | `INTEGER` | 自增审计记录 ID |
| `ts` | `TEXT` | 事件时间（UTC ISO-8601） |
| `event_type` | `TEXT` | 事件类型（如 `AUTH_FAIL`、`ADMIN_SQL`、`ACCESS_DENIED` 等） |
| `protocol` | `TEXT` | 来源通道（`native` / `mysql` / `engine` / `cluster`） |
| `auth_user` | `TEXT` | 物理登录认证用户名 |
| `effective_user` | `TEXT` | 实际执行有效用户名（代理查询时为员工名） |
| `db_name` | `TEXT` | 目标数据库名 |
| `target` | `TEXT` | 目标对象/原因标识 |
| `status` | `TEXT` | `OK` / `DENY` / `FAIL` |
| `detail` | `TEXT` | 经自动脱敏的事件详情/SQL（明文密码恒替换为 `***`） |

#### 6) 孤儿策略巡检与一键清理

当业务库、物理表、视图或字段被 `DROP` / 重建后，可使用以下命令排查并清理失效的历史授权与行列策略（集群模式下 `PURGE` 会经 OpenRaft 确定性同步至全集群）：

```sql
-- 仅巡检不修改，返回所有指向不存在库/表/视图/列的授权与策略
SHOW RUSTSQL ORPHAN POLICIES;

-- 一键删除所有孤儿记录（返回 rows_affected 为实际清理条数）
PURGE RUSTSQL ORPHAN POLICIES;
```

`SHOW RUSTSQL ORPHAN POLICIES` 返回列：`object_kind`（`GRANT`/`ROW_POLICY`/`COLUMN_POLICY`）、`db_name`、`object_name`、`column_name`、`rule_name`、`grantee`、`reason`。

---

## 4. 权限判定、合并与绕过防御规则

当一个**非管理员用户**在当前库受到治理约束（`default_deny = 1`、拥有对象级 `GRANT`、或库内存在 RLS/CLS 策略）时，引擎自动开启完整安全防护：

| 场景 | 实际行为 |
|---|---|
| **共享视图（`CREATE VIEW`）** | 查询自动将视图递归展开为底层物理表派生子查询，**走 DataFusion OLAP 引擎加速**，并强制继承底表的 RLS + CLS（无需按人建数万个视图，全局维护 40–50 张物理表或共享视图即可）。若存在循环视图引用则直接报 `Protocol` 错误，不会死循环。 |
| **`SELECT *` 展开** | 自动按表定义列顺序展开，**剔除所有 `DENY` 列**，其余受控列替换为脱敏表达式。 |
| **元数据探测过滤** | `SHOW DATABASES`、`SHOW TABLES`、`SHOW TABLE STATUS`、`SHOW RUSTSQL TABLES`、`information_schema.TABLES/VIEWS` 仅显示有权对象；`SHOW COLUMNS`、`SHOW INDEX`、`information_schema.COLUMNS/STATISTICS/KEY_COLUMN_USAGE` 自动隐藏 `DENY` 列及指向无权表/禁查列的外键；受限非管理员禁止 `SHOW CREATE VIEW`、`SHOW CREATE TRIGGER`（无权目标表）及查看 `information_schema.VIEWS.VIEW_DEFINITION`；表存在 `DENY` 列时禁止 `SHOW CREATE TABLE`。 |
| **反绕过拦截（全部返回 `Permission`）** | 禁止对受控用户开放 `DumpDb`（整库导出/备份）、`CDC` 订阅、`EXPLAIN`、`PRAGMA`（如 `table_info`/`table_list`）、查询 `sqlite_master`/`sqlite_schema`、对受 CLS 保护或未声明 `WITH CHECK` 的 RLS 表执行写操作、任何 DDL、以及多语句执行。 |
| **DML 子查询防外泄** | 即使 `readwrite` 用户对某张无策略工作表（如 `user_notes`）有写权，执行 `INSERT INTO user_notes SELECT ... FROM dwd_orders` 或 `UPDATE/DELETE ... WHERE id IN (SELECT ... FROM dwd_orders)` 时，子查询内的受控表/视图仍强制施加 RBAC、视图展开与 RLS/CLS，防止通过写表旁路窃取原值。 |
| **`PREPARE` 预编译校验** | 预编译阶段即校验表权与 `DENY` 列，并在返回的列元数据中剔除 `DENY` 列，防止借助预编译探测表结构。 |

---

## 5. 典型业务落地完整脚本（50 张核心表 + 500 名员工）

下面演示一套完整可执行的生产治理初始化模板（由 `admin` 账号执行）：

```sql
-- =====================================================================
-- 1. 创建业务明细表、维表、内部权限映射表与共享业务视图
-- =====================================================================
CREATE TABLE dwd_orders (
    id        INTEGER PRIMARY KEY,
    dept_id   TEXT,
    phone     TEXT,
    email     TEXT,
    cost_amt  REAL,
    order_amt REAL
);
CREATE TABLE dim_dept (
    dept_id   TEXT PRIMARY KEY,
    dept_name TEXT
);
-- 内部权限映射表（不对任何普通员工 GRANT，仅在行策略内作为 SECURITY DEFINER 子查询引用）
CREATE TABLE _user_dept_scope (
    emp_no  TEXT,
    dept_id TEXT
);

-- 共享业务视图（全公司共用 1 套视图，自动走 OLAP 并继承 dwd_orders 的行列权限）
CREATE VIEW v_dept_sales AS
SELECT o.id, o.dept_id, d.dept_name, o.phone, o.order_amt
FROM dwd_orders o
JOIN dim_dept d ON o.dept_id = d.dept_id;

-- 构建列存加速段（生产写入也会自动增量同步列存）
OPTIMIZE TABLE dwd_orders;
OPTIMIZE TABLE dim_dept;
OPTIMIZE TABLE _user_dept_scope;

-- =====================================================================
-- 2. 创建角色并授予 50 张核心表 / 共享视图的最小读权限
-- =====================================================================
CREATE ROLE IF NOT EXISTS bi_employee;
CREATE ROLE IF NOT EXISTS bi_regional_mgr;
CREATE ROLE IF NOT EXISTS finance_clear_cost;

GRANT SELECT ON default.dwd_orders   TO ROLE bi_employee;
GRANT SELECT ON default.v_dept_sales TO ROLE bi_employee;
GRANT SELECT ON default.dwd_orders   TO ROLE bi_regional_mgr;
GRANT SELECT ON default.v_dept_sales TO ROLE bi_regional_mgr;
GRANT SELECT ON default.dwd_orders   TO ROLE finance_clear_cost;

-- =====================================================================
-- 3. 配置物理表行级与列级策略（视图查询自动继承）
-- =====================================================================
-- 模式 A：普通员工按单部门属性过滤（最优性能，直推 Parquet ZoneMap）
CREATE OR REPLACE ROW POLICY rls_emp_dept ON default.dwd_orders
    AS PERMISSIVE FOR ROLE bi_employee
    USING (dept_id = CURRENT_ATTR('dept_id'));

-- 模式 B：大区经理按多对多映射表跨部门查看（SECURITY DEFINER）
CREATE OR REPLACE ROW POLICY rls_mgr_scope ON default.dwd_orders
    AS PERMISSIVE FOR ROLE bi_regional_mgr
    USING (dept_id IN (SELECT dept_id FROM _user_dept_scope WHERE emp_no = CURRENT_USER()));

-- 列级策略：成本列默认全局隐藏（仅财务角色可见）；手机号默认脱敏
CREATE OR REPLACE COLUMN POLICY cls_cost_deny ON default.dwd_orders.cost_amt FOR ALL DENY;
CREATE OR REPLACE COLUMN POLICY cls_cost_fin  ON default.dwd_orders.cost_amt FOR ROLE finance_clear_cost ALLOW;
CREATE OR REPLACE COLUMN POLICY cls_phone     ON default.dwd_orders.phone    FOR ALL MASK PHONE;
CREATE OR REPLACE COLUMN POLICY cls_email     ON default.dwd_orders.email    FOR ALL MASK EMAIL;

-- =====================================================================
-- 4. 动态开通员工账号与开放平台 API 网关账号（可随时增删改，热生效）
-- =====================================================================
CREATE USER IF NOT EXISTS emp_1001 IDENTIFIED BY 'Emp1001@pw';
SET USER ATTRIBUTE emp_1001 dept_id = 'D01';
GRANT ROLE bi_employee TO USER emp_1001;

CREATE USER IF NOT EXISTS mgr_2001 IDENTIFIED BY 'Mgr2001@pw';
GRANT ROLE bi_regional_mgr TO USER mgr_2001;
INSERT INTO _user_dept_scope VALUES ('mgr_2001', 'D01'), ('mgr_2001', 'D02');

-- 开放平台 API 统一连接池账号
CREATE USER IF NOT EXISTS api_gw IDENTIFIED BY 'ApiGw@Secret'
    ROLE readonly DATABASES ('default') ALLOW IMPERSONATE;

-- =====================================================================
-- 5. 管理平台核查当前状态
-- =====================================================================
SHOW RUSTSQL USERS;
SHOW RUSTSQL ROLES;
SHOW RUSTSQL GRANTS FOR ROLE bi_employee;
SHOW RUSTSQL POLICIES ON default.dwd_orders;
```

---

## 6. 管理平台、审计通道与安全目录备份最佳实践

### 6.1 组织架构同步与幂等编排（管理平台后端）

管理平台对接公司 OA / HR / 权限审批流时，建议采用**声明式幂等同步**：

1. **新员工入职 / 开通权限**：
   - `CREATE USER IF NOT EXISTS <emp_no> IDENTIFIED BY HASH '<hash>'`
   - `SET USER ATTRIBUTE <emp_no> dept_id = '<dept>'`
   - `GRANT ROLE <role> TO USER <emp_no>`
2. **调岗 / 权限变更**：
   - 组织单属性直接 `SET USER ATTRIBUTE <emp_no> dept_id = '<new_dept>'`（毫秒级热生效）；
   - 多部门权限直接 `DELETE` / `INSERT` 更新 `_user_dept_scope` 权限映射表（零策略 DDL 变更，极适合几百上千人高频调整）；
   - 角色变更对比 `SHOW RUSTSQL USERS` 返回的 `roles` 列计算差集，执行 `GRANT ROLE` / `REVOKE ROLE`。
3. **员工离职 / 紧急止损**：
   - 第一时间执行 `ALTER USER <emp_no> DISABLE`（立即阻断新旧连接与代理请求，同时保留审计记录）；
   - 定期清理归档时再执行 `DROP USER IF EXISTS <emp_no>`。
4. **策略发布与回滚**：
   - 管理平台将策略配置保存在平台自有数据库作为审批与版本快照源，下发时统一用 `CREATE OR REPLACE ROW/COLUMN POLICY ...`；
   - 定时对账任务调用 `SHOW RUSTSQL USERS` / `SHOW RUSTSQL GRANTS` / `SHOW RUSTSQL POLICIES` 即可校验 RustSQL 实际生效状态与平台是否一致。

### 6.2 管理平台拼装 SQL 的防注入规范

由于安全管理语句属于定制 DDL/DCL，无法使用 `?` 占位符参数绑定，平台后端拼装 SQL 时必须封装统一的校验函数：
- **标识符**（用户名/角色/库/表/列/属性键/策略名）：先用正则 `^[a-zA-Z0-9_.-]{1,64}$` 校验后再拼入 SQL。
- **属性值 / 密码**：仅对单引号做 `val.replace("'", "''")` 转义并用单引号包裹。
- **策略表达式**（`USING (...)` / `MASK EXPR (...)`）：**仅限平台超级管理员/审批流模板生成**，禁止把普通终端用户输入直接拼进表达式（即便服务端会拒绝分号多语句与非法语法，仍需在平台侧管控表达式权限）。

### 6.3 开放平台 API 连接池身份切换范式

以 Node.js / 任意后端服务通过连接池调用为例：

```javascript
async function queryAsEmployee(pool, empUsername, sql, params) {
  // 1. 校验员工账号格式，防止非法字符
  if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(empUsername)) {
    throw new Error('invalid employee username');
  }
  const conn = await pool.getConnection(); // 连接池使用 api_gw 账号
  try {
    // 2. 切换会话有效身份为当前调用员工
    await conn.execute(`SET SESSION AUTHORIZATION '${empUsername}'`);
    // 3. 按员工权限执行任意业务查询（自动施加 RLS + CLS + OLAP 视图加速）
    return await conn.execute(sql, params);
  } finally {
    // 4. 无论成功还是报错，归还连接前务必复位身份；若复位失败则直接销毁连接
    try {
      await conn.execute('RESET SESSION AUTHORIZATION');
      conn.release();
    } catch {
      conn.destroy();
    }
  }
}
```

> 若使用支持 `COM_RESET_CONNECTION` 的 MySQL 驱动，归还连接时驱动自动复位身份，但**在 `finally` 中显式执行 `RESET SESSION AUTHORIZATION` 并在异常时 `destroy()` 仍是更稳妥的双保险做法**。

### 6.4 审计日志采集（`audit.log`）与安全目录在线热备（`.security/security.db`）

1. **安全审计日志独立采集**：
   - 当 `rustsql.toml` 配置了 `[logging] dir = "/path/to/logs"` 时，服务自动输出 4 个按日轮转日志通道：`rustsql.log`、`slow.log`、`error.log` 和 **`audit.log`**（保留天数复用 `retention_days`）。
   - SIEM / ELK / Loki 日志采集 Agent 可直接监控 `audit.log`，获取全量 `AUTH_OK`、`AUTH_FAIL`、`ADMIN_SQL`、`PASSWORD_CHANGE`、`IMPERSONATE_*`、`ACCESS_DENIED` 与代理 `DATA_QUERY` 结构化事件；管理平台前端则可直接执行 `SHOW RUSTSQL AUDIT` 展示近 5 万条关键事件。
2. **不停机全量备份与恢复必须包含 `.security/security.db`**：
   - 仓库内已内置可直接部署到生产环境的 COS 不停机全量备份与恢复脚本：[scripts/backup/](../scripts/backup/README.md)（包含 `backup.sh`、`restore.sh`、`cos_tool.py`、`cos.env.example` 与 `systemd/rustsql-backup.{service,timer}`），已自动通过 SQLite Online Backup API 同步热备并校验还原 `<data_dir>/.security/security.db`（WAL 模式下切勿直接 `cp` 裸文件，以免遗漏 `-wal` 事务）：

```bash
# 不停机在线一致热备安全目录（推荐集成进每日全量备份脚本）
if [ -f "${DATA_DIR}/.security/security.db" ]; then
  mkdir -p "${BACKUP_STAGE}/.security"
  sqlite3 "${DATA_DIR}/.security/security.db" ".timeout 5000" \
    ".backup '${BACKUP_STAGE}/.security/security.db'"
  chmod 700 "${BACKUP_STAGE}/.security"
  chmod 600 "${BACKUP_STAGE}/.security/security.db"
fi

# 恢复时将其还原回目标 <data_dir>/.security/security.db 后启动 rustsql 即可恢复全部动态账号与策略
```

> 集群模式下的节点故障恢复与扩容无需手工同步 `.security/security.db`——OpenRaft 快照（`RSSNAP01`）与日志复制已原生自动覆盖。

---

## 7. 常见报错与排查速查表

| 报错类型 / 关键信息 | 常见原因 | 排查与处理 |
|---|---|---|
| `Permission: user 'xxx' requires admin privilege for security management statements` | 使用非 `admin` 账号执行了用户/角色/授权/策略/`SHOW RUSTSQL` 命令 | 改用 `admin` 账号执行管理类命令 |
| `Permission: cannot ALTER/DROP static bootstrap user 'xxx' defined in rustsql.toml` | 尝试用 SQL 修改或删除 `rustsql.toml` 里的引导账号 | 静态引导账号需在 `rustsql.toml` 修改并重启；业务员工请通过 `CREATE USER` 动态创建 |
| `Protocol: ambiguous grantee 'xxx' matches both a user and a role` | 省略了 `USER`/`ROLE` 关键字且系统中恰好存在同名用户和角色 | 显式写成 `USER xxx` 或 `ROLE xxx` |
| `Protocol: security management statements cannot contain multiple statements` | 单次请求包含多条分号分隔语句，或策略表达式中含 `;` | 逐条发送安全管理命令，不要批量拼接在同一个查询里 |
| `Protocol: cannot change session authorization inside an active transaction` | 在未提交/回滚的事务内执行了 `SET/RESET SESSION AUTHORIZATION` | 先 `COMMIT` 或 `ROLLBACK` 再切换身份 |
| `Permission: user 'xxx' does not have IMPERSONATE privilege` | 连接池账号缺少 `ALLOW IMPERSONATE` | 管理员执行 `ALTER USER <gw_user> ALLOW IMPERSONATE` |
| `Permission: permission denied: column 'db.tbl.col' is restricted for user 'xxx'` | 查询在 `SELECT`/`WHERE`/`JOIN`/`GROUP BY`/`ORDER BY` 中显式引用了 `DENY` 列 | 改用 `SELECT *`（自动过滤 `DENY` 列）或移除对该列的引用；如需放行则配置更高优先级的 `ALLOW` 列策略 |
| `Permission: EXPLAIN / PRAGMA / sqlite_master ...` | 受控用户尝试执行诊断/绕过类语句 | 属于预期安全拦截；排查执行计划请使用管理员账号 |
| 受控用户查询返回 **0 行**（无报错） | 1) 表配置了行策略但该用户未命中任何 `PERMISSIVE` 策略（Fail-Closed）；2) 用户未设置 `CURRENT_ATTR(...)` 对应属性（折叠为 `NULL`，`dept_id = NULL` 恒假）；3) 权限映射表缺少该用户记录 | 执行 `SHOW RUSTSQL USERS` 与 `SHOW RUSTSQL POLICIES ON <db>.<table>` 检查角色、属性及策略表达式 |
| `Protocol: cyclic or overly nested view expansion detected` | 视图之间存在循环依赖（如 `v1 -> v2 -> v1`）或嵌套超过 8 层 | 检查并修正 `CREATE VIEW` 定义，打破循环引用或降低视图嵌套深度 |
