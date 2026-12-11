# RustSQL 高可用集群（OpenRaft 2+1）架构与详细设计方案

## 1. 背景与设计目标

RustSQL 单机版已实现 **“嵌入式 SQLite WAL 行存（唯一真相源）+ 进程内实时派生 Arrow/Parquet 列存 + DataFusion 多核向量化 OLAP”** 的单二进制 HTAP 引擎。为满足生产环境的高可用容灾与分析算力水平扩展需求，同时继续坚持 **单二进制、纯原生、零外部中间件（无 etcd / ZooKeeper / JVM）** 理念，本文档定义 RustSQL 内置 Raft 共识集群的完整架构与落地规范。

### 核心目标

1. **单机 / 集群双模共存（100% 向下兼容）**：
   - 同一可执行文件 `./rustsql` 通过配置文件 `[cluster] enabled = false|true` 切换模式；
   - 默认 `enabled = false`（单机模式），不启动任何 Raft 线程或集群端口，**零性能回退，存量配置零修改**。
2. **主推 2+1 经济高可用集群拓扑（同时支持 3/5 全数据节点）**：
   - **2 台高配数据机（`role = "data"`）**：完整开启 SQLite 行存 + Parquet 热列存 + DataFusion OLAP，互为热备并同时对外承接读与汇总分析流量；
   - **1 台独立低配投票机（`role = "voter"`）**：位于第 3 个独立故障域，自动强制关闭列存（`columnar.enabled = false`）、极小内存占用，仅参与 Raft 选主投票和轻量行存落盘，避免双机混布引发的单点与脑裂风险；
   - 任意 1 台机器（包括任一高配数据机或低配投票机）宕机时，集群仍满足 `2/3` 多数派，**秒级自动选主、不丢已提交数据、杜绝双主脑裂**。
3. **双协议全量兼容 & 透明写转发**：
   - Native (`:6330`) 与 MySQL (`:3307`) 协议均在集群模式下**完整可用**（Navicat / DBeaver / DataGrip / BI 工具零修改接入）；
   - 前端可挂四层负载均衡 / VIP，亦可由客户端通过多地址 DSN（`rustsql://user:pass@host1:6330,host2:6330/db`）直连故障转移；
   - 写请求、DDL 与显式事务连到 Follower 时由服务端内部透明转发给 Leader 执行。
4. **查询零降级、高并发 OLAP 近翻倍**：
   - 只读点查与 DataFusion OLAP 直接在接入数据节点本地 NVMe / 内存执行，零跨节点 Shuffle；
   - 默认提供**会话级读己之写（Read-Your-Writes）**一致性，兼顾“写后立即可见”与“Follower 本地 OLAP 算力释放”。

---

## 2. 总体架构与模块分层

### 2.1 2+1 集群拓扑图

```text
          [ 应用 (7 套 SDK: host1,host2 或 VIP) ]        [ Navicat / BI (MySQL :3307) ]
                             │                                         │
                             └──────────────┬──────────────────────────┘
                                            ▼
                           [ 可选 L4 负载均衡 / Keepalived VIP ]
                              (后端仅挂载 2 台高配数据节点)
                                 ┌──────────┴──────────┐
                                 ▼                     ▼
     ┌───────────────────────────────────┐ ┌───────────────────────────────────┐
     │ Node 1 (高配机 A, role = "data")   │ │ Node 2 (高配机 B, role = "data")   │
     │ - Native :6330 / MySQL :3307      │ │ - Native :6330 / MySQL :3307      │
     │ - Cluster RPC :6331 (HMAC + TLS)  │ │ - Cluster RPC :6331 (HMAC + TLS)  │
     │ - OpenRaft (Leader 优先)           │ │ - OpenRaft (Follower / 备主)       │
     │ - SQLite WAL + 实时 Parquet 列存   │ │ - SQLite WAL + 实时 Parquet 列存   │
     │ - DataFusion 全核向量化 OLAP       │ │ - DataFusion 全核向量化 OLAP       │
     └─────────────────┬─────────────────┘ └─────────────────┬─────────────────┘
                       │         OpenRaft AppendEntries      │
                       │       + Leader Write Forwarding     │
                       └──────────────────┬──────────────────┘
                                          ▼
                   ┌──────────────────────────────────────────────┐
                   │ Node 3 (低配独立机 C, role = "voter")          │
                   │ - Cluster RPC :6331 (不接业务查询流量)         │
                   │ - OpenRaft 投票者 (高选举超时 + 自动让主守卫)    │
                   │ - 强制 columnar.enabled = false (省内存/CPU)  │
                   │ - 轻量 SQLite 行存 + Raft Log (推荐普通 SSD)   │
                   └──────────────────────────────────────────────┘
```

### 2.2 Crate 依赖分层（单向无环）

```text
rustsql-common      (ClusterConfig, ClusterRole, ReadConsistency, QueryResult, Error)
      ▲
      ├── rustsql-proto     (单/多地址 Dsn 解析, 原生二进制帧协议)
      │         ▲
      │         └── rustsql-client (Rust 异步客户端多地址自动故障转移)
      │
      ├── rustsql-engine    (DatabaseManager, Writer, ColumnarStore, DataFusion,
      │         ▲            det_vfs 确定性时间/随机钩子, QueryBackend 抽象 trait)
      │         │
      │         ├── rustsql-mysql   (依赖 Arc<dyn QueryBackend>，零 OpenRaft 耦合)
      │         │
      │         └── rustsql-cluster (新 crate: OpenRaft 0.10, SQLite LogStore,
      │                   ▲          StateMachine, Snapshot, Cluster RPC, Forwarding,
      │                   │          Voter 让主守卫, ClusterCoordinator impl QueryBackend)
      │                   │
      └───────────┴───────┴── rustsql-server (单二进制入口: 按 cluster.enabled 装配
                                              Standalone 或 Cluster QueryBackend)
```

关键隔离设计：在 `rustsql-engine` 中定义轻量的 `QueryBackend` 异步 trait，`DatabaseManager`（单机）和 `ClusterCoordinator`（集群）分别实现该 trait。这样 `rustsql-server/src/native.rs` 与 `rustsql-mysql/src/server/session.rs` 只需面向 `Arc<dyn QueryBackend>` 编程，无需把任何 Raft 细节泄漏到协议层。

---

## 3. 核心技术设计

### 3.1 确定性状态机复制（免魔改 SQLite + 原生列存实时同步）

#### 为什么选择“确定性命令状态机 + 轻量 VFS 时间/随机锁死”？
- 若在外部直接拷贝 SQLite WAL 物理页文件，不仅需要魔改 SQLite 内部 `wal.c` 才能安全刷新 `-shm` 共享内存索引，而且从节点绕过了 SQL 执行层，**无法触发 `preupdate_hook`**，会导致 `ColumnarStore` 失步。
- 实测内嵌 `sqlite3.c` 确认：SQLite 全部日期时间求值（`CURRENT_TIMESTAMP`、`CURRENT_DATE`、`CURRENT_TIME`、`DEFAULT CURRENT_TIMESTAMP`、`date/time/datetime/julianday/unixepoch/strftime('now', ...)` 含触发器内调用）均统一经由 `sqlite3StmtCurrentTime()` 调用 `pVfs->xCurrentTimeInt64()`；随机函数统一调用内置 `random()` / `randomblob()`。
- 因此，我们在 `rustsql-engine/src/det_vfs.rs` 中实现一个约 100 行的极薄代理 VFS（`rustsql_det_vfs`）：
  - 所有文件/锁/WAL/SHM/mmap I/O 100% 透传给系统默认 OS VFS，**零存储格式改动、零并发读锁冲突**；
  - 仅在线程局部时钟 `DET_TIME_MS` 激活时，由 `xCurrentTimeInt64` / `xCurrentTime` 返回 Raft 日志条目携带的固定 `wall_time_ms`；
  - 同时在 Writer 连接上注册自定义标量函数 `random()` 与 `randomblob(n)`：当线程局部 `DET_RNG_STATE` 激活时，以日志条目的 `(log_index, stmt_seq, rng_seed)` 驱动确定性 SplitMix64 PRNG；未激活时退回标准密码学随机源。
- **核心收益**：
  1. Leader 与所有 Follower / Voter 对同一条 Raft 日志执行出 **100% 字节等价的行数据、自增 `rowid`、时间戳、随机值和 Schema**；
  2. 每个数据节点原生触发 `preupdate_hook` → `ColumnarStore::on_commit`，**毫秒级同步热列存，零全表重建**；
  3. 投票节点因 `columnar.enabled = false` 自动跳过列存构建，极省 CPU 与内存；
  4. 每个节点独立管理本地 SQLite WAL Checkpoint 与 `ReaderPool`，零 `-shm` 损坏风险。

### 3.2 Raft 日志条目与批处理 Group Commit

```rust
pub enum ClusterCommand {
    /// 单条自动提交写 / DDL / VACUUM / 多语句脚本
    ExecSql {
        db: String,
        sql: String,
        params: QueryParams,
        wall_time_ms: i64,
        rng_seed: u64,
    },
    /// 显式交互事务（已由 Leader 预览执行并记录全部变更步骤，原子重放）
    ExecTx {
        db: String,
        steps: Vec<TxStep>, // 每步含 sql, params, wall_time_ms, rng_seed
    },
    /// 集群级库生命周期管理
    CreateDatabase { name: String, if_not_exists: bool },
    DropDatabase { name: String, if_exists: bool },
    /// 仅在本地触发列存优化（可选广播或本机执行）
    Noop,
}
```

- **双层自动合批（Group Commit）**：
  1. 多个并发写请求同时调用 `raft.client_write(...)` 时，`openraft 0.10` 自动将并发条目合并进同一次 `AppendEntries` RPC 与 Raft Log 刷盘；
  2. `RaftStateMachine::apply(entries)` 收到一批连续已提交日志流后，自动将连续且目标相同数据库、可组提交的 `ExecSql` 条目合并进同一个 SQLite `BEGIN IMMEDIATE ... SAVEPOINT _rs_gc ... COMMIT` 事务，单条语法/约束失败只回滚该条 `SAVEPOINT` 不影响同批其他条目；
  3. 仅在 SQLite `COMMIT` 成功、持久化 `last_applied_log_id` 且同步完成 `ColumnarStore::on_commit` 后，再向各 `ApplyResponder` 返回执行结果（含 `committed_log_index`）。

### 3.3 显式交互事务（`BEGIN ... SELECT ... UPDATE ... SAVEPOINT ... COMMIT`）

显式事务往往存在“边查边算再写”的跨往返交互，采用 **Leader 独占预览闸门 + 回滚重放原子提交** 协议：

1. 客户端（无论直连 Leader 还是经 Follower 转发）发送 `BEGIN` 或顶层 `SAVEPOINT`：
   - Leader 为该 `(db, global_session_id)` 申请该库的独占 `tx_gate`（受 `sqlite.tx_timeout_ms` 保护，连接断开或超时自动释放回滚）；
   - 获取锁后，先等待 Leader 本地 `last_applied_index >= last_proposed_index`（确保预览起点绝对最新），再在本地 Writer 连接开启真实 SQLite 事务。
2. 事务过程中：
   - 每条语句在 Leader 预览事务中直接执行（带固定捕获的 `(wall_time_ms, rng_seed)`），客户端读到自己的未提交修改、`RETURNING` 结果、约束错误、嵌套 `SAVEPOINT` / `ROLLBACK TO` 均与单机 100% 一致；
   - 成功变更或控制状态（含 `SAVEPOINT`/`RELEASE`/`ROLLBACK TO`）的语句记录进 `tx_steps`。
3. 结束事务：
   - 收到 `ROLLBACK` / 断开 / 超时：直接回滚本地预览事务并释放 `tx_gate`，**零 Raft 开销**；
   - 收到 `COMMIT`（或顶层 `RELEASE`）：
     - 若 `tx_steps` 无数据/Schema 变更（只读事务）：直接本地结束并释放 `tx_gate`；
     - 若有变更：先回滚本地预览事务（不触发 `ColumnarStore`），再将 `ClusterCommand::ExecTx { db, steps }` 提交 `raft.client_write(...)`；共识提交后由 `StateMachine::apply` 原子重放并广播至全集群；若提交期间 Leader 失权，客户端收到清晰错误并可重试，本地无任何脏状态。

### 3.4 持久化 Raft Log 存储与多库原子快照

- **Raft Log Store (`<data_dir>/.cluster/raft_log.db`)**：
  - 复用已静态编译的 `rusqlite`（WAL 模式 + `PRAGMA synchronous = FULL`），零外部存储引擎依赖；
  - 维护 `raft_meta(key, value)`（存 `vote`、`committed`、`last_purged_log_id`）和 `raft_logs(log_index INTEGER PRIMARY KEY, payload BLOB)`；
  - 完整实现 `openraft::storage::RaftLogStorage` 与 `RaftLogReader`，严格满足单调无洞、序列化落盘、`truncate_after`、`purge` 约束。
- **StateMachine 持久化与快照 (`<data_dir>/.cluster/sm_meta.json` & `snapshots/`)**：
  - 每次 `apply` 批次完成后原子更新（write temp + fsync + rename）`sm_meta.json`，记录 `last_applied_log_id` 与 `last_membership`；
  - **构建快照 (`build_snapshot`)**：在 OpenRaft 串行快照回调中，依次对 `DatabaseManager` 内全部库执行 SQLite 在线热备（复用 `rusqlite::backup::Backup`），打包为自定义归档流（`Magic + SnapshotHeader JSON + [db_name + raw_db_bytes]...`），整体经 `zstd` 压缩并附加 SHA-256 校验和落盘；
  - **安装快照 (`install_snapshot`)**：先校验 SHA-256 与格式头，解压所有库到临时 staging 目录，通过 `DatabaseManager::replace_all_databases_from_snapshot` 原子替换磁盘 `main.db`（清理旧 `-wal`/`-shm`）并重新打开数据库（数据节点自动触发 `ColumnarStore` 增量对齐/重建，投票节点跳过），最后原子落盘 `sm_meta.json`。

### 3.5 内部集群通信协议（Cluster RPC）与安全认证

- 复用现有 `tokio` + `rustls` + `zstd` + `hmac/sha2`，不引入 gRPC/Protobuf 重量级编译链；
- 独立监听 `cluster.listen`（默认 `0.0.0.0:6331`），帧头与原生协议一致：`[Magic 0x52 0x43 (2B)][RpcType (1B)][Flags (1B, zstd)][PayloadLen (4B)]`；
- **安全鉴权**：若配置 `cluster.auth_secret`（生产推荐必填，或开启集群 TLS），每条新 TCP 连接必须先完成随机 32B Nonce 的 HMAC-SHA256 双向挑战认证，阻止内网未授权进程伪造 Raft RPC 或写转发；
- 单端口复用两类流量：
  1. **OpenRaft 共识 RPC**：`AppendEntries`、`Vote`、`PreVote`、`InstallSnapshotStart / Chunk / Commit`（分块流式传大快照，支持取消与低内存占用）、`TransferLeader`；
  2. **透明业务转发 RPC**：`ForwardExec`、`ForwardTxBegin/Step/Close`、`ForwardDbAdmin`、`ClusterStatusQuery`、`MembershipChange`。

### 3.6 2+1 投票节点优化与自动让主守卫

当节点配置 `cluster.role = "voter"` 时：
1. **资源自动瘦身**：启动校验阶段强制覆盖 `columnar.enabled = false`、`sqlite.read_pool_size = 1`、`sqlite.mmap_size_mb = min(cfg, 64)`、`olap.memory_limit_mb = min(cfg, 256)`，避免运维漏配导致低配机 OOM；
2. **选举超时梯度**：若未手动覆写，`data` 节点默认 `election_timeout_min = 350ms, max = 700ms`，`voter` 节点默认 `election_timeout_min = 1200ms, max = 2000ms`（心跳默认 `120ms`），确保正常切主时优先由高配数据节点当选；
3. **自动让主守卫（Leader Transfer Watchdog）**：`voter` 节点后台定时巡检自身状态，若因极端竞选时序意外当选为 Leader，只要检测到存在任一健康且日志追平的 `data` 节点，立即调用 `raft.trigger().transfer_leader(data_node_id)` 将主权优雅交还给高配数据节点；交还前仍可短时安全代理写入，**零服务中断**。

### 3.7 读写一致性与透明写转发

支持 3 种读一致性模式（可在 `[cluster] read_consistency` 全局配置，亦可单条 SQL 用 Hint `/*+ CONSISTENCY(LOCAL|SESSION|STRONG) */` 覆盖）：

| 模式 | 行为 | 延迟特征 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **`session`（默认）** | 每个会话记录自己最近一次成功写返回的 `last_write_index`；本会话后续只读查询在接入节点等待本地 `last_applied >= last_write_index` 后本地执行（超 `sync_read_timeout_ms` 则回退转发 Leader） | 无刚写操作时 **0ms**；刚写完立即读约 **1~5ms** | 绝大多数业务与报表，兼顾读己之写与双机 OLAP 扩容 |
| **`local`** | 永远直接查询接入节点本地 SQLite / DataFusion | **0ms 额外延迟** | 纯 BI 统计分析、大屏聚合 |
| **`linearizable` (`strong`)** | 通过 Leader `raft.ensure_linearizable(ReadPolicy::ReadIndex)` 确认多数派权威后再执行（Follower 转发至 Leader 或先 ReadIndex 后等本地追平） | **~0.5~2ms** | 金融账务、严格线性一致业务 |

---

## 4. 配置规范与多地址客户端 DSN

### 4.1 服务端 `[cluster]` 配置段（`rustsql.toml`）

```toml
[cluster]
enabled = false                       # 默认 false（单机模式，零开销）
node_id = 1                           # 集群内唯一正整数 ID (u64 >= 1)
role = "data"                         # "data"（全功能数据节点）| "voter"（低配轻量投票节点）
listen = "0.0.0.0:6331"               # 内部 Raft + 写转发监听地址
advertise_addr = "10.0.0.1:6331"      # 对外宣告给其他节点连接的地址
bootstrap = false                     # 首次初始化时允许最小 ID 或显式 bootstrap=true 节点自动建群
auth_secret = ""                      # 可选：集群节点间 HMAC 鉴权密钥（生产强烈建议配置）
read_consistency = "session"          # "session"（默认读己之写）| "local" | "linearizable"
heartbeat_interval_ms = 120
election_timeout_min_ms = 0           # 0 表示按角色自动取默认值 (data: 350, voter: 1200)
election_timeout_max_ms = 0           # 0 表示按角色自动取默认值 (data: 700, voter: 2000)
snapshot_logs_since_last = 2000       # 每累积 N 条已提交日志自动打快照并裁剪旧日志
max_in_snapshot_log_to_keep = 500     # 快照后保留尾部日志条数，方便短暂离线节点增量追平
forward_timeout_ms = 15000            # Follower 转发写到 Leader 的超时
sync_read_timeout_ms = 5000           # Session/RYW 等待本地追平超时

[[cluster.peers]]
id = 1
addr = "10.0.0.1:6331"
role = "data"

[[cluster.peers]]
id = 2
addr = "10.0.0.2:6331"
role = "data"

[[cluster.peers]]
id = 3
addr = "10.0.0.3:6331"
role = "voter"
```

### 4.2 原生多地址故障转移 DSN（覆盖全部 7 套 SDK）

- **单地址（100% 兼容现有写法）**：`rustsql://user:pass@10.0.0.1:6330/analytics?tls=require`
- **多地址（逗号分隔，自动故障转移）**：`rustsql://user:pass@10.0.0.1:6330,10.0.0.2:6330/analytics?tls=require`
- **IPv6 支持**：`rustsql://user:pass@[::1]:6330,[::1]:6331/default`
- **省略端口**：未写端口的节点默认 `6330`，如 `rustsql://root:pass@node1,node2/default`
- **故障转移语义**：
  - 建立连接时依次尝试各地址（TCP + 按当前节点独立 SNI 校验 TLS + 挑战认证）；
  - 遇到网络不可达 / 连接拒绝 / 握手超时等传输故障自动切换下一节点；
  - 遇到明确认证失败（密码错误 / 无库权限）立即报错返回，不掩盖凭据问题。
- **MySQL 协议**：通过前端 VIP / HAProxy / Nginx Stream 挂载 2 台高配节点 `:3307`，或使用 MySQL JDBC 多主机串，Navicat / BI / 驱动均零改造直连。

### 4.3 新增集群运维 SQL 指令（Native & MySQL 双协议均支持）

- `SHOW RUSTSQL CLUSTER;`：返回本节点 ID、角色、Raft 状态（`Leader`/`Follower`/`Candidate`/`Standalone`）、当前 Term、Leader ID 与地址、已应用/已提交日志索引、成员拓扑及同步延迟。
- `ALTER CLUSTER ADD NODE <id> '<addr>' [DATA|VOTER];`（仅 Admin）：在线添加 Learner 并升级为 Voter 成员。
- `ALTER CLUSTER REMOVE NODE <id>;`（仅 Admin）：在线优雅缩容移除成员。
- `ALTER CLUSTER TRANSFER LEADER TO <id>;`（仅 Admin）：手动平滑切主（便于滚动升级维护）。

---

## 5. 故障容灾矩阵（2+1 模式）

| 故障场景 | 集群状态 | 业务影响与恢复行为 |
| :--- | :--- | :--- |
| **Follower 高配机宕机** | 2/3 存活（Leader + Voter） | 写完全不中断；前端 VIP/多地址 DSN 将读流量切到存活高配机；宕机恢复后自动增量追平或安装快照并重建列存 |
| **Leader 高配机宕机** | 2/3 存活（备高配机 + Voter） | 约 0.5~1.5s 内自动选出备高配机为新 Leader；正在进行中的旧主长连接与未提交事务中断重连；已提交数据 **0 丢失** |
| **Voter 低配投票机宕机** | 2/3 存活（2 台高配机） | 读写与 OLAP **完全零感知、零中断**；恢复上线后自动追平 Raft 日志 |
| **网络分区（1 隔离 vs 2 连通）** | 多数派侧可读写，少数派侧自动禁写 | 彻底防双主脑裂；被隔离的旧 Leader 无法达成多数派提交，网络恢复后自动回滚未提交日志并追平新主 |
| **任意 2 台同时宕机** | 1/3 存活（失去多数派） | 停止写入以保护一致性；保留本地只读能力；待任意第 2 台恢复即自动恢复读写 |

---

## 6. 实施与真机验证清单

1. **配置与引擎基础**：新增 `ClusterConfig`、`det_vfs` 确定性时间/随机钩子、`QueryBackend` trait、`WriterHandle` 集群直写与预览事务接口、`DatabaseManager` 原子快照导出/替换接口。
2. **`rustsql-cluster` Crate**：完成 SQLite `RaftLogStorage`、`RaftStateMachine`（含批处理 Group Commit 与快照）、自定义 HMAC/TLS 内部集群 RPC、`RaftNetworkV2`、`ClusterCoordinator`（含透明写转发、显式交互事务、RYW/ReadIndex、Voter 自动让主、在线成员变更）。
3. **服务端双模接入**：`rustsql-server` 与 `rustsql-mysql` 统一接入 `Arc<dyn QueryBackend>`，单机模式零改动直通，集群模式启用透明转发与 `SHOW RUSTSQL CLUSTER` / `ALTER CLUSTER`。
4. **全套多语言客户端多地址 DSN 升级**：Rust (`rustsql-proto` + `rustsql-client` + `rustsql-cli`)、Go、Python、Node.js（异步 + 同步 Worker）、Java JDBC、PHP、C/C++（含 SQLite3 Drop-in）。
5. **真机自动化测试验收**：
   - 单机模式全量回归（确保零破坏、零性能回归）；
   - 真实 3 进程/3 端口 **2+1 集群（2 Data + 1 Voter）** 集成测试：自动选主（验证 Data 节点当选）、Follower 写转发（含 Native + MySQL 协议）、Session 读己之写与 DataFusion OLAP 一致性、跨节点 `CURRENT_TIMESTAMP`/`random()` 确定性校验、显式交互事务（`BEGIN/SAVEPOINT/ROLLBACK TO/COMMIT`）过 Follower 转发与提交、`CREATE/DROP DATABASE` 集群同步、动态杀 Leader 自动故障切换验证 0 丢数、新节点通过快照全量追平；
   - 全量 `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace` + Go / Python / Node / Java / C / C++ / PHP 静态与实连多地址故障转移测试。
