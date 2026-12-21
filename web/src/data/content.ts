import type { Lang } from './benchmarks';

export const GITHUB_URL = 'https://github.com/yuhuotech/rustsql';
export const RELEASES_URL = 'https://github.com/yuhuotech/rustsql/releases';
export const DOCS_DESIGN_URL = 'https://github.com/yuhuotech/rustsql/blob/main/docs/DESIGN.md';
export const DOCS_CLUSTER_URL = 'https://github.com/yuhuotech/rustsql/blob/main/docs/CLUSTER_DESIGN.md';
export const DOCS_BENCH_URL = 'https://github.com/yuhuotech/rustsql/blob/main/docs/BENCHMARK_6ENGINES.md';
export const DOCS_SOAK_URL = 'https://github.com/yuhuotech/rustsql/blob/main/docs/SOAK_TEST.md';

export const COPY: Record<
  Lang,
  {
    nav: {
      features: string;
      architecture: string;
      benchmarks: string;
      sdks: string;
      cluster: string;
      quickstart: string;
      getStarted: string;
    };
    hero: {
      badge: string;
      titleTop: string;
      titleAccent: string;
      subtitle: string;
      ctaPrimary: string;
      ctaSecondary: string;
      kpis: { value: string; label: string; sub: string }[];
    };
    features: {
      eyebrow: string;
      title: string;
      subtitle: string;
      items: {
        id: string;
        span?: 'wide';
        tag: string;
        title: string;
        desc: string;
        metric?: string;
        accent: 'rust' | 'cyan';
      }[];
    };
    arch: {
      eyebrow: string;
      title: string;
      subtitle: string;
      modes: { id: 'olap' | 'write' | 'point'; label: string; desc: string }[];
    };
    bench: {
      eyebrow: string;
      title: string;
      subtitle: string;
      tabs: { id: 'overview' | 'q1q12' | 'matrix' | 'soak'; label: string }[];
      warmLabel: string;
      coldLabel: string;
      honestyTitle: string;
      honestyBody: string;
    };
    sdks: {
      eyebrow: string;
      title: string;
      subtitle: string;
    };
    cluster: {
      eyebrow: string;
      title: string;
      subtitle: string;
      simulateNormal: string;
      simulateFailover: string;
      statusNormal: string;
      statusFailover: string;
    };
    quickstart: {
      eyebrow: string;
      title: string;
      subtitle: string;
      tabs: { id: 'binary' | 'source' | 'ops'; label: string }[];
    };
    footer: {
      tagline: string;
      docs: string;
      resources: string;
      license: string;
    };
  }
> = {
  zh: {
    nav: {
      features: '核心特性',
      architecture: '融合架构',
      benchmarks: '千万行基准',
      sdks: '多语言 SDK',
      cluster: '2+1 集群',
      quickstart: '快速开始',
      getStarted: '立即部署',
    },
    hero: {
      badge: '单二进制 · 零 Java · Apache-2.0',
      titleTop: 'SQLite 的极简体验，',
      titleAccent: '超越 ClickHouse 的分析速度。',
      subtitle:
        '本地开发直接用 SQLite，生产单二进制部署 RustSQL —— 业务 SQL 零改写。在单一原生进程内融合真实 SQLite WAL 事务与多核 Apache Arrow / DataFusion 列存引擎，千万行热分析仅 297.8 ms，较原生 SQLite 提速 244×。',
      ctaPrimary: '60 秒快速部署',
      ctaSecondary: '查看六引擎实测',
      kpis: [
        { value: '297.8 ms', label: '10M 行热 OLAP (Q1–Q12)', sub: '快于 ClickHouse 16.9%' },
        { value: '244×', label: '较原生 SQLite 分析提速', sub: '12/12 逐行校验和一致' },
        { value: '761k/s', label: '原生流式 COPY FROM', sub: '1,022 万行 13.4s 直通列存' },
        { value: '0 JVM', label: '单一原生可执行文件', sub: '无外部中间件 · 开箱即用' },
      ],
    },
    features: {
      eyebrow: 'CORE ARCHITECTURE',
      title: '为一件事打磨到极致：用最轻的架构，跑最狠的数据分析',
      subtitle:
        '无需维护「业务库 + Kafka + ClickHouse + ZooKeeper」的重型数据栈，单一二进制同时接管远程 OLTP 与多核 SIMD 统计汇总。',
      items: [
        {
          id: 'htap',
          span: 'wide',
          tag: 'ZERO-COPY HTAP',
          title: '进程内零拷贝实时列存同步，写完即查零延迟',
          desc: '通过 SQLite preupdate_hook 与 commit_hook 将事务变更零拷贝写入内存 Arrow Delta Buffer，配合 64 位 RoaringTreemap 追踪删改行与 ZSTD(1) + Page Index 后台排序聚类，彻底告别 205 GB WAL 雪崩与异步 ETL 延迟。',
          metric: '0 ms 同步延迟 · 读 P99 2.3 ms',
          accent: 'cyan',
        },
        {
          id: 'compat',
          tag: '100% SQLITE',
          title: '真实 SQLite 内核 + 脏列无感保护',
          desc: '以 WAL 模式真实 SQLite 作为唯一真相源，支持外键、触发器、WITHOUT ROWID 与动态弱类型；按列自动检测类型污染，仅涉及脏列时无感回退 SQLite，结果绝不失真。',
          metric: '100% 校验和精确一致',
          accent: 'rust',
        },
        {
          id: 'binary',
          tag: 'SINGLE BINARY',
          title: '单二进制部署，零 Java 零中间件',
          desc: '编译产物仅一个原生 ./rustsql，不依赖 JVM、对象存储、消息队列或 etcd；列存目录可随时从主库追平或一键重建，断电不丢数。',
          metric: '冷启动 1.4s 极速就绪',
          accent: 'rust',
        },
        {
          id: 'writer',
          tag: 'GROUP COMMIT',
          title: '高并发远程写入无锁冲突',
          desc: '单库专职 Writer 线程 + Group Commit 组提交队列，内置 SAVEPOINT 单条错误隔离（约束冲突不影响同批请求），彻底终结 SQLITE_BUSY。',
          metric: '10,822 TPS · 25.9× 扩展',
          accent: 'rust',
        },
        {
          id: 'dual-proto',
          tag: 'DUAL PROTOCOL + CDC',
          title: '原生二进制 + MySQL 8 协议 + 原生 CDC',
          desc: '7 语言零依赖 SDK 走 8 字节帧头原生协议（:6330），Navicat / DBeaver / DataGrip 直连 MySQL 端口（:3307）；另内置独立寻址 Zstd 原生 CDC Binlog，零主库写放大。',
          metric: '7 语言 SDK · MySQL v10',
          accent: 'cyan',
        },
        {
          id: 'soak',
          span: 'wide',
          tag: '24H SOAK PROVEN',
          title: '24 小时 1.11 亿次高熵满载零泄漏验证',
          desc: '在 8 vCPU / 15 GiB 云主机上承受 5.2+ GiB 不可压缩高熵数据、83% CPU 持续满载 24 小时：匿名堆内存峰值仅 1.12 GiB（-88.9%）、冷却回落 473 MiB，88 次在线 OPTIMIZE 无阻塞，0 OOM / 0 panic / 0 服务端报错。',
          metric: '1.11 亿次操作 · 286/286 对账通过',
          accent: 'cyan',
        },
      ],
    },
    arch: {
      eyebrow: 'DUAL-ENGINE PIPELINE',
      title: '一条 SQL 的智能旅程：行存与列存同进程协同',
      subtitle: '点击切换不同负载路径，查看 RustSQL 如何在微秒级完成路由决策与零拷贝内存流转。',
      modes: [
        {
          id: 'olap',
          label: '列存分析 (OLAP)',
          desc: '统计聚合 / 多表 JOIN / 窗口函数 / SIMD LIKE 自动命中 DataFusion + Arrow 热列缓存与 Parquet Page Index 剪枝。',
        },
        {
          id: 'write',
          label: '并发组提交写',
          desc: '写请求进入 Writer 组提交队列，提交后经 preupdate/commit 钩子零拷贝刷新 Arrow Delta 与独立 CDC Binlog，写后毫秒级可见。',
        },
        {
          id: 'point',
          label: '索引点查 (SQLite)',
          desc: '主键点查、高选择性二级索引 + 小 LIMIT、脏列或冷门方言自动路由至 SQLite WAL 只读连接池，0.5 ms 极速返回。',
        },
      ],
    },
    bench: {
      eyebrow: 'VERIFIED BENCHMARKS',
      title: '千万行六大数据库横向实测，数据透明可复现',
      subtitle:
        '统一 1,022 万行订单/客户/商品数据集（CSV 1.1 GiB），严格限制 8 线程 / ~8 GiB 内存上限并串行 drop_caches 隔离实测，Q1–Q12 在全部 6 款引擎上 100% 校验和精确一致。',
      tabs: [
        { id: 'overview', label: '10M 行总耗时排行' },
        { id: 'q1q12', label: 'Q1–Q12 逐条对决' },
        { id: 'matrix', label: '六引擎全维度矩阵' },
        { id: 'soak', label: '24h 满载长稳压测' },
      ],
      warmLabel: '热缓存 (297.8 ms)',
      coldLabel: '冷缓存 (775.4 ms)',
      honestyTitle: '客观工程边界说明',
      honestyBody:
        '受 SQLite 单写通道架构约束，纯高并发随机单行写入上限（~3k TPS）低于多线程行锁的 PostgreSQL / MySQL（30k–53k TPS）。RustSQL 专注读多写少、远程共享访问、高频报表分析与轻量 HTAP 场景，不盲目吹嘘全能。',
    },
    sdks: {
      eyebrow: 'ZERO-DEPENDENCY ECOSYSTEM',
      title: '7 语言零依赖原生 SDK，改一行连接串即可上生产',
      subtitle:
        'Node.js、Python、PHP、C/C++ 均支持本地文件与远程 rustsql:// 双模式平替；Go、Java、Rust 严格对齐各语言官方标准接口。',
    },
    cluster: {
      eyebrow: 'BUILT-IN OPENRAFT HA',
      title: '单机 / 2+1 高可用集群双模一体，零外部协调组件',
      subtitle:
        '默认单机零 Raft 开销；开启 cluster.enabled = true 即可用 2 台物理机 + 1 台 1C1G 轻量仲裁机组成 2+1 多数派高可用，且每个 Data 节点本地直出多核 OLAP，读分析吞吐不降反升。',
      simulateNormal: '正常运行状态 (3/3 在线)',
      simulateFailover: '模拟 Node 1 宕机演练',
      statusNormal: 'Node 1 担任 Leader，双 Data 节点并行承载多核 OLAP；Voter 仅留 SQLite + Raft 日志参与仲裁，关闭列存零浪费。',
      statusFailover:
        'Node 1 离线瞬间，Node 2 + Node 3 满足 2/3 多数派秒级自动选举 Node 2 为新 Leader；多节点 DSN 自动无感切流，已提交数据零丢失。',
    },
    quickstart: {
      eyebrow: 'GET STARTED IN 60S',
      title: '下载即运行，60 秒启动你的高速列存 SQLite',
      subtitle: '全平台静态构建（Linux x86_64 / ARM64、macOS Apple Silicon / Intel、Windows），无需安装任何运行环境。',
      tabs: [
        { id: 'binary', label: '预编译单二进制' },
        { id: 'source', label: '从源码编译 (Rust 1.95+)' },
        { id: 'ops', label: '连接与内置运维指令' },
      ],
    },
    footer: {
      tagline: '单二进制、零外部依赖的远程 SQLite + 高性能列存分析数据库。',
      docs: '技术文档',
      resources: '开源生态',
      license: '基于 Apache License 2.0 协议开源',
    },
  },
  en: {
    nav: {
      features: 'Features',
      architecture: 'Architecture',
      benchmarks: 'Benchmarks',
      sdks: 'SDKs',
      cluster: '2+1 HA Cluster',
      quickstart: 'Quick Start',
      getStarted: 'Deploy Now',
    },
    hero: {
      badge: 'Single Binary · Zero JVM · Apache-2.0',
      titleTop: 'SQLite simplicity.',
      titleAccent: 'Faster than ClickHouse.',
      subtitle:
        'Develop locally with SQLite, deploy a single RustSQL binary in production with zero SQL rewrites. Fuses embedded SQLite WAL transactions with an in-process multi-core Arrow & DataFusion columnar engine — 297.8 ms across 10M rows, 244× faster than SQLite.',
      ctaPrimary: 'Deploy in 60s',
      ctaSecondary: 'Explore 10M Benchmarks',
      kpis: [
        { value: '297.8 ms', label: '10M-Row Warm OLAP (Q1–Q12)', sub: '16.9% faster than ClickHouse' },
        { value: '244×', label: 'Speedup vs Native SQLite', sub: '12/12 exact checksum parity' },
        { value: '761k/s', label: 'Streaming COPY FROM', sub: '10.22M rows in 13.4s' },
        { value: '0 JVM', label: 'Single Native Binary', sub: 'Zero external middleware' },
      ],
    },
    features: {
      eyebrow: 'CORE ARCHITECTURE',
      title: 'Engineered for one goal: analytical power in the lightest footprint',
      subtitle:
        'Skip the sprawl of OLTP DB + Kafka + ClickHouse + ZooKeeper. One native binary handles remote transactions and multi-core SIMD analytics together.',
      items: [
        {
          id: 'htap',
          span: 'wide',
          tag: 'ZERO-COPY HTAP',
          title: 'In-process zero-copy columnar sync with instant visibility',
          desc: 'SQLite preupdate_hook and commit_hook stream changes straight into an Arrow Delta Buffer, paired with 64-bit RoaringTreemap tombstones and ZSTD(1) + Page Index sorted compaction — eliminating 205 GB WAL starvation and ETL lag.',
          metric: '0 ms sync lag · 2.3 ms read P99',
          accent: 'cyan',
        },
        {
          id: 'compat',
          tag: '100% SQLITE',
          title: 'Real SQLite core + per-column dirty-type guard',
          desc: 'Embedded WAL SQLite stays the single source of truth with full foreign keys, triggers, WITHOUT ROWID, and dynamic typing. Mixed-type columns fall back transparently to SQLite without skewing results.',
          metric: '100% exact checksum parity',
          accent: 'rust',
        },
        {
          id: 'binary',
          tag: 'SINGLE BINARY',
          title: 'One native binary, zero Java, zero sidecars',
          desc: 'Ships as a standalone ./rustsql executable with no JVM, object store, broker, or etcd required. Columnar files rebuild automatically from main.db anytime.',
          metric: '1.4s warm restart ready',
          accent: 'rust',
        },
        {
          id: 'writer',
          tag: 'GROUP COMMIT',
          title: 'Lock-free remote concurrent writes',
          desc: 'Dedicated per-DB writer thread with Group Commit batching and per-statement SAVEPOINT isolation so one constraint error never aborts sibling transactions.',
          metric: '10,822 TPS · 25.9× scaling',
          accent: 'rust',
        },
        {
          id: 'dual-proto',
          tag: 'DUAL PROTOCOL + CDC',
          title: 'Native binary + MySQL 8 protocol + native CDC',
          desc: '7 zero-dependency SDKs over an 8-byte framed binary protocol (:6330), MySQL Wire v10 (:3307) for Navicat/DBeaver/DataGrip, plus seekable Zstd native CDC binlogs.',
          metric: '7 Language SDKs · MySQL v10',
          accent: 'cyan',
        },
        {
          id: 'soak',
          span: 'wide',
          tag: '24H SOAK PROVEN',
          title: '24-hour 111M-op high-entropy endurance with zero leaks',
          desc: 'Sustained 83% CPU load for 24 hours on 5.2+ GiB incompressible data (8 vCPU / 15 GiB RAM): peak Pss_Anon held at 1.12 GiB (-88.9%), cooled to 473 MiB, 88 online OPTIMIZE runs with zero stalls, 0 OOM, 0 errors.',
          metric: '111M ops · 286/286 parity checks',
          accent: 'cyan',
        },
      ],
    },
    arch: {
      eyebrow: 'DUAL-ENGINE PIPELINE',
      title: 'How a single SQL query flows through both engines',
      subtitle: 'Toggle workload paths to inspect microsecond SQL routing and zero-copy in-process memory flow.',
      modes: [
        {
          id: 'olap',
          label: 'Columnar OLAP Path',
          desc: 'Aggregations, multi-table JOINs, window functions, and SIMD LIKE route to DataFusion + Arrow Clock cache & Parquet Page Index pruning.',
        },
        {
          id: 'write',
          label: 'Group Commit Write Path',
          desc: 'Writes enter the batched Writer queue, commit to SQLite WAL, and zero-copy update Arrow Delta + CDC Binlog with immediate visibility.',
        },
        {
          id: 'point',
          label: 'Selective Index & Fallback Path',
          desc: 'PK lookups, selective secondary index + small LIMIT, dirty columns, or niche SQLite syntax route to the WAL read pool in 0.5 ms.',
        },
      ],
    },
    bench: {
      eyebrow: 'VERIFIED BENCHMARKS',
      title: '10M-row 6-engine showdown — transparent & reproducible',
      subtitle:
        '10.22M rows (1.1 GiB CSV) on identical 8-thread / ~8 GiB memory limits with serial drop_caches isolation. All 6 engines passed 12/12 exact checksum parity.',
      tabs: [
        { id: 'overview', label: '10M OLAP Ranking' },
        { id: 'q1q12', label: 'Q1–Q12 Breakdown' },
        { id: 'matrix', label: 'Full 6-Engine Matrix' },
        { id: 'soak', label: '24h Soak Stability' },
      ],
      warmLabel: 'Warm Cache (297.8 ms)',
      coldLabel: 'Cold Cache (775.4 ms)',
      honestyTitle: 'Honest Architectural Boundary',
      honestyBody:
        'Because SQLite serializes writes through one channel, single-row concurrent write ceiling (~3k TPS) sits below multi-threaded row-lock engines like PostgreSQL/MySQL (30k–53k TPS). RustSQL is purpose-built for read-heavy, analytics-intensive, and lightweight HTAP workloads.',
    },
    sdks: {
      eyebrow: 'ZERO-DEPENDENCY ECOSYSTEM',
      title: '7 native SDKs — switch one DSN to move from local to production',
      subtitle:
        'Dual local/remote drop-in replacements for Node.js, Python, PHP, and C/C++, plus idiomatic standard interfaces for Go, Java JDBC 4.3, and Rust.',
    },
    cluster: {
      eyebrow: 'BUILT-IN OPENRAFT HA',
      title: 'Standalone & 2+1 HA cluster in one binary, zero external consensus',
      subtitle:
        'Zero Raft overhead in standalone mode. Enable cluster.enabled = true for a low-cost 2 Data + 1 lightweight Voter (1C1G) quorum with local multi-core OLAP on every Data node.',
      simulateNormal: 'Healthy Quorum (3/3 Online)',
      simulateFailover: 'Simulate Node 1 Outage',
      statusNormal:
        'Node 1 leads while both Data nodes serve local multi-core OLAP queries. Voter disables columnar/OLAP to save RAM while securing quorum.',
      statusFailover:
        'Node 1 goes down; Node 2 + Voter retain 2/3 quorum and elect Node 2 within seconds. Multi-node DSNs fail over seamlessly with zero committed data loss.',
    },
    quickstart: {
      eyebrow: 'GET STARTED IN 60S',
      title: 'Download one binary, serve columnar SQLite in 60 seconds',
      subtitle: 'Pre-built static releases for Linux (x86_64 / ARM64), macOS (Apple Silicon / Intel), and Windows.',
      tabs: [
        { id: 'binary', label: 'Pre-built Binary' },
        { id: 'source', label: 'Build from Source' },
        { id: 'ops', label: 'Connect & Built-in Ops SQL' },
      ],
    },
    footer: {
      tagline: 'Single-binary, zero-JVM Remote SQLite + Columnar OLAP database.',
      docs: 'Documentation',
      resources: 'Open Source',
      license: 'Released under the Apache License 2.0',
    },
  },
};
