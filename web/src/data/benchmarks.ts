export type Lang = 'zh' | 'en';

export interface EngineSummary {
  id: string;
  name: string;
  version: string;
  arch: 'C/S' | 'Embedded';
  warmTotalMs: number;
  coldTotalMs: number;
  loadSec: string;
  diskMb: number;
  oltpPointQps: string;
  oltpWriteTps: string;
  htapSummary: string;
  memoryGb: string;
  highlight?: boolean;
  noteZh: string;
  noteEn: string;
}

export const SIX_ENGINES: EngineSummary[] = [
  {
    id: 'duckdb',
    name: 'DuckDB',
    version: '2.0.1',
    arch: 'Embedded',
    warmTotalMs: 248.6,
    coldTotalMs: 311.2,
    loadSec: '4.0 + 3.7',
    diskMb: 1259,
    oltpPointQps: '24,742 QPS',
    oltpWriteTps: '510 TPS',
    htapSummary: '727 R / 371 W / 64.65 OLAP',
    memoryGb: '2.3 / 5.9 GiB',
    noteZh: '进程内嵌入分析标杆（零 TCP），不适合高并发远程点写',
    noteEn: 'In-process embedded OLAP leader (zero TCP); weak concurrent point writes',
  },
  {
    id: 'rustsql',
    name: 'RustSQL',
    version: 'latest',
    arch: 'C/S',
    warmTotalMs: 297.8,
    coldTotalMs: 775.4,
    loadSec: '13.4 + 55.7',
    diskMb: 1839,
    oltpPointQps: '21,739 QPS',
    oltpWriteTps: '3,015 TPS',
    htapSummary: '9,348 R / 1,308 W / 40.12 OLAP',
    memoryGb: '3.5 / 4.8 GiB',
    highlight: true,
    noteZh: '千万行热分析反超 ClickHouse 16.9%，兼得高频点查、强一致 HTAP 与 0 错极稳',
    noteEn: '16.9% faster warm OLAP than ClickHouse + strong-consistent HTAP & 0 errors',
  },
  {
    id: 'clickhouse',
    name: 'ClickHouse',
    version: '27.1',
    arch: 'C/S',
    warmTotalMs: 348.1,
    coldTotalMs: 511.3,
    loadSec: '7.0 + 5.4',
    diskMb: 801,
    oltpPointQps: '751 QPS',
    oltpWriteTps: '2.6 TPS (UPD)',
    htapSummary: '493 R / 37批 / 62.45 OLAP',
    memoryGb: '2.2 / 11.1 GiB',
    noteZh: '批量导入与压缩之王，主键点查慢 29×、单行更新仅 2.6 TPS',
    noteEn: 'Bulk ingest & compression king; 29× slower point lookups, 2.6 TPS updates',
  },
  {
    id: 'postgres',
    name: 'PostgreSQL',
    version: '18.7',
    arch: 'C/S',
    warmTotalMs: 7222.0,
    coldTotalMs: 7999.7,
    loadSec: '11.6 + 10.5',
    diskMb: 4310,
    oltpPointQps: '22,555 QPS',
    oltpWriteTps: '36,681 TPS',
    htapSummary: '14,174 R / 7,218 W / 4.01 OLAP',
    memoryGb: '7.0 / 10.3 GiB',
    noteZh: '通用事务强者，千万行分析比 RustSQL 慢 24.3×',
    noteEn: 'Strong OLTP workhorse; 24.3× slower analytical scans than RustSQL',
  },
  {
    id: 'mysql',
    name: 'MySQL',
    version: '8.4.13',
    arch: 'C/S',
    warmTotalMs: 71898.4,
    coldTotalMs: 76840.1,
    loadSec: '24.1 + 28.5',
    diskMb: 4785,
    oltpPointQps: '18,018 QPS',
    oltpWriteTps: '52,798 TPS',
    htapSummary: '10,867 R / 5,754 W / 0.39 OLAP',
    memoryGb: '6.1 / 8.1 GiB',
    noteZh: '高并发 OLTP 写入强，但 OLAP 尾延迟飙至 46s（慢 241×）',
    noteEn: 'High-concurrency OLTP writes, but OLAP tail latency hits 46s (241× slower)',
  },
  {
    id: 'sqlite',
    name: 'SQLite',
    version: '3.46.1',
    arch: 'Embedded',
    warmTotalMs: 72675.9,
    coldTotalMs: 71901.1,
    loadSec: '11.4 + 43.2',
    diskMb: 1401,
    oltpPointQps: '51,181 QPS',
    oltpWriteTps: '101,565 TPS',
    htapSummary: '4,426 R / 6,761 W / 0.08 OLAP',
    memoryGb: '5.9 / 6.4 GiB',
    noteZh: 'HTAP 混压下 WAL 饿死膨胀至 205 GB 并报错，分析慢 244×',
    noteEn: 'WAL starved & bloated to 205 GB under HTAP; 244× slower analytics',
  },
];

export interface QueryRow {
  id: string;
  route: 'OLAP' | 'SQLITE';
  labelZh: string;
  labelEn: string;
  rustsql: number;
  clickhouse: number;
  duckdb: number;
  postgres: number;
  mysql: number;
  sqlite: number;
  beatsClickHouse: boolean;
}

export const WARM_Q1_Q12: QueryRow[] = [
  {
    id: 'Q1',
    route: 'OLAP',
    labelZh: '全表多指标聚合 COUNT/SUM/MIN/MAX',
    labelEn: 'Full-table aggregates COUNT/SUM/MIN/MAX',
    rustsql: 0.6,
    clickhouse: 1.4,
    duckdb: 2.0,
    postgres: 189.4,
    mysql: 1331.8,
    sqlite: 808.3,
    beatsClickHouse: true,
  },
  {
    id: 'Q2',
    route: 'OLAP',
    labelZh: '低基数 GROUP BY (channel, status)',
    labelEn: 'Low-cardinality GROUP BY (channel, status)',
    rustsql: 15.7,
    clickhouse: 23.9,
    duckdb: 17.0,
    postgres: 273.8,
    mysql: 4816.3,
    sqlite: 10053.7,
    beatsClickHouse: true,
  },
  {
    id: 'Q3',
    route: 'OLAP',
    labelZh: '近 90 天过滤 GROUP BY (dt, region) Top-50',
    labelEn: '90-day range filter GROUP BY (dt, region) Top-50',
    rustsql: 7.8,
    clickhouse: 6.1,
    duckdb: 9.6,
    postgres: 237.8,
    mysql: 6692.0,
    sqlite: 2429.2,
    beatsClickHouse: false,
  },
  {
    id: 'Q4',
    route: 'OLAP',
    labelZh: '高基数 GROUP BY customer_id + HAVING',
    labelEn: 'High-cardinality GROUP BY customer_id + HAVING',
    rustsql: 55.9,
    clickhouse: 41.0,
    duckdb: 32.7,
    postgres: 1185.7,
    mysql: 24950.3,
    sqlite: 10227.3,
    beatsClickHouse: false,
  },
  {
    id: 'Q5',
    route: 'OLAP',
    labelZh: '180 天分区域精确 COUNT(DISTINCT)',
    labelEn: '180-day exact COUNT(DISTINCT customer_id)',
    rustsql: 29.6,
    clickhouse: 20.3,
    duckdb: 30.4,
    postgres: 1163.6,
    mysql: 2932.4,
    sqlite: 6132.8,
    beatsClickHouse: false,
  },
  {
    id: 'Q6',
    route: 'OLAP',
    labelZh: '2 表关联聚合 (orders JOIN products)',
    labelEn: '2-way JOIN aggregate (orders × products)',
    rustsql: 28.6,
    clickhouse: 24.0,
    duckdb: 13.6,
    postgres: 304.7,
    mysql: 9305.4,
    sqlite: 11311.8,
    beatsClickHouse: false,
  },
  {
    id: 'Q7',
    route: 'OLAP',
    labelZh: '3 表关联过滤聚合 (orders×customers×products)',
    labelEn: '3-way JOIN filtered aggregate (90 days)',
    rustsql: 12.3,
    clickhouse: 15.2,
    duckdb: 11.9,
    postgres: 256.5,
    mysql: 7263.0,
    sqlite: 3759.0,
    beatsClickHouse: true,
  },
  {
    id: 'Q8',
    route: 'OLAP',
    labelZh: 'CTE + 窗口函数 ROW_NUMBER() 区域 Top-3',
    labelEn: 'CTE + Window ROW_NUMBER() Top-3 per region',
    rustsql: 48.9,
    clickhouse: 40.2,
    duckdb: 34.4,
    postgres: 2752.8,
    mysql: 3899.9,
    sqlite: 7269.1,
    beatsClickHouse: false,
  },
  {
    id: 'Q9',
    route: 'OLAP',
    labelZh: '条件漏斗聚合 (按月×渠道多 CASE WHEN)',
    labelEn: 'Conditional funnel (multi CASE WHEN)',
    rustsql: 45.7,
    clickhouse: 50.0,
    duckdb: 19.1,
    postgres: 332.9,
    mysql: 6279.3,
    sqlite: 18237.0,
    beatsClickHouse: true,
  },
  {
    id: 'Q10',
    route: 'SQLITE',
    labelZh: '二级索引高选择性排序查询 LIMIT 50',
    labelEn: 'Selective secondary-index lookup LIMIT 50',
    rustsql: 0.5,
    clickhouse: 5.8,
    duckdb: 6.0,
    postgres: 0.1,
    mysql: 0.6,
    sqlite: 0.1,
    beatsClickHouse: true,
  },
  {
    id: 'Q11',
    route: 'OLAP',
    labelZh: "高熵字符串子串扫描 LIKE '%promo_7%'",
    labelEn: "High-entropy substring scan LIKE '%promo_7%'",
    rustsql: 46.8,
    clickhouse: 112.5,
    duckdb: 61.1,
    postgres: 214.4,
    mysql: 2869.3,
    sqlite: 852.6,
    beatsClickHouse: true,
  },
  {
    id: 'Q12',
    route: 'OLAP',
    labelZh: '多条件过滤 Top-100 多键排序',
    labelEn: 'Filtered Top-100 multi-key sort',
    rustsql: 5.3,
    clickhouse: 7.7,
    duckdb: 10.9,
    postgres: 310.2,
    mysql: 1557.9,
    sqlite: 1594.9,
    beatsClickHouse: true,
  },
];

export interface SoakMetric {
  labelZh: string;
  labelEn: string;
  before: string;
  after: string;
  deltaZh: string;
  deltaEn: string;
}

export const SOAK_24H_METRICS: SoakMetric[] = [
  {
    labelZh: '匿名堆内存 Pss_Anon（峰 / 冷却）',
    labelEn: 'Anon Heap Pss_Anon (Peak / Cooldown)',
    before: '10.1 GiB',
    after: '1.12 GiB / 473 MiB',
    deltaZh: '峰值直降 88.9% · -0.81 MiB/h 零泄漏',
    deltaEn: '-88.9% peak · -0.81 MiB/h zero leak',
  },
  {
    labelZh: '常驻内存 VmRSS / 宿主机余量',
    labelEn: 'Resident VmRSS / Host Headroom',
    before: '10.2 GiB',
    after: '2.45 GiB (Swap=0)',
    deltaZh: '15 GiB 宿主机余量 92%+ 空闲',
    deltaEn: '92%+ host RAM free, Swap=0',
  },
  {
    labelZh: '在线 OPTIMIZE TABLE 期间最大写延迟',
    labelEn: 'Max Write Latency during OPTIMIZE',
    before: '24.7 s 全库卡顿',
    after: '<= 3.23 s (88 次重写)',
    deltaZh: '彻底消除 24~30s 跨表写阻塞',
    deltaEn: 'Eliminated 24–30s write stalls',
  },
  {
    labelZh: '24 小时累计吞吐与一致性验收',
    labelEn: '24h Total Ops & Parity Verification',
    before: '触发高内存告警',
    after: '1.11 亿次 / 286/286 通过',
    deltaZh: '0 崩溃 · 0 OOM · 0 SQLITE_BUSY',
    deltaEn: '0 crashes · 0 OOM · 0 SQLITE_BUSY',
  },
];

export interface TerminalScenario {
  id: string;
  tabZh: string;
  tabEn: string;
  engine: 'OLAP' | 'SQLITE';
  badgeText: string;
  latencyMs: string;
  comparisonZh: string;
  comparisonEn: string;
  sql: string;
  columns: string[];
  rows: string[][];
  footerNoteZh: string;
  footerNoteEn: string;
}

export const HERO_TERMINAL_SCENARIOS: TerminalScenario[] = [
  {
    id: 'q1',
    tabZh: '10M 聚合 (Q1)',
    tabEn: '10M Agg (Q1)',
    engine: 'OLAP',
    badgeText: '[OLAP · DataFusion SIMD]',
    latencyMs: '0.6 ms',
    comparisonZh: '比 ClickHouse 快 2.33× · 比 SQLite 快 1,347×',
    comparisonEn: '2.33× faster than ClickHouse · 1,347× vs SQLite',
    sql: `SELECT COUNT(*) AS orders, SUM(pay_cents) / 100.0 AS gmv,
       MIN(dt) AS first_dt, MAX(dt) AS last_dt
FROM orders;`,
    columns: ['orders', 'gmv', 'first_dt', 'last_dt'],
    rows: [['10,000,000', '498,421,910.40', '2025-01-01', '2026-12-20']],
    footerNoteZh: '精确 Parquet 元数据统计直出，零全表解压扫描',
    footerNoteEn: 'Exact Parquet metadata pruning — zero full decompression',
  },
  {
    id: 'q11',
    tabZh: 'SIMD 模糊匹配 (Q11)',
    tabEn: 'SIMD LIKE (Q11)',
    engine: 'OLAP',
    badgeText: '[OLAP · memchr SIMD]',
    latencyMs: '46.8 ms',
    comparisonZh: '比 ClickHouse 快 2.40× · 比 DuckDB 快 1.31×',
    comparisonEn: '2.40× faster than ClickHouse · 1.31× vs DuckDB',
    sql: `SELECT channel, COUNT(*) AS hits, SUM(pay_cents) AS total_cents
FROM orders
WHERE remark LIKE '%promo_7%'
GROUP BY channel ORDER BY hits DESC;`,
    columns: ['channel', 'hits', 'total_cents'],
    rows: [
      ['app_ios', '312,480', '15,604,218,900'],
      ['wechat_mini', '298,114', '14,882,045,100'],
      ['web_direct', '184,920', '9,211,640,300'],
    ],
    footerNoteZh: 'Utf8View 内联视图 + memchr SIMD 向量化 + 大小写不敏感对齐',
    footerNoteEn: 'Utf8View inline views + memchr SIMD + SQLite ASCII case semantics',
  },
  {
    id: 'q10',
    tabZh: '索引点查路由 (Q10)',
    tabEn: 'Index Route (Q10)',
    engine: 'SQLITE',
    badgeText: '[SQLITE · WAL Read Pool]',
    latencyMs: '0.5 ms',
    comparisonZh: '比 ClickHouse 快 11.6× · 智能下推二级索引',
    comparisonEn: '11.6× faster than ClickHouse · Smart B-Tree routing',
    sql: `SELECT order_id, dt, status, pay_cents
FROM orders
WHERE customer_id = 42819 AND dt >= '2026-06-01'
ORDER BY ts_ms DESC LIMIT 50;`,
    columns: ['order_id', 'dt', 'status', 'pay_cents'],
    rows: [
      ['9841205', '2026-12-19', 'paid', '48900'],
      ['9710332', '2026-12-11', 'paid', '12600'],
      ['9502194', '2026-11-28', 'shipped', '73400'],
    ],
    footerNoteZh: '路由器识别高选择性二级索引 + 小 LIMIT，自动走微秒级 WAL 只读池',
    footerNoteEn: 'Router detects selective B-Tree index + small LIMIT -> microsecond WAL pool',
  },
  {
    id: 'write',
    tabZh: '并发组提交写',
    tabEn: 'Group Commit',
    engine: 'SQLITE',
    badgeText: '[SQLITE · Group Commit + 0-Copy Delta]',
    latencyMs: '2.85 ms P50',
    comparisonZh: '32 并发 10,822 TPS (25.9×) · 0 SQLITE_BUSY',
    comparisonEn: '10,822 TPS @ 32 conc (25.9×) · Zero SQLITE_BUSY',
    sql: `BEGIN IMMEDIATE;
INSERT INTO orders (order_id, customer_id, dt, pay_cents)
VALUES (10000001, 42819, '2026-12-21', 59900);
COMMIT; -- preupdate_hook 实时零拷贝同步 Arrow Delta`,
    columns: ['tx_status', 'batch_size', 'delta_lag', 'olap_visible'],
    rows: [['COMMITTED', '16 ops', '0 ms', 'IMMEDIATE']],
    footerNoteZh: 'SAVEPOINT 单条错误隔离，写完即刻在 DataFusion 列存强一致可见',
    footerNoteEn: 'Per-op SAVEPOINT isolation; immediately visible to DataFusion OLAP',
  },
];
