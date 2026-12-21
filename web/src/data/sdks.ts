export interface SdkItem {
  id: string;
  name: string;
  tag: string;
  pkgPath: string;
  compatZh: string;
  compatEn: string;
  highlightsZh: string[];
  highlightsEn: string[];
  code: string;
}

export const SDK_ITEMS: SdkItem[] = [
  {
    id: 'node',
    name: 'Node.js / TS',
    tag: 'better-sqlite3 & node:sqlite',
    pkgPath: 'clients/node',
    compatZh: '同步 100% 平替 better-sqlite3 / node:sqlite + 异步非阻塞双模式',
    compatEn: '100% drop-in sync replacement for better-sqlite3 & node:sqlite + async client',
    highlightsZh: ['本地文件 / 远程 rustsql:// 双模式', 'db.transaction() 嵌套 Savepoint', 'serialize() / backup() 在线热备', '零三方依赖纯标准库'],
    highlightsEn: ['Local file & remote rustsql:// dual mode', 'db.transaction() & nested Savepoint', 'Online serialize() & backup()', 'Zero external dependencies'],
    code: `import Database from "./clients/node/index.mjs";

// 本地开发传本地路径（自动走 node:sqlite），生产仅改环境变量为 rustsql://
const db = new Database(process.env.DB_URL || "./local.sqlite");

// 原有 better-sqlite3 / node:sqlite 业务代码零改动：
const rows = db
  .prepare("SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = ? GROUP BY region")
  .all(2026);

const one = db.prepare("SELECT * FROM orders WHERE id = :id").get({ id: 42 });
db.transaction(() => {
  db.prepare("INSERT INTO logs (msg) VALUES (?)").run("synced");
})();`,
  },
  {
    id: 'python',
    name: 'Python',
    tag: 'PEP 249 sqlite3',
    pkgPath: 'clients/python',
    compatZh: '仅改一行 import 与连接串，100% 平替标准库 sqlite3',
    compatEn: 'One-line import swap — 100% drop-in for stdlib sqlite3 (DB-API 2.0)',
    highlightsZh: ['直接复用标准库 sqlite3.* 异常体系', '本地路径自动委派内置 sqlite3', 'Row / executemany / iterdump 全覆盖', '内置 ssl TLS 与在线 backup()'],
    highlightsEn: ['Reuses stdlib sqlite3.* exception hierarchy', 'Local path delegates to built-in sqlite3', 'Full Row / executemany / iterdump support', 'Built-in TLS & online backup()'],
    code: `import os
import rustsql as sqlite3  # 仅改这一行 import，其余标准库 sqlite3 代码零改动

conn = sqlite3.connect(os.getenv("DB_URL", "./local.db"))
conn.row_factory = sqlite3.Row

with conn:
    conn.executemany(
        "INSERT INTO orders (region, amount, year) VALUES (?, ?, ?)",
        [("APAC", 99.5, 2026)],
    )

for row in conn.execute(
    "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = :y GROUP BY region",
    {"y": 2026},
):
    print(row["region"], row["cnt"], row["total"])`,
  },
  {
    id: 'go',
    name: 'Go',
    tag: 'database/sql/driver',
    pkgPath: 'clients/go',
    compatZh: '全量 24 项标准 database/sql/driver 接口编译期断言完备',
    compatEn: 'Complete 24-interface database/sql/driver implementation (sqlx / GORM / ent ready)',
    highlightsZh: ['一行切换驱动名，兼容 sqlx / GORM / ent', '支持 sql.Named 与全数值 Valuer', 'ResetSession 连接池健康自动清理', 'conn.Raw() 暴露在线 Backup()'],
    highlightsEn: ['One-line driver swap for sqlx / GORM / ent', 'sql.Named & full driver.Valuer support', 'Pool ResetSession automatic cleanup', 'Online Backup() via conn.Raw()'],
    code: `import (
    "context"
    "database/sql"
    rustsql "github.com/yuhuotech/rustsql/clients/go"
)

// 原使用 sql.Open("sqlite3", "./local.db") 的代码只需改驱动名与 DSN
db, err := sql.Open("rustsql", "rustsql://root:pass@10.0.0.1:6330,10.0.0.2:6330/default")
rows, err := db.QueryContext(ctx,
    "SELECT region, COUNT(*), SUM(amount) FROM orders WHERE year = :y GROUP BY region",
    sql.Named("y", 2026),
)

// 通过标准库 conn.Raw 获取在线快照备份
conn, _ := db.Conn(ctx)
_ = conn.Raw(func(dc any) error {
    return dc.(*rustsql.Conn).Backup(ctx, "./snapshot.db")
})`,
  },
  {
    id: 'rust',
    name: 'Rust',
    tag: 'Async + Pool + RAII',
    pkgPath: 'crates/rustsql-client',
    compatZh: '纯 Rust 零 C 依赖异步客户端 + 连接池 + RAII 事务/Savepoint',
    compatEn: 'Pure-Rust async SDK (zero C deps) with connection pool & RAII transactions',
    highlightsZh: ['贴合 rusqlite / sqlx 的 params![] 宏', '未提交 Transaction Drop 自动 ROLLBACK', 'Zstd 帧压缩 + 多节点自动故障切换', 'tokio-rustls 自定义 CA / TLS'],
    highlightsEn: ['Ergonomic params![] macro & Row::get', 'RAII Transaction auto-ROLLBACK on drop', 'Zstd frame compression & multi-node failover', 'tokio-rustls custom CA / ClientConfig'],
    code: `use rustsql_client::{Client, params};

let mut client = Client::connect("rustsql://root:pass@10.0.0.1:6330/default").await?;

let rows: Vec<(String, i64, f64)> = client.query_map(
    "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = ? GROUP BY region",
    params![2026i64],
    |row| Ok((row.get_by_name("region")?, row.get(1)?, row.get(2)?)),
).await?;

let mut tx = client.begin_immediate().await?;
tx.execute("INSERT INTO logs (msg) VALUES (?)", params!["hello"]).await?;
tx.commit().await?; // 未提交 Drop 自动确定性回滚`,
  },
  {
    id: 'java',
    name: 'Java',
    tag: 'JDBC 4.3 · Zero JAR',
    pkgPath: 'clients/java',
    compatZh: '纯 JDK 11+ 零三方依赖标准 JDBC 4.3（Spring / MyBatis / HikariCP）',
    compatEn: 'Zero-dependency JDBC 4.3 driver on JDK 11+ (Spring / MyBatis / HikariCP)',
    highlightsZh: ['DriverManager SPI 自动发现', 'jdbc:sqlite 改 jdbc:rustsql 即切换', 'Savepoint + executeBatch + getGeneratedKeys', '约束冲突映射标准 SQLState 23000'],
    highlightsEn: ['DriverManager SPI auto-discovery', 'Swap jdbc:sqlite -> jdbc:rustsql://', 'Savepoint, batch & getGeneratedKeys', 'Maps constraints to SQLState 23000'],
    code: `String url = "jdbc:rustsql://root:pass@10.0.0.1:6330/default";
try (Connection conn = DriverManager.getConnection(url);
     PreparedStatement ps = conn.prepareStatement(
         "SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = ? GROUP BY region")) {
    ps.setInt(1, 2026);
    try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
            System.out.println(rs.getString("region") + " -> " + rs.getLong("cnt"));
        }
    }
    conn.unwrap(com.yuhuotech.rustsql.RustSqlConnection.class).backup(Path.of("./snapshot.db"));
}`,
  },
  {
    id: 'php',
    name: 'PHP',
    tag: 'PDO & SQLite3',
    pkgPath: 'clients/php',
    compatZh: '纯 PHP 8.0+ 无需编译 C 扩展，同时平替 PDO 与原生 SQLite3',
    compatEn: 'Pure PHP 8.0+ (no C extension) — dual drop-in for PDO & SQLite3',
    highlightsZh: ['本地 sqlite: 与远程 rustsql:// 双模式', '全量 FETCH_* 模式与 foreach 迭代', '继承标准 \\PDOException 异常体系', '内置在线热备 backup()'],
    highlightsEn: ['Local sqlite: & remote rustsql:// dual mode', 'All FETCH_* modes & foreach iteration', 'Extends standard \\PDOException', 'Built-in online backup()'],
    code: `use RustSql\\PDO;

// 本地开发传 "sqlite:./local.db"，生产改 DSN 为 "rustsql://..." 即可零改业务代码
$pdo = new PDO(getenv('DB_URL') ?: 'sqlite:./local.db');
$stmt = $pdo->prepare(
    'SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders WHERE year = :y GROUP BY region'
);
$stmt->execute([':y' => 2026]);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

$pdo->backup('./snapshot.db');`,
  },
  {
    id: 'cpp',
    name: 'C / C++',
    tag: 'C11 + C++17 RAII',
    pkgPath: 'clients/c',
    compatZh: '纯 C11 库 + C++17 单头文件 RAII + sqlite3_* C API 双模式平替',
    compatEn: 'Pure C11 SDK + single-header C++17 RAII + drop-in sqlite3_* C API',
    highlightsZh: ['内置纯 C SHA-256/HMAC，明文零依赖', '#define RUSTSQL_DROPIN_SQLITE3 平替', 'C++17 RAII Transaction 自动回滚', '-Wall -Wextra -Werror 零警告通过'],
    highlightsEn: ['Built-in C SHA-256/HMAC, zero plaintext deps', '#define RUSTSQL_DROPIN_SQLITE3 drop-in', 'C++17 RAII auto-rollback transactions', 'Clean under -Wall -Wextra -Werror'],
    code: `// 现代 C++17 单头文件 RAII 封装（亦提供 rustsql_sqlite3.h 平替 C sqlite3_*）
#include "rustsql.hpp"

rustsql::Connection conn("rustsql://root:pass@10.0.0.1:6330/default");
auto rows = conn
    .prepare("SELECT region, COUNT(*) AS cnt FROM orders WHERE year = ? GROUP BY region")
    .bind(1, 2026)
    .query_all();

for (const auto& row : rows) {
    std::cout << row.get<std::string>("region") << ": " << row.get<int64_t>("cnt") << "\\n";
}
conn.backup("./snapshot.db");`,
  },
  {
    id: 'mysql',
    name: 'MySQL 8 (:3307)',
    tag: 'Navicat / DBeaver / BI',
    pkgPath: 'crates/rustsql-mysql',
    compatZh: '内置 MySQL Wire Protocol v10，直接用主流 GUI 与 BI 工具管理',
    compatEn: 'Built-in MySQL Wire Protocol v10 for Navicat, DBeaver, DataGrip & BI',
    highlightsZh: ['兼容 MySQL 8 caching_sha2 认证', '支持文本协议与二进制预处理语句', '虚拟 information_schema 与 SHOW/DESCRIBE', '集群 Follower 自动透明转发写至 Leader'],
    highlightsEn: ['MySQL 8 caching_sha2_password auth', 'Text protocol & binary prepared statements', 'Virtual information_schema & SHOW/DESCRIBE', 'Cluster Follower transparently forwards writes'],
    code: `# 使用 mysql 8.0 CLI 直连管理（Navicat / DBeaver / DataGrip 配置相同端口即可）
mysql -h 127.0.0.1 -P 3307 -u root -p -D default

# 双协议均支持 RustSQL 内置运维与引擎路由 Hint：
SHOW RUSTSQL STATUS;
SHOW RUSTSQL TABLES;
OPTIMIZE TABLE orders ORDER BY (dt, region_id);
/*+ ENGINE(OLAP) */ SELECT region, SUM(pay_cents) FROM orders GROUP BY region;`,
  },
];
