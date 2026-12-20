//! End-to-end MySQL Wire Protocol v10 compatibility verification suite.
//!
//! Exercises real TCP connections and authenticates with `mysql_native_password`, covering
//! Navicat 15/16/17, DBeaver & DataGrip (JDBC 8.x), TablePlus, HeidiSQL, `mysql` CLI,
//! `mysqldump`, binary prepared statements, multi-statement framing, all 52 virtual
//! `information_schema` tables, `performance_schema`, and RBAC security boundaries.

use rustsql_common::auth::{hash_password, hex_encode};
use rustsql_common::{Config, UserConfig, UserRole};
use rustsql_engine::DatabaseManager;
use rustsql_mysql::handle_mysql_connection;
use rustsql_mysql::packet::{
    AUTH_MORE_FAST_AUTH_SUCCESS, CLIENT_CONNECT_WITH_DB, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD,
    CLIENT_MULTI_RESULTS, CLIENT_MULTI_STATEMENTS, CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41,
    CLIENT_SECURE_CONNECTION, COM_FIELD_LIST, COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT,
    COM_REFRESH, COM_RESET_CONNECTION, COM_SET_OPTION, COM_STATISTICS, COM_STMT_CLOSE,
    COM_STMT_EXECUTE, COM_STMT_PREPARE, COM_STMT_RESET, MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE,
    MYSQL_TYPE_DATETIME, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_FLOAT, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG,
    MYSQL_TYPE_NULL, MYSQL_TYPE_SHORT, MYSQL_TYPE_TIME, MYSQL_TYPE_TINY, MYSQL_TYPE_VAR_STRING,
    PacketStream, SERVER_MORE_RESULTS_EXISTS,
};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
enum QueryResp {
    Ok { affected: u64, last_id: u64, status: u16 },
    Rows { cols: Vec<String>, rows: Vec<Vec<Option<String>>>, status: u16 },
    Err { code: u16, msg: String },
}

struct TestMysqlClient {
    ps: PacketStream<TcpStream>,
}

impl TestMysqlClient {
    async fn connect(addr: std::net::SocketAddr, user: &str, pass: &str, db: &str) -> Self {
        let stream = TcpStream::connect(addr).await.expect("tcp connect");
        let mut ps = PacketStream::new(stream);
        let hs = ps.read_packet().await.unwrap().expect("handshake");
        assert_eq!(hs[0], 10, "expected MySQL protocol v10");

        // Parse 20-byte scramble from HandshakeV10
        let ver_end = hs[1..].iter().position(|&b| b == 0).unwrap() + 1;
        let p = ver_end + 1 + 4; // skip NUL + conn_id(4)
        let mut scramble = [0u8; 20];
        scramble[..8].copy_from_slice(&hs[p..p + 8]);
        let p2 = p + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10; // filler+caps_lo+charset+status+caps_hi+auth_len+reserved
        scramble[8..20].copy_from_slice(&hs[p2..p2 + 12]);

        let token = mysql_native_token(pass, &scramble);
        let caps: u32 = CLIENT_LONG_PASSWORD
            | CLIENT_LONG_FLAG
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_MULTI_STATEMENTS
            | CLIENT_MULTI_RESULTS
            | CLIENT_PLUGIN_AUTH;

        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&(16 * 1024 * 1024u32).to_le_bytes());
        resp.push(45); // utf8mb4
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(user.as_bytes());
        resp.push(0);
        resp.push(token.len() as u8);
        resp.extend_from_slice(&token);
        resp.extend_from_slice(db.as_bytes());
        resp.push(0);
        resp.extend_from_slice(b"mysql_native_password\0");

        ps.write_packet(&resp).await.unwrap();
        ps.flush().await.unwrap();
        let auth_res = ps.read_packet().await.unwrap().expect("auth ok");
        assert_eq!(
            auth_res[0],
            0x00,
            "auth failed: {}",
            String::from_utf8_lossy(&auth_res)
        );
        Self { ps }
    }

    async fn send_cmd(&mut self, cmd: u8, payload: &[u8]) {
        self.ps.reset_seq();
        let mut pkt = Vec::with_capacity(1 + payload.len());
        pkt.push(cmd);
        pkt.extend_from_slice(payload);
        self.ps.write_packet(&pkt).await.unwrap();
        self.ps.flush().await.unwrap();
    }

    async fn query_all(&mut self, sql: &str) -> Vec<QueryResp> {
        self.send_cmd(COM_QUERY, sql.as_bytes()).await;
        let mut results = Vec::new();
        loop {
            let resp = self.read_single_text_result().await;
            let has_more = match &resp {
                QueryResp::Ok { status, .. } | QueryResp::Rows { status, .. } => {
                    (status & SERVER_MORE_RESULTS_EXISTS) != 0
                }
                QueryResp::Err { .. } => false,
            };
            results.push(resp);
            if !has_more {
                break;
            }
        }
        results
    }

    async fn query_ok(&mut self, sql: &str) -> QueryResp {
        let mut res = self.query_all(sql).await;
        assert_eq!(res.len(), 1, "expected 1 result for `{sql}`, got {res:?}");
        let r = res.pop().unwrap();
        if let QueryResp::Err { code, msg } = &r {
            panic!("query `{sql}` failed with MySQL ERR {code}: {msg}");
        }
        r
    }

    async fn query_rows(&mut self, sql: &str) -> (Vec<String>, Vec<Vec<Option<String>>>) {
        match self.query_ok(sql).await {
            QueryResp::Rows { cols, rows, .. } => (cols, rows),
            other => panic!("expected Rows for `{sql}`, got {other:?}"),
        }
    }

    async fn query_expect_err(&mut self, sql: &str) -> String {
        let res = self.query_all(sql).await;
        match res.last() {
            Some(QueryResp::Err { msg, .. }) => msg.clone(),
            other => panic!("expected ERR for `{sql}`, got {other:?}"),
        }
    }

    async fn read_single_text_result(&mut self) -> QueryResp {
        let first = self.ps.read_packet().await.unwrap().expect("result packet");
        match first[0] {
            0x00 => {
                let (affected, p1) = read_lenenc_int(&first[1..]);
                let (last_id, p2) = read_lenenc_int(&first[1 + p1..]);
                let st_off = 1 + p1 + p2;
                let status = u16::from_le_bytes([first[st_off], first[st_off + 1]]);
                QueryResp::Ok {
                    affected,
                    last_id,
                    status,
                }
            }
            0xFF => {
                let code = u16::from_le_bytes([first[1], first[2]]);
                let msg = String::from_utf8_lossy(&first[9..]).into_owned();
                QueryResp::Err { code, msg }
            }
            _ => {
                let (col_count, _) = read_lenenc_int(&first);
                let mut cols = Vec::with_capacity(col_count as usize);
                for _ in 0..col_count {
                    let cdef = self.ps.read_packet().await.unwrap().expect("col def");
                    cols.push(parse_col_def_name(&cdef));
                }
                let eof1 = self.ps.read_packet().await.unwrap().expect("col eof");
                assert_eq!(eof1[0], 0xFE);

                let mut rows = Vec::new();
                loop {
                    let pkt = self.ps.read_packet().await.unwrap().expect("row/eof");
                    if pkt[0] == 0xFE && pkt.len() < 9 {
                        let status = u16::from_le_bytes([pkt[3], pkt[4]]);
                        return QueryResp::Rows { cols, rows, status };
                    }
                    let mut pos = 0usize;
                    let mut row = Vec::with_capacity(col_count as usize);
                    while pos < pkt.len() {
                        if pkt[pos] == 0xFB {
                            row.push(None);
                            pos += 1;
                        } else {
                            let (len, adv) = read_lenenc_int(&pkt[pos..]);
                            pos += adv;
                            let end = pos + len as usize;
                            row.push(Some(
                                String::from_utf8_lossy(&pkt[pos..end]).into_owned(),
                            ));
                            pos = end;
                        }
                    }
                    rows.push(row);
                }
            }
        }
    }

    async fn prepare_and_exec_str_param(&mut self, sql: &str, param_val: &str) -> Vec<Vec<Option<String>>> {
        self.send_cmd(COM_STMT_PREPARE, sql.as_bytes()).await;
        let ok = self.ps.read_packet().await.unwrap().expect("prep ok");
        assert_eq!(
            ok[0],
            0x00,
            "COM_STMT_PREPARE failed for `{sql}`: {}",
            String::from_utf8_lossy(&ok)
        );
        let stmt_id = u32::from_le_bytes([ok[1], ok[2], ok[3], ok[4]]);
        let num_cols = u16::from_le_bytes([ok[5], ok[6]]);
        let num_params = u16::from_le_bytes([ok[7], ok[8]]);
        assert_eq!(num_params, 1, "expected 1 param for `{sql}`");
        for _ in 0..num_params {
            let _ = self.ps.read_packet().await.unwrap().unwrap();
        }
        let _eof_p = self.ps.read_packet().await.unwrap().unwrap();
        if num_cols > 0 {
            for _ in 0..num_cols {
                let _ = self.ps.read_packet().await.unwrap().unwrap();
            }
            let _eof_c = self.ps.read_packet().await.unwrap().unwrap();
        }

        // COM_STMT_RESET sanity check
        self.send_cmd(COM_STMT_RESET, &stmt_id.to_le_bytes()).await;
        let reset_ok = self.ps.read_packet().await.unwrap().unwrap();
        assert_eq!(reset_ok[0], 0x00);

        // COM_STMT_EXECUTE with 1 VAR_STRING parameter
        let mut exec = Vec::new();
        exec.extend_from_slice(&stmt_id.to_le_bytes());
        exec.push(0); // flags
        exec.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
        exec.push(0x00); // null bitmap (not null)
        exec.push(0x01); // new_params_bind_flag = 1
        exec.push(0xfd); // MYSQL_TYPE_VAR_STRING
        exec.push(0x00); // unsigned flag
        exec.push(param_val.len() as u8);
        exec.extend_from_slice(param_val.as_bytes());
        self.send_cmd(COM_STMT_EXECUTE, &exec).await;

        let first = self.ps.read_packet().await.unwrap().unwrap();
        assert_ne!(
            first[0],
            0xFF,
            "COM_STMT_EXECUTE failed: {}",
            String::from_utf8_lossy(&first)
        );
        let (col_count, _) = read_lenenc_int(&first);
        for _ in 0..col_count {
            let _ = self.ps.read_packet().await.unwrap().unwrap();
        }
        let _eof1 = self.ps.read_packet().await.unwrap().unwrap();
        let mut rows = Vec::new();
        loop {
            let pkt = self.ps.read_packet().await.unwrap().unwrap();
            if pkt[0] == 0xFE && pkt.len() < 9 {
                break;
            }
            // Binary row: [0x00, null_bitmap..., values...] (all string cols in our test queries)
            let null_len = ((col_count as usize) + 7 + 2) / 8;
            let bitmap = &pkt[1..1 + null_len];
            let mut pos = 1 + null_len;
            let mut row = Vec::new();
            for c in 0..col_count as usize {
                let bit = c + 2;
                let is_null = (bitmap[bit / 8] & (1 << (bit % 8))) != 0;
                if is_null {
                    row.push(None);
                } else {
                    let (len, adv) = read_lenenc_int(&pkt[pos..]);
                    pos += adv;
                    let end = pos + len as usize;
                    row.push(Some(
                        String::from_utf8_lossy(&pkt[pos..end]).into_owned(),
                    ));
                    pos = end;
                }
            }
            rows.push(row);
        }

        self.send_cmd(COM_STMT_CLOSE, &stmt_id.to_le_bytes()).await;
        rows
    }
}

fn mysql_native_token(password: &str, scramble: &[u8; 20]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let s1 = Sha1::digest(password.as_bytes());
    let s2 = Sha1::digest(s1);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(s2);
    let s3 = h.finalize();
    s1.iter().zip(s3.iter()).map(|(a, b)| a ^ b).collect()
}

fn read_lenenc_int(b: &[u8]) -> (u64, usize) {
    match b[0] {
        0..=0xfa => (b[0] as u64, 1),
        0xfc => (u16::from_le_bytes([b[1], b[2]]) as u64, 3),
        0xfd => (
            (b[1] as u64) | ((b[2] as u64) << 8) | ((b[3] as u64) << 16),
            4,
        ),
        0xfe => (
            u64::from_le_bytes([b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8]]),
            9,
        ),
        _ => (0, 1),
    }
}

fn parse_col_def_name_and_type(pkt: &[u8]) -> (String, u8) {
    let mut pos = 0usize;
    let mut name = String::new();
    // catalog, schema, table, org_table, name, org_name (6 lenenc strings)
    for field_idx in 0..6 {
        let (len, adv) = read_lenenc_int(&pkt[pos..]);
        pos += adv;
        let end = pos + len as usize;
        if field_idx == 4 {
            name = String::from_utf8_lossy(&pkt[pos..end]).into_owned();
        }
        pos = end;
    }
    // fixed fields: 0x0c (1B) + charset (2B) + col_len (4B) + col_type (1B)
    let col_type = pkt[pos + 1 + 2 + 4];
    (name, col_type)
}

fn parse_col_def_name(pkt: &[u8]) -> String {
    parse_col_def_name_and_type(pkt).0
}

async fn spawn_test_mysql_server() -> (std::net::SocketAddr, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.columnar.enabled = false;
    cfg.users = vec![
        UserConfig {
            username: "root".into(),
            password_hash: "plain:secret123".into(),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        },
        UserConfig {
            username: "reader".into(),
            password_hash: "plain:read123".into(),
            role: UserRole::ReadOnly,
            databases: vec!["default".into()],
        },
    ];
    let mgr = DatabaseManager::open(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut sid = 1u64;
        while let Ok((stream, _)) = listener.accept().await {
            let mgr_c = Arc::clone(&mgr);
            let cur = sid;
            sid += 1;
            tokio::spawn(async move {
                let _ = handle_mysql_connection(stream, mgr_c, cur).await;
            });
        }
    });
    (addr, dir)
}

#[tokio::test]
async fn full_mysql_protocol_and_client_ecosystem_compat_suite() {
    let (addr, _dir) = spawn_test_mysql_server().await;
    let mut cli = TestMysqlClient::connect(addr, "root", "secret123", "default").await;

    // -------------------------------------------------------------------------
    // 1. Wire Protocol Commands: COM_PING, COM_REFRESH, COM_STATISTICS,
    //    COM_SET_OPTION, COM_INIT_DB, COM_FIELD_LIST, COM_RESET_CONNECTION
    // -------------------------------------------------------------------------
    cli.send_cmd(COM_PING, &[]).await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0x00);

    cli.send_cmd(COM_REFRESH, &[0x01]).await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0x00);

    cli.send_cmd(COM_STATISTICS, &[]).await;
    let stats_pkt = cli.ps.read_packet().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&stats_pkt).contains("Uptime:"));

    // Disable then re-enable multi-statements via COM_SET_OPTION
    cli.send_cmd(COM_SET_OPTION, &1u16.to_le_bytes()).await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0xFE);
    cli.send_cmd(COM_SET_OPTION, &0u16.to_le_bytes()).await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0xFE);

    // -------------------------------------------------------------------------
    // 2. Profile A: Navicat 15/16/17 full connect -> browse -> designer -> grid
    // -------------------------------------------------------------------------
    let multi = cli
        .query_all(
            "SHOW VARIABLES LIKE 'lower_case_%'; \
             SHOW VARIABLES LIKE 'profiling'; \
             SELECT ENGINE, SUPPORT, TRANSACTIONS, SAVEPOINTS FROM information_schema.ENGINES;",
        )
        .await;
    assert_eq!(multi.len(), 3, "multi-statement probe must yield 3 result sets");
    match &multi[0] {
        QueryResp::Rows { rows, .. } => assert_eq!(rows.len(), 2),
        other => panic!("unexpected multi[0]: {other:?}"),
    }
    match &multi[2] {
        QueryResp::Rows { rows, .. } => {
            assert_eq!(rows[0][0].as_deref(), Some("RustSQL"));
            assert_eq!(rows[0][1].as_deref(), Some("DEFAULT"));
        }
        other => panic!("unexpected multi[2]: {other:?}"),
    }

    // Create DB with MySQL CHARACTER SET & COLLATE options + ALTER DATABASE + SHOW CREATE DATABASE
    cli.query_ok(
        "CREATE DATABASE `nav_db` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci",
    )
    .await;
    cli.query_ok("CREATE DATABASE IF NOT EXISTS `nav_db` CHARACTER SET = utf8mb4").await;
    cli.query_ok("ALTER DATABASE `nav_db` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci")
        .await;
    let (_, cdb) = cli.query_rows("SHOW CREATE DATABASE `nav_db`").await;
    assert_eq!(cdb[0][0].as_deref(), Some("nav_db"));

    // Create tables/views/triggers inside nav_db (including MySQL COLLATE in DDL & cross-DB DDL!)
    cli.query_ok(
        "CREATE TABLE `nav_db`.`users` (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(64) COLLATE utf8mb4_general_ci NOT NULL,
            email VARCHAR(128) UNIQUE
        )",
    )
    .await;
    cli.query_ok(
        "CREATE TABLE `nav_db`.`orders` (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES `nav_db`.`users`(id) ON DELETE CASCADE,
            amount REAL
        )",
    )
    .await;
    cli.query_ok("CREATE INDEX idx_orders_user ON `nav_db`.`orders`(user_id)").await;
    cli.query_ok("USE `nav_db`").await;
    cli.query_ok("CREATE VIEW v_orders AS SELECT id, user_id, amount FROM orders")
        .await;
    cli.query_ok(
        "CREATE TRIGGER trg_orders_ins AFTER INSERT ON orders BEGIN SELECT 1; END",
    )
    .await;

    // COM_FIELD_LIST on `users`
    cli.send_cmd(COM_FIELD_LIST, b"users\0").await;
    let mut field_names = Vec::new();
    loop {
        let p = cli.ps.read_packet().await.unwrap().unwrap();
        if p[0] == 0xFE && p.len() < 9 {
            break;
        }
        field_names.push(parse_col_def_name(&p));
    }
    assert_eq!(field_names, vec!["id", "name", "email"]);

    // Switch back to `default` to prove Navicat works WITHOUT `USE nav_db`
    cli.send_cmd(COM_INIT_DB, b"default").await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0x00);

    // Exact Navicat ROUTINES + PARAMETERS query (GROUP_CONCAT ... ORDER BY ... SEPARATOR ', ')
    let (_, r_rows) = cli
        .query_rows(
            "SELECT DISTINCT ROUTINE_SCHEMA, ROUTINE_NAME, PARAMS.PARAMETER \
             FROM information_schema.ROUTINES \
             LEFT JOIN ( \
                 SELECT SPECIFIC_SCHEMA, SPECIFIC_NAME, \
                        GROUP_CONCAT(CONCAT(DATA_TYPE, ' ', PARAMETER_NAME) ORDER BY ORDINAL_POSITION SEPARATOR ', ') PARAMETER, \
                        ROUTINE_TYPE \
                 FROM information_schema.PARAMETERS \
                 GROUP BY SPECIFIC_SCHEMA, SPECIFIC_NAME, ROUTINE_TYPE \
             ) PARAMS \
             ON ROUTINES.ROUTINE_SCHEMA = PARAMS.SPECIFIC_SCHEMA \
                AND ROUTINES.ROUTINE_NAME = PARAMS.SPECIFIC_NAME \
                AND ROUTINES.ROUTINE_TYPE = PARAMS.ROUTINE_TYPE \
             WHERE ROUTINE_SCHEMA = 'nav_db' \
             ORDER BY ROUTINE_SCHEMA",
        )
        .await;
    assert!(r_rows.is_empty());

    // Exact Navicat TRIGGERS query with unary BINARY operator
    let (_, trig_rows) = cli
        .query_rows(
            "SELECT ACTION_ORDER, EVENT_OBJECT_TABLE, TRIGGER_NAME, EVENT_MANIPULATION, \
                    EVENT_OBJECT_TABLE, DEFINER, ACTION_STATEMENT, ACTION_TIMING \
             FROM information_schema.triggers \
             WHERE event_object_schema = BINARY 'nav_db' \
               AND event_object_table = BINARY 'orders' \
             ORDER BY event_object_table",
        )
        .await;
    assert_eq!(trig_rows.len(), 1);
    assert_eq!(trig_rows[0][2].as_deref(), Some("trg_orders_ins"));

    // Exact Navicat FILES tablespace query with `NOT ISNULL(...)`
    let (_, files_rows) = cli
        .query_rows(
            "SELECT DISTINCT(TABLESPACE_NAME) AS TABLESPACE_NAME \
             FROM information_schema.FILES \
             WHERE NOT ISNULL(TABLESPACE_NAME) LIMIT 10000",
        )
        .await;
    assert!(files_rows.is_empty());

    // Grid Insert + LAST_INSERT_ID() + ROW_COUNT() + SQL_CALC_FOUND_ROWS + FOUND_ROWS()
    match cli
        .query_ok("INSERT INTO `nav_db`.`users` (`name`, `email`) VALUES ('Alice', 'a@example.com')")
        .await
    {
        QueryResp::Ok { affected, last_id, .. } => {
            assert_eq!(affected, 1);
            assert_eq!(last_id, 1);
        }
        other => panic!("expected Ok on INSERT, got {other:?}"),
    }
    let (_, lid) = cli.query_rows("SELECT LAST_INSERT_ID(), ROW_COUNT()").await;
    assert_eq!(lid[0][0].as_deref(), Some("1"));
    assert_eq!(lid[0][1].as_deref(), Some("1"));

    cli.query_ok("INSERT INTO `nav_db`.`orders` (`user_id`, `amount`) VALUES (1, 99.5)")
        .await;
    let (_, grid) = cli
        .query_rows(
            "SELECT SQL_CALC_FOUND_ROWS `nav_db`.`users`.`id`, `nav_db`.`users`.`name` \
             FROM `nav_db`.`users` \
             WHERE `nav_db`.`users`.`name` = _utf8mb4'Alice' COLLATE utf8mb4_general_ci \
             ORDER BY BINARY `nav_db`.`users`.`id` ASC LIMIT 0, 1000",
        )
        .await;
    assert_eq!(grid.len(), 1);
    assert_eq!(grid[0][1].as_deref(), Some("Alice"));
    let (_, fr) = cli.query_rows("SELECT FOUND_ROWS()").await;
    assert_eq!(fr[0][0].as_deref(), Some("1"));

    // Grid Update, Truncate, Rename, Check/Analyze/Repair, Lock/Unlock, Flush, Dump comments
    cli.query_ok("UPDATE `nav_db`.`users` SET `name` = N'Alice2' WHERE `id` = 1")
        .await;
    cli.query_ok("TRUNCATE TABLE `nav_db`.`orders`").await;
    let (_, cnt) = cli.query_rows("SELECT COUNT(*) FROM `nav_db`.`orders`").await;
    assert_eq!(cnt[0][0].as_deref(), Some("0"));

    cli.query_ok("RENAME TABLE `nav_db`.`orders` TO `nav_db`.`orders_renamed`")
        .await;
    let (_, tbls) = cli
        .query_rows("SHOW FULL TABLES FROM `nav_db` WHERE Table_type = 'BASE TABLE'")
        .await;
    assert!(tbls.iter().any(|r| r[0].as_deref() == Some("orders_renamed")));

    cli.query_ok("LOCK TABLES `nav_db`.`users` READ").await;
    cli.query_rows("SELECT /*!40001 SQL_NO_CACHE */ * FROM `nav_db`.`users`")
        .await;
    cli.query_ok("UNLOCK TABLES").await;
    cli.query_ok("/*!40101 SET NAMES utf8mb4 */").await;
    cli.query_ok("FLUSH TABLES").await;
    let (_, chk) = cli.query_rows("CHECK TABLE `nav_db`.`users`").await;
    assert_eq!(chk[0][3].as_deref(), Some("OK"));
    cli.query_rows("ANALYZE TABLE `nav_db`.`users`").await;
    cli.query_rows("REPAIR TABLE `nav_db`.`users`").await;

    // Navicat Query Editor profiling & date/uuid functions
    cli.query_ok("SET PROFILING = 1").await;
    let (prof_cols, _) = cli.query_rows("SHOW PROFILES").await;
    assert_eq!(prof_cols, vec!["Query_ID", "Duration", "Query"]);
    let (p1_cols, _) = cli.query_rows("SHOW PROFILE FOR QUERY 1").await;
    assert_eq!(p1_cols, vec!["Status", "Duration"]);
    let (_, dt) = cli
        .query_rows("SELECT NOW(), CURDATE(), CURTIME(), UNIX_TIMESTAMP(), UUID()")
        .await;
    assert_eq!(dt[0].len(), 5);
    assert_eq!(dt[0][4].as_deref().unwrap().len(), 36);

    // -------------------------------------------------------------------------
    // 3. Profile B: DBeaver & DataGrip (JDBC mysql-connector-j 8.x)
    // -------------------------------------------------------------------------
    let (jdbc_cols, jdbc_rows) = cli
        .query_rows(
            "SELECT \
                @@session.auto_increment_increment AS auto_increment_increment, \
                @@character_set_client AS character_set_client, \
                @@character_set_connection AS character_set_connection, \
                @@character_set_results AS character_set_results, \
                @@character_set_server AS character_set_server, \
                @@collation_server AS collation_server, \
                @@collation_connection AS collation_connection, \
                @@init_connect AS init_connect, \
                @@interactive_timeout AS interactive_timeout, \
                @@license AS license, \
                @@lower_case_table_names AS lower_case_table_names, \
                @@max_allowed_packet AS max_allowed_packet, \
                @@net_write_timeout AS net_write_timeout, \
                @@performance_schema AS performance_schema, \
                @@sql_mode AS sql_mode, \
                @@system_time_zone AS system_time_zone, \
                @@time_zone AS time_zone, \
                @@transaction_isolation AS transaction_isolation, \
                @@wait_timeout AS wait_timeout",
        )
        .await;
    assert_eq!(jdbc_cols.len(), 19);
    assert_eq!(jdbc_rows[0][4].as_deref(), Some("utf8mb4"));
    assert_eq!(jdbc_rows[0][10].as_deref(), Some("1"));

    // performance_schema & information_schema variable/status tables + MySQL scalar functions
    let (_, ps_vars) = cli
        .query_rows(
            "SELECT VARIABLE_NAME, VARIABLE_VALUE \
             FROM performance_schema.session_variables \
             WHERE VARIABLE_NAME = 'lower_case_table_names'",
        )
        .await;
    assert_eq!(ps_vars[0][1].as_deref(), Some("1"));

    let (_, fn_res) = cli
        .query_rows(
            "SELECT FIND_IN_SET('b', 'a,b,c'), LOCATE('bc', 'abcd'), LOCATE('a', 'banana', 3), \
                    LEFT('RustSQL', 4), RIGHT('RustSQL', 3), MID('RustSQL', 2, 3), \
                    LCASE('AB'), UCASE('ab'), REPEAT('x', 3), REVERSE('abc'), LENGTH(SPACE(4)) \
             FROM information_schema.ENGINES",
        )
        .await;
    assert_eq!(
        fn_res[0].iter().map(|v| v.as_deref().unwrap()).collect::<Vec<_>>(),
        vec!["2", "2", "4", "Rust", "SQL", "ust", "ab", "AB", "xxx", "cba", "4"]
    );

    // Binary Prepared Statements (COM_STMT_PREPARE + COM_STMT_EXECUTE) on BOTH
    // virtual information_schema AND cross-DB qualified user tables!
    let prep_is = cli
        .prepare_and_exec_str_param(
            "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME",
            "nav_db",
        )
        .await;
    assert_eq!(
        prep_is,
        vec![
            vec![Some("orders_renamed".to_string())],
            vec![Some("users".to_string())],
        ]
    );

    let prep_tbl = cli
        .prepare_and_exec_str_param(
            "SELECT name FROM `nav_db`.`users` WHERE email = ?",
            "a@example.com",
        )
        .await;
    assert_eq!(prep_tbl, vec![vec![Some("Alice2".to_string())]]);

    // -------------------------------------------------------------------------
    // 4. Profile C & D: TablePlus / HeidiSQL / mysql CLI / mysqldump + ALL 52
    //    MySQL 8.0 information_schema tables
    // -------------------------------------------------------------------------
    let (_, ver_c) = cli.query_rows("SELECT @@version_comment LIMIT 1").await;
    assert!(ver_c[0][0].as_deref().unwrap().contains("RustSQL"));

    let (_, gstat) = cli
        .query_rows("SHOW /*!50002 GLOBAL */ STATUS LIKE 'Up%'")
        .await;
    assert_eq!(gstat[0][0].as_deref(), Some("Uptime"));

    cli.query_rows("SHOW /*!50000 FULL */ TABLES FROM `nav_db`").await;
    cli.query_rows("SHOW STORAGE ENGINES").await;
    cli.query_rows("SHOW COUNT(*) WARNINGS").await;
    cli.query_rows("SHOW COUNT(*) ERRORS").await;
    cli.query_rows("SHOW PRIVILEGES").await;
    cli.query_rows("SHOW MASTER STATUS").await;
    cli.query_rows("SHOW BINARY LOGS").await;
    cli.query_rows("SHOW CREATE PROCEDURE sp_none").await;
    cli.query_rows("SHOW CREATE FUNCTION fn_none").await;
    cli.query_rows("SHOW CREATE EVENT ev_none").await;
    cli.query_rows("SHOW FULL COLUMNS FROM `nav_db`.`users`").await;
    cli.query_rows("SHOW INDEX FROM `nav_db`.`orders_renamed`").await;
    cli.query_rows("SHOW TABLE STATUS FROM `nav_db` LIKE 'user%'").await;
    cli.query_rows("SHOW CREATE TABLE `nav_db`.`users`").await;
    cli.query_rows("SHOW CREATE VIEW `nav_db`.`v_orders`").await;
    cli.query_rows("SHOW TRIGGERS FROM `nav_db`").await;
    cli.query_rows("SHOW FUNCTION STATUS WHERE Db = 'nav_db'").await;
    cli.query_rows("SHOW PROCEDURE STATUS WHERE Db = 'nav_db'").await;
    cli.query_rows("SHOW EVENTS FROM `nav_db`").await;
    cli.query_rows("SHOW GRANTS FOR CURRENT_USER()").await;

    // Query EVERY virtual information_schema table dynamically via `USE information_schema; SHOW TABLES;`
    cli.query_ok("USE `information_schema`").await;
    let (_, all_is_tables) = cli.query_rows("SHOW TABLES").await;
    assert!(all_is_tables.len() >= 50, "expected >= 50 virtual info_schema tables");
    for row in &all_is_tables {
        let tbl = row[0].as_deref().unwrap();
        let sql = format!("SELECT * FROM `information_schema`.`{tbl}` LIMIT 1");
        cli.query_rows(&sql).await;
    }
    cli.query_expect_err("DELETE FROM ENGINES").await;
    cli.query_ok("USE `default`").await;

    // -------------------------------------------------------------------------
    // 5. Profile E: Transactions, COM_RESET_CONNECTION & RBAC Security Boundaries
    // -------------------------------------------------------------------------
    cli.query_ok("SET autocommit = 0").await;
    cli.query_ok("CREATE TABLE tx_t (id INTEGER PRIMARY KEY)").await;
    cli.query_ok("INSERT INTO tx_t VALUES (1)").await;
    // Active tx on `default` must reject cross-DB query on `nav_db`
    let tx_cross_err = cli.query_expect_err("SELECT * FROM `nav_db`.`users`").await;
    assert!(tx_cross_err.contains("transaction is active"));
    // SET autocommit = 1 commits active transaction
    cli.query_ok("SET autocommit = 1").await;
    let (_, tx_cnt) = cli.query_rows("SELECT COUNT(*) FROM tx_t").await;
    assert_eq!(tx_cnt[0][0].as_deref(), Some("1"));

    // COM_RESET_CONNECTION rolls back uncommitted tx and resets LAST_INSERT_ID
    cli.query_ok("START TRANSACTION").await;
    cli.query_ok("INSERT INTO tx_t VALUES (2)").await;
    cli.send_cmd(COM_RESET_CONNECTION, &[]).await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0x00);
    let (_, after_reset) = cli.query_rows("SELECT COUNT(*) FROM tx_t").await;
    assert_eq!(after_reset[0][0].as_deref(), Some("1"));
    let (_, reset_lid) = cli.query_rows("SELECT LAST_INSERT_ID()").await;
    assert_eq!(reset_lid[0][0].as_deref(), Some("0"));

    // Multi-DB join in single SQL must fail explicitly
    let multi_db_err = cli
        .query_expect_err("SELECT * FROM `nav_db`.`users` STRAIGHT_JOIN `default`.`tx_t` ON 1=1")
        .await;
    assert!(multi_db_err.contains("multiple databases"));

    // Read-only / scoped user RBAC enforcement
    let mut reader = TestMysqlClient::connect(addr, "reader", "read123", "default").await;
    reader.query_expect_err("SELECT * FROM `nav_db`.`users`").await;
    reader.query_expect_err("TRUNCATE TABLE tx_t").await;
    reader.query_expect_err("RENAME TABLE tx_t TO tx_t2").await;
    reader.query_expect_err("FLUSH PRIVILEGES").await;
    reader.query_expect_err("REPAIR TABLE tx_t").await;
    reader.query_expect_err("ALTER DATABASE `default` CHARACTER SET utf8mb4").await;
    reader
        .query_expect_err("ATTACH DATABASE '/tmp/pwn.db' AS pwn; SELECT * FROM information_schema.SCHEMATA")
        .await;
    reader.send_cmd(COM_QUIT, &[]).await;

    // Clean drop of test database via MySQL DROP SCHEMA syntax
    cli.query_ok("DROP SCHEMA IF EXISTS `nav_db`").await;
    cli.send_cmd(COM_QUIT, &[]).await;
}

fn caching_sha2_token(password: &str, scramble: &[u8; 20]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    let stage2: [u8; 32] = Sha256::digest(stage1).into();
    let mut h = Sha256::new();
    h.update(stage2);
    h.update(scramble);
    let mask: [u8; 32] = h.finalize().into();
    (0..32).map(|i| stage1[i] ^ mask[i]).collect()
}

fn parse_handshake_scramble_and_plugin(hs: &[u8]) -> ([u8; 20], String) {
    assert_eq!(hs[0], 10, "expected MySQL protocol v10");
    let ver_end = hs[1..].iter().position(|&b| b == 0).unwrap() + 1;
    let p = ver_end + 1 + 4;
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&hs[p..p + 8]);
    let p2 = p + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    scramble[8..20].copy_from_slice(&hs[p2..p2 + 12]);
    let plugin_start = p2 + 13;
    let plugin_end = hs[plugin_start..]
        .iter()
        .position(|&b| b == 0)
        .map(|off| plugin_start + off)
        .unwrap_or(hs.len());
    let plugin = String::from_utf8_lossy(&hs[plugin_start..plugin_end]).into_owned();
    (scramble, plugin)
}

fn build_handshake_resp(user: &str, auth_response: &[u8], db: &str, plugin: &str) -> Vec<u8> {
    let caps: u32 = CLIENT_LONG_PASSWORD
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_SECURE_CONNECTION
        | CLIENT_MULTI_STATEMENTS
        | CLIENT_MULTI_RESULTS
        | CLIENT_PLUGIN_AUTH;
    let mut resp = Vec::new();
    resp.extend_from_slice(&caps.to_le_bytes());
    resp.extend_from_slice(&(16 * 1024 * 1024u32).to_le_bytes());
    resp.push(45);
    resp.extend_from_slice(&[0u8; 23]);
    resp.extend_from_slice(user.as_bytes());
    resp.push(0);
    resp.push(auth_response.len() as u8);
    resp.extend_from_slice(auth_response);
    resp.extend_from_slice(db.as_bytes());
    resp.push(0);
    resp.extend_from_slice(plugin.as_bytes());
    resp.push(0);
    resp
}

#[tokio::test]
async fn mysql8_caching_sha2_ddl_dml_upsert_udfs_and_binary_protocol_suite() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.columnar.enabled = false;
    let legacy_stage2 = hex_encode(&Sha1::digest(Sha1::digest(b"legacy123")));
    cfg.users = vec![
        UserConfig {
            username: "root".into(),
            password_hash: hash_password("sha2pass!"),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        },
        UserConfig {
            username: "empty_u".into(),
            password_hash: hash_password(""),
            role: UserRole::ReadOnly,
            databases: vec!["default".into()],
        },
        UserConfig {
            username: "legacy_u".into(),
            password_hash: format!("mysql_sha1:{legacy_stage2}"),
            role: UserRole::ReadOnly,
            databases: vec!["default".into()],
        },
    ];
    let mgr = DatabaseManager::open(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut sid = 1u64;
        while let Ok((stream, _)) = listener.accept().await {
            let mgr_c = Arc::clone(&mgr);
            let cur = sid;
            sid += 1;
            tokio::spawn(async move {
                let _ = handle_mysql_connection(stream, mgr_c, cur).await;
            });
        }
    });

    // -------------------------------------------------------------------------
    // 1. MySQL 8.0 `caching_sha2_password` Authentication Matrix
    // -------------------------------------------------------------------------
    // 1a. Fast auth success (`[0x01, 0x03]` followed by `0x00` OK)
    let mut ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
    let hs = ps.read_packet().await.unwrap().unwrap();
    let (scramble, advertised_plugin) = parse_handshake_scramble_and_plugin(&hs);
    assert_eq!(advertised_plugin, "caching_sha2_password");
    let token = caching_sha2_token("sha2pass!", &scramble);
    ps.write_packet(&build_handshake_resp(
        "root",
        &token,
        "default",
        "caching_sha2_password",
    ))
    .await
    .unwrap();
    ps.flush().await.unwrap();
    let more_pkt = ps.read_packet().await.unwrap().unwrap();
    assert_eq!(more_pkt, vec![0x01, AUTH_MORE_FAST_AUTH_SUCCESS]);
    let ok_pkt = ps.read_packet().await.unwrap().unwrap();
    assert_eq!(ok_pkt[0], 0x00);
    let mut cli = TestMysqlClient { ps };

    // 1b. Wrong password rejected with MySQL ERR 1045 (and sends identical AuthSwitchRequest
    //     to legacy_u when server has mysql_sha1: users so usernames cannot be enumerated)
    {
        let mut bad_ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
        let hs = bad_ps.read_packet().await.unwrap().unwrap();
        let (sc, _) = parse_handshake_scramble_and_plugin(&hs);
        let bad_tok = caching_sha2_token("wrong", &sc);
        bad_ps
            .write_packet(&build_handshake_resp(
                "root",
                &bad_tok,
                "default",
                "caching_sha2_password",
            ))
            .await
            .unwrap();
        bad_ps.flush().await.unwrap();
        let first_pkt = bad_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(
            first_pkt[0], 0xFE,
            "wrong password must match legacy_u AuthSwitchRequest to avoid username enumeration"
        );
        bad_ps
            .write_packet(&mysql_native_token("wrong", &sc))
            .await
            .unwrap();
        bad_ps.flush().await.unwrap();
        let err_pkt = bad_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(err_pkt[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err_pkt[1], err_pkt[2]]), 1045);
    }

    // 1c. Empty password succeeds with direct OK (no AuthMoreData packet)
    {
        let mut empty_ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
        let _ = empty_ps.read_packet().await.unwrap().unwrap();
        empty_ps
            .write_packet(&build_handshake_resp(
                "empty_u",
                &[],
                "default",
                "caching_sha2_password",
            ))
            .await
            .unwrap();
        empty_ps.flush().await.unwrap();
        let ok = empty_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(ok[0], 0x00);
    }

    // 1d. Legacy `mysql_sha1:` user transparently triggers AuthSwitchRequest to mysql_native_password
    {
        let mut leg_ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
        let hs = leg_ps.read_packet().await.unwrap().unwrap();
        let (sc, _) = parse_handshake_scramble_and_plugin(&hs);
        let sha2_tok = caching_sha2_token("legacy123", &sc);
        leg_ps
            .write_packet(&build_handshake_resp(
                "legacy_u",
                &sha2_tok,
                "default",
                "caching_sha2_password",
            ))
            .await
            .unwrap();
        leg_ps.flush().await.unwrap();
        let sw = leg_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(sw[0], 0xFE, "expected AuthSwitchRequest");
        let native_tok = mysql_native_token("legacy123", &sc);
        leg_ps.write_packet(&native_tok).await.unwrap();
        leg_ps.flush().await.unwrap();
        let ok = leg_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(ok[0], 0x00);
    }

    // 1e. Explicit `0x02` RSA public-key request on plaintext transparently falls back to mysql_native_password
    {
        let mut rsa_ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
        let hs = rsa_ps.read_packet().await.unwrap().unwrap();
        let (sc, _) = parse_handshake_scramble_and_plugin(&hs);
        rsa_ps
            .write_packet(&build_handshake_resp(
                "root",
                &[0x02],
                "default",
                "caching_sha2_password",
            ))
            .await
            .unwrap();
        rsa_ps.flush().await.unwrap();
        let sw = rsa_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(sw[0], 0xFE);
        rsa_ps
            .write_packet(&mysql_native_token("sha2pass!", &sc))
            .await
            .unwrap();
        rsa_ps.flush().await.unwrap();
        assert_eq!(rsa_ps.read_packet().await.unwrap().unwrap()[0], 0x00);
    }

    // 1f. Unknown username with caching_sha2_password produces identical AuthSwitchRequest
    //     as legacy_u (preventing username enumeration) then fails with 1045
    {
        let mut unk_ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
        let hs = unk_ps.read_packet().await.unwrap().unwrap();
        let (sc, _) = parse_handshake_scramble_and_plugin(&hs);
        let tok = caching_sha2_token("anything", &sc);
        unk_ps
            .write_packet(&build_handshake_resp(
                "ghost_user",
                &tok,
                "default",
                "caching_sha2_password",
            ))
            .await
            .unwrap();
        unk_ps.flush().await.unwrap();
        let first_pkt = unk_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(
            first_pkt[0], 0xFE,
            "unknown username must match legacy_u AuthSwitchRequest to avoid username enumeration"
        );
        unk_ps
            .write_packet(&mysql_native_token("anything", &sc))
            .await
            .unwrap();
        unk_ps.flush().await.unwrap();
        let err_pkt = unk_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(err_pkt[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err_pkt[1], err_pkt[2]]), 1045);
    }

    // 1g. Unknown client auth plugin triggers AuthSwitchRequest to mysql_native_password
    {
        let mut sw_ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
        let hs = sw_ps.read_packet().await.unwrap().unwrap();
        let (sc, _) = parse_handshake_scramble_and_plugin(&hs);
        sw_ps
            .write_packet(&build_handshake_resp(
                "root",
                b"dummy",
                "default",
                "sha256_password",
            ))
            .await
            .unwrap();
        sw_ps.flush().await.unwrap();
        let sw = sw_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(sw[0], 0xFE);
        sw_ps
            .write_packet(&mysql_native_token("sha2pass!", &sc))
            .await
            .unwrap();
        sw_ps.flush().await.unwrap();
        assert_eq!(sw_ps.read_packet().await.unwrap().unwrap()[0], 0x00);
    }

    // 1h. `mysql 8.0 --default-auth=mysql_native_password` sends empty auth_response first
    //     waiting for AuthSwitchRequest("mysql_native_password") before replying with SHA-1 token
    {
        let mut def_ps = PacketStream::new(TcpStream::connect(addr).await.unwrap());
        let hs = def_ps.read_packet().await.unwrap().unwrap();
        let (sc, _) = parse_handshake_scramble_and_plugin(&hs);
        def_ps
            .write_packet(&build_handshake_resp(
                "root",
                &[],
                "default",
                "mysql_native_password",
            ))
            .await
            .unwrap();
        def_ps.flush().await.unwrap();
        let sw = def_ps.read_packet().await.unwrap().unwrap();
        assert_eq!(sw[0], 0xFE, "expected AuthSwitchRequest for empty mysql_native_password init");
        def_ps
            .write_packet(&mysql_native_token("sha2pass!", &sc))
            .await
            .unwrap();
        def_ps.flush().await.unwrap();
        assert_eq!(def_ps.read_packet().await.unwrap().unwrap()[0], 0x00);
    }

    // -------------------------------------------------------------------------
    // 2. MySQL 8.0 DDL Normalization (GORM/Hibernate/Navicat/mysqldump)
    // -------------------------------------------------------------------------
    cli.query_ok(
        "CREATE TABLE `members` (
            `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'user id',
            `email` VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL,
            `name` VARCHAR(64) NOT NULL COMMENT 'display name',
            `tier` ENUM('free', 'pro', 'enterprise') NOT NULL DEFAULT 'free',
            `score` INT UNSIGNED NOT NULL DEFAULT 0,
            `created_at` DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
            PRIMARY KEY (`id`),
            UNIQUE KEY `uk_members_email` (`email`(64)),
            KEY `idx_members_tier` (`tier`) USING BTREE
        ) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='members table'",
    )
    .await;

    // Verify extracted inline indexes are real B-tree indexes visible in SHOW INDEX & STATISTICS
    let (_, idx_rows) = cli.query_rows("SHOW INDEX FROM `members`").await;
    let idx_names: Vec<&str> = idx_rows
        .iter()
        .filter_map(|r| r.get(2).and_then(|v| v.as_deref()))
        .collect();
    assert!(idx_names.contains(&"uk_members_email"), "missing uk_members_email: {idx_names:?}");
    assert!(idx_names.contains(&"idx_members_tier"), "missing idx_members_tier: {idx_names:?}");

    // ALTER TABLE variants + DROP INDEX ON tbl + CREATE OR REPLACE VIEW
    cli.query_ok("ALTER TABLE `members` ADD COLUMN `note` VARCHAR(255) COMMENT 'memo' AFTER `name`")
        .await;
    cli.query_ok("ALTER TABLE `members` ADD INDEX `idx_members_score` (`score`) USING BTREE")
        .await;
    cli.query_ok("ALTER TABLE `members` ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='updated'")
        .await;
    cli.query_expect_err("ALTER TABLE `does_not_exist` ENGINE=InnoDB")
        .await;
    cli.query_ok("DROP INDEX `idx_members_score` ON `members`").await;
    cli.query_ok("CREATE OR REPLACE ALGORITHM=UNDEFINED DEFINER=`root`@`%` VIEW `v_pro` AS SELECT id, email, name FROM `members` WHERE tier = 'pro'")
        .await;
    cli.query_ok("CREATE OR REPLACE VIEW `v_pro` AS SELECT id, email, name, score FROM `members` WHERE tier = 'pro'")
        .await;

    // Verify wire ColumnDefinition41 advertises DATETIME(6) & ENUM as VAR_STRING, not DOUBLE
    cli.send_cmd(
        COM_QUERY,
        b"SELECT id, tier, created_at FROM `members` LIMIT 1",
    )
    .await;
    let first = cli.ps.read_packet().await.unwrap().unwrap();
    let (cc, _) = read_lenenc_int(&first);
    assert_eq!(cc, 3);
    let mut col_types = Vec::new();
    for _ in 0..cc {
        let pkt = cli.ps.read_packet().await.unwrap().unwrap();
        col_types.push(parse_col_def_name_and_type(&pkt));
    }
    let _eof1 = cli.ps.read_packet().await.unwrap().unwrap();
    loop {
        let pkt = cli.ps.read_packet().await.unwrap().unwrap();
        if pkt[0] == 0xFE && pkt.len() < 9 {
            break;
        }
    }
    assert_eq!(col_types[0], ("id".to_string(), 0x08)); // MYSQL_TYPE_LONGLONG
    assert_eq!(col_types[1], ("tier".to_string(), 0xfd)); // MYSQL_TYPE_VAR_STRING
    assert_eq!(col_types[2], ("created_at".to_string(), 0xfd)); // MYSQL_TYPE_VAR_STRING (not DOUBLE 0x05!)

    // -------------------------------------------------------------------------
    // 3. MySQL DML: INSERT IGNORE, Backslash Escapes, ON DUPLICATE KEY UPDATE
    //    (PK, UNIQUE omitting PK, MySQL 8.0 AS alias, and COM_STMT_PREPARE!),
    //    FROM DUAL, FOR UPDATE, EXPLAIN FORMAT=JSON, DATE_ADD/SUB, RLIKE, <=>
    // -------------------------------------------------------------------------
    cli.query_ok(
        "INSERT INTO `members` (`email`, `name`, `tier`, `score`, `note`) VALUES ('o@b.com', 'O\\'Brien', 'free', 10, 'line1\\nline2')",
    )
    .await;
    // INSERT IGNORE on duplicate unique email silently skips without error
    cli.query_ok(
        "INSERT IGNORE INTO `members` (`email`, `name`, `tier`, `score`) VALUES ('o@b.com', 'Dup', 'free', 99)",
    )
    .await;
    let (_, ob) = cli
        .query_rows("SELECT `id`, `name`, `note` FROM `members` WHERE `email` = 'o@b.com'")
        .await;
    assert_eq!(ob[0][0].as_deref(), Some("1"));
    assert_eq!(ob[0][1].as_deref(), Some("O'Brien"));
    assert_eq!(ob[0][2].as_deref(), Some("line1\nline2"));

    // ON DUPLICATE KEY UPDATE via UNIQUE(email) omitting auto-increment PK + VALUES(col)
    cli.query_ok(
        "INSERT INTO `members` (`email`, `name`, `tier`, `score`) VALUES ('o@b.com', 'O\\'Brien Updated', 'pro', 25) \
         ON DUPLICATE KEY UPDATE `name` = VALUES(`name`), `tier` = VALUES(`tier`), `score` = `score` + VALUES(`score`)",
    )
    .await;
    let (_, up1) = cli
        .query_rows("SELECT `name`, `tier`, `score` FROM `members` WHERE `email` = 'o@b.com' FOR UPDATE SKIP LOCKED")
        .await;
    assert_eq!(up1[0][0].as_deref(), Some("O'Brien Updated"));
    assert_eq!(up1[0][1].as_deref(), Some("pro"));
    assert_eq!(up1[0][2].as_deref(), Some("35"));

    // MySQL 8.0 `AS new_m` row alias ON DUPLICATE KEY UPDATE via PK
    cli.query_ok(
        "INSERT INTO `members` (`id`, `email`, `name`, `tier`, `score`) VALUES (1, 'o@b.com', 'AliasName', 'pro', 50) AS new_m \
         ON DUPLICATE KEY UPDATE `name` = new_m.`name`, `score` = new_m.`score`",
    )
    .await;
    let (_, up2) = cli
        .query_rows("SELECT `name`, `score` FROM `v_pro` WHERE `id` = 1 LOCK IN SHARE MODE")
        .await;
    assert_eq!(up2[0][0].as_deref(), Some("AliasName"));
    assert_eq!(up2[0][1].as_deref(), Some("50"));

    // UPDATE IGNORE & DELETE IGNORE
    cli.query_ok("UPDATE LOW_PRIORITY IGNORE `members` SET `score` = 60 WHERE `id` = 1")
        .await;
    cli.query_ok("DELETE QUICK IGNORE FROM `members` WHERE `id` = 999")
        .await;

    // FROM DUAL, EXPLAIN FORMAT=JSON, RLIKE, <=>, DATE_ADD/SUB, TIMESTAMPDIFF
    let (_, dual_r) = cli
        .query_rows("SELECT 42 AS n, DATABASE() AS db FROM DUAL")
        .await;
    assert_eq!(dual_r[0][0].as_deref(), Some("42"));
    let (_, dual_probe) = cli.query_rows("SELECT DATABASE() FROM DUAL").await;
    assert_eq!(dual_probe[0][0].as_deref(), Some("default"));
    let (_, mixed_sess) = cli
        .query_rows("SELECT VERSION(), DATABASE(), CURRENT_USER(), MD5('abc') FROM DUAL")
        .await;
    assert!(mixed_sess[0][0].as_deref().unwrap().starts_with("8.0.36-rustsql-"));
    assert_eq!(mixed_sess[0][1].as_deref(), Some("default"));
    assert_eq!(mixed_sess[0][2].as_deref(), Some("root@%"));
    assert_eq!(mixed_sess[0][3].as_deref(), Some("900150983cd24fb0d6963f7d28e17f72"));
    let (_, exp_r) = cli
        .query_rows("EXPLAIN FORMAT=JSON SELECT * FROM `members` WHERE `tier` = 'pro'")
        .await;
    assert!(!exp_r.is_empty());

    // -------------------------------------------------------------------------
    // 4. Engine MySQL Scalar UDFs on Real Business Table Queries
    // -------------------------------------------------------------------------
    let (_, udf_r) = cli
        .query_rows(
            "SELECT \
                IF(score >= 50, 'high', 'low'), \
                GREATEST(score, 100, 20), \
                LEAST(score, 100, 20), \
                FIELD(tier, 'free', 'pro', 'enterprise'), \
                ELT(2, 'alpha', 'beta', 'gamma'), \
                LPAD(id, 4, '0'), \
                RPAD(tier, 5, '_'), \
                CHAR_LENGTH('你好SQL'), \
                SUBSTRING_INDEX(email, '@', 1), \
                name RLIKE '^alias', \
                REGEXP_REPLACE(email, '@.*', '@rustsql.dev'), \
                MD5('abc'), \
                SHA1('abc'), \
                SHA2('abc', 256), \
                INET_ATON('10.0.5.9'), \
                INET_NTOA(167773449), \
                TRUNCATE(12.987, 1), \
                DATE_FORMAT('2026-04-15 14:05:09', '%Y/%m/%d %H:%i'), \
                DATEDIFF('2026-04-20', '2026-04-15'), \
                TIMESTAMPDIFF(DAY, '2026-04-15', '2026-04-20'), \
                DATE_ADD('2026-04-15 00:00:00', INTERVAL 2 DAY), \
                DATE_SUB('2026-04-15 00:00:00', INTERVAL 1 WEEK), \
                (NULL <=> NULL) \
             FROM `members` WHERE `id` = 1",
        )
        .await;
    let r = &udf_r[0];
    assert_eq!(r[0].as_deref(), Some("high"));
    assert_eq!(r[1].as_deref(), Some("100"));
    assert_eq!(r[2].as_deref(), Some("20"));
    assert_eq!(r[3].as_deref(), Some("2"));
    assert_eq!(r[4].as_deref(), Some("beta"));
    assert_eq!(r[5].as_deref(), Some("0001"));
    assert_eq!(r[6].as_deref(), Some("pro__"));
    assert_eq!(r[7].as_deref(), Some("5"));
    assert_eq!(r[8].as_deref(), Some("o"));
    assert_eq!(r[9].as_deref(), Some("1"));
    assert_eq!(r[10].as_deref(), Some("o@rustsql.dev"));
    assert_eq!(r[11].as_deref(), Some("900150983cd24fb0d6963f7d28e17f72"));
    assert_eq!(r[12].as_deref(), Some("a9993e364706816aba3e25717850c26c9cd0d89d"));
    assert_eq!(
        r[13].as_deref(),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(r[14].as_deref(), Some("167773449"));
    assert_eq!(r[15].as_deref(), Some("10.0.5.9"));
    assert_eq!(r[16].as_deref(), Some("12.9"));
    assert_eq!(r[17].as_deref(), Some("2026/04/15 14:05"));
    assert_eq!(r[18].as_deref(), Some("5"));
    assert_eq!(r[19].as_deref(), Some("5"));
    assert_eq!(r[20].as_deref(), Some("2026-04-17 00:00:00"));
    assert_eq!(r[21].as_deref(), Some("2026-04-08 00:00:00"));
    assert_eq!(r[22].as_deref(), Some("1"));

    // -------------------------------------------------------------------------
    // 5. Binary Prepared Statements with Upsert + Full Binary Param Type Matrix
    // -------------------------------------------------------------------------
    cli.query_ok(
        "CREATE TABLE `bin_types` (
            id INT PRIMARY KEY,
            t_tiny INT, t_short INT, t_long INT, t_big INT,
            t_flt REAL, t_dbl REAL, t_blob BLOB, t_null TEXT,
            t_date TEXT, t_dt TEXT, t_time TEXT
        )",
    )
    .await;
    let prep_upsert = "INSERT INTO `bin_types` \
        (id, t_tiny, t_short, t_long, t_big, t_flt, t_dbl, t_blob, t_null, t_date, t_dt, t_time) \
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
        ON DUPLICATE KEY UPDATE t_long = VALUES(t_long)";
    cli.send_cmd(COM_STMT_PREPARE, prep_upsert.as_bytes()).await;
    let prep_ok = cli.ps.read_packet().await.unwrap().unwrap();
    assert_eq!(prep_ok[0], 0x00, "prepare upsert failed: {}", String::from_utf8_lossy(&prep_ok));
    let stmt_id = u32::from_le_bytes([prep_ok[1], prep_ok[2], prep_ok[3], prep_ok[4]]);
    let num_params = u16::from_le_bytes([prep_ok[7], prep_ok[8]]);
    assert_eq!(num_params, 12);
    for _ in 0..num_params {
        let _ = cli.ps.read_packet().await.unwrap().unwrap();
    }
    let _eof_p = cli.ps.read_packet().await.unwrap().unwrap();

    // Build COM_STMT_EXECUTE with all 12 distinct MySQL binary parameter types (param 8 is NULL)
    let mut exec = Vec::new();
    exec.extend_from_slice(&stmt_id.to_le_bytes());
    exec.push(0); // flags
    exec.extend_from_slice(&1u32.to_le_bytes()); // iter_count
    // Null bitmap for 12 params = 2 bytes; param index 8 (t_null) is bit 0 of byte 1
    exec.extend_from_slice(&[0x00, 0x01]);
    exec.push(0x01); // new_params_bound = 1
    let types: [(u8, u8); 12] = [
        (MYSQL_TYPE_LONG, 0),
        (MYSQL_TYPE_TINY, 0),
        (MYSQL_TYPE_SHORT, 0),
        (MYSQL_TYPE_LONG, 0),
        (MYSQL_TYPE_LONGLONG, 0),
        (MYSQL_TYPE_FLOAT, 0),
        (MYSQL_TYPE_DOUBLE, 0),
        (MYSQL_TYPE_BLOB, 0),
        (MYSQL_TYPE_NULL, 0),
        (MYSQL_TYPE_DATE, 0),
        (MYSQL_TYPE_DATETIME, 0),
        (MYSQL_TYPE_TIME, 0),
    ];
    for (t, u) in types {
        exec.push(t);
        exec.push(u);
    }
    exec.extend_from_slice(&7i32.to_le_bytes()); // id = 7
    exec.push((-5i8) as u8); // t_tiny = -5
    exec.extend_from_slice(&(-1234i16).to_le_bytes()); // t_short = -1234
    exec.extend_from_slice(&100_000i32.to_le_bytes()); // t_long = 100000
    exec.extend_from_slice(&9_000_000_000i64.to_le_bytes()); // t_big
    exec.extend_from_slice(&1.5f32.to_le_bytes()); // t_flt
    exec.extend_from_slice(&2.25f64.to_le_bytes()); // t_dbl
    exec.push(3); // blob len
    exec.extend_from_slice(&[0xde, 0xad, 0xbe]);
    // param 8 is NULL (omitted from payload)
    exec.extend_from_slice(&[4, 0xea, 0x07, 4, 15]); // DATE 2026-04-15 (2026 = 0x07ea)
    exec.extend_from_slice(&[7, 0xea, 0x07, 4, 15, 14, 5, 9]); // DATETIME 2026-04-15 14:05:09
    exec.extend_from_slice(&[8, 0, 0, 0, 0, 0, 8, 30, 45]); // TIME 08:30:45

    cli.send_cmd(COM_STMT_EXECUTE, &exec).await;
    let exec_res = cli.ps.read_packet().await.unwrap().unwrap();
    assert_eq!(exec_res[0], 0x00, "binary execute failed: {}", String::from_utf8_lossy(&exec_res));
    cli.send_cmd(COM_STMT_CLOSE, &stmt_id.to_le_bytes()).await;

    let (_, bt) = cli
        .query_rows("SELECT id, t_tiny, t_short, t_long, t_big, t_flt, t_dbl, HEX(t_blob), t_null, t_date, t_dt, t_time FROM `bin_types` WHERE id = 7")
        .await;
    assert_eq!(bt[0][0].as_deref(), Some("7"));
    assert_eq!(bt[0][1].as_deref(), Some("-5"));
    assert_eq!(bt[0][2].as_deref(), Some("-1234"));
    assert_eq!(bt[0][3].as_deref(), Some("100000"));
    assert_eq!(bt[0][4].as_deref(), Some("9000000000"));
    assert_eq!(bt[0][5].as_deref(), Some("1.5"));
    assert_eq!(bt[0][6].as_deref(), Some("2.25"));
    assert_eq!(bt[0][7].as_deref(), Some("DEADBE"));
    assert_eq!(bt[0][8], None);
    assert_eq!(bt[0][9].as_deref(), Some("2026-04-15"));
    assert_eq!(bt[0][10].as_deref(), Some("2026-04-15 14:05:09"));
    assert_eq!(bt[0][11].as_deref(), Some("08:30:45"));

    // Verify COM_STMT_PREPARE works on SELECT ... FOR UPDATE with string param
    let sel_for_upd = cli
        .prepare_and_exec_str_param(
            "SELECT `name` FROM `members` WHERE `email` = ? FOR UPDATE",
            "o@b.com",
        )
        .await;
    assert_eq!(sel_for_upd, vec![vec![Some("AliasName".to_string())]]);

    // Verify standard MySQL error codes (1062, 1146, 1054, 1064, 1048) & `RustSQL error` branding
    match cli
        .query_all("INSERT INTO `members` (`email`, `name`) VALUES ('o@b.com', 'Dup')")
        .await
        .pop()
        .unwrap()
    {
        QueryResp::Err { code, msg } => {
            assert_eq!(code, 1062, "expected ER_DUP_ENTRY 1062, got {code}: {msg}");
            assert!(msg.starts_with("RustSQL error"), "expected RustSQL branding: {msg}");
            assert!(!msg.contains("SQLite error"));
        }
        other => panic!("expected duplicate key error, got {other:?}"),
    }
    match cli.query_all("SELECT * FROM `totally_missing_tbl`").await.pop().unwrap() {
        QueryResp::Err { code, msg } => {
            assert_eq!(code, 1146, "expected ER_NO_SUCH_TABLE 1146, got {code}: {msg}");
            assert!(msg.starts_with("RustSQL error"));
        }
        other => panic!("expected missing table error, got {other:?}"),
    }
    match cli.query_all("SELECT `no_such_col` FROM `members`").await.pop().unwrap() {
        QueryResp::Err { code, .. } => assert_eq!(code, 1054),
        other => panic!("expected bad column error, got {other:?}"),
    }
    match cli.query_all("SELECT FROM WHERE").await.pop().unwrap() {
        QueryResp::Err { code, .. } => assert_eq!(code, 1064),
        other => panic!("expected syntax error, got {other:?}"),
    }
    match cli
        .query_all("INSERT INTO `members` (`email`, `name`) VALUES (NULL, 'NoMail')")
        .await
        .pop()
        .unwrap()
    {
        QueryResp::Err { code, .. } => assert_eq!(code, 1048),
        other => panic!("expected NOT NULL error, got {other:?}"),
    }

    // Session error & boundary paths: unsupported command, COM_INIT_DB errors,
    // COM_STMT_PREPARE rejecting multi-DDL/NoOpAlterTable, unknown stmt_id reset/execute,
    // read-only user denied on ALTER TABLE ENGINE=InnoDB.
    cli.send_cmd(0xFE, &[]).await;
    let unsup_err = cli.ps.read_packet().await.unwrap().unwrap();
    assert_eq!(unsup_err[0], 0xFF);
    assert_eq!(u16::from_le_bytes([unsup_err[1], unsup_err[2]]), 1047);

    cli.send_cmd(COM_INIT_DB, b"../evil").await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0xFF);
    cli.send_cmd(COM_INIT_DB, b"missing_db").await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0xFF);
    cli.send_cmd(COM_INIT_DB, b"information_schema").await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0x00);
    cli.send_cmd(COM_INIT_DB, b"default").await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0x00);

    // Active tx blocks COM_INIT_DB switch
    cli.query_ok("BEGIN").await;
    cli.send_cmd(COM_INIT_DB, b"information_schema").await;
    let tx_sw_err = cli.ps.read_packet().await.unwrap().unwrap();
    assert_eq!(tx_sw_err[0], 0xFF);
    assert_eq!(u16::from_le_bytes([tx_sw_err[1], tx_sw_err[2]]), 1192);
    cli.query_ok("ROLLBACK").await;

    // COM_STMT_PREPARE rejects multi-DDL and NoOpAlterTable cleanly
    cli.send_cmd(
        COM_STMT_PREPARE,
        b"CREATE TABLE m2 (id INT PRIMARY KEY, x INT, KEY idx_x (x))",
    )
    .await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0xFF);
    cli.send_cmd(COM_STMT_PREPARE, b"ALTER TABLE `members` ENGINE=InnoDB")
        .await;
    assert_eq!(cli.ps.read_packet().await.unwrap().unwrap()[0], 0xFF);

    // Unknown stmt_id for COM_STMT_RESET (1243) and COM_STMT_EXECUTE (1210)
    cli.send_cmd(COM_STMT_RESET, &9999u32.to_le_bytes()).await;
    let rst_err = cli.ps.read_packet().await.unwrap().unwrap();
    assert_eq!(rst_err[0], 0xFF);
    assert_eq!(u16::from_le_bytes([rst_err[1], rst_err[2]]), 1243);
    let mut bad_exec = Vec::new();
    bad_exec.extend_from_slice(&9999u32.to_le_bytes());
    bad_exec.push(0);
    bad_exec.extend_from_slice(&1u32.to_le_bytes());
    cli.send_cmd(COM_STMT_EXECUTE, &bad_exec).await;
    let exe_err = cli.ps.read_packet().await.unwrap().unwrap();
    assert_eq!(exe_err[0], 0xFF);
    assert_eq!(u16::from_le_bytes([exe_err[1], exe_err[2]]), 1210);

    // Read-only user rejected on metadata-only ALTER TABLE ENGINE=InnoDB and denied COM_INIT_DB
    let mut ro = TestMysqlClient::connect(addr, "empty_u", "", "default").await;
    ro.query_expect_err("ALTER TABLE `members` ENGINE=InnoDB").await;
    ro.send_cmd(COM_INIT_DB, b"other_db").await;
    let ro_db_err = ro.ps.read_packet().await.unwrap().unwrap();
    assert_eq!(ro_db_err[0], 0xFF);
    assert_eq!(u16::from_le_bytes([ro_db_err[1], ro_db_err[2]]), 1044);
    ro.send_cmd(COM_QUIT, &[]).await;

    cli.send_cmd(COM_QUIT, &[]).await;
    let _ = MYSQL_TYPE_VAR_STRING; // keep import clean
}
