//! End-to-end MySQL Wire Protocol v10 compatibility verification suite.
//!
//! Exercises real TCP connections and authenticates with `mysql_native_password`, covering
//! Navicat 15/16/17, DBeaver & DataGrip (JDBC 8.x), TablePlus, HeidiSQL, `mysql` CLI,
//! `mysqldump`, binary prepared statements, multi-statement framing, all 52 virtual
//! `information_schema` tables, `performance_schema`, and RBAC security boundaries.

use rustsql_common::{Config, UserConfig, UserRole};
use rustsql_engine::DatabaseManager;
use rustsql_mysql::handle_mysql_connection;
use rustsql_mysql::packet::{
    CLIENT_CONNECT_WITH_DB, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_MULTI_RESULTS,
    CLIENT_MULTI_STATEMENTS, CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    COM_FIELD_LIST, COM_INIT_DB, COM_PING, COM_QUERY, COM_QUIT, COM_REFRESH, COM_RESET_CONNECTION,
    COM_SET_OPTION, COM_STATISTICS, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE,
    COM_STMT_RESET, PacketStream, SERVER_MORE_RESULTS_EXISTS,
};
use sha1::{Digest, Sha1};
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

fn parse_col_def_name(pkt: &[u8]) -> String {
    let mut pos = 0usize;
    let mut name = String::new();
    // catalog, schema, table, org_table, name (5th lenenc string, index 4)
    for field_idx in 0..5 {
        let (len, adv) = read_lenenc_int(&pkt[pos..]);
        pos += adv;
        let end = pos + len as usize;
        if field_idx == 4 {
            name = String::from_utf8_lossy(&pkt[pos..end]).into_owned();
        }
        pos = end;
    }
    name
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
