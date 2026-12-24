use openraft::async_runtime::WatchReceiver;
use rustsql_client::Client;
use rustsql_common::auth::hash_password;
use rustsql_common::{
    ClusterConfig, ClusterPeerConfig, ClusterRole, Config, EngineHint, EngineKind, QueryParams,
    QueryResult, ReadConsistency, RustSqlError, SqlValue, UserConfig, UserRole,
};
use rustsql_server::{RunningServer, start_server};
use sha1::{Digest, Sha1};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Minimal real MySQL v10 TCP wire client (`mysql_native_password` + `COM_QUERY`
/// + `COM_RESET_CONNECTION`) to verify end-to-end governance over `:3307` without external binaries.
struct MysqlWireClient {
    stream: TcpStream,
}

impl MysqlWireClient {
    async fn connect(addr: SocketAddr, user: &str, password: &str, db: &str) -> Result<Self, String> {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let (_, hs) = Self::read_packet(&mut stream).await?;
        if hs.first() != Some(&10) {
            return Err(format!("unexpected handshake protocol byte {:?}", hs.first()));
        }
        // Parse HandshakeV10: 1(proto) + ver\0 + 4(conn_id) + 8(scramble1) + 1(0) + 2(cap_lo)
        // + 1(charset) + 2(status) + 2(cap_hi) + 1(auth_len) + 10(reserved) + 12(scramble2) + 1(0)
        let ver_end = hs[1..].iter().position(|&b| b == 0).ok_or("no ver nul")? + 1;
        let off = ver_end + 1 + 4;
        let mut scramble = [0u8; 20];
        scramble[..8].copy_from_slice(&hs[off..off + 8]);
        let off2 = off + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        scramble[8..20].copy_from_slice(&hs[off2..off2 + 12]);

        // mysql_native_password scramble: XOR(SHA1(pw), SHA1(scramble || SHA1(SHA1(pw))))
        let stage1: [u8; 20] = Sha1::digest(password.as_bytes()).into();
        let stage2: [u8; 20] = Sha1::digest(stage1).into();
        let mut hasher = Sha1::new();
        hasher.update(scramble);
        hasher.update(stage2);
        let mask: [u8; 20] = hasher.finalize().into();
        let mut auth_resp = [0u8; 20];
        for i in 0..20 {
            auth_resp[i] = stage1[i] ^ mask[i];
        }

        // Capabilities: CLIENT_PROTOCOL_41 (0x200) | CLIENT_SECURE_CONNECTION (0x8000)
        // | CLIENT_CONNECT_WITH_DB (0x08) | CLIENT_PLUGIN_AUTH (0x0008_0000)
        // | CLIENT_DEPRECATE_EOF (0x0100_0000)
        let caps: u32 = 0x0000_0200 | 0x0000_8000 | 0x0000_0008 | 0x0008_0000 | 0x0100_0000;
        let mut body = Vec::new();
        body.extend_from_slice(&caps.to_le_bytes());
        body.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        body.push(45); // utf8mb4
        body.extend_from_slice(&[0u8; 23]);
        body.extend_from_slice(user.as_bytes());
        body.push(0);
        body.push(auth_resp.len() as u8);
        body.extend_from_slice(&auth_resp);
        body.extend_from_slice(db.as_bytes());
        body.push(0);
        body.extend_from_slice(b"mysql_native_password\0");

        Self::write_packet(&mut stream, 1, &body).await?;
        loop {
            let (_, pkt) = Self::read_packet(&mut stream).await?;
            match pkt.first() {
                Some(&0x00) => return Ok(Self { stream }),
                Some(&0x01) if pkt.get(1) == Some(&0x03) => {
                    // Fast auth success; next packet is OK.
                    continue;
                }
                Some(&0xFF) => {
                    let msg = String::from_utf8_lossy(&pkt[9.min(pkt.len())..]).to_string();
                    return Err(msg);
                }
                other => return Err(format!("unexpected auth packet {other:?}")),
            }
        }
    }

    async fn read_packet(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
        let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let seq = hdr[3];
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        Ok((seq, buf))
    }

    async fn write_packet(stream: &mut TcpStream, seq: u8, body: &[u8]) -> Result<(), String> {
        let len = body.len();
        let hdr = [
            (len & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            ((len >> 16) & 0xFF) as u8,
            seq,
        ];
        stream.write_all(&hdr).await.map_err(|e| e.to_string())?;
        stream.write_all(body).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    fn read_lenenc_int(buf: &[u8], pos: &mut usize) -> usize {
        let b = buf[*pos];
        *pos += 1;
        match b {
            0..=250 => b as usize,
            0xFC => {
                let v = u16::from_le_bytes([buf[*pos], buf[*pos + 1]]) as usize;
                *pos += 2;
                v
            }
            0xFD => {
                let v = (buf[*pos] as usize)
                    | ((buf[*pos + 1] as usize) << 8)
                    | ((buf[*pos + 2] as usize) << 16);
                *pos += 3;
                v
            }
            _ => 0,
        }
    }

    fn read_lenenc_str(buf: &[u8], pos: &mut usize) -> Option<String> {
        if buf[*pos] == 0xFB {
            *pos += 1;
            return None;
        }
        let len = Self::read_lenenc_int(buf, pos);
        let s = String::from_utf8_lossy(&buf[*pos..*pos + len]).to_string();
        *pos += len;
        Some(s)
    }

    async fn query(&mut self, sql: &str) -> Result<(Vec<String>, Vec<Vec<Option<String>>>), String> {
        let mut body = Vec::with_capacity(1 + sql.len());
        body.push(0x03); // COM_QUERY
        body.extend_from_slice(sql.as_bytes());
        Self::write_packet(&mut self.stream, 0, &body).await?;

        let (_, first) = Self::read_packet(&mut self.stream).await?;
        match first.first() {
            Some(&0x00) => return Ok((vec![], vec![])),
            Some(&0xFF) => {
                let msg = String::from_utf8_lossy(&first[9.min(first.len())..]).to_string();
                return Err(msg);
            }
            _ => {}
        }
        let mut pos = 0usize;
        let col_count = Self::read_lenenc_int(&first, &mut pos);
        let mut cols = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let (_, col_pkt) = Self::read_packet(&mut self.stream).await?;
            let mut p = 0usize;
            for _ in 0..4 {
                let _ = Self::read_lenenc_str(&col_pkt, &mut p);
            }
            let name = Self::read_lenenc_str(&col_pkt, &mut p).unwrap_or_default();
            cols.push(name);
        }
        let mut rows = Vec::new();
        loop {
            let (_, pkt) = Self::read_packet(&mut self.stream).await?;
            if pkt.first() == Some(&0xFE) && pkt.len() < 9 {
                break;
            }
            if pkt.first() == Some(&0xFF) {
                let msg = String::from_utf8_lossy(&pkt[9.min(pkt.len())..]).to_string();
                return Err(msg);
            }
            let mut p = 0usize;
            let mut row = Vec::with_capacity(col_count);
            for _ in 0..col_count {
                row.push(Self::read_lenenc_str(&pkt, &mut p));
            }
            rows.push(row);
        }
        Ok((cols, rows))
    }

    async fn reset_connection(&mut self) -> Result<(), String> {
        Self::write_packet(&mut self.stream, 0, &[0x1F]).await?; // COM_RESET_CONNECTION
        let (_, pkt) = Self::read_packet(&mut self.stream).await?;
        if pkt.first() == Some(&0x00) {
            Ok(())
        } else {
            Err(format!("COM_RESET_CONNECTION failed: {pkt:?}"))
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_native_and_mysql_governance_rls_cls_views_and_impersonation() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    cfg.olap.min_rows_for_olap = 1;
    cfg.cdc.enabled = true;
    cfg.users = vec![UserConfig {
        username: "admin".to_string(),
        password_hash: hash_password("adm_pass"),
        role: UserRole::Admin,
        databases: vec!["*".to_string()],
    }];

    let server = start_server(cfg).await.unwrap();
    let native_addr = server.native_addr.unwrap();
    let mysql_addr = server.mysql_addr.unwrap();

    // 1. Admin initializes schema, data, shared view, and dynamic governance via Native Client.
    let mut admin = Client::connect(&format!("rustsql://admin:adm_pass@{native_addr}/default"))
        .await
        .unwrap();
    for sql in [
        "CREATE DATABASE secret_hr",
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, phone TEXT, cost_amt REAL UNIQUE, order_amt REAL)",
        "CREATE TABLE dim_dept (dept_id TEXT PRIMARY KEY, dept_name TEXT)",
        "CREATE TABLE internal_audit (id INTEGER PRIMARY KEY, note TEXT)",
        "CREATE TABLE fk_child (id INTEGER PRIMARY KEY, cost_ref REAL REFERENCES dwd_orders(cost_amt), audit_ref INTEGER REFERENCES internal_audit(id), order_ref INTEGER REFERENCES dwd_orders(id))",
        "CREATE TRIGGER trg_secret AFTER INSERT ON internal_audit BEGIN SELECT 1; END",
        "INSERT INTO dim_dept VALUES ('D01', 'East'), ('D02', 'West')",
        "INSERT INTO dwd_orders VALUES \
            (1, 'D01', '13811112222', 40.0, 100.0),\
            (2, 'D01', '13833334444', 60.0, 250.0),\
            (3, 'D02', '13955556666', 90.0, 500.0)",
        "INSERT INTO internal_audit VALUES (1, 'top-secret')",
        "CREATE VIEW v_sales AS SELECT o.id, o.dept_id, d.dept_name, o.phone, o.order_amt FROM dwd_orders o JOIN dim_dept d ON o.dept_id = d.dept_id",
        "OPTIMIZE TABLE dwd_orders",
        "OPTIMIZE TABLE dim_dept",
        // Dynamic accounts (NO server restart!)
        "CREATE USER emp_d1 IDENTIFIED BY 'emp1_pw'",
        "CREATE USER emp_d2 IDENTIFIED BY 'emp2_pw'",
        "CREATE USER api_gw IDENTIFIED BY 'gw_pw' ROLE readonly DATABASES ('default') ALLOW IMPERSONATE",
        "SET USER ATTRIBUTE emp_d1 dept_id = 'D01'",
        "SET USER ATTRIBUTE emp_d2 dept_id = 'D02'",
        "CREATE ROLE bi_user",
        "GRANT ROLE bi_user TO emp_d1",
        "GRANT ROLE bi_user TO emp_d2",
        "GRANT SELECT ON default.dwd_orders TO ROLE bi_user",
        "GRANT SELECT ON default.v_sales TO ROLE bi_user",
        "GRANT SELECT ON default.fk_child TO ROLE bi_user",
        "CREATE ROW POLICY rls_dept ON default.dwd_orders FOR ROLE bi_user USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY cls_cost ON default.dwd_orders.cost_amt FOR ALL DENY",
        "CREATE COLUMN POLICY cls_phone ON default.dwd_orders.phone FOR ALL MASK PHONE",
    ] {
        admin.execute(sql, QueryParams::None).await.unwrap();
    }

    // 2. Real Native Client login as dynamic user `emp_d1`!
    let mut emp1_native =
        Client::connect(&format!("rustsql://emp_d1:emp1_pw@{native_addr}/default"))
            .await
            .unwrap();

    // Physical table OLAP query: only D01 rows, cost_amt omitted, phone masked.
    let res = emp1_native
        .query_with_hint(
            "SELECT * FROM dwd_orders ORDER BY id",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap();
    match res {
        QueryResult::Rows {
            columns,
            rows,
            engine,
            ..
        } => {
            assert_eq!(engine, EngineKind::Olap);
            let col_names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(col_names, vec!["id", "dept_id", "phone", "order_amt"]);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0][2], SqlValue::Text("138****2222".into()));
            assert_eq!(rows[1][2], SqlValue::Text("138****4444".into()));
        }
        other => panic!("expected rows, got {other:?}"),
    }

    // Shared view OLAP query inherits base-table RLS + CLS!
    let v_res = emp1_native
        .query_with_hint(
            "SELECT dept_name, SUM(order_amt) FROM v_sales GROUP BY dept_name",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap();
    match v_res {
        QueryResult::Rows { rows, engine, .. } => {
            assert_eq!(engine, EngineKind::Olap);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0][0], SqlValue::Text("East".into()));
            assert_eq!(rows[0][1], SqlValue::Real(350.0));
        }
        other => panic!("expected view OLAP rows, got {other:?}"),
    }

    // DumpDb, CDC, PREPARE on forbidden objects, and unauthorized impersonation MUST fail!
    assert!(matches!(
        emp1_native.serialize().await.unwrap_err(),
        RustSqlError::Permission(_)
    ));
    assert!(matches!(
        emp1_native.cdc_status().await.unwrap_err(),
        RustSqlError::Permission(_)
    ));
    assert!(matches!(
        emp1_native
            .prepare("SELECT * FROM internal_audit")
            .await
            .unwrap_err(),
        RustSqlError::Permission(_)
    ));
    assert!(matches!(
        emp1_native
            .prepare("SELECT cost_amt FROM dwd_orders")
            .await
            .unwrap_err(),
        RustSqlError::Permission(_)
    ));
    assert!(matches!(
        emp1_native
            .execute("SET SESSION AUTHORIZATION 'emp_d2'", QueryParams::None)
            .await
            .unwrap_err(),
        RustSqlError::Permission(_)
    ));

    // 3. Open Platform API connection pool impersonation over Native Client (`api_gw`)!
    let mut gw_native = Client::connect(&format!("rustsql://api_gw:gw_pw@{native_addr}/default"))
        .await
        .unwrap();
    gw_native
        .execute("SET SESSION AUTHORIZATION 'emp_d1'", QueryParams::None)
        .await
        .unwrap();
    let cur_u: String = gw_native
        .query_scalar("SELECT CURRENT_USER()", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(cur_u, "emp_d1");
    let stmt_d1 = gw_native
        .prepare("SELECT COUNT(*) FROM dwd_orders")
        .await
        .unwrap();
    let c1: i64 = match gw_native
        .execute_prepared(&stmt_d1, QueryParams::None)
        .await
        .unwrap()
    {
        QueryResult::Rows { rows, .. } => match rows[0][0] {
            SqlValue::Integer(n) => n,
            _ => panic!("expected int"),
        },
        _ => panic!("expected rows"),
    };
    assert_eq!(c1, 2);

    // Switch identity on the SAME pooled connection to `emp_d2`: old prepared stmt MUST be invalidated!
    gw_native
        .execute("SET SESSION AUTHORIZATION 'emp_d2'", QueryParams::None)
        .await
        .unwrap();
    assert!(
        gw_native
            .execute_prepared(&stmt_d1, QueryParams::None)
            .await
            .is_err(),
        "prepared statements must be cleared when effective session user changes"
    );
    let c2: i64 = gw_native
        .query_scalar("SELECT COUNT(*) FROM dwd_orders", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(c2, 1);

    // While impersonating read-only `emp_d2`, write transactions must remain blocked
    // (never inherit `api_gw`'s readwrite role!).
    assert!(matches!(
        gw_native.execute("BEGIN", QueryParams::None).await.unwrap_err(),
        RustSqlError::Permission(_)
    ));

    gw_native
        .execute("RESET SESSION AUTHORIZATION", QueryParams::None)
        .await
        .unwrap();
    let back_u: String = gw_native
        .query_scalar("SELECT CURRENT_USER()", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(back_u, "api_gw");

    // Cannot switch authorization inside an active transaction (verified on write-capable `admin`).
    admin.execute("BEGIN", QueryParams::None).await.unwrap();
    assert!(
        admin
            .execute("SET SESSION AUTHORIZATION 'emp_d1'", QueryParams::None)
            .await
            .is_err()
    );
    admin.execute("ROLLBACK", QueryParams::None).await.unwrap();

    // 4. Real MySQL Wire Protocol Client login as dynamic user `emp_d1`!
    let mut emp1_mysql = MysqlWireClient::connect(mysql_addr, "emp_d1", "emp1_pw", "default")
        .await
        .unwrap();

    // SHOW DATABASES hides `secret_hr`.
    let (_, db_rows) = emp1_mysql.query("SHOW DATABASES").await.unwrap();
    let dbs: Vec<&str> = db_rows.iter().filter_map(|r| r[0].as_deref()).collect();
    assert_eq!(dbs, vec!["default"]);

    // SHOW TABLES & information_schema.TABLES hide `dim_dept` and `internal_audit`.
    let (_, tbl_rows) = emp1_mysql.query("SHOW TABLES").await.unwrap();
    let tbls: Vec<&str> = tbl_rows.iter().filter_map(|r| r[0].as_deref()).collect();
    assert_eq!(tbls, vec!["dwd_orders", "fk_child", "v_sales"]);

    let (_, is_tbls) = emp1_mysql
        .query("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'default' ORDER BY TABLE_NAME")
        .await
        .unwrap();
    let is_tbl_names: Vec<&str> = is_tbls.iter().filter_map(|r| r[0].as_deref()).collect();
    assert_eq!(is_tbl_names, vec!["dwd_orders", "fk_child", "v_sales"]);

    // SHOW CREATE VIEW & SHOW CREATE TRIGGER on ungranted table blocked; VIEWS.VIEW_DEFINITION redacted!
    assert!(emp1_mysql.query("SHOW CREATE VIEW v_sales").await.is_err());
    assert!(emp1_mysql.query("SHOW CREATE TRIGGER trg_secret").await.is_err());
    let (_, view_def_rows) = emp1_mysql
        .query("SELECT TABLE_NAME, VIEW_DEFINITION FROM information_schema.VIEWS WHERE TABLE_SCHEMA = 'default'")
        .await
        .unwrap();
    assert_eq!(view_def_rows.len(), 1);
    assert_eq!(view_def_rows[0][0].as_deref(), Some("v_sales"));
    assert_eq!(view_def_rows[0][1].as_deref(), Some(""));

    // Foreign keys referencing DENY column (`cost_amt`) or invisible table (`internal_audit`) must be hidden in KEY_COLUMN_USAGE!
    let (_, kcu_rows) = emp1_mysql
        .query("SELECT COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = 'default' AND TABLE_NAME = 'fk_child' AND REFERENCED_TABLE_NAME IS NOT NULL")
        .await
        .unwrap();
    assert_eq!(kcu_rows.len(), 1, "only FK referencing visible dwd_orders.id should remain, got {kcu_rows:?}");
    assert_eq!(kcu_rows[0][0].as_deref(), Some("order_ref"));
    assert_eq!(kcu_rows[0][1].as_deref(), Some("dwd_orders"));
    assert_eq!(kcu_rows[0][2].as_deref(), Some("id"));

    // SHOW COLUMNS & information_schema.COLUMNS hide DENY column `cost_amt`.
    let (_, col_rows) = emp1_mysql.query("SHOW COLUMNS FROM dwd_orders").await.unwrap();
    let col_names: Vec<&str> = col_rows.iter().filter_map(|r| r[0].as_deref()).collect();
    assert_eq!(col_names, vec!["id", "dept_id", "phone", "order_amt"]);

    let (_, is_cols) = emp1_mysql
        .query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = 'default' AND TABLE_NAME = 'dwd_orders' ORDER BY ORDINAL_POSITION")
        .await
        .unwrap();
    let is_col_names: Vec<&str> = is_cols.iter().filter_map(|r| r[0].as_deref()).collect();
    assert_eq!(is_col_names, vec!["id", "dept_id", "phone", "order_amt"]);

    // SHOW CREATE TABLE blocked when DENY columns exist; explicit DENY column query blocked.
    assert!(emp1_mysql.query("SHOW CREATE TABLE dwd_orders").await.is_err());
    assert!(emp1_mysql.query("SELECT cost_amt FROM dwd_orders").await.is_err());
    assert!(emp1_mysql.query("SELECT * FROM internal_audit").await.is_err());

    // SELECT * over MySQL wire returns only D01 rows + masked phone + omitted cost_amt!
    let (mcols, mrows) = emp1_mysql
        .query("SELECT * FROM dwd_orders ORDER BY id")
        .await
        .unwrap();
    assert_eq!(mcols, vec!["id", "dept_id", "phone", "order_amt"]);
    assert_eq!(mrows.len(), 2);
    assert_eq!(mrows[0][2].as_deref(), Some("138****2222"));

    // Shared view query over MySQL wire inherits RLS + masking!
    let (_, vmrows) = emp1_mysql
        .query("SELECT dept_name, phone, order_amt FROM v_sales ORDER BY id")
        .await
        .unwrap();
    assert_eq!(vmrows.len(), 2);
    assert_eq!(vmrows[0][0].as_deref(), Some("East"));
    assert_eq!(vmrows[0][1].as_deref(), Some("138****2222"));

    // 5. MySQL wire connection pool impersonation + COM_RESET_CONNECTION resets identity!
    let mut gw_mysql = MysqlWireClient::connect(mysql_addr, "api_gw", "gw_pw", "default")
        .await
        .unwrap();
    gw_mysql
        .query("SET SESSION AUTHORIZATION 'emp_d2'")
        .await
        .unwrap();
    let (_, r2) = gw_mysql
        .query("SELECT COUNT(*) FROM dwd_orders")
        .await
        .unwrap();
    assert_eq!(r2[0][0].as_deref(), Some("1"));
    gw_mysql.reset_connection().await.unwrap();
    // After COM_RESET_CONNECTION, `api_gw` is no longer `emp_d2` (so matches 0 permissive RLS policies -> 0 rows).
    let (_, r0) = gw_mysql
        .query("SELECT COUNT(*) FROM dwd_orders")
        .await
        .unwrap();
    assert_eq!(r0[0][0].as_deref(), Some("0"));

    // 5b. Self-service password rotation over real MySQL wire + failed login audit!
    emp1_mysql
        .query("ALTER CURRENT USER IDENTIFIED BY 'emp1_pw_v2' OLD PASSWORD 'emp1_pw'")
        .await
        .unwrap();
    assert!(
        MysqlWireClient::connect(mysql_addr, "emp_d1", "emp1_pw", "default")
            .await
            .is_err(),
        "old password must be rejected after ALTER CURRENT USER"
    );
    let mut emp1_mysql_v2 =
        MysqlWireClient::connect(mysql_addr, "emp_d1", "emp1_pw_v2", "default")
            .await
            .unwrap();
    let (_, v2_cnt) = emp1_mysql_v2
        .query("SELECT COUNT(*) FROM dwd_orders")
        .await
        .unwrap();
    assert_eq!(v2_cnt[0][0].as_deref(), Some("2"));

    // 6. Live hot revocation: disabling `emp_d1` immediately rejects existing sessions & new logins!
    admin
        .execute("ALTER USER emp_d1 DISABLE", QueryParams::None)
        .await
        .unwrap();
    assert!(
        emp1_native
            .query("SELECT 1", QueryParams::None)
            .await
            .is_err()
    );
    assert!(emp1_mysql.query("SELECT 1").await.is_err());
    assert!(
        MysqlWireClient::connect(mysql_addr, "emp_d1", "emp1_pw_v2", "default")
            .await
            .is_err()
    );

    // 7. Verify dual-protocol Security Audit Log persisted in `SHOW RUSTSQL AUDIT` with zero plaintext secrets!
    let aud_res = admin
        .query("SHOW RUSTSQL AUDIT LIMIT 200", QueryParams::None)
        .await
        .unwrap();
    let aud_rows = match aud_res {
        QueryResult::Rows { rows, .. } => rows,
        other => panic!("expected audit rows, got {other:?}"),
    };
    let ev_types: std::collections::HashSet<&str> = aud_rows
        .iter()
        .filter_map(|r| r.get(2).and_then(|v| v.as_str()))
        .collect();
    for expected in [
        "AUTH_FAIL",
        "ADMIN_SQL",
        "PASSWORD_CHANGE",
        "IMPERSONATE_SET",
        "IMPERSONATE_RESET",
        "IMPERSONATE_DENY",
        "ACCESS_DENIED",
    ] {
        assert!(
            ev_types.contains(expected),
            "expected audit event `{expected}` in {ev_types:?}"
        );
    }
    for row in &aud_rows {
        let detail = row.get(9).and_then(|v| v.as_str()).unwrap_or("");
        for secret in ["emp1_pw", "emp1_pw_v2", "emp2_pw", "gw_pw", "adm_pass"] {
            assert!(
                !detail.contains(secret),
                "plaintext password `{secret}` leaked into audit detail: {detail}"
            );
        }
    }

    server.shutdown().await;
}

fn reserve_free_cluster_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

fn build_sec_cluster_cfg(
    data_dir: &Path,
    node_id: u64,
    role: ClusterRole,
    cluster_port: u16,
    peers: Vec<ClusterPeerConfig>,
    bootstrap: bool,
    secret: &str,
) -> Config {
    let mut cfg = Config::default();
    cfg.server.data_dir = data_dir.to_path_buf();
    if role == ClusterRole::Voter {
        cfg.server.native_listen = String::new();
        cfg.server.mysql_listen = String::new();
    } else {
        cfg.server.native_listen = "127.0.0.1:0".to_string();
        cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    }
    cfg.sqlite.read_pool_size = 1;
    cfg.sqlite.group_commit_max_wait_us = 1000;
    cfg.olap.min_rows_for_olap = 1;
    cfg.users = vec![UserConfig {
        username: "admin".to_string(),
        password_hash: hash_password("adm_pass"),
        role: UserRole::Admin,
        databases: vec!["*".to_string()],
    }];
    cfg.cluster = ClusterConfig {
        enabled: true,
        node_id,
        role,
        listen: format!("127.0.0.1:{cluster_port}"),
        advertise_addr: format!("127.0.0.1:{cluster_port}"),
        bootstrap,
        auth_secret: secret.to_string(),
        read_consistency: ReadConsistency::Session,
        heartbeat_interval_ms: 80,
        election_timeout_min_ms: if role == ClusterRole::Voter { 900 } else { 220 },
        election_timeout_max_ms: if role == ClusterRole::Voter { 1500 } else { 420 },
        snapshot_logs_since_last: 12,
        max_in_snapshot_log_to_keep: 4,
        forward_timeout_ms: 10_000,
        sync_read_timeout_ms: 5_000,
        peers,
    };
    cfg
}

async fn wait_cluster_leader(nodes: &[&RunningServer], timeout: Duration) -> u64 {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut agreed = None;
        let mut ok = !nodes.is_empty();
        for n in nodes {
            let cur = n
                .cluster
                .as_ref()
                .and_then(|c| c.raft().metrics().borrow_watched().current_leader);
            match (agreed, cur) {
                (None, Some(id)) => agreed = Some(id),
                (Some(prev), Some(id)) if prev == id => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && let Some(id) = agreed {
            return id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for leader election"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_node_applied(node: &RunningServer, min_idx: u64, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let applied = node
            .cluster
            .as_ref()
            .and_then(|c| c.raft().metrics().borrow_watched().last_applied)
            .map(|id| id.index)
            .unwrap_or(0);
        if applied >= min_idx {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for node applied >= {min_idx} (currently {applied})"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_2plus1_security_replication_follower_forwarding_failover_and_snapshot_join() {
    let _guard = crate::cluster_ha::CLUSTER_TEST_LOCK.lock().await;
    let secret = "sec-cluster-raft-secret";

    let p1 = reserve_free_cluster_port();
    let p2 = reserve_free_cluster_port();
    let p3 = reserve_free_cluster_port();
    let peers = vec![
        ClusterPeerConfig {
            id: 1,
            addr: format!("127.0.0.1:{p1}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 2,
            addr: format!("127.0.0.1:{p2}"),
            role: ClusterRole::Data,
        },
        ClusterPeerConfig {
            id: 3,
            addr: format!("127.0.0.1:{p3}"),
            role: ClusterRole::Voter,
        },
    ];

    let d1 = tempdir().unwrap();
    let d2 = tempdir().unwrap();
    let d3 = tempdir().unwrap();
    let n1 = start_server(build_sec_cluster_cfg(
        d1.path(),
        1,
        ClusterRole::Data,
        p1,
        peers.clone(),
        true,
        secret,
    ))
    .await
    .unwrap();
    let n2 = start_server(build_sec_cluster_cfg(
        d2.path(),
        2,
        ClusterRole::Data,
        p2,
        peers.clone(),
        false,
        secret,
    ))
    .await
    .unwrap();
    let n3 = start_server(build_sec_cluster_cfg(
        d3.path(),
        3,
        ClusterRole::Voter,
        p3,
        peers.clone(),
        false,
        secret,
    ))
    .await
    .unwrap();

    let leader_id = wait_cluster_leader(&[&n1, &n2, &n3], Duration::from_secs(15)).await;
    let (leader, follower) = if leader_id == 1 {
        (&n1, &n2)
    } else {
        (&n2, &n1)
    };
    let l_native = leader.native_addr.unwrap();
    let f_native = follower.native_addr.unwrap();
    let f_mysql = follower.mysql_addr.unwrap();

    // 1. Seed schema, data, view on Leader + create first half of security policies on Leader.
    let mut adm_l = Client::connect(&format!("rustsql://admin:adm_pass@{l_native}/default"))
        .await
        .unwrap();
    for sql in [
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, phone TEXT, cost_amt REAL, order_amt REAL)",
        "CREATE TABLE dim_dept (dept_id TEXT PRIMARY KEY, dept_name TEXT)",
        "INSERT INTO dim_dept VALUES ('D01', 'East'), ('D02', 'West')",
        "INSERT INTO dwd_orders VALUES \
            (1, 'D01', '13811112222', 40.0, 100.0),\
            (2, 'D01', '13833334444', 60.0, 250.0),\
            (3, 'D02', '13955556666', 90.0, 500.0)",
        "CREATE VIEW v_sales AS SELECT o.id, o.dept_id, d.dept_name, o.phone, o.order_amt FROM dwd_orders o JOIN dim_dept d ON o.dept_id = d.dept_id",
        "CREATE ROLE bi_user",
        "CREATE USER emp_d1 IDENTIFIED BY 'emp1_pw'",
        "SET USER ATTRIBUTE emp_d1 dept_id = 'D01'",
        "GRANT ROLE bi_user TO USER emp_d1",
        "GRANT SELECT ON default.dwd_orders TO ROLE bi_user",
        "GRANT SELECT ON default.v_sales TO ROLE bi_user",
        "CREATE ROW POLICY rls_dept ON default.dwd_orders FOR ROLE bi_user USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY cls_cost ON default.dwd_orders.cost_amt FOR ALL DENY",
        "CREATE COLUMN POLICY cls_phone ON default.dwd_orders.phone FOR ALL MASK PHONE",
    ] {
        adm_l.execute(sql, QueryParams::None).await.unwrap();
    }

    // 2. Execute second half of security admin mutations DIRECTLY ON FOLLOWER (transparent Raft forwarding!).
    let mut adm_f = Client::connect(&format!("rustsql://admin:adm_pass@{f_native}/default"))
        .await
        .unwrap();
    for sql in [
        "CREATE USER emp_d2 IDENTIFIED BY 'emp2_pw'",
        "SET USER ATTRIBUTE emp_d2 dept_id = 'D02'",
        "GRANT ROLE bi_user TO USER emp_d2",
        "CREATE USER api_gw IDENTIFIED BY 'gw_pw' ROLE readonly DATABASES ('default') ALLOW IMPERSONATE",
    ] {
        adm_f.execute(sql, QueryParams::None).await.unwrap();
    }
    // Follower immediately sees all replicated users via SHOW RUSTSQL USERS!
    let users_res = adm_f
        .query("SHOW RUSTSQL USERS", QueryParams::None)
        .await
        .unwrap();
    let user_names: Vec<String> = match users_res {
        QueryResult::Rows { rows, .. } => rows
            .into_iter()
            .filter_map(|r| r.first().and_then(|v| v.as_str()).map(str::to_string))
            .collect(),
        other => panic!("expected SHOW RUSTSQL USERS rows, got {other:?}"),
    };
    assert!(user_names.contains(&"emp_d1".to_string()));
    assert!(user_names.contains(&"emp_d2".to_string()));
    assert!(user_names.contains(&"api_gw".to_string()));

    // 3. Dynamic users `emp_d1` and `emp_d2` connect DIRECTLY to FOLLOWER via BOTH Native & MySQL!
    let mut emp1_f = Client::connect(&format!("rustsql://emp_d1:emp1_pw@{f_native}/default"))
        .await
        .unwrap();
    let res_f = emp1_f
        .query_with_hint(
            "SELECT * FROM dwd_orders ORDER BY id",
            QueryParams::None,
            EngineHint::Olap,
        )
        .await
        .unwrap();
    match res_f {
        QueryResult::Rows {
            columns,
            rows,
            engine,
            ..
        } => {
            assert_eq!(engine, EngineKind::Olap);
            let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, vec!["id", "dept_id", "phone", "order_amt"]);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0][2], SqlValue::Text("138****2222".into()));
        }
        other => panic!("expected rows, got {other:?}"),
    }

    let mut emp2_mysql_f = MysqlWireClient::connect(f_mysql, "emp_d2", "emp2_pw", "default")
        .await
        .unwrap();
    let (_, m_rows) = emp2_mysql_f
        .query("SELECT dept_name, phone, order_amt FROM v_sales")
        .await
        .unwrap();
    assert_eq!(m_rows.len(), 1);
    assert_eq!(m_rows[0][0].as_deref(), Some("West"));
    assert_eq!(m_rows[0][1].as_deref(), Some("139****6666"));

    // Impersonation on Follower works seamlessly across replicated users.
    let mut gw_f = Client::connect(&format!("rustsql://api_gw:gw_pw@{f_native}/default"))
        .await
        .unwrap();
    gw_f.execute("SET SESSION AUTHORIZATION 'emp_d2'", QueryParams::None)
        .await
        .unwrap();
    let gw_cnt: i64 = gw_f
        .query_scalar("SELECT COUNT(*) FROM dwd_orders", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(gw_cnt, 1);

    // 4. Hot revocation (`ALTER USER emp_d1 DISABLE`) executed on Follower replicates to Leader too!
    adm_f
        .execute("ALTER USER emp_d1 DISABLE", QueryParams::None)
        .await
        .unwrap();
    let l_idx = leader
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_applied
        .map(|id| id.index)
        .unwrap_or(0);
    wait_node_applied(leader, l_idx, Duration::from_secs(5)).await;
    assert!(
        Client::connect(&format!("rustsql://emp_d1:emp1_pw@{l_native}/default"))
            .await
            .is_err(),
        "disabled user must be rejected on Leader"
    );
    assert!(
        emp1_f.query("SELECT 1", QueryParams::None).await.is_err(),
        "disabled user's existing Follower session must be rejected"
    );

    // 4b. Self-service ALTER CURRENT USER and PURGE RUSTSQL ORPHAN POLICIES executed on Follower
    // replicate through OpenRaft to Leader & future Snapshot-joined Node 4!
    emp2_mysql_f
        .query("ALTER CURRENT USER IDENTIFIED BY 'emp2_pw_v2' OLD PASSWORD 'emp2_pw'")
        .await
        .unwrap();
    adm_l
        .execute("CREATE TABLE orphan_cluster_tbl (id INTEGER PRIMARY KEY)", QueryParams::None)
        .await
        .unwrap();
    adm_l
        .execute("GRANT SELECT ON default.orphan_cluster_tbl TO ROLE bi_user", QueryParams::None)
        .await
        .unwrap();
    adm_l
        .execute("DROP TABLE orphan_cluster_tbl", QueryParams::None)
        .await
        .unwrap();
    let f_orph_idx = leader
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_applied
        .map(|id| id.index)
        .unwrap_or(0);
    wait_node_applied(follower, f_orph_idx, Duration::from_secs(5)).await;
    let orph_before = adm_f
        .query("SHOW RUSTSQL ORPHAN POLICIES", QueryParams::None)
        .await
        .unwrap();
    match orph_before {
        QueryResult::Rows { rows, .. } => {
            assert_eq!(rows.len(), 1, "expected 1 cluster orphan policy, got {rows:?}");
        }
        other => panic!("expected orphan rows, got {other:?}"),
    }
    adm_f
        .execute("PURGE RUSTSQL ORPHAN POLICIES", QueryParams::None)
        .await
        .unwrap();
    let l_after_purge = follower
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_applied
        .map(|id| id.index)
        .unwrap_or(0);
    wait_node_applied(leader, l_after_purge, Duration::from_secs(5)).await;
    match adm_l
        .query("SHOW RUSTSQL ORPHAN POLICIES", QueryParams::None)
        .await
        .unwrap()
    {
        QueryResult::Rows { rows, .. } => {
            assert!(rows.is_empty(), "leader must see 0 orphans after follower purge");
        }
        other => panic!("expected orphan rows, got {other:?}"),
    }

    // 5. Trigger Raft snapshot compaction and dynamically join brand-new Node 4 (`InstallSnapshot`)!
    // Add enough log entries so `snapshot_logs_since_last = 12` triggers compaction and log purge.
    adm_l
        .execute("CREATE TABLE snap_pad (id INTEGER PRIMARY KEY)", QueryParams::None)
        .await
        .unwrap();
    for i in 1..=20i64 {
        adm_l
            .execute(&format!("INSERT INTO snap_pad VALUES ({i})"), QueryParams::None)
            .await
            .unwrap();
    }
    let target_idx = leader
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_applied
        .map(|id| id.index)
        .unwrap_or(0);

    let p4 = reserve_free_cluster_port();
    let d4 = tempdir().unwrap();
    let mut peers4 = peers.clone();
    peers4.push(ClusterPeerConfig {
        id: 4,
        addr: format!("127.0.0.1:{p4}"),
        role: ClusterRole::Data,
    });
    let n4 = start_server(build_sec_cluster_cfg(
        d4.path(),
        4,
        ClusterRole::Data,
        p4,
        peers4,
        false,
        secret,
    ))
    .await
    .unwrap();
    adm_l
        .execute(
            &format!("ALTER CLUSTER ADD NODE 4 '127.0.0.1:{p4}' DATA"),
            QueryParams::None,
        )
        .await
        .unwrap();
    wait_node_applied(&n4, target_idx, Duration::from_secs(15)).await;

    // Node 4 started completely empty and caught up via InstallSnapshot + log tail:
    // verify ALL dynamic users, attributes, grants, RLS, CLS, and disabled status exist on Node 4!
    let n4_native = n4.native_addr.unwrap();
    let n4_mysql = n4.mysql_addr.unwrap();
    assert!(
        Client::connect(&format!("rustsql://emp_d1:emp1_pw@{n4_native}/default"))
            .await
            .is_err(),
        "emp_d1 must remain disabled on newly joined Node 4"
    );
    // Verify `emp_d2`'s Follower-initiated password rotation (`emp2_pw_v2`) survived Raft snapshot join!
    assert!(
        Client::connect(&format!("rustsql://emp_d2:emp2_pw@{n4_native}/default"))
            .await
            .is_err(),
        "old password must remain invalid on Node 4"
    );
    let mut emp2_n4 = Client::connect(&format!("rustsql://emp_d2:emp2_pw_v2@{n4_native}/default"))
        .await
        .unwrap();
    let n4_cnt: i64 = emp2_n4
        .query_scalar("SELECT COUNT(*) FROM dwd_orders", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(n4_cnt, 1);
    let mut emp2_n4_mysql = MysqlWireClient::connect(n4_mysql, "emp_d2", "emp2_pw_v2", "default")
        .await
        .unwrap();
    let (_, n4_cols) = emp2_n4_mysql
        .query("SHOW COLUMNS FROM dwd_orders")
        .await
        .unwrap();
    let n4_col_names: Vec<&str> = n4_cols.iter().filter_map(|r| r[0].as_deref()).collect();
    assert_eq!(n4_col_names, vec!["id", "dept_id", "phone", "order_amt"]);

    // 6. Leader Failover: shut down original Leader, wait for new Leader, create a brand-new user
    // on the surviving cluster, and confirm it replicates to remaining Data nodes!
    let (surv1, surv2, voter) = if leader_id == 1 {
        n1.shutdown().await;
        (n2, n4, n3)
    } else {
        n2.shutdown().await;
        (n1, n4, n3)
    };
    let _new_leader = wait_cluster_leader(&[&surv1, &surv2, &voter], Duration::from_secs(15)).await;

    let mut adm_surv = Client::connect(&format!(
        "rustsql://admin:adm_pass@{}/default",
        surv1.native_addr.unwrap()
    ))
    .await
    .unwrap();
    for sql in [
        "CREATE USER emp_failover IDENTIFIED BY 'fo_pw'",
        "SET USER ATTRIBUTE emp_failover dept_id = 'D01'",
        "GRANT ROLE bi_user TO USER emp_failover",
    ] {
        adm_surv.execute(sql, QueryParams::None).await.unwrap();
    }

    let surv_idx = surv1
        .cluster
        .as_ref()
        .unwrap()
        .raft()
        .metrics()
        .borrow_watched()
        .last_applied
        .map(|id| id.index)
        .unwrap_or(0);
    wait_node_applied(&surv2, surv_idx, Duration::from_secs(10)).await;

    let mut fo_client = Client::connect(&format!(
        "rustsql://emp_failover:fo_pw@{}/default",
        surv2.native_addr.unwrap()
    ))
    .await
    .unwrap();
    let fo_cnt: i64 = fo_client
        .query_scalar("SELECT COUNT(*) FROM dwd_orders", QueryParams::None)
        .await
        .unwrap();
    assert_eq!(fo_cnt, 2);

    // 7. Verify cluster audit log attributes real admin actor (`admin`, not hardcoded `"raft"`)
    // and Raft log storage on disk contains ZERO plaintext user passwords!
    let cluster_aud = adm_surv
        .query("SHOW RUSTSQL AUDIT LIMIT 100", QueryParams::None)
        .await
        .unwrap();
    let cluster_aud_rows = match cluster_aud {
        QueryResult::Rows { rows, .. } => rows,
        other => panic!("expected audit rows, got {other:?}"),
    };
    let has_admin_create = cluster_aud_rows.iter().any(|r| {
        r.get(2).and_then(|v| v.as_str()) == Some("ADMIN_SQL")
            && r.get(4).and_then(|v| v.as_str()) == Some("admin")
            && r.get(5).and_then(|v| v.as_str()) == Some("admin")
            && r.get(9)
                .and_then(|v| v.as_str())
                .is_some_and(|d| d.contains("CREATE USER emp_failover"))
    });
    assert!(
        has_admin_create,
        "cluster ADMIN_SQL audit must preserve real actor 'admin' instead of 'raft'; rows={cluster_aud_rows:?}"
    );
    let has_admin_purge = cluster_aud_rows.iter().any(|r| {
        r.get(2).and_then(|v| v.as_str()) == Some("ADMIN_SQL")
            && r.get(4).and_then(|v| v.as_str()) == Some("admin")
            && r.get(9)
                .and_then(|v| v.as_str())
                .is_some_and(|d| d.contains("PURGE RUSTSQL ORPHAN POLICIES"))
    });
    assert!(
        has_admin_purge,
        "cluster PURGE ORPHAN POLICIES audit must preserve real actor 'admin'; rows={cluster_aud_rows:?}"
    );

    surv1.shutdown().await;
    surv2.shutdown().await;
    voter.shutdown().await;

    // Inspect Raft log SQLite files on disk (including Voter node d3) to verify zero plaintext passwords!
    for dir in [d1.path(), d2.path(), d3.path(), d4.path()] {
        let raft_db = dir.join(".cluster/raft_log.db");
        if raft_db.exists() {
            let bytes = std::fs::read(&raft_db).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            for secret in ["emp1_pw", "emp2_pw", "emp2_pw_v2", "gw_pw", "fo_pw"] {
                assert!(
                    !text.contains(secret),
                    "plaintext password `{secret}` persisted in Raft log {}",
                    raft_db.display()
                );
            }
        }
    }
}

#[tokio::test]
async fn native_prepare_enforces_role_and_disabled_user_checks() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = String::new();
    cfg.users = vec![UserConfig {
        username: "admin".to_string(),
        password_hash: hash_password("adm_pass"),
        role: UserRole::Admin,
        databases: vec!["*".to_string()],
    }];
    let server = start_server(cfg).await.unwrap();
    let native_addr = server.native_addr.unwrap();

    let mut admin = Client::connect(&format!("rustsql://admin:adm_pass@{native_addr}/default"))
        .await
        .unwrap();
    for sql in [
        "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)",
        "CREATE USER ro_prep IDENTIFIED BY 'ro_pw' ROLE readonly DATABASES ('default')",
    ] {
        admin.execute(sql, QueryParams::None).await.unwrap();
    }

    let mut ro = Client::connect(&format!("rustsql://ro_prep:ro_pw@{native_addr}/default"))
        .await
        .unwrap();

    // Legitimate SELECT prepare works.
    ro.prepare("SELECT id, label FROM items WHERE id = ?")
        .await
        .unwrap();

    // Read-only user must NOT be able to prepare write DML, DB admin DDL, or self password change.
    for blocked in [
        "INSERT INTO items VALUES (?, ?)",
        "UPDATE items SET label = ? WHERE id = ?",
        "DELETE FROM items WHERE id = ?",
        "ALTER CURRENT USER IDENTIFIED BY 'x'",
    ] {
        let res = ro.prepare(blocked).await;
        assert!(
            res.is_err(),
            "readonly user must not be allowed to prepare `{blocked}`, got {res:?}"
        );
    }

    // Disabling user immediately blocks subsequent `prepare` on the live Native connection.
    admin
        .execute("ALTER USER ro_prep DISABLE", QueryParams::None)
        .await
        .unwrap();
    assert!(
        ro.prepare("SELECT id FROM items").await.is_err(),
        "disabled user must be rejected on Native prepare"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn mysql_metadata_isolation_session_user_and_impersonation_audit() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.server.native_listen = "127.0.0.1:0".to_string();
    cfg.server.mysql_listen = "127.0.0.1:0".to_string();
    cfg.users = vec![UserConfig {
        username: "admin".to_string(),
        password_hash: hash_password("adm_pass"),
        role: UserRole::Admin,
        databases: vec!["*".to_string()],
    }];
    let server = start_server(cfg).await.unwrap();
    let native_addr = server.native_addr.unwrap();
    let mysql_addr = server.mysql_addr.unwrap();

    let mut admin = Client::connect(&format!("rustsql://admin:adm_pass@{native_addr}/default"))
        .await
        .unwrap();
    for sql in [
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, cost_amt REAL UNIQUE, order_amt REAL)",
        "CREATE INDEX idx_dwd_cost ON dwd_orders(cost_amt)",
        "CREATE INDEX idx_dwd_dept ON dwd_orders(dept_id)",
        "CREATE TABLE internal_audit (id INTEGER PRIMARY KEY, secret TEXT)",
        "CREATE TRIGGER trg_secret AFTER INSERT ON internal_audit BEGIN SELECT 1; END",
        "CREATE TRIGGER trg_orders AFTER INSERT ON dwd_orders BEGIN SELECT 1; END",
        "INSERT INTO dwd_orders VALUES (1, 'D01', 10.0, 100.0), (2, 'D02', 20.0, 200.0)",
        "CREATE VIEW v_sales_taint AS SELECT id, cost_amt AS secret_c, order_amt - cost_amt AS profit, order_amt FROM dwd_orders",
        "CREATE USER emp_d1 IDENTIFIED BY 'e1_pw'",
        "CREATE USER emp_d2 IDENTIFIED BY 'e2_pw'",
        "CREATE USER api_gw IDENTIFIED BY 'gw_pw' ROLE readonly DATABASES ('default') ALLOW IMPERSONATE",
        "SET USER ATTRIBUTE emp_d1 dept_id = 'D01'",
        "SET USER ATTRIBUTE emp_d2 dept_id = 'D02'",
        "GRANT SELECT ON default.dwd_orders TO USER emp_d1",
        "GRANT SELECT ON default.v_sales_taint TO USER emp_d1",
        "GRANT SELECT ON default.dwd_orders TO USER emp_d2",
        "CREATE ROW POLICY p_ord ON default.dwd_orders FOR ALL USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY c_cost ON default.dwd_orders.cost_amt FOR ALL DENY",
    ] {
        admin.execute(sql, QueryParams::None).await.unwrap();
    }

    let mut emp1 = MysqlWireClient::connect(mysql_addr, "emp_d1", "e1_pw", "default")
        .await
        .unwrap();

    // 1. SHOW INDEX must omit DENY column `cost_amt` while keeping `id` and `dept_id`.
    let (_, idx_rows) = emp1.query("SHOW INDEX FROM dwd_orders").await.unwrap();
    let idx_cols: Vec<&str> = idx_rows.iter().filter_map(|r| r.get(4).and_then(|v| v.as_deref())).collect();
    assert!(
        !idx_cols.contains(&"cost_amt"),
        "SHOW INDEX leaked DENY column cost_amt: {idx_rows:?}"
    );
    assert!(idx_cols.contains(&"id") && idx_cols.contains(&"dept_id"));

    // 2. information_schema.TRIGGERS hides triggers on ungranted tables and redacts ACTION_STATEMENT.
    let (_, trg_rows) = emp1
        .query("SELECT TRIGGER_NAME, EVENT_OBJECT_TABLE, ACTION_STATEMENT FROM information_schema.TRIGGERS")
        .await
        .unwrap();
    assert!(
        !trg_rows.iter().any(|r| r[0].as_deref() == Some("trg_secret")),
        "information_schema.TRIGGERS leaked trigger on ungranted table: {trg_rows:?}"
    );
    let visible_trg = trg_rows
        .iter()
        .find(|r| r[0].as_deref() == Some("trg_orders"))
        .expect("trigger on visible table dwd_orders should appear");
    assert_eq!(
        visible_trg[2].as_deref(),
        Some(""),
        "trigger ACTION_STATEMENT must be redacted for restricted non-admin users"
    );

    // 3. information_schema.TABLE_CONSTRAINTS must NOT expose UNIQUE constraint built solely on DENY column.
    let (_, tc_rows) = emp1
        .query("SELECT CONSTRAINT_NAME, CONSTRAINT_TYPE FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_NAME = 'dwd_orders' AND CONSTRAINT_TYPE = 'UNIQUE'")
        .await
        .unwrap();
    assert!(
        tc_rows.is_empty(),
        "TABLE_CONSTRAINTS leaked UNIQUE constraint on DENY-only column: {tc_rows:?}"
    );

    // 4. SHOW COLUMNS on a view must omit columns tainted by base-table DENY columns.
    let (_, vcols) = emp1.query("SHOW COLUMNS FROM v_sales_taint").await.unwrap();
    let vcol_names: Vec<&str> = vcols.iter().filter_map(|r| r[0].as_deref()).collect();
    assert_eq!(vcol_names, vec!["id", "order_amt"]);

    // 5. CHECK TABLE respects check_db_access_with_mgr + table SELECT privilege.
    emp1.query("CHECK TABLE dwd_orders").await.unwrap();
    assert!(
        emp1.query("CHECK TABLE internal_audit").await.is_err(),
        "CHECK TABLE must deny ungranted table"
    );

    // 6. Under MySQL impersonation, CURRENT_USER() is effective user while SESSION_USER() is auth_user,
    //    and COM_RESET_CONNECTION logs IMPERSONATE_RESET.
    let mut gw = MysqlWireClient::connect(mysql_addr, "api_gw", "gw_pw", "default")
        .await
        .unwrap();
    gw.query("SET SESSION AUTHORIZATION 'emp_d2'").await.unwrap();
    let (_, probe_u) = gw.query("SELECT CURRENT_USER(), SESSION_USER()").await.unwrap();
    assert_eq!(probe_u[0][0].as_deref(), Some("emp_d2@%"));
    assert_eq!(probe_u[0][1].as_deref(), Some("api_gw@%"));
    let (_, tbl_u) = gw
        .query("SELECT CURRENT_USER(), SESSION_USER() FROM dwd_orders LIMIT 1")
        .await
        .unwrap();
    assert_eq!(tbl_u[0][0].as_deref(), Some("emp_d2@%"));
    assert_eq!(tbl_u[0][1].as_deref(), Some("api_gw@%"));

    gw.reset_connection().await.unwrap();
    let aud = admin
        .query("SHOW RUSTSQL AUDIT TYPE IMPERSONATE_RESET LIMIT 10", QueryParams::None)
        .await
        .unwrap();
    let aud_rows = match aud {
        QueryResult::Rows { rows, .. } => rows,
        other => panic!("expected audit rows, got {other:?}"),
    };
    assert!(
        aud_rows.iter().any(|r| {
            r.get(3).and_then(|v| v.as_str()) == Some("mysql")
                && r.get(4).and_then(|v| v.as_str()) == Some("api_gw")
        }),
        "COM_RESET_CONNECTION during impersonation must record IMPERSONATE_RESET audit; rows={aud_rows:?}"
    );

    server.shutdown().await;
}
