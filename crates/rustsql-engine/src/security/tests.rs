use super::*;
use crate::DatabaseManager;
use rustsql_common::auth::hash_password;
use rustsql_common::{Config, EngineHint, EngineKind, QueryParams, SqlValue, UserConfig, UserRole};

fn bootstrap_cfg(dir: &std::path::Path) -> Config {
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.columnar.flush_max_rows = 64;
    cfg.users = vec![
        UserConfig {
            username: "admin".to_string(),
            password_hash: hash_password("adm123"),
            role: UserRole::Admin,
            databases: vec!["*".to_string()],
        },
        UserConfig {
            username: "legacy_ro".to_string(),
            password_hash: hash_password("ro123"),
            role: UserRole::ReadOnly,
            databases: vec!["default".to_string()],
        },
    ];
    cfg
}

fn extract_rows(res: QueryResult) -> (EngineKind, Vec<String>, Vec<Vec<SqlValue>>) {
    match res {
        QueryResult::Rows {
            columns,
            rows,
            engine,
            ..
        } => (
            engine,
            columns.into_iter().map(|c| c.name).collect(),
            rows,
        ),
        other => panic!("expected QueryResult::Rows, got {other:?}"),
    }
}

#[test]
fn security_catalog_crud_persistence_precedence_and_error_paths() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = SecurityManager::open(dir.path(), &cfg.users).unwrap();

    // Non-admin cannot run any security admin SQL.
    let err = mgr
        .try_execute_admin_sql("legacy_ro", "default", "CREATE ROLE rogue")
        .unwrap_err();
    assert!(matches!(err, RustSqlError::Permission(_)));

    // Bootstrap user protections.
    assert!(
        mgr.try_execute_admin_sql("admin", "default", "CREATE USER admin IDENTIFIED BY 'x'")
            .is_err()
    );
    assert!(
        mgr.try_execute_admin_sql(
            "admin",
            "default",
            "CREATE USER IF NOT EXISTS admin IDENTIFIED BY 'x'"
        )
        .unwrap()
        .is_some()
    );
    assert!(
        mgr.try_execute_admin_sql("admin", "default", "ALTER USER admin DISABLE")
            .is_err()
    );
    assert!(
        mgr.try_execute_admin_sql("admin", "default", "DROP USER admin")
            .is_err()
    );

    // Create dynamic users (plaintext + pre-hashed + allow impersonate + databases).
    let prehash = hash_password("hashpass");
    for sql in [
        "CREATE USER emp_1 IDENTIFIED BY 'pw1'",
        "CREATE USER IF NOT EXISTS emp_1 IDENTIFIED BY 'pw1'",
        &format!(
            "CREATE USER svc_api IDENTIFIED BY HASH '{prehash}' ROLE readonly DATABASES ('default') ALLOW IMPERSONATE"
        ),
        "CREATE USER wr_restricted IDENTIFIED BY 'pw2' ROLE readwrite",
        "CREATE ROLE sales_rep",
        "CREATE ROLE IF NOT EXISTS sales_rep",
        "CREATE ROLE hr_clear",
        "GRANT ROLE sales_rep TO emp_1",
        "GRANT ROLE hr_clear TO USER emp_1",
        "SET USER ATTRIBUTE emp_1 dept_id = 'D01'",
        "SET USER ATTRIBUTE emp_1 region = 'east'",
        "GRANT SELECT ON default.orders TO ROLE sales_rep",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.orders TO USER wr_restricted",
        "GRANT ALL ON default.public_tbl TO USER svc_api",
    ] {
        assert!(
            mgr.try_execute_admin_sql("admin", "default", sql)
                .unwrap()
                .is_some(),
            "expected admin SQL to be handled: {sql}"
        );
    }

    // Duplicate user / role / syntax errors fail fast.
    for bad_sql in [
        "CREATE USER emp_1 IDENTIFIED BY 'x'",
        "CREATE USER bad!name IDENTIFIED BY 'x'",
        "CREATE USER no_pw ROLE readonly",
        "CREATE USER bad_role IDENTIFIED BY 'x' ROLE superuser",
        "CREATE ROLE sales_rep",
        "GRANT ROLE missing_role TO emp_1",
        "GRANT ROLE sales_rep TO missing_user",
        "GRANT BOGUS ON default.orders TO USER emp_1",
        "SET USER ATTRIBUTE missing_user k = 'v'",
        "CREATE ROW POLICY p_bad ON default.* FOR ALL USING (1=1)",
        "CREATE ROW POLICY p_bad ON default.orders AS BOGUS FOR ALL USING (1=1)",
        "CREATE ROW POLICY p_bad ON default.orders FOR ALL USING (1=1; DROP TABLE orders)",
        "CREATE ROW POLICY p_bad ON default.orders FOR ALL USING ()",
        "CREATE COLUMN POLICY c_bad ON default.orders.phone FOR ALL MASK UNKNOWN",
        "CREATE COLUMN POLICY c_bad ON default.orders.phone FOR ALL BOGUS",
    ] {
        assert!(
            mgr.try_execute_admin_sql("admin", "default", bad_sql)
                .is_err(),
            "malformed admin SQL must fail: {bad_sql}"
        );
    }

    // Row & column policies + OR REPLACE + duplicate rejection.
    for sql in [
        "CREATE ROW POLICY r_sales ON default.orders FOR ROLE sales_rep USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE OR REPLACE ROW POLICY r_sales ON default.orders AS PERMISSIVE FOR ROLE sales_rep USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE ROW POLICY r_tenant ON default.orders AS RESTRICTIVE FOR ALL USING (tenant_id = 'T1')",
        "CREATE COLUMN POLICY c_phone_all ON default.orders.phone FOR ALL MASK PHONE",
        "CREATE COLUMN POLICY c_phone_hr ON default.orders.phone FOR ROLE hr_clear ALLOW",
        "CREATE COLUMN POLICY c_cost_all ON default.orders.cost FOR ALL DENY",
        "CREATE COLUMN POLICY c_email_all ON default.orders.email FOR ALL MASK EMAIL",
        "CREATE COLUMN POLICY c_hash_all ON default.orders.ssn FOR ALL MASK HASH",
        "CREATE COLUMN POLICY c_null_all ON default.orders.secret FOR ALL MASK NULL",
        "CREATE COLUMN POLICY c_redact_all ON default.orders.note FOR ALL MASK REDACT",
        "CREATE COLUMN POLICY c_expr_all ON default.orders.bonus FOR ALL MASK EXPR (CASE WHEN bonus > 100 THEN 100 ELSE bonus END)",
    ] {
        mgr.try_execute_admin_sql("admin", "default", sql)
            .unwrap()
            .unwrap();
    }
    assert!(
        mgr.try_execute_admin_sql(
            "admin",
            "default",
            "CREATE ROW POLICY r_sales ON default.orders FOR ALL USING (1=1)"
        )
        .is_err()
    );
    assert!(
        mgr.try_execute_admin_sql(
            "admin",
            "default",
            "CREATE COLUMN POLICY c_cost_all ON default.orders.cost FOR ALL DENY"
        )
        .is_err()
    );

    // Inspect SHOW RUSTSQL USERS / ROLES / GRANTS / POLICIES.
    let (_, _, user_rows) = extract_rows(
        mgr.try_execute_admin_sql("admin", "default", "SHOW RUSTSQL USERS")
            .unwrap()
            .unwrap(),
    );
    assert!(user_rows.len() >= 5);
    let (_, _, role_rows) = extract_rows(
        mgr.try_execute_admin_sql("admin", "default", "SHOW RUSTSQL ROLES")
            .unwrap()
            .unwrap(),
    );
    assert_eq!(role_rows.len(), 2);
    let (_, _, grant_rows) = extract_rows(
        mgr.try_execute_admin_sql("admin", "default", "SHOW RUSTSQL GRANTS FOR ROLE sales_rep")
            .unwrap()
            .unwrap(),
    );
    assert_eq!(grant_rows.len(), 1);
    let (_, _, pol_rows) = extract_rows(
        mgr.try_execute_admin_sql("admin", "default", "SHOW RUSTSQL POLICIES ON default.orders")
            .unwrap()
            .unwrap(),
    );
    assert_eq!(pol_rows.len(), 10);

    // Snapshot semantics: precedence, RLS merge, DumpDb/CDC gates, impersonation.
    let snap = mgr.snapshot();
    assert!(snap.can_access_db("emp_1", "default"));
    assert!(!snap.can_access_db("emp_1", "other_db"));
    assert!(snap.has_table_privilege("emp_1", "default", "orders", PRIV_SELECT));
    assert!(!snap.has_table_privilege("emp_1", "default", "orders", PRIV_INSERT));
    assert!(!snap.has_table_privilege("emp_1", "default", "secret_tbl", PRIV_SELECT));
    assert!(snap.has_table_privilege("wr_restricted", "default", "orders", PRIV_UPDATE));
    // Role `hr_clear` ALLOW beats `ALL` MASK PHONE -> None (unmasked plaintext).
    assert_eq!(
        snap.effective_column_action("emp_1", "default", "orders", "phone"),
        None
    );
    assert_eq!(
        snap.effective_column_action("emp_1", "default", "orders", "cost"),
        Some(ColumnPolicyAction::Deny)
    );
    // Restrictive policy AND-ed onto permissive policy.
    let rls = snap
        .effective_row_filter("emp_1", "default", "orders")
        .unwrap();
    assert!(rls.contains("dept_id = CURRENT_ATTR('dept_id')"));
    assert!(rls.contains("AND (tenant_id = 'T1')"));
    // User matching NO permissive policy on RLS-protected table -> fail-closed `1 = 0`.
    assert_eq!(
        snap.effective_row_filter("wr_restricted", "default", "orders")
            .as_deref(),
        Some("1 = 0")
    );
    // DumpDb & CDC blocked when RLS/CLS applies; allowed for admin.
    assert!(snap.can_dump_db("admin", "default"));
    assert!(!snap.can_dump_db("emp_1", "default"));
    assert!(snap.can_cdc_db("admin", "default", &[]));
    assert!(!snap.can_cdc_db("emp_1", "default", &["orders".to_string()]));

    // Impersonation validation.
    assert!(mgr.validate_impersonation("svc_api", "emp_1").is_ok());
    assert!(mgr.validate_impersonation("admin", "emp_1").is_ok());
    assert!(mgr.validate_impersonation("emp_1", "svc_api").is_err());
    assert!(mgr.validate_impersonation("svc_api", "no_such").is_err());

    // ALTER USER DISABLE blocks auth + impersonation target; ENABLE restores.
    mgr.try_execute_admin_sql("admin", "default", "ALTER USER emp_1 DISABLE")
        .unwrap();
    assert!(mgr.find_user_for_auth("emp_1").is_none());
    assert!(mgr.validate_impersonation("svc_api", "emp_1").is_err());
    mgr.try_execute_admin_sql(
        "admin",
        "default",
        "ALTER USER emp_1 IDENTIFIED BY 'pw1_new' ENABLE",
    )
    .unwrap();
    assert!(mgr.find_user_for_auth("emp_1").is_some());

    // Partial REVOKE + full REVOKE + DROP ATTRIBUTE + DROP POLICY + DROP ROLE + DROP USER.
    mgr.try_execute_admin_sql(
        "admin",
        "default",
        "REVOKE INSERT, UPDATE ON default.orders FROM USER wr_restricted",
    )
    .unwrap();
    assert!(
        mgr.snapshot()
            .has_table_privilege("wr_restricted", "default", "orders", PRIV_DELETE)
    );
    assert!(
        !mgr.snapshot()
            .has_table_privilege("wr_restricted", "default", "orders", PRIV_INSERT)
    );
    mgr.try_execute_admin_sql("admin", "default", "DROP USER ATTRIBUTE emp_1 region")
        .unwrap();
    assert_eq!(mgr.snapshot().attr_for("emp_1", "region"), None);

    // Persistence across SecurityManager restart.
    drop(mgr);
    let mgr2 = SecurityManager::open(dir.path(), &cfg.users).unwrap();
    let snap2 = mgr2.snapshot();
    assert!(snap2.user("emp_1").is_some());
    assert_eq!(snap2.attr_for("emp_1", "dept_id"), Some("D01"));
    assert!(snap2.roles.contains_key("sales_rep"));
    assert_eq!(
        snap2.effective_column_action("emp_1", "default", "orders", "cost"),
        Some(ColumnPolicyAction::Deny)
    );

    // Cleanup DDL + IF EXISTS + error when missing.
    mgr2.try_execute_admin_sql("admin", "default", "DROP ROW POLICY r_tenant ON default.orders")
        .unwrap();
    assert!(
        mgr2.try_execute_admin_sql("admin", "default", "DROP ROW POLICY r_tenant ON default.orders")
            .is_err()
    );
    mgr2.try_execute_admin_sql(
        "admin",
        "default",
        "DROP ROW POLICY IF EXISTS r_tenant ON default.orders",
    )
    .unwrap();
    mgr2.try_execute_admin_sql(
        "admin",
        "default",
        "DROP COLUMN POLICY c_cost_all ON default.orders.cost",
    )
    .unwrap();
    mgr2.try_execute_admin_sql("admin", "default", "REVOKE ROLE hr_clear FROM emp_1")
        .unwrap();
    mgr2.try_execute_admin_sql("admin", "default", "DROP ROLE hr_clear")
        .unwrap();
    mgr2.try_execute_admin_sql("admin", "default", "DROP USER wr_restricted")
        .unwrap();
    assert!(mgr2.snapshot().user("wr_restricted").is_none());

    // Session auth command parser edge cases.
    assert_eq!(
        admin::parse_session_auth_command("SET SESSION AUTHORIZATION 'emp_1'"),
        Some(admin::SessionAuthCommand::SetAuthorization("emp_1".into()))
    );
    assert_eq!(
        admin::parse_session_auth_command("SET SESSION AUTHORIZATION = 'EMP_1';"),
        Some(admin::SessionAuthCommand::SetAuthorization("emp_1".into()))
    );
    assert_eq!(
        admin::parse_session_auth_command("SET SESSION AUTHORIZATION DEFAULT"),
        Some(admin::SessionAuthCommand::ResetAuthorization)
    );
    assert_eq!(
        admin::parse_session_auth_command("RESET SESSION AUTHORIZATION"),
        Some(admin::SessionAuthCommand::ResetAuthorization)
    );
    assert_eq!(admin::parse_session_auth_command("SELECT 1"), None);
}

#[tokio::test]
async fn governance_rewrite_rls_cls_views_olap_and_bypass_defense() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");

    // 1. Seed physical tables + scope mapping table + shared views (including nested & aliased).
    for sql in [
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, rep_account TEXT, phone TEXT, email TEXT, cost_amt REAL, order_amt REAL)",
        "CREATE TABLE dim_dept (dept_id TEXT PRIMARY KEY, dept_name TEXT)",
        "CREATE TABLE _user_dept_scope (emp_no TEXT, dept_id TEXT)",
        "CREATE TABLE public_metrics (id INTEGER PRIMARY KEY, val INTEGER)",
        "INSERT INTO dim_dept VALUES ('D01', 'Sales-East'), ('D02', 'Sales-West'), ('D03', 'Sales-North')",
        "INSERT INTO _user_dept_scope VALUES ('emp_d1', 'D01'), ('emp_d2', 'D02'), ('hr_d1', 'D01')",
        "INSERT INTO dwd_orders VALUES \
            (1, 'D01', 'emp_d1', '13812345678', 'alice@xjjk.com', 50.0, 100.0),\
            (2, 'D01', 'emp_d1', '12345', 'badmail', 80.0, 200.0),\
            (3, 'D01', 'emp_d1', NULL, NULL, 10.0, 50.0),\
            (4, 'D02', 'emp_d2', '13987654321', 'bob@xjjk.com', 120.0, 400.0),\
            (5, 'D03', 'emp_d3', '13700001111', 'carol@xjjk.com', 200.0, 800.0)",
        "INSERT INTO public_metrics VALUES (1, 42)",
        "CREATE VIEW v_dept_orders AS SELECT o.id, o.dept_id, d.dept_name, o.phone, o.email, o.order_amt FROM dwd_orders o JOIN dim_dept d ON o.dept_id = d.dept_id",
        "CREATE VIEW v_dept_summary AS SELECT dept_name, SUM(order_amt) AS total_amt FROM v_dept_orders GROUP BY dept_name",
        "CREATE VIEW v_aliased(oid, amt) AS SELECT id, order_amt FROM dwd_orders",
        "CREATE VIEW v_cyc1 AS SELECT * FROM v_cyc2",
        "CREATE VIEW v_cyc2 AS SELECT * FROM v_cyc1",
        "OPTIMIZE TABLE dwd_orders",
        "OPTIMIZE TABLE dim_dept",
        "OPTIMIZE TABLE _user_dept_scope",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    // 2. Configure dynamic users, roles, table/view RBAC, RLS (SECURITY DEFINER), and CLS/masking.
    for sql in [
        "CREATE USER emp_d1 IDENTIFIED BY 'p1'",
        "CREATE USER emp_d2 IDENTIFIED BY 'p2'",
        "CREATE USER hr_d1 IDENTIFIED BY 'p3'",
        "CREATE USER emp_norole IDENTIFIED BY 'p4'",
        "CREATE USER rw_gov IDENTIFIED BY 'p5' ROLE readwrite",
        "CREATE ROLE sales_rep",
        "CREATE ROLE hr_viewer",
        "GRANT ROLE sales_rep TO emp_d1",
        "GRANT ROLE sales_rep TO emp_d2",
        "GRANT ROLE sales_rep TO hr_d1",
        "GRANT ROLE hr_viewer TO hr_d1",
        "GRANT SELECT ON default.dwd_orders TO ROLE sales_rep",
        "GRANT SELECT ON default.v_dept_orders TO ROLE sales_rep",
        "GRANT SELECT ON default.v_dept_summary TO ROLE sales_rep",
        "GRANT SELECT ON default.v_aliased TO ROLE sales_rep",
        "GRANT SELECT ON default.v_cyc1 TO ROLE sales_rep",
        "GRANT SELECT ON default.dwd_orders TO USER emp_norole",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.dwd_orders TO USER rw_gov",
        "CREATE ROW POLICY rls_orders_scope ON default.dwd_orders FOR ROLE sales_rep USING (dept_id IN (SELECT dept_id FROM _user_dept_scope WHERE emp_no = CURRENT_USER()))",
        "CREATE COLUMN POLICY cls_cost_deny ON default.dwd_orders.cost_amt FOR ALL DENY",
        "CREATE COLUMN POLICY cls_phone_mask ON default.dwd_orders.phone FOR ALL MASK PHONE",
        "CREATE COLUMN POLICY cls_phone_hr ON default.dwd_orders.phone FOR ROLE hr_viewer ALLOW",
        "CREATE COLUMN POLICY cls_email_mask ON default.dwd_orders.email FOR ALL MASK EMAIL",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    let emp1 = SessionAuthContext::new("emp_d1");
    let emp2 = SessionAuthContext::new("emp_d2");
    let hr1 = SessionAuthContext::new("hr_d1");
    let norole = SessionAuthContext::new("emp_norole");
    let rw_gov = SessionAuthContext::new("rw_gov");

    // 3. SELECT * on physical table: OLAP engine + only D01 rows + cost_amt omitted + phone/email masked!
    let (eng, cols, rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp1,
            "/*+ ENGINE(OLAP) */ SELECT * FROM dwd_orders ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(eng, EngineKind::Olap, "RLS + CLS query must execute on OLAP engine");
    assert!(
        !cols.iter().any(|c| c.eq_ignore_ascii_case("cost_amt")),
        "DENY column cost_amt must be omitted from SELECT *, got {cols:?}"
    );
    assert_eq!(rows.len(), 3, "emp_d1 must only see 3 D01 rows");
    let phone_idx = cols.iter().position(|c| c == "phone").unwrap();
    let email_idx = cols.iter().position(|c| c == "email").unwrap();
    assert_eq!(rows[0][phone_idx], SqlValue::Text("138****5678".into()));
    assert_eq!(rows[0][email_idx], SqlValue::Text("a***@xjjk.com".into()));
    assert_eq!(rows[1][phone_idx], SqlValue::Text("***".into()));
    assert_eq!(rows[1][email_idx], SqlValue::Text("***".into()));
    assert_eq!(rows[2][phone_idx], SqlValue::Null);
    assert_eq!(rows[2][email_idx], SqlValue::Null);

    // 4. `OR 1=1` injection CANNOT bypass inner RLS!
    let (_, _, inj_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp1,
            "SELECT COUNT(*) FROM dwd_orders WHERE 1 = 1 OR dept_id = 'D02' OR dept_id = 'D03'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(inj_rows[0][0], SqlValue::Integer(3));

    // 5. Masked-column WHERE side-channel probing CANNOT leak raw plaintext!
    let (_, _, probe_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp1,
            "SELECT COUNT(*) FROM dwd_orders WHERE phone LIKE '1381234%'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        probe_rows[0][0],
        SqlValue::Integer(0),
        "WHERE on masked column must match masked output, never raw plaintext"
    );

    // 6. Explicit DENY column references fail in SELECT, WHERE, GROUP BY, HAVING, ORDER BY!
    for deny_sql in [
        "SELECT cost_amt FROM dwd_orders",
        "SELECT o.cost_amt FROM dwd_orders o",
        "SELECT id FROM dwd_orders WHERE cost_amt > 10",
        "SELECT id FROM dwd_orders ORDER BY cost_amt DESC",
        "SELECT cost_amt, COUNT(*) FROM dwd_orders GROUP BY cost_amt",
    ] {
        let err = mgr
            .execute_for_user("default", 2, &emp1, deny_sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RustSqlError::Permission(_)),
            "DENY column query `{deny_sql}` must fail with Permission, got {err:?}"
        );
    }

    // 7. Shared View OLAP Expansion + Base-Table RLS/CLS Inheritance!
    // emp_d1 has SELECT ONLY on v_dept_orders (NOT on dim_dept or _user_dept_scope!).
    let (v_eng, _, v_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp1,
            "/*+ ENGINE(OLAP) */ SELECT dept_name, SUM(order_amt), MIN(phone) FROM v_dept_orders GROUP BY dept_name",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        v_eng,
        EngineKind::Olap,
        "shared view query must expand to physical tables and run on OLAP"
    );
    assert_eq!(v_rows.len(), 1);
    assert_eq!(v_rows[0][0], SqlValue::Text("Sales-East".into()));
    assert_eq!(v_rows[0][1], SqlValue::Real(350.0));
    assert_eq!(v_rows[0][2], SqlValue::Text("***".into())); // '***' < '138****5678'

    // Nested view v_dept_summary for emp_d2 sees only Sales-West (400.0).
    let (ns_eng, _, ns_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            3,
            &emp2,
            "/*+ ENGINE(OLAP) */ SELECT dept_name, total_amt FROM v_dept_summary",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(ns_eng, EngineKind::Olap);
    assert_eq!(ns_rows.len(), 1);
    assert_eq!(ns_rows[0][0], SqlValue::Text("Sales-West".into()));
    assert_eq!(ns_rows[0][1], SqlValue::Real(400.0));

    // Aliased view v_aliased(oid, amt) preserves column aliases and RLS.
    let (_, a_cols, a_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp1,
            "SELECT oid, amt FROM v_aliased ORDER BY oid",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(a_cols, vec!["oid", "amt"]);
    assert_eq!(a_rows.len(), 3);

    // Cyclic views rejected cleanly without stack overflow.
    assert!(
        mgr.execute_for_user(
            "default",
            2,
            &emp1,
            "SELECT * FROM v_cyc1",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .is_err()
    );

    // 8. Role exemption (hr_d1 sees plaintext phone, still denied cost_amt, still D01 only).
    let (_, _, hr_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            4,
            &hr1,
            "SELECT id, phone FROM dwd_orders WHERE id = 1",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(hr_rows.len(), 1);
    assert_eq!(hr_rows[0][1], SqlValue::Text("13812345678".into()));

    // 9. Fail-closed RLS: emp_norole matches NO permissive policy -> 0 rows.
    let (_, _, zero_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            5,
            &norole,
            "SELECT COUNT(*) FROM dwd_orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(zero_rows[0][0], SqlValue::Integer(0));

    // 10. Bypass attempts: ungranted table, system catalog, EXPLAIN, PRAGMA, writes on RLS table,
    // DDL, PREPARE probe, multi-statement injection.
    for attack in [
        "SELECT * FROM _user_dept_scope",
        "SELECT * FROM dim_dept",
        "SELECT name FROM sqlite_master",
        "EXPLAIN SELECT * FROM dwd_orders",
        "PRAGMA table_info(dwd_orders)",
        "PRAGMA table_list",
        "SELECT 1; SELECT * FROM _user_dept_scope",
    ] {
        let err = mgr
            .execute_for_user("default", 2, &emp1, attack, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RustSqlError::Permission(_)),
            "attack `{attack}` must be denied, got {err:?}"
        );
    }

    // Write & DDL attempts on RLS/CLS protected table by non-admin readwrite user fail closed.
    for write_attack in [
        "INSERT INTO dwd_orders VALUES (99, 'D01', 'rw_gov', '138', 'x@y.com', 1.0, 2.0)",
        "UPDATE dwd_orders SET order_amt = 1 WHERE id = 1",
        "DELETE FROM dwd_orders WHERE id = 1",
        "CREATE TABLE rogue_tbl (id INT)",
    ] {
        let err = mgr
            .execute_for_user(
                "default",
                6,
                &rw_gov,
                write_attack,
                QueryParams::None,
                EngineHint::Auto,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, RustSqlError::Permission(_)),
            "restricted write `{write_attack}` must fail, got {err:?}"
        );
    }

    // PREPARE governance: blocks ungranted table & DENY col, omits DENY col from SELECT * metadata.
    assert!(
        mgr.prepare_for_user("default", &emp1, "SELECT * FROM _user_dept_scope")
            .await
            .is_err()
    );
    assert!(
        mgr.prepare_for_user("default", &emp1, "SELECT cost_amt FROM dwd_orders")
            .await
            .is_err()
    );
    let (pc, pcols) = mgr
        .prepare_for_user("default", &emp1, "SELECT * FROM dwd_orders WHERE id = ?")
        .await
        .unwrap();
    assert_eq!(pc, 1);
    assert!(!pcols.iter().any(|c| c.name.eq_ignore_ascii_case("cost_amt")));

    // SHOW RUSTSQL TABLES hides ungranted tables.
    let (_, _, tbl_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp1,
            "SHOW RUSTSQL TABLES",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    let visible_tbls: Vec<&str> = tbl_rows
        .iter()
        .filter_map(|r| r.first().and_then(|v| v.as_str()))
        .collect();
    assert_eq!(visible_tbls, vec!["dwd_orders"]);

    // Admin still sees ALL 5 rows + raw cost_amt + raw phone!
    let (_, adm_cols, adm_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            1,
            &admin,
            "SELECT id, cost_amt, phone FROM dwd_orders ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(adm_cols, vec!["id", "cost_amt", "phone"]);
    assert_eq!(adm_rows.len(), 5);
    assert_eq!(adm_rows[0][1], SqlValue::Real(50.0));
    assert_eq!(adm_rows[0][2], SqlValue::Text("13812345678".into()));

    // Legacy bootstrap user with no table grants still reads unprotected public_metrics cleanly.
    let legacy = SessionAuthContext::new("legacy_ro");
    let (_, _, pub_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            7,
            &legacy,
            "SELECT val FROM public_metrics",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(pub_rows[0][0], SqlValue::Integer(42));

    mgr.shutdown().await;
}

#[test]
fn admin_sql_parser_edge_cases_alter_user_unqualified_grantees_and_syntax_errors() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        users: vec![UserConfig {
            username: "admin".into(),
            password_hash: hash_password("adm"),
            role: UserRole::Admin,
            databases: vec!["*".into()],
        }],
        ..Config::default()
    };
    let mgr = SecurityManager::open(dir.path(), &cfg.users).unwrap();

    // Comments, escaped quotes, unqualified db.table, unqualified grantee, ALTER USER full options,
    // IF EXISTS / IF NOT EXISTS idempotency.
    let hash_pw = hash_password("hashed_pw");
    let create_with_hash = format!(
        "-- leading comment\n/* block comment */ CREATE USER IF NOT EXISTS u_edge IDENTIFIED BY HASH '{hash_pw}' ROLE readonly DATABASES ('default', 'bi')"
    );
    let alter_full = format!(
        "ALTER USER u_edge IDENTIFIED BY HASH '{hash_pw}' ROLE readwrite DATABASES ('default', '*') ALLOW IMPERSONATE ENABLE"
    );
    for sql in [
        create_with_hash.as_str(),
        &alter_full,
        "ALTER USER u_edge DENY IMPERSONATE DISABLE",
        "ALTER USER u_edge ENABLE",
        "SET USER ATTRIBUTE u_edge label = 'O''Reilly'",
        "CREATE ROLE r_edge",
        // Unqualified grantee matching unique user or unique role + unqualified table/col names.
        "GRANT SELECT, INSERT, UPDATE, DELETE ON orders TO u_edge",
        "GRANT SELECT ON orders TO r_edge",
        "REVOKE INSERT ON orders FROM u_edge",
        "CREATE COLUMN POLICY cp_unqual ON orders.phone FOR r_edge MASK PHONE",
        "CREATE ROW POLICY rp_unqual ON orders FOR u_edge USING (dept_id = CURRENT_ATTR('label'))",
        "DROP ROW POLICY IF EXISTS rp_missing ON orders",
        "DROP ROW POLICY IF EXISTS rp_unqual ON orders",
        "DROP COLUMN POLICY IF EXISTS cp_missing ON orders.phone",
        "DROP COLUMN POLICY IF EXISTS cp_unqual ON orders.phone",
        "DROP ROLE IF EXISTS r_missing",
        "DROP USER IF EXISTS u_missing",
        // Ambiguous grantee test setup: user & role with identical name `clash`.
        "CREATE USER clash IDENTIFIED BY 'pw'",
        "CREATE ROLE clash",
    ] {
        mgr.try_execute_admin_sql("admin", "default", sql)
            .unwrap_or_else(|e| panic!("expected admin SQL to succeed: `{sql}`, got {e:?}"))
            .unwrap();
    }

    assert_eq!(
        mgr.snapshot()
            .user_attrs
            .get("u_edge")
            .and_then(|m| m.get("label"))
            .map(String::as_str),
        Some("O'Reilly")
    );
    assert!(!mgr.snapshot().user("u_edge").unwrap().can_impersonate);

    // Exhaustive syntax & validation error paths (fail-fast).
    for bad_sql in [
        "GRANT SELECT ON orders TO clash",
        "GRANT SELECT ON orders TO ghost_grantee",
        "GRANT SELECT ON orders TO ROLE ghost_role",
        "GRANT SELECT ON orders TO USER ghost_user",
        "GRANT ON orders TO USER u_edge",
        "GRANT SELECT ON orders FROM USER u_edge",
        "REVOKE SELECT ON orders TO USER u_edge",
        "GRANT ROLE r_edge FROM u_edge",
        "REVOKE ROLE r_edge TO u_edge",
        "CREATE USER u_bad_tok IDENTIFIED BY 'x' BOGUS",
        "CREATE USER u_bad_db IDENTIFIED BY 'x' DATABASES default",
        "CREATE USER u_unterm IDENTIFIED BY 'unterminated",
        "CREATE USER u_unterm_db IDENTIFIED BY 'x' DATABASES ('default'",
        "ALTER USER u_edge BOGUS",
        "ALTER USER u_edge ROLE",
        "SET USER ATTRIBUTE u_edge only_key",
        "DROP USER ATTRIBUTE u_edge",
        "CREATE ROW POLICY p_no_on orders FOR ALL USING (1=1)",
        "CREATE ROW POLICY p_no_for ON orders USING (1=1)",
        "CREATE ROW POLICY p_no_using ON orders FOR ALL (1=1)",
        "CREATE ROW POLICY p_unbal ON orders FOR ALL USING ((1=1)",
        "CREATE ROW POLICY p_trail ON orders FOR ALL USING (1=1) EXTRA",
        "CREATE ROW POLICY p_bad_expr ON orders FOR ALL USING (1 == == 2)",
        "CREATE COLUMN POLICY c_no_dot ON orders FOR ALL DENY",
        "CREATE COLUMN POLICY c_no_on orders.phone FOR ALL DENY",
        "CREATE COLUMN POLICY c_no_for ON orders.phone DENY",
        "CREATE COLUMN POLICY c_trail ON orders.phone FOR ALL MASK EXPR ('x') EXTRA",
        "CREATE COLUMN POLICY c_bad_expr ON orders.phone FOR ALL MASK EXPR (SELECT + *)",
        "DROP ROW POLICY missing_no_on",
        "DROP COLUMN POLICY missing_no_on",
    ] {
        assert!(
            mgr.try_execute_admin_sql("admin", "default", bad_sql)
                .is_err(),
            "expected malformed SQL to fail: `{bad_sql}`"
        );
    }

    // Exercise `parse_session_auth_command` edge cases.
    assert_eq!(
        admin::parse_session_auth_command("SET SESSION AUTHORIZATION = 'u_edge'"),
        Some(admin::SessionAuthCommand::SetAuthorization("u_edge".into()))
    );
    assert_eq!(
        admin::parse_session_auth_command("SET SESSION AUTHORIZATION DEFAULT"),
        Some(admin::SessionAuthCommand::ResetAuthorization)
    );
    assert_eq!(
        admin::parse_session_auth_command("SET SESSION AUTHORIZATION 'a' 'b'"),
        None
    );
    assert_eq!(
        admin::parse_session_auth_command("SET SESSION AUTHORIZATION 'a'; SELECT 1"),
        None
    );
}

#[tokio::test]
async fn rewrite_complex_sql_ctes_joins_unions_subqueries_dml_all_masks_and_view_policies() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.users = vec![UserConfig {
        username: "admin".into(),
        password_hash: hash_password("adm"),
        role: UserRole::Admin,
        databases: vec!["*".into()],
    }];
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");

    for sql in [
        "CREATE TABLE dwd_emp (id INT PRIMARY KEY, dept_id TEXT, phone TEXT, email TEXT, ssn TEXT, secret TEXT, note TEXT, bonus REAL, salary REAL)",
        "CREATE TABLE dim_dept (dept_id TEXT PRIMARY KEY, dept_name TEXT)",
        "CREATE TABLE user_notes (id INT PRIMARY KEY, body TEXT)",
        "CREATE TABLE locked_tbl (id INT PRIMARY KEY, v TEXT)",
        "INSERT INTO dim_dept VALUES ('D01', 'East'), ('D02', 'West')",
        "INSERT INTO dwd_emp VALUES \
            (1, 'D01', '13811112222', 'alice@corp.com', 'SSN-1', 'top', 'n1', 250.0, 9000.0),\
            (2, 'D01', '138', 'noat', 'SSN-2', 'top2', 'n2', 50.0, 7000.0),\
            (3, 'D02', '13933334444', 'bob@corp.com', 'SSN-3', 'top3', 'n3', 300.0, 8000.0)",
        "CREATE VIEW v_emp_dept (eid, edept, dname, ephone) AS SELECT e.id, e.dept_id, d.dept_name, e.phone FROM dwd_emp e JOIN dim_dept d ON e.dept_id = d.dept_id",
        "CREATE VIEW v_cyc_a AS SELECT * FROM v_cyc_b",
        "CREATE VIEW v_cyc_b AS SELECT * FROM v_cyc_a",
        "OPTIMIZE TABLE dwd_emp",
        "OPTIMIZE TABLE dim_dept",
        "CREATE USER rw_analyst IDENTIFIED BY 'pw' ROLE readwrite",
        "SET USER ATTRIBUTE rw_analyst dept_id = 'D01'",
        "CREATE ROLE mask_role",
        "GRANT ROLE mask_role TO rw_analyst",
        "GRANT SELECT ON default.dwd_emp TO ROLE mask_role",
        "GRANT SELECT ON default.v_emp_dept TO ROLE mask_role",
        "GRANT SELECT ON default.v_cyc_a TO ROLE mask_role",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.user_notes TO USER rw_analyst",
        "CREATE ROW POLICY p_emp_dept ON default.dwd_emp FOR ROLE mask_role USING (dept_id = CURRENT_ATTR('dept_id'))",
        // Row policy attached directly on a VIEW!
        "CREATE ROW POLICY p_view_id ON default.v_emp_dept FOR ROLE mask_role USING (eid = 1)",
        // Exercise ALL column mask modes + DENY + ALLOW override.
        "CREATE COLUMN POLICY c_phone ON default.dwd_emp.phone FOR ALL MASK PHONE",
        "CREATE COLUMN POLICY c_email ON default.dwd_emp.email FOR ALL MASK EMAIL",
        "CREATE COLUMN POLICY c_ssn ON default.dwd_emp.ssn FOR ALL MASK HASH",
        "CREATE COLUMN POLICY c_secret ON default.dwd_emp.secret FOR ALL MASK NULL",
        "CREATE COLUMN POLICY c_note ON default.dwd_emp.note FOR ALL MASK REDACT",
        "CREATE COLUMN POLICY c_bonus ON default.dwd_emp.bonus FOR ALL MASK EXPR (CASE WHEN bonus > 100 THEN 100.0 ELSE bonus END)",
        "CREATE COLUMN POLICY c_salary ON default.dwd_emp.salary FOR ALL DENY",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_or_else(|e| panic!("setup failed `{sql}`: {e:?}"));
    }

    let u = SessionAuthContext {
        auth_user: "admin".into(),
        effective_user: "rw_analyst".into(),
    };

    // 1. All 6 mask actions + DENY verified on real SQLite & OLAP execution.
    for hint in [EngineHint::Sqlite, EngineHint::Olap] {
        let (_, cols, rows) = extract_rows(
            mgr.execute_for_user(
                "default",
                2,
                &u,
                "-- comment\n/* block */ SELECT * FROM dwd_emp ORDER BY id",
                QueryParams::None,
                hint,
            )
            .await
            .unwrap(),
        );
        assert!(!cols.iter().any(|c| c == "salary"));
        assert_eq!(rows.len(), 2);
        // Row 1: normal phone/email/hash/null/redact/expr(capped at 100)
        assert_eq!(rows[0][2], SqlValue::Text("138****2222".into()));
        assert_eq!(rows[0][3], SqlValue::Text("a***@corp.com".into()));
        match &rows[0][4] {
            SqlValue::Text(h) => assert_eq!(h.len(), 32, "MD5 hash expected, got {h}"),
            other => panic!("expected MD5 text, got {other:?}"),
        }
        assert_eq!(rows[0][5], SqlValue::Null);
        assert_eq!(rows[0][6], SqlValue::Text("***".into()));
        assert_eq!(rows[0][7], SqlValue::Real(100.0));
        // Row 2: short phone & email without '@' fallback to '***', bonus <= 100 preserved.
        assert_eq!(rows[1][2], SqlValue::Text("***".into()));
        assert_eq!(rows[1][3], SqlValue::Text("***".into()));
        assert_eq!(rows[1][7], SqlValue::Real(50.0));
    }

    // 2. View with explicit column aliases + view-level ROW POLICY (`eid = 1`).
    let (_, vcols, vrows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &u,
            "SELECT eid, dname, ephone FROM v_emp_dept ORDER BY eid",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(vcols, vec!["eid", "dname", "ephone"]);
    assert_eq!(vrows.len(), 1);
    assert_eq!(vrows[0][0], SqlValue::Integer(1));
    assert_eq!(vrows[0][1], SqlValue::Text("East".into()));
    assert_eq!(vrows[0][2], SqlValue::Text("138****2222".into()));

    // 3. CTEs, JOINs (INNER, LEFT, NestedJoin), UNION ALL, expression subqueries.
    let (_, _, cte_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &u,
            "WITH c1 AS (SELECT id, phone FROM dwd_emp), \
             c2 AS (SELECT eid AS id, ephone AS phone FROM v_emp_dept) \
             SELECT c1.id, c1.phone FROM c1 LEFT JOIN c2 ON c1.id = c2.id \
             UNION ALL \
             SELECT id, phone FROM dwd_emp WHERE id IN (SELECT eid FROM v_emp_dept) AND EXISTS (SELECT 1 FROM v_emp_dept)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(cte_rows.len(), 3);
    assert!(cte_rows.iter().all(|r| matches!(&r[1], SqlValue::Text(s) if s == "138****2222" || s == "***")));

    // Parenthesized `SetExpr::Query` rewritten cleanly (supported by OLAP / generic SQL parsers).
    let (_, _, paren_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &u,
            "SELECT * FROM (SELECT id, phone FROM dwd_emp) sub ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(paren_rows.len(), 2);

    // NestedJoin + scalar subquery.
    let (_, _, nj_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &u,
            "SELECT a.id, (SELECT COUNT(*) FROM dwd_emp) AS cnt \
             FROM (dwd_emp a INNER JOIN v_emp_dept b ON a.id = b.eid)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(nj_rows.len(), 1);
    assert_eq!(nj_rows[0][0], SqlValue::Integer(1));
    assert_eq!(nj_rows[0][1], SqlValue::Integer(2));

    // 4. Denied column blocked in JOIN ON, GROUP BY, HAVING, ORDER BY, and subquery!
    for leak_sql in [
        "SELECT a.id FROM dwd_emp a JOIN dwd_emp b ON a.salary = b.salary",
        "SELECT dept_id FROM dwd_emp GROUP BY dept_id, salary",
        "SELECT dept_id FROM dwd_emp GROUP BY dept_id HAVING MAX(salary) > 1",
        "SELECT id FROM dwd_emp ORDER BY salary DESC",
        "SELECT id FROM dwd_emp WHERE id IN (SELECT id FROM dwd_emp WHERE salary > 1)",
        "SELECT *** INVALID SYNTAX",
    ] {
        let err = mgr
            .execute_for_user("default", 2, &u, leak_sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RustSqlError::Permission(_)),
            "expected Permission error for `{leak_sql}`, got {err:?}"
        );
    }

    // Cyclic view expansion must fail cleanly with a Protocol error (never stack overflow).
    let cyc_err = mgr
        .execute_for_user(
            "default",
            2,
            &u,
            "SELECT * FROM v_cyc_a",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(cyc_err, RustSqlError::Protocol(_)),
        "expected Protocol error for cyclic view, got {cyc_err:?}"
    );

    // 5. DML on granted unprotected table (`user_notes`) reading governed table via INSERT..SELECT,
    // UPDATE..WHERE subquery, DELETE..WHERE subquery + SESSION_USER()/CURRENT_ATTR(missing).
    mgr.execute_for_user(
        "default",
        2,
        &u,
        "INSERT INTO user_notes (id, body) SELECT id, phone FROM dwd_emp",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, _, note_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &u,
            "SELECT id, body FROM user_notes ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(note_rows.len(), 2);
    assert_eq!(note_rows[0][1], SqlValue::Text("138****2222".into()));

    mgr.execute_for_user(
        "default",
        2,
        &u,
        "UPDATE user_notes SET body = SESSION_USER() || ':' || CURRENT_USER() || ':' || COALESCE(CURRENT_ATTR('missing_k'), 'none') WHERE id IN (SELECT eid FROM v_emp_dept)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, _, upd_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &u,
            "SELECT body FROM user_notes WHERE id = 1",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(upd_rows[0][0], SqlValue::Text("admin:rw_analyst:none".into()));

    mgr.execute_for_user(
        "default",
        2,
        &u,
        "DELETE FROM user_notes WHERE id IN (SELECT eid FROM v_emp_dept)",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, _, rem_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &u,
            "SELECT COUNT(*) FROM user_notes",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(rem_rows[0][0], SqlValue::Integer(1));

    // DML lacking write grant or reading ungranted table in subquery fails closed.
    for bad_dml in [
        "INSERT INTO locked_tbl VALUES (1, 'x')",
        "UPDATE locked_tbl SET v = 'y'",
        "DELETE FROM locked_tbl",
        "UPDATE user_notes SET body = 'x' WHERE id IN (SELECT id FROM locked_tbl)",
        "DELETE FROM user_notes WHERE id IN (SELECT id FROM locked_tbl)",
        "INSERT INTO user_notes SELECT id, v FROM locked_tbl",
    ] {
        assert!(
            matches!(
                mgr.execute_for_user("default", 2, &u, bad_dml, QueryParams::None, EngineHint::Auto)
                    .await
                    .unwrap_err(),
                RustSqlError::Permission(_)
            ),
            "DML `{bad_dml}` must be denied"
        );
    }

    // 6. Multi-statement session function folding for unrestricted admin.
    mgr.execute_for_user(
        "default",
        1,
        &admin,
        "INSERT INTO user_notes VALUES (10, CURRENT_USER()); INSERT INTO user_notes VALUES (11, SESSION_USER())",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, _, multi_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            1,
            &admin,
            "SELECT id, body FROM user_notes WHERE id IN (10, 11) ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(multi_rows.len(), 2);
    assert_eq!(multi_rows[0][1], SqlValue::Text("admin".into()));
    assert_eq!(multi_rows[1][1], SqlValue::Text("admin".into()));

    mgr.shutdown().await;
}

#[test]
fn replicated_admin_sql_idempotency_and_snapshot_roundtrip() {
    let dir1 = tempfile::tempdir().unwrap();
    let cfg1 = bootstrap_cfg(dir1.path());
    let mgr1 = SecurityManager::open(dir1.path(), &cfg1.users).unwrap();

    // Classification helpers: read vs mutation.
    assert!(admin::is_security_read_sql("SHOW RUSTSQL USERS"));
    assert!(admin::is_security_read_sql("SHOW RUSTSQL POLICIES ON default.orders"));
    assert!(!admin::is_security_mutation_sql("SHOW RUSTSQL USERS"));
    assert!(admin::is_security_mutation_sql("CREATE USER u1 IDENTIFIED BY 'pw'"));
    assert!(admin::is_security_mutation_sql("GRANT SELECT ON default.t TO USER u1"));
    assert!(!admin::is_security_read_sql("SHOW RUSTSQL USERS; SELECT 1"));

    // Apply replicated security admin mutations sequentially with Raft log indices.
    let replicated_steps = [
        (10u64, "CREATE ROLE r_cluster"),
        (11, "CREATE USER emp_c1 IDENTIFIED BY 'pw_c1'"),
        (12, "SET USER ATTRIBUTE emp_c1 dept_id = 'D09'"),
        (13, "GRANT ROLE r_cluster TO USER emp_c1"),
        (14, "GRANT SELECT ON default.orders TO ROLE r_cluster"),
        (
            15,
            "CREATE ROW POLICY p_c1 ON default.orders FOR ROLE r_cluster USING (dept_id = CURRENT_ATTR('dept_id'))",
        ),
        (
            16,
            "CREATE COLUMN POLICY c_c1 ON default.orders.phone FOR ALL MASK PHONE",
        ),
    ];
    for (idx, sql) in replicated_steps {
        mgr1.apply_replicated_admin_sql(idx, "default", sql, "admin", "admin")
            .unwrap();
    }

    // Crash-recovery replay of already-applied Raft indices must be 100% idempotent
    // (must NOT fail with "user already exists" or "role already exists").
    for (idx, sql) in replicated_steps {
        let res = mgr1
            .apply_replicated_admin_sql(idx, "default", sql, "admin", "admin")
            .unwrap();
        assert!(matches!(res, QueryResult::Exec { rows_affected: 0, .. }));
    }

    // Deterministic user error on a new index rolls back cleanly and advances watermark
    // so subsequent replay of that index stays idempotent.
    assert!(
        mgr1.apply_replicated_admin_sql(
            17,
            "default",
            "CREATE USER emp_c1 IDENTIFIED BY 'dup'",
            "admin",
            "admin"
        )
        .is_err()
    );
    let replay_err_idx = mgr1
        .apply_replicated_admin_sql(
            17,
            "default",
            "CREATE USER emp_c1 IDENTIFIED BY 'dup'",
            "admin",
            "admin",
        )
        .unwrap();
    assert!(matches!(
        replay_err_idx,
        QueryResult::Exec { rows_affected: 0, .. }
    ));

    // Export point-in-time snapshot from node 1 and install into a fresh node 2 with its own
    // local `rustsql.toml` bootstrap users.
    let dump = mgr1.export_for_snapshot().unwrap();

    let dir2 = tempfile::tempdir().unwrap();
    let boot2 = vec![UserConfig {
        username: "node2_boot_admin".into(),
        password_hash: hash_password("b2"),
        role: UserRole::Admin,
        databases: vec!["*".into()],
    }];
    let mgr2 = SecurityManager::open(dir2.path(), &boot2).unwrap();
    assert!(mgr2.snapshot().user("emp_c1").is_none());

    mgr2.replace_from_snapshot(dump.path()).unwrap();
    let snap2 = mgr2.snapshot();
    // Local bootstrap user preserved AND all replicated security catalog objects restored!
    assert!(snap2.user("node2_boot_admin").is_some_and(|u| u.is_bootstrap));
    assert!(snap2.user("emp_c1").is_some_and(|u| u.enabled && !u.is_bootstrap));
    assert_eq!(
        snap2
            .user_attrs
            .get("emp_c1")
            .and_then(|m| m.get("dept_id"))
            .map(String::as_str),
        Some("D09")
    );
    assert!(snap2.has_table_privilege("emp_c1", "default", "orders", PRIV_SELECT));
    assert!(snap2.effective_row_filter("emp_c1", "default", "orders").is_some());
    assert_eq!(
        snap2.effective_column_action("emp_c1", "default", "orders", "phone"),
        Some(ColumnPolicyAction::MaskPhone)
    );
    // Watermark `last_raft_index = 17` also carried over via snapshot!
    let skip_after_snap = mgr2
        .apply_replicated_admin_sql(
            16,
            "default",
            "CREATE COLUMN POLICY c_c1 ON default.orders.phone FOR ALL DENY",
            "admin",
            "admin",
        )
        .unwrap();
    assert!(matches!(
        skip_after_snap,
        QueryResult::Exec { rows_affected: 0, .. }
    ));
    assert_eq!(
        mgr2.snapshot()
            .effective_column_action("emp_c1", "default", "orders", "phone"),
        Some(ColumnPolicyAction::MaskPhone)
    );
}

#[tokio::test]
async fn enterprise_features_view_cls_role_hierarchy_attr_list_with_check_audit_self_pw_and_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.olap.min_rows_for_olap = 1;
    cfg.users = vec![UserConfig {
        username: "admin".into(),
        password_hash: hash_password("adm"),
        role: UserRole::Admin,
        databases: vec!["*".into()],
    }];
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");

    // 1. Setup schema, views (including explicit/computed projections referencing DENY base column),
    // nested role hierarchy, COMMENT metadata, multi-value attributes, and RLS WITH CHECK tables.
    for sql in [
        "CREATE TABLE dwd_orders (id INT PRIMARY KEY, dept_id TEXT, phone TEXT, cost_amt REAL, order_amt REAL)",
        "INSERT INTO dwd_orders VALUES \
            (1, 'D01', '13811112222', 40.0, 100.0),\
            (2, 'D02', '13922223333', 60.0, 200.0),\
            (3, 'D03', '13733334444', 80.0, 300.0)",
        "CREATE VIEW v_explicit AS SELECT id, dept_id, phone, cost_amt, order_amt - cost_amt AS profit, order_amt FROM dwd_orders",
        "CREATE VIEW v_sales_clean AS SELECT id, dept_id, phone, order_amt FROM dwd_orders",
        "CREATE TABLE tickets (id INT PRIMARY KEY, dept_id TEXT, status TEXT, title TEXT)",
        "INSERT INTO tickets VALUES (1, 'D01', 'open', 'seed-d1'), (2, 'D02', 'open', 'seed-d2')",
        "CREATE TABLE rls_readonly_tbl (id INT PRIMARY KEY, dept_id TEXT, val TEXT)",
        "INSERT INTO rls_readonly_tbl VALUES (1, 'D01', 'a')",
        "CREATE TABLE rls_cls_tbl (id INT PRIMARY KEY, dept_id TEXT, phone TEXT)",
        "INSERT INTO rls_cls_tbl VALUES (1, 'D01', '13800001111')",
        "CREATE TABLE temp_drop_me (id INT PRIMARY KEY, secret TEXT)",
        "OPTIMIZE TABLE dwd_orders",
        // Nested roles with COMMENT: r_base -> r_mid -> r_top
        "CREATE ROLE r_base COMMENT 'Base analyst role'",
        "CREATE ROLE r_mid COMMENT 'Mid role'",
        "CREATE ROLE r_top COMMENT 'Top role'",
        "GRANT ROLE r_base TO ROLE r_mid",
        "GRANT ROLE r_mid TO ROLE r_top",
        // Users with COMMENT
        "CREATE USER u_multi IDENTIFIED BY 'init_pw_1' ROLE readwrite COMMENT 'Multi-dept user'",
        "ALTER USER u_multi COMMENT 'Multi-dept user updated'",
        "SET USER ATTRIBUTE u_multi dept_ids = 'D01, D02'",
        "SET USER ATTRIBUTE u_multi dept_id = 'D01'",
        "GRANT ROLE r_top TO USER u_multi",
        "CREATE USER u_empty_attr IDENTIFIED BY 'empty_pw' ROLE readonly",
        "GRANT ROLE r_base TO USER u_empty_attr",
        // Privileges granted only to `r_base` (inherited transitively by `u_multi` via `r_top` -> `r_mid` -> `r_base`!)
        "GRANT SELECT ON default.dwd_orders TO ROLE r_base",
        "GRANT SELECT ON default.v_explicit TO ROLE r_base",
        "GRANT SELECT ON default.v_sales_clean TO ROLE r_base",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.tickets TO ROLE r_base",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.rls_readonly_tbl TO ROLE r_base",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.rls_cls_tbl TO ROLE r_base",
        "GRANT SELECT ON default.temp_drop_me TO ROLE r_base",
        // Multi-value CURRENT_ATTR_LIST RLS + COMMENT
        "CREATE ROW POLICY p_ord_multi ON default.dwd_orders FOR ROLE r_base USING (dept_id IN (CURRENT_ATTR_LIST('dept_ids'))) COMMENT 'Multi-dept RLS'",
        // Base table DENY column (`cost_amt`), plus View-level CLS (`MASK PHONE` on `v_sales_clean.phone`, `DENY` on `v_sales_clean.dept_id`)
        "CREATE COLUMN POLICY c_cost_deny ON default.dwd_orders.cost_amt FOR ALL DENY COMMENT 'Hide unit cost'",
        "CREATE COLUMN POLICY c_v_phone ON default.v_sales_clean.phone FOR ROLE r_base MASK PHONE COMMENT 'Mask view phone'",
        "CREATE COLUMN POLICY c_v_dept ON default.v_sales_clean.dept_id FOR ROLE r_base DENY COMMENT 'Hide view dept'",
        // RLS WITH CHECK on `tickets`
        "CREATE ROW POLICY p_tickets ON default.tickets FOR ROLE r_base USING (dept_id = CURRENT_ATTR('dept_id')) WITH CHECK (dept_id = CURRENT_ATTR('dept_id') AND status != 'closed') COMMENT 'Dept tickets RW'",
        // RLS WITHOUT WITH CHECK on `rls_readonly_tbl` (must stay Fail-Closed on writes)
        "CREATE ROW POLICY p_ro_rls ON default.rls_readonly_tbl FOR ROLE r_base USING (dept_id = CURRENT_ATTR('dept_id'))",
        // RLS WITH CHECK + CLS on `rls_cls_tbl` (must stay Fail-Closed on writes because of CLS)
        "CREATE ROW POLICY p_rls_cls ON default.rls_cls_tbl FOR ROLE r_base USING (dept_id = CURRENT_ATTR('dept_id')) WITH CHECK (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY c_rls_cls_ph ON default.rls_cls_tbl.phone FOR ALL MASK PHONE",
        // Orphan policies (one on dropped table, one on nonexistent column)
        "CREATE ROW POLICY p_orphan_tbl ON default.temp_drop_me FOR ROLE r_base USING (id > 0)",
        "CREATE COLUMN POLICY c_orphan_tbl ON default.temp_drop_me.secret FOR ALL DENY",
        "CREATE COLUMN POLICY c_orphan_col ON default.dwd_orders.ghost_col FOR ALL DENY",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_or_else(|e| panic!("setup failed `{sql}`: {e:?}"));
    }

    // 2. Role inheritance cycle detection (direct self-cycle and indirect 3-hop cycle).
    for cyclic in [
        "GRANT ROLE r_base TO ROLE r_base",
        "GRANT ROLE r_top TO ROLE r_base",
    ] {
        let err = mgr
            .execute_for_user("default", 1, &admin, cyclic, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RustSqlError::Protocol(_)),
            "expected cyclic role error for `{cyclic}`, got {err:?}"
        );
    }

    // Verify COMMENT, parent_roles, check_expression, and timestamps in SHOW RUSTSQL USERS/ROLES/POLICIES.
    let (_, u_cols, u_rows) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SHOW RUSTSQL USERS", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert!(u_cols.ends_with(&["comment".into(), "created_at".into(), "updated_at".into()]));
    let u_multi_row = u_rows.iter().find(|r| r[0] == SqlValue::Text("u_multi".into())).unwrap();
    assert_eq!(u_multi_row[9], SqlValue::Text("Multi-dept user updated".into()));
    assert!(!u_multi_row[10].as_str().unwrap_or("").is_empty());

    let (_, r_cols, r_rows) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SHOW RUSTSQL ROLES", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(r_cols, vec!["role_name", "members", "parent_roles", "comment", "created_at", "updated_at"]);
    let r_mid_row = r_rows.iter().find(|r| r[0] == SqlValue::Text("r_mid".into())).unwrap();
    assert_eq!(r_mid_row[2], SqlValue::Text("r_base".into()));
    assert_eq!(r_mid_row[3], SqlValue::Text("Mid role".into()));

    let (_, p_cols, p_rows) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SHOW RUSTSQL POLICIES ON default.tickets", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert!(p_cols.contains(&"check_expression".to_string()));
    assert!(p_cols.contains(&"comment".to_string()));
    assert_eq!(p_rows.len(), 1);
    assert_eq!(p_rows[0][8], SqlValue::Text("dept_id = CURRENT_ATTR('dept_id') AND status != 'closed'".into()));
    assert_eq!(p_rows[0][9], SqlValue::Text("Dept tickets RW".into()));

    let u_multi = SessionAuthContext::new("u_multi");
    let u_empty = SessionAuthContext::new("u_empty_attr");

    // 3. Multi-value CURRENT_ATTR_LIST('dept_ids') across BOTH SQLite & OLAP + Fail-Closed on empty attr.
    for hint in [EngineHint::Sqlite, EngineHint::Olap] {
        let (_, _, rows) = extract_rows(
            mgr.execute_for_user(
                "default",
                2,
                &u_multi,
                "SELECT id, dept_id FROM dwd_orders ORDER BY id",
                QueryParams::None,
                hint,
            )
            .await
            .unwrap(),
        );
        assert_eq!(rows.len(), 2, "hint={hint:?} must return D01 & D02 rows");
        assert_eq!(rows[0][1], SqlValue::Text("D01".into()));
        assert_eq!(rows[1][1], SqlValue::Text("D02".into()));
    }
    let (_, _, empty_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            3,
            &u_empty,
            "SELECT id FROM dwd_orders",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert!(empty_rows.is_empty(), "missing CURRENT_ATTR_LIST attribute must fail closed to 0 rows");

    // 4. View-level CLS (`v_sales_clean`: phone masked, dept_id denied) across SQLite & OLAP!
    for hint in [EngineHint::Sqlite, EngineHint::Olap] {
        let (_, cols, rows) = extract_rows(
            mgr.execute_for_user(
                "default",
                2,
                &u_multi,
                "SELECT * FROM v_sales_clean ORDER BY id",
                QueryParams::None,
                hint,
            )
            .await
            .unwrap(),
        );
        assert_eq!(cols, vec!["id", "phone", "order_amt"], "view DENY col dept_id must be omitted ({hint:?})");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][1], SqlValue::Text("138****2222".into()));
        assert_eq!(rows[1][1], SqlValue::Text("139****3333".into()));
    }
    assert!(matches!(
        mgr.execute_for_user("default", 2, &u_multi, "SELECT dept_id FROM v_sales_clean", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_err(),
        RustSqlError::Permission(_)
    ));

    // 5. Explicit/computed view referencing base DENY column (`v_explicit` has `cost_amt` and `order_amt - cost_amt AS profit`):
    //    - `SELECT id, order_amt FROM v_explicit` succeeds!
    //    - `SELECT * FROM v_explicit` succeeds and prunes BOTH `cost_amt` and tainted `profit`!
    //    - `SELECT cost_amt FROM v_explicit` and `SELECT profit FROM v_explicit` fail cleanly with Permission!
    let (_, ex_cols, ex_rows) = extract_rows(
        mgr.execute_for_user("default", 2, &u_multi, "SELECT * FROM v_explicit ORDER BY id", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(ex_cols, vec!["id", "dept_id", "phone", "order_amt"]);
    assert_eq!(ex_rows.len(), 2);
    let (_, ex_sub_cols, ex_sub_rows) = extract_rows(
        mgr.execute_for_user("default", 2, &u_multi, "SELECT id, order_amt FROM v_explicit ORDER BY id", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(ex_sub_cols, vec!["id", "order_amt"]);
    assert_eq!(ex_sub_rows[0][1], SqlValue::Real(100.0));
    for forbidden in [
        "SELECT cost_amt FROM v_explicit",
        "SELECT profit FROM v_explicit",
        "SELECT id FROM v_explicit WHERE profit > 10",
    ] {
        assert!(
            matches!(
                mgr.execute_for_user("default", 2, &u_multi, forbidden, QueryParams::None, EngineHint::Auto)
                    .await
                    .unwrap_err(),
                RustSqlError::Permission(_)
            ),
            "expected Permission error for `{forbidden}`"
        );
    }

    // 6. Row-level WITH CHECK writes (`INSERT` / `UPDATE` / `DELETE`) + atomic rollback + Fail-Closed!
    // Add a second PERMISSIVE policy (`dept_id = 'D99'`) and a RESTRICTIVE policy (`id > 0`) on `tickets`
    // to exercise PostgreSQL-compatible `(P1 OR P2) AND R1` merging for both USING and WITH CHECK!
    for sql in [
        "CREATE ROW POLICY p_tickets_d99 ON default.tickets AS PERMISSIVE FOR USER u_multi USING (dept_id = 'D99') WITH CHECK (dept_id = 'D99')",
        "CREATE ROW POLICY p_tickets_pos_id ON default.tickets AS RESTRICTIVE FOR ALL USING (id > 0)",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }
    assert!(mgr.security().snapshot().table_has_rls_or_cls("u_multi", "default", "tickets"));
    // Allowed INSERT VALUES (matches 1st permissive D01 + restrictive id > 0):
    mgr.execute_for_user(
        "default",
        2,
        &u_multi,
        "INSERT INTO tickets (id, dept_id, status, title) VALUES (10, 'D01', 'open', 'ok-row')",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    // Violates RESTRICTIVE `id > 0` even though dept_id = 'D99' matches 2nd permissive policy -> Permission!
    assert!(matches!(
        mgr.execute_for_user(
            "default",
            2,
            &u_multi,
            "INSERT INTO tickets (id, dept_id, status, title) VALUES (-1, 'D99', 'open', 'neg-id')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err(),
        RustSqlError::Permission(_)
    ));
    // Multi-row INSERT VALUES where 2nd row violates WITH CHECK -> atomic abort (neither 11 nor 12 inserted)!
    let ins_err = mgr
        .execute_for_user(
            "default",
            2,
            &u_multi,
            "INSERT INTO tickets VALUES (11, 'D01', 'open', 'first'), (12, 'D02', 'open', 'bad-dept')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err();
    assert!(matches!(ins_err, RustSqlError::Permission(_)), "got {ins_err:?}");
    let (_, _, check_atomic) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SELECT COUNT(*) FROM tickets WHERE id IN (11, 12)", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(check_atomic[0][0], SqlValue::Integer(0), "multi-row INSERT violation must abort atomically");

    // INSERT ... SELECT allowed vs disallowed:
    mgr.execute_for_user(
        "default",
        2,
        &u_multi,
        "INSERT INTO tickets (id, dept_id, status, title) SELECT 13, 'D01', 'open', 'from-select'",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    assert!(matches!(
        mgr.execute_for_user(
            "default",
            2,
            &u_multi,
            "INSERT INTO tickets (id, dept_id, status, title) SELECT 14, 'D01', 'closed', 'bad-status'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err(),
        RustSqlError::Permission(_)
    ));

    // UPDATE allowed on visible D01 row:
    mgr.execute_for_user(
        "default",
        2,
        &u_multi,
        "UPDATE tickets SET title = 'edited' WHERE id = 10",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    // UPDATE attempting to move visible row out of dept or set forbidden status -> Permission & rolled back!
    for bad_upd in [
        "UPDATE tickets SET dept_id = 'D02' WHERE id = 10",
        "UPDATE tickets SET status = 'closed' WHERE id = 10",
    ] {
        assert!(matches!(
            mgr.execute_for_user("default", 2, &u_multi, bad_upd, QueryParams::None, EngineHint::Auto)
                .await
                .unwrap_err(),
            RustSqlError::Permission(_)
        ));
    }
    // UPDATE targeting invisible D02 row (`id = 2`) silently matches 0 rows and leaves D02 row untouched!
    mgr.execute_for_user(
        "default",
        2,
        &u_multi,
        "UPDATE tickets SET title = 'hijacked' WHERE id = 2",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, _, d2_check) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SELECT dept_id, title FROM tickets WHERE id IN (2, 10) ORDER BY id", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(d2_check[0][1], SqlValue::Text("seed-d2".into()));
    assert_eq!(d2_check[1][0], SqlValue::Text("D01".into()));
    assert_eq!(d2_check[1][1], SqlValue::Text("edited".into()));

    // DELETE: invisible D02 row untouched, visible D01 row deleted!
    mgr.execute_for_user("default", 2, &u_multi, "DELETE FROM tickets WHERE id = 2", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    mgr.execute_for_user("default", 2, &u_multi, "DELETE FROM tickets WHERE id = 13", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (_, _, rem_t) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SELECT id FROM tickets ORDER BY id", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(
        rem_t.iter().map(|r| r[0].clone()).collect::<Vec<_>>(),
        vec![SqlValue::Integer(1), SqlValue::Integer(2), SqlValue::Integer(10)]
    );

    // Fail-Closed check: RLS without WITH CHECK and RLS+CLS tables still block all writes!
    for blocked_write in [
        "INSERT INTO rls_readonly_tbl VALUES (2, 'D01', 'x')",
        "UPDATE rls_readonly_tbl SET val = 'z' WHERE id = 1",
        "DELETE FROM rls_readonly_tbl WHERE id = 1",
        "INSERT INTO rls_cls_tbl VALUES (2, 'D01', '13899998888')",
        "UPDATE rls_cls_tbl SET dept_id = 'D01' WHERE id = 1",
        "DELETE FROM rls_cls_tbl WHERE id = 1",
    ] {
        assert!(
            matches!(
                mgr.execute_for_user("default", 2, &u_multi, blocked_write, QueryParams::None, EngineHint::Auto)
                    .await
                    .unwrap_err(),
                RustSqlError::Permission(_)
            ),
            "write `{blocked_write}` must remain Fail-Closed"
        );
    }

    // 7. Self-service ALTER CURRENT USER + password redaction + SHOW RUSTSQL AUDIT!
    // Wrong OLD PASSWORD -> Auth error:
    assert!(matches!(
        mgr.execute_for_user(
            "default",
            2,
            &u_multi,
            "ALTER CURRENT USER IDENTIFIED BY 'new_pw_2' OLD PASSWORD 'wrong_old'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err(),
        RustSqlError::Auth(_)
    ));
    // Bootstrap static user cannot self-rotate:
    assert!(matches!(
        mgr.execute_for_user(
            "default",
            1,
            &admin,
            "ALTER CURRENT USER IDENTIFIED BY 'new_adm'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err(),
        RustSqlError::Permission(_)
    ));
    // Impersonating session cannot self-rotate:
    let imp_ctx = SessionAuthContext {
        auth_user: "admin".into(),
        effective_user: "u_multi".into(),
    };
    assert!(matches!(
        mgr.execute_for_user(
            "default",
            1,
            &imp_ctx,
            "ALTER CURRENT USER IDENTIFIED BY 'hijack_pw'",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap_err(),
        RustSqlError::Permission(_)
    ));
    // Valid self-service password rotation:
    mgr.execute_for_user(
        "default",
        2,
        &u_multi,
        "ALTER CURRENT USER IDENTIFIED BY 'new_pw_2' OLD PASSWORD 'init_pw_1'",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let u_multi_cfg = mgr.security().find_user_for_auth("u_multi").unwrap();
    assert!(rustsql_common::auth::verify_plain_password(
        &u_multi_cfg.password_hash,
        b"new_pw_2"
    ));
    assert!(!rustsql_common::auth::verify_plain_password(
        &u_multi_cfg.password_hash,
        b"init_pw_1"
    ));

    // Redaction check & SHOW RUSTSQL AUDIT filters:
    let redacted = redact_sensitive_sql("CREATE USER bob IDENTIFIED BY 's3cr3t_pw' COMMENT 'ok'");
    assert!(!redacted.contains("s3cr3t_pw"));
    assert!(redacted.contains("***"));
    let redacted_old = redact_sensitive_sql("ALTER CURRENT USER IDENTIFIED BY 'p2' OLD PASSWORD 'p1'");
    assert!(!redacted_old.contains("p1") && !redacted_old.contains("p2"));

    let (_, aud_cols, aud_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            1,
            &admin,
            "SHOW RUSTSQL AUDIT FOR USER u_multi TYPE PASSWORD_CHANGE LIMIT 10",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(aud_cols[2], "event_type");
    assert_eq!(aud_rows.len(), 1);
    assert_eq!(aud_rows[0][2], SqlValue::Text("PASSWORD_CHANGE".into()));
    let (_, _, all_aud) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SHOW RUSTSQL AUDIT LIMIT 200", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert!(!all_aud.is_empty());
    for row in &all_aud {
        let detail = row[9].as_str().unwrap_or("");
        assert!(!detail.contains("init_pw_1"), "plaintext password leaked into audit: {detail}");
        assert!(!detail.contains("new_pw_2"), "plaintext password leaked into audit: {detail}");
    }

    // 8. Orphan policy inspection & cleanup (`SHOW/PURGE RUSTSQL ORPHAN POLICIES`)!
    // Also exercise dropped-database grants (`ghost_db.*` and `ghost_db.t1`), `log_audit_stream`,
    // table-RBAC-only `can_cdc_db`, and `validate_impersonation` error branches.
    mgr.security().log_audit_stream("AUTH_OK", "native", "u_multi", "u_multi", "default", "", "OK", "login ok");
    assert!(mgr.security().validate_impersonation("no_such_gw", "u_multi").is_err());
    for sql in [
        "CREATE DATABASE cdc_only_db",
        "GRANT SELECT ON cdc_only_db.events TO ROLE r_base",
        "GRANT SELECT ON ghost_db.* TO ROLE r_base",
        "GRANT SELECT ON ghost_db.t1 TO ROLE r_base",
        "CREATE USER gw_disabled IDENTIFIED BY 'pw' ALLOW IMPERSONATE",
        "ALTER USER gw_disabled DISABLE",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }
    assert!(mgr.security().validate_impersonation("gw_disabled", "u_multi").is_err());
    {
        let snap = mgr.security().snapshot();
        assert!(snap.can_cdc_db("u_multi", "cdc_only_db", &["events".into()]));
        assert!(!snap.can_cdc_db("u_multi", "cdc_only_db", &["other".into()]));
        assert!(!snap.can_cdc_db("u_multi", "cdc_only_db", &[]));
        assert!(!snap.can_cdc_db("gw_disabled", "cdc_only_db", &["events".into()]));
        assert!(!snap.can_cdc_db("ghost_user", "cdc_only_db", &[]));
    }

    mgr.execute_for_user("default", 1, &admin, "DROP TABLE temp_drop_me", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    let (_, orph_cols, orph_rows) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SHOW RUSTSQL ORPHAN POLICIES", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(orph_cols[0], "object_kind");
    // Expect 7 orphans: 4 original (`temp_drop_me` grant/RLS/CLS + `ghost_col`) + `cdc_only_db.events` + `ghost_db.*` + `ghost_db.t1`
    assert_eq!(orph_rows.len(), 7, "expected 7 orphan policies, got {orph_rows:?}");

    // Non-admin cannot run SHOW or PURGE RUSTSQL ORPHAN POLICIES:
    assert!(matches!(
        mgr.execute_for_user("default", 2, &u_multi, "SHOW RUSTSQL ORPHAN POLICIES", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_err(),
        RustSqlError::Permission(_)
    ));

    let purge_res = mgr
        .execute_for_user("default", 1, &admin, "PURGE RUSTSQL ORPHAN POLICIES", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    assert!(matches!(purge_res, QueryResult::Exec { rows_affected: 7, .. }));

    let (_, _, after_purge) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SHOW RUSTSQL ORPHAN POLICIES", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert!(after_purge.is_empty());

    // Revoking nested role `r_base` from `r_mid` removes inherited privilege cleanly!
    mgr.execute_for_user("default", 1, &admin, "REVOKE ROLE r_base FROM ROLE r_mid", QueryParams::None, EngineHint::Auto)
        .await
        .unwrap();
    assert!(matches!(
        mgr.execute_for_user("default", 2, &u_multi, "SELECT id FROM dwd_orders", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_err(),
        RustSqlError::Permission(_)
    ));

    mgr.shutdown().await;
}

#[test]
fn impersonation_blocks_admin_privilege_escalation_and_demoted_admin_residual_privilege() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = SecurityManager::open(dir.path(), &cfg.users).unwrap();

    for sql in [
        "CREATE USER api_gw IDENTIFIED BY 'gw_pw' ROLE readonly DATABASES ('default') ALLOW IMPERSONATE",
        "CREATE USER emp_ro IDENTIFIED BY 'emp_pw' ROLE readonly",
        "CREATE USER emp_rw IDENTIFIED BY 'emp_pw' ROLE readwrite",
        "CREATE USER dyn_admin IDENTIFIED BY 'adm_pw' ROLE admin",
        "CREATE USER temp_admin IDENTIFIED BY 'tmp_pw' ROLE admin",
        "CREATE USER temp_admin_explicit IDENTIFIED BY 'tmp_pw' ROLE admin ALLOW IMPERSONATE",
    ] {
        mgr.try_execute_admin_sql("admin", "default", sql)
            .unwrap()
            .unwrap();
    }

    // Non-admin impersonation gateway can impersonate non-admin business users...
    assert!(mgr.validate_impersonation("api_gw", "emp_ro").is_ok());
    assert!(mgr.validate_impersonation("api_gw", "emp_rw").is_ok());

    // ...but MUST NEVER escalate to bootstrap or dynamic admin users!
    assert!(matches!(
        mgr.validate_impersonation("api_gw", "admin").unwrap_err(),
        RustSqlError::Permission(_)
    ));
    assert!(matches!(
        mgr.validate_impersonation("api_gw", "dyn_admin").unwrap_err(),
        RustSqlError::Permission(_)
    ));

    // Admins retain full impersonation ability (including other admins).
    assert!(mgr.validate_impersonation("admin", "dyn_admin").is_ok());
    assert!(mgr.validate_impersonation("dyn_admin", "emp_ro").is_ok());

    // Demoting a dynamic admin created WITHOUT explicit ALLOW IMPERSONATE must revoke
    // implicit admin impersonation privilege immediately.
    assert!(mgr.snapshot().user("temp_admin").unwrap().can_impersonate);
    mgr.try_execute_admin_sql("admin", "default", "ALTER USER temp_admin ROLE readonly")
        .unwrap()
        .unwrap();
    assert!(
        !mgr.snapshot().user("temp_admin").unwrap().can_impersonate,
        "demoted admin must not retain implicit can_impersonate"
    );
    assert!(matches!(
        mgr.validate_impersonation("temp_admin", "emp_ro").unwrap_err(),
        RustSqlError::Permission(_)
    ));
    assert!(matches!(
        mgr.validate_impersonation("temp_admin", "admin").unwrap_err(),
        RustSqlError::Permission(_)
    ));

    // Demoting an admin that WAS explicitly granted ALLOW IMPERSONATE keeps non-admin impersonation
    // while still blocking escalation back to admin.
    mgr.try_execute_admin_sql(
        "admin",
        "default",
        "ALTER USER temp_admin_explicit ROLE readonly",
    )
    .unwrap()
    .unwrap();
    assert!(mgr.snapshot().user("temp_admin_explicit").unwrap().can_impersonate);
    assert!(mgr.validate_impersonation("temp_admin_explicit", "emp_ro").is_ok());
    assert!(matches!(
        mgr.validate_impersonation("temp_admin_explicit", "admin")
            .unwrap_err(),
        RustSqlError::Permission(_)
    ));
}

#[test]
fn nonexistent_user_policy_lookups_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = SecurityManager::open(dir.path(), &cfg.users).unwrap();
    let snap = mgr.snapshot();

    assert_eq!(
        snap.effective_row_filter("ghost_dropped", "default", "orders").as_deref(),
        Some("1 = 0")
    );
    assert_eq!(
        snap.effective_column_action("ghost_dropped", "default", "orders", "cost_amt"),
        Some(ColumnPolicyAction::Deny)
    );
    assert_eq!(
        snap.effective_row_check_filter("ghost_dropped", "default", "orders"),
        Some(None)
    );
    assert!(!snap.has_table_privilege("ghost_dropped", "default", "orders", PRIV_SELECT));
    assert!(snap.is_restricted_for_db("ghost_dropped", "default"));
}

#[tokio::test]
async fn query_subquery_bypass_vectors_values_order_limit_join_on_using_and_correlated_deny() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");
    let emp = SessionAuthContext::new("emp_d1");

    for sql in [
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, phone TEXT, cost_amt REAL)",
        "CREATE TABLE dim_dept (dept_id TEXT PRIMARY KEY, dept_name TEXT)",
        "CREATE TABLE orders_extra (id INTEGER PRIMARY KEY, cost_amt REAL)",
        "CREATE TABLE secret_tbl (id INTEGER PRIMARY KEY, secret TEXT)",
        "INSERT INTO dwd_orders VALUES (1, 'D01', '13811112222', 10.0), (2, 'D02', '13999998888', 999.0), (3, 'D01', '13700001111', 20.0)",
        "INSERT INTO dim_dept VALUES ('D01', 'Sales'), ('D02', 'Finance')",
        "INSERT INTO orders_extra VALUES (1, 10.0), (2, 999.0)",
        "INSERT INTO secret_tbl VALUES (1, 'top-secret')",
        "CREATE USER emp_d1 IDENTIFIED BY 'pw'",
        "SET USER ATTRIBUTE emp_d1 dept_id = 'D01'",
        "GRANT SELECT ON default.dwd_orders TO USER emp_d1",
        "GRANT SELECT ON default.dim_dept TO USER emp_d1",
        "GRANT SELECT ON default.orders_extra TO USER emp_d1",
        "CREATE ROW POLICY p_ord ON default.dwd_orders FOR USER emp_d1 USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY c_cost ON default.dwd_orders.cost_amt FOR ALL DENY",
        "CREATE COLUMN POLICY c_phone ON default.dwd_orders.phone FOR ALL MASK PHONE",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    // 1. SetExpr::Values bypasses: unauthorized table, DENY column, and RLS/CLS bypass!
    for forbidden_sql in [
        "VALUES ((SELECT secret FROM secret_tbl LIMIT 1))",
        "SELECT * FROM (VALUES ((SELECT secret FROM secret_tbl LIMIT 1)))",
        "SELECT * FROM (VALUES ((SELECT cost_amt FROM dwd_orders LIMIT 1)))",
        "SELECT 1 UNION SELECT 2 ORDER BY (SELECT secret FROM secret_tbl LIMIT 1)",
        "SELECT id FROM dwd_orders LIMIT (SELECT id FROM secret_tbl LIMIT 1)",
        "SELECT a.id FROM dwd_orders a JOIN orders_extra b USING (cost_amt)",
        "SELECT id FROM dwd_orders WHERE EXISTS (SELECT 1 FROM dim_dept WHERE dim_dept.dept_id = cost_amt)",
    ] {
        let res = mgr
            .execute_for_user("default", 2, &emp, forbidden_sql, QueryParams::None, EngineHint::Auto)
            .await;
        assert!(
            matches!(res, Err(RustSqlError::Permission(_))),
            "expected Permission error for `{forbidden_sql}`, got {res:?}"
        );
    }

    // 2. VALUES scalar subquery against authorized table MUST still enforce RLS & CLS masking!
    let (_, _, v_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT * FROM (VALUES ((SELECT phone FROM dwd_orders WHERE id = 2), (SELECT phone FROM dwd_orders WHERE id = 1)))",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        v_rows,
        vec![vec![SqlValue::Null, SqlValue::Text("138****2222".into())]],
        "VALUES subquery must enforce RLS (id=2 hidden -> NULL) and MASK PHONE (id=1 masked)"
    );

    // 3. JOIN ON subquery MUST enforce RLS & CLS (probing D02 or plaintext phone must yield 0 rows).
    let (_, _, j_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT a.id FROM dwd_orders a JOIN dim_dept d \
             ON a.dept_id = d.dept_id AND EXISTS (SELECT 1 FROM dwd_orders x WHERE x.id = 2 AND x.phone = '13999998888')",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert!(
        j_rows.is_empty(),
        "JOIN ON subquery must not bypass RLS/CLS, got {j_rows:?}"
    );

    // 4. ORDER BY subquery MUST enforce RLS & CLS (cannot probe D02 plaintext phone via sort order).
    let (_, _, ob_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT id FROM dwd_orders ORDER BY \
             CASE WHEN EXISTS (SELECT 1 FROM dwd_orders x WHERE x.id = 2 AND x.phone = '13999998888') THEN -id ELSE id END",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        ob_rows,
        vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(3)]],
        "ORDER BY subquery must enforce RLS/CLS (EXISTS must be false -> ascending order)"
    );

    // 5. LIMIT subquery MUST enforce RLS & CLS (probing D02 row count must see 0 rows).
    let (_, _, lim_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT id FROM dwd_orders ORDER BY id LIMIT (SELECT COUNT(*) FROM dwd_orders WHERE id = 2)",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert!(
        lim_rows.is_empty(),
        "LIMIT subquery must enforce RLS (COUNT of id=2 must be 0), got {lim_rows:?}"
    );

    // 6. Inner table column sharing a name with outer table's DENY column must NOT false-positive.
    let (_, _, non_fp_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT id FROM dwd_orders WHERE EXISTS (SELECT 1 FROM orders_extra WHERE cost_amt = 10.0) ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        non_fp_rows,
        vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(3)]]
    );

    mgr.shutdown().await;
}

#[tokio::test]
async fn dml_bypass_vectors_upsert_replace_returning_update_from_and_optimize_table() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");
    let rw = SessionAuthContext::new("ops_d1");

    for sql in [
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, phone TEXT, cost_amt REAL)",
        "CREATE TABLE tickets (id INTEGER PRIMARY KEY, dept_id TEXT, status TEXT)",
        "CREATE TABLE user_notes (id INTEGER PRIMARY KEY, body TEXT)",
        "CREATE TABLE ins_only (id INTEGER PRIMARY KEY, body TEXT)",
        "CREATE TABLE secret_tbl (id INTEGER PRIMARY KEY, secret TEXT)",
        "INSERT INTO dwd_orders VALUES (1, 'D01', '13811112222', 10.0), (2, 'D02', '13999998888', 999.0)",
        "INSERT INTO tickets VALUES (1, 'D01', 'open'), (2, 'D02', 'open')",
        "INSERT INTO user_notes VALUES (1, 'init'), (2, 'init2')",
        "INSERT INTO ins_only VALUES (1, 'orig')",
        "INSERT INTO secret_tbl VALUES (1, 'top-secret')",
        "CREATE USER ops_d1 IDENTIFIED BY 'pw' ROLE readwrite",
        "SET USER ATTRIBUTE ops_d1 dept_id = 'D01'",
        "GRANT SELECT ON default.dwd_orders TO USER ops_d1",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.tickets TO USER ops_d1",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.user_notes TO USER ops_d1",
        "GRANT SELECT, INSERT ON default.ins_only TO USER ops_d1",
        "CREATE ROW POLICY p_ord ON default.dwd_orders FOR USER ops_d1 USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY c_cost ON default.dwd_orders.cost_amt FOR ALL DENY",
        "CREATE COLUMN POLICY c_phone ON default.dwd_orders.phone FOR ALL MASK PHONE",
        "CREATE ROW POLICY p_tkt ON default.tickets FOR USER ops_d1 USING (dept_id = CURRENT_ATTR('dept_id')) WITH CHECK (dept_id = CURRENT_ATTR('dept_id') AND status != 'closed')",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    // All of these DML bypasses MUST be rejected with Permission error!
    for forbidden in [
        "INSERT OR REPLACE INTO tickets (id, dept_id, status) VALUES (2, 'D01', 'open')",
        "REPLACE INTO tickets (id, dept_id, status) VALUES (2, 'D01', 'open')",
        "INSERT INTO tickets (id, dept_id, status) VALUES (2, 'D01', 'open') ON CONFLICT(id) DO UPDATE SET dept_id = 'D02', status = 'closed'",
        "UPDATE OR REPLACE tickets SET id = 2 WHERE id = 1",
        "INSERT INTO user_notes VALUES (10, 'x') RETURNING (SELECT cost_amt FROM dwd_orders LIMIT 1)",
        "INSERT INTO user_notes VALUES (11, 'x') RETURNING (SELECT secret FROM secret_tbl LIMIT 1)",
        "INSERT INTO user_notes VALUES (1, 'x') ON CONFLICT(id) DO UPDATE SET body = (SELECT cost_amt FROM dwd_orders LIMIT 1)",
        "INSERT INTO ins_only VALUES (1, 'x') ON CONFLICT(id) DO UPDATE SET body = 'hacked'",
        "INSERT OR REPLACE INTO ins_only VALUES (1, 'hacked')",
        "UPDATE user_notes SET body = dwd_orders.cost_amt FROM dwd_orders WHERE user_notes.id = 1",
        "UPDATE user_notes SET body = secret_tbl.secret FROM secret_tbl WHERE user_notes.id = 1",
        "OPTIMIZE TABLE secret_tbl",
    ] {
        let res = mgr
            .execute_for_user("default", 2, &rw, forbidden, QueryParams::None, EngineHint::Auto)
            .await;
        assert!(
            matches!(res, Err(RustSqlError::Permission(_))),
            "expected Permission error for `{forbidden}`, got {res:?}"
        );
    }

    // Verify D02's ticket row (id=2) was NEVER overwritten or deleted!
    let (_, _, t2) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SELECT id, dept_id, status FROM tickets WHERE id = 2", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(
        t2,
        vec![vec![
            SqlValue::Integer(2),
            SqlValue::Text("D02".into()),
            SqlValue::Text("open".into())
        ]]
    );

    // UPDATE ... FROM against authorized governed table MUST enforce RLS & CLS masking!
    mgr.execute_for_user(
        "default",
        2,
        &rw,
        "UPDATE user_notes SET body = dwd_orders.phone FROM dwd_orders WHERE user_notes.id = 1 AND dwd_orders.id = 1",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    mgr.execute_for_user(
        "default",
        2,
        &rw,
        "UPDATE user_notes SET body = dwd_orders.phone FROM dwd_orders WHERE user_notes.id = 2 AND dwd_orders.id = 2",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let (_, _, notes) = extract_rows(
        mgr.execute_for_user("default", 1, &admin, "SELECT id, body FROM user_notes ORDER BY id", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(
        notes,
        vec![
            vec![SqlValue::Integer(1), SqlValue::Text("138****2222".into())],
            vec![SqlValue::Integer(2), SqlValue::Text("init2".into())],
        ],
        "UPDATE ... FROM must mask phone and filter out D02 row"
    );

    // INSERT ... ON CONFLICT DO NOTHING on RLS table remains safely permitted.
    mgr.execute_for_user(
        "default",
        2,
        &rw,
        "INSERT INTO tickets (id, dept_id, status) VALUES (1, 'D01', 'open') ON CONFLICT(id) DO NOTHING",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    mgr.shutdown().await;
}

#[test]
fn admin_parser_dotted_identifiers_trailing_tokens_quotes_comments_and_expr_validation() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = SecurityManager::open(dir.path(), &cfg.users).unwrap();

    // 1. Dotted identifiers (documented as [a-zA-Z0-9_.-]) MUST work and MUST NEVER collide with
    //    prefix usernames/roles!
    for sql in [
        "CREATE USER alice IDENTIFIED BY 'pw1'",
        "CREATE USER alice.smith IDENTIFIED BY 'pw2' COMMENT 'dotted user'",
        "CREATE ROLE sales.cn COMMENT 'dotted role'",
        "GRANT ROLE sales.cn TO USER alice.smith",
        "SET USER ATTRIBUTE alice.smith org.dept = 'D01'",
        "GRANT SELECT ON default.orders TO USER alice.smith",
        "CREATE ROW POLICY rls.v1 ON default.orders FOR USER alice.smith USING (dept_id = 'D01' /* ) */)",
        "CREATE ROW POLICY rls.v2 ON default.orders FOR USER alice.smith USING (dept_id = 'D01' -- trailing comment\n)",
        "CREATE COLUMN POLICY cls.v1 ON default.orders.phone FOR ROLE sales.cn MASK PHONE",
    ] {
        mgr.try_execute_admin_sql("admin", "default", sql)
            .unwrap_or_else(|e| panic!("expected dotted/comment admin SQL to succeed: `{sql}`, got {e:?}"))
            .unwrap();
    }

    // Grant to `alice.smith` must NOT leak to `alice`!
    assert!(
        mgr.snapshot()
            .has_table_privilege("alice.smith", "default", "orders", PRIV_SELECT)
    );
    assert!(
        !mgr.snapshot()
            .has_table_privilege("alice", "default", "orders", PRIV_SELECT),
        "GRANT to alice.smith must never grant to prefix user alice"
    );

    // DROP USER alice.smith must drop `alice.smith` and leave `alice` completely intact!
    mgr.try_execute_admin_sql("admin", "default", "DROP USER alice.smith")
        .unwrap()
        .unwrap();
    assert!(mgr.snapshot().user("alice.smith").is_none());
    assert!(
        mgr.snapshot().user("alice").is_some(),
        "DROP USER alice.smith must never drop prefix user alice"
    );

    // Cleanup dotted role works too.
    mgr.try_execute_admin_sql("admin", "default", "DROP ROLE sales.cn")
        .unwrap()
        .unwrap();
    assert!(!mgr.snapshot().roles.contains_key("sales.cn"));

    // 2. Trailing garbage tokens, empty ALTER USER, unquoted secret/comment/attr literals,
    //    and malformed expressions MUST all be rejected!
    for bad in [
        "DROP USER alice EXTRA",
        "DROP ROLE missing_r EXTRA",
        "GRANT SELECT ON default.orders TO USER alice EXTRA",
        "REVOKE SELECT ON default.orders FROM USER alice EXTRA",
        "CREATE ROLE r_ok",
        "ALTER USER alice",
        "CREATE USER bad_pw IDENTIFIED BY ROLE admin",
        "CREATE USER bad_cmt IDENTIFIED BY 'pw' COMMENT unquoted_word",
        "SET USER ATTRIBUTE alice k = unquoted_val",
        "SHOW RUSTSQL USERS EXTRA",
        "SHOW RUSTSQL ROLES EXTRA",
        "SHOW RUSTSQL GRANTS FOR BOGUS",
        "SHOW RUSTSQL GRANTS FOR USER alice EXTRA",
        "SHOW RUSTSQL POLICIES ON default.orders EXTRA",
        "SHOW RUSTSQL POLICIES BOGUS",
        "DROP ROW POLICY rls.v1 ON default.orders EXTRA",
        "DROP COLUMN POLICY cls.v1 ON default.orders.phone EXTRA",
        "PURGE RUSTSQL ORPHAN POLICIES EXTRA",
    ] {
        if bad == "CREATE ROLE r_ok" {
            mgr.try_execute_admin_sql("admin", "default", bad).unwrap();
            continue;
        }
        let res = mgr.try_execute_admin_sql("admin", "default", bad);
        assert!(
            res.is_err(),
            "expected malformed admin SQL `{bad}` to be rejected, got {res:?}"
        );
    }

    assert!(
        mgr.try_execute_admin_sql("admin", "default", "GRANT ROLE r_ok TO USER alice EXTRA")
            .is_err()
    );
    assert!(
        mgr.try_execute_admin_sql("admin", "default", "REVOKE ROLE r_ok FROM USER alice EXTRA")
            .is_err()
    );
    assert!(
        !admin::is_security_mutation_sql("PURGE RUSTSQL ORPHAN POLICIES EXTRA")
            || mgr
                .try_execute_admin_sql("admin", "default", "PURGE RUSTSQL ORPHAN POLICIES EXTRA")
                .is_err()
    );
}

#[tokio::test]
async fn rls_update_self_referencing_and_swap_assignments_do_not_overflow_and_preserve_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");
    let rw = SessionAuthContext::new("ops_d1");

    for sql in [
        "CREATE TABLE tickets (id INTEGER PRIMARY KEY, dept_id TEXT, backup_dept TEXT, status TEXT)",
        "INSERT INTO tickets VALUES (1, 'D01', 'D01', 'open'), (2, 'D01', 'D02', 'open')",
        "CREATE USER ops_d1 IDENTIFIED BY 'pw' ROLE readwrite",
        "SET USER ATTRIBUTE ops_d1 dept_id = 'D01'",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON default.tickets TO USER ops_d1",
        "CREATE ROW POLICY p_tkt ON default.tickets FOR USER ops_d1 USING (dept_id = CURRENT_ATTR('dept_id')) WITH CHECK (dept_id = CURRENT_ATTR('dept_id') AND status != 'closed')",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    // 1. Direct self-reference (`SET dept_id = dept_id`) previously caused infinite recursion stack overflow!
    mgr.execute_for_user(
        "default",
        2,
        &rw,
        "UPDATE tickets SET dept_id = dept_id, status = 'in_progress' WHERE id = 1",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 2. Function-wrapped self-reference (`SET dept_id = upper(trim(dept_id))`) must work cleanly.
    mgr.execute_for_user(
        "default",
        2,
        &rw,
        "UPDATE tickets SET dept_id = upper(trim(dept_id)) WHERE id = 1",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    // 3. Cross-swap assignment (`SET dept_id = backup_dept, backup_dept = dept_id`):
    //    For id = 1, backup_dept is 'D01' -> new dept_id is 'D01' -> passes WITH CHECK!
    mgr.execute_for_user(
        "default",
        2,
        &rw,
        "UPDATE tickets SET dept_id = backup_dept, backup_dept = dept_id WHERE id = 1",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();

    //    For id = 2, backup_dept is 'D02' -> new dept_id would become 'D02' -> MUST fail WITH CHECK!
    assert!(matches!(
        mgr.execute_for_user(
            "default",
            2,
            &rw,
            "UPDATE tickets SET dept_id = backup_dept, backup_dept = dept_id WHERE id = 2",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await,
        Err(RustSqlError::Permission(_))
    ));

    mgr.shutdown().await;
}

#[tokio::test]
async fn pragma_schema_prefix_non_whitelisted_and_pragma_tvf_bypass_are_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");
    let compat_user = SessionAuthContext::new("compat_ro");

    for sql in [
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, cost_amt REAL)",
        "CREATE INDEX idx_dwd_cost ON dwd_orders(cost_amt)",
        "CREATE TABLE safe_tbl (id INTEGER PRIMARY KEY, label TEXT)",
        "INSERT INTO dwd_orders VALUES (1, 'D01', 99.0)",
        "INSERT INTO safe_tbl VALUES (1, 'ok')",
        // `DATABASES ('default')` gives `default_deny = false`, yet the user is restricted by RLS/CLS.
        "CREATE USER compat_ro IDENTIFIED BY 'pw' ROLE readonly DATABASES ('default')",
        "CREATE ROW POLICY p_ord ON default.dwd_orders FOR USER compat_ro USING (dept_id = 'D01')",
        "CREATE COLUMN POLICY c_cost ON default.dwd_orders.cost_amt FOR ALL DENY",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    for bypass_sql in [
        "PRAGMA main.table_info('dwd_orders')",
        "PRAGMA main.table_xinfo('dwd_orders')",
        "PRAGMA \"table_info\"('dwd_orders')",
        "PRAGMA main.table_list",
        "PRAGMA main.database_list",
        "PRAGMA temp.table_list",
        "PRAGMA main.index_list('dwd_orders')",
        "PRAGMA index_info('idx_dwd_cost')",
        "PRAGMA main.foreign_key_list('dwd_orders')",
        "PRAGMA schema_version",
        "PRAGMA user_version",
        "SELECT * FROM pragma_table_info('dwd_orders')",
        "SELECT * FROM pragma_table_xinfo('dwd_orders')",
        "SELECT * FROM pragma_table_list",
        "SELECT * FROM pragma_database_list",
        "SELECT * FROM pragma_index_list('dwd_orders')",
        "SELECT * FROM sqlite_dbpage",
    ] {
        let res = mgr
            .execute_for_user("default", 2, &compat_user, bypass_sql, QueryParams::None, EngineHint::Auto)
            .await;
        assert!(
            matches!(res, Err(RustSqlError::Permission(_))),
            "expected Permission error for `{bypass_sql}`, got {res:?}"
        );
    }

    // Legitimate introspection on an accessible table with NO denied columns remains allowed.
    for ok_sql in [
        "PRAGMA table_info('safe_tbl')",
        "PRAGMA main.table_info('safe_tbl')",
    ] {
        mgr.execute_for_user("default", 2, &compat_user, ok_sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap_or_else(|e| panic!("expected `{ok_sql}` to succeed, got {e:?}"));
    }

    mgr.shutdown().await;
}

#[tokio::test]
async fn chained_ctes_nested_views_deny_taint_all_denied_view_quoted_ident_and_union_view_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");
    let emp = SessionAuthContext::new("emp_d1");

    for sql in [
        "CREATE TABLE dwd_orders (id INTEGER PRIMARY KEY, dept_id TEXT, phone TEXT, cost_amt REAL, order_amt REAL)",
        "INSERT INTO dwd_orders VALUES (1, 'D01', '13811112222', 10.0, 100.0), (2, 'D02', '13999998888', 20.0, 200.0)",
        "CREATE TABLE \"order\" (id INTEGER PRIMARY KEY, dept_id TEXT, secret TEXT)",
        "INSERT INTO \"order\" VALUES (1, 'D01', 's1'), (2, 'D02', 's2')",
        "CREATE VIEW v1 AS SELECT id, dept_id, cost_amt AS secret_c, order_amt - cost_amt AS profit, order_amt FROM dwd_orders",
        "CREATE VIEW v2 AS SELECT id, secret_c, profit, order_amt FROM v1",
        "CREATE VIEW v_star AS SELECT * FROM dwd_orders",
        "CREATE VIEW v_only_secret AS SELECT id FROM dwd_orders",
        "CREATE VIEW v_only_base_denied AS SELECT cost_amt FROM dwd_orders",
        "CREATE VIEW v_cte_taint AS WITH c1 AS (SELECT id, cost_amt AS c FROM dwd_orders), c2 AS (SELECT id, c FROM c1) SELECT id, c FROM c2",
        "CREATE VIEW v_union(uid, uamt) AS SELECT id, order_amt FROM dwd_orders UNION ALL SELECT id + 10, order_amt FROM dwd_orders",
        "CREATE VIEW v_union_denied(uid, ucost) AS SELECT id, cost_amt FROM dwd_orders UNION ALL SELECT id + 10, order_amt FROM dwd_orders",
        "CREATE TABLE ungranted_tbl (id INTEGER PRIMARY KEY)",
        "CREATE USER emp_d1 IDENTIFIED BY 'pw'",
        "SET USER ATTRIBUTE emp_d1 dept_id = 'D01'",
        "GRANT SELECT ON default.dwd_orders TO USER emp_d1",
        "GRANT SELECT ON default.order TO USER emp_d1",
        "GRANT SELECT ON default.v1 TO USER emp_d1",
        "GRANT SELECT ON default.v2 TO USER emp_d1",
        "GRANT SELECT ON default.v_star TO USER emp_d1",
        "GRANT SELECT ON default.v_only_secret TO USER emp_d1",
        "GRANT SELECT ON default.v_only_base_denied TO USER emp_d1",
        "GRANT SELECT ON default.v_cte_taint TO USER emp_d1",
        "GRANT SELECT ON default.v_union TO USER emp_d1",
        "GRANT SELECT ON default.v_union_denied TO USER emp_d1",
        "CREATE ROW POLICY p_ord ON default.dwd_orders FOR USER emp_d1 USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY c_cost ON default.dwd_orders.cost_amt FOR ALL DENY",
        "CREATE COLUMN POLICY c_phone ON default.dwd_orders.phone FOR ALL MASK PHONE",
        "CREATE ROW POLICY p_kw ON default.order FOR USER emp_d1 USING (dept_id = CURRENT_ATTR('dept_id'))",
        "CREATE COLUMN POLICY c_kw_sec ON default.order.secret FOR ALL DENY",
        "CREATE COLUMN POLICY c_v_only ON default.v_only_secret.id FOR ALL DENY",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    // 1. Chained non-recursive CTEs (`c2` referencing `c1`) must succeed and enforce RLS/CLS!
    let (_, _, cte_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "WITH c1 AS (SELECT id, phone FROM dwd_orders), \
                  c2 AS (SELECT id, phone FROM c1) \
             SELECT id, phone FROM c2 ORDER BY id",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        cte_rows,
        vec![vec![SqlValue::Integer(1), SqlValue::Text("138****2222".into())]]
    );

    // Chained CTE shadowing an ungranted physical table name: CTE 1 defines `ungranted_tbl` from
    // an authorized table, CTE 2 reads CTE `ungranted_tbl` without tripping RBAC on physical table.
    let (_, _, shadow_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "WITH ungranted_tbl AS (SELECT id, phone FROM dwd_orders), \
                  c2 AS (SELECT id, phone FROM ungranted_tbl) \
             SELECT id, phone FROM c2",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        shadow_rows,
        vec![vec![SqlValue::Integer(1), SqlValue::Text("138****2222".into())]]
    );

    // 2. Nested view `v2 -> v1 -> dwd_orders`, CTE view `v_cte_taint`, and UNION view `v_union_denied`:
    //    SELECT * prunes tainted columns transitively, while explicit references return Permission!
    let (_, v2_cols, v2_rows) = extract_rows(
        mgr.execute_for_user("default", 2, &emp, "SELECT * FROM v2", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(v2_cols, vec!["id", "order_amt"]);
    assert_eq!(
        v2_rows,
        vec![vec![SqlValue::Integer(1), SqlValue::Real(100.0)]]
    );
    let (_, cte_v_cols, cte_v_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT * FROM v_cte_taint",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(cte_v_cols, vec!["id"]);
    assert_eq!(cte_v_rows, vec![vec![SqlValue::Integer(1)]]);
    let (_, ud_cols, ud_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT * FROM v_union_denied ORDER BY uid",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(ud_cols, vec!["uid"]);
    assert_eq!(
        ud_rows,
        vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(11)]]
    );
    for denied_view_sql in [
        "SELECT secret_c FROM v2",
        "SELECT profit FROM v2",
        "SELECT cost_amt FROM v_star",
        "SELECT c FROM v_cte_taint",
        "SELECT ucost FROM v_union_denied",
        "SELECT * FROM v_only_secret",
        "SELECT * FROM v_only_base_denied",
    ] {
        let res = mgr
            .execute_for_user("default", 2, &emp, denied_view_sql, QueryParams::None, EngineHint::Auto)
            .await;
        assert!(
            matches!(res, Err(RustSqlError::Permission(_))),
            "expected Permission error for `{denied_view_sql}`, got {res:?}"
        );
    }

    // 3. Reserved keyword table name (`"order"`) must rewrite cleanly with quoted alias.
    let (_, kw_cols, kw_rows) = extract_rows(
        mgr.execute_for_user("default", 2, &emp, "SELECT * FROM \"order\"", QueryParams::None, EngineHint::Auto)
            .await
            .unwrap(),
    );
    assert_eq!(kw_cols, vec!["id", "dept_id"]);
    assert_eq!(
        kw_rows,
        vec![vec![SqlValue::Integer(1), SqlValue::Text("D01".into())]]
    );

    // 4. UNION view with explicit column aliases (`CREATE VIEW v_union(uid, uamt) AS ... UNION ALL ...`).
    let (_, u_cols, u_rows) = extract_rows(
        mgr.execute_for_user(
            "default",
            2,
            &emp,
            "SELECT uid, uamt FROM v_union ORDER BY uid",
            QueryParams::None,
            EngineHint::Auto,
        )
        .await
        .unwrap(),
    );
    assert_eq!(u_cols, vec!["uid", "uamt"]);
    assert_eq!(
        u_rows,
        vec![
            vec![SqlValue::Integer(1), SqlValue::Real(100.0)],
            vec![SqlValue::Integer(11), SqlValue::Real(100.0)],
        ]
    );

    mgr.shutdown().await;
}

#[test]
fn redact_sensitive_sql_handles_sql_comments_and_quotes() {
    let cases = [
        (
            "CREATE USER u1 IDENTIFIED /* note */ BY 'Secret_Block_1' COMMENT 'ok'",
            "Secret_Block_1",
        ),
        (
            "CREATE USER u2 IDENTIFIED BY -- inline comment\n'Secret_Line_2' ROLE readonly",
            "Secret_Line_2",
        ),
        (
            "ALTER CURRENT USER IDENTIFIED /* a */ BY 'New_Pw_3' OLD /* b */ PASSWORD 'Old_Pw_4'",
            "Old_Pw_4",
        ),
        (
            "ALTER USER u3 IDENTIFIED /* x */ BY /* y */ HASH 'rustsql$deadbeef'",
            "rustsql$deadbeef",
        ),
    ];
    for (sql, secret) in cases {
        let out = redact_sensitive_sql(sql);
        assert!(
            !out.contains(secret),
            "secret `{secret}` leaked after redaction of `{sql}` -> `{out}`"
        );
    }
    let out_alt = redact_sensitive_sql(
        "ALTER CURRENT USER IDENTIFIED /* a */ BY 'New_Pw_3' OLD /* b */ PASSWORD 'Old_Pw_4'",
    );
    assert!(!out_alt.contains("New_Pw_3"), "new password leaked: {out_alt}");

    // Also verify canonicalize_security_mutation_sql hashes plaintext passwords before Raft proposal.
    let canon = super::admin::canonicalize_security_mutation_sql(
        "CREATE USER alice.smith IDENTIFIED /* note */ BY 'TopSecret!' ROLE readonly",
    )
    .unwrap();
    assert!(!canon.contains("TopSecret!"), "plaintext leaked in canonical SQL: {canon}");
    assert!(canon.contains("IDENTIFIED /* note */ BY HASH 'rustsql:"));
    let canon_idempotent = super::admin::canonicalize_security_mutation_sql(&canon).unwrap();
    assert_eq!(canon, canon_idempotent);

    // Adjacent `BY'pw'` without intervening whitespace must produce valid `BY HASH '...'` (not `BYHASH`).
    let dir = tempfile::tempdir().unwrap();
    let sec = SecurityManager::open(dir.path(), &bootstrap_cfg(dir.path()).users).unwrap();
    let canon_nospace = super::admin::canonicalize_security_mutation_sql(
        "CREATE USER nospace_u IDENTIFIED BY'NoSpacePw!' ROLE readonly",
    )
    .unwrap();
    assert!(!canon_nospace.contains("NoSpacePw!"));
    sec.try_execute_admin_sql("admin", "default", &canon_nospace)
        .unwrap()
        .unwrap();
    assert!(sec.find_user_for_auth("nospace_u").is_some());
}

#[tokio::test]
async fn prepare_for_user_rejects_self_password_change_and_disabled_user() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = bootstrap_cfg(dir.path());
    let mgr = DatabaseManager::open(cfg).unwrap();
    let admin = SessionAuthContext::new("admin");
    let emp = SessionAuthContext::new("emp_prep");

    for sql in [
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)",
        "CREATE USER emp_prep IDENTIFIED BY 'pw' ROLE readonly DATABASES ('default')",
    ] {
        mgr.execute_for_user("default", 1, &admin, sql, QueryParams::None, EngineHint::Auto)
            .await
            .unwrap();
    }

    // 1. `ALTER CURRENT USER` must be rejected by `prepare_for_user` as Protocol (not leaked to SQLite).
    let self_pw_res = mgr
        .prepare_for_user("default", &emp, "ALTER CURRENT USER IDENTIFIED BY 'newpw'")
        .await;
    assert!(
        matches!(self_pw_res, Err(RustSqlError::Protocol(_))),
        "expected Protocol error preparing ALTER CURRENT USER, got {self_pw_res:?}"
    );

    // 2. Disabled user must be rejected with Permission by `prepare_for_user`.
    mgr.execute_for_user(
        "default",
        1,
        &admin,
        "ALTER USER emp_prep DISABLE",
        QueryParams::None,
        EngineHint::Auto,
    )
    .await
    .unwrap();
    let dis_res = mgr.prepare_for_user("default", &emp, "SELECT 1").await;
    assert!(
        matches!(dis_res, Err(RustSqlError::Permission(_))),
        "expected Permission error for disabled user prepare, got {dis_res:?}"
    );

    mgr.shutdown().await;
}

#[test]
fn audit_append_and_query_do_not_race_with_open_store_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let mgr = Arc::new(SecurityManager::open(dir.path(), &[]).unwrap());

    // Simulate an in-flight replicated admin / orphan-purge transaction holding `op_lock` + `BEGIN IMMEDIATE`.
    let op_guard = mgr.store.lock_op();
    mgr.store.begin_immediate().unwrap();

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let mgr_bg = Arc::clone(&mgr);
    let bg = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        mgr_bg.record_audit(
            "AUTH_FAIL",
            "native",
            "intruder",
            "intruder",
            "default",
            "",
            "DENIED",
            "must_survive_concurrent_rollback",
        );
    });

    started_rx.recv().unwrap();
    // Give the background thread time to hit `append_audit_event` while our transaction is open.
    std::thread::sleep(std::time::Duration::from_millis(60));

    // Roll back the open transaction and release `op_lock`.
    // Without `op_lock` serialization in `append_audit_event`, the concurrent audit INSERT ran
    // inside our uncommitted transaction and is silently wiped out by `rollback_tx()`!
    mgr.store.rollback_tx().unwrap();
    drop(op_guard);
    bg.join().unwrap();

    let entries = mgr.query_audit_log(Some("intruder"), Some("AUTH_FAIL"), 10).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.detail.contains("must_survive_concurrent_rollback")),
        "audit event written concurrently with a rolled-back store transaction was silently lost! entries={entries:?}"
    );

    // Also verify `query_audit_log` blocks until an open transaction finishes rather than
    // observing uncommitted dirty state on the shared connection.
    let op_guard2 = mgr.store.lock_op();
    mgr.store.begin_immediate().unwrap();
    let (q_done_tx, q_done_rx) = std::sync::mpsc::channel();
    let mgr_q = Arc::clone(&mgr);
    let q_thread = std::thread::spawn(move || {
        let res = mgr_q.query_audit_log(Some("intruder"), Some("AUTH_FAIL"), 10).unwrap();
        q_done_tx.send(res.len()).unwrap();
    });
    assert!(
        q_done_rx
            .recv_timeout(std::time::Duration::from_millis(50))
            .is_err(),
        "query_audit_log must wait for op_lock instead of reading while a transaction is open"
    );
    mgr.store.rollback_tx().unwrap();
    drop(op_guard2);
    let count = q_done_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    assert_eq!(count, 1);
    q_thread.join().unwrap();
}
