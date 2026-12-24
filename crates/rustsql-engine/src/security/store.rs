use super::{
    AuditLogEntry, ColumnPolicy, ColumnPolicyAction, Grantee, OrphanPolicyEntry, RoleRecord,
    RowPolicy, RowPolicyMode, SecuritySnapshot, TableGrant, UserRecord, format_privileges,
    parse_privileges_csv,
};
use parking_lot::{Mutex, MutexGuard};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use rustsql_common::{Result, RustSqlError, UserConfig, UserRole};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_AUDIT_LOG_ROWS: i64 = 50_000;
const AUDIT_PRUNE_INTERVAL: u64 = 256;

/// Point-in-time SQLite snapshot dump of `.security/security.db` for OpenRaft snapshotting.
pub struct SecuritySnapshotDump {
    file: tempfile::NamedTempFile,
}

impl SecuritySnapshotDump {
    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

impl Drop for SecuritySnapshotDump {
    fn drop(&mut self) {
        let p = self.file.path();
        let _ = std::fs::remove_file(format!("{}-wal", p.display()));
        let _ = std::fs::remove_file(format!("{}-shm", p.display()));
    }
}

pub(super) struct SecurityStore {
    sec_dir: PathBuf,
    op_lock: Mutex<()>,
    conn: Mutex<Connection>,
    bootstrap_users: Vec<UserConfig>,
    audit_writes: AtomicU64,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn map_err(e: rusqlite::Error) -> RustSqlError {
    RustSqlError::Internal(format!("security store error: {e}"))
}

fn role_to_str(r: UserRole) -> &'static str {
    match r {
        UserRole::Admin => "admin",
        UserRole::ReadWrite => "readwrite",
        UserRole::ReadOnly => "readonly",
    }
}

fn str_to_role(s: &str) -> UserRole {
    match s.trim().to_ascii_lowercase().as_str() {
        "admin" => UserRole::Admin,
        "readwrite" => UserRole::ReadWrite,
        _ => UserRole::ReadOnly,
    }
}

fn ensure_column(conn: &Connection, table: &str, col: &str, col_def: &str) -> Result<()> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{table}\")"))
        .map_err(map_err)?;
    let exists = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(map_err)?
        .flatten()
        .any(|c| c.eq_ignore_ascii_case(col));
    if !exists {
        conn.execute(
            &format!("ALTER TABLE \"{table}\" ADD COLUMN {col} {col_def}"),
            [],
        )
        .map_err(map_err)?;
    }
    Ok(())
}

fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS sec_meta (
             k               TEXT PRIMARY KEY,
             v               TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS sec_users (
             username        TEXT PRIMARY KEY,
             password_hash   TEXT NOT NULL,
             base_role       TEXT NOT NULL,
             databases_json  TEXT NOT NULL,
             default_deny    INTEGER NOT NULL DEFAULT 1,
             can_impersonate INTEGER NOT NULL DEFAULT 0,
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
         CREATE TABLE IF NOT EXISTS sec_user_roles (
             username        TEXT NOT NULL,
             role_name       TEXT NOT NULL,
             PRIMARY KEY (username, role_name)
         );
         CREATE TABLE IF NOT EXISTS sec_role_grants (
             child_role      TEXT NOT NULL,
             parent_role     TEXT NOT NULL,
             PRIMARY KEY (child_role, parent_role)
         );
         CREATE TABLE IF NOT EXISTS sec_user_attrs (
             username        TEXT NOT NULL,
             attr_key        TEXT NOT NULL,
             attr_value      TEXT NOT NULL,
             PRIMARY KEY (username, attr_key)
         );
         CREATE TABLE IF NOT EXISTS sec_table_grants (
             grantee_type    TEXT NOT NULL,
             grantee_name    TEXT NOT NULL,
             db_name         TEXT NOT NULL,
             object_name     TEXT NOT NULL,
             privileges      TEXT NOT NULL,
             PRIMARY KEY (grantee_type, grantee_name, db_name, object_name)
         );
         CREATE TABLE IF NOT EXISTS sec_row_policies (
             db_name         TEXT NOT NULL,
             table_name      TEXT NOT NULL,
             policy_name     TEXT NOT NULL,
             grantee_type    TEXT NOT NULL,
             grantee_name    TEXT NOT NULL,
             mode            TEXT NOT NULL,
             filter_expr     TEXT NOT NULL,
             check_expr      TEXT,
             comment         TEXT NOT NULL DEFAULT '',
             created_at_ms   INTEGER NOT NULL DEFAULT 0,
             updated_at_ms   INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (db_name, table_name, policy_name)
         );
         CREATE TABLE IF NOT EXISTS sec_column_policies (
             db_name         TEXT NOT NULL,
             table_name      TEXT NOT NULL,
             column_name     TEXT NOT NULL,
             policy_name     TEXT NOT NULL,
             grantee_type    TEXT NOT NULL,
             grantee_name    TEXT NOT NULL,
             action          TEXT NOT NULL,
             mask_expr       TEXT,
             comment         TEXT NOT NULL DEFAULT '',
             created_at_ms   INTEGER NOT NULL DEFAULT 0,
             updated_at_ms   INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (db_name, table_name, column_name, policy_name)
         );
         CREATE TABLE IF NOT EXISTS sec_audit_log (
             id              INTEGER PRIMARY KEY AUTOINCREMENT,
             ts_ms           INTEGER NOT NULL,
             event_type      TEXT NOT NULL,
             protocol        TEXT NOT NULL,
             auth_user       TEXT NOT NULL,
             effective_user  TEXT NOT NULL,
             db_name         TEXT NOT NULL,
             target          TEXT NOT NULL,
             status          TEXT NOT NULL,
             detail          TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_sec_audit_ts ON sec_audit_log(ts_ms DESC);",
    )
    .map_err(map_err)?;
    // Backward-compatible migrations for pre-existing `.security/security.db` files.
    ensure_column(conn, "sec_users", "comment", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(conn, "sec_roles", "updated_at_ms", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "sec_row_policies", "check_expr", "TEXT")?;
    ensure_column(conn, "sec_row_policies", "comment", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(conn, "sec_row_policies", "created_at_ms", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "sec_row_policies", "updated_at_ms", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "sec_column_policies", "comment", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(conn, "sec_column_policies", "created_at_ms", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "sec_column_policies", "updated_at_ms", "INTEGER NOT NULL DEFAULT 0")?;
    Ok(())
}

impl SecurityStore {
    pub(super) fn open(data_dir: &Path, bootstrap_users: &[UserConfig]) -> Result<Self> {
        let sec_dir = data_dir.join(".security");
        std::fs::create_dir_all(&sec_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&sec_dir, std::fs::Permissions::from_mode(0o700));
        }

        let db_path = sec_dir.join("security.db");
        let conn = Connection::open(&db_path).map_err(map_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
        }
        conn.busy_timeout(std::time::Duration::from_millis(5000))
            .map_err(map_err)?;
        ensure_schema(&conn)?;

        Ok(Self {
            sec_dir,
            op_lock: Mutex::new(()),
            conn: Mutex::new(conn),
            bootstrap_users: bootstrap_users.to_vec(),
            audit_writes: AtomicU64::new(0),
        })
    }

    pub(super) fn lock_op(&self) -> MutexGuard<'_, ()> {
        self.op_lock.lock()
    }

    pub(super) fn last_raft_index(&self) -> Result<u64> {
        let conn = self.conn.lock();
        let val: Option<String> = conn
            .query_row(
                "SELECT v FROM sec_meta WHERE k = 'last_raft_index'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        Ok(val.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0))
    }

    pub(super) fn set_last_raft_index(&self, log_index: u64) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO sec_meta (k, v) VALUES ('last_raft_index', ?1) \
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![log_index.to_string()],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn begin_immediate(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_err)?;
        Ok(())
    }

    pub(super) fn commit_tx(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch("COMMIT").map_err(map_err)?;
        Ok(())
    }

    pub(super) fn rollback_tx(&self) -> Result<()> {
        let conn = self.conn.lock();
        if !conn.is_autocommit() {
            conn.execute_batch("ROLLBACK").map_err(map_err)?;
        }
        Ok(())
    }

    /// Export a point-in-time consistent SQLite binary snapshot of `.security/security.db`
    /// using SQLite's Online Backup API (safe while WAL mode is active).
    pub(super) fn export_for_snapshot(&self) -> Result<SecuritySnapshotDump> {
        let _op = self.op_lock.lock();
        let file = tempfile::Builder::new()
            .prefix("sec_snap_")
            .suffix(".db")
            .tempfile_in(&self.sec_dir)?;
        let mut dst = Connection::open(file.path()).map_err(map_err)?;
        {
            let src = self.conn.lock();
            let backup = rusqlite::backup::Backup::new(&src, &mut dst).map_err(map_err)?;
            backup.step(-1).map_err(map_err)?;
        }
        let _ = dst.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        drop(dst);
        Ok(SecuritySnapshotDump { file })
    }

    /// Atomically replace the local `.security/security.db` contents from an incoming Raft
    /// snapshot file via SQLite's Online Backup API, keeping the existing connection handle live.
    /// Caller MUST hold `self.lock_op()`.
    pub(super) fn replace_from_snapshot_locked(&self, src_path: &Path) -> Result<()> {
        let src = Connection::open_with_flags(
            src_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(map_err)?;
        let mut dst = self.conn.lock();
        {
            let backup = rusqlite::backup::Backup::new(&src, &mut dst).map_err(map_err)?;
            backup.step(-1).map_err(map_err)?;
        }
        ensure_schema(&dst)?;
        let _ = dst.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    pub(super) fn is_bootstrap_user(&self, username_lower: &str) -> bool {
        self.bootstrap_users
            .iter()
            .any(|u| u.username.eq_ignore_ascii_case(username_lower))
    }

    pub(super) fn load_snapshot(&self) -> Result<SecuritySnapshot> {
        let conn = self.conn.lock();
        let mut snap = SecuritySnapshot::default();

        // 1. Load immutable bootstrap users from rustsql.toml first.
        for u in &self.bootstrap_users {
            let key = u.username.to_ascii_lowercase();
            snap.users.insert(
                key.clone(),
                UserRecord {
                    username: key,
                    password_hash: u.password_hash.clone(),
                    base_role: u.role,
                    databases: u.databases.clone(),
                    default_deny: false,
                    can_impersonate: u.role.is_admin(),
                    enabled: true,
                    is_bootstrap: true,
                    comment: String::new(),
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
            );
        }

        // 2. Load dynamic users (never overwrite bootstrap credentials).
        {
            let mut stmt = conn
                .prepare(
                    "SELECT username, password_hash, base_role, databases_json, \
                            default_deny, can_impersonate, enabled, comment, created_at_ms, updated_at_ms \
                     FROM sec_users ORDER BY username",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)? != 0,
                        r.get::<_, i64>(5)? != 0,
                        r.get::<_, i64>(6)? != 0,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                })
                .map_err(map_err)?;
            for row in rows {
                let (
                    username,
                    password_hash,
                    base_role_s,
                    databases_json,
                    default_deny,
                    can_impersonate,
                    enabled,
                    comment,
                    created_at_ms,
                    updated_at_ms,
                ) = row.map_err(map_err)?;
                let key = username.to_ascii_lowercase();
                if snap.users.contains_key(&key) {
                    continue;
                }
                let databases: Vec<String> =
                    serde_json::from_str(&databases_json).unwrap_or_default();
                let base_role = str_to_role(&base_role_s);
                snap.users.insert(
                    key.clone(),
                    UserRecord {
                        username: key,
                        password_hash,
                        base_role,
                        databases,
                        default_deny,
                        can_impersonate: can_impersonate || base_role.is_admin(),
                        enabled,
                        is_bootstrap: false,
                        comment,
                        created_at_ms,
                        updated_at_ms,
                    },
                );
            }
        }

        // 3. Roles
        {
            let mut stmt = conn
                .prepare(
                    "SELECT role_name, description, created_at_ms, updated_at_ms \
                     FROM sec_roles ORDER BY role_name",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(map_err)?;
            for row in rows {
                let (role_name, description, created_at_ms, updated_at_ms) = row.map_err(map_err)?;
                let key = role_name.to_ascii_lowercase();
                snap.roles.insert(
                    key.clone(),
                    RoleRecord {
                        role_name: key,
                        description,
                        created_at_ms,
                        updated_at_ms,
                    },
                );
            }
        }

        // 4. User-Role memberships & Role-Role inheritance
        {
            let mut stmt = conn
                .prepare("SELECT username, role_name FROM sec_user_roles")
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(map_err)?;
            for row in rows {
                let (u, r) = row.map_err(map_err)?;
                snap.user_roles
                    .entry(u.to_ascii_lowercase())
                    .or_default()
                    .insert(r.to_ascii_lowercase());
            }
        }
        {
            let mut stmt = conn
                .prepare("SELECT child_role, parent_role FROM sec_role_grants")
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(map_err)?;
            for row in rows {
                let (c, p) = row.map_err(map_err)?;
                snap.role_parents
                    .entry(c.to_ascii_lowercase())
                    .or_default()
                    .insert(p.to_ascii_lowercase());
            }
        }

        // 5. User attributes
        {
            let mut stmt = conn
                .prepare("SELECT username, attr_key, attr_value FROM sec_user_attrs")
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(map_err)?;
            for row in rows {
                let (u, k, v) = row.map_err(map_err)?;
                snap.user_attrs
                    .entry(u.to_ascii_lowercase())
                    .or_default()
                    .insert(k.to_ascii_lowercase(), v);
            }
        }

        // 6. Table/View Grants
        {
            let mut stmt = conn
                .prepare(
                    "SELECT grantee_type, grantee_name, db_name, object_name, privileges \
                     FROM sec_table_grants ORDER BY db_name, object_name, grantee_type, grantee_name",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .map_err(map_err)?;
            for row in rows {
                let (gt, gn, db, obj, privs) = row.map_err(map_err)?;
                if let Some(grantee) = Grantee::from_parts(&gt, &gn) {
                    let mask = parse_privileges_csv(&privs);
                    if mask != 0 {
                        snap.table_grants.push(TableGrant {
                            grantee,
                            db_name: db.to_ascii_lowercase(),
                            object_name: obj.to_ascii_lowercase(),
                            privileges: mask,
                        });
                    }
                }
            }
        }

        // 7. Row Policies
        {
            let mut stmt = conn
                .prepare(
                    "SELECT db_name, table_name, policy_name, grantee_type, grantee_name, mode, \
                            filter_expr, check_expr, comment, created_at_ms, updated_at_ms \
                     FROM sec_row_policies ORDER BY db_name, table_name, policy_name",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, i64>(10)?,
                    ))
                })
                .map_err(map_err)?;
            for row in rows {
                let (
                    db,
                    tbl,
                    pname,
                    gt,
                    gn,
                    mode_s,
                    filter_expr,
                    check_expr,
                    comment,
                    created_at_ms,
                    updated_at_ms,
                ) = row.map_err(map_err)?;
                if let (Some(grantee), Some(mode)) =
                    (Grantee::from_parts(&gt, &gn), RowPolicyMode::parse(&mode_s))
                {
                    let db_l = db.to_ascii_lowercase();
                    let tbl_l = tbl.to_ascii_lowercase();
                    snap.row_policies
                        .entry((db_l.clone(), tbl_l.clone()))
                        .or_default()
                        .push(RowPolicy {
                            db_name: db_l,
                            table_name: tbl_l,
                            policy_name: pname.to_ascii_lowercase(),
                            grantee,
                            mode,
                            filter_expr,
                            check_expr,
                            comment,
                            created_at_ms,
                            updated_at_ms,
                        });
                }
            }
        }

        // 8. Column Policies
        {
            let mut stmt = conn
                .prepare(
                    "SELECT db_name, table_name, column_name, policy_name, grantee_type, grantee_name, \
                            action, mask_expr, comment, created_at_ms, updated_at_ms \
                     FROM sec_column_policies ORDER BY db_name, table_name, column_name, policy_name",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, i64>(10)?,
                    ))
                })
                .map_err(map_err)?;
            for row in rows {
                let (
                    db,
                    tbl,
                    col,
                    pname,
                    gt,
                    gn,
                    act_s,
                    expr,
                    comment,
                    created_at_ms,
                    updated_at_ms,
                ) = row.map_err(map_err)?;
                if let (Some(grantee), Some(action)) = (
                    Grantee::from_parts(&gt, &gn),
                    ColumnPolicyAction::from_db_parts(&act_s, expr),
                ) {
                    let db_l = db.to_ascii_lowercase();
                    let tbl_l = tbl.to_ascii_lowercase();
                    snap.column_policies
                        .entry((db_l.clone(), tbl_l.clone()))
                        .or_default()
                        .push(ColumnPolicy {
                            db_name: db_l,
                            table_name: tbl_l,
                            column_name: col.to_ascii_lowercase(),
                            policy_name: pname.to_ascii_lowercase(),
                            grantee,
                            action,
                            comment,
                            created_at_ms,
                            updated_at_ms,
                        });
                }
            }
        }

        snap.has_any_governance_rules = !snap.table_grants.is_empty()
            || !snap.row_policies.is_empty()
            || !snap.column_policies.is_empty();

        // Keep unused imports clean if needed
        let _: (&HashMap<_, HashSet<_>>, &BTreeMap<_, _>) = (&snap.user_roles, &snap.users);
        Ok(snap)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        base_role: UserRole,
        databases: &[String],
        default_deny: bool,
        can_impersonate: bool,
        comment: &str,
        if_not_exists: bool,
    ) -> Result<()> {
        if self.is_bootstrap_user(username) {
            if if_not_exists {
                return Ok(());
            }
            return Err(RustSqlError::Permission(format!(
                "user '{username}' is a static bootstrap user in rustsql.toml and already exists"
            )));
        }
        let conn = self.conn.lock();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sec_users WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        if exists.is_some() {
            if if_not_exists {
                return Ok(());
            }
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("user '{username}' already exists"),
            });
        }
        let db_json = serde_json::to_string(databases)
            .map_err(|e| RustSqlError::Internal(format!("serialize databases failed: {e}")))?;
        let ts = now_ms();
        conn.execute(
            "INSERT INTO sec_users (username, password_hash, base_role, databases_json, default_deny, can_impersonate, enabled, comment, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?8)",
            params![
                username,
                password_hash,
                role_to_str(base_role),
                db_json,
                if default_deny { 1i64 } else { 0i64 },
                if can_impersonate { 1i64 } else { 0i64 },
                comment,
                ts
            ],
        )
        .map_err(map_err)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn alter_user(
        &self,
        username: &str,
        password_hash: Option<&str>,
        base_role: Option<UserRole>,
        databases: Option<&[String]>,
        can_impersonate: Option<bool>,
        enabled: Option<bool>,
        comment: Option<&str>,
    ) -> Result<()> {
        if self.is_bootstrap_user(username) {
            return Err(RustSqlError::Permission(format!(
                "cannot ALTER static bootstrap user '{username}' defined in rustsql.toml"
            )));
        }
        let conn = self.conn.lock();
        let existing: Option<(String, String, String, i64, i64, i64, String)> = conn
            .query_row(
                "SELECT password_hash, base_role, databases_json, default_deny, can_impersonate, enabled, comment \
                 FROM sec_users WHERE username = ?1",
                params![username],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(map_err)?;
        let Some((cur_pw, cur_role, cur_dbs, cur_deny, cur_imp, cur_en, cur_comment)) = existing
        else {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("user '{username}' does not exist"),
            });
        };
        let new_pw = password_hash.unwrap_or(&cur_pw);
        let new_role = base_role
            .map(role_to_str)
            .unwrap_or(cur_role.as_str());
        let (new_dbs, new_deny) = match databases {
            Some(dbs) => {
                let j = serde_json::to_string(dbs)
                    .map_err(|e| RustSqlError::Internal(format!("serialize dbs failed: {e}")))?;
                (j, if dbs.is_empty() { 1i64 } else { 0i64 })
            }
            None => (cur_dbs, cur_deny),
        };
        let new_imp = can_impersonate
            .map(|b| if b { 1i64 } else { 0i64 })
            .unwrap_or(cur_imp);
        let new_en = enabled
            .map(|b| if b { 1i64 } else { 0i64 })
            .unwrap_or(cur_en);
        let new_comment = comment.unwrap_or(&cur_comment);
        conn.execute(
            "UPDATE sec_users SET password_hash = ?1, base_role = ?2, databases_json = ?3, \
             default_deny = ?4, can_impersonate = ?5, enabled = ?6, comment = ?7, updated_at_ms = ?8 \
             WHERE username = ?9",
            params![
                new_pw,
                new_role,
                new_dbs,
                new_deny,
                new_imp,
                new_en,
                new_comment,
                now_ms(),
                username
            ],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn drop_user(&self, username: &str, if_exists: bool) -> Result<()> {
        if self.is_bootstrap_user(username) {
            return Err(RustSqlError::Permission(format!(
                "cannot DROP static bootstrap user '{username}' defined in rustsql.toml"
            )));
        }
        let mut conn = self.conn.lock();
        let tx = conn.savepoint().map_err(map_err)?;
        let affected = tx
            .execute("DELETE FROM sec_users WHERE username = ?1", params![username])
            .map_err(map_err)?;
        if affected == 0 && !if_exists {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("user '{username}' does not exist"),
            });
        }
        tx.execute("DELETE FROM sec_user_roles WHERE username = ?1", params![username])
            .map_err(map_err)?;
        tx.execute("DELETE FROM sec_user_attrs WHERE username = ?1", params![username])
            .map_err(map_err)?;
        tx.execute(
            "DELETE FROM sec_table_grants WHERE grantee_type = 'user' AND grantee_name = ?1",
            params![username],
        )
        .map_err(map_err)?;
        tx.execute(
            "DELETE FROM sec_row_policies WHERE grantee_type = 'user' AND grantee_name = ?1",
            params![username],
        )
        .map_err(map_err)?;
        tx.execute(
            "DELETE FROM sec_column_policies WHERE grantee_type = 'user' AND grantee_name = ?1",
            params![username],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(())
    }

    pub(super) fn set_user_attribute(&self, username: &str, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO sec_user_attrs (username, attr_key, attr_value) VALUES (?1, ?2, ?3) \
             ON CONFLICT(username, attr_key) DO UPDATE SET attr_value = excluded.attr_value",
            params![username, key, value],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn drop_user_attribute(&self, username: &str, key: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM sec_user_attrs WHERE username = ?1 AND attr_key = ?2",
            params![username, key],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn create_role(
        &self,
        role_name: &str,
        description: &str,
        if_not_exists: bool,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sec_roles WHERE role_name = ?1",
                params![role_name],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        if exists.is_some() {
            if if_not_exists {
                return Ok(());
            }
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("role '{role_name}' already exists"),
            });
        }
        let ts = now_ms();
        conn.execute(
            "INSERT INTO sec_roles (role_name, description, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?3)",
            params![role_name, description, ts],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn drop_role(&self, role_name: &str, if_exists: bool) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.savepoint().map_err(map_err)?;
        let affected = tx
            .execute("DELETE FROM sec_roles WHERE role_name = ?1", params![role_name])
            .map_err(map_err)?;
        if affected == 0 && !if_exists {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("role '{role_name}' does not exist"),
            });
        }
        tx.execute("DELETE FROM sec_user_roles WHERE role_name = ?1", params![role_name])
            .map_err(map_err)?;
        tx.execute(
            "DELETE FROM sec_role_grants WHERE child_role = ?1 OR parent_role = ?1",
            params![role_name],
        )
        .map_err(map_err)?;
        tx.execute(
            "DELETE FROM sec_table_grants WHERE grantee_type = 'role' AND grantee_name = ?1",
            params![role_name],
        )
        .map_err(map_err)?;
        tx.execute(
            "DELETE FROM sec_row_policies WHERE grantee_type = 'role' AND grantee_name = ?1",
            params![role_name],
        )
        .map_err(map_err)?;
        tx.execute(
            "DELETE FROM sec_column_policies WHERE grantee_type = 'role' AND grantee_name = ?1",
            params![role_name],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(())
    }

    pub(super) fn grant_role(&self, role_name: &str, username: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR IGNORE INTO sec_user_roles (username, role_name) VALUES (?1, ?2)",
            params![username, role_name],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn revoke_role(&self, role_name: &str, username: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM sec_user_roles WHERE username = ?1 AND role_name = ?2",
            params![username, role_name],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn grant_role_to_role(&self, parent_role: &str, child_role: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR IGNORE INTO sec_role_grants (child_role, parent_role) VALUES (?1, ?2)",
            params![child_role, parent_role],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn revoke_role_from_role(&self, parent_role: &str, child_role: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM sec_role_grants WHERE child_role = ?1 AND parent_role = ?2",
            params![child_role, parent_role],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn grant_table_privs(
        &self,
        grantee: &Grantee,
        db_name: &str,
        object_name: &str,
        add_mask: u8,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let existing: Option<String> = conn
            .query_row(
                "SELECT privileges FROM sec_table_grants \
                 WHERE grantee_type = ?1 AND grantee_name = ?2 AND db_name = ?3 AND object_name = ?4",
                params![grantee.kind_str(), grantee.name_str(), db_name, object_name],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        let merged = existing.as_deref().map(parse_privileges_csv).unwrap_or(0) | add_mask;
        let priv_str = format_privileges(merged);
        conn.execute(
            "INSERT INTO sec_table_grants (grantee_type, grantee_name, db_name, object_name, privileges) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(grantee_type, grantee_name, db_name, object_name) DO UPDATE SET privileges = excluded.privileges",
            params![
                grantee.kind_str(),
                grantee.name_str(),
                db_name,
                object_name,
                priv_str
            ],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn revoke_table_privs(
        &self,
        grantee: &Grantee,
        db_name: &str,
        object_name: &str,
        remove_mask: u8,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let existing: Option<String> = conn
            .query_row(
                "SELECT privileges FROM sec_table_grants \
                 WHERE grantee_type = ?1 AND grantee_name = ?2 AND db_name = ?3 AND object_name = ?4",
                params![grantee.kind_str(), grantee.name_str(), db_name, object_name],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        let Some(prev) = existing else {
            return Ok(());
        };
        let remaining = parse_privileges_csv(&prev) & !remove_mask;
        if remaining == 0 {
            conn.execute(
                "DELETE FROM sec_table_grants \
                 WHERE grantee_type = ?1 AND grantee_name = ?2 AND db_name = ?3 AND object_name = ?4",
                params![grantee.kind_str(), grantee.name_str(), db_name, object_name],
            )
            .map_err(map_err)?;
        } else {
            conn.execute(
                "UPDATE sec_table_grants SET privileges = ?5 \
                 WHERE grantee_type = ?1 AND grantee_name = ?2 AND db_name = ?3 AND object_name = ?4",
                params![
                    grantee.kind_str(),
                    grantee.name_str(),
                    db_name,
                    object_name,
                    format_privileges(remaining)
                ],
            )
            .map_err(map_err)?;
        }
        Ok(())
    }

    pub(super) fn upsert_row_policy(&self, policy: &RowPolicy, or_replace: bool) -> Result<()> {
        let conn = self.conn.lock();
        if !or_replace {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM sec_row_policies WHERE db_name = ?1 AND table_name = ?2 AND policy_name = ?3",
                    params![policy.db_name, policy.table_name, policy.policy_name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_err)?;
            if exists.is_some() {
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: format!(
                        "row policy '{}' on {}.{} already exists",
                        policy.policy_name, policy.db_name, policy.table_name
                    ),
                });
            }
        }
        let ts = now_ms();
        conn.execute(
            "INSERT INTO sec_row_policies (db_name, table_name, policy_name, grantee_type, grantee_name, mode, filter_expr, check_expr, comment, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10) \
             ON CONFLICT(db_name, table_name, policy_name) DO UPDATE SET \
               grantee_type = excluded.grantee_type, grantee_name = excluded.grantee_name, \
               mode = excluded.mode, filter_expr = excluded.filter_expr, \
               check_expr = excluded.check_expr, comment = excluded.comment, \
               updated_at_ms = excluded.updated_at_ms",
            params![
                policy.db_name,
                policy.table_name,
                policy.policy_name,
                policy.grantee.kind_str(),
                policy.grantee.name_str(),
                policy.mode.as_str(),
                policy.filter_expr,
                policy.check_expr,
                policy.comment,
                ts
            ],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn drop_row_policy(
        &self,
        db_name: &str,
        table_name: &str,
        policy_name: &str,
        if_exists: bool,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let affected = conn
            .execute(
                "DELETE FROM sec_row_policies WHERE db_name = ?1 AND table_name = ?2 AND policy_name = ?3",
                params![db_name, table_name, policy_name],
            )
            .map_err(map_err)?;
        if affected == 0 && !if_exists {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!("row policy '{policy_name}' on {db_name}.{table_name} does not exist"),
            });
        }
        Ok(())
    }

    pub(super) fn upsert_column_policy(
        &self,
        policy: &ColumnPolicy,
        or_replace: bool,
    ) -> Result<()> {
        let conn = self.conn.lock();
        if !or_replace {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM sec_column_policies \
                     WHERE db_name = ?1 AND table_name = ?2 AND column_name = ?3 AND policy_name = ?4",
                    params![
                        policy.db_name,
                        policy.table_name,
                        policy.column_name,
                        policy.policy_name
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_err)?;
            if exists.is_some() {
                return Err(RustSqlError::Sqlite {
                    code: 1,
                    message: format!(
                        "column policy '{}' on {}.{}.{} already exists",
                        policy.policy_name, policy.db_name, policy.table_name, policy.column_name
                    ),
                });
            }
        }
        let (act_str, mask_expr) = policy.action.as_db_parts();
        let ts = now_ms();
        conn.execute(
            "INSERT INTO sec_column_policies (db_name, table_name, column_name, policy_name, grantee_type, grantee_name, action, mask_expr, comment, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10) \
             ON CONFLICT(db_name, table_name, column_name, policy_name) DO UPDATE SET \
               grantee_type = excluded.grantee_type, grantee_name = excluded.grantee_name, \
               action = excluded.action, mask_expr = excluded.mask_expr, \
               comment = excluded.comment, updated_at_ms = excluded.updated_at_ms",
            params![
                policy.db_name,
                policy.table_name,
                policy.column_name,
                policy.policy_name,
                policy.grantee.kind_str(),
                policy.grantee.name_str(),
                act_str,
                mask_expr,
                policy.comment,
                ts
            ],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub(super) fn drop_column_policy(
        &self,
        db_name: &str,
        table_name: &str,
        column_name: &str,
        policy_name: &str,
        if_exists: bool,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let affected = conn
            .execute(
                "DELETE FROM sec_column_policies \
                 WHERE db_name = ?1 AND table_name = ?2 AND column_name = ?3 AND policy_name = ?4",
                params![db_name, table_name, column_name, policy_name],
            )
            .map_err(map_err)?;
        if affected == 0 && !if_exists {
            return Err(RustSqlError::Sqlite {
                code: 1,
                message: format!(
                    "column policy '{policy_name}' on {db_name}.{table_name}.{column_name} does not exist"
                ),
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn append_audit_event(
        &self,
        event_type: &str,
        protocol: &str,
        auth_user: &str,
        effective_user: &str,
        db_name: &str,
        target: &str,
        status: &str,
        detail: &str,
    ) -> Result<()> {
        // Serialize with `op_lock` (before `conn`) so concurrent audit inserts can never
        // interleave inside an open replicated/purge transaction and get silently rolled back.
        let _op = self.op_lock.lock();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO sec_audit_log \
             (ts_ms, event_type, protocol, auth_user, effective_user, db_name, target, status, detail) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                now_ms(),
                event_type,
                protocol,
                auth_user,
                effective_user,
                db_name,
                target,
                status,
                detail
            ],
        )
        .map_err(map_err)?;
        let n = self.audit_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if n.is_multiple_of(AUDIT_PRUNE_INTERVAL) {
            let _ = conn.execute(
                "DELETE FROM sec_audit_log WHERE id <= (SELECT id FROM sec_audit_log ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                params![MAX_AUDIT_LOG_ROWS],
            );
        }
        Ok(())
    }

    pub(super) fn query_audit_log(
        &self,
        user_filter: Option<&str>,
        type_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditLogEntry>> {
        // Serialize with `op_lock` (before `conn`) so `SHOW RUSTSQL AUDIT` never observes
        // uncommitted rows from an in-flight transaction on the shared SQLite connection.
        let _op = self.op_lock.lock();
        let conn = self.conn.lock();
        let capped = (limit.clamp(1, 1000)) as i64;
        let u_pat = user_filter.map(|s| s.to_ascii_lowercase());
        let t_pat = type_filter.map(|s| s.to_ascii_uppercase());
        let mut stmt = conn
            .prepare(
                "SELECT id, ts_ms, event_type, protocol, auth_user, effective_user, db_name, target, status, detail \
                 FROM sec_audit_log \
                 WHERE (?1 IS NULL OR lower(auth_user) = ?1 OR lower(effective_user) = ?1) \
                   AND (?2 IS NULL OR upper(event_type) = ?2) \
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(map_err)?;
        let rows = stmt
            .query_map(params![u_pat, t_pat, capped], |r| {
                Ok(AuditLogEntry {
                    id: r.get(0)?,
                    ts_ms: r.get(1)?,
                    event_type: r.get(2)?,
                    protocol: r.get(3)?,
                    auth_user: r.get(4)?,
                    effective_user: r.get(5)?,
                    db_name: r.get(6)?,
                    target: r.get(7)?,
                    status: r.get(8)?,
                    detail: r.get(9)?,
                })
            })
            .map_err(map_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_err)?);
        }
        Ok(out)
    }

    pub(super) fn delete_orphan_entries(&self, orphans: &[OrphanPolicyEntry]) -> Result<u64> {
        let conn = self.conn.lock();
        let mut removed = 0u64;
        for o in orphans {
            let n = match o.object_kind {
                "GRANT" => conn
                    .execute(
                        "DELETE FROM sec_table_grants \
                         WHERE grantee_type = ?1 AND grantee_name = ?2 AND db_name = ?3 AND object_name = ?4",
                        params![o.grantee.kind_str(), o.grantee.name_str(), o.db_name, o.object_name],
                    )
                    .map_err(map_err)?,
                "ROW_POLICY" => conn
                    .execute(
                        "DELETE FROM sec_row_policies \
                         WHERE db_name = ?1 AND table_name = ?2 AND policy_name = ?3",
                        params![o.db_name, o.object_name, o.rule_name],
                    )
                    .map_err(map_err)?,
                "COLUMN_POLICY" => conn
                    .execute(
                        "DELETE FROM sec_column_policies \
                         WHERE db_name = ?1 AND table_name = ?2 AND column_name = ?3 AND policy_name = ?4",
                        params![o.db_name, o.object_name, o.column_name, o.rule_name],
                    )
                    .map_err(map_err)?,
                _ => 0,
            };
            removed += n as u64;
        }
        Ok(removed)
    }
}
