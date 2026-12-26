pub mod admin;
pub mod rewrite;
pub mod store;
#[cfg(test)]
mod tests;

use arc_swap::ArcSwap;
use chrono::DateTime;
use rustsql_common::{
    EngineKind, QueryResult, Result, RustSqlError, SECURITY_AUDIT_LOG_TARGET, UserConfig, UserRole,
    truncate_sql_for_log,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
pub use store::SecuritySnapshotDump;
use store::SecurityStore;
use tracing::info;

pub const PRIV_SELECT: u8 = 1 << 0;
pub const PRIV_INSERT: u8 = 1 << 1;
pub const PRIV_UPDATE: u8 = 1 << 2;
pub const PRIV_DELETE: u8 = 1 << 3;
pub const PRIV_ALL: u8 = PRIV_SELECT | PRIV_INSERT | PRIV_UPDATE | PRIV_DELETE;

pub fn format_privileges(mask: u8) -> String {
    if mask == PRIV_ALL {
        return "ALL".to_string();
    }
    let mut parts = Vec::with_capacity(4);
    if (mask & PRIV_SELECT) != 0 {
        parts.push("SELECT");
    }
    if (mask & PRIV_INSERT) != 0 {
        parts.push("INSERT");
    }
    if (mask & PRIV_UPDATE) != 0 {
        parts.push("UPDATE");
    }
    if (mask & PRIV_DELETE) != 0 {
        parts.push("DELETE");
    }
    parts.join(",")
}

pub fn parse_privileges_csv(csv: &str) -> u8 {
    let mut mask = 0u8;
    for tok in csv.split(',') {
        match tok.trim().to_ascii_uppercase().as_str() {
            "ALL" => mask |= PRIV_ALL,
            "SELECT" => mask |= PRIV_SELECT,
            "INSERT" => mask |= PRIV_INSERT,
            "UPDATE" => mask |= PRIV_UPDATE,
            "DELETE" => mask |= PRIV_DELETE,
            _ => {}
        }
    }
    mask
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowPolicyMode {
    Permissive,
    Restrictive,
}

impl RowPolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permissive => "permissive",
            Self::Restrictive => "restrictive",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "permissive" => Some(Self::Permissive),
            "restrictive" => Some(Self::Restrictive),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Grantee {
    All,
    Role(String),
    User(String),
}

impl Grantee {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Role(_) => "role",
            Self::User(_) => "user",
        }
    }

    pub fn name_str(&self) -> &str {
        match self {
            Self::All => "*",
            Self::Role(r) => r.as_str(),
            Self::User(u) => u.as_str(),
        }
    }

    pub fn from_parts(kind: &str, name: &str) -> Option<Self> {
        match kind.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "role" => Some(Self::Role(name.to_ascii_lowercase())),
            "user" => Some(Self::User(name.to_ascii_lowercase())),
            _ => None,
        }
    }

    /// Specificity tier for column policy resolution: User (3) > Role (2) > All (1).
    pub fn specificity_tier(&self) -> u8 {
        match self {
            Self::All => 1,
            Self::Role(_) => 2,
            Self::User(_) => 3,
        }
    }

    pub fn matches(&self, username_lower: &str, user_roles: &HashSet<String>) -> bool {
        match self {
            Self::All => true,
            Self::Role(r) => user_roles.contains(r),
            Self::User(u) => u == username_lower,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColumnPolicyAction {
    Allow,
    Deny,
    MaskNull,
    MaskRedact,
    MaskPhone,
    MaskEmail,
    MaskHash,
    MaskExpr(String),
}

impl ColumnPolicyAction {
    pub fn as_db_parts(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::Allow => ("allow", None),
            Self::Deny => ("deny", None),
            Self::MaskNull => ("mask_null", None),
            Self::MaskRedact => ("mask_redact", None),
            Self::MaskPhone => ("mask_phone", None),
            Self::MaskEmail => ("mask_email", None),
            Self::MaskHash => ("mask_hash", None),
            Self::MaskExpr(expr) => ("mask_expr", Some(expr.as_str())),
        }
    }

    pub fn from_db_parts(action: &str, expr: Option<String>) -> Option<Self> {
        match action.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            "mask_null" => Some(Self::MaskNull),
            "mask_redact" => Some(Self::MaskRedact),
            "mask_phone" => Some(Self::MaskPhone),
            "mask_email" => Some(Self::MaskEmail),
            "mask_hash" => Some(Self::MaskHash),
            "mask_expr" => expr.map(Self::MaskExpr),
            _ => None,
        }
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::Allow => "ALLOW".into(),
            Self::Deny => "DENY".into(),
            Self::MaskNull => "MASK NULL".into(),
            Self::MaskRedact => "MASK REDACT".into(),
            Self::MaskPhone => "MASK PHONE".into(),
            Self::MaskEmail => "MASK EMAIL".into(),
            Self::MaskHash => "MASK HASH".into(),
            Self::MaskExpr(e) => format!("MASK EXPR ({e})"),
        }
    }

    /// Resolution priority within the SAME specificity tier:
    /// `Allow` wins to permit explicit exemptions; otherwise more restrictive action wins
    /// (`Deny` > `MaskNull` > `MaskRedact` > `MaskHash` > `MaskPhone`/`MaskEmail` > `MaskExpr`).
    fn same_tier_rank(&self) -> u8 {
        match self {
            Self::Allow => 100,
            Self::Deny => 90,
            Self::MaskNull => 80,
            Self::MaskRedact => 70,
            Self::MaskHash => 60,
            Self::MaskPhone | Self::MaskEmail => 50,
            Self::MaskExpr(_) => 40,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub username: String,
    pub password_hash: String,
    pub base_role: UserRole,
    pub databases: Vec<String>,
    pub default_deny: bool,
    pub can_impersonate: bool,
    pub enabled: bool,
    pub is_bootstrap: bool,
    pub comment: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl UserRecord {
    pub fn to_user_config(&self) -> UserConfig {
        UserConfig {
            username: self.username.clone(),
            password_hash: self.password_hash.clone(),
            role: self.base_role,
            databases: self.databases.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RoleRecord {
    pub role_name: String,
    pub description: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct TableGrant {
    pub grantee: Grantee,
    pub db_name: String,
    pub object_name: String,
    pub privileges: u8,
}

#[derive(Debug, Clone)]
pub struct RowPolicy {
    pub db_name: String,
    pub table_name: String,
    pub policy_name: String,
    pub grantee: Grantee,
    pub mode: RowPolicyMode,
    pub filter_expr: String,
    pub check_expr: Option<String>,
    pub comment: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct ColumnPolicy {
    pub db_name: String,
    pub table_name: String,
    pub column_name: String,
    pub policy_name: String,
    pub grantee: Grantee,
    pub action: ColumnPolicyAction,
    pub comment: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Structured security audit event recorded to `audit.log` and (for high-value security events)
/// persisted in `sec_audit_log` for SQL querying via `SHOW RUSTSQL AUDIT`.
#[derive(Debug, Clone)]
pub struct AuditLogEntry {
    pub id: i64,
    pub ts_ms: i64,
    pub event_type: String,
    pub protocol: String,
    pub auth_user: String,
    pub effective_user: String,
    pub db_name: String,
    pub target: String,
    pub status: String,
    pub detail: String,
}

/// Description of an orphan governance rule whose target database, table/view, or column no longer exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanPolicyEntry {
    pub object_kind: &'static str,
    pub db_name: String,
    pub object_name: String,
    pub column_name: String,
    pub rule_name: String,
    pub grantee: Grantee,
    pub reason: String,
}

/// Format an epoch millisecond timestamp as UTC ISO-8601 (`""` if 0).
pub fn format_ts_ms(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    DateTime::from_timestamp_millis(ms)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// Redact plaintext password literals inside `IDENTIFIED BY '...'`, `IDENTIFIED BY HASH '...'`,
/// and `OLD PASSWORD '...'` (including when SQL comments appear between keywords) before writing
/// SQL text to error logs, slow logs, audit logs, or persistent audit tables.
pub fn redact_sensitive_sql(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut prev_word1 = String::new();
    let mut prev_word2 = String::new();
    while i < n {
        let b = bytes[i];
        // Skip SQL line comments without perturbing keyword state.
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Skip SQL block comments without perturbing keyword state.
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push_str(&sql[start..i]);
            continue;
        }
        if b == b'\'' {
            let should_redact = (prev_word1 == "IDENTIFIED" && prev_word2 == "BY")
                || (prev_word1 == "OLD" && prev_word2 == "PASSWORD");
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if should_redact {
                out.push_str("'***'");
            } else {
                out.push_str(&sql[start..i]);
            }
            prev_word1.clear();
            prev_word2.clear();
            continue;
        }
        if b == b'"' || b == b'`' {
            let q = b;
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == q {
                    if i + 1 < n && bytes[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&sql[start..i]);
            prev_word1.clear();
            prev_word2.clear();
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            out.push_str(word);
            let upper = word.to_ascii_uppercase();
            if upper == "HASH" && prev_word1 == "IDENTIFIED" && prev_word2 == "BY" {
                // Keep `IDENTIFIED BY HASH` hashes masked too for extra caution.
                prev_word1 = "IDENTIFIED".into();
                prev_word2 = "BY".into();
            } else {
                prev_word1 = std::mem::replace(&mut prev_word2, upper);
            }
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Authenticated + effective session identity carried by Native and MySQL connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuthContext {
    /// Original username authenticated during TCP handshake.
    pub auth_user: String,
    /// Current effective username (`== auth_user` unless `SET SESSION AUTHORIZATION` is active).
    pub effective_user: String,
}

impl SessionAuthContext {
    pub fn new(username: impl Into<String>) -> Self {
        let u = username.into();
        Self {
            auth_user: u.clone(),
            effective_user: u,
        }
    }

    pub fn is_impersonating(&self) -> bool {
        !self.auth_user.eq_ignore_ascii_case(&self.effective_user)
    }
}

/// Immutable compiled security snapshot stored inside `ArcSwap` for lock-free O(1) query checks.
#[derive(Debug, Clone, Default)]
pub struct SecuritySnapshot {
    /// Keyed by lowercase username.
    pub users: BTreeMap<String, UserRecord>,
    /// Keyed by lowercase role name.
    pub roles: BTreeMap<String, RoleRecord>,
    /// Lowercase username -> set of direct lowercase role names.
    pub user_roles: HashMap<String, HashSet<String>>,
    /// Lowercase child role -> set of parent roles it inherits from (`GRANT ROLE parent TO ROLE child`).
    pub role_parents: HashMap<String, HashSet<String>>,
    /// Lowercase username -> (lowercase attr_key -> attr_value).
    pub user_attrs: HashMap<String, BTreeMap<String, String>>,
    /// All table/view grants.
    pub table_grants: Vec<TableGrant>,
    /// `(db_lower, table_lower)` -> row policies.
    pub row_policies: HashMap<(String, String), Vec<RowPolicy>>,
    /// `(db_lower, table_lower)` -> column policies.
    pub column_policies: HashMap<(String, String), Vec<ColumnPolicy>>,
    /// Fast flag: true when any table grant, row policy, or column policy exists anywhere.
    pub has_any_governance_rules: bool,
}

impl SecuritySnapshot {
    pub fn user(&self, username: &str) -> Option<&UserRecord> {
        self.users.get(&username.to_ascii_lowercase())
    }

    /// Direct + transitively inherited roles for `username` (cycle-safe BFS).
    pub fn roles_for(&self, username: &str) -> HashSet<String> {
        let mut out = HashSet::new();
        let mut queue = VecDeque::new();
        if let Some(direct) = self.user_roles.get(&username.to_ascii_lowercase()) {
            for r in direct {
                if out.insert(r.clone()) {
                    queue.push_back(r.clone());
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(parents) = self.role_parents.get(&cur) {
                for p in parents {
                    if out.insert(p.clone()) {
                        queue.push_back(p.clone());
                    }
                }
            }
        }
        out
    }

    /// Check whether adding `child_role -> parent_role` inheritance would introduce a cycle.
    pub fn would_create_role_cycle(&self, child_role: &str, parent_role: &str) -> bool {
        let child = child_role.to_ascii_lowercase();
        let parent = parent_role.to_ascii_lowercase();
        if child == parent {
            return true;
        }
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(parent.clone());
        queue.push_back(parent);
        while let Some(cur) = queue.pop_front() {
            if let Some(nexts) = self.role_parents.get(&cur) {
                for n in nexts {
                    if n == &child {
                        return true;
                    }
                    if visited.insert(n.clone()) {
                        queue.push_back(n.clone());
                    }
                }
            }
        }
        false
    }

    pub fn attr_for(&self, username: &str, key: &str) -> Option<&str> {
        self.user_attrs
            .get(&username.to_ascii_lowercase())
            .and_then(|m| m.get(&key.to_ascii_lowercase()))
            .map(String::as_str)
    }

    /// Returns `true` if `username` is an enabled Admin (and bypasses table/row/column policies).
    pub fn is_admin(&self, username: &str) -> bool {
        self.user(username)
            .is_some_and(|u| u.enabled && u.base_role.is_admin())
    }

    /// Check whether `username` can connect to / see `db_name`.
    pub fn can_access_db(&self, username: &str, db_name: &str) -> bool {
        let Some(u) = self.user(username) else {
            return false;
        };
        if !u.enabled {
            return false;
        }
        let target = db_name.trim().to_ascii_lowercase();
        if u.databases.iter().any(|d| {
            let dt = d.trim();
            dt == "*" || dt.eq_ignore_ascii_case(&target)
        }) {
            return true;
        }
        // Implicitly grant database visibility when the user or any of their roles holds
        // at least one table/view grant on that database.
        let uname = username.to_ascii_lowercase();
        let roles = self.roles_for(&uname);
        self.table_grants.iter().any(|g| {
            g.privileges != 0
                && (g.db_name == "*" || g.db_name == target)
                && g.grantee.matches(&uname, &roles)
        })
    }

    /// Whether fine-grained table/view default-deny RBAC is active for `(username, db_name)`.
    pub fn uses_table_rbac(&self, username: &str, db_name: &str) -> bool {
        let Some(u) = self.user(username) else {
            return true;
        };
        if !u.enabled {
            return true;
        }
        if u.base_role.is_admin() {
            return false;
        }
        if u.default_deny {
            return true;
        }
        let uname = username.to_ascii_lowercase();
        let target_db = db_name.to_ascii_lowercase();
        let roles = self.roles_for(&uname);
        self.table_grants.iter().any(|g| {
            (g.db_name == "*" || g.db_name == target_db) && g.grantee.matches(&uname, &roles)
        })
    }

    /// Check whether `(username, db_name)` has ANY active table RBAC, RLS, or CLS restriction.
    pub fn is_restricted_for_db(&self, username: &str, db_name: &str) -> bool {
        let Some(u) = self.user(username) else {
            return true;
        };
        if !u.enabled {
            return true;
        }
        if u.base_role.is_admin() {
            return false;
        }
        if self.uses_table_rbac(username, db_name) {
            return true;
        }
        if !self.has_any_governance_rules {
            return false;
        }
        let target_db = db_name.to_ascii_lowercase();
        if self.row_policies.keys().any(|(d, _)| d == &target_db) {
            return true;
        }
        if self.column_policies.keys().any(|(d, _)| d == &target_db) {
            return true;
        }
        false
    }

    /// Check whether `username` holds `required_priv` (`PRIV_SELECT`, etc.) on `(db_name, object_name)`.
    pub fn has_table_privilege(
        &self,
        username: &str,
        db_name: &str,
        object_name: &str,
        required_priv: u8,
    ) -> bool {
        let Some(u) = self.user(username) else {
            return false;
        };
        if !u.enabled {
            return false;
        }
        if u.base_role.is_admin() {
            return self.can_access_db(username, db_name);
        }
        // Write privileges also require base_role write capability unless explicitly granted
        // via table grant? Enforce defense-in-depth: ReadOnly base role can NEVER write.
        if (required_priv & !PRIV_SELECT) != 0 && !u.base_role.can_write() {
            return false;
        }
        if !self.uses_table_rbac(username, db_name) {
            return self.can_access_db(username, db_name);
        }

        let uname = username.to_ascii_lowercase();
        let target_db = db_name.to_ascii_lowercase();
        let target_obj = object_name.to_ascii_lowercase();
        let roles = self.roles_for(&uname);

        let mut granted_mask = 0u8;
        for g in &self.table_grants {
            if (g.db_name == "*" || g.db_name == target_db)
                && (g.object_name == "*" || g.object_name == target_obj)
                && g.grantee.matches(&uname, &roles)
            {
                granted_mask |= g.privileges;
            }
        }
        (granted_mask & required_priv) == required_priv
    }

    /// Whether `(db_name, object_name)` should appear in `SHOW TABLES` / `information_schema.TABLES`.
    pub fn is_table_visible(&self, username: &str, db_name: &str, object_name: &str) -> bool {
        self.has_table_privilege(username, db_name, object_name, PRIV_SELECT)
    }

    /// Resolve the merged RLS boolean filter SQL for `(username, db_name, table_name)`.
    ///
    /// - Returns `None` if user is Admin or no RLS policies exist on `(db_name, table_name)`.
    /// - Returns `Some("1 = 0")` (Fail-Closed) if policies exist on the table but none match
    ///   as `PERMISSIVE` for this user.
    /// - Returns `Some("(p1 OR p2) AND r1")` otherwise (exact PostgreSQL RLS semantics).
    pub fn effective_row_filter(
        &self,
        username: &str,
        db_name: &str,
        table_name: &str,
    ) -> Option<String> {
        let Some(u) = self.user(username) else {
            return Some("1 = 0".to_string());
        };
        if !u.enabled {
            return Some("1 = 0".to_string());
        }
        if u.base_role.is_admin() {
            return None;
        }
        let key = (db_name.to_ascii_lowercase(), table_name.to_ascii_lowercase());
        let policies = self.row_policies.get(&key)?;
        if policies.is_empty() {
            return None;
        }

        let uname = username.to_ascii_lowercase();
        let roles = self.roles_for(&uname);
        let mut permissive: Vec<&str> = Vec::new();
        let mut restrictive: Vec<&str> = Vec::new();
        for p in policies {
            if p.grantee.matches(&uname, &roles) {
                match p.mode {
                    RowPolicyMode::Permissive => permissive.push(p.filter_expr.as_str()),
                    RowPolicyMode::Restrictive => restrictive.push(p.filter_expr.as_str()),
                }
            }
        }
        if permissive.is_empty() {
            return Some("1 = 0".to_string());
        }

        let wrap_expr = |e: &str| {
            if e.contains("--") {
                format!("({e}\n)")
            } else {
                format!("({e})")
            }
        };
        let perm_clause = if permissive.len() == 1 {
            wrap_expr(permissive[0])
        } else {
            let joined = permissive
                .iter()
                .map(|e| wrap_expr(e))
                .collect::<Vec<_>>()
                .join(" OR ");
            format!("({joined})")
        };

        if restrictive.is_empty() {
            Some(perm_clause)
        } else {
            let restr_joined = restrictive
                .iter()
                .map(|e| wrap_expr(e))
                .collect::<Vec<_>>()
                .join(" AND ");
            Some(format!("({perm_clause} AND {restr_joined})"))
        }
    }

    /// Resolve effective column action for `(username, db_name, table_name, column_name)`.
    /// Specificity precedence: `User` > `Role` > `All`; within the same tier `Allow` wins,
    /// otherwise the most restrictive action wins.
    pub fn effective_column_action(
        &self,
        username: &str,
        db_name: &str,
        table_name: &str,
        column_name: &str,
    ) -> Option<ColumnPolicyAction> {
        let Some(u) = self.user(username) else {
            return Some(ColumnPolicyAction::Deny);
        };
        if !u.enabled {
            return Some(ColumnPolicyAction::Deny);
        }
        if u.base_role.is_admin() {
            return None;
        }
        let key = (db_name.to_ascii_lowercase(), table_name.to_ascii_lowercase());
        let policies = self.column_policies.get(&key)?;
        let col_lower = column_name.to_ascii_lowercase();
        let uname = username.to_ascii_lowercase();
        let roles = self.roles_for(&uname);

        let mut best: Option<(u8, u8, &ColumnPolicyAction)> = None;
        for p in policies {
            if p.column_name == col_lower && p.grantee.matches(&uname, &roles) {
                let tier = p.grantee.specificity_tier();
                let rank = p.action.same_tier_rank();
                let replace = match best {
                    None => true,
                    Some((bt, br, _)) => tier > bt || (tier == bt && rank > br),
                };
                if replace {
                    best = Some((tier, rank, &p.action));
                }
            }
        }
        match best.map(|(_, _, a)| a.clone()) {
            Some(ColumnPolicyAction::Allow) => None,
            other => other,
        }
    }

    /// All active non-Allow column actions for `(username, db_name, table_name)` keyed by lowercase col name.
    pub fn effective_column_actions_for_table(
        &self,
        username: &str,
        db_name: &str,
        table_name: &str,
    ) -> HashMap<String, ColumnPolicyAction> {
        let mut out = HashMap::new();
        let Some(u) = self.user(username) else {
            return out;
        };
        if !u.enabled || u.base_role.is_admin() {
            return out;
        }
        let key = (db_name.to_ascii_lowercase(), table_name.to_ascii_lowercase());
        let Some(policies) = self.column_policies.get(&key) else {
            return out;
        };
        let col_names: BTreeSet<&str> = policies.iter().map(|p| p.column_name.as_str()).collect();
        for col in col_names {
            if let Some(act) = self.effective_column_action(username, db_name, table_name, col) {
                out.insert(col.to_string(), act);
            }
        }
        out
    }

    pub fn is_column_denied(
        &self,
        username: &str,
        db_name: &str,
        table_name: &str,
        column_name: &str,
    ) -> bool {
        matches!(
            self.effective_column_action(username, db_name, table_name, column_name),
            Some(ColumnPolicyAction::Deny)
        )
    }

    pub fn has_denied_columns(&self, username: &str, db_name: &str, table_name: &str) -> bool {
        self.effective_column_actions_for_table(username, db_name, table_name)
            .values()
            .any(|a| matches!(a, ColumnPolicyAction::Deny))
    }

    pub fn table_has_rls_or_cls(&self, username: &str, db_name: &str, table_name: &str) -> bool {
        self.effective_row_filter(username, db_name, table_name)
            .is_some()
            || !self
                .effective_column_actions_for_table(username, db_name, table_name)
                .is_empty()
    }

    pub fn table_has_cls(&self, username: &str, db_name: &str, table_name: &str) -> bool {
        !self
            .effective_column_actions_for_table(username, db_name, table_name)
            .is_empty()
    }

    /// Resolve merged RLS `WITH CHECK` expression for governed non-admin writes (`INSERT`/`UPDATE`).
    ///
    /// - Returns `None` if user is Admin or no row policies exist on `(db_name, table_name)`.
    /// - Returns `Some(None)` if row policies exist on `(db_name, table_name)` but NO matching
    ///   `PERMISSIVE` policy grants a `WITH CHECK` expression (Fail-Closed: writes blocked).
    /// - Returns `Some(Some(expr))` with `(p1 OR p2) AND r1` when writes are permitted under `WITH CHECK`.
    pub fn effective_row_check_filter(
        &self,
        username: &str,
        db_name: &str,
        table_name: &str,
    ) -> Option<Option<String>> {
        let Some(u) = self.user(username) else {
            return Some(None);
        };
        if !u.enabled {
            return Some(None);
        }
        if u.base_role.is_admin() {
            return None;
        }
        let key = (db_name.to_ascii_lowercase(), table_name.to_ascii_lowercase());
        let policies = self.row_policies.get(&key)?;
        if policies.is_empty() {
            return None;
        }
        let uname = username.to_ascii_lowercase();
        let roles = self.roles_for(&uname);
        let mut permissive_checks: Vec<&str> = Vec::new();
        let mut restrictive_checks: Vec<&str> = Vec::new();
        for p in policies {
            if p.grantee.matches(&uname, &roles) {
                match p.mode {
                    RowPolicyMode::Permissive => {
                        if let Some(ref c) = p.check_expr {
                            permissive_checks.push(c.as_str());
                        }
                    }
                    RowPolicyMode::Restrictive => {
                        // A restrictive policy applies its `WITH CHECK` (or falls back to `USING`
                        // if `WITH CHECK` is omitted, matching PostgreSQL RLS semantics!).
                        restrictive_checks.push(p.check_expr.as_deref().unwrap_or(p.filter_expr.as_str()));
                    }
                }
            }
        }
        if permissive_checks.is_empty() {
            return Some(None);
        }
        let wrap_expr = |e: &str| {
            if e.contains("--") {
                format!("({e}\n)")
            } else {
                format!("({e})")
            }
        };
        let perm_clause = if permissive_checks.len() == 1 {
            wrap_expr(permissive_checks[0])
        } else {
            let joined = permissive_checks
                .iter()
                .map(|e| wrap_expr(e))
                .collect::<Vec<_>>()
                .join(" OR ");
            format!("({joined})")
        };
        if restrictive_checks.is_empty() {
            Some(Some(perm_clause))
        } else {
            let restr_joined = restrictive_checks
                .iter()
                .map(|e| wrap_expr(e))
                .collect::<Vec<_>>()
                .join(" AND ");
            Some(Some(format!("({perm_clause} AND {restr_joined})")))
        }
    }

    /// Raw binary `DumpDb` exposes all tables/rows/columns in `main.db` and is therefore
    /// prohibited for any user subject to table RBAC, RLS, or CLS on `db_name`.
    pub fn can_dump_db(&self, username: &str, db_name: &str) -> bool {
        self.can_access_db(username, db_name) && !self.is_restricted_for_db(username, db_name)
    }

    /// CDC streaming exposes raw row change payloads and is prohibited when RLS/CLS applies
    /// to the database; table-RBAC-only users may stream only explicitly granted tables.
    pub fn can_cdc_db(&self, username: &str, db_name: &str, requested_tables: &[String]) -> bool {
        let Some(u) = self.user(username) else {
            return false;
        };
        if !u.enabled || !self.can_access_db(username, db_name) {
            return false;
        }
        if u.base_role.is_admin() {
            return true;
        }
        let target_db = db_name.to_ascii_lowercase();
        let has_rls_or_cls = self.row_policies.keys().any(|(d, _)| d == &target_db)
            || self.column_policies.keys().any(|(d, _)| d == &target_db);
        if has_rls_or_cls {
            return false;
        }
        if !self.uses_table_rbac(username, db_name) {
            return true;
        }
        if requested_tables.is_empty() {
            return self.has_table_privilege(username, db_name, "*", PRIV_SELECT);
        }
        requested_tables
            .iter()
            .all(|t| self.has_table_privilege(username, db_name, t, PRIV_SELECT))
    }
}

/// Process-wide security catalog manager combining static `rustsql.toml` bootstrap users
/// with persistent dynamic RBAC/RLS/CLS rules in `<data_dir>/.security/security.db`.
pub struct SecurityManager {
    store: SecurityStore,
    snapshot: ArcSwap<SecuritySnapshot>,
}

impl SecurityManager {
    pub fn open(data_dir: &Path, bootstrap_users: &[UserConfig]) -> Result<Arc<Self>> {
        let store = SecurityStore::open(data_dir, bootstrap_users)?;
        let initial = store.load_snapshot()?;
        Ok(Arc::new(Self {
            store,
            snapshot: ArcSwap::from_pointee(initial),
        }))
    }

    pub fn snapshot(&self) -> Arc<SecuritySnapshot> {
        self.snapshot.load_full()
    }

    fn reload_snapshot(&self) -> Result<()> {
        let snap = self.store.load_snapshot()?;
        self.snapshot.store(Arc::new(snap));
        Ok(())
    }

    /// Look up an enabled user (bootstrap or dynamic) for Native / MySQL authentication.
    pub fn find_user_for_auth(&self, username: &str) -> Option<UserConfig> {
        let snap = self.snapshot();
        snap.user(username)
            .filter(|u| u.enabled)
            .map(UserRecord::to_user_config)
    }

    /// Validate whether `auth_username` may switch effective session identity to `target_username`.
    pub fn validate_impersonation(
        &self,
        auth_username: &str,
        target_username: &str,
    ) -> Result<UserRecord> {
        let snap = self.snapshot();
        let Some(auth) = snap.user(auth_username) else {
            return Err(RustSqlError::Permission(format!(
                "authenticated user '{auth_username}' does not exist"
            )));
        };
        if !auth.enabled {
            return Err(RustSqlError::Permission(format!(
                "user '{auth_username}' is disabled"
            )));
        }
        if !(auth.base_role.is_admin() || auth.can_impersonate) {
            return Err(RustSqlError::Permission(format!(
                "user '{auth_username}' does not have IMPERSONATE privilege"
            )));
        }
        let Some(target) = snap.user(target_username) else {
            return Err(RustSqlError::Permission(format!(
                "target authorization user '{target_username}' does not exist"
            )));
        };
        if !target.enabled {
            return Err(RustSqlError::Permission(format!(
                "target authorization user '{target_username}' is disabled"
            )));
        }
        if !auth.base_role.is_admin() && target.base_role.is_admin() {
            return Err(RustSqlError::Permission(format!(
                "non-admin user '{auth_username}' cannot impersonate admin user '{target_username}'"
            )));
        }
        Ok(target.clone())
    }

    /// Attempt to parse and execute a governance admin SQL statement (`CREATE/ALTER/DROP USER/ROLE/POLICY`,
    /// `GRANT/REVOKE`, `SET/DROP USER ATTRIBUTE`, `SHOW RUSTSQL USERS/ROLES/GRANTS/POLICIES`).
    /// Returns `Ok(None)` if `sql` is not a governance admin command.
    pub fn try_execute_admin_sql(
        &self,
        effective_user: &str,
        default_db: &str,
        sql: &str,
    ) -> Result<Option<QueryResult>> {
        admin::try_execute_admin_sql(self, effective_user, default_db, sql)
    }

    /// Apply a canonical local security mutation (e.g., standalone `ALTER CURRENT USER`)
    /// atomically without recording a duplicate `"cluster"` audit entry (caller logs `PASSWORD_CHANGE`).
    pub fn apply_local_canonical_mutation(
        &self,
        default_db: &str,
        sql: &str,
    ) -> Result<QueryResult> {
        let _op = self.store.lock_op();
        self.store.begin_immediate()?;
        match admin::execute_replicated_mutation_in_tx(self, default_db, sql) {
            Ok(res) => {
                self.store.commit_tx()?;
                self.reload_snapshot()?;
                Ok(res)
            }
            Err(e) => {
                let _ = self.store.rollback_tx();
                Err(e)
            }
        }
    }

    /// Apply a Raft-committed security governance mutation atomically with crash-recovery
    /// idempotency (`last_raft_index` persisted in the same SQLite transaction) and real actor
    /// attribution (`actor_auth_user` / `actor_effective_user`, falling back to `"raft"` for
    /// legacy log entries without actor metadata).
    pub fn apply_replicated_admin_sql(
        &self,
        log_index: u64,
        default_db: &str,
        sql: &str,
        actor_auth_user: &str,
        actor_effective_user: &str,
    ) -> Result<QueryResult> {
        let _op = self.store.lock_op();
        if log_index > 0 && log_index <= self.store.last_raft_index()? {
            return Ok(QueryResult::Exec {
                rows_affected: 0,
                last_insert_rowid: 0,
                engine: EngineKind::Sqlite,
                elapsed_us: 0,
            });
        }
        self.store.begin_immediate()?;
        match admin::execute_replicated_mutation_in_tx(self, default_db, sql) {
            Ok(res) => {
                if log_index > 0
                    && let Err(e) = self.store.set_last_raft_index(log_index)
                {
                    let _ = self.store.rollback_tx();
                    return Err(e);
                }
                self.store.commit_tx()?;
                self.reload_snapshot()?;
                drop(_op);
                let auth_actor = if actor_auth_user.is_empty() {
                    "raft"
                } else {
                    actor_auth_user
                };
                let eff_actor = if actor_effective_user.is_empty() {
                    auth_actor
                } else {
                    actor_effective_user
                };
                self.record_audit(
                    "ADMIN_SQL",
                    "cluster",
                    auth_actor,
                    eff_actor,
                    default_db,
                    "",
                    "OK",
                    sql,
                );
                Ok(res)
            }
            Err(e) => {
                let _ = self.store.rollback_tx();
                let is_infra = matches!(e, RustSqlError::Io(_) | RustSqlError::Internal(_));
                if !is_infra && log_index > 0 {
                    let _ = self.store.set_last_raft_index(log_index);
                }
                Err(e)
            }
        }
    }

    /// Export a point-in-time consistent binary snapshot of `.security/security.db` for OpenRaft.
    pub fn export_for_snapshot(&self) -> Result<SecuritySnapshotDump> {
        self.store.export_for_snapshot()
    }

    /// Atomically replace local `.security/security.db` from a Raft snapshot and reload the
    /// lock-free in-memory `SecuritySnapshot` (preserving local `rustsql.toml` bootstrap users).
    pub fn replace_from_snapshot(&self, src_path: &Path) -> Result<()> {
        let _op = self.store.lock_op();
        self.store.replace_from_snapshot_locked(src_path)?;
        self.reload_snapshot()
    }

    /// Record a high-value security audit event to BOTH the structured `audit.log` tracing channel
    /// and the queryable `sec_audit_log` table (`SHOW RUSTSQL AUDIT`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &self,
        event_type: &str,
        protocol: &str,
        auth_user: &str,
        effective_user: &str,
        db_name: &str,
        target: &str,
        status: &str,
        detail: &str,
    ) {
        let safe_detail = truncate_sql_for_log(&redact_sensitive_sql(detail), 512);
        info!(
            target: SECURITY_AUDIT_LOG_TARGET,
            event_type = event_type,
            protocol = protocol,
            auth_user = auth_user,
            effective_user = effective_user,
            db = db_name,
            object = target,
            status = status,
            detail = %safe_detail,
            "security audit event"
        );
        let _ = self.store.append_audit_event(
            event_type,
            protocol,
            auth_user,
            effective_user,
            db_name,
            target,
            status,
            &safe_detail,
        );
    }

    /// Emit a lightweight structured audit record ONLY to the `audit.log` file channel
    /// (zero SQLite write overhead on hot `AUTH_OK` / `DATA_QUERY` paths).
    #[allow(clippy::too_many_arguments)]
    pub fn log_audit_stream(
        &self,
        event_type: &str,
        protocol: &str,
        auth_user: &str,
        effective_user: &str,
        db_name: &str,
        target: &str,
        status: &str,
        detail: &str,
    ) {
        let safe_detail = truncate_sql_for_log(&redact_sensitive_sql(detail), 512);
        info!(
            target: SECURITY_AUDIT_LOG_TARGET,
            event_type = event_type,
            protocol = protocol,
            auth_user = auth_user,
            effective_user = effective_user,
            db = db_name,
            object = target,
            status = status,
            detail = %safe_detail,
            "security audit event"
        );
    }

    /// Query recent persisted security audit events for `SHOW RUSTSQL AUDIT`.
    pub fn query_audit_log(
        &self,
        user_filter: Option<&str>,
        type_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditLogEntry>> {
        self.store.query_audit_log(user_filter, type_filter, limit)
    }

    /// Inspect all stored table grants, row policies, and column policies against live database
    /// metadata and return any entries targeting dropped databases, tables/views, or columns.
    pub fn find_orphan_policies<F>(&self, mut check_object: F) -> Vec<OrphanPolicyEntry>
    where
        F: FnMut(&str, &str) -> (bool, Option<Vec<String>>),
    {
        let snap = self.snapshot();
        let mut out = Vec::new();
        for g in &snap.table_grants {
            if g.db_name == "*" {
                continue;
            }
            if g.object_name == "*" {
                let (db_exists, _) = check_object(&g.db_name, "");
                if !db_exists {
                    out.push(OrphanPolicyEntry {
                        object_kind: "GRANT",
                        db_name: g.db_name.clone(),
                        object_name: g.object_name.clone(),
                        column_name: "*".into(),
                        rule_name: format_privileges(g.privileges),
                        grantee: g.grantee.clone(),
                        reason: format!("database '{}' does not exist", g.db_name),
                    });
                }
                continue;
            }
            let (db_exists, cols_opt) = check_object(&g.db_name, &g.object_name);
            if !db_exists {
                out.push(OrphanPolicyEntry {
                    object_kind: "GRANT",
                    db_name: g.db_name.clone(),
                    object_name: g.object_name.clone(),
                    column_name: "*".into(),
                    rule_name: format_privileges(g.privileges),
                    grantee: g.grantee.clone(),
                    reason: format!("database '{}' does not exist", g.db_name),
                });
            } else if cols_opt.is_none() {
                out.push(OrphanPolicyEntry {
                    object_kind: "GRANT",
                    db_name: g.db_name.clone(),
                    object_name: g.object_name.clone(),
                    column_name: "*".into(),
                    rule_name: format_privileges(g.privileges),
                    grantee: g.grantee.clone(),
                    reason: format!("table or view '{}.{}' does not exist", g.db_name, g.object_name),
                });
            }
        }
        for policies in snap.row_policies.values() {
            for p in policies {
                let (db_exists, cols_opt) = check_object(&p.db_name, &p.table_name);
                if !db_exists || cols_opt.is_none() {
                    out.push(OrphanPolicyEntry {
                        object_kind: "ROW_POLICY",
                        db_name: p.db_name.clone(),
                        object_name: p.table_name.clone(),
                        column_name: "*".into(),
                        rule_name: p.policy_name.clone(),
                        grantee: p.grantee.clone(),
                        reason: if !db_exists {
                            format!("database '{}' does not exist", p.db_name)
                        } else {
                            format!("table or view '{}.{}' does not exist", p.db_name, p.table_name)
                        },
                    });
                } else if let Some(cols) = cols_opt
                    && !cols.is_empty()
                {
                    let mut missing_cols: BTreeSet<String> = BTreeSet::new();
                    for expr_sql in std::iter::once(p.filter_expr.as_str())
                        .chain(p.check_expr.as_deref())
                    {
                        for col_ref in extract_policy_column_refs(expr_sql, &p.table_name) {
                            if !cols.iter().any(|c| c.eq_ignore_ascii_case(&col_ref)) {
                                missing_cols.insert(col_ref);
                            }
                        }
                    }
                    if !missing_cols.is_empty() {
                        let missing_list: Vec<String> = missing_cols.into_iter().collect();
                        let joined = missing_list.join(", ");
                        out.push(OrphanPolicyEntry {
                            object_kind: "ROW_POLICY",
                            db_name: p.db_name.clone(),
                            object_name: p.table_name.clone(),
                            column_name: joined.clone(),
                            rule_name: p.policy_name.clone(),
                            grantee: p.grantee.clone(),
                            reason: format!(
                                "column(s) [{}] referenced by row policy '{}' do not exist on '{}.{}'",
                                joined, p.policy_name, p.db_name, p.table_name
                            ),
                        });
                    }
                }
            }
        }
        for policies in snap.column_policies.values() {
            for p in policies {
                let (db_exists, cols_opt) = check_object(&p.db_name, &p.table_name);
                let reason = if !db_exists {
                    Some(format!("database '{}' does not exist", p.db_name))
                } else if let Some(cols) = cols_opt {
                    if !cols.iter().any(|c| c.eq_ignore_ascii_case(&p.column_name)) {
                        Some(format!(
                            "column '{}.{}.{}' does not exist",
                            p.db_name, p.table_name, p.column_name
                        ))
                    } else {
                        None
                    }
                } else {
                    Some(format!(
                        "table or view '{}.{}' does not exist",
                        p.db_name, p.table_name
                    ))
                };
                if let Some(reason) = reason {
                    out.push(OrphanPolicyEntry {
                        object_kind: "COLUMN_POLICY",
                        db_name: p.db_name.clone(),
                        object_name: p.table_name.clone(),
                        column_name: p.column_name.clone(),
                        rule_name: p.policy_name.clone(),
                        grantee: p.grantee.clone(),
                        reason,
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            (
                a.object_kind,
                &a.db_name,
                &a.object_name,
                &a.column_name,
                &a.rule_name,
            )
                .cmp(&(
                    b.object_kind,
                    &b.db_name,
                    &b.object_name,
                    &b.column_name,
                    &b.rule_name,
                ))
        });
        out
    }

    /// Atomically purge the specified orphan governance rules and reload the snapshot.
    /// Optionally tracks `log_index` for idempotent Raft replay.
    pub fn purge_orphan_policies(
        &self,
        log_index: Option<u64>,
        orphans: &[OrphanPolicyEntry],
    ) -> Result<u64> {
        let _op = self.store.lock_op();
        if let Some(idx) = log_index
            && idx > 0
            && idx <= self.store.last_raft_index()?
        {
            return Ok(0);
        }
        self.store.begin_immediate()?;
        match self.store.delete_orphan_entries(orphans) {
            Ok(removed) => {
                if let Some(idx) = log_index
                    && idx > 0
                    && let Err(e) = self.store.set_last_raft_index(idx)
                {
                    let _ = self.store.rollback_tx();
                    return Err(e);
                }
                self.store.commit_tx()?;
                self.reload_snapshot()?;
                Ok(removed)
            }
            Err(e) => {
                let _ = self.store.rollback_tx();
                Err(e)
            }
        }
    }
}

pub fn validate_sec_ident(kind: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(RustSqlError::Config(format!(
            "invalid {kind} '{raw}': only [a-zA-Z0-9_.-] (1..=64 chars) allowed"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Extract column identifiers directly referencing `table_name` from a row-policy boolean expression
/// (ignoring subquery scopes and SQLite virtual rowid columns) so orphan policy audits detect
/// upstream Doris / local DDL column renames or drops.
fn extract_policy_column_refs(expr_sql: &str, table_name: &str) -> Vec<String> {
    use datafusion::sql::sqlparser::ast::{
        Expr, FunctionArg, FunctionArgExpr, FunctionArguments, SetExpr, Statement,
    };
    use datafusion::sql::sqlparser::dialect::SQLiteDialect;
    use datafusion::sql::sqlparser::parser::Parser;

    let probe = format!("SELECT 1 WHERE ({expr_sql})");
    let Ok(stmts) = Parser::parse_sql(&SQLiteDialect {}, &probe) else {
        return Vec::new();
    };
    let Some(Statement::Query(q)) = stmts.into_iter().next() else {
        return Vec::new();
    };
    let SetExpr::Select(sel) = q.body.as_ref() else {
        return Vec::new();
    };
    let Some(ref selection) = sel.selection else {
        return Vec::new();
    };

    fn walk_expr(expr: &Expr, table_name: &str, out: &mut Vec<String>) {
        match expr {
            Expr::Identifier(id) => {
                // Single-quoted identifiers in SQLite dialect can parse as Identifier with quote_style '\''
                if id.quote_style == Some('\'') {
                    return;
                }
                let lower = id.value.to_ascii_lowercase();
                if matches!(lower.as_str(), "rowid" | "_rowid_" | "oid") {
                    return;
                }
                out.push(lower);
            }
            Expr::CompoundIdentifier(parts) => {
                if parts.len() == 2 && parts[0].value.eq_ignore_ascii_case(table_name) {
                    let lower = parts[1].value.to_ascii_lowercase();
                    if !matches!(lower.as_str(), "rowid" | "_rowid_" | "oid") {
                        out.push(lower);
                    }
                }
            }
            Expr::BinaryOp { left, right, .. } => {
                walk_expr(left, table_name, out);
                walk_expr(right, table_name, out);
            }
            Expr::UnaryOp { expr: inner, .. }
            | Expr::Nested(inner)
            | Expr::IsNull(inner)
            | Expr::IsNotNull(inner)
            | Expr::IsTrue(inner)
            | Expr::IsFalse(inner)
            | Expr::Cast { expr: inner, .. }
            | Expr::Collate { expr: inner, .. } => walk_expr(inner, table_name, out),
            Expr::Between {
                expr: inner,
                low,
                high,
                ..
            } => {
                walk_expr(inner, table_name, out);
                walk_expr(low, table_name, out);
                walk_expr(high, table_name, out);
            }
            Expr::InList {
                expr: inner, list, ..
            } => {
                walk_expr(inner, table_name, out);
                for item in list {
                    walk_expr(item, table_name, out);
                }
            }
            Expr::Like {
                expr: inner,
                pattern,
                ..
            }
            | Expr::ILike {
                expr: inner,
                pattern,
                ..
            } => {
                walk_expr(inner, table_name, out);
                walk_expr(pattern, table_name, out);
            }
            Expr::Case {
                operand,
                conditions,
                else_result,
                ..
            } => {
                if let Some(op) = operand {
                    walk_expr(op, table_name, out);
                }
                for cw in conditions {
                    walk_expr(&cw.condition, table_name, out);
                    walk_expr(&cw.result, table_name, out);
                }
                if let Some(el) = else_result {
                    walk_expr(el, table_name, out);
                }
            }
            Expr::Function(f) => {
                if let FunctionArguments::List(ref list) = f.args {
                    for arg in &list.args {
                        let inner_arg = match arg {
                            FunctionArg::Named { arg, .. }
                            | FunctionArg::Unnamed(arg)
                            | FunctionArg::ExprNamed { arg, .. } => arg,
                        };
                        if let FunctionArgExpr::Expr(e) = inner_arg {
                            walk_expr(e, table_name, out);
                        }
                    }
                }
            }
            // Do not descend into subqueries: inner table scopes may define different columns.
            Expr::Subquery(_) | Expr::Exists { .. } => {}
            Expr::InSubquery { expr: inner, .. } => walk_expr(inner, table_name, out),
            _ => {}
        }
    }

    let mut out = Vec::new();
    walk_expr(selection, table_name, &mut out);
    out
}
