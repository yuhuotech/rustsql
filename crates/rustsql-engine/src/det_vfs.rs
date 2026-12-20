use rand::RngCore;
use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, ffi};
use rustsql_common::{Result, RustSqlError};
use std::cell::Cell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Name of the thin delegating SQLite VFS registered by RustSQL for deterministic
/// wall-clock evaluation (`CURRENT_TIMESTAMP`, `datetime('now')`, triggers, defaults).
pub const DET_VFS_NAME: &str = "rustsql_det";

/// Exact SQLite constant converting Unix epoch milliseconds to SQLite Julian Day milliseconds:
/// `2440587.5 * 86_400 * 1000 = 210_866_760_000_000`.
const UNIX_EPOCH_IN_JULIAN_MS: i64 = 210_866_760_000_000;
const MS_PER_DAY: f64 = 86_400_000.0;
const MAX_RANDOMBLOB_BYTES: usize = crate::sqlite_util::MAX_SQLITE_VALUE_BYTES;

thread_local! {
    /// When `Some(unix_ms)`, SQLite `xCurrentTimeInt64` / `xCurrentTime` return this exact timestamp.
    static DET_TIME_MS: Cell<Option<i64>> = const { Cell::new(None) };
    /// When `Some(state)`, custom `random()` / `randomblob()` use SplitMix64 starting from `state`.
    static DET_RNG_STATE: Cell<Option<u64>> = const { Cell::new(None) };
}

static VFS_INIT: OnceLock<std::result::Result<(), String>> = OnceLock::new();
static DET_VFS_CNAME: &CStr = c"rustsql_det";

/// Capture current wall-clock UTC time in milliseconds for deterministic Raft log entries.
pub fn current_wall_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Generate a fresh random seed for a new Raft log entry on the Leader.
pub fn generate_rng_seed() -> u64 {
    rand::rng().next_u64()
}

/// Execute `f` with deterministic wall-clock time and PRNG seed bound to the current OS thread.
/// Automatically restores any previous context on return or unwind.
pub fn with_deterministic_context<T>(wall_time_ms: i64, rng_seed: u64, f: impl FnOnce() -> T) -> T {
    struct Guard {
        prev_time: Option<i64>,
        prev_rng: Option<u64>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            DET_TIME_MS.with(|c| c.set(self.prev_time));
            DET_RNG_STATE.with(|c| c.set(self.prev_rng));
        }
    }
    let prev_time = DET_TIME_MS.with(|c| c.replace(Some(wall_time_ms)));
    let prev_rng = DET_RNG_STATE.with(|c| c.replace(Some(rng_seed)));
    let _guard = Guard {
        prev_time,
        prev_rng,
    };
    f()
}

#[inline]
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Return deterministic Raft wall-clock milliseconds when pinned, else current UTC wall time.
pub(crate) fn effective_wall_time_ms() -> i64 {
    DET_TIME_MS.with(|c| c.get()).unwrap_or_else(current_wall_time_ms)
}

pub(crate) fn next_random_u64() -> u64 {
    DET_RNG_STATE.with(|cell| {
        if let Some(mut s) = cell.get() {
            let out = splitmix64_next(&mut s);
            cell.set(Some(s));
            out
        } else {
            rand::rng().next_u64()
        }
    })
}

fn coerce_sqlite_randomblob_len(val: rusqlite::types::ValueRef<'_>) -> rusqlite::Result<usize> {
    let raw_n: i64 = match val {
        rusqlite::types::ValueRef::Null => 0,
        rusqlite::types::ValueRef::Integer(i) => i,
        rusqlite::types::ValueRef::Real(f) => {
            if !f.is_finite() {
                if f.is_sign_positive() && f.is_infinite() {
                    return Err(rusqlite::Error::UserFunctionError(
                        "string or blob too big".into(),
                    ));
                }
                0
            } else if f > MAX_RANDOMBLOB_BYTES as f64 {
                return Err(rusqlite::Error::UserFunctionError(
                    "string or blob too big".into(),
                ));
            } else if f < 1.0 {
                0
            } else {
                f as i64
            }
        }
        rusqlite::types::ValueRef::Text(bytes) | rusqlite::types::ValueRef::Blob(bytes) => {
            let s = std::str::from_utf8(bytes).unwrap_or("");
            parse_sqlite_leading_i64(s)
        }
    };
    if raw_n > MAX_RANDOMBLOB_BYTES as i64 {
        return Err(rusqlite::Error::UserFunctionError(
            "string or blob too big".into(),
        ));
    }
    Ok(if raw_n < 1 { 1usize } else { raw_n as usize })
}

fn parse_sqlite_leading_i64(s: &str) -> i64 {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() {
        if bytes[i] == b'-' {
            neg = true;
            i += 1;
        } else if bytes[i] == b'+' {
            i += 1;
        }
    }
    let mut acc: i64 = 0;
    let mut has_digit = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digit = true;
        let d = (bytes[i] - b'0') as i64;
        acc = acc.saturating_mul(10).saturating_add(d);
        i += 1;
    }
    if !has_digit {
        return 0;
    }
    if neg { acc.saturating_neg() } else { acc }
}

/// Install deterministic-aware `random()` and `randomblob(n)` scalar functions on a SQLite connection.
/// Outside `with_deterministic_context`, they behave identically to stock SQLite using OS CSPRNG.
pub fn install_deterministic_rng_functions(conn: &Connection) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8;
    conn.create_scalar_function("random", 0, flags, |_ctx| Ok(next_random_u64() as i64))
        .map_err(crate::sqlite_util::map_sqlite_err)?;

    conn.create_scalar_function("randomblob", 1, flags, |ctx| {
        let n = coerce_sqlite_randomblob_len(ctx.get_raw(0))?;
        let mut buf = vec![0u8; n];
        let mut i = 0;
        while i < n {
            let chunk = next_random_u64().to_le_bytes();
            let take = (n - i).min(8);
            buf[i..i + take].copy_from_slice(&chunk[..take]);
            i += take;
        }
        Ok(buf)
    })
    .map_err(crate::sqlite_util::map_sqlite_err)?;
    Ok(())
}

/// Register the `rustsql_det` delegating SQLite VFS once per process.
/// All filesystem, locking, WAL, and SHM operations delegate verbatim to SQLite's default OS VFS.
pub fn ensure_det_vfs_registered() -> Result<()> {
    let res = VFS_INIT.get_or_init(|| unsafe { register_det_vfs_inner() });
    match res {
        Ok(()) => Ok(()),
        Err(msg) => Err(RustSqlError::Internal(msg.clone())),
    }
}

unsafe fn register_det_vfs_inner() -> std::result::Result<(), String> {
    let rc = unsafe { ffi::sqlite3_initialize() };
    if rc != ffi::SQLITE_OK {
        return Err(format!("sqlite3_initialize failed with code {rc}"));
    }
    let base = unsafe { ffi::sqlite3_vfs_find(ptr::null()) };
    if base.is_null() {
        return Err("default SQLite VFS not found".to_string());
    }
    let base_ref = unsafe { &*base };
    let vfs = Box::new(ffi::sqlite3_vfs {
        iVersion: base_ref.iVersion,
        szOsFile: base_ref.szOsFile,
        mxPathname: base_ref.mxPathname,
        pNext: ptr::null_mut(),
        zName: DET_VFS_CNAME.as_ptr(),
        pAppData: base as *mut c_void,
        xOpen: Some(det_x_open),
        xDelete: Some(det_x_delete),
        xAccess: Some(det_x_access),
        xFullPathname: Some(det_x_full_pathname),
        xDlOpen: base_ref.xDlOpen.map(|_| det_x_dl_open as _),
        xDlError: base_ref.xDlError.map(|_| det_x_dl_error as _),
        xDlSym: base_ref.xDlSym.map(|_| det_x_dl_sym as _),
        xDlClose: base_ref.xDlClose.map(|_| det_x_dl_close as _),
        xRandomness: Some(det_x_randomness),
        xSleep: Some(det_x_sleep),
        xCurrentTime: Some(det_x_current_time),
        xGetLastError: Some(det_x_get_last_error),
        xCurrentTimeInt64: Some(det_x_current_time_int64),
        xSetSystemCall: base_ref.xSetSystemCall.map(|_| det_x_set_system_call as _),
        xGetSystemCall: base_ref.xGetSystemCall.map(|_| det_x_get_system_call as _),
        xNextSystemCall: base_ref
            .xNextSystemCall
            .map(|_| det_x_next_system_call as _),
    });
    let vfs_ptr = Box::into_raw(vfs);
    let rc = unsafe { ffi::sqlite3_vfs_register(vfs_ptr, 0) };
    if rc != ffi::SQLITE_OK {
        unsafe {
            drop(Box::from_raw(vfs_ptr));
        }
        return Err(format!("sqlite3_vfs_register failed with code {rc}"));
    }
    Ok(())
}

#[inline]
unsafe fn parent_vfs(vfs: *mut ffi::sqlite3_vfs) -> *mut ffi::sqlite3_vfs {
    unsafe { (*vfs).pAppData as *mut ffi::sqlite3_vfs }
}

unsafe extern "C" fn det_x_open(
    vfs: *mut ffi::sqlite3_vfs,
    z_name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    p_out_flags: *mut c_int,
) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xOpen {
            Some(f) => f(base, z_name, file, flags, p_out_flags),
            None => ffi::SQLITE_ERROR,
        }
    }
}

unsafe extern "C" fn det_x_delete(
    vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    sync_dir: c_int,
) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xDelete {
            Some(f) => f(base, z_name, sync_dir),
            None => ffi::SQLITE_OK,
        }
    }
}

unsafe extern "C" fn det_x_access(
    vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    flags: c_int,
    p_res_out: *mut c_int,
) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xAccess {
            Some(f) => f(base, z_name, flags, p_res_out),
            None => ffi::SQLITE_ERROR,
        }
    }
}

unsafe extern "C" fn det_x_full_pathname(
    vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    n_out: c_int,
    z_out: *mut c_char,
) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xFullPathname {
            Some(f) => f(base, z_name, n_out, z_out),
            None => ffi::SQLITE_ERROR,
        }
    }
}

unsafe extern "C" fn det_x_dl_open(
    vfs: *mut ffi::sqlite3_vfs,
    z_filename: *const c_char,
) -> *mut c_void {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xDlOpen {
            Some(f) => f(base, z_filename),
            None => ptr::null_mut(),
        }
    }
}

unsafe extern "C" fn det_x_dl_error(
    vfs: *mut ffi::sqlite3_vfs,
    n_byte: c_int,
    z_err_msg: *mut c_char,
) {
    unsafe {
        let base = parent_vfs(vfs);
        if let Some(f) = (*base).xDlError {
            f(base, n_byte, z_err_msg);
        }
    }
}

unsafe extern "C" fn det_x_dl_sym(
    vfs: *mut ffi::sqlite3_vfs,
    handle: *mut c_void,
    z_symbol: *const c_char,
) -> Option<unsafe extern "C" fn(*mut ffi::sqlite3_vfs, *mut c_void, *const c_char)> {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xDlSym {
            Some(f) => f(base, handle, z_symbol),
            None => None,
        }
    }
}

unsafe extern "C" fn det_x_dl_close(vfs: *mut ffi::sqlite3_vfs, handle: *mut c_void) {
    unsafe {
        let base = parent_vfs(vfs);
        if let Some(f) = (*base).xDlClose {
            f(base, handle);
        }
    }
}

unsafe extern "C" fn det_x_randomness(
    vfs: *mut ffi::sqlite3_vfs,
    n_byte: c_int,
    z_out: *mut c_char,
) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xRandomness {
            Some(f) => f(base, n_byte, z_out),
            None => 0,
        }
    }
}

unsafe extern "C" fn det_x_sleep(vfs: *mut ffi::sqlite3_vfs, microseconds: c_int) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xSleep {
            Some(f) => f(base, microseconds),
            None => 0,
        }
    }
}

unsafe extern "C" fn det_x_current_time(vfs: *mut ffi::sqlite3_vfs, out: *mut f64) -> c_int {
    if let Some(unix_ms) = DET_TIME_MS.with(|c| c.get()) {
        unsafe {
            *out = (unix_ms as f64 + UNIX_EPOCH_IN_JULIAN_MS as f64) / MS_PER_DAY;
        }
        return ffi::SQLITE_OK;
    }
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xCurrentTime {
            Some(f) => f(base, out),
            None => ffi::SQLITE_ERROR,
        }
    }
}

unsafe extern "C" fn det_x_get_last_error(
    vfs: *mut ffi::sqlite3_vfs,
    n_buf: c_int,
    z_buf: *mut c_char,
) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xGetLastError {
            Some(f) => f(base, n_buf, z_buf),
            None => 0,
        }
    }
}

unsafe extern "C" fn det_x_current_time_int64(
    vfs: *mut ffi::sqlite3_vfs,
    out: *mut ffi::sqlite3_int64,
) -> c_int {
    if let Some(unix_ms) = DET_TIME_MS.with(|c| c.get()) {
        unsafe {
            *out = unix_ms.saturating_add(UNIX_EPOCH_IN_JULIAN_MS);
        }
        return ffi::SQLITE_OK;
    }
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xCurrentTimeInt64 {
            Some(f) => f(base, out),
            None => ffi::SQLITE_ERROR,
        }
    }
}

unsafe extern "C" fn det_x_set_system_call(
    vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    p_new_func: ffi::sqlite3_syscall_ptr,
) -> c_int {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xSetSystemCall {
            Some(f) => f(base, z_name, p_new_func),
            None => ffi::SQLITE_NOTFOUND,
        }
    }
}

unsafe extern "C" fn det_x_get_system_call(
    vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
) -> ffi::sqlite3_syscall_ptr {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xGetSystemCall {
            Some(f) => f(base, z_name),
            None => None,
        }
    }
}

unsafe extern "C" fn det_x_next_system_call(
    vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
) -> *const c_char {
    unsafe {
        let base = parent_vfs(vfs);
        match (*base).xNextSystemCall {
            Some(f) => f(base, z_name),
            None => ptr::null(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_util::open_sqlite_conn;
    use rustsql_common::SqliteConfig;

    #[test]
    fn det_vfs_and_rng_produce_identical_rows_across_independent_dbs() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SqliteConfig::default();
        let conn_a = open_sqlite_conn(&dir.path().join("a.db"), &cfg, false).unwrap();
        let conn_b = open_sqlite_conn(&dir.path().join("b.db"), &cfg, false).unwrap();

        let ddl = "CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT DEFAULT CURRENT_TIMESTAMP,
            dt TEXT,
            ue INTEGER,
            r1 INTEGER,
            rb TEXT,
            trig_ts TEXT
        );
        CREATE TRIGGER trg_events AFTER INSERT ON events BEGIN
            UPDATE events SET trig_ts = datetime('now') WHERE id = NEW.id;
        END;";
        conn_a.execute_batch(ddl).unwrap();
        conn_b.execute_batch(ddl).unwrap();

        let fixed_ts_ms = 1_765_432_100_000i64; // 2025-12-11T05:48:20Z
        let fixed_seed = 0xDEAD_BEEF_CAFE_BABEu64;
        let insert_sql = "INSERT INTO events(dt, ue, r1, rb) VALUES (datetime('now'), unixepoch('now'), random(), hex(randomblob(16)))";

        for conn in [&conn_a, &conn_b] {
            with_deterministic_context(fixed_ts_ms, fixed_seed, || {
                conn.execute(insert_sql, []).unwrap();
            });
        }

        let query = "SELECT ts, dt, ue, r1, rb, trig_ts FROM events";
        let row_a: (String, String, i64, i64, String, String) = conn_a
            .query_row(query, [], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap();
        let row_b: (String, String, i64, i64, String, String) = conn_b
            .query_row(query, [], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap();

        assert_eq!(row_a, row_b);
        assert_eq!(row_a.0, "2025-12-11 05:48:20");
        assert_eq!(row_a.1, "2025-12-11 05:48:20");
        assert_eq!(row_a.2, 1_765_432_100);
        assert_eq!(row_a.4.len(), 32);
        assert_eq!(row_a.5, "2025-12-11 05:48:20");
    }

    #[test]
    fn rejects_oversized_randomblob_and_zeroblob_above_64mib() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SqliteConfig::default();
        let rw = open_sqlite_conn(&dir.path().join("cap.db"), &cfg, false).unwrap();
        let ro = open_sqlite_conn(&dir.path().join("cap.db"), &cfg, true).unwrap();

        let over_limit = 64 * 1024 * 1024 + 1;
        assert!(
            rw.query_row(
                &format!("SELECT length(randomblob({over_limit}))"),
                [],
                |r| r.get::<_, i64>(0)
            )
            .is_err(),
            "randomblob above 64 MiB must be rejected"
        );
        assert!(
            rw.query_row(
                &format!("SELECT length(zeroblob({over_limit}))"),
                [],
                |r| r.get::<_, i64>(0)
            )
            .is_err(),
            "zeroblob above 64 MiB must be rejected on rw connection"
        );
        assert!(
            ro.query_row(
                &format!("SELECT length(zeroblob({over_limit}))"),
                [],
                |r| r.get::<_, i64>(0)
            )
            .is_err(),
            "zeroblob above 64 MiB must be rejected on ro connection"
        );
        let mut strict_mem = Connection::open_in_memory().unwrap();
        crate::sqlite_util::install_strict_readonly_authorizer(&mut strict_mem).unwrap();
        assert!(
            strict_mem
                .query_row(
                    &format!("SELECT length(zeroblob({over_limit}))"),
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .is_err(),
            "zeroblob above 64 MiB must be rejected on strict-readonly connection"
        );
        let ok_len: i64 = rw
            .query_row("SELECT length(randomblob(1048576))", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok_len, 1_048_576);
    }

    #[test]
    fn randomblob_coerces_sqlite_text_real_null_and_negative_args() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SqliteConfig::default();
        let rw = open_sqlite_conn(&dir.path().join("coerce.db"), &cfg, false).unwrap();

        let cases: &[(&str, i64)] = &[
            ("SELECT length(randomblob('16'))", 16),
            ("SELECT length(randomblob('16abc'))", 16),
            ("SELECT length(randomblob('  24 '))", 24),
            ("SELECT length(randomblob(3.9))", 3),
            ("SELECT length(randomblob(NULL))", 1),
            ("SELECT length(randomblob(-5))", 1),
            ("SELECT length(randomblob('abc'))", 1),
        ];
        for (sql, expected) in cases {
            let len: i64 = rw.query_row(sql, [], |r| r.get(0)).unwrap();
            assert_eq!(len, *expected, "mismatch for SQL: {sql}");
        }
        assert!(
            rw.query_row("SELECT length(randomblob('99999999999999999999'))", [], |r| {
                r.get::<_, i64>(0)
            })
            .is_err(),
            "overflowing text size must fail with string or blob too big"
        );
    }
}
