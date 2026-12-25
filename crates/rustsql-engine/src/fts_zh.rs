//! Native deterministic Chinese + ASCII/Unicode FTS5 tokenizer (`tokenize = 'rustsql_zh'`).
//!
//! Zero external dictionary files and zero locale/version drift so Raft cluster nodes produce
//! bit-identical FTS5 inverted index pages.
//!
//! Position-aligned CJK unigram + colocated bigram design:
//! - Contiguous ASCII / non-CJK alphanumeric runs are emitted as lowercased whole tokens (1 pos).
//! - Each CJK character in a contiguous CJK run occupies exactly 1 FTS5 position:
//!   - **Document indexing (`FTS5_TOKENIZE_DOCUMENT`)**: emits the CJK unigram at `pos`
//!     (`colocated = false`) plus the 2-character CJK bigram starting at `pos` (`colocated = true`)
//!     whenever another CJK char follows. Because bigrams are colocated on their leading char's
//!     position, the FTS5 position axis advances strictly 1:1 per CJK character.
//!   - **Query tokenization (`FTS5_TOKENIZE_QUERY`)**: for a CJK run of length `L >= 2`, emits
//!     overlapping bigrams at positions `0..L-1` followed by the trailing unigram at position `L-1`
//!     (total `L` positions). Single-char runs emit `[c0]` (1 position). This guarantees exact
//!     position alignment with the document index for unspaced multi-word Chinese queries
//!     (`客户压力`, `高净值客户`), explicit phrases (`"中华 人民"`), mixed CJK+ASCII (`腾讯云COS`,
//!     `图片OCR`), 2-char OOV substrings (`胖塔`, `佳健`, `高净`), and prefix queries (`客*`, `预警*`)
//!     while using selective bigram posting lists for 2+ char terms.
//!   - **Auxiliary highlight/snippet (`FTS5_TOKENIZE_AUX`)**: emits only non-colocated base tokens
//!     (1 CJK char or 1 non-CJK word per position) with strictly non-overlapping UTF-8 byte spans.

use crate::sqlite_util::map_sqlite_err;
use rusqlite::{Connection, ffi};
use rustsql_common::{Result, RustSqlError};
use std::ffi::{c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

const FTS5_TOKEN_COLOCATED: c_int = 0x0001;
const FTS5_TOKENIZE_QUERY: c_int = 0x0001;
const FTS5_TOKENIZE_AUX: c_int = 0x0008;
const SQLITE_OK: c_int = 0;
const SQLITE_ERROR: c_int = 1;

type Fts5TokenCallback =
    unsafe extern "C" fn(*mut c_void, c_int, *const c_char, c_int, c_int, c_int) -> c_int;
type Fts5CreateFn =
    unsafe extern "C" fn(*mut c_void, *mut *const c_char, c_int, *mut *mut c_void) -> c_int;
type Fts5DeleteFn = unsafe extern "C" fn(*mut c_void);
type Fts5TokenizeFn = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    c_int,
    *const c_char,
    c_int,
    Option<Fts5TokenCallback>,
) -> c_int;
type Fts5CreateTokenizerFn = unsafe extern "C" fn(
    *mut Fts5Api,
    *const c_char,
    *mut c_void,
    *mut Fts5Tokenizer,
    Option<unsafe extern "C" fn(*mut c_void)>,
) -> c_int;

#[repr(C)]
struct Fts5Tokenizer {
    x_create: Option<Fts5CreateFn>,
    x_delete: Option<Fts5DeleteFn>,
    x_tokenize: Option<Fts5TokenizeFn>,
}

#[repr(C)]
struct Fts5Api {
    i_version: c_int,
    x_create_tokenizer: Option<Fts5CreateTokenizerFn>,
}

/// Tokenization mode matching SQLite FTS5 `FTS5_TOKENIZE_*` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZhTokenizeMode {
    Document,
    Query,
    Aux,
}

/// A normalized token ready to be emitted into SQLite FTS5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZhToken {
    pub text: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub colocated: bool,
}

#[inline]
fn is_cjk_char(c: char) -> bool {
    matches!(
        c as u32,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2EBEF
            | 0x2F800..=0x2FA1F
            | 0x30000..=0x323AF
    )
}

#[inline]
fn is_non_cjk_word_char(c: char) -> bool {
    c.is_alphanumeric() && !is_cjk_char(c)
}

/// Deterministic tokenization used by the `rustsql_zh` FTS5 tokenizer.
pub fn tokenize_zh(text: &str, is_query: bool) -> Vec<ZhToken> {
    let mode = if is_query {
        ZhTokenizeMode::Query
    } else {
        ZhTokenizeMode::Document
    };
    tokenize_zh_with_mode(text, mode)
}

/// Deterministic tokenization with explicit FTS5 mode (`Document`, `Query`, or `Aux`).
pub fn tokenize_zh_with_mode(text: &str, mode: ZhTokenizeMode) -> Vec<ZhToken> {
    if text.is_empty() {
        return Vec::new();
    }

    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let total_bytes = text.len();
    let char_end = |idx: usize| -> usize {
        chars
            .get(idx + 1)
            .map(|(off, _)| *off)
            .unwrap_or(total_bytes)
    };

    let mut out: Vec<ZhToken> = Vec::with_capacity(chars.len());
    let mut i = 0usize;

    while i < chars.len() {
        let (b_start, ch) = chars[i];

        if is_cjk_char(ch) {
            let run_start = i;
            while i < chars.len() && is_cjk_char(chars[i].1) {
                i += 1;
            }
            let run_end = i;
            let run_len = run_end - run_start;

            match mode {
                ZhTokenizeMode::Document => {
                    for p in run_start..run_end {
                        let (bs, c0) = chars[p];
                        let be = char_end(p);
                        let mut uni = String::with_capacity(4);
                        uni.push(c0);
                        out.push(ZhToken {
                            text: uni,
                            byte_start: bs,
                            byte_end: be,
                            colocated: false,
                        });
                        if p + 1 < run_end {
                            let mut bg = String::with_capacity(8);
                            bg.push(c0);
                            bg.push(chars[p + 1].1);
                            out.push(ZhToken {
                                text: bg,
                                byte_start: bs,
                                byte_end: char_end(p + 1),
                                colocated: true,
                            });
                        }
                    }
                }
                ZhTokenizeMode::Query => {
                    if run_len == 1 {
                        let (bs, c0) = chars[run_start];
                        let mut uni = String::with_capacity(4);
                        uni.push(c0);
                        out.push(ZhToken {
                            text: uni,
                            byte_start: bs,
                            byte_end: char_end(run_start),
                            colocated: false,
                        });
                    } else {
                        for p in run_start..(run_end - 1) {
                            let (bs, c0) = chars[p];
                            let mut bg = String::with_capacity(8);
                            bg.push(c0);
                            bg.push(chars[p + 1].1);
                            out.push(ZhToken {
                                text: bg,
                                byte_start: bs,
                                byte_end: char_end(p + 1),
                                colocated: false,
                            });
                        }
                        let last = run_end - 1;
                        let (bs, c_last) = chars[last];
                        let mut uni = String::with_capacity(4);
                        uni.push(c_last);
                        out.push(ZhToken {
                            text: uni,
                            byte_start: bs,
                            byte_end: char_end(last),
                            colocated: false,
                        });
                    }
                }
                ZhTokenizeMode::Aux => {
                    for (p, &(bs, c0)) in chars.iter().enumerate().take(run_end).skip(run_start) {
                        let mut uni = String::with_capacity(4);
                        uni.push(c0);
                        out.push(ZhToken {
                            text: uni,
                            byte_start: bs,
                            byte_end: char_end(p),
                            colocated: false,
                        });
                    }
                }
            }
            continue;
        }

        if is_non_cjk_word_char(ch) {
            let run_start = i;
            while i < chars.len() && is_non_cjk_word_char(chars[i].1) {
                i += 1;
            }
            let b_end = char_end(i - 1);
            let norm = text[b_start..b_end].to_lowercase();
            if !norm.is_empty() {
                out.push(ZhToken {
                    text: norm,
                    byte_start: b_start,
                    byte_end: b_end,
                    colocated: false,
                });
            }
            let _ = run_start;
            continue;
        }

        i += 1;
    }

    out
}

/// Tokenize an arbitrary raw byte slice, skipping any invalid UTF-8 byte sequences while
/// preserving exact byte offsets within `slice` (`0 <= byte_start < byte_end <= slice.len()`).
fn tokenize_raw_bytes(slice: &[u8], mode: ZhTokenizeMode) -> Vec<ZhToken> {
    if let Ok(valid) = std::str::from_utf8(slice) {
        return tokenize_zh_with_mode(valid, mode);
    }

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < slice.len() {
        match std::str::from_utf8(&slice[pos..]) {
            Ok(valid) => {
                for mut tok in tokenize_zh_with_mode(valid, mode) {
                    tok.byte_start += pos;
                    tok.byte_end += pos;
                    out.push(tok);
                }
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    // SAFETY: `from_utf8` guarantees `&slice[pos..pos + valid_len]` is valid UTF-8.
                    let valid =
                        unsafe { std::str::from_utf8_unchecked(&slice[pos..pos + valid_len]) };
                    for mut tok in tokenize_zh_with_mode(valid, mode) {
                        tok.byte_start += pos;
                        tok.byte_end += pos;
                        out.push(tok);
                    }
                }
                let skip = err.error_len().unwrap_or(slice.len() - pos - valid_len).max(1);
                pos = pos.saturating_add(valid_len).saturating_add(skip);
            }
        }
    }
    out
}

unsafe extern "C" fn rustsql_zh_create(
    _ctx: *mut c_void,
    _az_arg: *mut *const c_char,
    n_arg: c_int,
    pp_out: *mut *mut c_void,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if n_arg != 0 {
            return SQLITE_ERROR;
        }
        if !pp_out.is_null() {
            // Non-null sentinel pointer (never dereferenced or freed by rustsql_zh_delete).
            unsafe {
                *pp_out = ptr::dangling_mut::<c_void>();
            }
        }
        SQLITE_OK
    }))
    .unwrap_or(SQLITE_ERROR)
}

unsafe extern "C" fn rustsql_zh_delete(_p_tok: *mut c_void) {}

unsafe extern "C" fn rustsql_zh_tokenize(
    _p_tok: *mut c_void,
    p_ctx: *mut c_void,
    flags: c_int,
    p_text: *const c_char,
    n_text: c_int,
    x_token: Option<Fts5TokenCallback>,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(cb) = x_token else {
            return SQLITE_OK;
        };
        if p_text.is_null() || n_text <= 0 {
            return SQLITE_OK;
        }
        let slice = unsafe { std::slice::from_raw_parts(p_text as *const u8, n_text as usize) };
        let mode = if (flags & FTS5_TOKENIZE_QUERY) != 0 {
            ZhTokenizeMode::Query
        } else if (flags & FTS5_TOKENIZE_AUX) != 0 {
            ZhTokenizeMode::Aux
        } else {
            ZhTokenizeMode::Document
        };

        let tokens = tokenize_raw_bytes(slice, mode);
        for tok in tokens {
            let Ok(tok_len) = c_int::try_from(tok.text.len()) else {
                return SQLITE_ERROR;
            };
            let Ok(b_start) = c_int::try_from(tok.byte_start) else {
                return SQLITE_ERROR;
            };
            let Ok(b_end) = c_int::try_from(tok.byte_end) else {
                return SQLITE_ERROR;
            };
            debug_assert!(b_start >= 0 && b_end >= b_start && b_end <= n_text);
            let tflags = if tok.colocated {
                FTS5_TOKEN_COLOCATED
            } else {
                0
            };
            let rc = unsafe {
                cb(
                    p_ctx,
                    tflags,
                    tok.text.as_ptr() as *const c_char,
                    tok_len,
                    b_start,
                    b_end,
                )
            };
            if rc != SQLITE_OK {
                return rc;
            }
        }
        SQLITE_OK
    }))
    .unwrap_or(SQLITE_ERROR)
}

/// Register the built-in `rustsql_zh` FTS5 tokenizer on a SQLite connection.
pub fn register_fts5_zh_tokenizer(conn: &Connection) -> Result<()> {
    // SAFETY: Standard SQLite FTS5 C extension registration via `SELECT fts5(?1)` + `sqlite3_bind_pointer`.
    unsafe {
        let db = conn.handle();
        let sql = c"SELECT fts5(?1)";
        let mut stmt: *mut ffi::sqlite3_stmt = ptr::null_mut();
        let rc = ffi::sqlite3_prepare_v2(db, sql.as_ptr(), -1, &mut stmt, ptr::null_mut());
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(RustSqlError::Internal(format!(
                "failed to prepare FTS5 API lookup (code {rc})"
            )));
        }

        let mut p_api: *mut Fts5Api = ptr::null_mut();
        let bind_rc = ffi::sqlite3_bind_pointer(
            stmt,
            1,
            (&mut p_api as *mut *mut Fts5Api) as *mut c_void,
            c"fts5_api_ptr".as_ptr(),
            None,
        );
        let step_rc = if bind_rc == SQLITE_OK {
            ffi::sqlite3_step(stmt)
        } else {
            bind_rc
        };
        ffi::sqlite3_finalize(stmt);

        if bind_rc != SQLITE_OK || (step_rc != ffi::SQLITE_ROW && step_rc != ffi::SQLITE_DONE) {
            return Err(RustSqlError::Internal(format!(
                "failed to query FTS5 API pointer (bind={bind_rc}, step={step_rc})"
            )));
        }
        if p_api.is_null() {
            return Err(RustSqlError::Internal(
                "FTS5 extension returned null fts5_api pointer".to_string(),
            ));
        }
        if (*p_api).i_version < 2 {
            return Err(RustSqlError::Internal(format!(
                "unsupported FTS5 API version {}",
                (*p_api).i_version
            )));
        }

        let Some(create_tok) = (*p_api).x_create_tokenizer else {
            return Err(RustSqlError::Internal(
                "FTS5 fts5_api missing xCreateTokenizer".to_string(),
            ));
        };

        let mut tokenizer = Fts5Tokenizer {
            x_create: Some(rustsql_zh_create),
            x_delete: Some(rustsql_zh_delete),
            x_tokenize: Some(rustsql_zh_tokenize),
        };
        let reg_rc = create_tok(
            p_api,
            c"rustsql_zh".as_ptr(),
            ptr::null_mut(),
            &mut tokenizer,
            None,
        );
        if reg_rc != SQLITE_OK {
            return Err(map_sqlite_err(rusqlite::Error::SqliteFailure(
                ffi::Error::new(reg_rc),
                Some("failed to register rustsql_zh FTS5 tokenizer".to_string()),
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_zh_handles_chinese_english_and_proper_nouns() {
        let doc_tokens = tokenize_zh("胖塔塔支持客户压力预警规则与净ROI分析", false);
        let words: Vec<&str> = doc_tokens.iter().map(|t| t.text.as_str()).collect();
        assert!(words.contains(&"胖塔"));
        assert!(words.contains(&"塔塔"));
        assert!(words.contains(&"客户"));
        assert!(words.contains(&"预警"));
        assert!(words.contains(&"roi"));

        let q_tokens = tokenize_zh("预警 净ROI", true);
        let q_words: Vec<&str> = q_tokens.iter().map(|t| t.text.as_str()).collect();
        assert!(q_words.contains(&"预警"));
        assert!(q_words.contains(&"roi"));
    }

    #[test]
    fn tokenize_raw_bytes_keeps_offsets_within_bounds_for_invalid_utf8() {
        let raw: &[u8] = &[0xff, 0xfe, b' ', 0xe4, 0xb8, 0xad, 0xe6, 0x96, 0x87, 0x80];
        let toks = tokenize_raw_bytes(raw, ZhTokenizeMode::Document);
        assert!(!toks.is_empty());
        for t in &toks {
            assert!(t.byte_start < t.byte_end && t.byte_end <= raw.len(), "bad span: {t:?}");
        }
        assert!(toks.iter().any(|t| t.text == "中文" && t.byte_start == 3 && t.byte_end == 9));
    }

    #[test]
    fn fts5_rustsql_zh_unspaced_phrases_oov_substrings_and_highlight_work() {
        let conn = Connection::open_in_memory().unwrap();
        register_fts5_zh_tokenizer(&conn).unwrap();
        conn.execute_batch(
            "CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, tokenize = 'rustsql_zh');
             INSERT INTO docs_fts (title, body) VALUES
               ('2026会服奖励考核办法', '针对高净值客户退款与退拒口径，净ROI低于1.2触发预警'),
               ('胖塔塔知识库架构', '支持腾讯云COS存储与多模态图片OCR识别，享佳健康内部知识库'),
               ('中华人民共和国', '支持客户压力预警规则与人工智能算法');",
        )
        .unwrap();

        let cases = [
            ("退款 净ROI", "2026会服奖励考核办法"),
            ("高净值客户", "2026会服奖励考核办法"),
            ("\"高净值客户\"", "2026会服奖励考核办法"),
            ("高净", "2026会服奖励考核办法"),
            ("退拒口径", "2026会服奖励考核办法"),
            ("考核", "2026会服奖励考核办法"),
            ("办法", "2026会服奖励考核办法"),
            ("考核办法", "2026会服奖励考核办法"),
            ("胖塔塔", "胖塔塔知识库架构"),
            ("胖塔", "胖塔塔知识库架构"),
            ("塔塔", "胖塔塔知识库架构"),
            ("知识库架构", "胖塔塔知识库架构"),
            ("知识", "胖塔塔知识库架构"),
            ("腾讯云COS", "胖塔塔知识库架构"),
            ("图片OCR", "胖塔塔知识库架构"),
            ("享佳健康", "胖塔塔知识库架构"),
            ("享佳", "胖塔塔知识库架构"),
            ("佳健", "胖塔塔知识库架构"),
            ("客户压力", "中华人民共和国"),
            ("\"客户压力\"", "中华人民共和国"),
            ("\"客户 压力\"", "中华人民共和国"),
            ("中华人民", "中华人民共和国"),
            ("\"中华 人民\"", "中华人民共和国"),
            ("人民", "中华人民共和国"),
            ("预警*", "2026会服奖励考核办法"),
        ];
        for (query, expected_title) in cases {
            let mut stmt = conn
                .prepare("SELECT title FROM docs_fts WHERE docs_fts MATCH ?1 ORDER BY bm25(docs_fts)")
                .unwrap();
            let hits: Vec<String> = stmt
                .query_map([query], |r| r.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(
                hits.iter().any(|h| h == expected_title),
                "query `{query}` expected `{expected_title}`, got {hits:?}"
            );
        }

        // Verify non-contiguous phrase still does NOT false-match
        let false_hit: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM docs_fts WHERE docs_fts MATCH '客户预警'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(false_hit, 0);

        // Verify highlight merges contiguous CJK spans cleanly
        let hl1: String = conn
            .query_row(
                "SELECT highlight(docs_fts, 1, '[', ']') FROM docs_fts WHERE docs_fts MATCH '客户压力' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hl1, "支持[客户压力]预警规则与人工智能算法");

        let hl2: String = conn
            .query_row(
                "SELECT highlight(docs_fts, 1, '[', ']') FROM docs_fts WHERE docs_fts MATCH '腾讯云COS' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(hl2.contains("[腾讯云COS]"), "unexpected highlight: {hl2}");

        let sn: String = conn
            .query_row(
                "SELECT snippet(docs_fts, 1, '[', ']', '...', 16) FROM docs_fts WHERE docs_fts MATCH '图片' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sn.contains("[图片]"), "unexpected snippet: {sn}");

        // Reject unknown tokenizer arguments explicitly
        let bad_arg = conn.execute_batch(
            "CREATE VIRTUAL TABLE bad_fts USING fts5(a, tokenize = 'rustsql_zh bogus');",
        );
        assert!(bad_arg.is_err());

        // Invalid UTF-8 bytes must not cause out-of-bounds offset errors during highlight
        let bad_bytes: Vec<u8> = vec![0xff, 0xfe, b' ', 0xe4, 0xb8, 0xad, 0xe6, 0x96, 0x87];
        conn.execute(
            "INSERT INTO docs_fts (title, body) VALUES ('badutf8', CAST(?1 AS TEXT))",
            rusqlite::params![bad_bytes],
        )
        .unwrap();
        let raw_hl: Vec<u8> = conn
            .query_row(
                "SELECT CAST(highlight(docs_fts, 1, '[', ']') AS BLOB) FROM docs_fts WHERE docs_fts MATCH '中文'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw_hl, b"\xff\xfe [\xe4\xb8\xad\xe6\x96\x87]");
    }
}
