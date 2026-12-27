use crate::columnar::segment::{
    ROWID_COL_NAME, SegmentEntry, StreamingSegmentWriter, TARGET_SEGMENT_UNCOMPRESSED_BYTES,
    record_batch_logical_bytes,
};
use crate::sqlite_util::{TableSchemaInfo, introspect_user_tables, map_sqlite_err, strip_leading_comments};
use datafusion::arrow::array::{ArrayRef, Float64Builder, Int64Builder, RecordBatch, StringBuilder};
use datafusion::arrow::datatypes::{DataType, SchemaRef};
use roaring::RoaringTreemap;
use rusqlite::Connection;
use rustsql_common::{ColumnAffinity, EngineKind, QueryResult, Result, RustSqlError};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

struct BulkSuspendGuard<'a> {
    flag: &'a AtomicBool,
    active: bool,
}

impl<'a> BulkSuspendGuard<'a> {
    fn engage(flag: &'a AtomicBool, active: bool) -> Self {
        if active {
            flag.store(true, Ordering::Release);
        }
        Self { flag, active }
    }
}

impl Drop for BulkSuspendGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.flag.store(false, Ordering::Release);
        }
    }
}

const BULK_READ_BUF_BYTES: usize = 4 * 1024 * 1024;
const BULK_ARROW_BATCH_ROWS: usize = 65_536;

/// Parsed specification for server-side streaming bulk import:
/// - PostgreSQL / DuckDB: `COPY tbl [(c1, c2)] FROM '/path/file.csv' [WITH] [(FORMAT csv, HEADER true, DELIMITER ',', NULL '')]`
/// - MySQL: `LOAD DATA INFILE '/path/file.csv' INTO TABLE tbl [FIELDS TERMINATED BY ',' [OPTIONALLY] ENCLOSED BY '"'] [LINES TERMINATED BY '\n'] [IGNORE 1 LINES] [(c1, c2)]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkLoadSpec {
    pub table: String,
    pub columns: Option<Vec<String>>,
    pub file_path: String,
    pub delimiter: u8,
    pub quote: u8,
    pub skip_header_lines: usize,
    pub null_literal: Option<String>,
}

/// Detect and parse a `COPY ... FROM ...` or `LOAD DATA INFILE ...` statement.
/// Returns `Ok(Some(spec))` for a valid bulk load statement, `Ok(None)` for unrelated SQL,
/// and `Err(...)` for malformed `COPY` / `LOAD DATA` syntax.
pub fn parse_bulk_load_sql(sql: &str) -> Result<Option<BulkLoadSpec>> {
    let clean = strip_leading_comments(sql).trim().trim_end_matches(';').trim();
    if clean.is_empty() {
        return Ok(None);
    }
    let first = clean
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if first.eq_ignore_ascii_case("COPY") {
        parse_copy_from(clean).map(Some)
    } else if first.eq_ignore_ascii_case("LOAD") {
        let rest = clean[first.len()..].trim_start();
        let second = rest
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        if second.eq_ignore_ascii_case("DATA") {
            parse_load_data_infile(clean).map(Some)
        } else {
            Ok(None)
        }
    } else {
        Ok(None)
    }
}

/// Lightweight check used by `classify_sql_access` (treats both valid and malformed COPY/LOAD DATA
/// as requiring `AdminBulkLoad` privilege so unauthorized users cannot probe server file paths).
pub fn is_bulk_load_statement(sql: &str) -> bool {
    let clean = strip_leading_comments(sql).trim();
    let mut words = clean
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty());
    match words.next() {
        Some(w0) if w0.eq_ignore_ascii_case("COPY") => true,
        Some(w0) if w0.eq_ignore_ascii_case("LOAD") => {
            words.next().is_some_and(|w1| w1.eq_ignore_ascii_case("DATA"))
        }
        _ => false,
    }
}

fn parse_copy_from(clean: &str) -> Result<BulkLoadSpec> {
    let mut p = ParserCursor::new(clean);
    p.expect_keyword("COPY")?;
    let table = p.read_ident()?;
    let columns = if p.peek_char() == Some('(') {
        Some(p.read_paren_ident_list()?)
    } else {
        None
    };
    p.expect_keyword("FROM")?;
    let file_path = p.read_quoted_string()?;
    if file_path.is_empty() {
        return Err(RustSqlError::Protocol(
            "COPY FROM requires a non-empty file path".to_string(),
        ));
    }

    let mut spec = BulkLoadSpec {
        table,
        columns,
        file_path,
        delimiter: b',',
        quote: b'"',
        skip_header_lines: 0,
        null_literal: None,
    };

    p.skip_ws();
    if p.try_keyword("WITH") {
        p.skip_ws();
    }

    if p.peek_char() == Some('(') {
        p.consume_char('(')?;
        loop {
            p.skip_ws();
            if p.peek_char() == Some(')') {
                p.consume_char(')')?;
                break;
            }
            let opt = p.read_word()?.to_ascii_uppercase();
            match opt.as_str() {
                "FORMAT" => {
                    let fmt = p.read_word_or_quoted()?.to_ascii_lowercase();
                    if fmt != "csv" {
                        return Err(RustSqlError::Protocol(format!(
                            "unsupported COPY FORMAT '{fmt}' (only 'csv' is supported)"
                        )));
                    }
                }
                "HEADER" => {
                    p.skip_ws();
                    let val = if p.peek_char().is_some_and(|c| c != ',' && c != ')') {
                        parse_bool_word(&p.read_word_or_quoted()?)?
                    } else {
                        true
                    };
                    spec.skip_header_lines = usize::from(val);
                }
                "DELIMITER" | "SEP" => {
                    let d = p.read_quoted_string()?;
                    spec.delimiter = parse_single_byte_escape(&d, "DELIMITER")?;
                }
                "QUOTE" => {
                    let q = p.read_quoted_string()?;
                    spec.quote = parse_single_byte_escape(&q, "QUOTE")?;
                }
                "NULL" => {
                    spec.null_literal = Some(p.read_quoted_string()?);
                }
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported COPY option '{other}'"
                    )));
                }
            }
            p.skip_ws();
            if p.peek_char() == Some(',') {
                p.consume_char(',')?;
            } else if p.peek_char() == Some(')') {
                p.consume_char(')')?;
                break;
            } else {
                return Err(RustSqlError::Protocol(
                    "expected ',' or ')' in COPY option list".to_string(),
                ));
            }
        }
    } else {
        // Legacy PostgreSQL unparenthesized options: `COPY tbl FROM 'f' CSV HEADER DELIMITER ','`
        while !p.is_eof() {
            let opt = p.read_word()?.to_ascii_uppercase();
            match opt.as_str() {
                "CSV" => {}
                "HEADER" => spec.skip_header_lines = 1,
                "DELIMITER" => {
                    let d = p.read_quoted_string()?;
                    spec.delimiter = parse_single_byte_escape(&d, "DELIMITER")?;
                }
                "QUOTE" => {
                    let q = p.read_quoted_string()?;
                    spec.quote = parse_single_byte_escape(&q, "QUOTE")?;
                }
                "NULL" => {
                    p.try_keyword("AS");
                    spec.null_literal = Some(p.read_quoted_string()?);
                }
                other => {
                    return Err(RustSqlError::Protocol(format!(
                        "unsupported COPY option '{other}'"
                    )));
                }
            }
            p.skip_ws();
        }
    }

    p.skip_ws();
    if !p.is_eof() {
        return Err(RustSqlError::Protocol(format!(
            "unexpected trailing syntax in COPY FROM: '{}'",
            p.remaining()
        )));
    }
    Ok(spec)
}

fn parse_load_data_infile(clean: &str) -> Result<BulkLoadSpec> {
    let mut p = ParserCursor::new(clean);
    p.expect_keyword("LOAD")?;
    p.expect_keyword("DATA")?;
    if p.try_keyword("LOCAL") {
        return Err(RustSqlError::Protocol(
            "LOAD DATA LOCAL INFILE is not supported; use server-side LOAD DATA INFILE or COPY FROM"
                .to_string(),
        ));
    }
    p.expect_keyword("INFILE")?;
    let file_path = p.read_quoted_string()?;
    if file_path.is_empty() {
        return Err(RustSqlError::Protocol(
            "LOAD DATA INFILE requires a non-empty file path".to_string(),
        ));
    }
    p.expect_keyword("INTO")?;
    p.expect_keyword("TABLE")?;
    let table = p.read_ident()?;

    let mut spec = BulkLoadSpec {
        table,
        columns: None,
        file_path,
        delimiter: b',',
        quote: b'"',
        skip_header_lines: 0,
        null_literal: Some("\\N".to_string()),
    };

    while !p.is_eof() {
        p.skip_ws();
        if p.is_eof() {
            break;
        }
        if p.peek_char() == Some('(') {
            spec.columns = Some(p.read_paren_ident_list()?);
            continue;
        }
        let kw = p.read_word()?.to_ascii_uppercase();
        match kw.as_str() {
            "CHARACTER" => {
                p.expect_keyword("SET")?;
                let _ = p.read_word_or_quoted()?;
            }
            "FIELDS" | "COLUMNS" => loop {
                p.skip_ws();
                if p.try_keyword("TERMINATED") {
                    p.expect_keyword("BY")?;
                    let d = p.read_quoted_string()?;
                    spec.delimiter = parse_single_byte_escape(&d, "FIELDS TERMINATED BY")?;
                } else if p.try_keyword("OPTIONALLY") {
                    p.expect_keyword("ENCLOSED")?;
                    p.expect_keyword("BY")?;
                    let q = p.read_quoted_string()?;
                    spec.quote = parse_single_byte_escape(&q, "ENCLOSED BY")?;
                } else if p.try_keyword("ENCLOSED") {
                    p.expect_keyword("BY")?;
                    let q = p.read_quoted_string()?;
                    spec.quote = parse_single_byte_escape(&q, "ENCLOSED BY")?;
                } else if p.try_keyword("ESCAPED") {
                    p.expect_keyword("BY")?;
                    let _ = p.read_quoted_string()?;
                } else {
                    break;
                }
            },
            "LINES" => {
                if p.try_keyword("STARTING") {
                    p.expect_keyword("BY")?;
                    let _ = p.read_quoted_string()?;
                }
                if p.try_keyword("TERMINATED") {
                    p.expect_keyword("BY")?;
                    let term = p.read_quoted_string()?;
                    if term != "\n" && term != "\\n" && term != "\r\n" && term != "\\r\\n" {
                        return Err(RustSqlError::Protocol(format!(
                            "unsupported LINES TERMINATED BY '{term}' (only \\n / \\r\\n supported)"
                        )));
                    }
                }
            }
            "IGNORE" => {
                let n_str = p.read_word()?;
                let n: usize = n_str.parse().map_err(|_| {
                    RustSqlError::Protocol(format!("invalid IGNORE line count '{n_str}'"))
                })?;
                if !p.try_keyword("LINES") && !p.try_keyword("ROWS") {
                    return Err(RustSqlError::Protocol(
                        "expected LINES or ROWS after IGNORE <n>".to_string(),
                    ));
                }
                spec.skip_header_lines = n;
            }
            other => {
                return Err(RustSqlError::Protocol(format!(
                    "unsupported LOAD DATA INFILE clause '{other}'"
                )));
            }
        }
    }

    Ok(spec)
}

fn parse_bool_word(s: &str) -> Result<bool> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "on" | "yes" => Ok(true),
        "false" | "0" | "off" | "no" => Ok(false),
        _ => Err(RustSqlError::Protocol(format!(
            "invalid boolean option value '{s}'"
        ))),
    }
}

fn parse_single_byte_escape(s: &str, name: &str) -> Result<u8> {
    let unescaped = match s {
        "\\t" => "\t",
        "\\n" => "\n",
        "\\r" => "\r",
        "\\\\" => "\\",
        other => other,
    };
    let bytes = unescaped.as_bytes();
    if bytes.len() != 1 {
        return Err(RustSqlError::Protocol(format!(
            "{name} must be a single ASCII byte, got '{s}'"
        )));
    }
    Ok(bytes[0])
}

struct ParserCursor<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> ParserCursor<'a> {
    fn new(s: &'a str) -> Self {
        Self { s, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.s.len()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.remaining().chars().next() {
            if c.is_whitespace() {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn peek_char(&mut self) -> Option<char> {
        self.skip_ws();
        self.remaining().chars().next()
    }

    fn consume_char(&mut self, expected: char) -> Result<()> {
        self.skip_ws();
        match self.remaining().chars().next() {
            Some(c) if c == expected => {
                self.pos += c.len_utf8();
                Ok(())
            }
            other => Err(RustSqlError::Protocol(format!(
                "expected '{expected}', found {:?}",
                other
            ))),
        }
    }

    fn try_keyword(&mut self, kw: &str) -> bool {
        self.skip_ws();
        let rem = self.remaining();
        if rem.len() < kw.len() {
            return false;
        }
        if !rem[..kw.len()].eq_ignore_ascii_case(kw) {
            return false;
        }
        let next = rem[kw.len()..].chars().next();
        if next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        self.pos += kw.len();
        true
    }

    fn expect_keyword(&mut self, kw: &str) -> Result<()> {
        if self.try_keyword(kw) {
            Ok(())
        } else {
            Err(RustSqlError::Protocol(format!(
                "expected keyword '{kw}' near '{}'",
                self.remaining().chars().take(32).collect::<String>()
            )))
        }
    }

    fn read_word(&mut self) -> Result<String> {
        self.skip_ws();
        let start = self.pos;
        for c in self.remaining().chars() {
            if c.is_ascii_alphanumeric() || c == '_' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(RustSqlError::Protocol(format!(
                "expected identifier/keyword near '{}'",
                self.remaining().chars().take(32).collect::<String>()
            )));
        }
        Ok(self.s[start..self.pos].to_string())
    }

    fn read_ident(&mut self) -> Result<String> {
        self.skip_ws();
        match self.remaining().chars().next() {
            Some(q @ ('"' | '`' | '[')) => {
                let end_q = if q == '[' { ']' } else { q };
                self.pos += 1;
                let mut out = String::new();
                while let Some(c) = self.remaining().chars().next() {
                    self.pos += c.len_utf8();
                    if c == end_q {
                        if self.remaining().starts_with(end_q) {
                            self.pos += end_q.len_utf8();
                            out.push(end_q);
                            continue;
                        }
                        if out.is_empty() {
                            return Err(RustSqlError::Protocol("empty identifier".to_string()));
                        }
                        return Ok(out);
                    }
                    out.push(c);
                }
                Err(RustSqlError::Protocol("unterminated quoted identifier".to_string()))
            }
            _ => self.read_word(),
        }
    }

    fn read_quoted_string(&mut self) -> Result<String> {
        self.skip_ws();
        let Some(q @ ('\'' | '"')) = self.remaining().chars().next() else {
            return Err(RustSqlError::Protocol(format!(
                "expected quoted string near '{}'",
                self.remaining().chars().take(32).collect::<String>()
            )));
        };
        self.pos += 1;
        let mut out = String::new();
        while let Some(c) = self.remaining().chars().next() {
            self.pos += c.len_utf8();
            if c == q {
                if self.remaining().starts_with(q) {
                    self.pos += 1;
                    out.push(q);
                    continue;
                }
                return Ok(out);
            }
            if c == '\\'
                && let Some(esc) = self.remaining().chars().next()
            {
                if esc == q || esc == '\\' {
                    self.pos += esc.len_utf8();
                    out.push(esc);
                    continue;
                }
                if esc == 't' {
                    self.pos += 1;
                    out.push('\t');
                    continue;
                }
                if esc == 'n' {
                    self.pos += 1;
                    out.push('\n');
                    continue;
                }
                if esc == 'r' {
                    self.pos += 1;
                    out.push('\r');
                    continue;
                }
            }
            out.push(c);
        }
        Err(RustSqlError::Protocol("unterminated string literal".to_string()))
    }

    fn read_word_or_quoted(&mut self) -> Result<String> {
        self.skip_ws();
        if matches!(self.remaining().chars().next(), Some('\'' | '"')) {
            self.read_quoted_string()
        } else {
            self.read_word()
        }
    }

    fn read_paren_ident_list(&mut self) -> Result<Vec<String>> {
        self.consume_char('(')?;
        let mut cols = Vec::new();
        loop {
            cols.push(self.read_ident()?);
            self.skip_ws();
            if self.peek_char() == Some(',') {
                self.consume_char(',')?;
            } else if self.peek_char() == Some(')') {
                self.consume_char(')')?;
                break;
            } else {
                return Err(RustSqlError::Protocol(
                    "expected ',' or ')' in column list".to_string(),
                ));
            }
        }
        Ok(cols)
    }
}

/// Information provided by `ColumnarStore` to enable direct streaming Parquet writes during
/// `COPY FROM` / `LOAD DATA INFILE` (bypassing per-row `preupdate_hook` & delta heap clones).
pub struct DirectColumnarBulkPlan {
    pub table_key: String,
    pub dir: PathBuf,
    pub compression: String,
    pub storage_schema: SchemaRef,
    pub column_affinities: Vec<ColumnAffinity>,
    pub target_seg_rows: u64,
    pub alloc_seg_id: Box<dyn Fn() -> u64 + Send>,
}

/// Output produced by direct streaming columnar ingestion, committed atomically after SQLite COMMIT.
pub struct DirectColumnarBulkOutput {
    pub table_key: String,
    pub segments: Vec<(
        crate::columnar::segment::SegmentManifestEntry,
        PathBuf,
        RoaringTreemap,
    )>,
    pub saw_dirty_type: bool,
}

impl DirectColumnarBulkOutput {
    pub fn cleanup_files(&self) {
        for (_, path, _) in &self.segments {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Parse one RFC-4180 CSV line (already stripped of trailing `\r\n`) into reusable `fields` buffer.
/// Fast-paths unquoted lines via `memchr` with zero per-field String reallocations across rows.
#[inline]
fn parse_csv_line(
    line: &str,
    delimiter: u8,
    quote: u8,
    fields: &mut Vec<String>,
    was_quoted: &mut Vec<bool>,
) -> Result<()> {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut col_idx = 0usize;
    let mut pos = 0usize;

    // Fast path: line contains no quote byte at all -> pure `memchr` splitting.
    if memchr::memchr(quote, bytes).is_none() {
        loop {
            let end = memchr::memchr(delimiter, &bytes[pos..])
                .map(|rel| pos + rel)
                .unwrap_or(n);
            set_field(fields, was_quoted, col_idx, &line[pos..end], false);
            col_idx += 1;
            if end >= n {
                break;
            }
            pos = end + 1;
        }
        fields.truncate(col_idx);
        was_quoted.truncate(col_idx);
        return Ok(());
    }

    // Quoted RFC-4180 path
    loop {
        if pos < n && bytes[pos] == quote {
            pos += 1;
            let buf = ensure_field_buf(fields, was_quoted, col_idx, true);
            buf.clear();
            let mut closed = false;
            while pos < n {
                if bytes[pos] == quote {
                    if pos + 1 < n && bytes[pos + 1] == quote {
                        buf.push(quote as char);
                        pos += 2;
                    } else {
                        pos += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let start = pos;
                    if let Some(rel) = memchr::memchr(quote, &bytes[pos..]) {
                        buf.push_str(&line[start..pos + rel]);
                        pos += rel;
                    } else {
                        buf.push_str(&line[start..n]);
                        pos = n;
                    }
                }
            }
            if !closed {
                return Err(RustSqlError::Protocol(
                    "unterminated quoted CSV field".to_string(),
                ));
            }
            col_idx += 1;
            if pos >= n {
                break;
            }
            if bytes[pos] != delimiter {
                return Err(RustSqlError::Protocol(format!(
                    "expected delimiter after quoted CSV field at byte {pos}"
                )));
            }
            pos += 1;
            if pos == n {
                // Trailing empty field after final delimiter
                set_field(fields, was_quoted, col_idx, "", false);
                col_idx += 1;
                break;
            }
        } else {
            let end = memchr::memchr(delimiter, &bytes[pos..])
                .map(|rel| pos + rel)
                .unwrap_or(n);
            set_field(fields, was_quoted, col_idx, &line[pos..end], false);
            col_idx += 1;
            if end >= n {
                break;
            }
            pos = end + 1;
        }
    }
    fields.truncate(col_idx);
    was_quoted.truncate(col_idx);
    Ok(())
}

#[inline]
fn set_field(
    fields: &mut Vec<String>,
    was_quoted: &mut Vec<bool>,
    idx: usize,
    val: &str,
    quoted: bool,
) {
    if idx < fields.len() {
        fields[idx].clear();
        fields[idx].push_str(val);
        was_quoted[idx] = quoted;
    } else {
        fields.push(val.to_string());
        was_quoted.push(quoted);
    }
}

#[inline]
fn ensure_field_buf<'a>(
    fields: &'a mut Vec<String>,
    was_quoted: &mut Vec<bool>,
    idx: usize,
    quoted: bool,
) -> &'a mut String {
    if idx >= fields.len() {
        fields.push(String::new());
        was_quoted.push(quoted);
    } else {
        was_quoted[idx] = quoted;
    }
    &mut fields[idx]
}

enum DirectColBuilder {
    Int64(Int64Builder),
    Float64(Float64Builder),
    Utf8(StringBuilder),
}

struct DirectColumnarWriter {
    plan: DirectColumnarBulkPlan,
    rowid_builder: Int64Builder,
    col_builders: Vec<DirectColBuilder>,
    batch_rows: usize,
    active_writer: Option<StreamingSegmentWriter>,
    finished_segments: Vec<(
        crate::columnar::segment::SegmentManifestEntry,
        PathBuf,
        RoaringTreemap,
    )>,
    saw_dirty_type: bool,
}

impl DirectColumnarWriter {
    fn new(plan: DirectColumnarBulkPlan) -> Result<Self> {
        let mut col_builders = Vec::with_capacity(plan.storage_schema.fields().len().saturating_sub(1));
        for field in plan.storage_schema.fields().iter().skip(1) {
            let b = match field.data_type() {
                DataType::Int64 => DirectColBuilder::Int64(Int64Builder::with_capacity(BULK_ARROW_BATCH_ROWS)),
                DataType::Float64 => DirectColBuilder::Float64(Float64Builder::with_capacity(BULK_ARROW_BATCH_ROWS)),
                DataType::Utf8 => DirectColBuilder::Utf8(StringBuilder::with_capacity(BULK_ARROW_BATCH_ROWS, BULK_ARROW_BATCH_ROWS * 16)),
                _ => {
                    return Err(RustSqlError::Olap(
                        "direct bulk columnar writer only supports Int64/Float64/Utf8 columns"
                            .to_string(),
                    ));
                }
            };
            col_builders.push(b);
        }
        Ok(Self {
            plan,
            rowid_builder: Int64Builder::with_capacity(BULK_ARROW_BATCH_ROWS),
            col_builders,
            batch_rows: 0,
            active_writer: None,
            finished_segments: Vec::new(),
            saw_dirty_type: false,
        })
    }

    #[inline]
    fn push_row(
        &mut self,
        rowid: i64,
        parsed_vals: &[ParsedCsvVal],
        fields: &[String],
    ) -> Result<()> {
        if self.saw_dirty_type {
            return Ok(());
        }
        self.rowid_builder.append_value(rowid);
        for (idx, val) in parsed_vals.iter().enumerate() {
            match (&mut self.col_builders[idx], val) {
                (DirectColBuilder::Int64(b), ParsedCsvVal::Null) => b.append_null(),
                (DirectColBuilder::Int64(b), ParsedCsvVal::Int(v)) => b.append_value(*v),
                (DirectColBuilder::Float64(b), ParsedCsvVal::Null) => b.append_null(),
                (DirectColBuilder::Float64(b), ParsedCsvVal::Real(v)) => b.append_value(*v),
                (DirectColBuilder::Float64(b), ParsedCsvVal::Int(v)) => b.append_value(*v as f64),
                (DirectColBuilder::Utf8(b), ParsedCsvVal::Null) => b.append_null(),
                (DirectColBuilder::Utf8(b), ParsedCsvVal::Text(fi)) => b.append_value(&fields[*fi]),
                (DirectColBuilder::Utf8(b), ParsedCsvVal::Int(v)) => b.append_value(v.to_string()),
                (DirectColBuilder::Utf8(b), ParsedCsvVal::Real(v)) => b.append_value(v.to_string()),
                _ => {
                    // Mixed dynamic type injected into a typed column: mark dirty so post-commit
                    // rebuild reconstructs the table with exact SQLite dynamic typing.
                    self.saw_dirty_type = true;
                    self.abort_partial_files();
                    return Ok(());
                }
            }
        }
        self.batch_rows += 1;
        if self.batch_rows >= BULK_ARROW_BATCH_ROWS {
            self.flush_arrow_batch()?;
        }
        Ok(())
    }

    fn flush_arrow_batch(&mut self) -> Result<()> {
        if self.batch_rows == 0 || self.saw_dirty_type {
            return Ok(());
        }
        let mut cols: Vec<ArrayRef> = Vec::with_capacity(self.col_builders.len() + 1);
        cols.push(Arc::new(self.rowid_builder.finish()));
        for b in &mut self.col_builders {
            match b {
                DirectColBuilder::Int64(ib) => cols.push(Arc::new(ib.finish())),
                DirectColBuilder::Float64(fb) => cols.push(Arc::new(fb.finish())),
                DirectColBuilder::Utf8(sb) => cols.push(Arc::new(sb.finish())),
            }
        }
        self.batch_rows = 0;

        let batch = RecordBatch::try_new(Arc::clone(&self.plan.storage_schema), cols)
            .map_err(|e| RustSqlError::Olap(format!("bulk RecordBatch build error: {e}")))?;
        let batch_rows = batch.num_rows() as u64;
        let batch_bytes = record_batch_logical_bytes(&batch);

        if let Some(w) = self.active_writer.as_ref()
            && w.row_count() > 0
            && (w.row_count().saturating_add(batch_rows) > self.plan.target_seg_rows
                || w.approx_bytes().saturating_add(batch_bytes) > TARGET_SEGMENT_UNCOMPRESSED_BYTES)
        {
            self.finish_active_segment()?;
        }
        if self.active_writer.is_none() {
            let seg_id = (self.plan.alloc_seg_id)();
            self.active_writer = Some(StreamingSegmentWriter::try_new(
                &self.plan.dir,
                seg_id,
                Arc::clone(&self.plan.storage_schema),
                &self.plan.compression,
            )?);
        }
        let w = self.active_writer.as_mut().unwrap();
        w.write_batch(&batch)?;
        if w.row_count() >= self.plan.target_seg_rows
            || w.approx_bytes() >= TARGET_SEGMENT_UNCOMPRESSED_BYTES
        {
            self.finish_active_segment()?;
        }
        Ok(())
    }

    fn finish_active_segment(&mut self) -> Result<()> {
        if let Some(w) = self.active_writer.take()
            && w.row_count() > 0
        {
            let finished = w.finish()?;
            self.finished_segments.push(finished);
        }
        Ok(())
    }

    fn abort_partial_files(&mut self) {
        self.active_writer = None;
        for (_, path, _) in self.finished_segments.drain(..) {
            let _ = std::fs::remove_file(path);
        }
    }

    fn finish(mut self) -> Result<DirectColumnarBulkOutput> {
        if !self.saw_dirty_type {
            self.flush_arrow_batch()?;
            self.finish_active_segment()?;
        }
        let out = DirectColumnarBulkOutput {
            table_key: self.plan.table_key.clone(),
            segments: std::mem::take(&mut self.finished_segments),
            saw_dirty_type: self.saw_dirty_type,
        };
        Ok(out)
    }
}

impl Drop for DirectColumnarWriter {
    fn drop(&mut self) {
        self.abort_partial_files();
    }
}

#[derive(Debug, Clone, Copy)]
enum ParsedCsvVal {
    Null,
    Int(i64),
    Real(f64),
    /// Index into the reusable `fields` buffer (avoids lifetime ties across CSV loop iterations).
    Text(usize),
}

#[inline]
fn parse_csv_val(
    field_idx: usize,
    raw: &str,
    quoted: bool,
    affinity: ColumnAffinity,
    null_lit: Option<&str>,
) -> ParsedCsvVal {
    if !quoted {
        if let Some(nl) = null_lit {
            if raw == nl {
                return ParsedCsvVal::Null;
            }
        } else if raw.is_empty() && !matches!(affinity, ColumnAffinity::Text | ColumnAffinity::Blob)
        {
            return ParsedCsvVal::Null;
        }
    }
    match affinity {
        ColumnAffinity::Integer => {
            if let Ok(v) = raw.parse::<i64>() {
                ParsedCsvVal::Int(v)
            } else if let Ok(f) = raw.parse::<f64>()
                && f.is_finite()
            {
                ParsedCsvVal::Real(f)
            } else {
                ParsedCsvVal::Text(field_idx)
            }
        }
        ColumnAffinity::Real => {
            if let Ok(f) = raw.parse::<f64>()
                && f.is_finite()
            {
                ParsedCsvVal::Real(f)
            } else {
                ParsedCsvVal::Text(field_idx)
            }
        }
        ColumnAffinity::Numeric => {
            if let Ok(v) = raw.parse::<i64>() {
                ParsedCsvVal::Int(v)
            } else if let Ok(f) = raw.parse::<f64>()
                && f.is_finite()
            {
                ParsedCsvVal::Real(f)
            } else {
                ParsedCsvVal::Text(field_idx)
            }
        }
        ColumnAffinity::Text | ColumnAffinity::Blob => ParsedCsvVal::Text(field_idx),
    }
}

fn table_has_triggers(conn: &Connection, table_name: &str) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND lower(tbl_name) = lower(?1)",
        [table_name],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(1)
        > 0
}

fn resolve_target_table_and_cols(
    conn: &Connection,
    spec: &BulkLoadSpec,
) -> Result<(TableSchemaInfo, Vec<usize>)> {
    let tables = introspect_user_tables(conn)?;
    let info = tables
        .into_iter()
        .find(|t| t.name.eq_ignore_ascii_case(&spec.table))
        .ok_or_else(|| RustSqlError::Sqlite {
            code: 1,
            message: format!("no such table: {}", spec.table),
        })?;

    let col_indices: Vec<usize> = match &spec.columns {
        None => (0..info.columns.len()).collect(),
        Some(col_names) => {
            let mut out = Vec::with_capacity(col_names.len());
            for name in col_names {
                let idx = info
                    .columns
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| RustSqlError::Sqlite {
                        code: 1,
                        message: format!("table {} has no column named {}", info.name, name),
                    })?;
                if out.contains(&idx) {
                    return Err(RustSqlError::Sqlite {
                        code: 1,
                        message: format!("duplicate column name: {name}"),
                    });
                }
                out.push(idx);
            }
            out
        }
    };
    Ok((info, col_indices))
}

/// Stream a CSV file into SQLite inside an active transaction, optionally writing Parquet segments
/// directly in lockstep (`direct_plan`) when CDC & triggers are absent and all columns are loaded.
/// Returns `(rows_loaded, last_insert_rowid, optional_direct_output)`.
pub fn stream_csv_into_sqlite(
    conn: &Connection,
    spec: &BulkLoadSpec,
    direct_plan: Option<DirectColumnarBulkPlan>,
    bulk_suspend: &AtomicBool,
) -> Result<(u64, i64, Option<DirectColumnarBulkOutput>)> {
    let path = Path::new(&spec.file_path);
    let file = File::open(path).map_err(|e| {
        RustSqlError::Io(format!(
            "cannot open bulk load file '{}': {e}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::with_capacity(BULK_READ_BUF_BYTES, file);

    let (info, col_indices) = resolve_target_table_and_cols(conn, spec)?;
    let expected_cols = col_indices.len();
    if expected_cols == 0 {
        return Err(RustSqlError::Protocol(
            "bulk load requires at least one target column".to_string(),
        ));
    }

    // Build reusable prepared statement: `INSERT INTO "tbl" ("c1", "c2", ...) VALUES (?1, ?2, ...)`
    let esc_tbl = info.name.replace('"', "\"\"");
    let col_list: String = col_indices
        .iter()
        .map(|&idx| format!("\"{}\"", info.columns[idx].name.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let placeholders: String = (1..=expected_cols)
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let insert_sql = format!("INSERT INTO \"{esc_tbl}\" ({col_list}) VALUES ({placeholders})");
    let mut stmt = conn.prepare(&insert_sql).map_err(map_sqlite_err)?;

    let affinities: Vec<ColumnAffinity> = col_indices
        .iter()
        .map(|&idx| ColumnAffinity::from_decl_type(&info.columns[idx].decl_type))
        .collect();

    // Only activate direct columnar Parquet bypass when ALL safety invariants hold:
    // - caller supplied a ready `direct_plan` (meaning CDC disabled & columnar ready)
    // - table is a standard rowid table with zero triggers
    // - CSV supplies every column in exact table order (no DEFAULT / GENERATED expressions)
    // - all storage columns are Int64/Float64/Utf8 (no BLOB)
    let is_identity_full_order =
        info.has_rowid && expected_cols == info.columns.len() && col_indices.iter().enumerate().all(|(i, &c)| i == c);
    let mut direct_writer = if is_identity_full_order
        && !table_has_triggers(conn, &info.name)
        && let Some(plan) = direct_plan
        && plan.storage_schema.fields().len() == expected_cols + 1
        && plan
            .storage_schema
            .fields()
            .first()
            .is_some_and(|f| f.name() == ROWID_COL_NAME)
    {
        DirectColumnarWriter::new(plan).ok()
    } else {
        None
    };

    // Only suspend SQLite `preupdate_hook` when direct columnar Parquet streaming is actually
    // active (guaranteed CDC is disabled & zero triggers & full identity columns). RAII guard
    // guarantees flag restoration on every exit path.
    let _suspend_guard = BulkSuspendGuard::engage(bulk_suspend, direct_writer.is_some());

    let mut line_buf = String::with_capacity(1024);
    for _ in 0..spec.skip_header_lines {
        line_buf.clear();
        let n = reader.read_line(&mut line_buf)?;
        if n == 0 {
            break;
        }
    }

    let mut fields: Vec<String> = Vec::with_capacity(expected_cols);
    let mut was_quoted: Vec<bool> = Vec::with_capacity(expected_cols);
    let mut parsed_vals: Vec<ParsedCsvVal> = Vec::with_capacity(expected_cols);
    let mut rows_loaded: u64 = 0;
    let mut line_num: u64 = spec.skip_header_lines as u64;

    loop {
        line_buf.clear();
        let n = reader.read_line(&mut line_buf)?;
        if n == 0 {
            break;
        }
        line_num += 1;
        let trimmed = line_buf.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        parse_csv_line(
            trimmed,
            spec.delimiter,
            spec.quote,
            &mut fields,
            &mut was_quoted,
        )
        .map_err(|e| RustSqlError::Protocol(format!("CSV parse error at line {line_num}: {e}")))?;

        if fields.len() != expected_cols {
            return Err(RustSqlError::Protocol(format!(
                "CSV column count mismatch at line {line_num}: expected {expected_cols}, got {}",
                fields.len()
            )));
        }

        parsed_vals.clear();
        for i in 0..expected_cols {
            let val = parse_csv_val(
                i,
                &fields[i],
                was_quoted[i],
                affinities[i],
                spec.null_literal.as_deref(),
            );
            parsed_vals.push(val);
            let bind_res = match val {
                ParsedCsvVal::Null => stmt.raw_bind_parameter(i + 1, rusqlite::types::Null),
                ParsedCsvVal::Int(v) => stmt.raw_bind_parameter(i + 1, v),
                ParsedCsvVal::Real(v) => stmt.raw_bind_parameter(i + 1, v),
                ParsedCsvVal::Text(fi) => stmt.raw_bind_parameter(i + 1, fields[fi].as_str()),
            };
            bind_res.map_err(map_sqlite_err)?;
        }

        stmt.raw_execute().map_err(map_sqlite_err)?;
        rows_loaded += 1;

        if let Some(ref mut dw) = direct_writer {
            let rid = conn.last_insert_rowid();
            dw.push_row(rid, &parsed_vals, &fields)?;
        }
    }

    let last_rowid = conn.last_insert_rowid();
    let direct_out = match direct_writer {
        Some(dw) => Some(dw.finish()?),
        None => None,
    };

    Ok((rows_loaded, last_rowid, direct_out))
}

/// Convenience helper returning `QueryResult::Exec` for completed bulk loads.
pub fn build_bulk_load_result(rows: u64, last_rowid: i64, start: Instant) -> QueryResult {
    QueryResult::Exec {
        rows_affected: rows,
        last_insert_rowid: last_rowid,
        engine: EngineKind::Sqlite,
        elapsed_us: start.elapsed().as_micros() as u64,
    }
}

/// Convert finished raw segment tuples into `Arc<SegmentEntry>` list ready for snapshot commit.
pub fn materialize_direct_segments(
    output: DirectColumnarBulkOutput,
    budget: &Arc<crate::columnar::segment::SegmentCacheBudget>,
) -> Vec<Arc<SegmentEntry>> {
    output
        .segments
        .into_iter()
        .map(|(meta, seg_path, rowids)| {
            Arc::new(SegmentEntry::new(
                meta,
                seg_path,
                Arc::new(RoaringTreemap::new()),
                Some(Arc::new(rowids)),
                None,
                Arc::clone(budget),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_copy_and_load_data_variants() {
        let s1 = parse_bulk_load_sql(
            "COPY orders FROM '/data/orders.csv' WITH (FORMAT csv, HEADER true, DELIMITER ',')",
        )
        .unwrap()
        .unwrap();
        assert_eq!(s1.table, "orders");
        assert_eq!(s1.file_path, "/data/orders.csv");
        assert_eq!(s1.skip_header_lines, 1);
        assert_eq!(s1.delimiter, b',');
        assert_eq!(s1.columns, None);

        let s2 = parse_bulk_load_sql("COPY \"orders\" (id, dt) FROM '/tmp/a.csv' (HEADER false, NULL '\\N');")
            .unwrap()
            .unwrap();
        assert_eq!(s2.table, "orders");
        assert_eq!(s2.columns, Some(vec!["id".into(), "dt".into()]));
        assert_eq!(s2.skip_header_lines, 0);
        assert_eq!(s2.null_literal.as_deref(), Some("\\N"));

        let s3 = parse_bulk_load_sql(
            "LOAD DATA INFILE '/tmp/b.csv' INTO TABLE orders FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '\"' LINES TERMINATED BY '\\n' IGNORE 1 LINES",
        )
        .unwrap()
        .unwrap();
        assert_eq!(s3.table, "orders");
        assert_eq!(s3.file_path, "/tmp/b.csv");
        assert_eq!(s3.skip_header_lines, 1);
        assert_eq!(s3.delimiter, b',');
        assert_eq!(s3.quote, b'"');

        assert!(parse_bulk_load_sql("SELECT * FROM orders").unwrap().is_none());
        assert!(parse_bulk_load_sql("LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t").is_err());
        assert!(parse_bulk_load_sql("COPY orders FROM '/tmp/x.parquet' (FORMAT parquet)").is_err());
    }

    #[test]
    fn parse_csv_line_handles_unquoted_and_rfc4180_quotes() {
        let mut fields = Vec::new();
        let mut quoted = Vec::new();

        parse_csv_line("1,2026-01-01,hello,42", b',', b'"', &mut fields, &mut quoted).unwrap();
        assert_eq!(fields, vec!["1", "2026-01-01", "hello", "42"]);
        assert_eq!(quoted, vec![false, false, false, false]);

        parse_csv_line("2,\"a,b\",\"say \"\"hi\"\"\",", b',', b'"', &mut fields, &mut quoted).unwrap();
        assert_eq!(fields, vec!["2", "a,b", "say \"hi\"", ""]);
        assert_eq!(quoted, vec![false, true, true, false]);

        assert!(parse_csv_line("3,\"unterminated", b',', b'"', &mut fields, &mut quoted).is_err());
    }
}
