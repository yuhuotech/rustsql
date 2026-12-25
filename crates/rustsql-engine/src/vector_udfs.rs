//! Native dense vector math & SQLite scalar UDFs for RustSQL.
//!
//! Vectors are encoded as compact little-endian IEEE-754 `f32` byte blobs (`4 * dims` bytes),
//! matching JavaScript `Float32Array` / Arrow `Binary` buffers with zero serialization overhead.
//! All math kernels are pure Rust with 4-way unrolled accumulators so LLVM auto-vectorizes to
//! NEON/AVX2 under `--release`, and are shared verbatim by the DataFusion OLAP vector UDFs.

use crate::sqlite_util::map_sqlite_err;
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::{Value as SqliteValue, ValueRef};
use rustsql_common::Result;
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use std::fmt;

/// Upper bound on vector dimensions accepted by `vec_from_json` / math ops (65,536 dims = 256 KiB).
pub const MAX_VECTOR_DIMS: usize = 65_536;

/// Validate that a raw byte slice is a non-empty, 4-byte aligned little-endian `f32` vector
/// within `MAX_VECTOR_DIMS`.
#[inline]
pub fn vector_dims(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let dims = bytes.len() / 4;
    (dims <= MAX_VECTOR_DIMS).then_some(dims)
}

#[inline]
fn read_f32_le(chunk: &[u8]) -> f32 {
    f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
}

/// Compute dot product of two equal-length little-endian `f32` vector blobs.
pub fn vec_dot_bytes(a: &[u8], b: &[u8]) -> Option<f64> {
    let dims = vector_dims(a)?;
    if b.len() != a.len() {
        return None;
    }
    let mut s0 = 0.0f64;
    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    let mut s3 = 0.0f64;

    let blocks = dims / 4;
    let mut off = 0usize;
    for _ in 0..blocks {
        let a0 = read_f32_le(&a[off..off + 4]) as f64;
        let b0 = read_f32_le(&b[off..off + 4]) as f64;
        let a1 = read_f32_le(&a[off + 4..off + 8]) as f64;
        let b1 = read_f32_le(&b[off + 4..off + 8]) as f64;
        let a2 = read_f32_le(&a[off + 8..off + 12]) as f64;
        let b2 = read_f32_le(&b[off + 8..off + 12]) as f64;
        let a3 = read_f32_le(&a[off + 12..off + 16]) as f64;
        let b3 = read_f32_le(&b[off + 12..off + 16]) as f64;
        s0 += a0 * b0;
        s1 += a1 * b1;
        s2 += a2 * b2;
        s3 += a3 * b3;
        off += 16;
    }
    while off < a.len() {
        s0 += (read_f32_le(&a[off..off + 4]) as f64) * (read_f32_le(&b[off..off + 4]) as f64);
        off += 4;
    }
    let res = (s0 + s1) + (s2 + s3);
    res.is_finite().then_some(res)
}

/// Compute cosine similarity in `[-1.0, 1.0]` when `b`'s positive finite L2 norm `norm_b` has
/// already been precomputed (used by DataFusion's column-vs-scalar top-K scan fast path).
pub fn vec_cosine_similarity_with_norm_b(a: &[u8], b: &[u8], norm_b: f64) -> Option<f64> {
    if !norm_b.is_finite() || norm_b <= 0.0 {
        return None;
    }
    let dims = vector_dims(a)?;
    if b.len() != a.len() {
        return None;
    }
    let (mut d0, mut d1, mut d2, mut d3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut na0, mut na1, mut na2, mut na3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);

    let blocks = dims / 4;
    let mut off = 0usize;
    for _ in 0..blocks {
        let a0 = read_f32_le(&a[off..off + 4]) as f64;
        let b0 = read_f32_le(&b[off..off + 4]) as f64;
        let a1 = read_f32_le(&a[off + 4..off + 8]) as f64;
        let b1 = read_f32_le(&b[off + 4..off + 8]) as f64;
        let a2 = read_f32_le(&a[off + 8..off + 12]) as f64;
        let b2 = read_f32_le(&b[off + 8..off + 12]) as f64;
        let a3 = read_f32_le(&a[off + 12..off + 16]) as f64;
        let b3 = read_f32_le(&b[off + 12..off + 16]) as f64;

        d0 += a0 * b0;
        d1 += a1 * b1;
        d2 += a2 * b2;
        d3 += a3 * b3;

        na0 += a0 * a0;
        na1 += a1 * a1;
        na2 += a2 * a2;
        na3 += a3 * a3;

        off += 16;
    }
    while off < a.len() {
        let av = read_f32_le(&a[off..off + 4]) as f64;
        let bv = read_f32_le(&b[off..off + 4]) as f64;
        d0 += av * bv;
        na0 += av * av;
        off += 4;
    }

    let dot = (d0 + d1) + (d2 + d3);
    let norm_a = ((na0 + na1) + (na2 + na3)).sqrt();
    let denom = norm_a * norm_b;
    if !denom.is_finite() || denom <= 0.0 || !dot.is_finite() {
        return None;
    }
    Some((dot / denom).clamp(-1.0, 1.0))
}

/// Compute cosine distance `1.0 - cosine_similarity(a, b)` using a precomputed `norm_b`.
#[inline]
pub fn vec_cosine_distance_with_norm_b(a: &[u8], b: &[u8], norm_b: f64) -> Option<f64> {
    vec_cosine_similarity_with_norm_b(a, b, norm_b).map(|sim| (1.0 - sim).clamp(0.0, 2.0))
}

/// Compute cosine similarity in `[-1.0, 1.0]` for two equal-length little-endian `f32` vector blobs.
/// Returns `None` on dimension mismatch, non-finite values, or zero-norm vectors.
pub fn vec_cosine_similarity_bytes(a: &[u8], b: &[u8]) -> Option<f64> {
    let dims = vector_dims(a)?;
    if b.len() != a.len() {
        return None;
    }
    let (mut d0, mut d1, mut d2, mut d3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut na0, mut na1, mut na2, mut na3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut nb0, mut nb1, mut nb2, mut nb3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);

    let blocks = dims / 4;
    let mut off = 0usize;
    for _ in 0..blocks {
        let a0 = read_f32_le(&a[off..off + 4]) as f64;
        let b0 = read_f32_le(&b[off..off + 4]) as f64;
        let a1 = read_f32_le(&a[off + 4..off + 8]) as f64;
        let b1 = read_f32_le(&b[off + 4..off + 8]) as f64;
        let a2 = read_f32_le(&a[off + 8..off + 12]) as f64;
        let b2 = read_f32_le(&b[off + 8..off + 12]) as f64;
        let a3 = read_f32_le(&a[off + 12..off + 16]) as f64;
        let b3 = read_f32_le(&b[off + 12..off + 16]) as f64;

        d0 += a0 * b0;
        d1 += a1 * b1;
        d2 += a2 * b2;
        d3 += a3 * b3;

        na0 += a0 * a0;
        na1 += a1 * a1;
        na2 += a2 * a2;
        na3 += a3 * a3;

        nb0 += b0 * b0;
        nb1 += b1 * b1;
        nb2 += b2 * b2;
        nb3 += b3 * b3;

        off += 16;
    }
    while off < a.len() {
        let av = read_f32_le(&a[off..off + 4]) as f64;
        let bv = read_f32_le(&b[off..off + 4]) as f64;
        d0 += av * bv;
        na0 += av * av;
        nb0 += bv * bv;
        off += 4;
    }

    let dot = (d0 + d1) + (d2 + d3);
    let norm_a = ((na0 + na1) + (na2 + na3)).sqrt();
    let norm_b = ((nb0 + nb1) + (nb2 + nb3)).sqrt();
    let denom = norm_a * norm_b;
    if !denom.is_finite() || denom <= 0.0 || !dot.is_finite() {
        return None;
    }
    Some((dot / denom).clamp(-1.0, 1.0))
}

/// Compute cosine distance `1.0 - cosine_similarity(a, b)` in `[0.0, 2.0]`.
#[inline]
pub fn vec_cosine_distance_bytes(a: &[u8], b: &[u8]) -> Option<f64> {
    vec_cosine_similarity_bytes(a, b).map(|sim| (1.0 - sim).clamp(0.0, 2.0))
}

/// Compute Euclidean (L2) distance between two equal-length `f32` vector blobs.
pub fn vec_l2_distance_bytes(a: &[u8], b: &[u8]) -> Option<f64> {
    let dims = vector_dims(a)?;
    if b.len() != a.len() {
        return None;
    }
    let (mut s0, mut s1, mut s2, mut s3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let blocks = dims / 4;
    let mut off = 0usize;
    for _ in 0..blocks {
        let diff0 = (read_f32_le(&a[off..off + 4]) as f64) - (read_f32_le(&b[off..off + 4]) as f64);
        let diff1 =
            (read_f32_le(&a[off + 4..off + 8]) as f64) - (read_f32_le(&b[off + 4..off + 8]) as f64);
        let diff2 = (read_f32_le(&a[off + 8..off + 12]) as f64)
            - (read_f32_le(&b[off + 8..off + 12]) as f64);
        let diff3 = (read_f32_le(&a[off + 12..off + 16]) as f64)
            - (read_f32_le(&b[off + 12..off + 16]) as f64);
        s0 += diff0 * diff0;
        s1 += diff1 * diff1;
        s2 += diff2 * diff2;
        s3 += diff3 * diff3;
        off += 16;
    }
    while off < a.len() {
        let diff = (read_f32_le(&a[off..off + 4]) as f64) - (read_f32_le(&b[off..off + 4]) as f64);
        s0 += diff * diff;
        off += 4;
    }
    let dist = ((s0 + s1) + (s2 + s3)).sqrt();
    dist.is_finite().then_some(dist)
}

/// Compute L2 norm of a little-endian `f32` vector blob.
pub fn vec_norm_bytes(a: &[u8]) -> Option<f64> {
    let dims = vector_dims(a)?;
    let (mut s0, mut s1, mut s2, mut s3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let blocks = dims / 4;
    let mut off = 0usize;
    for _ in 0..blocks {
        let v0 = read_f32_le(&a[off..off + 4]) as f64;
        let v1 = read_f32_le(&a[off + 4..off + 8]) as f64;
        let v2 = read_f32_le(&a[off + 8..off + 12]) as f64;
        let v3 = read_f32_le(&a[off + 12..off + 16]) as f64;
        s0 += v0 * v0;
        s1 += v1 * v1;
        s2 += v2 * v2;
        s3 += v3 * v3;
        off += 16;
    }
    while off < a.len() {
        let v = read_f32_le(&a[off..off + 4]) as f64;
        s0 += v * v;
        off += 4;
    }
    let norm = ((s0 + s1) + (s2 + s3)).sqrt();
    norm.is_finite().then_some(norm)
}

/// Streaming bounded JSON-array-to-f32-blob visitor so oversized payloads fail immediately
/// once `MAX_VECTOR_DIMS` is exceeded without allocating an unbounded intermediate `Vec<f64>`.
struct BoundedF32VecBlob(Vec<u8>);

impl<'de> serde::Deserialize<'de> for BoundedF32VecBlob {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SeqVisitor;
        impl<'de> Visitor<'de> for SeqVisitor {
            type Value = BoundedF32VecBlob;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-empty JSON array of finite numbers")
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let cap_hint = seq.size_hint().unwrap_or(0).min(MAX_VECTOR_DIMS);
                let mut out = Vec::with_capacity(cap_hint * 4);
                let mut count = 0usize;
                while let Some(v) = seq.next_element::<f64>()? {
                    count += 1;
                    if count > MAX_VECTOR_DIMS {
                        return Err(de::Error::custom("vector exceeds MAX_VECTOR_DIMS"));
                    }
                    if !v.is_finite() {
                        return Err(de::Error::custom("non-finite vector element"));
                    }
                    let f = v as f32;
                    if !f.is_finite() {
                        return Err(de::Error::custom("vector element overflows f32"));
                    }
                    out.extend_from_slice(&f.to_le_bytes());
                }
                if out.is_empty() {
                    return Err(de::Error::custom("empty vector"));
                }
                Ok(BoundedF32VecBlob(out))
            }
        }
        deserializer.deserialize_seq(SeqVisitor)
    }
}

/// Parse a JSON array of numbers into a compact little-endian `f32` vector blob.
/// Bounds heap allocation strictly to `MAX_VECTOR_DIMS * 4` bytes (256 KiB).
pub fn vec_from_json_str(raw: &str) -> Option<Vec<u8>> {
    serde_json::from_str::<BoundedF32VecBlob>(raw)
        .ok()
        .map(|b| b.0)
}

/// Serialize a compact little-endian `f32` vector blob back to a JSON array string.
pub fn vec_to_json_str(bytes: &[u8]) -> Option<String> {
    let dims = vector_dims(bytes)?;
    let mut vals = Vec::with_capacity(dims);
    let (chunks, rem) = bytes.as_chunks::<4>();
    debug_assert!(rem.is_empty());
    for chunk in chunks {
        let f = f32::from_le_bytes(*chunk);
        if !f.is_finite() {
            return None;
        }
        vals.push(f);
    }
    serde_json::to_string(&vals).ok()
}

fn value_as_vec_bytes<'a>(v: ValueRef<'a>) -> Option<&'a [u8]> {
    match v {
        ValueRef::Blob(b) => Some(b),
        _ => None,
    }
}

/// Register all native RustSQL vector UDFs on a SQLite connection.
pub fn register_vector_functions(conn: &Connection) -> Result<()> {
    let det = FunctionFlags::SQLITE_UTF8
        | FunctionFlags::SQLITE_DETERMINISTIC
        | FunctionFlags::SQLITE_INNOCUOUS;

    conn.create_scalar_function("vec_cosine_distance", 2, det, |ctx| {
        let a = value_as_vec_bytes(ctx.get_raw(0));
        let b = value_as_vec_bytes(ctx.get_raw(1));
        Ok(match (a, b).and_then_pair(vec_cosine_distance_bytes) {
            Some(v) => SqliteValue::Real(v),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("vec_cosine_similarity", 2, det, |ctx| {
        let a = value_as_vec_bytes(ctx.get_raw(0));
        let b = value_as_vec_bytes(ctx.get_raw(1));
        Ok(match (a, b).and_then_pair(vec_cosine_similarity_bytes) {
            Some(v) => SqliteValue::Real(v),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("vec_l2_distance", 2, det, |ctx| {
        let a = value_as_vec_bytes(ctx.get_raw(0));
        let b = value_as_vec_bytes(ctx.get_raw(1));
        Ok(match (a, b).and_then_pair(vec_l2_distance_bytes) {
            Some(v) => SqliteValue::Real(v),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("vec_dot", 2, det, |ctx| {
        let a = value_as_vec_bytes(ctx.get_raw(0));
        let b = value_as_vec_bytes(ctx.get_raw(1));
        Ok(match (a, b).and_then_pair(vec_dot_bytes) {
            Some(v) => SqliteValue::Real(v),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("vec_norm", 1, det, |ctx| {
        let a = value_as_vec_bytes(ctx.get_raw(0));
        Ok(match a.and_then(vec_norm_bytes) {
            Some(v) => SqliteValue::Real(v),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("vec_dims", 1, det, |ctx| {
        let a = value_as_vec_bytes(ctx.get_raw(0));
        Ok(match a.and_then(vector_dims) {
            Some(d) => SqliteValue::Integer(d as i64),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("vec_from_json", 1, det, |ctx| {
        let raw = match ctx.get_raw(0) {
            ValueRef::Text(b) => std::str::from_utf8(b).ok(),
            _ => None,
        };
        Ok(match raw.and_then(vec_from_json_str) {
            Some(blob) => SqliteValue::Blob(blob),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    conn.create_scalar_function("vec_to_json", 1, det, |ctx| {
        let a = value_as_vec_bytes(ctx.get_raw(0));
        Ok(match a.and_then(vec_to_json_str) {
            Some(s) => SqliteValue::Text(s),
            None => SqliteValue::Null,
        })
    })
    .map_err(map_sqlite_err)?;

    Ok(())
}

trait OptPairExt<'a> {
    fn and_then_pair<T>(self, f: fn(&[u8], &[u8]) -> Option<T>) -> Option<T>;
}

impl<'a> OptPairExt<'a> for (Option<&'a [u8]>, Option<&'a [u8]>) {
    fn and_then_pair<T>(self, f: fn(&[u8], &[u8]) -> Option<T>) -> Option<T> {
        match self {
            (Some(a), Some(b)) => f(a, b),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_math_and_sqlite_udfs_work() {
        let conn = Connection::open_in_memory().unwrap();
        register_vector_functions(&conn).unwrap();

        let (dims, sim, dist, l2, dot, norm): (i64, f64, f64, f64, f64, f64) = conn
            .query_row(
                "SELECT
                   vec_dims(vec_from_json('[1, 0, 0, 0, 0]')),
                   vec_cosine_similarity(vec_from_json('[1, 0, 0, 0, 0]'), vec_from_json('[1, 0, 0, 0, 0]')),
                   vec_cosine_distance(vec_from_json('[1, 0]'), vec_from_json('[0, 1]')),
                   vec_l2_distance(vec_from_json('[0, 0]'), vec_from_json('[3, 4]')),
                   vec_dot(vec_from_json('[2, 3]'), vec_from_json('[4, 5]')),
                   vec_norm(vec_from_json('[3, 4]'))",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(dims, 5);
        assert!((sim - 1.0).abs() < 1e-6);
        assert!((dist - 1.0).abs() < 1e-6);
        assert!((l2 - 5.0).abs() < 1e-6);
        assert!((dot - 23.0).abs() < 1e-6);
        assert!((norm - 5.0).abs() < 1e-6);

        let mismatch: Option<f64> = conn
            .query_row(
                "SELECT vec_cosine_distance(vec_from_json('[1, 2]'), vec_from_json('[1, 2, 3]'))",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(mismatch.is_none());

        let roundtrip: String = conn
            .query_row(
                "SELECT vec_to_json(vec_from_json('[1.5,-2.25]'))",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(roundtrip, "[1.5,-2.25]");
    }

    #[test]
    fn vec_from_json_rejects_oversized_empty_overflow_and_non_array() {
        assert!(vec_from_json_str("[]").is_none());
        assert!(vec_from_json_str("{}").is_none());
        assert!(vec_from_json_str("[1e40]").is_none()); // overflows f32
        assert!(vec_from_json_str("[1, null]").is_none());

        // MAX_VECTOR_DIMS + 1 must be rejected cleanly by the streaming visitor
        let mut oversized = String::with_capacity((MAX_VECTOR_DIMS + 1) * 2 + 2);
        oversized.push('[');
        for i in 0..=MAX_VECTOR_DIMS {
            if i > 0 {
                oversized.push(',');
            }
            oversized.push('1');
        }
        oversized.push(']');
        assert!(vec_from_json_str(&oversized).is_none());
    }

    #[test]
    fn precomputed_norm_cosine_matches_full_cosine() {
        let a = vec_from_json_str("[1.0, 2.0, 3.0, 4.0, 5.0]").unwrap();
        let b = vec_from_json_str("[2.0, -1.0, 0.5, 4.0, 1.5]").unwrap();
        let nb = vec_norm_bytes(&b).unwrap();
        let s1 = vec_cosine_similarity_bytes(&a, &b).unwrap();
        let s2 = vec_cosine_similarity_with_norm_b(&a, &b, nb).unwrap();
        assert!((s1 - s2).abs() < 1e-12);
        let d1 = vec_cosine_distance_bytes(&a, &b).unwrap();
        let d2 = vec_cosine_distance_with_norm_b(&a, &b, nb).unwrap();
        assert!((d1 - d2).abs() < 1e-12);
        assert!(vec_cosine_similarity_with_norm_b(&a, &b, 0.0).is_none());
        assert!(vec_cosine_similarity_with_norm_b(&a, &b, f64::NAN).is_none());
    }
}
