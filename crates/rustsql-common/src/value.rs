use serde::{Deserialize, Serialize};
use std::fmt;

/// Lossless JSON/serde codec for IEEE-754 `f64` values including `NaN`, `Infinity`, and `-Infinity`.
/// `serde_json` silently serializes non-finite floats as `null`, which then fails deserialization.
mod serde_f64_lossless {
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(val: &f64, serializer: S) -> Result<S::Ok, S::Error> {
        if val.is_finite() {
            serializer.serialize_f64(*val)
        } else if val.is_nan() {
            serializer.serialize_str("NaN")
        } else if val.is_sign_positive() {
            serializer.serialize_str("Infinity")
        } else {
            serializer.serialize_str("-Infinity")
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
        struct FloatVisitor;

        impl<'de> Visitor<'de> for FloatVisitor {
            type Value = f64;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a float or one of \"NaN\", \"Infinity\", \"-Infinity\"")
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<f64, E> {
                Ok(v)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<f64, E> {
                Ok(v as f64)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<f64, E> {
                Ok(v as f64)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<f64, E> {
                match v {
                    "NaN" => Ok(f64::NAN),
                    "Infinity" => Ok(f64::INFINITY),
                    "-Infinity" => Ok(f64::NEG_INFINITY),
                    other => other
                        .parse::<f64>()
                        .map_err(|_| E::custom(format!("invalid float token: {other}"))),
                }
            }
        }

        deserializer.deserialize_any(FloatVisitor)
    }
}

/// Compact standard Base64 serde codec for binary payloads (1.33x vs ~4x JSON integer array),
/// while still accepting legacy JSON `[u8]` sequences on deserialization.
pub mod serde_blob_base64 {
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    const ENC_TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn encode_b64(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let (chunks, rem) = input.as_chunks::<3>();
        for c in chunks {
            let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
            out.push(ENC_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(ENC_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(ENC_TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push(ENC_TABLE[(n & 0x3f) as usize] as char);
        }
        match rem.len() {
            1 => {
                let n = (rem[0] as u32) << 16;
                out.push(ENC_TABLE[((n >> 18) & 0x3f) as usize] as char);
                out.push(ENC_TABLE[((n >> 12) & 0x3f) as usize] as char);
                out.push('=');
                out.push('=');
            }
            2 => {
                let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
                out.push(ENC_TABLE[((n >> 18) & 0x3f) as usize] as char);
                out.push(ENC_TABLE[((n >> 12) & 0x3f) as usize] as char);
                out.push(ENC_TABLE[((n >> 6) & 0x3f) as usize] as char);
                out.push('=');
            }
            _ => {}
        }
        out
    }

    #[inline]
    fn dec_val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    fn decode_b64(input: &str) -> Result<Vec<u8>, String> {
        let bytes = input.as_bytes();
        let (chunks, rem) = bytes.as_chunks::<4>();
        if !rem.is_empty() {
            return Err("invalid base64 length".to_string());
        }
        let mut out = Vec::with_capacity(chunks.len() * 3);
        let last_idx = chunks.len().saturating_sub(1);
        for (idx, chunk) in chunks.iter().enumerate() {
            let v0 = dec_val(chunk[0]).ok_or_else(|| "invalid base64 char".to_string())?;
            let v1 = dec_val(chunk[1]).ok_or_else(|| "invalid base64 char".to_string())?;
            out.push((v0 << 2) | (v1 >> 4));
            if chunk[2] == b'=' {
                if chunk[3] != b'=' || idx != last_idx {
                    return Err("invalid base64 padding".to_string());
                }
                continue;
            }
            let v2 = dec_val(chunk[2]).ok_or_else(|| "invalid base64 char".to_string())?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk[3] == b'=' {
                if idx != last_idx {
                    return Err("invalid base64 padding".to_string());
                }
                continue;
            }
            let v3 = dec_val(chunk[3]).ok_or_else(|| "invalid base64 char".to_string())?;
            out.push((v2 << 6) | v3);
        }
        Ok(out)
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_b64(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BlobVisitor;

        impl<'de> Visitor<'de> for BlobVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64 string or byte sequence")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<u8>, E> {
                decode_b64(v).map_err(E::custom)
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(64 * 1024));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(BlobVisitor)
    }
}

/// The exact 5 native storage classes of SQLite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Real(#[serde(with = "serde_f64_lossless")] f64),
    Text(String),
    Blob(#[serde(with = "serde_blob_base64")] Vec<u8>),
}

impl SqlValue {
    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    #[inline]
    pub fn type_tag(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Integer(_) => 1,
            Self::Real(_) => 2,
            Self::Text(_) => 3,
            Self::Blob(_) => 4,
        }
    }

    pub fn sqlite_typeof(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Integer(_) => "integer",
            Self::Real(_) => "real",
            Self::Text(_) => "text",
            Self::Blob(_) => "blob",
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Real(v) => Some(*v),
            Self::Integer(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn to_mysql_text(&self) -> Option<Vec<u8>> {
        match self {
            Self::Null => None,
            Self::Integer(v) => Some(v.to_string().into_bytes()),
            Self::Real(v) => {
                if v.is_nan() || v.is_infinite() {
                    None
                } else {
                    Some(v.to_string().into_bytes())
                }
            }
            Self::Text(s) => Some(s.as_bytes().to_vec()),
            Self::Blob(b) => Some(b.clone()),
        }
    }
}

impl fmt::Display for SqlValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "NULL"),
            Self::Integer(v) => write!(f, "{v}"),
            Self::Real(v) => write!(f, "{v}"),
            Self::Text(s) => write!(f, "{s}"),
            Self::Blob(b) => {
                write!(f, "X'")?;
                for byte in b {
                    write!(f, "{byte:02X}")?;
                }
                write!(f, "'")
            }
        }
    }
}

impl From<i64> for SqlValue {
    fn from(v: i64) -> Self {
        Self::Integer(v)
    }
}

impl From<i32> for SqlValue {
    fn from(v: i32) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<f64> for SqlValue {
    fn from(v: f64) -> Self {
        Self::Real(v)
    }
}

impl From<String> for SqlValue {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
        Self::Text(v.to_string())
    }
}

impl From<Vec<u8>> for SqlValue {
    fn from(v: Vec<u8>) -> Self {
        Self::Blob(v)
    }
}
