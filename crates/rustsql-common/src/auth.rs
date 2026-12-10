use crate::{Result, RustSqlError};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Compute `rustsql:<sha256_hex>:<mysql_double_sha1_hex>` stored format for `rustsql.toml`.
/// Contains no plaintext password while supporting both native HMAC-SHA256 and MySQL auth.
pub fn hash_password(password: &str) -> String {
    let sha256_digest = Sha256::digest(password.as_bytes());
    let stage1: [u8; 20] = Sha1::digest(password.as_bytes()).into();
    let stage2: [u8; 20] = Sha1::digest(stage1).into();
    format!("rustsql:{}:{}", hex_encode(&sha256_digest), hex_encode(&stage2))
}

/// Extract raw 32-byte SHA-256 key from config `password_hash`
/// (`rustsql:<sha256>:<mysql_sha1>`, `sha256:<hex>`, or `plain:<pwd>`).
/// Rejects incompatible hash prefixes (e.g. `mysql_sha1:`) instead of falling back to plaintext.
pub fn password_sha256_key(password_hash: &str) -> Result<[u8; 32]> {
    if let Some(rest) = password_hash.strip_prefix("rustsql:") {
        let sha256_hex = rest
            .split(':')
            .next()
            .ok_or_else(|| RustSqlError::Config("invalid rustsql password hash".to_string()))?;
        let bytes = hex_decode(sha256_hex)
            .map_err(|e| RustSqlError::Config(format!("invalid rustsql sha256 hash: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RustSqlError::Config("sha256 hash must be 32 bytes".to_string()))?;
        Ok(arr)
    } else if let Some(hex) = password_hash.strip_prefix("sha256:") {
        let bytes = hex_decode(hex)
            .map_err(|e| RustSqlError::Config(format!("invalid sha256 password hash: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RustSqlError::Config("sha256 hash must be 32 bytes".to_string()))?;
        Ok(arr)
    } else if let Some(plain) = password_hash.strip_prefix("plain:") {
        let digest = Sha256::digest(plain.as_bytes());
        Ok(digest.into())
    } else if password_hash.starts_with("mysql_sha1:") || password_hash.starts_with("scram-sha256:") {
        Err(RustSqlError::Config(
            "password hash format does not support native HMAC-SHA256 auth".to_string(),
        ))
    } else {
        // Fallback: treat unprefixed string as plain password for convenience
        let digest = Sha256::digest(password_hash.as_bytes());
        Ok(digest.into())
    }
}

/// Compute native protocol HMAC-SHA256(key = SHA256(password), msg = nonce).
pub fn compute_native_auth_mac(password: &str, nonce: &[u8; 32]) -> [u8; 32] {
    let key: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    compute_native_auth_mac_from_key(&key, nonce)
}

pub fn compute_native_auth_mac_from_key(key: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(nonce);
    mac.finalize().into_bytes().into()
}

pub fn verify_native_auth(password_hash: &str, nonce: &[u8; 32], client_mac: &[u8; 32]) -> bool {
    let Ok(key) = password_sha256_key(password_hash) else {
        return false;
    };
    let expected = compute_native_auth_mac_from_key(&key, nonce);
    constant_time_eq(&expected, client_mac)
}

/// Verify MySQL `mysql_native_password` scramble:
/// `SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password)))`.
/// Rejects incompatible hash prefixes (`sha256:`, `scram-sha256:`) instead of treating them as plaintext.
pub fn verify_mysql_native_password(
    password_hash: &str,
    scramble: &[u8; 20],
    client_response: &[u8],
) -> bool {
    if let Some(rest) = password_hash.strip_prefix("rustsql:") {
        let Some(hex) = rest.split(':').nth(1) else {
            return false;
        };
        verify_mysql_with_stage2_hex(hex, scramble, client_response)
    } else if let Some(plain) = password_hash.strip_prefix("plain:") {
        verify_mysql_with_plain(plain, scramble, client_response)
    } else if let Some(hex) = password_hash.strip_prefix("mysql_sha1:") {
        verify_mysql_with_stage2_hex(hex, scramble, client_response)
    } else if password_hash.starts_with("sha256:") || password_hash.starts_with("scram-sha256:") {
        false
    } else {
        // Unprefixed plaintext fallback
        verify_mysql_with_plain(password_hash, scramble, client_response)
    }
}

fn verify_mysql_with_plain(plain: &str, scramble: &[u8; 20], client_response: &[u8]) -> bool {
    if plain.is_empty() {
        return client_response.is_empty();
    }
    if client_response.len() != 20 {
        return false;
    }
    let stage1: [u8; 20] = Sha1::digest(plain.as_bytes()).into();
    let stage2: [u8; 20] = Sha1::digest(stage1).into();
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(stage2);
    let mask: [u8; 20] = h.finalize().into();
    let mut expected = [0u8; 20];
    for i in 0..20 {
        expected[i] = stage1[i] ^ mask[i];
    }
    constant_time_eq(&expected, client_response)
}

fn verify_mysql_with_stage2_hex(hex: &str, scramble: &[u8; 20], client_response: &[u8]) -> bool {
    let Ok(stage2_vec) = hex_decode(hex) else {
        return false;
    };
    if stage2_vec.len() != 20 {
        return false;
    }
    // MySQL clients send an empty auth_response for empty passwords; check if stored hash is SHA1(SHA1("")).
    if client_response.is_empty() {
        let empty_stage1: [u8; 20] = Sha1::digest(b"").into();
        let empty_stage2: [u8; 20] = Sha1::digest(empty_stage1).into();
        return constant_time_eq(&stage2_vec, &empty_stage2);
    }
    if client_response.len() != 20 {
        return false;
    }
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(&stage2_vec);
    let mask: [u8; 20] = h.finalize().into();
    let mut recovered_stage1 = [0u8; 20];
    for i in 0..20 {
        recovered_stage1[i] = client_response[i] ^ mask[i];
    }
    let check_stage2: [u8; 20] = Sha1::digest(recovered_stage1).into();
    constant_time_eq(&check_stage2, &stage2_vec)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(hex: &str) -> std::result::Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = from_hex_digit(bytes[i])?;
        let lo = from_hex_digit(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_digit(b: u8) -> std::result::Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: {b}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_cross_protocol_hash_prefixes_as_plaintext() {
        let scramble = [0x42u8; 20];
        let sha256_only = format!("sha256:{}", hex_encode(&Sha256::digest(b"secret")));
        // Attacker trying to log into MySQL with the literal "sha256:..." string as password must fail
        let stage1: [u8; 20] = Sha1::digest(sha256_only.as_bytes()).into();
        let stage2: [u8; 20] = Sha1::digest(stage1).into();
        let mut h = Sha1::new();
        h.update(scramble);
        h.update(stage2);
        let mask: [u8; 20] = h.finalize().into();
        let mut forged = [0u8; 20];
        for i in 0..20 {
            forged[i] = stage1[i] ^ mask[i];
        }
        assert!(!verify_mysql_native_password(&sha256_only, &scramble, &forged));

        // Attacker trying to log into native protocol with literal "mysql_sha1:..." must fail
        let mysql_only = format!("mysql_sha1:{}", hex_encode(&stage2));
        let nonce = [0x11u8; 32];
        let forged_mac = compute_native_auth_mac(&mysql_only, &nonce);
        assert!(!verify_native_auth(&mysql_only, &nonce, &forged_mac));
    }

    #[test]
    fn rustsql_hash_supports_empty_password_on_mysql() {
        let scramble = [0x7au8; 20];
        let hashed_empty = hash_password("");
        assert!(verify_mysql_native_password(&hashed_empty, &scramble, &[]));
        let hashed_non_empty = hash_password("secret");
        assert!(!verify_mysql_native_password(&hashed_non_empty, &scramble, &[]));
    }
}
