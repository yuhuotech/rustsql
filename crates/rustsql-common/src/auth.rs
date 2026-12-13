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

/// Validate a configured `password_hash` at startup so malformed or unknown prefixed hashes
/// fail fast instead of silently degrading to plaintext comparisons.
pub fn validate_password_hash(password_hash: &str) -> Result<()> {
    if let Some(rest) = password_hash.strip_prefix("rustsql:") {
        let mut parts = rest.split(':');
        let sha256_hex = parts
            .next()
            .ok_or_else(|| RustSqlError::Config("invalid rustsql password hash".to_string()))?;
        let mysql_hex = parts.next().ok_or_else(|| {
            RustSqlError::Config("rustsql password hash missing mysql stage2 segment".to_string())
        })?;
        if parts.next().is_some() {
            return Err(RustSqlError::Config(
                "rustsql password hash has extra ':' segments".to_string(),
            ));
        }
        let s256 = hex_decode(sha256_hex)
            .map_err(|e| RustSqlError::Config(format!("invalid rustsql sha256 hash: {e}")))?;
        if s256.len() != 32 {
            return Err(RustSqlError::Config(
                "rustsql sha256 hash must be 32 bytes".to_string(),
            ));
        }
        let msha1 = hex_decode(mysql_hex)
            .map_err(|e| RustSqlError::Config(format!("invalid rustsql mysql_sha1 hash: {e}")))?;
        if msha1.len() != 20 {
            return Err(RustSqlError::Config(
                "rustsql mysql_sha1 hash must be 20 bytes".to_string(),
            ));
        }
        Ok(())
    } else if let Some(hex) = password_hash.strip_prefix("sha256:") {
        let bytes = hex_decode(hex)
            .map_err(|e| RustSqlError::Config(format!("invalid sha256 password hash: {e}")))?;
        if bytes.len() != 32 {
            return Err(RustSqlError::Config(
                "sha256 hash must be 32 bytes".to_string(),
            ));
        }
        Ok(())
    } else if let Some(hex) = password_hash.strip_prefix("mysql_sha1:") {
        let bytes = hex_decode(hex)
            .map_err(|e| RustSqlError::Config(format!("invalid mysql_sha1 password hash: {e}")))?;
        if bytes.len() != 20 {
            return Err(RustSqlError::Config(
                "mysql_sha1 hash must be 20 bytes".to_string(),
            ));
        }
        Ok(())
    } else if password_hash.starts_with("plain:") {
        Ok(())
    } else if password_hash.contains(':') {
        Err(RustSqlError::Config(
            "unknown password hash prefix (expected rustsql:, sha256:, mysql_sha1:, or plain:)"
                .to_string(),
        ))
    } else {
        Ok(())
    }
}

/// Extract raw 32-byte SHA-256 key from config `password_hash`
/// (`rustsql:<sha256>:<mysql_sha1>`, `sha256:<hex>`, or `plain:<pwd>`).
/// Rejects any unknown or incompatible `<prefix>:` format instead of falling back to plaintext.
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
    } else if password_hash.contains(':') {
        Err(RustSqlError::Config(
            "password hash format does not support native HMAC-SHA256 auth".to_string(),
        ))
    } else {
        // Unprefixed plaintext password (must not contain ':'; use `plain:` if password has ':')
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

/// Perform equivalent constant-time MAC work for unknown usernames to avoid timing side-channels.
pub fn verify_native_auth_dummy(nonce: &[u8; 32], client_mac: &[u8; 32]) {
    let dummy_key = [0u8; 32];
    let expected = compute_native_auth_mac_from_key(&dummy_key, nonce);
    let _ = std::hint::black_box(constant_time_eq(&expected, client_mac));
}

/// Verify MySQL `mysql_native_password` scramble:
/// `SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password)))`.
/// Rejects any unknown or incompatible `<prefix>:` format instead of treating it as plaintext.
pub fn verify_mysql_native_password(
    password_hash: &str,
    scramble: &[u8; 20],
    client_response: &[u8],
) -> bool {
    if let Some(rest) = password_hash.strip_prefix("rustsql:") {
        let mut parts = rest.split(':');
        let _sha256 = parts.next();
        let Some(hex) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        verify_mysql_with_stage2_hex(hex, scramble, client_response)
    } else if let Some(plain) = password_hash.strip_prefix("plain:") {
        verify_mysql_with_plain(plain, scramble, client_response)
    } else if let Some(hex) = password_hash.strip_prefix("mysql_sha1:") {
        verify_mysql_with_stage2_hex(hex, scramble, client_response)
    } else if password_hash.contains(':') {
        false
    } else {
        // Unprefixed plaintext fallback (no ':' allowed; use `plain:` if password has ':')
        verify_mysql_with_plain(password_hash, scramble, client_response)
    }
}

/// Perform equivalent MySQL scramble work for unknown usernames to reduce timing side-channels.
pub fn verify_mysql_native_password_dummy(scramble: &[u8; 20], client_response: &[u8]) {
    let _ = std::hint::black_box(verify_mysql_with_plain("dummy", scramble, client_response));
}

/// Verify MySQL 8.0 `caching_sha2_password` fast-auth scramble:
/// `SHA256(password) XOR SHA256(SHA256(SHA256(password)) || scramble)`.
/// Works directly against `rustsql:`, `sha256:`, `plain:`, and unprefixed hashes without re-hashing.
pub fn verify_caching_sha2_password(
    password_hash: &str,
    scramble: &[u8; 20],
    client_response: &[u8],
) -> bool {
    let Ok(stage1) = password_sha256_key(password_hash) else {
        return false;
    };
    verify_caching_sha2_with_stage1(&stage1, scramble, client_response)
}

/// Perform equivalent `caching_sha2_password` SHA-256 work for unknown usernames.
pub fn verify_caching_sha2_password_dummy(scramble: &[u8; 20], client_response: &[u8]) {
    let dummy_stage1: [u8; 32] = Sha256::digest(b"dummy").into();
    let _ = std::hint::black_box(verify_caching_sha2_with_stage1(
        &dummy_stage1,
        scramble,
        client_response,
    ));
}

/// Verify a plaintext password (used by `caching_sha2_password` full-auth over TLS).
pub fn verify_plain_password(password_hash: &str, plain: &[u8]) -> bool {
    if let Ok(stage1) = password_sha256_key(password_hash) {
        let candidate: [u8; 32] = Sha256::digest(plain).into();
        return constant_time_eq(&stage1, &candidate);
    }
    if let Some(hex) = password_hash.strip_prefix("mysql_sha1:") {
        let Ok(stage2_vec) = hex_decode(hex) else {
            return false;
        };
        if stage2_vec.len() != 20 {
            return false;
        }
        let s1: [u8; 20] = Sha1::digest(plain).into();
        let s2: [u8; 20] = Sha1::digest(s1).into();
        return constant_time_eq(&s2, &stage2_vec);
    }
    false
}

/// Perform equivalent plaintext SHA-256 work for unknown usernames.
pub fn verify_plain_password_dummy(plain: &[u8]) {
    let dummy: [u8; 32] = Sha256::digest(b"dummy").into();
    let candidate: [u8; 32] = Sha256::digest(plain).into();
    let _ = std::hint::black_box(constant_time_eq(&dummy, &candidate));
}

fn verify_caching_sha2_with_stage1(
    stage1: &[u8; 32],
    scramble: &[u8; 20],
    client_response: &[u8],
) -> bool {
    if client_response.is_empty() || client_response == [0x00] {
        let empty_stage1: [u8; 32] = Sha256::digest(b"").into();
        return constant_time_eq(stage1, &empty_stage1);
    }
    if client_response.len() != 32 {
        return false;
    }
    let stage2: [u8; 32] = Sha256::digest(stage1).into();
    let mut h = Sha256::new();
    h.update(stage2);
    h.update(scramble);
    let mask: [u8; 32] = h.finalize().into();
    let mut expected = [0u8; 32];
    for i in 0..32 {
        expected[i] = stage1[i] ^ mask[i];
    }
    constant_time_eq(&expected, client_response)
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
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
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

        // Unknown / uppercase hash prefixes must NEVER degrade to plaintext
        let upper_sha = format!("SHA256:{}", hex_encode(&Sha256::digest(b"secret")));
        let forged_upper = compute_native_auth_mac(&upper_sha, &nonce);
        assert!(!verify_native_auth(&upper_sha, &nonce, &forged_upper));
        assert!(validate_password_hash(&upper_sha).is_err());

        let bcrypt_hash = "bcrypt:$2b$12$example";
        let forged_bcrypt = compute_native_auth_mac(bcrypt_hash, &nonce);
        assert!(!verify_native_auth(bcrypt_hash, &nonce, &forged_bcrypt));
        assert!(validate_password_hash(bcrypt_hash).is_err());

        assert!(validate_password_hash(&hash_password("secret")).is_ok());
        assert!(validate_password_hash("plain:p:w:d").is_ok());
    }

    #[test]
    fn rustsql_hash_supports_empty_password_on_mysql() {
        let scramble = [0x7au8; 20];
        let hashed_empty = hash_password("");
        assert!(verify_mysql_native_password(&hashed_empty, &scramble, &[]));
        let hashed_non_empty = hash_password("secret");
        assert!(!verify_mysql_native_password(&hashed_non_empty, &scramble, &[]));
    }

    fn compute_caching_sha2_token(password: &str, scramble: &[u8; 20]) -> [u8; 32] {
        let stage1: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        let stage2: [u8; 32] = Sha256::digest(stage1).into();
        let mut h = Sha256::new();
        h.update(stage2);
        h.update(scramble);
        let mask: [u8; 32] = h.finalize().into();
        let mut token = [0u8; 32];
        for i in 0..32 {
            token[i] = stage1[i] ^ mask[i];
        }
        token
    }

    #[test]
    fn caching_sha2_password_verifies_all_supported_hashes() {
        let scramble = [0x55u8; 20];
        let token = compute_caching_sha2_token("s3cr3t!", &scramble);
        let wrong = compute_caching_sha2_token("wrong", &scramble);

        let rustsql_h = hash_password("s3cr3t!");
        let sha256_h = format!("sha256:{}", hex_encode(&Sha256::digest(b"s3cr3t!")));
        let plain_h = "plain:s3cr3t!";
        let raw_h = "s3cr3t!";
        let mysql_only = format!(
            "mysql_sha1:{}",
            hex_encode(&Sha1::digest(Sha1::digest(b"s3cr3t!")))
        );

        assert!(verify_caching_sha2_password(&rustsql_h, &scramble, &token));
        assert!(verify_caching_sha2_password(&sha256_h, &scramble, &token));
        assert!(verify_caching_sha2_password(plain_h, &scramble, &token));
        assert!(verify_caching_sha2_password(raw_h, &scramble, &token));
        assert!(!verify_caching_sha2_password(&rustsql_h, &scramble, &wrong));
        assert!(!verify_caching_sha2_password(&rustsql_h, &scramble, &[0u8; 20]));
        // Cross-protocol mysql_sha1: must not be accepted as plaintext
        assert!(!verify_caching_sha2_password(&mysql_only, &scramble, &token));
        let forged_literal = compute_caching_sha2_token(&mysql_only, &scramble);
        assert!(!verify_caching_sha2_password(
            &mysql_only,
            &scramble,
            &forged_literal
        ));

        // Empty password support (both [] and [0x00])
        let empty_h = hash_password("");
        assert!(verify_caching_sha2_password(&empty_h, &scramble, &[]));
        assert!(verify_caching_sha2_password(&empty_h, &scramble, &[0x00]));
        assert!(!verify_caching_sha2_password(&rustsql_h, &scramble, &[]));
        assert!(!verify_caching_sha2_password(&rustsql_h, &scramble, &[0x00]));

        // Plaintext verification (TLS full auth path)
        assert!(verify_plain_password(&rustsql_h, b"s3cr3t!"));
        assert!(verify_plain_password(&sha256_h, b"s3cr3t!"));
        assert!(verify_plain_password(&mysql_only, b"s3cr3t!"));
        assert!(!verify_plain_password(&rustsql_h, b"wrong"));
        assert!(!verify_plain_password("unknown:abc", b"abc"));

        // Dummy helpers execute without panicking
        verify_caching_sha2_password_dummy(&scramble, &token);
        verify_plain_password_dummy(b"s3cr3t!");
    }

    #[test]
    fn validate_password_hash_and_hex_error_paths() {
        let valid_s256 = hex_encode(&Sha256::digest(b"pw"));
        let valid_s1 = hex_encode(&Sha1::digest(Sha1::digest(b"pw")));

        assert!(validate_password_hash(&format!("sha256:{valid_s256}")).is_ok());
        assert!(validate_password_hash(&format!("mysql_sha1:{valid_s1}")).is_ok());
        assert!(validate_password_hash("rawplain").is_ok());

        // Malformed segments & wrong lengths fail fast
        assert!(validate_password_hash("rustsql:onlyone").is_err());
        assert!(validate_password_hash(&format!("rustsql:{valid_s256}:{valid_s1}:extra")).is_err());
        assert!(validate_password_hash(&format!("rustsql:abcd:{valid_s1}")).is_err());
        assert!(validate_password_hash(&format!("rustsql:{valid_s256}:abcd")).is_err());
        assert!(validate_password_hash("sha256:abcd").is_err());
        assert!(validate_password_hash("sha256:zzz").is_err());
        assert!(validate_password_hash("mysql_sha1:abcd").is_err());
        assert!(validate_password_hash("mysql_sha1:zz").is_err());

        // Native HMAC-SHA256 happy path + dummy timing-safe helpers
        let nonce = [0x33u8; 32];
        let mac = compute_native_auth_mac("pw", &nonce);
        assert!(verify_native_auth(&hash_password("pw"), &nonce, &mac));
        assert!(verify_native_auth(&format!("sha256:{valid_s256}"), &nonce, &mac));
        assert!(verify_native_auth("plain:pw", &nonce, &mac));
        assert!(verify_native_auth("pw", &nonce, &mac));
        verify_native_auth_dummy(&nonce, &mac);

        // MySQL native password unprefixed + malformed rustsql + dummy
        let scramble = [0x22u8; 20];
        let stage1: [u8; 20] = Sha1::digest(b"pw").into();
        let stage2: [u8; 20] = Sha1::digest(stage1).into();
        let mut h = Sha1::new();
        h.update(scramble);
        h.update(stage2);
        let mask: [u8; 20] = h.finalize().into();
        let mut tok = [0u8; 20];
        for i in 0..20 {
            tok[i] = stage1[i] ^ mask[i];
        }
        assert!(verify_mysql_native_password("pw", &scramble, &tok));
        assert!(!verify_mysql_native_password("rustsql:missing_stage2", &scramble, &tok));
        assert!(!verify_mysql_native_password(&format!("rustsql:{valid_s256}:{valid_s1}:extra"), &scramble, &tok));
        verify_mysql_native_password_dummy(&scramble, &tok);

        // Hex decoder boundary checks
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        assert_eq!(hex_decode("AbCd09").unwrap(), vec![0xab, 0xcd, 0x09]);
    }
}
