//! Pure-Rust RFC 6238 TOTP (Time-Based One-Time Password, HMAC-SHA1, 30s period, 6 digits)
//! and RFC 4648 Base32 / `otpauth://` URI extractor for zero-click 2FA login.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroize;

type HmacSha1 = Hmac<Sha1>;

/// Extracts and normalizes a Base32 TOTP secret from either raw Base32 text
/// (e.g. `JBSW Y3DP EHPK 3PXP`) or an `otpauth://totp/...secret=...` URI.
pub fn normalize_totp_secret(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("TOTP secret cannot be empty.".to_string());
    }

    let mut extracted = if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let lower_prefix = trimmed
            .chars()
            .take(15)
            .collect::<String>()
            .to_ascii_lowercase();
        if !lower_prefix.starts_with("otpauth://totp/") {
            return Err("Unsupported otpauth:// URI type (only otpauth://totp/ is supported).".to_string());
        }
        let query = trimmed
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(""))
            .ok_or_else(|| "Invalid otpauth:// URI (missing query parameters).".to_string())?;
        let mut secret_val: Option<zeroize::Zeroizing<String>> = None;
        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let decoded = zeroize::Zeroizing::new(
                urlencoding::decode(v)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| v.to_string()),
            );
            if k.eq_ignore_ascii_case("secret") {
                secret_val = Some(decoded);
            } else if k.eq_ignore_ascii_case("algorithm")
                && !decoded.trim().is_empty()
                && !decoded.trim().eq_ignore_ascii_case("sha1")
            {
                return Err(format!(
                    "Unsupported TOTP algorithm `{}` (only SHA1 is supported).",
                    decoded.trim()
                ));
            } else if k.eq_ignore_ascii_case("digits")
                && !decoded.trim().is_empty()
                && decoded.trim() != "6"
            {
                return Err(format!(
                    "Unsupported TOTP digits `{}` (only 6-digit codes are supported).",
                    decoded.trim()
                ));
            } else if k.eq_ignore_ascii_case("period")
                && !decoded.trim().is_empty()
                && decoded.trim() != "30"
            {
                return Err(format!(
                    "Unsupported TOTP period `{}s` (only 30-second periods are supported).",
                    decoded.trim()
                ));
            }
        }
        secret_val
            .map(|z| (*z).clone())
            .ok_or_else(|| "Missing `secret` parameter in otpauth:// URI.".to_string())?
    } else {
        trimmed.to_string()
    };

    let cleaned = zeroize::Zeroizing::new(
        extracted
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>(),
    );
    extracted.zeroize();

    if cleaned.len() < 8 {
        return Err("TOTP Base32 secret is too short (minimum 8 characters).".to_string());
    }
    // Validate Base32 decoding right away and zeroize temporary decoded bytes
    let mut decoded = decode_base32(&cleaned)?;
    let is_empty = decoded.is_empty();
    decoded.zeroize();
    if is_empty {
        return Err("Invalid Base32 TOTP secret.".to_string());
    }
    Ok((*cleaned).clone())
}

/// Decodes an RFC 4648 Base32 string (A-Z, 2-7, padding optional).
pub fn decode_base32(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => {
                out.zeroize();
                return Err(format!("Invalid Base32 character `{ch}` in TOTP secret."));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Generates a 6-digit RFC 6238 TOTP code (HMAC-SHA1, 30s step) for the given Unix timestamp.
pub fn generate_totp_at(secret_raw: &str, unix_secs: u64) -> Result<String, String> {
    let mut normalized = normalize_totp_secret(secret_raw)?;
    let key_res = decode_base32(&normalized);
    normalized.zeroize();
    let mut key = key_res?;
    let counter = unix_secs / 30;
    let mac_res = HmacSha1::new_from_slice(&key);
    key.zeroize();
    let mut mac = mac_res.map_err(|_| "Failed to initialize HMAC-SHA1 for TOTP.".to_string())?;
    mac.update(&counter.to_be_bytes());
    let mut digest = mac.finalize().into_bytes();

    let offset = (digest[19] & 0x0F) as usize;
    let binary = ((u32::from(digest[offset] & 0x7F)) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    digest.zeroize();

    let otp = binary % 1_000_000;
    Ok(format!("{otp:06}"))
}

/// Generates the current 6-digit RFC 6238 TOTP code and remaining validity seconds (1..=30).
pub fn generate_totp_with_remaining(secret_raw: &str) -> Result<(String, u64), String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?
        .as_secs();
    let code = generate_totp_at(secret_raw, secs)?;
    let remaining = 30 - (secs % 30);
    Ok((code, remaining))
}

/// Generates the current 6-digit RFC 6238 TOTP code using system wall-clock time.
pub fn generate_totp_now(secret_raw: &str) -> Result<String, String> {
    generate_totp_with_remaining(secret_raw).map(|(code, _)| code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc6238_sha1_test_vectors() {
        // ASCII "12345678901234567890" encoded in RFC 4648 Base32
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(generate_totp_at(secret, 59).unwrap(), "287082");
        assert_eq!(generate_totp_at(secret, 1_111_111_109).unwrap(), "081804");
        assert_eq!(generate_totp_at(secret, 1_234_567_890).unwrap(), "005924");
    }

    #[test]
    fn parses_otpauth_uri_and_formatted_base32() {
        let uri = "otpauth://totp/Corporate:alice@example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=Corp#frag";
        assert_eq!(generate_totp_at(uri, 59).unwrap(), "287082");
        assert!(normalize_totp_secret("INVALID!189").is_err());

        // Accept explicit RFC 6238 defaults (SHA1, 6 digits, 30s) and reject unsupported overrides
        let ok_defaults =
            "otpauth://totp/Corp:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30";
        assert!(normalize_totp_secret(ok_defaults).is_ok());
        assert!(normalize_totp_secret(
            "otpauth://totp/Corp:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256"
        )
        .is_err());
        assert!(normalize_totp_secret(
            "otpauth://totp/Corp:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
        )
        .is_err());
        assert!(normalize_totp_secret(
            "otpauth://totp/Corp:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=60"
        )
        .is_err());
        assert!(normalize_totp_secret(
            "otpauth://hotp/Corp:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0"
        )
        .is_err());
    }
}
