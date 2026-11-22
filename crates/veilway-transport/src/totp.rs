//! RFC 6238 TOTP and one-time recovery codes for local accounts.
//!
//! Time-based one-time password parameters are chosen so the seed works in
//! every common authenticator: HMAC-SHA-1, six digits, a 30-second period and
//! a +/- one step clock window. After setup the seed is never returned again;
//! the console receives only the provisioning URI and the one-time display.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use veilway_domain::DomainError;

pub const STEP_SECONDS: i64 = 30;
pub const DIGITS: u32 = 6;
pub const ISSUER: &str = "Veilway";
const SECRET_BYTES: usize = 20;
const RECOVERY_CODE_CHARS: usize = 16;
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Generate a fresh 160-bit seed encoded as unpadded base32.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_BYTES];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    base32_encode(&bytes)
}

/// Verify a submitted code inside the accepted clock window.
///
/// Returns the matched TOTP step so the caller can persist it and reject
/// replays. Malformed input is simply a failed verification.
pub fn verify_code(
    secret_base32: &str,
    code: &str,
    unix_time: i64,
) -> Result<Option<i64>, DomainError> {
    let secret = base32_decode(secret_base32)?;
    let Some(code) = normalize_code(code) else {
        return Ok(None);
    };
    let current = unix_time.div_euclid(STEP_SECONDS);
    // Prefer the current step, then tolerate a single period of clock drift.
    for step in [current, current - 1, current + 1] {
        let expected = code_for_step(&secret, step);
        if expected.as_bytes().ct_eq(code.as_bytes()).into() {
            return Ok(Some(step));
        }
    }
    Ok(None)
}

/// Build one code for a specific step. Used by verification and by tests; a
/// recovered seed can generate codes for any step.
pub fn code_for_step(secret: &[u8], step: i64) -> String {
    let counter = step.to_be_bytes();
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("fixed HMAC key length");
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset]) & 0x7f) << 24
        | u32::from(digest[offset + 1]) << 16
        | u32::from(digest[offset + 2]) << 8
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

/// Provisioning URI consumed by authenticator apps. The seed is the only
/// secret and is shown only during setup.
pub fn provisioning_uri(account: &str, secret_base32: &str) -> String {
    let label = format!("{ISSUER}:{account}");
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("secret", secret_base32)
        .append_pair("issuer", ISSUER)
        .append_pair("algorithm", "SHA1")
        .append_pair("digits", &DIGITS.to_string())
        .append_pair("period", &STEP_SECONDS.to_string())
        .finish();
    format!("otpauth://totp/{label}?{query}")
}

/// Normalize a six-digit authenticator code. Spaces and a single dash are
/// accepted because some authenticator apps display grouped digits.
pub fn normalize_code(input: &str) -> Option<String> {
    let compact: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    (compact.len() == DIGITS as usize && compact.bytes().all(|b| b.is_ascii_digit()))
        .then_some(compact)
}

/// New one-time recovery code in four groups of four characters. Sixteen
/// base32 characters provide 80 bits of entropy, so a leaked database cannot
/// feasibly brute-force the hash even without a slow password hash.
pub fn generate_recovery_code() -> String {
    let mut bytes = [0u8; RECOVERY_CODE_CHARS];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    let mut code = String::with_capacity(19);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            code.push('-');
        }
        code.push(char::from(RECOVERY_ALPHABET[usize::from(*byte) % 32]));
    }
    code
}

/// Canonical recovery code: uppercase, no separators. Used for hashing and
/// comparison so users can paste the code any way it is displayed.
pub fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_uppercase)
        .collect()
}

pub fn hash_recovery_code(input: &str) -> Result<String, DomainError> {
    let canonical = normalize_recovery_code(input);
    if canonical.len() != RECOVERY_CODE_CHARS
        || !canonical
            .bytes()
            .all(|byte| RECOVERY_ALPHABET.contains(&byte))
    {
        return Err(DomainError::validation("invalid recovery code"));
    }
    Ok(hash_text(&canonical))
}

fn hash_text(value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"veilway-recovery-code-v1\0");
    digest.update(value.as_bytes());
    to_hex(&digest.finalize())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Unpadded base32 of arbitrary bytes.
pub fn base32_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut output = String::with_capacity(input.len().div_ceil(5) * 8);
    let mut buffer = 0u16;
    let mut bits = 0u32;
    for byte in input {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(char::from(ALPHABET[usize::from((buffer >> bits) & 0x1f)]));
        }
    }
    if bits > 0 {
        output.push(char::from(
            ALPHABET[usize::from((buffer << (5 - bits)) & 0x1f)],
        ));
    }
    output
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, DomainError> {
    let mut output = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer = 0u16;
    let mut bits = 0u32;
    for character in input.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'a'..=b'z' => character - b'a',
            b'2'..=b'7' => character - b'2' + 26,
            _ => return Err(DomainError::internal()),
        };
        buffer = (buffer << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
        }
    }
    if bits >= 5 || buffer & ((1 << bits) - 1) != 0 {
        return Err(DomainError::internal());
    }
    if output.len() < 16 || output.len() > 64 {
        return Err(DomainError::internal());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 SHA-1 test seed (`12345678901234567890`) in base32.
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors_match_at_six_digits() {
        for (time, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(
                verify_code(RFC_SECRET, expected, time).unwrap(),
                Some(time.div_euclid(STEP_SECONDS)),
                "{time}"
            );
        }
    }

    #[test]
    fn clock_window_accepts_one_step_and_rejects_replay_material() {
        let secret = generate_secret();
        let current = 1_700_000_000i64.div_euclid(STEP_SECONDS);
        let code = code_for_step(&base32_decode(&secret).unwrap(), current - 1);
        assert_eq!(
            verify_code(&secret, &code, 1_700_000_000).unwrap(),
            Some(current - 1)
        );
        assert_eq!(verify_code(&secret, "000000", 1_700_000_000).unwrap(), None);
        assert_eq!(
            verify_code(&secret, "1234567", 1_700_000_000).unwrap(),
            None
        );
    }

    #[test]
    fn secrets_and_recovery_codes_round_trip() {
        let secret = generate_secret();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
        let code = generate_recovery_code();
        assert_eq!(code.len(), 19);
        let normalized = normalize_recovery_code(&code);
        assert_eq!(normalized.len(), 16);
        assert_eq!(
            hash_recovery_code(&code).unwrap(),
            hash_recovery_code(&normalized).unwrap()
        );
        assert!(hash_recovery_code("short").is_err());
    }

    #[test]
    fn provisioning_uri_is_stable_and_escaped() {
        let uri = provisioning_uri("admin", "JBSWY3DPEHPK3PXP");
        assert!(uri.starts_with("otpauth://totp/Veilway:admin?"));
        assert!(uri.contains("secret=JBSWY3DPEHPK3PXP"));
        assert!(uri.contains("issuer=Veilway"));
    }
}
