//! RFC 6238 codes for upstream logins. Kept separate from the local
//! account's two-step sign-in verifier, seed and replay tracking.
use crate::{AppState, admin_auth::LocalBrowser, error::ApiError};
use axum::{
    Json,
    extract::{Path, State},
    http::header::CACHE_CONTROL,
    response::IntoResponse,
};
use hmac::{Hmac, Mac, digest::KeyInit};
use serde::Serialize;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use time::OffsetDateTime;
use veilway_domain::{
    CredentialData, CredentialId, DomainError, UserId, WorkspaceId,
    credential::decode_totp_credential,
};
use zeroize::Zeroizing;

#[derive(Serialize)]
struct CurrentCode {
    code: String,
    period: u32,
    expires_at: i64,
}

fn truncate<M: Mac + KeyInit>(key: &[u8], step: i64) -> u32 {
    let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    u32::from_be_bytes(
        digest[offset..offset + 4]
            .try_into()
            .expect("HMAC output >= 20 bytes"),
    ) & 0x7fff_ffff
}

fn compute(data: CredentialData, now: i64) -> Result<CurrentCode, DomainError> {
    let CredentialData::Totp {
        secret,
        algorithm,
        digits,
        period,
    } = data
    else {
        return Err(DomainError::internal());
    };
    let secret = Zeroizing::new(secret);
    let key = decode_totp_credential(&secret, &algorithm, digits, period)?;
    let step = now.div_euclid(i64::from(period));
    let value = match algorithm.as_str() {
        "SHA1" => truncate::<Hmac<Sha1>>(&key, step),
        "SHA256" => truncate::<Hmac<Sha256>>(&key, step),
        "SHA512" => truncate::<Hmac<Sha512>>(&key, step),
        _ => return Err(DomainError::internal()),
    } % 10_u32.pow(digits);
    Ok(CurrentCode {
        code: format!("{value:0width$}", width = digits as usize),
        period,
        expires_at: (step + 1) * i64::from(period),
    })
}

async fn current(
    state: &AppState,
    workspace: WorkspaceId,
    user: UserId,
    id: CredentialId,
) -> Result<CurrentCode, DomainError> {
    let data = state
        .store
        .resolve_personal_totp(workspace, user, id)
        .await?;
    compute(data, OffsetDateTime::now_utc().unix_timestamp())
}

/// Resolve at the time the upstream answer is needed. Neither a prospective
/// verification nor a session stores a generated code.
pub(crate) async fn generate(
    state: &AppState,
    workspace: WorkspaceId,
    user: UserId,
    id: CredentialId,
) -> Result<String, DomainError> {
    Ok(current(state, workspace, user, id).await?.code)
}

/// Management guard authenticates and checks CSRF before this endpoint.
/// Only the local browser owner can explicitly request the current code.
pub(crate) async fn show(
    State(state): State<AppState>,
    browser: LocalBrowser,
    Path((slug, id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let id = id
        .parse::<CredentialId>()
        .map_err(|_| browser.error(DomainError::validation("invalid credential id")))?;
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| browser.error(e))?;
    let code = current(&state, workspace.id, browser.user, id)
        .await
        .map_err(|e| browser.error(e))?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(code)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn material(algorithm: &str, length: usize, digits: u32, period: u32) -> CredentialData {
        let bytes = b"1234567890".repeat(length.div_ceil(10));
        CredentialData::Totp {
            secret: crate::totp::base32_encode(&bytes[..length]),
            algorithm: algorithm.into(),
            digits,
            period,
        }
    }

    #[test]
    fn rfc_6238_appendix_b() {
        for (time, expected) in [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ] {
            for ((algorithm, length), code) in [("SHA1", 20), ("SHA256", 32), ("SHA512", 64)]
                .into_iter()
                .zip(expected)
            {
                let result = compute(material(algorithm, length, 8, 30), time).unwrap();
                assert_eq!(result.code, code);
                assert_eq!(result.expires_at, time - time % 30 + 30);
            }
        }
    }

    #[test]
    fn six_digits_roll_over_at_configured_boundary() {
        let read = |time| compute(material("SHA1", 20, 6, 60), time).unwrap();
        assert_eq!(read(59).code, "755224");
        assert_eq!(read(60).code, "287082");
        assert_eq!(read(119).code, "287082");
        assert_eq!(read(119).expires_at, 120);
        assert_eq!(read(120).code, "359152");
    }
}
