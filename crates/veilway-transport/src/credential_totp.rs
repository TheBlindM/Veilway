//! RFC 6238 TOTP generation for upstream `CredentialKind::Totp` credentials (`ADR-0032`).
//!
//! Kept strictly separate from local-account 2FA sign-in verification (`crate::totp`):
//! - Never reveals the Base32 setup seed in any response or error.
//! - Direct-owner current-code endpoint (`POST .../totp-code`) requires CSRF + same-origin
//!   control-plane session, rejects disabled credentials and non-owners (including shared-space
//!   members), and sets `Cache-Control: no-store`.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, header::CACHE_CONTROL},
    response::IntoResponse,
};
use hmac::{Hmac, Mac, digest::KeyInit};
use serde::Serialize;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use time::OffsetDateTime;
use veilway_domain::{
    ConnectorId, CredentialData, CredentialId, DomainError, UserId, WorkspaceId,
    decode_totp_credential,
};
use veilway_persistence::AdminMutationContext;
use zeroize::Zeroizing;

use crate::{
    AppState,
    admin_auth::AdminAuth,
    error::{ApiError, request_id_from},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CurrentTotpCode {
    pub code: String,
    pub period: u32,
    pub expires_at: i64,
}

pub(crate) struct GeneratedApplicationTotp {
    pub code: Zeroizing<String>,
    pub step: i64,
    pub expires_at: i64,
    pub revision: i64,
}

fn truncate<M: Mac + KeyInit>(key: &[u8], step: i64) -> u32 {
    let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    u32::from_be_bytes(
        digest[offset..offset + 4]
            .try_into()
            .expect("HMAC digest is at least 20 bytes"),
    ) & 0x7fff_ffff
}

pub(crate) fn compute_at(
    data: &CredentialData,
    unix_now: i64,
) -> Result<(CurrentTotpCode, i64), DomainError> {
    let CredentialData::Totp {
        secret,
        algorithm,
        digits,
        period,
    } = data
    else {
        return Err(DomainError::internal());
    };
    let key = Zeroizing::new(decode_totp_credential(secret, algorithm, *digits, *period)?);
    let period_i64 = i64::from(*period);
    let step = unix_now.div_euclid(period_i64);
    let modulus = 10_u32.pow(*digits);
    let value = match algorithm.as_str() {
        "SHA1" => truncate::<Hmac<Sha1>>(&key, step),
        "SHA256" => truncate::<Hmac<Sha256>>(&key, step),
        "SHA512" => truncate::<Hmac<Sha512>>(&key, step),
        _ => return Err(DomainError::internal()),
    } % modulus;
    let current = CurrentTotpCode {
        code: format!("{value:0width$}", width = *digits as usize),
        period: *period,
        expires_at: (step + 1) * period_i64,
    };
    Ok((current, step))
}

/// Generate a fresh code for an application-bound `totp` credential right when
/// the upstream SSH `keyboard-interactive` prompt requires it.
pub(crate) async fn generate_for_application(
    state: &AppState,
    workspace_id: WorkspaceId,
    application_id: ConnectorId,
    credential_id: CredentialId,
) -> Result<GeneratedApplicationTotp, DomainError> {
    let (mut data, revision) = state
        .store
        .resolve_application_totp(workspace_id, application_id, credential_id)
        .await?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let result = compute_at(&data, now);
    if let CredentialData::Totp { secret, .. } = &mut data {
        use zeroize::Zeroize;
        secret.zeroize();
    }
    let (mut current, step) = result?;
    let code = Zeroizing::new(std::mem::take(&mut current.code));
    Ok(GeneratedApplicationTotp {
        code,
        step,
        expires_at: current.expires_at,
        revision,
    })
}

/// `POST /api/v1/workspaces/{slug}/credentials/{id}/totp-code`
/// CSRF-protected (`POST` through `admin_auth::guard`), owner-only current-code viewer.
pub async fn show_current_code(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let request_id = request_id_from(&headers);
    let fail = |e| ApiError::new(e, &request_id);
    let cred_id = id
        .parse::<CredentialId>()
        .map_err(|_| fail(DomainError::validation("invalid credential id")))?;
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let local_owner = match &state.admin_auth {
        AdminAuth::Local(_) => {
            if context.issuer != "veilway:local" {
                return Err(fail(DomainError::capability_denied(
                    "Only the TOTP credential owner can view its current code",
                )));
            }
            let uid = context.subject.parse::<UserId>().map_err(|_| {
                fail(DomainError::capability_denied(
                    "Only the TOTP credential owner can view its current code",
                ))
            })?;
            Some(uid)
        }
        AdminAuth::Oidc(_) => None,
    };
    let expected_created_by = format!("user:{}", context.subject);
    let mut data = state
        .store
        .resolve_owner_totp(ws.id, cred_id, local_owner, &expected_created_by)
        .await
        .map_err(fail)?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let computed = compute_at(&data, now);
    if let CredentialData::Totp { secret, .. } = &mut data {
        use zeroize::Zeroize;
        secret.zeroize();
    }
    let (current, _) = computed.map_err(fail)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(current)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn material(algorithm: &str, key_len: usize, digits: u32, period: u32) -> CredentialData {
        let bytes = b"1234567890".repeat(key_len.div_ceil(10));
        CredentialData::Totp {
            secret: crate::totp::base32_encode(&bytes[..key_len]),
            algorithm: algorithm.into(),
            digits,
            period,
        }
    }

    #[test]
    fn rfc_6238_appendix_b_vectors_match_across_sha1_sha256_and_sha512() {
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
                let (result, _) = compute_at(&material(algorithm, length, 8, 30), time).unwrap();
                assert_eq!(result.code, code);
                assert_eq!(result.expires_at, time - time % 30 + 30);
            }
        }
    }

    #[test]
    fn six_and_seven_digits_and_custom_period_roll_over_at_step_boundary() {
        let read6 = |time| compute_at(&material("SHA1", 20, 6, 60), time).unwrap().0;
        assert_eq!(read6(59).code, "755224");
        assert_eq!(read6(60).code, "287082");
        assert_eq!(read6(119).code, "287082");
        assert_eq!(read6(119).expires_at, 120);
        assert_eq!(read6(120).code, "359152");

        let read7 = |time| compute_at(&material("SHA256", 32, 7, 30), time).unwrap().0;
        assert_eq!(read7(59).code, "6119246");
        assert_eq!(read7(59).code.len(), 7);
    }
}
