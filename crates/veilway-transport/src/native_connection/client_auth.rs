use axum::http::{HeaderMap, header::AUTHORIZATION};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use veilway_domain::DomainError;
use zeroize::Zeroizing;

pub(super) const VERIFIER_HEADER: &str = "veilway-tunnel-verifier";
pub(super) const TUNNEL_TOKEN_HEADER: &str = "veilway-tunnel-token";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientHttpAuthSource {
    Bearer,
    TunnelTokenHeader,
    SdkSignatureCredential,
}

fn is_supported_sdk_signing_scheme(scheme: &[u8]) -> bool {
    scheme.eq_ignore_ascii_case(b"AWS4-HMAC-SHA256")
        || scheme.eq_ignore_ascii_case(b"AWS4-ECDSA-P256-SHA256")
        || scheme.eq_ignore_ascii_case(b"TOS4-HMAC-SHA256")
        || scheme.eq_ignore_ascii_case(b"TC3-HMAC-SHA256")
        || scheme.eq_ignore_ascii_case(b"HMAC-SHA256")
}

fn extract_single_sdk_credential_id(params: &[u8]) -> Option<&[u8]> {
    let text = std::str::from_utf8(params).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let mut found_id: Option<&[u8]> = None;
    for item in text.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return None;
        }
        let (key, val) = item.split_once('=')?;
        if key.trim().eq_ignore_ascii_case("Credential") {
            if found_id.is_some() {
                // Reject ambiguous duplicate Credential= parameters.
                return None;
            }
            let (id, scope) = val.trim().split_once('/')?;
            if id.is_empty() || scope.is_empty() {
                return None;
            }
            found_id = Some(id.as_bytes());
        }
    }
    found_id
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct ClientVerifier([u8; 32]);

impl ClientVerifier {
    pub fn from_upgrade(headers: &HeaderMap) -> Result<Self, DomainError> {
        let mut values = headers.get_all(VERIFIER_HEADER).iter();
        let mut verifier = [0; 32];
        if !values.next().is_some_and(|value| {
            value.as_bytes().len() == 43
                && URL_SAFE_NO_PAD.decode_slice(value.as_bytes(), &mut verifier) == Ok(32)
        }) || values.next().is_some()
        {
            return Err(DomainError::validation(
                "Tunnel client verifier is missing or invalid",
            ));
        }
        Ok(Self(verifier))
    }

    pub fn matches_password(&self, password: &[u8]) -> bool {
        let hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(password)));
        self.matches_hash(&hash)
    }

    fn matches_hash(&self, hash: &[u8; 32]) -> bool {
        bool::from(Sha256::digest(hash).as_slice().ct_eq(&self.0))
    }

    pub fn matches_mysql(&self, response: &[u8], nonce: &[u8; 20]) -> bool {
        let Ok(response) = <&[u8; 32]>::try_from(response) else {
            return false;
        };
        let mask = Sha256::new()
            .chain_update(self.0)
            .chain_update(nonce)
            .finalize();
        let hash = Zeroizing::new(std::array::from_fn(|index| response[index] ^ mask[index]));
        self.matches_hash(&hash)
    }

    pub fn authenticate_http(&self, headers: &HeaderMap) -> Option<ClientHttpAuthSource> {
        let mut tunnel_tokens = headers.get_all(TUNNEL_TOKEN_HEADER).iter();
        let tunnel_tok = tunnel_tokens.next();
        if tunnel_tokens.next().is_some() {
            return None;
        }

        let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
        let auth_hdr = auth_headers.next();
        if auth_headers.next().is_some() {
            return None;
        }

        match (tunnel_tok, auth_hdr) {
            // Reject requests carrying both Veilway-Tunnel-Token and Authorization.
            (Some(_), Some(_)) | (None, None) => None,
            (Some(value), None) => self
                .matches_password(value.as_bytes())
                .then_some(ClientHttpAuthSource::TunnelTokenHeader),
            (None, Some(value)) => {
                let mut parts = value.as_bytes().splitn(2, |byte| *byte == b' ');
                let scheme = parts.next()?;
                let rest = parts.next()?;
                if scheme.eq_ignore_ascii_case(b"Bearer") {
                    self.matches_password(rest)
                        .then_some(ClientHttpAuthSource::Bearer)
                } else if is_supported_sdk_signing_scheme(scheme) {
                    let cred_id = extract_single_sdk_credential_id(rest)?;
                    self.matches_password(cred_id)
                        .then_some(ClientHttpAuthSource::SdkSignatureCredential)
                } else {
                    None
                }
            }
        }
    }

    #[cfg(test)]
    pub fn matches_http(&self, headers: &HeaderMap) -> bool {
        self.authenticate_http(headers).is_some()
    }
}

pub(super) fn rejected() -> DomainError {
    DomainError::auth_required("Tunnel client authentication failed")
}

#[cfg(test)]
pub(super) fn test_verifier(secret: &[u8]) -> ClientVerifier {
    ClientVerifier(Sha256::digest(Sha256::digest(secret)).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_verifier_authenticates_only_the_matching_client() {
        let secret = b"listener-specific fixture password";
        let verifier = test_verifier(secret);
        let mut headers = HeaderMap::new();
        headers.insert(
            VERIFIER_HEADER,
            URL_SAFE_NO_PAD.encode(verifier.0).parse().unwrap(),
        );
        let parsed = ClientVerifier::from_upgrade(&headers).unwrap();
        assert!(parsed.matches_password(secret));
        assert!(!parsed.matches_password(b"wrong"));
        assert!(!parsed.matches_http(&headers));
        headers.insert(
            AUTHORIZATION,
            "Bearer listener-specific fixture password".parse().unwrap(),
        );
        assert!(parsed.matches_http(&headers));
        headers.append(AUTHORIZATION, "Bearer duplicate".parse().unwrap());
        assert!(!parsed.matches_http(&headers));
        headers.append(
            VERIFIER_HEADER,
            URL_SAFE_NO_PAD.encode(verifier.0).parse().unwrap(),
        );
        assert!(ClientVerifier::from_upgrade(&headers).is_err());
    }

    #[test]
    fn mysql_verifier_accepts_native_scramble_for_this_challenge_only() {
        let secret = b"listener-specific fixture password";
        let verifier = test_verifier(secret);
        let nonce = [37; 20];
        let response = mysql_common::scramble::scramble_sha256(&nonce, secret).unwrap();
        assert!(verifier.matches_mysql(&response, &nonce));
        assert!(!verifier.matches_mysql(&response, &[38; 20]));
        assert!(!test_verifier(b"other listener").matches_mysql(&response, &nonce));
    }

    #[test]
    fn http_verifier_admits_tunnel_token_header_and_sdk_credential_while_rejecting_ambiguous_headers()
     {
        let secret = "vw_local_secret_43chars_base64url_abcdefghij";
        let verifier = test_verifier(secret.as_bytes());

        // 1. Dedicated Veilway-Tunnel-Token header
        let mut h_tok = HeaderMap::new();
        h_tok.insert(TUNNEL_TOKEN_HEADER, secret.parse().unwrap());
        assert_eq!(
            verifier.authenticate_http(&h_tok),
            Some(ClientHttpAuthSource::TunnelTokenHeader)
        );
        let mut h_tok_dup = h_tok.clone();
        h_tok_dup.append(TUNNEL_TOKEN_HEADER, secret.parse().unwrap());
        assert_eq!(verifier.authenticate_http(&h_tok_dup), None);

        // 2. Unmodified AWS S3 / Volcengine TOS / TC3 / Volcengine V4 SDK Authorization headers
        for scheme_hdr in [
            format!(
                "AWS4-HMAC-SHA256 Credential={secret}/20261229/cn-beijing/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef"
            ),
            format!(
                "TOS4-HMAC-SHA256 Credential={secret}/20261229/cn-beijing/tos/request,SignedHeaders=host;x-tos-date,Signature=deadbeef"
            ),
            format!(
                "TC3-HMAC-SHA256 Credential={secret}/2026-12-29/hunyuan/tc3_request, SignedHeaders=content-type;host, Signature=deadbeef"
            ),
            format!(
                "HMAC-SHA256 Credential={secret}/20261229/cn-north-1/volcSMS/request, SignedHeaders=host;x-date, Signature=deadbeef"
            ),
        ] {
            let mut h_sdk = HeaderMap::new();
            h_sdk.insert(AUTHORIZATION, scheme_hdr.parse().unwrap());
            assert_eq!(
                verifier.authenticate_http(&h_sdk),
                Some(ClientHttpAuthSource::SdkSignatureCredential),
                "expected SDK header admitted: {scheme_hdr}"
            );
        }

        // 3. Wrong secret or duplicate Credential= or mixed Veilway-Tunnel-Token + Authorization must fail
        let mut h_wrong = HeaderMap::new();
        h_wrong.insert(
            AUTHORIZATION,
            "AWS4-HMAC-SHA256 Credential=wrong_id/20261229/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00"
                .parse()
                .unwrap(),
        );
        assert_eq!(verifier.authenticate_http(&h_wrong), None);

        let mut h_dup_cred = HeaderMap::new();
        h_dup_cred.insert(
            AUTHORIZATION,
            format!(
                "AWS4-HMAC-SHA256 Credential={secret}/20261229/us-east-1/s3/aws4_request, Credential=other/20261229/us-east-1/s3/aws4_request"
            )
            .parse()
            .unwrap(),
        );
        assert_eq!(verifier.authenticate_http(&h_dup_cred), None);

        let mut h_conflict = h_tok;
        h_conflict.insert(AUTHORIZATION, format!("Bearer {secret}").parse().unwrap());
        assert_eq!(verifier.authenticate_http(&h_conflict), None);
    }
}
