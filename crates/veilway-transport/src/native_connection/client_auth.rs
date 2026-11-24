use axum::http::{HeaderMap, header::AUTHORIZATION};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use veilway_domain::DomainError;
use zeroize::Zeroizing;

pub(super) const VERIFIER_HEADER: &str = "veilway-tunnel-verifier";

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

    pub fn matches_http(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        values
            .next()
            .and_then(|value| {
                let mut parts = value.as_bytes().splitn(2, |byte| *byte == b' ');
                Some((parts.next()?, parts.next()?))
            })
            .is_some_and(|(scheme, token)| {
                scheme.eq_ignore_ascii_case(b"Bearer") && self.matches_password(token)
            })
            && values.next().is_none()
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
}
