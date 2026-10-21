//! Offline cryptographic verification for the controlled Agent DPoP profile.
//!
//! Cryptographic success is not authorization: callers must pass the returned
//! claims and proof receipt to the repository, which owns current database time,
//! nonce, replay consumption, exact persisted grant comparison and revocation.

mod strict_json;
pub use strict_json::strict_json_from_slice;

use std::{collections::HashMap, fmt};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, crypto, encode};
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    traits::PublicKeyParts,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use veilway_domain::{AgentJwtClaims, DomainError, DpopProofReceipt};

pub const AGENT_JWT_MAX_BYTES: usize = 16 * 1024;
pub const DPOP_PROOF_MAX_BYTES: usize = 8 * 1024;
pub const DPOP_JWK_MAX_BYTES: usize = 2 * 1024;

/// A trusted operator-supplied verification key, never a token-provided URL.
pub struct TrustedRsaPublicKey {
    pub kid: String,
    pub pem: Vec<u8>,
}

#[derive(Clone)]
pub struct AgentTokenService {
    issuer: String,
    audience: String,
    active_kid: String,
    signer: EncodingKey,
    verification_keys: HashMap<String, DecodingKey>,
    public_jwks: Value,
}

impl fmt::Debug for AgentTokenService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentTokenService").finish_non_exhaustive()
    }
}

/// Signature and static claims have been checked; repository authorization is pending.
#[derive(Clone)]
pub struct VerifiedAgentJwt {
    claims: AgentJwtClaims,
}

impl VerifiedAgentJwt {
    pub fn claims(&self) -> &AgentJwtClaims {
        &self.claims
    }
    pub fn into_claims(self) -> AgentJwtClaims {
        self.claims
    }
}

/// The access token, its hash in the proof and its sender binding were checked together.
pub struct VerifiedDpopSession {
    claims: AgentJwtClaims,
    proof: DpopProofReceipt,
}

impl VerifiedDpopSession {
    pub fn claims(&self) -> &AgentJwtClaims {
        &self.claims
    }
    pub fn proof(&self) -> &DpopProofReceipt {
        &self.proof
    }
    pub fn into_parts(self) -> (AgentJwtClaims, DpopProofReceipt) {
        (self.claims, self.proof)
    }
}

/// Method and external target derived by transport from trusted deployment configuration.
#[derive(Clone, Copy)]
pub struct DpopRequestTarget<'a> {
    pub method: &'a str,
    /// Absolute external URI without query or fragment; never inferred from forwarded headers.
    pub htu: &'a str,
}

impl AgentTokenService {
    /// Read no files, make no network calls, and do not generate production keys.
    /// The active PKCS#8 RSA private key must match its SPKI public verification key.
    pub fn from_pem(
        issuer: String,
        audience: String,
        active_kid: String,
        signing_pem: &[u8],
        verification_keys: Vec<TrustedRsaPublicKey>,
    ) -> Result<Self, DomainError> {
        if !bounded_text(&issuer, 1, 2048)
            || !bounded_text(&audience, 1, 2048)
            || !valid_kid(&active_kid)
            || signing_pem.len() > 16 * 1024
            || verification_keys.is_empty()
            || verification_keys.len() > 16
        {
            return Err(configuration_error());
        }
        let private_text = std::str::from_utf8(signing_pem).map_err(|_| configuration_error())?;
        let private =
            RsaPrivateKey::from_pkcs8_pem(private_text).map_err(|_| configuration_error())?;
        private.validate().map_err(|_| configuration_error())?;
        let active_public = RsaPublicKey::from(&private);
        validate_rsa_key(&active_public)?;
        let mut keys = HashMap::new();
        let mut jwks = Vec::new();
        let mut matches_active = false;
        for configured in verification_keys {
            if !valid_kid(&configured.kid)
                || configured.pem.len() > 8 * 1024
                || keys.contains_key(&configured.kid)
            {
                return Err(configuration_error());
            }
            let public_text =
                std::str::from_utf8(&configured.pem).map_err(|_| configuration_error())?;
            let public = RsaPublicKey::from_public_key_pem(public_text)
                .map_err(|_| configuration_error())?;
            validate_rsa_key(&public)?;
            if configured.kid == active_kid {
                if public != active_public {
                    return Err(configuration_error());
                }
                matches_active = true;
            }
            jwks.push(
                json!({"kty":"RSA", "kid":configured.kid, "alg":"RS256", "use":"sig",
                "n":URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
                "e":URL_SAFE_NO_PAD.encode(public.e().to_bytes_be())}),
            );
            keys.insert(
                configured.kid,
                DecodingKey::from_rsa_pem(&configured.pem).map_err(|_| configuration_error())?,
            );
        }
        if !matches_active {
            return Err(configuration_error());
        }
        Ok(Self {
            issuer,
            audience,
            active_kid,
            signer: EncodingKey::from_rsa_pem(signing_pem).map_err(|_| configuration_error())?,
            verification_keys: keys,
            public_jwks: json!({"keys":jwks}),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn audience(&self) -> &str {
        &self.audience
    }
    pub fn public_jwks(&self) -> &Value {
        &self.public_jwks
    }

    /// Sign only the immutable claims returned by committed repository issuance.
    pub fn sign(&self, claims: &AgentJwtClaims) -> Result<String, DomainError> {
        self.check_claims(claims)?;
        let mut header = Header::new(Algorithm::RS256);
        header.typ = Some("at+jwt".into());
        header.kid = Some(self.active_kid.clone());
        let token = encode(&header, claims, &self.signer).map_err(|_| DomainError::internal())?;
        if token.len() > AGENT_JWT_MAX_BYTES {
            return Err(DomainError::internal());
        }
        Ok(token)
    }

    /// Verify offline; current time and mutable authorization remain repository responsibilities.
    pub fn verify(&self, token: &str) -> Result<VerifiedAgentJwt, DomainError> {
        let compact = CompactJwt::parse(token, AGENT_JWT_MAX_BYTES)?;
        let header: AccessHeader = compact.header()?;
        if header.alg != "RS256"
            || !matches!(header.typ.as_str(), "at+jwt" | "application/at+jwt")
            || !valid_kid(&header.kid)
        {
            return Err(auth_error());
        }
        let key = self
            .verification_keys
            .get(&header.kid)
            .ok_or_else(auth_error)?;
        if !crypto::verify(
            compact.signature,
            compact.signed.as_bytes(),
            key,
            Algorithm::RS256,
        )
        .map_err(|_| auth_error())?
        {
            return Err(auth_error());
        }
        let claims: AgentJwtClaims = compact.claims()?;
        self.check_claims(&claims)?;
        Ok(VerifiedAgentJwt { claims })
    }

    /// Pair a JWT and proof using the exact same raw access token for `ath`.
    pub fn verify_resource(
        &self,
        token: &str,
        proof: &str,
        target: &DpopRequestTarget<'_>,
    ) -> Result<VerifiedDpopSession, DomainError> {
        let jwt = self.verify(token)?;
        let receipt = DpopVerifier::verify(proof, target, Some(token))?;
        if !constant_equal(&jwt.claims.cnf.jkt, &receipt.jkt) {
            return Err(auth_error());
        }
        Ok(VerifiedDpopSession {
            claims: jwt.claims,
            proof: receipt,
        })
    }

    fn check_claims(&self, claims: &AgentJwtClaims) -> Result<(), DomainError> {
        if claims.iss != self.issuer
            || claims.aud != self.audience
            || claims.iat < 0
            || claims.nbf != claims.iat
            || claims
                .exp
                .checked_sub(claims.iat)
                .is_none_or(|ttl| !(1..=3600).contains(&ttl))
            || !matches!(
                claims.scope.as_str(),
                "mcp:access" | "proxy:access" | "mcp:access proxy:access"
            )
            || !valid_digest(&claims.cnf.jkt)
            || claims
                .run_id
                .as_deref()
                .is_some_and(|run| !bounded_text(run, 1, 1024))
        {
            return Err(auth_error());
        }
        Ok(())
    }
}

pub struct DpopVerifier;

impl DpopVerifier {
    /// Enrollment proves possession and binds the one-time credential to the
    /// actual registration URL (including its transaction identifier).
    pub fn verify_enrollment(
        proof: &str,
        target: &DpopRequestTarget<'_>,
        credential: &str,
    ) -> Result<DpopProofReceipt, DomainError> {
        Self::verify(proof, target, Some(credential))
    }
    /// Verify bootstrap possession. A missing nonce is returned for a database-backed challenge.
    pub fn verify_bootstrap(
        proof: &str,
        target: &DpopRequestTarget<'_>,
    ) -> Result<DpopProofReceipt, DomainError> {
        Self::verify(proof, target, None)
    }

    fn verify(
        proof: &str,
        target: &DpopRequestTarget<'_>,
        access_token: Option<&str>,
    ) -> Result<DpopProofReceipt, DomainError> {
        let compact = CompactJwt::parse(proof, DPOP_PROOF_MAX_BYTES)?;
        let header: ProofHeader = compact.header()?;
        if header.alg != "ES256" || header.typ != "dpop+jwt" {
            return Err(auth_error());
        }
        let public = checked_public_jwk(header.jwk)?;
        if decode_segment(compact.signature)?.len() != 64 {
            return Err(auth_error());
        }
        let decoding = DecodingKey::from_ec_components(&public.jwk.x, &public.jwk.y)
            .map_err(|_| auth_error())?;
        if !crypto::verify(
            compact.signature,
            compact.signed.as_bytes(),
            &decoding,
            Algorithm::ES256,
        )
        .map_err(|_| auth_error())?
        {
            return Err(auth_error());
        }
        let claims: ProofClaims = compact.claims()?;
        if !valid_method(target.method)
            || claims.htm != target.method
            || canonical_dpop_htu(&claims.htu)? != canonical_dpop_htu(target.htu)?
            || claims.iat < 0
            || !bounded_ascii(&claims.jti, 16, 128)
            || claims
                .nonce
                .as_deref()
                .is_some_and(|nonce| !bounded_ascii(nonce, 16, 256))
        {
            return Err(auth_error());
        }
        match (access_token, claims.ath) {
            (Some(token), Some(ath))
                if valid_digest(&ath) && constant_equal(&ath, &access_token_hash(token)) => {}
            (None, None) => {}
            _ => return Err(auth_error()),
        }
        let hash = Sha256::digest(claims.jti.as_bytes());
        let jti_hash = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(DpopProofReceipt {
            jkt: public.jkt,
            jti_hash,
            issued_at: claims.iat,
            nonce: claims.nonce,
        })
    }
}

/// Validated public-only P-256 key. Optional JWK metadata is excluded from its thumbprint.
#[derive(Clone)]
pub struct AgentPublicJwk {
    jwk: PublicJwk,
    jkt: String,
}

impl AgentPublicJwk {
    pub fn jkt(&self) -> &str {
        &self.jkt
    }
    pub fn public_jwk(&self) -> Value {
        json!({"kty":"EC", "crv":"P-256", "x":self.jwk.x, "y":self.jwk.y})
    }
}

pub fn parse_agent_public_jwk(raw: &str) -> Result<AgentPublicJwk, DomainError> {
    let jwk = strict_json_from_slice(raw.as_bytes(), DPOP_JWK_MAX_BYTES)?;
    checked_public_jwk(jwk).map_err(|_| DomainError::validation("invalid Agent public JWK"))
}

pub fn access_token_hash(raw_access_token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw_access_token.as_bytes()))
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicJwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
    #[serde(default, deserialize_with = "present_nonnull")]
    alg: Option<String>,
    #[serde(default, deserialize_with = "present_nonnull")]
    kid: Option<String>,
    #[serde(rename = "use", default, deserialize_with = "present_nonnull")]
    usage: Option<String>,
    #[serde(default, deserialize_with = "present_nonnull")]
    key_ops: Option<Vec<String>>,
}

fn checked_public_jwk(jwk: PublicJwk) -> Result<AgentPublicJwk, DomainError> {
    if jwk.kty != "EC"
        || jwk.crv != "P-256"
        || jwk.alg.as_deref().is_some_and(|alg| alg != "ES256")
        || jwk.usage.as_deref().is_some_and(|usage| usage != "sig")
        || jwk.kid.as_deref().is_some_and(|kid| !valid_kid(kid))
        || jwk
            .key_ops
            .as_ref()
            .is_some_and(|ops| ops.len() != 1 || ops[0] != "verify")
    {
        return Err(auth_error());
    }
    let x = decode_segment(&jwk.x)?;
    let y = decode_segment(&jwk.y)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(auth_error());
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(4);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| auth_error())?;
    // RFC 7638 requires precisely these members in lexicographic order.
    let canonical = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        jwk.x, jwk.y
    );
    let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    Ok(AgentPublicJwk { jwk, jkt })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessHeader {
    typ: String,
    alg: String,
    kid: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofHeader {
    typ: String,
    alg: String,
    jwk: PublicJwk,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    #[serde(default, deserialize_with = "present_nonnull")]
    nonce: Option<String>,
    #[serde(default, deserialize_with = "present_nonnull")]
    ath: Option<String>,
}

fn present_nonnull<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    // Omission uses #[serde(default)]. An explicitly present null is not a
    // JOSE string/array and must never be treated as omitted metadata.
    T::deserialize(deserializer).map(Some)
}

struct CompactJwt<'a> {
    signed: &'a str,
    signature: &'a str,
    header: Vec<u8>,
    claims: Vec<u8>,
}
impl<'a> CompactJwt<'a> {
    fn parse(raw: &'a str, limit: usize) -> Result<Self, DomainError> {
        if raw.len() > limit {
            return Err(auth_error());
        }
        let parts: Vec<_> = raw.split('.').collect();
        if parts.len() != 3 {
            return Err(auth_error());
        }
        let header = decode_segment(parts[0])?;
        let claims = decode_segment(parts[1])?;
        if header.len() > 4096 || claims.len() > 8192 || decode_segment(parts[2])?.len() > 1024 {
            return Err(auth_error());
        }
        let signed = raw.rsplit_once('.').ok_or_else(auth_error)?.0;
        Ok(Self {
            signed,
            signature: parts[2],
            header,
            claims,
        })
    }
    fn header<T: DeserializeOwned>(&self) -> Result<T, DomainError> {
        strict_json_from_slice(&self.header, 4096).map_err(|_| auth_error())
    }
    fn claims<T: DeserializeOwned>(&self) -> Result<T, DomainError> {
        strict_json_from_slice(&self.claims, 8192).map_err(|_| auth_error())
    }
}

/// Apply URI syntax normalization without allowing a parser to hide ambiguous routing.
pub fn canonical_dpop_htu(raw: &str) -> Result<String, DomainError> {
    if !bounded_ascii(raw, 1, 4096) || raw.contains(['?', '#', '\\']) {
        return Err(auth_error());
    }
    let (_, rest) = raw.split_once("://").ok_or_else(auth_error)?;
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    if authority.is_empty() || authority.contains('@') {
        return Err(auth_error());
    }
    let normalized_path = normalize_path(path)?;
    if normalized_path
        .split('/')
        .any(|part| matches!(part, "." | ".."))
    {
        return Err(auth_error());
    }
    let parsed = Url::parse(raw).map_err(|_| auth_error())?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
        return Err(auth_error());
    }
    let origin = parsed.origin().ascii_serialization();
    Ok(format!("{origin}/{normalized_path}"))
}

fn normalize_path(raw: &str) -> Result<String, DomainError> {
    let mut normalized = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            if !bytes[index].is_ascii_alphanumeric()
                && !b"-._~!$&'()*+,;=:@/".contains(&bytes[index])
            {
                return Err(auth_error());
            }
            normalized.push(bytes[index] as char);
            index += 1;
            continue;
        }
        let encoded = raw.get(index + 1..index + 3).ok_or_else(auth_error)?;
        let byte = u8::from_str_radix(encoded, 16).map_err(|_| auth_error())?;
        if byte < 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\') {
            return Err(auth_error());
        }
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            normalized.push(byte as char);
        } else {
            normalized.push_str(&format!("%{byte:02X}"));
        }
        index += 3;
    }
    Ok(normalized)
}

fn validate_rsa_key(key: &RsaPublicKey) -> Result<(), DomainError> {
    if !(2048..=4096).contains(&key.n().bits()) || key.e() != &rsa::BigUint::from(65537u32) {
        return Err(configuration_error());
    }
    Ok(())
}
fn decode_segment(raw: &str) -> Result<Vec<u8>, DomainError> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(auth_error());
    }
    let decoded = URL_SAFE_NO_PAD.decode(raw).map_err(|_| auth_error())?;
    if URL_SAFE_NO_PAD.encode(&decoded) != raw {
        return Err(auth_error());
    }
    Ok(decoded)
}
fn valid_digest(raw: &str) -> bool {
    raw.len() == 43 && decode_segment(raw).is_ok_and(|bytes| bytes.len() == 32)
}
fn valid_kid(raw: &str) -> bool {
    bounded_ascii(raw, 1, 128)
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn bounded_ascii(raw: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_graphic())
}
fn bounded_text(raw: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&raw.len()) && !raw.chars().any(char::is_control)
}
fn valid_method(raw: &str) -> bool {
    (1..=32).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b"!#$%&'*+-.^_`|~0123456789".contains(&b))
}
fn constant_equal(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}
fn configuration_error() -> DomainError {
    DomainError::validation("invalid Agent signing configuration")
}
fn auth_error() -> DomainError {
    DomainError::auth_required("invalid Agent token or DPoP proof")
}
