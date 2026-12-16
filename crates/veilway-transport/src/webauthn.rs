//! Minimal WebAuthn (passkey) verification for local accounts.
//!
//! Only ES256 (P-256 / SHA-256) credentials are accepted. The gateway behaves
//! as a WebAuthn relying party and verifies the browser ceremony itself:
//! origin, RP ID hash, user-presence and user-verification flags, challenge,
//! credential id, and the assertion signature over
//! `authenticatorData || SHA-256(clientDataJSON)`.
//!
//! Attestation statements are deliberately not trusted or persisted. The
//! registration ceremony records the credential's public key after the browser
//! has proved possession of the corresponding private key; that is sufficient
//! for a first-party passkey and avoids both a large dependency tree and a
//! false claim of hardware provenance.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use veilway_domain::DomainError;

const RP_NAME: &str = "Veilway";
const CHALLENGE_BYTES: usize = 32;
const CREDENTIAL_ID_MAX: usize = 1024;
const CLIENT_DATA_MAX: usize = 8192;
const ATTESTATION_MAX: usize = 65536;
const AUTH_DATA_MAX: usize = 8192;
const SIGNATURE_MAX: usize = 1024;
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// The relying party derived from the console's configured public origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    pub rp_id: String,
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRegistration {
    pub credential_id: String,
    pub public_key: String,
    pub sign_count: u32,
    pub transports: String,
    pub backed_up: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAssertion {
    pub credential_id: String,
    pub sign_count: u32,
    pub backed_up: bool,
}

impl RelyingParty {
    /// Derive the RP from the already validated public origin. IP-address
    /// origins cannot be used as a WebAuthn RP ID, and plain HTTP is only
    /// acceptable for `localhost` in a secure-context browser.
    pub fn from_origin(origin: &str) -> Result<Self, DomainError> {
        let url = url::Url::parse(origin)
            .map_err(|_| unsupported("Passkeys require a valid console origin"))?;
        if url.origin().ascii_serialization() != origin
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(unsupported("Passkeys require a valid console origin"));
        }
        let scheme = url.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(unsupported("Passkeys require HTTPS"));
        }
        let host = url
            .host_str()
            .ok_or_else(|| unsupported("Passkeys require a valid console origin"))?
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Err(unsupported(
                "Passkeys require a domain name; IP-address origins are not supported",
            ));
        }
        if !valid_domain(&host) {
            return Err(unsupported("Passkeys require a valid console origin"));
        }
        if scheme == "http" && host != "localhost" {
            return Err(unsupported("Passkeys require HTTPS"));
        }
        Ok(Self {
            rp_id: host,
            origin: origin.into(),
        })
    }
}

fn unsupported(message: &'static str) -> DomainError {
    DomainError::validation(message)
}

fn valid_domain(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn challenge_encode(challenge: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(challenge)
}

pub fn new_challenge() -> Vec<u8> {
    let mut challenge = [0u8; CHALLENGE_BYTES];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut challenge);
    challenge.to_vec()
}

/// Stable hex digest persisted with a ceremony. The challenge itself is never
/// stored, so a database read cannot be replayed as a fresh ceremony.
pub fn challenge_hash(challenge: &[u8]) -> String {
    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(challenge) {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// `navigator.credentials.create({ publicKey })` options. `exclude_ids` are
/// base64url credential ids already registered to this user.
pub fn registration_options(
    rp: &RelyingParty,
    user_id: uuid::Uuid,
    username: &str,
    display_name: &str,
    exclude_ids: &[String],
    challenge: &[u8],
    ceremony_id: &str,
) -> Value {
    let user_id = URL_SAFE_NO_PAD.encode(user_id.as_bytes());
    json!({
        "ceremony_id": ceremony_id,
        "publicKey": {
            "rp": { "id": rp.rp_id, "name": RP_NAME },
            "user": {
                "id": user_id,
                "name": username,
                "displayName": display_name,
            },
            "challenge": challenge_encode(challenge),
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 }
            ],
            "timeout": 60000,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required"
            },
            "excludeCredentials": exclude_ids.iter().map(|id| json!({
                "type": "public-key",
                "id": id
            })).collect::<Vec<_>>(),
        }
    })
}

/// `navigator.credentials.get({ publicKey })` options. An empty allow-list
/// asks the authenticator for any discoverable passkey; the credential id in
/// the signed response then selects the account, which avoids username
/// enumeration on the sign-in page.
pub fn authentication_options(rp: &RelyingParty, challenge: &[u8], ceremony_id: &str) -> Value {
    json!({
        "ceremony_id": ceremony_id,
        "publicKey": {
            "challenge": challenge_encode(challenge),
            "rpId": rp.rp_id,
            "allowCredentials": [],
            "userVerification": "required",
            "timeout": 60000,
        }
    })
}

/// Verify a registration response and extract only public credential data.
pub fn verify_registration(
    rp: &RelyingParty,
    challenge_hash: &str,
    response: &Value,
) -> Result<ParsedRegistration, DomainError> {
    let response = response.as_object().ok_or_else(verification_failed)?;
    if string(response, "type")? != "public-key" {
        return Err(verification_failed());
    }
    let credential_id_bytes = credential_id_bytes(response)?;
    if credential_id_bytes.len() < 16 || credential_id_bytes.len() > CREDENTIAL_ID_MAX {
        return Err(verification_failed());
    }
    let credential_id = URL_SAFE_NO_PAD.encode(&credential_id_bytes);
    let _client_data = verify_client_data(response, "webauthn.create", challenge_hash, rp)?;
    let attestation = bytes(response, "attestationObject", ATTESTATION_MAX)?;
    let (attestation, _) = cbor::decode(&attestation).map_err(|_| verification_failed())?;
    let auth_data = cbor::map_bytes(&attestation, "authData").ok_or_else(verification_failed)?;
    if auth_data.len() > AUTH_DATA_MAX {
        return Err(verification_failed());
    }
    let parsed = parse_attested_credential_data(auth_data, rp)?;
    if parsed.credential_id != credential_id_bytes {
        return Err(verification_failed());
    }
    let transports = field(response, "transports")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .filter(|value| {
                    matches!(
                        *value,
                        "usb" | "nfc" | "ble" | "internal" | "hybrid" | "smart-card"
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    Ok(ParsedRegistration {
        credential_id,
        public_key: URL_SAFE_NO_PAD.encode(&parsed.public_key),
        sign_count: parsed.sign_count,
        transports,
        backed_up: parsed.backed_up,
    })
}

/// Credential id (base64url) presented by a WebAuthn response. Used to look
/// up the stored public key before the full assertion is verified.
pub fn credential_id(response: &Value) -> Result<String, DomainError> {
    let response = response.as_object().ok_or_else(verification_failed)?;
    Ok(URL_SAFE_NO_PAD.encode(credential_id_bytes(response)?))
}

/// Verify an assertion against the stored public key and counter.
pub fn verify_assertion(
    rp: &RelyingParty,
    challenge_hash: &str,
    response: &Value,
    stored: &StoredCredential,
) -> Result<ParsedAssertion, DomainError> {
    let response = response.as_object().ok_or_else(verification_failed)?;
    if string(response, "type")? != "public-key" {
        return Err(verification_failed());
    }
    let credential_id = URL_SAFE_NO_PAD.encode(&credential_id_bytes(response)?);
    if !constant_time_eq(credential_id.as_bytes(), stored.credential_id.as_bytes()) {
        return Err(verification_failed());
    }
    let client_data = verify_client_data(response, "webauthn.get", challenge_hash, rp)?;
    let auth_data = bytes(response, "authenticatorData", AUTH_DATA_MAX)?;
    if auth_data.len() < 37 {
        return Err(verification_failed());
    }
    if !constant_time_eq(
        &auth_data[..32],
        Sha256::digest(rp.rp_id.as_bytes()).as_slice(),
    ) {
        return Err(verification_failed());
    }
    let flags = auth_data[32];
    if flags & FLAG_UP == 0 || flags & FLAG_UV == 0 {
        return Err(verification_failed());
    }
    let sign_count = u32::from_be_bytes(
        auth_data[33..37]
            .try_into()
            .map_err(|_| verification_failed())?,
    );
    if (stored.sign_count > 0 || sign_count > 0) && sign_count <= stored.sign_count {
        return Err(verification_failed());
    }
    let signature = bytes(response, "signature", SIGNATURE_MAX)?;
    let public_key = URL_SAFE_NO_PAD
        .decode(&stored.public_key)
        .map_err(|_| verification_failed())?;
    let verifying_key =
        VerifyingKey::from_sec1_bytes(&public_key).map_err(|_| verification_failed())?;
    let signature = Signature::from_der(&signature).map_err(|_| verification_failed())?;
    let mut signed = auth_data;
    signed.extend_from_slice(Sha256::digest(&client_data).as_slice());
    verifying_key
        .verify(&signed, &signature)
        .map_err(|_| verification_failed())?;
    Ok(ParsedAssertion {
        credential_id,
        sign_count,
        backed_up: flags & FLAG_BS != 0,
    })
}

/// Public credential material used for one assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCredential {
    pub credential_id: String,
    pub public_key: String,
    pub sign_count: u32,
}

struct AttestedCredential {
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
    sign_count: u32,
    backed_up: bool,
}

fn parse_attested_credential_data(
    auth_data: &[u8],
    rp: &RelyingParty,
) -> Result<AttestedCredential, DomainError> {
    if auth_data.len() < 55 {
        return Err(verification_failed());
    }
    if !constant_time_eq(
        &auth_data[..32],
        Sha256::digest(rp.rp_id.as_bytes()).as_slice(),
    ) {
        return Err(verification_failed());
    }
    let flags = auth_data[32];
    if flags & FLAG_UP == 0 || flags & FLAG_UV == 0 || flags & FLAG_AT == 0 {
        return Err(verification_failed());
    }
    let sign_count = u32::from_be_bytes(
        auth_data[33..37]
            .try_into()
            .map_err(|_| verification_failed())?,
    );
    let credential_length = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if !(16..=CREDENTIAL_ID_MAX).contains(&credential_length)
        || auth_data.len() < 55 + credential_length + 1
    {
        return Err(verification_failed());
    }
    let credential_id = auth_data[55..55 + credential_length].to_vec();
    let (cose, _) =
        cbor::decode(&auth_data[55 + credential_length..]).map_err(|_| verification_failed())?;
    let public_key = cose_public_key(&cose)?;
    Ok(AttestedCredential {
        credential_id,
        public_key,
        sign_count,
        backed_up: flags & FLAG_BS != 0,
    })
}

/// COSE_Key for ES256: kty=2 (EC2), alg=-7 (ES256), crv=1 (P-256), x/y 32 bytes.
fn cose_public_key(cose: &cbor::Cbor) -> Result<Vec<u8>, DomainError> {
    let cbor::Cbor::Map(entries) = cose else {
        return Err(verification_failed());
    };
    let mut key_type = None;
    let mut algorithm = None;
    let mut curve = None;
    let mut x = None;
    let mut y = None;
    for (key, value) in entries {
        let cbor::Cbor::Int(key) = key else {
            return Err(verification_failed());
        };
        match key {
            1 => key_type = value.as_int(),
            3 => algorithm = value.as_int(),
            -1 => curve = value.as_int(),
            -2 => x = value.as_bytes(),
            -3 => y = value.as_bytes(),
            _ => {}
        }
    }
    if key_type != Some(2)
        || algorithm != Some(-7)
        || curve != Some(1)
        || x.is_none_or(|value| value.len() != 32)
        || y.is_none_or(|value| value.len() != 32)
    {
        return Err(verification_failed());
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(4);
    sec1.extend_from_slice(x.unwrap_or_default());
    sec1.extend_from_slice(y.unwrap_or_default());
    p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| verification_failed())?;
    Ok(sec1)
}

fn verify_client_data(
    response: &Map<String, Value>,
    expected_type: &str,
    challenge_hash: &str,
    rp: &RelyingParty,
) -> Result<Vec<u8>, DomainError> {
    let client_data = bytes(response, "clientDataJSON", CLIENT_DATA_MAX)?;
    let parsed: Value = serde_json::from_slice(&client_data).map_err(|_| verification_failed())?;
    let object = parsed.as_object().ok_or_else(verification_failed)?;
    if object.get("type").and_then(Value::as_str) != Some(expected_type) {
        return Err(verification_failed());
    }
    if object.get("origin").and_then(Value::as_str) != Some(rp.origin.as_str()) {
        return Err(verification_failed());
    }
    if object
        .get("crossOrigin")
        .is_some_and(|value| value.as_bool() != Some(false))
    {
        return Err(verification_failed());
    }
    let presented = object
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(decoded)
        .ok_or_else(verification_failed)?;
    if !constant_time_eq(
        challenge_hash.as_bytes(),
        challenge_hash_of(&presented).as_bytes(),
    ) {
        return Err(verification_failed());
    }
    Ok(client_data)
}

fn credential_id_bytes(response: &Map<String, Value>) -> Result<Vec<u8>, DomainError> {
    let raw = bytes(response, "rawId", CREDENTIAL_ID_MAX)?;
    if let Some(id) = response.get("id").and_then(Value::as_str) {
        let decoded = decoded(id).ok_or_else(verification_failed)?;
        if !constant_time_eq(&decoded, &raw) {
            return Err(verification_failed());
        }
    }
    Ok(raw)
}

fn field<'a>(response: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    response.get(key).or_else(|| {
        response
            .get("response")
            .and_then(Value::as_object)
            .and_then(|nested| nested.get(key))
    })
}

fn bytes(response: &Map<String, Value>, key: &str, max: usize) -> Result<Vec<u8>, DomainError> {
    let value = field(response, key)
        .and_then(Value::as_str)
        .ok_or_else(verification_failed)?;
    if value.len() > max * 2 {
        return Err(verification_failed());
    }
    let decoded = decoded(value).ok_or_else(verification_failed)?;
    if decoded.len() > max {
        return Err(verification_failed());
    }
    Ok(decoded)
}

fn decoded(value: &str) -> Option<Vec<u8>> {
    if value.is_empty()
        || value.len() > 131_072
        || value.bytes().any(|byte| {
            !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_' && byte != b'='
        })
    {
        return None;
    }
    URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')).ok()
}

fn string<'a>(response: &'a Map<String, Value>, key: &str) -> Result<&'a str, DomainError> {
    response
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(verification_failed)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.ct_eq(right).into()
}

fn challenge_hash_of(challenge: &[u8]) -> String {
    challenge_hash(challenge)
}

fn verification_failed() -> DomainError {
    // One message for every failure: no credential, challenge, origin or
    // signature oracle is exposed to an unauthenticated caller.
    DomainError::auth_required("Passkey verification failed")
}

mod cbor {
    //! Bounded definite-length CBOR decoding for WebAuthn structures.

    #[derive(Clone, Debug, PartialEq)]
    pub enum Cbor {
        Int(i64),
        Bytes(Vec<u8>),
        Text(String),
        Array(Vec<Cbor>),
        Map(Vec<(Cbor, Cbor)>),
        Bool(bool),
        Null,
        Tag(Box<Cbor>),
    }

    impl Cbor {
        pub fn as_int(&self) -> Option<i64> {
            match self {
                Self::Int(value) => Some(*value),
                _ => None,
            }
        }
        pub fn as_bytes(&self) -> Option<&[u8]> {
            match self {
                Self::Bytes(value) => Some(value),
                _ => None,
            }
        }
        pub fn as_text(&self) -> Option<&str> {
            match self {
                Self::Text(value) => Some(value),
                _ => None,
            }
        }
    }

    pub fn map_bytes<'a>(value: &'a Cbor, key: &str) -> Option<&'a [u8]> {
        let Cbor::Map(entries) = value else {
            return None;
        };
        entries.iter().find_map(|(entry_key, entry_value)| {
            (entry_key.as_text() == Some(key))
                .then(|| entry_value.as_bytes())
                .flatten()
        })
    }

    pub fn decode(input: &[u8]) -> Result<(Cbor, usize), ()> {
        let mut cursor = Cursor { input, position: 0 };
        let value = cursor.value(0)?;
        Ok((value, cursor.position))
    }

    struct Cursor<'a> {
        input: &'a [u8],
        position: usize,
    }

    impl Cursor<'_> {
        fn take(&mut self, count: usize) -> Result<&[u8], ()> {
            if count > self.input.len().saturating_sub(self.position) {
                return Err(());
            }
            let start = self.position;
            self.position += count;
            Ok(&self.input[start..self.position])
        }

        fn byte(&mut self) -> Result<u8, ()> {
            Ok(self.take(1)?[0])
        }

        fn argument(&mut self, additional: u8) -> Result<u64, ()> {
            Ok(match additional {
                0..=23 => u64::from(additional),
                24 => u64::from(self.byte()?),
                25 => u64::from(u16::from_be_bytes(
                    self.take(2)?.try_into().map_err(|_| ())?,
                )),
                26 => u64::from(u32::from_be_bytes(
                    self.take(4)?.try_into().map_err(|_| ())?,
                )),
                27 => u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| ())?),
                _ => return Err(()),
            })
        }

        fn value(&mut self, depth: usize) -> Result<Cbor, ()> {
            if depth > 8 {
                return Err(());
            }
            let initial = self.byte()?;
            let major = initial >> 5;
            let additional = initial & 0x1f;
            match major {
                0 => {
                    let value = self.argument(additional)?;
                    i64::try_from(value).map(Cbor::Int).map_err(|_| ())
                }
                1 => {
                    let value = self.argument(additional)?;
                    let value = i64::try_from(value).map_err(|_| ())?;
                    Ok(Cbor::Int(-1 - value))
                }
                2 => {
                    let length = usize::try_from(self.argument(additional)?).map_err(|_| ())?;
                    if length > 65_536 {
                        return Err(());
                    }
                    Ok(Cbor::Bytes(self.take(length)?.to_vec()))
                }
                3 => {
                    let length = usize::try_from(self.argument(additional)?).map_err(|_| ())?;
                    if length > 65_536 {
                        return Err(());
                    }
                    let text = std::str::from_utf8(self.take(length)?).map_err(|_| ())?;
                    Ok(Cbor::Text(text.into()))
                }
                4 => {
                    let length = usize::try_from(self.argument(additional)?).map_err(|_| ())?;
                    if length > 64 {
                        return Err(());
                    }
                    let mut values = Vec::with_capacity(length);
                    for _ in 0..length {
                        values.push(self.value(depth + 1)?);
                    }
                    Ok(Cbor::Array(values))
                }
                5 => {
                    let length = usize::try_from(self.argument(additional)?).map_err(|_| ())?;
                    if length > 64 {
                        return Err(());
                    }
                    let mut entries = Vec::with_capacity(length);
                    for _ in 0..length {
                        entries.push((self.value(depth + 1)?, self.value(depth + 1)?));
                    }
                    Ok(Cbor::Map(entries))
                }
                6 => {
                    let _tag = self.argument(additional)?;
                    Ok(Cbor::Tag(Box::new(self.value(depth + 1)?)))
                }
                7 => match additional {
                    20 => Ok(Cbor::Bool(false)),
                    21 => Ok(Cbor::Bool(true)),
                    22 => Ok(Cbor::Null),
                    _ => Err(()),
                },
                _ => Err(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> RelyingParty {
        RelyingParty::from_origin("https://console.example.com").unwrap()
    }

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn relying_party_rejects_ip_and_plain_http() {
        assert!(RelyingParty::from_origin("https://127.0.0.1:8443").is_err());
        assert!(RelyingParty::from_origin("http://console.example.com").is_err());
        let rp = RelyingParty::from_origin("http://localhost:8088").unwrap();
        assert_eq!(rp.rp_id, "localhost");
    }

    fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if bytes.len() < 24 {
            out.push(0x40 | bytes.len() as u8);
        } else {
            out.push(0x58);
            out.push(bytes.len() as u8);
        }
        out.extend_from_slice(bytes);
        out
    }

    fn cbor_text(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        assert!(value.len() < 24);
        out.push(0x60 | value.len() as u8);
        out.extend_from_slice(value.as_bytes());
        out
    }

    fn cose_key(public_key: &p256::PublicKey) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let point = public_key.to_encoded_point(false);
        let x = point.x().unwrap().to_vec();
        let y = point.y().unwrap().to_vec();
        let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        out.extend(cbor_bytes(&x));
        out.push(0x22);
        out.extend(cbor_bytes(&y));
        out
    }

    fn client_data(kind: &str, origin: &str, challenge: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": b64(challenge),
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    fn attestation_object(rp: &RelyingParty, credential_id: &[u8], cose: &[u8]) -> Vec<u8> {
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(Sha256::digest(rp.rp_id.as_bytes()).as_slice());
        auth_data.push(FLAG_UP | FLAG_UV | FLAG_AT);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(credential_id);
        auth_data.extend_from_slice(cose);
        let mut object = vec![0xa3];
        object.extend(cbor_text("fmt"));
        object.extend(cbor_text("none"));
        object.extend(cbor_text("authData"));
        object.extend(cbor_bytes(&auth_data));
        object.extend(cbor_text("attStmt"));
        object.push(0xa0);
        object
    }

    #[test]
    fn a_synthetic_authenticator_can_register_then_assert() {
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};
        let rp = origin();
        let signing_key = SigningKey::random(&mut rand::thread_rng());
        let public_key = signing_key.verifying_key().into();
        let credential_id = vec![9u8; 32];

        let registration_challenge = new_challenge();
        let registration_client =
            client_data("webauthn.create", &rp.origin, &registration_challenge);
        let attestation = attestation_object(&rp, &credential_id, &cose_key(&public_key));
        let response = json!({
            "type": "public-key",
            "id": b64(&credential_id),
            "rawId": b64(&credential_id),
            "transports": ["internal", "bogus"],
            "clientDataJSON": b64(&registration_client),
            "attestationObject": b64(&attestation),
            "response": {},
        });
        let registered =
            verify_registration(&rp, &challenge_hash(&registration_challenge), &response)
                .expect("registration verifies");
        assert_eq!(registered.credential_id, b64(&credential_id));
        assert_eq!(registered.transports, "internal");
        assert_eq!(registered.sign_count, 0);

        let assertion_challenge = new_challenge();
        let assertion_client = client_data("webauthn.get", &rp.origin, &assertion_challenge);
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(Sha256::digest(rp.rp_id.as_bytes()).as_slice());
        auth_data.push(FLAG_UP | FLAG_UV);
        auth_data.extend_from_slice(&1u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(Sha256::digest(&assertion_client).as_slice());
        let signature: Signature = signing_key.sign(&signed);
        let assertion = json!({
            "type": "public-key",
            "id": b64(&credential_id),
            "rawId": b64(&credential_id),
            "response": {
                "clientDataJSON": b64(&assertion_client),
                "authenticatorData": b64(&auth_data),
                "signature": b64(signature.to_der().as_bytes()),
            },
        });
        let stored = StoredCredential {
            credential_id: registered.credential_id.clone(),
            public_key: registered.public_key.clone(),
            sign_count: registered.sign_count,
        };
        let verified = verify_assertion(
            &rp,
            &challenge_hash(&assertion_challenge),
            &assertion,
            &stored,
        )
        .expect("assertion verifies");
        assert_eq!(verified.sign_count, 1);

        // A different challenge cannot be satisfied by this response.
        assert!(
            verify_assertion(&rp, &challenge_hash(&new_challenge()), &assertion, &stored).is_err()
        );
        // A non-advancing signature counter is treated as a cloned credential.
        assert!(
            verify_assertion(
                &rp,
                &challenge_hash(&assertion_challenge),
                &assertion,
                &StoredCredential {
                    sign_count: 1,
                    ..stored
                }
            )
            .is_err()
        );
        // A tampered signature fails closed.
        let mut tampered = assertion.clone();
        tampered["signature"] = json!(b64(&[0u8; 64]));
        assert!(
            verify_assertion(
                &rp,
                &challenge_hash(&assertion_challenge),
                &tampered,
                &StoredCredential {
                    credential_id: registered.credential_id,
                    public_key: registered.public_key,
                    sign_count: registered.sign_count,
                }
            )
            .is_err()
        );
    }

    #[test]
    fn wrong_type_origin_and_challenge_are_rejected() {
        let rp = origin();
        let challenge = new_challenge();
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": b64(&challenge),
            "origin": "https://evil.example",
        });
        let response = json!({
            "type": "public-key",
            "rawId": b64(&[7u8; 32]),
            "clientDataJSON": b64(serde_json::to_string(&client_data).unwrap().as_bytes()),
            "attestationObject": b64(&[0xa0]),
        });
        assert!(verify_registration(&rp, &challenge_hash(&challenge), &response).is_err());
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": b64(&new_challenge()),
            "origin": rp.origin,
        });
        let response = json!({
            "type": "public-key",
            "rawId": b64(&[7u8; 32]),
            "clientDataJSON": b64(serde_json::to_string(&client_data).unwrap().as_bytes()),
            "attestationObject": b64(&[0xa0]),
        });
        assert!(verify_registration(&rp, &challenge_hash(&challenge), &response).is_err());
    }
}
