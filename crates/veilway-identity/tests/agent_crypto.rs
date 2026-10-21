//! Public API conformance against independently signed Node/OpenSSL vectors.
//! Repository tests separately own current time, nonce, replay and revocation.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey, signature::Verifier};
use serde_json::Value;
use sha2::Sha256;
use veilway_domain::AgentJwtClaims;
use veilway_identity::agent::{
    AgentTokenService, DpopRequestTarget, DpopVerifier, TrustedRsaPublicKey, canonical_dpop_htu,
    parse_agent_public_jwk, strict_json_from_slice,
};

const PRIVATE: &[u8] = include_bytes!("../../../fixtures/agent-identity/rsa-private.pem");
const PUBLIC: &[u8] = include_bytes!("../../../fixtures/agent-identity/rsa-public.pem");
const NEXT_PUBLIC: &[u8] = include_bytes!("../../../fixtures/agent-identity/rsa-next-public.pem");

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/agent-vectors.json")).unwrap()
}
fn service(with_next: bool) -> AgentTokenService {
    let mut keys = vec![TrustedRsaPublicKey {
        kid: "current".into(),
        pem: PUBLIC.to_vec(),
    }];
    if with_next {
        keys.push(TrustedRsaPublicKey {
            kid: "next".into(),
            pem: NEXT_PUBLIC.to_vec(),
        });
    }
    AgentTokenService::from_pem(
        "https://issuer.example/agent".into(),
        "https://gateway.example/agent".into(),
        "current".into(),
        PRIVATE,
        keys,
    )
    .unwrap()
}
fn target() -> DpopRequestTarget<'static> {
    DpopRequestTarget {
        method: "POST",
        htu: "https://gateway.example/mcp",
    }
}

#[test]
fn independent_tokens_and_proofs_bind_the_same_access_token_and_public_key() {
    let data = vectors();
    let issuer = service(true);
    let claims: AgentJwtClaims = serde_json::from_value(data["claims"].clone()).unwrap();
    assert_eq!(
        issuer
            .verify(data["jwt"].as_str().unwrap())
            .unwrap()
            .claims(),
        &claims
    );
    assert_eq!(
        issuer
            .verify(data["applicationTypJwt"].as_str().unwrap())
            .unwrap()
            .claims(),
        &claims
    );
    let paired = issuer
        .verify_resource(
            data["jwt"].as_str().unwrap(),
            data["proof"].as_str().unwrap(),
            &target(),
        )
        .unwrap();
    assert_eq!(paired.claims(), &claims);
    assert_eq!(paired.proof().jkt, data["jkt"].as_str().unwrap());
    assert_eq!(paired.proof().issued_at, claims.iat);
    assert_eq!(paired.proof().jti_hash.len(), 64);
    assert!(
        issuer
            .verify_resource(
                data["nextJwt"].as_str().unwrap(),
                data["proof"].as_str().unwrap(),
                &target()
            )
            .is_err(),
        "proof ath belongs to a different token"
    );
    let bootstrap_target = DpopRequestTarget {
        method: "POST",
        htu: "https://gateway.example/api/v1/sessions",
    };
    assert!(
        DpopVerifier::verify_bootstrap(data["bootstrapProof"].as_str().unwrap(), &bootstrap_target)
            .unwrap()
            .nonce
            .is_some()
    );
    assert!(
        DpopVerifier::verify_bootstrap(
            data["bootstrapNoNonce"].as_str().unwrap(),
            &bootstrap_target
        )
        .unwrap()
        .nonce
        .is_none(),
        "database challenge is still required"
    );
    assert!(
        DpopVerifier::verify_bootstrap(data["proof"].as_str().unwrap(), &target()).is_err(),
        "resource ath is not valid bootstrap material"
    );
}

#[test]
fn independent_adversarial_jose_claims_and_proof_vectors_are_rejected() {
    let data = vectors();
    let issuer = service(true);
    for (name, value) in data["invalidJwt"].as_object().unwrap() {
        assert!(
            issuer.verify(value.as_str().unwrap()).is_err(),
            "accepted JWT vector {name}"
        );
    }
    for (name, value) in data["invalidProof"].as_object().unwrap() {
        assert!(
            issuer
                .verify_resource(
                    data["jwt"].as_str().unwrap(),
                    value.as_str().unwrap(),
                    &target()
                )
                .is_err(),
            "accepted proof vector {name}"
        );
    }
}

#[test]
fn signer_interoperates_with_independent_rsa_and_rotation_is_explicit() {
    let data = vectors();
    let claims: AgentJwtClaims = serde_json::from_value(data["claims"].clone()).unwrap();
    let token = service(true).sign(&claims).unwrap();
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let public = RsaPublicKey::from_public_key_pem(std::str::from_utf8(PUBLIC).unwrap()).unwrap();
    let verifier = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(public);
    let bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
    verifier
        .verify(
            signed.as_bytes(),
            &rsa::pkcs1v15::Signature::try_from(bytes.as_slice()).unwrap(),
        )
        .unwrap();
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        header,
        serde_json::json!({"typ":"at+jwt","alg":"RS256","kid":"current"})
    );
    assert!(
        service(true)
            .verify(data["nextJwt"].as_str().unwrap())
            .is_ok()
    );
    assert!(
        service(false)
            .verify(data["nextJwt"].as_str().unwrap())
            .is_err()
    );
    assert!(
        AgentTokenService::from_pem(
            "issuer".into(),
            "audience".into(),
            "current".into(),
            PRIVATE,
            vec![TrustedRsaPublicKey {
                kid: "current".into(),
                pem: NEXT_PUBLIC.to_vec()
            }]
        )
        .is_err()
    );
}

#[test]
fn public_jwk_thumbprint_ignores_metadata_but_rejects_private_and_duplicate_members() {
    let data = vectors();
    let public = parse_agent_public_jwk(&data["optionalJwkMetadata"].to_string()).unwrap();
    assert_eq!(public.jkt(), data["jkt"].as_str().unwrap());
    assert_eq!(public.public_jwk().as_object().unwrap().len(), 4);
    let mut private = data["optionalJwkMetadata"].clone();
    private["d"] = "not-public".into();
    assert!(parse_agent_public_jwk(&private.to_string()).is_err());
    let duplicated =
        data["optionalJwkMetadata"]
            .to_string()
            .replacen("\"kty\":", "\"kty\":\"EC\",\"kty\":", 1);
    assert!(parse_agent_public_jwk(&duplicated).is_err());
    assert!(
        strict_json_from_slice::<Value>(br#"{"dpop_public_jwk":{"x":"one","\u0078":"two"}}"#, 1024)
            .is_err()
    );
    assert!(strict_json_from_slice::<Value>(br#"{"ok":true} trailing"#, 1024).is_err());
    assert!(strict_json_from_slice::<Value>(br#"{"ok":true}"#, 2).is_err());
}

#[test]
fn public_uri_normalization_never_hides_ambiguous_paths_or_query() {
    assert_eq!(
        canonical_dpop_htu("HTTPS://EXAMPLE.test:443/mcp/%7eagent").unwrap(),
        "https://example.test/mcp/~agent"
    );
    for url in [
        "https://example.test/a/../mcp",
        "https://example.test/a/%2e%2e/mcp",
        "https://example.test/a%2fb",
        "https://example.test/a%5Cb",
        "https://example.test/mcp?x=1",
        "https://example.test/mcp#x",
        "https://@example.test/mcp",
        "https://example.test/a\\b",
        "https://example.test/[invalid]",
        "https://example.test/%00",
        "https://example.test/%QQ",
    ] {
        assert!(
            canonical_dpop_htu(url).is_err(),
            "accepted ambiguous URI: {url}"
        );
    }
}
