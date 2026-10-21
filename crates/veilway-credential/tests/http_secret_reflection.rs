#![cfg(feature = "http")]

use std::collections::BTreeMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veilway_credential::{
    CredentialProvider, CredentialRef, OutboundRequest, VaultCredentialProvider,
};

const SECRET: &str = "fixturecredential934sample";

async fn request(
    body: String,
    content_type: String,
) -> Result<veilway_credential::OutboundResponse, veilway_domain::DomainError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let fixture = tokio::spawn(async move {
        let lookup = serde_json::json!({"data":{"data":{"value":SECRET}}}).to_string();
        for (index, (response, mime)) in [
            (lookup, "application/json".to_owned()),
            (body, content_type),
        ]
        .into_iter()
        .enumerate()
        {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            while !bytes.windows(4).any(|part| part == b"\r\n\r\n") {
                let mut chunk = [0; 1024];
                let count = stream.read(&mut chunk).await.unwrap();
                assert!(count > 0 && bytes.len() < 8192);
                bytes.extend_from_slice(&chunk[..count]);
            }
            let headers = String::from_utf8(bytes).unwrap();
            if index == 1 {
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains(&format!("authorization: bearer {SECRET}\r\n"))
                );
            }
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).as_bytes()).await.unwrap();
        }
    });
    let provider = VaultCredentialProvider::new_with_options(
        &endpoint,
        "fixture-token",
        "secret",
        "veilway",
        true,
    )
    .unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        provider.execute_with_credential(
            &CredentialRef::new("upstream"),
            OutboundRequest {
                workspace_id: None,
                operation: "http".into(),
                target: format!("{endpoint}/upstream"),
                params: BTreeMap::new(),
            },
        ),
    )
    .await
    .unwrap();
    fixture.await.unwrap();
    response
}

#[tokio::test]
async fn reflected_credential_is_rejected_before_the_response_is_base64_encoded() {
    let error = request(format!("upstream echoed {SECRET}"), "text/plain".into())
        .await
        .unwrap_err();
    assert!(!error.to_string().contains(SECRET));
}

#[tokio::test]
async fn json_escaped_credential_is_rejected() {
    let escaped = SECRET
        .chars()
        .map(|character| format!("\\u{:04x}", character as u32))
        .collect::<String>();
    let body = format!(r#"{{"message":"{escaped}"}}"#);
    let error = request(body, "application/json".into()).await.unwrap_err();
    assert!(!error.to_string().contains(SECRET));
}

#[tokio::test]
async fn duplicate_json_keys_cannot_hide_an_earlier_escaped_credential() {
    let escaped = SECRET
        .chars()
        .map(|character| format!("\\u{:04x}", character as u32))
        .collect::<String>();
    let body = format!(r#"{{"message":"{escaped}","message":"safe"}}"#);
    let error = request(body, "application/json".into()).await.unwrap_err();
    assert!(!error.to_string().contains(SECRET));
}

#[tokio::test]
async fn reflected_credential_in_forwarded_content_type_is_rejected() {
    let error = request("safe".into(), format!("text/{SECRET}"))
        .await
        .unwrap_err();
    assert!(!error.to_string().contains(SECRET));
}

#[tokio::test]
async fn ordinary_upstream_response_remains_readable() {
    let response = request("safe".into(), "text/plain".into()).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body["body_b64"], "c2FmZQ==");
    assert_eq!(response.body["content_type"], "text/plain");
}
