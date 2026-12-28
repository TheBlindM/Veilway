//! JumpServer v4.10.16 apps/common/auth/signature.py verifies the lower-case
//! method and Django's get_full_path(), including the original query string.
use super::{Auth, invalid_request};
use axum::http::{HeaderValue, Method, Request, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use time::{OffsetDateTime, UtcOffset, macros::format_description};
use veilway_domain::{DomainError, validate_access_key};
use zeroize::Zeroizing;

impl Auth<'_> {
    /// Called just before sending each GET, including subsequent pages and
    /// requests on reused connections. The key secret stays local to HMAC.
    pub(super) fn apply<B>(
        self,
        request: &mut Request<B>,
        now: OffsetDateTime,
    ) -> Result<(), DomainError> {
        if request.method() != Method::GET {
            return Err(invalid_request());
        }
        let value = Zeroizing::new(match self {
            Self::Bearer(token) => format!("Bearer {token}"),
            Self::AccessKey { id, secret } => signed(request, now, id, secret)?,
        });
        let mut auth = HeaderValue::from_str(&value).map_err(|_| invalid_request())?;
        auth.set_sensitive(true);
        request.headers_mut().insert(header::AUTHORIZATION, auth);
        Ok(())
    }
}

fn signed<B>(
    request: &mut Request<B>,
    now: OffsetDateTime,
    id: &str,
    secret: &str,
) -> Result<String, DomainError> {
    validate_access_key(id, secret)?;
    let target = request.uri().path_and_query().ok_or_else(invalid_request)?;
    let accept = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(invalid_request)?;
    let date = now
        .to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        ))
        .map_err(|_| DomainError::internal())?;
    let mut message = format!("(request-target): get {target}\naccept: {accept}\ndate: {date}");
    // Bind scoping to the actual organization header when one is present.
    let fields = if let Some(org) = request.headers().get("x-jms-org") {
        message.push_str("\nx-jms-org: ");
        message.push_str(org.to_str().map_err(|_| invalid_request())?);
        "(request-target) accept date x-jms-org"
    } else {
        "(request-target) accept date"
    };
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| invalid_request())?;
    mac.update(message.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    request.headers_mut().insert(
        header::DATE,
        HeaderValue::from_str(&date).map_err(|_| DomainError::internal())?,
    );
    Ok(format!(
        r#"Signature keyId="{id}",algorithm="hmac-sha256",headers="{fields}",signature="{signature}""#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "81ffe42f-3485-433b-a799-ad66133b0a20";
    const SECRET: &str = "local-fixture-secret";
    const ORG: &str = "00000000-0000-0000-0000-000000000002";

    #[test]
    fn signature_matches_independent_vectors_with_and_without_organization() {
        // Standard-library Python hmac.digest over the exact UTF-8 lines in
        // JumpServer's HTTP Signature format, with no final newline.
        let now = OffsetDateTime::from_unix_timestamp(784111777).unwrap();
        let auth = Auth::AccessKey {
            id: ID,
            secret: SECRET,
        };
        for (uri, org, headers, signature) in [
            (
                "/api/v1/users/profile/",
                None,
                "(request-target) accept date",
                "i+xOWJgAf1g6soq/Wb+JxoWd8e+nx65W/Z+zZql/n3Y=",
            ),
            (
                "/api/v1/perms/users/self/assets/?limit=100&offset=0&order=name&q=",
                Some(ORG),
                "(request-target) accept date x-jms-org",
                "8vFjuqayGRj9vQjZbaF3OsmfnwJ4iRaveCvmTnLmkX8=",
            ),
        ] {
            let mut request = Request::get(uri).header(header::ACCEPT, "application/json");
            if let Some(org) = org {
                request = request.header("X-JMS-ORG", org);
            }
            let mut request = request.body(()).unwrap();
            auth.apply(&mut request, now).unwrap();
            let fields = request.headers();
            assert_eq!(fields[header::DATE], "Sun, 06 Nov 1994 08:49:37 GMT");
            assert_eq!(
                fields[header::AUTHORIZATION],
                format!(
                    r#"Signature keyId="{ID}",algorithm="hmac-sha256",headers="{headers}",signature="{signature}""#
                )
            );
            assert!(fields[header::AUTHORIZATION].is_sensitive());
            assert!(
                !fields
                    .values()
                    .any(|v| v.to_str().unwrap().contains(SECRET))
            );
            assert!(!format!("{request:?}").contains(signature));
        }
    }

    #[test]
    fn rejects_malformed_keys_and_does_not_sign_bearers_or_login_requests() {
        let now = OffsetDateTime::now_utc();
        let mut request = Request::get("/api/v1/users/profile/")
            .header(header::ACCEPT, "application/json")
            .body(())
            .unwrap();
        for (id, secret) in [("invalid", SECRET), (ID, ""), (ID, "secret://unresolved")] {
            assert!(
                Auth::AccessKey { id, secret }
                    .apply(&mut request, now)
                    .is_err()
            );
            assert!(!request.headers().contains_key(header::AUTHORIZATION));
        }
        Auth::Bearer("token").apply(&mut request, now).unwrap();
        assert_eq!(request.headers()[header::AUTHORIZATION], "Bearer token");
        assert!(request.headers()[header::AUTHORIZATION].is_sensitive());
        assert!(!request.headers().contains_key(header::DATE));
        let mut login = Request::post("/api/v1/authentication/tokens/")
            .body(())
            .unwrap();
        assert!(
            Auth::AccessKey {
                id: ID,
                secret: SECRET
            }
            .apply(&mut login, now)
            .is_err()
        );
    }
}
