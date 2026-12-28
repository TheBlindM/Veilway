//! Optional encrypted SQL activity only. These summaries must never enter
//! authorization, upstream command construction or the operation index.
use super::observers::truncate_utf8_summary;

const HIDDEN: &str = "[REDACTED]";

fn sensitive(sql: &[u8]) -> bool {
    sql.len() > 256 * 1024
        || std::str::from_utf8(sql).is_err()
        || sql
            .iter()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r' | b'\t'))
        || sql.windows(3).any(|s| s == b"://")
        || sql
            .split(|b| !b.is_ascii_alphanumeric())
            .filter(|word| word.len() >= 3)
            .any(|word| {
                [
                    "PASSWORD",
                    "PGPASSWORD",
                    "PASSWD",
                    "PWD",
                    "IDENTIFIED",
                    "AUTHENTICATION",
                    "AUTHORIZATION",
                    "CREDENTIAL",
                    "CREDENTIALS",
                    "TOKEN",
                    "BEARER",
                    "SECRET",
                    "APIKEY",
                    "PASSFILE",
                    "PASSPHRASE",
                ]
                .iter()
                .any(|s| word.eq_ignore_ascii_case(s.as_bytes()))
            })
}

/// Both the full encrypted attachment and the summary must apply the same
/// checks to the whole SQL field before any truncation or chunking.
pub(super) fn sql_content(sql: &[u8]) -> &[u8] {
    if sensitive(sql) {
        HIDDEN.as_bytes()
    } else {
        sql
    }
}

pub(super) fn sql_prefix(sql: &[u8], limit: usize) -> (String, bool) {
    truncate_utf8_summary(sql_content(sql), limit, false)
}

/// Protocol names may also be supplied by rejected messages. Do not use a
/// malformed name as a fallback source of arbitrary bytes.
pub(super) fn name(value: &str, limit: usize) -> &str {
    if value.len() <= limit.min(64)
        && !value.chars().any(char::is_control)
        && !sensitive(value.as_bytes())
    {
        value
    } else {
        &HIDDEN[..limit.min(HIDDEN.len())]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_sql_survives_the_summary_limit_but_not_a_late_credential_marker() {
        let mut sql = format!("SELECT id FROM orders /* {} */", "a".repeat(32_768));
        assert!(sql_prefix(sql.as_bytes(), 256).1);
        assert_eq!(sql_content(sql.as_bytes()), sql.as_bytes());
        sql.push_str("; ALTER ROLE demo PASSWORD 'hidden'");
        assert_eq!(sql_content(sql.as_bytes()), HIDDEN.as_bytes());
        assert_eq!(sql_prefix(sql.as_bytes(), 256).0, HIDDEN);
    }

    #[test]
    fn protocol_names_are_bounded_and_screened() {
        assert_eq!(name("lookup-1", 256), "lookup-1");
        assert_eq!(name("password=hidden", 256), HIDDEN);
        assert_eq!(name("postgres://user:hidden@example", 256), HIDDEN);
        assert_eq!(name("name\nhidden", 256), HIDDEN);
        assert_eq!(name(&"x".repeat(65), 256), HIDDEN);
        assert_eq!(name("toolong", 3).len(), 3);
    }

    #[test]
    fn limit_and_redaction_cover_denied_and_invalid_commands() {
        assert_eq!(
            sql_prefix("SELECT '好'".as_bytes(), 9),
            ("SELECT '".into(), true)
        );
        assert_eq!(
            sql_prefix(b"SELECT id FROM items", 256),
            ("SELECT id FROM items".into(), false)
        );
        for statement in [
            b"CREATE USER sample IDENTIFIED /* comment */ BY 'hidden'".as_slice(),
            b"ALTER ROLE sample WITH PassWord 'hidden'",
            b"SET session_prefix_token = 'hidden'",
            b"SELECT 'hidden' AS password",
            b"SELECT 'postgres://db:hidden@example/'",
            b"SELECT 1\0hidden",
            b"SELECT 1\xffhidden",
        ] {
            assert_eq!(sql_prefix(statement, 256).0, "[REDACTED]");
            assert!(sql_prefix(statement, 5).0.len() <= 5);
        }
    }
}
