//! Tokenize the *entire* command before parsing. No comments or directives are
//! skipped. Slices into the input borrow only for the duration of compilation.

use super::{Decision, RESOURCE_LIMIT, UNSUPPORTED};

const MAX_TOKENS: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Token<'a> {
    Word(&'a str),
    QuotedName(&'a str),
    Number(&'a str),
    Text(&'a str),
    Comparison(&'static str),
    Symbol(u8),
}

impl Token<'_> {
    pub(super) fn keyword(self, keyword: &str) -> bool {
        matches!(self, Self::Word(word) if word.eq_ignore_ascii_case(keyword))
    }
}

fn identifier_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// In a literal, a pair of quotes represents a quote. Backslash escapes
// depend on the active SQL mode and are intentionally unsupported.
fn text_len(bytes: &[u8]) -> Decision<usize> {
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => return Err(UNSUPPORTED),
            b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
            b'\'' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err(UNSUPPORTED)
}

fn number_len(bytes: &[u8]) -> Decision<usize> {
    let mut i = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let count = bytes[i..].iter().take_while(|b| b.is_ascii_digit()).count();
        if count == 0 {
            return Err(UNSUPPORTED);
        }
        i += count;
    }
    if i > 66 || bytes.get(i).copied().is_some_and(identifier_byte) {
        return Err(UNSUPPORTED);
    }
    Ok(i)
}

pub(super) fn tokenize(sql: &[u8]) -> Decision<Vec<Token<'_>>> {
    if sql.contains(&0) {
        return Err(UNSUPPORTED);
    }
    let mut input = std::str::from_utf8(sql).map_err(|_| UNSUPPORTED)?;
    let mut tokens = Vec::new();
    while !input.is_empty() {
        let bytes = input.as_bytes();
        if bytes[0].is_ascii_whitespace() {
            input = &input[1..];
            continue;
        }
        if tokens.len() >= MAX_TOKENS {
            return Err(RESOURCE_LIMIT);
        }
        let (token, len) = match bytes {
            [b'a'..=b'z' | b'A'..=b'Z' | b'_', ..] => {
                let n = bytes.iter().take_while(|b| identifier_byte(**b)).count();
                if n > 64 {
                    return Err(UNSUPPORTED);
                }
                (Token::Word(&input[..n]), n)
            }
            [b'`', ..] => {
                let n = bytes[1..]
                    .iter()
                    .take_while(|b| identifier_byte(**b))
                    .count();
                if !(1..=64).contains(&n)
                    || bytes[1].is_ascii_digit()
                    || bytes.get(n + 1) != Some(&b'`')
                {
                    return Err(UNSUPPORTED);
                }
                (Token::QuotedName(&input[1..=n]), n + 2)
            }
            [b'0'..=b'9', ..] => {
                let n = number_len(bytes)?;
                (Token::Number(&input[..n]), n)
            }
            [b'\'', ..] => {
                let n = text_len(bytes)?;
                (Token::Text(&input[1..n - 1]), n)
            }
            [b'<', b'=', ..] => (Token::Comparison("<="), 2),
            [b'>', b'=', ..] => (Token::Comparison(">="), 2),
            [b'<', b'>', ..] | [b'!', b'=', ..] => (Token::Comparison("<>"), 2),
            [b'=', ..] => (Token::Comparison("="), 1),
            [b'<', ..] => (Token::Comparison("<"), 1),
            [b'>', ..] => (Token::Comparison(">"), 1),
            [b'-', b'-', ..] => return Err(UNSUPPORTED),
            [b'*' | b',' | b'.' | b'(' | b')' | b'?' | b';' | b'-', ..] => {
                (Token::Symbol(bytes[0]), 1)
            }
            _ => return Err(UNSUPPORTED),
        };
        tokens.push(token);
        input = &input[len..];
    }
    Ok(tokens)
}
