//! The restricted connection uses only RESP arrays of bulk strings for requests.
//! One frame is consumed at a time, including when the client pipelines commands.
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

use super::line;

pub(super) const MAX_REQUEST: usize = 256 * 1024;
pub(super) const MAX_ITEMS: usize = 128;
pub(super) type Args = Vec<Zeroizing<Vec<u8>>>;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Fault {
    Invalid,
    Limit,
    Denied(Vec<u8>),
    Server(Vec<u8>),
}

type Result<T> = std::result::Result<T, Fault>;

fn length(digits: &[u8], max: usize) -> Result<usize> {
    if digits.is_empty()
        || (digits.len() > 1 && digits[0] == b'0')
        || !digits.iter().all(u8::is_ascii_digit)
    {
        return Err(Fault::Invalid);
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n <= max)
        .ok_or(Fault::Limit)
}

pub(super) async fn request(
    reader: &mut (impl AsyncRead + Unpin),
    first: u8,
    login: bool,
) -> Result<Args> {
    if first != b'*' {
        return Err(Fault::Invalid);
    }
    let header = line(reader, 24).await.map_err(|_| Fault::Invalid)?;
    let count = length(
        &header[..header.len() - 2],
        if login { 5 } else { MAX_ITEMS + 2 },
    )?;
    if count == 0 {
        return Err(Fault::Invalid);
    }
    let mut remaining = MAX_REQUEST - header.len() - 1;
    let mut args = Vec::with_capacity(count);
    for index in 0..count {
        let header = line(reader, 24).await.map_err(|_| Fault::Invalid)?;
        if header[0] != b'$' {
            return Err(Fault::Invalid);
        }
        let size = length(&header[1..header.len() - 2], remaining)?;
        if (index == 0 && size > 64) || (login && size > super::HANDSHAKE_ARG_MAX) {
            return Err(Fault::Limit);
        }
        remaining = remaining
            .checked_sub(size + 2 + header.len())
            .ok_or(Fault::Limit)?;
        let mut arg = Zeroizing::new(vec![0; size + 2]);
        reader
            .read_exact(&mut arg)
            .await
            .map_err(|_| Fault::Invalid)?;
        if !arg.ends_with(b"\r\n") {
            return Err(Fault::Invalid);
        }
        arg.truncate(size);
        args.push(arg);
    }
    Ok(args)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shape {
    Bulk,
    Integer,
    Type,
    List(usize),
    Hash,
}

pub(super) struct Response {
    pub raw: Vec<u8>,
    rows: u64,
    delivery: Delivery,
}

// Retain the original RESP2 frame until it has been recorded. Only the
// client-facing representation is normalized. Offsets refer to parsed
// elements, never pattern matches inside arbitrary binary bulk strings.
enum Delivery {
    Unchanged,
    Integer(i64),
    Map(usize),
    Nulls(Vec<usize>),
}

impl Response {
    pub(super) fn into_payload(self) -> (Vec<u8>, u64) {
        let mut bytes = self.raw;
        match self.delivery {
            Delivery::Unchanged => {}
            Delivery::Integer(value) => bytes = format!(":{value}\r\n").into_bytes(),
            Delivery::Map(header_len) => {
                let map = format!("%{}\r\n", self.rows);
                bytes.splice(..header_len, map.bytes());
            }
            Delivery::Nulls(offsets) => {
                let mut src = 0;
                let mut dst = 0;
                for offset in offsets {
                    bytes.copy_within(src..offset, dst);
                    dst += offset - src;
                    bytes[dst..dst + 3].copy_from_slice(b"_\r\n");
                    dst += 3;
                    src = offset + 5;
                }
                bytes.copy_within(src.., dst);
                bytes.truncate(dst + bytes.len() - src);
            }
        }
        (bytes, self.rows)
    }
}

async fn bulk(
    reader: &mut (impl AsyncRead + Unpin),
    header: &[u8],
    output: &mut Vec<u8>,
    limit: usize,
    null: bool,
) -> Result<bool> {
    if header == b"$-1\r\n" && null {
        output.extend_from_slice(header);
        return Ok(false);
    }
    if header.first() != Some(&b'$') {
        return Err(Fault::Invalid);
    }
    let size = length(&header[1..header.len() - 2], limit)?;
    let end = output.len() + header.len() + size + 2;
    if end > limit {
        return Err(Fault::Limit);
    }
    output.extend_from_slice(header);
    let start = output.len();
    output.resize(end, 0);
    reader
        .read_exact(&mut output[start..])
        .await
        .map_err(|_| Fault::Invalid)?;
    if !output.ends_with(b"\r\n") {
        return Err(Fault::Invalid);
    }
    Ok(true)
}

// Upstream is always RESP2. Only expose the response type for the command sent.
// Fully bound and validate the response before any part is delivered.
pub(super) async fn response(
    reader: &mut (impl AsyncRead + Unpin),
    expected: Shape,
    max_rows: usize,
    limit: usize,
    resp3: bool,
) -> Result<Response> {
    let header = line(reader, 1024).await.map_err(|_| Fault::Invalid)?;
    if header[0] == b'-' {
        return Err(
            if [b"-NOPERM ".as_slice(), b"-NOAUTH ", b"-WRONGPASS "]
                .iter()
                .any(|prefix| header.starts_with(prefix))
            {
                Fault::Denied(header)
            } else {
                Fault::Server(header)
            },
        );
    }
    let mut raw = Vec::new();
    let mut delivery = Delivery::Unchanged;
    // The existing policy budget applies to the client representation.
    // A RESP2 null is two bytes longer than a RESP3 null.
    let mut wire_limit = limit;
    let rows = match expected {
        Shape::Bulk => {
            let present = bulk(reader, &header, &mut raw, limit, true).await?;
            if !present && resp3 {
                delivery = Delivery::Nulls(vec![0]);
                wire_limit += 2;
            }
            u64::from(present)
        }
        Shape::Integer if header[0] == b':' => {
            let signed = std::str::from_utf8(&header[1..header.len() - 2])
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .ok_or(Fault::Invalid)?;
            raw = header;
            delivery = Delivery::Integer(signed);
            wire_limit += raw.len() - format!(":{signed}\r\n").len();
            1
        }
        Shape::Type
            if matches!(
                header.as_slice(),
                b"+none\r\n"
                    | b"+string\r\n"
                    | b"+set\r\n"
                    | b"+list\r\n"
                    | b"+zset\r\n"
                    | b"+hash\r\n"
                    | b"+stream\r\n"
            ) =>
        {
            raw = header;
            1
        }
        Shape::List(_) | Shape::Hash if header[0] == b'*' => {
            let hash = expected == Shape::Hash;
            let n = length(
                &header[1..header.len() - 2],
                max_rows * if hash { 2 } else { 1 },
            )?;
            if (hash && n % 2 != 0) || (!hash && expected != Shape::List(n)) {
                return Err(Fault::Invalid);
            }
            let rows = if hash { n / 2 } else { n };
            if hash && resp3 {
                delivery = Delivery::Map(header.len());
                wire_limit += header.len() - format!("%{rows}\r\n").len();
            }
            raw = header;
            let mut nulls = Vec::new();
            for _ in 0..n {
                let header = line(reader, 24).await.map_err(|_| Fault::Invalid)?;
                let offset = raw.len();
                if !bulk(reader, &header, &mut raw, wire_limit, !hash).await? && resp3 {
                    nulls.push(offset);
                    wire_limit += 2;
                }
                if raw.len() > wire_limit {
                    return Err(Fault::Limit);
                }
            }
            if !nulls.is_empty() {
                delivery = Delivery::Nulls(nulls);
            }
            rows as u64
        }
        _ => return Err(Fault::Invalid),
    };
    if raw.len() > wire_limit {
        return Err(Fault::Limit);
    }
    Ok(Response {
        raw,
        rows,
        delivery,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_connection::redis::command;

    #[tokio::test]
    async fn preserves_binary_bulk_values_and_pipeline_boundaries() {
        let mut wire = command(&[b"MGET", b"app:\0", b"app:\r\n*1\r\n$3\r\nDEL\r\n"]);
        wire.extend_from_slice(&command(&[b"GET", b"app:2"]));
        let mut reader = &wire[1..];
        let args = request(&mut reader, b'*', false).await.unwrap();
        assert_eq!(args[1].as_slice(), b"app:\0");
        assert_eq!(args[2].as_slice(), b"app:\r\n*1\r\n$3\r\nDEL\r\n");
        assert_eq!(reader, command(&[b"GET", b"app:2"]).as_slice());
    }

    #[tokio::test]
    async fn rejects_ambiguous_lengths_attributes_inline_and_truncation() {
        for frame in [
            b"GET app:1\r\n".as_slice(),
            b"*0\r\n",
            b"*02\r\n",
            b"*-1\r\n",
            b"*+1\r\n",
            b"|1\r\n",
            b"*1\r\n+GET\r\n",
            b"*1\r\n$03\r\nGET\r\n",
            b"*1\r\n$-1\r\n",
            b"*1\r\n$4\r\nGET\r\n",
            b"*1\r\n$3\r\nGET\n\r",
        ] {
            assert_eq!(
                request(&mut &frame[1..], frame[0], false)
                    .await
                    .unwrap_err(),
                Fault::Invalid
            );
        }
        for frame in [
            b"*131\r\n".as_slice(),
            b"*2\r\n$3\r\nGET\r\n$262144\r\n",
            b"*1\r\n$18446744073709551615\r\n",
        ] {
            assert_eq!(
                request(&mut &frame[1..], frame[0], false)
                    .await
                    .unwrap_err(),
                Fault::Limit
            );
        }
    }

    #[tokio::test]
    async fn decodes_only_the_expected_bounded_reply_and_converts_resp3() {
        let mut reader = b"*2\r\n$-1\r\n$3\r\na\0b\r\n:1\r\n".as_slice();
        let result = response(&mut reader, Shape::List(2), 2, 1024, true)
            .await
            .unwrap();
        assert_eq!(result.rows, 2);
        assert_eq!(result.raw, b"*2\r\n$-1\r\n$3\r\na\0b\r\n");
        assert_eq!(result.into_payload().0, b"*2\r\n_\r\n$3\r\na\0b\r\n");
        assert_eq!(reader, b":1\r\n");
        let mut reader = b"*2\r\n$1\r\nk\r\n$1\r\nv\r\n".as_slice();
        let result = response(&mut reader, Shape::Hash, 1, 1024, true)
            .await
            .unwrap();
        assert_eq!(result.rows, 1);
        assert_eq!(result.raw, b"*2\r\n$1\r\nk\r\n$1\r\nv\r\n");
        assert_eq!(result.into_payload().0, b"%1\r\n$1\r\nk\r\n$1\r\nv\r\n");
        for (data, shape, fault) in [
            (b"*4\r\n".as_slice(), Shape::Hash, Fault::Limit),
            (b"*1\r\n", Shape::Hash, Fault::Invalid),
            (b"*1\r\n*0\r\n", Shape::List(1), Fault::Invalid),
            (b"*2\r\n$1\r\nx\r\n$-1\r\n", Shape::Hash, Fault::Invalid),
            (b"$4096\r\n", Shape::Bulk, Fault::Limit),
            (b"$1016\r\n", Shape::Bulk, Fault::Limit),
            (b"+secret\r\n", Shape::Type, Fault::Invalid),
        ] {
            assert_eq!(
                response(&mut &data[..], shape, 1, 1024, false).await.err(),
                Some(fault)
            );
        }
    }

    #[tokio::test]
    async fn retains_one_raw_error_frame_and_never_the_next_reply() {
        for message in [
            b"-NOPERM cannot access key\r\n".as_slice(),
            b"-WRONGTYPE type mismatch\r\n",
        ] {
            let stream = [message, b"+OK\r\n"].concat();
            let mut reader = stream.as_slice();
            let result = response(&mut reader, Shape::Bulk, 1, 1024, true).await;
            match result {
                Err(Fault::Denied(raw)) if message.starts_with(b"-NOPERM") => {
                    assert_eq!(raw, message)
                }
                Err(Fault::Server(raw)) if message.starts_with(b"-WRONGTYPE") => {
                    assert_eq!(raw, message)
                }
                _ => panic!("unexpected upstream reply classification"),
            }
            assert_eq!(reader, b"+OK\r\n");
        }
    }

    #[tokio::test]
    async fn retained_resp2_is_exact_while_resp3_preserves_binary_and_delivery_budget() {
        let raw = b"*4\r\n$-1\r\n$7\r\n\0$-1\r\n\xff\r\n$-1\r\n$-1\r\n";
        let delivered = b"*4\r\n_\r\n$7\r\n\0$-1\r\n\xff\r\n_\r\n_\r\n";
        let reply = response(&mut &raw[..], Shape::List(4), 4, delivered.len(), true)
            .await
            .unwrap();
        assert_eq!(reply.raw, raw);
        assert_eq!(reply.into_payload().0, delivered);
        assert!(matches!(
            response(&mut &raw[..], Shape::List(4), 4, delivered.len() - 1, true).await,
            Err(Fault::Limit)
        ));
        let reply = response(&mut &raw[..], Shape::List(4), 4, raw.len(), false)
            .await
            .unwrap();
        assert_eq!(reply.into_payload().0, raw);
    }
}
