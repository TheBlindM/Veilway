//! Framing for the restricted PostgreSQL path. This code never feeds a
//! client frame into the server connection, or vice versa.
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use veilway_policy::pg_read::{Query, Value, accepts};

use super::super::tcp::Stream;

pub type Check<T> = Result<T, &'static str>;
pub const INVALID: &str = "PROTOCOL_INVALID";
pub const LIMIT: &str = "RESULT_LIMIT";
pub const UPSTREAM: &str = "UPSTREAM_ERROR";
pub const DRIFT: &str = "CATALOG_CHANGED";
pub const MAX_REQUEST: usize = 256 * 1024;
pub type Columns = Vec<(String, u32)>;

pub struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn bytes(&mut self, size: usize) -> Check<&'a [u8]> {
        let (data, tail) = self.0.split_at_checked(size).ok_or(INVALID)?;
        self.0 = tail;
        Ok(data)
    }

    pub fn byte(&mut self) -> Check<u8> {
        Ok(self.bytes(1)?[0])
    }
    pub fn short(&mut self) -> Check<u16> {
        Ok(u16::from_be_bytes(
            self.bytes(2)?.try_into().map_err(|_| INVALID)?,
        ))
    }
    pub fn long(&mut self) -> Check<u32> {
        Ok(u32::from_be_bytes(
            self.bytes(4)?.try_into().map_err(|_| INVALID)?,
        ))
    }
    pub fn string(&mut self) -> Check<&'a str> {
        let len = self.0.iter().position(|&b| b == 0).ok_or(INVALID)?;
        std::str::from_utf8(&self.bytes(len + 1)?[..len]).map_err(|_| INVALID)
    }
    pub fn done(self) -> Check<()> {
        self.0.is_empty().then_some(()).ok_or(INVALID)
    }
}

pub async fn payload(stream: &mut (impl AsyncRead + Unpin), limit: usize) -> Check<Vec<u8>> {
    let len = stream
        .read_u32()
        .await
        .map_err(|_| INVALID)?
        .checked_sub(4)
        .ok_or(INVALID)? as usize;
    if len > limit {
        return Err(LIMIT);
    }
    let mut data = vec![0; len];
    stream.read_exact(&mut data).await.map_err(|_| INVALID)?;
    Ok(data)
}

pub fn frame(output: &mut Vec<u8>, tag: u8, data: &[u8]) {
    output.push(tag);
    output.extend_from_slice(&(4 + data.len() as u32).to_be_bytes());
    output.extend_from_slice(data);
}

/// Borrow one complete message, including its tag and big-endian length.
/// A response already validated for delivery may contain many DataRows.
pub(super) fn next_frame<'a>(bytes: &mut &'a [u8]) -> Check<&'a [u8]> {
    let mut reader = Reader(bytes);
    reader.byte()?;
    let payload_len = reader.long()?.checked_sub(4).ok_or(INVALID)? as usize;
    reader.bytes(payload_len)?;
    let (message, tail) = bytes.split_at(bytes.len() - reader.0.len());
    *bytes = tail;
    Ok(message)
}

pub(super) fn row_description(columns: &[(String, u32)]) -> Vec<u8> {
    let mut message = vec![];
    frame(&mut message, b'T', &describe(columns));
    message
}

pub fn simple(sql: &str) -> Vec<u8> {
    let mut request = Vec::new();
    frame(&mut request, b'Q', format!("{sql}\0").as_bytes());
    request
}

pub fn read_request(query: &Query, bindings: &[&str]) -> Check<Vec<u8>> {
    if bindings.len() != query.params.len() {
        return Err(INVALID);
    }
    let mut parse = vec![0];
    parse.extend_from_slice(query.sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&(query.values.len() as u16).to_be_bytes());
    // Both names empty, zero format codes (all text).
    let mut bind = vec![0, 0, 0, 0];
    bind.extend_from_slice(&(query.values.len() as u16).to_be_bytes());
    for (oid, arg) in &query.values {
        parse.extend_from_slice(&oid.to_be_bytes());
        let text = match arg {
            Value::Param(index) => *bindings.get(*index).ok_or(INVALID)?,
            Value::Literal(value) => value.as_str(),
        };
        if !accepts(*oid, text) {
            return Err(INVALID);
        }
        if bind.len() + text.len() + 4 > MAX_REQUEST {
            return Err("REQUEST_TOO_LARGE");
        }
        bind.extend_from_slice(&(text.len() as u32).to_be_bytes());
        bind.extend_from_slice(text.as_bytes());
    }
    bind.extend_from_slice(&[0; 2]);
    let mut output = Vec::new();
    frame(&mut output, b'P', &parse);
    frame(&mut output, b'B', &bind);
    frame(&mut output, b'D', b"P\0");
    frame(&mut output, b'E', &[0; 5]);
    frame(&mut output, b'S', &[]);
    Ok(output)
}

async fn receive(stream: &mut Stream, max: usize) -> Check<(u8, Vec<u8>)> {
    let tag = stream.read_u8().await.map_err(|_| UPSTREAM)?;
    let data = payload(stream, max)
        .await
        .map_err(|reason| if reason == LIMIT { LIMIT } else { UPSTREAM })?;
    Ok((tag, data))
}

async fn expect(stream: &mut Stream, tag: u8, data: &[u8]) -> Check<()> {
    let (received, bytes) = receive(stream, 65536).await?;
    if tag != received || data != bytes {
        return Err(UPSTREAM);
    }
    Ok(())
}

pub async fn control(stream: &mut Stream, sql: &str, commands: &[&str], state: u8) -> Check<()> {
    stream.write_all(&simple(sql)).await.map_err(|_| UPSTREAM)?;
    for name in commands {
        expect(stream, b'C', format!("{name}\0").as_bytes()).await?;
    }
    // Reported settings vary across server versions. Only the two exact
    // initialization changes below may precede ReadyForQuery.
    let mut read_only = commands.first() == Some(&"SET");
    let mut path = read_only;
    loop {
        let (tag, data) = receive(stream, 65536).await?;
        match tag {
            b'S' if read_only && data == b"default_transaction_read_only\0on\0" => {
                read_only = false
            }
            b'S' if path && data == b"search_path\0pg_catalog\0" => path = false,
            b'Z' if data == [state] => return Ok(()),
            _ => return Err(UPSTREAM),
        }
    }
}

fn check_description(data: &[u8], columns: &[(String, u32)]) -> Check<()> {
    let mut reader = Reader(data);
    if reader.short()? as usize != columns.len() {
        return Err(DRIFT);
    }
    for (name, oid) in columns {
        if reader.string()? != name {
            return Err(DRIFT);
        }
        reader.bytes(6)?; // PostgreSQL relation and attribute identifiers are private.
        if reader.long()? != *oid {
            return Err(DRIFT);
        }
        reader.bytes(6)?;
        if reader.short()? != 0 {
            return Err(INVALID);
        }
    }
    reader.done()
}

pub fn row(data: &[u8], count: usize) -> Check<Vec<Option<&str>>> {
    let mut reader = Reader(data);
    if reader.short()? as usize != count {
        return Err(INVALID);
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let len = reader.long()?;
        if len == u32::MAX {
            values.push(None);
        } else {
            let value = reader.bytes(len as usize)?;
            if value.contains(&0) {
                return Err(INVALID);
            }
            values.push(Some(std::str::from_utf8(value).map_err(|_| INVALID)?));
        }
    }
    reader.done()?;
    Ok(values)
}

// An extended read has one Parse, one Bind, one described portal and a
// single SELECT. The metadata query is a fixed simple query.
pub async fn rows(
    stream: &mut Stream,
    columns: &[(String, u32)],
    extended: bool,
    max_rows: usize,
    mut bytes: usize,
    state: u8,
) -> Check<Vec<Vec<u8>>> {
    if extended {
        expect(stream, b'1', b"").await?;
        expect(stream, b'2', b"").await?;
    }
    let (tag, desc) = receive(stream, 65536).await?;
    if tag != b'T' {
        return Err(UPSTREAM);
    }
    check_description(&desc, columns)?;
    let mut rows = Vec::new();
    loop {
        let (tag, data) = receive(stream, bytes.max(64)).await?;
        if tag == b'C' && data == format!("SELECT {}\0", rows.len()).as_bytes() {
            expect(stream, b'Z', &[state]).await?;
            return Ok(rows);
        }
        if tag != b'D' {
            return Err(UPSTREAM);
        }
        if rows.len() >= max_rows {
            return Err(LIMIT);
        }
        bytes = bytes.checked_sub(data.len() + 5).ok_or(LIMIT)?;
        row(&data, columns.len())?;
        rows.push(data);
    }
}

pub fn describe(columns: &[(String, u32)]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&(columns.len() as u16).to_be_bytes());
    for (name, oid) in columns {
        fields.extend_from_slice(name.as_bytes());
        fields.extend_from_slice(&[0; 7]); // terminator + synthetic relation/attribute
        fields.extend_from_slice(&oid.to_be_bytes());
        let size: i16 = match *oid {
            16 => 1,
            21 => 2,
            23 | 1082 => 4,
            20 | 1114 | 1184 => 8,
            2950 => 16,
            _ => -1,
        };
        fields.extend_from_slice(&size.to_be_bytes());
        fields.extend_from_slice(&(-1_i32).to_be_bytes());
        fields.extend_from_slice(&[0; 2]);
    }
    fields
}

pub fn local_row(columns: &[&str]) -> Vec<u8> {
    let mut row = Vec::new();
    row.extend_from_slice(&(columns.len() as u16).to_be_bytes());
    for value in columns {
        row.extend_from_slice(&(value.len() as u32).to_be_bytes());
        row.extend_from_slice(value.as_bytes());
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn read_test_response(response: &[u8]) -> Check<Vec<Vec<u8>>> {
        let (client, mut server) = duplex(1024);
        let mut stream: Stream = Box::new(client);
        server.write_all(response).await.unwrap();
        drop(server);
        rows(&mut stream, &[("id".to_owned(), 23)], true, 1, 256, b'T').await
    }

    #[tokio::test]
    async fn no_partial_delivery_on_invalid_or_truncated_replies() {
        let mut response = Vec::new();
        frame(&mut response, b'1', b"");
        frame(&mut response, b'2', b"");
        frame(&mut response, b'T', &describe(&[("id".into(), 23)]));
        let row = local_row(&["7"]);
        frame(&mut response, b'D', &row);
        let mut overflow = response.clone();
        frame(&mut overflow, b'D', &row);
        assert_eq!(read_test_response(&overflow).await, Err(LIMIT));
        frame(&mut response, b'C', b"SELECT 1\0");
        frame(&mut response, b'Z', b"T");
        assert_eq!(read_test_response(&response).await.unwrap(), [row]);
        for end in 0..response.len() {
            assert!(read_test_response(&response[..end]).await.is_err());
        }
        *response.last_mut().unwrap() = b'I';
        assert!(read_test_response(&response).await.is_err());
        let mut unexpected = Vec::new();
        frame(&mut unexpected, b'1', b"");
        frame(&mut unexpected, b'2', b"");
        frame(&mut unexpected, b'T', &describe(&[("private".into(), 23)]));
        assert_eq!(read_test_response(&unexpected).await, Err(DRIFT));
    }

    #[tokio::test]
    async fn reject_unbounded_frames_before_reading_a_body() {
        let mut length = u32::MAX.to_be_bytes();
        assert_eq!(
            payload(&mut length.as_slice(), MAX_REQUEST).await,
            Err(LIMIT)
        );
        length.copy_from_slice(&3u32.to_be_bytes());
        assert_eq!(
            payload(&mut length.as_slice(), MAX_REQUEST).await,
            Err(INVALID)
        );
    }

    #[test]
    fn complete_frames_reassemble_all_result_rows_and_control_messages() {
        let columns = vec![("id".into(), 23), ("status".into(), 25)];
        let description = row_description(&columns);
        let mut expected = vec![];
        frame(&mut expected, b'T', &describe(&columns));
        assert_eq!(description, expected);

        let large = "𠮷".repeat(8192);
        let mut messages = Vec::new();
        for (tag, data) in [
            (b'1', vec![]),
            (b'2', vec![]),
            (b'T', describe(&columns)),
            (b'D', local_row(&["1", "paid"])),
            (b'D', local_row(&["2", &large])),
            (b'C', b"SELECT 2\0".to_vec()),
            (b'Z', b"I".to_vec()),
            (b'E', b"SERROR\0C42501\0MVW_UPSTREAM_ERROR\0\0".to_vec()),
        ] {
            let mut message = vec![];
            frame(&mut message, tag, &data);
            messages.push(message);
        }
        let response = messages.concat();
        let mut remaining = response.as_slice();
        for expected in messages {
            let recorded = next_frame(&mut remaining).unwrap();
            assert_eq!(recorded, expected);
        }
        assert!(remaining.is_empty());
        for broken in [
            b"D\0\0\0\x03".as_slice(),
            b"T\0\0\0\x05",
            b"E\xff\xff\xff\xff",
            b"Z",
        ] {
            let mut input = broken;
            assert_eq!(next_frame(&mut input), Err(INVALID));
            assert_eq!(input, broken);
        }
    }

    #[test]
    fn values_and_client_sql_are_separate_protocol_messages() {
        let query = Query {
            sql: concat!(
                "SELECT t.\"id\" FROM ONLY public.\"orders\" AS t ",
                "WHERE t.\"status\" OPERATOR(pg_catalog.=) $1 LIMIT 1",
            )
            .to_owned(),
            table: "orders".to_owned(),
            columns: vec![("id".to_owned(), 23)],
            params: vec![25],
            values: vec![(25, Value::Param(0))],
        };
        let value = "a'; -- 😃";
        let request = read_request(&query, &[value]).unwrap();
        let mut frames = Reader(&request);
        for tag in b"PBDES" {
            assert_eq!(frames.byte().unwrap(), *tag);
            let size = frames.long().unwrap() as usize - 4;
            let body = frames.bytes(size).unwrap();
            assert_eq!(
                body.windows(value.len())
                    .any(|bytes| bytes == value.as_bytes()),
                *tag == b'B'
            );
        }
        frames.done().unwrap();
        assert!(read_request(&query, &[]).is_err());
        assert!(read_request(&query, &["x\0"]).is_err());
    }
}
