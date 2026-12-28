//! Bounded MySQL 4.1 command packets. Classic EOF, one result, and
//! independent packet sequence numbers on each leg.
use mysql_common::{
    constants::{ColumnFlags, ColumnType},
    io::ParseBuf,
    packets::Column,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) const MAX_REQUEST: usize = 256 * 1024;
pub(super) const OK: &[u8] = &[0, 0, 0, 2, 0, 0, 0];
pub(super) const EOF: &[u8] = &[0xfe, 0, 0, 2, 0];

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Fault {
    Invalid,
    Interrupted,
    Server(u16),
    Limit,
    Drift,
}
pub(super) type Result<T> = std::result::Result<T, Fault>;

pub(super) fn take<'a>(buf: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (data, rest) = buf.split_at_checked(len).ok_or(Fault::Invalid)?;
    *buf = rest;
    Ok(data)
}

pub(super) fn byte(buf: &mut &[u8]) -> Result<u8> {
    Ok(take(buf, 1)?[0])
}

pub(super) fn number(buf: &mut &[u8]) -> Result<usize> {
    match byte(buf)? {
        n @ 0..=250 => Ok(n as usize),
        0xfc => {
            let data = take(buf, 2)?;
            let n = u16::from_le_bytes([data[0], data[1]]);
            if n < 251 {
                return Err(Fault::Invalid);
            }
            Ok(n as usize)
        }
        0xfd => {
            let data = take(buf, 3)?;
            if data[2] == 0 {
                return Err(Fault::Invalid);
            }
            Ok(u32::from_le_bytes([data[0], data[1], data[2], 0]) as usize)
        }
        _ => Err(Fault::Invalid),
    }
}

pub(super) fn value<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = number(buf)?;
    take(buf, n)
}

pub(super) fn put_value(buf: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n < 251 {
        buf.push(n as u8);
    } else if n < 65536 {
        buf.push(0xfc);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        buf.push(0xfd);
        buf.extend_from_slice(&n.to_le_bytes()[..3]);
    }
    buf.extend_from_slice(data);
}

pub(super) async fn request(
    input: &mut (impl AsyncRead + Unpin),
    first_byte: u8,
) -> Result<Vec<u8>> {
    let mut header = [first_byte, 0, 0, 0];
    input
        .read_exact(&mut header[1..])
        .await
        .map_err(|_| Fault::Interrupted)?;
    packet(input, header, 0, MAX_REQUEST).await
}

async fn packet(
    input: &mut (impl AsyncRead + Unpin),
    header: [u8; 4],
    seq: u8,
    limit: usize,
) -> Result<Vec<u8>> {
    let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    if len == 0 || header[3] != seq {
        return Err(Fault::Invalid);
    }
    if len > limit || len == 0xff_ffff {
        return Err(Fault::Limit);
    }
    let mut data = vec![0; len];
    input
        .read_exact(&mut data)
        .await
        .map_err(|_| Fault::Interrupted)?;
    Ok(data)
}

pub(super) fn header(seq: u8, data: &[u8]) -> Result<[u8; 4]> {
    if data.is_empty() || data.len() >= 0xff_ffff {
        return Err(Fault::Invalid);
    }
    let mut header = (data.len() as u32).to_le_bytes();
    header[3] = seq;
    Ok(header)
}

pub(super) async fn send(
    output: &mut (impl AsyncWrite + Unpin),
    seq: u8,
    data: &[u8],
) -> Result<()> {
    let header = header(seq, data)?;
    output
        .write_all(&header)
        .await
        .map_err(|_| Fault::Interrupted)?;
    output
        .write_all(data)
        .await
        .map_err(|_| Fault::Interrupted)?;
    output.flush().await.map_err(|_| Fault::Interrupted)
}

/// Charge headers as well as payloads including column descriptions and EOF.
pub(super) struct Reader<'a, R> {
    input: &'a mut R,
    seq: u8,
    remaining: usize,
}

impl<'a, R: AsyncRead + Unpin> Reader<'a, R> {
    pub(super) fn new(input: &'a mut R, limit: usize) -> Self {
        Self {
            input,
            seq: 1,
            remaining: limit,
        }
    }
    pub(super) async fn read(&mut self, max: usize) -> Result<Vec<u8>> {
        let mut header = [0u8; 4];
        self.input
            .read_exact(&mut header)
            .await
            .map_err(|_| Fault::Interrupted)?;
        let data = packet(
            self.input,
            header,
            self.seq,
            max.min(self.remaining.saturating_sub(4)),
        )
        .await?;
        self.seq = self.seq.wrapping_add(1);
        self.remaining -= 4 + data.len();
        if data[0] == 0xff {
            if data.len() < 9 || data[3] != b'#' {
                return Err(Fault::Invalid);
            }
            return Err(Fault::Server(u16::from_le_bytes([data[1], data[2]])));
        }
        Ok(data)
    }
    pub(super) async fn fields(&mut self, n: usize) -> Result<Vec<Column>> {
        let mut columns = Vec::with_capacity(n);
        for _ in 0..n {
            let data = self.read(2048).await?;
            let mut bytes = ParseBuf(&data);
            let col: Column = bytes.parse(()).map_err(|_| Fault::Invalid)?;
            if !bytes.0.is_empty() {
                return Err(Fault::Invalid);
            }
            columns.push(col);
        }
        if n > 0 && !eof(&self.read(9).await?)? {
            return Err(Fault::Invalid);
        }
        Ok(columns)
    }
    pub(super) async fn result(
        &mut self,
        count: usize,
        row_limit: usize,
        binary: bool,
    ) -> Result<Rows> {
        let first = self.read(4096).await?;
        if count == 0 || count > 128 || first != [count as u8] {
            return Err(Fault::Invalid);
        }
        let columns = self.fields(count).await?;
        let mut rows = Vec::new();
        loop {
            let data = self.read(self.remaining).await?;
            if eof(&data)? {
                break;
            }
            if rows.len() >= row_limit {
                return Err(Fault::Limit);
            }
            if binary {
                validate_binary(&data, &columns)?;
            } else {
                validate_text(&data, count)?;
            }
            rows.push(data);
        }
        Ok(Rows { columns, rows })
    }
}

fn eof(data: &[u8]) -> Result<bool> {
    if data.first() != Some(&0xfe) {
        return Ok(false);
    }
    // SERVER_STATUS_AUTOCOMMIT and non-stateful optimizer notifications only.
    if data.len() != 5 || u16::from_le_bytes([data[3], data[4]]) & !0x30 != 2 {
        return Err(Fault::Invalid);
    }
    Ok(true)
}

fn validate_text(mut row: &[u8], count: usize) -> Result<()> {
    for _ in 0..count {
        if row.first() == Some(&0xfb) {
            byte(&mut row)?;
        } else {
            value(&mut row)?;
        }
    }
    if !row.is_empty() {
        return Err(Fault::Invalid);
    }
    Ok(())
}

fn validate_binary(mut row: &[u8], columns: &[Column]) -> Result<()> {
    if byte(&mut row)? != 0 {
        return Err(Fault::Invalid);
    }
    let mask = take(&mut row, (columns.len() + 2).div_ceil(8))?;
    let valid_bits = (columns.len() + 2) % 8;
    if mask[0] & 3 != 0 || (valid_bits != 0 && mask[mask.len() - 1] >> valid_bits != 0) {
        return Err(Fault::Invalid);
    }
    for (i, c) in columns.iter().enumerate() {
        if mask[(i + 2) / 8] & (1 << ((i + 2) % 8)) != 0 {
            continue;
        }
        let n = match u8::from(c.column_type()) {
            1 => 1,
            2 | 13 => 2,
            3 | 4 | 9 => 4,
            5 | 8 => 8,
            ty @ (7 | 10 | 11 | 12) => {
                let len = byte(&mut row)?;
                let valid = match ty {
                    10 => matches!(len, 0 | 4),         // DATE
                    11 => matches!(len, 0 | 8 | 12),    // TIME
                    _ => matches!(len, 0 | 4 | 7 | 11), // TIMESTAMP or DATETIME
                };
                if !valid {
                    return Err(Fault::Invalid);
                }
                len as usize
            }
            245 | 246 | 249..=254 | 15 => number(&mut row)?,
            _ => return Err(Fault::Invalid),
        };
        take(&mut row, n)?;
    }
    if !row.is_empty() {
        return Err(Fault::Invalid);
    }
    Ok(())
}

pub(super) struct Rows {
    pub(super) columns: Vec<Column>,
    pub(super) rows: Vec<Vec<u8>>,
}

pub(super) fn local_column(name: &str) -> Column {
    Column::new(ColumnType::MYSQL_TYPE_VAR_STRING)
        .with_character_set(255)
        .with_column_length(512)
        .with_name(name.as_bytes())
}

/// Do not relay schema, table names, key flags, warnings or status details.
pub(super) fn describe(column: &Column, name: &str) -> Vec<u8> {
    // mysql_common 0.32 serializes its SmallVec fields as raw bytes. Encode
    // all six length-prefixed identifiers explicitly for ColumnDefinition41.
    let mut data = b"\x03def\0\0\0".to_vec();
    put_value(&mut data, name.as_bytes());
    data.extend_from_slice(&[0, 12]);
    data.extend_from_slice(&column.character_set().to_le_bytes());
    data.extend_from_slice(&column.column_length().to_le_bytes());
    data.push(column.column_type().into());
    let flags = column.flags() & (ColumnFlags::UNSIGNED_FLAG | ColumnFlags::BINARY_FLAG);
    data.extend_from_slice(&flags.bits().to_le_bytes());
    data.extend_from_slice(&[column.decimals(), 0, 0]);
    data
}

impl Rows {
    pub(super) fn packets(self) -> Vec<Vec<u8>> {
        let mut packets = vec![vec![self.columns.len() as u8]];
        for col in self.columns {
            packets.push(describe(&col, &col.name_str()));
        }
        packets.push(EOF.to_vec());
        packets.extend(self.rows);
        packets.push(EOF.to_vec());
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn exact_request_boundaries_and_bad_headers() {
        let (mut tx, mut rx) = duplex(256);
        tx.write_all(&[4, 0]).await.unwrap();
        tx.write_all(&[0, 0, 3, b'a', b'b', b'c', 1, 0, 0, 0, 14])
            .await
            .unwrap();
        let first = rx.read_u8().await.unwrap();
        assert_eq!(request(&mut rx, first).await.unwrap(), b"\x03abc");
        let first = rx.read_u8().await.unwrap();
        assert_eq!(request(&mut rx, first).await.unwrap(), [14]);
        assert_eq!(request(&mut &[0, 0, 2][..], 4).await, Err(Fault::Invalid));
        assert_eq!(
            request(&mut &[0xff, 0xff, 0][..], 255).await,
            Err(Fault::Limit)
        );
    }

    #[tokio::test]
    async fn late_error_and_additional_result_never_look_successful() {
        for last in [
            b"\xff\x01\x00#42000private".as_slice(),
            &[0xfe, 0, 0, 10, 0],
            &[0xfe, 0, 0, 2, 0],
        ] {
            let mut sequence = vec![];
            for (index, data) in [
                b"\x01".as_slice(),
                &describe(&local_column("a"), "a"),
                EOF,
                &[1, b'x'],
                last,
            ]
            .into_iter()
            .enumerate()
            {
                send(&mut sequence, (index + 1) as u8, data).await.unwrap();
            }
            let mut source = sequence.as_slice();
            let result = Reader::new(&mut source, 4096).result(1, 2, false).await;
            match last[0] {
                0xff => assert!(matches!(result, Err(Fault::Server(1)))),
                _ if last[3] == 10 => assert!(matches!(result, Err(Fault::Invalid))),
                _ => assert_eq!(result.unwrap().rows, [vec![1, b'x']]),
            }
        }
    }

    #[test]
    fn rows_must_be_exact() {
        assert!(validate_text(b"\0\xfb", 2).is_ok());
        assert!(validate_text(b"\0\xfb", 1).is_err());
        assert!(validate_text(b"\xfc\0\0", 1).is_err());
        assert!(validate_binary(&[0, 0, 1, b'a'], &[local_column("a")]).is_ok());
        assert!(validate_binary(&[0, 0, 1], &[local_column("a")]).is_err());
    }

    #[tokio::test]
    async fn result_sizes_and_sequences_are_bounded() {
        let mut sequence = vec![];
        for (index, data) in [
            b"\x01".as_slice(),
            &describe(&local_column("a"), "a"),
            EOF,
            &[1, b'x'],
            &[1, b'y'],
            EOF,
        ]
        .into_iter()
        .enumerate()
        {
            send(&mut sequence, (index + 1) as u8, data).await.unwrap();
        }
        let mut source = sequence.as_slice();
        assert!(matches!(
            Reader::new(&mut source, sequence.len() - 1)
                .result(1, 2, false)
                .await,
            Err(Fault::Limit)
        ));
        let mut source = sequence.as_slice();
        assert!(matches!(
            Reader::new(&mut source, sequence.len())
                .result(1, 1, false)
                .await,
            Err(Fault::Limit)
        ));
        sequence[3] = 2;
        let mut source = sequence.as_slice();
        assert!(matches!(
            Reader::new(&mut source, sequence.len())
                .result(1, 2, false)
                .await,
            Err(Fault::Invalid)
        ));
    }
}
