//! Each statement belongs to exactly one authenticated connection. The client
//! never chooses an upstream statement id or a pre-encoded parameter payload.
use super::{
    Stream,
    catalog::Catalog,
    wire::{self, Fault, Reader, Result, byte, put_value, take, value},
};
use mysql_common::packets::Column;
use veilway_policy::mysql_read::ColumnKind;

#[derive(Clone)]
pub(super) struct Projection {
    pub(super) table: String,
    pub(super) columns: Vec<String>,
    pub(super) params: Vec<ColumnKind>,
}

pub(super) struct Statement {
    pub(super) upstream_id: u32,
    pub(super) projection: Projection,
    pub(super) metadata: Vec<Column>,
    pub(super) charge: usize,
    /// Bounded client SQL, retained with the local statement only when recording.
    pub(super) activity_sql: Option<(String, bool)>,
    cached_types: Vec<[u8; 2]>,
}

impl Statement {
    pub(super) async fn prepare(
        stream: &mut Stream,
        catalog: &Catalog,
        database: &str,
        projection: Projection,
        local_id: u32,
        limit: usize,
        charge: usize,
    ) -> Result<(Self, Vec<Vec<u8>>)> {
        let mut reader = Reader::new(stream, limit);
        let head = reader.read(4096).await?;
        if head.len() != 12
            || head[0] != 0
            || head[9] != 0
            || usize::from(u16::from_le_bytes([head[5], head[6]])) != projection.columns.len()
            || usize::from(u16::from_le_bytes([head[7], head[8]])) != projection.params.len()
        {
            return Err(Fault::Invalid);
        }
        let upstream_id = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
        if upstream_id == 0 {
            return Err(Fault::Invalid);
        }
        let params = reader.fields(projection.params.len()).await?;
        let metadata = reader.fields(projection.columns.len()).await?;
        catalog.check_columns(database, &projection.table, &projection.columns, &metadata)?;
        let mut ok = vec![0];
        ok.extend_from_slice(&local_id.to_le_bytes());
        ok.extend_from_slice(&head[5..9]);
        ok.extend_from_slice(&[0, 0, 0]);
        let mut packets = vec![ok];
        for (column, kind) in params.iter().zip(&projection.params) {
            let ty = u8::from(column.column_type());
            let valid = match kind {
                ColumnKind::Integer { .. } => matches!(ty, 1 | 2 | 3 | 8 | 9),
                ColumnKind::Decimal { .. } => ty == 246,
                ColumnKind::Text => matches!(ty, 15 | 252..=254),
                ColumnKind::Other => false,
            };
            if !valid {
                return Err(Fault::Drift);
            }
            packets.push(wire::describe(column, "?"));
        }
        if !params.is_empty() {
            packets.push(wire::EOF.to_vec());
        }
        for col in &metadata {
            packets.push(wire::describe(col, &col.name_str()));
        }
        packets.push(wire::EOF.to_vec());
        Ok((
            Self {
                upstream_id,
                projection,
                metadata,
                activity_sql: None,
                cached_types: vec![],
                charge,
            },
            packets,
        ))
    }
    /// The caller discards the mapping if decoding fails, so an old parameter
    /// cache cannot interpret a subsequent request with different types.
    pub(super) fn execute(&mut self, mut data: &[u8]) -> Result<Vec<u8>> {
        if take(&mut data, 5)? != [0, 1, 0, 0, 0] {
            return Err(Fault::Invalid);
        }
        let mut packet = vec![0x17];
        packet.extend_from_slice(&self.upstream_id.to_le_bytes());
        packet.extend_from_slice(&[0, 1, 0, 0, 0]);
        let n = self.projection.params.len();
        if n > 0 {
            let nulls = take(&mut data, n.div_ceil(8))?;
            if !n.is_multiple_of(8) && nulls[n / 8] >> (n % 8) != 0 {
                return Err(Fault::Invalid);
            }
            match byte(&mut data)? {
                0 if self.cached_types.len() == n => {}
                1 => {
                    self.cached_types = take(&mut data, n * 2)?
                        .chunks_exact(2)
                        .map(|p| [p[0], p[1]])
                        .collect()
                }
                _ => return Err(Fault::Invalid),
            }
            packet.extend_from_slice(nulls);
            packet.push(1); // send all types even when the client omitted them
            let mut values = Vec::new();
            for (i, (&kind, &ty)) in self
                .projection
                .params
                .iter()
                .zip(&self.cached_types)
                .enumerate()
            {
                let is_null = nulls[i / 8] & (1 << (i % 8)) != 0;
                let canonical = encode(&mut data, &mut values, kind, ty, is_null)?;
                packet.extend_from_slice(&canonical);
            }
            packet.extend_from_slice(&values);
        }
        if !data.is_empty() || packet.len() > wire::MAX_REQUEST {
            return Err(Fault::Invalid);
        }
        Ok(packet)
    }
}

fn integer(buf: &mut &[u8], ty: u8, unsigned: bool) -> Result<i128> {
    if ty == 5 && !unsigned {
        // mysql2 sends untyped JS numbers as doubles. Accept only exactly
        // representable integers. Never round or forward floating point.
        let n = f64::from_le_bytes(take(buf, 8)?.try_into().map_err(|_| Fault::Invalid)?);
        if n.fract() != 0.0 || n.abs() > 9_007_199_254_740_991.0 {
            return Err(Fault::Invalid);
        }
        return Ok(n as i128);
    }
    let width = match ty {
        1 => 1,
        2 => 2,
        3 => 4,
        8 => 8,
        _ => return Err(Fault::Invalid),
    };
    let bytes = take(buf, width)?;
    let sign = if !unsigned && bytes[width - 1] & 128 != 0 {
        255
    } else {
        0
    };
    let mut extended = [sign; 16];
    extended[..width].copy_from_slice(bytes);
    Ok(i128::from_le_bytes(extended))
}

fn encode(
    data: &mut &[u8],
    values: &mut Vec<u8>,
    kind: ColumnKind,
    [ty, flags]: [u8; 2],
    null: bool,
) -> Result<[u8; 2]> {
    if !matches!(flags, 0 | 128) {
        return Err(Fault::Invalid);
    }
    if null && [ty, flags] == [6, 0] {
        return Ok([6, 0]);
    }
    match kind {
        ColumnKind::Text if flags == 0 && matches!(ty, 15 | 253 | 254) => {
            if !null {
                let raw = value(data)?;
                if raw.contains(&0) || std::str::from_utf8(raw).is_err() {
                    return Err(Fault::Invalid);
                }
                put_value(values, raw);
            }
            Ok([253, 0])
        }
        ColumnKind::Integer { unsigned, .. }
            if matches!(ty, 1 | 2 | 3 | 8) || (ty == 5 && flags == 0) =>
        {
            if !null {
                let n = integer(data, ty, flags == 128)?;
                if !kind.accepts_number(&n.to_string()) {
                    return Err(Fault::Invalid);
                }
                values.extend_from_slice(&n.to_le_bytes()[..8]);
            }
            Ok([8, if unsigned { 128 } else { 0 }])
        }
        ColumnKind::Decimal { .. } if ty == 246 && flags == 0 => {
            if !null {
                let raw = value(data)?;
                if raw.len() > 67
                    || !kind.accepts_number(std::str::from_utf8(raw).map_err(|_| Fault::Invalid)?)
                {
                    return Err(Fault::Invalid);
                }
                put_value(values, raw);
            }
            Ok([246, 0])
        }
        _ => Err(Fault::Invalid),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub(in super::super) fn statement() -> Statement {
        Statement {
            upstream_id: 93,
            projection: Projection {
                table: "orders".into(),
                columns: vec!["id".into()],
                params: vec![ColumnKind::Integer {
                    bits: 32,
                    unsigned: false,
                }],
            },
            metadata: vec![],
            charge: 123,
            activity_sql: None,
            cached_types: vec![],
        }
    }
    #[test]
    fn execute_reconstructs_cached_values_and_local_ids() {
        let mut stmt = statement();
        assert_eq!(stmt.execute(&[0, 1, 0, 0, 0, 0, 0, 1]), Err(Fault::Invalid));
        let first = stmt.execute(&[0, 1, 0, 0, 0, 0, 1, 1, 0, 255]).unwrap();
        assert_eq!(&first[..14], &[23, 93, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 8, 0]);
        assert_eq!(&first[14..], &(-1i64).to_le_bytes());
        let next = stmt.execute(&[0, 1, 0, 0, 0, 0, 0, 1]).unwrap();
        assert_eq!(&next[..14], &first[..14]);
        assert_eq!(&next[14..], &1i64.to_le_bytes());
    }
    #[test]
    fn rejects_trailing_bytes_unbound_types_and_out_of_range_values() {
        for bytes in [
            &[0, 1, 0, 0, 0, 1, 1, 6, 0, 99][..],
            &[0, 1, 0, 0, 0, 0, 1, 253, 0, 1, b'1'],
            &[0, 1, 0, 0, 0, 0, 1, 3, 128, 255, 255, 255, 255],
            &[1, 1, 0, 0, 0, 1, 1, 6, 0],
        ] {
            assert_eq!(statement().execute(bytes), Err(Fault::Invalid));
        }
    }
}
