import { describe, expect, it } from 'vitest'
import { decodeDatabase } from '../../src/features/usage/database-replay'

type Part = Uint8Array | number[]
const encode = (s: string) => new TextEncoder().encode(s)
function join(...parts: Part[]) {
  const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0))
  let start = 0
  for (const part of parts) {
    bytes.set(part, start)
    start += part.length
  }
  return bytes
}

function mysql(...packets: Part[]) {
  return join(...packets.map((p, i) => join([p.length, p.length >> 8, p.length >> 16, i + 1], p)))
}

function field(name: string, type = 253, charset = 255, flags = 0) {
  const label = encode(name)
  return join([3], encode('def'), [0, 0, 0, label.length], label, [
    0,
    12,
    charset,
    0,
    32,
    0,
    0,
    0,
    type,
    flags,
    0,
    0,
    0,
    0,
  ])
}

function value(s: string) {
  const bytes = encode(s)
  return join(
    bytes.length < 251
      ? [bytes.length]
      : [0xfd, bytes.length, bytes.length >> 8, bytes.length >> 16],
    bytes,
  )
}

const eof = [0xfe, 0, 0, 2, 0]
const ok = [0, 0, 0, 2, 0, 0, 0]

describe('MySQL response replay', () => {
  it('shows all text fields, long UTF-8 values, empty strings, SQL NULL, binary and multiple results', () => {
    const long = '订单'.repeat(12000)
    const result = mysql(
      [3],
      field('id', 3, 63),
      field('状态'),
      field('data', 252, 63),
      eof,
      join(value('1'), value(long), [3, 0, 0xff, 0xaa]),
      join([0], [0xfb], [0]),
      [0xfe, 0, 0, 10, 0],
      [1],
      field('next'),
      eof,
      value('line\nbreak'),
      eof,
      ok,
    )
    const decoded = decodeDatabase('mysql', result)
    expect(decoded).toContain('id\t状态\tdata\n1\t' + long + '\t0x00ffaa\n""\tNULL\t0x')
    expect(decoded).toContain('ROW_COUNT 2')
    expect(decoded).toContain('next\n"line\\nbreak"')
    expect(decoded).toContain('OK affected_rows=0')
  })

  it('preserves exact integer, decimal and binary values in a prepared response', () => {
    const result = mysql(
      [8],
      field('big', 8, 63, 32),
      field('delta', 3, 63),
      field('fee', 246, 63),
      field('note'),
      field('bin', 253, 63),
      field('created', 12, 63),
      field('maybe'),
      field('time', 11, 63),
      eof,
      join(
        [0, 0, 1],
        new Uint8Array(8).fill(255),
        [0xfe, 255, 255, 255],
        value('18.90'),
        value('已付'),
        [3, 0, 128, 255],
        [11, 0xea, 7, 12, 26, 1, 2, 3, 4, 0, 0, 0],
        [8, 1, 2, 0, 0, 0, 1, 2, 3],
      ),
      eof,
    )
    expect(decodeDatabase('mysql', result, undefined, true)).toContain(
      '18446744073709551615\t-2\t18.90\t已付\t0x0080ff\t2026-12-26 01:02:03.000004\tNULL\t-49:02:03',
    )
  })

  it('decodes Prepare metadata, ERR and OK result terminators without metadata EOF', () => {
    const prepare = mysql(
      [0, 7, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0],
      field('?', 3),
      eof,
      field('id', 3),
      eof,
    )
    expect(decodeDatabase('mysql', prepare)).toContain(
      'PREPARE stmt_id=7 parameters=1 columns=1 warnings=0\nParameters\t?\nid',
    )
    const error = mysql(join([0xff, 0xcb, 4], encode('#42000VW_UPSTREAM_ERROR')))
    expect(decodeDatabase('mysql', error)).toContain('ERROR 1227 #42000 VW_UPSTREAM_ERROR')
    const modern = mysql([1], field('id', 3), value('5'), [0xfe, 0, 0, 2, 0, 0, 0])
    expect(decodeDatabase('mysql', modern)).toContain('id\n5\nROW_COUNT 1')
  })

  it('handles packet sequence wrapping and honors the supplied byte offset', () => {
    const rows = Array.from({ length: 501 }, (_, i) => value(String(i)))
    const result = mysql([1], field('id'), eof, ...rows, eof)
    const bytes = join([1, 2], result, [3]).subarray(2, result.length + 2)
    expect(decodeDatabase('mysql', bytes)).toContain('499\n500\nROW_COUNT 501')
  })

  it('reads a session containing separate text and prepared query responses', () => {
    const first = mysql([1], field('note'), eof, [0], value('{"ok":true}'), eof)
    const second = mysql([1], field('id', 3, 63), eof, [0, 0, 42, 0, 0, 0], eof)
    const decoded = decodeDatabase('mysql', join(first, second))
    expect(decoded).toContain('note\n""\n{"ok":true}')
    expect(decoded).toContain('id\n42')
    expect(() => decodeDatabase('mysql', second, undefined, false)).toThrow()
  })

  it('throws on bad lengths, missing results, unexpected packet numbers or unsupported binary types', () => {
    for (const invalid of [
      new Uint8Array(),
      mysql([1], field('id'), eof),
      mysql([1], field('id'), eof, value('hello')),
      mysql([1], field('id'), eof, [7, 1], eof),
      mysql(ok).slice(0, -1),
      mysql([0xfb]),
      mysql(ok).fill(3, 3, 4),
      mysql([1], field('id'), eof, [0xfd, 255, 255, 255], eof),
    ])
      expect(() => decodeDatabase('mysql', invalid)).toThrow()
    const unknown = mysql([1], field('odd', 77), eof, [0, 0, 1, 1], eof)
    expect(() => decodeDatabase('mysql', unknown, undefined, true)).toThrow()
  })
})

const u32 = (n: number) => [n >>> 24, n >>> 16, n >>> 8, n]
function frame(tag: string, ...parts: Part[]) {
  const data = join(...parts)
  return join(encode(tag), u32(4 + data.length), data)
}

function column(name: string, format = 0) {
  return join(encode(name), [0], new Uint8Array(6), u32(25), [255, 255], u32(-1), [0, format])
}

function pgValue(s: string) {
  const bytes = encode(s)
  return join(u32(bytes.length), bytes)
}

describe('PostgreSQL response replay', () => {
  const metadata = frame('T', [0, 2], column('id'), column('状态'))
  const row = frame('D', [0, 2], pgValue('1'), pgValue('paid'))
  const done = frame('C', encode('SELECT 1\0'))
  const ready = frame('Z', encode('I'))

  it('reads multiple complete results with long text, NULLs and command tags', () => {
    const long = '订单'.repeat(12000)
    const data = join(
      metadata,
      row,
      done,
      metadata,
      frame('D', [0, 2], u32(-1), pgValue(long)),
      done,
      ready,
    )
    expect(decodeDatabase('postgres', data)).toBe(
      'id\t状态\n1\tpaid\nSELECT 1\nid\t状态\nNULL\t' + long + '\nSELECT 1\nReadyForQuery I',
    )
  })

  it('handles execute-only rows and separate column metadata, including exact binary output', () => {
    expect(decodeDatabase('postgres', join(row, done), metadata, true)).toBe(
      'id\t状态\n1\tpaid\nSELECT 1',
    )
    const binary = frame('T', [0, 1], column('bytes', 1))
    const fields = frame('D', [0, 1], u32(3), [0, 128, 255])
    expect(decodeDatabase('postgres', join(fields, done), binary, true)).toBe(
      'bytes\n0x0080ff\nSELECT 1',
    )
    expect(decodeDatabase('postgres', frame('C', encode('SELECT 0\0')), metadata, true)).toBe(
      'id\t状态\nSELECT 0',
    )
  })

  it('decodes extended protocol responses and errors instead of attempting to read them as rows', () => {
    const data = join(
      frame('1'),
      frame('2'),
      frame('t', [0, 1], u32(23)),
      metadata,
      frame('3'),
      ready,
    )
    expect(decodeDatabase('postgres', data)).toBe(
      'ParseComplete\nBindComplete\nParameterDescription (23)\nid\t状态\nCloseComplete\nReadyForQuery I',
    )
    const error = frame('E', encode('SERROR\0C42501\0MVW_UPSTREAM_ERROR\0\0'))
    expect(decodeDatabase('postgres', error)).toContain('ERROR S=ERROR C=42501 M=VW_UPSTREAM_ERROR')
  })

  it('refuses incomplete frames, missing schemas, malformed fields and authentication messages', () => {
    for (const invalid of [
      new Uint8Array(),
      join(metadata, row),
      row,
      frame('R', u32(0)),
      frame('X'),
      ready.slice(0, -1),
      frame('T', [0, 1], column('id', 7)),
      frame('C', encode('missing nul')),
      join(metadata, frame('D', [0, 1], pgValue('1')), done),
      join(metadata, frame('D', [0, 2], u32(-1), u32(500)), done),
      join(metadata, frame('D', [0, 2], pgValue('1'), pgValue('2'), [0]), done),
      join(encode('D'), u32(2)),
    ])
      expect(() => decodeDatabase('postgres', invalid)).toThrow()
    expect(() =>
      decodeDatabase('postgres', join(row, done), join(metadata, metadata), true),
    ).toThrow()
  })
})
