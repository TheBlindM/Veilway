import { api, type ActivityContent } from '../../lib/api'
import { decodeDatabase } from './database-replay'

export interface Frame {
  stream: string
  time: number
  bytes: Uint8Array
}

// A window is bounded even for transparent streams with no declared size.
// Checkpoints contain counters only. Previous windows are read and authorized again.
export type Checkpoint = { cursor: number; index: number; total: number }
export async function readWindow(
  scope: string,
  session: string,
  content: ActivityContent,
  signal: AbortSignal,
  start: Checkpoint = { cursor: content.cursor ?? 0, index: 0, total: 0 },
) {
  const frames: Frame[] = []
  let { cursor, index, total } = start
  for (;;) {
    const page = await api.getActivityContent(scope, session, content.id, cursor, signal)
    if (signal.aborted) throw new Error('cancelled')
    for (const chunk of page.chunks) {
      if (chunk.id !== content.id || chunk.index !== index++) throw new Error('gap')
      const raw = atob(chunk.data)
      const bytes = new Uint8Array(raw.length)
      for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i)
      total += bytes.length
      frames.push({ stream: chunk.stream, time: chunk.elapsed_ms, bytes })
    }
    if (page.next == null || (content.chunks && index === content.chunks)) {
      if (
        !index ||
        (content.chunks && index !== content.chunks) ||
        (content.bytes != null && content.bytes !== total)
      )
        throw new Error('incomplete')
      return { frames, total, next: undefined }
    }
    if (page.next <= cursor || (content.chunks && index > content.chunks)) throw new Error('cursor')
    cursor = page.next
    if (total - start.total >= 1024 * 1024 || frames.length >= 512) {
      return { frames, total, next: { cursor, index, total } }
    }
  }
}

export function joinBytes(frames: Frame[]) {
  const bytes = new Uint8Array(frames.reduce((sum, part) => sum + part.bytes.length, 0))
  let at = 0
  for (const frame of frames) {
    bytes.set(frame.bytes, at)
    at += frame.bytes.length
  }
  return bytes
}

const digits = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'))
export function hexDump(bytes: Uint8Array) {
  const rows: string[] = []
  for (let i = 0; i < bytes.length; i += 16) {
    rows.push(Array.from(bytes.subarray(i, i + 16), (b) => digits[b]).join(' '))
  }
  return rows.join('\n')
}

// Decode common RESP2/3 replies, retaining exact decimal strings and nulls.
// Unfamiliar RESP shapes remain available in their original wire form.
function redisValues(bytes: Uint8Array, utf8: TextDecoder) {
  let pos = 0
  function value(depth: number): unknown {
    if (depth > 64) throw new Error('nested')
    const type = String.fromCharCode(bytes[pos++])
    const end = bytes.indexOf(13, pos)
    if (end < 0 || bytes[end + 1] !== 10) throw new Error('partial')
    const line = utf8.decode(bytes.subarray(pos, end))
    pos = end + 2
    if (type === '_') return null
    if (type === '#') return line === 't'
    if ('+:(,'.includes(type)) return line
    if (type === '-') return { error: line }
    const len = Number(line)
    if (len === -1) return null
    if (!Number.isSafeInteger(len) || len < 0 || len > bytes.length - pos) throw new Error('length')
    if ('$!='.includes(type)) {
      const start = pos
      pos += len + 2
      if (bytes[pos - 2] !== 13 || bytes[pos - 1] !== 10) throw new Error('bulk')
      return utf8.decode(bytes.subarray(start, start + len))
    }
    if (!'*%~>'.includes(type)) throw new Error('type')
    const items: unknown[] = []
    for (let i = 0; i < len; i++)
      items.push(type === '%' ? [value(depth + 1), value(depth + 1)] : value(depth + 1))
    return items
  }
  const values: string[] = []
  while (pos < bytes.length) {
    const item = value(0)
    values.push(typeof item === 'string' && item.length ? item : JSON.stringify(item, null, 2))
  }
  return values.join('\n')
}

export function displayContent(
  stream: string,
  bytes: Uint8Array,
  columns?: Uint8Array,
  execute = false,
) {
  const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  if (stream === 'pg_columns') return decodeDatabase('postgres', bytes)
  if (stream === 'mysql' || stream === 'postgres') {
    return decodeDatabase(stream, bytes, columns, execute)
  }
  if (stream === 'redis') {
    try {
      return redisValues(bytes, utf8)
    } catch {
      /* use the original response below */
    }
  }
  if (bytes.includes(0)) throw new Error('binary')
  return utf8.decode(bytes)
}
