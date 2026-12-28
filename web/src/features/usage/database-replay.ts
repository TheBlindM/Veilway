// Decode the recorded client-facing protocol stream. Any framing error must
// reach the caller so a partial response cannot look like a complete result.
function check(condition: unknown): asserts condition {
  if (!condition) throw new Error('Incomplete or unsupported database response')
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const digits = new TextEncoder().encode('0123456789abcdef')

function hex(bytes: Uint8Array) {
  const result = new Uint8Array(2 * bytes.length)
  let i = 0
  for (const byte of bytes) {
    result[i++] = digits[byte >> 4]
    result[i++] = digits[byte & 15]
  }
  return '0x' + utf8.decode(result)
}

// Make empty values, NULL and embedded line breaks unambiguous in plain text.
function text(bytes: Uint8Array) {
  const value = utf8.decode(bytes)
  return !value || value === 'NULL' || /\p{Cc}/u.test(value) || value.startsWith('"')
    ? JSON.stringify(value)
    : value
}

class Reader {
  private offset = 0
  constructor(readonly bytes: Uint8Array) {}
  get left() {
    return this.bytes.length - this.offset
  }
  get next() {
    check(this.left > 0)
    return this.bytes[this.offset]
  }
  take(length: number) {
    check(Number.isSafeInteger(length) && length >= 0 && length <= this.left)
    const start = this.offset
    this.offset += length
    return this.bytes.subarray(start, this.offset)
  }
  byte() {
    const result = this.next
    this.offset++
    return result
  }
  view(length: number) {
    const bytes = this.take(length)
    return new DataView(bytes.buffer, bytes.byteOffset, length)
  }
  short(little = false) {
    return this.view(2).getUint16(0, little)
  }
  int(little = false) {
    return this.view(4).getUint32(0, little)
  }
  cstring() {
    const end = this.bytes.indexOf(0, this.offset)
    check(end !== -1)
    const data = this.take(end - this.offset)
    this.byte()
    return text(data)
  }
  done() {
    check(this.left === 0)
  }
}

interface PgColumn {
  name: string
  binary: boolean
}

function pgFrame(stream: Reader) {
  const tag = String.fromCharCode(stream.byte())
  return { tag, body: new Reader(stream.take(stream.int() - 4)) }
}

function pgDescription(body: Reader): PgColumn[] {
  const count = body.short()
  const columns = []
  for (let i = 0; i < count; i++) {
    const name = body.cstring()
    body.take(16) // relation, attribute, type, size and type modifier
    const format = body.short()
    check(format <= 1)
    columns.push({ name, binary: format === 1 })
  }
  body.done()
  return columns
}

function pgMessage(body: Reader) {
  const fields: string[] = []
  for (let code = body.byte(); code; code = body.byte()) {
    fields.push(String.fromCharCode(code) + '=' + body.cstring())
  }
  check(fields.length)
  return fields.join(' ')
}

function postgres(stream: Reader, description?: Uint8Array) {
  const output: string[] = []
  let columns: PgColumn[] | undefined
  if (description?.length) {
    const metadata = new Reader(description)
    const { tag, body } = pgFrame(metadata)
    check(tag === 'T')
    columns = pgDescription(body)
    metadata.done()
    output.push(columns.map((column) => column.name).join('\t'))
  }
  let readingRows = false
  while (stream.left) {
    const { tag, body } = pgFrame(stream)
    if (readingRows) check(['D', 'C', 'E', 'N', 's'].includes(tag))
    switch (tag) {
      case 'T':
        columns = pgDescription(body)
        output.push(columns.map((column) => column.name).join('\t'))
        break
      case 'D': {
        check(columns && body.short() === columns.length)
        const row = columns.map((column) => {
          const length = body.int()
          if (length === 0xffffffff) return 'NULL'
          const value = body.take(length)
          return column.binary ? hex(value) : text(value)
        })
        output.push(row.join('\t'))
        readingRows = true
        break
      }
      case 'C':
      case 's':
      case 'E':
        output.push(
          tag === 'C'
            ? body.cstring()
            : tag === 's'
              ? 'PortalSuspended'
              : 'ERROR ' + pgMessage(body),
        )
        readingRows = false
        columns = undefined
        break
      case 'N':
        output.push('NOTICE ' + pgMessage(body))
        break
      case 'Z': {
        const state = String.fromCharCode(body.byte())
        check(['I', 'T', 'E'].includes(state))
        output.push('ReadyForQuery ' + state)
        break
      }
      case 't': {
        const params = Array.from({ length: body.short() }, () => body.int())
        output.push('ParameterDescription (' + params.join(', ') + ')')
        break
      }
      case '1':
      case '2':
      case '3':
      case 'I':
      case 'n':
        output.push(
          {
            '1': 'ParseComplete',
            '2': 'BindComplete',
            '3': 'CloseComplete',
            I: 'EmptyQueryResponse',
            n: 'NoData',
          }[tag],
        )
        break
      default:
        throw new Error('Unsupported PostgreSQL message')
    }
    body.done()
  }
  check(!readingRows)
  return output.join('\n')
}

function lengthEncoded(body: Reader): number | bigint {
  const first = body.byte()
  if (first < 251) return first
  if (first === 252) return body.short(true)
  if (first === 253) return body.short(true) + body.byte() * 65536
  if (first === 254) return body.view(8).getBigUint64(0, true)
  throw new Error('Invalid MySQL length')
}

function variable(body: Reader) {
  return body.take(Number(lengthEncoded(body)))
}

interface MysqlColumn {
  name: string
  type: number
  unsigned: boolean
  binary: boolean
}

function mysqlColumn(body: Reader): MysqlColumn {
  for (let i = 0; i < 4; i++) variable(body)
  const name = text(variable(body))
  variable(body)
  check(body.byte() === 12)
  const charset = body.short(true)
  body.take(4)
  const type = body.byte()
  const flags = body.short(true)
  body.take(3)
  body.done()
  const binary =
    type === 16 || type === 255 || (charset === 63 && (type === 15 || (type >= 249 && type <= 254)))
  return { name, type, unsigned: (flags & 32) !== 0, binary }
}

function mysqlTime(body: Reader, type: number) {
  const n = body.byte()
  const pad = (value: number, length = 2) => String(value).padStart(length, '0')
  let result = ''
  let hours: number
  if (type === 11) {
    if (!n) return '00:00:00'
    check(n === 8 || n === 12)
    const sign = body.byte()
    check(sign <= 1)
    if (sign) result = '-'
    hours = body.int(true) * 24 + body.byte()
  } else {
    const date = type === 10
    if (!n) return date ? '0000-00-00' : '0000-00-00 00:00:00'
    check(n === 4 || (!date && (n === 7 || n === 11)))
    result = [pad(body.short(true), 4), pad(body.byte()), pad(body.byte())].join('-')
    if (date) return result
    if (n === 4) return result + ' 00:00:00'
    result += ' '
    hours = body.byte()
  }
  result += [pad(hours), pad(body.byte()), pad(body.byte())].join(':')
  if (n >= 11) result += '.' + pad(body.int(true), 6)
  return result
}

function mysqlValue(body: Reader, column: MysqlColumn, binaryRow: boolean): string {
  const { type, unsigned } = column
  if (binaryRow) {
    switch (type) {
      case 1:
        return String(unsigned ? body.byte() : body.view(1).getInt8(0))
      case 2:
      case 13:
        return String(unsigned ? body.short(true) : body.view(2).getInt16(0, true))
      case 3:
      case 9:
        return String(unsigned ? body.int(true) : body.view(4).getInt32(0, true))
      case 8:
        return String(
          unsigned ? body.view(8).getBigUint64(0, true) : body.view(8).getBigInt64(0, true),
        )
      case 4:
        return String(body.view(4).getFloat32(0, true))
      case 5:
        return String(body.view(8).getFloat64(0, true))
      case 7:
      case 10:
      case 11:
      case 12:
        return mysqlTime(body, type)
      default:
        check([0, 15, 16, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255].includes(type))
    }
  }
  const data = variable(body)
  return column.binary ? hex(data) : text(data)
}

function mysqlRow(body: Reader, columns: MysqlColumn[], binary: boolean) {
  let nulls: Uint8Array | undefined
  if (binary) {
    check(body.byte() === 0)
    nulls = body.take(Math.ceil((columns.length + 2) / 8))
    check((nulls[0] & 3) === 0)
    const used = (columns.length + 2) % 8
    if (used) check(nulls[nulls.length - 1] >> used === 0)
  }
  const fields = columns.map((column, index) => {
    const bit = index + 2
    if (nulls) {
      if (nulls[bit >> 3] & (1 << (bit % 8))) return 'NULL'
    } else if (body.next === 0xfb) {
      body.byte()
      return 'NULL'
    }
    return mysqlValue(body, column, binary)
  })
  body.done()
  return fields.join('\t')
}

function mysqlError(body: Reader) {
  check(body.byte() === 0xff)
  const code = body.short(true)
  const state = body.left && body.next === 35 ? utf8.decode(body.take(6)) : ''
  return ['ERROR', code, state, text(body.take(body.left))].join(' ')
}

function mysqlStatus(body: Reader) {
  const tag = body.byte()
  if (tag === 0xfe && body.left === 4) {
    const warnings = body.short(true)
    return 'status=' + body.short(true) + ' warnings=' + warnings
  }
  check(tag === 0 || tag === 0xfe)
  const affected = lengthEncoded(body)
  const insert = lengthEncoded(body)
  const status = body.short(true)
  const warnings = body.short(true)
  const info = body.left ? ' ' + text(body.take(body.left)) : ''
  return `OK affected_rows=${affected} insert_id=${insert} status=${status} warnings=${warnings}${info}`
}

function mysql(stream: Reader, execute?: boolean) {
  const output: string[] = []
  let sequence = 1
  function packet() {
    const length = stream.short(true) + stream.byte() * 65536
    check(length > 0 && length !== 0xffffff && stream.byte() === sequence)
    sequence = (sequence + 1) & 255
    return new Reader(stream.take(length))
  }
  function metadata(count: number) {
    const columns: MysqlColumn[] = []
    for (let i = 0; i < count; i++) columns.push(mysqlColumn(packet()))
    // Classic EOF after metadata is omitted with CLIENT_DEPRECATE_EOF.
    if (count && stream.left >= 9 && stream.next === 5) {
      const start = stream.bytes.length - stream.left
      if (
        stream.bytes[start + 1] === 0 &&
        stream.bytes[start + 2] === 0 &&
        stream.bytes[start + 4] === 0xfe
      ) {
        mysqlStatus(packet())
      }
    }
    return columns
  }
  while (stream.left) {
    if (stream.left >= 4 && stream.bytes[stream.bytes.length - stream.left + 3] === 1) sequence = 1
    const head = packet()
    if (head.next === 0xff) {
      output.push(mysqlError(head))
    } else if (head.next === 0 && head.left === 12 && head.bytes[9] === 0) {
      head.byte()
      const id = head.int(true)
      const count = head.short(true)
      const params = head.short(true)
      head.byte()
      const warnings = head.short(true)
      output.push(
        `PREPARE stmt_id=${id} parameters=${params} columns=${count} warnings=${warnings}`,
      )
      if (params)
        output.push(
          'Parameters\t' +
            metadata(params)
              .map((c) => c.name)
              .join('\t'),
        )
      if (count)
        output.push(
          metadata(count)
            .map((c) => c.name)
            .join('\t'),
        )
    } else if (head.next === 0 || head.next === 0xfe) {
      output.push(mysqlStatus(head))
    } else {
      const count = Number(lengthEncoded(head))
      check(count > 0 && count <= stream.left / 4)
      head.done()
      const columns = metadata(count)
      output.push(columns.map((c) => c.name).join('\t'))
      let rows = 0
      let binary = execute
      while (true) {
        const body = packet()
        if (body.next === 0xff) {
          output.push(mysqlError(body))
          break
        }
        if (body.next === 0xfe) {
          output.push('ROW_COUNT ' + rows + ' ' + mysqlStatus(body))
          break
        }
        // Session streams may combine query and execute results. A zero
        // byte also starts an empty text field, so validate the complete row.
        if (binary === undefined) {
          binary = false
          if (body.next === 0) {
            try {
              mysqlRow(new Reader(body.bytes), columns, false)
            } catch {
              binary = true
            }
          }
        }
        output.push(mysqlRow(body, columns, binary))
        rows++
      }
    }
  }
  return output.join('\n')
}

export function decodeDatabase(
  protocol: 'mysql' | 'postgres',
  data: Uint8Array,
  columns?: Uint8Array,
  execute?: boolean,
): string {
  check(data.length > 0)
  const stream = new Reader(data)
  return protocol === 'mysql' ? mysql(stream, execute) : postgres(stream, columns)
}
