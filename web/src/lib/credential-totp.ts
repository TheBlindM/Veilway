export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512'
export type TotpDigits = 6 | 7 | 8

export interface ParsedTotpMaterial {
  secret: string
  algorithm: TotpAlgorithm
  digits: TotpDigits
  period: number
  issuer?: string
  label?: string
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

/**
 * Validate and normalize a Base32 setup key using strict RFC 4648 rules
 * (matching `veilway_domain::decode_totp_credential` bit-for-bit).
 */
export function normalizeBase32TotpSecret(raw: string): string {
  const compact = raw.replace(/[\s-]+/g, '').toUpperCase()
  if (!compact) {
    throw new Error('TOTP setup key or otpauth:// URI is required.')
  }
  const firstPad = compact.indexOf('=')
  if (firstPad >= 0) {
    const padTail = compact.slice(firstPad)
    if (!/^=+$/.test(padTail) || compact.length % 8 !== 0) {
      throw new Error('TOTP secret must be valid Base32.')
    }
  }
  const unpadded = firstPad >= 0 ? compact.slice(0, firstPad) : compact
  if (!unpadded) {
    throw new Error('TOTP setup key or otpauth:// URI is required.')
  }
  if (unpadded.length < 16 || unpadded.length > 205) {
    throw new Error('TOTP secret must contain between 16 and 205 Base32 characters.')
  }
  const rem = unpadded.length % 8
  if (![0, 2, 4, 5, 7].includes(rem)) {
    throw new Error('TOTP secret must be valid Base32.')
  }

  let acc = 0
  let bits = 0
  let decodedBytes = 0
  for (let i = 0; i < unpadded.length; i++) {
    const val = BASE32_ALPHABET.indexOf(unpadded[i]!)
    if (val < 0) {
      throw new Error('TOTP secret must be valid Base32.')
    }
    acc = ((acc << 5) | val) & 0xffff
    bits += 5
    if (bits >= 8) {
      bits -= 8
      decodedBytes++
    }
  }
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) {
    throw new Error('TOTP secret must be valid Base32.')
  }
  if (decodedBytes === 0 || decodedBytes > 512) {
    throw new Error('TOTP secret length is invalid.')
  }
  return unpadded
}

function parseAlgorithm(raw: string | null | undefined, fallback: TotpAlgorithm): TotpAlgorithm {
  if (!raw || !raw.trim()) return fallback
  const upper = raw.trim().toUpperCase()
  if (upper === 'SHA1' || upper === 'SHA256' || upper === 'SHA512') {
    return upper
  }
  throw new Error('TOTP algorithm must be SHA1, SHA256, or SHA512.')
}

function parseDigits(raw: string | number | null | undefined, fallback: TotpDigits): TotpDigits {
  if (raw === null || raw === undefined || String(raw).trim() === '') return fallback
  const num = Number(raw)
  if (num === 6 || num === 7 || num === 8) return num
  throw new Error('TOTP digits must be 6, 7, or 8.')
}

function parsePeriod(raw: string | number | null | undefined, fallback: number): number {
  if (raw === null || raw === undefined || String(raw).trim() === '') return fallback
  const num = Number(raw)
  if (Number.isInteger(num) && num >= 15 && num <= 120) return num
  throw new Error('TOTP period must be between 15 and 120 seconds.')
}

export function tryParseOtpauthUri(raw: string): ParsedTotpMaterial | null {
  const trimmed = raw.trim()
  if (!/^otpauth:\/\//i.test(trimmed)) return null
  return parseOtpauthUri(trimmed)
}

export function parseOtpauthUri(raw: string): ParsedTotpMaterial {
  let url: URL
  try {
    url = new URL(raw.trim())
  } catch {
    throw new Error('Invalid otpauth:// URI.')
  }
  if (url.protocol.toLowerCase() !== 'otpauth:') {
    throw new Error('Invalid otpauth:// URI.')
  }
  // Standard `otpauth://totp/<label>?...` places `totp` in `hostname` (or pathname in some engines).
  const authority = (
    url.hostname ||
    url.pathname.replace(/^\/+/, '').split('/')[0] ||
    ''
  ).toLowerCase()
  if (authority !== 'totp') {
    throw new Error('Only otpauth://totp/ URIs are supported.')
  }
  const rawLabel = url.hostname
    ? url.pathname.replace(/^\/+/, '')
    : url.pathname.replace(/^\/+totp\/?/i, '')
  let decodedLabel = ''
  if (rawLabel) {
    try {
      decodedLabel = decodeURIComponent(rawLabel).trim()
    } catch {
      decodedLabel = rawLabel.trim()
    }
  }
  const secretParam = url.searchParams.get('secret')
  if (!secretParam || !secretParam.trim()) {
    throw new Error('otpauth:// URI is missing the secret parameter.')
  }
  const secret = normalizeBase32TotpSecret(secretParam)
  const algorithm = parseAlgorithm(url.searchParams.get('algorithm'), 'SHA1')
  const digits = parseDigits(url.searchParams.get('digits'), 6)
  const period = parsePeriod(url.searchParams.get('period'), 30)
  const issuerParam = url.searchParams.get('issuer')?.trim() || undefined
  const labelPrefixIssuer = decodedLabel.includes(':')
    ? decodedLabel.split(':')[0]?.trim() || undefined
    : undefined
  return {
    secret,
    algorithm,
    digits,
    period,
    issuer: issuerParam || labelPrefixIssuer,
    label: decodedLabel || undefined,
  }
}

export function parseTotpMaterial(input: {
  raw: string
  algorithm?: TotpAlgorithm
  digits?: TotpDigits | number
  period?: number | string
}): ParsedTotpMaterial {
  const trimmed = input.raw.trim()
  if (!trimmed) {
    throw new Error('TOTP setup key or otpauth:// URI is required.')
  }
  if (/^otpauth:\/\//i.test(trimmed)) {
    return parseOtpauthUri(trimmed)
  }
  const secret = normalizeBase32TotpSecret(trimmed)
  const algorithm = parseAlgorithm(input.algorithm, 'SHA1')
  const digits = parseDigits(input.digits, 6)
  const period = parsePeriod(input.period, 30)
  return {
    secret,
    algorithm,
    digits,
    period,
  }
}
