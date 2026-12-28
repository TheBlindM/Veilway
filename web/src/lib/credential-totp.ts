import type { CredentialData } from './api'

type TotpMaterial = Extract<CredentialData, { type: 'totp' }>

// Return only the setup key and generation parameters. Labels and issuer names
// from the user's authenticator must never become visible credential metadata.
export function totpMaterial(
  input: string,
  algorithm = 'SHA1',
  digits = '6',
  period: string | number = 30,
): TotpMaterial | null {
  let secret = input.trim()
  if (/^otpauth:/i.test(secret)) {
    try {
      const uri = new URL(secret)
      if (
        uri.hostname.toLowerCase() !== 'totp' ||
        uri.username ||
        uri.password ||
        uri.port ||
        uri.hash
      )
        return null
      const query = uri.searchParams
      for (const param of ['secret', 'algorithm', 'digits', 'period']) {
        if (query.getAll(param).length > 1) return null
      }
      secret = query.get('secret') ?? ''
      algorithm = (query.get('algorithm') ?? 'SHA1').toUpperCase()
      digits = query.get('digits') ?? '6'
      period = query.get('period') ?? '30'
      if (!/^\d+$/.test(period) || query.has('counter')) return null
    } catch {
      return null
    }
  }
  if (algorithm !== 'SHA1' && algorithm !== 'SHA256' && algorithm !== 'SHA512') return null
  if (digits !== '6' && digits !== '8') return null
  const seconds = Number(period)
  if (!Number.isInteger(seconds) || seconds < 15 || seconds > 120) return null
  if (secret.length > 512 || /[^A-Za-z2-7= \t\r\n]/.test(secret)) return null
  const normalized = secret.replace(/\s/g, '').toUpperCase()
  const key = normalized.replace(/=+$/, '')
  if (!/^[A-Z2-7]{16,205}$/.test(key)) return null
  // In Base32 the last symbol can have up to four unused bits, all zero.
  const unused = (key.length * 5) % 8
  const last = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(key[key.length - 1])
  if (unused > 4 || last % 2 ** unused !== 0) return null
  if (key !== normalized && normalized.length !== Math.ceil(key.length / 8) * 8) return null
  return { type: 'totp', secret: key, algorithm, digits: digits === '6' ? 6 : 8, period: seconds }
}

// Read the local file directly. A QR code's contents are data, never a URL to open.
export async function readTotpImage(file: File): Promise<TotpMaterial | null> {
  if (file.size > 5 * 1024 * 1024 || !['image/png', 'image/jpeg', 'image/webp'].includes(file.type))
    return null
  const { default: decode } = await import('jsqr')
  const image = await createImageBitmap(file)
  const canvas = document.createElement('canvas')
  try {
    const scale = Math.min(1, 2048 / Math.max(image.width, image.height))
    canvas.width = Math.round(image.width * scale)
    canvas.height = Math.round(image.height * scale)
    const context = canvas.getContext('2d')
    if (!context) return null
    context.fillStyle = '#fff'
    context.fillRect(0, 0, canvas.width, canvas.height)
    context.drawImage(image, 0, 0, canvas.width, canvas.height)
    const pixels = context.getImageData(0, 0, canvas.width, canvas.height)
    const uri = decode(pixels.data, pixels.width, pixels.height)?.data
    return uri && /^otpauth:/i.test(uri) ? totpMaterial(uri) : null
  } finally {
    image.close()
    canvas.width = 0
  }
}
