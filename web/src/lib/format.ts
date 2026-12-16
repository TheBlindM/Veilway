const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB'] as const

export function formatBytes(
  bytes: number | null | undefined,
  options?: { compact?: boolean; fallback?: string },
): string {
  const fallback = options?.fallback ?? '--'
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return fallback
  }

  const wholeBytes = Math.round(bytes)
  if (wholeBytes < 1024) {
    return `${wholeBytes} B`
  }

  const compact = options?.compact ?? false
  let unit = 0
  let value = bytes
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024
    unit += 1
  }

  const decimalsFor = (v: number) => (compact ? (v >= 10 ? 0 : 1) : v >= 100 ? 0 : 1)
  let decimals = decimalsFor(value)
  let factor = 10 ** decimals
  let rounded = Math.round(value * factor) / factor
  if (rounded >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024
    unit += 1
    decimals = decimalsFor(value)
    factor = 10 ** decimals
    rounded = Math.round(value * factor) / factor
  }
  decimals = decimalsFor(rounded)

  if (decimals === 0) {
    return `${Math.round(rounded)} ${BYTE_UNITS[unit]}`
  }
  const formatted = rounded.toFixed(1)
  if (!compact && rounded >= 10 && formatted.endsWith('.0')) {
    return `${formatted.slice(0, -2)} ${BYTE_UNITS[unit]}`
  }
  return `${formatted} ${BYTE_UNITS[unit]}`
}

export function formatCompactBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  return formatBytes(bytes, { compact: true, fallback: '0 B' })
}

export function formatDuration(ms: number | null | undefined, fallback = '--'): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) {
    return fallback
  }

  const roundedMs = Math.round(ms)
  if (roundedMs < 1000) {
    return `${roundedMs} ms`
  }

  if (ms < 60_000) {
    const tenths = Math.round(ms / 100)
    if (tenths < 600) {
      const sec = (tenths / 10).toFixed(1).replace(/\.0$/, '')
      return `${sec} s`
    }
  }

  const totalSeconds = Math.round(ms / 1000)
  if (totalSeconds < 3600) {
    const minutes = Math.floor(totalSeconds / 60)
    const seconds = totalSeconds % 60
    return `${minutes}m ${String(seconds).padStart(2, '0')}s`
  }

  if (totalSeconds < 86_400) {
    const hours = Math.floor(totalSeconds / 3600)
    const minutes = Math.floor((totalSeconds % 3600) / 60)
    return `${hours}h ${String(minutes).padStart(2, '0')}m`
  }

  const days = Math.floor(totalSeconds / 86_400)
  const hours = Math.floor((totalSeconds % 86_400) / 3600)
  return `${days}d ${String(hours).padStart(2, '0')}h`
}
