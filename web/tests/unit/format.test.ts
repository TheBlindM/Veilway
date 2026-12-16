import { describe, expect, it } from 'vitest'
import { formatBytes, formatCompactBytes, formatDuration } from '../../src/lib/format'

describe('formatDuration', () => {
  it('returns fallback for missing or invalid values', () => {
    expect(formatDuration(null)).toBe('--')
    expect(formatDuration(undefined)).toBe('--')
    expect(formatDuration(-1)).toBe('--')
    expect(formatDuration(Number.NaN)).toBe('--')
    expect(formatDuration(null, '0 ms')).toBe('0 ms')
  })

  it('scales automatically across ms, seconds, minutes, hours, and days', () => {
    expect(formatDuration(0)).toBe('0 ms')
    expect(formatDuration(42)).toBe('42 ms')
    expect(formatDuration(999.4)).toBe('999 ms')
    expect(formatDuration(999.6)).toBe('1 s')
    expect(formatDuration(1000)).toBe('1 s')
    expect(formatDuration(1800)).toBe('1.8 s')
    expect(formatDuration(7227)).toBe('7.2 s')
    expect(formatDuration(59_000)).toBe('59 s')
    expect(formatDuration(59_960)).toBe('1m 00s')
    expect(formatDuration(60_000)).toBe('1m 00s')
    expect(formatDuration(214_218)).toBe('3m 34s')
    expect(formatDuration(3_600_000)).toBe('1h 00m')
    expect(formatDuration(5_430_000)).toBe('1h 30m')
    expect(formatDuration(90_000_000)).toBe('1d 01h')
  })
})

describe('formatBytes & formatCompactBytes', () => {
  it('returns fallback for missing or invalid values', () => {
    expect(formatBytes(null)).toBe('--')
    expect(formatBytes(undefined)).toBe('--')
    expect(formatBytes(-5)).toBe('--')
    expect(formatCompactBytes(0)).toBe('0 B')
    expect(formatCompactBytes(-10)).toBe('0 B')
    expect(formatCompactBytes(Number.NaN)).toBe('0 B')
  })

  it('scales automatically across B, KB, MB, GB, and TB without awkward boundary jumps', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(564)).toBe('564 B')
    expect(formatBytes(1023.6)).toBe('1.0 KB')
    expect(formatBytes(4096)).toBe('4.0 KB')
    expect(formatBytes(11 * 1024)).toBe('11 KB')
    expect(formatBytes(15.5 * 1024)).toBe('15.5 KB')
    expect(formatBytes(256.4 * 1024)).toBe('256 KB')
    expect(formatBytes(1023.96 * 1024)).toBe('1.0 MB')
    expect(formatBytes(2.5 * 1024 ** 2)).toBe('2.5 MB')
    expect(formatBytes(3.2 * 1024 ** 3)).toBe('3.2 GB')
    expect(formatBytes(1.8 * 1024 ** 4)).toBe('1.8 TB')

    expect(formatCompactBytes(512)).toBe('512 B')
    expect(formatCompactBytes(2560)).toBe('2.5 KB')
    expect(formatCompactBytes(10200)).toBe('10 KB')
    expect(formatCompactBytes(11 * 1024)).toBe('11 KB')
    expect(formatCompactBytes(18.6 * 1024 ** 2)).toBe('19 MB')
    expect(formatCompactBytes(4.5 * 1024 ** 3)).toBe('4.5 GB')
    expect(formatCompactBytes(12.4 * 1024 ** 4)).toBe('12 TB')
  })
})
