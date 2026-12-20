import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])

describe('open-source README visual assets', () => {
  it.each([
    'overview-live-feed.png',
    'application-secretless-policy.png',
    'session-timeline-replay.png',
  ])('ships high-resolution 2880x1800 PNG asset %s', (filename) => {
    const assetPath = resolve(import.meta.dirname, '../../../docs/assets', filename)
    const header = readFileSync(assetPath).subarray(0, 24)
    expect(header.subarray(0, 8).equals(PNG_SIGNATURE)).toBe(true)
    expect(header.subarray(12, 16).toString('ascii')).toBe('IHDR')
    expect(header.readUInt32BE(16)).toBe(2880)
    expect(header.readUInt32BE(20)).toBe(1800)
  })
})
