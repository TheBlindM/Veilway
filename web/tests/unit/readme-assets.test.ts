import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
const GIF_SIGNATURES = ['GIF87a', 'GIF89a']

describe('open-source README visual assets', () => {
  it.each([
    ['docs/assets/overview-live-feed.png', 2880, 1800],
    ['docs/assets/application-secretless-policy.png', 2880, 1800],
    ['docs/assets/session-timeline-replay.png', 2880, 1800],
    ['docs/assets/architecture-zh.png', 2560, 1240],
    ['docs/assets/architecture-en.png', 2560, 1240],
    ['assets/readme/hero.png', 1200, 440],
    ['assets/readme/en/hero.png', 1200, 440],
  ])('ships high-resolution PNG %s (%ix%i)', (relPath, expectedW, expectedH) => {
    const assetPath = resolve(import.meta.dirname, '../../..', relPath)
    const header = readFileSync(assetPath).subarray(0, 24)
    expect(header.subarray(0, 8).equals(PNG_SIGNATURE)).toBe(true)
    expect(header.subarray(12, 16).toString('ascii')).toBe('IHDR')
    expect(header.readUInt32BE(16)).toBe(expectedW)
    expect(header.readUInt32BE(20)).toBe(expectedH)
  })

  it.each([
    ['assets/readme/hero.gif', 1200, 440],
    ['assets/readme/en/hero.gif', 1200, 440],
  ])('ships GitHub-safe animated GIF hero %s (%ix%i, < 2 MB)', (relPath, expectedW, expectedH) => {
    const assetPath = resolve(import.meta.dirname, '../../..', relPath)
    const bytes = readFileSync(assetPath)
    expect(GIF_SIGNATURES).toContain(bytes.subarray(0, 6).toString('ascii'))
    expect(bytes.readUInt16LE(6)).toBe(expectedW)
    expect(bytes.readUInt16LE(8)).toBe(expectedH)
    expect(bytes.byteLength).toBeLessThan(2 * 1024 * 1024)
  })
})
