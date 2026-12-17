import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { formatDateTime, LOCALE_KEY, setLocale, t } from '../../src/lib/i18n'
import zhCN from '../../src/locales/zh-CN.json'

beforeEach(() => {
  // Node's optional global localStorage can shadow jsdom's implementation.
  const storage = new Map<string, string>()
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  })
})
afterEach(() => {
  vi.restoreAllMocks()
  setLocale('en')
  vi.unstubAllGlobals()
})

describe('console language', () => {
  it('switches messages and document metadata while retaining unknown diagnostics', () => {
    setLocale('zh-CN')
    expect(t('Workspaces')).toBe('工作区')
    expect(t('Standard user')).toBe('普通用户')
    expect(t('No shared spaces yet')).toBe('还没有共享空间')
    expect(document.documentElement.lang).toBe('zh-CN')
    expect(document.title).toBe('Veilway 控制台')
    expect(localStorage.getItem(LOCALE_KEY)).toBe('zh-CN')
    expect(t('SERVER_ERROR: upstream returned 503')).toBe('SERVER_ERROR: upstream returned 503')
    expect(t('Close {title}', { title: 'Payments $& <prod>' })).toBe('关闭Payments $& <prod>')
    setLocale('en')
    expect(t('Workspaces')).toBe('Workspaces')
    expect(t('Close {title}', { title: 'Payments' })).toBe('Close Payments')
    expect(document.documentElement.lang).toBe('en')
  })

  it('continues to switch when preference storage is unavailable', () => {
    vi.spyOn(localStorage, 'setItem').mockImplementation(() => {
      throw new DOMException('Blocked', 'SecurityError')
    })
    expect(() => setLocale('zh-CN')).not.toThrow()
    expect(t('Cancel')).toBe('取消')
    expect(() => setLocale('en')).not.toThrow()
    expect(t('Cancel')).toBe('Cancel')
  })

  it('formats dates in the selected language and handles unavailable timestamps', () => {
    const date = '2026-10-09T08:30:00Z'
    setLocale('zh-CN')
    expect(formatDateTime(date)).toBe(new Date(date).toLocaleString('zh-CN'))
    setLocale('en')
    expect(formatDateTime(date)).toBe(new Date(date).toLocaleString('en'))
    expect(formatDateTime('—')).toBe('—')
  })

  it('retains every interpolation parameter in the translated catalog', () => {
    const parameters = (value: string) =>
      [...value.matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort()
    for (const [english, chinese] of Object.entries(zhCN)) {
      expect(chinese.trim(), english).not.toBe('')
      expect(parameters(chinese), english).toEqual(parameters(english))
    }
  })
})
