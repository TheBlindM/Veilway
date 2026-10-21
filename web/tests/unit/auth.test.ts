import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, clearToken, getToken, setAuthExpiredHandler, setToken } from '../../src/lib/api'
import { safeRedirect } from '../../src/app/auth'

const failure = (status: number) =>
  new Response(
    JSON.stringify({
      error: {
        code: status === 401 ? 'AUTH_REQUIRED' : 'CAPABILITY_DENIED',
        message: 'Request denied',
      },
    }),
    { status },
  )
beforeEach(() => {
  sessionStorage.clear()
  clearToken()
})
afterEach(() => {
  setAuthExpiredHandler(undefined)
  vi.unstubAllGlobals()
})

describe('session expiration', () => {
  it('clears an expired credential and notifies the app once', async () => {
    setToken('expired')
    const expired = vi.fn()
    setAuthExpiredHandler(expired)
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => failure(401)),
    )
    await expect(api.listWorkspaces()).rejects.toMatchObject({ status: 401 })
    expect(getToken()).toBeNull()
    expect(expired).toHaveBeenCalledTimes(1)
  })
  it('keeps permission denial distinct from authentication expiry', async () => {
    setToken('valid')
    const expired = vi.fn()
    setAuthExpiredHandler(expired)
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => failure(403)),
    )
    await expect(api.listWorkspaces()).rejects.toMatchObject({ status: 403 })
    expect(getToken()).toBe('valid')
    expect(expired).not.toHaveBeenCalled()
  })
  it('does not let a stale unauthorized request expire a new sign-in', async () => {
    let resolve: (value: Response) => void = () => {}
    vi.stubGlobal(
      'fetch',
      vi.fn(
        () =>
          new Promise<Response>((done) => {
            resolve = done
          }),
      ),
    )
    const expired = vi.fn()
    setAuthExpiredHandler(expired)
    setToken('old')
    const request = api.listWorkspaces()
    setToken('new')
    resolve(failure(401))
    await expect(request).rejects.toMatchObject({ status: 401 })
    expect(getToken()).toBe('new')
    expect(expired).not.toHaveBeenCalled()
  })
  it.each([
    'https://example.com',
    '//example.com',
    '/\\example.com',
    '/login?redirect=/login',
    undefined,
  ])('rejects an unsafe or looping return destination: %s', (value) => {
    expect(safeRedirect(value)).toBe('/applications')
  })
  it('retains a valid in-app return destination', () => {
    expect(safeRedirect('/workspaces/team/usage?status=error')).toBe(
      '/workspaces/team/usage?status=error',
    )
  })
})
