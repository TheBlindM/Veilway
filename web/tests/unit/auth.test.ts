import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, clearSession, establishLocalSession, setAuthExpiredHandler } from '../../src/lib/api'
import { authState, captureAuthentication } from '../../src/lib/auth-session'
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
  clearSession()
})
afterEach(() => {
  setAuthExpiredHandler(undefined)
  vi.unstubAllGlobals()
})

describe('session expiration', () => {
  it('clears an expired credential and notifies the app once', async () => {
    establishLocalSession('expired')
    const expired = vi.fn()
    setAuthExpiredHandler(expired)
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => failure(401)),
    )
    await expect(api.listWorkspaces()).rejects.toMatchObject({ status: 401 })
    expect(authState.authenticated).toBe(false)
    expect(captureAuthentication('POST').headers['X-CSRF-Token']).toBeUndefined()
    expect(expired).toHaveBeenCalledTimes(1)
  })
  it('keeps permission denial distinct from authentication expiry', async () => {
    establishLocalSession('valid')
    const expired = vi.fn()
    setAuthExpiredHandler(expired)
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => failure(403)),
    )
    await expect(api.listWorkspaces()).rejects.toMatchObject({ status: 403 })
    expect(authState.authenticated).toBe(true)
    expect(captureAuthentication('POST').headers['X-CSRF-Token']).toBe('valid')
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
    establishLocalSession('old')
    const request = api.listWorkspaces()
    establishLocalSession('new')
    resolve(failure(401))
    await expect(request).rejects.toMatchObject({ status: 401 })
    expect(authState.authenticated).toBe(true)
    expect(captureAuthentication('POST').headers['X-CSRF-Token']).toBe('new')
    expect(expired).not.toHaveBeenCalled()
  })
  it.each([
    'https://example.com',
    '//example.com',
    '/\\example.com',
    '/login?redirect=/login',
    undefined,
  ])('rejects an unsafe or looping return destination: %s', (value) => {
    expect(safeRedirect(value)).toBe('/overview')
  })
  it('retains a valid in-app return destination', () => {
    expect(safeRedirect('/workspaces/team/usage?status=error')).toBe(
      '/workspaces/team/usage?status=error',
    )
  })
})
