import { onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError, type ApplicationDetail } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'

function delay(signal: AbortSignal) {
  return new Promise<void>((resolve) => {
    function done() {
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', resume)
      signal.removeEventListener('abort', done)
      resolve()
    }
    function resume() {
      if (!document.hidden) done()
    }
    const timer = window.setTimeout(resume, 900)
    document.addEventListener('visibilitychange', resume)
    signal.addEventListener('abort', done, { once: true })
  })
}

export function isInteractiveSshConfig(
  config?: Record<string, unknown>,
  hasTotpBinding = false,
): boolean {
  if (hasTotpBinding) return true
  const mode = config?.interactive_auth
  return typeof mode === 'string' && mode !== 'off' && mode !== ''
}

export function useSshCheck() {
  const pending = ref<{ challenge?: string }>()
  let active: AbortController | undefined

  function cancelCheck() {
    active?.abort()
    active = undefined
    pending.value = undefined
  }
  onBeforeUnmount(cancelCheck)
  watch(
    () => [authState.authenticated, authState.user?.subject, authState.user?.id] as const,
    cancelCheck,
  )

  async function checkConnection(
    slug: string,
    id: string,
    config?: Record<string, unknown>,
    expectedVersion?: number,
    hasTotpBinding = false,
  ): Promise<ApplicationDetail> {
    cancelCheck()
    if (!isInteractiveSshConfig(config, hasTotpBinding)) {
      return api.checkApplication(slug, id)
    }
    const controller = new AbortController()
    active = controller
    const { signal } = controller
    pending.value = {}
    let checkId: string | undefined
    try {
      let check = await api.startSshCheck(slug, id)
      checkId = check.check_id
      while (check.status === 'pending' && !signal.aborted) {
        pending.value = { challenge: check.challenge_id }
        await delay(signal)
        if (signal.aborted) break
        check = await api.getSshCheck(slug, id, checkId, signal)
      }
      signal.throwIfAborted()
      checkId = undefined
      const detail = await api.getApplication(slug, id)
      signal.throwIfAborted()
      if (
        (expectedVersion !== undefined && detail.config_version !== expectedVersion) ||
        detail.id !== id
      ) {
        throw new ApiError(
          'CONFLICT',
          t('Application changed during verification. Check it again.'),
          409,
        )
      }
      const state = detail.connection_state
      if (
        check.status !== 'succeeded' ||
        state.state !== 'connected' ||
        state.checked_config_version !== detail.config_version
      ) {
        const failure =
          state.state === 'failed' && state.checked_config_version === detail.config_version
            ? state
            : undefined
        throw new ApiError(
          'SSH_CHECK_FAILED',
          failure?.message || check.message || t('Connection check failed.'),
          502,
          undefined,
          { connection: failure?.connection },
        )
      }
      return detail
    } catch (cause) {
      if (signal.aborted) throw new ApiError('CANCELLED', t('Connection check cancelled.'), 400)
      throw cause
    } finally {
      if (active === controller) {
        pending.value = undefined
        active = undefined
      }
      if (checkId) void api.cancelSshCheck(slug, id, checkId).catch(() => {})
    }
  }
  return { pending, cancelCheck, checkConnection }
}
