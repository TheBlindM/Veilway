import { onBeforeUnmount, ref, type Ref } from 'vue'
import {
  api,
  ApiError,
  type ApplicationDetail,
  type ApplicationPolicy,
  type ApplicationSummary,
  type ApplicationTypeView,
  type Workspace,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import { useSshCheck } from '../ssh/useSshCheck'
import { formatDuration } from '../../lib/format'
import { connectionDiagnostic } from '../../lib/connection-diagnostic'

export type ApplicationSaveOutcome = 'connected' | 'draft' | 'check-failed'

export function useApplications(options: {
  workspace: Ref<Workspace | null | undefined>
  reload: () => Promise<void>
  notify: (message: string, tone?: 'warning') => void
  fail: (message: string) => void
}) {
  const { pending, cancelCheck, checkConnection } = useSshCheck()
  const slug = () => options.workspace.value?.slug ?? ''

  const types = ref<ApplicationTypeView[]>([])
  const directory = ref<ApplicationSummary[]>([])
  const details = ref<Record<string, ApplicationDetail>>({})
  const modalOpen = ref(false)
  const editing = ref<ApplicationDetail | null>(null)
  const busyId = ref('')
  const checkingId = ref('')
  const checkError = ref<{ id: string; message: string } | null>(null)
  let generation = 0

  function setCatalog(catalog: ApplicationTypeView[]) {
    types.value = catalog
  }
  /** Record the page's directory snapshot. It is never fetched here. */
  function setDirectory(rows: ApplicationSummary[]) {
    directory.value = rows
  }
  async function loadDetails(rows: ApplicationSummary[]) {
    const version = ++generation
    const fetched = await Promise.all(
      rows
        .filter((application) => application.type_id !== 'ssh' && !application.shared)
        .map(async (application) => {
          try {
            const detail = await api.getApplication(slug(), application.id)
            return [application.id, detail] as const
          } catch {
            return null
          }
        }),
    )
    if (version !== generation) return
    details.value = Object.fromEntries(fetched.filter((entry) => entry !== null))
  }
  function reset() {
    cancelCheck()
    generation++
    types.value = []
    directory.value = []
    details.value = {}
    modalOpen.value = false
    editing.value = null
    busyId.value = ''
    checkingId.value = ''
    checkError.value = null
  }
  onBeforeUnmount(() => {
    generation++
  })

  function applicationType(application: ApplicationSummary): ApplicationTypeView | undefined {
    const detail = details.value[application.id]
    if (detail && Object.hasOwn(detail, 'application_type'))
      return detail.application_type ?? undefined
    return types.value.find((type) => type.type_id === application.type_id)
  }
  function connectionState(application: ApplicationSummary) {
    if (checkError.value?.id === application.id) return 'failed'
    return (
      details.value[application.id]?.connection_state.state ??
      application.connection_state ??
      'draft'
    )
  }
  function stateLabel(application: ApplicationSummary): string {
    if (!applicationType(application)) return t('Unavailable')
    const state = connectionState(application)
    if (!application.policy.enabled) return t('Paused')
    switch (state) {
      case 'connected': {
        const check = details.value[application.id]?.connection_state
        return check?.state === 'connected' && check.latency_ms !== undefined
          ? formatDuration(check.latency_ms)
          : t('Latency unavailable')
      }
      case 'failed':
        return t('Check failed')
      case 'migrated':
        return t('Migrated')
      case 'unavailable':
        return t('Unavailable')
      default:
        return t('Draft')
    }
  }
  function stateTone(
    application: ApplicationSummary,
  ): 'success' | 'warning' | 'danger' | 'neutral' {
    if (!applicationType(application)) return 'danger'
    if (!application.policy.enabled) return 'neutral'
    const state = connectionState(application)
    if (state === 'connected') return 'success'
    if (state === 'failed' || state === 'unavailable') return 'danger'
    return 'neutral'
  }
  function failureMessage(application: ApplicationSummary): string {
    if (checkError.value?.id === application.id) return checkError.value.message
    const state = details.value[application.id]?.connection_state
    return state?.state === 'failed' ? state.message : ''
  }
  async function edit(application: ApplicationSummary) {
    if (busyId.value) return
    options.fail('')
    busyId.value = application.id
    try {
      editing.value = await api.getApplication(slug(), application.id)
      modalOpen.value = true
    } catch (cause) {
      options.fail(cause instanceof ApiError ? cause.message : t('Failed to load application.'))
    } finally {
      busyId.value = ''
    }
  }
  async function saved(outcome?: ApplicationSaveOutcome) {
    if (outcome === 'check-failed')
      options.notify(t('Application saved. Connection check did not pass.'), 'warning')
    else
      options.notify(
        t(
          outcome === 'connected'
            ? 'Application saved and connection verified.'
            : 'Application saved.',
        ),
      )
    await options.reload()
  }
  async function toggle(application: ApplicationSummary) {
    if (busyId.value) return
    const next: ApplicationPolicy = {
      enabled: !application.policy.enabled,
      max_duration_seconds: application.policy.max_duration_seconds,
    }
    options.fail('')
    busyId.value = application.id
    try {
      await api.setApplicationPolicy(slug(), application.id, next)
      options.notify(
        next.enabled
          ? t('Application enabled.')
          : t('Application disabled; new calls are rejected.'),
      )
      await options.reload()
    } catch (cause) {
      options.fail(cause instanceof ApiError ? cause.message : t('Failed to update application.'))
    } finally {
      busyId.value = ''
    }
  }
  async function check(application: ApplicationSummary) {
    if (busyId.value) return
    const workspace = slug()
    options.notify('')
    options.fail('')
    checkError.value = null
    busyId.value = application.id
    checkingId.value = application.id
    const isCurrent = () => slug() === workspace && checkingId.value === application.id
    try {
      const saved = details.value[application.id]
      const config = saved?.config ?? { interactive_auth: application.interactive_auth }
      const detail = await checkConnection(workspace, application.id, config, saved?.config_version)
      if (!isCurrent()) return
      if (detail.connection_state?.state === 'failed')
        checkError.value = {
          id: application.id,
          message: detail.connection_state.message || t('Connection check failed.'),
        }
      else
        options.notify(
          t(
            config.profile === 'jumpserver'
              ? 'JumpServer login succeeded. Asset access is checked when you connect.'
              : 'Connection check passed.',
          ),
        )
      await options.reload()
    } catch (cause) {
      if (!isCurrent()) return
      await options.reload()
      if (isCurrent()) {
        checkError.value = {
          id: application.id,
          message: (() => {
            const issue = connectionDiagnostic(cause)
            return `${issue.label} ${issue.advice}`
          })(),
        }
      }
    } finally {
      if (isCurrent()) {
        checkingId.value = ''
        busyId.value = ''
      }
    }
  }
  async function remove(application: ApplicationSummary) {
    if (busyId.value) return
    if (
      !window.confirm(
        t(
          application.shared
            ? 'Remove this application from this space? The original application and other shares are kept.'
            : 'Delete this application and its access grants?',
        ),
      )
    )
      return
    options.fail('')
    busyId.value = application.id
    try {
      await api.deleteApplication(slug(), application.id)
      options.notify(
        t(application.shared ? 'Application removed from this space.' : 'Application deleted.'),
      )
      await options.reload()
    } catch (cause) {
      options.fail(cause instanceof ApiError ? cause.message : t('Failed to delete application.'))
    } finally {
      busyId.value = ''
    }
  }

  return {
    types,
    directory,
    details,
    modalOpen,
    editing,
    busyId,
    checkingId,
    pending,
    cancelCheck,
    setCatalog,
    setDirectory,
    loadDetails,
    reset,
    applicationType,
    connectionState,
    stateLabel,
    stateTone,
    failureMessage,
    edit,
    saved,
    toggle,
    check,
    remove,
  }
}
