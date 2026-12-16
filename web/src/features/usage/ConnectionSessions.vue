<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  ALL_SCOPES_VALUE,
  personalWorkspace,
  workspaceScopeLabel,
  workspaceState,
  type WithScope,
} from '../../app/workspace'
import {
  api,
  ApiError,
  type ConnectionAuditRecord,
  type SessionActivityEvent,
  type SessionRecordingSummary,
} from '../../lib/api'
import { collectPagesUpTo, mergeScopedRecords } from './scoped-logs'
import { clientLabel } from '../../lib/audit-display'
import { formatBytes, formatDuration } from '../../lib/format'
import { formatDateTime, t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import TerminalReplayPlayer from './TerminalReplayPlayer.vue'
import SessionRecordingPolicyModal from './SessionRecordingPolicyModal.vue'

type ScopedConnectionRecord = WithScope<ConnectionAuditRecord>

const props = defineProps<{ scope: string; initialApplication?: string }>()
const records = ref<ScopedConnectionRecord[]>([])
const application = ref(props.initialApplication ?? '')
let consumedInitialApplication = false
const protocol = ref('')
const status = ref('')
const range = ref('')
const offset = ref(0)
const hasMore = ref(false)
const pageSize = 30
const loading = ref(false)
const error = ref('')
let generation = 0

// Detail drawer state
const policyOpen = ref(false)
const selectedSession = ref<ScopedConnectionRecord | null>(null)
const selectedSessionScope = ref('')
const detailRecord = ref<ConnectionAuditRecord | null>(null)
const detailTab = ref<'activities' | 'replay'>('activities')
const activities = ref<SessionActivityEvent[]>([])
const activitiesTotal = ref(0)
const activitiesLoading = ref(false)
const activitiesError = ref('')
const activitySearch = ref('')
const activeRecordingId = ref<string | null>(null)
const copiedConnectionId = ref(false)
let copyTimer: ReturnType<typeof setTimeout> | undefined
let detailGen = 0

async function copyConnectionId(id: string) {
  try {
    await navigator.clipboard.writeText(id)
    copiedConnectionId.value = true
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copiedConnectionId.value = false
    }, 2000)
  } catch {
    copiedConnectionId.value = false
  }
}

function formatDeviceDisplay(record: ConnectionAuditRecord): string {
  return [
    record.context.device_name || shortId(record.device_id),
    clientLabel(record.context.client_type),
  ]
    .filter(Boolean)
    .join(' · ')
}

onBeforeUnmount(() => {
  if (copyTimer) clearTimeout(copyTimer)
})

const drawerOpen = computed({
  get: () => selectedSession.value !== null,
  set: (value: boolean) => {
    if (!value) {
      selectedSession.value = null
      selectedSessionScope.value = ''
      detailRecord.value = null
      activities.value = []
      activitiesError.value = ''
      activeRecordingId.value = null
    }
  },
})

const terminalRecordings = computed<SessionRecordingSummary[]>(() =>
  (detailRecord.value?.recordings ?? []).filter((rec) => rec.kind === 'terminal'),
)

const effectiveActivityCount = computed(() =>
  Math.max(detailRecord.value?.activity_count ?? 0, activitiesTotal.value),
)

const effectiveRecordingBytes = computed(() => {
  const fromSummaries = (detailRecord.value?.recordings ?? []).reduce(
    (sum, rec) => sum + (rec.size_bytes || 0),
    0,
  )
  return Math.max(detailRecord.value?.recording_bytes ?? 0, fromSummaries)
})

const filteredActivities = computed(() => {
  const q = activitySearch.value.trim().toLowerCase()
  if (!q) return activities.value
  return activities.value.filter((event) => activitySummary(event).toLowerCase().includes(q))
})

const applicationOptions = ref(new Map<string, string>())
const appOptions = computed(() => {
  const entries = new Map(applicationOptions.value)
  if (application.value && !entries.has(application.value)) {
    entries.set(application.value, application.value)
  }
  return [
    { value: '', label: t('All applications') },
    ...[...entries].map(([value, label]) => ({ value, label })),
  ]
})

async function load() {
  const attempt = ++generation
  loading.value = true
  error.value = ''
  const baseFilter: Record<string, string | number> = {
    ...(application.value && { application_id: application.value }),
    ...(protocol.value && { protocol: protocol.value }),
    ...(status.value && { status: status.value }),
    ...(range.value && { since: Math.floor(Date.now() / 1000) - Number(range.value) }),
  }
  try {
    if (props.scope === ALL_SCOPES_VALUE) {
      const scopes = workspaceState.workspaces
      if (!scopes.length) {
        records.value = []
        hasMore.value = false
        return
      }
      const personalSlug = personalWorkspace.value?.slug
      const needed = offset.value + pageSize + 1
      const perScope = await Promise.all(
        scopes.map(async (workspace) => {
          const result = await collectPagesUpTo(needed, async (limit, nextOffset) => ({
            items: await api.listConnectionSessions(workspace.slug, {
              ...baseFilter,
              limit,
              offset: nextOffset,
            }),
          }))
          const label = workspaceScopeLabel(workspace, scopes, personalSlug)
          return result.items.map<ScopedConnectionRecord>((item) => ({
            ...item,
            workspaceSlug: workspace.slug,
            scopeLabel: label,
          }))
        }),
      )
      if (attempt !== generation) return
      const merged = mergeScopedRecords(
        perScope,
        (record) => record.context.connection.id,
        (record) => Date.parse(record.started_at) || 0,
      )
      for (const record of merged) {
        const appId = record.context.application_id
        if (appId) applicationOptions.value.set(appId, record.context.application_name || appId)
      }
      hasMore.value = merged.length > offset.value + pageSize
      records.value = merged.slice(offset.value, offset.value + pageSize)
      return
    }

    if (!props.scope) {
      records.value = []
      hasMore.value = false
      return
    }
    const data = await api.listConnectionSessions(props.scope, {
      ...baseFilter,
      limit: pageSize,
      offset: offset.value,
    })
    if (attempt !== generation) return
    records.value = data.map((record) => ({ ...record, workspaceSlug: props.scope }))
    hasMore.value = data.length === pageSize
    for (const record of data) {
      const id = record.context.application_id
      if (id) applicationOptions.value.set(id, record.context.application_name || id)
    }
  } catch (cause) {
    if (attempt === generation) {
      error.value = cause instanceof ApiError ? cause.message : t('Unable to load connections.')
    }
  } finally {
    if (attempt === generation) loading.value = false
  }
}

async function inspectSession(record: ScopedConnectionRecord) {
  const sessionScope = record.workspaceSlug || props.scope
  selectedSession.value = record
  selectedSessionScope.value = sessionScope
  detailRecord.value = record
  detailTab.value = 'activities'
  activitySearch.value = ''
  activeRecordingId.value = null
  activities.value = []
  activitiesTotal.value = 0
  activitiesError.value = ''
  const gen = ++detailGen
  activitiesLoading.value = true
  const sessionId = record.context.connection.id
  try {
    const [full, actPage] = await Promise.all([
      api.getConnectionSession(sessionScope, sessionId),
      api.listConnectionSessionActivities(sessionScope, sessionId, { limit: 200 }).catch((err) => {
        if (err instanceof ApiError && err.status === 403) {
          throw err
        }
        return null
      }),
    ])
    if (gen !== detailGen) return
    detailRecord.value = full
    const firstTerm = (full.recordings ?? []).find((rec) => rec.kind === 'terminal')
    if (firstTerm) {
      activeRecordingId.value = firstTerm.id
    }
    if (actPage) {
      activities.value = actPage.events
      activitiesTotal.value = actPage.total
    }
    if ((!actPage || actPage.total === 0) && firstTerm) {
      detailTab.value = 'replay'
    }
  } catch (cause) {
    if (gen !== detailGen) return
    activitiesError.value =
      cause instanceof ApiError && cause.status === 403
        ? t('The workspace owner has restricted access to session recordings.')
        : cause instanceof ApiError
          ? cause.message
          : t('Unable to load session activity.')
  } finally {
    if (gen === detailGen) activitiesLoading.value = false
  }
}

function openTerminalReplay(recordingId: string) {
  activeRecordingId.value = recordingId
  detailTab.value = 'replay'
}

watch(
  [
    () => props.scope,
    () =>
      props.scope === ALL_SCOPES_VALUE
        ? workspaceState.workspaces.map((workspace) => workspace.slug).join(',')
        : '',
  ],
  () => {
    generation++
    records.value = []
    hasMore.value = false
    applicationOptions.value.clear()
    application.value =
      !consumedInitialApplication && props.initialApplication ? props.initialApplication : ''
    consumedInitialApplication = true
    offset.value = 0
    void load()
  },
  { immediate: true },
)

defineExpose({ load, loading })

watch([application, protocol, status, range], () => {
  offset.value = 0
  void load()
})

function movePage(direction: number) {
  offset.value += direction * pageSize
  void load()
}

function statusLabel(record: ConnectionAuditRecord) {
  if (record.status === 'active') return t('In progress')
  if (record.status === 'closed') return t('Closed')
  if (record.status === 'failed') return t('Connection failed')
  return t('End not recorded')
}

function protocolBadge(record: ConnectionAuditRecord): string {
  const proto = record.protocol || record.context.application_type?.replace(/-tunnel$/, '') || 'tcp'
  return proto.toUpperCase()
}

function activityKindLabel(event: SessionActivityEvent): string {
  switch (event.kind) {
    case 'mysql_query':
      return 'SQL'
    case 'mysql_init_db':
      return 'USE DB'
    case 'mysql_stmt_prepare':
      return 'PREPARE'
    case 'mysql_stmt_execute':
      return `EXEC #${event.stmt_id}`
    case 'mysql_stmt_close':
      return `CLOSE #${event.stmt_id}`
    case 'mysql_reset_connection':
      return 'RESET'
    case 'postgres_query':
      return 'SQL'
    case 'postgres_parse':
      return 'PARSE'
    case 'postgres_execute':
      return 'EXECUTE'
    case 'postgres_close':
      return 'CLOSE'
    case 'redis_command':
      return event.command
    case 'http_request':
      return event.method
    case 'ssh_exec':
      return 'SSH EXEC'
    case 'ssh_shell':
      return 'SSH SHELL'
    case 'ssh_subsystem':
      return `SSH ${event.name.toUpperCase()}`
    case 'ssh_forwarding':
      return `FWD ${event.direction.toUpperCase()}`
    case 'observer_degraded':
      return 'DEGRADED'
  }
}

function activitySummary(event: SessionActivityEvent): string {
  switch (event.kind) {
    case 'mysql_query':
    case 'postgres_query':
      return event.sql
    case 'mysql_init_db':
      return `USE ${event.database}`
    case 'mysql_stmt_prepare':
      return event.sql
    case 'mysql_stmt_execute':
      return event.sql || `statement #${event.stmt_id}`
    case 'mysql_stmt_close':
      return `Close prepared statement #${event.stmt_id}`
    case 'mysql_reset_connection':
      return 'Reset connection state'
    case 'postgres_parse':
      return `${event.statement_name || '(unnamed)'}: ${event.sql}`
    case 'postgres_execute':
      return event.sql || `portal ${event.portal_name || '(unnamed)'}`
    case 'postgres_close':
      return `Close ${event.target_kind} ${event.name || '(unnamed)'}`
    case 'redis_command':
      return event.preview
    case 'http_request':
      return `${event.method} ${event.path}`
    case 'ssh_exec':
      return event.command
    case 'ssh_shell':
      return `Interactive shell (${event.term}, ${event.cols}×${event.rows})`
    case 'ssh_subsystem':
      return `Subsystem ${event.name}`
    case 'ssh_forwarding':
      return `${event.direction} -> ${event.destination}`
    case 'observer_degraded':
      return event.reason
  }
}

function activityMeta(event: SessionActivityEvent): string {
  const parts: string[] = []
  if ('latency_ms' in event && event.latency_ms !== null && event.latency_ms !== undefined) {
    parts.push(formatDuration(event.latency_ms))
  } else if ('duration_ms' in event) {
    parts.push(formatDuration(event.duration_ms))
  }
  if (
    'affected_rows' in event &&
    event.affected_rows !== null &&
    event.affected_rows !== undefined
  ) {
    parts.push(`${event.affected_rows} rows`)
  }
  if ('command_tag' in event && event.command_tag) {
    parts.push(event.command_tag)
  }
  if (event.kind === 'http_request') {
    if (event.status !== null && event.status !== undefined) parts.push(`HTTP ${event.status}`)
    parts.push(`${formatBytes(event.bytes_in)} / ${formatBytes(event.bytes_out)}`)
  }
  if (event.kind === 'ssh_exec' || event.kind === 'ssh_shell' || event.kind === 'ssh_subsystem') {
    if (event.exit_status !== null && event.exit_status !== undefined) {
      parts.push(`exit ${event.exit_status}`)
    } else if (event.exit_signal) {
      parts.push(`SIG${event.exit_signal}`)
    }
  }
  if ('error_code' in event && event.error_code !== null && event.error_code !== undefined) {
    parts.push(`err ${event.error_code}`)
  }
  if ('error_message' in event && event.error_message) {
    parts.push(event.error_message)
  }
  return parts.join(' · ')
}

function activityIsError(event: SessionActivityEvent): boolean {
  if (event.kind === 'observer_degraded') return true
  if (event.kind === 'http_request') {
    return (
      event.outcome !== 'completed' ||
      (event.status !== null && event.status !== undefined && event.status >= 400)
    )
  }
  if ('status' in event && typeof event.status === 'string') {
    return event.status === 'error' || event.status === 'interrupted'
  }
  if ('exit_status' in event && event.exit_status !== null && event.exit_status !== undefined) {
    return event.exit_status !== 0
  }
  return false
}
</script>

<template>
  <section class="base-card mb-5 overflow-hidden">
    <header
      class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4"
    >
      <div>
        <h2 class="section-title">{{ t('Native connection sessions') }}</h2>
        <p class="mt-1 text-sm text-muted">
          {{
            t(
              'First-class session audit with protocol activity timelines and output-only SSH terminal playback.',
            )
          }}
        </p>
      </div>
      <BaseButton size="sm" variant="secondary" @click="policyOpen = true">
        {{ t('Recording policy') }}
      </BaseButton>
    </header>
    <div class="p-5">
      <div class="log-filters mb-4">
        <BaseSelect v-model="application" :label="t('Application')" :options="appOptions" />
        <BaseSelect
          v-model="protocol"
          :label="t('Protocol')"
          :options="[
            { value: '', label: t('All protocols') },
            { value: 'mysql', label: 'MySQL' },
            { value: 'postgres', label: 'PostgreSQL' },
            { value: 'redis', label: 'Redis' },
            { value: 'ssh', label: 'SSH' },
            { value: 'http', label: 'HTTP' },
          ]"
        />
        <BaseSelect
          v-model="status"
          :label="t('Status')"
          :options="[
            { value: '', label: t('All statuses') },
            { value: 'active', label: t('In progress') },
            { value: 'closed', label: t('Closed') },
            { value: 'failed', label: t('Connection failed') },
            { value: 'end_unknown', label: t('End not recorded') },
          ]"
        />
        <BaseSelect
          v-model="range"
          :label="t('Time')"
          :options="[
            { value: '', label: t('Any time') },
            { value: '86400', label: t('Last 24 hours') },
            { value: '604800', label: t('Last 7 days') },
          ]"
        />
      </div>
      <BaseFeedback v-if="error" tone="danger" :diagnostic="error">
        <template #actions>
          <BaseButton size="sm" variant="secondary" @click="load">{{ t('Try again') }}</BaseButton>
        </template>
      </BaseFeedback>
      <BaseSkeleton v-else-if="loading && !records.length" class="py-4" :label="t('Loading…')" />
      <p v-else-if="records.length === 0" class="log-empty">
        {{ t('No connection sessions in this view.') }}
      </p>
      <div v-else class="divide-y divide-line border-t border-line">
        <button
          v-for="record in records"
          :key="record.context.connection.id"
          type="button"
          class="flex w-full cursor-pointer flex-wrap items-center justify-between gap-3 rounded-lg px-2 py-3 text-left text-sm transition-colors hover:bg-surface-2/70"
          @click="inspectSession(record)"
        >
          <div class="min-w-0 space-y-1">
            <div class="flex flex-wrap items-center gap-2">
              <strong class="font-semibold text-ink">{{
                record.context.application_name || shortId(record.context.application_id || '')
              }}</strong>
              <BaseTag tone="neutral">{{ protocolBadge(record) }}</BaseTag>
              <BaseTag v-if="record.activity_count" tone="neutral">
                {{ t('{count} activities', { count: record.activity_count }) }}
              </BaseTag>
              <BaseTag v-if="record.has_recording" tone="success">
                {{ t('Recorded') }}
              </BaseTag>
              <BaseTag v-if="record.observer_degraded" tone="warning">
                {{ t('Observer degraded') }}
              </BaseTag>
              <BaseTag v-if="record.dropped_events" tone="warning">
                {{ t('{count} dropped', { count: record.dropped_events }) }}
              </BaseTag>
            </div>
            <p class="text-xs text-muted">
              {{ record.context.user_name || shortId(record.context.user_id || '')
              }}<template v-if="record.scopeLabel"> · {{ record.scopeLabel }}</template> ·
              {{ formatDateTime(record.started_at) }}
              <template v-if="record.duration_ms !== null">
                · {{ formatDuration(record.duration_ms) }}</template
              >
            </p>
          </div>
          <StatusTag
            :status="record.status === 'active' ? 'success' : record.status"
            :label="statusLabel(record)"
          />
        </button>
      </div>
      <div v-if="offset > 0 || hasMore" class="mt-4 flex justify-end gap-2">
        <BaseButton
          size="sm"
          variant="secondary"
          :disabled="loading || offset === 0"
          @click="movePage(-1)"
          >{{ t('Previous') }}</BaseButton
        >
        <BaseButton
          size="sm"
          variant="secondary"
          :disabled="loading || !hasMore"
          @click="movePage(1)"
          >{{ t('Next') }}</BaseButton
        >
      </div>
    </div>
  </section>

  <BaseModal
    v-model="drawerOpen"
    variant="drawer"
    size="3xl"
    :title="t('Connection session details')"
  >
    <div v-if="detailRecord" class="space-y-5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 class="text-base font-semibold text-ink">
            {{
              detailRecord.context.application_name ||
              shortId(detailRecord.context.application_id || '')
            }}
          </h3>
          <p class="text-xs text-muted">
            {{ protocolBadge(detailRecord) }} ·
            {{ detailRecord.context.user_name || shortId(detailRecord.context.user_id || '') }} ·
            {{ formatDateTime(detailRecord.started_at) }}
          </p>
        </div>
        <StatusTag
          :status="detailRecord.status === 'active' ? 'success' : detailRecord.status"
          :label="statusLabel(detailRecord)"
        />
      </div>

      <dl class="grid gap-2.5 rounded-lg bg-surface-2 p-3.5 text-xs sm:grid-cols-2">
        <div>
          <dt class="text-muted">{{ t('Connection ID') }}</dt>
          <dd class="mt-0.5">
            <button
              type="button"
              class="inline-flex max-w-full items-center gap-1 rounded-md border border-line bg-surface-1 px-1.5 py-0.5 font-mono text-[11px] text-ink transition-colors hover:border-accent/50"
              :title="`${t('Copy full ID')}: ${detailRecord.context.connection.id}`"
              @click="copyConnectionId(detailRecord.context.connection.id)"
            >
              <span>{{ shortId(detailRecord.context.connection.id) }}</span>
              <BaseIcon
                :name="copiedConnectionId ? 'check' : 'copy'"
                :size="11"
                :class="{ 'text-ok': copiedConnectionId }"
              />
            </button>
          </dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Device') }}</dt>
          <dd class="mt-0.5" :title="detailRecord.device_id">
            {{ formatDeviceDisplay(detailRecord) }}
          </dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Established') }}</dt>
          <dd class="mt-0.5 tabular-nums">
            {{ detailRecord.established_at ? formatDateTime(detailRecord.established_at) : '--' }}
          </dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('End') }}</dt>
          <dd class="mt-0.5 tabular-nums">
            {{
              detailRecord.ended_at ? formatDateTime(detailRecord.ended_at) : t('End not recorded')
            }}
          </dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Close reason') }}</dt>
          <dd class="mt-0.5">{{ t(detailRecord.close_reason ?? undefined) || '--' }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Duration') }}</dt>
          <dd class="mt-0.5 tabular-nums">
            {{ formatDuration(detailRecord.duration_ms) }}
          </dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Bytes sent') }}</dt>
          <dd class="mt-0.5 tabular-nums">{{ formatBytes(detailRecord.bytes_in) }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Bytes received') }}</dt>
          <dd class="mt-0.5 tabular-nums">{{ formatBytes(detailRecord.bytes_out) }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Captured activities') }}</dt>
          <dd class="mt-0.5 tabular-nums">{{ effectiveActivityCount }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Encrypted recording size') }}</dt>
          <dd class="mt-0.5 tabular-nums">{{ formatBytes(effectiveRecordingBytes) }}</dd>
        </div>
      </dl>

      <div
        role="tablist"
        class="inline-flex max-w-full flex-wrap gap-1 rounded-lg border border-line bg-surface-0 p-1"
      >
        <button
          type="button"
          role="tab"
          :aria-selected="detailTab === 'activities'"
          class="rounded-md px-3 py-1.5 text-xs transition-[background-color,color,box-shadow] duration-150"
          :class="
            detailTab === 'activities'
              ? 'bg-surface-1 font-medium text-ink shadow-xs'
              : 'text-muted hover:text-ink'
          "
          @click="detailTab = 'activities'"
        >
          {{ t('Activity timeline') }} ({{ activitiesTotal }})
        </button>
        <button
          v-if="terminalRecordings.length"
          type="button"
          role="tab"
          :aria-selected="detailTab === 'replay'"
          class="rounded-md px-3 py-1.5 text-xs transition-[background-color,color,box-shadow] duration-150"
          :class="
            detailTab === 'replay'
              ? 'bg-surface-1 font-medium text-ink shadow-xs'
              : 'text-muted hover:text-ink'
          "
          @click="detailTab = 'replay'"
        >
          {{ t('Terminal playback') }} ({{ terminalRecordings.length }})
        </button>
      </div>

      <div v-if="detailTab === 'activities'" class="space-y-3">
        <BaseInput
          v-if="activities.length > 0"
          v-model="activitySearch"
          :label="t('Filter activities')"
          :placeholder="t('Search SQL, command, path…')"
        />
        <BaseFeedback v-if="activitiesError" tone="danger" :diagnostic="activitiesError" />
        <BaseSkeleton
          v-else-if="activitiesLoading"
          class="py-4"
          :label="t('Loading session activity…')"
        />
        <p v-else-if="filteredActivities.length === 0" class="text-xs text-muted">
          {{ t('No protocol activity was recorded for this session.') }}
        </p>
        <ul v-else class="divide-y divide-line rounded-lg border border-line">
          <li v-for="event in filteredActivities" :key="event.seq" class="space-y-1.5 p-3 text-xs">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-1.5">
                <BaseTag :tone="activityIsError(event) ? 'danger' : 'neutral'">
                  {{ activityKindLabel(event) }}
                </BaseTag>
                <BaseTag v-if="'redacted' in event && event.redacted" tone="warning">
                  {{ t('Redacted') }}
                </BaseTag>
                <BaseTag v-if="'truncated' in event && event.truncated" tone="warning">
                  {{ t('Truncated') }}
                </BaseTag>
              </div>
              <span class="font-mono text-[11px] text-muted tabular-nums">
                {{ formatDateTime(event.occurred_at_ms) }}
              </span>
            </div>
            <pre
              class="overflow-x-auto rounded bg-surface-2 px-2.5 py-1.5 font-mono text-xs whitespace-pre-wrap break-all text-ink"
              >{{ activitySummary(event) }}</pre>
            <div class="flex flex-wrap items-center justify-between gap-2">
              <p v-if="activityMeta(event)" class="font-mono text-[11px] text-muted tabular-nums">
                {{ activityMeta(event) }}
              </p>
              <BaseButton
                v-if="event.kind === 'ssh_shell' && event.recording_id"
                size="sm"
                variant="secondary"
                @click="openTerminalReplay(event.recording_id)"
              >
                {{ t('Replay terminal') }}
              </BaseButton>
            </div>
          </li>
        </ul>
      </div>

      <div v-else-if="detailTab === 'replay'" class="space-y-3">
        <div v-if="terminalRecordings.length > 1" class="flex flex-wrap gap-2">
          <BaseButton
            v-for="rec in terminalRecordings"
            :key="rec.id"
            size="sm"
            :variant="activeRecordingId === rec.id ? 'primary' : 'secondary'"
            @click="activeRecordingId = rec.id"
          >
            {{ rec.channel_label || rec.id.slice(0, 8) }}
          </BaseButton>
        </div>
        <TerminalReplayPlayer
          v-if="activeRecordingId"
          :scope="selectedSessionScope || scope"
          :session-id="detailRecord.context.connection.id"
          :recording-id="activeRecordingId"
        />
      </div>
    </div>

    <template #footer>
      <BaseButton variant="ghost" @click="drawerOpen = false">{{ t('Close') }}</BaseButton>
    </template>
  </BaseModal>

  <SessionRecordingPolicyModal v-model:open="policyOpen" :scope="scope" />
</template>
