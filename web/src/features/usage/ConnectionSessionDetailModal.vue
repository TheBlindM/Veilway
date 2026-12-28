<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import {
  api,
  ApiError,
  type ConnectionAuditRecord,
  type SessionActivitiesPage,
  type SessionActivityEvent,
  type SessionRecordingSummary,
} from '../../lib/api'
import { clientLabel } from '../../lib/audit-display'
import { formatBytes, formatDuration } from '../../lib/format'
import { formatDateTime, t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import DenialExplanation from './DenialExplanation.vue'
import { label, operations, outcomes, reviews, risks } from './operation-labels'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import ProtocolReplay from './ProtocolReplay.vue'
import TerminalReplayPlayer from './TerminalReplayPlayer.vue'
import OperationAudits from './OperationAudits.vue'

const props = defineProps<{
  open: boolean
  scope: string
  sessionId: string | null
  initialRecord?: ConnectionAuditRecord | null
  highlightSeq?: number | null
  initialRecordingId?: string | null
  logsLink?: string | Record<string, unknown> | null
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const detailRecord = ref<ConnectionAuditRecord | null>(null)
const detailLoading = ref(false)
const detailError = ref('')
const detailTab = ref<'activities' | 'replay' | 'operations'>('activities')
const activities = ref<SessionActivityEvent[]>([])
const reviewSummary = ref<SessionActivitiesPage['review_summary']>()
const activitiesTotal = ref(0)
const activityOffset = ref(0)
const pageSize = 200
const activitiesLoading = ref(false)
const activitiesError = ref('')
const activitySearch = ref('')
const activeRecordingId = ref<string | null>(null)
const copiedConnectionId = ref(false)
let copyTimer: ReturnType<typeof setTimeout> | undefined
let detailGen = 0

const drawerOpen = computed({
  get: () => props.open,
  set: (value: boolean) => {
    emit('update:open', value)
  },
})

const serverStream = computed(() =>
  detailRecord.value?.recordings?.find(
    (rec) => rec.kind === 'content' && rec.channel_label === 'server',
  ),
)

const terminalRecordings = computed<SessionRecordingSummary[]>(() =>
  (detailRecord.value?.recordings ?? []).filter((rec) => rec.kind === 'terminal'),
)

const effectiveActivityCount = computed(() =>
  Math.max(detailRecord.value?.activity_count ?? 0, activitiesTotal.value),
)

const effectiveRecordingBytes = computed(() => {
  const rec = detailRecord.value
  if (!rec) return 0
  const fromList = (rec.recordings ?? []).reduce((sum, item) => sum + item.size_bytes, 0)
  return Math.max(rec.recording_bytes ?? 0, fromList)
})

const filteredActivities = computed(() => {
  const q = activitySearch.value.trim().toLowerCase()
  if (!q) return activities.value
  return activities.value.filter((event) => {
    const summary = activitySummary(event).toLowerCase()
    const kind = activityKindLabel(event).toLowerCase()
    return (
      summary.includes(q) ||
      kind.includes(q) ||
      event.audit?.operation_id.includes(q) ||
      event.audit?.denial?.toLowerCase().includes(q)
    )
  })
})

const jumpAsset = computed(() => detailRecord.value?.context.connection?.jumpserver_asset)
const resolvedConnectionId = computed(
  () => detailRecord.value?.context.connection?.id || props.sessionId || '',
)

async function copyConnectionId(id: string) {
  if (!id) return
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

function openTerminalReplay(recordingId: string) {
  activeRecordingId.value = recordingId
  detailTab.value = 'replay'
}

async function loadActivityPage(offset: number) {
  if (!props.sessionId || !props.scope || activitiesLoading.value) return
  const gen = detailGen
  activitiesLoading.value = true
  activitiesError.value = ''
  try {
    const page = await api.listConnectionSessionActivities(props.scope, props.sessionId, {
      offset,
      limit: pageSize,
    })
    if (gen !== detailGen) return
    reviewSummary.value = page.review_summary
    activities.value = page.events
    activityOffset.value = page.offset
    activitiesTotal.value = page.total
    activitySearch.value = ''
  } catch (cause) {
    if (gen !== detailGen) return
    activitiesError.value =
      cause instanceof ApiError ? cause.message : t('Unable to load session activity.')
  } finally {
    if (gen === detailGen) activitiesLoading.value = false
  }
}

async function loadDetail() {
  if (!props.open || !props.sessionId || !props.scope) {
    return
  }
  const sessionId = props.sessionId
  const sessionScope = props.scope
  detailRecord.value = props.initialRecord ?? null
  detailError.value = ''
  const hasHighlightSeq = props.highlightSeq !== null && props.highlightSeq !== undefined
  detailTab.value = !hasHighlightSeq && props.initialRecordingId ? 'replay' : 'activities'
  activitySearch.value = ''
  activeRecordingId.value = props.initialRecordingId ?? null
  reviewSummary.value = undefined
  activities.value = []
  activitiesTotal.value = 0
  activityOffset.value = 0
  activitiesError.value = ''
  const gen = ++detailGen
  detailLoading.value = !detailRecord.value
  activitiesLoading.value = true
  const initialOffset =
    hasHighlightSeq && props.highlightSeq! > pageSize
      ? Math.floor((props.highlightSeq! - 1) / pageSize) * pageSize
      : 0
  const activityQuery =
    initialOffset > 0 ? { offset: initialOffset, limit: pageSize } : { limit: pageSize }
  try {
    const [full, actPage] = await Promise.all([
      api.getConnectionSession(sessionScope, sessionId),
      api.listConnectionSessionActivities(sessionScope, sessionId, activityQuery).catch((err) => {
        if (gen === detailGen)
          activitiesError.value =
            err instanceof ApiError && err.status === 403
              ? t('The workspace owner has restricted access to session recordings.')
              : t('Unable to load session activity.')
        return null
      }),
    ])
    if (gen !== detailGen) return
    detailRecord.value = full
    const firstTerm = (full.recordings ?? []).find((rec) => rec.kind === 'terminal')
    if (props.initialRecordingId) {
      activeRecordingId.value = props.initialRecordingId
      if (!hasHighlightSeq) {
        detailTab.value = 'replay'
      }
    } else if (firstTerm) {
      activeRecordingId.value = firstTerm.id
    }
    if (actPage) {
      reviewSummary.value = actPage.review_summary
      activities.value = actPage.events
      activityOffset.value = actPage.offset
      activitiesTotal.value = actPage.total
    }
    if (
      !hasHighlightSeq &&
      !props.initialRecordingId &&
      (!actPage || actPage.total === 0) &&
      firstTerm
    ) {
      detailTab.value = 'replay'
    }
    if (hasHighlightSeq && typeof document !== 'undefined') {
      void nextTick(() => {
        const el = document.querySelector(`[data-highlighted-seq="${props.highlightSeq}"]`)
        if (el && 'scrollIntoView' in el && typeof el.scrollIntoView === 'function') {
          el.scrollIntoView({ block: 'center' })
        }
      })
    }
  } catch (cause) {
    if (gen !== detailGen) return
    if (!detailRecord.value) {
      detailError.value =
        cause instanceof ApiError ? cause.message : t('Unable to load connections.')
    } else {
      activitiesError.value =
        cause instanceof ApiError && cause.status === 403
          ? t('The workspace owner has restricted access to session recordings.')
          : cause instanceof ApiError
            ? cause.message
            : t('Unable to load session activity.')
    }
  } finally {
    if (gen === detailGen) {
      detailLoading.value = false
      activitiesLoading.value = false
    }
  }
}

watch(
  () => [props.open, props.scope, props.sessionId, props.highlightSeq, props.initialRecordingId],
  ([isOpen]) => {
    if (isOpen) {
      void loadDetail()
    } else {
      detailGen++
      detailRecord.value = null
      detailError.value = ''
      activities.value = []
      activitiesError.value = ''
      activeRecordingId.value = null
    }
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  if (copyTimer) clearTimeout(copyTimer)
})

function activityKindLabel(event: SessionActivityEvent): string {
  switch (event.kind) {
    case 'protocol_operation':
      return label(operations, event.operation)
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
    case 'protocol_operation':
      return event.summary === event.operation ? label(operations, event.operation) : event.summary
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
  if (event.audit) {
    const { denial, rows, bytes, outcome, latency_ms } = event.audit
    if (denial) parts.push(denial)
    if (
      !denial &&
      outcome === 'success' &&
      [
        'mysql_query',
        'mysql_stmt_execute',
        'postgres_query',
        'postgres_execute',
        'redis_command',
      ].includes(event.kind)
    ) {
      parts.push(`${t('Rows')} ${rows}`)
    }
    if (!denial && event.kind !== 'http_request' && bytes) parts.push(formatBytes(bytes))
    parts.push(formatDuration(latency_ms))
  } else if ('latency_ms' in event && event.latency_ms !== null && event.latency_ms !== undefined) {
    parts.push(formatDuration(event.latency_ms))
  } else if ('duration_ms' in event) {
    parts.push(formatDuration(event.duration_ms))
  }
  if (
    !event.audit &&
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
  if (
    !event.audit &&
    (event.kind === 'ssh_subsystem' || event.kind === 'ssh_forwarding') &&
    event.outcome
  ) {
    parts.push(event.outcome)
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
  if (event.audit && !['success', 'local', 'dispatched'].includes(event.audit.outcome)) return true
  if (event.kind === 'observer_degraded') return true
  if ((event.kind === 'ssh_subsystem' || event.kind === 'ssh_forwarding') && event.outcome) {
    return true
  }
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
  <BaseModal
    v-model="drawerOpen"
    variant="drawer"
    size="3xl"
    :title="t('Connection session details')"
  >
    <BaseFeedback v-if="detailError" tone="danger" :diagnostic="detailError" />
    <BaseSkeleton
      v-else-if="detailLoading && !detailRecord"
      class="py-6"
      :label="t('Loading session activity…')"
    />
    <div v-else-if="detailRecord" class="space-y-5">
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
              :title="`${t('Copy full ID')}: ${resolvedConnectionId}`"
              @click="copyConnectionId(resolvedConnectionId)"
            >
              <span>{{ shortId(resolvedConnectionId) }}</span>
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
        <template v-if="jumpAsset">
          <div
            v-for="(value, label) in {
              'Asset name': jumpAsset.name,
              'Asset account': jumpAsset.account,
              'Asset UUID': jumpAsset.asset_id,
              'Asset record ID': jumpAsset.id,
            }"
            :key="label"
          >
            <dt class="text-muted">{{ t(label) }}</dt>
            <dd class="mt-0.5 [overflow-wrap:anywhere]">{{ value }}</dd>
          </div>
        </template>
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
          v-if="
            [
              'MYSQL',
              'POSTGRES',
              'POSTGRESQL',
              'REDIS',
              'HTTP',
              'HTTPS',
              'SSH',
              'JUMPSERVER',
            ].includes(protocolBadge(detailRecord))
          "
          type="button"
          role="tab"
          :aria-selected="detailTab === 'operations'"
          class="rounded-md px-3 py-1.5 text-xs"
          :class="
            detailTab === 'operations'
              ? 'bg-surface-1 font-medium text-ink shadow-xs'
              : 'text-muted hover:text-ink'
          "
          @click="detailTab = 'operations'"
        >
          {{ t('Operation audit') }}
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
        <div
          v-if="activitiesTotal > pageSize"
          class="flex items-center justify-between gap-2 text-xs text-muted"
        >
          <BaseButton
            size="sm"
            variant="secondary"
            :disabled="!activityOffset || activitiesLoading"
            @click="loadActivityPage(Math.max(0, activityOffset - pageSize))"
            >{{ t('Previous page') }}</BaseButton
          >
          <span class="tabular-nums"
            >{{ activityOffset + 1 }}–{{ activityOffset + activities.length }} /
            {{ activitiesTotal }}</span
          >
          <BaseButton
            size="sm"
            variant="secondary"
            :disabled="activityOffset + pageSize >= activitiesTotal || activitiesLoading"
            @click="loadActivityPage(activityOffset + pageSize)"
            >{{ t('Next page') }}</BaseButton
          >
        </div>
        <div v-if="reviewSummary" class="rounded-lg bg-surface-2 p-3 text-xs leading-6">
          <strong>{{ t('Operation review summary') }}</strong>
          <p>
            {{
              t('{commands} operations · {denied} denied · {approved} authorized by reviewer', {
                ...reviewSummary,
              })
            }}
          </p>
          <p v-if="reviewSummary.escalated || reviewSummary.ai_denied || reviewSummary.unavailable">
            {{
              t(
                'AI review · {escalated} escalated · {ai_denied} blocked · {unavailable} unavailable',
                { ...reviewSummary },
              )
            }}
          </p>
        </div>
        <BaseInput
          v-if="activities.length > 0"
          v-model="activitySearch"
          :label="t('Filter activities')"
          :placeholder="t('Search SQL, command, path…')"
        />
        <p
          v-if="detailRecord.observer_degraded || detailRecord.dropped_events"
          role="alert"
          class="text-xs text-warn"
        >
          {{ t('The recorder reported a problem. Some activity or content may be missing.') }}
        </p>
        <p
          v-else-if="
            !activitiesLoading &&
            !activitiesError &&
            !serverStream &&
            activities.some(
              (event) => event.audit && !event.audit.denial && event.audit.bytes > 0,
            ) &&
            !activities.some((event) => event.content)
          "
          class="text-xs text-muted"
        >
          {{
            t(
              'Only summaries are available for these activities. Response content was not recorded.',
            )
          }}
        </p>
        <ProtocolReplay
          v-if="serverStream && !activitiesError && resolvedConnectionId"
          :key="serverStream.id"
          :scope="scope"
          :session="resolvedConnectionId"
          :content="{ id: serverStream.id, chunks: serverStream.item_count }"
        />
        <BaseFeedback v-if="activitiesError" tone="danger" :diagnostic="activitiesError" />
        <BaseSkeleton
          v-else-if="activitiesLoading"
          class="py-4"
          :label="t('Loading session activity…')"
        />
        <p v-else-if="filteredActivities.length === 0" class="text-xs text-muted">
          {{
            activitySearch.trim()
              ? t('No matching records')
              : t('No protocol activity was recorded for this session.')
          }}
        </p>
        <ul v-else class="divide-y divide-line rounded-lg border border-line">
          <li
            v-for="event in filteredActivities"
            :key="event.seq"
            :data-highlighted-seq="highlightSeq === event.seq ? String(event.seq) : undefined"
            class="space-y-1.5 p-3 text-xs transition-colors"
            :class="
              highlightSeq === event.seq ? 'bg-accent/5 ring-1 ring-inset ring-accent/40' : ''
            "
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-1.5">
                <BaseTag :tone="activityIsError(event) ? 'danger' : 'neutral'">
                  {{ activityKindLabel(event) }}
                </BaseTag>
                <template v-if="event.audit">
                  <BaseTag :tone="event.audit.denial ? 'danger' : 'success'">
                    {{ t(event.audit.denial ? 'Denied' : 'Allowed') }}
                  </BaseTag>
                  <span class="text-xs text-muted">{{ label(outcomes, event.audit.outcome) }}</span>
                </template>
                <template v-if="event.audit?.review">
                  <span v-if="!event.audit.denial">{{
                    label(reviews, event.audit.review.decision)
                  }}</span>
                  <span v-if="event.audit.review.ai && event.audit.review.ai !== 'off'"
                    >AI · {{ label(risks, event.audit.review.ai) }}</span
                  >
                  <span class="break-all text-muted" v-if="event.audit.review.reviewer"
                    >{{ t('Reviewer') }} {{ event.audit.review.reviewer }}</span
                  >
                </template>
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
            <DenialExplanation
              v-if="event.audit?.denial"
              :reason="event.audit.denial"
              :detail="event.audit.denial_detail"
              :review="event.audit.review"
              :protocol="event.protocol"
              :operation="event.audit.operation"
            />
            <div class="flex flex-wrap items-center justify-between gap-2">
              <p v-if="activityMeta(event)" class="font-mono text-[11px] text-muted tabular-nums">
                {{ activityMeta(event) }}
              </p>
              <span
                v-if="event.audit"
                class="select-all break-all font-mono text-[11px] text-muted"
              >
                {{ t('Operation ID') }} {{ event.audit.operation_id }}
              </span>
              <BaseButton
                v-if="event.kind === 'ssh_shell' && event.recording_id"
                size="sm"
                variant="secondary"
                @click="openTerminalReplay(event.recording_id)"
              >
                {{ t('Replay terminal') }}
              </BaseButton>
            </div>
            <ProtocolReplay
              v-if="event.content && resolvedConnectionId"
              :key="event.content.id"
              :scope="scope"
              :session="resolvedConnectionId"
              :content="event.content"
              :kind="event.kind"
              :denied="Boolean(event.audit?.denial)"
            />
          </li>
        </ul>
      </div>

      <OperationAudits
        v-else-if="detailTab === 'operations' && resolvedConnectionId"
        :key="`${scope}:${resolvedConnectionId}`"
        :scopes="[{ slug: scope }]"
        :session-id="resolvedConnectionId"
      />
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
          v-if="activeRecordingId && resolvedConnectionId"
          :scope="scope"
          :session-id="resolvedConnectionId"
          :recording-id="activeRecordingId"
        />
      </div>
    </div>

    <template #footer>
      <RouterLink
        v-if="logsLink"
        :to="logsLink"
        class="mr-auto text-xs font-semibold text-accent transition-colors hover:underline"
        @click="drawerOpen = false"
      >
        {{ t('View all logs') }}
      </RouterLink>
      <BaseButton variant="ghost" @click="drawerOpen = false">{{ t('Close') }}</BaseButton>
    </template>
  </BaseModal>
</template>
