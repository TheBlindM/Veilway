<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  canEditScope,
  personalWorkspace,
  refreshWorkspaces,
  useObservabilityScope,
  workspaceScopeLabel,
  workspaceState,
} from '../../app/workspace'
import {
  api,
  ApiError,
  streamLiveFeed,
  type ApplicationSummary,
  type AuditEvent,
  type ConnectionAuditRecord,
  type Installation,
  type LiveFeedItem,
  type LiveFeedTone,
} from '../../lib/api'
import { operationNameLabel } from '../../lib/audit-display'
import { formatCompactBytes, formatDuration } from '../../lib/format'
import { formatDateTime, t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import LatencyMeter from '../../components/base/LatencyMeter.vue'
import { useApplicationLatencies } from '../applications/useApplicationLatencies'
import ConnectionSessionDetailModal from '../usage/ConnectionSessionDetailModal.vue'
import GatewayFlowMap, { type FlowSelection } from './GatewayFlowMap.vue'
import {
  buildGatewayFlowModel,
  formatClientName,
  type FlowServiceNode,
} from './flow-model'

const WINDOWS = [
  { id: '1h', seconds: 3600, label: 'Last hour' },
  { id: '24h', seconds: 86_400, label: 'Last 24 hours' },
  { id: '7d', seconds: 604_800, label: 'Last 7 days' },
] as const

const MAX_LIVE_FEED_ROWS = 50
const MAX_BUFFERED_ROWS = 200
const BATCH_THROTTLE_MS = 120

type WindowId = (typeof WINDOWS)[number]['id']

const {
  scopeSlug,
  activeScope,
  isAllScopes,
  currentWorkspace,
  targetWorkspaces,
  hasTargetScopes,
  scopeOptions,
} = useObservabilityScope(() => t('Personal applications'))

const windowId = ref<WindowId>('24h')
const selection = ref<FlowSelection>(null)
const trafficFilter = ref<'all' | 'issues'>('all')
const autoRefresh = ref(true)
const hoverPaused = ref(false)
const copiedServiceId = ref('')
let copyTimer: ReturnType<typeof setTimeout> | undefined
let pollTimer: ReturnType<typeof setInterval> | undefined
let batchTimer: ReturnType<typeof setTimeout> | undefined
let reconnectTimer: ReturnType<typeof setTimeout> | undefined
let streamAbort: AbortController | null = null

const liveFeedItems = ref<LiveFeedItem[]>([])
const bufferedItems = ref<LiveFeedItem[]>([])
const laggedSkippedCount = ref(0)
const streamConnected = ref(false)
let inFlightBatch: LiveFeedItem[] = []

// In-place drill-down modal state
const sessionModalOpen = ref(false)
const inspectScope = ref('')
const inspectSessionId = ref<string | null>(null)
const inspectHighlightSeq = ref<number | null>(null)
const inspectRecordingId = ref<string | null>(null)

const selectedAuditRow = ref<DisplayFeedRow | null>(null)
const auditModalOpen = computed({
  get: () => selectedAuditRow.value !== null,
  set: (value: boolean) => {
    if (!value) selectedAuditRow.value = null
  },
})

const canEditWorkspace = computed(() =>
  targetWorkspaces.value.some((workspace) => canEditScope(workspace)),
)
const activityLink = computed(() =>
  workspaceState.workspaces.length > 1 && activeScope.value
    ? { path: '/activity', query: { scope: activeScope.value } }
    : '/activity',
)

type ScopedApplicationSummary = ApplicationSummary & {
  workspaceSlug: string
  workspaceEditable: boolean
}
type ScopedConnectionRecord = ConnectionAuditRecord & { scopeLabel?: string }
type ScopedAuditEvent = AuditEvent & { scopeLabel?: string }

const installations = ref<Installation[]>([])
const applications = ref<ScopedApplicationSummary[]>([])
const sessions = ref<ScopedConnectionRecord[]>([])
const events = ref<ScopedAuditEvent[]>([])
const loading = ref(false)
const refreshing = ref(false)
const loadedOnce = ref(false)
const error = ref('')

const activeWindow = computed(
  () => WINDOWS.find((item) => item.id === windowId.value) ?? WINDOWS[1],
)

const latencyTargets = computed(() =>
  applications.value
    .filter(
      (app) =>
        app.workspaceEditable &&
        !app.shared &&
        app.policy.enabled &&
        (app.connection_state === 'connected' || app.console_state?.check_status === 'passed'),
    )
    .map((app) => ({
      id: app.id,
      version: app.console_state?.version ?? app.config_version,
      workspaceSlug: app.workspaceSlug,
    })),
)

const latencies = useApplicationLatencies(
  computed(() => currentWorkspace.value?.slug),
  latencyTargets,
)

const flowModel = computed(() =>
  buildGatewayFlowModel({
    installations: installations.value,
    applications: applications.value,
    sessions: sessions.value,
    events: events.value,
    latencies: latencies.value,
    windowSeconds: activeWindow.value.seconds,
  }),
)

const selectedDevice = computed(() =>
  selection.value?.kind === 'device'
    ? (flowModel.value.devices.find((item) => item.id === selection.value?.id) ?? null)
    : null,
)
const selectedService = computed(() =>
  selection.value?.kind === 'service'
    ? (flowModel.value.services.find((item) => item.id === selection.value?.id) ?? null)
    : null,
)

interface DisplayFeedRow {
  id: string
  tone: LiveFeedTone
  badgeLabel: string
  isIssue: boolean
  occurredAt: string
  occurredAtMs: number
  deviceId: string | null
  deviceLabel: string
  clientLabel: string
  serviceId: string | null
  serviceLabel: string
  protocol: string
  summary: string
  subLabel: string
  isCodeSummary: boolean
  workspaceSlug: string
  latencyMs: number | null
  bytesTotal: number
  sessionId: string | null
  activitySeq: number | null
  recordingId: string | null
  auditEventId: string | null
  sourceKind: 'protocol_activity' | 'audit_event' | 'connection'
}

const isFeedPaused = computed(() => !autoRefresh.value || hoverPaused.value)

function resolveScopeLabel(slug?: string | null): string | undefined {
  if (!isAllScopes.value || !slug) return undefined
  const ws = workspaceState.workspaces.find((w) => w.slug === slug)
  if (!ws) return slug
  return workspaceScopeLabel(ws, workspaceState.workspaces, personalWorkspace.value?.slug)
}

function mapLiveItemToRow(item: LiveFeedItem): DisplayFeedRow {
  const scopeText = resolveScopeLabel(item.workspace_slug)
  const isCode = item.source_kind === 'protocol_activity'
  const opText = isCode ? item.summary : operationLabel(item.summary)
  const serviceName = item.application_name || ''
  const subParts = isCode
    ? [serviceName || operationLabel(`${item.protocol}.connect`), scopeText]
    : [serviceName ? operationLabel(item.summary) : '', scopeText]
  return {
    id: item.id,
    tone: item.tone,
    badgeLabel: item.badge_label,
    isIssue: item.tone !== 'ok',
    occurredAt: new Date(item.occurred_at_ms).toISOString(),
    occurredAtMs: item.occurred_at_ms,
    deviceId: item.device_id ?? null,
    deviceLabel: item.device_label || (item.device_id ? shortId(item.device_id) : ''),
    clientLabel: formatClientName(item.client_type),
    serviceId: item.application_id ?? null,
    serviceLabel: serviceName,
    protocol: (item.protocol || 'mcp').toUpperCase(),
    summary: isCode ? opText : serviceName || opText,
    subLabel: subParts.filter(Boolean).join(' · '),
    isCodeSummary: isCode,
    workspaceSlug: item.workspace_slug || targetWorkspaces.value[0]?.slug || '',
    latencyMs: item.latency_ms ?? null,
    bytesTotal: item.bytes_total ?? 0,
    sessionId: item.session_id ?? null,
    activitySeq: item.activity_seq ?? null,
    recordingId: item.recording_id ?? null,
    auditEventId: item.audit_event_id ?? null,
    sourceKind: item.source_kind,
  }
}

const allDisplayRows = computed<DisplayFeedRow[]>(() => {
  const primaryRows = liveFeedItems.value.map(mapLiveItemToRow)
  const seenIds = new Set(primaryRows.map((r) => r.id))
  const seenSessionIds = new Set(
    primaryRows.map((r) => r.sessionId).filter((id): id is string => Boolean(id)),
  )
  const seenAuditIds = new Set(
    primaryRows.map((r) => r.auditEventId).filter((id): id is string => Boolean(id)),
  )

  // Merge connection/audit metadata rows for scopes or sessions without protocol activity rows
  const fallbackRows: DisplayFeedRow[] = []
  for (const item of flowModel.value.recentActivity) {
    const connId = item.kind === 'connection' ? item.id.replace(/^conn:/, '') : null
    const auditId = item.kind === 'execution' ? item.id.replace(/^(?:evt|exec):/, '') : null
    if (seenIds.has(item.id)) continue
    if (connId && seenSessionIds.has(connId)) continue
    if (auditId && seenAuditIds.has(auditId)) continue

    const tone: LiveFeedTone = item.isDenied ? 'blocked' : item.isError ? 'error' : 'ok'
    const normalizedBadge =
      item.status === 'closed' || item.status === 'active' ? 'ok' : item.status
    const matchedSession = sessions.value.find(
      (s) => `conn:${s.context.connection?.id}` === item.id || s.context.connection?.id === item.id,
    )
    const matchedSlug =
      (matchedSession?.context.connection?.source.kind === 'shared'
        ? matchedSession.context.connection.source.workspace_slug
        : undefined) ||
      targetWorkspaces.value[0]?.slug ||
      ''
    fallbackRows.push({
      id: item.id,
      tone,
      badgeLabel: normalizedBadge,
      isIssue: item.isError || item.isDenied,
      occurredAt: item.occurredAt,
      occurredAtMs: item.timestamp,
      deviceId: item.deviceId,
      deviceLabel: item.deviceLabel,
      clientLabel: item.clientLabel,
      serviceId: item.serviceId,
      serviceLabel: item.serviceLabel,
      protocol: item.operation.split('.')[0]?.toUpperCase() || 'TCP',
      summary: item.serviceLabel || operationLabel(item.operation),
      subLabel: [
        item.serviceLabel ? operationLabel(item.operation) : '',
        isAllScopes.value ? item.scopeLabel : undefined,
      ]
        .filter(Boolean)
        .join(' · '),
      isCodeSummary: false,
      workspaceSlug: matchedSlug,
      latencyMs: item.latencyMs,
      bytesTotal: item.bytesTotal,
      sessionId: connId,
      activitySeq: null,
      recordingId: null,
      auditEventId: auditId,
      sourceKind: item.kind === 'connection' ? 'connection' : 'audit_event',
    })
  }

  if (!fallbackRows.length) {
    return primaryRows.slice(0, MAX_LIVE_FEED_ROWS)
  }
  if (!primaryRows.length) {
    return fallbackRows.slice(0, MAX_LIVE_FEED_ROWS)
  }
  const combined = [...primaryRows, ...fallbackRows]
  combined.sort((a, b) => b.occurredAtMs - a.occurredAtMs)
  return combined.slice(0, MAX_LIVE_FEED_ROWS)
})

const filteredActivity = computed(() => {
  const active = selection.value
  let items = active
    ? allDisplayRows.value.filter((item) =>
        active.kind === 'device' ? item.deviceId === active.id : item.serviceId === active.id,
      )
    : allDisplayRows.value
  if (trafficFilter.value === 'issues') {
    items = items.filter((item) => item.isIssue)
  }
  return items.slice(0, MAX_LIVE_FEED_ROWS)
})

function mergeIncomingItems(incoming: LiveFeedItem[]) {
  if (!incoming.length) return
  const existingIds = new Set(liveFeedItems.value.map((i) => i.id))
  const fresh: LiveFeedItem[] = []
  for (const item of incoming) {
    if (!existingIds.has(item.id)) {
      existingIds.add(item.id)
      fresh.push(item)
    }
  }
  if (!fresh.length) return
  const combined = [...fresh, ...liveFeedItems.value]
  combined.sort((a, b) => b.occurred_at_ms - a.occurred_at_ms)
  liveFeedItems.value = combined.slice(0, MAX_LIVE_FEED_ROWS)
}

function handleIncomingLiveItem(item: LiveFeedItem) {
  if (
    liveFeedItems.value.some((existing) => existing.id === item.id) ||
    bufferedItems.value.some((existing) => existing.id === item.id) ||
    inFlightBatch.some((existing) => existing.id === item.id)
  ) {
    return
  }
  if (isFeedPaused.value) {
    if (bufferedItems.value.length < MAX_BUFFERED_ROWS) {
      bufferedItems.value = [item, ...bufferedItems.value]
    }
    return
  }
  // Leading + trailing 120ms throttle: single arrivals render immediately, bursts coalesce.
  if (!batchTimer) {
    mergeIncomingItems([item])
    batchTimer = setTimeout(() => {
      batchTimer = undefined
      if (inFlightBatch.length > 0) {
        const batch = inFlightBatch
        inFlightBatch = []
        if (isFeedPaused.value) {
          const room = Math.max(0, MAX_BUFFERED_ROWS - bufferedItems.value.length)
          if (room > 0) {
            bufferedItems.value = [...batch.slice(0, room), ...bufferedItems.value]
          }
        } else {
          mergeIncomingItems(batch)
        }
      }
    }, BATCH_THROTTLE_MS)
  } else {
    inFlightBatch.push(item)
  }
}

function resumeLiveFeed() {
  hoverPaused.value = false
  autoRefresh.value = true
  if (bufferedItems.value.length > 0) {
    const queued = bufferedItems.value
    bufferedItems.value = []
    mergeIncomingItems(queued)
  }
  laggedSkippedCount.value = 0
}

function onStreamMouseLeave() {
  if (!hoverPaused.value) return
  hoverPaused.value = false
  if (autoRefresh.value && bufferedItems.value.length > 0) {
    const queued = bufferedItems.value
    bufferedItems.value = []
    mergeIncomingItems(queued)
  }
}

function stopLiveStream() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer)
    reconnectTimer = undefined
  }
  if (batchTimer) {
    clearTimeout(batchTimer)
    batchTimer = undefined
  }
  inFlightBatch = []
  if (streamAbort) {
    streamAbort.abort()
    streamAbort = null
  }
  streamConnected.value = false
}

function startLiveStream() {
  stopLiveStream()
  const slugs = targetWorkspaces.value.map((w) => w.slug)
  if (!slugs.length) return
  const controller = new AbortController()
  streamAbort = controller
  streamConnected.value = true
  void streamLiveFeed({
    workspaces: slugs,
    signal: controller.signal,
    onActivity: handleIncomingLiveItem,
    onLagged: (skipped) => {
      laggedSkippedCount.value += skipped
    },
  })
    .catch(() => {
      // Transient stream disconnects fall back to periodic refresh and auto-reconnect.
    })
    .finally(() => {
      if (streamAbort === controller && !controller.signal.aborted) {
        streamConnected.value = false
        reconnectTimer = setTimeout(() => {
          if (streamAbort === controller) startLiveStream()
        }, 3000)
      }
    })
}

function onFeedRowClick(row: DisplayFeedRow) {
  if (row.sourceKind === 'audit_event' && row.auditEventId) {
    selectedAuditRow.value = row
    return
  }
  if (row.sessionId && row.workspaceSlug) {
    inspectScope.value = row.workspaceSlug
    inspectSessionId.value = row.sessionId
    inspectHighlightSeq.value = row.activitySeq
    inspectRecordingId.value = row.recordingId
    sessionModalOpen.value = true
    return
  }
  if (row.auditEventId) {
    selectedAuditRow.value = row
  }
}

let generation = 0

async function load(silent = false) {
  const scopes = targetWorkspaces.value
  const allScopes = isAllScopes.value
  const allWorkspaces = workspaceState.workspaces
  const personalSlug = personalWorkspace.value?.slug
  const version = ++generation
  if (!scopes.length) {
    installations.value = []
    applications.value = []
    sessions.value = []
    events.value = []
    loading.value = false
    refreshing.value = false
    return
  }
  if (!silent && !loadedOnce.value) loading.value = true
  else refreshing.value = true
  error.value = ''

  const since = Math.floor(Date.now() / 1000) - activeWindow.value.seconds
  try {
    const slugs = scopes.map((w) => w.slug)
    const [perScope, hydratedFeed] = await Promise.all([
      Promise.all(
        scopes.map(async (workspace) => {
          const label = allScopes
            ? workspaceScopeLabel(workspace, allWorkspaces, personalSlug)
            : undefined
          const editable = canEditScope(workspace)
          const [deviceList, appList, sessionList, auditResult] = await Promise.all([
            api.listInstallations(workspace.slug).catch(() => [] as Installation[]),
            api.listApplications(workspace.slug),
            api
              .listConnectionSessions(workspace.slug, { limit: 60, since })
              .catch(() => [] as ConnectionAuditRecord[]),
            api
              .listFilteredAuditEvents(workspace.slug, { limit: 60, since })
              .catch(() => ({ events: [] as AuditEvent[], total: 0 })),
          ])
          return {
            devices: deviceList,
            apps: appList.map((app) => ({
              ...app,
              workspaceSlug: workspace.slug,
              workspaceEditable: editable,
            })),
            sessions: label
              ? sessionList.map((session) => ({ ...session, scopeLabel: label }))
              : sessionList,
            events: label
              ? auditResult.events.map((event) => ({ ...event, scopeLabel: label }))
              : auditResult.events,
          }
        }),
      ),
      api
        .getLiveFeed({ workspaces: slugs, since, limit: MAX_LIVE_FEED_ROWS })
        .catch(() => null),
    ])
    if (version !== generation) return
    installations.value = perScope.flatMap((entry) => entry.devices)
    applications.value = perScope.flatMap((entry) => entry.apps)
    sessions.value = perScope.flatMap((entry) => entry.sessions)
    events.value = perScope.flatMap((entry) => entry.events)
    if (hydratedFeed) {
      if (!silent || liveFeedItems.value.length === 0) {
        liveFeedItems.value = hydratedFeed.items.slice(0, MAX_LIVE_FEED_ROWS)
      } else if (isFeedPaused.value) {
        for (const item of hydratedFeed.items) {
          handleIncomingLiveItem(item)
        }
      } else {
        mergeIncomingItems(hydratedFeed.items)
      }
    }
    loadedOnce.value = true
  } catch (cause) {
    if (version === generation) {
      error.value = cause instanceof ApiError ? cause.message : t('Unable to load overview data.')
    }
  } finally {
    if (version === generation) {
      loading.value = false
      refreshing.value = false
    }
  }
}

watch(
  [() => targetWorkspaces.value.map((w) => w.slug).join(','), isAllScopes, windowId],
  () => {
    selection.value = null
    trafficFilter.value = 'all'
    loadedOnce.value = false
    liveFeedItems.value = []
    bufferedItems.value = []
    laggedSkippedCount.value = 0
    void load(false)
    startLiveStream()
  },
  { immediate: true },
)

watch(autoRefresh, (enabled) => {
  if (enabled && !hoverPaused.value && bufferedItems.value.length > 0) {
    const queued = bufferedItems.value
    bufferedItems.value = []
    mergeIncomingItems(queued)
  }
})

onMounted(() => {
  pollTimer = setInterval(() => {
    if (!autoRefresh.value) return
    if (typeof document !== 'undefined' && document.hidden) return
    if (!loading.value && !refreshing.value && hasTargetScopes.value) {
      void load(true)
    }
  }, 30_000)
})

onBeforeUnmount(() => {
  generation++
  stopLiveStream()
  if (pollTimer) clearInterval(pollTimer)
  if (copyTimer) clearTimeout(copyTimer)
})

async function copyCommand(id: string, command: string) {
  if (!command) return
  try {
    await navigator.clipboard.writeText(command)
    copiedServiceId.value = id
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      if (copiedServiceId.value === id) copiedServiceId.value = ''
    }, 2500)
  } catch {
    copiedServiceId.value = ''
  }
}

function toggleIssuesFilter() {
  trafficFilter.value = trafficFilter.value === 'issues' ? 'all' : 'issues'
}

function operationLabel(operation: string): string {
  return operationNameLabel(operation)
}

function formatUnix(value: number | null): string {
  return value === null ? t('Never') : formatDateTime(new Date(value * 1000).toISOString())
}

function formatAuditTime(occurredAt: string): string {
  if (!occurredAt) return '-'
  const date = new Date(occurredAt)
  if (Number.isNaN(date.getTime())) return occurredAt
  const hh = String(date.getHours()).padStart(2, '0')
  const mm = String(date.getMinutes()).padStart(2, '0')
  const ss = String(date.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

function serviceFallbackLabel(service: FlowServiceNode): string {
  if (service.latencyMs === null) return t('Unreachable')
  if (service.connectionState === 'failed') return t('Check failed')
  if (service.connectionState === 'draft') return t('Draft')
  if (service.connectionState === 'connected') return t('Connected')
  return t('Not checked')
}

function serviceStatusTone(service: FlowServiceNode): 'success' | 'danger' | 'neutral' {
  if (service.latencyMs === null || service.connectionState === 'failed') return 'danger'
  if (service.latencyMs !== undefined || service.connectionState === 'connected') return 'success'
  return 'neutral'
}
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Overview')"
      :description="t('Monitor devices, gateway traffic, and upstream service health.')"
    >
      <template #actions>
        <BaseSelect
          v-if="workspaceState.workspaces.length > 1"
          class="w-44"
          menu-class="left-0 min-w-56"
          compact
          :model-value="activeScope"
          :options="scopeOptions"
          :aria-label="t('Scope')"
          @update:model-value="scopeSlug = String($event ?? '')"
        />
        <div class="segmented-group" role="group" :aria-label="t('Time')">
          <button
            v-for="item in WINDOWS"
            :key="item.id"
            type="button"
            class="segmented-option"
            :class="{ 'is-active': windowId === item.id }"
            :aria-pressed="windowId === item.id"
            @click="windowId = item.id"
          >
            {{ t(item.label) }}
          </button>
        </div>
        <button
          v-if="hasTargetScopes"
          type="button"
          class="live-cadence-btn"
          :class="{ 'is-paused': !autoRefresh }"
          :aria-pressed="autoRefresh"
          @click="autoRefresh = !autoRefresh"
        >
          <span
            class="live-dot"
            :class="autoRefresh ? 'bg-[var(--color-ok-dot)]' : 'bg-line-strong'"
            aria-hidden="true"
          />
          <span>{{ t(autoRefresh ? 'Auto · 30s' : 'Auto-refresh paused') }}</span>
        </button>
        <BaseButton
          v-if="hasTargetScopes"
          variant="secondary"
          :loading="refreshing"
          :disabled="loading"
          :aria-label="t('Refresh')"
          :title="t('Refresh')"
          @click="load(true)"
        >
          <BaseIcon v-if="!refreshing" name="refresh" :size="15" />
          <span class="sr-only">{{ t('Refresh') }}</span>
        </BaseButton>
      </template>
    </BasePageHeader>

    <BaseFeedback v-if="workspaceState.error && !hasTargetScopes" tone="danger">
      {{ t(workspaceState.error) }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="refreshWorkspaces">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <BaseSkeleton
      v-else-if="(loading && !loadedOnce) || (!hasTargetScopes && workspaceState.loading)"
      class="base-card p-6"
      :lines="6"
      :label="t('Loading…')"
    />
    <EmptyState v-else-if="!hasTargetScopes" icon="overview" :title="t('No shared spaces yet')">
      <RouterLink to="/workspaces" class="console-action-link">{{ t('Shared spaces') }}</RouterLink>
    </EmptyState>
    <template v-else>
      <BaseFeedback v-if="error" tone="danger" class="mb-5" :diagnostic="error">
        <template #actions>
          <BaseButton size="sm" variant="secondary" @click="load(false)">{{
            t('Try again')
          }}</BaseButton>
        </template>
      </BaseFeedback>

      <!-- Unified Veilway Conduit Command Stage (Integrated Telemetry + 3-Plane Schematic + 24-Bucket Histogram) -->
      <GatewayFlowMap
        v-model:selection="selection"
        class="mb-5"
        :model="flowModel"
        :window-id="windowId"
        :copied-service-id="copiedServiceId"
        @filter-issues="trafficFilter = 'issues'"
        @copy-command="copyCommand"
        @select-window="windowId = $event"
      >
        <template #telemetry>
          <div class="stage-telemetry" :aria-label="t('Gateway summary')">
            <div class="stage-metric">
              <p class="text-xs font-medium text-muted">{{ t('Registered devices') }}</p>
              <p class="mt-1 flex items-baseline gap-2 tabular-nums">
                <span class="text-2xl font-bold tracking-tight text-ink">
                  {{ flowModel.summary.activeDevices }}
                </span>
                <span v-if="flowModel.summary.activeTrafficDevices > 0" class="text-xs text-muted">
                  {{ t('{count} active', { count: flowModel.summary.activeTrafficDevices }) }}
                </span>
              </p>
            </div>
            <div class="stage-metric">
              <p class="text-xs font-medium text-muted">{{ t('Configured applications') }}</p>
              <p class="mt-1 flex items-baseline gap-2 tabular-nums">
                <span class="text-2xl font-bold tracking-tight text-ink">{{
                  flowModel.summary.totalApplications
                }}</span>
                <span
                  v-if="flowModel.summary.failedApplications > 0"
                  class="text-xs font-semibold text-danger"
                >
                  {{ t('{count} failed', { count: flowModel.summary.failedApplications }) }}
                </span>
                <span
                  v-else-if="flowModel.summary.totalApplications > 0"
                  class="text-xs font-semibold text-ok"
                >
                  {{ t('All reachable') }}
                </span>
              </p>
            </div>
            <div class="stage-metric">
              <p class="text-xs font-medium text-muted">{{ t('Traffic in window') }}</p>
              <p class="mt-1 flex items-baseline gap-2 tabular-nums">
                <span class="text-2xl font-bold tracking-tight text-ink">
                  {{ flowModel.summary.totalTraffic }}
                </span>
                <span v-if="flowModel.summary.bytesTotal > 0" class="text-xs text-muted">
                  {{ formatCompactBytes(flowModel.summary.bytesTotal) }}
                </span>
              </p>
            </div>
            <button
              type="button"
              class="stage-metric text-left transition-colors hover:bg-surface-2/60"
              @click="toggleIssuesFilter"
            >
              <p class="text-xs font-medium text-muted">{{ t('Errors & denials') }}</p>
              <p class="mt-1 flex items-baseline gap-2 tabular-nums">
                <span
                  class="text-2xl font-bold tracking-tight"
                  :class="flowModel.summary.errorTraffic > 0 ? 'text-danger' : 'text-ink'"
                >
                  {{ flowModel.summary.errorTraffic }}
                </span>
                <span
                  v-if="flowModel.summary.deniedTraffic > 0"
                  class="text-xs font-semibold text-danger"
                >
                  {{ t('Stopped at veil') }}
                </span>
                <span v-else-if="flowModel.summary.totalTraffic > 0" class="text-xs text-muted">
                  {{ t('Zero denials') }}
                </span>
              </p>
            </button>
          </div>
        </template>

        <template #inspector>
          <div
            v-if="selectedDevice"
            class="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-surface-2 px-5 py-3 text-xs"
          >
            <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted">
              <strong class="text-sm font-semibold text-ink">{{
                t('Focusing: {name}', { name: selectedDevice.label })
              }}</strong>
              <span v-if="selectedDevice.clientLabel">{{ selectedDevice.clientLabel }}</span>
              <span class="tabular-nums">
                {{ t('Last seen') }}: {{ formatUnix(selectedDevice.lastSeenAt) }}
              </span>
              <span class="tabular-nums">
                {{
                  t('{count} services reached', {
                    count: selectedDevice.connectedServiceIds.length,
                  })
                }}
              </span>
            </div>
            <div class="flex flex-wrap items-center gap-3">
              <button
                type="button"
                class="text-xs font-semibold text-muted transition-colors hover:text-ink"
                @click="selection = null"
              >
                {{ t('Show all') }}
              </button>
              <RouterLink
                to="/devices"
                class="text-xs font-semibold text-accent transition-colors hover:underline"
              >
                {{ t('Manage devices') }}
              </RouterLink>
            </div>
          </div>
          <div
            v-else-if="selectedService"
            class="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-surface-2 px-5 py-3 text-xs"
          >
            <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted">
              <strong class="text-sm font-semibold text-ink">{{
                t('Focusing: {name}', { name: selectedService.label })
              }}</strong>
              <LatencyMeter
                :latency-ms="selectedService.latencyMs"
                :fallback-label="serviceFallbackLabel(selectedService)"
                :tone="serviceStatusTone(selectedService)"
                compact
              />
              <span class="tabular-nums">
                {{ t('{count} events', { count: selectedService.trafficCount }) }}
              </span>
              <span v-if="selectedService.bytesTotal > 0" class="tabular-nums">
                {{ formatCompactBytes(selectedService.bytesTotal) }}
              </span>
            </div>
            <div class="flex flex-wrap items-center gap-3">
              <button
                type="button"
                class="text-xs font-semibold text-muted transition-colors hover:text-ink"
                @click="selection = null"
              >
                {{ t('Show all') }}
              </button>
              <BaseButton
                v-if="selectedService.connectionCommand"
                size="sm"
                variant="primary"
                @click="copyCommand(selectedService.id, selectedService.connectionCommand)"
              >
                <BaseIcon
                  :name="copiedServiceId === selectedService.id ? 'check' : 'copy'"
                  :size="14"
                />
                {{ t(copiedServiceId === selectedService.id ? 'Copied' : 'Copy command') }}
              </BaseButton>
              <RouterLink
                to="/applications"
                class="text-xs font-semibold text-accent transition-colors hover:underline"
              >
                {{ t('Open applications') }}
              </RouterLink>
            </div>
          </div>
        </template>
      </GatewayFlowMap>

      <!-- Full-Width Real-Time Zero-Trust Live Activity Feed -->
      <section
        data-testid="live-feed-stream"
        class="overflow-hidden rounded-xl border border-line bg-surface-1 shadow-xs"
        @mouseenter="hoverPaused = true"
        @mouseleave="onStreamMouseLeave"
      >
        <header
          class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3.5"
        >
          <div class="flex flex-wrap items-center gap-2.5">
            <h2 class="section-title">{{ t('Live activity feed') }}</h2>
            <span
              class="live-pill"
              :class="isFeedPaused ? 'is-paused' : 'is-live'"
              :aria-label="t(isFeedPaused ? 'Paused' : 'Live')"
            >
              <span class="live-pill-dot" aria-hidden="true" />
              {{
                hoverPaused
                  ? t('Hover paused')
                  : autoRefresh
                    ? t('LIVE')
                    : t('Paused')
              }}
            </span>
            <span v-if="selectedDevice || selectedService" class="text-xs text-muted">
              · {{ selectedDevice?.label || selectedService?.label }}
            </span>
          </div>
          <div class="flex flex-wrap items-center gap-3">
            <div class="segmented-group" role="group" :aria-label="t('Status')">
              <button
                type="button"
                class="segmented-option"
                :class="{ 'is-active': trafficFilter === 'all' }"
                :aria-pressed="trafficFilter === 'all'"
                @click="trafficFilter = 'all'"
              >
                {{ t('All') }}
              </button>
              <button
                type="button"
                class="segmented-option"
                :class="{ 'is-active': trafficFilter === 'issues' }"
                :aria-pressed="trafficFilter === 'issues'"
                @click="trafficFilter = 'issues'"
              >
                {{ t('Issues only') }}
              </button>
            </div>
            <RouterLink
              :to="activityLink"
              class="text-xs font-semibold text-accent transition-colors hover:underline"
            >
              {{ t('View all logs') }}
            </RouterLink>
          </div>
        </header>

        <div
          v-if="bufferedItems.length > 0 || laggedSkippedCount > 0"
          class="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-2 px-5 py-2 text-xs"
        >
          <button
            v-if="bufferedItems.length > 0"
            type="button"
            data-testid="live-feed-buffered-banner"
            class="font-semibold text-accent transition-colors hover:underline"
            @click="resumeLiveFeed"
          >
            {{
              t('{count} new activities buffered · Click to resume', {
                count: bufferedItems.length,
              })
            }}
          </button>
          <span v-if="laggedSkippedCount > 0" class="text-muted">
            {{ t('Skipped {count} high-rate activities', { count: laggedSkippedCount }) }}
          </span>
        </div>

        <div
          v-if="!filteredActivity.length"
          class="grid justify-items-center gap-3 px-5 py-8 text-center"
        >
          <p class="text-sm text-muted">{{ t('No recent traffic in this time window.') }}</p>
          <RouterLink
            v-if="flowModel.summary.totalApplications === 0 && canEditWorkspace"
            to="/applications/new"
            class="console-action-link text-xs"
          >
            <BaseIcon name="plus" :size="14" />{{ t('Add an application') }}
          </RouterLink>
        </div>

        <div v-else class="audit-stream">
          <div class="audit-stream-head" aria-hidden="true">
            <span>{{ t('Time') }}</span>
            <span>{{ t('Device · Agent') }}</span>
            <span>{{ t('Upstream & operation') }}</span>
            <span>{{ t('Latency · bytes') }}</span>
            <span class="text-right">{{ t('Outcome') }}</span>
          </div>
          <ul class="divide-y divide-line">
            <li
              v-for="item in filteredActivity"
              :key="item.id"
              class="audit-stream-row"
              :class="{
                'is-blocked': item.tone === 'blocked',
                'is-error': item.tone === 'error',
                'is-clickable': Boolean(item.sessionId || item.auditEventId),
              }"
              :tabindex="item.sessionId || item.auditEventId ? 0 : undefined"
              :role="item.sessionId || item.auditEventId ? 'button' : undefined"
              @click="onFeedRowClick(item)"
              @keydown.enter.prevent="onFeedRowClick(item)"
            >
              <span
                class="audit-col-time font-mono text-xs tabular-nums text-muted"
                :title="item.occurredAt ? formatDateTime(item.occurredAt) : undefined"
              >
                {{ formatAuditTime(item.occurredAt) }}
              </span>
              <div class="audit-col-device min-w-0">
                <p class="truncate text-sm font-semibold text-ink">
                  {{ item.deviceLabel || t('Unknown device') }}
                </p>
                <p v-if="item.clientLabel" class="truncate text-xs text-muted">
                  {{ item.clientLabel }}
                </p>
              </div>
              <div class="audit-col-op min-w-0">
                <div class="flex items-center gap-1.5 min-w-0">
                  <span
                    v-if="item.isCodeSummary"
                    class="shrink-0 rounded border border-line bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-muted"
                  >
                    {{ item.protocol }}
                  </span>
                  <p
                    class="truncate text-ink"
                    :class="
                      item.isCodeSummary
                        ? 'font-mono text-xs font-medium'
                        : 'text-sm font-semibold'
                    "
                    :title="item.summary"
                  >
                    {{ item.summary }}
                  </p>
                </div>
                <p v-if="item.subLabel" class="mt-0.5 truncate text-xs text-muted">
                  {{ item.subLabel }}
                </p>
              </div>
              <div class="audit-col-metrics text-xs tabular-nums text-muted">
                <span v-if="item.latencyMs !== null" class="font-medium text-ink">
                  {{ formatDuration(item.latencyMs) }}
                </span>
                <span v-else class="text-muted">--</span>
                <span v-if="item.bytesTotal > 0">
                  · {{ formatCompactBytes(item.bytesTotal) }}
                </span>
              </div>
              <div class="audit-col-status">
                <span
                  class="verdict-pill"
                  :class="`is-${item.tone}`"
                  :data-feed-tone="item.tone"
                >
                  <span class="verdict-glyph" aria-hidden="true">{{
                    item.tone === 'ok' ? '●' : item.tone === 'blocked' ? '✕' : '⚠'
                  }}</span>
                  <span>{{ t(item.badgeLabel) }}</span>
                </span>
              </div>
            </li>
          </ul>
        </div>
      </section>

      <ConnectionSessionDetailModal
        v-if="sessionModalOpen"
        v-model:open="sessionModalOpen"
        :scope="inspectScope"
        :session-id="inspectSessionId"
        :highlight-seq="inspectHighlightSeq"
        :initial-recording-id="inspectRecordingId"
        :logs-link="activityLink"
      />

      <BaseModal
        v-if="auditModalOpen"
        v-model="auditModalOpen"
        variant="drawer"
        :title="t('Log details')"
      >
        <div v-if="selectedAuditRow" class="space-y-4 text-xs">
          <div class="flex items-start justify-between gap-3 border-b border-line pb-3">
            <div class="min-w-0">
              <h3 class="break-words text-base font-semibold text-ink">
                {{ selectedAuditRow.summary }}
              </h3>
              <p v-if="selectedAuditRow.subLabel" class="mt-1 text-muted">
                {{ selectedAuditRow.subLabel }}
              </p>
            </div>
            <BaseTag
              :tone="
                selectedAuditRow.tone === 'ok'
                  ? 'success'
                  : selectedAuditRow.tone === 'blocked'
                    ? 'danger'
                    : 'warning'
              "
            >
              {{ t(selectedAuditRow.badgeLabel) }}
            </BaseTag>
          </div>
          <dl class="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <dt class="text-muted">{{ t('Time') }}</dt>
              <dd class="mt-0.5 font-medium tabular-nums text-ink">
                {{ formatDateTime(selectedAuditRow.occurredAt) }}
              </dd>
            </div>
            <div>
              <dt class="text-muted">{{ t('Device · Agent') }}</dt>
              <dd class="mt-0.5 font-medium text-ink">
                {{
                  [selectedAuditRow.deviceLabel, selectedAuditRow.clientLabel]
                    .filter(Boolean)
                    .join(' · ') || t('Unknown device')
                }}
              </dd>
            </div>
            <div v-if="selectedAuditRow.auditEventId" class="sm:col-span-2">
              <dt class="text-muted">{{ t('Invocation ID') }}</dt>
              <dd class="mt-0.5 font-mono text-[11px] break-all text-ink">
                {{ selectedAuditRow.auditEventId }}
              </dd>
            </div>
          </dl>
        </div>
        <template #footer>
          <RouterLink
            :to="activityLink"
            class="mr-auto text-xs font-semibold text-accent transition-colors hover:underline"
            @click="auditModalOpen = false"
          >
            {{ t('View all logs') }}
          </RouterLink>
          <BaseButton variant="ghost" @click="auditModalOpen = false">{{ t('Close') }}</BaseButton>
        </template>
      </BaseModal>
    </template>
  </div>
</template>

<style scoped>
.live-cadence-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-height: 36px;
  padding: 6px 12px;
  border-radius: 8px;
  border: 1px solid var(--color-line);
  background: var(--color-surface-1);
  color: var(--color-ink);
  font-size: var(--type-caption);
  font-weight: 600;
  white-space: nowrap;
  transition:
    border-color 140ms cubic-bezier(0.22, 1, 0.36, 1),
    background-color 140ms cubic-bezier(0.22, 1, 0.36, 1),
    color 140ms cubic-bezier(0.22, 1, 0.36, 1);
}
.live-cadence-btn:hover {
  border-color: var(--color-line-strong);
  background: var(--color-surface-2);
}
.live-cadence-btn.is-paused {
  color: var(--color-muted);
}
.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}
.stage-telemetry {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  border-bottom: 1px solid var(--color-line);
  background: var(--color-surface-1);
}
.stage-metric {
  padding: 13px 20px;
  border-bottom: 1px solid var(--color-line);
}
.stage-metric:nth-child(odd) {
  border-right: 1px solid var(--color-line);
}
.stage-metric:nth-last-child(-n + 2) {
  border-bottom: none;
}
.audit-stream-head {
  display: none;
}
.audit-stream-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 6px 12px;
  padding: 12px 16px;
  align-items: center;
  transition: background-color 140ms cubic-bezier(0.22, 1, 0.36, 1);
}
.audit-stream-row:hover {
  background: color-mix(in srgb, var(--color-accent) 3.5%, var(--color-surface-1));
}
.audit-stream-row.is-clickable {
  cursor: pointer;
}
.audit-stream-row.is-blocked {
  background: color-mix(in srgb, var(--color-danger) 4%, var(--color-surface-1));
}
.audit-stream-row.is-error {
  background: color-mix(in srgb, #d97706 4%, var(--color-surface-1));
}
.live-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
  border: 1px solid var(--color-line);
}
.live-pill.is-live {
  color: var(--color-ok);
  border-color: color-mix(in srgb, var(--color-ok) 30%, var(--color-line));
  background: color-mix(in srgb, var(--color-ok) 8%, var(--color-surface-1));
}
.live-pill.is-paused {
  color: var(--color-muted);
  background: var(--color-surface-2);
}
.live-pill-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}
.verdict-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  max-width: 210px;
  padding: 2px 9px;
  border-radius: 999px;
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 11px;
  font-weight: 600;
  line-height: 1.35;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  border: 1px solid var(--color-line);
}
.verdict-pill.is-ok {
  color: var(--color-ok);
  border-color: color-mix(in srgb, var(--color-ok) 32%, var(--color-line));
  background: color-mix(in srgb, var(--color-ok) 10%, var(--color-surface-1));
}
.verdict-pill.is-blocked {
  color: var(--color-danger);
  border-color: color-mix(in srgb, var(--color-danger) 35%, var(--color-line));
  background: color-mix(in srgb, var(--color-danger) 10%, var(--color-surface-1));
}
.verdict-pill.is-error {
  color: #b45309;
  border-color: color-mix(in srgb, #d97706 38%, var(--color-line));
  background: color-mix(in srgb, #f59e0b 12%, var(--color-surface-1));
}
:global([data-theme='dark']) .verdict-pill.is-error {
  color: #fbbf24;
}
.verdict-glyph {
  font-size: 9px;
  line-height: 1;
  flex-shrink: 0;
}
.audit-col-time {
  grid-column: 1;
  grid-row: 1;
}
.audit-col-status {
  grid-column: 2;
  grid-row: 1;
  justify-self: end;
}
.audit-col-device {
  grid-column: 1 / -1;
}
.audit-col-op {
  grid-column: 1 / -1;
}
.audit-col-metrics {
  grid-column: 1 / -1;
}
@media (min-width: 768px) {
  .audit-stream-head {
    display: grid;
    grid-template-columns: 88px minmax(136px, 0.9fr) minmax(240px, 1.6fr) 128px minmax(136px, auto);
    gap: 12px;
    align-items: center;
    padding: 9px 20px;
    border-bottom: 1px solid var(--color-line);
    background: var(--color-surface-2);
    font-size: var(--type-caption);
    font-weight: 600;
    color: var(--color-muted);
  }
  .audit-stream-row {
    grid-template-columns: 88px minmax(136px, 0.9fr) minmax(240px, 1.6fr) 128px minmax(136px, auto);
    gap: 12px;
    padding: 11px 20px;
  }
  .audit-col-time,
  .audit-col-device,
  .audit-col-op,
  .audit-col-metrics,
  .audit-col-status {
    grid-column: auto;
    grid-row: auto;
  }
}
@media (min-width: 1024px) {
  .stage-telemetry {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
  .stage-metric {
    border-bottom: none;
    border-right: 1px solid var(--color-line);
  }
  .stage-metric:last-child {
    border-right: none;
  }
}
</style>
