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
  type ApplicationSummary,
  type AuditEvent,
  type ConnectionAuditRecord,
  type Installation,
} from '../../lib/api'
import { operationNameLabel } from '../../lib/audit-display'
import { formatCompactBytes, formatDuration } from '../../lib/format'
import { formatDateTime, t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import LatencyMeter from '../../components/base/LatencyMeter.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import { useApplicationLatencies } from '../applications/useApplicationLatencies'
import GatewayFlowMap, { type FlowSelection } from './GatewayFlowMap.vue'
import { buildGatewayFlowModel, type FlowServiceNode } from './flow-model'

const WINDOWS = [
  { id: '1h', seconds: 3600, label: 'Last hour' },
  { id: '24h', seconds: 86_400, label: 'Last 24 hours' },
  { id: '7d', seconds: 604_800, label: 'Last 7 days' },
] as const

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
const copiedServiceId = ref('')
let copyTimer: ReturnType<typeof setTimeout> | undefined
let pollTimer: ReturnType<typeof setInterval> | undefined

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

const filteredActivity = computed(() => {
  const active = selection.value
  let items = active
    ? flowModel.value.recentActivity.filter((item) =>
        active.kind === 'device' ? item.deviceId === active.id : item.serviceId === active.id,
      )
    : flowModel.value.recentActivity
  if (trafficFilter.value === 'issues') {
    items = items.filter((item) => item.isError)
  }
  return items.slice(0, 12)
})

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
    const perScope = await Promise.all(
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
    )
    if (version !== generation) return
    installations.value = perScope.flatMap((entry) => entry.devices)
    applications.value = perScope.flatMap((entry) => entry.apps)
    sessions.value = perScope.flatMap((entry) => entry.sessions)
    events.value = perScope.flatMap((entry) => entry.events)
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
    void load(false)
  },
  { immediate: true },
)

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

      <!-- Full-Width Structured Zero-Trust Audit Stream -->
      <section class="overflow-hidden rounded-xl border border-line bg-surface-1 shadow-xs">
        <header
          class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3.5"
        >
          <div class="flex flex-wrap items-center gap-2.5">
            <h2 class="section-title">{{ t('Recent traffic') }}</h2>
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
            <span class="text-right">{{ t('Decision') }}</span>
          </div>
          <ul class="divide-y divide-line">
            <li
              v-for="item in filteredActivity"
              :key="item.id"
              class="audit-stream-row"
              :class="{ 'is-error': item.isError }"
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
                <p class="truncate text-sm font-semibold text-ink">
                  {{ item.serviceLabel || operationLabel(item.operation) }}
                </p>
                <p class="truncate text-xs text-muted">
                  {{
                    [operationLabel(item.operation), item.scopeLabel].filter(Boolean).join(' · ')
                  }}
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
                <StatusTag :status="item.status" />
              </div>
            </li>
          </ul>
        </div>
      </section>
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
.audit-stream-row.is-error {
  background: color-mix(in srgb, var(--color-danger) 4%, var(--color-surface-1));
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
    grid-template-columns: 96px minmax(140px, 0.95fr) minmax(220px, 1.45fr) 136px 120px;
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
    grid-template-columns: 96px minmax(140px, 0.95fr) minmax(220px, 1.45fr) 136px 120px;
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
