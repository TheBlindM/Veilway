<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  personalWorkspace,
  refreshWorkspaces,
  useObservabilityScope,
  workspaceScopeLabel,
  workspaceState,
  type WithScope,
} from '../../app/workspace'
import { api, ApiError, type AuditEvent, type ConfigurationEvent } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { collectPagesUpTo, mergeScopedRecords } from './scoped-logs'
import {
  applicationTypeLabel,
  clientLabel,
  connectorLabel,
  isDiscoveryTool,
  operationNameLabel,
  operationWithCode,
} from '../../lib/audit-display'
import { t, formatDateTime } from '../../lib/i18n'
import { formatBytes, formatDuration } from '../../lib/format'
import { principalLabel, shortId } from '../../lib/principal'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BasePagination from '../../components/base/BasePagination.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import ExecutionContent from './ExecutionContent.vue'
import ConnectionSessions from './ConnectionSessions.vue'
import OperationReviews from './OperationReviews.vue'
import OperationAudits from './OperationAudits.vue'
import ConnectionSessionDetailModal from './ConnectionSessionDetailModal.vue'

const INVOCATION_PAGE_SIZE = 50
const CONFIGURATION_PAGE_SIZE = 20

type ScopedAuditEvent = WithScope<AuditEvent>
type ScopedConfigurationEvent = WithScope<ConfigurationEvent>

const invocations = ref<ScopedAuditEvent[]>([])
const changes = ref<ScopedConfigurationEvent[]>([])
const invocationsTotal = ref(0)
const changesTotal = ref(0)
const invocationsLoading = ref(false)
const changesLoading = ref(false)
const invocationsError = ref('')
const changesError = ref('')
const {
  initialQuery,
  scopeSlug,
  activeScope,
  isAllScopes,
  targetWorkspaces,
  hasTargetScopes,
  scopeOptions,
} = useObservabilityScope(() => t('Personal activity'))
const streamView = ref<'all' | 'executions' | 'operations' | 'connections' | 'changes'>(
  initialQuery?.stream === 'operations' ? 'operations' : 'all',
)
const operations = ref<InstanceType<typeof OperationAudits>>()
const operationSession = ref<{ slug: string; id: string } | null>(null)
const auditScopes = computed(() =>
  targetWorkspaces.value.map((workspace) => ({
    slug: workspace.slug,
    label: isAllScopes.value
      ? workspaceScopeLabel(workspace, targetWorkspaces.value, personalWorkspace.value?.slug)
      : undefined,
  })),
)
const initialApplicationQuery =
  typeof initialQuery?.application === 'string' ? initialQuery.application : ''
let pendingInitialApplication = initialApplicationQuery
const copiedTraceId = ref(false)
const copiedFieldKey = ref('')
const showFullIds = ref(false)
let copyTimer: ReturnType<typeof setTimeout> | undefined
let fieldCopyTimer: ReturnType<typeof setTimeout> | undefined

const connectionSessions = ref<InstanceType<typeof ConnectionSessions>>()
// Per-list request counters discard out-of-order responses when the operator
// pages or filters faster than the network answers.
let invocationsRequest = 0
let changesRequest = 0

const page = ref(1)
const changesPage = ref(1)
const sinceFilter = ref('')
const userFilter = ref(''),
  applicationFilter = ref(''),
  clientFilter = ref('')
const statusFilter = ref<'all' | 'success' | 'denied' | 'error'>('all')

// Filter menus accumulate every actor/application seen in this workspace, so
// paging cannot blank out the currently selected filter value.
const actorOptions = ref<Array<[string, string]>>([])
const applicationOptions = ref<Array<[string, string]>>([])
function rememberFilterOptions(events: AuditEvent[]) {
  const actors = new Map(actorOptions.value)
  const applications = new Map(applicationOptions.value)
  for (const event of events) {
    const context = event.context
    if (context?.user_id) actors.set(context.user_id, context.user_name || context.user_id)
    if (context?.application_id)
      applications.set(context.application_id, context.application_name || context.application_id)
  }
  actorOptions.value = [...actors.entries()]
  applicationOptions.value = [...applications.entries()]
}

const knownUserNames = computed<Record<string, string>>(() => {
  const names: Record<string, string> = Object.fromEntries(actorOptions.value)
  const currentUser = authState.user
  const label = currentUser?.display_name || currentUser?.username
  if (currentUser && label) {
    if (currentUser.subject) names[currentUser.subject] = label
    if (currentUser.id) names[currentUser.id] = label
  }
  return names
})

const selectedEvent = ref<ScopedAuditEvent | null>(null)
const detailsOpen = computed({
  get: () => selectedEvent.value !== null,
  set: (val: boolean) => {
    if (!val) selectedEvent.value = null
  },
})

const selectedIndex = computed(() =>
  selectedEvent.value
    ? invocations.value.findIndex((item) => item.id === selectedEvent.value?.id)
    : -1,
)

function stepSelectedEvent(delta: number) {
  const idx = selectedIndex.value
  if (idx < 0) return
  const next = invocations.value[idx + delta]
  if (next) selectedEvent.value = next
}

async function copyInvocationId() {
  if (!selectedEvent.value) return
  try {
    await navigator.clipboard.writeText(selectedEvent.value.id)
    copiedTraceId.value = true
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copiedTraceId.value = false
    }, 2200)
  } catch {
    copiedTraceId.value = false
  }
}

async function copyFieldCode(key: string, value: string) {
  try {
    await navigator.clipboard.writeText(value)
    copiedFieldKey.value = key
    if (fieldCopyTimer) clearTimeout(fieldCopyTimer)
    fieldCopyTimer = setTimeout(() => {
      copiedFieldKey.value = ''
    }, 2000)
  } catch {
    copiedFieldKey.value = ''
  }
}

function formatCode(value: string, copyable?: boolean): string {
  if (!copyable || showFullIds.value) return value
  return shortId(value)
}

function onDrawerKeydown(event: KeyboardEvent) {
  if (!detailsOpen.value) return
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    stepSelectedEvent(1)
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    stepSelectedEvent(-1)
  }
}

const hasInvocationFilters = computed(
  () =>
    statusFilter.value !== 'all' ||
    Boolean(userFilter.value || applicationFilter.value || clientFilter.value || sinceFilter.value),
)

const clientOptions = computed(() => [
  { value: '', label: t('All clients') },
  ...[
    'antigravity',
    'workbuddy',
    'workbuddy-ai',
    'codebuddy',
    'codex',
    'claude-code',
    'claude-desktop',
    'cursor',
    'windsurf',
    'veilway-cli',
    'zcode',
    'dsh-desktop',
    'mcp',
  ].map((value) => ({
    value,
    label: clientLabel(value),
  })),
])
function operationLabel(event: AuditEvent): string {
  return operationNameLabel(event.context?.operation || event.tool_name)
}
function logTitle(event: AuditEvent): string {
  const application = event.context?.application_name
  return application ? `${application} · ${operationLabel(event)}` : operationLabel(event)
}
function executionOrigin(event: ScopedAuditEvent): string {
  return [
    event.context?.user_name || (event.context?.user_id ? shortId(event.context.user_id) : ''),
    event.scopeLabel,
    clientLabel(event.context?.client_type),
    event.context?.device_name ||
      (event.agent_id ? `${t('Device')} ${shortId(event.agent_id)}` : ''),
  ]
    .filter(Boolean)
    .join(' · ')
}
const executionFields = computed(() => {
  const event = selectedEvent.value
  if (!event) return []
  const httpRequest = event.context?.connection?.http_request
  const asset = event.context?.connection?.jumpserver_asset
  return [
    {
      label: 'User',
      value:
        event.context?.user_name ||
        (event.context?.user_id ? shortId(event.context.user_id) : undefined),
    },
    { label: 'Scope', value: event.scopeLabel },
    { label: 'Client', value: clientLabel(event.context?.client_type) },
    { label: 'Device', value: event.context?.device_name },
    {
      label: 'Application',
      value:
        event.context?.application_name ||
        (event.context?.application_id ? shortId(event.context.application_id) : undefined),
    },
    { label: 'Operation', value: operationWithCode(event.context?.operation) },
    { label: 'Application type', value: applicationTypeLabel(event.context?.application_type) },
    { label: 'Tool Name', value: operationWithCode(event.tool_name) },
    { label: 'Timestamp', value: formatDateTime(event.occurred_at) },
    { label: 'Latency', value: formatDuration(event.latency_ms) },
    { label: 'Input size', value: formatBytes(event.bytes_in) },
    { label: 'Output size', value: formatBytes(event.bytes_out) },
    { label: 'Asset name', value: asset?.name },
    { label: 'Asset account', value: asset?.account },
    { label: 'Asset UUID', value: asset?.asset_id },
    { label: 'Asset record ID', value: asset?.id },
    { label: 'HTTP status', value: httpRequest?.status },
    { label: 'Configured route', value: httpRequest?.route_id },
    { label: 'Authentication', value: httpRequest?.authentication },
    { label: 'Transfer result', value: t(httpRequest?.outcome) },
    { label: 'Connection limit scope', value: event.context?.connection?.budget_scope },
    { label: 'Error Code', value: event.error_code },
  ].filter(({ value }) => value !== undefined && value !== null && value !== '')
})

interface TraceField {
  key: string
  label: string
  summary?: string
  hint?: string
  code?: string
  copyable?: boolean
}

const traceFields = computed<TraceField[]>(() => {
  const event = selectedEvent.value
  if (!event) return []
  const fields: TraceField[] = []
  const push = (field: TraceField) => {
    if (field.summary || field.code) fields.push(field)
  }

  push({
    key: 'invocation',
    label: 'Invocation trace',
    summary: t('Single call audit ID'),
    code: event.id,
    copyable: true,
  })

  if (event.agent_id) {
    push({
      key: 'device',
      label: 'Registered device',
      summary: event.context?.device_name || t('Device identifier'),
      hint: event.context?.device_name ? t('Matches Device ID on the Devices page') : undefined,
      code: event.agent_id,
      copyable: true,
    })
  }

  if (event.context?.user_id) {
    push({
      key: 'user',
      label: 'User account',
      summary:
        event.context.user_name ||
        knownUserNames.value[event.context.user_id] ||
        t('Account identifier'),
      code: event.context.user_id,
      copyable: true,
    })
  }

  if (event.context?.application_id) {
    push({
      key: 'application',
      label: 'Target application',
      summary: event.context.application_name || t('Application identifier'),
      code: event.context.application_id,
      copyable: true,
    })
  }

  if (event.context?.connection?.id) {
    const source = event.context.connection.source
    push({
      key: 'connection',
      label: 'Connection session',
      summary:
        source.kind === 'shared'
          ? t('Shared space: {name}', { name: source.workspace_name })
          : t('Personal application connection'),
      code: event.context.connection.id,
      copyable: true,
    })
  }

  if (event.context?.runtime_session_id) {
    const client = clientLabel(event.context.client_type)
    push({
      key: 'runtime',
      label: 'Client runtime session',
      summary: client
        ? t('{client} process session', { client })
        : t('Agent client process session'),
      hint: t('Listed under Devices → Device details → Agent sessions'),
      code: event.context.runtime_session_id,
      copyable: true,
    })
  }

  if (event.session_id) {
    push({
      key: 'token',
      label: 'Access token',
      summary: t('Short-lived DPoP token'),
      hint: t('Auto-renewed request credential'),
      code: event.session_id,
      copyable: true,
    })
  }

  if (event.capability_id) {
    push({
      key: 'capability',
      label: 'Authorization grant',
      summary: event.context?.device_name
        ? t('Paired device grant ({device})', { device: event.context.device_name })
        : t('Capability policy grant'),
      code: event.capability_id,
      copyable: true,
    })
  }

  if (event.mcp_request_id !== null && event.mcp_request_id !== '') {
    const numeric = /^\d+$/.test(event.mcp_request_id)
    push({
      key: 'mcp_request',
      label: 'MCP request #',
      summary: numeric
        ? t('Request #{id} in this client connection', { id: event.mcp_request_id })
        : t('Client request correlation ID'),
      code: numeric ? undefined : event.mcp_request_id,
      copyable: !numeric,
    })
  }

  if (event.contract_version !== null || event.tool_name) {
    const toolNameLabel = operationNameLabel(event.tool_name)
    push({
      key: 'contract',
      label: 'Tool contract',
      summary: toolNameLabel !== event.tool_name ? toolNameLabel : undefined,
      code:
        event.contract_version !== null
          ? `${event.tool_name} · v${event.contract_version}`
          : event.tool_name,
    })
  }

  if (event.connector_ref) {
    push({
      key: 'connector',
      label: 'Gateway module',
      summary: connectorLabel(event.connector_ref) || undefined,
      code: event.connector_ref,
    })
  }

  if (event.implementation) {
    push({
      key: 'implementation',
      label: 'Implementation',
      summary: connectorLabel(event.implementation.id) || undefined,
      code: `${event.implementation.id}@${event.implementation.version}`,
    })
    if (event.implementation.artifact_digest) {
      push({
        key: 'digest',
        label: 'Artifact digest',
        code: event.implementation.artifact_digest,
        copyable: true,
      })
    }
    if (event.implementation.signer_key_id) {
      push({
        key: 'signer',
        label: 'Signer key ID',
        code: event.implementation.signer_key_id,
        copyable: true,
      })
    }
  }

  return fields
})

function failure(cause: unknown, fallback: string): string {
  return cause instanceof ApiError ? cause.message : fallback
}

async function loadInvocations() {
  const scopes = targetWorkspaces.value
  const allScopes = isAllScopes.value
  const allWorkspaces = workspaceState.workspaces
  const personalSlug = personalWorkspace.value?.slug
  const request = ++invocationsRequest
  if (!scopes.length) {
    invocations.value = []
    invocationsTotal.value = 0
    invocationsLoading.value = false
    invocationsError.value = ''
    return
  }
  invocationsLoading.value = true
  invocationsError.value = ''
  const baseFilter: Record<string, string | number> = {
    ...(statusFilter.value !== 'all' ? { status: statusFilter.value } : {}),
    ...(userFilter.value ? { user_id: userFilter.value } : {}),
    ...(applicationFilter.value ? { application_id: applicationFilter.value } : {}),
    ...(clientFilter.value ? { client_type: clientFilter.value } : {}),
    ...(sinceFilter.value
      ? { since: Math.floor(Date.now() / 1000) - Number(sinceFilter.value) }
      : {}),
  }
  const offset = (page.value - 1) * INVOCATION_PAGE_SIZE
  try {
    if (!allScopes) {
      const workspace = scopes[0]
      const result = await api.listFilteredAuditEvents(workspace.slug, {
        ...baseFilter,
        limit: INVOCATION_PAGE_SIZE,
        offset,
      })
      if (request !== invocationsRequest) return
      invocations.value = result.events.map((event) => ({
        ...event,
        workspaceSlug: workspace.slug,
      }))
      invocationsTotal.value = result.total
      rememberFilterOptions(result.events)
      return
    }

    const needed = offset + INVOCATION_PAGE_SIZE
    const perScope = await Promise.all(
      scopes.map(async (workspace) => {
        const result = await collectPagesUpTo(needed, async (limit, nextOffset) => {
          const pageResult = await api.listFilteredAuditEvents(workspace.slug, {
            ...baseFilter,
            limit,
            offset: nextOffset,
          })
          return { items: pageResult.events, total: pageResult.total }
        })
        const label = workspaceScopeLabel(workspace, allWorkspaces, personalSlug)
        return {
          total: result.total,
          events: result.items.map<ScopedAuditEvent>((event) => ({
            ...event,
            workspaceSlug: workspace.slug,
            scopeLabel: label,
          })),
        }
      }),
    )
    if (request !== invocationsRequest) return
    const merged = mergeScopedRecords(
      perScope.map((entry) => entry.events),
      (event) => event.id,
      (event) => Date.parse(event.occurred_at) || 0,
    )
    rememberFilterOptions(merged)
    invocations.value = merged.slice(offset, offset + INVOCATION_PAGE_SIZE)
    invocationsTotal.value = perScope.reduce((sum, entry) => sum + entry.total, 0)
  } catch (cause) {
    if (request === invocationsRequest)
      invocationsError.value = failure(cause, 'Unable to load logs.')
  } finally {
    if (request === invocationsRequest) invocationsLoading.value = false
  }
}

async function loadChanges() {
  const scopes = targetWorkspaces.value
  const allScopes = isAllScopes.value
  const allWorkspaces = workspaceState.workspaces
  const personalSlug = personalWorkspace.value?.slug
  const request = ++changesRequest
  if (!scopes.length) {
    changes.value = []
    changesTotal.value = 0
    changesLoading.value = false
    changesError.value = ''
    return
  }
  changesLoading.value = true
  changesError.value = ''
  const offset = (changesPage.value - 1) * CONFIGURATION_PAGE_SIZE
  try {
    if (!allScopes) {
      const workspace = scopes[0]
      const result = await api.listConfigurationEvents(
        workspace.slug,
        CONFIGURATION_PAGE_SIZE,
        offset,
      )
      if (request === changesRequest) {
        changes.value = result.events.map((event) => ({
          ...event,
          workspaceSlug: workspace.slug,
        }))
        changesTotal.value = result.total
      }
      return
    }

    const needed = offset + CONFIGURATION_PAGE_SIZE
    const perScope = await Promise.all(
      scopes.map(async (workspace) => {
        const result = await collectPagesUpTo(needed, async (limit, nextOffset) => {
          const pageResult = await api.listConfigurationEvents(workspace.slug, limit, nextOffset)
          return { items: pageResult.events, total: pageResult.total }
        })
        const label = workspaceScopeLabel(workspace, allWorkspaces, personalSlug)
        return {
          total: result.total,
          events: result.items.map<ScopedConfigurationEvent>((event) => ({
            ...event,
            workspaceSlug: workspace.slug,
            scopeLabel: label,
          })),
        }
      }),
    )
    if (request !== changesRequest) return
    const merged = mergeScopedRecords(
      perScope.map((entry) => entry.events),
      (event) => event.id,
      (event) => event.occurred_at,
    )
    changes.value = merged.slice(offset, offset + CONFIGURATION_PAGE_SIZE)
    changesTotal.value = perScope.reduce((sum, entry) => sum + entry.total, 0)
  } catch (cause) {
    if (request === changesRequest)
      changesError.value = failure(cause, 'Unable to load configuration logs.')
  } finally {
    if (request === changesRequest) changesLoading.value = false
  }
}

function changePage(next: number) {
  page.value = next
  void loadInvocations()
}

function changeConfigurationPage(next: number) {
  changesPage.value = next
  void loadChanges()
}

const logsLoading = computed(
  () =>
    invocationsLoading.value ||
    changesLoading.value ||
    !!connectionSessions.value?.loading ||
    !!operations.value?.loading,
)

function refresh() {
  void operations.value?.load()
  void connectionSessions.value?.load()
  void loadInvocations()
  void loadChanges()
}

function clearInvocationFilters() {
  statusFilter.value = 'all'
  userFilter.value = ''
  applicationFilter.value = ''
  clientFilter.value = ''
  sinceFilter.value = ''
}

const scopeKey = computed(
  () => `${activeScope.value}::${targetWorkspaces.value.map((w) => w.slug).join(',')}`,
)

watch(
  scopeKey,
  () => {
    selectedEvent.value = null
    operationSession.value = null
    page.value = 1
    changesPage.value = 1
    clearInvocationFilters()
    if (pendingInitialApplication) {
      applicationFilter.value = pendingInitialApplication
      pendingInitialApplication = ''
    }
    actorOptions.value = []
    applicationOptions.value = []
    invocations.value = []
    changes.value = []
    invocationsTotal.value = 0
    changesTotal.value = 0
    void loadChanges()
  },
  { immediate: true, flush: 'sync' },
)
watch(
  [scopeKey, statusFilter, userFilter, applicationFilter, clientFilter, sinceFilter],
  () => {
    page.value = 1
    void loadInvocations()
  },
  { immediate: true },
)
onMounted(() => {
  window.addEventListener('keydown', onDrawerKeydown)
})
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onDrawerKeydown)
  if (copyTimer) clearTimeout(copyTimer)
  if (fieldCopyTimer) clearTimeout(fieldCopyTimer)
  invocationsRequest++
  changesRequest++
})
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Logs')"
      :description="t('Review connections, Agent runs, and configuration changes.')"
    >
      <template #actions>
        <div class="segmented-group" role="group" :aria-label="t('Log stream')">
          <button
            v-for="tab in [
              { id: 'all', label: 'All streams' },
              { id: 'executions', label: 'Agent execution logs' },
              { id: 'operations', label: 'Operation audit' },
              { id: 'connections', label: 'Native connection sessions' },
              { id: 'changes', label: 'Configuration and connection logs' },
            ] as const"
            :key="tab.id"
            type="button"
            class="segmented-option"
            :class="{ 'is-active': streamView === tab.id }"
            :aria-pressed="streamView === tab.id"
            @click="streamView = tab.id"
          >
            {{ t(tab.label) }}
          </button>
        </div>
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
        <BaseButton
          v-if="hasTargetScopes"
          variant="secondary"
          :loading="logsLoading"
          @click="refresh"
        >
          <BaseIcon v-if="!logsLoading" name="refresh" :size="15" />
          {{ t('Refresh') }}
        </BaseButton>
      </template>
    </BasePageHeader>
    <OperationReviews v-if="hasTargetScopes" :slugs="targetWorkspaces.map((w) => w.slug)" />

    <BaseFeedback v-if="workspaceState.error && !hasTargetScopes" tone="danger">
      {{ t(workspaceState.error) }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="refreshWorkspaces">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <BaseSkeleton
      v-else-if="!hasTargetScopes && workspaceState.loading"
      class="base-card p-6"
      :label="t('Loading…')"
    />
    <EmptyState v-else-if="!hasTargetScopes" icon="activity" :title="t('No shared spaces yet')">
      <RouterLink to="/workspaces" class="console-action-link">{{ t('Shared spaces') }}</RouterLink>
    </EmptyState>
    <template v-else>
      <section
        v-show="streamView === 'all' || streamView === 'executions'"
        class="base-card mb-5 overflow-hidden"
      >
        <div
          class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4"
        >
          <h2 class="section-title">{{ t('Agent execution logs') }}</h2>
          <div class="segmented-group" role="group" :aria-label="t('Status')">
            <button
              type="button"
              class="segmented-option"
              :class="{ 'is-active': statusFilter === 'all' }"
              :aria-pressed="statusFilter === 'all'"
              @click="statusFilter = 'all'"
            >
              {{ t('All') }}
            </button>
            <button
              type="button"
              class="segmented-option"
              :class="{ 'is-active': statusFilter === 'success' }"
              :aria-pressed="statusFilter === 'success'"
              @click="statusFilter = 'success'"
            >
              <span class="size-1.5 shrink-0 rounded-full bg-ok" aria-hidden="true" />
              {{ t('Success') }}
            </button>
            <button
              type="button"
              class="segmented-option"
              :class="{ 'is-active': statusFilter === 'denied' }"
              :aria-pressed="statusFilter === 'denied'"
              @click="statusFilter = 'denied'"
            >
              <span class="size-1.5 shrink-0 rounded-full bg-danger" aria-hidden="true" />
              {{ t('Denied') }}
            </button>
            <button
              type="button"
              class="segmented-option"
              :class="{ 'is-active': statusFilter === 'error' }"
              :aria-pressed="statusFilter === 'error'"
              @click="statusFilter = 'error'"
            >
              <span class="size-1.5 shrink-0 rounded-full bg-danger" aria-hidden="true" />
              {{ t('Error') }}
            </button>
          </div>
        </div>

        <div class="p-5">
          <div class="log-filters mb-4">
            <BaseSelect
              v-model="sinceFilter"
              :label="t('Time')"
              :options="[
                { value: '', label: t('Any time') },
                { value: '3600', label: t('Last hour') },
                { value: '86400', label: t('Last day') },
                { value: '604800', label: t('Last week') },
              ]"
            />
            <BaseSelect
              v-model="userFilter"
              :label="t('User')"
              :options="[
                { value: '', label: t('All users') },
                ...actorOptions.map(([value, label]) => ({ value, label })),
              ]"
            />
            <BaseSelect
              v-model="applicationFilter"
              :label="t('Application')"
              :options="[
                { value: '', label: t('All applications') },
                ...applicationOptions.map(([value, label]) => ({ value, label })),
              ]"
            />
            <BaseSelect v-model="clientFilter" :label="t('Client')" :options="clientOptions" />
          </div>
          <BaseFeedback v-if="invocationsError" tone="danger" class="mb-3">
            {{ t(invocationsError) }}
            <template #actions>
              <BaseButton size="sm" variant="secondary" @click="loadInvocations">{{
                t('Try again')
              }}</BaseButton>
            </template>
          </BaseFeedback>
          <BaseSkeleton
            v-if="invocationsLoading && !invocations.length"
            class="py-4"
            :label="t('Loading…')"
          />
          <div v-else-if="!invocations.length && !invocationsError" class="log-empty">
            <p>
              {{
                t(hasInvocationFilters ? 'No logs matching this filter' : 'No execution logs yet')
              }}
            </p>
            <BaseButton
              v-if="hasInvocationFilters"
              variant="secondary"
              size="sm"
              @click="clearInvocationFilters"
            >
              {{ t('Clear filters') }}
            </BaseButton>
          </div>
          <ul v-else-if="invocations.length" class="divide-y divide-line border-t border-line">
            <li v-for="event in invocations" :key="event.id">
              <button
                type="button"
                class="flex w-full flex-wrap items-center justify-between gap-3 rounded-lg px-2 py-3.5 text-left text-xs transition-colors duration-100 hover:bg-surface-2/70 focus-visible:outline-2 focus-visible:outline-accent"
                :class="{ 'bg-accent-dim': selectedEvent?.id === event.id }"
                @click="selectedEvent = event"
              >
                <div class="min-w-0 flex-1">
                  <strong class="block break-words text-sm font-semibold text-ink">{{
                    logTitle(event)
                  }}</strong>
                  <p v-if="executionOrigin(event)" class="mt-1 break-words text-muted">
                    {{ executionOrigin(event) }}
                  </p>
                  <p class="mt-0.5 tabular-nums text-muted">
                    {{ formatDateTime(event.occurred_at) }} · {{ formatDuration(event.latency_ms) }}
                  </p>
                </div>
                <div class="flex items-center gap-2.5">
                  <span v-if="event.error_code" class="font-mono text-danger">{{
                    event.error_code
                  }}</span>
                  <StatusTag :status="event.status" />
                  <BaseIcon name="chevron" :size="14" class="text-muted" />
                </div>
              </button>
            </li>
          </ul>
          <BasePagination
            v-if="invocationsTotal > 0"
            :page="page"
            :total="invocationsTotal"
            :page-size="INVOCATION_PAGE_SIZE"
            :loading="invocationsLoading"
            :label="t('Execution logs pagination')"
            class="mt-4"
            @update:page="changePage"
          />
        </div>
      </section>

      <OperationAudits
        v-if="streamView === 'all' || streamView === 'operations'"
        ref="operations"
        :key="scopeKey"
        :hide-empty="streamView === 'all'"
        :scopes="auditScopes"
        :initial-application="initialApplicationQuery"
        @inspect="(slug, id) => (operationSession = { slug, id })"
      />
      <ConnectionSessionDetailModal
        v-if="operationSession"
        :open="true"
        :scope="operationSession.slug"
        :session-id="operationSession.id"
        @update:open="operationSession = null"
      />
      <div v-show="streamView === 'all' || streamView === 'connections'">
        <ConnectionSessions
          ref="connectionSessions"
          :key="activeScope"
          :scope="activeScope"
          :initial-application="initialApplicationQuery"
        />
      </div>

      <!-- Configuration Events Section -->
      <section
        v-show="streamView === 'all' || streamView === 'changes'"
        class="base-card overflow-hidden"
      >
        <header class="border-b border-line px-5 py-4">
          <h2 class="section-title">{{ t('Configuration and connection logs') }}</h2>
        </header>
        <div class="p-5">
          <BaseFeedback v-if="changesError" tone="danger" class="mb-3">
            {{ t(changesError) }}
            <template #actions>
              <BaseButton size="sm" variant="secondary" @click="loadChanges">{{
                t('Try again')
              }}</BaseButton>
            </template>
          </BaseFeedback>
          <BaseSkeleton
            v-if="changesLoading && !changes.length"
            class="py-4"
            :label="t('Loading…')"
          />
          <p v-else-if="!changes.length && !changesError" class="log-empty">
            {{ t('No records yet') }}
          </p>
          <ul v-else-if="changes.length" class="divide-y divide-line">
            <li
              v-for="event in changes"
              :key="event.id"
              class="flex flex-wrap items-center justify-between gap-3 py-3 text-xs first:pt-0 last:pb-0"
            >
              <div>
                <strong class="text-sm font-semibold text-ink" :title="event.action">{{
                  t(event.action)
                }}</strong>
                <p class="mt-1 tabular-nums text-muted">
                  {{ formatDateTime(event.occurred_at) }} ·
                  <span :title="event.subject || undefined">{{
                    event.subject ? principalLabel(event.subject, knownUserNames) : '--'
                  }}</span
                  ><template v-if="event.scopeLabel"> · {{ event.scopeLabel }}</template>
                </p>
              </div>
              <StatusTag :status="event.outcome" />
            </li>
          </ul>
          <BasePagination
            v-if="changesTotal > 0"
            :page="changesPage"
            :total="changesTotal"
            :page-size="CONFIGURATION_PAGE_SIZE"
            :loading="changesLoading"
            :label="t('Configuration logs pagination')"
            class="mt-4"
            @update:page="changeConfigurationPage"
          />
        </div>
      </section>
    </template>

    <!-- Right-Docked Slide-Over Invocation Trace Drawer with ↑/↓ Keyboard Stepping -->
    <BaseModal v-model="detailsOpen" variant="drawer" :title="t('Log details')">
      <div v-if="selectedEvent" class="space-y-5 text-xs">
        <div class="flex items-start justify-between gap-4 border-b border-line pb-4">
          <div class="min-w-0">
            <h3 class="break-words text-base font-semibold text-ink">
              {{ logTitle(selectedEvent) }}
            </h3>
            <p v-if="executionOrigin(selectedEvent)" class="mt-1 text-muted">
              {{ executionOrigin(selectedEvent) }}
            </p>
          </div>
          <StatusTag :status="selectedEvent.status" />
        </div>
        <section>
          <div class="mb-3 flex items-center justify-between gap-2">
            <h3 class="text-sm font-semibold text-ink">{{ t('Execution information') }}</h3>
            <BaseButton size="sm" variant="secondary" @click="copyInvocationId">
              <BaseIcon :name="copiedTraceId ? 'check' : 'copy'" :size="13" />
              {{ t(copiedTraceId ? 'Copied' : 'Copy ID') }}
            </BaseButton>
          </div>
          <dl class="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div v-for="field in executionFields" :key="field.label" class="min-w-0">
              <dt class="text-muted">{{ t(field.label) }}</dt>
              <dd class="mt-1 break-words font-medium tabular-nums text-ink">{{ field.value }}</dd>
            </div>
            <div>
              <dt class="text-muted">{{ t('Decision') }}</dt>
              <dd class="mt-1">
                <BaseTag :tone="selectedEvent.decision_allow ? 'success' : 'danger'">{{
                  selectedEvent.decision_allow ? t('Allowed') : t('Denied')
                }}</BaseTag>
              </dd>
            </div>
          </dl>
        </section>
        <p
          v-if="!selectedEvent.context"
          class="rounded-lg bg-surface-2 p-3 leading-relaxed text-muted"
        >
          {{ t('Additional execution details were not recorded for this event.') }}
        </p>
        <details class="console-disclosure bg-surface-1">
          <summary>
            {{ t('Technical details') }}
            <BaseIcon name="chevron" :size="14" class="disclosure-chevron" />
          </summary>
          <div class="disclosure-content space-y-3">
            <div class="flex items-center justify-between gap-2 border-b border-line pb-2.5">
              <p class="text-[11px] text-muted">
                {{ t('Click any short identifier to copy its full ID.') }}
              </p>
              <button
                type="button"
                class="shrink-0 text-[11px] font-medium text-accent hover:underline"
                @click="showFullIds = !showFullIds"
              >
                {{ t(showFullIds ? 'Short IDs' : 'Show full IDs') }}
              </button>
            </div>
            <dl class="space-y-3">
              <div
                v-for="field in traceFields"
                :key="field.key"
                class="grid gap-1 sm:grid-cols-[9rem_1fr] sm:items-start sm:gap-4"
              >
                <dt class="pt-0.5 text-muted">{{ t(field.label) }}</dt>
                <dd class="min-w-0 space-y-0.5">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <span v-if="field.summary" class="break-words font-medium text-ink">
                      {{ field.summary }}
                    </span>
                    <button
                      v-if="field.code && field.copyable"
                      type="button"
                      class="inline-flex max-w-full items-center gap-1 rounded-md border border-line bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted transition-colors hover:border-accent/50 hover:text-ink"
                      :title="`${t('Copy full ID')}: ${field.code}`"
                      @click="copyFieldCode(field.key, field.code)"
                    >
                      <span class="break-all">{{ formatCode(field.code, true) }}</span>
                      <BaseIcon
                        :name="copiedFieldKey === field.key ? 'check' : 'copy'"
                        :size="11"
                        :class="{ 'text-ok': copiedFieldKey === field.key }"
                      />
                    </button>
                    <code
                      v-else-if="field.code"
                      class="inline-block max-w-full break-all rounded-md bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted"
                    >
                      {{ field.code }}
                    </code>
                  </div>
                  <p v-if="field.hint" class="text-[11px] leading-snug text-muted">
                    {{ field.hint }}
                  </p>
                </dd>
              </div>
            </dl>
          </div>
        </details>
        <section
          v-if="
            selectedEvent.workspaceSlug &&
            !selectedEvent.context?.connection &&
            isDiscoveryTool(selectedEvent.tool_name)
          "
          class="space-y-2"
          :aria-label="t('Execution content')"
        >
          <h3 class="text-sm font-semibold text-ink">{{ t('Execution content') }}</h3>
          <p class="rounded-lg bg-surface-2 p-3 leading-relaxed text-muted">
            {{
              t(
                'Application catalog queries only read metadata and do not execute remote commands or SQL.',
              )
            }}
          </p>
        </section>
        <ExecutionContent
          v-else-if="selectedEvent.workspaceSlug && !selectedEvent.context?.connection"
          :slug="selectedEvent.workspaceSlug"
          :invocation-id="selectedEvent.id"
        />
      </div>
      <template #footer>
        <div v-if="invocations.length > 1" class="mr-auto flex items-center gap-2">
          <BaseButton
            size="sm"
            variant="secondary"
            :disabled="selectedIndex <= 0"
            @click="stepSelectedEvent(-1)"
          >
            {{ t('Previous') }}
          </BaseButton>
          <BaseButton
            size="sm"
            variant="secondary"
            :disabled="selectedIndex < 0 || selectedIndex >= invocations.length - 1"
            @click="stepSelectedEvent(1)"
          >
            {{ t('Next') }}
          </BaseButton>
        </div>
        <BaseButton variant="ghost" @click="detailsOpen = false">{{ t('Close') }}</BaseButton>
      </template>
    </BaseModal>
  </div>
</template>
