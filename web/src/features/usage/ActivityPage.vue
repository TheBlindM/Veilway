<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  currentWorkspace as selectedWorkspace,
  personalWorkspace,
  refreshWorkspaces,
  workspaceState,
} from '../../app/workspace'
import { api, ApiError, type AuditEvent, type ConfigurationEvent } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t, formatDateTime } from '../../lib/i18n'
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

const INVOCATION_PAGE_SIZE = 50
const CONFIGURATION_PAGE_SIZE = 20

const invocations = ref<AuditEvent[]>([])
const changes = ref<ConfigurationEvent[]>([])
const invocationsTotal = ref(0)
const changesTotal = ref(0)
const invocationsLoading = ref(false)
const changesLoading = ref(false)
const invocationsError = ref('')
const changesError = ref('')
const scopeSlug = ref('')
const currentWorkspace = computed(
  () =>
    workspaceState.workspaces.find((workspace) => workspace.slug === scopeSlug.value) ??
    (authState.mode === 'local' ? personalWorkspace.value : selectedWorkspace.value),
)
const connectionSessions = ref<InstanceType<typeof ConnectionSessions>>()
// Per-list request counters discard out-of-order responses when the operator
// pages or filters faster than the network answers.
let invocationsRequest = 0
let changesRequest = 0

const page = ref(1)
const changesPage = ref(1)
const scopeOptions = computed(() => [
  ...(personalWorkspace.value
    ? [
        {
          value: personalWorkspace.value.slug,
          label: t('Personal'),
          description: t('Personal activity'),
        },
      ]
    : []),
  ...workspaceState.workspaces
    .filter((workspace) => workspace.slug !== personalWorkspace.value?.slug)
    .map((workspace) => ({
      value: workspace.slug,
      label: workspace.display_name,
      description: workspace.slug,
    })),
])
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

const selectedEvent = ref<AuditEvent | null>(null)
const detailsOpen = computed({
  get: () => selectedEvent.value !== null,
  set: (val: boolean) => {
    if (!val) selectedEvent.value = null
  },
})

const hasInvocationFilters = computed(
  () =>
    statusFilter.value !== 'all' ||
    Boolean(userFilter.value || applicationFilter.value || clientFilter.value || sinceFilter.value),
)

function clientLabel(value?: string | null): string {
  if (!value) return ''
  const names: Record<string, string> = {
    codex: 'Codex',
    workbuddy: 'WorkBuddy',
    zcode: 'Zcode',
    'dsh-desktop': 'DSH Desktop',
    'claude-code': 'Claude Code',
    cursor: 'Cursor',
    mcp: 'MCP',
  }
  return names[value] || value
}
const clientOptions = computed(() => [
  { value: '', label: t('All clients') },
  ...['codex', 'workbuddy', 'zcode', 'dsh-desktop', 'claude-code', 'cursor', 'mcp'].map(
    (value) => ({
      value,
      label: clientLabel(value),
    }),
  ),
])
function operationLabel(event: AuditEvent): string {
  const operation = event.context?.operation || event.tool_name
  const labels: Record<string, string> = {
    'ssh.exec': 'Execute SSH command',
    'ssh.connect': 'Connect to SSH',
    'http.connect': 'Connect to HTTP API',
    'mysql.connect': 'Connect to MySQL',
    'postgres.connect': 'Connect to PostgreSQL',
    'redis.connect': 'Connect to Redis',
    'redis.exec': 'Run Redis command',
    'mysql.exec': 'Run MySQL statement',
    'redis.get': 'Read Redis key',
    'mysql.read': 'Query MySQL',
    'applications.list': 'List applications',
  }
  return labels[operation] ? t(labels[operation]) : operation
}
function logTitle(event: AuditEvent): string {
  const application = event.context?.application_name
  return application ? `${application} · ${operationLabel(event)}` : operationLabel(event)
}
function executionOrigin(event: AuditEvent): string {
  return [
    event.context?.user_name || event.context?.user_id,
    clientLabel(event.context?.client_type),
    event.context?.device_name || (event.agent_id ? `Agent ${event.agent_id.slice(-8)}` : ''),
  ]
    .filter(Boolean)
    .join(' · ')
}
const executionFields = computed(() => {
  const event = selectedEvent.value
  if (!event) return []
  const httpRequest = event.context?.connection?.http_request
  return [
    { label: 'User', value: event.context?.user_name || event.context?.user_id },
    { label: 'Client', value: clientLabel(event.context?.client_type) },
    { label: 'Device', value: event.context?.device_name },
    {
      label: 'Application',
      value: event.context?.application_name || event.context?.application_id,
    },
    { label: 'Operation', value: event.context?.operation },
    { label: 'Application type', value: event.context?.application_type },
    { label: 'Tool Name', value: event.tool_name },
    { label: 'Timestamp', value: formatDateTime(event.occurred_at) },
    { label: 'Latency', value: `${event.latency_ms} ms` },
    { label: 'Input size', value: `${event.bytes_in} B` },
    { label: 'Output size', value: `${event.bytes_out} B` },
    { label: 'HTTP status', value: httpRequest?.status },
    { label: 'Configured route', value: httpRequest?.route_id },
    { label: 'Authentication', value: httpRequest?.authentication },
    { label: 'Transfer result', value: t(httpRequest?.outcome) },
    { label: 'Connection limit scope', value: event.context?.connection?.budget_scope },
    { label: 'Error Code', value: event.error_code },
  ].filter(({ value }) => value !== undefined && value !== null && value !== '')
})
const traceFields = computed(() => {
  const event = selectedEvent.value
  if (!event) return []
  return [
    { label: 'Invocation ID', value: event.id },
    { label: 'Agent ID', value: event.agent_id },
    { label: 'User ID', value: event.context?.user_id },
    { label: 'Application ID', value: event.context?.application_id },
    { label: 'Session ID', value: event.session_id },
    { label: 'Connection ID', value: event.context?.connection?.id },
    { label: 'Runtime session', value: event.context?.runtime_session_id },
    { label: 'MCP Request ID', value: event.mcp_request_id },
    { label: 'Capability ID', value: event.capability_id },
    { label: 'Contract version', value: event.contract_version },
    { label: 'Connector Ref', value: event.connector_ref },
    {
      label: 'Implementation',
      value: event.implementation
        ? `${event.implementation.id}@${event.implementation.version}`
        : null,
    },
    { label: 'Artifact digest', value: event.implementation?.artifact_digest },
    { label: 'Signer key ID', value: event.implementation?.signer_key_id },
  ].filter(({ value }) => value !== undefined && value !== null && value !== '')
})

function failure(cause: unknown, fallback: string): string {
  return cause instanceof ApiError ? cause.message : fallback
}

async function loadInvocations() {
  const workspace = currentWorkspace.value
  const request = ++invocationsRequest
  if (!workspace) {
    invocations.value = []
    invocationsTotal.value = 0
    invocationsLoading.value = false
    invocationsError.value = ''
    return
  }
  invocationsLoading.value = true
  invocationsError.value = ''
  try {
    const result = await api.listFilteredAuditEvents(workspace.slug, {
      limit: INVOCATION_PAGE_SIZE,
      offset: (page.value - 1) * INVOCATION_PAGE_SIZE,
      ...(statusFilter.value !== 'all' ? { status: statusFilter.value } : {}),
      ...(userFilter.value ? { user_id: userFilter.value } : {}),
      ...(applicationFilter.value ? { application_id: applicationFilter.value } : {}),
      ...(clientFilter.value ? { client_type: clientFilter.value } : {}),
      ...(sinceFilter.value
        ? { since: Math.floor(Date.now() / 1000) - Number(sinceFilter.value) }
        : {}),
    })
    if (request !== invocationsRequest) return
    invocations.value = result.events
    invocationsTotal.value = result.total
    rememberFilterOptions(result.events)
  } catch (cause) {
    if (request === invocationsRequest)
      invocationsError.value = failure(cause, 'Unable to load logs.')
  } finally {
    if (request === invocationsRequest) invocationsLoading.value = false
  }
}

async function loadChanges() {
  const workspace = currentWorkspace.value
  const request = ++changesRequest
  if (!workspace) {
    changes.value = []
    changesTotal.value = 0
    changesLoading.value = false
    changesError.value = ''
    return
  }
  changesLoading.value = true
  changesError.value = ''
  try {
    const result = await api.listConfigurationEvents(
      workspace.slug,
      CONFIGURATION_PAGE_SIZE,
      (changesPage.value - 1) * CONFIGURATION_PAGE_SIZE,
    )
    if (request === changesRequest) {
      changes.value = result.events
      changesTotal.value = result.total
    }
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
  () => invocationsLoading.value || changesLoading.value || !!connectionSessions.value?.loading,
)

function refresh() {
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

watch(
  currentWorkspace,
  () => {
    selectedEvent.value = null
    page.value = 1
    changesPage.value = 1
    clearInvocationFilters()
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
  [currentWorkspace, statusFilter, userFilter, applicationFilter, clientFilter, sinceFilter],
  () => {
    page.value = 1
    void loadInvocations()
  },
  { immediate: true },
)
onBeforeUnmount(() => {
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
        <BaseSelect
          v-if="workspaceState.workspaces.length > 1"
          class="w-48"
          compact
          :model-value="currentWorkspace?.slug || ''"
          :options="scopeOptions"
          :aria-label="t('Scope')"
          @update:model-value="scopeSlug = $event"
        />
        <BaseButton
          v-if="currentWorkspace"
          variant="secondary"
          :loading="logsLoading"
          @click="refresh"
        >
          <BaseIcon v-if="!logsLoading" name="refresh" :size="15" />
          {{ t('Refresh') }}
        </BaseButton>
      </template>
    </BasePageHeader>

    <BaseFeedback v-if="workspaceState.error && !currentWorkspace" tone="danger">
      {{ t(workspaceState.error) }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="refreshWorkspaces">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <BaseSkeleton
      v-else-if="!currentWorkspace && workspaceState.loading"
      class="base-card p-6"
      :label="t('Loading…')"
    />
    <EmptyState v-else-if="!currentWorkspace" icon="activity" :title="t('No workspace yet')">
      <RouterLink to="/workspaces" class="console-action-link">{{ t('Shared spaces') }}</RouterLink>
    </EmptyState>
    <template v-else>
      <ConnectionSessions
        ref="connectionSessions"
        :key="currentWorkspace.slug"
        :scope="currentWorkspace.slug"
      />

      <section class="base-card mb-5 p-5">
        <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
          <h2 class="section-title">{{ t('Agent execution logs') }}</h2>
          <div class="flex flex-wrap items-center gap-1.5 text-sm">
            <button
              type="button"
              class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
              :class="
                statusFilter === 'all'
                  ? 'bg-accent-dim text-accent'
                  : 'bg-surface-2 text-muted hover:text-ink'
              "
              :aria-pressed="statusFilter === 'all'"
              @click="statusFilter = 'all'"
            >
              {{ t('All') }}
            </button>
            <button
              type="button"
              class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
              :class="
                statusFilter === 'success'
                  ? 'bg-accent-dim text-accent'
                  : 'bg-surface-2 text-muted hover:text-ink'
              "
              :aria-pressed="statusFilter === 'success'"
              @click="statusFilter = 'success'"
            >
              {{ t('Success') }}
            </button>
            <button
              type="button"
              class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
              :class="
                statusFilter === 'denied'
                  ? 'bg-accent-dim text-accent'
                  : 'bg-surface-2 text-muted hover:text-ink'
              "
              :aria-pressed="statusFilter === 'denied'"
              @click="statusFilter = 'denied'"
            >
              {{ t('Denied') }}
            </button>
            <button
              type="button"
              class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
              :class="
                statusFilter === 'error'
                  ? 'bg-accent-dim text-accent'
                  : 'bg-surface-2 text-muted hover:text-ink'
              "
              :aria-pressed="statusFilter === 'error'"
              @click="statusFilter = 'error'"
            >
              {{ t('Error') }}
            </button>
          </div>
        </div>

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
            {{ t(hasInvocationFilters ? 'No logs matching this filter' : 'No execution logs yet') }}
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
        <ul v-else-if="invocations.length" class="divide-y divide-line">
          <li v-for="event in invocations" :key="event.id">
            <button
              type="button"
              class="flex w-full flex-wrap items-center justify-between gap-3 rounded-lg px-2 py-4 text-left text-xs transition hover:bg-surface-2/60 focus-visible:outline-2 focus-visible:outline-accent"
              @click="selectedEvent = event"
            >
              <div class="min-w-0 flex-1">
                <strong class="block break-words text-sm font-semibold text-ink">{{
                  logTitle(event)
                }}</strong>
                <p v-if="executionOrigin(event)" class="mt-1.5 break-words text-muted">
                  {{ executionOrigin(event) }}
                </p>
                <p class="mt-1 text-muted">
                  {{ formatDateTime(event.occurred_at) }} · {{ event.latency_ms }} ms
                </p>
              </div>
              <div class="flex items-center gap-2">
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
      </section>

      <!-- Configuration Events Section -->
      <section class="base-card p-5">
        <h2 class="section-title mb-4">{{ t('Configuration and connection logs') }}</h2>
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
            class="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
          >
            <div>
              <strong class="text-ink" :title="event.action">{{ t(event.action) }}</strong>
              <p class="mt-1 text-muted">
                {{ formatDateTime(event.occurred_at) }} · {{ event.subject || '—' }}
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
      </section>
    </template>

    <!-- Invocation Details Modal -->
    <BaseModal v-model="detailsOpen" :title="t('Log details')" size="2xl">
      <div v-if="selectedEvent" class="space-y-5 text-xs">
        <div class="flex items-start justify-between gap-4 rounded-lg bg-surface-2 p-4">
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
          <h3 class="mb-3 text-sm font-semibold text-ink">{{ t('Execution information') }}</h3>
          <dl class="grid grid-cols-1 gap-4 rounded-lg border border-line p-4 sm:grid-cols-2">
            <div v-for="field in executionFields" :key="field.label" class="min-w-0">
              <dt class="text-muted">{{ t(field.label) }}</dt>
              <dd class="mt-1 break-words font-medium text-ink">{{ field.value }}</dd>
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
        <details class="rounded-lg border border-line p-4">
          <summary class="cursor-pointer font-medium text-ink">
            {{ t('Technical details') }}
          </summary>
          <dl class="mt-4 space-y-3">
            <div
              v-for="field in traceFields"
              :key="field.label"
              class="grid gap-1 sm:grid-cols-[9rem_1fr] sm:gap-4"
            >
              <dt class="text-muted">{{ t(field.label) }}</dt>
              <dd class="break-all font-mono text-ink">{{ field.value }}</dd>
            </div>
          </dl>
        </details>
        <ExecutionContent
          v-if="currentWorkspace && !selectedEvent.context?.connection"
          :slug="currentWorkspace.slug"
          :invocation-id="selectedEvent.id"
        />
      </div>
      <template #footer>
        <BaseButton variant="ghost" @click="detailsOpen = false">{{ t('Close') }}</BaseButton>
      </template>
    </BaseModal>
  </div>
</template>
