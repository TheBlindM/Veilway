<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { currentWorkspace, workspaceState } from '../../app/workspace'
import { api, ApiError, type AuditEvent, type ConfigurationEvent } from '../../lib/api'
import { t, formatDateTime } from '../../lib/i18n'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import ExecutionContent from './ExecutionContent.vue'

const invocations = ref<AuditEvent[]>([])
const changes = ref<ConfigurationEvent[]>([])
const loading = ref(false)
const error = ref('')
let generation = 0

const page = ref(0)
const sinceFilter = ref('')
function previousPage() {
  page.value--
  void load()
}
function nextPage() {
  page.value++
  void load()
}
const userFilter = ref(''),
  applicationFilter = ref(''),
  clientFilter = ref('')
const actorOptions = computed(() =>
  Array.from(
    new Map(
      invocations.value
        .filter((e) => e.context?.user_id)
        .map((e) => [e.context!.user_id!, e.context!.user_name || e.context!.user_id!]),
    ).entries(),
  ),
)
const applicationOptions = computed(() =>
  Array.from(
    new Map(
      invocations.value
        .filter((e) => e.context?.application_id)
        .map((e) => [
          e.context!.application_id!,
          e.context!.application_name || e.context!.application_id!,
        ]),
    ).entries(),
  ),
)
const statusFilter = ref<'all' | 'success' | 'denied' | 'error'>('all')
const selectedEvent = ref<AuditEvent | null>(null)
const detailsOpen = computed({
  get: () => selectedEvent.value !== null,
  set: (val: boolean) => {
    if (!val) selectedEvent.value = null
  },
})

const filteredInvocations = computed(() => {
  if (statusFilter.value === 'all') return invocations.value
  return invocations.value.filter((e) => e.status === statusFilter.value)
})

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
function operationLabel(event: AuditEvent): string {
  const operation = event.context?.operation || event.tool_name
  const labels: Record<string, string> = {
    'ssh.exec': 'Execute SSH command',
    'redis.exec': 'Run Redis command',
    'mysql.exec': 'Run MySQL statement',
    'redis.get': 'Read Redis key',
    'mysql.read': 'Query MySQL',
    'applications.invoke': 'Invoke application',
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
  return [
    { label: 'User', value: event.context?.user_name || event.context?.user_id },
    { label: 'Client', value: clientLabel(event.context?.client_type) },
    { label: 'Device', value: event.context?.device_name },
    {
      label: 'Application',
      value: event.context?.application_name || event.context?.application_id,
    },
    { label: 'Operation', value: event.context?.operation },
    { label: 'Tool Name', value: event.tool_name },
    { label: 'Timestamp', value: formatDateTime(event.occurred_at) },
    { label: 'Latency', value: `${event.latency_ms} ms` },
    { label: 'Input size', value: `${event.bytes_in} B` },
    { label: 'Output size', value: `${event.bytes_out} B` },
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

async function load() {
  const workspace = currentWorkspace.value
  const version = ++generation
  invocations.value = []
  changes.value = []
  error.value = ''
  if (!workspace) return
  loading.value = true
  try {
    const [calls, configuration] = await Promise.all([
      api.listFilteredAuditEvents(workspace.slug, {
        limit: 50,
        offset: page.value * 50,
        ...(statusFilter.value !== 'all' ? { status: statusFilter.value } : {}),
        ...(userFilter.value ? { user_id: userFilter.value } : {}),
        ...(applicationFilter.value ? { application_id: applicationFilter.value } : {}),
        ...(clientFilter.value ? { client_type: clientFilter.value } : {}),
        ...(sinceFilter.value
          ? { since: Math.floor(Date.now() / 1000) - Number(sinceFilter.value) }
          : {}),
      }),
      api.listConfigurationEvents(workspace.slug),
    ])
    if (version !== generation) return
    invocations.value = calls.events
    changes.value = configuration.events
  } catch (cause) {
    if (version === generation)
      error.value = cause instanceof ApiError ? cause.message : 'Unable to load logs.'
  } finally {
    if (version === generation) loading.value = false
  }
}

watch([statusFilter, userFilter, applicationFilter, clientFilter, sinceFilter], () => {
  page.value = 0
  void load()
})
watch(
  currentWorkspace,
  () => {
    selectedEvent.value = null
    page.value = 0
    userFilter.value = ''
    applicationFilter.value = ''
    clientFilter.value = ''
    void load()
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  generation++
})
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Logs')"
      :description="t('Agent executions, connection checks and permission changes.')"
    >
      <template #actions>
        <BaseButton :loading="loading" @click="load">
          <BaseIcon name="refresh" :size="15" />
          {{ t('Refresh') }}
        </BaseButton>
      </template>
    </BasePageHeader>

    <p v-if="error || workspaceState.error" role="alert" class="text-danger mb-4">
      {{ t(error || workspaceState.error) }}
    </p>

    <!-- Agent Calls Section -->
    <section class="mb-6 rounded-xl border border-line bg-surface-1 p-5 shadow-sm">
      <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 class="font-semibold text-ink">{{ t('Agent execution logs') }}</h2>
        <div class="flex items-center gap-1.5 text-xs">
          <button
            type="button"
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
            :class="
              statusFilter === 'all'
                ? 'bg-accent text-white'
                : 'bg-surface-2 text-muted hover:text-ink'
            "
            @click="statusFilter = 'all'"
          >
            {{ t('All') }} ({{ invocations.length }})
          </button>
          <button
            type="button"
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
            :class="
              statusFilter === 'success'
                ? 'bg-ok text-white'
                : 'bg-surface-2 text-muted hover:text-ink'
            "
            @click="statusFilter = 'success'"
          >
            {{ t('Success') }}
          </button>
          <button
            type="button"
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
            :class="
              statusFilter === 'denied'
                ? 'bg-warn text-white'
                : 'bg-surface-2 text-muted hover:text-ink'
            "
            @click="statusFilter = 'denied'"
          >
            {{ t('Denied') }}
          </button>
          <button
            type="button"
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 font-medium transition"
            :class="
              statusFilter === 'error'
                ? 'bg-danger text-white'
                : 'bg-surface-2 text-muted hover:text-ink'
            "
            @click="statusFilter = 'error'"
          >
            {{ t('Error') }}
          </button>
        </div>
      </div>

      <div class="mb-4 flex flex-wrap gap-3 text-xs">
        <label
          >{{ t('Time') }}
          <select v-model="sinceFilter" class="base-input ml-1 rounded-md border border-line bg-surface-1 px-2 py-1 text-ink">
            <option value="">{{ t('All') }}</option>
            <option value="3600">{{ t('Last hour') }}</option>
            <option value="86400">{{ t('Last day') }}</option>
            <option value="604800">{{ t('Last week') }}</option>
          </select></label
        >
        <label
          >{{ t('User') }}
          <select v-model="userFilter" class="base-input ml-1 rounded-md border border-line bg-surface-1 px-2 py-1 text-ink">
            <option value="">{{ t('All') }}</option>
            <option v-for="[id, name] in actorOptions" :key="id" :value="id">{{ name }}</option>
          </select></label
        >
        <label
          >{{ t('Application') }}
          <select v-model="applicationFilter" class="base-input ml-1 rounded-md border border-line bg-surface-1 px-2 py-1 text-ink">
            <option value="">{{ t('All') }}</option>
            <option v-for="[id, name] in applicationOptions" :key="id" :value="id">
              {{ name }}
            </option>
          </select></label
        >
        <label
          >{{ t('Client') }}
          <select v-model="clientFilter" class="base-input ml-1 rounded-md border border-line bg-surface-1 px-2 py-1 text-ink">
            <option value="">{{ t('All') }}</option>
            <option
              v-for="client in [
                'codex',
                'workbuddy',
                'zcode',
                'dsh-desktop',
                'claude-code',
                'cursor',
                'mcp',
              ]"
              :key="client"
              :value="client"
            >
              {{ clientLabel(client) }}
            </option>
          </select></label
        >
      </div>
      <p v-if="!invocations.length" class="text-sm text-muted py-6 text-center">
        {{ t('No execution logs yet') }}
      </p>
      <p v-else-if="!filteredInvocations.length" class="text-sm text-muted py-6 text-center">
        {{ t('No logs matching this filter') }}
      </p>
      <ul v-else class="divide-y divide-line">
        <li v-for="event in filteredInvocations" :key="event.id">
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
      <div class="mt-4 flex items-center justify-end gap-3 text-xs">
        <BaseButton
          size="sm"
          variant="secondary"
          :disabled="page === 0 || loading"
          @click="previousPage"
          >{{ t('Previous') }}</BaseButton
        ><span>{{ page + 1 }}</span
        ><BaseButton
          size="sm"
          variant="secondary"
          :disabled="invocations.length < 50 || loading"
          @click="nextPage"
          >{{ t('Next') }}</BaseButton
        >
      </div>
    </section>

    <!-- Configuration Events Section -->
    <section class="rounded-xl border border-line bg-surface-1 p-5 shadow-sm">
      <h2 class="mb-4 font-semibold text-ink">{{ t('Configuration and connection logs') }}</h2>
      <p v-if="!changes.length" class="text-sm text-muted py-6 text-center">
        {{ t('No records yet') }}
      </p>
      <ul v-else class="divide-y divide-line">
        <li
          v-for="event in changes"
          :key="event.id"
          class="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
        >
          <div>
            <strong class="text-ink">{{ event.action }}</strong>
            <p class="mt-1 text-muted">
              {{ formatDateTime(event.occurred_at) }} · {{ event.subject || '—' }}
            </p>
          </div>
          <BaseTag :tone="event.outcome === 'success' ? 'success' : 'neutral'">
            {{ event.outcome }}
          </BaseTag>
        </li>
      </ul>
    </section>

    <!-- Invocation Details Modal -->
    <BaseModal
      v-model="detailsOpen"
      :title="t('Log details')"
      :description="t('Recorded execution information and trace identifiers.')"
      size="2xl"
    >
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
          v-if="currentWorkspace"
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
