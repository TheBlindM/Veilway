<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  ALL_SCOPES_VALUE,
  personalWorkspace,
  workspaceScopeLabel,
  workspaceState,
  type WithScope,
} from '../../app/workspace'
import { api, ApiError, type ConnectionAuditRecord } from '../../lib/api'
import { collectPagesUpTo, mergeScopedRecords } from './scoped-logs'
import { formatDuration } from '../../lib/format'
import { formatDateTime, t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import ConnectionSessionDetailModal from './ConnectionSessionDetailModal.vue'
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

const drawerOpen = computed({
  get: () => selectedSession.value !== null,
  set: (value: boolean) => {
    if (!value) {
      selectedSession.value = null
      selectedSessionScope.value = ''
    }
  },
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

function inspectSession(record: ScopedConnectionRecord) {
  selectedSessionScope.value = record.workspaceSlug || props.scope
  selectedSession.value = record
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
              <span
                v-if="record.context.connection.jumpserver_asset"
                class="text-sm [overflow-wrap:anywhere]"
              >
                {{ record.context.connection.jumpserver_asset.account }}@{{
                  record.context.connection.jumpserver_asset.name
                }}
              </span>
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

  <ConnectionSessionDetailModal
    v-model:open="drawerOpen"
    :scope="selectedSessionScope || scope"
    :session-id="selectedSession?.context.connection?.id ?? null"
    :initial-record="selectedSession"
  />

  <SessionRecordingPolicyModal v-model:open="policyOpen" :scope="scope" />
</template>
