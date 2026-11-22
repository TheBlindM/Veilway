<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, ApiError, type ConnectionAuditRecord } from '../../lib/api'
import { formatDateTime, t } from '../../lib/i18n'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'

const props = defineProps<{ scope: string }>()
const records = ref<ConnectionAuditRecord[]>([])
const application = ref('')
const source = ref('')
const status = ref('')
const range = ref('')
const offset = ref(0)
const pageSize = 30
const loading = ref(false)
const error = ref('')
let generation = 0

const applicationOptions = ref(new Map<string, string>())
const appOptions = computed(() => [
  { value: '', label: t('All applications') },
  ...[...applicationOptions.value].map(([value, label]) => ({ value, label })),
])

async function load() {
  const attempt = ++generation
  loading.value = true
  error.value = ''
  try {
    const data = await api.listConnectionSessions(props.scope, {
      limit: pageSize,
      offset: offset.value,
      ...(application.value && { application_id: application.value }),
      ...(source.value && { source: source.value }),
      ...(status.value && { status: status.value }),
      ...(range.value && { since: Math.floor(Date.now() / 1000) - Number(range.value) }),
    })
    if (attempt !== generation) return
    records.value = data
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

watch(
  () => props.scope,
  () => {
    generation++
    records.value = []
    applicationOptions.value.clear()
    application.value = ''
    offset.value = 0
    void load()
  },
  { immediate: true },
)

defineExpose({ load, loading })

watch([application, source, status, range], () => {
  offset.value = 0
  void load()
})

function movePage(direction: number) {
  offset.value += direction * pageSize
  void load()
}

function statusLabel(record: ConnectionAuditRecord) {
  if (record.status === 'closed') return t('Closed')
  if (record.status === 'failed') return t('Connection failed')
  return t('End not recorded')
}
</script>

<template>
  <section class="base-card mb-5 space-y-4 p-5">
    <header class="flex flex-wrap items-center justify-between gap-2">
      <div>
        <h2 class="section-title">{{ t('Native connection sessions') }}</h2>
        <p class="text-sm text-muted">
          {{ t('Connection metadata only. SQL and results are not collected.') }}
        </p>
      </div>
    </header>
    <div class="log-filters">
      <BaseSelect v-model="application" :label="t('Application')" :options="appOptions" />
      <BaseSelect
        v-model="source"
        :label="t('Source')"
        :options="[
          { value: '', label: t('All sources') },
          { value: 'personal', label: t('Personal') },
          { value: 'shared', label: t('Shared space') },
        ]"
      />
      <BaseSelect
        v-model="status"
        :label="t('Status')"
        :options="[
          { value: '', label: t('All statuses') },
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
    <details
      v-for="record in records"
      :key="record.context.connection.id"
      class="rounded-lg border border-line p-3"
    >
      <summary class="cursor-pointer text-sm">
        <strong>{{ record.context.application_name || record.context.application_id }}</strong>
        · {{ record.context.user_name || record.context.user_id }} ·
        {{
          record.context.connection.source.kind === 'shared'
            ? record.context.connection.source.workspace_name
            : t('Personal')
        }}
        · {{ statusLabel(record) }} · {{ formatDateTime(record.started_at) }}
      </summary>
      <dl class="mt-3 grid gap-2 text-xs sm:grid-cols-2">
        <div>
          <dt class="text-muted">{{ t('Connection ID') }}</dt>
          <dd class="break-all font-mono">{{ record.context.connection.id }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Device') }}</dt>
          <dd>{{ record.context.device_name || record.device_id }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Resource owner') }}</dt>
          <dd>{{ record.context.connection.resource_owner_user_id }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Configuration version') }}</dt>
          <dd>{{ record.context.connection.config_version }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Established') }}</dt>
          <dd>{{ record.established_at ? formatDateTime(record.established_at) : '—' }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('End') }}</dt>
          <dd>{{ record.ended_at ? formatDateTime(record.ended_at) : t('End not recorded') }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Close reason') }}</dt>
          <dd>{{ t(record.close_reason ?? undefined) || '—' }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Duration') }}</dt>
          <dd>{{ record.duration_ms === null ? '—' : `${record.duration_ms} ms` }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Bytes sent') }}</dt>
          <dd>{{ record.bytes_in ?? '—' }}</dd>
        </div>
        <div>
          <dt class="text-muted">{{ t('Bytes received') }}</dt>
          <dd>{{ record.bytes_out ?? '—' }}</dd>
        </div>
      </dl>
    </details>
    <div v-if="offset > 0 || records.length === pageSize" class="flex justify-end gap-2">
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
        :disabled="loading || records.length < pageSize"
        @click="movePage(1)"
        >{{ t('Next') }}</BaseButton
      >
    </div>
  </section>
</template>
