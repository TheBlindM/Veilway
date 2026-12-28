<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError, describeApiError, type OperationAudit } from '../../lib/api'
import type { WithScope } from '../../app/workspace'
import { clientLabel } from '../../lib/audit-display'
import { formatBytes, formatDuration } from '../../lib/format'
import { t, formatDateTime } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import DenialExplanation from './DenialExplanation.vue'
import { label, operations, outcomes, reasons, reviews, risks } from './operation-labels'
import { mergeScopedRecords } from './scoped-logs'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'

type RecordWithScope = WithScope<OperationAudit>
const props = defineProps<{
  scopes: { slug: string; label?: string }[]
  initialApplication?: string
  sessionId?: string
  hideEmpty?: boolean
}>()
defineEmits<{ inspect: [scope: string, sessionId: string] }>()
const protocols: Record<string, string> = {
  mysql: 'MySQL',
  postgres: 'PostgreSQL',
  redis: 'Redis',
  http: 'HTTP',
  ssh: 'SSH / JumpServer',
}
function options(values: Record<string, string>, all: string) {
  return [
    { value: '', label: t(all) },
    ...Object.entries(values).map(([value, key]) => ({ value, label: t(key) })),
  ]
}
const applications = ref(new Map<string, string>())
const application = ref(props.initialApplication ?? '')
const decision = ref('')
const protocol = ref('')
const operation = ref('')
const outcome = ref('')
const reason = ref('')
const range = ref('')
const emptyIdentifiers = {
  session_id: '',
  user_id: '',
  device_id: '',
  id: '',
  runtime_session_id: '',
  policy_revision: '',
}
const identifiers = ref({ ...emptyIdentifiers })
const applied = ref<Record<string, string>>({})
const reasonOptions = computed(() => [
  { value: '', label: t('All reasons') },
  ...Object.entries(reasons).map(([value, key]) => ({ value, label: `${t(key)} · ${value}` })),
])
const applicationOptions = computed(() => {
  const map = new Map(applications.value)
  if (application.value && !map.has(application.value))
    map.set(application.value, application.value)
  return [
    { value: '', label: t('All applications') },
    ...[...map].map(([value, label]) => ({ value, label })),
  ]
})
const filtered = computed(
  () =>
    !!(
      application.value ||
      protocol.value ||
      decision.value ||
      operation.value ||
      outcome.value ||
      reason.value ||
      range.value ||
      Object.values(applied.value).some(Boolean)
    ),
)
const items = ref<RecordWithScope[]>([])
const pageSize = 30
const offsets = ref<Map<string, number>[]>([])
const more = ref(false)
const denied = ref(false)
const error = ref('')
const loading = ref(false)
let generation = 0

// Consume only the rows actually shown from each workspace. Other rows still
// belong to the next page of the merged timeline.
async function load() {
  const version = ++generation
  const start = offsets.value.at(-1)
  error.value = ''
  denied.value = false
  loading.value = true
  const filter: Record<string, string | number> = {
    limit: pageSize + 1,
    ...(decision.value && { decision: decision.value }),
    ...(protocol.value && { protocol: protocol.value }),
    ...(operation.value && { operation: operation.value }),
    ...(outcome.value && { outcome: outcome.value }),
    ...(reason.value && { reason: reason.value }),
    ...(range.value && { since: Math.floor(Date.now() / 1000) - Number(range.value) }),
    ...(application.value && { application_id: application.value }),
    ...applied.value,
    ...(props.sessionId && { session_id: props.sessionId }),
  }
  try {
    let restricted = false
    const batches = await Promise.all(
      props.scopes.map(async ({ slug, label }) => {
        try {
          const batch = await api.listOperationAudits(slug, {
            ...filter,
            offset: start?.get(slug) ?? 0,
          })
          return batch.map((item) => ({ ...item, workspaceSlug: slug, scopeLabel: label }))
        } catch (cause) {
          if (!(cause instanceof ApiError && cause.status === 403)) throw cause
          restricted = true
          return []
        }
      }),
    )
    if (version !== generation) return
    denied.value = restricted
    const merged = mergeScopedRecords(
      batches,
      (row) => row.id,
      (row) => Date.parse(row.occurred_at),
    )
    items.value = merged.slice(0, pageSize)
    more.value = merged.length > pageSize
    if (restricted) applications.value.clear()
    for (const row of items.value)
      applications.value.set(row.application_id, row.application_name || row.application_id)
  } catch (cause) {
    if (version !== generation) return
    items.value = []
    applications.value.clear()
    more.value = false
    error.value = describeApiError(cause, 'Unable to load operation audits.')
  } finally {
    if (version === generation) loading.value = false
  }
}

function movePage(next: boolean) {
  if (loading.value) return
  if (next) {
    const page = new Map(offsets.value.at(-1))
    for (const { workspaceSlug } of items.value)
      page.set(workspaceSlug, (page.get(workspaceSlug) ?? 0) + 1)
    offsets.value.push(page)
  } else offsets.value.pop()
  void load()
}

function clear() {
  application.value =
    protocol.value =
    operation.value =
    decision.value =
    outcome.value =
    reason.value =
    range.value =
      ''
  identifiers.value = { ...emptyIdentifiers }
  applied.value = {}
}
function applyIdentifiers() {
  applied.value = Object.fromEntries(
    Object.entries(identifiers.value)
      .map(([key, value]) => [key, value.trim()])
      .filter(([, value]) => !!value),
  )
}
watch(
  [application, protocol, decision, operation, outcome, reason, range, applied],
  () => {
    offsets.value = []
    items.value = []
    more.value = false
    void load()
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  generation++
})
defineExpose({ load, loading })
</script>

<template>
  <section
    v-if="!hideEmpty || items.length || filtered || offsets.length"
    :class="!sessionId && 'base-card mb-5'"
    :aria-label="t('Operation audit')"
  >
    <header v-if="!sessionId" class="border-b border-line px-5 py-4">
      <h2 class="section-title">{{ t('Operation audit') }}</h2>
      <p class="mt-1 text-sm text-muted">
        {{
          t(
            'The gateway records policy decisions and execution results separately. SSH and JumpServer record channel requests and each controlled command.',
          )
        }}
      </p>
    </header>
    <div class="grid min-w-0 gap-3" :class="!sessionId && 'p-5'">
      <div
        class="grid min-w-0 gap-3 sm:grid-cols-2"
        :class="!sessionId && 'md:grid-cols-3 xl:grid-cols-4'"
      >
        <BaseSelect
          v-if="!sessionId"
          v-model="application"
          :label="t('Application')"
          searchable
          :options="applicationOptions"
        />
        <BaseSelect
          v-if="!sessionId"
          v-model="protocol"
          :label="t('Protocol')"
          :options="options(protocols, 'All protocols')"
        />
        <BaseSelect
          v-model="decision"
          :label="t('Decision')"
          :options="options({ allow: 'Allowed', deny: 'Denied' }, 'All decisions')"
        />
        <BaseSelect
          v-model="operation"
          :label="t('Operation')"
          searchable
          :options="options(operations, 'All operations')"
        />
        <BaseSelect
          v-model="outcome"
          :label="t('Result')"
          :options="options(outcomes, 'All results')"
        />
        <BaseSelect
          v-model="reason"
          :label="t('Reason code')"
          :options="reasonOptions"
          searchable
        />
        <BaseSelect
          v-if="!sessionId"
          v-model="range"
          :label="t('Time')"
          :options="options({ '86400': 'Last 24 hours', '604800': 'Last 7 days' }, 'Any time')"
        />
      </div>
      <details v-if="!sessionId" class="min-w-0 text-xs text-muted">
        <summary class="cursor-pointer font-medium">
          {{ t('Filter by policy revision or ID') }}
        </summary>
        <form
          class="mt-3 grid min-w-0 items-end gap-3 sm:grid-cols-2 lg:grid-cols-3"
          @submit.prevent="applyIdentifiers"
        >
          <BaseInput v-model="identifiers.session_id" :label="t('Connection ID')" />
          <BaseInput v-model="identifiers.user_id" :label="t('User ID')" />
          <BaseInput v-model="identifiers.device_id" :label="t('Device ID')" />
          <BaseInput v-model="identifiers.id" :label="t('Operation ID')" />
          <BaseInput
            v-model="identifiers.runtime_session_id"
            :label="t('Client runtime session')"
          />
          <BaseInput
            v-model="identifiers.policy_revision"
            :label="t('Policy revision')"
            inputmode="numeric"
            pattern="[1-9][0-9]*"
          />
          <BaseButton type="submit" variant="secondary" class="justify-self-start">{{
            t('Apply')
          }}</BaseButton>
        </form>
      </details>
      <BaseButton
        v-if="filtered"
        size="sm"
        variant="ghost"
        class="justify-self-start"
        @click="clear"
        >{{ t('Clear filters') }}</BaseButton
      >
      <BaseFeedback v-if="denied" tone="warning">{{
        t('Some audit records require a higher workspace role.')
      }}</BaseFeedback>
      <BaseFeedback v-if="error" tone="danger" :diagnostic="error">
        <template #actions
          ><BaseButton size="sm" variant="secondary" @click="load">{{
            t('Try again')
          }}</BaseButton></template
        >
      </BaseFeedback>
      <BaseSkeleton v-else-if="loading" class="py-4" :label="t('Loading…')" />
      <p v-else-if="!items.length && !denied" class="log-empty">
        {{ t('No recorded policy decisions in this view.') }}
      </p>
      <div v-else class="min-w-0 divide-y divide-line border-t border-line">
        <details v-for="row in items" :key="row.id" class="min-w-0 py-3 text-xs">
          <summary class="cursor-pointer text-muted">
            <span
              class="inline-flex w-[calc(100%-1.5rem)] flex-wrap items-center justify-between gap-2 align-middle"
            >
              <span class="grid min-w-0 gap-1">
                <strong class="break-words text-sm font-semibold text-ink">
                  <template v-if="!sessionId"
                    >{{ row.application_name || shortId(row.application_id) }} ·
                  </template>
                  <template v-if="row.operation === 'query' && row.statement_kind">
                    {{ row.statement_kind }}
                  </template>
                  <template v-else>
                    {{ label(operations, row.operation) }}
                    <template v-if="row.statement_kind">
                      ·
                      {{
                        row.operation === 'ssh_exec'
                          ? label(reviews, row.statement_kind)
                          : row.statement_kind
                      }}</template
                    >
                  </template>
                </strong>
                <DenialExplanation
                  v-if="row.decision === 'deny'"
                  :reason="row.reason"
                  :detail="row.denial_detail"
                  :review="row.review"
                  :protocol="row.protocol"
                  :operation="row.operation"
                />
                <span class="break-words tabular-nums">
                  {{
                    [
                      formatDateTime(row.occurred_at),
                      !sessionId && row.protocol && label(protocols, row.protocol),
                      row.scopeLabel,
                      !sessionId && (row.user_name || shortId(row.user_id || '')),
                      !sessionId && clientLabel(row.client_type),
                    ]
                      .filter(Boolean)
                      .join(' · ')
                  }}
                </span>
              </span>
              <span class="flex flex-wrap items-center gap-x-3 gap-y-1">
                <BaseTag :tone="row.decision === 'deny' ? 'danger' : 'success'">{{
                  t(row.decision === 'deny' ? 'Denied' : 'Allowed')
                }}</BaseTag>
                <span class="text-ink">{{ label(outcomes, row.outcome) }}</span>
                <span v-if="row.delivery_interrupted" class="text-warn">{{
                  t('Delivery interrupted')
                }}</span>
                <span class="tabular-nums">v{{ row.policy_revision }}</span>
                <div
                  v-if="row.template_id"
                  class="text-xs text-muted break-all"
                  :title="row.template_id"
                >
                  {{ row.template_id.length > 24 ? shortId(row.template_id) : row.template_id }} ·
                  v{{ row.template_version }}
                </div>
                <div v-else-if="row.template_version === 0" class="text-xs text-muted">
                  {{ t('Independent rules') }}
                </div>
              </span>
            </span>
          </summary>
          <div class="mt-3 rounded-lg bg-surface-2 p-3">
            <p class="break-words text-sm font-medium text-ink">
              {{ row.denial_detail ? t('Reason code') : label(reasons, row.reason) }}
              <code v-if="Object.hasOwn(reasons, row.reason)" class="text-xs text-muted">{{
                row.reason
              }}</code>
            </p>
            <dl class="mt-2 grid min-w-0 gap-3 sm:grid-cols-2">
              <template
                v-for="(value, key) in {
                  'Permission template': row.template_id
                    ? row.template_id + ' · v' + row.template_version
                    : undefined,
                  Review:
                    row.review?.decision && row.review.decision !== 'template_denied'
                      ? label(reviews, row.review.decision)
                      : undefined,
                  Reviewer: row.review?.reviewer,
                  'AI risk review':
                    row.review?.ai && row.review.ai !== 'off'
                      ? label(risks, row.review.ai)
                      : undefined,
                  'Operation ID': row.id,
                  'Connection ID': row.session_id,
                  'User ID': row.user_id,
                  'Device ID': row.device_id,
                  'Client runtime session': row.runtime_session_id,
                  'Operation sequence': row.sequence,
                  Rows: row.rows,
                  'Result size': formatBytes(row.bytes),
                  Latency: formatDuration(row.latency_ms),
                }"
                :key="key"
              >
                <div v-if="value != null && value !== '--'" class="min-w-0">
                  <dt class="text-muted">{{ t(key) }}</dt>
                  <dd class="mt-0.5 tabular-nums text-ink [overflow-wrap:anywhere]">{{ value }}</dd>
                </div>
              </template>
            </dl>
            <BaseButton
              v-if="!sessionId"
              size="sm"
              variant="secondary"
              class="mt-3"
              @click="$emit('inspect', row.workspaceSlug, row.session_id)"
            >
              {{ t('View connection') }}
            </BaseButton>
          </div>
        </details>
      </div>
      <div v-if="more || offsets.length" class="flex items-center justify-end gap-2">
        <BaseButton
          size="sm"
          variant="secondary"
          :disabled="loading || !offsets.length"
          @click="movePage(false)"
          >{{ t('Previous') }}</BaseButton
        >
        <BaseButton
          size="sm"
          variant="secondary"
          :disabled="loading || !more"
          @click="movePage(true)"
          >{{ t('Next') }}</BaseButton
        >
      </div>
    </div>
  </section>
</template>
