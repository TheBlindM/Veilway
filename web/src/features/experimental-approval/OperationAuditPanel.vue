<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import { formatDateTime, t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import { experimentalApprovalApi, type DeniedObjectView, type OperationAuditRecord } from './api'
import EffectiveRulesSummary from './EffectiveRulesSummary.vue'

const props = defineProps<{
  workspaceSlugs: string[]
}>()

const records = ref<OperationAuditRecord[]>([])
const loading = ref(false)
const error = ref('')
const decisionFilter = ref('')
const protocolFilter = ref('')
const sessionIdFilter = ref('')
const operationIdFilter = ref('')

function formatDeniedObject(obj?: DeniedObjectView): string {
  if (!obj) return ''
  switch (obj.kind) {
    case 'column':
      return `${obj.table}.${obj.name}`
    case 'table':
    case 'database':
      return `${obj.kind}:${obj.name}`
    case 'catalog':
      return 'catalog'
    case 'redis_key':
      return `${obj.command} (${obj.key_prefix_miss})`
    case 'http_route':
      return `${obj.method} ${obj.path}`
    case 'http_field':
      return `${obj.location}:${obj.field}`
    case 'ssh_command':
      return obj.command ?? ''
    default:
      return obj.kind
  }
}

async function load() {
  if (!props.workspaceSlugs.length) {
    records.value = []
    return
  }
  loading.value = true
  error.value = ''
  try {
    const perScope = await Promise.all(
      props.workspaceSlugs.map((slug) =>
        experimentalApprovalApi.listOperations(slug, {
          ...(decisionFilter.value ? { decision: decisionFilter.value } : {}),
          ...(protocolFilter.value ? { protocol: protocolFilter.value } : {}),
          ...(sessionIdFilter.value.trim() ? { session_id: sessionIdFilter.value.trim() } : {}),
          ...(operationIdFilter.value.trim()
            ? { operation_id: operationIdFilter.value.trim() }
            : {}),
          limit: 50,
        }),
      ),
    )
    const merged = perScope.flatMap((res) => res.operations)
    merged.sort((a, b) => Date.parse(b.occurred_at) - Date.parse(a.occurred_at))
    records.value = merged.slice(0, 50)
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Unable to load operation guard audit logs.'
  } finally {
    loading.value = false
  }
}

watch(
  () =>
    [
      props.workspaceSlugs.join(','),
      decisionFilter.value,
      protocolFilter.value,
      sessionIdFilter.value.trim(),
      operationIdFilter.value.trim(),
    ] as const,
  () => {
    void load()
  },
  { immediate: true },
)

onMounted(() => {
  void load()
})

defineExpose({ load, loading })
</script>

<template>
  <section data-testid="operation-audit-panel" class="base-card mb-5 overflow-hidden">
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
      <div class="flex items-center gap-2">
        <h2 class="section-title">{{ t('Operation guard decisions') }}</h2>
        <BaseTag tone="neutral">Beta</BaseTag>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <BaseInput
          v-model="sessionIdFilter"
          class="w-40"
          :aria-label="t('Session ID')"
          :placeholder="t('Session ID')"
        />
        <BaseInput
          v-model="operationIdFilter"
          class="w-40"
          :aria-label="t('Operation ID')"
          :placeholder="t('Operation ID')"
        />
        <BaseSelect
          v-model="decisionFilter"
          compact
          class="w-36"
          :aria-label="t('Decision')"
          :options="[
            { value: '', label: t('All decisions') },
            { value: 'allow', label: t('Allowed') },
            { value: 'deny', label: t('Denied') },
          ]"
        />
        <BaseSelect
          v-model="protocolFilter"
          compact
          class="w-36"
          :aria-label="t('Protocol')"
          :options="[
            { value: '', label: t('All protocols') },
            { value: 'mysql', label: 'MySQL' },
            { value: 'postgres', label: 'PostgreSQL' },
            { value: 'redis', label: 'Redis' },
            { value: 'http', label: 'HTTP' },
            { value: 'ssh', label: 'SSH' },
          ]"
        />
      </div>
    </div>

    <div class="p-5">
      <p v-if="error" role="alert" class="text-xs text-danger">{{ t(error) }}</p>
      <p v-else-if="loading && !records.length" class="text-sm text-muted">
        {{ t('Loading…') }}
      </p>
      <p v-else-if="!records.length" class="text-sm text-muted">
        {{ t('No guarded operation decisions recorded in this scope yet.') }}
      </p>
      <div v-else class="grid gap-2.5">
        <div
          v-for="rec in records"
          :key="rec.id"
          class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line px-4 py-3 text-xs"
        >
          <div class="grid gap-1">
            <div class="flex flex-wrap items-center gap-2">
              <BaseTag :tone="rec.decision === 'allow' ? 'success' : 'danger'">
                {{ rec.decision === 'allow' ? t('Allowed') : t('Denied') }}
              </BaseTag>
              <span class="font-semibold text-ink">{{ rec.application_name }}</span>
              <span class="font-mono text-muted"
                >{{ rec.protocol }} · {{ rec.operation_group }}</span
              >
              <code class="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-ink">{{
                rec.reason
              }}</code>
              <code
                v-if="rec.denied_object"
                class="rounded bg-danger/10 px-1.5 py-0.5 font-mono text-danger"
              >
                {{ formatDeniedObject(rec.denied_object) }}
              </code>
            </div>
            <div class="flex flex-wrap items-center gap-2 text-muted">
              <span>{{ formatDateTime(rec.occurred_at) }}</span>
              <span>· {{ t('Operation ID') }}: {{ shortId(rec.id) }}</span>
              <span>· {{ t('Session ID') }}: {{ shortId(rec.session_id) }}</span>
              <span>· {{ t('Policy v{version}', { version: rec.policy_revision }) }}</span>
              <span>· {{ t('Outcome') }}: {{ rec.outcome }}</span>
              <span v-if="rec.template_id"
                >· {{ rec.template_id }}@v{{ rec.template_version }}</span
              >
              <span v-if="rec.review?.ai && rec.review.ai !== 'off'">
                · {{ t('AI risk: {risk}', { risk: rec.review.ai }) }}
              </span>
              <span v-if="rec.device_id">· {{ t('Device') }} {{ shortId(rec.device_id) }}</span>
            </div>
            <details v-if="rec.effective" class="mt-1">
              <summary class="cursor-pointer text-accent">
                {{ t('Rules at decision time') }}
              </summary>
              <EffectiveRulesSummary class="mt-2" :effective="rec.effective" />
            </details>
          </div>
          <div class="text-right font-mono text-muted">
            <span v-if="rec.latency_ms !== null && rec.latency_ms !== undefined"
              >{{ rec.latency_ms }} ms</span
            >
            <span v-if="rec.row_count"> · {{ rec.row_count }} rows</span>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>
