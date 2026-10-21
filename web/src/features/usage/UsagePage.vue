<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { computed, onMounted, ref } from 'vue'
import { api, ApiError, type AuditEvent } from '../../lib/api'
import BaseCard from '../../components/base/BaseCard.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'

const props = defineProps<{ slug: string }>()

const events = ref<AuditEvent[]>([])
const loading = ref(true)
const error = ref('')

const searchQuery = ref('')
const statusFilter = ref<'all' | 'success' | 'denied' | 'error'>('all')
const selectedEvent = ref<AuditEvent | null>(null)
const detailsOpen = computed({
  get: () => selectedEvent.value !== null,
  set: (val: boolean) => {
    if (!val) selectedEvent.value = null
  },
})

const filteredEvents = computed(() => {
  const query = searchQuery.value.trim().toLowerCase()
  return events.value.filter((e) => {
    if (statusFilter.value !== 'all' && e.status !== statusFilter.value) return false
    if (!query) return true
    return (
      e.tool_name.toLowerCase().includes(query) ||
      (e.error_code && e.error_code.toLowerCase().includes(query)) ||
      (e.connector_ref && e.connector_ref.toLowerCase().includes(query))
    )
  })
})

async function load() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.listAuditEvents(props.slug, 100)
    events.value = res.events
  } catch (e) {
    error.value = e instanceof ApiError ? `${e.code}: ${e.message}` : 'failed to load audit events'
  } finally {
    loading.value = false
  }
}

function fmtTime(iso: string) {
  return formatDateTime(iso)
}

onMounted(load)
</script>

<template>
  <div class="page-container">
    <RouterLink
      :to="`/workspaces/${slug}`"
      class="mb-5 inline-flex items-center gap-1.5 text-xs text-muted hover:text-accent"
    >
      {{ t('← Back to workspace') }}
    </RouterLink>
    <BasePageHeader
      :title="t('Usage & audit')"
      :description="
        t('Every invocation, decision and outcome. Only metadata — secrets stay private.')
      "
      :eyebrow="t('Workspace activity')"
    >
      <template #actions>
        <BaseButton variant="secondary" :loading="loading" @click="load">
          <BaseIcon name="refresh" :size="15" />
          {{ t('Refresh') }}
        </BaseButton>
      </template>
    </BasePageHeader>

    <BaseCard>
      <!-- Filters bar -->
      <div class="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-line pb-4">
        <div class="w-full max-w-xs">
          <BaseInput
            v-model="searchQuery"
            :placeholder="t('Filter by tool or error…')"
            class="!text-xs"
          />
        </div>
        <div class="flex items-center gap-1.5 text-xs">
          <span class="text-muted mr-1">{{ t('Status:') }}</span>
          <button
            type="button"
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 text-xs font-medium transition"
            :class="
              statusFilter === 'all'
                ? 'bg-accent text-white'
                : 'bg-surface-2 text-muted hover:text-ink'
            "
            @click="statusFilter = 'all'"
          >
            {{ t('All') }} ({{ events.length }})
          </button>
          <button
            type="button"
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 text-xs font-medium transition"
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
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 text-xs font-medium transition"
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
            class="inline-flex min-h-8 items-center rounded px-2.5 py-1 text-xs font-medium transition"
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

      <div v-if="loading" class="py-10 text-center text-sm text-muted">{{ t('Loading…') }}</div>
      <div v-else-if="error" class="py-10 text-center text-sm text-danger">
        {{ t(error) }}
      </div>
      <EmptyState
        v-else-if="events.length === 0"
        :title="t('No invocations yet')"
        :hint="
          t('Once an agent calls a tool through the MCP gateway, the audit trail appears here.')
        "
      />
      <EmptyState
        v-else-if="filteredEvents.length === 0"
        :title="t('No matching records')"
        :hint="t('Try adjusting your search query or status filter.')"
      />
      <div v-else class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead>
            <tr
              class="border-b border-line bg-surface-2 text-[11px] uppercase tracking-wide text-muted"
            >
              <th class="px-3 py-2 font-medium">{{ t('Time') }}</th>
              <th class="px-3 py-2 font-medium">{{ t('Tool') }}</th>
              <th class="hidden px-3 py-2 font-medium md:table-cell">{{ t('Status') }}</th>
              <th class="hidden px-3 py-2 font-medium md:table-cell">{{ t('Decision') }}</th>
              <th class="hidden px-3 py-2 font-medium sm:table-cell">{{ t('Error') }}</th>
              <th class="hidden px-3 py-2 font-medium text-right md:table-cell">
                {{ t('Latency') }}
              </th>
              <th class="hidden px-3 py-2 font-medium text-right lg:table-cell">
                {{ t('Bytes in/out') }}
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            <tr
              v-for="e in filteredEvents"
              :key="e.id"
              class="cursor-pointer transition hover:bg-surface-2"
              @click="selectedEvent = e"
            >
              <td class="whitespace-nowrap px-3 py-2.5 text-xs text-muted">
                {{ fmtTime(e.occurred_at) }}
              </td>
              <td class="px-3 py-2.5">
                <code class="font-mono text-xs text-ink font-semibold">{{ e.tool_name }}</code>
                <span v-if="e.contract_version" class="ml-1 text-[10px] text-muted">
                  v{{ e.contract_version }}
                </span>
                <div v-if="e.implementation" class="mt-0.5 text-[10px] text-muted">
                  {{ e.implementation.id }} · v{{ e.implementation.version }}
                </div>
                <!-- Compact screens keep status and latency beside the tool name. -->
                <div class="mt-1 flex items-center gap-2 md:hidden">
                  <StatusTag :status="e.status" />
                  <span class="font-mono text-[11px] text-muted">{{ e.latency_ms }}ms</span>
                </div>
              </td>
              <td class="hidden px-3 py-2.5 md:table-cell">
                <StatusTag :status="e.status" />
              </td>
              <td class="hidden px-3 py-2.5 md:table-cell">
                <BaseTag :tone="e.decision_allow ? 'success' : 'danger'">
                  {{ e.decision_allow ? t('Allowed') : t('Denied') }}
                </BaseTag>
              </td>
              <td class="hidden px-3 py-2.5 font-mono text-[11px] text-muted sm:table-cell">
                {{ e.error_code ?? '—' }}
              </td>
              <td class="hidden px-3 py-2.5 text-right font-mono text-xs text-muted md:table-cell">
                {{ e.latency_ms }}ms
              </td>
              <td class="hidden px-3 py-2.5 text-right font-mono text-xs text-muted lg:table-cell">
                {{ e.bytes_in }} / {{ e.bytes_out }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </BaseCard>

    <!-- Invocation Details Modal -->
    <BaseModal
      v-model="detailsOpen"
      :title="t('Invocation Details')"
      :description="t('Complete immutable audit record for this tool call.')"
    >
      <div v-if="selectedEvent" class="space-y-4 text-xs">
        <div class="rounded-lg border border-line bg-surface-2 p-3 font-mono">
          <p class="text-[10px] uppercase text-muted">{{ t('Invocation ID') }}</p>
          <p class="break-all font-semibold text-ink mt-0.5">{{ selectedEvent.id }}</p>
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div class="rounded-lg border border-line bg-surface-1 p-3">
            <span class="text-muted">{{ t('Tool Name') }}</span>
            <p class="mt-1 font-mono font-semibold text-ink">{{ selectedEvent.tool_name }}</p>
          </div>
          <div class="rounded-lg border border-line bg-surface-1 p-3">
            <span class="text-muted">{{ t('Decision') }}</span>
            <p class="mt-1">
              <BaseTag :tone="selectedEvent.decision_allow ? 'success' : 'danger'">
                {{ selectedEvent.decision_allow ? t('Allowed') : t('Denied') }}
              </BaseTag>
            </p>
          </div>
          <div class="rounded-lg border border-line bg-surface-1 p-3">
            <span class="text-muted">{{ t('Status') }}</span>
            <p class="mt-1"><StatusTag :status="selectedEvent.status" /></p>
          </div>
          <div class="rounded-lg border border-line bg-surface-1 p-3">
            <span class="text-muted">{{ t('Error Code') }}</span>
            <p class="mt-1 font-mono text-muted">{{ selectedEvent.error_code || t('None') }}</p>
          </div>
          <div class="rounded-lg border border-line bg-surface-1 p-3">
            <span class="text-muted">{{ t('Latency') }}</span>
            <p class="mt-1 font-mono text-ink">{{ selectedEvent.latency_ms }} ms</p>
          </div>
          <div class="rounded-lg border border-line bg-surface-1 p-3">
            <span class="text-muted">{{ t('Data Transferred') }}</span>
            <p class="mt-1 font-mono text-ink">
              {{ selectedEvent.bytes_in }} B in / {{ selectedEvent.bytes_out }} B out
            </p>
          </div>
        </div>

        <div class="rounded-lg border border-line bg-surface-1 p-3 space-y-2">
          <div class="flex justify-between">
            <span class="text-muted">{{ t('Session ID') }}</span>
            <span class="font-mono text-ink">{{ selectedEvent.session_id }}</span>
          </div>
          <div v-if="selectedEvent.mcp_request_id" class="flex justify-between">
            <span class="text-muted">{{ t('MCP Request ID') }}</span>
            <span class="font-mono text-ink">{{ selectedEvent.mcp_request_id }}</span>
          </div>
          <div v-if="selectedEvent.connector_ref" class="flex justify-between">
            <span class="text-muted">{{ t('Connector Ref') }}</span>
            <span class="font-mono text-ink">{{ selectedEvent.connector_ref }}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-muted">{{ t('Timestamp') }}</span>
            <span class="text-ink">{{ fmtTime(selectedEvent.occurred_at) }}</span>
          </div>
        </div>

        <div
          v-if="selectedEvent.implementation"
          class="rounded-lg border border-line bg-surface-1 p-3"
        >
          <p class="font-semibold text-ink mb-1.5">{{ t('Implementation Provenance') }}</p>
          <div class="space-y-1 text-muted">
            <p>
              {{ t('ID:') }}
              <code class="font-mono text-ink">{{ selectedEvent.implementation.id }}</code>
            </p>
            <p>{{ t('Version:') }} {{ selectedEvent.implementation.version }}</p>
            <p>{{ t('Kind:') }} {{ selectedEvent.implementation.kind }}</p>
            <p v-if="selectedEvent.implementation.artifact_digest" class="break-all">
              {{ t('Digest:') }}
              <span class="font-mono text-[11px]">{{
                selectedEvent.implementation.artifact_digest
              }}</span>
            </p>
          </div>
        </div>

        <!-- Privacy & security note -->
        <p class="text-[11px] text-muted flex items-center gap-1.5">
          <BaseIcon name="shield" :size="13" />
          {{
            t('Zero secrets logged: actual command text, passwords, and SQL are never persisted.')
          }}
        </p>
      </div>
      <template #footer>
        <BaseButton variant="ghost" @click="detailsOpen = false">{{ t('Close') }}</BaseButton>
      </template>
    </BaseModal>
  </div>
</template>
