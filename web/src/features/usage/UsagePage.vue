<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { api, ApiError, type AuditEvent } from '../../lib/api'
import BaseCard from '../../components/base/BaseCard.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BasePagination from '../../components/base/BasePagination.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'

const props = defineProps<{ slug: string }>()

const PAGE_SIZE = 50

const events = ref<AuditEvent[]>([])
const total = ref(0)
const page = ref(1)
const loading = ref(true)
const error = ref('')
let request = 0
let searchTimer: ReturnType<typeof setTimeout> | undefined

const searchQuery = ref('')
const statusFilter = ref<'all' | 'success' | 'denied' | 'error'>('all')
const selectedEvent = ref<AuditEvent | null>(null)
const detailsOpen = computed({
  get: () => selectedEvent.value !== null,
  set: (val: boolean) => {
    if (!val) selectedEvent.value = null
  },
})

const hasFilters = computed(() => statusFilter.value !== 'all' || Boolean(searchQuery.value.trim()))

async function load() {
  const current = ++request
  loading.value = true
  error.value = ''
  try {
    const query = searchQuery.value.trim()
    const result = await api.listFilteredAuditEvents(props.slug, {
      limit: PAGE_SIZE,
      offset: (page.value - 1) * PAGE_SIZE,
      ...(statusFilter.value !== 'all' ? { status: statusFilter.value } : {}),
      ...(query ? { q: query } : {}),
    })
    if (current !== request) return
    events.value = result.events
    total.value = result.total
  } catch (cause) {
    if (current === request)
      error.value =
        cause instanceof ApiError
          ? `${cause.code}: ${cause.message}`
          : 'failed to load audit events'
  } finally {
    if (current === request) loading.value = false
  }
}

function changePage(next: number) {
  page.value = next
  void load()
}

// Search runs on the server so it covers the whole audit history, not only the
// rows currently rendered; the delay keeps typing from issuing one request per
// keystroke.
watch(searchQuery, () => {
  if (searchTimer) clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    page.value = 1
    void load()
  }, 300)
})

watch(statusFilter, () => {
  page.value = 1
  void load()
})

watch(
  () => props.slug,
  () => {
    page.value = 1
    selectedEvent.value = null
    searchQuery.value = ''
    statusFilter.value = 'all'
    void load()
  },
)

onMounted(load)
onBeforeUnmount(() => {
  request++
  if (searchTimer) clearTimeout(searchTimer)
})

function fmtTime(iso: string) {
  return formatDateTime(iso)
}
</script>

<template>
  <div class="page-container">
    <RouterLink
      :to="`/workspaces/${slug}`"
      class="mb-5 inline-flex items-center gap-1.5 text-xs text-muted hover:text-accent"
    >
      {{ t('← Back to workspace') }}
    </RouterLink>
    <BasePageHeader :title="t('Usage & audit')">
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
            {{ t('All') }}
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

      <div v-if="loading && !events.length" class="py-10 text-center text-sm text-muted">
        {{ t('Loading…') }}
      </div>
      <div v-else-if="error" class="py-10 text-center text-sm text-danger">
        {{ t(error) }}
      </div>
      <EmptyState v-else-if="total === 0 && !hasFilters" :title="t('No invocations yet')" />
      <EmptyState v-else-if="total === 0" :title="t('No matching records')" />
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
              v-for="e in events"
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
      <BasePagination
        v-if="total > 0"
        :page="page"
        :total="total"
        :page-size="PAGE_SIZE"
        :loading="loading"
        :label="t('Audit log pagination')"
        class="mt-4"
        @update:page="changePage"
      />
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
              {{
                t('{sent} B in / {received} B out', {
                  sent: selectedEvent.bytes_in,
                  received: selectedEvent.bytes_out,
                })
              }}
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
