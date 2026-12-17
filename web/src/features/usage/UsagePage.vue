<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { formatBytes, formatDuration } from '../../lib/format'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { api, ApiError, type AuditEvent } from '../../lib/api'
import {
  clientLabel,
  connectorLabel,
  operationNameLabel,
  operationWithCode,
} from '../../lib/audit-display'
import { shortId } from '../../lib/principal'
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
const copiedKey = ref('')
let copyTimer: ReturnType<typeof setTimeout> | undefined

async function copyCode(key: string, value: string) {
  try {
    await navigator.clipboard.writeText(value)
    copiedKey.value = key
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copiedKey.value = ''
    }, 2000)
  } catch {
    copiedKey.value = ''
  }
}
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
  if (copyTimer) clearTimeout(copyTimer)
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
            <span class="size-1.5 shrink-0 rounded-full bg-warn" aria-hidden="true" />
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
            <tr class="border-b border-line bg-surface-2 text-xs font-semibold text-muted">
              <th class="px-3 py-2.5 font-semibold">{{ t('Time') }}</th>
              <th class="px-3 py-2.5 font-semibold">{{ t('Tool') }}</th>
              <th class="hidden px-3 py-2.5 font-semibold md:table-cell">{{ t('Status') }}</th>
              <th class="hidden px-3 py-2.5 font-semibold md:table-cell">{{ t('Decision') }}</th>
              <th class="hidden px-3 py-2.5 font-semibold sm:table-cell">{{ t('Error') }}</th>
              <th class="hidden px-3 py-2.5 text-right font-semibold md:table-cell">
                {{ t('Latency') }}
              </th>
              <th class="hidden px-3 py-2.5 text-right font-semibold lg:table-cell">
                {{ t('Bytes in/out') }}
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            <tr
              v-for="e in events"
              :key="e.id"
              class="cursor-pointer transition-colors duration-100 hover:bg-surface-2"
              @click="selectedEvent = e"
            >
              <td class="whitespace-nowrap px-3 py-2.5 text-xs tabular-nums text-muted">
                {{ fmtTime(e.occurred_at) }}
              </td>
              <td class="px-3 py-2.5">
                <code class="font-mono text-xs font-semibold text-ink">{{ e.tool_name }}</code>
                <span v-if="e.contract_version" class="ml-1.5 text-xs text-muted">
                  v{{ e.contract_version }}
                </span>
                <div v-if="e.implementation" class="mt-0.5 text-xs text-muted">
                  {{ e.implementation.id }} · v{{ e.implementation.version }}
                </div>
                <!-- Compact screens keep status and latency beside the tool name. -->
                <div class="mt-1 flex items-center gap-2 md:hidden">
                  <StatusTag :status="e.status" />
                  <span class="text-xs tabular-nums text-muted">{{
                    formatDuration(e.latency_ms)
                  }}</span>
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
              <td class="hidden px-3 py-2.5 font-mono text-xs text-muted sm:table-cell">
                {{ e.error_code ?? '—' }}
              </td>
              <td
                class="hidden px-3 py-2.5 text-right text-xs tabular-nums text-muted md:table-cell"
              >
                {{ formatDuration(e.latency_ms) }}
              </td>
              <td
                class="hidden px-3 py-2.5 text-right text-xs tabular-nums text-muted lg:table-cell"
              >
                {{ formatBytes(e.bytes_in) }} / {{ formatBytes(e.bytes_out) }}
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
      <div v-if="selectedEvent" class="space-y-5 text-xs">
        <div
          class="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-surface-2 px-3.5 py-2.5"
        >
          <div>
            <p class="text-xs text-muted">{{ t('Invocation trace') }}</p>
            <p class="mt-0.5 font-medium text-ink">
              {{
                selectedEvent.context?.application_name
                  ? `${selectedEvent.context.application_name} · ${operationNameLabel(selectedEvent.context?.operation || selectedEvent.tool_name)}`
                  : operationNameLabel(selectedEvent.context?.operation || selectedEvent.tool_name)
              }}
            </p>
          </div>
          <button
            type="button"
            class="inline-flex items-center gap-1 rounded-md border border-line bg-surface-1 px-2 py-1 font-mono text-[11px] text-ink transition-colors hover:border-accent/50"
            :title="`${t('Copy full ID')}: ${selectedEvent.id}`"
            @click="copyCode('invocation', selectedEvent.id)"
          >
            <span>{{ shortId(selectedEvent.id) }}</span>
            <BaseIcon
              :name="copiedKey === 'invocation' ? 'check' : 'copy'"
              :size="11"
              :class="{ 'text-ok': copiedKey === 'invocation' }"
            />
          </button>
        </div>

        <dl class="grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2">
          <div v-if="selectedEvent.context?.user_name || selectedEvent.context?.user_id">
            <dt class="text-muted">{{ t('User') }}</dt>
            <dd class="mt-1 font-medium text-ink">
              {{ selectedEvent.context.user_name || shortId(selectedEvent.context.user_id || '') }}
            </dd>
          </div>
          <div v-if="selectedEvent.context?.device_name || selectedEvent.agent_id">
            <dt class="text-muted">{{ t('Registered device') }}</dt>
            <dd class="mt-1 flex flex-wrap items-center gap-1.5 text-ink">
              <span v-if="selectedEvent.context?.device_name" class="font-medium">
                {{ selectedEvent.context.device_name }}
              </span>
              <span v-if="selectedEvent.context?.client_type" class="text-muted">
                · {{ clientLabel(selectedEvent.context.client_type) }}
              </span>
              <code
                v-if="selectedEvent.agent_id"
                class="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted"
                :title="selectedEvent.agent_id"
              >
                {{ shortId(selectedEvent.agent_id) }}
              </code>
            </dd>
          </div>
          <div>
            <dt class="text-muted">{{ t('Tool Name') }}</dt>
            <dd class="mt-1 font-medium text-ink">
              {{ operationWithCode(selectedEvent.tool_name) }}
            </dd>
          </div>
          <div>
            <dt class="text-muted">{{ t('Decision') }}</dt>
            <dd class="mt-1">
              <BaseTag :tone="selectedEvent.decision_allow ? 'success' : 'danger'">
                {{ selectedEvent.decision_allow ? t('Allowed') : t('Denied') }}
              </BaseTag>
            </dd>
          </div>
          <div>
            <dt class="text-muted">{{ t('Status') }}</dt>
            <dd class="mt-1"><StatusTag :status="selectedEvent.status" /></dd>
          </div>
          <div>
            <dt class="text-muted">{{ t('Error Code') }}</dt>
            <dd class="mt-1 font-mono text-muted">{{ selectedEvent.error_code || t('None') }}</dd>
          </div>
          <div>
            <dt class="text-muted">{{ t('Latency') }}</dt>
            <dd class="mt-1 tabular-nums text-ink">
              {{ formatDuration(selectedEvent.latency_ms) }}
            </dd>
          </div>
          <div>
            <dt class="text-muted">{{ t('Data Transferred') }}</dt>
            <dd class="mt-1 tabular-nums text-ink">
              {{
                t('{sent} in / {received} out', {
                  sent: formatBytes(selectedEvent.bytes_in),
                  received: formatBytes(selectedEvent.bytes_out),
                })
              }}
            </dd>
          </div>
        </dl>

        <dl class="space-y-2 border-t border-line pt-4">
          <div class="flex flex-wrap items-center justify-between gap-4">
            <dt class="text-muted">{{ t('Access token') }}</dt>
            <dd class="flex items-center gap-1.5 text-ink">
              <span>{{ t('Short-lived DPoP token') }}</span>
              <button
                type="button"
                class="inline-flex items-center gap-1 rounded-md border border-line bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted hover:border-accent/50 hover:text-ink"
                :title="`${t('Copy full ID')}: ${selectedEvent.session_id}`"
                @click="copyCode('token', selectedEvent.session_id)"
              >
                <span>{{ shortId(selectedEvent.session_id) }}</span>
                <BaseIcon
                  :name="copiedKey === 'token' ? 'check' : 'copy'"
                  :size="11"
                  :class="{ 'text-ok': copiedKey === 'token' }"
                />
              </button>
            </dd>
          </div>
          <div v-if="selectedEvent.mcp_request_id" class="flex justify-between gap-4">
            <dt class="text-muted">{{ t('MCP request #') }}</dt>
            <dd class="text-ink">
              {{
                /^\d+$/.test(selectedEvent.mcp_request_id)
                  ? t('Request #{id} in this client connection', {
                      id: selectedEvent.mcp_request_id,
                    })
                  : selectedEvent.mcp_request_id
              }}
            </dd>
          </div>
          <div v-if="selectedEvent.connector_ref" class="flex justify-between gap-4">
            <dt class="text-muted">{{ t('Gateway module') }}</dt>
            <dd class="flex items-center gap-1.5 text-ink">
              <span v-if="connectorLabel(selectedEvent.connector_ref)">
                {{ connectorLabel(selectedEvent.connector_ref) }}
              </span>
              <code class="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted">
                {{ selectedEvent.connector_ref }}
              </code>
            </dd>
          </div>
          <div class="flex justify-between gap-4">
            <dt class="text-muted">{{ t('Timestamp') }}</dt>
            <dd class="tabular-nums text-ink">{{ fmtTime(selectedEvent.occurred_at) }}</dd>
          </div>
        </dl>

        <div v-if="selectedEvent.implementation" class="border-t border-line pt-4">
          <p class="mb-2 font-semibold text-ink">{{ t('Implementation Provenance') }}</p>
          <div class="space-y-1 text-muted">
            <p>
              {{ t('ID:') }}
              <code class="font-mono text-ink">{{ selectedEvent.implementation.id }}</code>
            </p>
            <p>{{ t('Version:') }} {{ selectedEvent.implementation.version }}</p>
            <p>{{ t('Kind:') }} {{ selectedEvent.implementation.kind }}</p>
            <p v-if="selectedEvent.implementation.artifact_digest" class="break-all">
              {{ t('Digest:') }}
              <span class="font-mono text-xs">{{
                selectedEvent.implementation.artifact_digest
              }}</span>
            </p>
          </div>
        </div>

        <!-- Privacy & security note -->
        <p class="flex items-center gap-1.5 border-t border-line pt-3 text-xs text-muted">
          <BaseIcon name="shield" :size="14" />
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
