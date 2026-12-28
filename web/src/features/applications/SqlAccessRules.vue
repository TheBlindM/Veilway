<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { api, describeApiError, type ApplicationDetail, type SqlTableAccess } from '../../lib/api'
import { t } from '../../lib/i18n'
import { selectedColumns, type AccessDraft } from '../../lib/access-policy'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCheckbox from '../../components/base/BaseCheckbox.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'

import BaseSwitch from '../../components/base/BaseSwitch.vue'

const policy = defineModel<AccessDraft>({ required: true })
const props = defineProps<{
  slug: string
  saved?: Pick<ApplicationDetail, 'id' | 'config_version' | 'config'> | null
  database: string
  host: string
  port: number
  tls: boolean
}>()

const catalog = ref<SqlTableAccess[] | null>(null)
const loading = ref(false)
const error = ref('')
const search = ref('')
let generation = 0
const canLoad = computed(() => {
  const saved = props.saved?.config
  return (
    !!saved &&
    props.tls &&
    saved.tls !== false &&
    saved.host === props.host &&
    Number(saved.port ?? (policy.value.kind === 'postgres_query_only' ? 5432 : 3306)) ===
      props.port &&
    !!props.database &&
    saved.database === props.database
  )
})
const selected = computed(
  () =>
    new Map(
      policy.value.tables.map((entry) => [entry.name.trim(), selectedColumns(entry.columns)]),
    ),
)
const selectedCount = computed(() =>
  [...selected.value.values()].reduce((count, columns) => count + columns.length, 0),
)
const visibleTables = computed(() =>
  (catalog.value ?? []).filter(({ name }) =>
    name.toLowerCase().includes(search.value.trim().toLowerCase()),
  ),
)
function reset() {
  generation++
  catalog.value = null
  error.value = ''
  loading.value = false
  search.value = ''
}
watch(
  [
    () => props.slug,
    () => props.saved?.id,
    () => props.saved?.config_version,
    canLoad,
    () => policy.value.kind,
  ],
  reset,
  { flush: 'sync' },
)
onBeforeUnmount(reset)
async function loadCatalog() {
  if (!canLoad.value || !props.saved || loading.value) return
  const version = ++generation
  loading.value = true
  error.value = ''
  try {
    const response = await api.getSqlCatalog(props.slug, props.saved.id, props.saved.config_version)
    if (generation === version) catalog.value = response.tables
  } catch (cause) {
    if (generation === version)
      error.value = describeApiError(cause, 'Could not load the saved database catalog.')
  } finally {
    if (generation === version) loading.value = false
  }
}
defineExpose({ loadCatalog })

function assign(name: string, columns: string[]) {
  const entries = policy.value.tables
  const index = entries.findIndex((row) => row.name.trim() === name)
  if (!columns.length) {
    if (index >= 0) entries.splice(index, 1)
    return
  }
  const row = { name, columns: columns.join(', ') }
  if (index >= 0) entries[index] = row
  else entries.push(row)
}

function toggleColumn(table: string, column: string, checked: boolean) {
  const columns = selected.value.get(table) ?? []
  assign(table, checked ? [...columns, column] : columns.filter((value) => value !== column))
}
</script>

<template>
  <p v-if="policy.kind === 'postgres_query_only'" class="text-xs text-muted">
    {{
      t(
        'Only tables in the public schema are available. Enter unqualified names of up to 63 characters without the pg_ prefix.',
      )
    }}
  </p>
  <BaseFeedback v-if="!tls || !database" tone="warning">
    {{ t('Set a database and turn on TLS in General to use read-only access.') }}
  </BaseFeedback>
  <section class="grid min-w-0 gap-3 border-y border-line py-4">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="min-w-0">
        <h3 class="break-all text-sm font-semibold text-ink">
          {{ database || t('Database') }}
        </h3>
        <p class="mt-1 text-xs text-muted" aria-live="polite">
          {{ t('{count} columns selected', { count: selectedCount }) }}
        </p>
      </div>
      <BaseButton
        v-if="canLoad"
        size="sm"
        variant="secondary"
        :loading="loading"
        @click="loadCatalog"
      >
        {{ t(catalog ? 'Reload tables' : 'Load saved tables') }}
      </BaseButton>
    </div>
    <p class="text-xs text-muted">
      {{
        t(
          canLoad
            ? 'Table discovery uses the last saved connection and credentials.'
            : 'Save the connection to load its tables, or enter table and column names below.',
        )
      }}
    </p>
    <BaseFeedback v-if="error" tone="danger" :diagnostic="error" />
    <div v-if="catalog?.length" class="grid min-w-0 gap-2">
      <BaseInput
        v-model="search"
        type="search"
        :aria-label="t('Search tables')"
        :placeholder="t('Search tables')"
      />
      <div
        class="max-h-60 min-w-0 divide-y divide-line overflow-auto rounded-lg border border-line"
      >
        <details v-for="table in visibleTables" :key="table.name" class="text-sm">
          <summary class="cursor-pointer break-all bg-surface-0 px-3 py-2 font-mono text-ink">
            {{ table.name }}
            <span class="ml-1 font-sans text-xs tabular-nums text-muted">
              {{ selected.get(table.name)?.length ?? 0 }} / {{ table.columns.length }}
            </span>
          </summary>
          <div class="grid gap-2 p-3">
            <BaseCheckbox
              :model-value="
                table.columns.every((column) => selected.get(table.name)?.includes(column))
              "
              :indeterminate="
                !!selected.get(table.name)?.length &&
                !table.columns.every((column) => selected.get(table.name)?.includes(column))
              "
              :label="t('All current columns')"
              @update:model-value="assign(table.name, $event ? table.columns : [])"
            />
            <div class="grid gap-2 break-all pl-3 sm:grid-cols-2">
              <BaseCheckbox
                v-for="column in table.columns"
                :key="column"
                :model-value="selected.get(table.name)?.includes(column) ?? false"
                :label="column"
                @update:model-value="toggleColumn(table.name, column, $event)"
              />
            </div>
          </div>
        </details>
        <p v-if="!visibleTables.length" class="p-3 text-xs text-muted">
          {{ t('No matching tables.') }}
        </p>
      </div>
    </div>
    <p v-else-if="catalog" class="text-xs text-muted">
      {{ t('No supported tables found.') }}
    </p>
    <div
      v-for="(row, index) in policy.tables"
      :key="index"
      class="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] items-end gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)_auto]"
    >
      <BaseInput
        v-model="row.name"
        class="max-sm:col-span-2"
        :label="t('Table name')"
        placeholder="orders"
        :maxlength="policy.kind === 'postgres_query_only' ? 63 : 64"
        spellcheck="false"
        autocapitalize="off"
      />
      <BaseInput
        v-model="row.columns"
        :label="t('Columns, separated by commas')"
        placeholder="id, status, total"
        spellcheck="false"
        autocapitalize="off"
      />
      <BaseButton
        size="sm"
        variant="ghost"
        class="mb-1"
        :aria-label="t('Remove table {name}', { name: row.name || index + 1 })"
        @click="policy.tables.splice(index, 1)"
      >
        <BaseIcon name="trash" :size="15" />
      </BaseButton>
    </div>
    <BaseButton
      variant="secondary"
      size="sm"
      class="justify-self-start"
      :disabled="policy.tables.length >= 128"
      @click="policy.tables.push({ name: '', columns: '' })"
    >
      <BaseIcon name="plus" :size="14" />{{ t('Enter table manually') }}
    </BaseButton>
    <p class="text-xs text-muted">
      {{
        t(
          'Allowed columns apply to all rows, including filters and sorting. Agents can also count rows. New columns stay blocked.',
        )
      }}
    </p>
  </section>
  <BaseSwitch
    v-model="policy.allowCatalog"
    align="between"
    :label="t('Let Agents browse the approved schema')"
    :hint="t('Turning this off still exposes column names in query results.')"
  />
</template>
