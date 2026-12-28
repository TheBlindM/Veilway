<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type ApplicationDetail,
  type JumpAsset,
  type JumpAssetInput,
  type JumpSyncState,
} from '../../lib/api'
import { formatDateTime, t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BasePagination from '../../components/base/BasePagination.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import { assetBatchLimit } from './jump-assets'
import { assetFolders } from './jump-folders'
import JumpAssetDialog from './JumpAssetDialog.vue'
import JumpAssetFolders from './JumpAssetFolders.vue'
import JumpAssetLocation from './JumpAssetLocation.vue'
import JumpAssetSync from './JumpAssetSync.vue'

const props = defineProps<{
  application: Pick<ApplicationDetail, 'id' | 'config' | 'config_version'>
  workspaceSlug: string
  ready: boolean
  refresh: number
}>()
const emit = defineEmits<{ open: [asset: JumpAsset] }>()
const pageSize = 20
const rows = ref<JumpAsset[]>([])
const query = ref('')
const view = ref('all')
const group = ref('')
const folder = ref('')
const access = ref('')
const page = ref(1)
const loading = ref(false)
const saving = ref(false)
const sync = ref<JumpSyncState>()
const syncControl = ref<InstanceType<typeof JumpAssetSync>>()
const syncing = ref(false)
const busy = computed(() => loading.value || saving.value || syncing.value)
const action = ref<InstanceType<typeof JumpAssetDialog>['$props']['action']>()
const error = ref('')
const selected = ref(new Set<string>())
const folders = computed(() => assetFolders(rows.value))
const currentFolder = computed(() => folders.value.byKey.get(folder.value))
const showFolders = computed(() => rows.value.some((row) => row.org_name || row.node_paths?.length))
const groups = computed(() =>
  [...new Set(rows.value.map((row) => row.group).filter(Boolean))].sort((a, b) =>
    a.localeCompare(b),
  ),
)
const filtered = computed(() => {
  const text = query.value.trim().toLowerCase()
  const matches = rows.value.filter(
    (row) =>
      (view.value !== 'favorites' || row.favorite) &&
      (view.value !== 'recent' || row.last_used_at != null) &&
      (!group.value || group.value === 'g:' + row.group) &&
      (!currentFolder.value || currentFolder.value.ids.has(row.id)) &&
      (!access.value ||
        access.value ===
          (row.unavailable ? 'unavailable' : row.agent_allowed ? 'allowed' : 'off')) &&
      (!text ||
        [
          row.name,
          row.address,
          row.account,
          row.asset_id,
          row.org_name,
          ...(row.node_paths ?? []),
        ].some((value) => value?.toLowerCase().includes(text))),
  )
  if (view.value === 'recent') matches.sort((a, b) => (b.last_used_at ?? 0) - (a.last_used_at ?? 0))
  return matches
})
const visible = computed(() =>
  filtered.value.slice((page.value - 1) * pageSize, page.value * pageSize),
)
const selection = computed(() => rows.value.filter((row) => selected.value.has(row.id)))
const hasUnavailable = computed(() => selection.value.some((row) => row.unavailable))
const checked = computed(() => visible.value.filter((row) => selected.value.has(row.id)).length)
const allOnPage = computed(() => visible.value.length > 0 && checked.value === visible.value.length)
function togglePage() {
  const remove = allOnPage.value
  for (const row of visible.value) {
    if (remove) selected.value.delete(row.id)
    else selected.value.add(row.id)
  }
}
function clearFilters() {
  query.value = group.value = access.value = folder.value = ''
  view.value = 'all'
  page.value = 1
}
watch([view, query, group, access, folder], () => {
  page.value = 1
  selected.value.clear()
})
watch(filtered, (matches) => {
  page.value = Math.min(page.value, Math.max(1, Math.ceil(matches.length / pageSize)))
})
let generation = 0
async function load() {
  const version = ++generation
  loading.value = true
  error.value = ''
  try {
    const { assets, sync: state } = await api.listJumpAssets(
      props.workspaceSlug,
      props.application.id,
    )
    if (version !== generation) return
    rows.value = assets
    sync.value = state
    selected.value.clear()
    if (!showFolders.value || !currentFolder.value) folder.value = ''
    if (group.value && !assets.some((row) => group.value === 'g:' + row.group)) group.value = ''
  } catch (cause) {
    if (version !== generation) return
    rows.value = []
    error.value = cause instanceof ApiError ? cause.message : t('Could not load assets.')
  } finally {
    if (version === generation) loading.value = false
  }
}
watch(() => props.refresh, load, { immediate: true })
onBeforeUnmount(() => {
  generation++
  window.clearTimeout(copyTimer)
})
function close() {
  action.value = undefined
  error.value = ''
}
async function change(operation: () => Promise<void>) {
  if (busy.value) return
  const version = generation
  saving.value = true
  error.value = ''
  try {
    await operation()
    if (version !== generation) return
    if (action.value === 'create' || action.value === 'import') clearFilters()
    close()
    await load()
  } catch (cause) {
    if (version === generation)
      error.value =
        cause instanceof ApiError
          ? cause.message
          : t('Could not update assets. Refresh and try again.')
  } finally {
    saving.value = false
  }
}
function submit(assets: JumpAssetInput[], newGroup: string) {
  const slug = props.workspaceSlug
  const id = props.application.id
  const ids = selection.value.map((row) => row.id)
  const kind = action.value
  if (!kind) return
  if (kind === 'create' || kind === 'import')
    return change(() => api.addJumpAssets(slug, id, assets))
  if (!ids.length || ids.length > assetBatchLimit || (kind === 'authorize' && hasUnavailable.value))
    return
  if (kind === 'delete') return change(() => api.removeJumpAssets(slug, id, ids))
  return change(() =>
    api.updateJumpAssets(
      slug,
      id,
      ids,
      kind === 'move' ? { group: newGroup } : { agent_allowed: kind === 'authorize' },
    ),
  )
}
let copyTimer: number | undefined
const copied = ref('')
const showId = ref('')
function command(row: JumpAsset) {
  return 'veilway tunnel ' + props.application.id + ' --asset ' + row.id
}
async function copy(row: JumpAsset) {
  if (!row.agent_allowed || row.unavailable || busy.value) return
  const version = generation
  try {
    await navigator.clipboard.writeText(command(row))
    if (version !== generation) return
    copied.value = row.id
    window.clearTimeout(copyTimer)
    copyTimer = window.setTimeout(() => {
      copied.value = ''
    }, 2200)
  } catch {
    showId.value = row.id
  }
}
</script>
<template>
  <section class="grid min-w-0 gap-4" :aria-label="t('Manage assets')">
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-line">
      <div class="flex items-center gap-4 text-sm font-medium sm:gap-6">
        <button
          v-for="item in [
            { id: 'all', label: 'All assets' },
            { id: 'favorites', label: 'Favorites' },
            { id: 'recent', label: 'Recent' },
          ]"
          :key="item.id"
          type="button"
          class="flex items-center gap-2 border-b-2 py-3 hover:text-accent"
          :class="view === item.id ? 'border-accent text-accent' : 'border-transparent text-muted'"
          :aria-pressed="view === item.id"
          @click="view = item.id"
        >
          {{ t(item.label) }}
          <span v-if="item.id === 'all'" class="text-xs tabular-nums">{{ rows.length }}</span>
        </button>
      </div>
      <div class="flex flex-wrap gap-2 pb-2">
        <BaseButton
          v-if="sync"
          size="sm"
          :disabled="busy || !ready"
          :loading="syncing"
          @click="syncControl?.start()"
        >
          <BaseIcon v-if="!syncing" name="refresh" :size="14" />{{ t('Sync from JumpServer') }}
        </BaseButton>
        <BaseButton variant="secondary" size="sm" :disabled="busy" @click="action = 'import'">{{
          t('Import CSV')
        }}</BaseButton>
        <BaseButton
          size="sm"
          :variant="sync ? 'secondary' : 'primary'"
          :disabled="busy"
          @click="action = 'create'"
          ><BaseIcon name="plus" :size="15" />{{ t('Add asset') }}</BaseButton
        >
      </div>
    </div>
    <JumpAssetSync
      v-if="sync"
      ref="syncControl"
      v-model:busy="syncing"
      :application="application"
      :workspace-slug="workspaceSlug"
      :state="sync"
      :disabled="loading || saving"
      :ready="ready"
      @reload="load"
    />
    <div
      class="grid min-w-0 grid-cols-[1fr_1fr_auto] items-center gap-2 md:grid-cols-[minmax(0,1fr)_11rem_11rem_auto]"
    >
      <BaseInput
        v-model="query"
        type="search"
        :aria-label="t('Search assets')"
        :placeholder="t('IP, name, account, UUID, folder or organization…')"
        class="col-span-3 md:col-span-1"
      />
      <BaseSelect
        v-model="group"
        :aria-label="t('Group')"
        :searchable="groups.length > 8"
        :options="[
          { value: '', label: t('All groups') },
          { value: 'g:', label: t('Ungrouped') },
          ...groups.map((name) => ({ value: 'g:' + name, label: name })),
        ]"
      />
      <BaseSelect
        v-model="access"
        :aria-label="t('Agent access')"
        :options="[
          { value: '', label: t('All access') },
          { value: 'allowed', label: t('Agent allowed') },
          { value: 'off', label: t('Personal only') },
          ...(sync ? [{ value: 'unavailable', label: t('No longer available') }] : []),
        ]"
      />
      <BaseButton
        variant="secondary"
        :aria-label="t('Refresh')"
        :title="t('Refresh')"
        :loading="loading"
        :disabled="saving || syncing"
        @click="load"
        ><BaseIcon v-if="!loading" name="refresh" :size="16"
      /></BaseButton>
    </div>
    <BaseFeedback v-if="error && !action" tone="danger" :diagnostic="error" />
    <div class="asset-browser grid min-w-0 items-start gap-4">
      <JumpAssetFolders
        v-if="showFolders"
        v-model="folder"
        :roots="folders.roots"
        :current="currentFolder"
        :total="rows.length"
      />
      <p v-else-if="sync && rows.some((row) => row.synced)" class="text-xs text-muted">
        {{ t('No folder information. Sync again to retrieve folders from JumpServer.') }}
      </p>
      <div class="grid min-w-0 gap-4">
        <BaseSkeleton v-if="loading && !rows.length" />
        <EmptyState
          v-else-if="!rows.length && !error"
          icon="layers"
          :title="t('No assets yet')"
          :hint="
            t(
              sync
                ? 'Sync your JumpServer account or add assets manually. New assets are personal by default.'
                : 'Add an asset or import a CSV file. You can use your personal terminal without granting Agent access.',
            )
          "
        >
          <BaseButton
            v-if="sync"
            class="mt-2"
            :disabled="busy || !ready"
            @click="syncControl?.start()"
            >{{ t('Sync all assets') }}</BaseButton
          >
        </EmptyState>
        <EmptyState
          v-else-if="rows.length && !filtered.length"
          icon="search"
          :title="t('No matching assets')"
        >
          <BaseButton size="sm" variant="secondary" @click="clearFilters">{{
            t('Clear filters')
          }}</BaseButton>
        </EmptyState>
        <template v-else-if="visible.length">
          <div
            v-if="selected.size"
            class="sticky top-0 z-10 flex flex-wrap items-center gap-2 rounded-lg border border-line bg-surface-1 p-2 text-xs shadow-sm"
          >
            <strong class="mx-2">{{ t('{count} selected', { count: selected.size }) }}</strong>
            <BaseButton
              v-if="selected.size < filtered.length && filtered.length <= assetBatchLimit"
              size="sm"
              variant="ghost"
              @click="selected = new Set(filtered.map((row) => row.id))"
              >{{ t('Select all {count}', { count: filtered.length }) }}</BaseButton
            >
            <BaseButton size="sm" variant="ghost" @click="selected.clear()">{{
              t('Clear selection')
            }}</BaseButton>
            <p v-if="selected.size > assetBatchLimit">
              {{ t('Select or import up to 1,000 assets at a time.') }}
            </p>
            <template v-else>
              <p v-if="hasUnavailable" class="text-muted">
                {{ t('Deselect unavailable assets to allow Agent access.') }}
              </p>
              <BaseButton
                size="sm"
                :disabled="busy || hasUnavailable || selection.every((row) => row.agent_allowed)"
                @click="action = 'authorize'"
                >{{ t('Allow Agent access') }}</BaseButton
              >
              <BaseButton
                size="sm"
                variant="secondary"
                :disabled="busy || !selection.some((row) => row.agent_allowed)"
                @click="action = 'revoke'"
                >{{ t('Revoke Agent access') }}</BaseButton
              >
              <BaseButton size="sm" variant="secondary" :disabled="busy" @click="action = 'move'">{{
                t('Move to group')
              }}</BaseButton>
              <BaseButton size="sm" variant="danger" :disabled="busy" @click="action = 'delete'">{{
                t('Delete')
              }}</BaseButton>
            </template>
          </div>
          <div
            class="min-w-0 divide-y divide-line overflow-hidden rounded-xl border border-line bg-surface-1 text-sm"
            :aria-busy="busy"
          >
            <div class="asset-row bg-surface-0 py-2 text-xs text-muted">
              <input
                type="checkbox"
                class="size-4"
                :aria-label="t('Select page')"
                :disabled="busy"
                :checked="allOnPage"
                :indeterminate="checked > 0 && !allOnPage"
                @change="togglePage"
              />
              <span class="col-span-2 lg:pl-10">{{ t('Asset name') }}</span>
              <span class="hidden lg:block">{{ t('Asset account') }}</span>
              <span class="hidden lg:block">{{ t('Group') }}</span>
              <span class="hidden lg:block">{{ t('Last used') }}</span>
              <span class="hidden lg:block">{{ t('Agent access') }}</span>
            </div>
            <div
              v-for="row in visible"
              :key="row.id"
              class="asset-row py-3 hover:bg-surface-0"
              :class="selected.has(row.id) ? 'bg-accent-dim' : ''"
            >
              <input
                v-model="selected"
                :value="row.id"
                type="checkbox"
                class="size-4"
                :disabled="busy"
                :aria-label="t('Select {name}', { name: row.name + ' · ' + row.account })"
              />
              <button
                type="button"
                class="grid size-8 place-items-center rounded-md hover:bg-surface-2"
                :class="row.favorite ? 'text-warn' : 'text-muted'"
                :disabled="busy"
                :aria-label="t('Favorite {name}', { name: row.name })"
                :aria-pressed="row.favorite"
                @click="
                  change(() =>
                    api.updateJumpAssets(workspaceSlug, application.id, [row.id], {
                      favorite: !row.favorite,
                    }),
                  )
                "
              >
                <BaseIcon name="star" :size="17" :class="row.favorite ? 'fill-current' : ''" />
              </button>
              <button
                type="button"
                class="min-w-0 text-left hover:text-accent"
                :aria-expanded="showId === row.id"
                @click="showId = showId === row.id ? '' : row.id"
              >
                <strong class="block font-semibold">{{ row.name }}</strong>
                <span
                  v-if="row.address && row.address !== row.name"
                  class="font-mono text-xs text-muted"
                  >{{ row.address }}</span
                >
              </button>
              <span class="asset-info font-mono text-xs"
                ><span class="mr-2 font-sans text-muted lg:hidden">{{ t('Asset account') }}</span
                >{{ row.account }}</span
              >
              <span class="asset-info text-xs"
                ><span class="mr-2 text-muted lg:hidden">{{ t('Group') }}</span
                >{{ row.group || t('Ungrouped') }}</span
              >
              <span class="asset-info text-xs text-muted"
                ><span class="mr-2 lg:hidden">{{ t('Last used') }}</span
                >{{ row.last_used_at ? formatDateTime(row.last_used_at) : '—' }}</span
              >
              <span
                v-if="row.unavailable"
                class="asset-info inline-flex items-center gap-1.5 text-xs text-warn"
              >
                <BaseIcon name="info" :size="14" />{{ t('No longer available') }}
              </span>
              <span
                v-else
                class="asset-info inline-flex items-center gap-1.5 text-xs"
                :class="row.agent_allowed ? 'text-ok' : 'text-muted'"
              >
                <BaseIcon :name="row.agent_allowed ? 'shield' : 'lock'" :size="14" />{{
                  t(row.agent_allowed ? 'Agent allowed' : 'Personal only')
                }}
              </span>
              <div class="asset-info flex flex-wrap items-center gap-1 lg:justify-end">
                <BaseButton
                  v-if="row.agent_allowed && !row.unavailable"
                  :disabled="busy"
                  size="sm"
                  variant="ghost"
                  :aria-label="t('Copy command')"
                  :title="command(row)"
                  @click="copy(row)"
                >
                  <BaseIcon :name="copied === row.id ? 'check' : 'copy'" :size="15" />
                </BaseButton>
                <BaseButton
                  variant="secondary"
                  size="sm"
                  :disabled="busy || !ready || row.unavailable"
                  :aria-label="t('Connect to {name}', { name: row.name + ' · ' + row.account })"
                  :title="t('Open terminal')"
                  @click="emit('open', row)"
                >
                  <BaseIcon name="terminal" :size="16" /><span class="lg:hidden">{{
                    t('Open terminal')
                  }}</span>
                </BaseButton>
              </div>
              <JumpAssetLocation
                v-if="showFolders"
                class="col-start-3 -col-end-1 max-lg:row-start-2"
                :asset="row"
              />
              <div
                v-if="showId === row.id"
                class="col-span-full grid gap-1 rounded-lg bg-surface-2 p-3 text-xs"
              >
                <span
                  >{{ t('Asset UUID') }} <code>{{ row.asset_id }}</code></span
                >
                <span
                  >{{ t('Asset record ID') }} <code>{{ row.id }}</code></span
                >
                <span v-if="row.synced">{{ t('Synced from JumpServer') }}</span>
                <code v-if="row.agent_allowed && !row.unavailable">{{ command(row) }}</code>
              </div>
            </div>
          </div>
          <BasePagination
            v-model:page="page"
            :total="filtered.length"
            :page-size="pageSize"
            :loading="busy"
          />
        </template>
      </div>
    </div>
    <JumpAssetDialog
      v-if="action"
      :action="action"
      :selection="selection"
      :groups="groups"
      :user="String(application.config.user)"
      :busy="busy"
      :error="error"
      @cancel="close"
      @submit="submit"
    />
  </section>
</template>
<style scoped>
@media (min-width: 1400px) {
  .asset-browser:has(> .folders-open) {
    grid-template-columns: 15rem minmax(0, 1fr);
  }
}
.asset-row {
  display: grid;
  grid-template-columns: 1rem 2rem minmax(0, 1fr);
  align-items: center;
  column-gap: 0.6rem;
  row-gap: 0.4rem;
  padding-inline: 1rem;
  overflow-wrap: anywhere;
}
@media (min-width: 1024px) {
  .asset-row {
    grid-template-columns:
      1rem 2rem minmax(0, 2fr) minmax(0, 1.1fr) minmax(0, 1fr) minmax(0, 1.25fr)
      7.5rem 5.5rem;
  }
}
@media (max-width: 1023px) {
  .asset-info {
    grid-column: 3;
  }
}
</style>
