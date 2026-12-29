<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import type {
  ApplicationDetail,
  ApplicationGroupSummary,
  ApplicationSummary,
  ApplicationTypeView,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseIdentifier from '../../components/base/BaseIdentifier.vue'
import BasePopover from '../../components/base/BasePopover.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import LatencyMeter from '../../components/base/LatencyMeter.vue'
import ApplicationIcon from './ApplicationIcon.vue'
import ApplicationRouteSummary from './ApplicationRouteSummary.vue'
import type { ApplicationRow, FolderHealthSummary, GroupNode } from './finder-types'

const props = defineProps<{
  rows: ApplicationRow[]
  orderedGroupNodes: GroupNode[]
  groupById: Map<string, GroupNode>
  folderStatsById: Map<string, FolderHealthSummary>
  activeGroup: 'all' | 'ungrouped' | string
  maxGroupDepth: number
  canEditWorkspace: boolean
  ownsWorkspace: boolean
  groupBusy: boolean
  applicationBusyId: string
  applicationCheckingId: string
  draggingRowId: string | null
  dragOverGroupKey: string | null
  quickMovingId: string
  copiedEndpointId: string | null
  copyFeedback: { id: string; copied: boolean } | null
  appDetails: Record<string, ApplicationDetail>
  latency: Record<string, number | null | undefined>
  hostKeyFailures: Set<string>
  canManageRowGroup: (row: ApplicationRow) => boolean
  canDuplicate: (row: ApplicationRow) => boolean
  ownsApplication: (row: ApplicationRow) => boolean
  applicationType: (app: ApplicationSummary) => ApplicationTypeView | undefined
  connectionState: (app: ApplicationSummary) => string
  stateLabel: (app: ApplicationSummary) => string
  stateTone: (app: ApplicationSummary) => 'success' | 'warning' | 'danger' | 'neutral'
  liveLatencyLabel: (id: string) => string | undefined
  failureMessage: (app: ApplicationSummary) => string
  connectionCommand: (app: ApplicationSummary) => string
}>()

const emit = defineEmits<{
  selectGroup: [key: 'all' | 'ungrouped' | string]
  createGroup: []
  createSubgroup: [parent: ApplicationGroupSummary]
  renameGroup: [group: ApplicationGroupSummary]
  moveGroup: [group: ApplicationGroupSummary]
  deleteGroup: [group: ApplicationGroupSummary]
  subtreePolicy: [group: ApplicationGroupSummary, enabled: boolean]
  addApplicationInGroup: [group: ApplicationGroupSummary]
  populateGroup: [group: ApplicationGroupSummary]
  quickMoveApp: [row: ApplicationRow, targetGroupId: string | null]
  openMoveModal: [row: ApplicationRow]
  rowDragStart: [event: DragEvent, row: ApplicationRow]
  rowDragEnd: []
  groupDragOver: [key: string]
  groupDragLeave: [key: string]
  groupDrop: [key: string]
  toggleApplication: [app: ApplicationSummary]
  recheckRow: [row: ApplicationRow]
  editApplication: [app: ApplicationSummary]
  duplicateApplication: [row: ApplicationRow]
  shareApplication: [row: ApplicationRow]
  removeApplication: [app: ApplicationSummary]
  inspectLogs: [row: ApplicationRow]
  copyCommand: [app: ApplicationSummary]
  copyEndpoint: [rowId: string, value: string]
}>()

const selectedAppId = ref<string | null>(null)
const trackRef = ref<HTMLElement | null>(null)

const rowsById = computed(() => new Map(props.rows.map((r) => [r.id, r] as const)))
const selectedRow = computed(() =>
  selectedAppId.value ? (rowsById.value.get(selectedAppId.value) ?? null) : null,
)

watch(rowsById, (map) => {
  if (selectedAppId.value && !map.has(selectedAppId.value)) {
    selectedAppId.value = null
  }
})

const activeChainIds = computed<Array<string | null>>(() => {
  if (props.activeGroup === 'all' || props.activeGroup === 'ungrouped') {
    return [null]
  }
  const node = props.groupById.get(props.activeGroup)
  if (!node) return [null]
  const chain: string[] = []
  const seen = new Set<string>()
  let cur: GroupNode | undefined = node
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id)
    chain.push(cur.id)
    cur = cur.parentId ? props.groupById.get(cur.parentId) : undefined
  }
  chain.reverse()
  return [null, ...chain]
})

interface ColumnDescriptor {
  index: number
  folderId: string | null
  folderNode: GroupNode | null
  selectedChildFolderId: string | null
  childFolders: GroupNode[]
  directApps: ApplicationRow[]
}

const columns = computed<ColumnDescriptor[]>(() => {
  const chain = activeChainIds.value
  return chain.map((folderId, index) => {
    const folderNode = folderId ? (props.groupById.get(folderId) ?? null) : null
    const selectedChildFolderId = chain[index + 1] ?? null
    const childFolders =
      folderId === null && props.activeGroup === 'ungrouped'
        ? []
        : props.orderedGroupNodes.filter((candidate) => candidate.parentId === folderId)
    const directApps =
      folderId === null
        ? props.rows.filter(
            (row) => !row.summary.group_id || !props.groupById.has(row.summary.group_id),
          )
        : props.rows.filter((row) => row.summary.group_id === folderId)
    return {
      index,
      folderId,
      folderNode,
      selectedChildFolderId,
      childFolders,
      directApps,
    }
  })
})

const activeColumn = computed(() => columns.value[columns.value.length - 1] ?? columns.value[0])
const activeFolderNode = computed(() =>
  props.activeGroup !== 'all' && props.activeGroup !== 'ungrouped'
    ? (props.groupById.get(props.activeGroup) ?? null)
    : null,
)
const activeFolderStats = computed(() =>
  activeFolderNode.value ? (props.folderStatsById.get(activeFolderNode.value.id) ?? null) : null,
)

function statsFor(groupId: string): FolderHealthSummary | undefined {
  return props.folderStatsById.get(groupId)
}

function selectFolderInColumn(folderId: string) {
  selectedAppId.value = null
  emit('selectGroup', folderId)
}

function selectAppInColumn(column: ColumnDescriptor, row: ApplicationRow) {
  selectedAppId.value = row.id
  const expectedGroup = column.folderId ?? (props.activeGroup === 'ungrouped' ? 'ungrouped' : 'all')
  if (props.activeGroup !== expectedGroup) {
    emit('selectGroup', expectedGroup)
  }
}

function navigateMobileUp() {
  if (selectedRow.value) {
    selectedAppId.value = null
    return
  }
  const node = activeFolderNode.value
  if (node) {
    emit('selectGroup', node.parentId ?? 'all')
  } else if (props.activeGroup === 'ungrouped') {
    emit('selectGroup', 'all')
  }
}

function rowStatusDotClass(row: ApplicationRow): string {
  if (!row.summary.policy.enabled) return 'bg-line-strong'
  if (props.latency[row.id] === null) return 'bg-danger'
  const tone = props.stateTone(row.summary)
  if (tone === 'success') return 'bg-ok'
  if (tone === 'danger') return 'bg-danger'
  if (tone === 'warning') return 'bg-warn'
  return 'bg-line-strong'
}

function rowGroupPath(row: ApplicationRow): string {
  if (!row.summary.group_id) return t('Ungrouped')
  return props.groupById.get(row.summary.group_id)?.path ?? row.summary.group_path ?? t('Ungrouped')
}

watch(
  () => columns.value.length,
  async () => {
    await nextTick()
    if (trackRef.value && typeof trackRef.value.scrollTo === 'function') {
      trackRef.value.scrollTo({ left: trackRef.value.scrollWidth, behavior: 'smooth' })
    }
  },
)
</script>

<template>
  <div
    data-finder-columns
    class="overflow-hidden rounded-xl border border-line bg-surface-1 shadow-xs"
  >
    <!-- Mobile (< md) drill-down navigation bar -->
    <div
      v-if="selectedRow || activeGroup !== 'all'"
      class="flex items-center justify-between gap-2 border-b border-line bg-surface-2/50 px-3.5 py-2 md:hidden"
    >
      <button
        type="button"
        data-finder-mobile-back
        class="inline-flex min-h-[36px] items-center gap-1.5 text-xs font-semibold text-accent"
        @click="navigateMobileUp"
      >
        <BaseIcon name="chevron" :size="13" class="rotate-180" />
        <span>{{
          selectedRow
            ? t('Back to folder')
            : activeFolderNode?.parentId
              ? t('Parent folder')
              : t('All')
        }}</span>
      </button>
      <span class="truncate text-xs font-medium text-muted">
        {{ selectedRow ? selectedRow.name : (activeFolderNode?.path ?? t('Ungrouped')) }}
      </span>
    </div>

    <div class="flex min-h-[420px] flex-col md:flex-row">
      <!-- Desktop Horizontal Miller Columns Track -->
      <div
        ref="trackRef"
        data-finder-columns-track
        class="hidden min-w-0 overflow-x-auto md:flex md:max-w-[62%] lg:max-w-[64%]"
      >
        <section
          v-for="col in columns"
          :key="col.folderId ?? 'root'"
          :data-finder-column="col.folderId ?? 'root'"
          class="flex w-56 shrink-0 flex-col border-r border-line lg:w-60"
          :class="{
            'bg-accent-dim/20':
              dragOverGroupKey === (col.folderId ?? 'ungrouped') && draggingRowId !== null,
          }"
          @dragover.prevent="emit('groupDragOver', col.folderId ?? 'ungrouped')"
          @dragleave="emit('groupDragLeave', col.folderId ?? 'ungrouped')"
          @drop.prevent="emit('groupDrop', col.folderId ?? 'ungrouped')"
        >
          <!-- Column Header -->
          <header
            class="flex h-10 shrink-0 items-center justify-between gap-2 border-b border-line bg-surface-2/45 px-3"
          >
            <span class="truncate text-xs font-semibold text-subtle-ink">
              {{
                col.folderNode
                  ? col.folderNode.name
                  : activeGroup === 'ungrouped'
                    ? t('Ungrouped')
                    : t('Root directory')
              }}
            </span>
            <div class="flex shrink-0 items-center gap-1">
              <span class="text-[11px] font-medium tabular-nums text-muted">
                {{ col.childFolders.length + col.directApps.length }}
              </span>
              <button
                v-if="col.folderId === null && (ownsWorkspace || canEditWorkspace)"
                type="button"
                class="inline-flex size-6 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-ink"
                :title="t('New group')"
                :aria-label="t('New group')"
                :disabled="groupBusy"
                @click="emit('createGroup')"
              >
                <BaseIcon name="plus" :size="13" />
              </button>
              <BasePopover
                v-else-if="col.folderNode && (ownsWorkspace || canEditWorkspace)"
                :label="t('More actions for {group}', { group: col.folderNode.name })"
                align="end"
                size="sm"
                :disabled="groupBusy"
              >
                <template #trigger><BaseIcon name="more" :size="14" /></template>
                <template #default="{ close }">
                  <div class="grid gap-1" @click="close(true)">
                    <BaseButton
                      size="sm"
                      variant="ghost"
                      class="justify-start"
                      :disabled="col.folderNode.depth >= maxGroupDepth"
                      :title="
                        col.folderNode.depth >= maxGroupDepth
                          ? t('Maximum folder depth (8 levels) reached.')
                          : undefined
                      "
                      @click="emit('createSubgroup', col.folderNode.group)"
                    >
                      {{ t('New subgroup') }}
                    </BaseButton>
                    <BaseButton
                      v-if="canEditWorkspace"
                      size="sm"
                      variant="ghost"
                      class="justify-start"
                      @click="emit('addApplicationInGroup', col.folderNode.group)"
                    >
                      {{ t('Add application') }}
                    </BaseButton>
                    <BaseButton
                      size="sm"
                      variant="ghost"
                      class="justify-start"
                      @click="emit('renameGroup', col.folderNode.group)"
                    >
                      {{ t('Rename group') }}
                    </BaseButton>
                    <BaseButton
                      v-if="orderedGroupNodes.length > 1 || col.folderNode.depth > 1"
                      size="sm"
                      variant="ghost"
                      class="justify-start"
                      @click="emit('moveGroup', col.folderNode.group)"
                    >
                      {{ t('Move group') }}
                    </BaseButton>
                    <BaseButton
                      size="sm"
                      variant="ghost"
                      class="justify-start border-t border-line pt-1"
                      @click="emit('subtreePolicy', col.folderNode.group, true)"
                    >
                      {{ t('Enable all in folder') }}
                    </BaseButton>
                    <BaseButton
                      size="sm"
                      variant="ghost"
                      class="justify-start"
                      @click="emit('subtreePolicy', col.folderNode.group, false)"
                    >
                      {{ t('Disable all in folder') }}
                    </BaseButton>
                    <BaseButton
                      size="sm"
                      variant="ghost"
                      class="justify-start border-t border-line pt-1 !text-danger hover:!bg-danger/10"
                      @click="emit('deleteGroup', col.folderNode.group)"
                    >
                      {{ t('Delete group') }}
                    </BaseButton>
                  </div>
                </template>
              </BasePopover>
            </div>
          </header>

          <!-- Column Entries -->
          <ul class="flex-1 space-y-0.5 overflow-y-auto p-1.5">
            <!-- Folders -->
            <li
              v-for="folder in col.childFolders"
              :key="'folder-' + folder.id"
              :data-column-folder="folder.id"
              class="group/colfolder flex items-center rounded-lg transition-colors"
              :class="
                dragOverGroupKey === folder.id
                  ? 'bg-accent-dim ring-1 ring-accent'
                  : col.selectedChildFolderId === folder.id && !selectedRow
                    ? 'bg-accent-dim/65 text-ink'
                    : col.selectedChildFolderId === folder.id
                      ? 'bg-surface-2 text-ink'
                      : 'hover:bg-surface-2/70'
              "
              @dragover.prevent.stop="emit('groupDragOver', folder.id)"
              @dragleave.stop="emit('groupDragLeave', folder.id)"
              @drop.prevent.stop="emit('groupDrop', folder.id)"
            >
              <button
                type="button"
                class="flex min-h-[34px] min-w-0 flex-1 items-center gap-2 px-2.5 py-1.5 text-left text-xs"
                :class="
                  col.selectedChildFolderId === folder.id
                    ? 'font-semibold text-ink'
                    : 'font-medium text-ink'
                "
                @click="selectFolderInColumn(folder.id)"
              >
                <BaseIcon name="folder" :size="15" class="shrink-0 text-accent/85" />
                <span class="min-w-0 flex-1 truncate">{{ folder.name }}</span>
                <span
                  v-if="(statsFor(folder.id)?.failedCount ?? 0) > 0"
                  class="size-1.5 shrink-0 rounded-full bg-danger"
                />
                <span
                  v-else-if="statsFor(folder.id)?.allHealthy"
                  class="size-1.5 shrink-0 rounded-full bg-ok"
                />
                <span class="shrink-0 text-[11px] tabular-nums text-muted">
                  {{ statsFor(folder.id)?.totalCount ?? 0 }}
                </span>
                <BaseIcon name="chevron" :size="12" class="shrink-0 text-muted" />
              </button>
            </li>

            <!-- Applications directly in this column -->
            <li
              v-for="row in col.directApps"
              :key="'app-' + row.id"
              :data-column-app="row.id"
              :draggable="canManageRowGroup(row)"
              class="flex items-center rounded-lg transition-colors"
              :class="[
                selectedAppId === row.id
                  ? 'bg-accent-dim/75 font-semibold text-ink'
                  : 'hover:bg-surface-2/70',
                draggingRowId === row.id ? 'opacity-45' : '',
              ]"
              @dragstart="emit('rowDragStart', $event, row)"
              @dragend="emit('rowDragEnd')"
            >
              <button
                type="button"
                class="flex min-h-[36px] min-w-0 flex-1 items-center gap-2 px-2.5 py-1.5 text-left text-xs"
                @click="selectAppInColumn(col, row)"
              >
                <span
                  class="size-1.5 shrink-0 rounded-full"
                  :class="rowStatusDotClass(row)"
                  aria-hidden="true"
                />
                <span class="min-w-0 flex-1 truncate">{{ row.name }}</span>
                <span
                  v-if="!row.summary.policy.enabled"
                  class="shrink-0 text-[11px] font-normal text-muted"
                >
                  {{ t('Paused') }}
                </span>
                <span
                  v-else-if="typeof latency[row.id] === 'number'"
                  class="shrink-0 font-mono text-[11px] font-normal tabular-nums text-muted"
                >
                  {{ liveLatencyLabel(row.id) }}
                </span>
              </button>
            </li>

            <li
              v-if="col.childFolders.length === 0 && col.directApps.length === 0"
              class="px-3 py-8 text-center text-xs text-muted"
            >
              {{ t('Empty folder') }}
            </li>
          </ul>
        </section>
      </div>

      <!-- Mobile (< md) Single Active Column List when no app is selected -->
      <div v-if="!selectedRow && activeColumn" class="border-b border-line p-2 md:hidden">
        <ul class="space-y-1">
          <li v-for="folder in activeColumn.childFolders" :key="'m-folder-' + folder.id">
            <button
              type="button"
              class="flex min-h-[44px] w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm font-medium text-ink hover:bg-surface-2"
              @click="selectFolderInColumn(folder.id)"
            >
              <BaseIcon name="folder" :size="16" class="shrink-0 text-accent" />
              <span class="min-w-0 flex-1 truncate">{{ folder.name }}</span>
              <span class="text-xs tabular-nums text-muted">{{
                statsFor(folder.id)?.totalCount ?? 0
              }}</span>
              <BaseIcon name="chevron" :size="14" class="shrink-0 text-muted" />
            </button>
          </li>
          <li v-for="row in activeColumn.directApps" :key="'m-app-' + row.id">
            <button
              type="button"
              class="flex min-h-[44px] w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm text-ink hover:bg-surface-2"
              @click="selectAppInColumn(activeColumn, row)"
            >
              <span class="size-2 shrink-0 rounded-full" :class="rowStatusDotClass(row)" />
              <span class="min-w-0 flex-1 truncate font-medium">{{ row.name }}</span>
              <span class="text-xs tabular-nums text-muted">
                {{ liveLatencyLabel(row.id) ?? stateLabel(row.summary) }}
              </span>
              <BaseIcon name="chevron" :size="14" class="shrink-0 text-muted" />
            </button>
          </li>
        </ul>
      </div>

      <!-- Rightmost Finder Inspector Preview Pane -->
      <aside
        data-finder-inspector
        class="min-w-0 flex-1 bg-surface-1 p-5"
        :class="{ 'hidden md:block': !selectedRow }"
      >
        <!-- STATE 1: Application Selected -->
        <div v-if="selectedRow" class="space-y-5">
          <div class="flex items-start justify-between gap-3">
            <div class="flex min-w-0 items-start gap-3">
              <ApplicationIcon :type-id="selectedRow.summary.type_id" />
              <div class="min-w-0 space-y-1">
                <h3 class="break-words text-base font-semibold text-ink">
                  {{ selectedRow.name }}
                </h3>
                <div class="flex flex-wrap items-center gap-1.5 text-xs text-muted">
                  <span>{{
                    t(
                      applicationType(selectedRow.summary)?.display_name ||
                        selectedRow.summary.type_id,
                    )
                  }}</span>
                  <template v-if="selectedRow.summary.sync_source_name">
                    <span aria-hidden="true">·</span>
                    <span
                      data-sync-badge
                      class="inline-flex items-center rounded-md border border-line bg-surface-2 px-1.5 py-0.5 text-xs font-medium text-subtle-ink"
                    >
                      {{ t('Synced · {source}', { source: selectedRow.summary.sync_source_name }) }}
                    </span>
                  </template>
                  <template v-if="selectedRow.summary.upstream_unavailable">
                    <span aria-hidden="true">·</span>
                    <BaseTag data-upstream-unavailable tone="danger">
                      {{ t('Upstream unavailable') }}
                    </BaseTag>
                  </template>
                </div>
              </div>
            </div>

            <!-- Enable Switch in Inspector -->
            <div
              v-if="canEditWorkspace && !selectedRow.summary.shared"
              class="flex shrink-0 items-center gap-2"
            >
              <span class="text-xs text-muted">
                {{ t(selectedRow.summary.policy.enabled ? 'Enabled' : 'Paused') }}
              </span>
              <button
                type="button"
                role="switch"
                data-application-enable-switch
                :aria-checked="selectedRow.summary.policy.enabled"
                :aria-label="
                  t(
                    selectedRow.summary.policy.enabled
                      ? 'Disable {application}'
                      : 'Enable {application}',
                    { application: selectedRow.name },
                  )
                "
                :disabled="!!applicationBusyId || Boolean(selectedRow.summary.upstream_unavailable)"
                :title="
                  selectedRow.summary.upstream_unavailable
                    ? t(
                        'Upstream access was revoked or removed in the sync source. Re-grant access upstream and sync again before enabling.',
                      )
                    : t(
                        selectedRow.summary.policy.enabled
                          ? 'Disable application'
                          : 'Enable application',
                      )
                "
                class="relative h-5 w-9 shrink-0 rounded-full border border-line transition-[background-color,border-color] duration-150 disabled:cursor-not-allowed disabled:opacity-45"
                :class="selectedRow.summary.policy.enabled ? 'bg-accent' : 'bg-surface-3'"
                @click="emit('toggleApplication', selectedRow.summary)"
              >
                <span
                  class="absolute left-0.5 top-0.5 h-3.5 w-3.5 rounded-full shadow-sm transition-transform duration-150"
                  :class="
                    selectedRow.summary.policy.enabled
                      ? 'translate-x-4 bg-on-accent'
                      : 'translate-x-0 bg-ink'
                  "
                />
              </button>
            </div>
          </div>

          <!-- Diagnostic Banner (only auto-prominent when enabled; quiet disclosure when paused) -->
          <BaseFeedback
            v-if="selectedRow.summary.policy.enabled && failureMessage(selectedRow.summary)"
            tone="danger"
            :diagnostic="failureMessage(selectedRow.summary)"
          />
          <details
            v-else-if="!selectedRow.summary.policy.enabled && failureMessage(selectedRow.summary)"
            class="rounded-lg border border-line bg-surface-2/40 px-3 py-2 text-xs text-muted"
          >
            <summary class="cursor-pointer font-medium text-subtle-ink">
              {{ t('Last connection check message') }}
            </summary>
            <p class="mt-1.5 break-words text-muted">{{ failureMessage(selectedRow.summary) }}</p>
          </details>

          <!-- Key Metadata Rows -->
          <dl class="divide-y divide-line rounded-xl border border-line bg-surface-2/25 text-xs">
            <div class="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt class="text-muted">{{ t('Status') }}</dt>
              <dd class="font-medium text-ink">
                <LatencyMeter
                  v-if="
                    applicationCheckingId !== selectedRow.id &&
                    typeof latency[selectedRow.id] === 'number'
                  "
                  :latency-ms="latency[selectedRow.id]!"
                />
                <span
                  v-else
                  class="application-status"
                  :data-tone="
                    applicationCheckingId === selectedRow.id
                      ? 'neutral'
                      : latency[selectedRow.id] === null
                        ? 'danger'
                        : stateTone(selectedRow.summary)
                  "
                >
                  {{
                    applicationCheckingId === selectedRow.id
                      ? t('Checking connection…')
                      : (liveLatencyLabel(selectedRow.id) ?? stateLabel(selectedRow.summary))
                  }}
                </span>
              </dd>
            </div>

            <div class="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt class="shrink-0 text-muted">{{ t('Folder path') }}</dt>
              <dd class="min-w-0 text-right font-medium text-ink">
                <BasePopover
                  v-if="canManageRowGroup(selectedRow)"
                  :label="t('Change group for {application}', { application: selectedRow.name })"
                  align="end"
                  size="sm"
                  :disabled="quickMovingId === selectedRow.id"
                >
                  <template #trigger>
                    <span
                      class="inline-flex items-center gap-1.5 text-xs text-ink hover:text-accent"
                    >
                      <BaseIcon name="folder" :size="12" class="text-muted" />
                      <span class="max-w-[200px] truncate">{{ rowGroupPath(selectedRow) }}</span>
                    </span>
                  </template>
                  <template #default="{ close }">
                    <div class="grid gap-0.5" @click="close(true)">
                      <BaseButton
                        v-for="node in orderedGroupNodes"
                        :key="node.id"
                        size="sm"
                        variant="ghost"
                        class="justify-between"
                        @click="emit('quickMoveApp', selectedRow, node.id)"
                      >
                        <span class="flex min-w-0 items-center gap-2">
                          <BaseIcon name="folder" :size="13" class="text-muted" />
                          <span class="truncate">{{ node.path }}</span>
                        </span>
                        <BaseIcon
                          v-if="selectedRow.summary.group_id === node.id"
                          name="check"
                          :size="13"
                          class="text-accent"
                        />
                      </BaseButton>
                      <BaseButton
                        size="sm"
                        variant="ghost"
                        class="justify-between"
                        @click="emit('quickMoveApp', selectedRow, null)"
                      >
                        <span>{{ t('Ungrouped') }}</span>
                        <BaseIcon
                          v-if="!selectedRow.summary.group_id"
                          name="check"
                          :size="13"
                          class="text-accent"
                        />
                      </BaseButton>
                    </div>
                  </template>
                </BasePopover>
                <span v-else class="truncate">{{ rowGroupPath(selectedRow) }}</span>
              </dd>
            </div>

            <div v-if="selectedRow.endpoint" class="space-y-1 px-3.5 py-2.5">
              <dt class="text-muted">{{ t('Upstream') }}</dt>
              <dd class="flex items-center justify-between gap-2">
                <code class="technical-value min-w-0 break-all text-xs">
                  <span v-if="selectedRow.endpoint.prefix" class="text-muted"
                    ><BaseIdentifier :value="selectedRow.endpoint.prefix" /></span
                  ><span class="font-medium text-ink"
                    ><BaseIdentifier :value="selectedRow.endpoint.address"
                  /></span>
                </code>
                <button
                  type="button"
                  class="inline-flex size-6 shrink-0 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-ink"
                  :aria-label="
                    copiedEndpointId === selectedRow.id
                      ? t('Copied')
                      : t('Copy {value}', { value: selectedRow.endpoint.copyValue })
                  "
                  @click="emit('copyEndpoint', selectedRow.id, selectedRow.endpoint.copyValue)"
                >
                  <BaseIcon
                    :name="copiedEndpointId === selectedRow.id ? 'check' : 'copy'"
                    :size="13"
                  />
                </button>
              </dd>
              <div class="pt-0.5">
                <ApplicationRouteSummary
                  :application="canEditWorkspace ? appDetails[selectedRow.id] : undefined"
                  :shared="selectedRow.summary.shared"
                />
              </div>
            </div>
          </dl>

          <!-- Tunnel Command Box -->
          <div
            v-if="connectionCommand(selectedRow.summary)"
            class="space-y-2 rounded-xl border border-terminal-line bg-terminal-bg p-3 text-terminal-ink"
          >
            <div class="flex items-center justify-between gap-2">
              <span class="inline-flex items-center gap-1.5 text-xs text-terminal-muted">
                <BaseIcon name="terminal" :size="13" />
                {{ t('Run in a terminal') }}
              </span>
              <button
                type="button"
                data-inspector-copy-command
                class="inline-flex items-center gap-1 rounded-md border border-terminal-line px-2 py-0.5 text-xs font-medium text-terminal-ink hover:bg-white/10"
                @click="emit('copyCommand', selectedRow.summary)"
              >
                <BaseIcon
                  :name="
                    copyFeedback?.id === selectedRow.id && copyFeedback.copied ? 'check' : 'copy'
                  "
                  :size="12"
                />
                <span>{{
                  t(
                    copyFeedback?.id === selectedRow.id && copyFeedback.copied
                      ? 'Copied'
                      : 'Copy command',
                  )
                }}</span>
              </button>
            </div>
            <code class="block break-all font-mono text-xs">
              <BaseIdentifier :value="connectionCommand(selectedRow.summary)" />
            </code>
          </div>

          <!-- Inspector Actions -->
          <div class="flex flex-wrap items-center gap-2 pt-1">
            <BaseButton
              v-if="
                canEditWorkspace &&
                !selectedRow.summary.shared &&
                applicationType(selectedRow.summary)
              "
              size="sm"
              variant="secondary"
              :loading="applicationCheckingId === selectedRow.id"
              :disabled="!!applicationBusyId"
              @click="
                connectionState(selectedRow.summary) === 'failed' &&
                hostKeyFailures.has(selectedRow.id)
                  ? emit('editApplication', selectedRow.summary)
                  : emit('recheckRow', selectedRow)
              "
            >
              <BaseIcon name="refresh" :size="14" />
              {{
                t(
                  connectionState(selectedRow.summary) === 'failed' &&
                    hostKeyFailures.has(selectedRow.id)
                    ? 'Review host key change'
                    : 'Connection check',
                )
              }}
            </BaseButton>
            <BaseButton
              v-if="
                canEditWorkspace &&
                !selectedRow.summary.shared &&
                applicationType(selectedRow.summary)
              "
              size="sm"
              variant="secondary"
              :disabled="!!applicationBusyId"
              @click="emit('editApplication', selectedRow.summary)"
            >
              <BaseIcon name="settings" :size="14" />{{ t('Edit') }}
            </BaseButton>
            <BaseButton size="sm" variant="ghost" @click="emit('inspectLogs', selectedRow)">
              <BaseIcon name="activity" :size="14" />{{ t('Inspect logs') }}
            </BaseButton>
            <BaseButton
              v-if="!selectedRow.summary.shared && canEditWorkspace"
              size="sm"
              variant="ghost"
              @click="emit('openMoveModal', selectedRow)"
            >
              <BaseIcon name="folder" :size="14" />{{ t('Move to group') }}
            </BaseButton>
            <BaseButton
              v-if="ownsApplication(selectedRow)"
              size="sm"
              variant="ghost"
              @click="emit('shareApplication', selectedRow)"
            >
              <BaseIcon name="share" :size="14" />{{ t('Share') }}
            </BaseButton>
            <BaseButton
              v-if="canDuplicate(selectedRow)"
              size="sm"
              variant="ghost"
              @click="emit('duplicateApplication', selectedRow)"
            >
              <BaseIcon name="copy" :size="14" />{{ t('Duplicate') }}
            </BaseButton>
            <BaseButton
              v-if="canEditWorkspace || ownsApplication(selectedRow)"
              size="sm"
              variant="ghost"
              class="!text-danger hover:!bg-danger/10"
              @click="emit('removeApplication', selectedRow.summary)"
            >
              <BaseIcon name="trash" :size="14" />{{
                t(selectedRow.summary.shared ? 'Remove from space' : 'Delete')
              }}
            </BaseButton>
          </div>
        </div>

        <!-- STATE 2: Folder Selected (No Application Highlighted) -->
        <div v-else-if="activeFolderNode" class="space-y-5">
          <div class="flex items-start gap-3">
            <div
              class="grid size-10 shrink-0 place-items-center rounded-xl border border-line bg-surface-2 text-accent"
            >
              <BaseIcon name="folder" :size="20" />
            </div>
            <div class="min-w-0 space-y-1">
              <h3 class="truncate text-base font-semibold text-ink">
                {{ activeFolderNode.name }}
              </h3>
              <p class="break-all font-mono text-xs text-muted">{{ activeFolderNode.path }}</p>
            </div>
          </div>

          <div
            v-if="activeFolderStats"
            class="grid grid-cols-3 gap-2.5 rounded-xl border border-line bg-surface-2/25 p-3 text-center"
          >
            <div>
              <p class="text-[11px] text-muted">{{ t('Applications') }}</p>
              <p class="mt-0.5 text-base font-semibold tabular-nums text-ink">
                {{ activeFolderStats.totalCount }}
              </p>
            </div>
            <div>
              <p class="text-[11px] text-muted">{{ t('Subfolders') }}</p>
              <p class="mt-0.5 text-base font-semibold tabular-nums text-ink">
                {{ activeFolderStats.childFolderCount }}
              </p>
            </div>
            <div>
              <p class="text-[11px] text-muted">{{ t('Paused') }}</p>
              <p class="mt-0.5 text-base font-semibold tabular-nums text-ink">
                {{ activeFolderStats.pausedCount }}
              </p>
            </div>
          </div>

          <div v-if="ownsWorkspace || canEditWorkspace" class="flex flex-wrap gap-2">
            <BaseButton
              v-if="canEditWorkspace"
              size="sm"
              @click="emit('addApplicationInGroup', activeFolderNode.group)"
            >
              <BaseIcon name="plus" :size="14" />{{ t('Add application') }}
            </BaseButton>
            <BaseButton
              v-if="activeFolderNode.depth < maxGroupDepth"
              size="sm"
              variant="secondary"
              @click="emit('createSubgroup', activeFolderNode.group)"
            >
              <BaseIcon name="folder" :size="14" />{{ t('New subgroup') }}
            </BaseButton>
            <BaseButton
              size="sm"
              variant="secondary"
              @click="emit('subtreePolicy', activeFolderNode.group, true)"
            >
              {{ t('Enable all in folder') }}
            </BaseButton>
            <BaseButton
              size="sm"
              variant="secondary"
              @click="emit('subtreePolicy', activeFolderNode.group, false)"
            >
              {{ t('Disable all in folder') }}
            </BaseButton>
            <BaseButton
              v-if="canEditWorkspace"
              size="sm"
              variant="ghost"
              @click="emit('populateGroup', activeFolderNode.group)"
            >
              {{ t('Move existing applications') }}
            </BaseButton>
          </div>
        </div>

        <!-- STATE 3: Root Directory Neutral Preview -->
        <div
          v-else
          class="flex h-full min-h-[280px] flex-col items-center justify-center text-center text-xs text-muted"
        >
          <div
            class="mb-3 grid size-10 place-items-center rounded-xl border border-line bg-surface-2 text-muted"
          >
            <BaseIcon name="columns" :size="18" />
          </div>
          <p class="font-medium text-subtle-ink">{{ t('Select a folder or application') }}</p>
          <p class="mt-1 max-w-xs text-muted">
            {{
              t(
                'Browse nested folders across columns and inspect upstream endpoints, connection commands, and diagnostics here.',
              )
            }}
          </p>
        </div>
      </aside>
    </div>
  </div>
</template>
