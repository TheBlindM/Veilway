<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  canEditScope,
  currentWorkspace as selectedWorkspace,
  ownsScope,
  personalWorkspace,
  refreshWorkspaces,
  selectWorkspace,
  sharedSpaceDescription,
  workspaceState,
} from '../../app/workspace'
import {
  api,
  ApiError,
  type ApplicationGroupSummary,
  type ApplicationSummary,
  type ApplicationTypeView,
  type Workspace,
} from '../../lib/api'
import { localizeDiagnostic, t } from '../../lib/i18n'
import { formatDuration } from '../../lib/format'
import { authState } from '../../lib/auth-session'
import { formatHttpBaseUrl, parseHttpBaseUrl } from '../../lib/http-base-url'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseIdentifier from '../../components/base/BaseIdentifier.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BasePopover from '../../components/base/BasePopover.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import LatencyMeter from '../../components/base/LatencyMeter.vue'
import ApplicationIcon from './ApplicationIcon.vue'
import ApplicationFinderColumns from './ApplicationFinderColumns.vue'
import ApplicationRouteSummary from './ApplicationRouteSummary.vue'
import ApplicationModal from './ApplicationModal.vue'
import ApplicationOverview from './ApplicationOverview.vue'
import NewApplicationModal from './NewApplicationModal.vue'
import ApplicationShareModal from './ApplicationShareModal.vue'
import ResourceSyncSourcesModal from '../resource-sync/ResourceSyncSourcesModal.vue'
import SshCheckDialog from '../ssh/SshCheckDialog.vue'
import type { ApplicationRow, EndpointParts, FolderHealthSummary, GroupNode } from './finder-types'
import { useApplicationLatencies } from './useApplicationLatencies'
import { useApplications, type ApplicationSaveOutcome } from './useApplications'
import { planHostKeyReview } from '../../lib/ssh-host-key-review'
import {
  copyApplicationTemplate,
  truncateApplicationName,
  type ApplicationTemplate,
} from '../../lib/application-copy'

const props = defineProps<{ embedded?: boolean; workspace?: Workspace }>()
const scopeSlug = ref('')
const currentWorkspace = computed(() => {
  if (props.embedded) return props.workspace
  if (authState.mode === 'local') {
    return (
      workspaceState.workspaces.find((workspace) => workspace.slug === scopeSlug.value) ??
      personalWorkspace.value
    )
  }
  return selectedWorkspace.value
})
function handleSelectScope(slug: string) {
  if (authState.mode === 'local') {
    scopeSlug.value = slug
  } else {
    selectWorkspace(slug)
  }
}
const canEditWorkspace = computed(() => canEditScope(currentWorkspace.value))
const ownsWorkspace = computed(() => ownsScope(currentWorkspace.value))
const inSharedSpace = computed(() =>
  Boolean(
    currentWorkspace.value &&
    personalWorkspace.value &&
    currentWorkspace.value.id !== personalWorkspace.value.id,
  ),
)
/** Groups belong to personal/single-workspace views; shared spaces already organize by team/project. */
const supportsGroups = computed(
  () => !props.embedded && !(authState.mode === 'local' && inSharedSpace.value),
)

const router = useRouter(),
  route = useRoute()
const query = ref(''),
  error = ref(''),
  actionError = ref(''),
  notice = ref<string | { text: string; tone: 'success' | 'warning'; applicationId?: string }>('')
const loading = ref(false)
const newApplicationOpen = ref(false)
const newApplicationGroup = ref<ApplicationGroupSummary | null>(null)
const showResourceSyncModal = ref(false)
const loadedResourceSyncCount = ref<number | null>(null)
const duplicateOpen = ref(false)
const duplicateBusy = ref(false)
const duplicatePrefill = ref<ApplicationTemplate | null>(null)
const shareOpen = ref(false)
const expandedCommandId = ref<string | null>(null)
const expandedDiagnosticIds = ref<Set<string>>(new Set())
const justCheckedFailedId = ref<string | null>(null)
const checkFilter = ref<'all' | 'verified' | 'failed'>('all')
const typeFilter = ref<'all' | 'ssh' | 'database' | 'http'>('all')
const searchScope = ref<'all' | 'current'>('all')
const viewMode = ref<'list' | 'columns'>('list')
const copyFeedback = ref<{ id: string; copied: boolean } | null>(null)
const copiedEndpointId = ref<string | null>(null)
const latencyRefreshTick = ref(0)
let copyFeedbackTimer: ReturnType<typeof setTimeout> | undefined
let copiedEndpointTimer: ReturnType<typeof setTimeout> | undefined
const shareRow = ref<ApplicationRow | null>(null)
const currentUserId = computed(() => authState.user?.id)
function workspaceCountTag(workspace: Workspace): string | undefined {
  if (currentWorkspace.value?.slug === workspace.slug && !loading.value) {
    return String(rows.value.length)
  }
  return workspace.application_count !== undefined ? String(workspace.application_count) : undefined
}
const scopeOptions = computed(() => {
  const sharedSpaces = workspaceState.workspaces.filter(
    (workspace) => workspace.slug !== personalWorkspace.value?.slug,
  )
  return [
    ...(personalWorkspace.value
      ? [
          {
            value: personalWorkspace.value.slug,
            label: t('Personal'),
            description: t('Personal applications'),
            ...(workspaceCountTag(personalWorkspace.value) !== undefined
              ? { tag: workspaceCountTag(personalWorkspace.value) }
              : {}),
          },
        ]
      : []),
    ...sharedSpaces.map((workspace) => ({
      value: workspace.slug,
      label: workspace.display_name,
      description: sharedSpaceDescription(workspace, sharedSpaces),
      ...(workspaceCountTag(workspace) !== undefined ? { tag: workspaceCountTag(workspace) } : {}),
    })),
  ]
})
// Application groups organize the same unified directory into up to 8 nested
// folder levels. Group data never changes an application's access contract; it
// drives Finder Tree List, Miller Columns, breadcrumbs, and subtree bulk policy.
const MAX_GROUP_DEPTH = 8
const groups = ref<ApplicationGroupSummary[]>([])
const expandedGroupIds = ref<Set<string>>(new Set())
const activeGroup = ref<'all' | 'ungrouped' | string>('all')
const groupStorageKey = computed(() =>
  currentWorkspace.value && supportsGroups.value
    ? `veilway.active-application-group.${currentWorkspace.value.slug}`
    : '',
)
const viewModeStorageKey = computed(() =>
  currentWorkspace.value && supportsGroups.value
    ? `veilway.applications-view-mode.${currentWorkspace.value.slug}`
    : '',
)
function setViewMode(mode: 'list' | 'columns') {
  viewMode.value = mode
  if (viewModeStorageKey.value) {
    try {
      localStorage.setItem(viewModeStorageKey.value, mode)
    } catch {
      // View still switches in memory if storage is blocked.
    }
  }
}
watch(
  viewModeStorageKey,
  (key) => {
    if (!key) {
      viewMode.value = 'list'
      return
    }
    try {
      const saved = localStorage.getItem(key)
      viewMode.value = saved === 'columns' ? 'columns' : 'list'
    } catch {
      viewMode.value = 'list'
    }
  },
  { immediate: true, flush: 'sync' },
)
function expandAncestorsOf(groupId: string, nodeMap?: Map<string, GroupNode>) {
  const lookup = nodeMap ?? groupTree.value.byId
  const target = lookup.get(groupId)
  if (!target?.parentId) return
  const next = new Set(expandedGroupIds.value)
  let changed = false
  const seen = new Set<string>()
  let cur: string | null = target.parentId
  while (cur && !seen.has(cur)) {
    seen.add(cur)
    if (!next.has(cur)) {
      next.add(cur)
      changed = true
    }
    cur = lookup.get(cur)?.parentId ?? null
  }
  if (changed) expandedGroupIds.value = next
}
function toggleGroupExpand(groupId: string) {
  const next = new Set(expandedGroupIds.value)
  if (next.has(groupId)) next.delete(groupId)
  else next.add(groupId)
  expandedGroupIds.value = next
}
function selectGroup(key: 'all' | 'ungrouped' | string) {
  activeGroup.value = key
  if (key !== 'all' && key !== 'ungrouped') {
    expandAncestorsOf(key)
  }
  if (groupStorageKey.value) {
    try {
      localStorage.setItem(groupStorageKey.value, key)
    } catch {
      // The current view still works if storage is unavailable.
    }
  }
}
watch(
  groupStorageKey,
  (key) => {
    if (!key) {
      activeGroup.value = 'all'
      return
    }
    try {
      activeGroup.value = localStorage.getItem(key) || 'all'
    } catch {
      activeGroup.value = 'all'
    }
  },
  { immediate: true, flush: 'sync' },
)
const draggingRowId = ref<string | null>(null)
const dragOverGroupKey = ref<string | null>(null)
const quickMovingId = ref('')
const populateGroupTarget = ref<ApplicationGroupSummary | null>(null)
const populateOpen = ref(false)
const populateBusyId = ref('')
const populateError = ref('')
const groupDialogOpen = ref(false)
const groupDialogMode = ref<'create' | 'rename' | 'move' | 'delete'>('create')
const groupTarget = ref<ApplicationGroupSummary | null>(null)
const groupParentId = ref('')
const groupName = ref('')
const groupBusy = ref(false)
const groupError = ref('')
const moveOpen = ref(false)
const moveRow = ref<ApplicationRow | null>(null)
const moveGroupId = ref('')
const moveNewGroupOpen = ref(false)
const moveNewGroup = ref('')
const moveBusy = ref(false)
const moveError = ref('')
const {
  directory,
  details: appDetails,
  types: applicationTypes,
  modalOpen: applicationModalOpen,
  editing: applicationEditing,
  busyId: applicationBusyId,
  checkingId: applicationCheckingId,
  pendingCheck: applicationPendingCheck,
  cancelCheck: cancelApplicationCheck,
  setCatalog,
  setDirectory,
  loadDetails,
  reset: resetApplications,
  applicationType,
  connectionState,
  stateLabel,
  stateTone,
  failureMessage,
  edit: editApplication,
  saved: applicationSaved,
  toggle: toggleApplication,
  check: checkApplication,
  remove: removeApplication,
} = useApplications({
  workspace: currentWorkspace,
  reload: load,
  notify: (message, tone) => {
    notice.value = tone ? { text: message, tone } : message
  },
  fail: (message) => {
    actionError.value = message
  },
})

const hostKeyFailures = computed(() => {
  if (!currentWorkspace.value || currentWorkspace.value.slug !== personalWorkspace.value?.slug)
    return new Set<string>()
  return new Set(
    Object.values(appDetails.value)
      .filter((application) => {
        const state = application.connection_state
        return (
          state?.state === 'failed' &&
          state.checked_config_version === application.config_version &&
          state.connection?.stage === 'host_key' &&
          planHostKeyReview(application, state.connection.jump)
        )
      })
      .map((application) => application.id),
  )
})
const createdApplication = computed(() => {
  const id = typeof notice.value === 'object' && notice.value.applicationId
  return id ? directory.value.find((app) => app.id === id) : undefined
})
/** Application cards in directory order. */
const rows = computed<ApplicationRow[]>(() =>
  directory.value.map((summary) => {
    const endpoint = canEditWorkspace.value ? applicationEndpoint(summary) : null
    const upstream = endpoint?.full ?? ''
    const search = [
      summary.name,
      summary.type_id,
      summary.group_path ?? '',
      summary.sync_source_name ?? '',
      upstream,
      ...summary.operations,
    ].join(' ')
    return {
      id: summary.id,
      name: summary.name,
      summary,
      upstream,
      endpoint,
      search,
    }
  }),
)
const activeResourceSyncCount = computed(() => {
  if (loadedResourceSyncCount.value !== null) return loadedResourceSyncCount.value
  const ids = new Set<string>()
  for (const app of directory.value) {
    if (app.sync_source_id) ids.add(app.sync_source_id)
  }
  return ids.size
})
/** Persisted connection-check result. Drives latency probe eligibility without feedback loops. */
function savedCheckResult(row: ApplicationRow): 'verified' | 'failed' | undefined {
  if (!row.summary.policy.enabled || !applicationType(row.summary)) return
  const result = connectionState(row.summary)
  if (result === 'connected') return 'verified'
  if (result === 'failed') return 'failed'
}

const latency = useApplicationLatencies(
  computed(() => currentWorkspace.value?.slug),
  computed(() =>
    canEditWorkspace.value
      ? rows.value
          .filter(
            (row) =>
              !row.summary.shared &&
              row.summary.policy.enabled &&
              savedCheckResult(row) === 'verified',
          )
          .map((row) => ({
            id: row.id,
            version: row.summary.config_version,
          }))
      : [],
  ),
  latencyRefreshTick,
)

function isUnreachable(row: ApplicationRow): boolean {
  return latency.value[row.id] === null
}

/** Unified effective status combining persisted checks and live TCP reachability. */
function checkResult(row: ApplicationRow): 'verified' | 'failed' | undefined {
  const saved = savedCheckResult(row)
  if (saved === 'failed' || isUnreachable(row)) return 'failed'
  if (saved === 'verified') return 'verified'
  return
}

const checkCounts = computed(() => {
  const counts = { all: rows.value.length, verified: 0, failed: 0 }
  for (const row of rows.value) {
    const result = checkResult(row)
    if (result) counts[result] += 1
  }
  return counts
})
function applicationCategory(typeId: string): 'ssh' | 'database' | 'http' | 'other' {
  if (typeId.includes('ssh')) return 'ssh'
  if (typeId.includes('http')) return 'http'
  if (typeId.includes('mysql') || typeId.includes('postgres') || typeId.includes('redis'))
    return 'database'
  return 'other'
}

const filteredRows = computed(() => {
  const value = query.value.trim()
  const terms = value.toLowerCase().split(/\s+/)
  let normalized = ''
  if (/^https?:\/\//i.test(value)) {
    try {
      normalized = formatHttpBaseUrl(parseHttpBaseUrl(value)).toLowerCase()
    } catch {
      // An incomplete URL can still match a literal substring.
    }
  }
  return rows.value.filter((row) => {
    if (checkFilter.value !== 'all' && checkResult(row) !== checkFilter.value) return false
    if (typeFilter.value !== 'all' && applicationCategory(row.summary.type_id) !== typeFilter.value)
      return false
    const searchable = row.search.toLowerCase()
    return (
      terms.every((term) => searchable.includes(term)) ||
      (normalized !== '' && searchable.includes(normalized))
    )
  })
})
const groupsById = computed(() => new Map(groups.value.map((group) => [group.id, group] as const)))
const groupTree = computed(() => {
  const rawById = groupsById.value
  const childrenMap = new Map<string | null, string[]>()
  const effectiveParent = (group: ApplicationGroupSummary): string | null => {
    const pid = group.parent_id ?? null
    return pid && pid !== group.id && rawById.has(pid) ? pid : null
  }
  for (const group of groups.value) {
    const pid = effectiveParent(group)
    const list = childrenMap.get(pid) ?? []
    list.push(group.id)
    childrenMap.set(pid, list)
  }

  const collectSubtree = (
    id: string,
    seen = new Set<string>(),
  ): { ids: Set<string>; maxOffset: number } => {
    const ids = new Set<string>([id])
    if (seen.has(id)) return { ids, maxOffset: 0 }
    const nextSeen = new Set(seen)
    nextSeen.add(id)
    let maxOffset = 0
    for (const childId of childrenMap.get(id) ?? []) {
      const childSub = collectSubtree(childId, nextSeen)
      for (const subId of childSub.ids) ids.add(subId)
      maxOffset = Math.max(maxOffset, 1 + childSub.maxOffset)
    }
    return { ids, maxOffset }
  }

  const byId = new Map<string, GroupNode>()
  for (const group of groups.value) {
    const segments: string[] = []
    const seen = new Set<string>()
    let cur: ApplicationGroupSummary | undefined = group
    while (cur && !seen.has(cur.id)) {
      seen.add(cur.id)
      segments.push(cur.name)
      const pid = effectiveParent(cur)
      cur = pid ? rawById.get(pid) : undefined
    }
    segments.reverse()
    const { ids: subtreeIds, maxOffset } = collectSubtree(group.id)
    byId.set(group.id, {
      id: group.id,
      parentId: effectiveParent(group),
      name: group.name,
      path: group.path || segments.join('/'),
      depth: group.depth ?? segments.length,
      group,
      childrenIds: childrenMap.get(group.id) ?? [],
      subtreeIds,
      maxDescendantOffset: maxOffset,
    })
  }

  const ordered: GroupNode[] = []
  const visited = new Set<string>()
  const walkDfs = (parentId: string | null) => {
    for (const childId of childrenMap.get(parentId) ?? []) {
      if (visited.has(childId)) continue
      visited.add(childId)
      const node = byId.get(childId)
      if (node) {
        ordered.push(node)
        walkDfs(childId)
      }
    }
  }
  walkDfs(null)
  for (const group of groups.value) {
    if (!visited.has(group.id)) {
      const node = byId.get(group.id)
      if (node) ordered.push(node)
    }
  }
  return { byId, ordered }
})
const orderedGroupNodes = computed(() => groupTree.value.ordered)
const activeGroupObject = computed(() =>
  activeGroup.value !== 'all' && activeGroup.value !== 'ungrouped'
    ? (groupsById.value.get(activeGroup.value) ?? null)
    : null,
)
const activeGroupNode = computed(() =>
  activeGroup.value !== 'all' && activeGroup.value !== 'ungrouped'
    ? (groupTree.value.byId.get(activeGroup.value) ?? null)
    : null,
)
const activeGroupAncestors = computed<GroupNode[]>(() => {
  const node = activeGroupNode.value
  if (!node) return []
  const ancestors: GroupNode[] = []
  const seen = new Set<string>([node.id])
  let pid = node.parentId
  while (pid && !seen.has(pid)) {
    seen.add(pid)
    const parent = groupTree.value.byId.get(pid)
    if (!parent) break
    ancestors.push(parent)
    pid = parent.parentId
  }
  return ancestors.reverse()
})
const activeGroupChildren = computed<GroupNode[]>(() => {
  const node = activeGroupNode.value
  if (!node) return []
  return node.childrenIds
    .map((id) => groupTree.value.byId.get(id))
    .filter((child): child is GroupNode => Boolean(child))
})
function rowGroup(row: ApplicationRow): ApplicationGroupSummary | null {
  return row.summary.group_id ? (groupsById.value.get(row.summary.group_id) ?? null) : null
}
function rowGroupNode(row: ApplicationRow): GroupNode | null {
  return row.summary.group_id ? (groupTree.value.byId.get(row.summary.group_id) ?? null) : null
}

const hasActiveFilters = computed(
  () => Boolean(query.value.trim()) || checkFilter.value !== 'all' || typeFilter.value !== 'all',
)

watch([hasActiveFilters, activeGroup], ([filtering, group]) => {
  if (!filtering || group === 'all') {
    searchScope.value = 'all'
  }
})

function filterRowsByGroup(
  sourceRows: ApplicationRow[],
  groupKey: 'all' | 'ungrouped' | string,
): ApplicationRow[] {
  if (!supportsGroups.value || !groups.value.length || groupKey === 'all') {
    return sourceRows
  }
  const known = groupsById.value
  if (groupKey === 'ungrouped') {
    return sourceRows.filter((row) => !row.summary.group_id || !known.has(row.summary.group_id))
  }
  const subtree = groupTree.value.byId.get(groupKey)?.subtreeIds
  if (!subtree) return []
  return sourceRows.filter((row) =>
    Boolean(row.summary.group_id && subtree.has(row.summary.group_id)),
  )
}

const currentFolderFilteredRows = computed(() =>
  filterRowsByGroup(filteredRows.value, activeGroup.value),
)

const effectiveGroupKey = computed<'all' | 'ungrouped' | string>(() => {
  if (!supportsGroups.value || !groups.value.length) return 'all'
  if (hasActiveFilters.value && activeGroup.value !== 'all' && searchScope.value === 'all') {
    return 'all'
  }
  return activeGroup.value
})

const visibleRows = computed(() => filterRowsByGroup(filteredRows.value, effectiveGroupKey.value))

function liveLatencyLabel(id: string) {
  const sample = latency.value[id]
  if (sample === undefined) return
  return sample === null ? t('Unreachable') : formatDuration(sample)
}

const totalApplications = computed(() => rows.value.length)
function summarizeRows(targetRows: ApplicationRow[]) {
  let failedCount = 0
  let healthyCount = 0
  let pausedCount = 0
  for (const row of targetRows) {
    if (!row.summary.policy.enabled) pausedCount += 1
    const status = checkResult(row)
    if (status === 'failed') failedCount += 1
    else if (status === 'verified') healthyCount += 1
  }
  return {
    failedCount,
    healthyCount,
    pausedCount,
    allHealthy: targetRows.length > 0 && failedCount === 0 && healthyCount === targetRows.length,
  }
}

const folderStatsById = computed<Map<string, FolderHealthSummary>>(() => {
  const map = new Map<string, FolderHealthSummary>()
  for (const node of orderedGroupNodes.value) {
    const allInSubtree = rows.value.filter((row) =>
      Boolean(row.summary.group_id && node.subtreeIds.has(row.summary.group_id)),
    )
    const directCount = rows.value.filter((row) => row.summary.group_id === node.id).length
    map.set(node.id, {
      totalCount: allInSubtree.length,
      directCount,
      childFolderCount: node.childrenIds.length,
      ...summarizeRows(allInSubtree),
    })
  }
  return map
})

const ungroupedStats = computed(() => {
  const known = groupsById.value
  const allUngrouped = rows.value.filter(
    (row) => !row.summary.group_id || !known.has(row.summary.group_id),
  )
  const matchedUngrouped = filteredRows.value.filter(
    (row) => !row.summary.group_id || !known.has(row.summary.group_id),
  )
  return {
    count: matchedUngrouped.length,
    totalCount: allUngrouped.length,
    ...summarizeRows(allUngrouped),
  }
})

const showUngroupedPill = computed(
  () =>
    supportsGroups.value &&
    groups.value.length > 0 &&
    (ungroupedStats.value.totalCount > 0 ||
      activeGroup.value === 'ungrouped' ||
      draggingRowId.value !== null),
)

const showColumnsView = computed(
  () => supportsGroups.value && viewMode.value === 'columns' && !hasActiveFilters.value,
)

type TreeListItem =
  | {
      kind: 'folder'
      id: string
      node: GroupNode
      indentLevel: number
      expanded: boolean
      stats: FolderHealthSummary
    }
  | {
      kind: 'app'
      id: string
      row: ApplicationRow
      indentLevel: number
    }

const isTreeDirectoryMode = computed(
  () =>
    !showColumnsView.value &&
    supportsGroups.value &&
    groups.value.length > 0 &&
    !hasActiveFilters.value &&
    activeGroup.value !== 'ungrouped',
)

const treeListItems = computed<TreeListItem[]>(() => {
  if (!isTreeDirectoryMode.value) {
    return visibleRows.value.map((row) => ({
      kind: 'app',
      id: row.id,
      row,
      indentLevel: 0,
    }))
  }

  const items: TreeListItem[] = []
  const rootParentId = activeGroup.value === 'all' ? null : activeGroup.value
  const statsMap = folderStatsById.value
  const known = groupsById.value

  const walkLevel = (parentId: string | null, indentLevel: number) => {
    const childFolders = orderedGroupNodes.value.filter((node) => node.parentId === parentId)
    for (const folder of childFolders) {
      const expanded = expandedGroupIds.value.has(folder.id)
      const stats = statsMap.get(folder.id) ?? {
        totalCount: 0,
        directCount: 0,
        childFolderCount: folder.childrenIds.length,
        failedCount: 0,
        healthyCount: 0,
        pausedCount: 0,
        allHealthy: false,
      }
      items.push({
        kind: 'folder',
        id: folder.id,
        node: folder,
        indentLevel,
        expanded,
        stats,
      })
      if (expanded) {
        walkLevel(folder.id, indentLevel + 1)
        for (const row of filteredRows.value) {
          if (row.summary.group_id === folder.id) {
            items.push({
              kind: 'app',
              id: row.id,
              row,
              indentLevel: indentLevel + 1,
            })
          }
        }
      }
    }
  }

  walkLevel(rootParentId, 0)

  if (rootParentId === null) {
    for (const row of filteredRows.value) {
      if (!row.summary.group_id || !known.has(row.summary.group_id)) {
        items.push({ kind: 'app', id: row.id, row, indentLevel: 0 })
      }
    }
  } else {
    for (const row of filteredRows.value) {
      if (row.summary.group_id === rootParentId) {
        items.push({ kind: 'app', id: row.id, row, indentLevel: 0 })
      }
    }
  }

  return items
})

const expandableFolderIdsInView = computed(() => {
  if (!isTreeDirectoryMode.value) return [] as string[]
  if (activeGroup.value === 'all') {
    return orderedGroupNodes.value.map((n) => n.id)
  }
  const activeNode = activeGroupNode.value
  if (!activeNode) return [] as string[]
  return orderedGroupNodes.value
    .filter((n) => n.id !== activeNode.id && activeNode.subtreeIds.has(n.id))
    .map((n) => n.id)
})

const allVisibleFoldersExpanded = computed(
  () =>
    expandableFolderIdsInView.value.length > 0 &&
    expandableFolderIdsInView.value.every((id) => expandedGroupIds.value.has(id)),
)

function toggleExpandAllFolders() {
  const targetIds = expandableFolderIdsInView.value
  if (!targetIds.length) return
  if (allVisibleFoldersExpanded.value) {
    const next = new Set(expandedGroupIds.value)
    for (const id of targetIds) next.delete(id)
    expandedGroupIds.value = next
    if (activeGroup.value !== 'all' && activeGroup.value !== 'ungrouped') {
      expandAncestorsOf(activeGroup.value)
    }
  } else {
    const next = new Set(expandedGroupIds.value)
    for (const id of targetIds) next.add(id)
    expandedGroupIds.value = next
  }
}

const populateCandidates = computed(() => {
  const target = populateGroupTarget.value
  if (!target) return []
  return rows.value.filter((row) => !row.summary.shared && row.summary.group_id !== target.id)
})
const hasOtherGroupMatches = computed(
  () =>
    supportsGroups.value &&
    groups.value.length > 0 &&
    effectiveGroupKey.value !== 'all' &&
    visibleRows.value.length === 0 &&
    filteredRows.value.length > 0,
)
const isViewingEmptyGroup = computed(
  () =>
    !showColumnsView.value &&
    supportsGroups.value &&
    activeGroupObject.value !== null &&
    !hasActiveFilters.value &&
    visibleRows.value.length === 0 &&
    activeGroupChildren.value.length === 0,
)
watch([groups, loading], ([current, isLoading]) => {
  if (isLoading) return
  if (activeGroup.value === 'all' || activeGroup.value === 'ungrouped') return
  if (!current.some((group) => group.id === activeGroup.value)) {
    selectGroup('all')
    return
  }
  expandAncestorsOf(activeGroup.value)
})
function canManageRowGroup(row: ApplicationRow): boolean {
  return (
    supportsGroups.value && canEditWorkspace.value && !row.summary.shared && groups.value.length > 0
  )
}
async function quickMoveToGroup(row: ApplicationRow, targetGroupId: string | null) {
  const workspace = currentWorkspace.value
  if (!workspace || quickMovingId.value) return
  const currentGroupId = rowGroup(row)?.id ?? null
  if (currentGroupId === targetGroupId) return
  const version = generation
  quickMovingId.value = row.id
  actionError.value = ''
  try {
    await api.setApplicationGroup(workspace.slug, row.id, targetGroupId)
    if (version !== generation) return
    const targetName = targetGroupId
      ? (groupTree.value.byId.get(targetGroupId)?.path ?? groupsById.value.get(targetGroupId)?.name)
      : null
    notice.value = targetName
      ? t('Moved to {group}.', { group: targetName })
      : t('Removed from group.')
    await load()
  } catch (cause) {
    if (version === generation) {
      actionError.value =
        cause instanceof ApiError ? cause.message : t('Unable to move the application.')
    }
  } finally {
    if (quickMovingId.value === row.id) quickMovingId.value = ''
  }
}
function onRowDragStart(event: DragEvent, row: ApplicationRow) {
  if (!canManageRowGroup(row)) return
  draggingRowId.value = row.id
  event.dataTransfer?.setData('text/plain', row.id)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}
function onRowDragEnd() {
  draggingRowId.value = null
  dragOverGroupKey.value = null
}
function onGroupDragOver(key: string) {
  if (!draggingRowId.value) return
  dragOverGroupKey.value = key
}
function onGroupDragLeave(key: string) {
  if (dragOverGroupKey.value === key) dragOverGroupKey.value = null
}
async function onGroupDrop(key: string) {
  const id = draggingRowId.value
  draggingRowId.value = null
  dragOverGroupKey.value = null
  if (!id) return
  const row = rows.value.find((candidate) => candidate.id === id)
  if (!row || !canManageRowGroup(row)) return
  await quickMoveToGroup(row, key === 'ungrouped' ? null : key)
}
function openPopulateGroup(group: ApplicationGroupSummary) {
  populateGroupTarget.value = group
  populateError.value = ''
  populateBusyId.value = ''
  populateOpen.value = true
}
async function moveCandidateIntoGroup(row: ApplicationRow) {
  const workspace = currentWorkspace.value
  const target = populateGroupTarget.value
  if (!workspace || !target || populateBusyId.value) return
  const version = generation
  populateBusyId.value = row.id
  populateError.value = ''
  try {
    await api.setApplicationGroup(workspace.slug, row.id, target.id)
    if (version !== generation) return
    notice.value = t('Moved to {group}.', { group: target.name })
    await load()
    if (populateCandidates.value.length === 0) populateOpen.value = false
  } catch (cause) {
    if (version === generation) {
      populateError.value =
        cause instanceof ApiError ? cause.message : t('Unable to move the application.')
    }
  } finally {
    if (populateBusyId.value === row.id) populateBusyId.value = ''
  }
}
const moveOptions = computed(() => [
  { value: '', label: t('Ungrouped') },
  ...orderedGroupNodes.value.map((node) => ({ value: node.id, label: node.path })),
])
const groupTargetNode = computed(() =>
  groupTarget.value ? (groupTree.value.byId.get(groupTarget.value.id) ?? null) : null,
)
const createParentOptions = computed(() => [
  { value: '', label: t('Top level') },
  ...orderedGroupNodes.value
    .filter((node) => node.depth < MAX_GROUP_DEPTH)
    .map((node) => ({ value: node.id, label: node.path })),
])
const moveGroupParentOptions = computed(() => {
  const target = groupTargetNode.value
  if (!target) return [{ value: '', label: t('Top level') }]
  return [
    { value: '', label: t('Top level') },
    ...orderedGroupNodes.value
      .filter(
        (candidate) =>
          !target.subtreeIds.has(candidate.id) &&
          candidate.depth + 1 + target.maxDescendantOffset <= MAX_GROUP_DEPTH,
      )
      .map((candidate) => ({ value: candidate.id, label: candidate.path })),
  ]
})
const canMove = computed(() => !moveNewGroupOpen.value || moveNewGroup.value.trim().length > 0)

function connectionCommand(app: ApplicationSummary) {
  const source = app.connection_sources?.[0]
  if (!source) return ''
  const args = source.kind === 'shared' ? ` --share ${source.share_id}` : ''
  return `veilway tunnel ${app.id}${args}`
}

async function copyConnectionCommand(app: ApplicationSummary) {
  const version = generation
  try {
    await navigator.clipboard.writeText(connectionCommand(app))
    if (version === generation) {
      copyFeedback.value = { id: app.id, copied: true }
      clearTimeout(copyFeedbackTimer)
      copyFeedbackTimer = setTimeout(() => {
        if (copyFeedback.value?.id === app.id && copyFeedback.value.copied) {
          copyFeedback.value = null
        }
      }, 2200)
    }
    return true
  } catch {
    if (version === generation) {
      copyFeedback.value = { id: app.id, copied: false }
      expandedCommandId.value = app.id
    }
    return false
  }
}

async function copyEndpointAddress(rowId: string, value: string) {
  const version = generation
  try {
    await navigator.clipboard.writeText(value)
    if (version === generation) {
      copiedEndpointId.value = rowId
      clearTimeout(copiedEndpointTimer)
      copiedEndpointTimer = setTimeout(() => {
        if (copiedEndpointId.value === rowId) copiedEndpointId.value = null
      }, 2000)
    }
  } catch {
    // Clipboard unavailable; address remains selectable text.
  }
}

async function revealApplication(id: string) {
  clearFilters(true)
  const target = rows.value.find((r) => r.id === id)
  if (target?.summary.group_id) {
    const next = new Set(expandedGroupIds.value)
    next.add(target.summary.group_id)
    expandedGroupIds.value = next
    expandAncestorsOf(target.summary.group_id)
  }
  await nextTick()
  const row = document.getElementById(`catalog-application-${id}`)
  row?.focus({ preventScroll: true })
  row?.scrollIntoView({ block: 'center' })
}

async function copyCreatedCommand(app: ApplicationSummary) {
  const version = generation
  if (!(await copyConnectionCommand(app)) && version === generation) {
    void revealApplication(app.id)
  }
}

function applicationEndpoint(app: ApplicationSummary): EndpointParts | null {
  const config = appDetails.value[app.id]?.config
  if (!config || typeof config.host !== 'string' || !config.host) return null
  if (app.type_id === 'http-tunnel') {
    const full = formatHttpBaseUrl(config)
    const match = full.match(/^(https?:\/\/)(.*)$/i)
    return {
      prefix: match ? match[1]! : '',
      address: match ? match[2]! : full,
      copyValue: config.host,
      full,
    }
  }
  const user = typeof config.user === 'string' && config.user ? `${config.user}@` : ''
  const port = typeof config.port === 'number' ? `:${config.port}` : ''
  const address = `${config.host}${port}`
  return {
    prefix: user,
    address,
    copyValue: config.host,
    full: `${user}${address}`,
  }
}

function hasAbnormalRecoveryAction(row: ApplicationRow): boolean {
  return (
    canEditWorkspace.value &&
    !row.summary.shared &&
    row.summary.policy.enabled &&
    (connectionState(row.summary) === 'failed' || isUnreachable(row))
  )
}

function inlineDiagnosticLabel(row: ApplicationRow): string {
  if (!row.summary.policy.enabled) return ''
  const raw = failureMessage(row.summary)
  if (!raw) return ''
  return localizeDiagnostic(raw).label
}

function isRowDiagnosticOpen(row: ApplicationRow): boolean {
  const raw = failureMessage(row.summary)
  if (!raw) return false
  if (justCheckedFailedId.value === row.id) return true
  if (!row.summary.policy.enabled) return false
  return expandedDiagnosticIds.value.has(row.id)
}

function toggleRowDiagnostic(rowId: string) {
  if (justCheckedFailedId.value === rowId) {
    justCheckedFailedId.value = null
    const next = new Set(expandedDiagnosticIds.value)
    next.delete(rowId)
    expandedDiagnosticIds.value = next
    return
  }
  const next = new Set(expandedDiagnosticIds.value)
  if (next.has(rowId)) next.delete(rowId)
  else next.add(rowId)
  expandedDiagnosticIds.value = next
}

async function recheckRow(row: ApplicationRow) {
  justCheckedFailedId.value = null
  await checkApplication(row.summary)
  if (failureMessage(row.summary)) {
    justCheckedFailedId.value = row.id
  }
  latencyRefreshTick.value += 1
}

async function refreshList() {
  await load()
  latencyRefreshTick.value += 1
}

function inspectLogs(row: ApplicationRow) {
  void router.push({
    path: '/activity',
    query: {
      ...(currentWorkspace.value ? { scope: currentWorkspace.value.slug } : {}),
      application: row.id,
    },
  })
}

let generation = 0
async function load() {
  const workspace = currentWorkspace.value,
    version = ++generation
  if (!workspace) {
    groups.value = []
    setDirectory([])
    loading.value = false
    return
  }
  loading.value = true
  error.value = ''
  try {
    const [apps, groupList, catalog] = await Promise.all([
      api.listApplications(workspace.slug),
      supportsGroups.value ? api.listApplicationGroups(workspace.slug) : Promise.resolve([]),
      // The catalog only drives optional management affordances. Its failure
      // must not turn the whole page into an error state for applications the
      // workspace can still list and check.
      api.listApplicationTypes().catch(() => [] as ApplicationTypeView[]),
    ])
    if (version !== generation) return
    setCatalog(catalog)
    setDirectory(apps)
    groups.value = groupList
    await loadDetails(apps)
    if (version !== generation) return
  } catch (cause) {
    if (version === generation)
      error.value = cause instanceof ApiError ? cause.message : t('Failed to load applications.')
  } finally {
    if (version === generation) loading.value = false
  }
}
watch(
  currentWorkspace,
  () => {
    generation++
    groups.value = []
    expandedGroupIds.value = new Set()
    draggingRowId.value = null
    dragOverGroupKey.value = null
    quickMovingId.value = ''
    populateOpen.value = false
    populateGroupTarget.value = null
    populateBusyId.value = ''
    populateError.value = ''
    groupDialogOpen.value = false
    groupTarget.value = null
    groupParentId.value = ''
    groupName.value = ''
    groupError.value = ''
    moveOpen.value = false
    moveRow.value = null
    moveNewGroupOpen.value = false
    moveNewGroup.value = ''
    moveError.value = ''
    newApplicationOpen.value = false
    newApplicationGroup.value = null
    showResourceSyncModal.value = false
    loadedResourceSyncCount.value = null
    duplicateOpen.value = false
    duplicateBusy.value = false
    duplicatePrefill.value = null
    shareOpen.value = false
    shareRow.value = null
    copyFeedback.value = null
    copiedEndpointId.value = null
    clearTimeout(copyFeedbackTimer)
    clearTimeout(copiedEndpointTimer)
    expandedCommandId.value = null
    expandedDiagnosticIds.value = new Set()
    justCheckedFailedId.value = null
    searchScope.value = 'all'
    actionError.value = ''
    clearFilters()
    notice.value = ''
    resetApplications()
    consumeCreatedSignal()
    void load()
  },
  { immediate: true, flush: 'sync' },
)
watch(
  () => route.query.created,
  (value) => {
    if (value && consumeCreatedSignal()) void load()
  },
)
onBeforeUnmount(() => {
  generation++
  clearTimeout(copyFeedbackTimer)
  clearTimeout(copiedEndpointTimer)
})

function openCreateGroup() {
  groupDialogMode.value = 'create'
  groupTarget.value = null
  groupParentId.value = ''
  groupName.value = ''
  groupError.value = ''
  groupDialogOpen.value = true
}
function openCreateSubgroup(parent: ApplicationGroupSummary | null) {
  if (!parent) return
  const node = groupTree.value.byId.get(parent.id)
  if ((node?.depth ?? 1) >= MAX_GROUP_DEPTH) return
  groupDialogMode.value = 'create'
  groupTarget.value = null
  groupParentId.value = parent.id
  groupName.value = ''
  groupError.value = ''
  groupDialogOpen.value = true
}
function openRenameGroup(group: ApplicationGroupSummary | null) {
  if (!group) return
  groupDialogMode.value = 'rename'
  groupTarget.value = group
  groupParentId.value = group.parent_id ?? ''
  groupName.value = group.name
  groupError.value = ''
  groupDialogOpen.value = true
}
function openMoveGroup(group: ApplicationGroupSummary | null) {
  if (!group) return
  groupDialogMode.value = 'move'
  groupTarget.value = group
  groupParentId.value = groupTree.value.byId.get(group.id)?.parentId ?? ''
  groupName.value = group.name
  groupError.value = ''
  groupDialogOpen.value = true
}
function openDeleteGroup(group: ApplicationGroupSummary | null) {
  if (!group) return
  groupDialogMode.value = 'delete'
  groupTarget.value = group
  groupParentId.value = group.parent_id ?? ''
  groupName.value = ''
  groupError.value = ''
  groupDialogOpen.value = true
}
async function applySubtreePolicy(group: ApplicationGroupSummary | null, enabled: boolean) {
  const workspace = currentWorkspace.value,
    version = generation
  if (!workspace || !group || groupBusy.value) return
  groupBusy.value = true
  actionError.value = ''
  try {
    await api.setApplicationGroupSubtreePolicy(workspace.slug, group.id, enabled)
    if (version !== generation) return
    const label = groupTree.value.byId.get(group.id)?.path || group.name
    notice.value = enabled
      ? t('Enabled applications in {group}.', { group: label })
      : t('Disabled applications in {group}.', { group: label })
    await load()
  } catch (cause) {
    if (version === generation)
      actionError.value =
        cause instanceof ApiError ? cause.message : t('Unable to update folder policy.')
  } finally {
    groupBusy.value = false
  }
}
async function submitGroupDialog() {
  const workspace = currentWorkspace.value,
    version = generation
  if (!workspace || groupBusy.value) return
  if (
    (groupDialogMode.value === 'create' || groupDialogMode.value === 'rename') &&
    groupName.value.includes('/')
  ) {
    groupError.value = t("Group name cannot contain '/'.")
    return
  }
  groupBusy.value = true
  groupError.value = ''
  try {
    let createdGroupId: string | null = null
    if (groupDialogMode.value === 'create') {
      const parentId = groupParentId.value || undefined
      const created = await api.createApplicationGroup(
        workspace.slug,
        groupName.value.trim(),
        parentId,
      )
      createdGroupId = created.id
      if (parentId) {
        const next = new Set(expandedGroupIds.value)
        next.add(parentId)
        expandedGroupIds.value = next
      }
      notice.value = t('Group created.')
    } else if (groupDialogMode.value === 'rename' && groupTarget.value) {
      await api.updateApplicationGroup(workspace.slug, groupTarget.value.id, {
        name: groupName.value.trim(),
      })
      notice.value = t('Group renamed.')
    } else if (groupDialogMode.value === 'move' && groupTarget.value) {
      const nextParent = groupParentId.value || null
      await api.updateApplicationGroup(workspace.slug, groupTarget.value.id, {
        parent_id: nextParent,
      })
      if (nextParent) {
        const next = new Set(expandedGroupIds.value)
        next.add(nextParent)
        expandedGroupIds.value = next
      }
      notice.value = t('Group moved.')
    } else if (groupTarget.value) {
      const deletedId = groupTarget.value.id
      const fallbackParent = groupTree.value.byId.get(deletedId)?.parentId ?? 'all'
      await api.deleteApplicationGroup(workspace.slug, deletedId)
      if (activeGroup.value === deletedId) selectGroup(fallbackParent)
      notice.value = t('Group deleted.')
    }
    if (version !== generation) return
    groupDialogOpen.value = false
    await load()
    if (createdGroupId && currentWorkspace.value?.slug === workspace.slug) {
      selectGroup(createdGroupId)
    } else if (activeGroup.value !== 'all' && activeGroup.value !== 'ungrouped') {
      expandAncestorsOf(activeGroup.value)
    }
  } catch (cause) {
    if (version === generation)
      groupError.value = cause instanceof ApiError ? cause.message : t('Unable to update groups.')
  } finally {
    groupBusy.value = false
  }
}
function openMove(row: ApplicationRow) {
  moveRow.value = row
  moveGroupId.value = row.summary.group_id ?? ''
  moveNewGroupOpen.value = false
  moveNewGroup.value = ''
  moveError.value = ''
  moveOpen.value = true
}
async function submitMove() {
  const workspace = currentWorkspace.value,
    row = moveRow.value,
    version = generation
  if (!workspace || !row || moveBusy.value || !canMove.value) return
  moveBusy.value = true
  moveError.value = ''
  try {
    let groupId = moveGroupId.value || null
    const name = moveNewGroupOpen.value ? moveNewGroup.value.trim() : ''
    if (name) {
      const created = await api.createApplicationGroup(workspace.slug, name)
      groupId = created.id
    }
    await api.setApplicationGroup(workspace.slug, row.id, groupId)
    if (version !== generation) return
    moveOpen.value = false
    notice.value = t('Application moved.')
    await load()
  } catch (cause) {
    if (version === generation)
      moveError.value =
        cause instanceof ApiError ? cause.message : t('Unable to move the application.')
  } finally {
    moveBusy.value = false
  }
}
/**
 * Creation has one entry point: the toolbar button opens the generic
 * application dialog, where the installed type picker and schema-driven form
 * live. The standalone `/applications/new` route stays available as a deep
 * link but is not a second toolbar entry point.
 */
function openNewApplication() {
  if (applicationBusyId.value) return
  newApplicationGroup.value = activeGroupObject.value
  newApplicationOpen.value = true
}

function openNewApplicationForGroup(group: ApplicationGroupSummary) {
  if (applicationBusyId.value) return
  newApplicationGroup.value = group
  newApplicationOpen.value = true
}

function clearFilters(resetGroup = false) {
  query.value = ''
  checkFilter.value = 'all'
  typeFilter.value = 'all'
  if (resetGroup) selectGroup('all')
}

async function retryList() {
  if (workspaceState.error) await refreshWorkspaces()
  else await load()
}

function creationNotice(result?: ApplicationSaveOutcome | 'shared', applicationId?: string) {
  const messages = {
    shared: 'Application added to this space.',
    draft: 'Application saved as a draft.',
    connected: 'Application created and connection verified.',
    'check-failed': 'Application saved. Connection check did not pass.',
  }
  return {
    text: t(result ? messages[result] : 'Application created.'),
    tone: result === 'check-failed' ? 'warning' : 'success',
    applicationId,
  } as const
}
async function newApplicationSaved(
  result: ApplicationSaveOutcome | 'shared',
  applicationId: string,
) {
  const targetGroup = newApplicationGroup.value
  newApplicationGroup.value = null
  const workspace = currentWorkspace.value
  if (targetGroup && workspace && supportsGroups.value) {
    try {
      await api.setApplicationGroup(workspace.slug, applicationId, targetGroup.id)
      selectGroup(targetGroup.id)
    } catch {
      // The application is saved; leave it ungrouped if assignment fails.
    }
  } else if (activeGroup.value !== 'all') {
    selectGroup('all')
  }
  clearFilters()
  notice.value = creationNotice(result, applicationId)
  await load()
}

function ownsApplication(row: ApplicationRow): boolean {
  return !!currentUserId.value && row.summary.owner_user_id === currentUserId.value
}

function canDuplicate(row: ApplicationRow): boolean {
  return (
    currentWorkspace.value?.slug === personalWorkspace.value?.slug &&
    !row.summary.shared &&
    ownsApplication(row) &&
    !!applicationType(row.summary)
  )
}

async function duplicateApplication(row: ApplicationRow) {
  const workspace = currentWorkspace.value
  if (!workspace || !canDuplicate(row) || duplicateBusy.value) return
  const version = generation
  duplicateBusy.value = true
  actionError.value = ''
  try {
    const [source, available] = await Promise.all([
      api.getApplication(workspace.slug, row.id),
      api.listCredentials(workspace.slug),
    ])
    if (version !== generation) return
    if (source.id !== row.id || source.owner_user_id !== currentUserId.value)
      throw new Error('Could not copy the application connection settings.')
    const base = t('{name} copy', { name: truncateApplicationName(source.name, 64) })
    const names = new Set(directory.value.map(({ name }) => name))
    let name = base
    for (let suffix = 2; names.has(name); suffix++) name = `${base} ${suffix}`
    duplicatePrefill.value = copyApplicationTemplate(source, available, name)
    duplicateOpen.value = true
  } catch (cause) {
    if (version === generation)
      actionError.value = t(
        cause instanceof Error
          ? cause.message
          : 'Could not copy the application connection settings.',
      )
  } finally {
    if (version === generation) duplicateBusy.value = false
  }
}

function openApplicationShare(row: ApplicationRow) {
  shareRow.value = row
  shareOpen.value = true
}
/**
 * The standalone create page returns its save outcome in the query. Consume the flag immediately: a reload or a second visit must not
 * repeat a stale success message.
 */
function consumeCreatedSignal(): boolean {
  const result = route.query.created
  if (result !== '1' && result !== 'connected' && result !== 'draft' && result !== 'check-failed')
    return false
  const id = route.query.createdApplication
  notice.value = creationNotice(
    result === '1' ? undefined : result,
    typeof id === 'string' ? id : undefined,
  )
  const query = { ...route.query }
  delete query.created
  delete query.createdApplication
  void router.replace({ path: route.path, query })
  return true
}
</script>
<template>
  <div :class="props.embedded ? '' : 'page-container catalog-page'">
    <ApplicationOverview
      v-if="!props.embedded"
      v-model="checkFilter"
      :scope="
        authState.mode === 'local' &&
        currentWorkspace &&
        currentWorkspace.slug === personalWorkspace?.slug
          ? t('Personal')
          : currentWorkspace?.display_name
      "
      :scope-slug="currentWorkspace?.slug"
      :personal-slug="personalWorkspace?.slug"
      :scope-options="scopeOptions"
      :counts="totalApplications ? checkCounts : undefined"
      :loading="loading || workspaceState.loading"
      @select-scope="handleSelectScope"
    >
      <BaseButton
        v-if="currentWorkspace && totalApplications"
        variant="secondary"
        :loading="loading"
        :disabled="!!applicationBusyId"
        @click="refreshList"
        ><BaseIcon v-if="!loading" name="refresh" :size="16" />{{ t('Refresh') }}</BaseButton
      >
      <BaseButton
        v-if="currentWorkspace && supportsGroups && canEditWorkspace"
        variant="secondary"
        data-open-resource-sync
        :disabled="!!applicationBusyId"
        @click="showResourceSyncModal = true"
      >
        <BaseIcon name="refresh" :size="15" />
        <span>{{ t('Resource sync') }}</span>
        <span
          v-if="activeResourceSyncCount > 0"
          data-resource-sync-count
          class="rounded-full bg-surface-2 px-1.5 py-0.5 text-xs font-semibold tabular-nums text-ink"
        >
          {{ activeResourceSyncCount }}
        </span>
      </BaseButton>
      <BaseButton
        v-if="currentWorkspace && canEditWorkspace"
        :disabled="!!applicationBusyId"
        @click="openNewApplication"
      >
        <BaseIcon name="plus" :size="16" />{{
          t(inSharedSpace ? 'Add application' : 'New application')
        }}
      </BaseButton>
    </ApplicationOverview>
    <BasePageHeader v-else :title="t('Applications')" :heading-level="2">
      <template #actions>
        <BaseButton
          v-if="currentWorkspace && (totalApplications || groups.length) && !error"
          variant="secondary"
          :loading="loading"
          :disabled="!!applicationBusyId"
          @click="refreshList"
          ><BaseIcon v-if="!loading" name="refresh" :size="16" />{{ t('Refresh') }}</BaseButton
        >
        <BaseButton
          v-if="
            currentWorkspace &&
            canEditWorkspace &&
            (loading || totalApplications || error || workspaceState.error)
          "
          :disabled="!!applicationBusyId"
          @click="openNewApplication"
          ><BaseIcon name="plus" :size="16" />{{
            t(inSharedSpace ? 'Add application' : 'New application')
          }}</BaseButton
        >
      </template>
    </BasePageHeader>

    <BaseFeedback
      v-if="notice"
      class="mb-5"
      :tone="typeof notice === 'string' ? 'success' : notice.tone"
    >
      <template v-if="createdApplication">
        <strong>{{ createdApplication.name }}</strong> ·
      </template>
      {{ typeof notice === 'string' ? notice : notice.text }}
      <template v-if="createdApplication" #actions>
        <div class="flex flex-wrap gap-2">
          <BaseButton
            v-if="connectionCommand(createdApplication)"
            size="sm"
            variant="secondary"
            @click="copyCreatedCommand(createdApplication)"
          >
            <BaseIcon
              :name="
                copyFeedback?.id === createdApplication.id && copyFeedback.copied ? 'check' : 'copy'
              "
              :size="14"
            />
            {{
              t(
                copyFeedback?.id === createdApplication.id && copyFeedback.copied
                  ? 'Copied'
                  : 'Copy command',
              )
            }}
          </BaseButton>
          <BaseButton size="sm" variant="ghost" @click="revealApplication(createdApplication.id)">
            {{ t('View application') }}
          </BaseButton>
        </div>
      </template>
    </BaseFeedback>
    <BaseFeedback v-if="actionError" class="mb-5" tone="danger" :diagnostic="actionError" />
    <BaseFeedback
      v-if="error || workspaceState.error"
      class="mb-5"
      tone="danger"
      :diagnostic="error || workspaceState.error"
    >
      <template #actions>
        <BaseButton v-if="!loading" size="sm" variant="secondary" @click="retryList">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <div
      v-if="
        currentWorkspace &&
        !workspaceState.error &&
        (totalApplications || (supportsGroups && groups.length))
      "
      class="catalog-toolbar"
    >
      <div v-if="totalApplications" class="catalog-search relative min-w-0">
        <BaseIcon
          name="search"
          :size="17"
          class="pointer-events-none absolute left-3 top-3 text-muted"
        />
        <input
          v-model="query"
          type="search"
          :aria-label="t('Search applications')"
          :placeholder="t(canEditWorkspace ? 'Search by name or address…' : 'Search applications')"
          class="base-input h-10 w-full rounded-lg border border-line bg-surface-1 pr-3 pl-9 text-sm"
        />
      </div>
      <div
        v-if="props.embedded && totalApplications"
        class="segmented-group"
        role="group"
        :aria-label="t('Filter by connection check')"
      >
        <button
          v-for="item in [
            { value: 'all', label: 'All', dot: '' },
            { value: 'verified', label: 'Reachable', dot: 'bg-ok' },
            { value: 'failed', label: 'Issues', dot: 'bg-danger' },
          ] as const"
          :key="item.value"
          type="button"
          class="segmented-option"
          :class="{ 'is-active': checkFilter === item.value }"
          :aria-pressed="checkFilter === item.value"
          @click="checkFilter = item.value"
        >
          <span
            v-if="item.dot"
            class="size-1.5 shrink-0 rounded-full"
            :class="item.dot"
            aria-hidden="true"
          />
          <span>{{ t(item.label) }}</span>
          <span class="segmented-count">{{ checkCounts[item.value] }}</span>
        </button>
      </div>
      <div
        v-if="totalApplications > 1"
        class="segmented-group"
        role="group"
        :aria-label="t('Application type')"
      >
        <button
          v-for="cat in [
            { id: 'all', label: 'All types' },
            { id: 'ssh', label: 'SSH' },
            { id: 'database', label: 'Database' },
            { id: 'http', label: 'HTTP' },
          ] as const"
          :key="cat.id"
          type="button"
          class="segmented-option"
          :class="{ 'is-active': typeFilter === cat.id }"
          :aria-pressed="typeFilter === cat.id"
          @click="typeFilter = cat.id"
        >
          {{ t(cat.label) }}
        </button>
      </div>
      <span
        v-if="totalApplications"
        class="text-sm tabular-nums text-muted"
        :class="{
          'sr-only':
            !props.embedded &&
            checkFilter === 'all' &&
            typeFilter === 'all' &&
            activeGroup === 'all' &&
            !query.trim(),
        }"
        role="status"
        >{{
          t(visibleRows.length === 1 ? '1 application' : '{count} applications', {
            count: visibleRows.length,
          })
        }}</span
      >

      <div v-if="supportsGroups" class="ml-auto flex flex-wrap items-center gap-2">
        <BaseButton
          v-if="ownsWorkspace || canEditWorkspace"
          size="sm"
          variant="ghost"
          data-new-group
          :disabled="!!groupBusy"
          @click="openCreateGroup"
        >
          <BaseIcon name="plus" :size="14" />{{ t('New group') }}
        </BaseButton>

        <div
          data-finder-view-switcher
          class="segmented-group"
          role="group"
          :aria-label="t('Directory view')"
        >
          <button
            type="button"
            data-finder-view="list"
            class="segmented-option !min-h-[30px] !px-2.5"
            :class="{ 'is-active': viewMode === 'list' }"
            :aria-pressed="viewMode === 'list'"
            :title="t('List view')"
            @click="setViewMode('list')"
          >
            <BaseIcon name="list" :size="14" />
            <span>{{ t('List') }}</span>
          </button>
          <button
            type="button"
            data-finder-view="columns"
            class="segmented-option !min-h-[30px] !px-2.5"
            :class="{ 'is-active': viewMode === 'columns' }"
            :aria-pressed="viewMode === 'columns'"
            :title="t('Column view')"
            @click="setViewMode('columns')"
          >
            <BaseIcon name="columns" :size="14" />
            <span>{{ t('Columns') }}</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Finder Search Scope Bar (when searching/filtering while inside a folder) -->
    <div
      v-if="supportsGroups && groups.length > 0 && activeGroup !== 'all' && hasActiveFilters"
      data-finder-search-scope
      class="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-line bg-surface-2/40 px-3 py-1.5 text-xs"
    >
      <span class="text-muted">{{ t('Search:') }}</span>
      <button
        type="button"
        data-search-scope="all"
        class="rounded-md px-2 py-0.5 font-medium transition-colors"
        :class="
          searchScope === 'all'
            ? 'bg-surface-1 font-semibold text-ink shadow-xs'
            : 'text-muted hover:text-ink'
        "
        :aria-pressed="searchScope === 'all'"
        @click="searchScope = 'all'"
      >
        {{ t('All applications') }}
        <span class="ml-1 tabular-nums text-muted">{{ filteredRows.length }}</span>
      </button>
      <button
        type="button"
        data-search-scope="current"
        class="rounded-md px-2 py-0.5 font-medium transition-colors"
        :class="
          searchScope === 'current'
            ? 'bg-surface-1 font-semibold text-ink shadow-xs'
            : 'text-muted hover:text-ink'
        "
        :aria-pressed="searchScope === 'current'"
        @click="searchScope = 'current'"
      >
        {{
          activeGroup === 'ungrouped'
            ? t('Ungrouped')
            : (activeGroupNode?.name ?? t('Current folder'))
        }}
        <span class="ml-1 tabular-nums text-muted">{{ currentFolderFilteredRows.length }}</span>
      </button>
    </div>

    <!-- Unified Finder Path & Folder Controls Bar -->
    <div
      v-if="supportsGroups && currentWorkspace && !workspaceState.error && groups.length > 0"
      data-finder-pathbar
      class="finder-pathbar"
    >
      <nav class="flex min-w-0 flex-wrap items-center gap-1" :aria-label="t('Folder path')">
        <button
          type="button"
          data-breadcrumb-group="all"
          class="finder-crumb"
          :class="{ 'is-active': activeGroup === 'all' }"
          @click="selectGroup('all')"
        >
          <BaseIcon name="layers" :size="13" class="opacity-75" />
          <span>{{ t('All') }}</span>
          <span class="tabular-nums opacity-75">{{ filteredRows.length }}</span>
        </button>

        <template v-if="activeGroup === 'ungrouped'">
          <BaseIcon name="chevron" :size="12" class="text-muted" />
          <span class="finder-crumb is-active">
            <span>{{ t('Ungrouped') }}</span>
            <span class="tabular-nums opacity-75">{{ ungroupedStats.count }}</span>
          </span>
        </template>

        <template v-else-if="activeGroupNode">
          <template v-for="anc in activeGroupAncestors" :key="anc.id">
            <BaseIcon name="chevron" :size="12" class="text-muted" />
            <button
              type="button"
              :data-breadcrumb-group="anc.id"
              class="finder-crumb"
              :class="{ 'is-drop-target': dragOverGroupKey === anc.id }"
              @click="selectGroup(anc.id)"
              @dragover.prevent="onGroupDragOver(anc.id)"
              @dragleave="onGroupDragLeave(anc.id)"
              @drop.prevent="onGroupDrop(anc.id)"
            >
              <BaseIcon name="folder" :size="12" class="opacity-75" />
              <span class="max-w-[140px] truncate">{{ anc.name }}</span>
            </button>
          </template>

          <BaseIcon name="chevron" :size="12" class="text-muted" />
          <span
            class="finder-crumb is-active"
            :class="{ 'is-drop-target': dragOverGroupKey === activeGroupNode.id }"
            @dragover.prevent="onGroupDragOver(activeGroupNode.id)"
            @dragleave="onGroupDragLeave(activeGroupNode.id)"
            @drop.prevent="onGroupDrop(activeGroupNode.id)"
          >
            <BaseIcon name="folder" :size="12" class="text-accent" />
            <span class="max-w-[180px] truncate">{{ activeGroupNode.name }}</span>
            <span class="tabular-nums opacity-75">
              {{ folderStatsById.get(activeGroupNode.id)?.totalCount ?? 0 }}
            </span>
          </span>

          <BasePopover
            v-if="ownsWorkspace || canEditWorkspace"
            :label="t('More actions for {group}', { group: activeGroupNode.name })"
            align="start"
            size="sm"
            :disabled="!!groupBusy"
          >
            <template #trigger><BaseIcon name="more" :size="14" /></template>
            <template #default="{ close }">
              <div class="grid gap-1" @click="close(true)">
                <BaseButton
                  size="sm"
                  variant="ghost"
                  class="justify-start"
                  :disabled="activeGroupNode.depth >= MAX_GROUP_DEPTH"
                  :title="
                    activeGroupNode.depth >= MAX_GROUP_DEPTH
                      ? t('Maximum folder depth (8 levels) reached.')
                      : undefined
                  "
                  @click="openCreateSubgroup(activeGroupNode.group)"
                >
                  {{ t('New subgroup') }}
                </BaseButton>
                <BaseButton
                  v-if="canEditWorkspace"
                  size="sm"
                  variant="ghost"
                  class="justify-start"
                  @click="openNewApplicationForGroup(activeGroupNode.group)"
                >
                  {{ t('Add application') }}
                </BaseButton>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  class="justify-start"
                  @click="openRenameGroup(activeGroupNode.group)"
                >
                  {{ t('Rename group') }}
                </BaseButton>
                <BaseButton
                  v-if="orderedGroupNodes.length > 1 || activeGroupNode.depth > 1"
                  size="sm"
                  variant="ghost"
                  class="justify-start"
                  @click="openMoveGroup(activeGroupNode.group)"
                >
                  {{ t('Move group') }}
                </BaseButton>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  class="justify-start border-t border-line pt-1"
                  @click="applySubtreePolicy(activeGroupNode.group, true)"
                >
                  {{ t('Enable all in folder') }}
                </BaseButton>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  class="justify-start"
                  @click="applySubtreePolicy(activeGroupNode.group, false)"
                >
                  {{ t('Disable all in folder') }}
                </BaseButton>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  class="justify-start border-t border-line pt-1 !text-danger hover:!bg-danger/10"
                  @click="openDeleteGroup(activeGroupNode.group)"
                >
                  {{ t('Delete group') }}
                </BaseButton>
              </div>
            </template>
          </BasePopover>
        </template>
      </nav>

      <div class="flex flex-wrap items-center gap-1.5">
        <button
          v-if="showUngroupedPill"
          type="button"
          data-select-ungrouped
          class="finder-crumb"
          :class="{
            'is-active': activeGroup === 'ungrouped',
            'is-drop-target': dragOverGroupKey === 'ungrouped',
          }"
          @click="selectGroup(activeGroup === 'ungrouped' ? 'all' : 'ungrouped')"
          @dragover.prevent="onGroupDragOver('ungrouped')"
          @dragleave="onGroupDragLeave('ungrouped')"
          @drop.prevent="onGroupDrop('ungrouped')"
        >
          <span>{{ t('Ungrouped') }}</span>
          <span class="tabular-nums opacity-75">{{ ungroupedStats.count }}</span>
          <span
            v-if="ungroupedStats.failedCount > 0"
            class="size-1.5 shrink-0 rounded-full bg-danger"
          />
          <span
            v-else-if="ungroupedStats.allHealthy"
            class="size-1.5 shrink-0 rounded-full bg-ok"
          />
        </button>

        <button
          v-if="isTreeDirectoryMode && expandableFolderIdsInView.length > 0"
          type="button"
          data-toggle-expand-all
          class="finder-crumb"
          @click="toggleExpandAllFolders"
        >
          <span>{{ t(allVisibleFoldersExpanded ? 'Collapse all' : 'Expand all') }}</span>
        </button>
      </div>
    </div>
    <div
      v-if="(loading && !totalApplications) || workspaceState.loading"
      class="catalog-table"
      aria-busy="true"
    >
      <BaseSkeleton
        v-for="i in 3"
        :key="i"
        class="application-tile px-5 py-4"
        :lines="2"
        :label="t('Loading applications')"
      />
    </div>
    <EmptyState
      v-else-if="!currentWorkspace && !workspaceState.error"
      :title="t('No shared spaces yet')"
      ><RouterLink to="/workspaces" class="text-accent">{{
        t('Shared spaces')
      }}</RouterLink></EmptyState
    >
    <EmptyState
      v-else-if="
        !totalApplications && !(supportsGroups && groups.length) && !error && !workspaceState.error
      "
      :title="t('No applications yet')"
      :hint="
        inSharedSpace
          ? undefined
          : t('Connect a service to make it available to your Coding Agent.')
      "
      icon="grid"
    >
      <BaseButton
        v-if="props.embedded && canEditWorkspace"
        class="mt-2"
        @click="openNewApplication"
      >
        <BaseIcon name="plus" :size="16" />
        {{ t(inSharedSpace ? 'Add application' : 'New application') }}
      </BaseButton>
      <BaseButton
        v-if="supportsGroups && ownsWorkspace && !groups.length"
        variant="ghost"
        size="sm"
        @click="openCreateGroup"
      >
        {{ t('New group') }}
      </BaseButton>
    </EmptyState>
    <EmptyState
      v-else-if="isViewingEmptyGroup && activeGroupObject"
      :title="t('No applications in {group}', { group: activeGroupObject.name })"
      :hint="t('Create a new application in this group, or move existing ones here.')"
      icon="folder"
    >
      <div class="mt-2 flex flex-wrap items-center justify-center gap-2">
        <BaseButton
          v-if="canEditWorkspace"
          size="sm"
          :disabled="!!applicationBusyId"
          @click="openNewApplicationForGroup(activeGroupObject)"
        >
          <BaseIcon name="plus" :size="15" />{{ t('Add application') }}
        </BaseButton>
        <BaseButton
          v-if="
            canEditWorkspace &&
            rows.some(
              (row) => !row.summary.shared && row.summary.group_id !== activeGroupObject!.id,
            )
          "
          size="sm"
          variant="secondary"
          @click="openPopulateGroup(activeGroupObject)"
        >
          {{ t('Move existing applications') }}
        </BaseButton>
        <BaseButton
          v-if="
            (ownsWorkspace || canEditWorkspace) && (activeGroupNode?.depth ?? 1) < MAX_GROUP_DEPTH
          "
          size="sm"
          variant="ghost"
          @click="openCreateSubgroup(activeGroupObject)"
        >
          <BaseIcon name="folder" :size="14" />{{ t('New subgroup') }}
        </BaseButton>
      </div>
    </EmptyState>
    <EmptyState
      v-else-if="totalApplications && hasActiveFilters && !visibleRows.length"
      :title="t('No matching applications')"
      :hint="
        hasOtherGroupMatches
          ? t('{count} matching applications in other groups.', { count: filteredRows.length })
          : undefined
      "
      icon="search"
    >
      <div class="mt-2 flex flex-wrap items-center justify-center gap-2">
        <BaseButton
          v-if="hasOtherGroupMatches"
          size="sm"
          @click="
            () => {
              if (hasActiveFilters) searchScope = 'all'
              else selectGroup('all')
            }
          "
          >{{ t('Show all groups') }}</BaseButton
        >
        <BaseButton variant="secondary" size="sm" @click="clearFilters(true)">{{
          t('Clear filters')
        }}</BaseButton>
      </div>
    </EmptyState>

    <!-- VIEW 2: macOS Finder Miller Columns + Right Inspector -->
    <ApplicationFinderColumns
      v-if="
        !workspaceState.loading &&
        currentWorkspace &&
        !error &&
        !workspaceState.error &&
        showColumnsView &&
        (totalApplications > 0 || groups.length > 0)
      "
      :rows="filteredRows"
      :ordered-group-nodes="orderedGroupNodes"
      :group-by-id="groupTree.byId"
      :folder-stats-by-id="folderStatsById"
      :active-group="activeGroup"
      :max-group-depth="MAX_GROUP_DEPTH"
      :can-edit-workspace="canEditWorkspace"
      :owns-workspace="ownsWorkspace"
      :group-busy="groupBusy"
      :application-busy-id="applicationBusyId"
      :application-checking-id="applicationCheckingId"
      :dragging-row-id="draggingRowId"
      :drag-over-group-key="dragOverGroupKey"
      :quick-moving-id="quickMovingId"
      :copied-endpoint-id="copiedEndpointId"
      :copy-feedback="copyFeedback"
      :app-details="appDetails"
      :latency="latency"
      :host-key-failures="hostKeyFailures"
      :can-manage-row-group="canManageRowGroup"
      :can-duplicate="canDuplicate"
      :owns-application="ownsApplication"
      :application-type="applicationType"
      :connection-state="connectionState"
      :state-label="stateLabel"
      :state-tone="stateTone"
      :live-latency-label="liveLatencyLabel"
      :failure-message="failureMessage"
      :connection-command="connectionCommand"
      @select-group="selectGroup"
      @create-group="openCreateGroup"
      @create-subgroup="openCreateSubgroup"
      @rename-group="openRenameGroup"
      @move-group="openMoveGroup"
      @delete-group="openDeleteGroup"
      @subtree-policy="applySubtreePolicy"
      @add-application-in-group="openNewApplicationForGroup"
      @populate-group="openPopulateGroup"
      @quick-move-app="quickMoveToGroup"
      @open-move-modal="openMove"
      @row-drag-start="onRowDragStart"
      @row-drag-end="onRowDragEnd"
      @group-drag-over="onGroupDragOver"
      @group-drag-leave="onGroupDragLeave"
      @group-drop="onGroupDrop"
      @toggle-application="toggleApplication"
      @recheck-row="recheckRow"
      @edit-application="editApplication"
      @duplicate-application="duplicateApplication"
      @share-application="openApplicationShare"
      @remove-application="removeApplication"
      @inspect-logs="inspectLogs"
      @copy-command="copyConnectionCommand"
      @copy-endpoint="copyEndpointAddress"
    />

    <!-- VIEW 1: macOS Finder Tree List (Default) -->
    <div
      v-else-if="!workspaceState.loading && !isViewingEmptyGroup && treeListItems.length"
      class="catalog-table"
    >
      <div class="catalog-column-head" aria-hidden="true">
        <span>{{ t('Application') }}</span>
        <span>{{ t('Upstream') }}</span>
        <span>{{ t('Connection latency') }}</span>
        <span>{{ t('Actions') }}</span>
      </div>
      <ul
        class="application-list"
        :aria-label="activeGroupObject ? activeGroupObject.name : t('Applications')"
      >
        <template v-for="item in treeListItems" :key="item.kind + '-' + item.id">
          <!-- Expandable Finder Folder Row -->
          <li
            v-if="item.kind === 'folder'"
            :id="`catalog-folder-${item.id}`"
            :data-folder-row="item.id"
            class="application-tile finder-folder-tile"
            :class="{ 'is-drop-target': dragOverGroupKey === item.id }"
            @dragover.prevent="onGroupDragOver(item.id)"
            @dragleave="onGroupDragLeave(item.id)"
            @drop.prevent="onGroupDrop(item.id)"
          >
            <div
              class="finder-folder-row"
              :style="
                item.indentLevel > 0
                  ? { paddingInlineStart: `${18 + item.indentLevel * 22}px` }
                  : undefined
              "
              @dblclick="selectGroup(item.id)"
            >
              <div class="flex min-w-0 flex-1 items-center gap-2">
                <button
                  type="button"
                  class="finder-folder-chevron"
                  :aria-label="
                    t(item.expanded ? 'Collapse {group}' : 'Expand {group}', {
                      group: item.node.name,
                    })
                  "
                  :aria-expanded="item.expanded"
                  @click.stop="toggleGroupExpand(item.id)"
                >
                  <BaseIcon
                    name="chevron"
                    :size="13"
                    class="transition-transform duration-150"
                    :class="{ 'rotate-90': item.expanded }"
                  />
                </button>

                <button
                  type="button"
                  :data-folder-toggle="item.id"
                  class="flex min-w-0 items-center gap-2 text-left"
                  :title="item.node.path"
                  @click="toggleGroupExpand(item.id)"
                >
                  <BaseIcon name="folder" :size="16" class="shrink-0 text-accent/85" />
                  <span class="truncate text-sm font-semibold text-ink">{{ item.node.name }}</span>
                </button>

                <span
                  v-if="item.stats.failedCount > 0"
                  class="size-1.5 shrink-0 rounded-full bg-danger"
                  :title="t('{count} failed', { count: item.stats.failedCount })"
                />
                <span
                  v-else-if="item.stats.allHealthy"
                  class="size-1.5 shrink-0 rounded-full bg-ok"
                  :title="t('All online')"
                />

                <span class="ml-1 shrink-0 text-xs tabular-nums text-muted">
                  {{
                    t(item.stats.totalCount === 1 ? '1 application' : '{count} applications', {
                      count: item.stats.totalCount,
                    })
                  }}
                  <template v-if="item.stats.childFolderCount > 0">
                    ·
                    {{
                      t(item.stats.childFolderCount === 1 ? '1 subfolder' : '{count} subfolders', {
                        count: item.stats.childFolderCount,
                      })
                    }}
                  </template>
                </span>
              </div>

              <div class="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  :data-open-folder="item.id"
                  class="rounded-md px-2 py-1 text-xs font-medium text-muted transition-colors hover:bg-surface-2 hover:text-ink"
                  @click="selectGroup(item.id)"
                >
                  {{ t('Open folder') }}
                </button>

                <BasePopover
                  v-if="ownsWorkspace || canEditWorkspace"
                  :label="t('More actions for {group}', { group: item.node.name })"
                  align="end"
                  size="sm"
                  :disabled="!!groupBusy"
                >
                  <template #trigger><BaseIcon name="more" :size="15" /></template>
                  <template #default="{ close }">
                    <div class="grid gap-1" @click="close(true)">
                      <BaseButton
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        :disabled="item.node.depth >= MAX_GROUP_DEPTH"
                        :title="
                          item.node.depth >= MAX_GROUP_DEPTH
                            ? t('Maximum folder depth (8 levels) reached.')
                            : undefined
                        "
                        @click="openCreateSubgroup(item.node.group)"
                        >{{ t('New subgroup') }}</BaseButton
                      >
                      <BaseButton
                        v-if="canEditWorkspace"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="openNewApplicationForGroup(item.node.group)"
                        >{{ t('Add application') }}</BaseButton
                      >
                      <BaseButton
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="openRenameGroup(item.node.group)"
                        >{{ t('Rename group') }}</BaseButton
                      >
                      <BaseButton
                        v-if="orderedGroupNodes.length > 1 || item.node.depth > 1"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="openMoveGroup(item.node.group)"
                        >{{ t('Move group') }}</BaseButton
                      >
                      <BaseButton
                        size="sm"
                        variant="ghost"
                        class="justify-start border-t border-line pt-1"
                        @click="applySubtreePolicy(item.node.group, true)"
                        >{{ t('Enable all in folder') }}</BaseButton
                      >
                      <BaseButton
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="applySubtreePolicy(item.node.group, false)"
                        >{{ t('Disable all in folder') }}</BaseButton
                      >
                      <BaseButton
                        size="sm"
                        variant="ghost"
                        class="justify-start border-t border-line pt-1 !text-danger hover:!bg-danger/10"
                        @click="openDeleteGroup(item.node.group)"
                        >{{ t('Delete group') }}</BaseButton
                      >
                    </div>
                  </template>
                </BasePopover>
              </div>
            </div>
          </li>

          <!-- Indented Application Row -->
          <li
            v-else
            :id="`catalog-application-${item.row.id}`"
            class="application-tile"
            :class="{
              'is-draggable': canManageRowGroup(item.row),
              'is-dragging': draggingRowId === item.row.id,
            }"
            :draggable="canManageRowGroup(item.row)"
            tabindex="-1"
            @dragstart="onRowDragStart($event, item.row)"
            @dragend="onRowDragEnd"
          >
            <div class="application-card application-card--connection">
              <div
                class="application-heading"
                :style="
                  item.indentLevel > 0
                    ? { paddingInlineStart: `${item.indentLevel * 22}px` }
                    : undefined
                "
              >
                <BaseIcon
                  v-if="canManageRowGroup(item.row)"
                  name="grip"
                  :size="14"
                  class="row-drag-grip"
                />
                <ApplicationIcon :type-id="item.row.summary.type_id" />
                <div class="application-card-main">
                  <component :is="props.embedded ? 'h4' : 'h3'" class="card-title">{{
                    item.row.name
                  }}</component>
                  <div class="application-meta">
                    <span>{{
                      t(applicationType(item.row.summary)?.display_name || item.row.summary.type_id)
                    }}</span>
                    <template v-if="item.row.summary.sync_source_name">
                      <span aria-hidden="true">·</span>
                      <span
                        data-sync-badge
                        class="inline-flex items-center gap-1 rounded-md border border-line bg-surface-2 px-1.5 py-0.5 text-xs font-medium text-subtle-ink"
                      >
                        {{ t('Synced · {source}', { source: item.row.summary.sync_source_name }) }}
                      </span>
                    </template>
                    <template v-if="item.row.summary.upstream_unavailable">
                      <span aria-hidden="true">·</span>
                      <BaseTag
                        data-upstream-unavailable
                        tone="danger"
                        :title="
                          t(
                            'Upstream access was revoked or removed in the sync source. Re-grant access upstream and sync again before enabling.',
                          )
                        "
                      >
                        {{ t('Upstream unavailable') }}
                      </BaseTag>
                    </template>
                    <template v-if="item.row.summary.shared && item.row.summary.owner_display_name">
                      <span aria-hidden="true">·</span>
                      <span>{{ item.row.summary.owner_display_name }}</span>
                    </template>
                    <template v-else-if="canManageRowGroup(item.row)">
                      <span aria-hidden="true">·</span>
                      <BasePopover
                        class="row-group-popover"
                        :label="t('Change group for {application}', { application: item.row.name })"
                        align="start"
                        size="sm"
                        :disabled="quickMovingId === item.row.id"
                      >
                        <template #trigger>
                          <span
                            class="row-group-chip"
                            :class="{ 'is-assigned': !!rowGroup(item.row) }"
                            :title="rowGroupNode(item.row)?.path"
                          >
                            <BaseIcon name="folder" :size="11" />
                            <span class="max-w-[160px] truncate">{{
                              rowGroupNode(item.row)?.path ||
                              rowGroup(item.row)?.name ||
                              t('Ungrouped')
                            }}</span>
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
                              @click="quickMoveToGroup(item.row, node.id)"
                            >
                              <span class="flex min-w-0 items-center gap-2">
                                <BaseIcon name="folder" :size="13" class="text-muted" />
                                <span class="truncate">{{ node.path }}</span>
                              </span>
                              <BaseIcon
                                v-if="rowGroup(item.row)?.id === node.id"
                                name="check"
                                :size="13"
                                class="text-accent"
                              />
                            </BaseButton>
                            <BaseButton
                              size="sm"
                              variant="ghost"
                              class="justify-between"
                              @click="quickMoveToGroup(item.row, null)"
                            >
                              <span>{{ t('Ungrouped') }}</span>
                              <BaseIcon
                                v-if="!rowGroup(item.row)"
                                name="check"
                                :size="13"
                                class="text-accent"
                              />
                            </BaseButton>
                            <BaseButton
                              v-if="ownsWorkspace"
                              size="sm"
                              variant="ghost"
                              class="mt-1 justify-start border-t border-line pt-1.5 text-accent"
                              @click="openMove(item.row)"
                            >
                              <BaseIcon name="plus" :size="13" />{{ t('New group') }}
                            </BaseButton>
                          </div>
                        </template>
                      </BasePopover>
                    </template>

                    <!-- Quiet Single-Line Inline Diagnostic Pill (enabled apps only) -->
                    <template v-if="inlineDiagnosticLabel(item.row)">
                      <span aria-hidden="true">·</span>
                      <button
                        type="button"
                        data-toggle-row-diagnostic
                        :aria-expanded="isRowDiagnosticOpen(item.row)"
                        class="inline-flex max-w-[260px] items-center gap-1 rounded-md border border-danger/25 bg-danger/8 px-1.5 py-0.5 text-xs font-medium text-danger transition-colors hover:bg-danger/14"
                        @click="toggleRowDiagnostic(item.row.id)"
                      >
                        <BaseIcon name="info" :size="12" class="shrink-0" />
                        <span class="truncate">{{ inlineDiagnosticLabel(item.row) }}</span>
                        <BaseIcon
                          name="chevron"
                          :size="11"
                          class="shrink-0 transition-transform"
                          :class="{ 'rotate-90': isRowDiagnosticOpen(item.row) }"
                        />
                      </button>
                    </template>
                  </div>
                </div>
              </div>
              <div class="application-endpoint">
                <template v-if="item.row.endpoint">
                  <span class="application-endpoint-label info-label">{{ t('Upstream') }}</span>
                  <div class="application-endpoint-row">
                    <code class="technical-value application-endpoint-code"
                      ><span v-if="item.row.endpoint.prefix" class="application-endpoint-prefix"
                        ><BaseIdentifier :value="item.row.endpoint.prefix" /></span
                      ><span class="application-endpoint-address"
                        ><BaseIdentifier :value="item.row.endpoint.address" /></span
                    ></code>
                    <button
                      type="button"
                      class="endpoint-copy-btn"
                      :class="{ 'is-copied': copiedEndpointId === item.row.id }"
                      :aria-label="
                        copiedEndpointId === item.row.id
                          ? t('Copied')
                          : t('Copy {value}', { value: item.row.endpoint.copyValue })
                      "
                      :title="
                        copiedEndpointId === item.row.id
                          ? t('Copied')
                          : t('Copy {value}', { value: item.row.endpoint.copyValue })
                      "
                      @click="copyEndpointAddress(item.row.id, item.row.endpoint.copyValue)"
                    >
                      <BaseIcon
                        :name="copiedEndpointId === item.row.id ? 'check' : 'copy'"
                        :size="13"
                      />
                    </button>
                  </div>
                </template>
                <template v-else-if="item.row.summary.shared">
                  <span class="info-label">{{ t('Shared application') }}</span>
                  <span class="text-sm">{{
                    item.row.summary.owner_display_name || t('Shared space')
                  }}</span>
                </template>
                <span v-else class="text-sm text-muted">—</span>
                <ApplicationRouteSummary
                  :application="canEditWorkspace ? appDetails[item.row.id] : undefined"
                  :shared="item.row.summary.shared"
                />
              </div>
              <LatencyMeter
                v-if="
                  applicationCheckingId !== item.row.id && typeof latency[item.row.id] === 'number'
                "
                class="application-status"
                :title="t('Gateway TCP connection time')"
                :latency-ms="latency[item.row.id]!"
              />
              <span
                v-else
                class="application-status"
                :title="
                  latency[item.row.id] !== undefined ? t('Gateway TCP connection time') : undefined
                "
                :data-tone="
                  applicationCheckingId === item.row.id
                    ? 'neutral'
                    : latency[item.row.id] === null
                      ? 'danger'
                      : stateTone(item.row.summary)
                "
                :role="applicationCheckingId === item.row.id ? 'status' : undefined"
              >
                {{
                  applicationCheckingId === item.row.id
                    ? t('Checking connection…')
                    : (liveLatencyLabel(item.row.id) ?? stateLabel(item.row.summary))
                }}
              </span>
              <div class="application-row-actions">
                <button
                  v-if="canEditWorkspace && !item.row.summary.shared"
                  type="button"
                  role="switch"
                  data-application-enable-switch
                  :aria-checked="item.row.summary.policy.enabled"
                  :aria-label="
                    t(
                      item.row.summary.policy.enabled
                        ? 'Disable {application}'
                        : 'Enable {application}',
                      {
                        application: item.row.name,
                      },
                    )
                  "
                  :disabled="!!applicationBusyId || Boolean(item.row.summary.upstream_unavailable)"
                  :title="
                    item.row.summary.upstream_unavailable
                      ? t(
                          'Upstream access was revoked or removed in the sync source. Re-grant access upstream and sync again before enabling.',
                        )
                      : t(
                          item.row.summary.policy.enabled
                            ? 'Disable application'
                            : 'Enable application',
                        )
                  "
                  class="relative h-5 w-9 shrink-0 rounded-full border border-line transition-[background-color,border-color] duration-150 disabled:cursor-not-allowed disabled:opacity-45"
                  :class="item.row.summary.policy.enabled ? 'bg-accent' : 'bg-surface-3'"
                  @click="toggleApplication(item.row.summary)"
                >
                  <span
                    class="absolute left-0.5 top-0.5 h-3.5 w-3.5 rounded-full shadow-sm transition-transform duration-150"
                    :class="
                      item.row.summary.policy.enabled
                        ? 'translate-x-4 bg-on-accent'
                        : 'translate-x-0 bg-ink'
                    "
                  />
                </button>
                <template v-if="hasAbnormalRecoveryAction(item.row)">
                  <BaseButton
                    size="sm"
                    variant="secondary"
                    :disabled="!!applicationBusyId || !applicationType(item.row.summary)"
                    :loading="applicationCheckingId === item.row.id"
                    @click="
                      connectionState(item.row.summary) === 'failed' &&
                      hostKeyFailures.has(item.row.id)
                        ? editApplication(item.row.summary)
                        : recheckRow(item.row)
                    "
                  >
                    <BaseIcon
                      v-if="
                        applicationCheckingId !== item.row.id &&
                        !(
                          connectionState(item.row.summary) === 'failed' &&
                          hostKeyFailures.has(item.row.id)
                        )
                      "
                      name="refresh"
                      :size="13"
                    />
                    {{
                      t(
                        connectionState(item.row.summary) === 'failed'
                          ? hostKeyFailures.has(item.row.id)
                            ? 'Review host key change'
                            : 'Retry connection'
                          : 'Re-check connection',
                      )
                    }}
                  </BaseButton>
                  <BaseButton
                    size="sm"
                    variant="ghost"
                    class="catalog-logs-btn"
                    @click="inspectLogs(item.row)"
                  >
                    <BaseIcon name="activity" :size="14" />{{ t('Inspect logs') }}
                  </BaseButton>
                </template>
                <template v-else>
                  <div
                    v-if="connectionCommand(item.row.summary)"
                    class="catalog-command-group"
                    :class="{
                      'is-muted': isUnreachable(item.row),
                      'is-expanded': expandedCommandId === item.row.id,
                    }"
                  >
                    <button
                      type="button"
                      class="catalog-command-main"
                      :aria-label="
                        t('Copy connection command for {application}', {
                          application: item.row.name,
                        })
                      "
                      :title="
                        isUnreachable(item.row)
                          ? t('Node is currently unreachable · {command}', {
                              command: connectionCommand(item.row.summary),
                            })
                          : connectionCommand(item.row.summary)
                      "
                      @click="copyConnectionCommand(item.row.summary)"
                    >
                      <BaseIcon
                        :name="
                          copyFeedback?.id === item.row.id && copyFeedback.copied ? 'check' : 'copy'
                        "
                        :size="13"
                        :class="
                          copyFeedback?.id === item.row.id && copyFeedback.copied ? 'text-ok' : ''
                        "
                      />
                      <span>{{
                        t(
                          copyFeedback?.id === item.row.id && copyFeedback.copied
                            ? 'Copied'
                            : 'Copy command',
                        )
                      }}</span>
                    </button>
                    <button
                      type="button"
                      class="catalog-command-toggle"
                      :aria-label="
                        t(expandedCommandId === item.row.id ? 'Hide command' : 'View command')
                      "
                      :title="
                        t(expandedCommandId === item.row.id ? 'Hide command' : 'View command')
                      "
                      :aria-expanded="expandedCommandId === item.row.id"
                      :aria-controls="`connection-command-${item.row.id}`"
                      @click="
                        expandedCommandId = expandedCommandId === item.row.id ? null : item.row.id
                      "
                    >
                      <BaseIcon name="terminal" :size="14" />
                    </button>
                    <span class="catalog-command-tooltip" role="tooltip" aria-hidden="true">
                      <span v-if="isUnreachable(item.row)" class="catalog-command-tooltip-warn">{{
                        t('Currently unreachable')
                      }}</span>
                      <code>{{ connectionCommand(item.row.summary) }}</code>
                    </span>
                  </div>
                  <BaseButton
                    v-if="isUnreachable(item.row)"
                    size="sm"
                    variant="ghost"
                    class="catalog-logs-btn"
                    @click="inspectLogs(item.row)"
                  >
                    <BaseIcon name="activity" :size="14" />{{ t('Inspect logs') }}
                  </BaseButton>
                </template>
                <BasePopover
                  v-if="canEditWorkspace || ownsApplication(item.row)"
                  class="catalog-more"
                  :label="t('More actions for {application}', { application: item.row.name })"
                  align="end"
                  size="sm"
                  :disabled="!!applicationBusyId"
                >
                  <template #trigger><BaseIcon name="more" :size="18" /></template>
                  <template #default="{ close }">
                    <div class="grid gap-1" @click="close(true)">
                      <BaseButton
                        v-if="
                          hasAbnormalRecoveryAction(item.row) && connectionCommand(item.row.summary)
                        "
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="copyConnectionCommand(item.row.summary)"
                        ><BaseIcon name="copy" :size="15" />{{ t('Copy command') }}</BaseButton
                      >
                      <BaseButton
                        v-if="!item.row.summary.shared && applicationType(item.row.summary)"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="editApplication(item.row.summary)"
                        ><BaseIcon name="settings" :size="15" />{{ t('Edit') }}</BaseButton
                      >
                      <BaseButton
                        v-if="canDuplicate(item.row)"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        :disabled="duplicateBusy"
                        @click="duplicateApplication(item.row)"
                        ><BaseIcon name="copy" :size="15" />{{ t('Duplicate') }}</BaseButton
                      >
                      <BaseButton
                        v-if="ownsApplication(item.row)"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="openApplicationShare(item.row)"
                        ><BaseIcon name="share" :size="15" />{{ t('Share') }}</BaseButton
                      >
                      <BaseButton
                        v-if="!item.row.summary.shared && applicationType(item.row.summary)"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="recheckRow(item.row)"
                        ><BaseIcon name="refresh" :size="15" />{{
                          t('Connection check')
                        }}</BaseButton
                      >
                      <BaseButton
                        v-if="!item.row.summary.shared"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        :disabled="Boolean(item.row.summary.upstream_unavailable)"
                        :title="
                          item.row.summary.upstream_unavailable
                            ? t(
                                'Upstream access was revoked or removed in the sync source. Re-grant access upstream and sync again before enabling.',
                              )
                            : undefined
                        "
                        @click="toggleApplication(item.row.summary)"
                        >{{ t(item.row.summary.policy.enabled ? 'Disable' : 'Enable') }}</BaseButton
                      >
                      <BaseButton
                        v-if="supportsGroups && !item.row.summary.shared"
                        size="sm"
                        variant="ghost"
                        class="justify-start"
                        @click="openMove(item.row)"
                        >{{ t('Move to group') }}</BaseButton
                      >
                      <BaseButton
                        size="sm"
                        variant="danger"
                        class="mt-1 justify-start border-t border-line"
                        @click="removeApplication(item.row.summary)"
                        ><BaseIcon name="trash" :size="15" />{{
                          t(item.row.summary.shared ? 'Remove from space' : 'Delete')
                        }}</BaseButton
                      >
                    </div>
                  </template>
                </BasePopover>
              </div>
              <div
                v-if="connectionCommand(item.row.summary)"
                v-show="expandedCommandId === item.row.id"
                :id="`connection-command-${item.row.id}`"
                class="application-command-body application-card-detail"
              >
                <span class="application-command-label"
                  ><BaseIcon name="terminal" :size="15" />{{ t('Run in a terminal') }}</span
                >
                <code><BaseIdentifier :value="connectionCommand(item.row.summary)" /></code>
              </div>
              <p
                v-if="copyFeedback?.id === item.row.id"
                role="status"
                class="application-card-detail text-sm"
                :class="copyFeedback.copied ? 'sr-only' : 'text-danger'"
              >
                {{
                  t(
                    copyFeedback.copied
                      ? 'Connection command copied.'
                      : 'Could not copy the command. Select and copy it manually.',
                  )
                }}
              </p>
              <p v-if="copiedEndpointId === item.row.id" role="status" class="sr-only">
                {{ t('Address copied.') }}
              </p>
              <BaseFeedback
                v-if="isRowDiagnosticOpen(item.row)"
                class="application-card-detail"
                tone="danger"
                :diagnostic="failureMessage(item.row.summary)"
              />
            </div>
          </li>
        </template>
      </ul>
    </div>
    <ApplicationModal
      v-if="currentWorkspace && applicationModalOpen"
      v-model="applicationModalOpen"
      :workspace="currentWorkspace"
      :types="applicationTypes"
      :editing="applicationEditing"
      @changed="load"
      @saved="applicationSaved"
    />
    <ApplicationModal
      v-if="currentWorkspace && duplicateOpen"
      v-model="duplicateOpen"
      :workspace="currentWorkspace"
      :types="applicationTypes"
      :prefill="duplicatePrefill"
      @changed="load"
      @saved="newApplicationSaved"
    />
    <NewApplicationModal
      v-if="currentWorkspace"
      v-model="newApplicationOpen"
      :workspace="currentWorkspace"
      :group-name="newApplicationGroup?.name"
      @changed="load"
      @saved="newApplicationSaved"
    />
    <ApplicationShareModal
      v-if="currentWorkspace && shareRow"
      v-model="shareOpen"
      :workspace="currentWorkspace"
      :application="shareRow.summary"
      @changed="load"
    />
    <BaseModal
      v-if="currentWorkspace"
      v-model="groupDialogOpen"
      :title="
        t(
          groupDialogMode === 'create'
            ? groupParentId
              ? 'New subgroup'
              : 'New group'
            : groupDialogMode === 'rename'
              ? 'Rename group'
              : groupDialogMode === 'move'
                ? 'Move group'
                : 'Delete group',
        )
      "
      size="sm"
      ><div class="grid gap-4">
        <template v-if="groupDialogMode === 'delete'">
          <p class="text-sm">{{ groupTargetNode?.path || groupTarget?.name }}</p>
          <p class="text-sm text-muted">
            {{ t('Deleting a group keeps its applications; they become ungrouped.') }}
          </p>
          <p
            v-if="groupTargetNode && groupTargetNode.childrenIds.length > 0"
            class="text-sm text-muted"
          >
            {{ t('Subgroups move up one level.') }}
          </p>
        </template>
        <template v-else-if="groupDialogMode === 'move'">
          <p class="break-all text-sm font-medium">
            {{ groupTargetNode?.path || groupTarget?.name }}
          </p>
          <BaseSelect
            v-model="groupParentId"
            :label="t('Parent group')"
            :options="moveGroupParentOptions"
            :aria-label="t('Parent group')"
            compact
          />
        </template>
        <template v-else>
          <BaseSelect
            v-if="groupDialogMode === 'create' && createParentOptions.length > 1"
            v-model="groupParentId"
            :label="t('Parent group')"
            :options="createParentOptions"
            :aria-label="t('Parent group')"
            compact
          />
          <BaseInput
            v-model="groupName"
            :label="t('Group name')"
            :required="true"
            @keyup.enter="submitGroupDialog"
          />
        </template>
        <p v-if="groupError" role="alert" class="text-sm text-danger">{{ groupError }}</p>
      </div>
      <template #footer
        ><BaseButton variant="secondary" @click="groupDialogOpen = false">{{
          t('Cancel')
        }}</BaseButton
        ><BaseButton
          v-if="groupDialogMode === 'delete'"
          variant="danger"
          :loading="groupBusy"
          @click="submitGroupDialog"
          >{{ t('Delete group') }}</BaseButton
        ><BaseButton v-else :loading="groupBusy" @click="submitGroupDialog">{{
          groupDialogMode === 'create' ? t('Create') : t('Save')
        }}</BaseButton></template
      ></BaseModal
    >
    <BaseModal v-if="currentWorkspace" v-model="moveOpen" :title="t('Move to group')" size="sm"
      ><div class="grid gap-4">
        <p class="break-all text-sm">{{ moveRow?.name }}</p>
        <BaseSelect
          v-model="moveGroupId"
          :label="t('Group')"
          :options="moveOptions"
          :aria-label="t('Move to group')"
          compact
        />
        <div v-if="moveNewGroupOpen" class="grid gap-2">
          <BaseInput v-model="moveNewGroup" :label="t('Group name')" :required="true" />
        </div>
        <p v-if="moveError" role="alert" class="text-sm text-danger">{{ moveError }}</p>
      </div>
      <template #footer
        ><BaseButton
          variant="secondary"
          :disabled="moveBusy"
          @click="moveNewGroupOpen = !moveNewGroupOpen"
          >{{ moveNewGroupOpen ? t('Choose an existing group') : t('New group') }}</BaseButton
        ><BaseButton variant="secondary" :disabled="moveBusy" @click="moveOpen = false">{{
          t('Cancel')
        }}</BaseButton
        ><BaseButton :loading="moveBusy" :disabled="!canMove" @click="submitMove">{{
          t('Save')
        }}</BaseButton></template
      ></BaseModal
    >
    <BaseModal
      v-if="currentWorkspace && populateGroupTarget"
      v-model="populateOpen"
      :title="t('Move applications into {group}', { group: populateGroupTarget.name })"
      size="md"
      close-icon
    >
      <div class="grid gap-3">
        <p v-if="populateError" role="alert" class="text-sm text-danger">{{ populateError }}</p>
        <p v-if="!populateCandidates.length" class="text-sm text-muted">
          {{ t('All applications are already in this group.') }}
        </p>
        <ul v-else class="divide-y divide-line rounded-lg border border-line">
          <li
            v-for="candidate in populateCandidates"
            :key="candidate.id"
            class="flex items-center justify-between gap-3 px-3.5 py-2.5"
          >
            <div class="flex min-w-0 flex-1 items-center gap-2.5">
              <ApplicationIcon :type-id="candidate.summary.type_id" compact />
              <div class="min-w-0">
                <p class="truncate text-sm font-semibold text-ink">{{ candidate.name }}</p>
                <p class="truncate text-xs text-muted">
                  {{ rowGroup(candidate)?.name || t('Ungrouped') }}
                </p>
              </div>
            </div>
            <BaseButton
              size="sm"
              variant="secondary"
              :loading="populateBusyId === candidate.id"
              :disabled="!!populateBusyId"
              @click="moveCandidateIntoGroup(candidate)"
              >{{ t('Move here') }}</BaseButton
            >
          </li>
        </ul>
      </div>
      <template #footer>
        <BaseButton variant="secondary" @click="populateOpen = false">{{ t('Close') }}</BaseButton>
      </template>
    </BaseModal>
    <SshCheckDialog :pending="applicationPendingCheck" @cancel="cancelApplicationCheck" />
    <ResourceSyncSourcesModal
      v-if="currentWorkspace && showResourceSyncModal"
      v-model="showResourceSyncModal"
      :workspace="currentWorkspace"
      @sources-changed="loadedResourceSyncCount = $event"
      @synced="load"
    />
  </div>
</template>
