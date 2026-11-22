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
  workspaceState,
} from '../../app/workspace'
import {
  api,
  ApiError,
  type ApplicationGroupSummary,
  type ApplicationSummary,
  type ApplicationTypeView,
  type SshConsoleApplication,
  type SshConsoleState,
  type SshTarget,
  type Workspace,
} from '../../lib/api'
import { t, formatDateTime } from '../../lib/i18n'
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
import SshApplicationModal from './SshApplicationModal.vue'
import ApplicationIcon from './ApplicationIcon.vue'
import ApplicationRouteSummary from './ApplicationRouteSummary.vue'
import ApplicationModal from './ApplicationModal.vue'
import ApplicationOverview from './ApplicationOverview.vue'
import NewApplicationModal from './NewApplicationModal.vue'
import ApplicationShareModal from './ApplicationShareModal.vue'
import { useApplications, type ApplicationSaveOutcome } from './useApplications'
import { planHostKeyReview } from '../../lib/ssh-host-key-review'
import {
  copyApplicationTemplate,
  truncateApplicationName,
  type ApplicationTemplate,
} from '../../lib/application-copy'

const props = defineProps<{ embedded?: boolean; workspace?: Workspace }>()
const currentWorkspace = computed(() =>
  props.embedded
    ? props.workspace
    : authState.mode === 'local'
      ? personalWorkspace.value
      : selectedWorkspace.value,
)
const canEditWorkspace = computed(() => canEditScope(currentWorkspace.value))
const ownsWorkspace = computed(() => ownsScope(currentWorkspace.value))

/** The application directory drives the list. SSH deployment targets supply their management details. */
interface ApplicationRow {
  id: string
  name: string
  summary: ApplicationSummary
  runner: 'connection' | 'legacy-ssh'
  upstream: string
  ssh?: SshConsoleApplication
  search: string
}

const router = useRouter(),
  route = useRoute()
const sshApps = ref<SshConsoleApplication[]>([])
const credentials = ref<Record<string, string>>({})
const query = ref(''),
  error = ref(''),
  actionError = ref(''),
  notice = ref<string | { text: string; tone: 'success' | 'warning'; applicationId?: string }>('')
const loading = ref(false),
  busyId = ref(''),
  checkingId = ref('')
const selectedId = ref<string | null>(null),
  editId = ref<string | null>(null)
const checkFeedback = ref<{ tone: 'ok' | 'danger'; text: string } | null>(null)
const editorOpen = ref(false),
  confirmOpen = ref(false)
const newApplicationOpen = ref(false)
const duplicateOpen = ref(false)
const duplicateBusy = ref(false)
const duplicatePrefill = ref<ApplicationTemplate | null>(null)
const shareOpen = ref(false)
const expandedCommandId = ref<string | null>(null)
const checkFilter = ref<'all' | 'verified' | 'failed'>('all')
const copyFeedback = ref<{ id: string; copied: boolean } | null>(null)
const shareRow = ref<ApplicationRow | null>(null)
const currentUserId = computed(() => authState.user?.id)
const scopeOptions = computed(() => [
  ...(personalWorkspace.value
    ? [
        {
          value: personalWorkspace.value.slug,
          label: t('Personal'),
          description: t('Personal applications'),
        },
      ]
    : []),
  ...workspaceState.workspaces
    .filter((workspace) => workspace.slug !== personalWorkspace.value?.slug)
    .map((workspace) => ({
      value: workspace.slug,
      label: workspace.display_name,
      description: workspace.slug,
    })),
])
const confirmAction = ref<'delete' | 'trust'>('delete')
// Application groups organize the same unified directory. Group data never
// changes an application's access contract; it only affects how the page
// sections the cards.
const groups = ref<ApplicationGroupSummary[]>([])
const collapsedGroups = ref<string[]>([])
const groupStorageKey = computed(() =>
  currentWorkspace.value ? `veilway.application-groups.${currentWorkspace.value.slug}` : '',
)
watch(
  groupStorageKey,
  (key) => {
    try {
      const saved: unknown = key ? JSON.parse(localStorage.getItem(key) ?? '[]') : []
      collapsedGroups.value = Array.isArray(saved)
        ? saved.filter((value): value is string => typeof value === 'string')
        : []
    } catch {
      collapsedGroups.value = []
    }
  },
  { immediate: true, flush: 'sync' },
)
function toggleGroup(key: string) {
  collapsedGroups.value = collapsedGroups.value.includes(key)
    ? collapsedGroups.value.filter((group) => group !== key)
    : [...collapsedGroups.value, key]
  if (groupStorageKey.value) {
    try {
      localStorage.setItem(groupStorageKey.value, JSON.stringify(collapsedGroups.value))
    } catch {
      // The current view still works if storage is unavailable.
    }
  }
}
const groupDialogOpen = ref(false)
const groupDialogMode = ref<'create' | 'rename' | 'delete'>('create')
const groupTarget = ref<ApplicationGroupSummary | null>(null)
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
const selected = computed(() => sshApps.value.find((a) => a.id === selectedId.value))
const {
  directory,
  details: appDetails,
  types: applicationTypes,
  modalOpen: applicationModalOpen,
  editing: applicationEditing,
  busyId: applicationBusyId,
  checkingId: applicationCheckingId,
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
// A result message belongs to the application that produced it.
watch(selectedId, () => {
  checkFeedback.value = null
})
const editing = computed(() => sshApps.value.find((a) => a.id === editId.value))
const detailOpen = computed({
  get: () => Boolean(selected.value),
  set: (value) => {
    if (!value) selectedId.value = null
  },
})
/** Application cards in directory order. */
const rows = computed<ApplicationRow[]>(() => {
  const sshById = new Map(sshApps.value.map((app) => [app.id, app] as const))
  return directory.value.map((summary) => {
    const native = summary.type_id === 'ssh'
    const ssh = native ? sshById.get(summary.id) : undefined
    const upstream = canEditWorkspace.value ? applicationTarget(summary) : ''
    // Search covers what each card shows, so both runners behave the same.
    const search = [
      summary.name,
      summary.type_id,
      upstream,
      ...summary.operations,
      ssh?.description ?? '',
      ssh?.host ?? '',
      ssh?.user ?? '',
    ].join(' ')
    return {
      id: summary.id,
      name: summary.name,
      summary,
      runner: native ? ('legacy-ssh' as const) : ('connection' as const),
      upstream,
      ssh,
      search,
    }
  })
})
function checkResult(row: ApplicationRow) {
  if (row.runner === 'legacy-ssh') {
    const result = row.ssh?.console_state.check_status
    if (result === 'passed') return 'verified'
    if (result === 'failed') return 'failed'
    return
  }
  if (!row.summary.policy.enabled || !applicationType(row.summary)) return
  const result = connectionState(row.summary)
  if (result === 'connected') return 'verified'
  if (result === 'failed') return 'failed'
}

const checkCounts = computed(() => {
  const counts = { all: rows.value.length, verified: 0, failed: 0 }
  for (const row of rows.value) {
    const result = checkResult(row)
    if (result) counts[result] += 1
  }
  return counts
})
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
    const searchable = row.search.toLowerCase()
    return (
      terms.every((term) => searchable.includes(term)) ||
      (normalized !== '' && searchable.includes(normalized))
    )
  })
})
/** Group filter: all groups, one group, or the ungrouped leftovers. */
const groupFilter = ref<'all' | 'ungrouped' | string>('all')
const groupFilterOptions = computed(() => [
  { value: 'all', label: t('All groups') },
  ...groups.value.map((group) => ({
    value: group.id,
    label: group.name,
    tag: String(group.application_count),
  })),
  { value: 'ungrouped', label: t('Ungrouped') },
])
const visibleRows = computed(() => {
  const filter = groupFilter.value
  if (filter === 'all') return filteredRows.value
  const known = new Set(groups.value.map((group) => group.id))
  if (filter === 'ungrouped') {
    return filteredRows.value.filter(
      (row) => !row.summary.group_id || !known.has(row.summary.group_id),
    )
  }
  return filteredRows.value.filter((row) => row.summary.group_id === filter)
})
// A deleted (or renamed-away) group must not leave the list filtered to nothing.
watch(groups, (current) => {
  if (groupFilter.value === 'all' || groupFilter.value === 'ungrouped') return
  if (!current.some((group) => group.id === groupFilter.value)) groupFilter.value = 'all'
})
const totalApplications = computed(() => rows.value.length)
/**
 * Grouped view of the same filtered rows: one section per group in creation
 * order, then the ungrouped section. A search hides empty sections; without a
 * search every group stays visible so it can still be renamed or deleted.
 */
interface ApplicationGroupSection {
  key: string
  name: string
  group: ApplicationGroupSummary | null
  rows: ApplicationRow[]
}
const groupSections = computed<ApplicationGroupSection[]>(() => {
  const visible = visibleRows.value
  const known = new Set(groups.value.map((group) => group.id))
  const sections: ApplicationGroupSection[] = groups.value.map((group) => ({
    key: group.id,
    name: group.name,
    group,
    rows: visible.filter((row) => row.summary.group_id === group.id),
  }))
  const ungrouped = visible.filter(
    (row) => !row.summary.group_id || !known.has(row.summary.group_id),
  )
  if (ungrouped.length || !sections.length)
    sections.push({ key: 'ungrouped', name: t('Ungrouped'), group: null, rows: ungrouped })
  if (groupFilter.value !== 'all') {
    return sections.filter((section) => section.key === groupFilter.value)
  }
  return query.value.trim() || checkFilter.value !== 'all'
    ? sections.filter((section) => section.rows.length)
    : sections
})
const moveOptions = computed(() => [
  { value: '', label: t('Ungrouped') },
  ...groups.value.map((group) => ({ value: group.id, label: group.name })),
])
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
    if (version === generation) copyFeedback.value = { id: app.id, copied: true }
    return true
  } catch {
    if (version === generation) {
      copyFeedback.value = { id: app.id, copied: false }
      expandedCommandId.value = app.id
    }
    return false
  }
}

async function revealApplication(id: string) {
  clearFilters()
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

function applicationTarget(app: ApplicationSummary): string {
  const config = appDetails.value[app.id]?.config
  if (!config || typeof config.host !== 'string' || !config.host) return ''
  if (app.type_id === 'http-tunnel') return formatHttpBaseUrl(config)
  const user = typeof config.user === 'string' && config.user ? `${config.user}@` : ''
  const port = typeof config.port === 'number' ? `:${config.port}` : ''
  return `${user}${config.host}${port}`
}

let generation = 0
let requestVersion = 0
async function load() {
  const workspace = currentWorkspace.value,
    version = ++generation
  if (!workspace) {
    sshApps.value = []
    groups.value = []
    setDirectory([])
    loading.value = false
    return
  }
  loading.value = true
  error.value = ''
  try {
    // The directory drives the list. SSH deployment targets use their own detail endpoint.
    const [apps, groupList, catalog, creds, ssh] = await Promise.all([
      api.listApplications(workspace.slug),
      api.listApplicationGroups(workspace.slug),
      // The catalog only drives optional management affordances. Its failure
      // must not turn the whole page into an error state for applications the
      // workspace can still list and check.
      api.listApplicationTypes().catch(() => [] as ApplicationTypeView[]),
      api.listCredentials(workspace.slug).catch(() => []),
      api.listSshConsoleApplications(workspace.slug).catch(() => []),
    ])
    if (version !== generation) return
    setCatalog(catalog)
    setDirectory(apps)
    groups.value = groupList
    sshApps.value = ssh
    credentials.value = Object.fromEntries(
      creds.flatMap((c) => [
        [c.id, c.name],
        ['cred_' + c.id, c.name],
      ]),
    )
    await loadDetails(apps)
    if (version !== generation) return
    if (
      typeof route.query.application === 'string' &&
      ssh.some((a) => a.id === route.query.application)
    )
      selectedId.value = route.query.application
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
    requestVersion++
    sshApps.value = []
    groups.value = []
    groupDialogOpen.value = false
    groupTarget.value = null
    groupName.value = ''
    groupError.value = ''
    moveOpen.value = false
    moveRow.value = null
    moveNewGroupOpen.value = false
    moveNewGroup.value = ''
    moveError.value = ''
    credentials.value = {}
    selectedId.value = null
    editId.value = null
    editorOpen.value = false
    confirmOpen.value = false
    newApplicationOpen.value = false
    duplicateOpen.value = false
    duplicateBusy.value = false
    duplicatePrefill.value = null
    shareOpen.value = false
    shareRow.value = null
    copyFeedback.value = null
    expandedCommandId.value = null
    actionError.value = ''
    busyId.value = ''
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
watch(
  () => route.query.application,
  (value) => {
    if (typeof value === 'string' && sshApps.value.some((a) => a.id === value))
      selectedId.value = value
  },
)
onBeforeUnmount(() => {
  generation++
  requestVersion++
})
function phase(app: SshConsoleApplication) {
  return t(
    app.console_state.phase === 'draft'
      ? 'Draft'
      : app.console_state.phase === 'ready'
        ? 'Ready'
        : 'Not checked',
  )
}
function checkLabel(app: SshConsoleApplication) {
  return busyId.value === app.id
    ? t('Checking connection…')
    : t(
        app.console_state.check_status === 'passed'
          ? 'Connection verified'
          : app.console_state.check_status === 'failed'
            ? 'Check failed'
            : 'Not checked',
      )
}

function openCreateGroup() {
  groupDialogMode.value = 'create'
  groupTarget.value = null
  groupName.value = ''
  groupError.value = ''
  groupDialogOpen.value = true
}
function openRenameGroup(group: ApplicationGroupSummary | null) {
  if (!group) return
  groupDialogMode.value = 'rename'
  groupTarget.value = group
  groupName.value = group.name
  groupError.value = ''
  groupDialogOpen.value = true
}
function openDeleteGroup(group: ApplicationGroupSummary | null) {
  if (!group) return
  groupDialogMode.value = 'delete'
  groupTarget.value = group
  groupName.value = ''
  groupError.value = ''
  groupDialogOpen.value = true
}
async function submitGroupDialog() {
  const workspace = currentWorkspace.value,
    version = generation
  if (!workspace || groupBusy.value) return
  groupBusy.value = true
  groupError.value = ''
  try {
    if (groupDialogMode.value === 'create') {
      await api.createApplicationGroup(workspace.slug, groupName.value.trim())
      notice.value = t('Group created.')
    } else if (groupDialogMode.value === 'rename' && groupTarget.value) {
      await api.renameApplicationGroup(workspace.slug, groupTarget.value.id, groupName.value.trim())
      notice.value = t('Group renamed.')
    } else if (groupTarget.value) {
      await api.deleteApplicationGroup(workspace.slug, groupTarget.value.id)
      notice.value = t('Group deleted.')
    }
    if (version !== generation) return
    groupDialogOpen.value = false
    await load()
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
const inSharedSpace = computed(() =>
  Boolean(
    currentWorkspace.value &&
    personalWorkspace.value &&
    currentWorkspace.value.id !== personalWorkspace.value.id,
  ),
)
function openNewApplication() {
  if (busyId.value || applicationBusyId.value) return
  newApplicationOpen.value = true
}

function clearFilters() {
  query.value = ''
  groupFilter.value = 'all'
  checkFilter.value = 'all'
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
  newApplicationOpen.value = false
  clearFilters()
  notice.value = creationNotice(result, applicationId)
  await load()
}

function ownsApplication(row: ApplicationRow): boolean {
  return (
    row.runner === 'connection' &&
    !!currentUserId.value &&
    row.summary.owner_user_id === currentUserId.value
  )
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
function edit(app: SshConsoleApplication) {
  editId.value = app.id
  selectedId.value = null
  editorOpen.value = true
}
// Update only the application the request touched. Reloading the list would
// flash skeletons behind the still-open dialog and refetch unrelated data.
function patchConsoleState(id: string, state: SshConsoleState) {
  sshApps.value = sshApps.value.map((item) =>
    item.id === id ? { ...item, console_state: state } : item,
  )
}
async function check(app: SshConsoleApplication, replaceTrust = false) {
  const workspace = currentWorkspace.value,
    version = generation
  if (!workspace || busyId.value) return
  const request = ++requestVersion
  busyId.value = app.id
  checkingId.value = app.id
  checkFeedback.value = null
  notice.value = ''
  error.value = ''
  try {
    const result = await api.checkSshApplication(
      workspace.slug,
      app.name,
      app.console_state.version,
      replaceTrust,
    )
    if (version !== generation || request !== requestVersion) return
    const text = result.error || t('Connection verified.')
    // The detail dialog stays open while the check runs, so report the outcome
    // where the user clicked instead of only on the page behind it.
    checkFeedback.value = { tone: result.error ? 'danger' : 'ok', text }
    // No page-level banner: it would appear behind the open dialog, push the
    // list down, and linger after closing. The dialog and the card are enough.
    patchConsoleState(app.id, result)
  } catch (cause) {
    // Report to the open dialog only; a page-level alert would sit behind it.
    if (version === generation) {
      checkFeedback.value = {
        tone: 'danger',
        text: cause instanceof ApiError ? cause.message : t('Connection check failed.'),
      }
    }
  } finally {
    if (request === requestVersion) {
      busyId.value = ''
      checkingId.value = ''
    }
  }
}
async function saved(target: SshTarget) {
  const workspace = currentWorkspace.value,
    version = generation
  await load()
  if (workspace?.slug !== currentWorkspace.value?.slug || version + 1 !== generation) return
  selectedId.value = target.id
  const app = sshApps.value.find((a) => a.id === target.id)
  if (app) await check(app)
}
function confirm(action: 'delete' | 'trust') {
  confirmAction.value = action
  confirmOpen.value = true
}
async function finishConfirmation() {
  const app = selected.value,
    workspace = currentWorkspace.value,
    version = generation
  if (!app || !workspace || busyId.value) return
  confirmOpen.value = false
  if (confirmAction.value === 'trust') {
    await check(app, true)
    return
  }
  busyId.value = app.id
  const request = ++requestVersion
  error.value = ''
  try {
    if (confirmAction.value === 'delete') {
      await api.deleteSshTarget(workspace.slug, app.name)
      if (version !== generation) return
      selectedId.value = null
      sshApps.value = sshApps.value.filter((item) => item.id !== app.id)
      // Drop the row from the directory snapshot so the card disappears
      // without refetching the whole page behind the closed dialog.
      directory.value = directory.value.filter((item) => item.id !== app.id)
      notice.value = t('Application deleted. Its credentials remain in the library.')
      return
    }
  } catch (cause) {
    if (version === generation)
      error.value = cause instanceof ApiError ? cause.message : t('Unable to update application.')
  } finally {
    if (request === requestVersion) busyId.value = ''
  }
}
function authorize(app: SshConsoleApplication) {
  void router.push({ path: '/devices', query: { application: app.id } })
}
</script>
<template>
  <div :class="props.embedded ? '' : 'page-container catalog-page'">
    <ApplicationOverview
      v-if="!props.embedded"
      v-model="checkFilter"
      :scope="
        authState.mode === 'local' && currentWorkspace
          ? t('Personal')
          : currentWorkspace?.display_name
      "
      :counts="totalApplications ? checkCounts : undefined"
      :loading="loading || workspaceState.loading"
    >
      <BaseButton
        v-if="currentWorkspace && totalApplications"
        class="overview-refresh"
        variant="secondary"
        :loading="loading"
        :disabled="!!busyId || !!applicationBusyId"
        @click="load"
        ><BaseIcon v-if="!loading" name="refresh" :size="16" />{{ t('Refresh') }}</BaseButton
      >
      <BaseButton
        v-if="currentWorkspace && canEditWorkspace"
        class="overview-create"
        :disabled="!!busyId || !!applicationBusyId"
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
          :disabled="!!busyId || !!applicationBusyId"
          @click="load"
          ><BaseIcon v-if="!loading" name="refresh" :size="16" />{{ t('Refresh') }}</BaseButton
        >
        <BaseButton
          v-if="
            currentWorkspace &&
            canEditWorkspace &&
            (loading || totalApplications || error || workspaceState.error)
          "
          :disabled="!!busyId || !!applicationBusyId"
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
        (totalApplications || groups.length || (!props.embedded && authState.mode !== 'local'))
      "
      class="catalog-toolbar"
    >
      <div
        v-if="!props.embedded && authState.mode !== 'local'"
        class="flex max-w-full flex-wrap items-center gap-2.5"
      >
        <span class="inline-flex items-center gap-2 text-sm font-semibold">
          <BaseIcon name="layers" :size="17" class="text-accent" />{{ t('Scope') }}
        </span>
        <BaseSelect
          v-if="workspaceState.workspaces.length > 1"
          class="w-44"
          compact
          :model-value="currentWorkspace.slug"
          :options="scopeOptions"
          :aria-label="t('Scope')"
          @update:model-value="selectWorkspace(String($event ?? ''))"
        />
        <span v-else class="pr-2 text-sm text-muted">{{ scopeOptions[0]?.label }}</span>
      </div>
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
      <BaseSelect
        v-if="groups.length"
        class="w-44"
        :model-value="groupFilter"
        :options="groupFilterOptions"
        :aria-label="t('Filter by group')"
        compact
        @update:model-value="groupFilter = String($event ?? 'all')"
      />
      <span
        v-if="totalApplications"
        class="text-sm tabular-nums text-muted"
        :class="{
          'sr-only':
            !props.embedded && checkFilter === 'all' && groupFilter === 'all' && !query.trim(),
        }"
        role="status"
        >{{
          t(visibleRows.length === 1 ? '1 application' : '{count} applications', {
            count: visibleRows.length,
          })
        }}</span
      >
      <BaseButton
        v-if="currentWorkspace && ownsWorkspace"
        class="ml-auto"
        size="sm"
        variant="ghost"
        :disabled="!!groupBusy"
        @click="openCreateGroup"
        ><BaseIcon name="plus" :size="14" />{{ t('New group') }}</BaseButton
      >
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
      :title="t('No workspace yet')"
      ><RouterLink to="/workspaces" class="text-accent">{{
        t('Shared spaces')
      }}</RouterLink></EmptyState
    >
    <EmptyState
      v-else-if="!totalApplications && !error && !workspaceState.error"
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
        v-if="ownsWorkspace && !groups.length && (props.embedded || authState.mode === 'local')"
        variant="ghost"
        size="sm"
        @click="openCreateGroup"
      >
        {{ t('New group') }}
      </BaseButton>
    </EmptyState>
    <EmptyState
      v-if="totalApplications && !visibleRows.length"
      :title="t('No matching applications')"
      icon="search"
    >
      <BaseButton class="mt-2" variant="secondary" size="sm" @click="clearFilters">{{
        t('Clear filters')
      }}</BaseButton>
    </EmptyState>
    <div
      v-if="
        !workspaceState.loading &&
        (visibleRows.length ||
          (!loading && groups.length && !query.trim() && groupFilter === 'all'))
      "
      class="space-y-7"
    >
      <section
        v-for="section in groupSections"
        :key="section.key"
        :aria-label="section.name"
        class="space-y-3"
      >
        <header v-if="groups.length" class="flex flex-wrap items-center gap-2">
          <component :is="props.embedded ? 'h3' : 'h2'" class="section-label">
            <button
              v-if="
                section.group &&
                section.rows.length &&
                !query.trim() &&
                groupFilter === 'all' &&
                checkFilter === 'all'
              "
              type="button"
              class="inline-flex items-center gap-1 rounded-sm focus-visible:outline-2 focus-visible:outline-accent"
              :aria-expanded="!collapsedGroups.includes(section.key)"
              @click="toggleGroup(section.key)"
            >
              <BaseIcon
                name="chevron"
                :size="14"
                :class="{ 'rotate-90': !collapsedGroups.includes(section.key) }"
              />
              {{ section.name }}
            </button>
            <template v-else>{{ section.name }}</template>
          </component>
          <span
            class="info-meta rounded-md bg-surface-2 px-2 py-0.5"
            :aria-label="t('{count} applications', { count: section.rows.length })"
            >{{ section.rows.length }}</span
          >
          <div v-if="ownsWorkspace && section.group" class="ml-auto flex items-center gap-1">
            <BaseButton
              size="sm"
              variant="ghost"
              :disabled="!!groupBusy"
              @click="openRenameGroup(section.group)"
              >{{ t('Rename group') }}</BaseButton
            ><BaseButton
              size="sm"
              variant="ghost"
              :disabled="!!groupBusy"
              @click="openDeleteGroup(section.group)"
              >{{ t('Delete group') }}</BaseButton
            >
          </div>
        </header>
        <div
          v-if="
            section.rows.length &&
            (query.trim() ||
              groupFilter !== 'all' ||
              checkFilter !== 'all' ||
              !collapsedGroups.includes(section.key))
          "
          class="catalog-table"
        >
          <div class="catalog-column-head" aria-hidden="true">
            <span>{{ t('Application') }}</span>
            <span>{{ t('Upstream') }}</span>
            <span>{{ t('Connection check') }}</span>
            <span>{{ t('Actions') }}</span>
          </div>
          <ul
            class="application-list"
            :aria-label="section.group || groups.length ? section.name : t('Applications')"
          >
            <li
              v-for="row in section.rows"
              :id="`catalog-application-${row.id}`"
              :key="row.id"
              class="application-tile"
              tabindex="-1"
            >
              <button
                v-if="row.ssh"
                class="application-card application-card--connection"
                @click="selectedId = row.ssh.id"
              >
                <span class="application-heading">
                  <ApplicationIcon :type-id="row.summary.type_id" />
                  <span class="application-card-main">
                    <component :is="props.embedded ? 'h4' : 'h3'" class="card-title">{{
                      row.name
                    }}</component>
                    <span class="application-meta">{{ row.ssh.description || 'SSH' }}</span>
                  </span>
                </span>
                <span class="application-endpoint text-muted">
                  <code v-if="canEditWorkspace" class="technical-value"
                    ><BaseIdentifier :value="`${row.ssh.user}@${row.ssh.host}:${row.ssh.port}`"
                  /></code>
                  <span v-else aria-hidden="true">—</span>
                </span>
                <BaseTag
                  class="application-status-tag"
                  :tone="
                    row.ssh.console_state.check_status === 'passed'
                      ? 'success'
                      : row.ssh.console_state.check_status === 'failed'
                        ? 'danger'
                        : 'neutral'
                  "
                  >{{ checkLabel(row.ssh) }}</BaseTag
                >
                <span class="application-row-actions"
                  ><BaseIcon name="chevron" :size="16" class="text-muted"
                /></span>
                <span
                  v-if="row.ssh.console_state.error"
                  class="application-card-detail text-sm text-danger"
                  >{{ t(row.ssh.console_state.error) }}</span
                >
              </button>
              <div v-else class="application-card application-card--connection">
                <div class="application-heading">
                  <ApplicationIcon :type-id="row.summary.type_id" />
                  <div class="application-card-main">
                    <component :is="props.embedded ? 'h4' : 'h3'" class="card-title">{{
                      row.name
                    }}</component>
                    <p class="application-meta">
                      {{ t(applicationType(row.summary)?.display_name || row.summary.type_id) }}
                      <template v-if="row.summary.shared && row.summary.owner_display_name">
                        <span aria-hidden="true">·</span>{{ row.summary.owner_display_name }}
                      </template>
                    </p>
                  </div>
                </div>
                <div class="application-endpoint">
                  <template v-if="row.upstream">
                    <span class="application-endpoint-label info-label">{{ t('Upstream') }}</span>
                    <code class="technical-value"><BaseIdentifier :value="row.upstream" /></code>
                  </template>
                  <template v-else-if="row.summary.shared">
                    <span class="info-label">{{ t('Shared application') }}</span>
                    <span class="text-sm">{{
                      row.summary.owner_display_name || t('Shared space')
                    }}</span>
                  </template>
                  <span v-else class="text-sm text-muted">—</span>
                  <ApplicationRouteSummary
                    :application="canEditWorkspace ? appDetails[row.id] : undefined"
                    :shared="row.summary.shared"
                  />
                </div>
                <span
                  class="application-status"
                  :data-tone="applicationCheckingId === row.id ? 'neutral' : stateTone(row.summary)"
                  :role="applicationCheckingId === row.id ? 'status' : undefined"
                >
                  {{
                    row.runner === 'legacy-ssh'
                      ? t('Unavailable')
                      : applicationCheckingId === row.id
                        ? t('Checking connection…')
                        : stateLabel(row.summary)
                  }}
                </span>
                <div class="application-row-actions">
                  <BaseButton
                    v-if="
                      canEditWorkspace &&
                      !row.summary.shared &&
                      connectionState(row.summary) === 'failed'
                    "
                    size="sm"
                    variant="secondary"
                    :disabled="!!applicationBusyId || !applicationType(row.summary)"
                    :loading="applicationCheckingId === row.id"
                    @click="
                      hostKeyFailures.has(row.id)
                        ? editApplication(row.summary)
                        : checkApplication(row.summary)
                    "
                    >{{
                      t(hostKeyFailures.has(row.id) ? 'Review host key change' : 'Retry connection')
                    }}</BaseButton
                  >
                  <BaseButton
                    v-if="connectionCommand(row.summary)"
                    size="sm"
                    variant="secondary"
                    class="catalog-copy"
                    :aria-label="
                      t('Copy connection command for {application}', { application: row.name })
                    "
                    @click="copyConnectionCommand(row.summary)"
                  >
                    <BaseIcon
                      :name="copyFeedback?.id === row.id && copyFeedback.copied ? 'check' : 'copy'"
                      :size="14"
                    />
                    {{
                      t(
                        copyFeedback?.id === row.id && copyFeedback.copied
                          ? 'Copied'
                          : 'Copy command',
                      )
                    }}
                  </BaseButton>
                  <BaseButton
                    v-if="connectionCommand(row.summary)"
                    size="sm"
                    variant="ghost"
                    class="catalog-terminal-toggle"
                    :aria-expanded="expandedCommandId === row.id"
                    :aria-controls="`connection-command-${row.id}`"
                    @click="expandedCommandId = expandedCommandId === row.id ? null : row.id"
                  >
                    <BaseIcon name="terminal" :size="16" />{{
                      t(expandedCommandId === row.id ? 'Hide command' : 'View command')
                    }}
                  </BaseButton>
                  <BasePopover
                    v-if="canEditWorkspace || ownsApplication(row)"
                    class="catalog-more"
                    :label="t('More actions for {application}', { application: row.name })"
                    align="end"
                    size="sm"
                    :disabled="!!applicationBusyId"
                  >
                    <template #trigger><BaseIcon name="more" :size="18" /></template>
                    <template #default="{ close }">
                      <div class="grid gap-1" @click="close(true)">
                        <BaseButton
                          v-if="!row.summary.shared && applicationType(row.summary)"
                          size="sm"
                          variant="ghost"
                          class="justify-start"
                          @click="editApplication(row.summary)"
                          ><BaseIcon name="settings" :size="15" />{{ t('Edit') }}</BaseButton
                        >
                        <BaseButton
                          v-if="canDuplicate(row)"
                          size="sm"
                          variant="ghost"
                          class="justify-start"
                          :disabled="duplicateBusy"
                          @click="duplicateApplication(row)"
                          ><BaseIcon name="copy" :size="15" />{{ t('Duplicate') }}</BaseButton
                        >
                        <BaseButton
                          v-if="ownsApplication(row)"
                          size="sm"
                          variant="ghost"
                          class="justify-start"
                          @click="openApplicationShare(row)"
                          ><BaseIcon name="share" :size="15" />{{ t('Share') }}</BaseButton
                        >
                        <BaseButton
                          v-if="!row.summary.shared && applicationType(row.summary)"
                          size="sm"
                          variant="ghost"
                          class="justify-start"
                          @click="checkApplication(row.summary)"
                          ><BaseIcon name="refresh" :size="15" />{{
                            t('Connection check')
                          }}</BaseButton
                        >
                        <BaseButton
                          v-if="!row.summary.shared"
                          size="sm"
                          variant="ghost"
                          class="justify-start"
                          @click="toggleApplication(row.summary)"
                          >{{ t(row.summary.policy.enabled ? 'Disable' : 'Enable') }}</BaseButton
                        >
                        <BaseButton
                          v-if="!row.summary.shared"
                          size="sm"
                          variant="ghost"
                          class="justify-start"
                          @click="openMove(row)"
                          >{{ t('Move to group') }}</BaseButton
                        >
                        <BaseButton
                          size="sm"
                          variant="danger"
                          class="mt-1 justify-start border-t border-line"
                          @click="removeApplication(row.summary)"
                          ><BaseIcon name="trash" :size="15" />{{
                            t(row.summary.shared ? 'Remove from space' : 'Delete')
                          }}</BaseButton
                        >
                      </div>
                    </template>
                  </BasePopover>
                </div>
                <div
                  v-if="connectionCommand(row.summary)"
                  v-show="expandedCommandId === row.id"
                  :id="`connection-command-${row.id}`"
                  class="application-command-body application-card-detail"
                >
                  <span class="application-command-label"
                    ><BaseIcon name="terminal" :size="15" />{{ t('Run in a terminal') }}</span
                  >
                  <code><BaseIdentifier :value="connectionCommand(row.summary)" /></code>
                </div>
                <p
                  v-if="copyFeedback?.id === row.id"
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
                <BaseFeedback
                  v-if="failureMessage(row.summary)"
                  class="application-card-detail"
                  tone="danger"
                  :diagnostic="failureMessage(row.summary)"
                />
                <p
                  v-if="row.runner === 'legacy-ssh'"
                  class="application-card-detail text-sm text-danger"
                >
                  {{ t('Connection details are unavailable. Refresh to retry.') }}
                </p>
              </div>
              <BaseButton
                v-if="row.ssh && !row.summary.shared && canEditWorkspace"
                class="mt-2"
                size="sm"
                variant="ghost"
                @click="openMove(row)"
                >{{ t('Move to group') }}</BaseButton
              >
              <BaseButton
                v-if="row.runner === 'legacy-ssh' && row.summary.shared && canEditWorkspace"
                class="mt-2"
                size="sm"
                variant="ghost"
                @click="removeApplication(row.summary)"
                >{{ t('Remove from space') }}</BaseButton
              >
            </li>
          </ul>
        </div>
      </section>
    </div>
    <SshApplicationModal
      v-if="currentWorkspace && editing"
      v-model="editorOpen"
      :workspace="currentWorkspace"
      :target="editing"
      :expected-version="editing.console_state.version"
      @saved="saved"
    />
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
    <BaseModal v-model="detailOpen" :title="selected?.name || t('SSH connection')" size="2xl"
      ><div v-if="selected" class="grid gap-5">
        <p class="text-xs text-muted">{{ phase(selected) }} · {{ checkLabel(selected) }}</p>
        <p class="break-all font-mono text-sm">
          {{ selected.user }}@{{ selected.host }}:{{ selected.port }}
        </p>
        <p class="text-sm">
          {{ t('Credential') }} ·
          {{ credentials[selected.credential_ref] || selected.credential_ref }}
        </p>
        <p
          v-if="
            selected.console_state.error && selected.console_state.error !== checkFeedback?.text
          "
          role="alert"
          class="rounded-lg bg-danger/10 p-3 text-sm text-danger"
        >
          {{ t(selected.console_state.error) }}
        </p>
        <p class="text-xs text-muted">
          {{
            t('SSH commands use the remote account permissions and may change files or services.')
          }}
        </p>
        <div class="flex flex-wrap gap-2">
          <BaseButton
            v-if="
              ownsWorkspace &&
              selected.console_state.phase === 'ready' &&
              selected.console_state.check_status === 'passed'
            "
            @click="authorize(selected)"
            >{{ t('Authorize Agent') }}</BaseButton
          ><BaseButton
            variant="secondary"
            :loading="checkingId === selected.id"
            :disabled="!!busyId"
            v-if="canEditWorkspace"
            @click="check(selected)"
            >{{
              checkingId === selected.id
                ? t('Checking…')
                : selected.console_state.check_status === 'passed'
                  ? t('Re-check connection')
                  : t('Check connection')
            }}</BaseButton
          ><BaseButton
            variant="secondary"
            :disabled="!!busyId"
            v-if="canEditWorkspace"
            @click="edit(selected)"
            >{{ t('Edit application') }}</BaseButton
          >
        </div>
        <!-- The dialog stays open while checking, so the outcome belongs here. -->
        <p
          v-if="checkingId === selected.id"
          role="status"
          class="flex items-center gap-2 rounded-lg bg-surface-2 p-3 text-xs text-muted"
        >
          <BaseIcon name="refresh" :size="13" class="animate-spin" />
          {{ t('Checking the connection. This can take a few seconds.') }}
        </p>
        <p
          v-else-if="checkFeedback && checkFeedback.tone === 'ok'"
          role="status"
          class="flex items-start gap-2 rounded-lg bg-success/10 p-3 text-xs text-ok"
        >
          <BaseIcon name="check" :size="14" class="mt-0.5" />{{ t(checkFeedback.text) }}
        </p>
        <p
          v-else-if="checkFeedback && checkFeedback.tone === 'danger'"
          role="alert"
          class="flex items-start gap-2 rounded-lg bg-danger/10 p-3 text-xs text-danger"
        >
          <BaseIcon name="shield" :size="14" class="mt-0.5" />{{ t(checkFeedback.text) }}
        </p>
        <p v-if="selected.console_state.checked_at" class="text-xs text-muted">
          {{ t('Last check') }} ·
          {{ formatDateTime(new Date(selected.console_state.checked_at * 1000).toISOString()) }}
        </p>
        <p v-if="error" role="alert" class="text-sm text-danger">{{ error }}</p>
        <details v-if="canEditWorkspace" class="rounded-lg border border-line p-4">
          <summary class="cursor-pointer text-xs text-muted">
            {{ t('Host trust and maintenance') }}
          </summary>
          <p class="my-4 break-all font-mono text-xs">
            {{ selected.console_state.fingerprint || t('Not recorded yet') }}
          </p>
          <div class="flex flex-wrap gap-2">
            <BaseButton variant="secondary" :disabled="!!busyId" @click="confirm('trust')">{{
              t('Update host trust')
            }}</BaseButton
            ><BaseButton variant="danger" :disabled="!!busyId" @click="confirm('delete')">{{
              t('Delete application')
            }}</BaseButton>
          </div>
        </details>
      </div></BaseModal
    >
    <BaseModal
      v-model="confirmOpen"
      :title="
        t(
          confirmAction === 'delete'
            ? 'Delete application'
            : confirmAction === 'trust'
              ? 'Update host trust'
              : 'Confirm restoration',
        )
      "
      ><template v-if="selected"
        ><p class="mb-3 break-all text-sm">
          {{ selected.name }} · {{ selected.user }}@{{ selected.host }}
        </p>
        <p class="text-sm text-muted">
          {{
            t(
              confirmAction === 'delete'
                ? 'Deleting this application removes its access entry. Credentials remain in the library.'
                : 'Confirm you have verified this server was reinstalled or its key was changed. The new key will be recorded and the connection checked. Access resumes after the connection check.',
            )
          }}
        </p></template
      ><template #footer
        ><BaseButton variant="secondary" @click="confirmOpen = false">{{ t('Cancel') }}</BaseButton
        ><BaseButton :loading="!!busyId" @click="finishConfirmation">{{
          t('Confirm')
        }}</BaseButton></template
      ></BaseModal
    >
    <BaseModal
      v-if="currentWorkspace"
      v-model="groupDialogOpen"
      :title="
        t(
          groupDialogMode === 'create'
            ? 'New group'
            : groupDialogMode === 'rename'
              ? 'Rename group'
              : 'Delete group',
        )
      "
      size="sm"
      ><div class="grid gap-4">
        <template v-if="groupDialogMode === 'delete'">
          <p class="text-sm">{{ groupTarget?.name }}</p>
          <p class="text-sm text-muted">
            {{ t('Deleting a group keeps its applications; they become ungrouped.') }}
          </p>
        </template>
        <BaseInput
          v-else
          v-model="groupName"
          :label="t('Group name')"
          :required="true"
          @keyup.enter="submitGroupDialog"
        />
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
  </div>
</template>
