<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { currentWorkspace, workspaceState } from '../../app/workspace'
import {
  api,
  ApiError,
  type MysqlTarget,
  type RedisTarget,
  type SshConnectionProposal,
  type SshConsoleApplication,
  type SshConsoleState,
  type SshTarget,
} from '../../lib/api'
import { t, formatDateTime } from '../../lib/i18n'
import { canEditWorkspace, ownsWorkspace } from '../../app/workspace'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import SshApplicationModal from './SshApplicationModal.vue'
import SshConnectionProposalModal from './SshConnectionProposalModal.vue'
import DatabaseApplicationModal from './DatabaseApplicationModal.vue'
import DatabaseApplicationDetailModal from './DatabaseApplicationDetailModal.vue'
const router = useRouter(),
  route = useRoute()
const applications = ref<SshConsoleApplication[]>([])
const mysqlApps = ref<MysqlTarget[]>([])
const redisApps = ref<RedisTarget[]>([])
const credentials = ref<Record<string, string>>({})
const proposals = ref<SshConnectionProposal[]>([])
const memberNames = ref<Record<string, string>>({})
const query = ref(''),
  error = ref(''),
  notice = ref(''),
  proposalNote = ref('')
const loading = ref(false),
  busyId = ref(''),
  checkingId = ref('')
const selectedId = ref<string | null>(null),
  editId = ref<string | null>(null)
const checkFeedback = ref<{ tone: 'ok' | 'danger'; text: string } | null>(null)
const editorOpen = ref(false),
  confirmOpen = ref(false),
  proposalOpen = ref(false)
const dbEditorOpen = ref(false)
const dbKind = ref<'mysql' | 'redis'>('mysql')
const dbDetailOpen = ref(false)
const dbDetail = ref<{ kind: 'mysql' | 'redis'; target: MysqlTarget | RedisTarget } | null>(null)
const proposalTarget = ref<SshConsoleApplication | null>(null)
const confirmAction = ref<'delete' | 'trust' | 'restore'>('delete')
const selected = computed(() => applications.value.find((a) => a.id === selectedId.value))
// A result message belongs to the application that produced it.
watch(selectedId, () => {
  checkFeedback.value = null
})
const editing = computed(() => applications.value.find((a) => a.id === editId.value))
const selectedProposal = computed(() =>
  proposals.value.find((p) => p.target_id === selected.value?.id),
)
const pendingByTarget = computed(() =>
  Object.fromEntries(
    proposals.value.filter((p) => p.status === 'pending').map((p) => [p.target_id, p] as const),
  ),
)
const detailOpen = computed({
  get: () => Boolean(selected.value),
  set: (value) => {
    if (!value) selectedId.value = null
  },
})
const filtered = computed(() =>
  applications.value.filter((a) =>
    [a.name, a.description || '', a.host, a.user]
      .join(' ')
      .toLowerCase()
      .includes(query.value.trim().toLowerCase()),
  ),
)
function matchesQuery(values: string[]) {
  return values.join(' ').toLowerCase().includes(query.value.trim().toLowerCase())
}
const filteredMysql = computed(() =>
  mysqlApps.value.filter((app) =>
    matchesQuery([
      app.name,
      app.connection.endpoint.host,
      String(app.connection.endpoint.port),
      app.connection.database,
      app.credential_ref,
    ]),
  ),
)
const filteredRedis = computed(() =>
  redisApps.value.filter((app) =>
    matchesQuery([
      app.name,
      app.connection.endpoint.host,
      String(app.connection.endpoint.port),
      app.connection.key_prefix,
      app.credential_ref,
    ]),
  ),
)
const totalFiltered = computed(
  () => filtered.value.length + filteredMysql.value.length + filteredRedis.value.length,
)
const totalApplications = computed(
  () => applications.value.length + mysqlApps.value.length + redisApps.value.length,
)
let generation = 0
let requestVersion = 0
async function load() {
  const workspace = currentWorkspace.value,
    version = ++generation
  if (!workspace) {
    applications.value = []
    return
  }
  loading.value = true
  error.value = ''
  try {
    const [apps, creds, pending, members, mysql, redis] = await Promise.all([
      api.listSshConsoleApplications(workspace.slug),
      api.listCredentials(workspace.slug),
      api.listSshConnectionProposals(workspace.slug),
      api.listWorkspaceMembers(workspace.slug),
      api.listMysqlTargets(workspace.slug),
      api.listRedisTargets(workspace.slug),
    ])
    if (version !== generation) return
    applications.value = apps
    mysqlApps.value = mysql
    redisApps.value = redis
    credentials.value = Object.fromEntries(
      creds.flatMap((c) => [
        [c.id, c.name],
        ['cred_' + c.id, c.name],
      ]),
    )
    proposals.value = pending.proposals
    memberNames.value = Object.fromEntries(members.map((m) => [m.user.id, m.user.display_name]))
    if (
      typeof route.query.application === 'string' &&
      apps.some((a) => a.id === route.query.application)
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
    applications.value = []
    mysqlApps.value = []
    redisApps.value = []
    credentials.value = {}
    proposals.value = []
    memberNames.value = {}
    selectedId.value = null
    editId.value = null
    editorOpen.value = false
    confirmOpen.value = false
    proposalOpen.value = false
    proposalTarget.value = null
    proposalNote.value = ''
    busyId.value = ''
    query.value = ''
    notice.value = ''
    void load()
  },
  { immediate: true, flush: 'sync' },
)
watch(
  () => route.query.application,
  (value) => {
    if (typeof value === 'string' && applications.value.some((a) => a.id === value))
      selectedId.value = value
  },
)
watch(selectedId, () => {
  proposalNote.value = ''
})
onBeforeUnmount(() => {
  generation++
  requestVersion++
})
function phase(app: SshConsoleApplication) {
  return t(
    app.console_state.phase === 'draft'
      ? 'Draft'
      : app.console_state.phase === 'review'
        ? 'Review required'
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
function openDbCreate(kind: 'mysql' | 'redis') {
  dbKind.value = kind
  dbEditorOpen.value = true
}
function openDbDetail(kind: 'mysql' | 'redis', target: MysqlTarget | RedisTarget) {
  dbDetail.value = { kind, target }
  dbDetailOpen.value = true
}
async function dbSaved() {
  notice.value = t('Application created and enabled.')
  await load()
}
function create() {
  if (busyId.value) return
  editId.value = null
  selectedId.value = null
  editorOpen.value = true
}
function edit(app: SshConsoleApplication) {
  editId.value = app.id
  selectedId.value = null
  editorOpen.value = true
}
// Update only the application the request touched. Reloading the list would
// flash skeletons behind the still-open dialog and refetch unrelated data.
function patchConsoleState(id: string, state: SshConsoleState) {
  applications.value = applications.value.map((item) =>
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
    const text =
      result.error ||
      t(
        result.phase === 'review'
          ? 'Connection verified. Confirm restoration of existing Agent access.'
          : result.phase === 'draft'
            ? 'Connection verified. You can now authorize an Agent.'
            : 'Connection verified.',
      )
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
  const app = applications.value.find((a) => a.id === target.id)
  if (app) await check(app)
}
function confirm(action: 'delete' | 'trust' | 'restore') {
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
      applications.value = applications.value.filter((item) => item.id !== app.id)
      notice.value = t('Application deleted. Its credentials remain in the library.')
      return
    }
    const restored = await api.restoreSshAccess(
      workspace.slug,
      app.name,
      app.console_state.version,
    )
    if (version !== generation) return
    patchConsoleState(app.id, restored)
    notice.value = t('Agent access restored. Existing MCP configuration can be reused.')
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
function propose(app: SshConsoleApplication) {
  if (busyId.value) return
  proposalTarget.value = app
  proposalOpen.value = true
}
async function proposalSubmitted() {
  notice.value = t('Connection change submitted for owner approval.')
  await load()
}
async function decideProposal(
  proposal: SshConnectionProposal,
  action: 'approve' | 'reject' | 'cancel',
) {
  const workspace = currentWorkspace.value
  if (!workspace || busyId.value) return
  busyId.value = proposal.target_id
  error.value = ''
  const note = proposalNote.value.trim() || undefined
  try {
    if (action === 'approve') {
      const result = await api.approveSshConnectionProposal(workspace.slug, proposal.id, note)
      notice.value = t(
        result.console_state.check_status === 'passed'
          ? 'Connection change approved and verified. Confirm restoration when ready.'
          : 'Connection change approved. The connection check did not pass; Agent access remains paused.',
      )
    } else if (action === 'reject') {
      await api.rejectSshConnectionProposal(workspace.slug, proposal.id, note)
      notice.value = t('Connection change rejected.')
    } else {
      await api.cancelSshConnectionProposal(workspace.slug, proposal.id, note)
      notice.value = t('Connection change request cancelled.')
    }
    proposalNote.value = ''
    await load()
  } catch (cause) {
    error.value =
      cause instanceof ApiError ? cause.message : t('Unable to update the connection change.')
  } finally {
    busyId.value = ''
  }
}
function proposerName(proposal: SshConnectionProposal) {
  return memberNames.value[proposal.created_by] || t('Workspace member')
}
function proposalStatus(proposal: SshConnectionProposal) {
  return t(
    proposal.status === 'pending'
      ? 'Awaiting owner approval'
      : proposal.status === 'approved'
        ? 'Approved'
        : proposal.status === 'rejected'
          ? 'Rejected'
          : 'Cancelled',
  )
}
function routeSummary(proposal: SshConnectionProposal) {
  const parts: string[] = []
  if (proposal.proposed.connection_route.proxy) parts.push(t('Proxy'))
  const jumps = proposal.proposed.connection_route.jump_hosts.length
  if (jumps) parts.push(t('{count} SSH jumps', { count: jumps }))
  return parts.join(' · ')
}
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Applications')"
      :description="t('Manage SSH, MySQL and Redis applications and the access granted to Agents.')"
      :eyebrow="t('Your applications')"
      ><template #actions
        ><BaseButton variant="secondary" :loading="loading" :disabled="!!busyId" @click="load"
          ><BaseIcon name="refresh" :size="16" />{{ t('Refresh') }}</BaseButton
        ><div class="flex flex-wrap items-center gap-2">
          <BaseButton
            v-if="currentWorkspace && canEditWorkspace"
            :disabled="!!busyId"
            @click="create"
            ><BaseIcon name="plus" :size="16" />{{ t('New SSH application') }}</BaseButton
          ><BaseButton
            v-if="currentWorkspace && canEditWorkspace"
            variant="secondary"
            :disabled="!!busyId"
            @click="openDbCreate('mysql')"
            ><BaseIcon name="plus" :size="16" />{{ t('New MySQL application') }}</BaseButton
          ><BaseButton
            v-if="currentWorkspace && canEditWorkspace"
            variant="secondary"
            :disabled="!!busyId"
            @click="openDbCreate('redis')"
            ><BaseIcon name="plus" :size="16" />{{ t('New Redis application') }}</BaseButton
          >
        </div></template
      ></BasePageHeader
    >
    <p
      v-if="notice"
      role="status"
      class="mb-5 rounded-lg border border-line bg-accent-dim p-3 text-sm"
    >
      {{ notice }}
    </p>
    <p
      v-if="error || workspaceState.error"
      role="alert"
      class="mb-5 rounded-lg bg-danger/10 p-3 text-sm text-danger"
    >
      {{ error || workspaceState.error }}
    </p>
    <div class="mb-6 flex flex-wrap items-center gap-3">
      <input
        v-model="query"
        type="search"
        :aria-label="t('Search applications')"
        :placeholder="t('Search by name or address…')"
        class="base-input w-full rounded-lg border border-line bg-surface-1 p-3 text-xs sm:max-w-sm"
      /><span class="shrink-0 text-xs text-muted">{{
        t('{count} applications', { count: filtered.length })
      }}</span>
    </div>
    <div v-if="loading || workspaceState.loading" class="card-grid">
      <BaseSkeleton
        v-for="i in 3"
        :key="i"
        class="base-card p-6"
        :lines="4"
        :label="t('Loading applications')"
      />
    </div>
    <EmptyState
      v-else-if="!currentWorkspace"
      :title="t('No workspace yet')"
      :hint="t('Create a workspace in settings to get started.')"
      ><RouterLink to="/workspaces" class="text-accent">{{
        t('Workspaces')
      }}</RouterLink></EmptyState
    >
    <EmptyState
      v-else-if="!totalApplications"
      :title="t('No applications yet')"
      :hint="t('Add an SSH, MySQL or Redis connection and grant access.')"
      ><div v-if="canEditWorkspace" class="mt-4 flex flex-wrap justify-center gap-2">
        <BaseButton @click="create">{{ t('New SSH application') }}</BaseButton>
        <BaseButton variant="secondary" @click="openDbCreate('mysql')">{{
          t('New MySQL application')
        }}</BaseButton>
        <BaseButton variant="secondary" @click="openDbCreate('redis')">{{
          t('New Redis application')
        }}</BaseButton>
      </div></EmptyState
    >
    <EmptyState
      v-else-if="!totalFiltered"
      :title="t('No matching applications')"
      :hint="t('Adjust the search to find another application.')"
    />
    <ul
      v-else
      class="card-grid"
      :aria-label="t('Saved applications')"
    >
      <li v-for="app in filtered" :key="app.id">
        <button class="application-card" @click="selectedId = app.id">
          <span class="flex items-start justify-between gap-3">
            <span
              class="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-accent-dim font-mono font-semibold text-accent"
              >&gt;_</span
            ><span class="flex flex-wrap items-center justify-end gap-1"
              ><span
                v-if="pendingByTarget[app.id]"
                class="rounded-md bg-accent-dim px-2 py-1 text-[10px] font-semibold text-accent"
                >{{ t('Change pending') }}</span
              ><span
                v-if="pendingByTarget[app.id] || app.console_state.phase === 'review'"
                class="rounded-md bg-surface-2 px-2 py-1 text-[10px] font-semibold"
                :class="app.console_state.phase === 'review' ? 'text-danger' : 'text-muted'"
                >{{ phase(app) }}</span
              ></span
            >
          </span>
          <h2 class="mt-4 break-words text-base font-semibold">{{ app.name }}</h2>
          <p v-if="app.description" class="mt-1 line-clamp-2 text-xs text-muted">
            {{ app.description }}
          </p>
          <p class="mt-3 break-all font-mono text-xs text-muted">
            {{ app.user }}@{{ app.host }}:{{ app.port }}
          </p>
          <p class="mt-2 break-words text-xs text-muted">
            {{ t('Credential') }} ·
            {{ credentials[app.credential_ref] || t('Configured external credential') }}
          </p>
          <p v-if="app.console_state.error" class="mt-3 text-xs text-danger">
            {{ app.console_state.error }}
          </p>
          <span
            class="mt-auto flex items-center justify-between gap-3 border-t border-line pt-4 text-xs"
            ><span class="inline-flex items-center gap-1.5 text-muted">{{ checkLabel(app) }}</span
            ><span class="text-accent">{{ t('Manage application') }} ↗</span></span
          >
        </button>
      </li>
      <li v-for="app in filteredMysql" :key="'mysql-' + app.id">
        <button class="application-card" @click="openDbDetail('mysql', app)">
          <span class="flex items-start justify-between gap-3">
            <span
              class="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-accent-dim font-mono text-[11px] font-semibold text-accent"
              >DB</span
            ><span
              class="rounded-md px-2 py-1 text-[10px] font-semibold"
              :class="app.policy.enabled ? 'bg-accent-dim text-accent' : 'bg-surface-2 text-muted'"
              >{{ app.policy.enabled ? t('Enabled') : t('Disabled') }}</span
            >
          </span>
          <h2 class="mt-4 break-words text-base font-semibold">{{ app.name }}</h2>
          <p class="mt-3 break-all font-mono text-xs text-muted">
            {{ app.connection.endpoint.host }}:{{ app.connection.endpoint.port }}
          </p>
          <p class="mt-2 break-words text-xs text-muted">
            {{ app.connection.database }} ·
            {{ credentials[app.credential_ref] || app.credential_ref }}
          </p>
          <span
            class="mt-auto flex items-center justify-between gap-3 border-t border-line pt-4 text-xs"
            ><span class="inline-flex items-center gap-1.5 text-muted">{{ t('MySQL') }}</span
            ><span class="text-accent">{{ t('Manage application') }} ↗</span></span
          >
        </button>
      </li>
      <li v-for="app in filteredRedis" :key="'redis-' + app.id">
        <button class="application-card" @click="openDbDetail('redis', app)">
          <span class="flex items-start justify-between gap-3">
            <span
              class="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-accent-dim font-mono text-[11px] font-semibold text-accent"
              >KV</span
            ><span
              class="rounded-md px-2 py-1 text-[10px] font-semibold"
              :class="app.policy.enabled ? 'bg-accent-dim text-accent' : 'bg-surface-2 text-muted'"
              >{{ app.policy.enabled ? t('Enabled') : t('Disabled') }}</span
            >
          </span>
          <h2 class="mt-4 break-words text-base font-semibold">{{ app.name }}</h2>
          <p class="mt-3 break-all font-mono text-xs text-muted">
            {{ app.connection.endpoint.host }}:{{ app.connection.endpoint.port }}
          </p>
          <p class="mt-2 break-words text-xs text-muted">
            {{ app.connection.key_prefix }} ·
            {{ credentials[app.credential_ref] || app.credential_ref }}
          </p>
          <span
            class="mt-auto flex items-center justify-between gap-3 border-t border-line pt-4 text-xs"
            ><span class="inline-flex items-center gap-1.5 text-muted">{{ t('Redis') }}</span
            ><span class="text-accent">{{ t('Manage application') }} ↗</span></span
          >
        </button>
      </li>
    </ul>
    <SshApplicationModal
      v-if="currentWorkspace"
      v-model="editorOpen"
      :workspace="currentWorkspace"
      :target="editing"
      :expected-version="editing?.console_state.version"
      @saved="saved"
    />
    <SshConnectionProposalModal
      v-if="currentWorkspace"
      v-model="proposalOpen"
      :workspace="currentWorkspace"
      :target="proposalTarget"
      @submitted="proposalSubmitted"
    />
    <DatabaseApplicationModal
      v-if="currentWorkspace"
      v-model="dbEditorOpen"
      :workspace="currentWorkspace"
      :kind="dbKind"
      @saved="dbSaved"
    />
    <DatabaseApplicationDetailModal
      v-if="currentWorkspace"
      v-model="dbDetailOpen"
      :workspace="currentWorkspace"
      :kind="dbDetail?.kind || 'mysql'"
      :target="dbDetail?.target || null"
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
            selected.console_state.error &&
            selected.console_state.error !== checkFeedback?.text
          "
          role="alert"
          class="rounded-lg bg-danger/10 p-3 text-sm text-danger"
        >
          {{ selected.console_state.error }}
        </p>
        <p v-if="pendingByTarget[selected.id]" class="rounded-lg bg-accent-dim p-3 text-xs">
          {{
            t(
              'A connection change is awaiting owner approval. The current connection remains active until approval.',
            )
          }}
        </p>
        <p
          v-if="ownsWorkspace && selected.console_state.phase === 'review'"
          class="rounded-lg bg-surface-2 p-3 text-xs text-muted"
        >
          {{
            t(
              'New Agent calls are paused. Verify this connection, then confirm restoration of access.',
            )
          }}
        </p>
        <p v-else-if="selected.console_state.phase === 'draft'" class="text-xs text-muted">
          {{ t('This draft is saved. Verify the connection before granting Agent access.') }}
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
            v-if="ownsWorkspace && selected.console_state.phase === 'review'"
            :disabled="selected.console_state.check_status !== 'passed' || !!busyId"
            @click="confirm('restore')"
            >{{ t('Confirm restoration') }}</BaseButton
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
          ><BaseButton
            variant="secondary"
            :disabled="!!busyId || Boolean(pendingByTarget[selected.id])"
            v-if="canEditWorkspace && !ownsWorkspace"
            @click="propose(selected)"
            >{{ t('Propose connection change') }}</BaseButton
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
          class="flex items-start gap-2 rounded-lg bg-ok/10 p-3 text-xs text-ok"
        >
          <BaseIcon name="check" :size="14" class="mt-0.5" />{{ checkFeedback.text }}
        </p>
        <p
          v-else-if="checkFeedback && checkFeedback.tone === 'danger'"
          role="alert"
          class="flex items-start gap-2 rounded-lg bg-danger/10 p-3 text-xs text-danger"
        >
          <BaseIcon name="shield" :size="14" class="mt-0.5" />{{ checkFeedback.text }}
        </p>
        <section
          v-if="selectedProposal"
          class="grid gap-3 rounded-lg border border-line p-4"
          :aria-label="t('Connection change request')"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h3 class="text-sm font-semibold">{{ t('Connection change request') }}</h3>
            <span
              class="rounded-md bg-surface-2 px-2 py-1 text-[10px] font-semibold"
              :class="selectedProposal.status === 'pending' ? 'text-accent' : 'text-muted'"
              >{{ proposalStatus(selectedProposal) }}</span
            >
          </div>
          <p class="text-xs text-muted">
            {{ proposerName(selectedProposal) }} ·
            {{ formatDateTime(new Date(selectedProposal.created_at * 1000).toISOString()) }}
          </p>
          <dl class="grid gap-2 text-xs sm:grid-cols-2">
            <div>
              <dt class="text-muted">{{ t('Host') }}</dt>
              <dd class="break-all font-mono">
                {{ selectedProposal.base.host }} → {{ selectedProposal.proposed.host }}
              </dd>
            </div>
            <div>
              <dt class="text-muted">{{ t('Port') }}</dt>
              <dd class="font-mono">
                {{ selectedProposal.base.port }} → {{ selectedProposal.proposed.port }}
              </dd>
            </div>
            <div>
              <dt class="text-muted">{{ t('SSH Account') }}</dt>
              <dd class="break-all font-mono">
                {{ selectedProposal.base.user }} → {{ selectedProposal.proposed.user }}
              </dd>
            </div>
            <div>
              <dt class="text-muted">{{ t('Credential') }}</dt>
              <dd class="break-all">
                {{
                  credentials[selectedProposal.proposed.credential_ref] ||
                  selectedProposal.proposed.credential_ref
                }}
              </dd>
            </div>
            <div v-if="routeSummary(selectedProposal)">
              <dt class="text-muted">{{ t('Connection route') }}</dt>
              <dd>{{ routeSummary(selectedProposal) }}</dd>
            </div>
          </dl>
          <p v-if="selectedProposal.note" class="rounded-md bg-surface-2 p-3 text-xs">
            {{ selectedProposal.note }}
          </p>
          <template v-if="selectedProposal.status === 'pending'">
            <BaseTextarea
              v-if="ownsWorkspace"
              v-model="proposalNote"
              :label="t('Decision note (optional)')"
              :rows="2"
            />
            <div class="flex flex-wrap gap-2">
              <BaseButton
                v-if="ownsWorkspace"
                :disabled="!!busyId"
                @click="decideProposal(selectedProposal, 'approve')"
                >{{ t('Approve and check') }}</BaseButton
              ><BaseButton
                v-if="ownsWorkspace"
                variant="danger"
                :disabled="!!busyId"
                @click="decideProposal(selectedProposal, 'reject')"
                >{{ t('Reject') }}</BaseButton
              ><BaseButton
                v-if="!ownsWorkspace && canEditWorkspace"
                variant="secondary"
                :disabled="!!busyId"
                @click="decideProposal(selectedProposal, 'cancel')"
                >{{ t('Cancel request') }}</BaseButton
              >
            </div>
            <p v-if="ownsWorkspace" class="text-xs text-muted">
              {{
                t(
                  'Approving sends the selected credential to the proposed host and account, then checks the connection.',
                )
              }}
            </p>
          </template>
          <p v-else-if="selectedProposal.decision_note" class="text-xs text-muted">
            {{ selectedProposal.decision_note }}
          </p>
        </section>
        <p v-if="selected.console_state.checked_at" class="text-xs text-muted">
          {{ t('Last check') }} ·
          {{ formatDateTime(new Date(selected.console_state.checked_at * 1000).toISOString()) }}
        </p>
        <p v-if="error" role="alert" class="text-sm text-danger">{{ error }}</p>
        <details v-if="ownsWorkspace" class="rounded-lg border border-line p-4">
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
                : confirmAction === 'trust'
                  ? 'Confirm you have verified this server was reinstalled or its key was changed. The new key will be recorded and the connection checked. Existing access requires review.'
                  : 'Allow previously authorized Agents to use this host and account again. Revoked or expired Agent connections remain unavailable.',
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
  </div>
</template>
