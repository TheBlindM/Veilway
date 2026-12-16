<script setup lang="ts">
import { workspaceRoleLabel } from '../../lib/workspace-role'
import { t, formatDateTime } from '../../lib/i18n'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  api,
  describeApiError,
  type WorkspaceJoinRequest,
  type WorkspaceJoinSettings,
  type WorkspaceMember,
  type WorkspaceProfile,
  type WorkspaceRole,
} from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { refreshWorkspaces } from '../../app/workspace'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import EmptyState from '../../components/base/EmptyState.vue'

const props = defineProps<{
  slug: string
  modelValue: boolean
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', value: boolean): void
}>()

const open = computed({
  get: () => props.modelValue,
  set: (value: boolean) => emit('update:modelValue', value),
})

type Tab = 'basic' | 'members' | 'requests'
const tab = ref<Tab>('basic')
const members = ref<WorkspaceMember[]>([])
const requests = ref<WorkspaceJoinRequest[]>([])
const profile = ref<WorkspaceProfile>()
const settings = ref<WorkspaceJoinSettings>()
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const notice = ref('')

const name = ref('')
const description = ref('')
const linkTtl = ref('604800')
const inviteRole = ref<WorkspaceRole>('member')
const requireApproval = ref(false)
const discoverable = ref(false)
const memberLimit = ref(0)

const memberQuery = ref('')
const requestQuery = ref('')
const deciding = ref('')

const copied = ref('')
let loadGeneration = 0
let copyTimer: ReturnType<typeof setTimeout> | undefined

const currentUserId = computed(() => authState.user?.id || authState.user?.subject || '')
const isOwner = computed(() => {
  if (authState.mode === 'bootstrap') return true
  const me = members.value.find(
    (member) =>
      member.user.id === currentUserId.value || member.user.id === authState.user?.subject,
  )
  return me?.role === 'owner'
})
const handle = (username: string) => (username.includes('@') ? username : `@${username}`)
const canSave = computed(() => isOwner.value && tab.value === 'basic' && !loading.value)
const memberRoleOptions = computed(() => [
  { value: 'owner', label: workspaceRoleLabel('owner') },
  { value: 'editor', label: workspaceRoleLabel('editor') },
  { value: 'member', label: workspaceRoleLabel('member') },
])
const inviteRoleOptions = computed(() => [
  { value: 'member', label: t('Member — use applications') },
  { value: 'editor', label: t('Editor — add and edit applications') },
])
const linkTtlOptions = computed(() => [
  { value: '86400', label: t('1 day') },
  { value: '604800', label: t('7 days') },
  { value: '2592000', label: t('30 days') },
  { value: '0', label: t('Never expires') },
])
const codeExpired = computed(
  () =>
    !!settings.value?.invite_expires_at && settings.value.invite_expires_at * 1000 <= Date.now(),
)
const inviteLink = computed(() =>
  settings.value?.invite_code
    ? `${window.location.origin}/join?code=${encodeURIComponent(settings.value.invite_code)}`
    : '',
)
const limitReached = computed(
  () =>
    !!settings.value &&
    settings.value.member_limit > 0 &&
    members.value.length >= settings.value.member_limit,
)
const filteredMembers = computed(() => {
  const query = memberQuery.value.trim().toLowerCase()
  if (!query) return members.value
  return members.value.filter(
    (member) =>
      member.user.username.toLowerCase().includes(query) ||
      member.user.display_name.toLowerCase().includes(query),
  )
})
const filteredRequests = computed(() => {
  const query = requestQuery.value.trim().toLowerCase()
  if (!query) return requests.value
  return requests.value.filter(
    (request) =>
      request.user.username.toLowerCase().includes(query) ||
      request.user.display_name.toLowerCase().includes(query),
  )
})

function syncForms() {
  if (profile.value) {
    name.value = profile.value.display_name
    description.value = profile.value.description
  }
  if (settings.value) {
    linkTtl.value = String(settings.value.link_ttl_seconds)
    inviteRole.value = settings.value.invite_role === 'editor' ? 'editor' : 'member'
    requireApproval.value = settings.value.require_approval
    discoverable.value = settings.value.discoverable
    memberLimit.value = settings.value.member_limit
  }
}

watch(open, (value) => {
  loadGeneration++
  if (copyTimer) {
    clearTimeout(copyTimer)
    copyTimer = undefined
  }
  if (!value) return
  tab.value = 'basic'
  error.value = ''
  notice.value = ''
  memberQuery.value = ''
  requestQuery.value = ''
  copied.value = ''
  profile.value = undefined
  settings.value = undefined
  members.value = []
  requests.value = []
  void loadData()
})

onBeforeUnmount(() => {
  loadGeneration++
  if (copyTimer) clearTimeout(copyTimer)
})

async function loadData() {
  const slug = props.slug
  if (!slug || !open.value) return
  const version = ++loadGeneration
  loading.value = true
  error.value = ''
  try {
    const loadedMembers = await api.listWorkspaceMembers(slug)
    if (version !== loadGeneration) return
    members.value = loadedMembers
    if (!isOwner.value) {
      tab.value = 'members'
      return
    }
    const [storedProfile, storedSettings, pending] = await Promise.all([
      api.getWorkspaceProfile(slug),
      api.getJoinSettings(slug),
      api.listJoinRequests(slug).catch(() => []),
    ])
    if (version !== loadGeneration) return
    profile.value = storedProfile
    settings.value = storedSettings
    requests.value = pending
    syncForms()
  } catch (cause) {
    if (version === loadGeneration)
      error.value = describeApiError(cause, 'Failed to load shared space settings')
  } finally {
    if (version === loadGeneration) loading.value = false
  }
}

async function save() {
  if (!isOwner.value || !settings.value || saving.value) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    profile.value = await api.updateWorkspaceProfile(props.slug, {
      display_name: name.value.trim(),
      description: description.value.trim(),
    })
    // Only the profile fields may be refreshed here: syncing the whole form
    // would overwrite the joining-policy edits that this save must submit.
    name.value = profile.value.display_name
    description.value = profile.value.description
    settings.value = await api.updateJoinSettings(props.slug, {
      require_approval: requireApproval.value,
      discoverable: discoverable.value,
      member_limit: Math.max(0, Math.min(100_000, Math.trunc(Number(memberLimit.value) || 0))),
      link_ttl_seconds: Number(linkTtl.value),
      invite_role: inviteRole.value === 'editor' ? 'editor' : 'member',
      version: settings.value.version,
    })
    syncForms()
    await refreshWorkspaces()
    notice.value = t('Shared space settings saved')
  } catch (cause) {
    error.value = describeApiError(cause, 'Failed to save shared space settings')
  } finally {
    saving.value = false
  }
}

async function rotateCode() {
  if (!settings.value) return
  if (
    settings.value.invite_code &&
    !codeExpired.value &&
    !window.confirm(t('Generate a new code? The previous link stops working immediately.'))
  )
    return
  error.value = ''
  try {
    settings.value = await api.rotateInviteCode(props.slug)
    syncForms()
    copied.value = ''
  } catch (cause) {
    error.value = describeApiError(cause, 'Failed to generate an invite code')
  }
}

async function copyInviteLink() {
  if (!settings.value?.invite_code || codeExpired.value) await rotateCode()
  if (inviteLink.value) await copy(inviteLink.value, 'link')
}

async function copy(value: string, key: string) {
  if (!value) return
  try {
    await navigator.clipboard.writeText(value)
    copied.value = key
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      if (copied.value === key) copied.value = ''
      copyTimer = undefined
    }, 2500)
  } catch {
    /* clipboard might be restricted */
  }
}

async function changeRole(member: WorkspaceMember, newRole: WorkspaceRole) {
  if (member.role === newRole) return
  error.value = ''
  try {
    if (newRole === 'owner') {
      const owner = members.value.find((candidate) => candidate.user.id === currentUserId.value)
      if (
        !owner ||
        !window.confirm(
          t('Transfer workspace ownership to this member? You will become an editor.'),
        )
      )
        return
      await api.transferWorkspaceOwnership(
        props.slug,
        member.user.id,
        owner.version,
        member.version,
      )
      await loadData()
      await refreshWorkspaces()
      return
    }
    const updated = await api.updateWorkspaceMember(
      props.slug,
      member.user.id,
      newRole,
      member.version,
    )
    const index = members.value.findIndex((candidate) => candidate.user.id === member.user.id)
    if (index !== -1) members.value[index] = updated
  } catch (cause) {
    error.value = describeApiError(cause, 'Failed to update the member role')
    await loadData()
  }
}

async function removeMember(member: WorkspaceMember) {
  if (
    !window.confirm(
      t('Remove {name} from workspace?', {
        name: member.user.display_name || member.user.username,
      }),
    )
  )
    return
  error.value = ''
  try {
    await api.removeWorkspaceMember(props.slug, member.user.id, member.version)
    await loadData()
  } catch (cause) {
    error.value = describeApiError(cause, 'Failed to remove the member')
  }
}

async function decide(request: WorkspaceJoinRequest, approve: boolean) {
  if (deciding.value) return
  deciding.value = request.id
  error.value = ''
  try {
    if (approve) await api.approveJoinRequest(props.slug, request.id)
    else await api.rejectJoinRequest(props.slug, request.id)
    await loadData()
    if (approve) await refreshWorkspaces()
  } catch (cause) {
    error.value = describeApiError(cause, 'Failed to review the request')
  } finally {
    deciding.value = ''
  }
}
</script>

<template>
  <BaseModal v-model="open" size="4xl" close-icon :title="t('Shared space settings')">
    <div class="flex min-h-[520px] flex-col gap-6 sm:flex-row">
      <aside class="shrink-0 sm:w-44 sm:border-r sm:border-line sm:pr-3">
        <template v-if="isOwner">
          <button
            type="button"
            class="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-sm transition"
            :class="
              tab === 'basic'
                ? 'bg-accent-dim font-medium text-accent'
                : 'text-muted hover:bg-surface-2 hover:text-ink'
            "
            @click="tab = 'basic'"
          >
            <BaseIcon name="layers" :size="15" />{{ t('Basic information') }}
          </button>
        </template>
        <p class="px-2 py-1 pt-4 text-xs font-semibold uppercase tracking-wider text-muted">
          {{ t('Members & collaboration') }}
        </p>
        <button
          type="button"
          class="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-sm transition"
          :class="
            tab === 'members'
              ? 'bg-accent-dim font-medium text-accent'
              : 'text-muted hover:bg-surface-2 hover:text-ink'
          "
          @click="tab = 'members'"
        >
          <span class="flex items-center gap-2"
            ><BaseIcon name="users" :size="15" />{{ t('Members') }}</span
          >
          <span class="rounded-full bg-surface-3 px-1.5 text-xs text-muted">{{
            members.length
          }}</span>
        </button>
        <button
          v-if="isOwner"
          type="button"
          class="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-sm transition"
          :class="
            tab === 'requests'
              ? 'bg-accent-dim font-medium text-accent'
              : 'text-muted hover:bg-surface-2 hover:text-ink'
          "
          @click="tab = 'requests'"
        >
          <span class="flex items-center gap-2"
            ><BaseIcon name="inbox" :size="15" />{{ t('Join requests') }}</span
          >
          <span class="rounded-full bg-surface-3 px-1.5 text-xs text-muted">{{
            requests.length
          }}</span>
        </button>
      </aside>

      <div class="min-w-0 flex-1 space-y-5">
        <p v-if="error" role="alert" class="rounded-md bg-danger/10 p-3 text-xs text-danger">
          {{ t(error) }}
        </p>
        <p v-if="notice" role="status" class="rounded-md bg-ok/10 p-3 text-xs text-ok">
          {{ t(notice) }}
        </p>

        <div v-if="loading" class="py-12 text-center text-xs text-muted">
          {{ t('Loading…') }}
        </div>

        <!-- Basic information -->
        <section v-else-if="tab === 'basic'" class="space-y-6">
          <div class="space-y-5">
            <div v-if="profile?.id" class="flex items-center gap-3">
              <BaseInput
                :model-value="profile.id"
                :aria-label="t('Space ID')"
                :label="t('Space ID')"
                readonly
                class="flex-1 font-mono"
              />
              <BaseButton
                variant="secondary"
                class="mt-5 shrink-0"
                :aria-label="t('Copy space ID')"
                @click="copy(profile.id, 'space-id')"
                >{{ copied === 'space-id' ? t('Copied') : t('Copy space ID') }}</BaseButton
              >
            </div>
            <BaseInput
              v-model="name"
              :aria-label="t('Workspace name')"
              :label="t('Workspace name')"
              maxlength="64"
              required
            />
            <div>
              <BaseTextarea
                v-model="description"
                :aria-label="t('Workspace description')"
                :label="t('Workspace description')"
                :rows="4"
                maxlength="500"
              />
              <p class="mt-1 text-right text-xs text-muted">{{ description.length }}/500</p>
            </div>
          </div>

          <div class="border-t border-line pt-5">
            <h3 class="section-title">{{ t('Invite members') }}</h3>
            <p class="mt-2 text-sm text-muted">
              {{ t('New members can use the applications in this space.') }}
            </p>
            <div class="mt-4 flex items-center gap-3">
              <BaseInput
                :model-value="inviteLink"
                :label="t('Invite link')"
                readonly
                class="flex-1"
                :placeholder="t('Copy a link to invite someone')"
              />
              <BaseButton class="mt-5 shrink-0" @click="copyInviteLink">{{
                copied === 'link' ? t('Copied') : t('Copy invite link')
              }}</BaseButton>
            </div>
            <p v-if="settings?.invite_expires_at && !codeExpired" class="mt-2 text-xs text-muted">
              {{
                t('Valid until {time}', {
                  time: formatDateTime(new Date(settings.invite_expires_at * 1000).toISOString()),
                })
              }}
            </p>
            <p v-if="codeExpired" class="mt-2 text-sm text-muted">
              {{ t('This invitation has expired. Copy a new link to invite someone.') }}
            </p>
            <details class="mt-5 rounded-lg border border-line p-4">
              <summary class="cursor-pointer text-sm text-muted">
                {{ t('Advanced invitation settings') }}
              </summary>
              <div class="mt-4 grid gap-4">
                <BaseSelect
                  v-model="inviteRole"
                  :label="t('Role on join')"
                  :options="inviteRoleOptions"
                />
                <BaseSelect
                  v-model="linkTtl"
                  :label="t('Invite link lifetime')"
                  :hint="t('Only affects new links.')"
                  :options="linkTtlOptions"
                />
                <BaseSwitch v-model="requireApproval" :label="t('Require approval')" />
                <BaseSwitch v-model="discoverable" :label="t('Discoverable')" />
                <BaseInput
                  v-model="memberLimit"
                  :label="t('Member limit')"
                  type="number"
                  min="0"
                  max="100000"
                  :hint="t('0 = unlimited.')"
                />
                <p v-if="limitReached" class="text-sm text-danger">
                  {{ t('This workspace has reached its member limit.') }}
                </p>
                <div class="flex flex-wrap items-center gap-3">
                  <code v-if="settings?.invite_code" class="text-sm">{{
                    settings.invite_code
                  }}</code>
                  <BaseButton
                    v-if="settings?.invite_code"
                    variant="ghost"
                    @click="copy(settings.invite_code, 'code')"
                    >{{ t('Copy invite code') }}</BaseButton
                  >
                  <BaseButton
                    variant="secondary"
                    :aria-label="t('Generate a new invite code')"
                    @click="rotateCode"
                    >{{ t('Generate a new invite code') }}</BaseButton
                  >
                </div>
              </div>
            </details>
          </div>
        </section>

        <!-- Members -->
        <section v-else-if="tab === 'members'" class="space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <h2 class="flex items-center gap-2 text-base font-semibold text-ink">
              {{ t('Members') }}
              <span
                class="rounded-full bg-surface-3 px-1.5 py-0.5 text-xs font-normal text-muted"
                >{{ members.length }}</span
              >
            </h2>
            <div class="flex flex-wrap items-center gap-2">
              <input
                v-model="memberQuery"
                type="search"
                :aria-label="t('Search members')"
                :placeholder="t('Search members…')"
                class="base-input h-9 w-full max-w-48 rounded-lg border border-line bg-surface-1 px-3 text-xs text-ink placeholder-muted"
              />
              <BaseButton v-if="isOwner" size="sm" variant="secondary" @click="tab = 'basic'">
                <BaseIcon name="plus" :size="14" />{{ t('Invite') }}
              </BaseButton>
            </div>
          </div>

          <div class="overflow-hidden rounded-lg border border-line">
            <div
              class="hidden grid-cols-[minmax(0,1fr)_7.5rem_8rem_6rem] gap-3 border-b border-line bg-surface-2 px-4 py-2 text-xs font-medium text-muted sm:grid"
            >
              <span>{{ t('Member') }}</span>
              <span>{{ t('Role') }}</span>
              <span>{{ t('Joined at') }}</span>
              <span class="text-right">{{ t('Actions') }}</span>
            </div>
            <ul class="divide-y divide-line bg-surface-1">
              <li
                v-for="member in filteredMembers"
                :key="member.user.id"
                class="grid gap-3 px-4 py-3 sm:grid-cols-[minmax(0,1fr)_7.5rem_8rem_6rem] sm:items-center"
              >
                <div class="flex min-w-0 items-center gap-3">
                  <span
                    class="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-accent-dim text-xs font-semibold text-accent"
                  >
                    {{
                      (member.user.display_name || member.user.username || 'U')
                        .charAt(0)
                        .toUpperCase()
                    }}
                  </span>
                  <div class="min-w-0">
                    <div class="flex items-center gap-2">
                      <p class="truncate text-sm font-medium text-ink">
                        {{ member.user.display_name || member.user.username }}
                      </p>
                      <span
                        v-if="member.user.id === currentUserId"
                        class="rounded bg-surface-3 px-1.5 text-xs text-muted"
                        >{{ t('You') }}</span
                      >
                    </div>
                    <p class="truncate font-mono text-xs text-muted">
                      {{ handle(member.user.username) }}
                    </p>
                  </div>
                </div>
                <div>
                  <BaseSelect
                    v-if="isOwner && member.user.id !== currentUserId"
                    :model-value="member.role"
                    :options="memberRoleOptions"
                    class="!w-28 text-xs"
                    @update:model-value="(role) => changeRole(member, role as WorkspaceRole)"
                  />
                  <BaseTag
                    v-else
                    :tone="
                      member.role === 'owner'
                        ? 'success'
                        : member.role === 'editor'
                          ? 'warning'
                          : 'neutral'
                    "
                  >
                    {{ workspaceRoleLabel(member.role) }}
                  </BaseTag>
                </div>
                <p class="text-xs text-muted">{{ formatDateTime(member.created_at) }}</p>
                <div class="flex items-center justify-end gap-1">
                  <template v-if="isOwner">
                    <button
                      v-if="member.user.id !== currentUserId"
                      type="button"
                      class="rounded px-2 py-1 text-xs text-muted transition hover:bg-surface-2 hover:text-danger"
                      @click="removeMember(member)"
                    >
                      {{ t('Remove') }}
                    </button>
                  </template>
                  <span v-else class="text-xs text-muted">—</span>
                </div>
              </li>
            </ul>
            <p
              v-if="filteredMembers.length === 0"
              class="bg-surface-1 px-4 py-8 text-center text-xs text-muted"
            >
              {{ memberQuery ? t('No matching members') : t('No members yet.') }}
            </p>
          </div>
        </section>

        <!-- Join requests -->
        <section v-else class="space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <h2 class="flex items-center gap-2 text-base font-semibold text-ink">
              {{ t('Join requests') }}
              <span
                class="rounded-full bg-surface-3 px-1.5 py-0.5 text-xs font-normal text-muted"
                >{{ requests.length }}</span
              >
            </h2>
            <input
              v-model="requestQuery"
              type="search"
              :aria-label="t('Search applicants')"
              :placeholder="t('Search applicants…')"
              class="base-input h-9 w-full max-w-48 rounded-lg border border-line bg-surface-1 px-3 text-xs text-ink placeholder-muted"
            />
          </div>

          <EmptyState v-if="filteredRequests.length === 0" :title="t('No pending requests.')" />
          <ul v-else class="divide-y divide-line rounded-lg border border-line bg-surface-1">
            <li
              v-for="request in filteredRequests"
              :key="request.id"
              class="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
            >
              <div class="min-w-0">
                <p class="truncate text-sm font-medium text-ink">
                  {{ request.user.display_name || request.user.username }}
                </p>
                <p class="truncate font-mono text-xs text-muted">
                  {{ handle(request.user.username) }}
                </p>
                <p class="mt-1 text-xs text-muted">
                  {{ workspaceRoleLabel(request.role) }} ·
                  {{ request.source === 'search' ? t('Found by search') : t('Invite link') }} ·
                  {{ formatDateTime(request.created_at) }}
                </p>
              </div>
              <div class="flex items-center gap-2">
                <BaseButton
                  size="sm"
                  :loading="deciding === request.id"
                  @click="decide(request, true)"
                  >{{ t('Approve') }}</BaseButton
                >
                <BaseButton
                  size="sm"
                  variant="ghost"
                  class="!text-danger"
                  :disabled="deciding === request.id"
                  @click="decide(request, false)"
                  >{{ t('Reject') }}</BaseButton
                >
              </div>
            </li>
          </ul>
        </section>
      </div>
    </div>

    <template #footer>
      <BaseButton variant="ghost" @click="open = false">{{ t('Cancel') }}</BaseButton>
      <BaseButton v-if="canSave" :loading="saving" @click="save">{{ t('Save') }}</BaseButton>
    </template>
  </BaseModal>
</template>
