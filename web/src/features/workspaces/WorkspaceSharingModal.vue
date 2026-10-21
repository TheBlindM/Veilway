<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { computed, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type WorkspaceMember,
  type WorkspaceInvitation,
  type WorkspaceRole,
} from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { refreshWorkspaces } from '../../app/workspace'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'

const props = defineProps<{
  slug: string
  modelValue: boolean
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', value: boolean): void
}>()

const open = computed({
  get: () => props.modelValue,
  set: (val: boolean) => emit('update:modelValue', val),
})

const grantMember = ref<WorkspaceMember>()
const grantApps = ref<
  { application_id: string; name: string; operations: string[]; available_operations: string[] }[]
>([])
const changingGrant = ref('')
async function editOperations(member: WorkspaceMember) {
  grantMember.value = member
  grantApps.value = []
  error.value = ''
  try {
    grantApps.value = await api.listMemberApplications(props.slug, member.user.id)
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'Cannot load operation grants'
  }
}
async function toggleOperation(app: (typeof grantApps.value)[number], operation: string) {
  const member = grantMember.value
  if (!member || changingGrant.value) return
  changingGrant.value = app.application_id
  error.value = ''
  const operations = app.operations.includes(operation) ? [] : [operation]
  try {
    await api.grantMemberOperations(props.slug, member.user.id, app.application_id, operations)
    app.operations = operations
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'Cannot update operation grants'
  } finally {
    changingGrant.value = ''
  }
}
const members = ref<WorkspaceMember[]>([])
const invitations = ref<WorkspaceInvitation[]>([])
const loading = ref(false)
const error = ref('')

// Invite form
const inviteEmail = ref('')
const inviteRole = ref<WorkspaceRole>('editor')
const inviting = ref(false)
const inviteError = ref('')
const createdToken = ref<string | null>(null)
const copied = ref(false)

const roleOptions = computed(() => [
  { value: 'editor', label: t('Editor — manage metadata and own draft credentials') },
  { value: 'viewer', label: t('Viewer — read only, no SSH execution') },
])

const memberRoleOptions = computed(() => [
  { value: 'owner', label: t('owner') },
  { value: 'editor', label: t('editor') },
  { value: 'viewer', label: t('viewer') },
])

const currentUserId = computed(() => authState.user?.id || authState.user?.subject || '')

const isOwner = computed(() => {
  if (authState.mode === 'bootstrap') return true
  const me = members.value.find(
    (m) => m.user.id === currentUserId.value || m.user.id === authState.user?.subject,
  )
  return me ? me.role === 'owner' : false
})

async function loadData() {
  if (!props.slug || !open.value) return
  loading.value = true
  error.value = ''
  try {
    const [m, inv] = await Promise.all([
      api.listWorkspaceMembers(props.slug),
      api.listWorkspaceInvitations(props.slug).catch(() => []),
    ])
    members.value = m
    invitations.value = inv
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : 'Failed to load workspace members'
  } finally {
    loading.value = false
  }
}

watch(open, (isOpen) => {
  if (isOpen) {
    createdToken.value = null
    grantMember.value = undefined
    inviteEmail.value = ''
    inviteError.value = ''
    copied.value = false
    loadData()
  }
})

async function handleInvite() {
  const email = inviteEmail.value.trim()
  if (!email) {
    inviteError.value = 'Email is required'
    return
  }
  inviteError.value = ''
  inviting.value = true
  createdToken.value = null
  copied.value = false
  try {
    const res = await api.createWorkspaceInvitation(props.slug, email, inviteRole.value)
    createdToken.value = res.token
    inviteEmail.value = ''
    await loadData()
  } catch (e) {
    inviteError.value = e instanceof ApiError ? e.message : 'Failed to create invitation'
  } finally {
    inviting.value = false
  }
}

function getInviteLink(token: string) {
  return `${window.location.origin}/join#invite=${encodeURIComponent(token)}`
}

async function copyLink(token: string) {
  try {
    await navigator.clipboard.writeText(getInviteLink(token))
    copied.value = true
    setTimeout(() => {
      copied.value = false
    }, 2500)
  } catch {
    /* clipboard might be restricted */
  }
}

async function handleRoleChange(member: WorkspaceMember, newRole: WorkspaceRole) {
  if (member.role === newRole) return
  try {
    if (newRole === 'owner') {
      const owner = members.value.find((m) => m.user.id === currentUserId.value)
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
    const idx = members.value.findIndex((m) => m.user.id === member.user.id)
    if (idx !== -1) members.value[idx] = updated
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : 'Failed to update member role'
    await loadData()
  }
}

async function handleRemoveMember(member: WorkspaceMember) {
  if (!window.confirm(`Remove ${member.user.display_name || member.user.email} from workspace?`))
    return
  try {
    await api.removeWorkspaceMember(props.slug, member.user.id, member.version)
    await loadData()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : 'Failed to remove member'
  }
}

async function handleCancelInvitation(invitationId: string) {
  try {
    await api.cancelWorkspaceInvitation(props.slug, invitationId)
    await loadData()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : 'Failed to cancel invitation'
  }
}
</script>

<template>
  <BaseModal
    v-model="open"
    :title="t('Workspace Sharing & Members')"
    :description="t('Manage who has access to this workspace and assign roles.')"
  >
    <div class="space-y-6">
      <p v-if="error" role="alert" class="rounded-md bg-danger/10 p-3 text-xs text-danger">
        {{ t(error) }}
      </p>

      <!-- Role Guidance Banner -->
      <div
        class="rounded-lg border border-line bg-surface-2 p-3 text-xs leading-relaxed text-muted"
      >
        <strong class="font-medium text-ink">{{ t('Authority rules:') }}</strong>
        <ul class="mt-1.5 list-inside list-disc space-y-1">
          <li>
            <strong>{{ t('Owner:') }}</strong>
            {{
              t(
                'Full management of members, invitations, credentials, and sensitive connection routes.',
              )
            }}
          </li>
          <li>
            <strong>{{ t('Editor:') }}</strong>
            {{ t('Can edit target metadata and standard applications.') }}
          </li>
          <li>
            <strong>{{ t('Viewer:') }}</strong>
            {{ t('Read-only access. Execution of ssh.exec is strictly prohibited.') }}
          </li>
        </ul>
      </div>

      <!-- Invite Member Section (Owner only) -->
      <div v-if="isOwner" class="rounded-lg border border-line bg-surface-1 p-4 shadow-sm">
        <h3 class="text-sm font-semibold text-ink">{{ t('Invite Member') }}</h3>
        <p class="mt-1 text-xs text-muted">
          {{ t('Create an invitation link for a team member to join with specified permissions.') }}
        </p>

        <form class="mt-3 grid gap-3 sm:grid-cols-12 sm:items-end" @submit.prevent="handleInvite">
          <div class="sm:col-span-6">
            <BaseInput
              v-model="inviteEmail"
              type="email"
              :label="t('Email address')"
              placeholder="colleague@example.com"
              required
            />
          </div>
          <div class="sm:col-span-4">
            <BaseSelect v-model="inviteRole" :label="t('Role')" :options="roleOptions" />
          </div>
          <div class="sm:col-span-2">
            <BaseButton type="submit" class="w-full" :loading="inviting">
              {{ t('Invite') }}
            </BaseButton>
          </div>
        </form>

        <p v-if="inviteError" role="alert" class="mt-2 text-xs text-danger">
          {{ t(inviteError) }}
        </p>

        <!-- Newly Generated Invitation Link -->
        <div v-if="createdToken" class="mt-4 rounded-md border border-ok/30 bg-ok/10 p-3">
          <p class="text-xs font-semibold text-ok">{{ t('Invitation created!') }}</p>
          <p class="mt-1 text-xs text-muted">
            {{ t('Share this link with your teammate to join:') }}
          </p>
          <div class="mt-2 flex items-center gap-2">
            <input
              type="text"
              readonly
              :value="getInviteLink(createdToken)"
              class="w-full rounded border border-line bg-surface-1 px-2.5 py-1.5 font-mono text-xs text-ink"
              @focus="($event.target as HTMLInputElement).select()"
            />
            <BaseButton size="sm" variant="secondary" @click="copyLink(createdToken)">
              <BaseIcon :name="copied ? 'check' : 'copy'" :size="14" />
              {{ copied ? t('Copied') : t('Copy') }}
            </BaseButton>
          </div>
        </div>
      </div>

      <!-- Current Members Section -->
      <div>
        <h3 class="mb-3 text-sm font-semibold text-ink flex items-center justify-between">
          <span>{{ t('Current Members') }} ({{ members.length }})</span>
          <BaseButton v-if="!loading" variant="ghost" size="sm" @click="loadData">
            <BaseIcon name="refresh" :size="13" />
          </BaseButton>
        </h3>

        <div v-if="loading" class="py-6 text-center text-xs text-muted">
          {{ t('Loading members…') }}
        </div>

        <ul
          v-else-if="members.length > 0"
          class="divide-y divide-line rounded-lg border border-line bg-surface-1"
        >
          <li
            v-for="member in members"
            :key="member.user.id"
            class="flex items-center justify-between p-3"
          >
            <div class="flex items-center gap-3 min-w-0">
              <span
                class="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-accent-dim text-xs font-semibold text-accent"
              >
                {{ (member.user.display_name || member.user.email || 'U').charAt(0).toUpperCase() }}
              </span>
              <div class="min-w-0">
                <div class="flex items-center gap-2">
                  <p class="truncate text-sm font-medium text-ink">
                    {{ member.user.display_name || member.user.email }}
                  </p>
                  <span
                    v-if="member.user.id === currentUserId"
                    class="rounded bg-surface-3 px-1.5 py-0.2 text-[10px] text-muted"
                  >
                    {{ t('You') }}
                  </span>
                </div>
                <p class="truncate font-mono text-xs text-muted">{{ member.user.email }}</p>
              </div>
            </div>

            <div class="flex items-center gap-2">
              <!-- Owner can edit role; non-owner sees badge -->
              <template v-if="isOwner && member.user.id !== currentUserId">
                <BaseSelect
                  :model-value="member.role"
                  :options="memberRoleOptions"
                  class="!w-28 text-xs"
                  @update:model-value="(r) => handleRoleChange(member, r as WorkspaceRole)"
                />
                <button
                  type="button"
                  class="p-1.5 text-muted hover:text-danger transition rounded"
                  :title="t('Remove member')"
                  @click="handleRemoveMember(member)"
                >
                  <BaseIcon name="trash" :size="16" />
                </button>
              </template>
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
                {{ t(member.role) }}
              </BaseTag>
            </div>
          </li>
        </ul>
      </div>

      <!-- Pending Invitations Section (Owner only) -->
      <section v-if="isOwner" class="rounded-lg border border-line p-4">
        <h3 class="mb-3 text-sm font-semibold">{{ t('Application operations') }}</h3>
        <p class="mb-3 text-xs text-muted">
          {{
            t(
              'New members have no operation grants. Choose explicitly; SSH execution can change remote state.',
            )
          }}
        </p>
        <div class="mb-3 flex flex-wrap gap-2">
          <BaseButton
            v-for="member in members"
            :key="member.user.id"
            size="sm"
            variant="secondary"
            @click="editOperations(member)"
            >{{ member.user.display_name }}</BaseButton
          >
        </div>
        <template v-if="grantMember"
          ><p class="mb-2 text-sm">{{ grantMember.user.display_name }}</p>
          <div
            v-for="app in grantApps"
            :key="app.application_id"
            class="flex items-center justify-between gap-3 border-t border-line py-3 text-xs"
          >
            <span>{{ app.name }}</span
            ><label
              v-for="operation in app.available_operations"
              :key="operation"
              class="flex items-center gap-2"
              ><input
                type="checkbox"
                :checked="app.operations.includes(operation)"
                :disabled="
                  !!changingGrant || (grantMember.role === 'viewer' && operation === 'ssh.exec')
                "
                @change="toggleOperation(app, operation)"
              />{{ operation }}</label
            >
          </div></template
        >
      </section>
      <div v-if="isOwner && invitations.length > 0">
        <h3 class="mb-3 text-sm font-semibold text-ink">
          {{ t('Pending Invitations') }} ({{ invitations.length }})
        </h3>
        <ul class="divide-y divide-line rounded-lg border border-line bg-surface-1">
          <li
            v-for="inv in invitations"
            :key="inv.id"
            class="flex items-center justify-between p-3 text-xs"
          >
            <div class="min-w-0">
              <p class="font-medium text-ink">{{ inv.email }}</p>
              <p class="text-muted text-[11px]">
                {{ t('Role:') }} {{ t(inv.role) }} · {{ t('Expires:') }}
                {{ formatDateTime(inv.expires_at) }}
              </p>
            </div>
            <div class="flex items-center gap-2">
              <BaseTag tone="neutral">{{ t(inv.status) }}</BaseTag>
              <BaseButton
                size="sm"
                variant="ghost"
                class="!text-danger"
                @click="handleCancelInvitation(inv.id)"
              >
                {{ t('Revoke') }}
              </BaseButton>
            </div>
          </li>
        </ul>
      </div>
    </div>

    <template #footer>
      <BaseButton variant="ghost" @click="open = false">{{ t('Close') }}</BaseButton>
    </template>
  </BaseModal>
</template>
