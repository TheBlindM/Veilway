<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { t, formatDateTime } from '../../lib/i18n'
import { api, ApiError, type UserSummary } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import StatusTag from '../../components/base/StatusTag.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'

const users = ref<UserSummary[]>([])
const loading = ref(true)
const error = ref('')
const notice = ref('')
const search = ref('')

const isSelf = (user: UserSummary) => {
  return (
    authState.user?.id === user.id ||
    authState.user?.subject === user.id ||
    authState.user?.email === user.email
  )
}

const filteredUsers = computed(() => {
  const q = search.value.trim().toLowerCase()
  if (!q) return users.value
  return users.value.filter(
    (u) => u.email.toLowerCase().includes(q) || u.display_name.toLowerCase().includes(q),
  )
})

async function loadUsers() {
  loading.value = true
  error.value = ''
  try {
    users.value = await api.listUsers()
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : 'Unable to load users.'
  } finally {
    loading.value = false
  }
}

// Create modal
const showCreateModal = ref(false)
const createEmail = ref('')
const createName = ref('')
const createPassword = ref('')
const createIsAdmin = ref(false)
const createLoading = ref(false)
const createError = ref('')

function openCreateModal() {
  createEmail.value = ''
  createName.value = ''
  createPassword.value = ''
  createIsAdmin.value = false
  createError.value = ''
  showCreateModal.value = true
}

async function handleCreateUser() {
  if (createLoading.value) return
  createError.value = ''
  const email = createEmail.value.trim()
  const name = createName.value.trim()
  const password = createPassword.value
  if (!email || !name || !password) {
    createError.value = 'All fields are required.'
    return
  }
  if (password.length < 12) {
    createError.value = 'Password must be at least 12 characters.'
    return
  }
  createLoading.value = true
  try {
    const newUser = await api.createUser({
      email,
      display_name: name,
      password,
      platform_admin: createIsAdmin.value,
    })
    users.value.unshift(newUser)
    showCreateModal.value = false
    notice.value = 'User created successfully.'
    setTimeout(() => {
      notice.value = ''
    }, 4000)
  } catch (cause) {
    createError.value = cause instanceof ApiError ? cause.message : 'Failed to create user.'
  } finally {
    createLoading.value = false
  }
}

// Edit modal
const showEditModal = ref(false)
const editingUser = ref<UserSummary | null>(null)
const editName = ref('')
const editIsAdmin = ref(false)
const editLoading = ref(false)
const editError = ref('')

function openEditModal(user: UserSummary) {
  editingUser.value = user
  editName.value = user.display_name
  editIsAdmin.value = user.platform_admin
  editError.value = ''
  showEditModal.value = true
}

async function handleEditUser() {
  if (!editingUser.value || editLoading.value) return
  editError.value = ''
  const name = editName.value.trim()
  if (!name) {
    editError.value = 'Display name cannot be empty.'
    return
  }
  editLoading.value = true
  try {
    const updated = await api.updateUser(editingUser.value.id, {
      display_name: name,
      platform_admin: isSelf(editingUser.value) ? undefined : editIsAdmin.value,
    })
    const index = users.value.findIndex((u) => u.id === updated.id)
    if (index !== -1) users.value[index] = updated
    showEditModal.value = false
    notice.value = 'User updated successfully.'
    setTimeout(() => {
      notice.value = ''
    }, 4000)
  } catch (cause) {
    editError.value = cause instanceof ApiError ? cause.message : 'Failed to update user.'
  } finally {
    editLoading.value = false
  }
}

// Toggle active
const toggleLoadingId = ref<string | null>(null)

async function toggleActive(user: UserSummary) {
  if (isSelf(user) || toggleLoadingId.value) return
  toggleLoadingId.value = user.id
  error.value = ''
  try {
    const updated = await api.updateUser(user.id, {
      active: !user.active,
    })
    const index = users.value.findIndex((u) => u.id === updated.id)
    if (index !== -1) users.value[index] = updated
    notice.value = updated.active
      ? `User ${user.email} enabled.`
      : `User ${user.email} deactivated.`
    setTimeout(() => {
      notice.value = ''
    }, 4000)
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : 'Failed to change user status.'
  } finally {
    toggleLoadingId.value = null
  }
}

// Reset password modal
const showPasswordModal = ref(false)
const passwordUser = ref<UserSummary | null>(null)
const newPassword = ref('')
const passwordLoading = ref(false)
const passwordError = ref('')

function openPasswordModal(user: UserSummary) {
  passwordUser.value = user
  newPassword.value = ''
  passwordError.value = ''
  showPasswordModal.value = true
}

async function handleResetPassword() {
  if (!passwordUser.value || passwordLoading.value) return
  passwordError.value = ''
  const pwd = newPassword.value
  if (!pwd || pwd.length < 12) {
    passwordError.value = 'Password must be at least 12 characters.'
    return
  }
  passwordLoading.value = true
  try {
    await api.resetUserPassword(passwordUser.value.id, pwd)
    showPasswordModal.value = false
    notice.value = `Password reset for ${passwordUser.value.email}.`
    setTimeout(() => {
      notice.value = ''
    }, 4000)
  } catch (cause) {
    passwordError.value = cause instanceof ApiError ? cause.message : 'Failed to reset password.'
  } finally {
    passwordLoading.value = false
  }
}

// Delete user modal
const showDeleteModal = ref(false)
const deletingUser = ref<UserSummary | null>(null)
const deleteLoading = ref(false)
const deleteError = ref('')

function openDeleteModal(user: UserSummary) {
  deletingUser.value = user
  deleteError.value = ''
  showDeleteModal.value = true
}

async function handleDeleteUser() {
  if (!deletingUser.value || deleteLoading.value) return
  deleteError.value = ''
  deleteLoading.value = true
  try {
    await api.deleteUser(deletingUser.value.id)
    users.value = users.value.filter((u) => u.id !== deletingUser.value!.id)
    showDeleteModal.value = false
    notice.value = `User ${deletingUser.value.email} deleted.`
    setTimeout(() => {
      notice.value = ''
    }, 4000)
  } catch (cause) {
    deleteError.value = cause instanceof ApiError ? cause.message : 'Failed to delete user.'
  } finally {
    deleteLoading.value = false
  }
}

onMounted(() => {
  void loadUsers()
})
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('User management')"
      :description="t('Manage platform users, roles, and administrator access.')"
      :eyebrow="t('Platform administration')"
    >
      <template #actions>
        <BaseButton variant="secondary" :disabled="loading" @click="loadUsers">
          <BaseIcon name="refresh" :size="16" />{{ t('Refresh') }}
        </BaseButton>
        <BaseButton variant="primary" @click="openCreateModal">
          <BaseIcon name="plus" :size="16" />{{ t('Add user') }}
        </BaseButton>
      </template>
    </BasePageHeader>

    <p v-if="error" role="alert" class="mb-4 rounded-lg bg-danger/10 p-3 text-sm text-danger">
      {{ t(error) }}
    </p>
    <p v-if="notice" role="status" class="mb-4 rounded-lg bg-accent-dim p-3 text-sm text-accent">
      {{ t(notice) }}
    </p>

    <!-- Search input -->
    <div class="mb-6 flex items-center justify-between gap-4">
      <div class="relative w-full max-w-sm">
        <BaseInput v-model="search" :placeholder="t('Search by email or name…')" type="search" />
      </div>
      <p class="text-xs text-muted">
        {{ t('{count} total users', { count: users.length }) }}
      </p>
    </div>

    <!-- Skeleton Loading -->
    <div v-if="loading" class="space-y-3">
      <BaseSkeleton v-for="i in 4" :key="i" class="h-20 w-full rounded-xl" />
    </div>

    <!-- Empty State -->
    <EmptyState
      v-else-if="!filteredUsers.length"
      :title="search ? t('No matching users') : t('No users found')"
      :description="
        search
          ? t('Try adjusting your search criteria.')
          : t('Add your first user to grant access to the platform.')
      "
      icon="users"
    >
      <template v-if="!search" #action>
        <BaseButton variant="primary" @click="openCreateModal">{{ t('Add user') }}</BaseButton>
      </template>
    </EmptyState>

    <!-- Users Table/Cards -->
    <div v-else class="space-y-3">
      <article
        v-for="user in filteredUsers"
        :key="user.id"
        class="flex flex-col justify-between gap-4 rounded-xl border border-line bg-surface-1 p-4.5 sm:flex-row sm:items-center"
      >
        <div class="flex items-center gap-3.5 min-w-0">
          <span
            class="grid h-10 w-10 shrink-0 place-items-center rounded-full text-xs font-bold"
            :class="user.platform_admin ? 'bg-accent-dim text-accent' : 'bg-surface-3 text-ink'"
            aria-hidden="true"
          >
            {{ (user.display_name || user.email).slice(0, 2).toUpperCase() }}
          </span>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span class="truncate text-sm font-semibold text-ink" :title="user.display_name">
                {{ user.display_name }}
              </span>
              <span
                v-if="isSelf(user)"
                class="inline-flex items-center rounded-full bg-accent-dim px-2 py-0.5 text-[11px] font-medium text-accent"
              >
                {{ t('You') }}
              </span>
              <BaseTag :tone="user.platform_admin ? 'warning' : 'neutral'">
                {{ t(user.platform_admin ? 'Platform administrator' : 'Workspace member') }}
              </BaseTag>
              <StatusTag
                :status="user.active ? 'healthy' : 'failed'"
                :label="t(user.active ? 'Active' : 'Disabled')"
              />
            </div>
            <p class="mt-0.5 truncate text-xs text-muted" :title="user.email">
              {{ user.email }} · {{ t('Joined') }} {{ formatDateTime(user.created_at) }}
            </p>
          </div>
        </div>

        <!-- Action buttons -->
        <div class="flex shrink-0 items-center gap-2">
          <BaseButton
            size="sm"
            variant="ghost"
            :title="t('Edit user')"
            @click="openEditModal(user)"
          >
            {{ t('Edit') }}
          </BaseButton>
          <BaseButton
            size="sm"
            variant="ghost"
            :title="t('Reset password')"
            @click="openPasswordModal(user)"
          >
            {{ t('Reset password') }}
          </BaseButton>
          <BaseButton
            v-if="!isSelf(user)"
            size="sm"
            variant="ghost"
            :loading="toggleLoadingId === user.id"
            @click="toggleActive(user)"
          >
            {{ t(user.active ? 'Deactivate' : 'Activate') }}
          </BaseButton>
          <BaseButton
            v-if="!isSelf(user)"
            size="sm"
            variant="ghost"
            class="!text-danger hover:!bg-danger/10"
            :title="t('Delete user')"
            @click="openDeleteModal(user)"
          >
            <BaseIcon name="trash" :size="15" />
          </BaseButton>
        </div>
      </article>
    </div>

    <!-- Create User Modal -->
    <BaseModal v-model="showCreateModal" :title="t('Add new user')">
      <form class="space-y-4" @submit.prevent="handleCreateUser">
        <BaseInput
          v-model="createEmail"
          :label="t('Email address')"
          type="email"
          placeholder="user@example.com"
          required
        />
        <BaseInput
          v-model="createName"
          :label="t('Display name')"
          placeholder="Jane Doe"
          required
        />
        <BaseInput
          v-model="createPassword"
          :label="t('Initial password')"
          type="password"
          placeholder="••••••••••••"
          :hint="t('Minimum 12 characters.')"
          required
        />
        <div class="pt-2">
          <BaseSwitch
            v-model="createIsAdmin"
            :label="t('Grant platform administrator role')"
            :hint="
              t('Platform administrators have full access to users, settings, and workspaces.')
            "
          />
        </div>
        <p v-if="createError" role="alert" class="text-xs text-danger">{{ t(createError) }}</p>
        <div class="mt-6 flex justify-end gap-3">
          <BaseButton
            variant="secondary"
            type="button"
            :disabled="createLoading"
            @click="showCreateModal = false"
          >
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton variant="primary" type="submit" :loading="createLoading">
            {{ t('Create user') }}
          </BaseButton>
        </div>
      </form>
    </BaseModal>

    <!-- Edit User Modal -->
    <BaseModal v-model="showEditModal" :title="t('Edit user')">
      <form class="space-y-4" @submit.prevent="handleEditUser">
        <BaseInput :model-value="editingUser?.email" :label="t('Email address')" disabled />
        <BaseInput v-model="editName" :label="t('Display name')" required />
        <div class="pt-2">
          <BaseSwitch
            v-model="editIsAdmin"
            :label="t('Platform administrator')"
            :hint="
              isSelf(editingUser!)
                ? t('You cannot revoke your own administrator role.')
                : t('Grant or revoke platform administrative privileges.')
            "
            :disabled="isSelf(editingUser!)"
          />
        </div>
        <p v-if="editError" role="alert" class="text-xs text-danger">{{ t(editError) }}</p>
        <div class="mt-6 flex justify-end gap-3">
          <BaseButton
            variant="secondary"
            type="button"
            :disabled="editLoading"
            @click="showEditModal = false"
          >
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton variant="primary" type="submit" :loading="editLoading">
            {{ t('Save changes') }}
          </BaseButton>
        </div>
      </form>
    </BaseModal>

    <!-- Reset Password Modal -->
    <BaseModal v-model="showPasswordModal" :title="t('Reset user password')">
      <form class="space-y-4" @submit.prevent="handleResetPassword">
        <p class="text-sm text-muted">
          {{
            t(
              'Set a new password for {email}. The user can immediately use this password to sign in.',
              {
                email: passwordUser?.email ?? '',
              },
            )
          }}
        </p>
        <BaseInput
          v-model="newPassword"
          :label="t('New password')"
          type="password"
          placeholder="••••••••••••"
          :hint="t('Minimum 12 characters.')"
          required
        />
        <p v-if="passwordError" role="alert" class="text-xs text-danger">{{ t(passwordError) }}</p>
        <div class="mt-6 flex justify-end gap-3">
          <BaseButton
            variant="secondary"
            type="button"
            :disabled="passwordLoading"
            @click="showPasswordModal = false"
          >
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton variant="primary" type="submit" :loading="passwordLoading">
            {{ t('Reset password') }}
          </BaseButton>
        </div>
      </form>
    </BaseModal>

    <!-- Delete Confirmation Modal -->
    <BaseModal v-model="showDeleteModal" :title="t('Delete user account')">
      <div class="space-y-4">
        <p class="text-sm text-ink leading-relaxed">
          {{
            t(
              'Are you sure you want to permanently delete the account for {email}? This action cannot be undone.',
              { email: deletingUser?.email ?? '' },
            )
          }}
        </p>
        <p class="text-xs text-muted">
          {{
            t(
              'Note: If this user is an active owner of any workspace, you must transfer ownership of those workspaces first.',
            )
          }}
        </p>
        <p v-if="deleteError" role="alert" class="text-xs text-danger">{{ t(deleteError) }}</p>
        <div class="mt-6 flex justify-end gap-3">
          <BaseButton
            variant="secondary"
            :disabled="deleteLoading"
            @click="showDeleteModal = false"
          >
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton
            variant="primary"
            class="!bg-danger !text-on-accent hover:!bg-danger/90"
            :loading="deleteLoading"
            @click="handleDeleteUser"
          >
            {{ t('Confirm delete') }}
          </BaseButton>
        </div>
      </div>
    </BaseModal>
  </div>
</template>
