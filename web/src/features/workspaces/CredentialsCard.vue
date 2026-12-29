<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { computed, ref, watch, onBeforeUnmount } from 'vue'
import {
  api,
  ApiError,
  type CredentialSummary,
  type CredentialKind,
  type CredentialUsage,
} from '../../lib/api'
import { canEditScope, ownsScope, workspaceState } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { principalLabel, shortId } from '../../lib/principal'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import ApplicationIcon from '../applications/ApplicationIcon.vue'
import CredentialEditorModal from './CredentialEditorModal.vue'
import TotpCodeButton from './TotpCodeButton.vue'

const props = withDefaults(
  defineProps<{ slug: string; referenceRevision?: number; heading?: boolean }>(),
  { heading: true },
)
const workspace = computed(() =>
  workspaceState.workspaces.find((scope) => scope.slug === props.slug),
)
const canEditWorkspace = computed(() => canEditScope(workspace.value))
const ownsWorkspace = computed(() => ownsScope(workspace.value))
const emit = defineEmits<{ error: [message: string]; changed: [] }>()

const credentials = ref<CredentialSummary[]>([])
const memberNames = ref<Record<string, string>>({})
const loading = ref(true)
const loadError = ref('')
const actionNotice = ref('')
const searchQuery = ref('')
const kindFilter = ref<'all' | CredentialKind>('all')

// Create Modal State
const showCreateModal = ref(false)
const editingCred = ref<CredentialSummary | null>(null)

const copiedField = ref('')
// Credential status changes never remove a binding; they only stop new
// authentications until the owner re-enables the credential.
const statusTarget = ref<CredentialSummary | null>(null)
const statusNext = ref(false)
const statusBusy = ref(false)
const statusError = ref('')
const showStatusModal = ref(false)
// Dependencies are fetched before deletion so the refusal is explainable.
const deleteUsage = ref<CredentialUsage | null>(null)
const deleteUsageLoading = ref(false)
// Usage details show applications and the shared spaces they reached.
const showUsageModal = ref(false)
const usageCred = ref<CredentialSummary | null>(null)
const usage = ref<CredentialUsage | null>(null)
const usageLoading = ref(false)
const usageError = ref('')

// Delete Modal State
const showDeleteModal = ref(false)
const deletingCred = ref<CredentialSummary | null>(null)
const deleting = ref(false)
const deleteError = ref('')

let loadVersion = 0
let statusVersion = 0
let deleteVersion = 0
let usageVersion = 0

const kindOrder: CredentialKind[] = [
  'password',
  'keypair',
  'token',
  'totp',
  'access_key',
  'certificate',
  'ssh_ca',
]

const availableKinds = computed(() => {
  const present = new Set(credentials.value.map((cred) => cred.kind))
  return kindOrder.filter((kind) => present.has(kind))
})

const filteredCredentials = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return credentials.value.filter((cred) => {
    if (kindFilter.value !== 'all' && cred.kind !== kindFilter.value) return false
    if (!q) return true
    return (
      cred.name.toLowerCase().includes(q) ||
      `cred_${cred.id}`.toLowerCase().includes(q) ||
      (cred.description?.toLowerCase().includes(q) ?? false)
    )
  })
})

function clearFilters() {
  searchQuery.value = ''
  kindFilter.value = 'all'
}

function canModifyCredential(cred: CredentialSummary): boolean {
  return (
    ownsWorkspace.value ||
    (canEditWorkspace.value &&
      cred.material_owner_id === authState.user?.subject &&
      cred.referenced_count === 0)
  )
}

function hasManagementActions(cred: CredentialSummary): boolean {
  return ownsWorkspace.value || canModifyCredential(cred)
}

function canViewTotpCode(cred: CredentialSummary): boolean {
  if (cred.kind !== 'totp' || !cred.enabled) return false
  const subject = authState.user?.subject
  if (!subject) return false
  if (authState.mode === 'local') {
    return cred.material_owner_id === subject || cred.material_owner_id === authState.user?.id
  }
  return cred.created_by === `user:${subject}`
}

function clearSensitiveState() {
  ++statusVersion
  ++deleteVersion
  ++usageVersion
  showCreateModal.value = false
  showStatusModal.value = false
  showDeleteModal.value = false
  showUsageModal.value = false
  editingCred.value = null
  statusTarget.value = null
  deletingCred.value = null
  deleteUsage.value = null
  usageCred.value = null
  usage.value = null
  usageLoading.value = false
  usageError.value = ''
  copiedField.value = ''
  statusBusy.value = false
  deleting.value = false
}
onBeforeUnmount(() => {
  ++loadVersion
  clearSensitiveState()
})
watch(
  showStatusModal,
  (open) => {
    if (!open) {
      ++statusVersion
      statusTarget.value = null
      statusBusy.value = false
      copiedField.value = ''
    }
  },
  { flush: 'sync' },
)
watch(
  showDeleteModal,
  (open) => {
    if (!open) {
      ++deleteVersion
      deletingCred.value = null
      deleteUsage.value = null
      deleteUsageLoading.value = false
      deleting.value = false
    }
  },
  { flush: 'sync' },
)

async function load() {
  const version = ++loadVersion
  loading.value = true
  loadError.value = ''
  actionNotice.value = ''
  credentials.value = []
  try {
    const [list, members] = await Promise.all([
      api.listCredentials(props.slug),
      // Names are a presentation nicety; never fail the list for them.
      api.listWorkspaceMembers(props.slug).catch(() => []),
    ])
    if (version !== loadVersion) return
    credentials.value = list
    memberNames.value = Object.fromEntries(members.map((m) => [m.user.id, m.user.display_name]))
  } catch (e) {
    if (version !== loadVersion) return
    const msg = e instanceof ApiError ? e.message : 'Failed to load credentials.'
    loadError.value = msg
    emit('error', msg)
  } finally {
    if (version === loadVersion) loading.value = false
  }
}

function openCreateModal() {
  editingCred.value = null
  showCreateModal.value = true
}

function openEditModal(cred: CredentialSummary) {
  editingCred.value = cred
  showCreateModal.value = true
}

function handleCredentialSaved(created: CredentialSummary) {
  const editing = editingCred.value
  if (editing) credentials.value = credentials.value.map((c) => (c.id === created.id ? created : c))
  else credentials.value.push(created)
  actionNotice.value = t(
    editing
      ? 'Credential "{name}" updated successfully.'
      : 'Credential "{name}" created successfully.',
    { name: created.name },
  )
  emit('changed')
}

function openStatusModal(cred: CredentialSummary) {
  statusTarget.value = cred
  statusNext.value = !cred.enabled
  statusError.value = ''
  showStatusModal.value = true
}

async function handleStatusChange() {
  if (!statusTarget.value || statusBusy.value) return
  const version = ++statusVersion
  const slug = props.slug
  const credential = statusTarget.value
  const enabled = statusNext.value
  statusBusy.value = true
  statusError.value = ''
  try {
    const updated = await api.setCredentialEnabled(slug, credential.id, enabled)
    if (version !== statusVersion) return
    credentials.value = credentials.value.map((entry) =>
      entry.id === updated.id ? updated : entry,
    )
    showStatusModal.value = false
    actionNotice.value = t(
      enabled
        ? 'Credential "{name}" enabled. New authentications may use it again.'
        : 'Credential "{name}" disabled. Existing bindings are kept; new authentications are rejected.',
      { name: updated.name },
    )
    emit('changed')
  } catch (e) {
    if (version !== statusVersion) return
    statusError.value = e instanceof ApiError ? e.message : t('Failed to change credential status.')
  } finally {
    if (version === statusVersion) statusBusy.value = false
  }
}

function openUsageModal(cred: CredentialSummary) {
  usageCred.value = cred
  usage.value = null
  usageError.value = ''
  showUsageModal.value = true
  const version = ++usageVersion
  usageLoading.value = true
  api
    .credentialUsage(props.slug, cred.id)
    .then((result) => {
      if (version === usageVersion) usage.value = result
    })
    .catch((cause) => {
      if (version === usageVersion)
        usageError.value =
          cause instanceof ApiError ? cause.message : t('Failed to load credential usage.')
    })
    .finally(() => {
      if (version === usageVersion) usageLoading.value = false
    })
}

function openDeleteModal(cred: CredentialSummary) {
  deletingCred.value = cred
  deleteError.value = ''
  deleteUsage.value = null
  showDeleteModal.value = true
  const version = ++deleteVersion
  deleteUsageLoading.value = true
  api
    .credentialUsage(props.slug, cred.id)
    .then((usage) => {
      if (version === deleteVersion) deleteUsage.value = usage
    })
    .catch(() => {
      // The delete itself still refuses safely; the dialog just cannot list
      // dependencies when this metadata read is unavailable.
    })
    .finally(() => {
      if (version === deleteVersion) deleteUsageLoading.value = false
    })
}

async function handleDelete() {
  if (!deletingCred.value || deleting.value) return
  const version = ++deleteVersion
  const slug = props.slug
  const credential = deletingCred.value
  deleting.value = true
  deleteError.value = ''
  try {
    await api.deleteCredential(slug, credential.id)
    if (version !== deleteVersion) return
    credentials.value = credentials.value.filter((c) => c.id !== credential.id)
    showDeleteModal.value = false
    actionNotice.value = t('Credential "{name}" deleted successfully.', {
      name: credential.name,
    })
    emit('changed')
  } catch (e) {
    if (version !== deleteVersion) return
    if (e instanceof ApiError && e.code === 'CREDENTIAL_IN_USE') {
      const details = e.details as Partial<CredentialUsage> | undefined
      if (details && Array.isArray(details.applications)) {
        deleteUsage.value = {
          applications: details.applications,
          other_reference_count: details.other_reference_count ?? 0,
          total_references:
            details.total_references ??
            details.applications.length + (details.other_reference_count ?? 0),
        }
      }
      deleteError.value = t(
        'Cannot delete credential: it is still referenced. Rebind or remove every dependent application first.',
      )
    } else {
      deleteError.value = e instanceof ApiError ? e.message : t('Failed to delete credential.')
    }
  } finally {
    if (version === deleteVersion) deleting.value = false
  }
}

async function copyText(text: string, fieldName: string) {
  try {
    await navigator.clipboard.writeText(text)
    copiedField.value = fieldName
    setTimeout(() => {
      if (copiedField.value === fieldName) copiedField.value = ''
    }, 2500)
  } catch {
    copiedField.value = ''
  }
}

function kindLabel(kind: CredentialKind): string {
  switch (kind) {
    case 'password':
      return t('Password')
    case 'keypair':
      return t('Keypair')
    case 'token':
      return t('Token')
    case 'totp':
      return t('TOTP')
    case 'access_key':
      return t('Access key')
    case 'certificate':
      return t('Certificate')
    case 'ssh_ca':
      return t('SSH CA (Vault)')
  }
}

function kindIcon(kind: CredentialKind): 'lock' | 'key' | 'terminal' | 'shield' {
  switch (kind) {
    case 'password':
      return 'lock'
    case 'keypair':
    case 'access_key':
      return 'key'
    case 'token':
      return 'terminal'
    case 'totp':
    case 'certificate':
    case 'ssh_ca':
      return 'shield'
  }
}

watch(
  () => props.slug,
  () => {
    clearFilters()
    clearSensitiveState()
    void load()
  },
  { immediate: true, flush: 'sync' },
)
watch(
  () => props.referenceRevision,
  () => {
    void load()
  },
)
watch(availableKinds, (kinds) => {
  if (kindFilter.value !== 'all' && !kinds.includes(kindFilter.value)) {
    kindFilter.value = 'all'
  }
})

defineExpose({
  openCreateModal,
  reload: load,
  loading,
  loadError,
  credentialCount: computed(() => credentials.value.length),
})
</script>

<template>
  <section id="credentials" :aria-label="t('Credentials')" class="min-w-0">
    <BaseFeedback v-if="actionNotice" class="mb-4">{{ actionNotice }}</BaseFeedback>
    <BaseFeedback v-if="loadError" class="mb-4" tone="danger" :diagnostic="loadError">
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="load">{{ t('Try again') }}</BaseButton>
      </template>
    </BaseFeedback>

    <!-- Toolbar for standalone page when multiple credentials exist -->
    <div v-if="!heading && credentials.length > 1" class="catalog-toolbar">
      <div class="catalog-search relative min-w-0">
        <BaseIcon
          name="search"
          :size="17"
          class="pointer-events-none absolute left-3 top-3 text-muted"
        />
        <input
          v-model="searchQuery"
          type="search"
          :aria-label="t('Search credentials')"
          :placeholder="t('Search by name, reference, or description…')"
          class="base-input h-10 w-full rounded-lg border border-line bg-surface-1 pr-3 pl-9 text-sm"
        />
      </div>
      <div
        v-if="availableKinds.length > 1"
        class="segmented-group"
        role="group"
        :aria-label="t('Credential type')"
      >
        <button
          type="button"
          class="segmented-option"
          :class="{ 'is-active': kindFilter === 'all' }"
          :aria-pressed="kindFilter === 'all'"
          @click="kindFilter = 'all'"
        >
          <span>{{ t('All') }}</span>
          <span class="segmented-count">{{ credentials.length }}</span>
        </button>
        <button
          v-for="kind in availableKinds"
          :key="kind"
          type="button"
          class="segmented-option"
          :class="{ 'is-active': kindFilter === kind }"
          :aria-pressed="kindFilter === kind"
          @click="kindFilter = kind"
        >
          <span>{{ kindLabel(kind) }}</span>
        </button>
      </div>
      <span
        v-if="searchQuery.trim() || kindFilter !== 'all'"
        class="text-sm tabular-nums text-muted"
        role="status"
      >
        {{
          t(filteredCredentials.length === 1 ? '1 credential' : '{count} credentials', {
            count: filteredCredentials.length,
          })
        }}
      </span>
    </div>

    <div class="catalog-table overflow-hidden">
      <header
        v-if="heading"
        class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4"
      >
        <h2 class="section-title">{{ t('Credentials') }}</h2>
        <BaseButton
          v-if="canEditWorkspace && (credentials.length || loadError)"
          size="sm"
          @click="openCreateModal"
        >
          <BaseIcon name="plus" :size="15" />{{ t('New credential') }}
        </BaseButton>
      </header>

      <div v-if="loading" class="divide-y divide-line">
        <BaseSkeleton
          v-for="i in 2"
          :key="i"
          class="px-5 py-4"
          :lines="2"
          :label="t('Loading credentials…')"
        />
      </div>

      <EmptyState
        v-else-if="!credentials.length && !loadError"
        class="!rounded-none !border-0 !py-10"
        icon="key"
        :title="t('No credentials')"
        :hint="
          canEditWorkspace
            ? t('Add credentials to reuse them when connecting an application.')
            : undefined
        "
      >
        <BaseButton v-if="canEditWorkspace" class="mt-2" @click="openCreateModal">
          <BaseIcon name="plus" :size="16" />{{ t('New credential') }}
        </BaseButton>
      </EmptyState>

      <EmptyState
        v-else-if="credentials.length && !filteredCredentials.length"
        class="!rounded-none !border-0 !py-10"
        icon="search"
        :title="t('No matching credentials')"
      >
        <BaseButton variant="secondary" size="sm" class="mt-2" @click="clearFilters">
          {{ t('Clear filters') }}
        </BaseButton>
      </EmptyState>

      <ul v-else-if="filteredCredentials.length" class="divide-y divide-line">
        <li
          v-for="cred in filteredCredentials"
          :key="cred.id"
          class="credential-row flex flex-col gap-3.5 px-5 py-4 transition-colors duration-150 lg:flex-row lg:items-center lg:justify-between"
        >
          <div class="flex min-w-0 items-start gap-3.5">
            <span
              class="credential-kind-icon mt-0.5"
              :data-kind="cred.kind"
              :class="{ 'is-disabled': !cred.enabled }"
              aria-hidden="true"
            >
              <BaseIcon :name="kindIcon(cred.kind)" :size="18" />
            </span>

            <div class="min-w-0 flex-1 space-y-1">
              <div class="flex flex-wrap items-center gap-2">
                <span class="text-sm font-semibold text-ink">{{ cred.name }}</span>
                <span
                  class="inline-flex items-center rounded-md border border-line bg-surface-2 px-2 py-0.5 text-xs font-medium text-subtle-ink"
                >
                  {{ kindLabel(cred.kind) }}
                </span>
                <BaseTag dot :tone="cred.enabled ? 'success' : 'warning'">
                  {{ t(cred.enabled ? 'Active' : 'Disabled') }}
                </BaseTag>
              </div>

              <p v-if="cred.description" class="text-xs text-subtle-ink">
                {{ cred.description }}
              </p>

              <div
                class="flex flex-wrap items-center gap-x-2 gap-y-1 pt-0.5 text-xs tabular-nums text-muted"
              >
                <button
                  type="button"
                  class="group/ref inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-md border border-line/80 bg-surface-2/70 px-2 py-0.5 font-mono text-xs text-muted transition-colors duration-150 hover:border-line-strong hover:bg-surface-2 hover:text-ink"
                  :title="t('Copy reference: cred_{id}', { id: cred.id })"
                  @click="copyText(`cred_${cred.id}`, `ref-${cred.id}`)"
                >
                  <span class="sr-only">cred_{{ cred.id }}</span>
                  <span aria-hidden="true" class="truncate">cred_{{ shortId(cred.id) }}</span>
                  <BaseIcon
                    :name="copiedField === `ref-${cred.id}` ? 'check' : 'copy'"
                    :size="12"
                    :class="
                      copiedField === `ref-${cred.id}`
                        ? 'text-ok'
                        : 'opacity-60 transition-opacity group-hover/ref:opacity-100'
                    "
                  />
                  <span
                    v-if="copiedField === `ref-${cred.id}`"
                    class="font-sans text-xs font-medium text-ok"
                  >
                    {{ t('Copied') }}
                  </span>
                </button>
                <span aria-hidden="true" class="text-line-strong">·</span>
                <span>
                  {{ t('Created by:') }} {{ principalLabel(cred.created_by, memberNames) }}
                </span>
                <span aria-hidden="true" class="text-line-strong">·</span>
                <span>{{ t('Created:') }} {{ formatDateTime(cred.created_at) }}</span>
              </div>
            </div>
          </div>

          <div
            class="flex shrink-0 flex-wrap items-center gap-1.5 pl-12.5 sm:pl-12.5 lg:justify-end lg:pl-0"
          >
            <button
              type="button"
              class="inline-flex min-h-8 items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium tabular-nums transition-colors duration-150"
              :class="
                cred.referenced_count > 0
                  ? 'border-line bg-surface-2/60 text-ink hover:border-accent/45 hover:bg-accent-dim/55 hover:text-accent'
                  : 'border-transparent text-muted hover:border-line hover:bg-surface-2 hover:text-ink'
              "
              :title="t('View credential usage')"
              @click="openUsageModal(cred)"
            >
              <BaseIcon name="plug" :size="13" class="opacity-75" />{{
                t(cred.referenced_count === 1 ? '{count} reference' : '{count} references', {
                  count: cred.referenced_count,
                })
              }}
            </button>

            <TotpCodeButton
              v-if="canViewTotpCode(cred)"
              :slug="slug"
              :credential-id="cred.id"
              @error="(msg) => (loadError = msg)"
            />

            <span
              v-if="hasManagementActions(cred)"
              aria-hidden="true"
              class="mx-0.5 hidden h-4 w-px bg-line sm:inline-block"
            />

            <BaseButton
              v-if="canModifyCredential(cred)"
              size="sm"
              variant="secondary"
              @click="openEditModal(cred)"
              >{{ t('Edit / rotate') }}</BaseButton
            >
            <BaseButton
              v-if="ownsWorkspace"
              size="sm"
              variant="ghost"
              @click="openStatusModal(cred)"
            >
              {{ t(cred.enabled ? 'Disable' : 'Enable') }}
            </BaseButton>
            <BaseButton
              v-if="canModifyCredential(cred)"
              size="sm"
              variant="ghost"
              class="hover:!bg-danger/10 hover:!text-danger"
              @click="openDeleteModal(cred)"
            >
              {{ t('Delete') }}
            </BaseButton>
          </div>
        </li>
      </ul>
    </div>

    <CredentialEditorModal
      v-model="showCreateModal"
      :slug="slug"
      :editing="editingCred"
      @saved="handleCredentialSaved"
    />

    <!-- Credential status confirmation -->
    <BaseModal
      v-model="showStatusModal"
      :title="
        statusTarget
          ? t(statusNext ? 'Enable credential: {name}' : 'Disable credential: {name}', {
              name: statusTarget.name,
            })
          : t('Change credential status')
      "
    >
      <div v-if="statusTarget" class="space-y-3">
        <p class="text-sm text-ink">
          {{
            t(
              statusNext
                ? 'New authentications may use this credential again.'
                : 'Existing bindings are kept, but every new authentication that resolves this credential is rejected. Established SSH or database sessions are not terminated automatically.',
            )
          }}
        </p>
        <p class="text-xs text-muted">
          {{
            t('This credential is currently referenced by {count} binding(s).', {
              count: statusTarget.referenced_count,
            })
          }}
        </p>
        <p v-if="statusError" role="alert" class="text-xs text-danger">{{ t(statusError) }}</p>
        <div class="flex justify-end gap-2 pt-2">
          <BaseButton variant="ghost" @click="showStatusModal = false">{{
            t('Cancel')
          }}</BaseButton>
          <BaseButton
            :variant="statusNext ? 'primary' : 'danger'"
            :loading="statusBusy"
            @click="handleStatusChange"
          >
            {{ t(statusNext ? 'Enable' : 'Disable') }}
          </BaseButton>
        </div>
      </div>
    </BaseModal>

    <!-- Credential usage -->
    <BaseModal v-model="showUsageModal" :title="t('Credential usage')" size="lg">
      <div v-if="usageCred" class="space-y-3">
        <div class="flex flex-wrap items-center gap-2">
          <p class="text-sm font-semibold text-ink">{{ usageCred.name }}</p>
          <span
            class="inline-flex items-center rounded-md border border-line bg-surface-2 px-2 py-0.5 text-xs font-medium text-subtle-ink"
          >
            {{ kindLabel(usageCred.kind) }}
          </span>
        </div>
        <p v-if="usageLoading" class="text-sm text-muted">{{ t('Loading…') }}</p>
        <p v-else-if="usageError" role="alert" class="text-sm text-danger">{{ t(usageError) }}</p>
        <template v-else-if="usage">
          <p
            v-if="!usage.applications.length && !usage.other_reference_count"
            class="text-sm text-muted"
          >
            {{ t('This credential is not referenced by an application.') }}
          </p>
          <ul v-if="usage.applications.length" class="space-y-2">
            <li
              v-for="dependent in usage.applications"
              :key="dependent.id"
              class="flex items-start gap-3 rounded-lg border border-line bg-surface-2/60 px-3.5 py-2.5 text-sm"
            >
              <ApplicationIcon :type-id="dependent.type_id" compact class="mt-0.5" />
              <div class="min-w-0 flex-1">
                <p class="font-medium text-ink">{{ dependent.name }}</p>
                <p class="mt-0.5 font-mono text-xs text-muted">{{ dependent.type_id }}</p>
                <p v-if="dependent.shared_spaces?.length" class="mt-1 text-xs text-muted">
                  {{ t('Shared into') }}: {{ dependent.shared_spaces.join(', ') }}
                </p>
              </div>
            </li>
          </ul>
          <p v-if="usage.other_reference_count" class="text-xs text-muted">
            {{
              t('{count} other server-side binding(s)', {
                count: usage.other_reference_count,
              })
            }}
          </p>
          <p class="text-xs text-muted">
            {{ t('{count} total reference(s)', { count: usage.total_references }) }}
          </p>
        </template>
      </div>
      <template #footer>
        <BaseButton variant="ghost" @click="showUsageModal = false">{{ t('Close') }}</BaseButton>
      </template>
    </BaseModal>

    <!-- Delete Confirmation Modal -->
    <BaseModal
      v-model="showDeleteModal"
      :title="
        deletingCred
          ? t('Delete credential: {name}', { name: deletingCred.name })
          : t('Delete credential')
      "
    >
      <div v-if="deletingCred" class="space-y-3">
        <div
          v-if="deletingCred.referenced_count > 0"
          class="space-y-2 rounded-lg border border-danger/30 bg-danger/10 p-3 text-xs text-danger"
        >
          <p>
            {{
              t(
                'This credential is still referenced. Deletion is refused until every dependency is rebound or removed.',
              )
            }}
          </p>
          <p v-if="deleteUsageLoading" class="text-muted">{{ t('Loading dependencies…') }}</p>
          <template v-else-if="deleteUsage">
            <p v-if="deleteUsage.applications.length" class="font-semibold text-ink">
              {{ t('Dependent applications') }}
            </p>
            <ul class="space-y-1">
              <li
                v-for="dependent in deleteUsage.applications"
                :key="dependent.id"
                class="text-ink"
              >
                {{ dependent.name }}
                <span class="text-muted">({{ dependent.type_id }})</span>
              </li>
            </ul>
            <p v-if="deleteUsage.other_reference_count" class="text-ink">
              {{
                t('{count} additional server-side binding(s) also reference this credential.', {
                  count: deleteUsage.other_reference_count,
                })
              }}
            </p>
          </template>
        </div>
        <p v-else class="text-sm text-ink">
          {{ t('Are you sure you want to delete this credential? This action cannot be undone.') }}
        </p>

        <p v-if="deleteError" role="alert" class="text-xs text-danger">
          {{ t(deleteError) }}
        </p>

        <div class="flex justify-end gap-2 pt-2">
          <BaseButton variant="ghost" @click="showDeleteModal = false">
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton variant="danger" :loading="deleting" @click="handleDelete">
            {{ t('Delete') }}
          </BaseButton>
        </div>
      </div>
    </BaseModal>
  </section>
</template>

<style scoped>
.credential-row:hover {
  background: color-mix(in srgb, var(--color-accent) 2.5%, var(--color-surface-1));
}
.credential-kind-icon {
  --kind-color: #475569;
  display: inline-grid;
  width: 38px;
  height: 38px;
  flex-shrink: 0;
  place-items: center;
  border: 1px solid color-mix(in srgb, var(--kind-color) 20%, var(--color-line));
  border-radius: 10px;
  color: var(--kind-color);
  background: linear-gradient(
    155deg,
    color-mix(in srgb, var(--kind-color) 12%, var(--color-surface-1)),
    color-mix(in srgb, var(--kind-color) 4%, var(--color-surface-1))
  );
}
.credential-kind-icon[data-kind='password'] {
  --kind-color: #475569;
}
.credential-kind-icon[data-kind='keypair'] {
  --kind-color: #0d9488;
}
.credential-kind-icon[data-kind='token'] {
  --kind-color: #7c3aed;
}
.credential-kind-icon[data-kind='certificate'] {
  --kind-color: #2563eb;
}
.credential-kind-icon[data-kind='ssh_ca'] {
  --kind-color: #0284c7;
}
.credential-kind-icon[data-kind='totp'] {
  --kind-color: #059669;
}
.credential-kind-icon[data-kind='access_key'] {
  --kind-color: #d97706;
}
.credential-kind-icon.is-disabled {
  --kind-color: var(--color-muted);
  opacity: 0.65;
}
:root[data-theme='dark'] .credential-kind-icon:not(.is-disabled) {
  color: color-mix(in srgb, var(--kind-color) 62%, white);
}
</style>
