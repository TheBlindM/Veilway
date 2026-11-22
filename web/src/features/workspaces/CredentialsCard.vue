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
import { principalLabel } from '../../lib/principal'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import CredentialEditorModal from './CredentialEditorModal.vue'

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

function kindTone(kind: CredentialKind): 'neutral' | 'success' | 'warning' | 'danger' {
  switch (kind) {
    case 'password':
      return 'neutral'
    case 'keypair':
      return 'success'
    case 'token':
      return 'warning'
    case 'certificate':
      return 'danger'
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
    case 'certificate':
      return t('Certificate')
  }
}

watch(
  () => props.slug,
  () => {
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
</script>

<template>
  <BaseCard
    id="credentials"
    :title="heading ? t('Credentials') : undefined"
    :aria-label="t('Credentials')"
  >
    <template v-if="canEditWorkspace && (credentials.length || loadError)" #actions>
      <BaseButton @click="openCreateModal">
        <BaseIcon name="plus" :size="16" />{{ t('New credential') }}
      </BaseButton>
    </template>

    <BaseFeedback v-if="actionNotice" class="mb-4">{{ actionNotice }}</BaseFeedback>
    <BaseFeedback v-if="loadError" class="mb-4" tone="danger" :diagnostic="loadError">
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="load">{{ t('Try again') }}</BaseButton>
      </template>
    </BaseFeedback>

    <BaseSkeleton v-if="loading" class="py-4" :lines="3" :label="t('Loading credentials…')" />

    <EmptyState
      v-else-if="!credentials.length && !loadError"
      class="!border-0 !py-6"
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

    <ul v-else-if="credentials.length" class="divide-y divide-line">
      <li
        v-for="cred in credentials"
        :key="cred.id"
        class="flex flex-col gap-3 py-3 sm:flex-row sm:items-start sm:justify-between"
      >
        <div class="min-w-0 space-y-1.5">
          <div class="flex flex-wrap items-center gap-2">
            <span class="font-mono text-sm font-semibold text-ink">{{ cred.name }}</span>
            <BaseTag :tone="kindTone(cred.kind)">{{ kindLabel(cred.kind) }}</BaseTag>
            <BaseTag :tone="cred.enabled ? 'success' : 'warning'">
              {{ t(cred.enabled ? 'Active' : 'Disabled') }}
            </BaseTag>
            <button
              type="button"
              class="inline-flex max-w-full min-w-0 items-center gap-1 truncate rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-muted hover:text-ink"
              :title="t('Copy reference: cred_{id}', { id: cred.id })"
              @click="copyText(`cred_${cred.id}`, `ref-${cred.id}`)"
            >
              <span class="truncate">cred_{{ cred.id }}</span>
              <span v-if="copiedField === `ref-${cred.id}`" class="text-ok font-sans text-[10px]">
                ({{ t('Copied') }})
              </span>
            </button>
          </div>
          <p v-if="cred.description" class="text-xs text-muted">
            {{ cred.description }}
          </p>
          <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
            <span>{{ t('Created by:') }} {{ principalLabel(cred.created_by, memberNames) }}</span>
            <span>·</span>
            <span>{{ t('Created:') }} {{ formatDateTime(cred.created_at) }}</span>
            <span>·</span>
            <span>
              {{
                t(cred.referenced_count === 1 ? '{count} reference' : '{count} references', {
                  count: cred.referenced_count,
                })
              }}
            </span>
          </div>
        </div>

        <div class="flex shrink-0 flex-wrap items-center gap-2 sm:mt-0">
          <BaseButton size="sm" variant="ghost" @click="openUsageModal(cred)">{{
            t('Usage')
          }}</BaseButton>
          <BaseButton
            size="sm"
            variant="ghost"
            v-if="
              ownsWorkspace ||
              (canEditWorkspace &&
                cred.material_owner_id === authState.user?.subject &&
                cred.referenced_count === 0)
            "
            @click="openEditModal(cred)"
            >{{ t('Edit / rotate') }}</BaseButton
          >
          <BaseButton size="sm" variant="ghost" v-if="ownsWorkspace" @click="openStatusModal(cred)">
            {{ t(cred.enabled ? 'Disable' : 'Enable') }}
          </BaseButton>
          <BaseButton
            size="sm"
            variant="danger"
            v-if="
              ownsWorkspace ||
              (canEditWorkspace &&
                cred.material_owner_id === authState.user?.subject &&
                cred.referenced_count === 0)
            "
            @click="openDeleteModal(cred)"
          >
            {{ t('Delete') }}
          </BaseButton>
        </div>
      </li>
    </ul>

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
        <p class="font-mono text-sm font-semibold text-ink">{{ usageCred.name }}</p>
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
              class="rounded-lg border border-line bg-surface-2 px-3 py-2 text-sm"
            >
              <p class="text-ink">{{ dependent.name }}</p>
              <p class="mt-0.5 font-mono text-[11px] text-muted">{{ dependent.type_id }}</p>
              <p v-if="dependent.shared_spaces?.length" class="mt-1 text-xs text-muted">
                {{ t('Shared into') }}: {{ dependent.shared_spaces.join(', ') }}
              </p>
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
  </BaseCard>
</template>
