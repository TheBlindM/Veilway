<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { computed, ref, watch, onBeforeUnmount } from 'vue'
import {
  api,
  ApiError,
  type CredentialSummary,
  type CredentialKind,
  type CredentialData,
} from '../../lib/api'
import { canEditWorkspace, ownsWorkspace } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { principalLabel } from '../../lib/principal'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import EmptyState from '../../components/base/EmptyState.vue'

const props = defineProps<{ slug: string; referenceRevision?: number }>()
const emit = defineEmits<{ error: [message: string]; changed: [] }>()

const credentials = ref<CredentialSummary[]>([])
const memberNames = ref<Record<string, string>>({})
const loading = ref(true)
const loadError = ref('')
const actionNotice = ref('')

// Create Modal State
const showCreateModal = ref(false)
const creating = ref(false)
const createError = ref('')
const editingCred = ref<CredentialSummary | null>(null)
const rotateMaterial = ref(false)

const formKind = ref<string>('password')
const formName = ref('')
const formDescription = ref('')

// Password fields
const formUsername = ref('')
const formPassword = ref('')

// Keypair fields
const formPrivateKey = ref('')
const formPassphrase = ref('')
const formPublicKey = ref('')

// Token fields
const formSecret = ref('')

// Certificate fields
const formClientCert = ref('')
const formCertPrivateKey = ref('')
const formCaCert = ref('')

const kindOptions = computed(() => [
  { value: 'password', label: t('Password') },
  { value: 'keypair', label: t('Keypair') },
  { value: 'token', label: t('Token') },
  { value: 'certificate', label: t('Certificate') },
])

// Reveal Modal State
const showRevealModal = ref(false)
const revealingCred = ref<CredentialSummary | null>(null)
const revealedData = ref<CredentialData | null>(null)
const revealing = ref(false)
const revealError = ref('')
const copiedField = ref('')

// Delete Modal State
const showDeleteModal = ref(false)
const deletingCred = ref<CredentialSummary | null>(null)
const deleting = ref(false)
const deleteError = ref('')

let loadVersion = 0
let createVersion = 0
let revealVersion = 0
let deleteVersion = 0

function clearSensitiveState() {
  ++createVersion
  ++revealVersion
  ++deleteVersion
  showCreateModal.value = false
  showRevealModal.value = false
  showDeleteModal.value = false
  resetCreateForm()
  editingCred.value = null
  revealingCred.value = null
  deletingCred.value = null
  revealedData.value = null
  copiedField.value = ''
  creating.value = false
  revealing.value = false
  deleting.value = false
}
onBeforeUnmount(() => {
  ++loadVersion
  clearSensitiveState()
})
watch(
  showCreateModal,
  (open) => {
    if (!open) {
      ++createVersion
      resetCreateForm()
      editingCred.value = null
      creating.value = false
    }
  },
  { flush: 'sync' },
)
watch(
  showRevealModal,
  (open) => {
    if (!open) {
      ++revealVersion
      revealedData.value = null
      revealingCred.value = null
      revealing.value = false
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

function resetCreateForm() {
  formKind.value = 'password'
  formName.value = ''
  formDescription.value = ''
  formUsername.value = ''
  formPassword.value = ''
  formPrivateKey.value = ''
  formPassphrase.value = ''
  formPublicKey.value = ''
  formSecret.value = ''
  formClientCert.value = ''
  formCertPrivateKey.value = ''
  formCaCert.value = ''
  createError.value = ''
}

function openCreateModal() {
  resetCreateForm()
  editingCred.value = null
  showCreateModal.value = true
}

function openEditModal(cred: CredentialSummary) {
  resetCreateForm()
  editingCred.value = cred
  rotateMaterial.value = false
  formName.value = cred.name
  formDescription.value = cred.description ?? ''
  formKind.value = cred.kind
  showCreateModal.value = true
}

async function handleCreate() {
  if (creating.value) return
  const version = ++createVersion
  const slug = props.slug
  const editing = editingCred.value
  const writeMaterial = !editing || rotateMaterial.value
  createError.value = ''
  const name = formName.value.trim()
  if (!name) {
    createError.value = t('Name is required.')
    return
  }

  let data: Record<string, unknown> = {}
  if (writeMaterial && formKind.value === 'password') {
    if (!formPassword.value) {
      createError.value = t('Password is required.')
      return
    }
    data = {
      type: 'password',
      username: formUsername.value.trim() || undefined,
      password: formPassword.value,
    }
  } else if (writeMaterial && formKind.value === 'keypair') {
    if (!formPrivateKey.value.trim()) {
      createError.value = t('Private key is required.')
      return
    }
    data = {
      type: 'keypair',
      private_key: formPrivateKey.value.trim(),
      passphrase: formPassphrase.value || undefined,
      public_key: formPublicKey.value.trim() || undefined,
    }
  } else if (writeMaterial && formKind.value === 'token') {
    if (!formSecret.value.trim()) {
      createError.value = t('Token secret is required.')
      return
    }
    data = {
      type: 'token',
      secret: formSecret.value,
    }
  } else if (writeMaterial && formKind.value === 'certificate') {
    if (!formClientCert.value.trim() || !formCertPrivateKey.value.trim()) {
      createError.value = t('Client certificate and private key are required.')
      return
    }
    data = {
      type: 'certificate',
      client_cert: formClientCert.value.trim(),
      private_key: formCertPrivateKey.value.trim(),
      ca_cert: formCaCert.value.trim() || undefined,
    }
  }

  creating.value = true
  try {
    const created = editing
      ? await api.updateCredential(slug, editing.id, {
          name,
          description: formDescription.value.trim(),
          data: writeMaterial ? data : undefined,
        })
      : await api.createCredential(slug, {
          name,
          kind: formKind.value as CredentialKind,
          description: formDescription.value.trim() || undefined,
          data,
        })
    if (version !== createVersion) return
    if (editing)
      credentials.value = credentials.value.map((c) => (c.id === created.id ? created : c))
    else credentials.value.push(created)
    showCreateModal.value = false
    resetCreateForm()
    actionNotice.value = t(
      editing
        ? 'Credential "{name}" updated successfully.'
        : 'Credential "{name}" created successfully.',
      { name: created.name },
    )
    emit('changed')
  } catch (e) {
    if (version !== createVersion) return
    if (e instanceof ApiError && (e.status === 409 || e.code === 'CONFLICT')) {
      createError.value = t('A credential with this name already exists in this workspace.')
    } else {
      createError.value = e instanceof ApiError ? e.message : t('Failed to create credential.')
    }
  } finally {
    if (version === createVersion) creating.value = false
  }
}

function openRevealModal(cred: CredentialSummary) {
  revealingCred.value = cred
  revealedData.value = null
  revealError.value = ''
  copiedField.value = ''
  showRevealModal.value = true
}

async function handleReveal() {
  if (!revealingCred.value || revealing.value) return
  const version = ++revealVersion
  const slug = props.slug
  const id = revealingCred.value.id
  revealing.value = true
  revealError.value = ''
  try {
    const data = await api.revealCredential(slug, id)
    if (version !== revealVersion || !showRevealModal.value) return
    revealedData.value = data
  } catch (e) {
    if (version !== revealVersion) return
    revealError.value = e instanceof ApiError ? e.message : t('Failed to reveal credential.')
  } finally {
    if (version === revealVersion) revealing.value = false
  }
}

function openDeleteModal(cred: CredentialSummary) {
  deletingCred.value = cred
  deleteError.value = ''
  showDeleteModal.value = true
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
    if (e instanceof ApiError && (e.status === 409 || e.code === 'CONFLICT')) {
      deleteError.value = t(
        'Cannot delete credential: it is actively referenced by one or more targets or connections.',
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
  <BaseCard id="credentials" :title="t('Credentials')" :aria-label="t('Credentials')">
    <template #actions>
      <BaseButton size="sm" variant="ghost" v-if="canEditWorkspace" @click="openCreateModal">
        {{ t('New credential') }}
      </BaseButton>
    </template>

    <p class="mb-4 text-xs leading-relaxed text-muted">
      {{
        t(
          'Save reusable passwords, SSH keys, tokens, and certificates for this workspace. Agents can use their references without reading stored secrets.',
        )
      }}
    </p>

    <p v-if="actionNotice" role="status" class="mb-3 text-xs text-ok">
      {{ actionNotice }}
    </p>
    <p v-if="loadError" role="alert" class="mb-3 text-xs text-danger">
      {{ loadError }}
    </p>

    <div v-if="loading" class="py-4">
      <BaseSkeleton :lines="3" :label="t('Loading credentials…')" />
    </div>

    <EmptyState
      v-else-if="credentials.length === 0"
      :title="t('No credentials')"
      :hint="
        t(
          'Store passwords, SSH keypairs, API tokens, or client certificates to securely authenticate targets.',
        )
      "
    />

    <ul v-else class="mb-4 divide-y divide-line">
      <li
        v-for="cred in credentials"
        :key="cred.id"
        class="flex flex-col gap-3 py-3 sm:flex-row sm:items-start sm:justify-between"
      >
        <div class="min-w-0 space-y-1.5">
          <div class="flex flex-wrap items-center gap-2">
            <span class="font-mono text-sm font-semibold text-ink">{{ cred.name }}</span>
            <BaseTag :tone="kindTone(cred.kind)">{{ kindLabel(cred.kind) }}</BaseTag>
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
            <span
              >{{ t('Created by:') }} {{ principalLabel(cred.created_by, memberNames) }}</span
            >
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

        <div class="flex shrink-0 items-center gap-2 sm:mt-0">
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
          <BaseButton size="sm" variant="ghost" v-if="ownsWorkspace" @click="openRevealModal(cred)">
            {{ t('Reveal') }}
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

    <!-- Create Credential Modal -->
    <BaseModal
      v-model="showCreateModal"
      :title="t(editingCred ? 'Edit credential' : 'Create credential')"
    >
      <form class="space-y-4" @submit.prevent="handleCreate">
        <BaseSegmented
          v-if="!editingCred"
          v-model="formKind"
          :label="t('Credential type')"
          :options="kindOptions"
        />

        <div class="grid gap-3 sm:grid-cols-2">
          <BaseInput
            v-model="formName"
            :label="t('Credential name')"
            placeholder="deploy-key"
            :maxlength="80"
            required
          />
          <BaseInput
            v-model="formDescription"
            :label="t('Description')"
            placeholder="Production deploy key"
            :maxlength="256"
            :hint="
              t(
                'Names and descriptions are visible to authorized agents. Keep secrets in the secret fields.',
              )
            "
          />
        </div>

        <label v-if="editingCred" class="flex items-center gap-2 text-sm text-ink">
          <input v-model="rotateMaterial" type="checkbox" />
          {{ t('Replace secret material') }}
        </label>
        <p v-if="editingCred" class="text-xs text-muted">
          {{
            t(
              'Keep the reference unchanged; every linked target uses the new material on its next connection.',
            )
          }}
        </p>
        <template v-if="!editingCred || rotateMaterial">
          <!-- Password Type Fields -->
          <template v-if="formKind === 'password'">
            <BaseInput
              v-model="formUsername"
              :label="t('Username (optional)')"
              placeholder="deploy"
            />
            <BaseInput
              v-model="formPassword"
              :label="t('Password')"
              type="password"
              placeholder="••••••••••••"
              required
            />
          </template>

          <!-- Keypair Type Fields -->
          <template v-else-if="formKind === 'keypair'">
            <BaseTextarea
              v-model="formPrivateKey"
              :label="t('Private key')"
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;..."
              :rows="5"
              required
            />
            <BaseInput
              v-model="formPassphrase"
              :label="t('Passphrase (optional)')"
              type="password"
              placeholder="Key passphrase if encrypted"
            />
            <BaseTextarea
              v-model="formPublicKey"
              :label="t('Public key (optional)')"
              placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..."
              :rows="2"
            />
          </template>

          <!-- Token Type Fields -->
          <template v-else-if="formKind === 'token'">
            <BaseInput
              v-model="formSecret"
              :label="t('Token secret')"
              type="password"
              placeholder="ghp_xxxxxxxxxxxx"
              required
            />
          </template>

          <!-- Certificate Type Fields -->
          <template v-else-if="formKind === 'certificate'">
            <BaseTextarea
              v-model="formClientCert"
              :label="t('Client certificate (PEM)')"
              placeholder="-----BEGIN CERTIFICATE-----&#10;..."
              :rows="4"
              required
            />
            <BaseTextarea
              v-model="formCertPrivateKey"
              :label="t('Private key (PEM)')"
              placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;..."
              :rows="4"
              required
            />
            <BaseTextarea
              v-model="formCaCert"
              :label="t('CA certificate (optional)')"
              placeholder="-----BEGIN CERTIFICATE-----&#10;..."
              :rows="3"
            />
          </template>
        </template>
        <p v-if="createError" role="alert" class="text-xs text-danger">
          {{ createError }}
        </p>

        <div class="flex justify-end gap-2 pt-2">
          <BaseButton type="button" variant="ghost" @click="showCreateModal = false">
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton type="submit" variant="primary" :loading="creating">
            {{ t(editingCred ? 'Save changes' : 'Create') }}
          </BaseButton>
        </div>
      </form>
    </BaseModal>

    <!-- Reveal & Decrypt Modal -->
    <BaseModal
      v-model="showRevealModal"
      :title="
        revealingCred
          ? t('Reveal credential: {name}', { name: revealingCred.name })
          : t('Reveal credential')
      "
    >
      <div v-if="revealingCred" class="space-y-4">
        <!-- Security Audit Warning Banner -->
        <div class="rounded-lg border border-warn/30 bg-warn/10 p-3.5 text-xs text-warn">
          <div class="flex items-start gap-2">
            <span class="text-base" aria-hidden="true">⚠️</span>
            <div class="space-y-1">
              <p class="font-semibold">{{ t('Security Audit Notice') }}</p>
              <p class="leading-relaxed">
                {{
                  t(
                    'Viewing this credential records a "credential.reveal" audit event with your administrator identity and timestamp.',
                  )
                }}
              </p>
            </div>
          </div>
        </div>

        <!-- Before Reveal: Confirmation -->
        <div v-if="!revealedData" class="space-y-4 pt-1">
          <div class="rounded-md border border-line bg-surface-2 p-3 text-xs">
            <p>
              <span class="text-muted">{{ t('Credential:') }}</span>
              <span class="font-semibold text-ink">{{ revealingCred.name }}</span>
            </p>
            <p class="mt-1">
              <span class="text-muted">{{ t('Type:') }}</span>
              <span class="font-semibold text-ink">{{ kindLabel(revealingCred.kind) }}</span>
            </p>
            <p class="mt-1">
              <span class="text-muted">{{ t('Reference:') }}</span>
              <code class="font-mono text-ink">cred_{{ revealingCred.id }}</code>
            </p>
          </div>

          <p v-if="revealError" role="alert" class="text-xs text-danger">
            {{ revealError }}
          </p>

          <div class="flex justify-end gap-2">
            <BaseButton variant="ghost" @click="showRevealModal = false">
              {{ t('Cancel') }}
            </BaseButton>
            <BaseButton variant="danger" :loading="revealing" @click="handleReveal">
              {{ t('Confirm and reveal') }}
            </BaseButton>
          </div>
        </div>

        <!-- After Reveal: Decrypted Content -->
        <div v-else class="space-y-4 pt-1">
          <!-- Password -->
          <template v-if="revealedData.type === 'password'">
            <div v-if="revealedData.username" class="space-y-1">
              <span class="text-xs font-semibold text-ink">{{ t('Username') }}</span>
              <div class="flex items-center gap-2">
                <input
                  readonly
                  :value="revealedData.username"
                  class="base-input flex-1 font-mono text-xs"
                />
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.username!, 'username')"
                >
                  {{ copiedField === 'username' ? t('Copied!') : t('Copy') }}
                </BaseButton>
              </div>
            </div>
            <div class="space-y-1">
              <span class="text-xs font-semibold text-ink">{{ t('Password') }}</span>
              <div class="flex items-center gap-2">
                <input
                  readonly
                  :value="revealedData.password"
                  class="base-input flex-1 font-mono text-xs"
                />
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.password, 'password')"
                >
                  {{ copiedField === 'password' ? t('Copied!') : t('Copy') }}
                </BaseButton>
              </div>
            </div>
          </template>

          <!-- Keypair -->
          <template v-else-if="revealedData.type === 'keypair'">
            <div class="space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-ink">{{ t('Private key') }}</span>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.private_key, 'private_key')"
                >
                  {{ copiedField === 'private_key' ? t('Copied!') : t('Copy private key') }}
                </BaseButton>
              </div>
              <textarea
                readonly
                :value="revealedData.private_key"
                rows="6"
                class="base-input w-full resize-y font-mono text-xs"
              />
            </div>
            <div v-if="revealedData.passphrase" class="space-y-1">
              <span class="text-xs font-semibold text-ink">{{ t('Passphrase') }}</span>
              <div class="flex items-center gap-2">
                <input
                  readonly
                  :value="revealedData.passphrase"
                  class="base-input flex-1 font-mono text-xs"
                />
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.passphrase!, 'passphrase')"
                >
                  {{ copiedField === 'passphrase' ? t('Copied!') : t('Copy') }}
                </BaseButton>
              </div>
            </div>
            <div v-if="revealedData.public_key" class="space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-ink">{{ t('Public key') }}</span>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.public_key!, 'public_key')"
                >
                  {{ copiedField === 'public_key' ? t('Copied!') : t('Copy public key') }}
                </BaseButton>
              </div>
              <textarea
                readonly
                :value="revealedData.public_key"
                rows="3"
                class="base-input w-full resize-y font-mono text-xs"
              />
            </div>
          </template>

          <!-- Token -->
          <template v-else-if="revealedData.type === 'token'">
            <div class="space-y-1">
              <span class="text-xs font-semibold text-ink">{{ t('Token secret') }}</span>
              <div class="flex items-center gap-2">
                <input
                  readonly
                  :value="revealedData.secret"
                  class="base-input flex-1 font-mono text-xs"
                />
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.secret, 'token')"
                >
                  {{ copiedField === 'token' ? t('Copied!') : t('Copy') }}
                </BaseButton>
              </div>
            </div>
          </template>

          <!-- Certificate -->
          <template v-else-if="revealedData.type === 'certificate'">
            <div class="space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-ink">{{ t('Client certificate') }}</span>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.client_cert, 'client_cert')"
                >
                  {{ copiedField === 'client_cert' ? t('Copied!') : t('Copy certificate') }}
                </BaseButton>
              </div>
              <textarea
                readonly
                :value="revealedData.client_cert"
                rows="4"
                class="base-input w-full resize-y font-mono text-xs"
              />
            </div>
            <div class="space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-ink">{{ t('Private key') }}</span>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.private_key, 'cert_private_key')"
                >
                  {{ copiedField === 'cert_private_key' ? t('Copied!') : t('Copy private key') }}
                </BaseButton>
              </div>
              <textarea
                readonly
                :value="revealedData.private_key"
                rows="4"
                class="base-input w-full resize-y font-mono text-xs"
              />
            </div>
            <div v-if="revealedData.ca_cert" class="space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-ink">{{ t('CA certificate') }}</span>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  @click="copyText(revealedData.ca_cert!, 'ca_cert')"
                >
                  {{ copiedField === 'ca_cert' ? t('Copied!') : t('Copy CA') }}
                </BaseButton>
              </div>
              <textarea
                readonly
                :value="revealedData.ca_cert"
                rows="3"
                class="base-input w-full resize-y font-mono text-xs"
              />
            </div>
          </template>

          <div class="flex justify-end pt-2">
            <BaseButton variant="secondary" @click="showRevealModal = false">
              {{ t('Close') }}
            </BaseButton>
          </div>
        </div>
      </div>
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
          class="rounded-lg border border-danger/30 bg-danger/10 p-3 text-xs text-danger"
        >
          {{
            t(
              'Warning: This credential is actively referenced by {count} target(s) or connection(s). Deletion will be rejected until all references are unlinked.',
              { count: deletingCred.referenced_count },
            )
          }}
        </div>
        <p v-else class="text-sm text-ink">
          {{ t('Are you sure you want to delete this credential? This action cannot be undone.') }}
        </p>

        <p v-if="deleteError" role="alert" class="text-xs text-danger">
          {{ deleteError }}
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
