<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  api,
  ApiError,
  type SecretBackend,
  type SecretBackendHealth,
  type SecretBackendType,
  type VaultAuthConfig,
} from '../../lib/api'
import { formatDateTime, t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import EmptyState from '../../components/base/EmptyState.vue'

const backends = ref<SecretBackend[]>([])
const loading = ref(true)
const loadError = ref('')
const notice = ref('')

// Health check state per backend ID
const checkingId = ref('')
const healthById = ref<Record<string, SecretBackendHealth>>({})

// Create / Edit modal state
const modalOpen = ref(false)
const editing = ref<SecretBackend | null>(null)
const saving = ref(false)
const formError = ref('')

const formName = ref('')
const formType = ref<SecretBackendType>('vault')
const formAddress = ref('')
const formNamespace = ref('')
const formAuthMethod = ref<'token' | 'approle' | 'kubernetes'>('token')
const formToken = ref('')
const formRoleId = ref('')
const formSecretId = ref('')
const formAuthMount = ref('')
const formK8sRole = ref('')
const formAllowedPaths = ref('')
const formCaCertPem = ref('')
const formTlsSkipVerify = ref(false)

// Delete confirmation state
const deleteTarget = ref<SecretBackend | null>(null)
const deleteOpen = ref(false)
const deleting = ref(false)
const deleteError = ref('')

// Live secret:// reference test state
const testRef = ref('')
const testingRef = ref(false)
const testRefResult = ref('')
const testRefError = ref('')

async function loadBackends() {
  loading.value = true
  loadError.value = ''
  try {
    backends.value = await api.listSecretBackends()
  } catch (e) {
    loadError.value = e instanceof ApiError ? e.message : t('Failed to load secret backends.')
  } finally {
    loading.value = false
  }
}

function resetForm() {
  formName.value = ''
  formType.value = 'vault'
  formAddress.value = ''
  formNamespace.value = ''
  formAuthMethod.value = 'token'
  formToken.value = ''
  formRoleId.value = ''
  formSecretId.value = ''
  formAuthMount.value = ''
  formK8sRole.value = ''
  formAllowedPaths.value = ''
  formCaCertPem.value = ''
  formTlsSkipVerify.value = false
  formError.value = ''
}

function openCreate() {
  editing.value = null
  resetForm()
  modalOpen.value = true
}

function openEdit(backend: SecretBackend) {
  editing.value = backend
  resetForm()
  formName.value = backend.name
  formType.value = backend.backend_type
  formAddress.value = backend.address
  formNamespace.value = backend.namespace ?? ''
  formAuthMethod.value = backend.auth.method
  if (backend.auth.method === 'approle') {
    formRoleId.value = backend.auth.role_id
    formAuthMount.value = backend.auth.mount ?? ''
  } else if (backend.auth.method === 'kubernetes') {
    formK8sRole.value = backend.auth.role
    formAuthMount.value = backend.auth.mount ?? ''
  }
  formAllowedPaths.value = backend.allowed_paths.join('\n')
  formCaCertPem.value = backend.ca_cert_pem ?? ''
  formTlsSkipVerify.value = backend.tls_skip_verify
  modalOpen.value = true
}

async function handleSave() {
  if (saving.value) return
  formError.value = ''
  const name = formName.value.trim()
  const address = formAddress.value.trim()
  if (!name || !address) {
    formError.value = t('Backend name and Vault address are required.')
    return
  }

  let auth: VaultAuthConfig
  if (formAuthMethod.value === 'token') {
    if (!editing.value && !formToken.value.trim()) {
      formError.value = t('Vault token is required.')
      return
    }
    auth = {
      method: 'token',
      token: formToken.value.trim() || undefined,
    }
  } else if (formAuthMethod.value === 'approle') {
    if (!formRoleId.value.trim()) {
      formError.value = t('AppRole role ID is required.')
      return
    }
    if (!editing.value && !formSecretId.value.trim()) {
      formError.value = t('AppRole secret ID is required.')
      return
    }
    auth = {
      method: 'approle',
      role_id: formRoleId.value.trim(),
      secret_id: formSecretId.value.trim() || undefined,
      mount: formAuthMount.value.trim() || undefined,
    }
  } else {
    if (!formK8sRole.value.trim()) {
      formError.value = t('Kubernetes auth role is required.')
      return
    }
    auth = {
      method: 'kubernetes',
      role: formK8sRole.value.trim(),
      mount: formAuthMount.value.trim() || undefined,
    }
  }

  const allowedPaths = formAllowedPaths.value
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)

  saving.value = true
  try {
    const input = {
      name,
      backend_type: formType.value,
      address,
      namespace: formNamespace.value.trim() || null,
      auth,
      ca_cert_pem: formCaCertPem.value.trim() || null,
      tls_skip_verify: formTlsSkipVerify.value,
      allowed_paths: allowedPaths,
    }
    const saved = editing.value
      ? await api.updateSecretBackend(editing.value.id, input)
      : await api.createSecretBackend(input)
    if (editing.value) {
      backends.value = backends.value.map((b) => (b.id === saved.id ? saved : b))
      notice.value = t('Secret backend "{name}" updated.', { name: saved.name })
    } else {
      backends.value = [...backends.value, saved]
      notice.value = t('Secret backend "{name}" created.', { name: saved.name })
    }
    modalOpen.value = false
  } catch (e) {
    formError.value = e instanceof ApiError ? e.message : t('Failed to save secret backend.')
  } finally {
    saving.value = false
  }
}

async function handleCheck(backend: SecretBackend) {
  if (checkingId.value) return
  checkingId.value = backend.id
  try {
    const health = await api.checkSecretBackend(backend.id)
    healthById.value = { ...healthById.value, [backend.id]: health }
  } catch (e) {
    healthById.value = {
      ...healthById.value,
      [backend.id]: {
        healthy: false,
        error: e instanceof ApiError ? e.message : t('Health check failed.'),
      },
    }
  } finally {
    checkingId.value = ''
  }
}

function openDelete(backend: SecretBackend) {
  deleteTarget.value = backend
  deleteError.value = ''
  deleteOpen.value = true
}

async function handleDelete() {
  if (!deleteTarget.value || deleting.value) return
  const target = deleteTarget.value
  deleting.value = true
  deleteError.value = ''
  try {
    await api.deleteSecretBackend(target.id)
    backends.value = backends.value.filter((b) => b.id !== target.id)
    deleteOpen.value = false
    notice.value = t('Secret backend "{name}" deleted.', { name: target.name })
  } catch (e) {
    if (e instanceof ApiError && e.code === 'CREDENTIAL_IN_USE') {
      deleteError.value = t(
        'Cannot delete secret backend: workspace credentials still reference it.',
      )
    } else {
      deleteError.value = e instanceof ApiError ? e.message : t('Failed to delete secret backend.')
    }
  } finally {
    deleting.value = false
  }
}

async function handleTestResolve() {
  if (testingRef.value || !testRef.value.trim()) return
  testingRef.value = true
  testRefResult.value = ''
  testRefError.value = ''
  try {
    const res = await api.testResolveSecretRef(testRef.value.trim())
    testRefResult.value = t(
      res.non_empty
        ? 'Resolved field "{field}" from backend "{backend}" (non-empty value verified).'
        : 'Resolved field "{field}" from backend "{backend}" (value is empty).',
      { field: res.field, backend: res.backend },
    )
  } catch (e) {
    testRefError.value =
      e instanceof ApiError ? e.message : t('Failed to resolve secret reference.')
  } finally {
    testingRef.value = false
  }
}

function authLabel(auth: VaultAuthConfig): string {
  switch (auth.method) {
    case 'token':
      return t('Token')
    case 'approle':
      return 'AppRole'
    case 'kubernetes':
      return 'Kubernetes'
  }
}

onMounted(() => {
  void loadBackends()
})
</script>

<template>
  <BaseCard id="settings-secret-backends" :title="t('Secret backends (Vault / OpenBao)')">
    <template #actions>
      <BaseButton size="sm" @click="openCreate">
        <BaseIcon name="plus" :size="15" />{{ t('Add backend') }}
      </BaseButton>
    </template>

    <div class="grid gap-4">
      <p class="text-sm leading-relaxed text-muted">
        {{
          t(
            'Connect HashiCorp Vault or OpenBao to resolve live secret:// references and issue 5-minute ephemeral SSH CA user certificates without storing target passwords or SSH private keys in SQLite.',
          )
        }}
      </p>

      <BaseFeedback v-if="notice">{{ notice }}</BaseFeedback>
      <BaseFeedback v-if="loadError" tone="danger" :diagnostic="loadError">
        <template #actions>
          <BaseButton size="sm" variant="secondary" @click="loadBackends">{{
            t('Try again')
          }}</BaseButton>
        </template>
      </BaseFeedback>

      <BaseSkeleton v-if="loading" :lines="3" :label="t('Loading secret backends…')" />

      <EmptyState
        v-else-if="!backends.length && !loadError"
        class="!py-6"
        icon="key"
        :title="t('No secret backends configured')"
        :hint="
          t('Add a Vault or OpenBao server, or set VEILWAY_VAULT_ADDR via environment variables.')
        "
      >
        <BaseButton class="mt-2" size="sm" @click="openCreate">
          <BaseIcon name="plus" :size="15" />{{ t('Add backend') }}
        </BaseButton>
      </EmptyState>

      <ul v-else class="grid gap-3">
        <li
          v-for="backend in backends"
          :key="backend.id"
          class="rounded-lg border border-line bg-surface-1 p-4"
        >
          <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div class="min-w-0 space-y-1">
              <div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                <span class="font-semibold text-ink">{{ backend.name }}</span>
                <span class="text-xs font-medium text-muted">
                  {{ backend.backend_type === 'openbao' ? 'OpenBao' : 'Vault' }} ·
                  {{ authLabel(backend.auth) }}
                </span>
                <BaseTag
                  v-if="healthById[backend.id]"
                  dot
                  :tone="healthById[backend.id].healthy ? 'success' : 'danger'"
                >
                  {{ healthById[backend.id].healthy ? t('Healthy') : t('Unreachable') }}
                </BaseTag>
              </div>
              <p class="truncate font-mono text-xs text-muted">{{ backend.address }}</p>
              <p class="text-xs text-muted">
                <template v-if="backend.namespace">
                  {{ t('Namespace:') }} <code>{{ backend.namespace }}</code> ·
                </template>
                <template v-if="backend.allowed_paths.length">
                  {{ t('Allowed paths:') }}
                  <code>{{ backend.allowed_paths.join(', ') }}</code>
                </template>
                <template v-else>{{ t('All paths allowed') }}</template>
                · {{ t('Updated') }} {{ formatDateTime(backend.updated_at) }}
              </p>
              <p
                v-if="healthById[backend.id]?.error"
                role="alert"
                class="text-xs font-medium text-danger"
              >
                {{ healthById[backend.id].error }}
              </p>
            </div>
            <div class="flex shrink-0 flex-wrap items-center gap-2">
              <BaseButton
                size="sm"
                variant="secondary"
                :loading="checkingId === backend.id"
                @click="handleCheck(backend)"
              >
                {{ t('Check health') }}
              </BaseButton>
              <BaseButton size="sm" variant="secondary" @click="openEdit(backend)">
                {{ t('Edit') }}
              </BaseButton>
              <BaseButton size="sm" variant="ghost" @click="openDelete(backend)">
                {{ t('Delete') }}
              </BaseButton>
            </div>
          </div>
        </li>
      </ul>

      <!-- Test secret:// reference resolver -->
      <form
        class="grid gap-2 rounded-lg border border-line bg-surface-2/60 p-3.5"
        @submit.prevent="handleTestResolve"
      >
        <div class="flex flex-col gap-2 sm:flex-row sm:items-end">
          <div class="min-w-0 flex-1">
            <BaseInput
              v-model="testRef"
              :label="t('Test secret:// reference')"
              placeholder="secret://vault-prod/secret/db#password"
            />
          </div>
          <BaseButton
            type="submit"
            size="sm"
            variant="secondary"
            :loading="testingRef"
            :disabled="!testRef.trim()"
          >
            {{ t('Test resolve') }}
          </BaseButton>
        </div>
        <p v-if="testRefResult" role="status" class="text-xs font-medium text-ok">
          {{ testRefResult }}
        </p>
        <p v-if="testRefError" role="alert" class="text-xs font-medium text-danger">
          {{ testRefError }}
        </p>
      </form>
    </div>

    <!-- Create / Edit Modal -->
    <BaseModal
      v-model="modalOpen"
      :title="t(editing ? 'Edit secret backend' : 'Add secret backend')"
      :dismissible="!saving"
    >
      <form @submit.prevent="handleSave">
        <fieldset :disabled="saving" class="grid min-w-0 gap-4">
          <div class="grid gap-3 sm:grid-cols-2">
            <BaseInput
              v-model="formName"
              :label="t('Backend name')"
              placeholder="vault-prod"
              :maxlength="64"
              required
            />
            <BaseSegmented
              v-model="formType"
              :label="t('Backend type')"
              :options="[
                { value: 'vault', label: 'Vault' },
                { value: 'openbao', label: 'OpenBao' },
              ]"
            />
          </div>

          <div class="grid gap-3 sm:grid-cols-2">
            <BaseInput
              v-model="formAddress"
              :label="t('Server URL')"
              placeholder="https://vault.internal:8200"
              required
            />
            <BaseInput
              v-model="formNamespace"
              :label="t('Namespace (optional)')"
              placeholder="admin/prod"
            />
          </div>

          <BaseSegmented
            v-model="formAuthMethod"
            :label="t('Authentication method')"
            :options="[
              { value: 'token', label: t('Token') },
              { value: 'approle', label: 'AppRole' },
              { value: 'kubernetes', label: 'Kubernetes' },
            ]"
          />

          <template v-if="formAuthMethod === 'token'">
            <BaseInput
              v-model="formToken"
              type="password"
              :label="t('Vault token')"
              :placeholder="editing ? t('Leave blank to keep existing token') : 'hvs.xxxxxx'"
              :required="!editing"
            />
          </template>
          <template v-else-if="formAuthMethod === 'approle'">
            <div class="grid gap-3 sm:grid-cols-2">
              <BaseInput v-model="formRoleId" :label="t('AppRole role ID')" required />
              <BaseInput
                v-model="formAuthMount"
                :label="t('Auth mount (optional)')"
                placeholder="approle"
              />
            </div>
            <BaseInput
              v-model="formSecretId"
              type="password"
              :label="t('AppRole secret ID')"
              :placeholder="editing ? t('Leave blank to keep existing secret ID') : '••••••••••••'"
              :required="!editing"
            />
          </template>
          <template v-else>
            <div class="grid gap-3 sm:grid-cols-2">
              <BaseInput
                v-model="formK8sRole"
                :label="t('Kubernetes role')"
                placeholder="veilway"
                required
              />
              <BaseInput
                v-model="formAuthMount"
                :label="t('Auth mount (optional)')"
                placeholder="kubernetes"
              />
            </div>
          </template>

          <BaseTextarea
            v-model="formAllowedPaths"
            :label="t('Allowed path prefixes (optional, one per line)')"
            placeholder="secret/prod&#10;ssh/sign/deploy"
            :rows="3"
          />

          <BaseTextarea
            v-model="formCaCertPem"
            :label="t('Custom CA certificate PEM (optional)')"
            placeholder="-----BEGIN CERTIFICATE-----&#10;..."
            :rows="3"
          />

          <label class="flex items-center gap-2 text-xs text-muted">
            <input v-model="formTlsSkipVerify" type="checkbox" />
            {{ t('Skip TLS certificate verification') }}
          </label>

          <p v-if="formError" role="alert" class="text-xs text-danger">{{ formError }}</p>

          <div class="flex justify-end gap-2 pt-2">
            <BaseButton type="button" variant="ghost" @click="modalOpen = false">
              {{ t('Cancel') }}
            </BaseButton>
            <BaseButton type="submit" variant="primary" :loading="saving">
              {{ t(editing ? 'Save changes' : 'Create') }}
            </BaseButton>
          </div>
        </fieldset>
      </form>
    </BaseModal>

    <!-- Delete Confirmation Modal -->
    <BaseModal v-model="deleteOpen" :title="t('Delete secret backend')" :dismissible="!deleting">
      <div class="grid gap-4">
        <p class="text-sm text-ink">
          {{
            t('Delete secret backend "{name}"? Any unreferenced Vault tokens will be removed.', {
              name: deleteTarget?.name ?? '',
            })
          }}
        </p>
        <p v-if="deleteError" role="alert" class="text-xs text-danger">{{ deleteError }}</p>
        <div class="flex justify-end gap-2">
          <BaseButton variant="ghost" :disabled="deleting" @click="deleteOpen = false">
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
