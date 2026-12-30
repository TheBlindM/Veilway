<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type CredentialSummary,
  type CredentialKind,
  type SecretBackendSummary,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import { personalWorkspace } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { parseTotpMaterial, type TotpAlgorithm, type TotpDigits } from '../../lib/credential-totp'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import CredentialFileInput from './CredentialFileInput.vue'
import TotpMaterialFields from './TotpMaterialFields.vue'

const open = defineModel<boolean>({ default: false })
const props = withDefaults(
  defineProps<{
    slug: string
    editing?: CredentialSummary | null
    acceptedKinds?: CredentialKind[]
    initialName?: string
    initialUsername?: string
    submitLabel?: string
  }>(),
  {
    editing: null,
    acceptedKinds: () => [
      'password',
      'keypair',
      'token',
      'totp',
      'access_key',
      'certificate',
      'ssh_ca',
    ],
    initialName: '',
    initialUsername: '',
    submitLabel: 'Create',
  },
)
const emit = defineEmits<{ saved: [credential: CredentialSummary] }>()
const creating = ref(false)
const createError = ref('')
const rotateMaterial = ref(false)
const fileScope = ref(0)
let createVersion = 0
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

// Dynamic SSH CA (Vault / OpenBao) fields
const formSshCaBackend = ref('')
const formSshCaMount = ref('ssh')
const formSshCaRole = ref('')
const formSshCaPin = ref('')
const secretBackends = ref<SecretBackendSummary[]>([])

// TOTP fields
const formTotpSecret = ref('')
const formTotpAlgorithm = ref<TotpAlgorithm>('SHA1')
const formTotpDigits = ref<TotpDigits>(6)
const formTotpPeriod = ref(30)

// Access key fields
const formAccessKeyId = ref('')
const formSecretAccessKey = ref('')
const formSessionToken = ref('')

const isPersonalScope = computed(
  () => authState.mode !== 'local' || props.slug === personalWorkspace.value?.slug,
)

const kindOptions = computed(() =>
  [
    { value: 'password', label: t('Password') },
    { value: 'keypair', label: t('Keypair') },
    { value: 'token', label: t('Token') },
    { value: 'totp', label: t('TOTP') },
    { value: 'access_key', label: t('Access key') },
    { value: 'certificate', label: t('Certificate') },
    { value: 'ssh_ca', label: t('SSH CA (Vault)') },
  ].filter(
    (option) =>
      props.acceptedKinds.includes(option.value as CredentialKind) &&
      ((option.value !== 'totp' && option.value !== 'access_key') || isPersonalScope.value),
  ),
)

function resetCreateForm() {
  formKind.value = props.acceptedKinds[0] ?? 'password'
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
  formSshCaBackend.value = secretBackends.value[0]?.name ?? ''
  formSshCaMount.value = 'ssh'
  formSshCaRole.value = ''
  formSshCaPin.value = ''
  formTotpSecret.value = ''
  formTotpAlgorithm.value = 'SHA1'
  formTotpDigits.value = 6
  formTotpPeriod.value = 30
  formAccessKeyId.value = ''
  formSecretAccessKey.value = ''
  formSessionToken.value = ''
  createError.value = ''
}

function handleParsedTotpUri(meta: { issuer?: string; label?: string }) {
  if (!formName.value.trim()) {
    const suggested = meta.label || meta.issuer
    if (suggested) formName.value = suggested.slice(0, 80)
  }
}

async function loadBackendSummaries() {
  if (!open.value || formKind.value !== 'ssh_ca') return
  const list = await api.listSecretBackendSummaries().catch(() => [])
  secretBackends.value = list
  if (!formSshCaBackend.value.trim() && list.length > 0) {
    formSshCaBackend.value = list[0].name
  }
}

watch(
  () => [open.value, formKind.value] as const,
  ([isOpen, kind]) => {
    if (isOpen && kind === 'ssh_ca') {
      void loadBackendSummaries()
    }
  },
)

watch(
  () => [open.value, props.slug, props.editing] as const,
  () => {
    createVersion++
    fileScope.value++
    creating.value = false
    rotateMaterial.value = false
    resetCreateForm()
    if (open.value) {
      formName.value = props.editing?.name ?? props.initialName
      formDescription.value = props.editing?.description ?? ''
      formKind.value = props.editing?.kind ?? props.acceptedKinds[0] ?? 'password'
      formUsername.value = props.initialUsername
    }
  },
  { immediate: true, flush: 'sync' },
)
onBeforeUnmount(() => {
  createVersion++
  resetCreateForm()
})

async function handleCreate() {
  if (creating.value) return
  const version = ++createVersion
  const slug = props.slug
  const editing = props.editing
  const writeMaterial = !editing || rotateMaterial.value
  createError.value = ''
  const name = formName.value.trim()
  if (!name) {
    createError.value = t('Name is required.')
    return
  }

  if (!editing && !props.acceptedKinds.includes(formKind.value as CredentialKind)) return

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
  } else if (writeMaterial && formKind.value === 'totp') {
    try {
      const parsed = parseTotpMaterial({
        raw: formTotpSecret.value,
        algorithm: formTotpAlgorithm.value,
        digits: formTotpDigits.value,
        period: formTotpPeriod.value,
      })
      data = {
        type: 'totp',
        secret: parsed.secret,
        algorithm: parsed.algorithm,
        digits: parsed.digits,
        period: parsed.period,
      }
    } catch (cause) {
      createError.value =
        cause instanceof Error ? t(cause.message) : t('TOTP secret must be valid Base32.')
      return
    }
  } else if (writeMaterial && formKind.value === 'access_key') {
    if (!formAccessKeyId.value.trim() || !formSecretAccessKey.value.trim()) {
      createError.value = t('Access key ID and secret access key are required.')
      return
    }
    data = {
      type: 'access_key',
      access_key_id: formAccessKeyId.value.trim(),
      secret_access_key: formSecretAccessKey.value.trim(),
      session_token: formSessionToken.value.trim() || undefined,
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
  } else if (writeMaterial && formKind.value === 'ssh_ca') {
    if (!formSshCaBackend.value.trim() || !formSshCaRole.value.trim()) {
      createError.value = t('Secret backend and SSH CA role are required.')
      return
    }
    data = {
      type: 'ssh_ca',
      backend: formSshCaBackend.value.trim(),
      mount: formSshCaMount.value.trim() || 'ssh',
      role: formSshCaRole.value.trim(),
      ca_key_sha256: formSshCaPin.value.trim() || undefined,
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
    emit('saved', created)
    open.value = false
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
</script>

<template>
  <BaseModal
    v-model="open"
    :title="t(editing ? 'Edit credential' : 'Create credential')"
    :dismissible="!creating"
  >
    <form @submit.prevent="handleCreate">
      <fieldset :disabled="creating" class="grid min-w-0 gap-4">
        <BaseSegmented
          v-if="!editing && kindOptions.length > 1"
          v-model="formKind"
          :label="t('Credential type')"
          :options="kindOptions"
        />

        <div class="grid gap-3 sm:grid-cols-2">
          <BaseInput
            v-model="formName"
            :label="t('Credential name')"
            :placeholder="t('For example, production login')"
            :maxlength="80"
            required
          />
          <BaseInput
            v-model="formDescription"
            :label="t('Credential description')"
            :placeholder="t('Optional description')"
            :maxlength="256"
            :hint="
              t(
                'Names and descriptions are visible to authorized agents. Keep secrets in the secret fields.',
              )
            "
          />
        </div>

        <p
          v-if="!editing"
          class="rounded-lg border border-line bg-surface-2 p-3 text-xs text-muted"
        >
          {{
            t(
              authState.mode === 'local' && props.slug === personalWorkspace?.slug
                ? 'Save this credential in your personal vault to reuse it across your applications.'
                : 'This credential belongs to the current workspace. Members with connection-maintenance permission can replace it and bind it to other applications in this workspace.',
            )
          }}
        </p>
        <p v-else class="text-xs text-muted">
          {{
            t('Rotating affects all {count} referencing binding(s) in this workspace.', {
              count: editing.referenced_count,
            })
          }}
        </p>
        <label v-if="editing" class="flex items-center gap-2 text-sm text-ink">
          <input v-model="rotateMaterial" type="checkbox" />
          {{ t('Replace secret material') }}
        </label>
        <p v-if="editing" class="text-xs text-muted">
          {{
            t(
              'Keep the reference unchanged; every linked target uses the new material on its next connection.',
            )
          }}
        </p>
        <template v-if="!editing || rotateMaterial">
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
              :hint="t('Supports Vault references: secret://backend/mount/path#field')"
              required
            />
          </template>

          <!-- Keypair Type Fields -->
          <template v-else-if="formKind === 'keypair'">
            <CredentialFileInput
              :key="fileScope"
              :label="t('Load private key from file')"
              private-key
              @loaded="formPrivateKey = $event"
            />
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
              :placeholder="t('Key passphrase if encrypted')"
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
              :hint="t('Supports Vault references: secret://backend/mount/path#field')"
              required
            />
          </template>

          <!-- TOTP Type Fields -->
          <template v-else-if="formKind === 'totp'">
            <TotpMaterialFields
              v-model:secret="formTotpSecret"
              v-model:algorithm="formTotpAlgorithm"
              v-model:digits="formTotpDigits"
              v-model:period="formTotpPeriod"
              required
              @parsed-uri="handleParsedTotpUri"
            />
          </template>

          <!-- Access Key Type Fields -->
          <template v-else-if="formKind === 'access_key'">
            <BaseInput
              v-model="formAccessKeyId"
              data-access-key-id
              :label="t('Access Key ID')"
              placeholder="AKIA..."
              :maxlength="256"
              :hint="t('Supports Vault references: secret://backend/mount/path#field')"
              required
            />
            <BaseInput
              v-model="formSecretAccessKey"
              data-secret-access-key
              :label="t('Secret Access Key')"
              type="password"
              placeholder="••••••••••••"
              :hint="t('Supports Vault references: secret://backend/mount/path#field')"
              required
            />
            <BaseInput
              v-model="formSessionToken"
              data-session-token
              :label="t('Session Token (optional)')"
              type="password"
              placeholder="••••••••••••"
              :hint="
                t('Optional temporary STS session token; supports Vault secret:// references.')
              "
            />
          </template>

          <!-- Certificate Type Fields -->
          <template v-else-if="formKind === 'certificate'">
            <CredentialFileInput
              :key="`cert-${fileScope}`"
              :label="t('Load client certificate from file')"
              @loaded="formClientCert = $event"
            />
            <BaseTextarea
              v-model="formClientCert"
              :label="t('Client certificate (PEM)')"
              placeholder="-----BEGIN CERTIFICATE-----&#10;..."
              :rows="4"
              required
            />
            <CredentialFileInput
              :key="`key-${fileScope}`"
              :label="t('Load private key from file')"
              private-key
              @loaded="formCertPrivateKey = $event"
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

          <!-- Dynamic SSH CA (Vault / OpenBao) Fields -->
          <template v-else-if="formKind === 'ssh_ca'">
            <p class="rounded-lg border border-line bg-surface-2 p-3 text-xs text-muted">
              {{
                t(
                  'No SSH private key is stored. Each connection generates an ephemeral Ed25519 key in memory and signs a 5-minute user certificate via Vault / OpenBao.',
                )
              }}
            </p>
            <div v-if="secretBackends.length > 0" class="flex flex-wrap items-center gap-1.5">
              <span class="text-xs text-muted">{{ t('Configured backends:') }}</span>
              <button
                v-for="backend in secretBackends"
                :key="backend.id"
                type="button"
                class="rounded-md border px-2 py-0.5 text-xs font-medium transition"
                :class="
                  formSshCaBackend === backend.name
                    ? 'border-accent bg-accent-dim text-accent'
                    : 'border-line bg-surface-1 text-ink hover:bg-surface-2'
                "
                @click="formSshCaBackend = backend.name"
              >
                {{ backend.name }} ({{ backend.backend_type }})
              </button>
            </div>
            <BaseInput
              v-model="formSshCaBackend"
              :label="t('Secret backend name')"
              placeholder="vault-prod"
              required
            />
            <div class="grid gap-3 sm:grid-cols-2">
              <BaseInput
                v-model="formSshCaMount"
                :label="t('SSH secrets engine mount')"
                placeholder="ssh"
                required
              />
              <BaseInput
                v-model="formSshCaRole"
                :label="t('SSH CA signing role')"
                placeholder="deploy"
                required
              />
            </div>
            <BaseInput
              v-model="formSshCaPin"
              :label="t('Expected CA public key SHA256 (optional)')"
              placeholder="SHA256:..."
              :hint="
                t(
                  'Pin the signing CA fingerprint so certificates from an unexpected issuer are rejected locally.',
                )
              "
            />
          </template>
        </template>
        <p v-if="createError" role="alert" class="text-xs text-danger">
          {{ t(createError) }}
        </p>

        <div class="flex justify-end gap-2 pt-2">
          <BaseButton type="button" variant="ghost" @click="open = false">
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton type="submit" variant="primary" :loading="creating">
            {{ t(editing ? 'Save changes' : submitLabel) }}
          </BaseButton>
        </div>
      </fieldset>
    </form>
  </BaseModal>
</template>
