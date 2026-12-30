<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type ApplicationCredentialSlot,
  type CredentialKind,
  type CredentialSummary,
} from '../../lib/api'
import {
  inlineKindsForSlot,
  isSavedInlineCompatible,
  resolveInlineSlotSubmission,
  sshAuthForCredentialKind,
  supportsInlineSlot,
  usernameModeForSlot,
  type InlineCapableKind,
  type InlineSlotContext,
  type InlineSlotState,
} from '../../lib/inline-credential'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import CredentialFileInput from '../workspaces/CredentialFileInput.vue'
import TotpCodeButton from '../workspaces/TotpCodeButton.vue'
import TotpMaterialFields from '../workspaces/TotpMaterialFields.vue'

const state = defineModel<InlineSlotState>({ required: true })

const props = withDefaults(
  defineProps<{
    workspaceSlug: string
    slotDef: ApplicationCredentialSlot
    context: InlineSlotContext
    credentials: CredentialSummary[]
    credentialsLoading?: boolean
    credentialsError?: boolean
    reusableId: string
    reusableAuthentication?: 'password' | 'private_key' | 'certificate'
    suggestedName: string
    required?: boolean
  }>(),
  {
    credentialsLoading: false,
    credentialsError: false,
    reusableAuthentication: undefined,
    required: false,
  },
)

const emit = defineEmits<{
  'update:reusableId': [id: string]
  'update:reusableAuthentication': [auth: 'password' | 'private_key' | 'certificate']
  newCredential: []
  promoted: [credential: CredentialSummary]
}>()

const promoteOpen = ref(false)
const promoteName = ref('')
const promoteBusy = ref(false)
const promoteError = ref('')
const fileScope = ref(0)
let requestVersion = 0

onBeforeUnmount(() => {
  requestVersion++
})

watch(
  () => [props.workspaceSlug, props.slotDef.alias] as const,
  () => {
    requestVersion++
    promoteOpen.value = false
    promoteBusy.value = false
    promoteError.value = ''
    fileScope.value++
  },
)

const inlineKinds = computed(() => inlineKindsForSlot(props.slotDef, props.context))
const canInline = computed(() => supportsInlineSlot(props.slotDef, props.context))
const activeInlineKind = computed<InlineCapableKind>(() =>
  inlineKinds.value.includes(state.value.inlineKind)
    ? state.value.inlineKind
    : (inlineKinds.value[0] ?? 'password'),
)

watch(
  inlineKinds,
  (kinds) => {
    if (kinds.length && !kinds.includes(state.value.inlineKind)) {
      state.value.inlineKind = kinds[0]!
    }
  },
  { immediate: true },
)

const usernameMode = computed(() => usernameModeForSlot(props.slotDef, props.context))
const slotLabel = computed(() =>
  t(
    props.slotDef.display_name ||
      (props.slotDef.alias === 'route_proxy'
        ? 'Proxy credential'
        : props.slotDef.alias === 'route_proxy_ca'
          ? 'Proxy private CA'
          : props.slotDef.alias),
  ),
)
const savedInlineCompatible = computed(() =>
  isSavedInlineCompatible(state.value, props.slotDef, props.context),
)
const hasSavedInline = computed(() =>
  Boolean(savedInlineCompatible.value && !state.value.replacing),
)
const hasInlineTopBar = computed(
  () => inlineKindOptions.value.length > 1 || savedInlineCompatible.value,
)

const savedKindLabel = computed(() => {
  if (props.slotDef.alias === 'route_proxy_ca') return t('Inline CA certificate saved')
  const kind = state.value.savedInlineKind
  if (kind === 'keypair') return t('Inline private key saved')
  if (kind === 'token') return t('Inline secret token saved')
  if (kind === 'totp') return t('Inline TOTP secret saved')
  if (kind === 'access_key') return t('Inline access key saved')
  return t('Inline password saved')
})

const inlineKindOptions = computed(() =>
  inlineKinds.value.map((kind) => ({
    value: kind,
    label:
      kind === 'keypair'
        ? t('Private key')
        : kind === 'token'
          ? t('Token')
          : kind === 'totp'
            ? t('TOTP')
            : kind === 'access_key'
              ? t('Access key')
              : t('Password'),
  })),
)

const reusableOptions = computed(() => {
  const reference = props.reusableId
  const jumpAuth = props.reusableAuthentication
  const matchesKind = (kind: CredentialKind) => {
    if (!props.slotDef.accepted_kinds.includes(kind)) return false
    if (
      props.context.typeId === 'http-tunnel' &&
      props.slotDef.alias === 'primary' &&
      props.context.httpRequiredKind
    ) {
      return kind === props.context.httpRequiredKind
    }
    if (!jumpAuth) return true
    if (jumpAuth === 'private_key') return kind === 'keypair'
    if (jumpAuth === 'certificate') return kind === 'certificate' || kind === 'ssh_ca'
    return kind === 'password'
  }
  const options = props.credentials
    .filter(
      (credential) =>
        (credential.enabled && matchesKind(credential.kind)) || credential.id === reference,
    )
    .map((credential) => ({
      value: credential.id,
      label: jumpAuth ? credential.name : `${credential.name} · ${t(credential.kind)}`,
      disabled: !credential.enabled,
    }))
  if (reference && !options.some((option) => option.value === reference)) {
    options.unshift({ value: reference, label: t('Configured credential'), disabled: false })
  }
  if (reference && !props.slotDef.required && jumpAuth === undefined) {
    options.unshift({ value: '', label: t('Not bound'), disabled: false })
  }
  return options
})

function setMode(mode: 'inline' | 'reusable') {
  if (state.value.mode === mode) return
  state.value.mode = mode
  promoteOpen.value = false
  promoteError.value = ''
}

function setInlineKind(kind: InlineCapableKind) {
  state.value.inlineKind = kind
  promoteError.value = ''
}

function startReplace() {
  state.value.replacing = true
  promoteOpen.value = false
  promoteError.value = ''
}

function cancelReplace() {
  clearTypedMaterial()
  promoteOpen.value = false
  promoteError.value = ''
}

function openPromote() {
  promoteError.value = ''
  if (!hasSavedInline.value) {
    const resolved = resolveInlineSlotSubmission(state.value, props.slotDef, props.context, {
      requireMaterial: true,
    })
    if (resolved.kind === 'error') {
      promoteError.value = t(resolved.message)
      return
    }
  }
  if (!promoteName.value.trim()) {
    promoteName.value = props.suggestedName
  }
  promoteOpen.value = true
}

function closePromote() {
  if (promoteBusy.value) return
  promoteOpen.value = false
  promoteError.value = ''
}

function clearTypedMaterial() {
  state.value.username = ''
  state.value.password = ''
  state.value.privateKey = ''
  state.value.passphrase = ''
  state.value.token = ''
  state.value.accessKeyId = ''
  state.value.secretAccessKey = ''
  state.value.sessionToken = ''
  state.value.totpSecret = ''
  state.value.totpAlgorithm = 'SHA1'
  state.value.totpDigits = 6
  state.value.totpPeriod = 30
  state.value.replacing = false
}

async function submitPromote() {
  if (promoteBusy.value) return
  promoteError.value = ''
  const name = promoteName.value.trim()
  if (!name) {
    promoteError.value = t('Name is required.')
    return
  }

  const version = ++requestVersion
  const slug = props.workspaceSlug

  if (hasSavedInline.value) {
    const cleanId = state.value.savedInlineRef.replace(/^cred_/, '')
    promoteBusy.value = true
    try {
      const promoted = await api.promoteCredential(slug, cleanId, { name })
      if (version !== requestVersion) return
      state.value.savedInlineRef = ''
      state.value.savedInlineKind = ''
      state.value.replacing = false
      state.value.mode = 'reusable'
      if (props.reusableAuthentication !== undefined) {
        emit('update:reusableAuthentication', sshAuthForCredentialKind(promoted.kind))
      }
      emit('update:reusableId', promoted.id)
      promoteOpen.value = false
      promoteName.value = ''
      emit('promoted', promoted)
    } catch (cause) {
      if (version !== requestVersion) return
      if (cause instanceof ApiError && (cause.status === 409 || cause.code === 'CONFLICT')) {
        promoteError.value = t('A credential with this name already exists in this workspace.')
      } else {
        promoteError.value =
          cause instanceof ApiError ? cause.message : t('Failed to create credential.')
      }
    } finally {
      if (version === requestVersion) promoteBusy.value = false
    }
    return
  }

  const resolved = resolveInlineSlotSubmission(state.value, props.slotDef, props.context, {
    requireMaterial: true,
  })
  if (resolved.kind === 'error') {
    promoteError.value = t(resolved.message)
    return
  }
  if (resolved.kind !== 'inline') return

  promoteBusy.value = true
  try {
    const created = await api.createCredential(slug, {
      name,
      kind: resolved.credentialKind,
      data: resolved.data,
    })
    if (version !== requestVersion) return
    clearTypedMaterial()
    state.value.savedInlineRef = ''
    state.value.savedInlineKind = ''
    state.value.mode = 'reusable'
    if (props.reusableAuthentication !== undefined) {
      emit('update:reusableAuthentication', sshAuthForCredentialKind(created.kind))
    }
    emit('update:reusableId', created.id)
    promoteOpen.value = false
    promoteName.value = ''
    emit('promoted', created)
  } catch (cause) {
    if (version !== requestVersion) return
    if (cause instanceof ApiError && (cause.status === 409 || cause.code === 'CONFLICT')) {
      promoteError.value = t('A credential with this name already exists in this workspace.')
    } else {
      promoteError.value =
        cause instanceof ApiError ? cause.message : t('Failed to create credential.')
    }
  } finally {
    if (version === requestVersion) promoteBusy.value = false
  }
}
</script>

<template>
  <div :data-credential-slot="slotDef.alias" class="grid min-w-0 gap-2.5">
    <div v-if="canInline" class="flex flex-wrap items-center justify-between gap-2">
      <span class="text-xs font-medium text-muted">
        {{ slotLabel }}<span v-if="required" class="ml-0.5 text-danger" aria-hidden="true">*</span>
      </span>
      <div
        role="group"
        :aria-label="slotLabel"
        class="inline-flex rounded-md border border-line bg-surface-0 p-0.5 text-xs"
      >
        <button
          type="button"
          data-credential-mode="inline"
          :aria-pressed="state.mode === 'inline'"
          class="rounded px-2.5 py-1 transition-colors"
          :class="
            state.mode === 'inline'
              ? 'bg-surface-1 font-medium text-accent shadow-xs'
              : 'text-muted hover:text-ink'
          "
          @click="setMode('inline')"
        >
          {{ t('Enter directly') }}
        </button>
        <button
          type="button"
          data-credential-mode="reusable"
          :aria-pressed="state.mode === 'reusable'"
          class="rounded px-2.5 py-1 transition-colors"
          :class="
            state.mode === 'reusable'
              ? 'bg-surface-1 font-medium text-accent shadow-xs'
              : 'text-muted hover:text-ink'
          "
          @click="setMode('reusable')"
        >
          {{ t('Reuse credential') }}
        </button>
      </div>
    </div>

    <!-- Mode A: Direct inline secret entry -->
    <div
      v-if="canInline && state.mode === 'inline'"
      class="grid min-w-0 gap-3 rounded-lg border border-line bg-surface-1 p-3"
    >
      <div v-if="hasSavedInline" class="flex flex-wrap items-center justify-between gap-2">
        <span class="text-sm font-medium text-ink">{{ savedKindLabel }}</span>
        <div class="flex flex-wrap items-center gap-2">
          <TotpCodeButton
            v-if="state.savedInlineKind === 'totp' && state.savedInlineRef"
            :slug="workspaceSlug"
            :credential-id="state.savedInlineRef.replace(/^cred_/, '')"
            @error="promoteError = $event"
          />
          <BaseButton
            v-if="!promoteOpen"
            type="button"
            size="sm"
            variant="secondary"
            data-promote-inline
            @click="openPromote"
          >
            {{ t('Save as credential') }}
          </BaseButton>
          <BaseButton
            type="button"
            size="sm"
            variant="ghost"
            data-replace-inline
            @click="startReplace"
          >
            {{ t('Replace credential') }}
          </BaseButton>
        </div>
      </div>

      <template v-else>
        <div v-if="hasInlineTopBar" class="flex flex-wrap items-center justify-between gap-2">
          <div
            v-if="inlineKindOptions.length > 1"
            role="group"
            :aria-label="t('Authentication')"
            class="inline-flex rounded-md border border-line bg-surface-0 p-0.5 text-xs"
          >
            <button
              v-for="option in inlineKindOptions"
              :key="option.value"
              type="button"
              :data-inline-kind="option.value"
              :aria-pressed="activeInlineKind === option.value"
              class="rounded px-2.5 py-1 transition-colors"
              :class="
                activeInlineKind === option.value
                  ? 'bg-surface-1 font-medium text-accent shadow-xs'
                  : 'text-muted hover:text-ink'
              "
              @click="setInlineKind(option.value)"
            >
              {{ option.label }}
            </button>
          </div>
          <button
            v-else-if="savedInlineCompatible"
            type="button"
            class="text-xs font-medium text-muted hover:text-ink hover:underline"
            @click="cancelReplace"
          >
            {{ t('Keep saved credential') }}
          </button>
          <div
            v-if="(inlineKindOptions.length > 1 && savedInlineCompatible) || !promoteOpen"
            class="ml-auto flex flex-wrap items-center gap-3"
          >
            <button
              v-if="inlineKindOptions.length > 1 && savedInlineCompatible"
              type="button"
              class="text-xs font-medium text-muted hover:text-ink hover:underline"
              @click="cancelReplace"
            >
              {{ t('Keep saved credential') }}
            </button>
            <button
              v-if="!promoteOpen"
              type="button"
              data-promote-inline
              class="text-xs font-medium text-accent hover:underline"
              @click="openPromote"
            >
              {{ t('Save as credential') }}
            </button>
          </div>
        </div>

        <!-- Inline Password -->
        <div
          v-if="activeInlineKind === 'password'"
          class="grid min-w-0 gap-3"
          :class="usernameMode !== 'external' ? 'sm:grid-cols-2' : ''"
        >
          <BaseInput
            v-if="usernameMode !== 'external'"
            v-model="state.username"
            data-inline-username
            :label="usernameMode === 'required' ? t('Username') : t('Username (optional)')"
            autocomplete="off"
            :required="usernameMode === 'required' && required"
          />
          <BaseInput
            v-model="state.password"
            data-inline-password
            :label="t('Password')"
            type="password"
            autocomplete="new-password"
            placeholder="••••••••••••"
            :hint="
              slotDef.alias === 'route_proxy'
                ? t('Leave blank if the proxy does not require authentication.')
                : usernameMode === 'external'
                  ? t('Supports Vault references: secret://backend/mount/path#field')
                  : undefined
            "
            :required="required"
          >
            <template v-if="!hasInlineTopBar && !promoteOpen" #label-action>
              <button
                type="button"
                data-promote-inline
                class="text-xs font-medium text-accent hover:underline"
                @click="openPromote"
              >
                {{ t('Save as credential') }}
              </button>
            </template>
          </BaseInput>
        </div>

        <!-- Inline SSH Private Key -->
        <div v-else-if="activeInlineKind === 'keypair'" class="grid min-w-0 gap-3">
          <BaseTextarea
            v-model="state.privateKey"
            data-inline-private-key
            :label="t('Private key')"
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;..."
            :rows="4"
            :required="required"
          >
            <template #label-action>
              <div class="flex flex-wrap items-center gap-3">
                <CredentialFileInput
                  :key="fileScope"
                  :class="!hasInlineTopBar && !promoteOpen ? '-my-1' : '-my-1 -mr-2'"
                  :label="t('Load private key from file')"
                  private-key
                  @loaded="state.privateKey = $event"
                />
                <button
                  v-if="!hasInlineTopBar && !promoteOpen"
                  type="button"
                  data-promote-inline
                  class="text-xs font-medium text-accent hover:underline"
                  @click="openPromote"
                >
                  {{ t('Save as credential') }}
                </button>
              </div>
            </template>
          </BaseTextarea>
          <BaseInput
            v-model="state.passphrase"
            data-inline-passphrase
            :label="t('Passphrase (optional)')"
            type="password"
            autocomplete="new-password"
            :placeholder="t('Key passphrase if encrypted')"
          />
        </div>

        <!-- Inline Proxy CA Certificate (PEM) -->
        <BaseTextarea
          v-else-if="slotDef.alias === 'route_proxy_ca'"
          v-model="state.token"
          data-inline-proxy-ca
          :label="t('CA certificate (PEM)')"
          placeholder="-----BEGIN CERTIFICATE-----&#10;..."
          :rows="4"
          :hint="t('Leave blank to trust standard system root CAs.')"
          :required="required"
        >
          <template #label-action>
            <div class="flex flex-wrap items-center gap-3">
              <CredentialFileInput
                :key="fileScope"
                :class="!hasInlineTopBar && !promoteOpen ? '-my-1' : '-my-1 -mr-2'"
                :label="t('Load CA certificate from file')"
                @loaded="state.token = $event"
              />
              <button
                v-if="!hasInlineTopBar && !promoteOpen"
                type="button"
                data-promote-inline
                class="text-xs font-medium text-accent hover:underline"
                @click="openPromote"
              >
                {{ t('Save as credential') }}
              </button>
            </div>
          </template>
        </BaseTextarea>

        <!-- Inline TOTP -->
        <TotpMaterialFields
          v-else-if="activeInlineKind === 'totp'"
          v-model:secret="state.totpSecret"
          v-model:algorithm="state.totpAlgorithm"
          v-model:digits="state.totpDigits"
          v-model:period="state.totpPeriod"
          :required="required"
        >
          <template v-if="!hasInlineTopBar && !promoteOpen" #label-action>
            <button
              type="button"
              data-promote-inline
              class="text-xs font-medium text-accent hover:underline"
              @click="openPromote"
            >
              {{ t('Save as credential') }}
            </button>
          </template>
        </TotpMaterialFields>

        <!-- Inline Access Key -->
        <div v-else-if="activeInlineKind === 'access_key'" class="grid min-w-0 gap-3">
          <div class="grid min-w-0 gap-3 sm:grid-cols-2">
            <BaseInput
              v-model="state.accessKeyId"
              data-inline-access-key-id
              :label="t(context.accessKeyLabels?.idLabel || 'Access Key ID')"
              autocomplete="off"
              :placeholder="context.accessKeyLabels?.idPlaceholder || 'AKIA...'"
              :maxlength="256"
              :required="required"
            />
            <BaseInput
              v-model="state.secretAccessKey"
              data-inline-secret-access-key
              :label="t(context.accessKeyLabels?.secretLabel || 'Secret Access Key')"
              type="password"
              autocomplete="new-password"
              placeholder="••••••••••••"
              :required="required"
            >
              <template v-if="!hasInlineTopBar && !promoteOpen" #label-action>
                <button
                  type="button"
                  data-promote-inline
                  class="text-xs font-medium text-accent hover:underline"
                  @click="openPromote"
                >
                  {{ t('Save as credential') }}
                </button>
              </template>
            </BaseInput>
          </div>
          <BaseInput
            v-if="context.accessKeyLabels?.showSessionToken !== false"
            v-model="state.sessionToken"
            data-inline-session-token
            :label="t('Session Token (optional)')"
            type="password"
            autocomplete="new-password"
            placeholder="••••••••••••"
            :hint="t('Optional temporary STS session token; supports Vault secret:// references.')"
          />
        </div>

        <!-- Inline Token / API Key -->
        <BaseInput
          v-else
          v-model="state.token"
          data-inline-token
          :label="t('API key or token')"
          type="password"
          autocomplete="new-password"
          placeholder="••••••••••••"
          :hint="t('Supports Vault references: secret://backend/mount/path#field')"
          :required="required"
        >
          <template v-if="!hasInlineTopBar && !promoteOpen" #label-action>
            <button
              type="button"
              data-promote-inline
              class="text-xs font-medium text-accent hover:underline"
              @click="openPromote"
            >
              {{ t('Save as credential') }}
            </button>
          </template>
        </BaseInput>
      </template>

      <!-- Inline Quick-Promote Bar (works both while typing and after saving!) -->
      <div
        v-if="promoteOpen"
        data-promote-panel
        class="grid gap-2.5 rounded-md border border-line bg-surface-2 p-3"
      >
        <BaseInput
          v-model="promoteName"
          data-promote-name
          :label="t('Credential name')"
          :placeholder="t('For example, production login')"
          :maxlength="80"
          :disabled="promoteBusy"
          @keydown.enter.prevent="submitPromote"
        />
        <p v-if="promoteError" role="alert" class="text-xs text-danger">{{ promoteError }}</p>
        <div class="flex flex-wrap justify-end gap-2">
          <BaseButton
            type="button"
            size="sm"
            variant="ghost"
            :disabled="promoteBusy"
            @click="closePromote"
          >
            {{ t('Cancel') }}
          </BaseButton>
          <BaseButton
            type="button"
            size="sm"
            data-confirm-promote
            :loading="promoteBusy"
            @click="submitPromote"
          >
            {{ t('Save as reusable credential') }}
          </BaseButton>
        </div>
      </div>
      <p v-else-if="promoteError" role="alert" class="text-xs text-danger">{{ promoteError }}</p>
    </div>

    <!-- Mode B: Reuse an existing workspace credential -->
    <template v-else>
      <BaseSkeleton v-if="credentialsLoading" :lines="2" :label="t('Loading credentials')" />
      <div
        v-else-if="reusableAuthentication !== undefined"
        class="grid min-w-0 gap-3 sm:grid-cols-2"
      >
        <BaseSelect
          :model-value="reusableAuthentication"
          :label="t('Authentication')"
          :options="[
            { value: 'password', label: t('Password') },
            { value: 'private_key', label: t('Private key') },
            { value: 'certificate', label: t('Certificate') },
          ]"
          @update:model-value="
            emit(
              'update:reusableAuthentication',
              $event as 'password' | 'private_key' | 'certificate',
            )
          "
        />
        <BaseSelect
          :model-value="reusableId"
          :label="t('Credential')"
          :options="reusableOptions"
          searchable
          :required="required"
          @update:model-value="
            emit('update:reusableId', String($event ?? '').replace(/^cred_/, ''))
          "
        >
          <template #empty="{ close }">
            <BaseButton
              type="button"
              size="sm"
              variant="ghost"
              @click="
                () => {
                  close()
                  emit('newCredential')
                }
              "
            >
              {{ t('New credential') }}
            </BaseButton>
          </template>
          <template #label-action>
            <button
              type="button"
              class="text-xs font-medium text-accent hover:underline"
              @click="emit('newCredential')"
            >
              {{ t('New credential') }}
            </button>
          </template>
        </BaseSelect>
      </div>
      <BaseSelect
        v-else
        :model-value="reusableId"
        :label="slotLabel"
        :placeholder="!required ? t('Not bound') : undefined"
        :hint="
          (slotDef.description ? t(slotDef.description) : undefined) ||
          (!reusableOptions.length && !credentialsError
            ? t('No matching credentials in this scope.')
            : undefined)
        "
        :options="reusableOptions"
        searchable
        :required="required"
        @update:model-value="emit('update:reusableId', String($event ?? '').replace(/^cred_/, ''))"
      >
        <template #empty="{ close }">
          <BaseButton
            type="button"
            size="sm"
            variant="ghost"
            @click="
              () => {
                close()
                emit('newCredential')
              }
            "
          >
            {{ t('New credential') }}
          </BaseButton>
        </template>
        <template #label-action>
          <button
            type="button"
            class="text-xs font-medium text-accent hover:underline"
            @click="emit('newCredential')"
          >
            {{ t('New credential') }}
          </button>
        </template>
      </BaseSelect>
    </template>
  </div>
</template>
