<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { t, formatDateTime } from '../../lib/i18n'
import { authState } from '../../lib/auth-session'
import {
  api,
  describeApiError,
  type AccountPasskey,
  type AccountSecurity,
  type TotpSetup,
} from '../../lib/api'
import { createPasskey, passkeysSupported } from '../../lib/webauthn'
import { renderSVG } from 'uqr'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseTag from '../../components/base/BaseTag.vue'

const isLocal = computed(() => authState.mode === 'local')
const passkeySupported = passkeysSupported()
const security = ref<AccountSecurity | null>(null)
const loading = ref(true)
const error = ref('')
const notice = ref('')
let noticeTimer: ReturnType<typeof setTimeout> | undefined

function messageOf(cause: unknown, fallback: string): string {
  return describeApiError(cause, fallback)
}

function flash(message: string) {
  notice.value = message
  if (noticeTimer) clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => {
    notice.value = ''
  }, 4000)
}

onBeforeUnmount(() => {
  if (noticeTimer) clearTimeout(noticeTimer)
})

async function load() {
  if (!isLocal.value) return
  loading.value = true
  error.value = ''
  try {
    security.value = await api.getAccountSecurity()
  } catch (cause) {
    error.value = messageOf(cause, 'Unable to load your security settings.')
  } finally {
    loading.value = false
  }
}

const preferredTime = computed(
  () => (value: number | null, never: string) =>
    value === null ? t(never) : formatDateTime(value),
)

const deleteBlockedText = computed(() => {
  const blockers = security.value?.delete_blockers ?? []
  if (blockers.length === 0) return security.value?.delete_blocked_reason ?? ''
  return blockers
    .map((blocker) =>
      blocker.code === 'workspace_owner'
        ? t(
            'You own {count} workspace(s): {workspaces}. Transfer ownership before deleting your account.',
            {
              count: blocker.count ?? 0,
              workspaces: (blocker.workspaces ?? []).join(', '),
            },
          )
        : t(
            'You are the last active platform administrator. Grant another administrator access first.',
          ),
    )
    .join(' ')
})

async function copyText(value: string, message: string) {
  try {
    await navigator.clipboard.writeText(value)
    flash(message)
  } catch {
    error.value = 'Copy failed. Select the text and copy it manually.'
  }
}

// --- Password -----------------------------------------------------------------
const passwordOpen = ref(false)
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const passwordCode = ref('')
const passwordBusy = ref(false)
const passwordError = ref('')

function openPassword() {
  currentPassword.value = ''
  newPassword.value = ''
  confirmPassword.value = ''
  passwordCode.value = ''
  passwordError.value = ''
  passwordOpen.value = true
}

async function submitPassword() {
  if (passwordBusy.value) return
  passwordError.value = ''
  if (currentPassword.value.length === 0) {
    passwordError.value = 'Enter your current password.'
    return
  }
  if (newPassword.value.length < 8) {
    passwordError.value = 'Use at least 8 characters for the new password.'
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    passwordError.value = 'The new passwords do not match.'
    return
  }
  if (newPassword.value === currentPassword.value) {
    passwordError.value = 'Choose a password different from the current one.'
    return
  }
  if (security.value?.totp.enabled && !passwordCode.value.trim()) {
    passwordError.value = 'Enter your authenticator or recovery code.'
    return
  }
  passwordBusy.value = true
  try {
    await api.changePassword(
      currentPassword.value,
      newPassword.value,
      passwordCode.value.trim() || undefined,
    )
    passwordOpen.value = false
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    passwordCode.value = ''
    flash('Password updated. Other signed-in sessions were signed out.')
  } catch (cause) {
    passwordError.value = messageOf(cause, 'Unable to change the password.')
  } finally {
    passwordBusy.value = false
  }
}

// --- Passkeys -----------------------------------------------------------------
const passkeyOpen = ref(false)
const passkeyPassword = ref('')
const passkeyCode = ref('')
const passkeyName = ref('This device')
const passkeyBusy = ref(false)
const passkeyError = ref('')

function openPasskey() {
  passkeyPassword.value = ''
  passkeyCode.value = ''
  passkeyName.value = 'This device'
  passkeyError.value = ''
  passkeyOpen.value = true
}

async function registerPasskey() {
  if (passkeyBusy.value) return
  passkeyError.value = ''
  if (!passkeyPassword.value) {
    passkeyError.value = 'Enter your current password to register a passkey.'
    return
  }
  if (!passkeyName.value.trim()) {
    passkeyError.value = 'Give this passkey a name.'
    return
  }
  if (security.value?.totp.enabled && !passkeyCode.value.trim()) {
    passkeyError.value = 'Enter your authenticator or recovery code.'
    return
  }
  passkeyBusy.value = true
  try {
    const options = await api.beginPasskeyRegistration(
      passkeyPassword.value,
      passkeyCode.value.trim() || undefined,
    )
    const credential = await createPasskey(options.publicKey)
    await api.finishPasskeyRegistration(options.ceremony_id, passkeyName.value.trim(), credential)
    passkeyOpen.value = false
    passkeyCode.value = ''
    await load()
    flash('Passkey registered. Other signed-in sessions were signed out.')
  } catch (cause) {
    passkeyError.value = messageOf(cause, 'Unable to register the passkey.')
  } finally {
    passkeyBusy.value = false
  }
}

const removeOpen = ref(false)
const removeTarget = ref<AccountPasskey | null>(null)
const removePassword = ref('')
const removeCode = ref('')
const removeBusy = ref(false)
const removeError = ref('')

function openRemove(passkey: AccountPasskey) {
  removeTarget.value = passkey
  removePassword.value = ''
  removeCode.value = ''
  removeError.value = ''
  removeOpen.value = true
}

async function submitRemove() {
  if (!removeTarget.value || removeBusy.value) return
  removeError.value = ''
  if (!removePassword.value) {
    removeError.value = 'Enter your current password to remove the passkey.'
    return
  }
  if (security.value?.totp.enabled && !removeCode.value.trim()) {
    removeError.value = 'Enter your authenticator or recovery code.'
    return
  }
  removeBusy.value = true
  try {
    await api.deletePasskey(
      removeTarget.value.id,
      removePassword.value,
      removeCode.value.trim() || undefined,
    )
    removeOpen.value = false
    removeCode.value = ''
    await load()
    flash('Passkey removed. Other signed-in sessions were signed out.')
  } catch (cause) {
    removeError.value = messageOf(cause, 'Unable to remove the passkey.')
  } finally {
    removeBusy.value = false
  }
}

// --- Two-step verification ----------------------------------------------------
const totpOpen = ref(false)
const totpStep = ref<'password' | 'scan'>('password')
const totpPassword = ref('')
const totpSetup = ref<TotpSetup | null>(null)
const totpCode = ref('')
const totpBusy = ref(false)
const totpError = ref('')

function openTotp() {
  totpStep.value = 'password'
  totpPassword.value = ''
  totpSetup.value = null
  totpCode.value = ''
  totpError.value = ''
  totpOpen.value = true
}

const qrSvg = computed(() =>
  totpSetup.value
    ? renderSVG(totpSetup.value.otpauth_uri, {
        border: 2,
        pixelSize: 4,
        whiteColor: '#ffffff',
        blackColor: '#111827',
      })
    : '',
)
const formattedSecret = computed(() =>
  (totpSetup.value?.secret ?? '').replace(/(.{4})/g, '$1 ').trim(),
)

async function beginTotp() {
  if (totpBusy.value) return
  totpError.value = ''
  if (!totpPassword.value) {
    totpError.value = 'Enter your current password to begin setup.'
    return
  }
  totpBusy.value = true
  try {
    totpSetup.value = await api.setupTotp(totpPassword.value)
    totpPassword.value = ''
    totpStep.value = 'scan'
  } catch (cause) {
    totpError.value = messageOf(cause, 'Unable to start two-step verification setup.')
  } finally {
    totpBusy.value = false
  }
}

async function confirmTotp() {
  if (totpBusy.value) return
  totpError.value = ''
  if (!/^\d{6}$/.test(totpCode.value.trim())) {
    totpError.value = 'Enter the six-digit code from your authenticator app.'
    return
  }
  totpBusy.value = true
  try {
    const result = await api.enableTotp(totpCode.value.trim())
    totpOpen.value = false
    totpCode.value = ''
    await load()
    showRecoveryCodes(result.recovery_codes, 'Two-step verification enabled')
  } catch (cause) {
    totpError.value = messageOf(cause, 'Unable to enable two-step verification.')
  } finally {
    totpBusy.value = false
  }
}

const disableOpen = ref(false)
const disablePassword = ref('')
const disableCode = ref('')
const disableBusy = ref(false)
const disableError = ref('')

function openDisable() {
  disablePassword.value = ''
  disableCode.value = ''
  disableError.value = ''
  disableOpen.value = true
}

async function submitDisable() {
  if (disableBusy.value) return
  disableError.value = ''
  if (!disablePassword.value || !disableCode.value.trim()) {
    disableError.value = 'Enter your password and a verification code.'
    return
  }
  disableBusy.value = true
  try {
    await api.disableTotp(disablePassword.value, disableCode.value.trim())
    disableOpen.value = false
    await load()
    flash('Two-step verification disabled.')
  } catch (cause) {
    disableError.value = messageOf(cause, 'Unable to disable two-step verification.')
  } finally {
    disableBusy.value = false
  }
}

const regenerateOpen = ref(false)
const regeneratePassword = ref('')
const regenerateCode = ref('')
const regenerateBusy = ref(false)
const regenerateError = ref('')

function openRegenerate() {
  regeneratePassword.value = ''
  regenerateCode.value = ''
  regenerateError.value = ''
  regenerateOpen.value = true
}

async function submitRegenerate() {
  if (regenerateBusy.value) return
  regenerateError.value = ''
  if (!regeneratePassword.value || !regenerateCode.value.trim()) {
    regenerateError.value = 'Enter your password and a current verification code.'
    return
  }
  regenerateBusy.value = true
  try {
    const result = await api.regenerateRecoveryCodes(
      regeneratePassword.value,
      regenerateCode.value.trim(),
    )
    regenerateOpen.value = false
    await load()
    showRecoveryCodes(result.recovery_codes, 'New recovery codes')
  } catch (cause) {
    regenerateError.value = messageOf(cause, 'Unable to regenerate recovery codes.')
  } finally {
    regenerateBusy.value = false
  }
}

// --- Recovery codes -----------------------------------------------------------
const codesOpen = ref(false)
const codes = ref<string[]>([])
const codesTitle = ref('')

function showRecoveryCodes(values: string[], title: string) {
  codes.value = values
  codesTitle.value = title
  codesOpen.value = true
}

// --- Delete account -----------------------------------------------------------
const deleteOpen = ref(false)
const deleteConfirm = ref('')
const deletePassword = ref('')
const deleteCode = ref('')
const deleteBusy = ref(false)
const deleteError = ref('')

function openDelete() {
  deleteConfirm.value = ''
  deletePassword.value = ''
  deleteCode.value = ''
  deleteError.value = ''
  deleteOpen.value = true
}

const deleteReady = computed(
  () =>
    Boolean(security.value?.can_delete) &&
    deleteConfirm.value === security.value?.username &&
    deletePassword.value.length > 0 &&
    (!security.value?.totp.enabled || deleteCode.value.trim().length > 0),
)

async function submitDelete() {
  if (deleteBusy.value || !deleteReady.value) return
  deleteError.value = ''
  deleteBusy.value = true
  try {
    await api.deleteAccount(deletePassword.value, deleteCode.value.trim() || undefined)
    window.location.assign('/login')
  } catch (cause) {
    deleteError.value = messageOf(cause, 'Unable to delete the account.')
  } finally {
    deleteBusy.value = false
  }
}

onMounted(() => {
  if (isLocal.value) void load()
  else loading.value = false
})
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Account security')"
      :description="
        t(
          'Manage the password, passkeys and two-step verification used to sign in to this console.',
        )
      "
    />

    <template v-if="!isLocal">
      <BaseCard
        :title="
          authState.mode === 'bootstrap'
            ? t('Bootstrap administrator')
            : t('Managed by your identity provider')
        "
      >
        <p class="text-sm leading-relaxed text-muted">
          {{
            authState.mode === 'bootstrap'
              ? t(
                  'This console uses a static bootstrap token. Account security settings are available only for local accounts.',
                )
              : t(
                  'This console signs you in through an external identity provider, so password, passkey and two-step verification settings are managed there.',
                )
          }}
        </p>
      </BaseCard>
    </template>

    <template v-else>
      <p v-if="notice" role="status" class="mb-4 text-xs font-medium text-accent">
        {{ t(notice) }}
      </p>
      <p v-if="error" role="alert" class="mb-4 text-xs font-medium text-danger">
        {{ t(error) }}
      </p>
      <p v-if="loading" class="text-sm text-muted">{{ t('Loading account security…') }}</p>

      <div v-else-if="security" class="grid gap-4">
        <!-- Password -->
        <BaseCard>
          <div class="flex flex-col gap-4 sm:flex-row sm:items-center">
            <span
              class="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-surface-2 text-muted"
              aria-hidden="true"
            >
              <BaseIcon name="lock" :size="21" />
            </span>
            <div class="min-w-0 flex-1">
              <h2 class="text-base font-semibold tracking-tight text-ink">
                {{ t('Password management') }}
              </h2>
              <p class="mt-1 text-sm leading-relaxed text-muted">
                {{
                  t(
                    'Change your password regularly. Changing it signs out every other browser signed in to this account.',
                  )
                }}
              </p>
            </div>
            <BaseButton class="sm:self-center" @click="openPassword">
              {{ t('Change password') }}
            </BaseButton>
          </div>
        </BaseCard>

        <!-- Passkeys -->
        <BaseCard>
          <div class="flex flex-col gap-4 sm:flex-row sm:items-start">
            <span
              class="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-surface-2 text-muted"
              aria-hidden="true"
            >
              <BaseIcon name="key" :size="21" />
            </span>
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-ink">
                  {{ t('Passkey sign-in') }}
                </h2>
                <BaseTag :tone="security.passkeys.length ? 'success' : 'neutral'">
                  {{ security.passkeys.length ? t('Enabled') : t('Not set up') }}
                </BaseTag>
              </div>
              <p class="mt-1 text-sm leading-relaxed text-muted">
                {{
                  t(
                    'Sign in without a password using a device passkey protected by your fingerprint, face or screen lock.',
                  )
                }}
              </p>
              <p v-if="!passkeySupported" class="mt-2 text-xs font-medium text-warn" role="status">
                {{ t('This browser or device does not support passkeys.') }}
              </p>
              <p
                v-else-if="!security.passkey_available"
                class="mt-2 text-xs font-medium text-warn"
                role="status"
              >
                {{ t(security.passkey_unavailable_reason || 'Passkeys are unavailable.') }}
              </p>
              <ul
                v-if="security.passkeys.length"
                class="mt-4 divide-y divide-line rounded-lg border border-line"
              >
                <li
                  v-for="passkey in security.passkeys"
                  :key="passkey.id"
                  class="flex flex-wrap items-center gap-3 px-3 py-2.5"
                >
                  <div class="min-w-0 flex-1">
                    <p class="truncate text-sm font-medium text-ink">{{ passkey.name }}</p>
                    <p class="mt-0.5 text-xs text-muted">
                      {{
                        t('Last used: {time}', {
                          time: preferredTime(passkey.last_used_at, 'Never used'),
                        })
                      }}
                    </p>
                  </div>
                  <BaseButton variant="ghost" size="sm" @click="openRemove(passkey)">
                    {{ t('Remove') }}
                  </BaseButton>
                </li>
              </ul>
              <p v-else class="mt-2 text-xs text-muted">{{ t('No passkeys registered yet.') }}</p>
            </div>
            <BaseButton
              class="sm:self-center"
              :disabled="!passkeySupported || !security.passkey_available"
              @click="openPasskey"
            >
              {{ t('Register passkey') }}
            </BaseButton>
          </div>
        </BaseCard>

        <!-- Two-step verification -->
        <BaseCard>
          <div class="flex flex-col gap-4 sm:flex-row sm:items-start">
            <span
              class="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-surface-2 text-muted"
              aria-hidden="true"
            >
              <BaseIcon name="shield" :size="21" />
            </span>
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-ink">
                  {{ t('Two-step verification') }}
                </h2>
                <BaseTag :tone="security.totp.enabled ? 'success' : 'warning'">
                  {{ security.totp.enabled ? t('Enabled') : t('Not enabled') }}
                </BaseTag>
              </div>
              <p class="mt-1 text-sm leading-relaxed text-muted">
                {{
                  t(
                    'Two-step verification (2FA) adds an extra layer of protection. After signing in with your password, enter the code generated by your authenticator app.',
                  )
                }}
              </p>
              <p v-if="security.totp.enabled" class="mt-2 text-xs text-muted">
                {{
                  security.totp.recovery_codes_remaining > 0
                    ? t('{count} recovery codes remaining.', {
                        count: security.totp.recovery_codes_remaining,
                      })
                    : t('No unused recovery codes remain. Generate a new set now.')
                }}
              </p>
            </div>
            <div class="flex flex-wrap gap-2 sm:flex-col sm:items-stretch">
              <BaseButton v-if="!security.totp.enabled" @click="openTotp">
                {{ t('Enable two-step verification') }}
              </BaseButton>
              <template v-else>
                <BaseButton variant="secondary" @click="openDisable">
                  {{ t('Disable') }}
                </BaseButton>
                <BaseButton variant="ghost" size="sm" @click="openRegenerate">
                  {{ t('Regenerate recovery codes') }}
                </BaseButton>
              </template>
            </div>
          </div>
        </BaseCard>

        <!-- Delete account -->
        <BaseCard>
          <div class="flex flex-col gap-4 sm:flex-row sm:items-start">
            <span
              class="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-danger/10 text-danger"
              aria-hidden="true"
            >
              <BaseIcon name="trash" :size="20" />
            </span>
            <div class="min-w-0 flex-1">
              <h2 class="text-base font-semibold tracking-tight text-ink">
                {{ t('Delete account') }}
              </h2>
              <p class="mt-1 text-sm leading-relaxed text-muted">
                {{
                  t(
                    'This action cannot be reversed. Your account, sessions, passkeys and two-step verification settings will be permanently deleted.',
                  )
                }}
              </p>
              <p v-if="deleteBlockedText" class="mt-2 text-xs font-medium text-warn" role="status">
                {{ deleteBlockedText }}
              </p>
            </div>
            <BaseButton
              variant="danger"
              class="sm:self-center"
              :disabled="!security.can_delete"
              @click="openDelete"
            >
              {{ t('Delete account') }}
            </BaseButton>
          </div>
        </BaseCard>
      </div>
    </template>

    <!-- Change password -->
    <BaseModal v-model="passwordOpen" :title="t('Change password')" size="md">
      <form class="grid gap-4" @submit.prevent="submitPassword">
        <BaseInput
          v-model="currentPassword"
          :label="t('Current password')"
          type="password"
          revealable
          autocomplete="current-password"
          required
        />
        <BaseInput
          v-model="newPassword"
          :label="t('New password')"
          type="password"
          revealable
          autocomplete="new-password"
          :hint="t('Use 8–128 characters.')"
          required
        />
        <BaseInput
          v-model="confirmPassword"
          :label="t('Confirm new password')"
          type="password"
          revealable
          autocomplete="new-password"
          required
        />
        <BaseInput
          v-if="security?.totp.enabled"
          v-model="passwordCode"
          :label="t('Verification code')"
          inputmode="text"
          autocomplete="one-time-code"
          maxlength="19"
          :hint="t('Authenticator code or a one-time recovery code.')"
          required
        />
        <p v-if="passwordError" role="alert" class="text-xs font-medium text-danger">
          {{ t(passwordError) }}
        </p>
      </form>
      <template #footer>
        <BaseButton variant="ghost" @click="passwordOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton :loading="passwordBusy" @click="submitPassword">
          {{ t('Save new password') }}
        </BaseButton>
      </template>
    </BaseModal>

    <!-- Register passkey -->
    <BaseModal
      v-model="passkeyOpen"
      :title="t('Register a passkey')"
      :description="
        t(
          'Your browser will ask for your fingerprint, face or screen lock. The passkey stays on this device.',
        )
      "
      size="md"
    >
      <form class="grid gap-4" @submit.prevent="registerPasskey">
        <BaseInput
          v-model="passkeyName"
          :label="t('Passkey name')"
          :hint="t('For example: MacBook, work laptop, security key.')"
          maxlength="64"
          required
        />
        <BaseInput
          v-model="passkeyPassword"
          :label="t('Current password')"
          type="password"
          revealable
          autocomplete="current-password"
          :hint="t('Confirms that a person at this browser is adding the passkey.')"
          required
        />
        <BaseInput
          v-if="security?.totp.enabled"
          v-model="passkeyCode"
          :label="t('Verification code')"
          inputmode="text"
          autocomplete="one-time-code"
          maxlength="19"
          :hint="t('Authenticator code or a one-time recovery code.')"
          required
        />
        <p v-if="passkeyError" role="alert" class="text-xs font-medium text-danger">
          {{ t(passkeyError) }}
        </p>
      </form>
      <template #footer>
        <BaseButton variant="ghost" @click="passkeyOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton :loading="passkeyBusy" @click="registerPasskey">
          {{ t('Continue with passkey') }}
        </BaseButton>
      </template>
    </BaseModal>

    <!-- Remove passkey -->
    <BaseModal v-model="removeOpen" :title="t('Remove passkey')" size="md">
      <div class="grid gap-4">
        <p class="text-sm leading-relaxed text-muted">
          {{
            t('Remove “{name}”? You can register it again at any time.', {
              name: removeTarget?.name ?? '',
            })
          }}
        </p>
        <BaseInput
          v-model="removePassword"
          :label="t('Current password')"
          type="password"
          revealable
          autocomplete="current-password"
          required
        />
        <BaseInput
          v-if="security?.totp.enabled"
          v-model="removeCode"
          :label="t('Verification code')"
          inputmode="text"
          autocomplete="one-time-code"
          maxlength="19"
          :hint="t('Authenticator code or a one-time recovery code.')"
          required
        />
        <p v-if="removeError" role="alert" class="text-xs font-medium text-danger">
          {{ t(removeError) }}
        </p>
      </div>
      <template #footer>
        <BaseButton variant="ghost" @click="removeOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton variant="danger" :loading="removeBusy" @click="submitRemove">
          {{ t('Remove passkey') }}
        </BaseButton>
      </template>
    </BaseModal>

    <!-- Enable two-step verification -->
    <BaseModal v-model="totpOpen" :title="t('Enable two-step verification')" size="lg">
      <template v-if="totpStep === 'password'">
        <form class="grid gap-4" @submit.prevent="beginTotp">
          <p class="text-sm leading-relaxed text-muted">
            {{
              t(
                'You will scan a QR code with an authenticator app, then enter a six-digit code to confirm.',
              )
            }}
          </p>
          <BaseInput
            v-model="totpPassword"
            :label="t('Current password')"
            type="password"
            revealable
            autocomplete="current-password"
            required
          />
          <p v-if="totpError" role="alert" class="text-xs font-medium text-danger">
            {{ t(totpError) }}
          </p>
        </form>
      </template>
      <template v-else>
        <div class="grid gap-5 sm:grid-cols-[auto_1fr] sm:items-start">
          <div
            class="mx-auto w-[188px] rounded-xl border border-line bg-white p-3"
            role="img"
            :aria-label="t('Two-step verification QR code')"
            v-html="qrSvg"
          />
          <div class="grid gap-4">
            <div>
              <p class="text-sm font-medium text-ink">{{ t('Scan the QR code') }}</p>
              <p class="mt-1 text-xs leading-relaxed text-muted">
                {{
                  t(
                    'Use Google Authenticator, 1Password, Microsoft Authenticator or another TOTP app. If scanning fails, enter this setup key:',
                  )
                }}
              </p>
              <div class="mt-2 flex flex-wrap items-center gap-2">
                <code class="rounded-md bg-surface-2 px-2 py-1 text-xs text-ink">{{
                  formattedSecret
                }}</code>
                <BaseButton
                  variant="ghost"
                  size="sm"
                  @click="copyText(totpSetup?.secret ?? '', 'Setup key copied.')"
                >
                  <BaseIcon name="copy" :size="14" />{{ t('Copy') }}
                </BaseButton>
              </div>
            </div>
            <form @submit.prevent="confirmTotp">
              <BaseInput
                v-model="totpCode"
                :label="t('Verification code')"
                inputmode="numeric"
                autocomplete="one-time-code"
                maxlength="6"
                :hint="t('Enter the six-digit code shown in the app.')"
                required
              />
            </form>
            <p v-if="totpError" role="alert" class="text-xs font-medium text-danger">
              {{ t(totpError) }}
            </p>
          </div>
        </div>
      </template>
      <template #footer>
        <BaseButton variant="ghost" @click="totpOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton v-if="totpStep === 'password'" :loading="totpBusy" @click="beginTotp">{{
          t('Continue')
        }}</BaseButton>
        <BaseButton v-else :loading="totpBusy" @click="confirmTotp">
          {{ t('Enable two-step verification') }}
        </BaseButton>
      </template>
    </BaseModal>

    <!-- Disable two-step verification -->
    <BaseModal v-model="disableOpen" :title="t('Disable two-step verification')" size="md">
      <div class="grid gap-4">
        <p class="text-sm leading-relaxed text-muted">
          {{
            t(
              'Without two-step verification, your password alone protects this account. Enter your password and a current authenticator or recovery code to confirm.',
            )
          }}
        </p>
        <BaseInput
          v-model="disablePassword"
          :label="t('Current password')"
          type="password"
          revealable
          autocomplete="current-password"
          required
        />
        <BaseInput
          v-model="disableCode"
          :label="t('Verification code')"
          inputmode="text"
          autocomplete="one-time-code"
          maxlength="19"
          :hint="t('Authenticator code or a one-time recovery code.')"
          required
        />
        <p v-if="disableError" role="alert" class="text-xs font-medium text-danger">
          {{ t(disableError) }}
        </p>
      </div>
      <template #footer>
        <BaseButton variant="ghost" @click="disableOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton variant="danger" :loading="disableBusy" @click="submitDisable">
          {{ t('Disable two-step verification') }}
        </BaseButton>
      </template>
    </BaseModal>

    <!-- Regenerate recovery codes -->
    <BaseModal v-model="regenerateOpen" :title="t('Regenerate recovery codes')" size="md">
      <div class="grid gap-4">
        <p class="text-sm leading-relaxed text-muted">
          {{
            t(
              'New recovery codes replace every existing code. Enter your password and a current authenticator code.',
            )
          }}
        </p>
        <BaseInput
          v-model="regeneratePassword"
          :label="t('Current password')"
          type="password"
          revealable
          autocomplete="current-password"
          required
        />
        <BaseInput
          v-model="regenerateCode"
          :label="t('Authenticator code')"
          inputmode="numeric"
          autocomplete="one-time-code"
          required
        />
        <p v-if="regenerateError" role="alert" class="text-xs font-medium text-danger">
          {{ t(regenerateError) }}
        </p>
      </div>
      <template #footer>
        <BaseButton variant="ghost" @click="regenerateOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton :loading="regenerateBusy" @click="submitRegenerate">
          {{ t('Generate new codes') }}
        </BaseButton>
      </template>
    </BaseModal>

    <!-- Recovery codes -->
    <BaseModal v-model="codesOpen" :title="t(codesTitle)" size="lg">
      <div class="grid gap-4">
        <p class="text-sm leading-relaxed text-muted">
          {{
            t(
              'Store these recovery codes somewhere safe. Each code can be used once if you lose access to your authenticator app. They will not be shown again.',
            )
          }}
        </p>
        <ul class="grid grid-cols-1 gap-2 rounded-lg border border-line p-3 sm:grid-cols-2">
          <li
            v-for="code in codes"
            :key="code"
            class="rounded-md bg-surface-2 px-3 py-2 font-mono text-sm tracking-wider text-ink"
          >
            {{ code }}
          </li>
        </ul>
        <p v-if="codes.length === 0" class="text-sm text-muted">
          {{ t('No recovery codes are available.') }}
        </p>
      </div>
      <template #footer>
        <BaseButton
          variant="secondary"
          @click="copyText(codes.join('\n'), 'Recovery codes copied.')"
        >
          <BaseIcon name="copy" :size="15" />{{ t('Copy all codes') }}
        </BaseButton>
        <BaseButton @click="codesOpen = false">{{ t('I saved these codes') }}</BaseButton>
      </template>
    </BaseModal>

    <!-- Delete account -->
    <BaseModal v-model="deleteOpen" :title="t('Delete account')" size="lg">
      <div class="grid gap-4">
        <div class="rounded-lg border border-danger/30 bg-danger/5 p-3">
          <p class="text-sm font-semibold text-danger">{{ t('This action is irreversible') }}</p>
          <p class="mt-1 text-xs leading-relaxed text-muted">
            {{
              t(
                'Your account, sessions, passkeys and two-step verification settings will be permanently deleted. Audit records and workspace activity attributed to you remain as required for security auditing.',
              )
            }}
          </p>
        </div>
        <p v-if="deleteBlockedText" role="status" class="text-xs font-medium text-warn">
          {{ deleteBlockedText }}
        </p>
        <BaseInput
          v-model="deleteConfirm"
          :label="
            t('Type your username to confirm: {username}', {
              username: security?.username ?? '',
            })
          "
          autocomplete="off"
          required
        />
        <BaseInput
          v-model="deletePassword"
          :label="t('Current password')"
          type="password"
          revealable
          autocomplete="current-password"
          required
        />
        <BaseInput
          v-if="security?.totp.enabled"
          v-model="deleteCode"
          :label="t('Verification code')"
          inputmode="text"
          autocomplete="one-time-code"
          maxlength="19"
          :hint="t('Authenticator code or a one-time recovery code.')"
          required
        />
        <p v-if="deleteError" role="alert" class="text-xs font-medium text-danger">
          {{ t(deleteError) }}
        </p>
      </div>
      <template #footer>
        <BaseButton variant="ghost" @click="deleteOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton
          variant="danger"
          :disabled="!deleteReady"
          :loading="deleteBusy"
          @click="submitDelete"
        >
          {{ t('Permanently delete account') }}
        </BaseButton>
      </template>
    </BaseModal>
  </div>
</template>
