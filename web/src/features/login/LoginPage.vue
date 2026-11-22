<script setup lang="ts">
import { t } from '../../lib/i18n'
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  authState,
  discoverAuthentication,
  signInWithToken,
  setupFirstAdmin,
  signInWithPassword,
  registerDirect,
  signInWithPasskey,
} from '../../lib/auth-session'
import { passkeysSupported } from '../../lib/webauthn'
import { safeRedirect } from '../../app/auth'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import LocaleSwitcher from '../../components/base/LocaleSwitcher.vue'

const router = useRouter()
const route = useRoute()

const token = ref('')
const error = ref('')
const loading = ref(false)

// Local auth form fields
const username = ref('')
const password = ref('')
const displayName = ref('')
const showOpenRegister = ref(false)
const totpCode = ref('')
const totpRequired = ref(false)
const passkeyBusy = ref(false)
const passkeyError = ref('')
const passkeySupported = passkeysSupported()

const callbackError =
  route.query.error === 'access_denied'
    ? 'Your account does not have access to this console. Contact your administrator.'
    : route.query.error === 'oidc_failed'
      ? 'Single sign-on could not be completed. Try again.'
      : ''

async function retry() {
  await discoverAuthentication(true)
  if (authState.authenticated) await router.replace(safeRedirect(route.query.redirect))
}
function singleSignOn() {
  window.location.assign(
    `/api/v1/auth/login?redirect=${encodeURIComponent(safeRedirect(route.query.redirect))}`,
  )
}
function showLogin() {
  showOpenRegister.value = false
  error.value = ''
  totpRequired.value = false
  totpCode.value = ''
}

async function handlePasskeySignIn() {
  if (passkeyBusy.value) return
  passkeyError.value = ''
  passkeyBusy.value = true
  try {
    await signInWithPasskey()
    await router.replace(safeRedirect(route.query.redirect))
  } catch (e) {
    passkeyError.value = e instanceof Error ? e.message : 'Passkey sign-in failed'
  } finally {
    passkeyBusy.value = false
  }
}

async function submit() {
  if (loading.value) return
  error.value = ''
  const value = token.value.trim()
  if (!value) {
    error.value = 'Admin token is required'
    return
  }
  loading.value = true
  try {
    const ok = await signInWithToken(value)
    if (!ok) {
      error.value = 'Token rejected by the gateway'
      return
    }
    token.value = ''
    router.replace(safeRedirect(route.query.redirect))
  } catch {
    error.value = 'Cannot reach the gateway'
  } finally {
    loading.value = false
  }
}

function validatePassword(value: string): string {
  return value.length < 8 ? 'Password must be at least 8 characters' : ''
}

async function handleLocalSetup() {
  if (loading.value) return
  error.value = ''
  const name = username.value.trim()
  const display = displayName.value.trim()
  if (!name || !display || !password.value) {
    error.value = 'All fields are required'
    return
  }
  const weak = validatePassword(password.value)
  if (weak) {
    error.value = weak
    return
  }
  loading.value = true
  try {
    await setupFirstAdmin({ username: name, display_name: display, password: password.value })
    router.replace(safeRedirect(route.query.redirect))
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Setup failed'
  } finally {
    loading.value = false
  }
}

async function handleLocalSignIn() {
  if (loading.value) return
  error.value = ''
  const name = username.value.trim()
  if (!name || !password.value) {
    error.value = 'Username and password are required'
    return
  }
  loading.value = true
  try {
    const result = await signInWithPassword(
      name,
      password.value,
      totpRequired.value ? totpCode.value.trim() : undefined,
    )
    if (result === 'two_factor_required') {
      totpRequired.value = true
      error.value = 'Enter the six-digit code from your authenticator app, or a recovery code.'
      return
    }
    password.value = ''
    totpCode.value = ''
    totpRequired.value = false
    await router.replace(safeRedirect(route.query.redirect))
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Sign-in failed'
  } finally {
    loading.value = false
  }
}

async function handleOpenRegister() {
  if (loading.value) return
  error.value = ''
  const name = username.value.trim()
  const display = displayName.value.trim()
  if (!name || !display || !password.value) {
    error.value = 'All fields are required'
    return
  }
  const weak = validatePassword(password.value)
  if (weak) {
    error.value = weak
    return
  }
  loading.value = true
  try {
    await registerDirect({
      username: name,
      display_name: display,
      password: password.value,
    })
    password.value = ''
    await router.replace(safeRedirect(route.query.redirect))
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Registration failed'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-page relative !pt-20">
    <div class="absolute right-5 top-5"><LocaleSwitcher /></div>
    <div class="w-full max-w-[420px]">
      <div class="mb-8 text-center">
        <span class="brand-mark mx-auto mb-5 !h-12 !w-12 !rounded-2xl"
          ><BaseIcon name="layers" :size="28"
        /></span>
        <h1 class="text-3xl font-bold tracking-tight text-ink">{{ t('Veilway Console') }}</h1>
      </div>

      <section class="base-card p-6">
        <template v-if="authState.status === 'loading'">
          <p class="py-6 text-center text-sm text-muted">{{ t('Verifying gateway…') }}</p>
        </template>
        <template v-else-if="authState.status === 'error'">
          <p role="alert" class="text-sm text-danger">{{ t(authState.error) }}</p>
          <BaseButton class="mt-5 w-full" @click="retry">{{ t('Try again') }}</BaseButton>
        </template>
        <template v-else-if="authState.mode === 'oidc'">
          <p v-if="callbackError" role="alert" class="mb-4 text-sm text-danger">
            {{ t(callbackError) }}
          </p>
          <h2 class="text-base font-semibold text-ink">{{ t('Welcome back') }}</h2>
          <p class="mt-2 text-sm leading-relaxed text-muted">
            {{ t('Use your organization’s account to access the console.') }}
          </p>
          <BaseButton class="mt-5 w-full" @click="singleSignOn">{{
            t('Continue with single sign-on')
          }}</BaseButton>
        </template>
        <template v-else-if="authState.mode === 'local'">
          <!-- Case 1: First administrator setup -->
          <form v-if="authState.needsSetup" @submit.prevent="handleLocalSetup">
            <h2 class="mb-1 text-lg font-semibold tracking-tight text-ink">
              {{ t('Admin Setup') }}
            </h2>
            <p class="mb-5 text-sm text-muted">
              {{ t('Initialize the primary administrator account for this console.') }}
            </p>
            <div class="space-y-4">
              <BaseInput
                v-model="username"
                :label="t('Username')"
                placeholder="admin"
                :hint="t('3-32 characters: letters, digits, dot, dash or underscore.')"
                required
              />
              <BaseInput
                v-model="displayName"
                :label="t('Display name')"
                placeholder="Administrator"
                required
              />
              <BaseInput
                v-model="password"
                :label="t('Password')"
                type="password"
                revealable
                :hint="t('Minimum 8 characters.')"
                required
              />
            </div>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
            <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
              t('Complete setup')
            }}</BaseButton>
          </form>

          <!-- Case 2: Open registration (when allowed) -->
          <form v-else-if="showOpenRegister" @submit.prevent="handleOpenRegister">
            <h2 class="mb-5 text-lg font-semibold tracking-tight text-ink">
              {{ t('Create account') }}
            </h2>
            <div class="space-y-4">
              <BaseInput
                v-model="username"
                :label="t('Username')"
                :hint="t('3-32 characters: letters, digits, dot, dash or underscore.')"
                required
              />
              <BaseInput
                v-model="displayName"
                :label="t('Display name')"
                placeholder="Your Name"
                required
              />
              <BaseInput
                v-model="password"
                :label="t('Password')"
                type="password"
                revealable
                :hint="t('Minimum 8 characters.')"
                required
              />
            </div>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
            <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
              t('Create account')
            }}</BaseButton>
            <p class="mt-4 text-center text-xs text-muted">
              <button type="button" class="text-accent hover:underline" @click="showLogin">
                {{ t('Already have an account? Sign in') }}
              </button>
            </p>
          </form>

          <!-- Case 3: Standard password sign-in -->
          <form v-else @submit.prevent="handleLocalSignIn">
            <h2 class="mb-6 text-lg font-semibold tracking-tight text-ink">
              {{ t('Welcome back') }}
            </h2>
            <div class="space-y-4">
              <BaseInput
                v-model="username"
                :label="t('Username')"
                autocomplete="username"
                required
              />
              <BaseInput
                v-model="password"
                :label="t('Password')"
                type="password"
                revealable
                autocomplete="current-password"
                required
              />
              <BaseInput
                v-if="totpRequired"
                v-model="totpCode"
                :label="t('Verification code')"
                inputmode="text"
                autocomplete="one-time-code"
                maxlength="19"
                :hint="t('Authenticator code or a one-time recovery code.')"
                required
              />
            </div>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
            <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
              t('Sign in')
            }}</BaseButton>
            <div class="mt-4 border-t border-line pt-4">
              <BaseButton
                variant="secondary"
                class="w-full"
                :loading="passkeyBusy"
                :disabled="!passkeySupported"
                @click="handlePasskeySignIn"
              >
                <BaseIcon name="key" :size="16" />{{ t('Sign in with a passkey') }}
              </BaseButton>
              <p v-if="!passkeySupported" class="mt-2 text-center text-xs text-muted">
                {{ t('Passkeys require HTTPS or a localhost origin.') }}
              </p>
              <p
                v-if="passkeyError"
                role="alert"
                class="mt-2 text-center text-xs font-medium text-danger"
              >
                {{ t(passkeyError) }}
              </p>
            </div>
            <div class="mt-4 flex flex-col items-center gap-2 text-xs text-muted">
              <button
                v-if="authState.allowRegistration"
                type="button"
                class="font-medium text-accent hover:underline"
                @click="showOpenRegister = true"
              >
                {{ t("Don't have an account? Sign up") }}
              </button>
              <RouterLink to="/join" class="text-accent hover:underline">
                {{ t('Have an invitation code? Join a workspace') }}
              </RouterLink>
            </div>
          </form>
        </template>
        <form v-else-if="authState.mode === 'bootstrap'" @submit.prevent="submit">
          <h2 class="mb-6 text-lg font-semibold tracking-tight text-ink">
            {{ t('Welcome back') }}
          </h2>
          <BaseInput
            v-model="token"
            :label="t('Admin token')"
            type="password"
            placeholder="VEILWAY_ADMIN_TOKEN"
            :error="t(error)"
            :hint="t('Stored tab-scoped only; never persisted beyond this session.')"
            required
          />
          <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
            t('Sign in')
          }}</BaseButton>
        </form>
      </section>
    </div>
  </div>
</template>
