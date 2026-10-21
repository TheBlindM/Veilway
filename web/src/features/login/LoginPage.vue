<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  authState,
  discoverAuthentication,
  signInWithToken,
  setupFirstAdmin,
  signInWithPassword,
  registerWithInvitation,
  registerDirect,
  signOut,
} from '../../lib/auth-session'
import { safeRedirect } from '../../app/auth'
import { api, type WorkspaceInvitation } from '../../lib/api'
import { refreshWorkspaces } from '../../app/workspace'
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
const localEmail = ref('')
const localPassword = ref('')
const localDisplayName = ref('')

const invitationToken = ref(new URLSearchParams(route.hash.slice(1)).get('invite') || '')
const invitation = ref<WorkspaceInvitation>()
const showInvitationForm = ref(Boolean(invitationToken.value))
const showOpenRegister = ref(false)
const correctAccount = computed(() => authState.user?.email === invitation.value?.email)
watch(
  invitationToken,
  async (token) => {
    invitation.value = undefined
    if (!token) return
    try {
      invitation.value = await api.lookupWorkspaceInvitation(token)
      localEmail.value = invitation.value.email
    } catch (cause) {
      error.value = cause instanceof Error ? cause.message : 'Invitation unavailable'
    }
  },
  { immediate: true },
)
async function accepted() {
  const slug = invitation.value?.workspace_slug
  await refreshWorkspaces()
  invitationToken.value = ''
  await router.replace(slug ? `/workspaces/${encodeURIComponent(slug)}` : '/workspaces')
}
async function accept() {
  if (loading.value || !correctAccount.value) return
  loading.value = true
  error.value = ''
  try {
    await api.acceptWorkspaceInvitation(invitationToken.value)
    await accepted()
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'Cannot accept invitation'
  } finally {
    loading.value = false
  }
}
function showSignIn() {
  showInvitationForm.value = false
  showOpenRegister.value = false
  error.value = ''
}
function showRegistration() {
  showInvitationForm.value = true
  showOpenRegister.value = false
  error.value = ''
}
async function changeAccount() {
  try {
    await signOut()
    showInvitationForm.value = false
    localPassword.value = ''
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'Cannot sign out'
  }
}

const callbackError = computed(() =>
  route.query.error === 'access_denied'
    ? 'Your account does not have access to this console. Contact your administrator.'
    : route.query.error === 'oidc_failed'
      ? 'Single sign-on could not be completed. Try again.'
      : '',
)
async function retry() {
  await discoverAuthentication(true)
  if (authState.authenticated) await router.replace(safeRedirect(route.query.redirect))
}
function singleSignOn() {
  window.location.assign(
    `/api/v1/auth/login?redirect=${encodeURIComponent(safeRedirect(route.query.redirect))}`,
  )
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
    const redirect = safeRedirect(route.query.redirect)
    router.replace(redirect)
  } catch {
    error.value = 'Cannot reach the gateway'
  } finally {
    loading.value = false
  }
}

async function handleLocalSetup() {
  if (loading.value) return
  error.value = ''
  const email = localEmail.value.trim()
  const displayName = localDisplayName.value.trim()
  const password = localPassword.value
  if (!email || !displayName || !password) {
    error.value = 'All fields are required'
    return
  }
  if (password.length < 12) {
    error.value = 'Password must be at least 12 characters'
    return
  }
  loading.value = true
  try {
    await setupFirstAdmin({
      email,
      display_name: displayName,
      password,
    })
    const redirect = safeRedirect(route.query.redirect)
    router.replace(redirect)
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Setup failed'
  } finally {
    loading.value = false
  }
}

async function handleLocalSignIn() {
  if (loading.value) return
  error.value = ''
  const email = localEmail.value.trim()
  const password = localPassword.value
  if (!email || !password) {
    error.value = 'Email and password are required'
    return
  }
  loading.value = true
  try {
    await signInWithPassword(email, password)
    localPassword.value = ''
    if (!invitationToken.value) await router.replace(safeRedirect(route.query.redirect))
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Sign-in failed'
  } finally {
    loading.value = false
  }
}

async function handleLocalRegister() {
  if (loading.value) return
  error.value = ''
  const invToken = invitationToken.value.trim()
  const email = localEmail.value.trim()
  const displayName = localDisplayName.value.trim()
  const password = localPassword.value
  if (!invToken || !email || !displayName || !password) {
    error.value = 'All fields are required'
    return
  }
  if (password.length < 12) {
    error.value = 'Password must be at least 12 characters'
    return
  }
  loading.value = true
  try {
    await registerWithInvitation({
      invitation_token: invToken,
      email,
      display_name: displayName,
      password,
    })
    localPassword.value = ''
    await accepted()
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Registration failed'
  } finally {
    loading.value = false
  }
}

async function handleOpenRegister() {
  if (loading.value) return
  error.value = ''
  const email = localEmail.value.trim()
  const displayName = localDisplayName.value.trim()
  const password = localPassword.value
  if (!email || !displayName || !password) {
    error.value = 'All fields are required'
    return
  }
  if (password.length < 12) {
    error.value = 'Password must be at least 12 characters'
    return
  }
  loading.value = true
  try {
    await registerDirect({
      email,
      display_name: displayName,
      password,
    })
    localPassword.value = ''
    await refreshWorkspaces()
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
        <p class="eyebrow mb-3">{{ t('Agent access gateway') }}</p>
        <h1 class="text-3xl font-bold tracking-tight text-ink">{{ t('Veilway Console') }}</h1>
        <p class="mt-2 text-sm text-muted">{{ t('Agents get access. Secrets stay behind.') }}</p>
      </div>
      <section class="login-card" :aria-label="t('Sign in')">
        <p
          v-if="
            typeof route.query.redirect === 'string' &&
            route.query.redirect.startsWith('/device#code=')
          "
          role="status"
          class="mb-4 rounded-md bg-accent-dim p-3 text-sm"
        >
          {{ t('Sign in to review your device pairing request.') }}
        </p>
        <p
          v-if="route.query.reason === 'expired' || authState.expired"
          role="status"
          class="mb-4 rounded-md border border-warn/30 bg-warn/10 p-3 text-sm text-ink"
        >
          {{ t('Your session has expired. Sign in again to continue.') }}
        </p>
        <p
          v-if="callbackError"
          role="alert"
          class="mb-4 rounded-md border border-danger/30 bg-danger/10 p-3 text-sm text-ink"
        >
          {{ t(callbackError) }}
        </p>
        <p
          v-if="authState.status === 'idle' || authState.status === 'loading'"
          role="status"
          class="text-sm text-muted"
        >
          {{ t('Checking sign-in…') }}
        </p>
        <template v-else-if="authState.status === 'error'">
          <p role="alert" class="text-sm text-ink">{{ t(authState.error) }}</p>
          <BaseButton class="mt-5 w-full" @click="retry">{{
            t('Retry sign-in discovery')
          }}</BaseButton>
        </template>
        <template v-else-if="authState.mode === 'oidc'">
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
                v-model="localEmail"
                :label="t('Email address')"
                type="email"
                placeholder="admin@example.com"
                required
              />
              <BaseInput
                v-model="localDisplayName"
                :label="t('Display name')"
                placeholder="Administrator"
                required
              />
              <BaseInput
                v-model="localPassword"
                :label="t('Password')"
                type="password"
                revealable
                placeholder="••••••••••••"
                :hint="t('Minimum 12 characters.')"
                required
              />
            </div>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
            <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
              t('Complete setup')
            }}</BaseButton>
          </form>

          <section v-else-if="authState.authenticated && invitationToken">
            <h2 class="mb-3 text-lg font-semibold">{{ t('Accept invitation') }}</h2>
            <p v-if="invitation" class="mb-4 text-sm">
              {{ invitation.workspace_slug }} ·
              {{ invitation.role === 'viewer' ? t('Viewer') : t('Editor') }} ·
              {{ invitation.email }}
            </p>
            <p class="mb-4 text-sm text-muted">{{ authState.user?.email }}</p>
            <BaseButton v-if="correctAccount" :loading="loading" @click="accept">{{
              t('Accept invitation')
            }}</BaseButton>
            <BaseButton v-else variant="secondary" @click="changeAccount">{{
              t('Sign in with the invited account')
            }}</BaseButton>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
          </section>
          <!-- Case 2: Accept invitation registration -->
          <form v-else-if="showInvitationForm" @submit.prevent="handleLocalRegister">
            <h2 class="mb-1 text-lg font-semibold tracking-tight text-ink">
              {{ t('Accept Invitation') }}
            </h2>
            <p class="mb-5 text-sm text-muted">
              {{ t('Create your account to join the shared workspace.') }}
            </p>
            <div class="space-y-4">
              <BaseInput
                v-if="!invitation"
                v-model="invitationToken"
                :label="t('Invitation token')"
                placeholder="Token from invite link"
                required
              />
              <BaseInput
                v-model="localEmail"
                :label="t('Email address')"
                type="email"
                placeholder="you@example.com"
                required
              />
              <BaseInput
                v-model="localDisplayName"
                :label="t('Display name')"
                placeholder="Your Name"
                required
              />
              <BaseInput
                v-model="localPassword"
                :label="t('Password')"
                type="password"
                revealable
                placeholder="••••••••••••"
                :hint="t('Minimum 12 characters.')"
                required
              />
            </div>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
            <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
              t('Create account & join')
            }}</BaseButton>
            <p class="mt-4 text-center text-xs text-muted">
              <button type="button" class="text-accent hover:underline" @click="showSignIn">
                {{ t('Already have an account? Sign in') }}
              </button>
            </p>
          </form>

          <!-- Case 2.5: Open registration (when allowed) -->
          <form v-else-if="showOpenRegister" @submit.prevent="handleOpenRegister">
            <h2 class="mb-1 text-lg font-semibold tracking-tight text-ink">
              {{ t('Create Account') }}
            </h2>
            <p class="mb-5 text-sm text-muted">
              {{ t('Create your account to start managing agent workspaces.') }}
            </p>
            <div class="space-y-4">
              <BaseInput
                v-model="localEmail"
                :label="t('Email address')"
                type="email"
                placeholder="you@example.com"
                required
              />
              <BaseInput
                v-model="localDisplayName"
                :label="t('Display name')"
                placeholder="Your Name"
                required
              />
              <BaseInput
                v-model="localPassword"
                :label="t('Password')"
                type="password"
                revealable
                placeholder="••••••••••••"
                :hint="t('Minimum 12 characters.')"
                required
              />
            </div>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
            <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
              t('Create account')
            }}</BaseButton>
            <p class="mt-4 text-center text-xs text-muted">
              <button type="button" class="text-accent hover:underline" @click="showSignIn">
                {{ t('Already have an account? Sign in') }}
              </button>
            </p>
          </form>

          <!-- Case 3: Standard password sign-in -->
          <form v-else @submit.prevent="handleLocalSignIn">
            <h2 class="mb-1 text-lg font-semibold tracking-tight text-ink">
              {{ t('Welcome back') }}
            </h2>
            <p class="mb-6 text-sm text-muted">
              {{ t('Sign in to manage your agent workspaces.') }}
            </p>
            <div class="space-y-4">
              <BaseInput
                v-model="localEmail"
                :label="t('Email address')"
                type="email"
                placeholder="you@example.com"
                required
              />
              <BaseInput
                v-model="localPassword"
                :label="t('Password')"
                type="password"
                revealable
                placeholder="••••••••••••"
                required
              />
            </div>
            <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
            <BaseButton type="submit" class="mt-5 w-full" :loading="loading">{{
              t('Sign in')
            }}</BaseButton>
            <div class="mt-4 flex flex-col items-center gap-2 text-xs text-muted">
              <button
                v-if="authState.allowRegistration"
                type="button"
                class="font-medium text-accent hover:underline"
                @click="showOpenRegister = true"
              >
                {{ t("Don't have an account? Sign up") }}
              </button>
              <button type="button" class="text-accent hover:underline" @click="showRegistration">
                {{ t('Have an invitation token? Join here') }}
              </button>
            </div>
          </form>
        </template>
        <form v-else-if="authState.mode === 'bootstrap'" @submit.prevent="submit">
          <h2 class="mb-1 text-lg font-semibold tracking-tight text-ink">
            {{ t('Welcome back') }}
          </h2>
          <p class="mb-6 text-sm text-muted">{{ t('Sign in to manage your agent workspaces.') }}</p>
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
      <p class="mt-6 flex items-center justify-center gap-1.5 text-xs text-muted">
        <BaseIcon name="lock" :size="13" />{{ t('Secure access starts here.') }}
      </p>
    </div>
  </div>
</template>
