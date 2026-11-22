<script setup lang="ts">
import { workspaceRoleLabel } from '../../lib/workspace-role'
import { t, formatDateTime } from '../../lib/i18n'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, describeApiError, type JoinPreview } from '../../lib/api'
import { authState, registerWithJoinCode } from '../../lib/auth-session'
import { refreshWorkspaces } from '../../app/workspace'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import LocaleSwitcher from '../../components/base/LocaleSwitcher.vue'

const route = useRoute()
const router = useRouter()

const code = ref(typeof route.query.code === 'string' ? route.query.code.trim() : '')
const preview = ref<JoinPreview>()
const loadingPreview = ref(false)
const error = ref('')
const outcome = ref<'member' | 'pending' | null>(null)
const submitting = ref(false)

const username = ref('')
const displayName = ref('')
const password = ref('')

const localMode = computed(() => authState.mode === 'local')
const expiresLabel = computed(() =>
  preview.value?.expires_at ? formatDateTime(preview.value.expires_at) : '',
)
const memberLimitReached = computed(
  () =>
    !!preview.value &&
    preview.value.member_limit > 0 &&
    preview.value.member_count >= preview.value.member_limit,
)

async function loadPreview() {
  const value = code.value.trim().toLowerCase()
  preview.value = undefined
  outcome.value = null
  error.value = ''
  if (!value) return
  loadingPreview.value = true
  try {
    preview.value = await api.joinPreview(value)
  } catch (e) {
    error.value = describeApiError(e, 'This invitation link is invalid or has expired.')
  } finally {
    loadingPreview.value = false
  }
}

function applyCode() {
  const value = code.value.trim().toLowerCase()
  if (!value) return
  if (route.query.code === value) void loadPreview()
  else void router.replace({ name: 'join', query: { code: value } })
}

watch(
  () => route.query.code,
  (value) => {
    if (typeof value === 'string' && value !== code.value) {
      code.value = value.trim()
    }
    void loadPreview()
  },
)

async function afterJoin(status: 'member' | 'pending') {
  await refreshWorkspaces()
  if (status === 'member' && preview.value) {
    await router.replace(`/workspaces/${encodeURIComponent(preview.value.workspace_slug)}`)
    return
  }
  outcome.value = status
}

async function joinSignedIn() {
  if (!preview.value || submitting.value) return
  error.value = ''
  submitting.value = true
  try {
    const result = await api.joinWorkspace(preview.value.workspace_slug, code.value.trim())
    await afterJoin(result.status)
  } catch (e) {
    error.value = describeApiError(e, 'Could not join this workspace')
  } finally {
    submitting.value = false
  }
}

async function registerAndJoin() {
  if (!preview.value || submitting.value) return
  error.value = ''
  const name = username.value.trim()
  const display = displayName.value.trim()
  if (!name || !display || !password.value) {
    error.value = 'All fields are required'
    return
  }
  if (password.value.length < 8) {
    error.value = 'Password must be at least 8 characters'
    return
  }
  submitting.value = true
  try {
    const join = await registerWithJoinCode({
      join_code: code.value.trim(),
      username: name,
      display_name: display,
      password: password.value,
    })
    password.value = ''
    await afterJoin(join?.status ?? 'member')
  } catch (e) {
    error.value = describeApiError(e, 'Failed to register account')
  } finally {
    submitting.value = false
  }
}

void loadPreview()
</script>

<template>
  <div class="login-page relative !pt-20">
    <div class="absolute right-5 top-5"><LocaleSwitcher /></div>
    <div class="w-full max-w-[440px]">
      <div class="mb-8 text-center">
        <span class="brand-mark mx-auto mb-5 !h-12 !w-12 !rounded-2xl"
          ><BaseIcon name="layers" :size="28"
        /></span>
        <h1 class="text-3xl font-bold tracking-tight text-ink">{{ t('Join a workspace') }}</h1>
      </div>

      <section class="base-card p-6">
        <div v-if="outcome === 'pending'" class="space-y-3">
          <h2 class="text-base font-semibold text-ink">{{ t('Request sent') }}</h2>
          <p class="text-sm text-muted">
            {{
              t(
                'The workspace owner must approve your request. You can keep using the console meanwhile.',
              )
            }}
          </p>
          <BaseButton variant="secondary" @click="router.replace('/workspaces')">{{
            t('Go to workspaces')
          }}</BaseButton>
        </div>

        <form v-else-if="!code.trim()" class="space-y-4" @submit.prevent="applyCode">
          <BaseInput
            v-model="code"
            :label="t('Invitation code')"
            placeholder="8f58984c7340512e"
            required
          />
          <BaseButton type="submit" class="w-full">{{ t('Continue') }}</BaseButton>
        </form>

        <p v-else-if="loadingPreview" class="py-6 text-center text-sm text-muted">
          {{ t('Checking invitation…') }}
        </p>

        <div v-else-if="preview" class="space-y-5">
          <div>
            <h2 class="break-words text-xl font-semibold text-ink">
              {{ preview.display_name }}
            </h2>
            <p class="mt-1 text-xs text-muted">
              {{ t('{count} members', { count: preview.member_count }) }}
              <span aria-hidden="true">·</span>
              {{ t('You join as {role}', { role: workspaceRoleLabel(preview.role) }) }}
            </p>
            <p v-if="expiresLabel" class="mt-1 text-xs text-muted">
              {{ t('Link expires: {time}', { time: expiresLabel }) }}
            </p>
          </div>

          <p
            v-if="memberLimitReached"
            class="rounded-md bg-danger/10 p-3 text-xs leading-relaxed text-danger"
          >
            {{ t('This workspace has reached its member limit.') }}
          </p>

          <p v-if="error" role="alert" class="text-sm text-danger">{{ t(error) }}</p>

          <template v-if="authState.authenticated">
            <p class="text-xs text-muted">
              {{
                t('Signed in as {name}', {
                  name: authState.user?.display_name || authState.user?.username || '',
                })
              }}
            </p>
            <p v-if="!localMode" class="rounded-md bg-surface-2 p-3 text-xs text-muted">
              {{
                t('This console uses single sign-on. Ask the owner to add your account instead.')
              }}
            </p>
            <BaseButton
              v-else
              class="w-full"
              :loading="submitting"
              :disabled="memberLimitReached"
              @click="joinSignedIn"
            >
              {{ preview.require_approval ? t('Request to join') : t('Join workspace') }}
            </BaseButton>
          </template>

          <template v-else-if="localMode">
            <form class="space-y-4" @submit.prevent="registerAndJoin">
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
              <BaseButton
                type="submit"
                class="w-full"
                :loading="submitting"
                :disabled="memberLimitReached"
              >
                {{
                  preview.require_approval
                    ? t('Create account & request')
                    : t('Create account & join')
                }}
              </BaseButton>
            </form>
            <p class="text-center text-xs text-muted">
              <RouterLink to="/login" class="text-accent hover:underline">{{
                t('Already have an account? Sign in')
              }}</RouterLink>
            </p>
          </template>

          <p v-else class="text-sm text-muted">
            {{ t('This console uses single sign-on. Ask the owner to add your account instead.') }}
          </p>
        </div>

        <div v-else class="space-y-4">
          <p role="alert" class="text-sm text-danger">
            {{ t(error || 'This invitation link is invalid or has expired.') }}
          </p>
          <BaseButton variant="secondary" class="w-full" @click="router.replace('/login')">{{
            t('Back to sign in')
          }}</BaseButton>
        </div>
      </section>
    </div>
  </div>
</template>
