<script setup lang="ts">
import { t } from './lib/i18n'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import BaseButton from './components/base/BaseButton.vue'
import BaseModal from './components/base/BaseModal.vue'
import BaseIcon from './components/base/BaseIcon.vue'
import ConsoleNavigation from './components/domain/ConsoleNavigation.vue'
import LocaleSwitcher from './components/base/LocaleSwitcher.vue'
import { authState, signOut as endSession } from './lib/auth-session'
import { useTheme } from './lib/theme'
import { refreshWorkspaces, clearWorkspaces } from './app/workspace'

const route = useRoute()
const router = useRouter()
const isLogin = computed(
  () =>
    route.name === 'login' ||
    route.name === 'join' ||
    (import.meta.env.DEV && route.meta.prototype) ||
    !authState.authenticated ||
    !route.matched.length,
)
const identity = computed(
  () => authState.user?.display_name || authState.user?.subject || t('Bootstrap administrator'),
)
const signingOut = ref(false)
const signOutError = ref('')
const navigationOpen = ref(false)
const { resolved, setTheme } = useTheme()
const isAdmin = computed(
  () => authState.user?.role === 'platform_admin' || authState.mode === 'bootstrap',
)
const navigation = computed(
  () =>
    [
      {
        label: 'Resources',
        links: [
          { to: '/applications', label: 'Applications', icon: 'grid' },
          { to: '/workspaces', label: 'Shared spaces', icon: 'layers' },
          { to: '/credentials', label: 'Credentials', icon: 'key' },
        ],
      },
      {
        label: 'Agent access',
        links: [
          { to: '/agents', label: 'MCP', icon: 'monitor' },
          { to: '/devices', label: 'Devices', icon: 'shield' },
        ],
      },
      {
        label: 'Management',
        links: [
          { to: '/activity', label: 'Logs', icon: 'activity' },
          ...(isAdmin.value ? [{ to: '/users', label: 'Users', icon: 'users' } as const] : []),
          { to: '/settings', label: 'Settings', icon: 'settings' },
        ],
      },
    ] as const,
)
const currentSection = computed(() => {
  const path = route.path === '/device' ? '/devices' : route.path
  return navigation.value
    .flatMap((group) => [...group.links])
    .find((link) => path === link.to || path.startsWith(link.to + '/'))
})
watch(
  () => [authState.authenticated, authState.user?.subject] as const,
  ([value]) => {
    clearWorkspaces()
    if (value) void refreshWorkspaces()
    else clearWorkspaces()
  },
  { immediate: true },
)
watch(
  () => route.fullPath,
  () => {
    navigationOpen.value = false
  },
)
async function signOut() {
  if (signingOut.value) return
  signingOut.value = true
  signOutError.value = ''
  try {
    await endSession()
    if (!authState.authenticated) await router.replace({ name: 'login' })
  } catch {
    signOutError.value = 'Sign-out failed. Your session is still active. Try again.'
  } finally {
    signingOut.value = false
  }
}
</script>

<template>
  <div class="flex h-dvh min-h-0">
    <a
      href="#main-content"
      class="skip-link rounded-lg bg-accent px-4 py-2 text-sm font-medium text-on-accent"
      >{{ t('Skip to content') }}</a
    >
    <aside v-if="!isLogin" class="console-sidebar">
      <RouterLink to="/applications" class="mb-8 flex items-center gap-2.5 px-2">
        <span class="brand-mark"><BaseIcon name="layers" :size="22" /></span>
        <span class="block text-lg font-semibold tracking-tight">Veilway</span>
      </RouterLink>
      <ConsoleNavigation
        :label="t('Main navigation')"
        :groups="navigation"
        :section="currentSection?.to || ''"
      />
      <div class="mt-auto pt-7">
        <div class="console-account flex items-center gap-2 border-t pt-5">
          <span
            class="grid size-8 shrink-0 place-items-center rounded-full bg-accent-dim text-xs font-bold text-accent"
            aria-hidden="true"
            >{{ identity.slice(0, 2).toUpperCase() }}</span
          >
          <div class="min-w-0 flex-1">
            <p class="truncate text-sm font-semibold" :title="identity">{{ identity }}</p>
            <p class="console-account-role mt-0.5 text-xs leading-snug">
              {{
                t(authState.user?.role === 'user' ? 'Workspace member' : 'Platform administrator')
              }}
            </p>
          </div>
          <BaseButton
            variant="ghost"
            size="sm"
            :loading="signingOut"
            :aria-label="t('Sign out')"
            :title="t('Sign out')"
            class="!px-2"
            @click="signOut"
            ><BaseIcon name="logout" :size="16"
          /></BaseButton>
        </div>
        <p v-if="signOutError" role="alert" class="mt-3 text-xs text-danger">
          {{ t(signOutError) }}
        </p>
      </div>
    </aside>
    <div class="flex min-h-0 min-w-0 flex-1 flex-col">
      <header v-if="!isLogin" class="console-topbar">
        <RouterLink
          to="/applications"
          class="flex min-h-11 items-center gap-2.5 font-bold tracking-tight md:hidden"
          ><span class="brand-mark !h-8 !w-8 !rounded-lg"
            ><BaseIcon name="layers" :size="20" /></span
          >Veilway</RouterLink
        >
        <div v-if="currentSection" class="hidden min-w-0 items-center gap-2.5 md:flex">
          <BaseIcon :name="currentSection.icon" :size="16" class="text-muted" />
          <span class="truncate text-sm font-semibold">{{ t(currentSection.label) }}</span>
        </div>
        <div class="ml-auto flex shrink-0 items-center gap-2 sm:gap-3">
          <LocaleSwitcher />
          <BaseButton
            variant="ghost"
            size="sm"
            class="!h-9 !w-9 !p-0"
            :aria-label="
              resolved === 'dark' ? t('Switch to light theme') : t('Switch to dark theme')
            "
            :title="resolved === 'dark' ? t('Switch to light theme') : t('Switch to dark theme')"
            @click="setTheme(resolved === 'dark' ? 'light' : 'dark')"
            ><BaseIcon :name="resolved === 'dark' ? 'sun' : 'moon'" :size="17"
          /></BaseButton>
          <BaseButton
            variant="ghost"
            size="sm"
            class="md:hidden"
            :aria-label="t('Menu')"
            :aria-expanded="navigationOpen"
            aria-haspopup="dialog"
            @click="navigationOpen = true"
            ><BaseIcon name="menu" :size="18"
          /></BaseButton>
        </div>
      </header>
      <main
        id="main-content"
        tabindex="-1"
        class="min-h-0 min-w-0 flex-1 overflow-y-auto outline-none"
      >
        <p
          v-if="!route.matched.length"
          role="status"
          class="flex h-full items-center justify-center text-sm text-muted"
        >
          {{ t('Checking sign-in…') }}
        </p>
        <RouterView v-else />
      </main>
    </div>
    <BaseModal v-model="navigationOpen" :title="t('Navigation')">
      <ConsoleNavigation
        :label="t('Mobile navigation')"
        :groups="navigation"
        :section="currentSection?.to || ''"
        @navigate="navigationOpen = false"
      />
      <div class="mt-4 grid gap-3 border-t border-line pt-2">
        <p class="mt-4 break-words px-3 text-sm text-ink">{{ identity }}</p>
        <p v-if="signOutError" role="alert" class="px-3 text-sm text-danger">
          {{ t(signOutError) }}
        </p>
        <BaseButton variant="ghost" :loading="signingOut" @click="signOut"
          ><BaseIcon name="logout" :size="16" />{{ t('Sign out') }}</BaseButton
        >
      </div>
    </BaseModal>
  </div>
</template>
