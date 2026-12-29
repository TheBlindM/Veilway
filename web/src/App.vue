<script setup lang="ts">
import { t } from './lib/i18n'
import { computed, defineAsyncComponent, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import BaseButton from './components/base/BaseButton.vue'
import BaseModal from './components/base/BaseModal.vue'
import BaseIcon from './components/base/BaseIcon.vue'
import BrandMark from './components/base/BrandMark.vue'
import CommandPalette from './components/domain/CommandPalette.vue'
import ConsoleNavigation from './components/domain/ConsoleNavigation.vue'
import LocaleSwitcher from './components/base/LocaleSwitcher.vue'
import { authState, signOut as endSession } from './lib/auth-session'
import { api, type OnboardingBatchSummary } from './lib/api'
import { useTheme } from './lib/theme'
import { refreshWorkspaces, clearWorkspaces } from './app/workspace'
import { onBeforeUnmount, onMounted } from 'vue'

const PendingApprovalBanner = defineAsyncComponent(
  () => import('./features/experimental-approval/PendingApprovalBanner.vue'),
)

const route = useRoute()
const router = useRouter()
const isLogin = computed(
  () =>
    route.name === 'login' ||
    route.name === 'join' ||
    !authState.authenticated ||
    !route.matched.length,
)
const identity = computed(
  () => authState.user?.display_name || authState.user?.username || authState.user?.subject || '',
)
const signingOut = ref(false)
const signOutError = ref('')
const navigationOpen = ref(false)
const commandPaletteOpen = ref(false)
const { resolved, setTheme } = useTheme()
const isAdmin = computed(() => authState.user?.role === 'platform_admin')
const navigation = computed(
  () =>
    [
      {
        label: 'Resources',
        links: [
          { to: '/overview', label: 'Overview', icon: 'overview' },
          { to: '/applications', label: 'Applications', icon: 'grid' },
          { to: '/workspaces', label: 'Shared spaces', icon: 'layers' },
          { to: '/credentials', label: 'Credentials', icon: 'key' },
        ],
      },
      {
        label: 'Agent access',
        links: [
          { to: '/agents', label: 'MCP', icon: 'terminal' },
          { to: '/devices', label: 'Devices', icon: 'shield' },
          { to: '/ssh-verification', label: 'SSH verification', icon: 'lock' },
          ...(authState.experimentalApprovalEnabled
            ? ([
                {
                  to: '/permission-templates',
                  label: 'Permission templates',
                  icon: 'shield',
                },
              ] as const)
            : []),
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
  const path =
    route.path === '/device'
      ? '/devices'
      : route.path.startsWith('/onboard/')
        ? '/applications'
        : route.path
  return navigation.value
    .flatMap((group) => [...group.links])
    .find((link) => path === link.to || path.startsWith(link.to + '/'))
})
const pendingBatches = ref<OnboardingBatchSummary[]>([])
async function refreshPendingOnboarding() {
  if (!authState.authenticated || authState.mode !== 'local') {
    pendingBatches.value = []
    return
  }
  try {
    pendingBatches.value = await api.listPendingOnboardingBatches()
  } catch {
    pendingBatches.value = []
  }
}
onMounted(() => {
  window.addEventListener('veilway:onboarding-updated', refreshPendingOnboarding)
})
onBeforeUnmount(() => {
  window.removeEventListener('veilway:onboarding-updated', refreshPendingOnboarding)
})
watch(
  () => [authState.authenticated, authState.user?.subject] as const,
  ([value]) => {
    clearWorkspaces()
    if (value) {
      void refreshWorkspaces()
      void refreshPendingOnboarding()
    } else {
      pendingBatches.value = []
    }
  },
  { immediate: true },
)
watch(
  () => route.fullPath,
  () => {
    navigationOpen.value = false
    if (authState.authenticated && !route.path.startsWith('/onboard/')) {
      void refreshPendingOnboarding()
    }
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
      class="skip-link rounded-lg bg-[var(--color-cta-bg)] px-4 py-2 text-sm font-medium text-[var(--color-cta-fg)]"
      >{{ t('Skip to content') }}</a
    >
    <aside v-if="!isLogin" class="console-sidebar">
      <RouterLink to="/overview" class="mb-3.5 flex items-center gap-2.5 px-2 py-0.5">
        <BrandMark />
        <span class="block text-lg font-bold tracking-tight text-ink">Veilway</span>
      </RouterLink>

      <button
        type="button"
        class="cmdk-trigger mb-5"
        :aria-label="t('Search or jump…')"
        @click="commandPaletteOpen = true"
      >
        <span class="flex min-w-0 flex-1 items-center gap-2">
          <BaseIcon name="search" :size="14" />
          <span class="min-w-0 truncate">{{ t('Search or jump…') }}</span>
        </span>
        <span class="kbd-hint" aria-hidden="true">⌘K</span>
      </button>

      <ConsoleNavigation
        :label="t('Main navigation')"
        :groups="navigation"
        :section="currentSection?.to || ''"
      />

      <div class="mt-auto grid gap-3 pt-6">
        <div class="flex items-center justify-between gap-2 px-1">
          <LocaleSwitcher class="flex-1" />
          <BaseButton
            variant="secondary"
            size="sm"
            class="!h-8 !w-8 !p-0"
            :aria-label="
              resolved === 'dark' ? t('Switch to light theme') : t('Switch to dark theme')
            "
            :title="resolved === 'dark' ? t('Switch to light theme') : t('Switch to dark theme')"
            @click="setTheme(resolved === 'dark' ? 'light' : 'dark')"
            ><BaseIcon :name="resolved === 'dark' ? 'sun' : 'moon'" :size="15"
          /></BaseButton>
        </div>

        <div class="console-account flex items-center gap-2.5 border-t pt-3.5">
          <span
            class="grid size-8 shrink-0 place-items-center rounded-full bg-surface-3 text-xs font-bold text-ink"
            aria-hidden="true"
            >{{ identity.slice(0, 2).toUpperCase() }}</span
          >
          <div class="min-w-0 flex-1">
            <p class="truncate text-sm font-semibold" :title="identity">{{ identity }}</p>
            <p class="console-account-role mt-0.5 truncate text-xs leading-snug">
              {{ t(authState.user?.role === 'user' ? 'Standard user' : 'Platform administrator') }}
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
        <p v-if="signOutError" role="alert" class="text-xs text-danger">
          {{ t(signOutError) }}
        </p>
      </div>
    </aside>

    <div class="flex min-h-0 min-w-0 flex-1 flex-col">
      <!-- Mobile-only compact header (hidden on desktop >=768px so main opens directly at y=0) -->
      <header v-if="!isLogin" class="console-topbar">
        <RouterLink
          to="/overview"
          class="flex min-h-10 items-center gap-2 font-bold tracking-tight"
        >
          <BrandMark size="sm" />
          <span>Veilway</span>
        </RouterLink>
        <div class="ml-auto flex shrink-0 items-center gap-1.5">
          <BaseButton
            variant="ghost"
            size="sm"
            class="!h-9 !w-9 !p-0"
            :aria-label="t('Search or jump…')"
            @click="commandPaletteOpen = true"
            ><BaseIcon name="search" :size="16"
          /></BaseButton>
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
            ><BaseIcon :name="resolved === 'dark' ? 'sun' : 'moon'" :size="16"
          /></BaseButton>
          <BaseButton
            variant="ghost"
            size="sm"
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
        <PendingApprovalBanner v-if="!isLogin && authState.experimentalApprovalEnabled" />
        <div
          v-if="!isLogin && pendingBatches.length && !route.path.startsWith('/onboard/')"
          class="border-b border-line bg-surface-1 px-6 py-2.5 text-xs"
        >
          <div class="mx-auto flex max-w-[1308px] flex-wrap items-center justify-between gap-3">
            <span class="inline-flex items-center gap-2 font-medium text-ink">
              <span class="size-2 shrink-0 rounded-full bg-ok" aria-hidden="true" />
              {{
                t('Pending SSH onboarding batch from {device} ({count} hosts)', {
                  device: pendingBatches[0]!.device_name,
                  count: pendingBatches[0]!.item_count,
                })
              }}
            </span>
            <RouterLink
              :to="`/onboard/${pendingBatches[0]!.id}`"
              class="inline-flex items-center gap-1 rounded-md border border-line bg-surface-2 px-2.5 py-1 font-semibold text-ink transition hover:border-line-strong"
            >
              {{ t('Review & confirm') }}
              <BaseIcon name="arrow" :size="13" />
            </RouterLink>
          </div>
        </div>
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

    <BaseModal v-model="navigationOpen" variant="drawer" :title="t('Navigation')">
      <ConsoleNavigation
        :label="t('Mobile navigation')"
        :groups="navigation"
        :section="currentSection?.to || ''"
        @navigate="navigationOpen = false"
      />
      <div class="mt-5 grid gap-3 border-t border-line pt-4">
        <p class="break-words px-2 text-sm font-semibold text-ink">{{ identity }}</p>
        <p v-if="signOutError" role="alert" class="px-2 text-sm text-danger">
          {{ t(signOutError) }}
        </p>
        <BaseButton variant="ghost" class="justify-start" :loading="signingOut" @click="signOut"
          ><BaseIcon name="logout" :size="16" />{{ t('Sign out') }}</BaseButton
        >
      </div>
    </BaseModal>

    <CommandPalette v-if="!isLogin" v-model="commandPaletteOpen" :is-admin="isAdmin" />
  </div>
</template>
