<script setup lang="ts">
import { t } from './lib/i18n'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import BaseButton from './components/base/BaseButton.vue'
import BaseModal from './components/base/BaseModal.vue'
import BaseIcon from './components/base/BaseIcon.vue'
import LocaleSwitcher from './components/base/LocaleSwitcher.vue'
import WorkspaceSwitcher from './components/domain/WorkspaceSwitcher.vue'
import { authState, signOut as endSession } from './lib/auth-session'
import { useTheme } from './lib/theme'
import { currentWorkspace, refreshWorkspaces, clearWorkspaces } from './app/workspace'

const route = useRoute()
const router = useRouter()
const isLogin = computed(
  () =>
    route.name === 'login' ||
    route.name === 'invitation' ||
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
const links = computed(() => [
  { to: '/applications', label: 'Applications', icon: 'grid' as const },
  // Workspaces and plugins were reachable but had no sidebar entry, so people
  // could not tell where they were or find them again.
  { to: '/workspaces', label: 'Workspaces', icon: 'layers' as const },
  { to: '/plugins', label: 'Plugins', icon: 'plug' as const },
  { to: '/credentials', label: 'Credentials', icon: 'key' as const },
  { to: '/agents', label: 'Connect Coding Agent', icon: 'monitor' as const },
  { to: '/devices', label: 'Devices', icon: 'shield' as const },
  { to: '/activity', label: 'Logs', icon: 'activity' as const },
  ...(isAdmin.value ? [{ to: '/users', label: 'Users', icon: 'users' as const }] : []),
  { to: '/settings', label: 'Settings', icon: 'settings' as const },
])
// The fallback must not mark "Applications" active while the user is elsewhere.
const sectionTitles: Record<string, string> = {
  '/device': 'Device approval',
}
const currentSection = computed(() => {
  // Detail pages keep their parent section highlighted.
  const parent = ['/workspaces', '/applications', '/plugins'].find(
    (prefix) => route.path === prefix || route.path.startsWith(`${prefix}/`),
  )
  return (
    links.value.find((link) => route.path === link.to)?.label ||
    (parent ? links.value.find((link) => link.to === parent)?.label : '') ||
    sectionTitles[route.path] ||
    ''
  )
})
// Platform-level pages do not act on the currently selected workspace.
const showWorkspaceBar = computed(
  () => Boolean(currentWorkspace.value) && !route.path.startsWith('/users'),
)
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
      <RouterLink to="/applications" class="mb-6 flex items-center gap-3 px-3">
        <span class="brand-mark"><BaseIcon name="layers" :size="22" /></span>
        <span
          ><span class="block text-xl font-bold tracking-tight text-ink">Veilway</span
          ><span class="eyebrow text-[9px] tracking-[.2em]">{{ t('Access console') }}</span></span
        >
      </RouterLink>
      <WorkspaceSwitcher v-if="showWorkspaceBar" class="mb-6" />
      <p class="eyebrow mb-3 px-3">{{ t('Manage') }}</p>
      <nav :aria-label="t('Main navigation')" class="flex flex-col gap-1.5">
        <RouterLink
          v-for="link in links"
          :key="link.to"
          :to="link.to"
          class="nav-link"
          :class="{ 'mt-6': link.to === '/settings', 'is-active': currentSection === link.label }"
          active-class="is-active"
        >
          <BaseIcon :name="link.icon" />{{ t(link.label) }}
        </RouterLink>
      </nav>
      <div class="mt-auto pt-10">
        <div class="mb-5 rounded-xl bg-surface-2/70 p-4">
          <BaseIcon name="shield" :size="20" class="mb-3 text-accent" />
          <p class="text-xs font-semibold text-ink">{{ t('Access without exposure.') }}</p>
          <p class="mt-1.5 text-xs leading-relaxed text-muted">
            {{ t('Agents get access.') }}<br />{{ t('Secrets stay behind.') }}
          </p>
        </div>
        <div class="flex items-center gap-3 border-t border-line px-1 pt-5">
          <span
            class="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-accent-dim text-xs font-bold text-accent"
            aria-hidden="true"
            >{{ identity.slice(0, 2).toUpperCase() }}</span
          >
          <div class="min-w-0 flex-1">
            <p class="truncate text-xs font-semibold text-ink" :title="identity">{{ identity }}</p>
            <p class="mt-1 text-[10px] text-muted">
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
        <div class="hidden min-w-0 items-center gap-2.5 text-xs md:flex">
          <span class="text-muted">{{ t('Console') }}</span>
          <template v-if="currentSection"
            ><BaseIcon name="chevron" :size="12" class="text-muted" /><span
              class="font-semibold text-ink"
              >{{ t(currentSection) }}</span
            ></template
          >
          <template v-if="route.params.slug"
            ><BaseIcon name="chevron" :size="12" class="text-muted" /><span
              class="truncate text-muted"
              >{{ route.params.slug }}</span
            ></template
          >
        </div>
        <RouterLink
          to="/applications"
          class="flex min-h-11 items-center gap-2.5 font-bold tracking-tight md:hidden"
          ><span class="brand-mark !h-8 !w-8 !rounded-lg"
            ><BaseIcon name="layers" :size="20" /></span
          >Veilway</RouterLink
        >
        <div class="flex shrink-0 items-center gap-2 sm:gap-3">
          <LocaleSwitcher />
          <span class="hidden text-[11px] font-medium text-muted xl:block">{{
            t('Agent access management')
          }}</span>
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
      <WorkspaceSwitcher v-if="showWorkspaceBar" variant="bar" class="md:hidden" />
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
      <nav :aria-label="t('Mobile navigation')" class="flex flex-col gap-2">
        <RouterLink
          v-for="link in links"
          :key="link.to"
          :to="link.to"
          class="nav-link"
          :class="{ 'is-active': currentSection === link.label }"
          active-class="is-active"
          ><BaseIcon :name="link.icon" />{{ t(link.label) }}</RouterLink
        >
        <p class="mt-4 break-words px-3 text-sm text-ink">{{ identity }}</p>
        <p v-if="signOutError" role="alert" class="px-3 text-sm text-danger">
          {{ t(signOutError) }}
        </p>
        <BaseButton variant="ghost" :loading="signingOut" @click="signOut"
          ><BaseIcon name="logout" :size="16" />{{ t('Sign out') }}</BaseButton
        >
      </nav>
    </BaseModal>
  </div>
</template>
