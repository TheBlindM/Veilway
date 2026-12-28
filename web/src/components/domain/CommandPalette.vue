<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  currentWorkspace,
  personalWorkspace,
  selectWorkspace,
  sharedSpaceDescription,
  workspaceState,
} from '../../app/workspace'
import { api, type ApplicationSummary } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t, useLocale } from '../../lib/i18n'
import { useTheme } from '../../lib/theme'
import BaseIcon from '../base/BaseIcon.vue'

const open = defineModel<boolean>({ default: false })
const props = defineProps<{ isAdmin?: boolean }>()

const router = useRouter()
const { resolved, setTheme } = useTheme()
const { locale, setLocale } = useLocale()

const dialog = ref<HTMLDialogElement>()
const searchInput = ref<HTMLInputElement>()
const query = ref('')
const activeIndex = ref(0)
const cachedApps = ref<ApplicationSummary[]>([])
const copiedNotice = ref('')
let noticeTimer: ReturnType<typeof setTimeout> | undefined
let returnFocus: HTMLElement | null = null

interface CommandAction {
  id: string
  label: string
  hint: string
  keywords?: string
  icon: InstanceType<typeof BaseIcon>['$props']['name']
  run: () => void | Promise<void>
}

const activeScope = computed(() =>
  authState.mode === 'local' ? personalWorkspace.value : currentWorkspace.value,
)

async function refreshApps() {
  const slug = activeScope.value?.slug
  if (!slug || !authState.authenticated) {
    cachedApps.value = []
    return
  }
  try {
    const list = await api.listApplications(slug)
    cachedApps.value = Array.isArray(list) ? list : []
  } catch {
    cachedApps.value = []
  }
}

function tunnelCommand(app: ApplicationSummary): string {
  const source = app.connection_sources?.[0]
  if (!source) return `veilway tunnel ${app.id}`
  const args = source.kind === 'shared' ? ` --share ${source.share_id}` : ''
  return `veilway tunnel ${app.id}${args}`
}

async function copyTunnel(app: ApplicationSummary) {
  const cmd = tunnelCommand(app)
  try {
    await navigator.clipboard.writeText(cmd)
    copiedNotice.value = `${t('Copied')}: ${cmd}`
    if (noticeTimer) clearTimeout(noticeTimer)
    noticeTimer = setTimeout(() => {
      copiedNotice.value = ''
    }, 2400)
  } catch {
    await router.push('/applications')
  }
}

const allActions = computed<CommandAction[]>(() => {
  const actions: CommandAction[] = []

  for (const app of cachedApps.value) {
    if (app.jumpserver_mode === 'inventory') {
      actions.push({
        id: `assets:${app.id}`,
        hint: 'JumpServer',
        label: `${t('Manage assets')} · ${app.name}`,
        icon: 'layers',
        run: async () => {
          await router.push({ name: 'jump-assets', params: { id: app.id } })
        },
      })
      continue
    }
    if (app.jumpserver_mode === 'menu') continue
    const cmd = tunnelCommand(app)
    actions.push({
      id: `tunnel:${app.id}`,
      label: `${t('Copy command')}: ${app.name}`,
      hint: cmd,
      icon: 'terminal',
      run: () => copyTunnel(app),
    })
  }

  const routes: Array<{
    to: string
    label: string
    icon: CommandAction['icon']
  }> = [
    { to: '/overview', label: t('Overview'), icon: 'overview' },
    { to: '/applications', label: t('Applications'), icon: 'grid' },
    { to: '/workspaces', label: t('Shared spaces'), icon: 'layers' },
    { to: '/credentials', label: t('Credentials'), icon: 'key' },
    ...(authState.mode === 'local'
      ? [{ to: '/permission-templates', label: t('Permission templates'), icon: 'shield' } as const]
      : []),
    { to: '/agents', label: 'MCP', icon: 'terminal' },
    { to: '/devices', label: t('Devices'), icon: 'shield' },
    ...(authState.mode === 'local'
      ? [{ to: '/ssh-verification', label: t('SSH verification'), icon: 'lock' as const }]
      : []),
    { to: '/device', label: t('Enter a pairing code'), icon: 'key' },
    { to: '/activity', label: t('Logs'), icon: 'activity' },
    ...(props.isAdmin ? [{ to: '/users', label: t('Users'), icon: 'users' as const }] : []),
    { to: '/settings', label: t('Settings'), icon: 'settings' },
  ]

  for (const item of routes) {
    actions.push({
      id: `nav:${item.to}`,
      label: item.label,
      hint: item.to,
      icon: item.icon,
      run: async () => {
        await router.push(item.to)
      },
    })
  }

  const sharedSpaces = workspaceState.workspaces.filter(
    (ws) => ws.slug !== personalWorkspace.value?.slug,
  )
  for (const ws of sharedSpaces) {
    actions.push({
      id: `space:${ws.slug}`,
      label: `${t('Shared spaces')}: ${ws.display_name}`,
      hint: sharedSpaceDescription(ws, sharedSpaces),
      keywords: `${ws.id} ${ws.slug}`,
      icon: 'layers',
      run: async () => {
        selectWorkspace(ws.slug)
        await router.push(`/workspaces/${ws.slug}`)
      },
    })
  }

  actions.push({
    id: 'theme:toggle',
    label: resolved.value === 'dark' ? t('Switch to light theme') : t('Switch to dark theme'),
    hint: t('Appearance'),
    icon: resolved.value === 'dark' ? 'sun' : 'moon',
    run: () => setTheme(resolved.value === 'dark' ? 'light' : 'dark'),
  })

  actions.push({
    id: 'locale:toggle',
    label: locale.value === 'zh-CN' ? 'Switch language to English' : '切换界面语言为简体中文',
    hint: t('Language'),
    icon: 'globe',
    run: () => setLocale(locale.value === 'zh-CN' ? 'en' : 'zh-CN'),
  })

  return actions
})

const filteredActions = computed(() => {
  const term = query.value.trim().toLowerCase()
  if (!term) return allActions.value
  return allActions.value.filter((item) =>
    `${item.label} ${item.hint} ${item.keywords ?? ''}`.toLowerCase().includes(term),
  )
})

watch(filteredActions, (list) => {
  if (activeIndex.value >= list.length) {
    activeIndex.value = Math.max(0, list.length - 1)
  }
})

watch(open, async (isOpen) => {
  await nextTick()
  if (!dialog.value) return
  if (isOpen && !dialog.value.open) {
    returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
    query.value = ''
    activeIndex.value = 0
    void refreshApps()
    dialog.value.showModal()
    searchInput.value?.focus()
  } else if (!isOpen && dialog.value.open) {
    dialog.value.close()
  }
})

function handleClosed() {
  open.value = false
  if (returnFocus?.isConnected) returnFocus.focus()
  returnFocus = null
}

async function executeAction(action?: CommandAction) {
  if (!action) return
  open.value = false
  await action.run()
}

function onDialogKeydown(event: KeyboardEvent) {
  const list = filteredActions.value
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    if (list.length) activeIndex.value = (activeIndex.value + 1) % list.length
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    if (list.length) activeIndex.value = (activeIndex.value - 1 + list.length) % list.length
  } else if (event.key === 'Enter' && list[activeIndex.value]) {
    event.preventDefault()
    void executeAction(list[activeIndex.value])
  }
}

function onGlobalKeydown(event: KeyboardEvent) {
  if (!authState.authenticated) return
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault()
    open.value = !open.value
  }
}

onMounted(() => {
  window.addEventListener('keydown', onGlobalKeydown)
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onGlobalKeydown)
  if (noticeTimer) clearTimeout(noticeTimer)
  dialog.value?.close()
})
</script>

<template>
  <Teleport to="body">
    <dialog
      ref="dialog"
      :aria-label="t('Command palette')"
      class="m-auto mt-[10vh] w-[min(580px,calc(100vw-1.5rem))] overflow-hidden rounded-xl border border-[var(--color-line-strong)] bg-surface-1 p-0 text-ink shadow-2xl"
      @cancel.prevent="open = false"
      @click.self="open = false"
      @close="handleClosed"
      @keydown="onDialogKeydown"
    >
      <div class="flex items-center gap-2.5 border-b border-line px-4 py-3">
        <BaseIcon name="search" :size="16" class="text-muted" />
        <input
          ref="searchInput"
          v-model="query"
          type="text"
          autocomplete="off"
          :placeholder="t('Search applications, copy tunnel commands, or jump…')"
          class="min-w-0 flex-1 bg-transparent text-sm text-ink placeholder-muted outline-none"
        />
        <span class="kbd-hint" aria-hidden="true">Esc</span>
      </div>
      <p v-if="!filteredActions.length" class="px-4 py-6 text-center text-sm text-muted">
        {{ t('No matching commands') }}
      </p>
      <ul v-else class="max-h-[360px] overflow-y-auto p-1.5" role="listbox">
        <li v-for="(item, index) in filteredActions" :key="item.id">
          <button
            type="button"
            role="option"
            :aria-selected="index === activeIndex"
            class="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-sm transition-colors duration-100"
            :class="
              index === activeIndex ? 'bg-accent-dim text-ink' : 'text-ink hover:bg-surface-2'
            "
            @mouseenter="activeIndex = index"
            @click="executeAction(item)"
          >
            <span class="flex min-w-0 items-center gap-2.5">
              <BaseIcon :name="item.icon" :size="15" class="text-muted" />
              <span class="truncate font-medium">{{ item.label }}</span>
            </span>
            <span class="max-w-[220px] shrink-0 truncate font-mono text-xs text-muted">
              {{ item.hint }}
            </span>
          </button>
        </li>
      </ul>
    </dialog>
    <div
      v-if="copiedNotice"
      role="status"
      class="fixed top-4 right-5 z-50 inline-flex items-center gap-2 rounded-lg border border-[var(--color-monolith-line)] bg-[var(--color-monolith-bg)] px-3.5 py-2 text-xs font-medium text-[var(--color-monolith-ink)] shadow-lg"
    >
      <BaseIcon name="check" :size="14" class="text-[var(--color-monolith-slit)]" />
      <span>{{ copiedNotice }}</span>
    </div>
  </Teleport>
</template>
