<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { currentWorkspace, refreshWorkspaces, workspaceState } from '../../app/workspace'
import { api, ApiError, type AgentRuntimeSettings } from '../../lib/api'
import { t } from '../../lib/i18n'
import { authState } from '../../lib/auth-session'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
const settings = ref<AgentRuntimeSettings>()
const platform = ref(navigator.userAgent.includes('Windows') ? 'windows' : 'unix')
const error = ref(''),
  notice = ref<{
    text: string
    tone: 'success' | 'danger'
    target: 'configuration' | 'terminal'
  }>(),
  loading = ref(false)
const pairingEnv = computed(() =>
  authState.mode === 'local'
    ? authState.user && { VEILWAY_USER_ID: authState.user.subject }
    : currentWorkspace.value && { VEILWAY_WORKSPACE: currentWorkspace.value.slug },
)
let generation = 0
async function load() {
  const version = ++generation
  settings.value = undefined
  error.value = ''
  notice.value = undefined
  loading.value = Boolean(pairingEnv.value)
  if (!pairingEnv.value) return
  try {
    const value = await api.getAgentRuntimeSettings()
    if (version === generation) settings.value = value
  } catch (cause) {
    if (version === generation)
      error.value =
        cause instanceof ApiError ? cause.message : 'Unable to load the connection configuration.'
  } finally {
    if (version === generation) loading.value = false
  }
}
watch(pairingEnv, load, { immediate: true })
watch(platform, () => {
  notice.value = undefined
})
onBeforeUnmount(() => {
  generation++
})
const configuration = computed(() => {
  if (!settings.value?.export_ready || !pairingEnv.value) return ''
  const args = ['--yes', '--package', settings.value.runtime_package_url, 'veilway', 'connect']
  const command = platform.value === 'windows' ? 'cmd' : 'npx'
  if (platform.value === 'windows') args.unshift('/c', 'npx')
  const env = {
    ...pairingEnv.value,
    VEILWAY_URL: settings.value.public_origin,
  }
  return JSON.stringify({ mcpServers: { veilway: { command, args, env } } }, null, 2)
})
const loginCommand = computed(() => {
  if (!settings.value?.export_ready || !pairingEnv.value) return ''
  const psQuote = (value: string) => "'" + value.replaceAll("'", "''") + "'"
  const shQuote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'"
  const env = Object.entries({ VEILWAY_URL: settings.value.public_origin, ...pairingEnv.value })
  if (platform.value === 'windows') {
    const assignments = env.map(([name, value]) => `$env:${name}=${psQuote(value)}`).join('; ')
    return `${assignments}; npx --yes --package ${psQuote(settings.value.runtime_package_url)} veilway login`
  }
  const assignments = env.map(([name, value]) => `${name}=${shQuote(value)}`).join(' ')
  return `${assignments} npx --yes --package ${shQuote(settings.value.runtime_package_url)} veilway login`
})
async function copy(target: 'configuration' | 'terminal') {
  const source = target === 'configuration' ? configuration : loginCommand
  const value = source.value
  if (!value) return
  const version = generation
  let result: NonNullable<typeof notice.value>
  try {
    await navigator.clipboard.writeText(value)
    result = {
      text: target === 'configuration' ? 'MCP configuration copied.' : 'Terminal command copied.',
      tone: 'success',
      target,
    }
  } catch {
    result = {
      text: 'Clipboard unavailable. Select and copy the text manually.',
      tone: 'danger',
      target,
    }
  }
  if (version === generation && value === source.value) notice.value = result
}

const steps = [
  [
    'Copy your configuration',
    'Give this JSON to your Agent or add it to your MCP client configuration.',
  ],
  [
    'Approve the device',
    'On first use, the browser opens automatically. Sign in if needed and review the matching device request.',
  ],
  ['Find your applications', 'Ask your Agent to list the applications you can use.'],
]
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      title="MCP"
      :description="t('Use one reusable configuration. Approve each new computer in your browser.')"
    >
      <template #actions>
        <RouterLink to="/devices" class="console-action-link">
          <BaseIcon name="shield" :size="16" />{{ t('Manage devices') }}
        </RouterLink>
      </template>
    </BasePageHeader>

    <div class="grid items-start gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
      <BaseCard>
        <BaseSkeleton v-if="loading || (!pairingEnv && workspaceState.loading)" :lines="6" />
        <BaseFeedback
          v-else-if="error || (!pairingEnv && workspaceState.error)"
          tone="danger"
          :diagnostic="error || workspaceState.error"
        >
          <template #actions>
            <BaseButton
              size="sm"
              variant="secondary"
              @click="error ? load() : refreshWorkspaces()"
              >{{ t('Try again') }}</BaseButton
            >
          </template>
        </BaseFeedback>
        <EmptyState
          v-else-if="!pairingEnv"
          icon="layers"
          :title="t('Select a workspace to connect.')"
        >
          <RouterLink to="/workspaces" class="text-sm font-semibold text-accent hover:underline">{{
            t('Shared spaces')
          }}</RouterLink>
        </EmptyState>
        <BaseFeedback v-else-if="!configuration" tone="warning">
          {{ t('Configure a reachable HTTPS gateway address before connecting.') }}
          <template #actions>
            <BaseButton size="sm" variant="secondary" @click="load">{{ t('Refresh') }}</BaseButton>
          </template>
        </BaseFeedback>
        <template v-else>
          <label class="block max-w-64">
            <span class="field-label">{{ t('Operating system') }}</span>
            <select
              v-model="platform"
              class="base-input h-10 w-full rounded-lg border border-line bg-surface-1 px-3 text-sm"
            >
              <option value="unix">macOS / Linux</option>
              <option value="windows">Windows</option>
            </select>
          </label>
          <div class="mt-5 overflow-hidden rounded-lg border border-line bg-surface-2">
            <div
              class="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-surface-1 px-4 py-3"
            >
              <div class="flex items-center gap-2">
                <label for="mcp-configuration" class="text-sm font-semibold">{{
                  t('Reusable MCP configuration')
                }}</label>
                <span class="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-xs text-muted"
                  >JSON</span
                >
              </div>
              <BaseButton @click="copy('configuration')">
                <BaseIcon name="copy" :size="16" />{{ t('Copy configuration') }}
              </BaseButton>
            </div>
            <textarea
              id="mcp-configuration"
              :value="configuration"
              readonly
              spellcheck="false"
              rows="14"
              wrap="soft"
              class="block min-h-40 w-full resize-y px-4 py-3 font-mono text-xs leading-relaxed [overflow-wrap:anywhere]"
            />
          </div>
          <BaseFeedback
            v-if="notice?.target === 'configuration'"
            class="mt-4"
            :tone="notice.tone"
            >{{ t(notice.text) }}</BaseFeedback
          >
          <details class="console-disclosure mt-5">
            <summary>
              <BaseIcon name="monitor" :size="16" />
              {{ t('Terminal login fallback') }}
              <BaseIcon name="chevron" :size="14" class="disclosure-chevron" />
            </summary>
            <div class="disclosure-content">
              <p class="section-description mb-3 !mt-0">
                {{
                  t(
                    'Run this command to reopen device pairing, or use the returned URL if no browser is available.',
                  )
                }}
              </p>
              <pre
                class="whitespace-pre-wrap break-all rounded-lg bg-surface-2 p-3 font-mono text-xs"
                >{{ loginCommand }}</pre>
              <BaseButton class="mt-3" size="sm" variant="secondary" @click="copy('terminal')">
                <BaseIcon name="copy" :size="14" />{{ t('Copy terminal command') }}
              </BaseButton>
              <BaseFeedback v-if="notice?.target === 'terminal'" class="mt-3" :tone="notice.tone">{{
                t(notice.text)
              }}</BaseFeedback>
            </div>
          </details>
        </template>
      </BaseCard>
      <BaseCard :title="t('Set up your Agent')">
        <ol class="grid gap-5">
          <li
            v-for="([title, description], index) in steps"
            :key="title"
            class="flex items-start gap-3"
          >
            <span
              class="grid size-7 shrink-0 place-items-center rounded-lg bg-accent-dim text-xs font-semibold text-accent"
              aria-hidden="true"
              >{{ index + 1 }}</span
            >
            <div>
              <p class="font-semibold">{{ t(title) }}</p>
              <p class="mt-1 text-sm text-muted">{{ t(description) }}</p>
            </div>
          </li>
        </ol>
        <RouterLink to="/device" class="console-action-link mt-5">
          <BaseIcon name="key" :size="16" />{{ t('Enter a pairing code') }}
        </RouterLink>
      </BaseCard>
    </div>
  </div>
</template>
