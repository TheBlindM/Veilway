<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { currentWorkspace, workspaceState } from '../../app/workspace'
import { api, ApiError, type AgentRuntimeSettings } from '../../lib/api'
import { t } from '../../lib/i18n'
import { authState } from '../../lib/auth-session'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
const settings = ref<AgentRuntimeSettings>(),
  client = ref('codex'),
  platform = ref(navigator.userAgent.includes('Windows') ? 'windows' : 'unix')
const error = ref(''),
  notice = ref(''),
  loading = ref(false)
let generation = 0
watch(
  currentWorkspace,
  async () => {
    const version = ++generation
    settings.value = undefined
    error.value = ''
    notice.value = ''
    if (!currentWorkspace.value) return
    loading.value = true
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
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  generation++
})
const configuration = computed(() => {
  if (!settings.value?.export_ready || !currentWorkspace.value) return ''
  const args = ['--yes', '--package', settings.value.runtime_package_url, 'veilway', 'connect']
  const command = platform.value === 'windows' ? 'cmd' : 'npx'
  if (platform.value === 'windows') args.unshift('/c', 'npx')
  const env = {
    ...(authState.mode === 'local' ? { VEILWAY_USER_ID: authState.user!.subject } : {}),
    VEILWAY_URL: settings.value.public_origin,
    VEILWAY_WORKSPACE: currentWorkspace.value.slug,
    VEILWAY_CLIENT_TYPE: client.value,
  }
  if (client.value === 'codex')
    return `[mcp_servers.veilway]\ncommand = ${JSON.stringify(command)}\nargs = ${JSON.stringify(args)}\nstartup_timeout_sec = 60\ntool_timeout_sec = 130\n\n[mcp_servers.veilway.env]\n${Object.entries(
      env,
    )
      .map(([name, value]) => `${name} = ${JSON.stringify(value)}`)
      .join('\n')}\n`
  return JSON.stringify({ mcpServers: { veilway: { type: 'stdio', command, args, env } } }, null, 2)
})
const loginCommand = computed(() => {
  if (!settings.value?.export_ready || !currentWorkspace.value) return ''
  const psQuote = (value: string) => "'" + value.replaceAll("'", "''") + "'"
  const shQuote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'"
  if (platform.value === 'windows')
    return `$env:VEILWAY_URL=${psQuote(settings.value.public_origin)}; $env:VEILWAY_WORKSPACE=${psQuote(currentWorkspace.value.slug)}; ${authState.mode === 'local' ? `$env:VEILWAY_USER_ID=${psQuote(authState.user!.subject)}; ` : ''}npx --yes --package ${psQuote(settings.value.runtime_package_url)} veilway login`
  return `VEILWAY_URL=${shQuote(settings.value.public_origin)} VEILWAY_WORKSPACE=${shQuote(currentWorkspace.value.slug)} ${authState.mode === 'local' ? `VEILWAY_USER_ID=${shQuote(authState.user!.subject)} ` : ''}npx --yes --package ${shQuote(settings.value.runtime_package_url)} veilway login`
})
async function copy() {
  try {
    await navigator.clipboard.writeText(configuration.value)
    notice.value = 'Copied'
  } catch {
    notice.value = 'Could not copy automatically. Select and copy the configuration below.'
  }
}
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Connect Coding Agent')"
      :description="t('Use one reusable configuration. Approve each new computer in your browser.')"
    >
      <template #actions
        ><RouterLink to="/devices" class="text-sm text-accent">{{
          t('Manage devices')
        }}</RouterLink></template
      >
    </BasePageHeader>
    <p v-if="error || workspaceState.error" role="alert" class="mb-4 text-danger">
      {{ t(error || workspaceState.error) }}
    </p>
    <section
      v-if="currentWorkspace"
      class="max-w-3xl rounded-xl border border-line bg-surface-1 p-6"
    >
      <div class="mb-5 flex flex-wrap gap-5">
        <label class="text-sm"
          >{{ t('Coding Agent')
          }}<select
            v-model="client"
            class="mt-2 block rounded-lg border border-line bg-surface-1 p-2"
          >
            <option value="workbuddy">WorkBuddy</option>
            <option value="zcode">Zcode</option>
            <option value="dsh-desktop">DSH Desktop</option>
            <option value="codex">Codex</option>
            <option value="claude-code">Claude Code</option>
            <option value="cursor">Cursor</option>
            <option value="windsurf">Windsurf</option>
            <option value="mcp">{{ t('Other MCP client') }}</option>
          </select></label
        >
        <label class="text-sm"
          >{{ t('Operating system')
          }}<select
            v-model="platform"
            class="mt-2 block rounded-lg border border-line bg-surface-1 p-2"
          >
            <option value="unix">macOS / Linux</option>
            <option value="windows">Windows</option>
          </select></label
        >
      </div>
      <p class="mb-4 text-sm text-muted">
        {{
          t(
            'This configuration contains no installation code or credentials. Each computer registers its own identity.',
          )
        }}
      </p>
      <p v-if="loading" role="status">{{ t('Loading…') }}</p>
      <template v-else-if="configuration">
        <label class="block text-sm font-semibold"
          >{{ t('Reusable MCP configuration')
          }}<textarea
            :value="configuration"
            readonly
            spellcheck="false"
            rows="14"
            class="mt-3 w-full rounded-lg border border-line bg-surface-2 p-4 font-mono text-xs"
          />
        </label>
        <div class="mt-4 flex flex-wrap items-center gap-4">
          <BaseButton @click="copy">{{ t('Copy configuration') }}</BaseButton
          ><RouterLink to="/device" class="text-sm text-accent">{{
            t('Enter a pairing code')
          }}</RouterLink
          ><span v-if="notice" role="status" class="text-sm text-muted">{{ t(notice) }}</span>
        </div>
        <ol class="mt-7 list-decimal space-y-3 pl-5 text-sm text-muted">
          <li>{{ t('Add this configuration to your Coding Agent and enable the MCP server.') }}</li>
          <li>
            {{
              t(
                'On first use, the browser opens automatically. Sign in if needed and review the matching device request.',
              )
            }}
          </li>
          <li>
            {{
              t('Choose the applications it may access. Later launches reuse this device identity.')
            }}
          </li>
        </ol>
        <details class="mt-6 text-sm">
          <summary class="cursor-pointer text-muted">{{ t('Terminal login fallback') }}</summary>
          <p class="my-3 text-xs text-muted">
            {{
              t(
                'Run this command to reopen device pairing, or use the returned URL if no browser is available.',
              )
            }}
          </p>
          <pre
            class="overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-surface-2 p-3 text-xs"
            >{{ loginCommand }}</pre>
        </details>
      </template>
      <p v-else-if="!error" role="alert" class="text-sm text-danger">
        {{ t('Configure a reachable HTTPS gateway address before connecting.') }}
      </p>
    </section>
    <p v-else class="text-muted">{{ t('Select a workspace to connect.') }}</p>
  </div>
</template>
