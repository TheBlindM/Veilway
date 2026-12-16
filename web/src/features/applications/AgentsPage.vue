<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { currentWorkspace, refreshWorkspaces, workspaceState } from '../../app/workspace'
import { api, ApiError, type AgentRuntimeSettings } from '../../lib/api'
import { t } from '../../lib/i18n'
import { authState } from '../../lib/auth-session'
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
    target: 'configuration' | 'claude' | 'terminal' | 'ca'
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
const serverSpec = computed(() => {
  if (!settings.value?.export_ready || !pairingEnv.value) return undefined
  const launcher = settings.value.launcher_package_url
  const args = [
    '--yes',
    '--package',
    launcher || settings.value.runtime_package_url,
    launcher ? 'veilway-launcher' : 'veilway',
    'connect',
  ]
  const command = platform.value === 'windows' ? 'cmd' : 'npx'
  if (platform.value === 'windows') args.unshift('/c', 'npx')
  const env = {
    ...pairingEnv.value,
    VEILWAY_URL: settings.value.public_origin,
    ...(settings.value.ca_cert_pem ? { npm_config_ca: settings.value.ca_cert_pem } : {}),
  }
  return { command, args, env }
})
const configuration = computed(() => {
  if (!serverSpec.value) return ''
  return JSON.stringify({ mcpServers: { veilway: serverSpec.value } }, null, 2)
})
const claudeCliCommand = computed(() => {
  if (!settings.value?.export_ready || !pairingEnv.value || !serverSpec.value) return ''
  if (settings.value.ca_cert_pem) {
    const json = JSON.stringify(serverSpec.value)
    if (platform.value === 'windows') {
      return `claude mcp add-json veilway '${json.replaceAll("'", "''")}'`
    }
    return `claude mcp add-json veilway '${json.replaceAll("'", "'\\''")}'`
  }
  const launcher = settings.value.launcher_package_url
  const pkg = launcher || settings.value.runtime_package_url
  const bin = launcher ? 'veilway-launcher' : 'veilway'
  const shQuote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'"
  const envFlags = Object.entries({
    VEILWAY_URL: settings.value.public_origin,
    ...pairingEnv.value,
  })
    .map(([k, v]) => `-e ${k}=${shQuote(v)}`)
    .join(' ')
  if (platform.value === 'windows') {
    return `claude mcp add veilway ${envFlags} -- cmd /c npx --yes --package "${pkg}" ${bin} connect`
  }
  return `claude mcp add veilway ${envFlags} -- npx --yes --package ${shQuote(pkg)} ${bin} connect`
})
const loginCommand = computed(() => {
  if (!settings.value?.export_ready || !pairingEnv.value) return ''
  const launcher = settings.value.launcher_package_url
  const pkg = launcher || settings.value.runtime_package_url
  const bin = launcher ? 'veilway-launcher' : 'veilway'
  const psQuote = (value: string) => "'" + value.replaceAll("'", "''") + "'"
  const shQuote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'"
  const env = Object.entries({ VEILWAY_URL: settings.value.public_origin, ...pairingEnv.value })
  if (platform.value === 'windows') {
    const assignments = env.map(([name, value]) => `$env:${name}=${psQuote(value)}`)
    if (settings.value.ca_cert_pem) {
      const psMultiline =
        '"' +
        settings.value.ca_cert_pem
          .replaceAll('`', '``')
          .replaceAll('$', '`$')
          .replaceAll('"', '`"')
          .replaceAll('\n', '`n') +
        '"'
      assignments.push(`$env:npm_config_ca=${psMultiline}`)
    }
    return `${assignments.join('; ')}; npx --yes --package ${psQuote(pkg)} ${bin} login`
  }
  const assignments = env.map(([name, value]) => `${name}=${shQuote(value)}`)
  if (settings.value.ca_cert_pem) {
    const ansiEscaped = settings.value.ca_cert_pem
      .replaceAll('\\', '\\\\')
      .replaceAll("'", "\\'")
      .replaceAll('\n', '\\n')
    assignments.push(`npm_config_ca=$'${ansiEscaped}'`)
  }
  return `${assignments.join(' ')} npx --yes --package ${shQuote(pkg)} ${bin} login`
})
const caTrustCommand = computed(() => {
  const url = settings.value?.ca_cert_url
  const sha = settings.value?.ca_cert_sha256
  if (!url || !sha || !/^[a-f0-9]{64}$/.test(sha)) return ''
  if (platform.value === 'windows') {
    const psUrl = "'" + url.replaceAll("'", "''") + "'"
    return `$d="$HOME\\.veilway"; New-Item -ItemType Directory -Force $d | Out-Null; $f="$d\\ca.crt"; curl.exe -kfsSL ${psUrl} -o $f; if ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne '${sha}') { throw 'CA SHA-256 mismatch' }; Import-Certificate -FilePath $f -CertStoreLocation Cert:\\CurrentUser\\Root | Out-Null; npm config set cafile $f`
  }
  const shUrl = "'" + url.replaceAll("'", "'\\''") + "'"
  return `mkdir -p ~/.veilway && curl -kfsSL ${shUrl} -o ~/.veilway/ca.crt && printf '%s  %s\\n' '${sha}' "$HOME/.veilway/ca.crt" | (command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -) && npm config set cafile "$HOME/.veilway/ca.crt" && if [ "$(uname -s)" = Darwin ]; then sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$HOME/.veilway/ca.crt"; elif command -v update-ca-certificates >/dev/null; then sudo cp "$HOME/.veilway/ca.crt" /usr/local/share/ca-certificates/veilway-root.crt && sudo update-ca-certificates; elif command -v update-ca-trust >/dev/null; then sudo cp "$HOME/.veilway/ca.crt" /etc/pki/ca-trust/source/anchors/veilway-root.crt && sudo update-ca-trust; fi`
})
async function copy(target: 'configuration' | 'claude' | 'terminal' | 'ca') {
  const source =
    target === 'configuration'
      ? configuration
      : target === 'claude'
        ? claudeCliCommand
        : target === 'ca'
          ? caTrustCommand
          : loginCommand
  const value = source.value
  if (!value) return
  const version = generation
  let result: NonNullable<typeof notice.value>
  try {
    await navigator.clipboard.writeText(value)
    result = {
      text:
        target === 'configuration'
          ? 'MCP configuration copied.'
          : target === 'claude'
            ? 'Claude Code CLI command copied.'
            : target === 'ca'
              ? 'Certificate trust command copied.'
              : 'Terminal command copied.',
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

    <div class="grid items-start gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
      <div>
        <BaseSkeleton
          v-if="loading || (!pairingEnv && workspaceState.loading)"
          class="base-card p-6"
          :lines="6"
        />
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
          <div class="mb-3.5 flex flex-wrap items-center justify-between gap-3">
            <label class="inline-flex items-center gap-2.5 text-sm font-semibold text-ink">
              <span>{{ t('Operating system') }}</span>
              <select
                v-model="platform"
                class="base-input h-9 rounded-lg border border-line bg-surface-1 px-3 text-sm font-medium"
              >
                <option value="unix">macOS / Linux</option>
                <option value="windows">Windows</option>
              </select>
            </label>
            <span class="font-mono text-xs text-muted">{{ settings?.public_origin }}</span>
          </div>

          <!-- Invariant Dark Carbon Monolith Code Sheet (Zero card-in-card nesting) -->
          <div
            class="overflow-hidden rounded-xl border border-[var(--color-monolith-line)] bg-[var(--color-monolith-bg)] text-[var(--color-monolith-ink)]"
          >
            <div
              class="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--color-monolith-line)] px-4 py-3"
            >
              <label
                for="mcp-configuration"
                class="text-sm font-semibold text-[var(--color-monolith-ink)]"
                >{{ t('Reusable MCP configuration') }}</label
              >
              <BaseButton variant="monolith-primary" size="sm" @click="copy('configuration')">
                <BaseIcon name="copy" :size="14" />{{ t('Copy configuration') }}
              </BaseButton>
            </div>
            <textarea
              id="mcp-configuration"
              :value="configuration"
              readonly
              spellcheck="false"
              rows="14"
              wrap="soft"
              class="block min-h-40 w-full resize-y bg-transparent px-4 py-3.5 font-mono text-xs leading-relaxed text-[var(--color-monolith-ink)] outline-none [overflow-wrap:anywhere]"
            />
          </div>

          <BaseFeedback
            v-if="notice?.target === 'configuration'"
            class="mt-3.5"
            :tone="notice.tone"
            >{{ t(notice.text) }}</BaseFeedback
          >

          <p v-if="settings?.launcher_package_url" class="section-description">
            {{
              t(
                'Veilway checks for Agent updates. Install the release from a terminal, then restart the MCP connection.',
              )
            }}
          </p>

          <details class="console-disclosure mt-4 bg-surface-1">
            <summary>
              <BaseIcon name="terminal" :size="16" />
              {{ t('Claude Code CLI one-liner') }}
              <BaseIcon name="chevron" :size="14" class="disclosure-chevron" />
            </summary>
            <div class="disclosure-content">
              <pre
                class="whitespace-pre-wrap break-all rounded-lg border border-[var(--color-monolith-line)] bg-[var(--color-monolith-bg)] p-3.5 font-mono text-xs text-[var(--color-monolith-ink)]"
                >{{ claudeCliCommand }}</pre>
              <BaseButton class="mt-3" size="sm" variant="secondary" @click="copy('claude')">
                <BaseIcon name="copy" :size="14" />{{ t('Copy CLI command') }}
              </BaseButton>
              <BaseFeedback v-if="notice?.target === 'claude'" class="mt-3" :tone="notice.tone">{{
                t(notice.text)
              }}</BaseFeedback>
            </div>
          </details>

          <details class="console-disclosure mt-3 bg-surface-1">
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
                class="whitespace-pre-wrap break-all rounded-lg border border-[var(--color-monolith-line)] bg-[var(--color-monolith-bg)] p-3.5 font-mono text-xs text-[var(--color-monolith-ink)]"
                >{{ loginCommand }}</pre>
              <BaseButton class="mt-3" size="sm" variant="secondary" @click="copy('terminal')">
                <BaseIcon name="copy" :size="14" />{{ t('Copy terminal command') }}
              </BaseButton>
              <BaseFeedback v-if="notice?.target === 'terminal'" class="mt-3" :tone="notice.tone">{{
                t(notice.text)
              }}</BaseFeedback>
            </div>
          </details>

          <details v-if="caTrustCommand" class="console-disclosure mt-3 bg-surface-1">
            <summary>
              <BaseIcon name="shield" :size="16" />
              {{ t('Browser certificate trust (optional)') }}
              <BaseIcon name="chevron" :size="14" class="disclosure-chevron" />
            </summary>
            <div class="disclosure-content">
              <p class="section-description mb-3 !mt-0">
                {{
                  t(
                    'The MCP JSON above already embeds the gateway CA certificate and works without installing a file. Run this verified one-liner only if you want to remove the browser HTTPS warning.',
                  )
                }}
              </p>
              <pre
                class="whitespace-pre-wrap break-all rounded-lg border border-[var(--color-monolith-line)] bg-[var(--color-monolith-bg)] p-3.5 font-mono text-xs text-[var(--color-monolith-ink)]"
                >{{ caTrustCommand }}</pre>
              <div class="mt-3 flex flex-wrap items-center gap-3">
                <BaseButton size="sm" variant="secondary" @click="copy('ca')">
                  <BaseIcon name="copy" :size="14" />{{ t('Copy trust command') }}
                </BaseButton>
                <a
                  v-if="settings?.ca_cert_url"
                  :href="settings.ca_cert_url"
                  download="veilway-root.crt"
                  class="console-action-link text-xs"
                >
                  {{ t('Download root certificate') }}
                </a>
              </div>
              <BaseFeedback v-if="notice?.target === 'ca'" class="mt-3" :tone="notice.tone">{{
                t(notice.text)
              }}</BaseFeedback>
            </div>
          </details>
        </template>
      </div>

      <section class="rounded-xl border border-line bg-surface-1 p-6">
        <h2 class="section-title mb-5">{{ t('Set up your Agent') }}</h2>
        <ol class="grid gap-5">
          <li
            v-for="([title, description], index) in steps"
            :key="title"
            class="flex items-start gap-3"
          >
            <span
              class="grid size-6 shrink-0 place-items-center rounded-md bg-surface-2 text-xs font-bold tabular-nums text-ink"
              aria-hidden="true"
              >{{ index + 1 }}</span
            >
            <div>
              <p class="text-sm font-semibold text-ink">{{ t(title) }}</p>
              <p class="mt-1 text-sm text-muted">{{ t(description) }}</p>
            </div>
          </li>
        </ol>
        <RouterLink to="/device" class="console-action-link mt-6 w-full">
          <BaseIcon name="key" :size="16" />{{ t('Enter a pairing code') }}
        </RouterLink>
      </section>
    </div>
  </div>
</template>
