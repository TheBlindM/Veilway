<script setup lang="ts">
import { t, type Message } from '../../lib/i18n'
import { computed, onMounted, ref } from 'vue'
import {
  api,
  ApiError,
  type PluginCatalogEntry,
  type PluginHealth,
  type PluginUpgradePreview,
  type PluginSummary,
  type Workspace,
} from '../../lib/api'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import StatusTag from '../../components/base/StatusTag.vue'

const plugins = ref<PluginSummary[]>([])
const catalog = ref<PluginCatalogEntry[]>([])
const catalogQuery = ref('')
const catalogLoading = ref(false)
const catalogError = ref('')
const catalogBusy = ref('')
const workspaces = ref<Workspace[]>([])
const health = ref<Record<string, PluginHealth>>({})
const loading = ref(true)
const error = ref('')
const busyPlugin = ref('')
const showInstall = ref(false)
const installing = ref(false)
const installError = ref<Message>('')
const packagePluginId = ref('')
const packageDigest = ref('')
const admitting = ref(false)
const admissionError = ref('')
const upgradeTargetId = ref('')
const upgradeDigest = ref('')
const upgrading = ref(false)
const upgradeError = ref('')
const previewing = ref(false)
const upgradePreview = ref<PluginUpgradePreview | null>(null)
const acknowledgeManifestChanges = ref(false)

function resetUpgradePreview() {
  upgradePreview.value = null
  acknowledgeManifestChanges.value = false
}

const selectedPluginId = ref('')
const selectedWorkspace = ref('')
const selectedPacks = ref<string[]>([])
const credentialRefsText = ref('{}')
const connectionsText = ref('{}')
const binding = ref(false)
const bindingError = ref<Message>('')

const exampleManifest = {
  id: 'com.example.crm',
  version: '1.0.0',
  plugin_api: '1.0',
  namespace: 'crm',
  display_name: 'Example CRM',
  publisher: 'example',
  permissions: {
    network_hosts: ['api.example.com'],
    network_path_prefixes: ['/customers'],
    network_methods: ['GET'],
    credential_types: ['oauth2'],
    credential_aliases: ['crm'],
    broker_operations: ['http'],
    max_concurrency: 4,
  },
  packs: [
    { id: 'reader', surface: 'direct', tools: ['customer.read'] },
    { id: 'broad', surface: 'discovery', tools: ['customer.read'] },
  ],
  actions: [
    {
      id: 'customer.read',
      contract_version: 1,
      title: 'Read customer',
      description: 'Read one customer. Never returns credentials or internal notes.',
      input_schema: {
        type: 'object',
        required: ['customer_id'],
        additionalProperties: false,
        properties: { customer_id: { type: 'string' } },
      },
      output_schema: {
        type: 'object',
        required: ['customer_id', 'status'],
        properties: {
          customer_id: { type: 'string' },
          status: { type: 'string' },
        },
      },
      risk: 'read',
      side_effect: 'none',
      idempotency: 'naturally_idempotent',
      timeout_ms: 3000,
      max_output_bytes: 8192,
      connector: 'crm-api',
    },
  ],
}

const manifestText = ref(JSON.stringify(exampleManifest, null, 2))
const selectedPlugin = computed(() =>
  plugins.value.find((plugin) => plugin.id === selectedPluginId.value),
)

function formatError(value: unknown, fallback: string) {
  return value instanceof ApiError ? `${value.code}: ${value.message}` : fallback
}

async function refreshHealth(pluginId: string) {
  try {
    health.value[pluginId] = await api.pluginHealth(pluginId)
  } catch {
    health.value[pluginId] = {
      status: 'unhealthy',
      detail: 'health check failed',
    }
  }
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [pluginList, workspaceList, catalogList] = await Promise.all([
      api.listPlugins(),
      api.listWorkspaces(),
      api.listPluginCatalog(catalogQuery.value),
    ])
    plugins.value = pluginList
    workspaces.value = workspaceList
    catalog.value = catalogList
    await Promise.all(pluginList.map((plugin) => refreshHealth(plugin.id)))
  } catch (value) {
    error.value = formatError(value, 'failed to load plugins')
  } finally {
    loading.value = false
  }
}

async function searchCatalog() {
  catalogLoading.value = true
  catalogError.value = ''
  try {
    catalog.value = await api.listPluginCatalog(catalogQuery.value)
  } catch (value) {
    catalogError.value = formatError(value, 'failed to load plugin catalog')
  } finally {
    catalogLoading.value = false
  }
}

async function installCatalogEntry(entry: PluginCatalogEntry) {
  if (entry.installed) return
  catalogBusy.value = entry.id
  catalogError.value = ''
  try {
    const installed = await api.installCatalogPlugin(entry.id, entry.artifact_digest)
    entry.installed = installed
    const index = plugins.value.findIndex((plugin) => plugin.id === installed.id)
    if (index === -1) plugins.value.push(installed)
    else plugins.value[index] = installed
    await refreshHealth(installed.id)
  } catch (value) {
    catalogError.value = formatError(value, 'plugin installation failed')
  } finally {
    catalogBusy.value = ''
  }
}

async function install() {
  installError.value = ''
  installing.value = true
  try {
    const manifest = JSON.parse(manifestText.value) as unknown
    const installed = await api.installPlugin(manifest)
    plugins.value.push(installed)
    health.value[installed.id] = { status: 'stopped', detail: null }
    showInstall.value = false
  } catch (value) {
    installError.value =
      value instanceof SyntaxError
        ? { key: 'Invalid JSON: {detail}', values: { detail: value.message } }
        : formatError(value, 'plugin install failed')
  } finally {
    installing.value = false
  }
}

async function admitPackage() {
  admissionError.value = ''
  admitting.value = true
  try {
    const admitted = await api.admitPluginPackage(packagePluginId.value, packageDigest.value)
    const index = plugins.value.findIndex((plugin) => plugin.id === admitted.id)
    if (index === -1) plugins.value.push(admitted)
    else plugins.value[index] = admitted
    packagePluginId.value = ''
    packageDigest.value = ''
  } catch (value) {
    admissionError.value = formatError(value, 'package admission failed')
  } finally {
    admitting.value = false
  }
}

function prepareUpgrade(plugin: PluginSummary) {
  upgradeTargetId.value = plugin.id
  upgradeDigest.value = ''
  upgradeError.value = ''
  upgradePreview.value = null
  acknowledgeManifestChanges.value = false
}

const manifestDiffHasChanges = computed(() => {
  const diff = upgradePreview.value?.diff
  if (!diff) return false
  return Boolean(
    diff.added_actions.length ||
    diff.removed_actions.length ||
    diff.changed_actions.length ||
    diff.added_packs.length ||
    diff.removed_packs.length ||
    diff.changed_packs.length ||
    diff.permission_changes.length,
  )
})

async function previewUpgrade() {
  if (!upgradeTargetId.value || !upgradeDigest.value) return
  previewing.value = true
  upgradeError.value = ''
  upgradePreview.value = null
  acknowledgeManifestChanges.value = false
  try {
    upgradePreview.value = await api.previewPluginUpgrade(
      upgradeTargetId.value,
      upgradeDigest.value,
    )
  } catch (value) {
    upgradeError.value = formatError(value, 'plugin upgrade preview failed')
  } finally {
    previewing.value = false
  }
}

async function upgrade() {
  if (!upgradeTargetId.value || !upgradeDigest.value || !upgradePreview.value) return
  if (manifestDiffHasChanges.value && !acknowledgeManifestChanges.value) return
  upgrading.value = true
  upgradeError.value = ''
  try {
    const upgraded = await api.upgradePlugin(
      upgradeTargetId.value,
      upgradeDigest.value,
      acknowledgeManifestChanges.value,
    )
    const index = plugins.value.findIndex((plugin) => plugin.id === upgraded.id)
    if (index >= 0) plugins.value[index] = upgraded
    else plugins.value.push(upgraded)
    await refreshHealth(upgraded.id)
    upgradeTargetId.value = ''
    upgradePreview.value = null
  } catch (value) {
    upgradeError.value = formatError(value, 'plugin upgrade failed')
  } finally {
    upgrading.value = false
  }
}

async function rollback(plugin: PluginSummary) {
  if (!window.confirm(`Rollback ${plugin.display_name} to the previous verified revision?`)) return
  busyPlugin.value = plugin.id
  error.value = ''
  try {
    const rolledBack = await api.rollbackPlugin(plugin.id)
    const index = plugins.value.findIndex((item) => item.id === rolledBack.id)
    if (index >= 0) plugins.value[index] = rolledBack
    await refreshHealth(plugin.id)
  } catch (value) {
    error.value = formatError(value, 'plugin rollback failed')
  } finally {
    busyPlugin.value = ''
  }
}

function prepareAdmission(plugin: PluginSummary) {
  showInstall.value = true
  packagePluginId.value = plugin.id
  admissionError.value = ''
}

async function setEnabled(plugin: PluginSummary, enabled: boolean) {
  busyPlugin.value = plugin.id
  error.value = ''
  try {
    if (enabled) {
      await api.enablePlugin(plugin.id)
    } else {
      await api.disablePlugin(plugin.id)
    }
    plugins.value = await api.listPlugins()
    await refreshHealth(plugin.id)
  } catch (value) {
    error.value = formatError(value, enabled ? 'enable failed' : 'disable failed')
  } finally {
    busyPlugin.value = ''
  }
}

function openBinding(plugin: PluginSummary) {
  selectedPluginId.value = plugin.id
  selectedWorkspace.value ||= workspaces.value[0]?.slug ?? ''
  selectedPacks.value = plugin.packs.length === 1 ? [plugin.packs[0].id] : []
  credentialRefsText.value = '{}'
  connectionsText.value = '{}'
  bindingError.value = ''
}

function togglePack(packId: string) {
  selectedPacks.value = selectedPacks.value.includes(packId)
    ? selectedPacks.value.filter((id) => id !== packId)
    : [...selectedPacks.value, packId]
}

async function bindSelected() {
  if (!selectedPlugin.value || !selectedWorkspace.value || selectedPacks.value.length === 0) return
  binding.value = true
  bindingError.value = ''
  try {
    const parsed = JSON.parse(credentialRefsText.value) as unknown
    if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
      throw new Error('credential references must be a JSON object')
    }
    const credentialEntries: [string, string][] = []
    for (const [alias, reference] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof reference !== 'string' || !reference.trim()) {
        bindingError.value = {
          key: 'credential reference for {alias} must be a non-empty string',
          values: { alias },
        }
        return
      }
      credentialEntries.push([alias, reference.trim()])
    }
    const credentialRefs = Object.fromEntries(credentialEntries)
    const connections = JSON.parse(connectionsText.value)
    if (!connections || Array.isArray(connections) || typeof connections !== 'object') {
      throw new Error('connections must be a JSON object')
    }
    await api.bindPlugin(
      selectedWorkspace.value,
      selectedPlugin.value.id,
      selectedPacks.value,
      credentialRefs,
      connections,
    )
    selectedPlugin.value.lifecycle = 'bound'
    selectedPluginId.value = ''
  } catch (value) {
    bindingError.value =
      value instanceof SyntaxError
        ? { key: 'Invalid JSON: {detail}', values: { detail: value.message } }
        : value instanceof Error
          ? value.message
          : formatError(value, 'workspace binding failed')
  } finally {
    binding.value = false
  }
}

async function unbindSelected() {
  if (!selectedPlugin.value || !selectedWorkspace.value) return
  binding.value = true
  bindingError.value = ''
  try {
    await api.unbindPlugin(selectedWorkspace.value, selectedPlugin.value.id)
    await load()
    selectedPluginId.value = ''
  } catch (value) {
    bindingError.value = formatError(value, 'workspace unbind failed')
  } finally {
    binding.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Application plugins')"
      :description="
        t('Connect the tools your agents need. You control where and how they’re used.')
      "
      :eyebrow="t('Integrations')"
    >
      <template #actions
        ><BaseButton @click="showInstall = !showInstall"
          ><BaseIcon v-if="!showInstall" name="plus" :size="17" />{{
            showInstall ? t('Cancel') : t('Register manifest')
          }}</BaseButton
        ></template
      >
    </BasePageHeader>

    <p v-if="error" class="mb-5 rounded-md bg-danger/10 px-3 py-2 text-xs text-danger">
      {{ t(error) }}
    </p>

    <BaseCard class="mb-6" :title="t('Plugin catalog')">
      <div class="flex flex-col gap-3 sm:flex-row sm:items-center">
        <input
          v-model="catalogQuery"
          :aria-label="t('Search plugin catalog')"
          class="min-w-0 flex-1 rounded-md border border-line bg-surface-0 px-3 py-2 text-sm text-ink outline-none focus:border-accent"
          :placeholder="t('Search GitHub, Slack, internal SaaS…')"
          @keyup.enter="searchCatalog"
        />
        <BaseButton size="sm" :loading="catalogLoading" @click="searchCatalog">{{
          t('Search')
        }}</BaseButton>
      </div>
      <p v-if="catalogError" class="mt-3 text-xs text-danger">
        {{ t(catalogError) }}
      </p>
      <div v-if="catalogLoading" class="py-6 text-center text-sm text-muted">
        {{ t('Loading catalog…') }}
      </div>
      <div v-else-if="catalog.length === 0" class="py-6 text-sm text-muted">
        {{ t('No catalog entries are available. An operator can configure') }}
        <code class="font-mono text-muted">VEILWAY_PLUGIN_CATALOG_PATH</code>
        {{ t('with a trusted index, or register a manifest manually below.') }}
      </div>
      <div v-else class="mt-4 grid gap-3 md:grid-cols-2">
        <div
          v-for="entry in catalog"
          :key="entry.id"
          class="rounded-md border border-line bg-surface-0 p-4"
        >
          <div class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <h2 class="font-medium text-ink">{{ entry.display_name }}</h2>
              <p class="mt-1 font-mono text-[11px] text-muted">
                {{ entry.id }} · v{{ entry.version }} · {{ entry.publisher }}
              </p>
            </div>
            <span class="shrink-0 rounded bg-surface-3 px-2 py-1 text-[11px] text-muted">
              {{ entry.action_count }} {{ t('actions') }}
            </span>
          </div>
          <p class="mt-3 text-xs leading-relaxed text-muted">
            {{ entry.description }}
          </p>
          <div class="mt-3 flex flex-wrap gap-1.5">
            <span
              v-for="category in entry.categories"
              :key="category"
              class="rounded bg-surface-3 px-2 py-1 text-[11px] text-muted"
            >
              {{ category }}
            </span>
          </div>
          <div class="mt-4 flex items-center justify-between gap-3">
            <code class="truncate text-[10px] text-muted">{{ entry.artifact_digest }}</code>
            <BaseButton
              size="sm"
              :loading="catalogBusy === entry.id"
              :disabled="Boolean(entry.installed)"
              @click="installCatalogEntry(entry)"
            >
              {{ entry.installed ? t('Installed') : t('Install') }}
            </BaseButton>
          </div>
        </div>
      </div>
      <p class="mt-4 text-[11px] leading-relaxed text-muted">
        {{
          t(
            'Installing adds a verified or pending package to Core only. It does not expose tools to an Agent; enablement, workspace binding and capability grant remain explicit steps below.',
          )
        }}
      </p>
    </BaseCard>

    <BaseCard v-if="showInstall" class="mb-6" :title="t('Register plugin manifest')">
      <form class="grid gap-3" @submit.prevent="install">
        <label class="grid gap-1.5">
          <span class="text-xs font-medium text-muted">{{ t('Manifest JSON') }}</span>
          <textarea
            v-model="manifestText"
            rows="18"
            spellcheck="false"
            class="w-full resize-y rounded-md border border-line bg-surface-0 px-3 py-2 font-mono text-xs leading-relaxed text-ink outline-none transition focus:border-accent"
          />
        </label>
        <div class="flex items-center gap-3">
          <BaseButton type="submit" :loading="installing">{{
            t('Validate and register')
          }}</BaseButton>
          <span v-if="installError" class="text-xs text-danger">{{ t(installError) }}</span>
        </div>
        <p class="text-[11px] leading-relaxed text-muted">
          {{
            t(
              'Registration creates an unverified catalog record only. It cannot be enabled until the trusted package layer verifies its immutable digest, SBOM and publisher signature.',
            )
          }}
        </p>
      </form>
      <form class="mt-6 grid gap-3 border-t border-line pt-5" @submit.prevent="admitPackage">
        <div>
          <h3 class="text-sm font-medium text-ink">{{ t('Admit staged package') }}</h3>
          <p class="mt-1 text-[11px] leading-relaxed text-muted">
            {{
              t(
                'The server resolves this identity under its configured immutable package directory and verifies runtime, SBOM and publisher signature. Filesystem paths and trust keys are never accepted from this form.',
              )
            }}
          </p>
        </div>
        <div class="grid gap-3 md:grid-cols-2">
          <label class="grid gap-1.5">
            <span class="text-xs font-medium text-muted">{{ t('Plugin ID') }}</span>
            <input
              v-model.trim="packagePluginId"
              required
              placeholder="com.example.crm"
              class="rounded-md border border-line bg-surface-0 px-3 py-2 font-mono text-xs text-ink outline-none focus:border-accent"
            />
          </label>
          <label class="grid gap-1.5">
            <span class="text-xs font-medium text-muted">{{ t('Artifact digest') }}</span>
            <input
              v-model.trim="packageDigest"
              required
              pattern="sha256:[0-9a-f]{64}"
              placeholder="sha256:…"
              class="rounded-md border border-line bg-surface-0 px-3 py-2 font-mono text-xs text-ink outline-none focus:border-accent"
            />
          </label>
        </div>
        <div class="flex items-center gap-3">
          <BaseButton type="submit" :loading="admitting">{{ t('Verify and admit') }}</BaseButton>
          <span v-if="admissionError" class="text-xs text-danger">{{ t(admissionError) }}</span>
        </div>
      </form>
    </BaseCard>

    <div v-if="loading" class="py-12 text-center text-sm text-muted">{{ t('Loading…') }}</div>
    <BaseCard v-else-if="plugins.length === 0">
      <EmptyState
        :title="t('No plugins installed')"
        :hint="
          t('Core stays small: install application integrations only when a workspace needs them.')
        "
      />
    </BaseCard>
    <div v-else class="grid gap-4 lg:grid-cols-2">
      <BaseCard v-for="plugin in plugins" :key="plugin.id">
        <div class="flex items-start justify-between gap-4">
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <h2 class="font-medium text-ink">{{ plugin.display_name }}</h2>
              <StatusTag :status="plugin.lifecycle" />
              <StatusTag :status="plugin.security.status" />
              <StatusTag v-if="health[plugin.id]" :status="health[plugin.id].status" />
            </div>
            <p class="mt-1 font-mono text-[11px] text-muted">
              {{ plugin.id }} · v{{ plugin.version }} · {{ plugin.publisher }}
            </p>
          </div>
          <span class="rounded bg-surface-3 px-2 py-1 text-[11px] text-muted">
            {{ plugin.action_count }} {{ t('actions') }}
          </span>
        </div>

        <div class="mt-4 grid gap-3 border-t border-line pt-4 text-xs">
          <div>
            <p class="mb-1.5 text-[11px] font-medium uppercase tracking-wide text-muted">
              {{ t('Packs') }}
            </p>
            <div class="flex flex-wrap gap-1.5">
              <span
                v-for="pack in plugin.packs"
                :key="pack.id"
                class="rounded bg-surface-3 px-2 py-1 text-muted"
              >
                {{ pack.id }} · {{ t(pack.surface) }} · {{ pack.tools.length }}
              </span>
            </div>
          </div>
          <div v-if="plugin.permissions.network_hosts.length">
            <p class="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted">
              {{ t('Egress') }}
            </p>
            <code class="text-muted">{{ plugin.permissions.network_hosts.join(', ') }}</code>
          </div>
          <div v-if="plugin.security.provenance">
            <p class="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted">
              {{ t('Verified package') }}
            </p>
            <p class="truncate font-mono text-[11px] text-muted">
              {{ plugin.security.provenance.artifact_ref }}
            </p>
            <p class="mt-1 text-[11px] text-muted">
              {{ t('Signed by') }} {{ plugin.security.provenance.signer_key_id }}
            </p>
          </div>
          <p
            v-if="plugin.security.quarantine_reason"
            class="rounded bg-danger/10 px-2 py-1.5 text-[11px] text-danger"
          >
            {{ plugin.security.quarantine_reason }}
          </p>
        </div>

        <div class="mt-4 flex flex-wrap gap-2">
          <BaseButton
            v-if="plugin.lifecycle === 'installed' || plugin.lifecycle === 'disabled'"
            size="sm"
            :loading="busyPlugin === plugin.id"
            :disabled="plugin.security.status !== 'verified'"
            :title="
              plugin.security.status === 'verified'
                ? t('Start verified plugin runtime')
                : t('A verified package is required before enablement')
            "
            @click="setEnabled(plugin, true)"
          >
            {{ t('Enable') }}
          </BaseButton>
          <BaseButton
            v-if="plugin.security.status !== 'verified'"
            size="sm"
            variant="ghost"
            @click="prepareAdmission(plugin)"
          >
            {{ t('Admit package') }}
          </BaseButton>
          <BaseButton
            v-else
            size="sm"
            variant="danger"
            :loading="busyPlugin === plugin.id"
            @click="setEnabled(plugin, false)"
          >
            {{ t('Disable') }}
          </BaseButton>
          <BaseButton
            size="sm"
            variant="ghost"
            :disabled="plugin.lifecycle !== 'enabled' && plugin.lifecycle !== 'bound'"
            @click="openBinding(plugin)"
          >
            {{ t('Workspace binding') }}
          </BaseButton>
          <BaseButton size="sm" variant="ghost" @click="refreshHealth(plugin.id)">
            {{ t('Check health') }}
          </BaseButton>
          <BaseButton
            v-if="plugin.security.status === 'verified'"
            size="sm"
            variant="ghost"
            @click="prepareUpgrade(plugin)"
          >
            {{ t('Upgrade') }}
          </BaseButton>
          <BaseButton
            v-if="plugin.security.status === 'verified'"
            size="sm"
            variant="ghost"
            :loading="busyPlugin === plugin.id"
            @click="rollback(plugin)"
          >
            {{ t('Rollback') }}
          </BaseButton>
        </div>
      </BaseCard>
    </div>

    <BaseCard v-if="upgradeTargetId" class="mt-6" :title="t('Side-by-side plugin upgrade')">
      <form class="grid gap-3" @submit.prevent="upgrade">
        <p class="text-xs leading-relaxed text-muted">
          {{
            t(
              'The candidate is verified and health-checked before traffic switches. The current revision remains stored for rollback.',
            )
          }}
        </p>
        <label class="grid gap-1.5">
          <span class="text-xs font-medium text-muted">{{ t('New artifact digest') }}</span>
          <input
            v-model.trim="upgradeDigest"
            @input="resetUpgradePreview"
            required
            pattern="sha256:[0-9a-f]{64}"
            placeholder="sha256:…"
            class="rounded-md border border-line bg-surface-0 px-3 py-2 font-mono text-xs text-ink outline-none focus:border-accent"
          />
        </label>
        <div
          v-if="upgradePreview"
          class="rounded-md border border-line bg-surface-0 p-3 text-[11px] leading-relaxed"
        >
          <p class="text-muted">
            {{ upgradePreview.current_version }} →
            {{ upgradePreview.candidate_version }}
          </p>
          <p v-if="!manifestDiffHasChanges" class="mt-1 text-muted">
            {{ t('No action, pack or permission changes detected.') }}
          </p>
          <div v-else class="mt-2 grid gap-1.5 text-muted">
            <p v-if="upgradePreview.diff.added_actions.length">
              {{ t('Added actions:') }} {{ upgradePreview.diff.added_actions.join(', ') }}
            </p>
            <p v-if="upgradePreview.diff.removed_actions.length">
              {{ t('Removed actions:') }}
              {{ upgradePreview.diff.removed_actions.join(', ') }}
            </p>
            <p v-if="upgradePreview.diff.changed_actions.length">
              {{ t('Changed action contracts:') }}
              {{ upgradePreview.diff.changed_actions.map((item) => item.id).join(', ') }}
            </p>
            <p v-if="upgradePreview.diff.added_packs.length">
              {{ t('Added packs:') }} {{ upgradePreview.diff.added_packs.join(', ') }}
            </p>
            <p v-if="upgradePreview.diff.removed_packs.length">
              {{ t('Removed packs:') }} {{ upgradePreview.diff.removed_packs.join(', ') }}
            </p>
            <p v-if="upgradePreview.diff.permission_changes.length">
              {{ t('Permission fields changed:') }}
              {{ upgradePreview.diff.permission_changes.map((item) => item.field).join(', ') }}
            </p>
            <label class="mt-2 flex items-start gap-2 text-muted">
              <input
                v-model="acknowledgeManifestChanges"
                type="checkbox"
                class="mt-0.5 accent-accent"
              />
              <span>{{ t('I reviewed the manifest diff and approve these changes.') }}</span>
            </label>
          </div>
        </div>
        <div class="flex items-center gap-3">
          <BaseButton
            type="button"
            variant="ghost"
            :loading="previewing"
            :disabled="!upgradeDigest"
            @click="previewUpgrade"
          >
            {{ t('Preview changes') }}
          </BaseButton>
          <BaseButton
            type="submit"
            :loading="upgrading"
            :disabled="!upgradePreview || (manifestDiffHasChanges && !acknowledgeManifestChanges)"
          >
            {{ t('Verify and switch') }}
          </BaseButton>
          <BaseButton type="button" variant="ghost" @click="upgradeTargetId = ''">{{
            t('Cancel')
          }}</BaseButton>
          <span v-if="upgradeError" class="text-xs text-danger">{{ t(upgradeError) }}</span>
        </div>
      </form>
    </BaseCard>

    <BaseCard v-if="selectedPlugin" class="mt-6" :title="t('Workspace binding')">
      <div class="grid gap-5 md:grid-cols-2">
        <label class="grid gap-1.5 text-xs text-muted">
          {{ t('Workspace') }}
          <select
            v-model="selectedWorkspace"
            class="rounded-md border border-line bg-surface-0 px-3 py-2 text-sm text-ink outline-none focus:border-accent"
          >
            <option value="" disabled>{{ t('Select workspace') }}</option>
            <option v-for="workspace in workspaces" :key="workspace.id" :value="workspace.slug">
              {{ workspace.display_name }} ({{ workspace.slug }})
            </option>
          </select>
        </label>
        <div>
          <p class="mb-2 text-xs font-medium text-muted">{{ t('Capability packs') }}</p>
          <div class="grid gap-2">
            <label
              v-for="pack in selectedPlugin.packs"
              :key="pack.id"
              class="flex cursor-pointer items-start gap-2 rounded-md border border-line bg-surface-0 px-3 py-2"
            >
              <input
                type="checkbox"
                class="mt-0.5 accent-accent"
                :checked="selectedPacks.includes(pack.id)"
                @change="togglePack(pack.id)"
              />
              <span>
                <span class="block text-xs font-medium text-ink">{{ pack.id }}</span>
                <span class="text-[11px] text-muted">
                  {{ t(pack.surface) }} · {{ pack.tools.join(', ') }}
                </span>
              </span>
            </label>
          </div>
        </div>
      </div>
      <label class="mt-5 grid gap-1.5 text-xs text-muted">
        {{ t('Credential references (JSON)') }}
        <textarea
          v-model="credentialRefsText"
          rows="3"
          spellcheck="false"
          class="rounded-md border border-line bg-surface-0 px-3 py-2 font-mono text-xs leading-relaxed text-ink outline-none focus:border-accent"
          placeholder='{"github":"github-prod"}'
        />
        <span class="text-[11px] leading-relaxed text-muted">
          {{ t('Values are opaque references such as') }}
          <code class="font-mono">github-prod</code
          >{{
            t(
              ', never API keys or passwords. The plugin runtime receives only the alias; Core resolves the reference through its credential broker.',
            )
          }}
        </span>
      </label>
      <label class="mt-4 grid gap-1.5 text-xs text-muted">
        {{ t('Approved protocol connections (JSON)') }}
        <textarea
          v-model="connectionsText"
          rows="6"
          spellcheck="false"
          class="rounded-md border border-line bg-surface-0 px-3 py-2 font-mono text-xs leading-relaxed text-ink outline-none focus:border-accent"
          placeholder='{"cache":{"protocol":"redis","endpoint":{"host":"cache.internal","port":6379},"key_prefix":"project-a:","tls":true}}'
        />
        <span class="text-[11px] leading-relaxed text-muted">
          {{
            t(
              'Use declared credential aliases. Core retains the endpoint, Redis namespace or MySQL read plans, and optional proxy/jump route; neither the plugin runtime nor Agent receives them. Redis and MySQL TLS default to enabled. MySQL plans use view/column identifiers, never raw SQL. Saving replaces this workspace binding, including all connection settings.',
            )
          }}
        </span>
      </label>
      <p v-if="bindingError" class="mt-3 text-xs text-danger">
        {{ t(bindingError) }}
      </p>
      <div class="mt-4 flex flex-wrap gap-2">
        <BaseButton
          :loading="binding"
          :disabled="!selectedWorkspace || selectedPacks.length === 0"
          @click="bindSelected"
        >
          {{ t('Save binding') }}
        </BaseButton>
        <BaseButton variant="danger" :loading="binding" @click="unbindSelected">
          {{ t('Remove binding') }}
        </BaseButton>
        <BaseButton variant="ghost" @click="selectedPluginId = ''">{{ t('Cancel') }}</BaseButton>
      </div>
    </BaseCard>
  </div>
</template>
