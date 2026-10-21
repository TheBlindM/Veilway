<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import { ownsWorkspace, workspaceState } from '../../app/workspace'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError, type Installation, type Capability } from '../../lib/api'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import ProxyRulesCard from './ProxyRulesCard.vue'
import DeployTargetsCard from './DeployTargetsCard.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import CredentialsCard from './CredentialsCard.vue'
import WorkspaceSharingModal from './WorkspaceSharingModal.vue'

const props = defineProps<{ slug: string }>()

// The slug is an address, not a name: show the workspace title users picked.
const workspaceName = computed(
  () => workspaceState.workspaces.find((w) => w.slug === props.slug)?.display_name || props.slug,
)

const showSharingModal = ref(false)

const devices = ref<Installation[]>([])
const selectedDevice = ref('')
const deviceOptions = computed(() =>
  devices.value
    .filter(
      (d) => d.status === 'active' && (d.expires_at === null || d.expires_at * 1000 > Date.now()),
    )
    .map((d) => ({ value: d.id, label: d.device_name })),
)
const capabilities = ref<Capability[]>([])
const loading = ref(true)
const error = ref('')

// capability form
const toolPatterns = ref('customer.summary.read')
const ttlMinutes = ref(60)
const callsPerMinute = ref('')
const quotaError = ref('')
const creatingCap = ref(false)
const revokingCap = ref(false)
const refreshingHistory = ref(false)
const historyUnavailable = ref(false)
const capabilityError = ref('')
const capabilityNotice = ref('')
const confirmation = ref<Capability | null>(null)
const confirmationOpen = computed({
  get: () => confirmation.value !== null,
  set: (value: boolean) => {
    if (!value) confirmation.value = null
  },
})
const capabilityPending = computed(
  () => creatingCap.value || revokingCap.value || refreshingHistory.value,
)
const actionError = ref('')
const credentialRevision = ref(0)
const referenceRevision = ref(0)
let workspaceVersion = 0

async function load() {
  const version = ++workspaceVersion
  const slug = props.slug
  loading.value = true
  error.value = ''
  devices.value = []
  selectedDevice.value = ''
  capabilities.value = []
  creatingCap.value = false
  revokingCap.value = false
  refreshingHistory.value = false
  historyUnavailable.value = false
  confirmation.value = null
  capabilityError.value = ''
  capabilityNotice.value = ''
  callsPerMinute.value = ''
  quotaError.value = ''
  actionError.value = ''
  try {
    const [a, c] = await Promise.all([api.listInstallations(slug), api.listCapabilities(slug)])
    if (version !== workspaceVersion) return
    devices.value = a
    capabilities.value = c
  } catch (e) {
    if (version !== workspaceVersion) return
    error.value = e instanceof ApiError ? `${e.code}: ${e.message}` : 'failed to load workspace'
  } finally {
    if (version === workspaceVersion) loading.value = false
  }
}

async function grantCapability() {
  if (capabilityPending.value || historyUnavailable.value) return
  const quota = callsPerMinute.value.trim()
  quotaError.value = ''
  if (
    quota !== '' &&
    (!/^[0-9]+$/.test(quota) || Number(quota) < 1 || Number(quota) > 4294967295)
  ) {
    quotaError.value = 'Enter a whole number from 1 to 4294967295, or leave blank for unlimited.'
    return
  }
  if (!deviceOptions.value.some((device) => device.value === selectedDevice.value)) {
    actionError.value = 'Select an active device before granting a capability.'
    return
  }
  const version = workspaceVersion
  actionError.value = ''
  creatingCap.value = true
  try {
    const patterns = toolPatterns.value
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean)
    const cap = await api.createCapability(props.slug, {
      agent_id: selectedDevice.value,
      tool_patterns: patterns,
      ttl_minutes: Number(ttlMinutes.value) || 60,
      rate_limit_per_minute: quota === '' ? null : Number(quota),
    })
    if (version !== workspaceVersion) return
    capabilities.value.push(cap)
  } catch (e) {
    if (version !== workspaceVersion) return
    actionError.value = e instanceof ApiError ? e.message : 'failed to grant capability'
  } finally {
    if (version === workspaceVersion) creatingCap.value = false
  }
}

function confirmRevoke(capability: Capability) {
  if (capabilityPending.value || historyUnavailable.value || capability.revoked_at) return
  capabilityError.value = ''
  capabilityNotice.value = ''
  confirmation.value = capability
}

async function refreshCapabilityHistory() {
  if (refreshingHistory.value || creatingCap.value) return
  const version = workspaceVersion
  const slug = props.slug
  refreshingHistory.value = true
  capabilityError.value = ''
  try {
    const result = await api.listCapabilities(slug)
    if (version !== workspaceVersion) return
    capabilities.value = result
    historyUnavailable.value = false
    capabilityNotice.value = 'Capability grant revoked. Its history is retained below.'
  } catch {
    if (version !== workspaceVersion) return
    historyUnavailable.value = true
    capabilityNotice.value = 'Capability grant revoked.'
    capabilityError.value =
      'Grant revoked, but its history could not be refreshed. Retry the refresh.'
  } finally {
    if (version === workspaceVersion) refreshingHistory.value = false
  }
}

async function revokeCapability() {
  if (capabilityPending.value || !confirmation.value) return
  const version = workspaceVersion
  const slug = props.slug
  const capability = confirmation.value
  revokingCap.value = true
  capabilityError.value = ''
  try {
    await api.revokeCapability(slug, capability.id)
    if (version !== workspaceVersion) return
    confirmation.value = null
    capabilityNotice.value = 'Capability grant revoked. Updating its history…'
    await refreshCapabilityHistory()
  } catch (e) {
    if (version !== workspaceVersion) return
    capabilityError.value =
      e instanceof ApiError ? e.message : 'Could not confirm revocation. Retrying is safe.'
  } finally {
    if (version === workspaceVersion) revokingCap.value = false
  }
}

watch(() => props.slug, load, { immediate: true, flush: 'sync' })
onBeforeUnmount(() => {
  workspaceVersion += 1
  confirmation.value = null
})
</script>

<template>
  <div class="page-container">
    <RouterLink
      to="/workspaces"
      class="mb-4 inline-flex min-h-9 items-center gap-2 text-xs text-muted hover:text-accent"
      >{{ t('← Workspaces') }}</RouterLink
    >
    <BasePageHeader
      :title="workspaceName"
      :description="t('Manage workspace settings and device capability grants.')"
      :eyebrow="t('Workspace')"
    >
      <template #actions>
        <BaseButton
          variant="secondary"
          class="inline-flex min-h-10 items-center gap-2"
          @click="showSharingModal = true"
        >
          <BaseIcon name="share" :size="16" />{{ t('Share') }}
        </BaseButton>
        <RouterLink
          :to="`/workspaces/${slug}/usage`"
          class="inline-flex min-h-10 items-center gap-2 rounded-lg border border-line bg-surface-1 px-4 py-2 text-sm font-semibold text-ink shadow-sm hover:bg-surface-2"
          ><BaseIcon name="activity" :size="16" />{{ t('View usage') }}
          <BaseIcon name="arrow" :size="15"
        /></RouterLink>
      </template>
    </BasePageHeader>

    <div v-if="loading" class="py-10 text-center text-sm text-muted">{{ t('Loading…') }}</div>
    <div v-else-if="error" class="py-10 text-center text-sm text-danger">
      {{ t(error) }}
    </div>

    <div v-else class="grid gap-6">
      <p v-if="actionError" class="rounded-md bg-danger/10 px-3 py-2 text-xs text-danger">
        {{ t(actionError) }}
      </p>

      <BaseCard :title="t('Devices')">
        <p class="mb-4 text-sm text-muted">
          {{
            t(
              'Connect a coding Agent with public configuration, then approve its device in the browser.',
            )
          }}
        </p>
        <div class="flex flex-wrap gap-x-4 text-sm font-semibold text-accent">
          <RouterLink to="/agents" class="inline-flex min-h-9 items-center">{{
            t('Connect coding Agent')
          }}</RouterLink>
          <RouterLink to="/devices" class="inline-flex min-h-9 items-center">{{
            t('Manage devices')
          }}</RouterLink>
        </div>
      </BaseCard>

      <CredentialsCard
        :slug="slug"
        :reference-revision="referenceRevision"
        @error="(m) => (actionError = m)"
        @changed="credentialRevision++"
      />

      <BaseCard :title="t('Capabilities')" :aria-label="t('Capabilities')">
        <p v-if="capabilityNotice" role="status" class="mb-3 text-xs text-ok">
          {{ t(capabilityNotice) }}
        </p>
        <p
          v-if="capabilityError && !confirmationOpen"
          role="alert"
          class="mb-3 text-xs text-danger"
        >
          {{ t(capabilityError) }}
        </p>
        <p class="mb-4 text-xs leading-relaxed text-muted">
          {{
            t(
              'Fixed UTC minute: calls across this grant’s actions, agents and sessions share its quota. Discovery and lists use none.',
            )
          }}
        </p>
        <div v-if="historyUnavailable" class="mb-4">
          <BaseButton
            variant="ghost"
            :loading="refreshingHistory"
            :disabled="capabilityPending"
            @click="refreshCapabilityHistory"
            >{{ t('Refresh history') }}</BaseButton
          >
        </div>
        <EmptyState
          v-else-if="capabilities.length === 0"
          :title="t('No capabilities')"
          :hint="t('Deny by default: without a grant, agents see zero tools.')"
        />
        <ul v-else class="mb-4 divide-y divide-line">
          <li
            v-for="c in capabilities"
            :key="c.id"
            class="flex flex-col gap-3 py-3 sm:flex-row sm:items-start sm:justify-between"
          >
            <div class="min-w-0 space-y-2">
              <p class="font-mono text-[11px] text-muted" :title="c.id">
                {{ t('Capability') }} · {{ shortId(c.id) }}
              </p>
              <BaseTag v-if="c.revoked_at" tone="neutral">{{ t('Revoked') }}</BaseTag>
              <div class="flex flex-wrap gap-1.5">
                <code
                  v-for="p in c.tool_patterns"
                  :key="p"
                  class="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-accent"
                >
                  {{ p }}
                </code>
              </div>
            </div>
            <div class="shrink-0 text-right text-[11px] text-muted">
              <p>
                {{ t('Quota:') }}
                {{
                  c.rate_limit_per_minute === null
                    ? t('Unlimited')
                    : t(
                        c.rate_limit_per_minute === 1
                          ? '{count} call / minute'
                          : '{count} calls / minute',
                        { count: c.rate_limit_per_minute },
                      )
                }}
              </p>
              <p>{{ t('expires') }} {{ formatDateTime(c.expires_at) }}</p>
              <p v-if="c.revoked_at">
                {{ t('Revoked') }}
                <time :datetime="c.revoked_at">{{ formatDateTime(c.revoked_at) }}</time>
              </p>
              <BaseButton
                v-else-if="ownsWorkspace"
                class="mt-2"
                size="sm"
                variant="danger"
                :disabled="capabilityPending"
                @click="confirmRevoke(c)"
                >{{ t('Revoke') }}</BaseButton
              >
            </div>
          </li>
        </ul>
        <form
          v-if="ownsWorkspace"
          class="grid items-end gap-3 lg:grid-cols-2"
          @submit.prevent="grantCapability"
        >
          <BaseSelect
            v-model="selectedDevice"
            :label="t('Device')"
            :options="deviceOptions"
            :placeholder="t('Select an active device')"
            required
          />
          <BaseInput
            v-model="toolPatterns"
            :label="t('Tool patterns')"
            placeholder="customer.summary.read, orders.*"
            :hint="t('comma-separated; \'*\' suffix for namespace')"
            required
          />
          <BaseInput v-model="ttlMinutes" :label="t('TTL (minutes)')" type="number" required />
          <BaseInput
            v-model="callsPerMinute"
            :label="t('Calls per minute')"
            inputmode="numeric"
            :placeholder="t('Unlimited')"
            :hint="t('Blank means unlimited')"
            :error="t(quotaError)"
          />
          <BaseButton
            type="submit"
            :loading="creatingCap"
            :disabled="capabilityPending || historyUnavailable"
            >{{ t('Grant') }}</BaseButton
          >
        </form>
      </BaseCard>

      <ProxyRulesCard v-if="ownsWorkspace" :slug="slug" @error="(m) => (actionError = m)" />
      <DeployTargetsCard
        v-if="ownsWorkspace"
        :slug="slug"
        :credential-revision="credentialRevision"
        @error="(m) => (actionError = m)"
        @changed="referenceRevision++"
      />
    </div>
    <BaseModal v-model="confirmationOpen" :title="t('Revoke capability grant')">
      <template v-if="confirmation">
        <p class="break-all font-mono text-sm text-ink">{{ confirmation.id }}</p>
        <p class="mt-2 break-words text-sm text-ink">{{ confirmation.tool_patterns.join(', ') }}</p>
        <p class="mt-3 text-sm leading-relaxed text-muted">
          {{
            t(
              'This grant will no longer authorize new executions. Other grants may still allow them. Requests already admitted may finish. Revocation cannot be undone.',
            )
          }}
        </p>
        <p v-if="capabilityError" role="alert" class="mt-3 text-xs text-danger">
          {{ t(capabilityError) }}
        </p>
      </template>
      <template #footer>
        <BaseButton variant="ghost" @click="confirmationOpen = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton variant="danger" :loading="revokingCap" @click="revokeCapability">{{
          t('Revoke grant')
        }}</BaseButton>
      </template>
    </BaseModal>
    <WorkspaceSharingModal v-model="showSharingModal" :slug="slug" />
  </div>
</template>
