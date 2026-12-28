<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  ALL_SCOPES_VALUE,
  buildObservabilityScopeOptions,
  ownsScope,
  personalWorkspace,
  workspaceState,
} from '../../app/workspace'
import { api, ApiError, type ExecutionLogPolicy } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'

const props = defineProps<{
  open: boolean
  scope: string
}>()

const emit = defineEmits<{
  (e: 'update:open', value: boolean): void
}>()

const loading = ref(false)
const saving = ref(false)
const error = ref('')
const saved = ref('')
const selectedPolicyScope = ref('')
let loadGeneration = 0

const enabled = ref(true)
const recordProtocolActivity = ref(true)
const recordTerminalOutput = ref(false)
const recordContent = ref(false)
const quota = ref('1024')
const loadedScope = ref('')
const validQuota = computed(
  () =>
    Number.isInteger(Number(quota.value)) &&
    Number(quota.value) >= 1 &&
    Number(quota.value) <= 1048576,
)
const backpressureMode = ref<'best_effort' | 'strict'>('best_effort')
const retentionDays = ref('7')
const maxBodyBytes = ref(16384)
const maxSummaryBytes = ref('4096')
const minimumRole = ref<'owner' | 'editor' | 'member'>('owner')

const showScopeSelector = computed(
  () => props.scope === ALL_SCOPES_VALUE && workspaceState.workspaces.length > 0,
)

const policyScopeOptions = computed(() =>
  buildObservabilityScopeOptions(
    workspaceState.workspaces,
    personalWorkspace.value,
    t('Personal activity'),
    { includeAll: false },
  ),
)

const effectiveScope = computed(() => {
  if (props.scope !== ALL_SCOPES_VALUE) return props.scope
  if (
    selectedPolicyScope.value &&
    workspaceState.workspaces.some((workspace) => workspace.slug === selectedPolicyScope.value)
  ) {
    return selectedPolicyScope.value
  }
  return personalWorkspace.value?.slug ?? workspaceState.workspaces[0]?.slug ?? ''
})

const activeWorkspace = computed(() =>
  workspaceState.workspaces.find((workspace) => workspace.slug === effectiveScope.value),
)
const canEditPolicy = computed(() => !activeWorkspace.value || ownsScope(activeWorkspace.value))

async function loadPolicy() {
  const targetScope = effectiveScope.value
  if (!targetScope) return
  const attempt = ++loadGeneration
  loadedScope.value = ''
  loading.value = true
  error.value = ''
  saved.value = ''
  try {
    const policy = await api.getExecutionLogPolicy(targetScope)
    if (attempt !== loadGeneration) return
    enabled.value = policy.enabled
    recordProtocolActivity.value = policy.record_protocol_activity ?? true
    recordTerminalOutput.value = policy.record_terminal_output ?? false
    recordContent.value = policy.record_protocol_content ?? false
    quota.value = String(policy.recording_quota_mib ?? 1024)
    loadedScope.value = targetScope
    backpressureMode.value = policy.backpressure_mode ?? 'best_effort'
    retentionDays.value = String(policy.retention_days)
    maxBodyBytes.value = policy.max_body_bytes
    maxSummaryBytes.value = String(policy.max_summary_bytes ?? 4096)
    minimumRole.value = policy.minimum_role
  } catch (cause) {
    if (attempt === loadGeneration) {
      error.value =
        cause instanceof ApiError ? cause.message : t('Unable to load recording policy.')
    }
  } finally {
    if (attempt === loadGeneration) loading.value = false
  }
}

async function savePolicy() {
  const targetScope = effectiveScope.value
  if (
    !targetScope ||
    !canEditPolicy.value ||
    loadedScope.value !== targetScope ||
    !validQuota.value
  )
    return
  saving.value = true
  error.value = ''
  saved.value = ''
  try {
    const body: ExecutionLogPolicy = {
      enabled: enabled.value,
      retention_days: Number(retentionDays.value),
      max_body_bytes: maxBodyBytes.value,
      minimum_role: minimumRole.value,
      record_protocol_activity: recordProtocolActivity.value,
      record_protocol_content: enabled.value && recordProtocolActivity.value && recordContent.value,
      recording_quota_mib: Number(quota.value),
      record_terminal_output: recordTerminalOutput.value,
      backpressure_mode: backpressureMode.value,
      max_summary_bytes: Number(maxSummaryBytes.value),
    }
    await api.updateExecutionLogPolicy(targetScope, body)
    if (effectiveScope.value === targetScope) {
      recordContent.value = !!body.record_protocol_content
      saved.value = t('Recording policy saved.')
    }
  } catch (cause) {
    error.value =
      cause instanceof ApiError ? cause.message : t('Unable to update recording policy.')
  } finally {
    saving.value = false
  }
}

watch(
  () => [props.open, props.scope] as const,
  ([isOpen, nextScope], prev) => {
    if (!isOpen) return
    if (!prev?.[0] || prev[1] !== nextScope) {
      selectedPolicyScope.value =
        nextScope === ALL_SCOPES_VALUE
          ? (personalWorkspace.value?.slug ?? workspaceState.workspaces[0]?.slug ?? '')
          : nextScope
    }
  },
  { immediate: true },
)

watch(
  () => [props.open, effectiveScope.value] as const,
  ([isOpen, targetScope]) => {
    if (isOpen && targetScope) void loadPolicy()
  },
  { immediate: true },
)
</script>

<template>
  <BaseModal
    :model-value="open"
    :title="t('Session recording & audit policy')"
    @update:model-value="emit('update:open', $event)"
  >
    <div class="space-y-4 text-sm">
      <BaseSelect
        v-if="showScopeSelector"
        :model-value="effectiveScope"
        :label="t('Policy scope')"
        :options="policyScopeOptions"
        @update:model-value="selectedPolicyScope = String($event ?? '')"
      />

      <BaseSkeleton v-if="loading" class="py-4" :label="t('Loading…')" />
      <template v-else>
        <BaseFeedback v-if="!canEditPolicy" tone="warning">
          {{ t('Only the shared space owner can change this recording policy.') }}
        </BaseFeedback>
        <BaseFeedback v-if="error" tone="danger" :diagnostic="error" />
        <BaseFeedback v-if="saved" tone="success">{{ saved }}</BaseFeedback>

        <div class="flex items-center justify-between gap-4">
          <div>
            <p class="font-medium text-ink">{{ t('Enable encrypted session recording') }}</p>
            <p class="text-xs text-muted">
              {{
                t('Master switch for protocol activity logs and SSH terminal output recordings.')
              }}
            </p>
          </div>
          <BaseSwitch
            v-model="enabled"
            :disabled="!canEditPolicy"
            :label="t('Enable encrypted session recording')"
          />
        </div>

        <div class="flex items-center justify-between gap-4">
          <div>
            <p class="font-medium text-ink">{{ t('Record protocol activity') }}</p>
            <p class="text-xs text-muted">
              {{ t('Save operation summaries. Full content requires separate permission.') }}
            </p>
          </div>
          <BaseSwitch
            v-model="recordProtocolActivity"
            :disabled="!enabled || !canEditPolicy"
            :label="t('Record protocol activity')"
          />
        </div>

        <div class="flex items-center justify-between gap-4">
          <div>
            <p class="font-medium text-ink">{{ t('Record full protocol content') }}</p>
            <p class="text-xs text-muted">
              {{
                t(
                  'Save database results, Redis replies, HTTP bodies and SSH command output. Recordings may contain sensitive business data.',
                )
              }}
            </p>
          </div>
          <BaseSwitch
            v-model="recordContent"
            :disabled="!enabled || !recordProtocolActivity || !canEditPolicy"
            :label="t('Record full protocol content')"
          />
        </div>
        <div class="flex items-center justify-between gap-4">
          <div>
            <p class="font-medium text-ink">{{ t('Record SSH terminal output') }}</p>
            <p class="text-xs text-muted">
              {{
                t(
                  'Output-only interactive shell recording. Raw client keystrokes and sudo passwords are never recorded.',
                )
              }}
            </p>
          </div>
          <BaseSwitch
            v-model="recordTerminalOutput"
            :disabled="!enabled || !canEditPolicy"
            :label="t('Record SSH terminal output')"
          />
        </div>

        <BaseInput
          v-model="quota"
          type="number"
          :disabled="!canEditPolicy"
          :label="t('Recording quota per scope (MiB)')"
          min="1"
          max="1048576"
        />
        <p class="text-xs text-muted">
          {{
            t(
              'All recordings share this limit. Changes apply to new sessions. Minimum operation audits continue independently.',
            )
          }}
        </p>
        <BaseSelect
          v-model="backpressureMode"
          :disabled="!canEditPolicy"
          :label="t('Queue saturation behavior')"
          :options="[
            {
              value: 'best_effort',
              label: t('Best effort (continue on failure and count dropped events)'),
            },
            {
              value: 'strict',
              label: t('Strict (apply backpressure; close session if audit write fails)'),
            },
          ]"
        />

        <BaseSelect
          v-model="minimumRole"
          :disabled="!canEditPolicy"
          :label="t('Minimum role to inspect recordings')"
          :options="[
            { value: 'owner', label: t('Owner') },
            { value: 'editor', label: t('Editor') },
            { value: 'member', label: t('Member') },
          ]"
        />

        <div class="grid gap-3 sm:grid-cols-2">
          <BaseInput
            v-model="retentionDays"
            type="number"
            :disabled="!canEditPolicy"
            :label="t('Retention days (1–90)')"
            min="1"
            max="90"
          />
          <BaseInput
            v-model="maxSummaryBytes"
            type="number"
            :disabled="!canEditPolicy"
            :label="t('Max statement summary bytes (256–16384)')"
            min="256"
            max="16384"
          />
        </div>
      </template>
    </div>

    <template #footer>
      <BaseButton variant="ghost" @click="emit('update:open', false)">
        {{ t('Close') }}
      </BaseButton>
      <BaseButton
        variant="primary"
        :loading="saving"
        :disabled="loading || !canEditPolicy || loadedScope !== effectiveScope || !validQuota"
        @click="savePolicy"
      >
        {{ t('Save policy') }}
      </BaseButton>
    </template>
  </BaseModal>
</template>
