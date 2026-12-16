<script setup lang="ts">
import { ref, watch } from 'vue'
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

const enabled = ref(true)
const recordProtocolActivity = ref(true)
const recordTerminalOutput = ref(true)
const backpressureMode = ref<'best_effort' | 'strict'>('best_effort')
const retentionDays = ref('7')
const maxBodyBytes = ref(16384)
const maxSummaryBytes = ref('4096')
const minimumRole = ref<'owner' | 'editor' | 'member'>('owner')

async function loadPolicy() {
  loading.value = true
  error.value = ''
  saved.value = ''
  try {
    const policy = await api.getExecutionLogPolicy(props.scope)
    enabled.value = policy.enabled
    recordProtocolActivity.value = policy.record_protocol_activity ?? true
    recordTerminalOutput.value = policy.record_terminal_output ?? true
    backpressureMode.value = policy.backpressure_mode ?? 'best_effort'
    retentionDays.value = String(policy.retention_days)
    maxBodyBytes.value = policy.max_body_bytes
    maxSummaryBytes.value = String(policy.max_summary_bytes ?? 4096)
    minimumRole.value = policy.minimum_role
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('Unable to load recording policy.')
  } finally {
    loading.value = false
  }
}

async function savePolicy() {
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
      record_terminal_output: recordTerminalOutput.value,
      backpressure_mode: backpressureMode.value,
      max_summary_bytes: Number(maxSummaryBytes.value),
    }
    await api.updateExecutionLogPolicy(props.scope, body)
    saved.value = t('Recording policy saved.')
  } catch (cause) {
    error.value =
      cause instanceof ApiError ? cause.message : t('Unable to update recording policy.')
  } finally {
    saving.value = false
  }
}

watch(
  () => [props.open, props.scope],
  ([isOpen]) => {
    if (isOpen) void loadPolicy()
  },
)
</script>

<template>
  <BaseModal
    :model-value="open"
    :title="t('Session recording & audit policy')"
    @update:model-value="emit('update:open', $event)"
  >
    <BaseSkeleton v-if="loading" class="py-4" :label="t('Loading…')" />
    <div v-else class="space-y-4 text-sm">
      <BaseFeedback v-if="error" tone="danger" :diagnostic="error" />
      <BaseFeedback v-if="saved" tone="success">{{ saved }}</BaseFeedback>

      <div class="flex items-center justify-between gap-4">
        <div>
          <p class="font-medium text-ink">{{ t('Enable encrypted session recording') }}</p>
          <p class="text-xs text-muted">
            {{ t('Master switch for protocol activity logs and SSH terminal output recordings.') }}
          </p>
        </div>
        <BaseSwitch v-model="enabled" :label="t('Enable encrypted session recording')" />
      </div>

      <div class="flex items-center justify-between gap-4">
        <div>
          <p class="font-medium text-ink">{{ t('Record protocol activity') }}</p>
          <p class="text-xs text-muted">
            {{
              t(
                'Capture SQL statements (incl. prepared statements), Redis commands, redacted HTTP requests, and SSH exec metadata.',
              )
            }}
          </p>
        </div>
        <BaseSwitch
          v-model="recordProtocolActivity"
          :disabled="!enabled"
          :label="t('Record protocol activity')"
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
          :disabled="!enabled"
          :label="t('Record SSH terminal output')"
        />
      </div>

      <BaseSelect
        v-model="backpressureMode"
        :label="t('Queue saturation behavior')"
        :options="[
          {
            value: 'best_effort',
            label: t('Best effort (never block data plane; count dropped events)'),
          },
          {
            value: 'strict',
            label: t('Strict (apply backpressure; close session if audit write fails)'),
          },
        ]"
      />

      <BaseSelect
        v-model="minimumRole"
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
          :label="t('Retention days (1–90)')"
          min="1"
          max="90"
        />
        <BaseInput
          v-model="maxSummaryBytes"
          type="number"
          :label="t('Max statement summary bytes (256–16384)')"
          min="256"
          max="16384"
        />
      </div>
    </div>

    <template #footer>
      <BaseButton variant="ghost" @click="emit('update:open', false)">
        {{ t('Close') }}
      </BaseButton>
      <BaseButton variant="primary" :loading="saving" :disabled="loading" @click="savePolicy">
        {{ t('Save policy') }}
      </BaseButton>
    </template>
  </BaseModal>
</template>
