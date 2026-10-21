<script setup lang="ts">
import { ref, watch, useId } from 'vue'
import { currentWorkspace, ownsWorkspace } from '../../app/workspace'
import { api, type ExecutionLogPolicy } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseButton from '../../components/base/BaseButton.vue'
const id = useId()
const policy = ref<ExecutionLogPolicy | null>(null)
const loading = ref(false),
  saving = ref(false)
const error = ref(''),
  message = ref('')
let generation = 0
watch(
  currentWorkspace,
  async (ws) => {
    const version = ++generation
    policy.value = null
    error.value = ''
    message.value = ''
    loading.value = true
    if (!ws) {
      loading.value = false
      return
    }
    try {
      const result = await api.getExecutionLogPolicy(ws.slug)
      if (version === generation) policy.value = result
    } catch {
      if (version === generation) error.value = 'Unable to load execution logging settings.'
    } finally {
      if (version === generation) loading.value = false
    }
  },
  { immediate: true },
)
async function save() {
  const ws = currentWorkspace.value
  if (!ws || !policy.value || !ownsWorkspace.value) return
  const version = generation
  saving.value = true
  error.value = ''
  message.value = ''
  try {
    const result = await api.updateExecutionLogPolicy(ws.slug, { ...policy.value })
    if (version === generation) {
      policy.value = result
      message.value = 'Execution logging settings saved.'
    }
  } catch {
    if (version === generation) error.value = 'Unable to save execution logging settings.'
  } finally {
    saving.value = false
  }
}
</script>
<template>
  <BaseCard
    :title="t('Execution logging')"
    :description="t('Record commands, query inputs and Agent results for the current workspace.')"
  >
    <p v-if="currentWorkspace" class="mb-4 text-xs font-medium text-muted">
      {{ currentWorkspace.display_name }}
    </p>
    <p v-if="loading" role="status" class="text-xs text-muted">{{ t('Loading…') }}</p>
    <form v-if="policy" class="space-y-5" @submit.prevent="save">
      <BaseSwitch
        v-model="policy.enabled"
        :label="t('Record execution content')"
        :hint="
          t(
            'Disabling stops future capture. Existing content expires on schedule; audit metadata is retained.',
          )
        "
        :disabled="!ownsWorkspace || saving"
      />
      <fieldset :disabled="!ownsWorkspace || saving" class="grid gap-4 sm:grid-cols-3">
        <div>
          <label :for="`${id}-days`" class="mb-2 block text-xs font-semibold text-ink">{{
            t('Retention (days)')
          }}</label>
          <input
            :id="`${id}-days`"
            v-model.number="policy.retention_days"
            type="number"
            min="1"
            max="90"
            required
            class="base-input w-full rounded-lg border border-line bg-surface-2 px-3 py-2.5 text-sm"
          />
        </div>
        <div>
          <label :for="`${id}-size`" class="mb-2 block text-xs font-semibold text-ink">{{
            t('Limit per input / output')
          }}</label>
          <select
            :id="`${id}-size`"
            v-model.number="policy.max_body_bytes"
            class="base-input w-full rounded-lg border border-line bg-surface-2 px-3 py-2.5 text-sm"
          >
            <option v-for="bytes in [1024, 4096, 16384, 65536]" :key="bytes" :value="bytes">
              {{ bytes / 1024 }} KiB
            </option>
          </select>
        </div>
        <div>
          <label :for="`${id}-role`" class="mb-2 block text-xs font-semibold text-ink">{{
            t('Who can view content')
          }}</label>
          <select
            :id="`${id}-role`"
            v-model="policy.minimum_role"
            class="base-input w-full rounded-lg border border-line bg-surface-2 px-3 py-2.5 text-sm"
          >
            <option value="owner">{{ t('Owner only') }}</option>
            <option value="editor">{{ t('Owner and editors') }}</option>
            <option value="viewer">{{ t('All workspace members') }}</option>
          </select>
        </div>
      </fieldset>
      <p class="text-xs leading-relaxed text-muted">
        {{
          t(
            'Content is redacted and encrypted at rest. Shortening retention also removes older content. Redaction cannot identify every sensitive value; disable capture for sensitive workloads.',
          )
        }}
      </p>
      <BaseButton v-if="ownsWorkspace" type="submit" :loading="saving">{{
        t('Save logging settings')
      }}</BaseButton>
      <p v-else class="text-xs text-muted">
        {{ t('Only the workspace owner can change these settings.') }}
      </p>
    </form>
    <p v-if="error" role="alert" class="mt-3 text-xs text-danger">{{ t(error) }}</p>
    <p v-if="message" role="status" class="mt-3 text-xs text-accent">{{ t(message) }}</p>
  </BaseCard>
</template>
