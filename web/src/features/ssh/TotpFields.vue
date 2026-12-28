<script setup lang="ts">
import { watch } from 'vue'
import type { TotpMode } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseSelect from '../../components/base/BaseSelect.vue'
import JumpSyncCredential from './JumpSyncCredential.vue'

const props = defineProps<{
  workspace: string
  disabled?: boolean
  requireHuman?: boolean
  ssh?: boolean
}>()
const mode = defineModel<TotpMode>('mode', { required: true })
const credentialId = defineModel<string>('credentialId', { required: true })

watch(
  () => props.requireHuman,
  (required) => {
    if (required && mode.value === 'auto') mode.value = 'confirm'
  },
)
watch(mode, (next) => {
  if (next === 'manual') credentialId.value = ''
})
</script>
<template>
  <div class="grid min-w-0 gap-3" data-totp-fields>
    <div class="grid min-w-0 gap-3" :class="mode !== 'manual' && 'sm:grid-cols-2 sm:items-end'">
      <BaseSelect
        v-model="mode"
        :label="t('TOTP verification')"
        :disabled="disabled"
        :options="[
          { value: 'manual', label: t('Enter manually') },
          { value: 'confirm', label: t('Generate and confirm') },
          { value: 'auto', label: t('Generate and submit automatically'), disabled: requireHuman },
        ]"
      />
      <JumpSyncCredential
        v-if="mode !== 'manual'"
        v-model="credentialId"
        :slug="workspace"
        kind="totp"
        username=""
        :disabled="!!disabled"
      />
    </div>
    <p v-if="requireHuman" class="text-xs text-muted">
      {{ t('To allow automatic submission, set SSH verification to When requested.') }}
    </p>
    <p v-if="mode === 'confirm'" class="text-xs text-subtle-ink">
      {{ t('When JumpServer asks for an OTP, confirm once to generate and send a fresh code.') }}
    </p>
    <p v-if="mode === 'auto'" class="text-xs text-subtle-ink">
      {{
        t(
          ssh
            ? 'The gateway sends the code without asking you, including for authorized Agent connections. Other prompts still need your answer.'
            : 'The gateway sends the code to this site without asking again during this login. Other prompts still need your answer.',
        )
      }}
    </p>
  </div>
</template>
