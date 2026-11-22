<script setup lang="ts">
import { computed } from 'vue'
import { localizeDiagnostic, t } from '../../lib/i18n'
import BaseIcon from './BaseIcon.vue'

const props = withDefaults(
  defineProps<{ tone?: 'success' | 'warning' | 'danger'; diagnostic?: string }>(),
  { tone: 'success' },
)
const diagnosticText = computed(() =>
  props.diagnostic ? localizeDiagnostic(props.diagnostic) : null,
)
const tones = {
  success: 'border-ok/25 bg-ok/8 text-ok',
  warning: 'border-warn/25 bg-warn/8 text-warn',
  danger: 'border-danger/25 bg-danger/8 text-danger',
}
</script>

<template>
  <div
    class="feedback flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border px-4 py-3"
    :class="tones[tone]"
  >
    <div
      :role="tone === 'danger' ? 'alert' : 'status'"
      class="flex min-w-0 flex-1 items-start gap-2.5 text-sm font-medium"
    >
      <BaseIcon :name="tone === 'success' ? 'check' : 'info'" :size="17" class="mt-0.5" />
      <span class="min-w-0 break-words"
        ><slot>{{ diagnosticText?.label }}</slot></span
      >
    </div>
    <slot name="actions" />
    <details v-if="diagnosticText?.detail || $slots.details" class="w-full text-sm">
      <summary class="cursor-pointer">{{ t('Technical details') }}</summary>
      <slot name="details">
        <p class="mt-1 [overflow-wrap:anywhere]">{{ diagnosticText?.detail }}</p>
      </slot>
    </details>
  </div>
</template>
