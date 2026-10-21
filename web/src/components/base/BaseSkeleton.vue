<script setup lang="ts">
import { t } from '../../lib/i18n'
withDefaults(defineProps<{ lines?: number; label?: string }>(), {
  lines: 3,
})
</script>
<template>
  <div role="status" aria-busy="true" class="space-y-3">
    <span class="sr-only">{{ label || t('Loading') }}</span
    ><span
      v-for="line in Math.min(12, Math.max(1, lines))"
      :key="line"
      aria-hidden="true"
      class="block h-3 animate-pulse rounded bg-surface-3 motion-reduce:animate-none"
      :class="line === lines ? 'w-2/3' : 'w-full'"
    />
  </div>
</template>
