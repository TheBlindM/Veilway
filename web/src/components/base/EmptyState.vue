<script setup lang="ts">
import BaseIcon from './BaseIcon.vue'
defineProps<{ title: string; hint?: string }>()
</script>

<template>
  <div
    class="flex flex-col items-center justify-center gap-2 rounded-xl bg-surface-2/60 px-4 py-10 text-center"
  >
    <div
      class="mb-2 grid h-11 w-11 place-items-center rounded-xl bg-surface-1 text-muted shadow-sm"
    >
      <BaseIcon name="inbox" :size="21" />
    </div>
    <p class="text-sm font-semibold text-ink">{{ title }}</p>
    <p v-if="hint" class="max-w-sm text-xs leading-relaxed text-muted">{{ hint }}</p>
    <slot />
  </div>
</template>
