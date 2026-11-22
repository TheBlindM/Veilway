<script setup lang="ts">
import BaseIcon from './BaseIcon.vue'
defineProps<{
  title: string
  hint?: string
  icon?: InstanceType<typeof BaseIcon>['$props']['name']
}>()
</script>

<template>
  <div
    class="flex flex-col items-center justify-center gap-2 rounded-xl border border-line bg-surface-1 px-5 py-10 sm:py-12 text-center"
  >
    <div class="mb-2 grid h-11 w-11 place-items-center rounded-xl bg-accent-dim text-accent">
      <BaseIcon :name="icon || 'inbox'" :size="21" />
    </div>
    <h2 class="section-title">{{ title }}</h2>
    <p v-if="hint" class="section-description !mt-0 max-w-sm">{{ hint }}</p>
    <slot />
  </div>
</template>
