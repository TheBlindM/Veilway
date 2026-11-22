<script setup lang="ts">
withDefaults(defineProps<{ title: string; description?: string; headingLevel?: 1 | 2 }>(), {
  headingLevel: 1,
})
</script>

<template>
  <header class="page-header" :class="{ 'page-header--section': headingLevel === 2 }">
    <div class="min-w-0">
      <component
        :is="headingLevel === 2 ? 'h2' : 'h1'"
        :class="headingLevel === 2 ? 'section-title' : 'page-title'"
        >{{ title }}</component
      >
      <p v-if="description" class="page-description">
        {{ description }}
      </p>
    </div>
    <div
      v-if="$slots.actions"
      class="page-header-actions flex min-w-0 flex-wrap items-center gap-2"
    >
      <slot name="actions" />
    </div>
  </header>
</template>
