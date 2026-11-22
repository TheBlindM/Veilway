<script setup lang="ts">
defineProps<{ title?: string; description?: string }>()
</script>

<template>
  <section class="base-card">
    <header v-if="title || description || $slots.actions" class="base-card-header">
      <div class="min-w-0">
        <h2 v-if="title" class="section-title">{{ title }}</h2>
        <p v-if="description" class="section-description">{{ description }}</p>
      </div>
      <div v-if="$slots.actions" class="flex shrink-0 items-center gap-2">
        <slot name="actions" />
      </div>
    </header>
    <div class="base-card-body">
      <slot />
    </div>
  </section>
</template>
