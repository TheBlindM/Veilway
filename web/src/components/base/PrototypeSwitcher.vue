<!-- THROWAWAY, dev-only comparison control. Never part of a production route. -->
<script setup lang="ts">
import { onBeforeUnmount, onMounted } from 'vue'
defineProps<{ variant: string; label: string }>()
const emit = defineEmits<{ step: [direction: number] }>()
const development = import.meta.env.DEV
function keyboard(event: KeyboardEvent) {
  if (
    document.querySelector('dialog[open]') ||
    (event.target instanceof Element &&
      event.target.closest('input, textarea, select, [contenteditable]'))
  )
    return
  if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
    event.preventDefault()
    emit('step', event.key === 'ArrowLeft' ? -1 : 1)
  }
}
onMounted(() => window.addEventListener('keydown', keyboard))
onBeforeUnmount(() => window.removeEventListener('keydown', keyboard))
</script>
<template>
  <div v-if="development" class="sc-switcher" aria-label="原型布局比较">
    <button aria-label="上一个布局" @click="emit('step', -1)">←</button
    ><span>{{ variant }} · {{ label }}</span
    ><button aria-label="下一个布局" @click="emit('step', 1)">→</button>
  </div>
</template>
