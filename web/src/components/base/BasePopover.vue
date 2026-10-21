<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, useId } from 'vue'
import BaseButton from './BaseButton.vue'
defineProps<{ label: string; disabled?: boolean }>()
const id = useId()
const root = ref<HTMLElement>()
const panel = ref<HTMLElement>()
const open = ref(false)
function close(restore = false) {
  open.value = false
  if (restore) root.value?.querySelector<HTMLButtonElement>('button')?.focus()
}
async function toggle() {
  if (open.value) {
    close(true)
    return
  }
  open.value = true
  await nextTick()
  ;(
    panel.value?.querySelector<HTMLElement>(
      'input, button, a[href], select, textarea, [tabindex="0"]',
    ) || panel.value
  )?.focus()
}
function outside(event: PointerEvent) {
  if (event.target instanceof Node && !root.value?.contains(event.target)) close()
}
function focusOut() {
  queueMicrotask(() => {
    if (!root.value?.contains(document.activeElement)) close()
  })
}
onMounted(() => document.addEventListener('pointerdown', outside))
onBeforeUnmount(() => document.removeEventListener('pointerdown', outside))
</script>
<template>
  <div
    ref="root"
    class="relative inline-block"
    @keydown.esc.stop.prevent="close(true)"
    @focusout="focusOut"
  >
    <BaseButton
      variant="ghost"
      :disabled="disabled"
      :aria-label="label"
      :aria-expanded="open"
      :aria-controls="id"
      @click="toggle"
      @keydown.down.prevent="!open && toggle()"
      ><slot name="trigger">{{ label }}</slot></BaseButton
    >
    <div
      v-if="open"
      :id="id"
      ref="panel"
      tabindex="-1"
      role="region"
      :aria-label="label"
      class="absolute left-0 top-full z-20 mt-2 w-64 max-w-[calc(100vw-2rem)] rounded-lg border border-line bg-surface-1 p-4 shadow-xl"
    >
      <slot :close="close" />
    </div>
  </div>
</template>
