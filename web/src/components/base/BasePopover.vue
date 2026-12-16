<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, useId, watch } from 'vue'
import BaseButton from './BaseButton.vue'
withDefaults(
  defineProps<{ label: string; disabled?: boolean; align?: 'start' | 'end'; size?: 'sm' | 'md' }>(),
  {
    align: 'start',
  },
)
const id = useId()
const root = ref<HTMLElement>()
const panel = ref<HTMLElement>()
const open = ref(false)
const opensAbove = ref(false)
function close(restore = false) {
  open.value = false
  if (restore) root.value?.querySelector<HTMLButtonElement>('button')?.focus()
}
async function toggle() {
  if (open.value) {
    close(true)
    return
  }
  opensAbove.value = false
  open.value = true
  await nextTick()
  const bounds = panel.value?.getBoundingClientRect()
  const opener = root.value?.getBoundingClientRect()
  if (
    bounds &&
    opener &&
    bounds.bottom > window.innerHeight - 12 &&
    opener.top > bounds.height + 12
  ) {
    opensAbove.value = true
    await nextTick()
  }
  ;(
    panel.value?.querySelector<HTMLElement>(
      'input, button, a[href], select, textarea, [tabindex="0"]',
    ) || panel.value
  )?.focus()
}
function outside(event: PointerEvent) {
  if (event.target instanceof Node && !root.value?.contains(event.target)) close()
}
function focusOut(event: FocusEvent) {
  if (event.relatedTarget instanceof Node) {
    if (!root.value?.contains(event.relatedTarget)) close()
    return
  }
  queueMicrotask(() => {
    if (!root.value?.contains(document.activeElement)) close()
  })
}
watch(open, (isOpen) => {
  if (isOpen) document.addEventListener('pointerdown', outside)
  else document.removeEventListener('pointerdown', outside)
})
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
      :size="size"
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
      class="absolute z-20 w-64 max-w-[calc(100vw-2rem)] rounded-lg border border-line bg-surface-1 p-2 shadow-xl"
      :class="[
        align === 'end' ? 'right-0' : 'left-0',
        opensAbove ? 'bottom-full mb-2' : 'top-full mt-2',
      ]"
    >
      <slot :close="close" />
    </div>
  </div>
</template>
