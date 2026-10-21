<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed, nextTick, onBeforeUnmount, ref, useId, watch } from 'vue'
import BaseButton from './BaseButton.vue'
const open = defineModel<boolean>({ default: false })
const props = withDefaults(
  defineProps<{
    title: string
    description?: string
    size?: 'sm' | 'md' | 'lg' | 'xl' | '2xl' | '3xl'
  }>(),
  { size: 'lg' },
)
const dialog = ref<HTMLDialogElement>()
const id = useId()
let returnFocus: HTMLElement | null = null

const sizeClass = computed(() => {
  switch (props.size) {
    case 'sm':
      return 'max-w-sm'
    case 'md':
      return 'max-w-md'
    case 'xl':
      return 'max-w-xl'
    case '2xl':
      return 'max-w-2xl'
    case '3xl':
      return 'max-w-3xl'
    case 'lg':
    default:
      return 'max-w-lg'
  }
})
watch(
  open,
  async (value) => {
    await nextTick()
    if (!dialog.value) return
    if (value && !dialog.value.open) {
      returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
      dialog.value.showModal()
    } else if (!value && dialog.value.open) dialog.value.close()
  },
  { immediate: true },
)
function closed() {
  open.value = false
  if (returnFocus?.isConnected) returnFocus.focus()
  returnFocus = null
}
function trapFocus(event: KeyboardEvent) {
  const controls = [
    ...(dialog.value?.querySelectorAll<HTMLElement>(
      'button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), a[href], [tabindex="0"]',
    ) || []),
  ].filter((element) => element.getClientRects().length > 0)
  const first = controls[0]
  const last = controls.at(-1)
  if (!first) {
    event.preventDefault()
    dialog.value?.focus()
    return
  }
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault()
    last?.focus()
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault()
    first.focus()
  }
}
onBeforeUnmount(() => {
  dialog.value?.close()
  if (returnFocus?.isConnected) returnFocus.focus()
})
</script>
<template>
  <Teleport to="body">
    <dialog
      ref="dialog"
      :aria-labelledby="`${id}-title`"
      :aria-describedby="description ? `${id}-description` : undefined"
      class="m-auto max-h-[85dvh] w-[calc(100%-2rem)] overflow-y-auto rounded-xl border border-line bg-surface-1 p-0 text-ink shadow-2xl"
      :class="sizeClass"
      @cancel.prevent="open = false"
      @close="closed"
      @keydown.tab="trapFocus"
    >
      <header class="flex items-center justify-between gap-4 border-b border-line px-5 py-4">
        <h2 :id="`${id}-title`" class="font-semibold">{{ title }}</h2>
        <BaseButton
          variant="ghost"
          size="sm"
          :aria-label="t('Close {title}', { title })"
          @click="open = false"
          >{{ t('Close') }}</BaseButton
        >
      </header>
      <div class="p-5">
        <p
          v-if="description"
          :id="`${id}-description`"
          class="mb-4 text-sm leading-relaxed text-muted"
        >
          {{ description }}
        </p>
        <slot />
      </div>
      <footer
        v-if="$slots.footer"
        class="flex flex-wrap justify-end gap-2 border-t border-line px-5 py-4"
      >
        <slot name="footer" />
      </footer>
    </dialog>
  </Teleport>
</template>
