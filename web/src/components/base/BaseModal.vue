<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed, nextTick, onBeforeUnmount, ref, useId, watch } from 'vue'
import BaseButton from './BaseButton.vue'
import BaseIcon from './BaseIcon.vue'
const open = defineModel<boolean>({ default: false })
const props = withDefaults(
  defineProps<{
    title: string
    description?: string
    size?: 'sm' | 'md' | 'lg' | 'xl' | '2xl' | '3xl' | '4xl'
    variant?: 'modal' | 'drawer'
    // Dialogs that hold several independently scrollable lists turn this off:
    // the body then clips instead of scrolling, so each list keeps its own
    // scrollbar and the dialog frame never shows one.
    scrollBody?: boolean
    /** Icon-only close control instead of the textual one. */
    closeIcon?: boolean
    dismissible?: boolean
    pinActions?: boolean
  }>(),
  { size: 'lg', variant: 'modal', scrollBody: true, closeIcon: false, dismissible: true },
)
const dialog = ref<HTMLDialogElement>()
const actionsTarget = ref<HTMLElement | null>(null)
const id = useId()
let returnFocus: HTMLElement | null = null

const drawerSizeClass = computed(() => {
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
    case '4xl':
      return 'max-w-4xl'
    case 'lg':
    default:
      return 'max-w-[540px]'
  }
})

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
    case '4xl':
      return 'max-w-4xl'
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
      'button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), a[href], details > summary:first-of-type, [tabindex="0"]',
    ) || []),
  ].filter((element) => element.tabIndex >= 0 && element.getClientRects().length > 0)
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
      class="base-dialog flex flex-col overflow-hidden border border-line bg-surface-1 p-0 text-ink shadow-2xl"
      :class="
        variant === 'drawer'
          ? [
              'base-dialog--drawer m-0 ml-auto h-dvh max-h-dvh w-full rounded-none border-y-0 border-r-0',
              drawerSizeClass,
            ]
          : [
              'm-auto max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] rounded-xl sm:max-h-[88dvh]',
              sizeClass,
            ]
      "
      @cancel.prevent="dismissible && (open = false)"
      @close="closed"
      @keydown.tab="trapFocus"
    >
      <header
        class="flex flex-none items-center justify-between gap-3 border-b border-line px-4 py-3 sm:px-6 sm:py-4"
      >
        <div class="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <h2 :id="`${id}-title`" class="section-title">{{ title }}</h2>
          <slot name="title-meta" />
        </div>
        <BaseButton
          v-if="!closeIcon"
          variant="ghost"
          size="sm"
          :disabled="!dismissible"
          :aria-label="t('Close {title}', { title })"
          @click="open = false"
          >{{ t('Close') }}</BaseButton
        >
        <button
          v-else
          type="button"
          class="rounded-lg p-2 text-muted transition-colors duration-150 enabled:hover:bg-surface-2 enabled:hover:text-ink disabled:opacity-50"
          :disabled="!dismissible"
          :aria-label="t('Close {title}', { title })"
          @click="open = false"
        >
          <BaseIcon name="close" :size="18" />
        </button>
      </header>
      <!-- Only the body scrolls: the dialog frame itself must never show a
           scrollbar, so the title and actions stay put while the content
           moves. -->
      <div
        class="min-h-0 flex-1 px-4 py-5 sm:px-6"
        :class="scrollBody ? 'overflow-y-auto overscroll-contain' : 'flex flex-col overflow-hidden'"
      >
        <p
          v-if="description"
          :id="`${id}-description`"
          class="section-description !mt-0 mb-5 shrink-0"
        >
          {{ description }}
        </p>
        <slot :actions-target="pinActions ? actionsTarget : null" />
      </div>
      <footer
        v-if="$slots.footer || pinActions"
        ref="actionsTarget"
        class="empty:hidden flex flex-none flex-wrap justify-end gap-2 border-t border-line px-4 py-3 sm:px-6"
      >
        <slot name="footer" />
      </footer>
    </dialog>
  </Teleport>
</template>
