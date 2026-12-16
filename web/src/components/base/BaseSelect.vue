<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId } from 'vue'
import BaseIcon from './BaseIcon.vue'
import { t } from '../../lib/i18n'

export interface SelectOption {
  value: string
  label: string
  description?: string
  tag?: string
  disabled?: boolean
}

const props = withDefaults(
  defineProps<{
    id?: string
    label?: string
    options: SelectOption[]
    placeholder?: string
    disabled?: boolean
    required?: boolean
    hint?: string
    error?: string
    /** Smaller trigger for toolbars and sidebars. */
    compact?: boolean
    /** Accessible name when the trigger itself carries the selected value. */
    ariaLabel?: string
    searchable?: boolean
    /** Optional positioning/width classes for the dropdown menu panel. */
    menuClass?: string
    /** Hide option.tag inside the trigger button while keeping it in the menu list. */
    hideTriggerTag?: boolean
  }>(),
  {
    placeholder: '',
    disabled: false,
    required: false,
    compact: false,
  },
)

const model = defineModel<string>({ default: '' })
const emit = defineEmits<{
  change: [value: string]
}>()

const generatedId = useId()
const selectId = computed(() => props.id || generatedId)
const open = ref(false)
const query = ref('')
const searchInput = ref<HTMLInputElement>()
const root = ref<HTMLElement>()
const trigger = ref<HTMLButtonElement>()
const listbox = ref<HTMLElement>()
const visibleOptions = computed(() => {
  const term = query.value.trim().toLocaleLowerCase()
  return props.searchable && term
    ? props.options.filter((option) =>
        `${option.label} ${option.description ?? ''}`.toLocaleLowerCase().includes(term),
      )
    : props.options
})
const enabledIndexes = computed(() =>
  visibleOptions.value.flatMap((option, index) => (option.disabled ? [] : [index])),
)
const listboxId = computed(() => `${selectId.value}-options`)

const selectedOption = computed(() => props.options.find((opt) => opt.value === model.value))

function focusOption(index: number | undefined) {
  if (index === undefined) return
  void nextTick(() =>
    listbox.value?.querySelector<HTMLElement>(`[data-option-index="${index}"]`)?.focus(),
  )
}

function show(last = false) {
  if (props.disabled) return
  query.value = ''
  open.value = true
  const indexes = enabledIndexes.value
  const selected = indexes.find((index) => visibleOptions.value[index]?.value === model.value)
  if (props.searchable) void nextTick(() => searchInput.value?.focus())
  else focusOption(selected ?? (last ? indexes.at(-1) : indexes[0]))
}

function toggle() {
  if (open.value) close()
  else show()
}

function select(option: SelectOption) {
  if (option.disabled) return
  model.value = option.value
  emit('change', option.value)
  open.value = false
  trigger.value?.focus()
}

function close(restoreFocus = false) {
  open.value = false
  if (restoreFocus) trigger.value?.focus()
}

function onOutside(event: PointerEvent) {
  if (event.target instanceof Node && !root.value?.contains(event.target)) {
    close()
  }
}

function onFocusout(event: FocusEvent) {
  if (event.relatedTarget instanceof Node && !root.value?.contains(event.relatedTarget)) close()
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape' && open.value) {
    event.preventDefault()
    event.stopPropagation()
    close(true)
    return
  }
  const key = event.key
  if (event.target === searchInput.value && key === 'Enter') {
    event.preventDefault()
    const index = enabledIndexes.value[0]
    const option = index === undefined ? undefined : visibleOptions.value[index]
    if (option) select(option)
    return
  }
  if (event.target === searchInput.value && key !== 'ArrowDown' && key !== 'ArrowUp') return
  if (key === 'ArrowDown' || key === 'ArrowUp') {
    event.preventDefault()
    if (!open.value) {
      show(key === 'ArrowUp')
      return
    }
    const index = Number((event.target as HTMLElement).dataset.optionIndex)
    const indexes = enabledIndexes.value
    const position = indexes.indexOf(index)
    const next = position + (key === 'ArrowDown' ? 1 : -1)
    focusOption(indexes[next] ?? (position < 0 && key === 'ArrowUp' ? indexes.at(-1) : undefined))
  } else if (open.value && (key === 'Home' || key === 'End')) {
    event.preventDefault()
    focusOption(key === 'Home' ? enabledIndexes.value[0] : enabledIndexes.value.at(-1))
  } else if (open.value && (key === 'Enter' || key === ' ') && event.target !== trigger.value) {
    event.preventDefault()
    const option = visibleOptions.value[Number((event.target as HTMLElement).dataset.optionIndex)]
    if (option) select(option)
  }
}

onMounted(() => {
  document.addEventListener('pointerdown', onOutside)
})

onBeforeUnmount(() => {
  document.removeEventListener('pointerdown', onOutside)
})
</script>

<template>
  <div ref="root" class="relative block min-w-0" @focusout="onFocusout" @keydown="onKeydown">
    <div v-if="label" class="mb-1.5 flex items-center justify-between gap-2">
      <label :for="selectId" class="field-label !mb-0">
        {{ label }}<span v-if="required" class="text-danger" aria-hidden="true"> *</span>
      </label>
      <slot name="label-action" />
    </div>

    <button
      :id="selectId"
      ref="trigger"
      type="button"
      :disabled="disabled"
      :aria-label="ariaLabel"
      :aria-expanded="open"
      aria-haspopup="listbox"
      :aria-controls="open ? listboxId : undefined"
      :aria-invalid="error ? true : undefined"
      :aria-describedby="error || hint ? `${selectId}-help` : undefined"
      class="base-select-trigger flex w-full items-center justify-between gap-2 border border-line bg-surface-1 text-left text-ink transition-[border-color,box-shadow,background-color] duration-150 hover:border-muted/60 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20 disabled:cursor-not-allowed disabled:opacity-50"
      :class="[
        compact ? 'h-9 rounded-md px-2 py-1 text-xs' : 'h-10 rounded-lg px-3 py-2 text-sm',
        error && '!border-danger',
        open && 'border-accent ring-2 ring-accent/20',
      ]"
      @click="toggle"
    >
      <span class="flex min-w-0 flex-1 items-center gap-2">
        <template v-if="selectedOption">
          <slot name="option-leading" :option="selectedOption" />
          <span class="truncate font-medium text-ink">{{ selectedOption.label }}</span>
          <span
            v-if="selectedOption.tag && !hideTriggerTag"
            class="ml-auto rounded bg-surface-2 px-1.5 py-0.5 text-xs font-medium text-muted"
          >
            {{ selectedOption.tag }}
          </span>
        </template>
        <span v-else class="truncate text-muted">{{ placeholder || t('Select an option') }}</span>
      </span>

      <span
        class="pointer-events-none text-muted transition-transform duration-200"
        :class="open && 'rotate-180'"
      >
        <svg
          class="h-4 w-4"
          fill="none"
          stroke="currentColor"
          stroke-width="2"
          viewBox="0 0 24 24"
          aria-hidden="true"
        >
          <path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7" />
        </svg>
      </span>
    </button>

    <!-- Dropdown Menu -->
    <transition
      enter-active-class="transition-[opacity,transform] duration-140 ease-[cubic-bezier(0.22,1,0.36,1)]"
      enter-from-class="transform scale-95 opacity-0"
      enter-to-class="transform scale-100 opacity-100"
      leave-active-class="transition-[opacity,transform] duration-100 ease-out"
      leave-from-class="transform scale-100 opacity-100"
      leave-to-class="transform scale-95 opacity-0"
    >
      <div
        v-if="open"
        class="absolute z-50 mt-1 overflow-hidden rounded-xl border border-line bg-surface-1 p-1 shadow-xl"
        :class="menuClass || 'left-0 right-0'"
      >
        <input
          v-if="searchable"
          ref="searchInput"
          v-model="query"
          type="search"
          :aria-label="t('Search options')"
          :aria-controls="listboxId"
          :placeholder="t('Search by name')"
          class="mb-1 h-9 w-full rounded-lg border border-line bg-surface-2 px-3 text-sm outline-none focus:border-accent"
        />
        <ul
          :id="listboxId"
          ref="listbox"
          role="listbox"
          :aria-label="ariaLabel || label || placeholder || t('Select an option')"
          class="max-h-60 overflow-y-auto outline-none"
        >
          <li
            v-for="(opt, index) in visibleOptions"
            :key="opt.value"
            :data-option-index="index"
            :aria-disabled="opt.disabled || undefined"
            tabindex="-1"
            role="option"
            :aria-selected="opt.value === model"
            class="flex cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs outline-offset-[-2px] transition-colors duration-100"
            :class="[
              opt.disabled ? 'cursor-not-allowed opacity-40' : 'hover:bg-surface-2',
              opt.value === model ? 'bg-accent/10 font-semibold text-accent' : 'text-ink',
            ]"
            @click="select(opt)"
          >
            <slot name="option-leading" :option="opt" />
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-2">
                <span class="truncate">{{ opt.label }}</span>
                <span
                  v-if="opt.tag"
                  class="rounded bg-surface-2 px-1.5 py-0.5 text-xs font-normal text-muted"
                  :class="opt.value === model && '!bg-accent/20 text-accent'"
                >
                  {{ opt.tag }}
                </span>
              </div>
              <p
                v-if="opt.description"
                class="mt-1 text-xs font-normal leading-relaxed text-muted break-words"
              >
                {{ opt.description }}
              </p>
            </div>

            <BaseIcon
              v-if="opt.value === model"
              name="check"
              :size="14"
              class="shrink-0 text-accent"
            />
          </li>
        </ul>
        <div v-if="!visibleOptions.length && $slots.empty" class="px-2 py-1">
          <slot name="empty" :close="close" />
        </div>
        <p v-if="!visibleOptions.length" role="status" class="px-3 py-3 text-xs text-muted">
          {{ t('No matching options.') }}
        </p>
      </div>
    </transition>

    <p
      v-if="error || hint"
      :id="`${selectId}-help`"
      class="field-hint"
      :class="error ? 'text-danger' : 'text-muted'"
      :role="error ? 'alert' : undefined"
    >
      {{ error || hint }}
    </p>
  </div>
</template>
