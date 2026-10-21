<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId } from 'vue'
import BaseIcon from './BaseIcon.vue'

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
  }>(),
  {
    placeholder: 'Select an option',
    disabled: false,
    required: false,
  },
)

const model = defineModel<string>({ default: '' })
const emit = defineEmits<{
  change: [value: string]
}>()

const generatedId = useId()
const selectId = computed(() => props.id || generatedId)
const open = ref(false)
const root = ref<HTMLElement>()
const trigger = ref<HTMLButtonElement>()

const selectedOption = computed(() => props.options.find((opt) => opt.value === model.value))

function toggle() {
  if (props.disabled) return
  open.value = !open.value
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

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape') {
    close(true)
  } else if (e.key === 'ArrowDown' && !open.value) {
    e.preventDefault()
    open.value = true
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
  <div ref="root" class="relative block min-w-0" @keydown="onKeydown">
    <label v-if="label" :for="selectId" class="mb-2 block text-xs font-semibold text-ink">
      {{ label }}<span v-if="required" class="text-danger" aria-hidden="true"> *</span>
    </label>

    <button
      :id="selectId"
      ref="trigger"
      type="button"
      :disabled="disabled"
      :aria-expanded="open"
      :aria-haspopup="'listbox'"
      class="base-select-trigger flex h-10 w-full items-center justify-between gap-2 rounded-lg border border-line bg-surface-1 px-3 py-2 text-left text-sm text-ink transition hover:border-muted/60 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20 disabled:cursor-not-allowed disabled:opacity-50"
      :class="[error && '!border-danger', open && 'border-accent ring-2 ring-accent/20']"
      @click="toggle"
    >
      <span class="flex min-w-0 flex-1 items-center gap-2">
        <template v-if="selectedOption">
          <span class="truncate font-medium text-ink">{{ selectedOption.label }}</span>
          <span
            v-if="selectedOption.tag"
            class="ml-auto rounded bg-surface-2 px-1.5 py-0.5 text-[10px] font-medium text-muted"
          >
            {{ selectedOption.tag }}
          </span>
        </template>
        <span v-else class="truncate text-muted">{{ placeholder }}</span>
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
      enter-active-class="transition duration-100 ease-out"
      enter-from-class="transform scale-95 opacity-0"
      enter-to-class="transform scale-100 opacity-100"
      leave-active-class="transition duration-75 ease-in"
      leave-from-class="transform scale-100 opacity-100"
      leave-to-class="transform scale-95 opacity-0"
    >
      <ul
        v-if="open"
        role="listbox"
        class="absolute left-0 right-0 z-50 mt-1 max-h-60 overflow-y-auto rounded-xl border border-line bg-surface-1 p-1 shadow-xl outline-none"
      >
        <li
          v-for="opt in options"
          :key="opt.value"
          role="option"
          :aria-selected="opt.value === model"
          class="flex cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs transition"
          :class="[
            opt.disabled ? 'cursor-not-allowed opacity-40' : 'hover:bg-surface-2',
            opt.value === model ? 'bg-accent/10 font-semibold text-accent' : 'text-ink',
          ]"
          @click="select(opt)"
        >
          <div class="min-w-0 flex-1">
            <div class="flex items-center gap-2">
              <span class="truncate">{{ opt.label }}</span>
              <span
                v-if="opt.tag"
                class="rounded bg-surface-2 px-1.5 py-0.5 text-[10px] font-normal text-muted"
                :class="opt.value === model && '!bg-accent/20 text-accent'"
              >
                {{ opt.tag }}
              </span>
            </div>
            <p v-if="opt.description" class="mt-0.5 truncate text-[11px] font-normal text-muted">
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
    </transition>

    <p
      v-if="error || hint"
      class="mt-1 text-xs"
      :class="error ? 'text-danger' : 'text-muted'"
      :role="error ? 'alert' : undefined"
    >
      {{ error || hint }}
    </p>
  </div>
</template>
