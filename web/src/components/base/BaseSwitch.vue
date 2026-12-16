<script setup lang="ts">
import { useId } from 'vue'
const model = defineModel<boolean>({ default: false })
withDefaults(
  defineProps<{
    label: string
    hint?: string
    disabled?: boolean
    align?: 'start' | 'between'
  }>(),
  { align: 'start' },
)
const id = useId()
</script>
<template>
  <div
    class="flex items-start gap-3"
    :class="align === 'between' && 'flex-row-reverse justify-between gap-4'"
  >
    <button
      :id="id"
      type="button"
      role="switch"
      :aria-checked="model"
      :aria-labelledby="`${id}-label`"
      :aria-describedby="hint ? `${id}-hint` : undefined"
      :disabled="disabled"
      class="relative mt-0.5 h-6 w-11 shrink-0 rounded-full border border-line transition-[background-color,border-color] duration-150 ease-[cubic-bezier(0.22,1,0.36,1)] disabled:cursor-not-allowed disabled:opacity-50"
      :class="model ? 'bg-accent' : 'bg-surface-3'"
      @click="model = !model"
    >
      <span
        class="absolute left-0.5 top-0.5 h-[18px] w-[18px] rounded-full shadow-sm transition-transform duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
        :class="model ? 'translate-x-5 bg-on-accent' : 'translate-x-0 bg-ink'"
      />
    </button>
    <div class="min-w-0">
      <label :id="`${id}-label`" :for="id" class="block text-sm font-medium text-ink">{{
        label
      }}</label>
      <p v-if="hint" :id="`${id}-hint`" class="field-hint text-muted">
        {{ hint }}
      </p>
    </div>
  </div>
</template>
