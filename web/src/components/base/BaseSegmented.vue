<script setup lang="ts">
import { useId } from 'vue'
const model = defineModel<string>({ required: true })
defineProps<{
  label: string
  options: { value: string; label: string; disabled?: boolean }[]
  disabled?: boolean
}>()
const id = useId()
</script>
<template>
  <fieldset :disabled="disabled" class="min-w-0">
    <legend class="mb-2 text-xs font-medium text-muted">{{ label }}</legend>
    <div
      class="inline-flex max-w-full flex-wrap gap-1 rounded-lg border border-line bg-surface-0 p-1"
    >
      <label
        v-for="option in options"
        :key="option.value"
        class="relative min-w-0"
        :class="disabled || option.disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer'"
      >
        <input
          v-model="model"
          class="peer absolute inset-0 h-full w-full cursor-pointer opacity-0 disabled:cursor-not-allowed"
          type="radio"
          :name="id"
          :value="option.value"
          :disabled="option.disabled"
        />
        <span
          class="pointer-events-none block rounded-md px-4 py-2 text-sm text-muted transition-[background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.22,1,0.36,1)] peer-checked:bg-surface-1 peer-checked:font-medium peer-checked:text-accent peer-checked:shadow-xs peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-accent"
          >{{ option.label }}</span
        >
      </label>
    </div>
  </fieldset>
</template>
