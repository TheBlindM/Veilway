<script setup lang="ts">
import { useId } from 'vue'
const model = defineModel<boolean>({ default: false })
defineProps<{
  label: string
  hint?: string
  disabled?: boolean
  indeterminate?: boolean
  name?: string
  required?: boolean
}>()
const id = useId()
</script>
<template>
  <label
    class="flex items-start gap-3"
    :class="disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer'"
  >
    <input
      v-model="model"
      type="checkbox"
      :name="name"
      :required="required"
      :disabled="disabled"
      :indeterminate="indeterminate"
      :aria-checked="indeterminate ? 'mixed' : undefined"
      :aria-labelledby="`${id}-label`"
      :aria-describedby="hint ? `${id}-hint` : undefined"
      class="mt-0.5 h-4 w-4 shrink-0 rounded border-line"
    />
    <span
      ><span :id="`${id}-label`" class="text-sm text-ink">{{ label }}</span
      ><span v-if="hint" :id="`${id}-hint`" class="mt-1 block text-xs text-muted">{{
        hint
      }}</span></span
    >
  </label>
</template>
