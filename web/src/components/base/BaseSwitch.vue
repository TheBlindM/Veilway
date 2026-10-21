<script setup lang="ts">
import { useId } from 'vue'
const model = defineModel<boolean>({ default: false })
defineProps<{ label: string; hint?: string; disabled?: boolean }>()
const id = useId()
</script>
<template>
  <div class="flex items-start gap-3">
    <button
      :id="id"
      type="button"
      role="switch"
      :aria-checked="model"
      :aria-labelledby="`${id}-label`"
      :aria-describedby="hint ? `${id}-hint` : undefined"
      :disabled="disabled"
      class="relative mt-0.5 h-6 w-11 shrink-0 rounded-full border border-line transition disabled:cursor-not-allowed disabled:opacity-50"
      :class="model ? 'bg-accent' : 'bg-surface-3'"
      @click="model = !model"
    >
      <span
        class="absolute top-0.5 h-[18px] w-[18px] rounded-full shadow-sm transition-all"
        :class="model ? 'left-[22px] bg-on-accent' : 'left-0.5 bg-ink'"
      />
    </button>
    <div>
      <label :id="`${id}-label`" :for="id" class="text-sm font-medium text-ink">{{ label }}</label>
      <p v-if="hint" :id="`${id}-hint`" class="mt-1 text-xs text-muted">
        {{ hint }}
      </p>
    </div>
  </div>
</template>
