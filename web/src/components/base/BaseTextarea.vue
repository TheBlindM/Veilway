<script setup lang="ts">
import { computed, useId } from 'vue'
defineOptions({ inheritAttrs: false })
const model = defineModel<string>({ default: '' })
const props = withDefaults(
  defineProps<{
    id?: string
    label: string
    hint?: string
    error?: string
    required?: boolean
    rows?: number
  }>(),
  { rows: 4 },
)
const generatedId = useId()
const inputId = computed(() => props.id || generatedId)
</script>
<template>
  <div class="min-w-0" :class="$attrs.class">
    <label :for="inputId" class="mb-2 block text-xs font-semibold text-ink"
      >{{ label }}<span v-if="required" class="text-danger" aria-hidden="true"> *</span></label
    >
    <textarea
      v-bind="{ ...$attrs, class: undefined }"
      :id="inputId"
      v-model="model"
      :rows="rows"
      :required="required"
      :aria-invalid="error ? true : undefined"
      :aria-describedby="
        [error || hint ? `${inputId}-help` : '', $attrs['aria-describedby']]
          .filter(Boolean)
          .join(' ') || undefined
      "
      class="base-input w-full resize-y rounded-lg border border-line bg-surface-2 px-3 py-2.5 text-sm text-ink placeholder-muted disabled:cursor-not-allowed disabled:opacity-50"
      :class="error && '!border-danger'"
    />
    <p
      v-if="error || hint"
      :id="`${inputId}-help`"
      class="mt-1 text-xs"
      :class="error ? 'text-danger' : 'text-muted'"
      :role="error ? 'alert' : undefined"
    >
      {{ error || hint }}
    </p>
  </div>
</template>
