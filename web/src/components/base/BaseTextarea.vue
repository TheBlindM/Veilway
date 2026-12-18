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
    <div
      v-if="label || $slots['label-action']"
      class="mb-2 flex flex-wrap items-baseline justify-between gap-2"
    >
      <label v-if="label" :for="inputId" class="field-label !mb-0"
        >{{ label }}<span v-if="required" class="text-danger" aria-hidden="true"> *</span></label
      >
      <slot name="label-action" />
    </div>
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
      class="field-hint"
      :class="error ? 'text-danger' : 'text-muted'"
      :role="error ? 'alert' : undefined"
    >
      {{ error || hint }}
    </p>
  </div>
</template>
