<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed, ref, useId, watch } from 'vue'
const model = defineModel<string>({ default: '#087891' })
defineProps<{ label: string; disabled?: boolean }>()
const id = useId()
const draft = ref(model.value)
const valid = computed(() => /^#[0-9a-f]{6}$/i.test(draft.value))
watch(model, (value) => {
  draft.value = value
})
function update(value: string) {
  draft.value = value
  if (/^#[0-9a-f]{6}$/i.test(value)) model.value = value.toLowerCase()
}
</script>
<template>
  <div>
    <label :for="id" class="mb-1.5 block text-xs font-medium text-muted">{{ label }}</label>
    <div class="flex gap-2">
      <input
        type="color"
        :value="/^#[0-9a-f]{6}$/i.test(model) ? model : '#087891'"
        :aria-label="t('{label} picker', { label })"
        :disabled="disabled"
        class="h-10 w-12 shrink-0 rounded border border-line bg-surface-1 p-1 disabled:opacity-50"
        @input="update(($event.target as HTMLInputElement).value)"
      /><input
        :id="id"
        :value="draft"
        :disabled="disabled"
        :aria-invalid="!valid"
        :aria-describedby="`${id}-hint`"
        maxlength="7"
        spellcheck="false"
        class="min-w-0 max-w-44 rounded-md border border-line bg-surface-1 px-3 py-2 font-mono text-sm text-ink disabled:opacity-50"
        @input="update(($event.target as HTMLInputElement).value)"
      />
    </div>
    <p :id="`${id}-hint`" class="mt-1 text-xs" :class="valid ? 'text-muted' : 'text-danger'">
      {{ valid ? t('Six-digit hex color, including #.') : t('Enter a valid six-digit hex color.') }}
    </p>
  </div>
</template>
