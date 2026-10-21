<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import { t } from '../../lib/i18n'
import BaseIcon from './BaseIcon.vue'
defineOptions({ inheritAttrs: false })
const model = defineModel<string | number | null>({ default: '' })
const props = withDefaults(
  defineProps<{
    id?: string
    label?: string
    placeholder?: string
    type?: string
    hint?: string
    error?: string
    required?: boolean
    revealable?: boolean
  }>(),
  { type: 'text', placeholder: '', required: false, revealable: false },
)
const generatedId = useId()
const inputId = computed(() => props.id || generatedId)
const revealed = ref(false)
const canReveal = computed(() => props.revealable && props.type === 'password')
const inputType = computed(() => (canReveal.value && revealed.value ? 'text' : props.type))
</script>
<template>
  <div class="block min-w-0" :class="$attrs.class">
    <label v-if="label" :for="inputId" class="mb-2 block text-xs font-semibold text-ink"
      >{{ label }}<span v-if="required" class="text-danger" aria-hidden="true"> *</span></label
    >
    <div class="relative min-w-0">
      <input
        v-bind="{ ...$attrs, class: undefined }"
        :id="inputId"
        v-model="model"
        :required="required"
        :type="inputType"
        :placeholder="placeholder"
        :aria-invalid="error ? true : undefined"
        :aria-describedby="
          [error || hint ? `${inputId}-help` : '', $attrs['aria-describedby']]
            .filter(Boolean)
            .join(' ') || undefined
        "
        class="base-input w-full min-w-0 rounded-lg border border-line bg-surface-2 px-3 py-2.5 text-sm text-ink placeholder-muted transition disabled:cursor-not-allowed disabled:opacity-50"
        :class="[error && '!border-danger', canReveal && 'pr-11']"
      />
      <button
        v-if="canReveal"
        type="button"
        class="absolute inset-y-0 right-0 grid w-10 place-items-center rounded-r-lg text-muted transition hover:text-ink"
        :aria-label="revealed ? t('Hide password') : t('Show password')"
        :title="revealed ? t('Hide password') : t('Show password')"
        :aria-pressed="revealed"
        @click="revealed = !revealed"
      >
        <BaseIcon :name="revealed ? 'eye-off' : 'eye'" :size="17" />
      </button>
    </div>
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
