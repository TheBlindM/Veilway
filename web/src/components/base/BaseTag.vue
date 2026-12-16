<script setup lang="ts">
withDefaults(
  defineProps<{ tone?: 'neutral' | 'success' | 'warning' | 'danger'; dot?: boolean }>(),
  { tone: 'neutral', dot: true },
)
const tones = {
  neutral: 'text-muted',
  success: 'text-ok',
  warning: 'text-warn',
  danger: 'text-danger',
}
</script>
<template>
  <span
    class="inline-flex items-center gap-1.5 text-xs font-semibold leading-5"
    :class="tones[tone]"
    ><span v-if="dot" class="size-1.5 shrink-0 rounded-full bg-current" aria-hidden="true" /><slot
  /></span>
</template>
