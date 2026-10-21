<script setup lang="ts">
withDefaults(defineProps<{ tone?: 'neutral' | 'success' | 'warning' | 'danger' }>(), {
  tone: 'neutral',
})
const tones = {
  neutral: 'bg-surface-3 text-muted',
  success: 'bg-ok/10 text-ok',
  warning: 'bg-warn/10 text-warn',
  danger: 'bg-danger/10 text-danger',
}
</script>
<template>
  <span
    class="inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium"
    :class="tones[tone]"
    ><slot
  /></span>
</template>
