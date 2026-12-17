<script setup lang="ts">
import { computed } from 'vue'
import { formatDuration } from '../../lib/format'

const props = withDefaults(
  defineProps<{
    latencyMs?: number | null
    fallbackLabel?: string
    tone?: 'success' | 'warning' | 'danger' | 'neutral'
    compact?: boolean
  }>(),
  {
    latencyMs: undefined,
    fallbackLabel: '',
    tone: 'neutral',
    compact: false,
  },
)

const hasNumericLatency = computed(
  () =>
    typeof props.latencyMs === 'number' && Number.isFinite(props.latencyMs) && props.latencyMs >= 0,
)

const barPercent = computed(() => {
  if (!hasNumericLatency.value) return 0
  const ms = props.latencyMs as number
  return Math.min(100, Math.max(18, Math.round((ms / 150) * 100)))
})

const effectiveTone = computed<'success' | 'normal' | 'warning' | 'danger' | 'neutral'>(() => {
  if (props.latencyMs === null || props.tone === 'danger') return 'danger'
  if (hasNumericLatency.value) {
    const ms = props.latencyMs as number
    if (ms < 50) return 'success'
    if (ms <= 100) return 'normal'
    if (ms < 250) return 'warning'
    return 'danger'
  }
  return props.tone
})

const fillColor = computed(() => {
  if (effectiveTone.value === 'danger') return 'var(--color-danger)'
  if (effectiveTone.value === 'warning') return 'var(--color-warn)'
  if (effectiveTone.value === 'normal') return 'var(--color-subtle-ink)'
  if (effectiveTone.value === 'success') return 'var(--color-ok)'
  return 'var(--color-muted)'
})
</script>

<template>
  <span v-if="hasNumericLatency" class="latency-meter">
    <span class="latency-track" :class="{ 'latency-track--compact': compact }" aria-hidden="true">
      <span class="latency-fill" :style="{ width: `${barPercent}%`, backgroundColor: fillColor }" />
    </span>
    <span class="font-semibold tabular-nums" :style="{ color: fillColor }">
      {{ formatDuration(latencyMs) }}
    </span>
  </span>
  <span
    v-else-if="fallbackLabel"
    class="application-status tabular-nums"
    :data-tone="effectiveTone"
  >
    {{ fallbackLabel }}
  </span>
</template>
