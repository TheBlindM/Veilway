<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed } from 'vue'

const props = defineProps<{ status: string }>()

const style = computed(() => {
  switch (props.status) {
    case 'success':
    case 'active':
    case 'healthy':
    case 'enabled':
    case 'bound':
    case 'verified':
      return 'bg-ok/10 text-ok'
    case 'denied':
    case 'revoked':
    case 'disabled':
    case 'stopped':
    case 'unverified':
      return 'bg-warn/10 text-warn'
    case 'error':
    case 'failure':
    case 'destructive':
    case 'unhealthy':
    case 'quarantined':
      return 'bg-danger/10 text-danger'
    default:
      return 'bg-surface-3 text-muted'
  }
})
</script>

<template>
  <span
    class="inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium capitalize"
    :class="style"
  >
    {{ t(status) }}
  </span>
</template>
