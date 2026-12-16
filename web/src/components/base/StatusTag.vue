<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed } from 'vue'

const props = defineProps<{ status: string; label?: string }>()

const style = computed(() => {
  switch (props.status) {
    case 'success':
    case 'active':
    case 'healthy':
    case 'enabled':
    case 'bound':
    case 'verified':
    case 'closed':
      return 'text-ok'
    case 'revoked':
    case 'disabled':
    case 'stopped':
    case 'unverified':
      return 'text-warn'
    case 'denied':
    case 'error':
    case 'failed':
    case 'failure':
    case 'destructive':
    case 'unhealthy':
    case 'quarantined':
      return 'text-danger'
    default:
      return 'text-muted'
  }
})
</script>

<template>
  <span class="inline-flex items-center gap-1.5 text-xs font-semibold leading-5" :class="style">
    <span class="size-1.5 shrink-0 rounded-full bg-current" aria-hidden="true" />
    {{ label ?? t(status) }}
  </span>
</template>
