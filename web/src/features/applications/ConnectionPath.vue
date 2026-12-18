<script setup lang="ts">
import { computed } from 'vue'
import type { ConnectionRoute } from '../../lib/api'
import { endpointAddress, safeProxyAddress } from '../../lib/application-route'
import { t } from '../../lib/i18n'

const props = defineProps<{ route: ConnectionRoute; target?: string }>()
const steps = computed(() => [
  { label: t('Gateway'), address: '' },
  ...(props.route.proxy
    ? [
        {
          label: t('HTTP / SOCKS proxy'),
          address: safeProxyAddress(props.route.proxy.url) || t('Address unavailable'),
        },
      ]
    : []),
  ...props.route.jump_hosts.map((hop, index) => ({
    label: t('SSH jump {number}', { number: index + 1 }),
    address: `${hop.user}@${endpointAddress(hop.endpoint)}`,
  })),
  { label: t('Target application'), address: props.target || t('Current application') },
])
</script>

<template>
  <ol class="connection-path" :aria-label="t('Connection route')">
    <li v-for="(step, index) in steps" :key="index">
      <span class="connection-path-dot" aria-hidden="true"></span>
      <span class="connection-path-label">{{ step.label }}</span>
      <code v-if="step.address" class="technical-value">{{ step.address }}</code>
    </li>
  </ol>
</template>

<style scoped>
.connection-path {
  display: grid;
  gap: 14px;
  min-width: 0;
}
.connection-path li {
  position: relative;
  display: grid;
  gap: 3px;
  padding-inline-start: 22px;
  min-width: 0;
}
.connection-path li:not(:last-child)::after {
  position: absolute;
  content: '';
  inset-inline-start: 4px;
  top: 13px;
  bottom: -13px;
  width: 1px;
  background: var(--color-line);
}
.connection-path-dot {
  position: absolute;
  inset-inline-start: 0;
  top: 5px;
  width: 9px;
  height: 9px;
  border: 1.5px solid var(--color-muted);
  border-radius: 50%;
  background: var(--color-surface-1);
}
.connection-path li:last-child .connection-path-dot {
  border-color: var(--color-accent);
  background: var(--color-accent);
}
.connection-path-label {
  font-size: var(--type-caption);
  color: var(--color-muted);
}
code {
  font-size: var(--type-label);
  overflow-wrap: anywhere;
}
</style>
