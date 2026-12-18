<script setup lang="ts">
import { computed } from 'vue'
import type { ApplicationDetail } from '../../lib/api'
import {
  applicationEndpoint,
  endpointAddress,
  parseConnectionRoute,
} from '../../lib/application-route'
import { t } from '../../lib/i18n'
import BaseIcon from '../../components/base/BaseIcon.vue'
import ConnectionPath from './ConnectionPath.vue'

const props = defineProps<{ application?: ApplicationDetail; shared?: boolean }>()
const endpoint = computed(() => props.application && applicationEndpoint(props.application.config))
const route = computed(() =>
  endpoint.value && props.application && !props.shared
    ? parseConnectionRoute(props.application.config.route)
    : null,
)
const label = computed(() => {
  if (!route.value) return t('Route managed by owner')
  const count = route.value.jump_hosts.length
  if (count)
    return t(route.value.proxy ? 'Proxy + {count} SSH jumps' : '{count} SSH jumps', { count })
  return t(route.value.proxy ? 'HTTP / SOCKS proxy' : 'Direct')
})
</script>

<template>
  <details v-if="route" class="application-route-summary">
    <summary>
      <BaseIcon name="layers" :size="13" /><span>{{ label }}</span
      ><BaseIcon name="chevron" :size="12" class="route-chevron" />
    </summary>
    <ConnectionPath
      class="route-summary-path"
      :route="route"
      :target="endpoint ? endpointAddress(endpoint) : undefined"
    />
  </details>
  <span v-else-if="shared" class="text-xs text-muted">{{ label }}</span>
</template>

<style scoped>
.application-route-summary {
  margin-top: 2px;
  min-width: 0;
}
summary {
  display: flex;
  align-items: center;
  gap: 5px;
  width: fit-content;
  min-height: 28px;
  color: var(--color-muted);
  cursor: pointer;
  list-style: none;
  font-size: var(--type-caption);
}
summary::-webkit-details-marker {
  display: none;
}
summary:hover {
  color: var(--color-accent);
}
summary:focus-visible {
  outline: 2px solid var(--color-accent);
  outline-offset: 3px;
  border-radius: 3px;
}
.route-chevron {
  transition: transform 160ms;
}
details[open] .route-chevron {
  transform: rotate(90deg);
}
.route-summary-path {
  margin-top: 10px;
  margin-bottom: 10px;
}
:global(.application-card:has(.application-route-summary[open])) {
  align-items: start;
}
@media (prefers-reduced-motion: reduce) {
  .route-chevron {
    transition: none;
  }
}
</style>
