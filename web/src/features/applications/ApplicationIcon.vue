<script setup lang="ts">
import { computed } from 'vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
// MySQL.com favicon and the logomarks published by the PostgreSQL and Redis projects.
import mysqlIcon from '../../assets/application-icons/mysql.png'
import postgresIcon from '../../assets/application-icons/postgresql.svg'
import redisIcon from '../../assets/application-icons/redis.svg'

const props = defineProps<{ typeId: string; compact?: boolean }>()
const protocol = computed(() => props.typeId.replace(/-tunnel$/, ''))
const brandIcons = new Map([
  ['mysql', mysqlIcon],
  ['postgres', postgresIcon],
  ['redis', redisIcon],
])
const brandIcon = computed(() => brandIcons.get(protocol.value))
</script>

<template>
  <span
    class="application-icon"
    :class="{ 'application-icon--compact': compact }"
    :data-protocol="protocol"
    aria-hidden="true"
  >
    <img v-if="brandIcon" :src="brandIcon" alt="" class="application-brand-icon" />
    <svg v-else-if="protocol === 'ssh'" viewBox="0 0 24 24" fill="none">
      <rect x="2.5" y="4.5" width="19" height="15" rx="4" fill="currentColor" />
      <path
        d="m7 9 3 3-3 3m6 0h4"
        stroke="var(--icon-cutout)"
        stroke-width="1.7"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
    </svg>
    <svg v-else-if="protocol === 'http'" viewBox="0 0 24 24" fill="none">
      <circle cx="12" cy="12" r="9.5" fill="currentColor" />
      <path
        d="M3.5 12h17M12 3.1c2.4 2.3 3.6 5.3 3.6 8.9s-1.2 6.6-3.6 8.9c-2.4-2.3-3.6-5.3-3.6-8.9s1.2-6.6 3.6-8.9Z"
        stroke="var(--icon-cutout)"
        stroke-width="1.35"
      />
    </svg>
    <BaseIcon v-else name="plug" />
  </span>
</template>

<style scoped>
.application-icon {
  --protocol-color: #5d64be;
  --icon-cutout: #fff;
  display: inline-grid;
  width: 38px;
  height: 38px;
  flex-shrink: 0;
  place-items: center;
  border: 1px solid color-mix(in srgb, var(--protocol-color) 19%, var(--color-surface-1));
  border-radius: 10px;
  color: var(--protocol-color);
  background: linear-gradient(
    155deg,
    color-mix(in srgb, var(--protocol-color) 13%, var(--color-surface-1)),
    color-mix(in srgb, var(--protocol-color) 5%, var(--color-surface-1))
  );
}
.application-icon[data-protocol='redis'] {
  --protocol-color: #c63248;
}
.application-icon[data-protocol='postgres'] {
  --protocol-color: #3166a6;
}
.application-icon[data-protocol='mysql'] {
  --protocol-color: #087c86;
}
.application-icon[data-protocol='ssh'] {
  --protocol-color: #42637f;
}
.application-icon :is(svg, img) {
  width: 23px;
  height: 23px;
}
.application-brand-icon {
  object-fit: contain;
}
.application-icon[data-protocol='mysql'] .application-brand-icon {
  border-radius: 4px;
}
.application-icon--compact {
  width: 24px;
  height: 24px;
  border-radius: 6px;
}
.application-icon--compact :is(svg, img) {
  width: 16px;
  height: 16px;
}
:root[data-theme='dark'] .application-icon {
  --icon-cutout: #131b2a;
  color: color-mix(in srgb, var(--protocol-color) 58%, white);
}
</style>
