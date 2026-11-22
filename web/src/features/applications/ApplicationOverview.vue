<script setup lang="ts">
import { t } from '../../lib/i18n'
import BaseIcon from '../../components/base/BaseIcon.vue'

type CheckFilter = 'all' | 'verified' | 'failed'

defineProps<{
  scope?: string
  counts?: Record<CheckFilter, number>
  loading?: boolean
}>()
const filter = defineModel<CheckFilter>({ required: true })
const filters = [
  { value: 'all', label: 'All applications', icon: 'grid' },
  { value: 'verified', label: 'Checks passed', icon: 'check' },
  { value: 'failed', label: 'Checks failed', icon: 'info' },
] as const
</script>

<template>
  <header class="application-overview">
    <div aria-hidden="true" class="overview-art"></div>
    <div class="overview-top">
      <div class="min-w-0">
        <p v-if="scope" class="overview-scope">
          <BaseIcon name="layers" :size="14" /> <span>{{ scope }}</span>
        </p>
        <h1 class="overview-title">{{ t('Applications') }}</h1>
      </div>
      <div class="overview-actions">
        <slot />
      </div>
    </div>
    <div
      v-if="counts"
      class="overview-filters"
      role="group"
      :aria-label="t('Filter by connection check')"
    >
      <button
        v-for="item in filters"
        :key="item.value"
        type="button"
        class="overview-filter"
        :class="[`overview-filter--${item.value}`, { 'is-selected': filter === item.value }]"
        :aria-pressed="filter === item.value"
        @click="filter = item.value"
      >
        <span class="overview-filter-label"
          ><BaseIcon :name="item.icon" :size="14" />{{ t(item.label) }}</span
        >
        <span class="overview-count">{{ counts[item.value] }}</span>
      </button>
    </div>
    <div v-else-if="loading" class="overview-filters" aria-hidden="true">
      <span v-for="item in filters" :key="item.value" class="overview-filter-skeleton" />
    </div>
  </header>
</template>

<style scoped>
.application-overview {
  position: relative;
  isolation: isolate;
  overflow: hidden;
  display: grid;
  align-content: space-between;
  gap: 15px;
  margin-bottom: 18px;
  padding: 20px 26px;
  color: #f6f8ff;
  background: linear-gradient(115deg, #111b3b, #111832 65%, #151f41);
  border: 1px solid #2a3864;
  border-radius: 16px;
  box-shadow: 0 8px 20px -16px #1a3069;
}
.overview-art {
  position: absolute;
  z-index: -1;
  inset: 0 0 0 auto;
  width: min(74%, 820px);
  background: url('../../assets/gateway-optics.webp') right 35% / cover no-repeat;
  mask-image: linear-gradient(90deg, transparent 6%, #000 61%);
  opacity: 0.88;
  pointer-events: none;
}
.overview-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 12px;
}
.overview-scope {
  display: flex;
  align-items: center;
  gap: 7px;
  margin-bottom: 8px;
  color: #c7d2f4;
  font-size: 12px;
  font-weight: 550;
  overflow-wrap: anywhere;
}
.overview-title {
  font-size: clamp(30px, 4vw, 38px);
  font-weight: 650;
  line-height: 1.16;
  letter-spacing: -0.04em;
}
.overview-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.overview-actions :slotted(.overview-refresh) {
  color: #f3f5ff;
  background: #131d3be0;
  border-color: #a6b8ef66;
}
.overview-actions :slotted(.overview-refresh:hover:not(:disabled)) {
  background: #29395f;
}
.overview-actions :slotted(.overview-create) {
  color: #15265b;
  background: #edf2ff;
  font-weight: 650;
}
.overview-actions :slotted(.overview-create:hover:not(:disabled)) {
  background: #dbe5ff;
}
.overview-actions :slotted(:focus-visible),
.overview-filter:focus-visible {
  outline-color: #c2d2ff;
}
.overview-filters {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 3px;
  width: min(100%, 470px);
  padding: 3px;
  border: 1px solid #a3b8fd60;
  border-radius: 11px;
  background: #0c1530b8;
}
.overview-filter {
  --filter-accent: #bdccff;
  display: grid;
  grid-template-rows: 1fr auto;
  gap: 3px;
  padding: 6px 9px;
  min-width: 0;
  text-align: start;
  border: 1px solid transparent;
  border-radius: 7px;
  background: #283c6b45;
  transition:
    background 150ms,
    border-color 150ms;
}
.overview-filter-skeleton {
  height: 62px;
  border-radius: 7px;
  background: #283c6b62;
}
.overview-filter--verified {
  --filter-accent: #8ce3bd;
}
.overview-filter--failed {
  --filter-accent: #ffabb7;
}
.overview-filter:hover {
  background: #29395f;
}
.overview-filter.is-selected {
  border-color: var(--filter-accent);
  background: #29395f;
}
.overview-filter-label {
  display: flex;
  align-items: center;
  gap: 6px;
  color: var(--filter-accent);
  font-size: 12px;
  line-height: 1.4;
}
.overview-count {
  font-size: 25px;
  line-height: 1.16;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
@media (max-width: 767px) {
  .application-overview {
    padding: 15px 16px;
    gap: 12px;
  }
  .overview-art {
    width: 100%;
    background-position: 75% center;
    opacity: 0.48;
  }
  .overview-actions {
    align-self: end;
  }
  .overview-filter {
    padding: 6px 7px;
  }
  .overview-filter-label {
    font-size: 11px;
  }
  .overview-filter-label svg {
    display: none;
  }
  .overview-count {
    font-size: 22px;
  }
  .overview-filter-skeleton {
    height: 59px;
  }
}
</style>
