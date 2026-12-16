<script setup lang="ts">
import { t } from '../../lib/i18n'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSelect, { type SelectOption } from '../../components/base/BaseSelect.vue'

type CheckFilter = 'all' | 'verified' | 'failed'

defineProps<{
  scope?: string
  scopeSlug?: string
  personalSlug?: string
  scopeOptions?: SelectOption[]
  counts?: Record<CheckFilter, number>
  loading?: boolean
}>()
const emit = defineEmits<{ 'select-scope': [slug: string] }>()
const filter = defineModel<CheckFilter>({ required: true })
const filters = [
  { value: 'all', label: 'All', dot: '' },
  { value: 'verified', label: 'Reachable', dot: 'bg-ok' },
  { value: 'failed', label: 'Issues', dot: 'bg-danger' },
] as const
</script>

<template>
  <header class="application-overview">
    <div class="overview-top">
      <div class="overview-leading">
        <h1 class="page-title">{{ t('Applications') }}</h1>
        <BaseSelect
          v-if="scopeOptions && scopeOptions.length > 1"
          class="overview-scope-select"
          menu-class="left-0 min-w-56"
          compact
          hide-trigger-tag
          :model-value="scopeSlug || ''"
          :options="scopeOptions"
          :aria-label="t('Scope')"
          @update:model-value="emit('select-scope', String($event ?? ''))"
        >
          <template #option-leading="{ option }">
            <BaseIcon
              :name="option.value === personalSlug ? 'user' : 'layers'"
              :size="13"
              class="shrink-0 text-muted"
            />
          </template>
        </BaseSelect>
        <span v-else-if="scope" class="overview-scope-tag">
          <BaseIcon
            :name="scopeSlug && personalSlug && scopeSlug !== personalSlug ? 'layers' : 'user'"
            :size="12"
            class="shrink-0 text-muted"
          />
          <span>{{ scope }}</span>
        </span>
        <div
          v-if="counts"
          class="overview-status-pills"
          role="group"
          :aria-label="t('Filter by connection check')"
        >
          <button
            v-for="item in filters"
            :key="item.value"
            type="button"
            class="overview-status-pill"
            :class="[
              { 'is-active': filter === item.value },
              item.value === 'failed' && counts.failed > 0 && 'has-issues',
            ]"
            :aria-pressed="filter === item.value"
            @click="filter = item.value"
          >
            <span
              v-if="item.dot"
              class="size-1.5 shrink-0 rounded-full"
              :class="item.dot"
              aria-hidden="true"
            />
            <span>{{ t(item.label) }}</span>
            <span class="overview-status-count">{{ counts[item.value] }}</span>
          </button>
        </div>
        <div v-else-if="loading" class="overview-filters-skeleton" aria-hidden="true">
          <span v-for="item in filters" :key="item.value" class="overview-filter-skeleton" />
        </div>
      </div>
      <div class="overview-actions">
        <slot />
      </div>
    </div>
  </header>
</template>

<style scoped>
.application-overview {
  margin-bottom: 16px;
}
.overview-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px 16px;
  min-height: 44px;
}
.overview-leading {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 12px;
  min-width: 0;
}
.overview-scope-tag {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  padding: 0 10px;
  border: 1px solid var(--color-line);
  border-radius: 9999px;
  background: var(--color-surface-2);
  color: var(--color-muted);
  font-size: var(--type-caption);
  font-weight: 500;
  line-height: 1;
}
.overview-scope-select {
  width: auto;
  min-width: 96px;
  max-width: 210px;
}
.overview-scope-select :deep(.base-select-trigger) {
  height: 30px;
  padding: 0 9px 0 10px;
  border-radius: 9999px;
  background: var(--color-surface-2);
  font-size: var(--type-caption);
}
.overview-scope-select :deep(.base-select-trigger:hover) {
  background: var(--color-surface-1);
}
.overview-status-pills {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 2px;
  padding: 2px;
  border: 1px solid var(--color-line);
  border-radius: 9999px;
  background: var(--color-surface-2);
}
.overview-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 26px;
  padding: 0 10px;
  border-radius: 9999px;
  font-size: var(--type-caption);
  font-weight: 500;
  color: var(--color-muted);
  transition:
    background-color 140ms cubic-bezier(0.22, 1, 0.36, 1),
    color 140ms cubic-bezier(0.22, 1, 0.36, 1),
    box-shadow 140ms cubic-bezier(0.22, 1, 0.36, 1);
}
.overview-status-pill:hover {
  color: var(--color-ink);
}
.overview-status-pill.is-active {
  background: var(--color-surface-1);
  color: var(--color-ink);
  font-weight: 600;
  box-shadow: 0 1px 2px rgb(15 23 42 / 8%);
}
.overview-status-pill.has-issues:not(.is-active) {
  color: var(--color-danger);
}
.overview-status-count {
  font-variant-numeric: tabular-nums;
  font-weight: 600;
  color: inherit;
  opacity: 0.8;
}
.overview-status-pill.is-active .overview-status-count {
  opacity: 1;
}
.overview-status-pill.has-issues .overview-status-count {
  color: var(--color-danger);
  opacity: 1;
}
.overview-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.overview-filters-skeleton {
  display: inline-flex;
  gap: 4px;
  padding: 2px;
  width: fit-content;
  border: 1px solid var(--color-line);
  border-radius: 9999px;
  background: var(--color-surface-2);
}
.overview-filter-skeleton {
  width: 64px;
  height: 26px;
  border-radius: 9999px;
  background: var(--color-surface-3);
}
@media (max-width: 767px) {
  .overview-top {
    align-items: flex-start;
  }
}
</style>
