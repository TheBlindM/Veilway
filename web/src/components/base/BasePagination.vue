<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed } from 'vue'
import BaseButton from './BaseButton.vue'
const props = withDefaults(
  defineProps<{
    page: number
    total: number
    pageSize?: number
    loading?: boolean
    label?: string
  }>(),
  { pageSize: 20, label: undefined },
)
const emit = defineEmits<{ 'update:page': [value: number] }>()
const pages = computed(() =>
  Math.max(1, Math.ceil(Math.max(0, props.total) / Math.max(1, props.pageSize))),
)
const current = computed(() => Math.min(pages.value, Math.max(1, props.page)))
</script>
<template>
  <nav
    :aria-label="label || t('Pagination')"
    class="flex flex-wrap items-center justify-between gap-3"
  >
    <p class="text-xs text-muted" aria-live="polite">
      {{
        total > 0
          ? t('Page {current} of {pages} · {total} results', { current, pages, total })
          : t('No results')
      }}
    </p>
    <div class="flex gap-2">
      <BaseButton
        size="sm"
        variant="ghost"
        :disabled="loading || current <= 1"
        :aria-label="t('Previous page')"
        @click="emit('update:page', current - 1)"
        >{{ t('Previous') }}</BaseButton
      ><BaseButton
        size="sm"
        variant="ghost"
        :disabled="loading || current >= pages"
        :aria-label="t('Next page')"
        @click="emit('update:page', current + 1)"
        >{{ t('Next') }}</BaseButton
      >
    </div>
  </nav>
</template>
