<script setup lang="ts">
import { computed } from 'vue'
import { useLocale, type Locale } from '../../lib/i18n'
import BaseSelect from './BaseSelect.vue'
const { locale, setLocale } = useLocale()
const options = computed(() => [
  { value: 'zh-CN', label: '简体中文' },
  { value: 'en', label: 'English' },
])
</script>

<template>
  <BaseSelect
    class="w-[112px]"
    :model-value="locale"
    :options="options"
    :aria-label="'Language / 语言'"
    compact
    @update:model-value="setLocale(String($event ?? 'en') as Locale)"
  />
</template>
