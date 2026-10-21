<script setup lang="ts">
import { useLocale, type Locale } from '../../lib/i18n'
const { locale, setLocale } = useLocale()
</script>

<template>
  <select
    :value="locale"
    aria-label="Language / 语言"
    class="h-9 shrink-0 cursor-pointer rounded-lg border border-line bg-surface-1 px-2 text-xs font-semibold text-ink"
    @change="setLocale(($event.target as HTMLSelectElement).value as Locale)"
  >
    <option value="zh-CN" lang="zh-CN">简体中文</option>
    <option value="en" lang="en">English</option>
  </select>
</template>
