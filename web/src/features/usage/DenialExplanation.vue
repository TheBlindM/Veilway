<script setup lang="ts">
import { explanation, sourceLabel, type Denial } from './denial'
const props = defineProps<Denial>()
</script>

<template>
  <span class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 break-words text-xs leading-5">
    <span class="font-medium text-danger">{{ sourceLabel(detail) }}</span>
    <span class="min-w-0 break-words text-ink">{{ explanation(props) }}</span>
  </span>
</template>
