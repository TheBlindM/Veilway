<script setup lang="ts">
import { computed } from 'vue'
const props = defineProps<{ value: string }>()
// Soft breaks at identifier boundaries keep addresses readable without adding
// invisible characters to copied hosts, URLs or account names.
const parts = computed(() => props.value.split(/(?<=[./@-])/u).filter(Boolean))
</script>

<template>
  <template v-for="(part, index) in parts" :key="index"
    ><span>{{ part }}</span
    ><wbr v-if="index < parts.length - 1"
  /></template>
</template>
