<script setup lang="ts">
import type { JumpAsset } from '../../lib/api'
import BaseIcon from '../../components/base/BaseIcon.vue'
import { assetLocations } from './jump-folders'

defineProps<{ asset: JumpAsset }>()
</script>

<template>
  <div class="grid min-w-0 gap-1 text-xs text-muted [overflow-wrap:anywhere]">
    <div v-for="label of assetLocations(asset)" :key="label" class="flex items-start gap-1.5">
      <BaseIcon name="folder" :size="14" class="mt-px" />
      <bdi>{{ label }}</bdi>
    </div>
  </div>
</template>
