<script setup lang="ts">
import BaseIcon from '../base/BaseIcon.vue'
import { t } from '../../lib/i18n'

type Link = { to: string; label: string; icon: InstanceType<typeof BaseIcon>['$props']['name'] }
defineProps<{
  label: string
  groups: readonly { label: string; links: readonly Link[] }[]
  section: string
}>()
defineEmits<{ navigate: [] }>()
</script>

<template>
  <nav :aria-label="label" class="console-navigation">
    <div v-for="group in groups" :key="group.label" class="nav-group">
      <p class="nav-group-label">{{ t(group.label) }}</p>
      <RouterLink
        v-for="link in group.links"
        :key="link.to"
        :to="link.to"
        class="nav-link"
        :class="{ 'is-active': section === link.to }"
        :aria-current="section === link.to ? 'location' : undefined"
        @click="$emit('navigate')"
      >
        <BaseIcon :name="link.icon" :size="17" />
        <span>{{ t(link.label) }}</span>
      </RouterLink>
    </div>
  </nav>
</template>
