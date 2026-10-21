<script setup lang="ts">
import { computed } from 'vue'
import { t } from '../../lib/i18n'
import { currentWorkspace, workspaceState, selectWorkspace } from '../../app/workspace'
import BaseIcon from '../base/BaseIcon.vue'

withDefaults(defineProps<{ variant?: 'panel' | 'bar' }>(), { variant: 'panel' })

const selectedWorkspace = computed({
  get: () => workspaceState.slug,
  set: selectWorkspace,
})
const roleLabel = computed(() => {
  const role = currentWorkspace.value?.role
  return role === 'owner'
    ? t('Owner')
    : role === 'editor'
      ? t('Editor')
      : role === 'viewer'
        ? t('Viewer')
        : ''
})
</script>

<template>
  <div
    v-if="currentWorkspace"
    :class="
      variant === 'panel'
        ? 'rounded-xl border border-line bg-surface-2/60 p-3'
        : 'flex min-w-0 items-center gap-3 border-b border-line bg-surface-1 px-5 py-2 text-xs'
    "
  >
    <template v-if="variant === 'panel'">
      <p class="eyebrow mb-2 flex items-center gap-1.5">
        <BaseIcon name="layers" :size="12" />{{ t('Current workspace') }}
      </p>
      <select
        v-if="workspaceState.workspaces.length > 1"
        v-model="selectedWorkspace"
        :aria-label="t('Current workspace')"
        class="w-full rounded-md border border-line bg-surface-1 px-2 py-1.5 text-xs font-semibold text-ink"
      >
        <option
          v-for="workspace in workspaceState.workspaces"
          :key="workspace.id"
          :value="workspace.slug"
        >
          {{ workspace.display_name }}
        </option>
      </select>
      <p v-else class="truncate text-xs font-semibold text-ink">
        {{ currentWorkspace.display_name }}
      </p>
      <span
        v-if="roleLabel"
        class="mt-2 inline-block rounded bg-surface-3 px-2 py-0.5 text-[10px] font-medium text-muted"
        >{{ roleLabel }}</span
      >
    </template>
    <template v-else>
      <span class="shrink-0 text-muted">{{ t('Current workspace') }}</span>
      <select
        v-if="workspaceState.workspaces.length > 1"
        v-model="selectedWorkspace"
        :aria-label="t('Current workspace')"
        class="min-w-0 rounded-md border border-line bg-surface-1 px-2 py-1 text-ink"
      >
        <option
          v-for="workspace in workspaceState.workspaces"
          :key="workspace.id"
          :value="workspace.slug"
        >
          {{ workspace.display_name }}
        </option>
      </select>
      <strong v-else class="truncate">{{ currentWorkspace.display_name }}</strong>
      <span
        v-if="roleLabel"
        class="ml-1 shrink-0 rounded bg-surface-3 px-2 py-1 text-xs"
        >{{ roleLabel }}</span
      >
    </template>
  </div>
</template>
