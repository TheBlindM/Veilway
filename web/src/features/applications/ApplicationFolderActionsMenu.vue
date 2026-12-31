<script setup lang="ts">
import type { ApplicationGroupSummary } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BasePopover from '../../components/base/BasePopover.vue'

defineProps<{
  group: ApplicationGroupSummary
  name: string
  depth: number
  maxGroupDepth: number
  canMoveGroup: boolean
  canAddApplication: boolean
  canManageTemplates?: boolean
  disabled?: boolean
  align?: 'start' | 'end'
  iconSize?: number
}>()

const emit = defineEmits<{
  createSubgroup: [group: ApplicationGroupSummary]
  addApplication: [group: ApplicationGroupSummary]
  manageTemplates: [group: ApplicationGroupSummary]
  renameGroup: [group: ApplicationGroupSummary]
  moveGroup: [group: ApplicationGroupSummary]
  subtreePolicy: [group: ApplicationGroupSummary, enabled: boolean]
  deleteGroup: [group: ApplicationGroupSummary]
}>()
</script>

<template>
  <BasePopover
    :label="t('More actions for {group}', { group: name })"
    :align="align ?? 'end'"
    size="sm"
    :disabled="disabled"
  >
    <template #trigger><BaseIcon name="more" :size="iconSize ?? 14" /></template>
    <template #default="{ close }">
      <div class="grid gap-1" @click="close(true)">
        <BaseButton
          size="sm"
          variant="ghost"
          class="justify-start"
          :disabled="depth >= maxGroupDepth"
          :title="
            depth >= maxGroupDepth ? t('Maximum folder depth (8 levels) reached.') : undefined
          "
          @click="emit('createSubgroup', group)"
        >
          {{ t('New subgroup') }}
        </BaseButton>
        <BaseButton
          v-if="canAddApplication"
          size="sm"
          variant="ghost"
          class="justify-start"
          @click="emit('addApplication', group)"
        >
          {{ t('Add application') }}
        </BaseButton>
        <BaseButton
          v-if="canManageTemplates"
          size="sm"
          variant="ghost"
          class="justify-start"
          data-folder-permissions
          @click="emit('manageTemplates', group)"
        >
          {{ t('Folder permissions (Beta)') }}
        </BaseButton>
        <BaseButton
          size="sm"
          variant="ghost"
          class="justify-start"
          @click="emit('renameGroup', group)"
        >
          {{ t('Rename group') }}
        </BaseButton>
        <BaseButton
          v-if="canMoveGroup"
          size="sm"
          variant="ghost"
          class="justify-start"
          @click="emit('moveGroup', group)"
        >
          {{ t('Move group') }}
        </BaseButton>
        <BaseButton
          size="sm"
          variant="ghost"
          class="justify-start border-t border-line pt-1"
          @click="emit('subtreePolicy', group, true)"
        >
          {{ t('Enable all in folder') }}
        </BaseButton>
        <BaseButton
          size="sm"
          variant="ghost"
          class="justify-start"
          @click="emit('subtreePolicy', group, false)"
        >
          {{ t('Disable all in folder') }}
        </BaseButton>
        <BaseButton
          size="sm"
          variant="ghost"
          class="justify-start border-t border-line pt-1 !text-danger hover:!bg-danger/10"
          @click="emit('deleteGroup', group)"
        >
          {{ t('Delete group') }}
        </BaseButton>
      </div>
    </template>
  </BasePopover>
</template>
