<script setup lang="ts">
import { computed } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import type {
  ApplicationGroupSummary,
  ResourceFolderMapping,
  ResourceSyncFolders,
  ResourceSyncPreview,
} from '../../lib/api'
import { t } from '../../lib/i18n'

const mappings = defineModel<ResourceFolderMapping[]>({ required: true })
const props = defineProps<{
  catalog: ResourceSyncFolders
  groups: ApplicationGroupSummary[]
  preview: ResourceSyncPreview | null
}>()

const sources = computed(() => new Map(props.catalog.folders.map((f) => [f.id, f])))
const destinations = computed(() => new Map(props.groups.map((g) => [g.id, g.path || g.name])))
const sourceOptions = computed(() =>
  props.catalog.folders.map((f) => ({ value: f.id, label: f.path })),
)
const destinationOptions = computed(() => [
  { value: '', label: t('Top level') },
  ...props.groups.map((g) => ({
    value: g.id,
    label: g.path || g.name,
    disabled: (g.depth ?? 1) >= 8,
  })),
])

function update(index: number, patch: Partial<ResourceFolderMapping>) {
  mappings.value = mappings.value.map((item, i) => (i === index ? { ...item, ...patch } : item))
}

function targetPath(mapping: ResourceFolderMapping) {
  const node = sources.value.get(mapping.source_node_id)
  const parent = mapping.destination_group_id
    ? destinations.value.get(mapping.destination_group_id)
    : ''
  return node && parent !== undefined ? [parent, node.name].filter(Boolean).join('/') : ''
}

const metrics = computed(() => {
  const p = props.preview
  return p
    ? [
        [t('Matched hosts'), p.matched_count],
        [t('New applications'), p.created_count],
        ...(p.guarded_count ? [[t('New hosts with SSH guards'), p.guarded_count]] : []),
        [t('Applications moved'), p.moved_count],
        [t('Folders created'), p.groups_created_count],
        [t('Manual placements kept'), p.manual_override_count],
        [t('Outside selection'), p.out_of_scope_count],
        [t('Deactivated'), p.deactivated_count],
      ]
    : []
})
</script>

<template>
  <div class="grid min-w-0 gap-3" data-folder-mappings>
    <div class="flex flex-wrap items-center gap-2">
      <BaseIcon name="folder" :size="16" class="text-accent" />
      <strong class="min-w-0 break-words text-sm">{{ catalog.organization.name }}</strong>
      <span class="text-xs text-muted">{{
        t('{count} available folders', { count: catalog.folders.length })
      }}</span>
    </div>
    <p class="text-xs text-muted">
      {{
        t(
          'Each destination gets the selected folder and all its subfolders. Paths can be up to 8 levels deep.',
        )
      }}
    </p>
    <p v-if="!catalog.folders.length" role="alert" class="text-xs text-warn">
      {{ t('No folders are visible in this organization. Check your upstream permissions.') }}
    </p>
    <div
      v-for="(item, index) in mappings"
      :key="index"
      class="grid min-w-0 gap-2 border-t border-line pt-3"
    >
      <div class="grid min-w-0 gap-3 sm:grid-cols-2">
        <BaseSelect
          :model-value="item.source_node_id"
          data-mapping-source
          :label="t('Source folder')"
          :options="sourceOptions"
          searchable
          required
          :error="
            item.source_node_id && !sources.has(item.source_node_id)
              ? t('Folder unavailable. Choose a replacement or remove this mapping.')
              : ''
          "
          @update:model-value="update(index, { source_node_id: $event })"
        />
        <BaseSelect
          :model-value="item.destination_group_id ?? ''"
          data-mapping-destination
          :label="t('Destination in Veilway')"
          :options="destinationOptions"
          searchable
          :error="
            item.destination_group_id && !destinations.has(item.destination_group_id)
              ? t('Choose a new destination.')
              : ''
          "
          @update:model-value="update(index, { destination_group_id: $event || null })"
        />
      </div>
      <div class="flex min-w-0 items-center justify-between gap-2">
        <span class="break-all text-xs font-medium text-accent">{{ targetPath(item) }}</span>
        <BaseButton
          size="sm"
          variant="ghost"
          data-remove-mapping
          @click="mappings = mappings.filter((_, i) => i !== index)"
          >{{ t('Remove') }}</BaseButton
        >
      </div>
    </div>
    <p v-if="!mappings.length" class="text-xs text-warn" role="alert">
      {{
        t('All authorized hosts in this organization will sync. Add a mapping to limit the scope.')
      }}
    </p>
    <div class="flex flex-wrap gap-2">
      <BaseButton
        size="sm"
        variant="secondary"
        data-add-mapping
        :disabled="!catalog.folders.length || mappings.some((m) => !m.source_node_id)"
        @click="mappings = [...mappings, { source_node_id: '', destination_group_id: null }]"
      >
        <BaseIcon name="plus" :size="14" />{{ t('Add mapping') }}
      </BaseButton>
    </div>
    <section
      v-if="preview"
      class="grid gap-2 border-t border-line pt-3"
      aria-live="polite"
      data-sync-preview
    >
      <h3 class="text-sm font-semibold">{{ t('Sync preview') }}</h3>
      <dl class="grid gap-x-6 gap-y-1.5 text-xs sm:grid-cols-2">
        <div v-for="[label, count] in metrics" :key="label" class="flex justify-between gap-2">
          <dt class="text-muted">{{ label }}</dt>
          <dd class="font-semibold tabular-nums">{{ count }}</dd>
        </div>
      </dl>
      <p v-if="preview.out_of_scope_count || preview.deactivated_count" class="text-xs text-warn">
        {{
          t(
            'Hosts outside the new scope or no longer authorized will be paused. Their active connections will close.',
          )
        }}
      </p>
      <p class="text-xs text-muted">
        {{ t('Saving applies this selection to manual and scheduled syncs.') }}
      </p>
    </section>
  </div>
</template>
