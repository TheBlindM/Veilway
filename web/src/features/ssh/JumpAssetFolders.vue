<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import { t } from '../../lib/i18n'
import type { AssetFolder } from './jump-folders'

const props = defineProps<{
  roots: AssetFolder[]
  current?: AssetFolder
  total: number
}>()
const selected = defineModel<string>({ required: true })
const id = useId()
const open = ref(window.matchMedia('(min-width: 1400px)').matches)
const expanded = ref(new Map<string, boolean>())
const visible = computed(() => {
  const rows: { node: AssetFolder; depth: number; showChildren: boolean }[] = []
  function visit(node: AssetFolder, depth: number, initiallyOpen: boolean) {
    const showChildren = expanded.value.get(node.key) ?? initiallyOpen
    rows.push({ node, depth, showChildren })
    if (!showChildren) return
    // Many organizations have one common root above their environment folders.
    const singleRoot =
      node.kind === 'organization' &&
      node.children.filter((child) => child.kind === 'folder').length === 1
    for (const child of node.children) visit(child, depth + 1, singleRoot)
  }
  for (const root of props.roots) visit(root, 0, true)
  return rows
})
</script>

<template>
  <aside
    class="min-w-0 rounded-xl border border-line bg-surface-1 text-xs"
    :class="{ 'folders-open': open }"
    :aria-label="t('JumpServer folders')"
  >
    <div class="flex flex-wrap items-center gap-1 p-1.5">
      <button
        type="button"
        class="flex flex-1 items-center gap-2 rounded-md px-1.5 py-1.5 text-left font-semibold whitespace-nowrap hover:text-accent"
        :aria-expanded="open"
        :aria-controls="id"
        @click="open = !open"
      >
        <BaseIcon name="folder" :size="16" />
        {{ t('JumpServer folders') }}
        <BaseIcon name="chevron" :size="14" class="ml-auto" :class="{ 'rotate-90': open }" />
      </button>
      <button
        v-if="current"
        type="button"
        class="flex max-w-full items-center gap-2 rounded-md bg-accent-dim px-2 py-1.5 text-left text-accent [overflow-wrap:anywhere]"
        :title="t('Clear folder filter')"
        :aria-label="t('Clear folder filter')"
        @click="selected = ''"
      >
        <bdi>{{ current.label }}</bdi>
        <BaseIcon name="close" :size="14" />
      </button>
    </div>
    <div
      v-show="open"
      :id="id"
      class="folder-list grid gap-0.5 overflow-y-auto border-t border-line p-1.5"
    >
      <button
        type="button"
        class="flex w-full items-center gap-2 rounded-md px-2 py-2 text-left"
        :class="selected ? 'hover:bg-surface-2' : 'bg-accent-dim font-medium text-accent'"
        :aria-pressed="!selected"
        @click="selected = ''"
      >
        <BaseIcon name="layers" :size="15" />{{ t('All folders') }}
        <span class="ml-auto tabular-nums">{{ total }}</span>
      </button>
      <div
        v-for="{ node, depth, showChildren } in visible"
        :key="node.key"
        class="flex min-w-0 items-center rounded-md"
        :class="
          selected === node.key ? 'bg-accent-dim font-medium text-accent' : 'hover:bg-surface-2'
        "
        :style="{ paddingInlineStart: Math.min(depth, 6) * 0.75 + 'rem' }"
      >
        <button
          v-if="node.children.length"
          type="button"
          class="grid size-7 shrink-0 place-items-center rounded-md hover:text-accent"
          :aria-expanded="showChildren"
          :aria-label="
            t(showChildren ? 'Collapse {folder}' : 'Expand {folder}', { folder: node.label })
          "
          @click="expanded.set(node.key, !showChildren)"
        >
          <BaseIcon name="chevron" :size="14" :class="{ 'rotate-90': showChildren }" />
        </button>
        <button
          type="button"
          class="flex min-w-0 flex-1 items-center gap-1.5 py-2 pr-2 text-left"
          :class="{ 'pl-7': !node.children.length, 'font-semibold': node.kind === 'organization' }"
          :aria-pressed="selected === node.key"
          :aria-label="node.label"
          :title="node.label"
          @click="selected = node.key"
        >
          <BaseIcon :name="node.kind === 'organization' ? 'layers' : 'folder'" :size="14" />
          <bdi class="[overflow-wrap:anywhere]">{{ node.name }}</bdi>
          <span class="ml-auto tabular-nums" :class="{ 'text-muted': selected !== node.key }">{{
            node.ids.size
          }}</span>
        </button>
      </div>
    </div>
  </aside>
</template>

<style scoped>
.folder-list {
  max-height: min(17rem, 40dvh);
}
@media (min-width: 1400px) {
  .folders-open {
    position: sticky;
    top: 1rem;
  }
  .folder-list {
    max-height: calc(100dvh - 10rem);
  }
}
</style>
