<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import { t } from '../../lib/i18n'
import { folderRows, type FolderNode, type FolderTree } from './folderTree'

const model = defineModel<string>({ required: true })
const props = defineProps<{
  tree: FolderTree
  label: string
  required?: boolean
  error?: string
}>()

const id = useId()
const root = ref<HTMLElement>()
const trigger = ref<HTMLButtonElement>()
const panel = ref<HTMLElement>()
const search = ref<HTMLInputElement>()
const open = ref(false)
const query = ref('')
const term = computed(() => query.value.trim().toLocaleLowerCase())
const selected = computed(() => props.tree.byId.get(model.value))
const collapsed = ref(new Set<string>())
const searchCollapsed = ref(new Set<string>())
const folded = computed(() => (term.value ? searchCollapsed.value : collapsed.value))
watch(term, () => searchCollapsed.value.clear())
const rows = computed(() => folderRows(props.tree, term.value, folded.value))
const firstMatch = computed(() => rows.value.findIndex((row) => row.match && !row.node.disabled))

// A manual popover stays inside the modal's focus scope but above its scrolling body.
function positionPanel(event?: Event) {
  if (!panel.value || !trigger.value || !panel.value.showPopover) return
  if (event?.target instanceof Node && panel.value.contains(event.target)) return
  const rect = trigger.value.getBoundingClientRect()
  const below = window.innerHeight - rect.bottom
  const above = below < 300 && rect.top > below
  Object.assign(panel.value.style, {
    width: `${rect.width}px`,
    left: `${rect.left}px`,
    top: above ? 'auto' : `${rect.bottom + 6}px`,
    bottom: above ? `${window.innerHeight - rect.top + 6}px` : 'auto',
    maxHeight: `${Math.min(340, (above ? rect.top : below) - 16)}px`,
  })
}

function close(restoreFocus = false) {
  open.value = false
  if (restoreFocus) trigger.value?.focus({ preventScroll: true })
}

function outside(event: PointerEvent) {
  if (event.target instanceof Node && !root.value?.contains(event.target)) close()
}

function onFocusout(event: FocusEvent) {
  if (event.relatedTarget instanceof Node && !root.value?.contains(event.relatedTarget)) close()
}

watch(open, (value, _, onCleanup) => {
  if (!value) return
  document.addEventListener('pointerdown', outside)
  window.addEventListener('resize', positionPanel)
  window.addEventListener('scroll', positionPanel, true)
  onCleanup(() => {
    document.removeEventListener('pointerdown', outside)
    window.removeEventListener('resize', positionPanel)
    window.removeEventListener('scroll', positionPanel, true)
  })
})

function resetBranches() {
  collapsed.value.clear()
  // For large inventories, reveal the saved selection without mounting every subtree.
  if (props.tree.byId.size <= 100) return
  for (const node of props.tree.byId.values()) {
    if (node.id && node.children.length) collapsed.value.add(node.id)
  }
  let node = selected.value
  while (node && node.parent_id !== null && collapsed.value.delete(node.parent_id)) {
    node = props.tree.byId.get(node.parent_id)
  }
}

async function show() {
  query.value = ''
  resetBranches()
  open.value = true
  await nextTick()
  positionPanel()
  panel.value?.showPopover?.()
  search.value?.focus({ preventScroll: true })
  panel.value?.querySelector('[aria-selected="true"]')?.scrollIntoView?.({ block: 'nearest' })
}

function toggle(id: string) {
  if (!folded.value.delete(id)) folded.value.add(id)
}

function choose(node?: FolderNode) {
  if (!node || node.disabled) return
  model.value = node.id
  close(true)
}

function focusRow(index: number) {
  panel.value?.querySelector<HTMLElement>(`[data-row="${index}"]`)?.focus()
}

function onKeydown(event: KeyboardEvent) {
  if (!open.value || event.isComposing) return
  const { key, target } = event
  if (key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    close(true)
    return
  }
  if (target === search.value) {
    if (key === 'Enter') {
      event.preventDefault()
      choose(rows.value[firstMatch.value]?.node)
    } else if (key === 'ArrowDown' || key === 'ArrowUp') {
      event.preventDefault()
      focusRow(key === 'ArrowDown' ? 0 : rows.value.length - 1)
    }
    return
  }
  const index = Number((target as HTMLElement).dataset.row)
  const row = rows.value[index]
  if (!row) return
  switch (key) {
    case 'ArrowDown':
      focusRow(index + 1)
      break
    case 'ArrowUp':
      if (index) focusRow(index - 1)
      else search.value?.focus()
      break
    case 'Home':
      focusRow(0)
      break
    case 'End':
      focusRow(rows.value.length - 1)
      break
    case 'ArrowLeft':
      if (row.expanded) toggle(row.node.id)
      else focusRow(rows.value.findIndex(({ node }) => node.id === row.node.parent_id))
      break
    case 'ArrowRight':
      if (row.expanded) focusRow(index + 1)
      else if (row.expanded === false) toggle(row.node.id)
      break
    default:
      return
  }
  event.preventDefault()
}
</script>

<template>
  <div ref="root" class="relative min-w-0" @focusout="onFocusout" @keydown="onKeydown">
    <label :for="id" class="field-label !mb-1.5">
      {{ label }}<span v-if="required" aria-hidden="true" class="text-danger"> *</span>
    </label>
    <button
      :id="id"
      ref="trigger"
      type="button"
      aria-haspopup="tree"
      :aria-expanded="open"
      :aria-controls="open ? `${id}-tree` : undefined"
      :aria-invalid="error ? true : undefined"
      :aria-describedby="error ? `${id}-error` : undefined"
      :title="selected?.path"
      class="flex h-10 w-full items-center gap-2 rounded-lg border bg-surface-1 px-3 text-left text-sm font-medium transition-colors focus:border-accent focus:!outline-none focus:ring-2 focus:ring-accent/20"
      :class="[
        error && '!border-danger',
        open ? 'border-accent ring-2 ring-accent/20' : 'border-line hover:border-muted/60',
      ]"
      @click="open ? close() : show()"
      @keydown.down.prevent="show"
      @keydown.up.prevent="show"
    >
      <BaseIcon name="folder" :size="16" :class="selected ? 'text-accent' : 'text-muted'" />
      <span class="flex-1 truncate" :class="!selected && 'text-muted'">
        {{ selected?.path || t('Select an option') }}
      </span>
      <BaseIcon
        name="chevron"
        :size="15"
        class="text-muted transition-transform"
        :class="open ? '-rotate-90' : 'rotate-90'"
      />
    </button>
    <div
      v-if="open"
      ref="panel"
      popover="manual"
      class="absolute inset-auto z-50 m-0 flex max-h-80 w-full flex-col overflow-hidden rounded-xl border border-line-strong bg-surface-1 p-0 text-ink shadow-xl open:fixed"
    >
      <div
        class="flex shrink-0 items-center gap-2 border-b border-line px-3 text-muted focus-within:border-accent/60 focus-within:text-accent"
      >
        <BaseIcon name="search" :size="16" />
        <input
          ref="search"
          v-model="query"
          type="search"
          :aria-label="t('Search options')"
          :aria-controls="`${id}-tree`"
          :placeholder="t('Search by name')"
          class="h-10 w-full min-w-0 bg-transparent text-xs text-ink placeholder:text-muted focus:!outline-none"
        />
      </div>
      <div
        :id="`${id}-tree`"
        role="tree"
        :aria-label="label"
        class="min-h-0 overflow-y-auto overscroll-contain p-1"
      >
        <button
          v-for="({ node, guides, expanded, position, siblings }, index) in rows"
          :key="node.id"
          type="button"
          role="treeitem"
          :aria-label="node.path"
          :aria-expanded="expanded"
          :aria-level="guides.length + 1"
          :aria-posinset="position"
          :aria-setsize="siblings"
          :aria-selected="node.id === model"
          :aria-disabled="node.disabled || undefined"
          :title="node.disabled ? t('Maximum folder depth (8 levels) reached.') : node.path"
          :data-row="index"
          :tabindex="index === firstMatch ? 0 : -1"
          class="flex h-9 w-full items-center rounded-lg pl-1 pr-2.5 text-left text-xs focus-visible:!-outline-offset-2 aria-disabled:!cursor-not-allowed aria-disabled:opacity-50"
          :class="
            node.id === model ? 'bg-accent/10 font-semibold text-accent' : 'hover:bg-surface-2'
          "
          @click="choose(node)"
        >
          <span
            v-for="(continues, level) in guides"
            :key="level"
            aria-hidden="true"
            class="relative h-full w-5 shrink-0"
          >
            <span v-if="continues" class="absolute inset-y-0 left-3 border-l border-line-strong" />
            <span
              v-if="level === guides.length - 1"
              class="absolute left-3 top-0 h-1/2 border-b border-line-strong"
              :class="[
                !continues && 'rounded-bl-md border-l',
                expanded === undefined ? 'w-6' : 'w-2.5',
              ]"
            />
          </span>
          <span
            v-if="expanded !== undefined"
            data-tree-toggle
            aria-hidden="true"
            class="grid size-6 shrink-0 place-items-center rounded-md text-muted hover:bg-surface-3 hover:text-ink"
            @click.stop="toggle(node.id)"
          >
            <BaseIcon
              name="chevron"
              :size="14"
              class="transition-transform"
              :class="expanded && 'rotate-90'"
            />
          </span>
          <span v-else class="w-6 shrink-0" />
          <BaseIcon
            name="folder"
            :size="16"
            class="mr-2 text-accent"
            :class="expanded && 'fill-accent/15'"
          />
          <span class="flex-1 truncate">{{
            !guides.length && node.parent_id !== null ? node.path : node.name
          }}</span>
          <BaseIcon v-if="node.id === model" class="ml-1 text-accent" name="check" :size="15" />
        </button>
        <p v-if="!rows.length" role="status" class="px-3 py-4 text-center text-xs text-muted">
          {{ t('No matching options.') }}
        </p>
      </div>
    </div>
    <p v-if="error" :id="`${id}-error`" class="field-hint text-danger" role="alert">{{ error }}</p>
  </div>
</template>
