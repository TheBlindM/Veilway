<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import {
  currentWorkspace as selectedWorkspace,
  personalWorkspace,
  refreshWorkspaces,
  workspaceState,
} from '../../app/workspace'
import { api, ApiError, type ApplicationTypeView, type Workspace } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import ApplicationForm from './ApplicationForm.vue'
import ApplicationIcon from './ApplicationIcon.vue'
import type { ApplicationSaveOutcome } from './useApplications'

/**
 * Create an application for a supported type. Both the
 * standalone page and the toolbar dialog mount this component; the host only
 * supplies the surrounding page or dialog chrome.
 */
const props = defineProps<{ actionsTarget?: HTMLElement | null; workspace?: Workspace }>()
const currentWorkspace = computed(
  () =>
    props.workspace ??
    (authState.mode === 'local' ? personalWorkspace.value : selectedWorkspace.value),
)
const busy = defineModel<boolean>('busy', { default: false })
const emit = defineEmits<{
  saved: [outcome: ApplicationSaveOutcome, applicationId: string]
  cancel: []
  changed: []
}>()

const catalog = ref<ApplicationTypeView[]>([])
type Choice = ApplicationTypeView & { jumpServer?: boolean }
const types = computed<Choice[]>(() =>
  catalog.value.flatMap((type) =>
    type.type_id === 'ssh-tunnel' &&
    type.declaration.config_schema.properties?.interactive_auth &&
    type.declaration.config_schema.properties.jumpserver?.properties?.mode?.enum?.includes(
      'inventory',
    ) &&
    authState.mode === 'local' &&
    personalWorkspace.value?.id === currentWorkspace.value?.id
      ? [type, { ...type, jumpServer: true, display_name: 'JumpServer' }]
      : [type],
  ),
)
const loading = ref(false)
const error = ref('')
const selectedKey = ref('')
const id = useId()
const tablist = ref<HTMLElement>()
let generation = 0

function typeKey(type: Choice): string {
  return type.jumpServer ? 'jumpserver' : type.type_id
}
function typeLabel(type: ApplicationTypeView): string {
  return t(type.display_name)
}
const selectedIndex = computed(() =>
  types.value.findIndex((type) => typeKey(type) === selectedKey.value),
)
const selectedType = computed(() =>
  selectedIndex.value >= 0 ? (types.value[selectedIndex.value] ?? null) : null,
)
/** One type needs no picker; 2–6 fit as tabs (covering all 5 built-in types); a longer catalog uses a select. */
const pickerMode = computed<'hidden' | 'tabs' | 'select'>(() => {
  if (types.value.length <= 1) return 'hidden'
  return types.value.length <= 6 ? 'tabs' : 'select'
})
const typeOptions = computed(() =>
  types.value.map((type) => ({
    value: typeKey(type),
    label: typeLabel(type),
    description: type.declaration.description ? t(type.declaration.description) : undefined,
  })),
)
const tabId = (index: number) => `${id}-tab-${index}`
const panelId = `${id}-panel`

function selectType(type: ApplicationTypeView) {
  selectedKey.value = typeKey(type)
}
function focusTab(index: number) {
  tablist.value?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[index]?.focus()
}
/**
 * Standard tabs keyboard model: arrows move (and activate) between types,
 * Home/End jump to the ends, and Escape returns focus to the active tab.
 */
function onTabKeydown(event: KeyboardEvent) {
  const total = types.value.length
  if (!total || busy.value) return
  if (event.key === 'Escape') {
    event.preventDefault()
    focusTab(Math.max(0, selectedIndex.value))
    return
  }
  let next: number
  switch (event.key) {
    case 'ArrowRight':
    case 'ArrowDown':
      next = (selectedIndex.value + 1) % total
      break
    case 'ArrowLeft':
    case 'ArrowUp':
      next = (selectedIndex.value - 1 + total) % total
      break
    case 'Home':
      next = 0
      break
    case 'End':
      next = total - 1
      break
    default:
      return
  }
  event.preventDefault()
  const type = types.value[next]
  if (!type) return
  selectType(type)
  void nextTick(() => focusTab(next))
}

async function load() {
  if (!currentWorkspace.value) {
    catalog.value = []
    return
  }
  const version = ++generation
  loading.value = true
  error.value = ''
  try {
    const list = await api.listApplicationTypes()
    if (version !== generation) return
    catalog.value = list
    if (!types.value.some((type) => typeKey(type) === selectedKey.value)) {
      selectedKey.value = list[0] ? typeKey(list[0]) : ''
    }
  } catch (cause) {
    if (version !== generation) return
    catalog.value = []
    selectedKey.value = ''
    error.value = cause instanceof ApiError ? cause.message : t('Failed to load application types.')
  } finally {
    if (version === generation) loading.value = false
  }
}

watch(
  () => currentWorkspace.value?.slug,
  (slug) => {
    generation++
    selectedKey.value = ''
    catalog.value = []
    loading.value = false
    error.value = ''
    if (slug) void load()
  },
  { immediate: true },
)
</script>

<template>
  <div>
    <BaseSkeleton
      v-if="loading || (!currentWorkspace && workspaceState.loading)"
      class="max-w-2xl"
      :lines="5"
      :label="t('Loading…')"
    />
    <BaseFeedback
      v-else-if="error || workspaceState.error"
      tone="danger"
      :diagnostic="error || workspaceState.error"
    >
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="error ? load() : refreshWorkspaces()">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <EmptyState v-else-if="!currentWorkspace" :title="t('No shared spaces yet')"
      ><RouterLink to="/workspaces" class="text-accent">{{
        t('Shared spaces')
      }}</RouterLink></EmptyState
    >
    <EmptyState v-else-if="!types.length && !error" :title="t('No application types available')" />
    <div v-else-if="selectedType && currentWorkspace">
      <div v-if="pickerMode !== 'hidden'" class="mb-4">
        <p v-if="pickerMode === 'tabs'" class="field-label">{{ t('Application type') }}</p>
        <div
          v-if="pickerMode === 'tabs'"
          ref="tablist"
          role="tablist"
          :aria-label="t('Application type')"
          data-testid="application-type-tabs"
          class="inline-flex max-w-full flex-wrap gap-1 rounded-lg border border-line bg-surface-2 p-1"
          @keydown="onTabKeydown"
        >
          <button
            v-for="(type, index) in types"
            :id="tabId(index)"
            :key="typeKey(type)"
            type="button"
            :disabled="busy"
            role="tab"
            :aria-selected="typeKey(type) === selectedKey"
            :aria-controls="panelId"
            :tabindex="typeKey(type) === selectedKey ? 0 : -1"
            class="inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm transition-[background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
            :class="
              typeKey(type) === selectedKey
                ? 'bg-surface-1 font-semibold text-accent shadow-xs'
                : 'text-muted hover:text-ink'
            "
            @click="selectType(type)"
          >
            <ApplicationIcon :type-id="type.type_id" compact />
            {{ typeLabel(type) }}
          </button>
        </div>
        <BaseSelect
          v-else
          v-model="selectedKey"
          :disabled="busy"
          data-testid="application-type-select"
          :label="t('Choose an application type')"
          :options="typeOptions"
        >
          <template #option-leading="{ option }">
            <ApplicationIcon :type-id="option.value" compact />
          </template>
        </BaseSelect>
      </div>
      <div
        :id="panelId"
        :role="pickerMode === 'tabs' ? 'tabpanel' : undefined"
        :aria-labelledby="pickerMode === 'tabs' ? tabId(selectedIndex) : undefined"
      >
        <ApplicationForm
          :key="selectedKey"
          v-model:busy="busy"
          :actions-target="actionsTarget"
          :workspace="currentWorkspace"
          :type="selectedType"
          :jump-server="selectedType.jumpServer"
          @changed="emit('changed')"
          @saved="(outcome, applicationId) => emit('saved', outcome, applicationId)"
          @cancel="emit('cancel')"
        />
      </div>
    </div>
  </div>
</template>
