<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { t } from '../../lib/i18n'
import { api, ApiError, type ApplicationSummary, type Workspace } from '../../lib/api'
import { currentWorkspace as selectedWorkspace, personalWorkspace } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import ApplicationIcon from './ApplicationIcon.vue'
import NewApplicationPanel from './NewApplicationPanel.vue'
import type { ApplicationSaveOutcome } from './useApplications'

const props = defineProps<{ workspace?: Workspace; groupName?: string }>()
const currentWorkspace = computed(() => props.workspace ?? selectedWorkspace.value)
const open = defineModel<boolean>({ default: false })
const emit = defineEmits<{
  saved: [result: ApplicationSaveOutcome | 'shared', applicationId: string]
  changed: []
}>()
const stage = ref<'existing' | 'new'>('new')
const stageHeading = ref<HTMLElement>()
const listError = ref('')
const applications = ref<ApplicationSummary[]>([])
const loading = ref(false)
const busy = ref('')
const saving = ref(false)
const error = ref('')
let generation = 0
const sharedSpace = computed(() =>
  Boolean(
    currentWorkspace.value &&
    personalWorkspace.value &&
    currentWorkspace.value.id !== personalWorkspace.value.id,
  ),
)
watch(
  [open, currentWorkspace],
  ([value]) => {
    generation++
    applications.value = []
    error.value = ''
    busy.value = ''
    saving.value = false
    loading.value = false
    listError.value = ''
    if (value) {
      stage.value = sharedSpace.value ? 'existing' : 'new'
      if (sharedSpace.value) void loadExisting()
    }
  },
  { immediate: true },
)
function changeStage(value: 'existing' | 'new') {
  stage.value = value
  void nextTick(() => stageHeading.value?.focus())
}
function saved(result: ApplicationSaveOutcome, applicationId: string) {
  open.value = false
  emit('saved', result, applicationId)
}
async function loadExisting() {
  const space = currentWorkspace.value,
    personal = personalWorkspace.value
  if (!space || !personal || loading.value) return
  listError.value = ''
  loading.value = true
  const version = generation
  try {
    const [owned, included] = await Promise.all([
      api.listApplications(personal.slug),
      api.listApplications(space.slug),
    ])
    if (version !== generation) return
    const ids = new Set(included.map((app) => app.id))
    applications.value = owned.filter(
      (app) =>
        !app.interactive_auth &&
        !app.jumpserver_mode &&
        !ids.has(app.id) &&
        (!app.owner_user_id || app.owner_user_id === authState.user?.subject),
    )
  } catch (cause) {
    if (version === generation)
      listError.value =
        cause instanceof ApiError ? cause.message : t('Unable to load applications.')
  } finally {
    if (version === generation) loading.value = false
  }
}
async function add(app: ApplicationSummary) {
  const workspace = currentWorkspace.value
  if (!workspace || busy.value) return
  const version = generation
  busy.value = app.id
  error.value = ''
  try {
    await api.createApplicationShare(workspace.slug, app.id)
    if (version !== generation) return
    applications.value = applications.value.filter((candidate) => candidate.id !== app.id)
    emit('saved', 'shared', app.id)
  } catch (cause) {
    if (version === generation)
      error.value = cause instanceof ApiError ? cause.message : t('Unable to add application.')
  } finally {
    if (version === generation) busy.value = ''
  }
}
const modalContext = computed(() => {
  if (stage.value !== 'new' || !currentWorkspace.value) return ''
  const parts: string[] = []
  if (sharedSpace.value) parts.push(currentWorkspace.value.display_name)
  if (props.groupName) parts.push(props.groupName)
  return parts.join(' / ')
})
</script>
<template>
  <BaseModal
    v-model="open"
    :title="t(sharedSpace && stage === 'existing' ? 'Add application' : 'New application')"
    size="2xl"
    :dismissible="!saving && !busy"
    :pin-actions="stage === 'new'"
    close-icon
  >
    <template v-if="modalContext" #title-meta>
      <span class="text-sm font-normal text-muted">· {{ modalContext }}</span>
    </template>
    <template #default="modal">
      <template v-if="open">
        <template v-if="stage === 'new'">
          <button
            v-if="sharedSpace"
            ref="stageHeading"
            type="button"
            class="mb-4 min-h-9 text-sm font-semibold text-accent hover:underline"
            :disabled="saving"
            @click="changeStage('existing')"
          >
            {{ t('← Back to personal applications') }}
          </button>
          <NewApplicationPanel
            v-model:busy="saving"
            :actions-target="modal?.actionsTarget"
            :workspace="currentWorkspace"
            @changed="emit('changed')"
            @saved="saved"
            @cancel="sharedSpace ? changeStage('existing') : (open = false)"
          />
        </template>
        <div v-else class="space-y-4">
          <div class="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-4">
            <div class="min-w-0 flex-1">
              <h3 ref="stageHeading" tabindex="-1" class="section-title">
                {{ t('Personal applications') }}
              </h3>
            </div>
            <BaseButton
              :variant="!loading && !applications.length ? 'primary' : 'secondary'"
              :disabled="!!busy"
              @click="changeStage('new')"
            >
              <BaseIcon name="plus" :size="16" />{{ t('Create a new application') }}
            </BaseButton>
          </div>
          <BaseSkeleton v-if="loading" :label="t('Loading applications')" />
          <BaseFeedback v-else-if="listError" tone="danger" :diagnostic="listError">
            <template #actions>
              <BaseButton variant="secondary" size="sm" @click="loadExisting">{{
                t('Try again')
              }}</BaseButton>
            </template>
          </BaseFeedback>
          <EmptyState
            v-else-if="!applications.length"
            :title="t('No applications to add')"
            :hint="t('Create a new service for this space.')"
            icon="grid"
          />
          <template v-else>
            <BaseFeedback v-if="error" tone="danger" :diagnostic="error" />
            <ul class="divide-y divide-line rounded-lg border border-line">
              <li
                v-for="app in applications"
                :key="app.id"
                class="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
              >
                <div class="flex min-w-0 flex-1 items-center gap-3">
                  <ApplicationIcon :type-id="app.type_id" />
                  <div class="min-w-0">
                    <p class="font-semibold break-words">{{ app.name }}</p>
                    <p class="text-sm text-muted break-words">{{ t(app.type_id) }}</p>
                  </div>
                </div>
                <BaseButton
                  size="sm"
                  variant="secondary"
                  :loading="busy === app.id"
                  :disabled="!!busy"
                  @click="add(app)"
                  >{{ t('Add to space') }}</BaseButton
                >
              </li>
            </ul>
          </template>
        </div>
      </template>
    </template>
  </BaseModal>
</template>
