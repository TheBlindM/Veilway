<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import { ApiError, type ApplicationGroupSummary } from '../../lib/api'
import { t } from '../../lib/i18n'
import EffectiveRulesSummary from './EffectiveRulesSummary.vue'
import {
  experimentalApprovalApi,
  type FolderGuardSettings,
  type FolderGuardView,
  type PermissionTemplate,
} from './api'

const open = defineModel<boolean>({ required: true })
const props = defineProps<{ workspaceSlug: string; group: ApplicationGroupSummary }>()
const loading = ref(false)
const saving = ref(false)
const saved = ref(false)
const error = ref('')
const conflict = ref(false)
const confirmed = ref(false)
const view = ref<FolderGuardView | null>(null)
const draft = ref<FolderGuardSettings>({ bindings: {} })
const templates = ref<PermissionTemplate[]>([])
const family = ref('shell')
const families = computed(() =>
  [
    { value: 'shell', label: t('Controlled shell') },
    { value: 'fixed', label: t('Fixed SSH') },
    { value: 'sql', label: 'SQL (MySQL / PostgreSQL)' },
    { value: 'redis', label: 'Redis' },
    { value: 'http', label: 'HTTP' },
  ].map((option) => ({
    ...option,
    tag: draft.value.bindings[option.value]
      ? t('This folder')
      : view.value?.effective[option.value]?.sources.some((s) => s.group_id !== props.group.id)
        ? t('Inherited')
        : undefined,
  })),
)
const binding = computed(() => draft.value.bindings[family.value])
const effective = computed(() => view.value?.effective[family.value])
const matching = computed(() => templates.value.filter((tpl) => tpl.family === family.value))
const selected = computed(() =>
  binding.value ? binding.value.template_id + '@' + binding.value.version : '',
)
const templateOptions = computed(() => [
  { value: '', label: t('Inherit parent rules only') },
  ...matching.value.map((tpl) => ({
    value: tpl.id + '@' + tpl.version,
    label: tpl.name + ' · v' + tpl.version,
  })),
])

function selectTemplate(key: string) {
  const tpl = matching.value.find((tpl) => tpl.id + '@' + tpl.version === key)
  if (tpl) {
    draft.value.bindings[family.value] = {
      template_id: tpl.id,
      version: tpl.version,
      follow_latest: false,
    }
  } else {
    delete draft.value.bindings[family.value]
  }
}

const changed = computed(
  () => view.value && JSON.stringify(view.value.bindings) !== JSON.stringify(draft.value.bindings),
)
watch(
  draft,
  () => {
    confirmed.value = false
    saved.value = false
  },
  { deep: true, flush: 'sync' },
)

function setView(result: FolderGuardView) {
  view.value = result
  draft.value = structuredClone({ bindings: result.bindings })
}

async function load() {
  loading.value = true
  error.value = ''
  saved.value = false
  view.value = null
  conflict.value = false
  try {
    const [result, catalog] = await Promise.all([
      experimentalApprovalApi.folderTemplates(props.workspaceSlug, props.group.id),
      experimentalApprovalApi.listTemplates(),
    ])
    templates.value = catalog.templates
    setView(result)
    family.value = Object.keys(result.effective)[0] ?? 'shell'
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : t('Failed to load folder permissions.')
  } finally {
    loading.value = false
  }
}

async function save() {
  if (!changed.value || !confirmed.value || !view.value || saving.value || conflict.value) return
  error.value = ''
  saving.value = true
  try {
    const result = await experimentalApprovalApi.updateFolderTemplates(
      props.workspaceSlug,
      props.group.id,
      {
        ...draft.value,
        expected_revision: view.value.revision,
      },
    )
    setView(result)
    saved.value = true
  } catch (e) {
    conflict.value = e instanceof ApiError && e.status === 409
    error.value = e instanceof ApiError ? e.message : t('Failed to update folder permissions.')
  } finally {
    saving.value = false
  }
}
onMounted(load)
</script>

<template>
  <BaseModal
    v-model="open"
    :title="t('Folder permissions (Beta)')"
    size="2xl"
    :dismissible="!saving"
  >
    <div class="grid min-w-0 gap-4">
      <div class="grid min-w-0 gap-1">
        <h3 class="break-all text-sm font-semibold">{{ group.path || group.name }}</h3>
        <p class="text-xs text-muted">
          {{
            t(
              'Guarded applications inherit all parent rules. A folder template adds restrictions for its protocol. Denials take priority over approvals.',
            )
          }}
        </p>
      </div>
      <p v-if="loading" role="status" class="text-sm text-muted">{{ t('Loading…') }}</p>
      <fieldset v-if="view" class="grid min-w-0 gap-3" :disabled="saving || conflict">
        <div class="grid min-w-0 gap-3 sm:grid-cols-[2fr_3fr]">
          <BaseSelect
            v-model="family"
            :options="families"
            data-folder-family
            :label="t('Protocol family')"
            hide-trigger-tag
          />
          <BaseSelect
            :model-value="selected"
            data-folder-template
            :options="templateOptions"
            :label="t('Template for this folder')"
            @update:model-value="selectTemplate"
          />
        </div>
        <div v-if="binding" class="flex flex-wrap items-center justify-between gap-2">
          <BaseSwitch
            v-model="binding.follow_latest"
            :label="t('Follow latest template version automatically')"
          />
          <BaseButton size="sm" variant="ghost" data-inherit-template @click="selectTemplate('')">{{
            t('Restore inheritance')
          }}</BaseButton>
        </div>
        <section class="grid min-w-0 gap-2 rounded-lg bg-surface-2 p-3">
          <h4 class="text-xs font-semibold">{{ t('Currently effective rules') }}</h4>
          <EffectiveRulesSummary v-if="effective" :group-id="group.id" :effective="effective" />
          <p v-else class="text-xs text-muted">
            {{ t('No folder template applies to this protocol.') }}
          </p>
        </section>
        <label v-if="changed" class="flex items-start gap-2 text-xs text-ink">
          <input v-model="confirmed" type="checkbox" data-confirm-folder-policy class="mt-0.5" />
          <span>
            {{
              t(
                'Apply to this folder and its subfolders. Replacing or removing a template can relax restrictions. Affected connections may close.',
              )
            }}
          </span>
        </label>
      </fieldset>
      <BaseFeedback v-if="saved" tone="success">{{ t('Folder permissions saved.') }}</BaseFeedback>
      <p v-if="error" role="alert" class="text-sm text-danger">{{ t(error) }}</p>
      <div class="flex flex-wrap justify-end gap-2">
        <BaseButton variant="ghost" :disabled="saving" @click="open = false">{{
          t(changed ? 'Cancel' : 'Done')
        }}</BaseButton>
        <BaseButton
          v-if="conflict || (!view && error)"
          data-reload-folder-policy
          :loading="loading"
          @click="load"
          >{{ t('Reload') }}</BaseButton
        >
        <BaseButton
          v-else
          :disabled="!changed || !confirmed"
          :loading="saving"
          data-save-folder-policy
          @click="save"
          >{{ t('Save changes') }}</BaseButton
        >
      </div>
    </div>
  </BaseModal>
</template>
