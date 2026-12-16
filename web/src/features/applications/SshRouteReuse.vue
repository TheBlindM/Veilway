<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, useId, watch } from 'vue'
import {
  api,
  type ApplicationDetail,
  type ApplicationSummary,
  type ConnectionRoute,
  type CredentialSummary,
} from '../../lib/api'
import {
  copySshApplicationRoute,
  endpointAddress,
  isReusableSshApplication,
} from '../../lib/application-route'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import ConnectionPath from './ConnectionPath.vue'

const props = defineProps<{
  workspaceSlug: string
  excludeId?: string
  credentials: CredentialSummary[]
  target: { host: string; port: number } | null
  replacesRoute: boolean
}>()
const emit = defineEmits<{ apply: [route: ConnectionRoute] }>()
const selectId = useId()
const loading = ref(false)
const loadingDetail = ref(false)
const error = ref('')
const candidates = ref<ApplicationSummary[]>([])
const selectedId = ref('')
const selected = ref<ApplicationDetail | null>(null)
const appliedName = ref('')
let generation = 0

const options = computed(() => candidates.value.map((app) => ({ value: app.id, label: app.name })))
const preview = computed(() => {
  if (!selected.value) return null
  try {
    return {
      route: copySshApplicationRoute(selected.value, props.credentials, props.target),
      error: '',
    }
  } catch (cause) {
    return {
      route: null,
      error:
        cause instanceof Error ? t(cause.message) : t('Could not load this SSH configuration.'),
    }
  }
})

async function load() {
  const request = ++generation
  loading.value = true
  loadingDetail.value = false
  candidates.value = []
  selectedId.value = ''
  selected.value = null
  error.value = ''
  appliedName.value = ''
  try {
    const rows = await api.listApplications(props.workspaceSlug)
    if (request !== generation) return
    candidates.value = rows.filter(
      (app) => app.id !== props.excludeId && isReusableSshApplication(app),
    )
  } catch {
    if (request === generation) error.value = t('Could not load SSH applications. Try again.')
  } finally {
    if (request === generation) loading.value = false
  }
}
watch(() => [props.workspaceSlug, props.excludeId], load, { immediate: true })
onBeforeUnmount(() => {
  generation++
})

async function choose(id: string) {
  const candidate = candidates.value.find((app) => app.id === id)
  const request = ++generation
  selectedId.value = id
  selected.value = null
  loadingDetail.value = !!candidate
  error.value = ''
  appliedName.value = ''
  if (!candidate) return
  try {
    const detail = await api.getApplication(props.workspaceSlug, id)
    if (request !== generation) return
    if (detail.id !== candidate.id || detail.owner_user_id !== candidate.owner_user_id) {
      error.value = t('Could not load this SSH configuration.')
      return
    }
    selected.value = detail
  } catch {
    if (request === generation)
      error.value = t('Could not load this SSH configuration. Choose another application or retry.')
  } finally {
    if (request === generation) loadingDetail.value = false
  }
}
function dismissPreview() {
  void choose('')
  void nextTick(() => document.getElementById(selectId)?.focus({ preventScroll: true }))
}
function apply() {
  if (!preview.value?.route || !selected.value) return
  const name = selected.value.name
  emit('apply', structuredClone(preview.value.route))
  dismissPreview()
  appliedName.value = name
}
</script>

<template>
  <div data-reuse-ssh class="grid min-w-0 gap-2">
    <BaseSelect
      v-if="candidates.length"
      :id="selectId"
      :model-value="selectedId"
      :label="t('Use an existing SSH application')"
      :options="options"
      searchable
      @update:model-value="choose"
    />
    <p v-if="loading" role="status" class="text-xs text-muted">
      {{ t('Loading SSH applications…') }}
    </p>
    <BaseFeedback v-else-if="error" tone="danger">
      {{ error }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="selectedId ? choose(selectedId) : load()">
          {{ t('Try again') }}
        </BaseButton>
      </template>
    </BaseFeedback>
    <p v-else-if="!candidates.length" class="text-xs text-muted">
      {{ t('No checked SSH applications. You can add an SSH jump manually.') }}
    </p>
    <p v-if="loadingDetail" role="status" class="text-xs text-muted">
      {{ t('Loading route preview…') }}
    </p>
    <BaseFeedback v-else-if="preview?.error" tone="danger">{{ preview.error }}</BaseFeedback>
    <div v-else-if="preview?.route" class="grid gap-2 rounded-md border border-line p-3">
      <ConnectionPath
        :route="preview.route"
        :target="target ? endpointAddress(target) : undefined"
      />
      <p v-if="replacesRoute" class="text-xs text-muted">
        {{ t('This replaces the current proxy and SSH jumps.') }}
      </p>
      <div class="flex flex-wrap gap-2">
        <BaseButton type="button" size="sm" data-apply-ssh-route @click="apply">
          {{ t('Use this route') }}
        </BaseButton>
        <BaseButton type="button" size="sm" variant="ghost" @click="dismissPreview">
          {{ t('Cancel route selection') }}
        </BaseButton>
      </div>
    </div>
    <p v-if="appliedName" role="status" class="text-xs text-success">
      {{ t('Route copied from {name}. You can edit the jumps below.', { name: appliedName }) }}
    </p>
  </div>
</template>
