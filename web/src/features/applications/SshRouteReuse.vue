<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref, useId, watch } from 'vue'
import {
  api,
  ApiError,
  type ApplicationDetail,
  type ApplicationSummary,
  type ConnectionRoute,
  type CredentialSummary,
} from '../../lib/api'
import {
  copySshApplicationRoute,
  endpointAddress,
  findInlineRouteBindings,
  isReusableSshApplication,
} from '../../lib/application-route'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import ConnectionPath from './ConnectionPath.vue'

const props = defineProps<{
  workspaceSlug: string
  excludeId?: string
  credentials: CredentialSummary[]
  target: { host: string; port: number } | null
  replacesRoute: boolean
}>()
const emit = defineEmits<{
  apply: [route: ConnectionRoute]
  promoted: [credentials: CredentialSummary[]]
}>()
const selectId = useId()
const loading = ref(false)
const loadingDetail = ref(false)
const error = ref('')
const candidates = ref<ApplicationSummary[]>([])
const selectedId = ref('')
const selected = ref<ApplicationDetail | null>(null)
const appliedName = ref('')
const promoteNames = reactive<Record<string, string>>({})
const promoting = ref(false)
const promoteError = ref('')
let generation = 0

const options = computed(() => candidates.value.map((app) => ({ value: app.id, label: app.name })))
const inlineBindings = computed(() =>
  selected.value ? findInlineRouteBindings(selected.value) : [],
)
watch(inlineBindings, (items) => {
  for (const key of Object.keys(promoteNames)) delete promoteNames[key]
  for (const item of items) {
    promoteNames[item.credentialId] = item.suggestedName
  }
  promoteError.value = ''
})
const preview = computed(() => {
  if (!selected.value || inlineBindings.value.length > 0) return null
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
    if (
      (detail.config.interactive_auth ?? 'off') !== 'off' ||
      (detail.config.profile ?? 'standard') !== 'standard'
    ) {
      error.value = t(
        'Choose an enabled SSH application with a current successful connection check.',
      )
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

async function promoteAndApply() {
  if (promoting.value || !selected.value || !inlineBindings.value.length) return
  promoteError.value = ''
  for (const item of inlineBindings.value) {
    if (!promoteNames[item.credentialId]?.trim()) {
      promoteError.value = t('Name is required.')
      return
    }
  }
  const request = generation
  const slug = props.workspaceSlug
  const source = selected.value
  promoting.value = true
  try {
    const promotedList: CredentialSummary[] = []
    for (const item of inlineBindings.value) {
      const created = await api.promoteCredential(slug, item.credentialId, {
        name: promoteNames[item.credentialId]!.trim(),
      })
      promotedList.push(created)
    }
    if (request !== generation) return
    emit('promoted', promotedList)
    const updatedBindings = Object.fromEntries(
      Object.entries(source.credential_bindings).map(([alias, binding]) => [
        alias,
        promotedList.some((cred) => `cred_${cred.id}` === binding.credential_ref)
          ? { ...binding, inline: false }
          : binding,
      ]),
    )
    const updatedSource: ApplicationDetail = { ...source, credential_bindings: updatedBindings }
    selected.value = updatedSource
    const mergedCredentials = [
      ...props.credentials.filter((c) => !promotedList.some((p) => p.id === c.id)),
      ...promotedList,
    ]
    const route = copySshApplicationRoute(updatedSource, mergedCredentials, props.target)
    const name = updatedSource.name
    emit('apply', structuredClone(route))
    dismissPreview()
    appliedName.value = name
  } catch (cause) {
    if (request !== generation) return
    if (cause instanceof ApiError && (cause.status === 409 || cause.code === 'CONFLICT')) {
      promoteError.value = t('A credential with this name already exists in this workspace.')
    } else {
      promoteError.value =
        cause instanceof Error ? t(cause.message) : t('Failed to create credential.')
    }
  } finally {
    if (request === generation) promoting.value = false
  }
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
    <div
      v-else-if="selected && inlineBindings.length"
      data-promote-route-panel
      class="grid gap-3 rounded-md border border-line bg-surface-1 p-3"
    >
      <p class="text-xs text-muted">
        {{
          t(
            '"{name}" uses an inline login credential. Convert it to a reusable credential to share this jump route.',
            { name: selected.name },
          )
        }}
      </p>
      <BaseInput
        v-for="item in inlineBindings"
        :key="item.credentialId"
        v-model="promoteNames[item.credentialId]"
        data-promote-route-name
        :label="t('Credential name')"
        :maxlength="80"
        :disabled="promoting"
        @keydown.enter.prevent="promoteAndApply"
      />
      <p v-if="promoteError" role="alert" class="text-xs text-danger">{{ promoteError }}</p>
      <div class="flex flex-wrap gap-2">
        <BaseButton
          type="button"
          size="sm"
          data-promote-route-apply
          :loading="promoting"
          @click="promoteAndApply"
        >
          {{ t('Convert to credential and use route') }}
        </BaseButton>
        <BaseButton
          type="button"
          size="sm"
          variant="ghost"
          :disabled="promoting"
          @click="dismissPreview"
        >
          {{ t('Cancel route selection') }}
        </BaseButton>
      </div>
    </div>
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
