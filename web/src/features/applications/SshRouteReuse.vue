<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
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
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import ConnectionPath from './ConnectionPath.vue'

const props = defineProps<{
  workspaceSlug: string
  excludeId?: string
  credentials: CredentialSummary[]
  target: { host: string; port: number } | null
  replacesRoute: boolean
  singleJump?: boolean
}>()
const emit = defineEmits<{ apply: [route: ConnectionRoute] }>()
const open = ref(false)
const loading = ref(false)
const loadingDetail = ref(false)
const error = ref('')
const candidates = ref<ApplicationSummary[]>([])
const selectedId = ref('')
const selected = ref<ApplicationDetail | null>(null)
const appliedName = ref('')
const panel = ref<HTMLElement>()
let generation = 0
const options = computed(() => candidates.value.map((app) => ({ value: app.id, label: app.name })))
const preview = computed(() => {
  if (!selected.value) return null
  try {
    return {
      route: copySshApplicationRoute(
        selected.value,
        props.credentials,
        props.target,
        props.singleJump,
      ),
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
function reset() {
  generation++
  open.value = false
  loading.value = false
  loadingDetail.value = false
  candidates.value = []
  selectedId.value = ''
  selected.value = null
  error.value = ''
  appliedName.value = ''
}
watch(() => [props.workspaceSlug, props.excludeId], reset)
onBeforeUnmount(() => {
  generation++
})

async function load() {
  const request = ++generation
  open.value = true
  loading.value = true
  loadingDetail.value = false
  selectedId.value = ''
  selected.value = null
  error.value = ''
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
async function choose(id: string) {
  const candidate = candidates.value.find((app) => app.id === id)
  const request = ++generation
  selectedId.value = id
  selected.value = null
  error.value = ''
  if (!candidate) return
  loadingDetail.value = true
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
async function reveal() {
  const pending = load()
  const request = generation
  await nextTick()
  panel.value?.scrollIntoView?.({ block: 'nearest' })
  panel.value?.focus({ preventScroll: true })
  await pending
  if (request === generation)
    panel.value
      ?.querySelector<HTMLButtonElement>('[aria-haspopup="listbox"]')
      ?.focus({ preventScroll: true })
}
defineExpose({ reveal })
function apply() {
  if (!preview.value?.route || !selected.value) return
  emit('apply', structuredClone(preview.value.route))
  const name = selected.value.name
  reset()
  appliedName.value = name
}
</script>

<template>
  <div data-reuse-ssh class="grid min-w-0 gap-3">
    <BaseButton v-if="!open" variant="secondary" class="w-full justify-start" @click="load"
      ><BaseIcon name="copy" :size="15" />{{
        t(singleJump ? 'Fill from existing SSH application' : 'Use an existing SSH application')
      }}</BaseButton
    >
    <p v-if="appliedName" role="status" class="text-xs text-success">
      {{ t('Route copied from {name}. You can edit the jumps below.', { name: appliedName }) }}
    </p>
    <section
      v-if="open"
      ref="panel"
      tabindex="-1"
      class="grid min-w-0 gap-3 rounded-lg border border-accent/25 bg-accent/4 p-3"
      :aria-label="t('Reuse SSH connection settings')"
    >
      <div class="flex items-center justify-between gap-3">
        <p class="text-sm font-medium">{{ t('Reuse SSH connection settings') }}</p>
        <BaseButton
          size="sm"
          variant="ghost"
          :aria-label="t('Close route selection')"
          @click="reset"
          ><BaseIcon name="close" :size="15"
        /></BaseButton>
      </div>
      <p class="text-xs leading-relaxed text-muted">
        {{
          t(
            singleJump
              ? 'Copy the SSH host, credential binding and fingerprint into this jump.'
              : 'Copy its connection route and use the SSH host as the last jump. Later changes to the source application will not affect this route.',
          )
        }}
      </p>
      <p v-if="loading" role="status" class="text-sm text-muted">
        {{ t('Loading SSH applications…') }}
      </p>
      <BaseFeedback v-else-if="error" tone="danger"
        >{{ error
        }}<template #actions
          ><BaseButton
            size="sm"
            variant="secondary"
            @click="selectedId ? choose(selectedId) : load()"
            >{{ t('Try again') }}</BaseButton
          ></template
        ></BaseFeedback
      >
      <template v-if="!loading && candidates.length">
        <BaseSelect
          :model-value="selectedId"
          :label="t('SSH application to reuse')"
          :options="options"
          :hint="
            t('Only your enabled SSH applications with a successful connection check are listed.')
          "
          searchable
          @update:model-value="choose"
        />
        <p v-if="loadingDetail" role="status" class="text-sm text-muted">
          {{ t('Loading route preview…') }}
        </p>
        <BaseFeedback v-else-if="preview?.error" tone="danger">{{ preview.error }}</BaseFeedback>
        <template v-else-if="preview?.route">
          <ConnectionPath
            :route="preview.route"
            :target="target ? endpointAddress(target) : undefined"
            class="rounded-md border border-line bg-surface-1 p-3"
          />
          <p v-if="replacesRoute" class="text-xs text-muted">
            {{
              t(
                'Applying this route replaces the current proxy and SSH jumps. The target application stays the same.',
              )
            }}
          </p>
          <BaseButton data-apply-ssh-route class="w-full sm:w-fit" @click="apply">{{
            t(singleJump ? 'Use this SSH host' : 'Use this route')
          }}</BaseButton>
        </template>
      </template>
      <p v-else-if="!loading && !error" class="text-sm text-muted">
        {{
          t(
            'No reusable SSH applications yet. Save and check an SSH application first, or add the jumps below manually.',
          )
        }}
      </p>
    </section>
  </div>
</template>
