<script setup lang="ts">
import { computed, defineAsyncComponent, onBeforeUnmount, ref, watch } from 'vue'
import { personalWorkspace, refreshWorkspaces, workspaceState } from '../../app/workspace'
import { api, ApiError, type ApplicationDetail, type JumpAsset } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import ApplicationModal from '../applications/ApplicationModal.vue'
import JumpAssetList from './JumpAssetList.vue'

const SshMenuDialog = defineAsyncComponent(() => import('./SshMenuDialog.vue'))
const props = defineProps<{ id: string }>()
const app = ref<ApplicationDetail>()
const editing = ref(false)
watch(editing, (open) => {
  if (!open && app.value) void load()
})
const terminal = ref<{ asset?: JumpAsset }>()
const refresh = ref(0)
const error = ref('')
const user = computed(() => (authState.mode === 'local' ? authState.user?.id : undefined))
const ready = computed(() => {
  const application = app.value
  return Boolean(
    application?.policy.enabled &&
    application.connection_state.state === 'connected' &&
    application.connection_state.checked_config_version === application.config_version,
  )
})
let generation = 0
async function load() {
  const version = ++generation
  const workspace = personalWorkspace.value
  const id = props.id
  error.value = ''
  if (!workspace || !user.value) return
  try {
    const detail = await api.getApplication(workspace.slug, id)
    if (version !== generation) return
    if (
      detail.id !== id ||
      detail.owner_user_id !== user.value ||
      detail.type_id !== 'ssh-tunnel' ||
      detail.config.profile !== 'jumpserver' ||
      (detail.config.jumpserver as { mode?: string })?.mode !== 'inventory'
    )
      throw new Error()
    app.value = detail
    refresh.value++
  } catch (cause) {
    if (version !== generation) return
    app.value = undefined
    error.value = cause instanceof ApiError ? cause.message : t('Failed to load application.')
  }
}
watch(
  [() => props.id, () => personalWorkspace.value?.slug, user],
  () => {
    app.value = undefined
    terminal.value = undefined
    editing.value = false
    void load()
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  generation++
})
function closeTerminal() {
  if (terminal.value?.asset) refresh.value++
  terminal.value = undefined
}
</script>
<template>
  <div class="page-container">
    <nav class="mb-4 flex items-center gap-2 text-xs text-muted" :aria-label="t('Applications')">
      <RouterLink class="hover:text-accent" to="/applications">{{ t('Applications') }}</RouterLink>
      <BaseIcon name="chevron" :size="13" />JumpServer
    </nav>
    <BaseFeedback v-if="!user" tone="warning">{{
      t('SSH verification requires a local account.')
    }}</BaseFeedback>
    <BaseFeedback
      v-else-if="error || workspaceState.error"
      tone="danger"
      :diagnostic="error || workspaceState.error"
    >
      <template #actions>
        <BaseButton
          variant="secondary"
          size="sm"
          @click="workspaceState.error ? refreshWorkspaces() : load()"
          >{{ t('Try again') }}</BaseButton
        >
      </template>
    </BaseFeedback>
    <BaseSkeleton v-else-if="!personalWorkspace || !app" />
    <template v-else>
      <BasePageHeader
        :title="app.name"
        :description="app.config.user + '@' + app.config.host + ':' + app.config.port"
        class="[overflow-wrap:anywhere]"
      >
        <template #actions>
          <BaseButton
            variant="ghost"
            @click="
              $router.push({
                path: '/activity',
                query: { scope: personalWorkspace.slug, application: app.id },
              })
            "
          >
            <BaseIcon name="activity" :size="16" />{{ t('Access history') }}
          </BaseButton>
          <BaseButton variant="secondary" @click="editing = true"
            ><BaseIcon name="settings" :size="16" />{{ t('Connection settings') }}</BaseButton
          >
          <BaseButton :disabled="!ready" @click="terminal = {}"
            ><BaseIcon name="terminal" :size="16" />{{ t('Open terminal') }}</BaseButton
          >
        </template>
      </BasePageHeader>
      <BaseFeedback v-if="!ready" class="mb-4" tone="warning">{{
        t(
          'Enable the application and verify the connection in connection settings to open a terminal.',
        )
      }}</BaseFeedback>
      <JumpAssetList
        :key="app.id + '/' + app.config_version"
        :application="app"
        :workspace-slug="personalWorkspace.slug"
        :ready="ready"
        :refresh="refresh"
        @open="terminal = { asset: $event }"
      />
      <ApplicationModal
        v-if="editing"
        v-model="editing"
        :workspace="personalWorkspace"
        :types="[]"
        :editing="app"
      />
      <SshMenuDialog
        v-if="terminal"
        :workspace-slug="personalWorkspace.slug"
        :application="{ id: app.id, name: app.name, jumpserver_mode: 'inventory' }"
        :asset="terminal.asset"
        @close="closeTerminal"
      />
    </template>
  </div>
</template>
