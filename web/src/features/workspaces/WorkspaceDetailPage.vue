<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import { refreshWorkspaces, workspaceState } from '../../app/workspace'
import BaseButton from '../../components/base/BaseButton.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import ApplicationsPage from '../applications/ApplicationsPage.vue'
import WorkspaceSettingsModal from './WorkspaceSettingsModal.vue'

const props = defineProps<{ slug: string }>()

const workspace = computed(() =>
  workspaceState.workspaces.find((space) => space.slug === props.slug),
)
const showSharingModal = ref(false)
const copiedId = ref(false)
let copyTimer: ReturnType<typeof setTimeout> | undefined

async function copySpaceId(id: string) {
  try {
    await navigator.clipboard.writeText(id)
    copiedId.value = true
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copiedId.value = false
    }, 2000)
  } catch {
    copiedId.value = false
  }
}

onBeforeUnmount(() => {
  if (copyTimer) clearTimeout(copyTimer)
})
</script>

<template>
  <div class="page-container">
    <RouterLink
      to="/workspaces"
      class="mb-4 inline-flex min-h-9 items-center gap-2 text-xs text-muted hover:text-accent"
      >{{ t('← Shared spaces') }}</RouterLink
    >
    <BasePageHeader
      :title="workspace?.display_name || slug"
      :description="
        t('Everyone in this space can use its applications. Editors can add and update them.')
      "
    >
      <template v-if="workspace" #actions>
        <button
          type="button"
          class="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-line bg-surface-1 px-3 font-mono text-xs text-muted transition-colors hover:border-accent/50 hover:text-ink"
          :aria-label="t('Copy space ID')"
          :title="`${t('Space ID')}: ${workspace.id}`"
          @click="copySpaceId(workspace.id)"
        >
          <span class="font-sans text-muted">{{ t('Space ID') }}</span>
          <span class="text-ink">{{ shortId(workspace.id) }}</span>
          <BaseIcon
            :name="copiedId ? 'check' : 'copy'"
            :size="13"
            :class="{ 'text-ok': copiedId }"
          />
        </button>
        <BaseButton
          variant="secondary"
          class="inline-flex min-h-10 items-center gap-2"
          @click="showSharingModal = true"
        >
          <BaseIcon name="settings" :size="16" />{{ t('Space settings') }}
        </BaseButton>
        <RouterLink :to="`/workspaces/${slug}/usage`" class="console-action-link"
          ><BaseIcon name="activity" :size="16" />{{ t('View usage') }}
          <BaseIcon name="arrow" :size="15"
        /></RouterLink>
      </template>
    </BasePageHeader>

    <ApplicationsPage v-if="workspace" :key="slug" :workspace="workspace" embedded />
    <BaseSkeleton v-else-if="workspaceState.loading" class="base-card p-6" :lines="4" />
    <BaseFeedback v-else tone="danger">
      {{ t(workspaceState.error || 'Shared space unavailable.') }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="refreshWorkspaces">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <WorkspaceSettingsModal v-if="workspace" v-model="showSharingModal" :slug="slug" />
  </div>
</template>
