<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  canEditScope,
  currentWorkspace,
  personalWorkspace,
  refreshWorkspaces,
  workspaceState,
} from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import CredentialsCard from './CredentialsCard.vue'

const credentialWorkspace = computed(() =>
  authState.mode === 'local' ? personalWorkspace.value : currentWorkspace.value,
)
const canEditWorkspace = computed(() => canEditScope(credentialWorkspace.value))
const cardRef = ref<InstanceType<typeof CredentialsCard> | null>(null)

function refreshAll() {
  void cardRef.value?.reload()
}
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('My credentials')"
      :description="t('Store and reuse credentials across your applications.')"
    >
      <template v-if="credentialWorkspace && !workspaceState.error" #actions>
        <BaseButton
          v-if="(cardRef?.credentialCount ?? 0) > 0"
          variant="secondary"
          :loading="cardRef?.loading"
          @click="refreshAll"
        >
          <BaseIcon v-if="!cardRef?.loading" name="refresh" :size="16" />{{ t('Refresh') }}
        </BaseButton>
        <BaseButton
          v-if="
            canEditWorkspace && ((cardRef?.credentialCount ?? 0) > 0 || Boolean(cardRef?.loadError))
          "
          @click="cardRef?.openCreateModal()"
        >
          <BaseIcon name="plus" :size="16" />{{ t('New credential') }}
        </BaseButton>
      </template>
    </BasePageHeader>

    <BaseSkeleton v-if="workspaceState.loading" class="base-card p-6" :label="t('Loading…')" />
    <BaseFeedback v-else-if="workspaceState.error" tone="danger">
      {{ t(workspaceState.error) }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="refreshWorkspaces">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <template v-else-if="credentialWorkspace">
      <CredentialsCard
        ref="cardRef"
        :key="credentialWorkspace.slug"
        :slug="credentialWorkspace.slug"
        :heading="false"
      />
    </template>
    <EmptyState v-else icon="key" :title="t('No shared spaces yet')">
      <RouterLink to="/workspaces" class="console-action-link">{{ t('Shared spaces') }}</RouterLink>
    </EmptyState>
  </div>
</template>
