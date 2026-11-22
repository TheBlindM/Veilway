<script setup lang="ts">
import { useRouter } from 'vue-router'
import { currentWorkspace } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BaseCard from '../../components/base/BaseCard.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import NewApplicationPanel from './NewApplicationPanel.vue'
import type { ApplicationSaveOutcome } from './useApplications'

const router = useRouter()

function created(outcome: ApplicationSaveOutcome, applicationId: string) {
  void router.push({
    path: '/applications',
    query: { created: outcome, createdApplication: applicationId },
  })
}
function cancel() {
  void router.push('/applications')
}
</script>

<template>
  <div class="page-container">
    <RouterLink
      to="/applications"
      class="mb-4 inline-flex min-h-9 items-center gap-2 text-xs text-muted hover:text-accent"
      >{{ t('← Back to applications') }}</RouterLink
    >
    <BasePageHeader
      :title="t('New application')"
      :description="
        t('Save to {workspace}', {
          workspace:
            authState.mode === 'local'
              ? t('Personal')
              : (currentWorkspace?.display_name ?? t('Personal')),
        })
      "
    />
    <BaseCard class="max-w-3xl">
      <NewApplicationPanel @saved="created" @cancel="cancel" />
    </BaseCard>
  </div>
</template>
