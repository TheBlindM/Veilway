<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  currentWorkspace,
  personalWorkspace,
  refreshWorkspaces,
  workspaceState,
} from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { api, type SshTarget } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import CredentialsCard from './CredentialsCard.vue'
const credentialWorkspace = computed(() =>
  authState.mode === 'local' ? personalWorkspace.value : currentWorkspace.value,
)
const targets = ref<SshTarget[]>([])
let generation = 0
watch(
  credentialWorkspace,
  async (workspace) => {
    const version = ++generation
    targets.value = []
    if (!workspace) return
    try {
      const result = await api.listSshTargets(workspace.slug)
      if (version === generation) targets.value = result
    } catch {
      /* credential list remains independently available */
    }
  },
  { immediate: true },
)
const linked = computed(() =>
  Object.fromEntries(targets.value.map((target) => [target.id, target])),
)
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('My credentials')"
      :description="t('Store and reuse credentials across your applications.')"
    />
    <BaseSkeleton v-if="workspaceState.loading" class="base-card p-6" :label="t('Loading…')" />
    <BaseFeedback v-else-if="workspaceState.error" tone="danger">
      {{ t(workspaceState.error) }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="refreshWorkspaces">{{
          t('Try again')
        }}</BaseButton>
      </template>
    </BaseFeedback>
    <template v-else-if="credentialWorkspace"
      ><CredentialsCard
        :key="credentialWorkspace.slug"
        :slug="credentialWorkspace.slug"
        :heading="false"
      />
      <section v-if="targets.length" class="mt-6 rounded-xl border border-line bg-surface-1 p-5">
        <h2 class="mb-4 text-sm font-semibold">{{ t('Application credential bindings') }}</h2>
        <ul class="divide-y divide-line">
          <li
            v-for="target in linked"
            :key="target.id"
            class="flex flex-wrap justify-between gap-2 py-3 text-xs"
          >
            <RouterLink
              :to="{ path: '/applications', query: { application: target.id } }"
              class="font-semibold text-accent"
              >{{ target.name }} ↗</RouterLink
            ><code class="break-all text-muted">{{ target.credential_ref }}</code>
          </li>
        </ul>
      </section></template
    >
    <EmptyState v-else icon="key" :title="t('No workspace yet')">
      <RouterLink to="/workspaces" class="console-action-link">{{ t('Shared spaces') }}</RouterLink>
    </EmptyState>
  </div>
</template>
