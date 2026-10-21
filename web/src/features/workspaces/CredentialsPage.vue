<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { currentWorkspace, workspaceState } from '../../app/workspace'
import { api, type SshTarget } from '../../lib/api'
import { t } from '../../lib/i18n'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import CredentialsCard from './CredentialsCard.vue'
const targets = ref<SshTarget[]>([])
let generation = 0
watch(
  currentWorkspace,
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
      :title="t('Credentials')"
      :description="t('Reusable credentials for the current workspace.')"
    />
    <p v-if="workspaceState.loading" class="text-muted">{{ t('Loading…') }}</p>
    <template v-else-if="currentWorkspace"
      ><CredentialsCard :key="currentWorkspace.slug" :slug="currentWorkspace.slug" />
      <section class="mt-6 rounded-xl border border-line bg-surface-1 p-5">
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
        <p v-if="!targets.length" class="text-xs text-muted">{{ t('No applications yet') }}</p>
      </section></template
    >
    <p v-else class="text-muted">
      {{ t(workspaceState.error || 'Create a workspace in settings to get started.') }}
    </p>
  </div>
</template>
