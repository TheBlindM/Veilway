<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  canEditScope,
  currentWorkspace,
  personalWorkspace,
  refreshWorkspaces,
  workspaceState,
} from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { api, type SshTarget } from '../../lib/api'
import { t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import ApplicationIcon from '../applications/ApplicationIcon.vue'
import CredentialsCard from './CredentialsCard.vue'

const credentialWorkspace = computed(() =>
  authState.mode === 'local' ? personalWorkspace.value : currentWorkspace.value,
)
const canEditWorkspace = computed(() => canEditScope(credentialWorkspace.value))
const cardRef = ref<InstanceType<typeof CredentialsCard> | null>(null)
const targets = ref<SshTarget[]>([])
let generation = 0

async function loadTargets() {
  const workspace = credentialWorkspace.value
  const version = ++generation
  targets.value = []
  if (!workspace) return
  try {
    const result = await api.listSshTargets(workspace.slug)
    if (version === generation) targets.value = result
  } catch {
    /* credential list remains independently available */
  }
}

watch(
  credentialWorkspace,
  () => {
    void loadTargets()
  },
  { immediate: true },
)

const linkedTargets = computed(() =>
  Object.values(Object.fromEntries(targets.value.map((t) => [t.id, t]))),
)

function formatCredentialRef(refValue: string): string {
  if (refValue.startsWith('cred_')) {
    return `cred_${shortId(refValue.slice(5))}`
  }
  return shortId(refValue)
}

function refreshAll() {
  void cardRef.value?.reload()
  void loadTargets()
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
        @changed="loadTargets"
      />
      <section v-if="linkedTargets.length" class="catalog-table mt-6 overflow-hidden">
        <header class="border-b border-line bg-surface-2/45 px-5 py-3">
          <h2 class="text-xs font-semibold text-muted">
            {{ t('Application credential bindings') }}
          </h2>
        </header>
        <ul class="divide-y divide-line">
          <li
            v-for="target in linkedTargets"
            :key="target.id"
            class="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs"
          >
            <RouterLink
              :to="{ path: '/applications', query: { application: target.id } }"
              class="inline-flex items-center gap-2.5 font-semibold text-ink transition-colors hover:text-accent"
            >
              <ApplicationIcon type-id="ssh" compact />
              <span>{{ target.name }}</span>
              <span aria-hidden="true" class="text-muted">↗</span>
            </RouterLink>
            <code
              class="rounded-md border border-line/80 bg-surface-2/70 px-2 py-0.5 font-mono text-xs text-muted"
              :title="target.credential_ref"
            >
              {{ formatCredentialRef(target.credential_ref) }}
            </code>
          </li>
        </ul>
      </section>
    </template>
    <EmptyState v-else icon="key" :title="t('No shared spaces yet')">
      <RouterLink to="/workspaces" class="console-action-link">{{ t('Shared spaces') }}</RouterLink>
    </EmptyState>
  </div>
</template>
