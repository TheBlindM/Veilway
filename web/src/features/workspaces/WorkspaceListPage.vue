<script setup lang="ts">
import { workspaceRoleLabel } from '../../lib/workspace-role'
import { t, formatDateTime } from '../../lib/i18n'
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { authState } from '../../lib/auth-session'
import { api, ApiError } from '../../lib/api'
import { refreshWorkspaces as load, rememberWorkspace, workspaceState } from '../../app/workspace'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import JoinWorkspaceModal from './JoinWorkspaceModal.vue'

const router = useRouter()
const workspaces = computed(() =>
  workspaceState.workspaces.filter(
    (workspace) =>
      authState.mode !== 'local' ||
      workspace.slug !== `ws-${authState.user?.id || authState.user?.subject}`,
  ),
)
const loading = computed(() => workspaceState.loading)
const error = computed(() => workspaceState.error)
const query = ref('')
const filteredWorkspaces = computed(() => {
  const term = query.value.trim().toLowerCase()
  return workspaces.value.filter((workspace) =>
    `${workspace.display_name} ${workspace.slug}`.toLowerCase().includes(term),
  )
})

const showCreate = ref(false)
const showJoin = ref(false)
const customSlug = ref('')
const fallbackSlug = ref('')
const suggestedSlug = computed(() => {
  const normalized = displayName.value
    .trim()
    .toLowerCase()
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .replace(/[^a-z0-9]+/g, '-')
    .slice(0, 64)
    .replace(/^-|-$/g, '')
  return normalized || fallbackSlug.value
})

function openCreate() {
  createError.value = ''
  fallbackSlug.value ||= `space-${crypto.getRandomValues(new Uint32Array(1))[0].toString(36)}`
  showCreate.value = true
}
const displayName = ref('')
const creating = ref(false)
const createError = ref('')

async function create() {
  if (creating.value) return
  createError.value = ''
  creating.value = true
  try {
    const ws = await api.createWorkspace(
      customSlug.value.trim() || suggestedSlug.value,
      displayName.value.trim(),
    )
    rememberWorkspace(ws)
    showCreate.value = false
    customSlug.value = ''
    fallbackSlug.value = ''
    displayName.value = ''
    await router.push({ name: 'workspace-detail', params: { slug: ws.slug } })
  } catch (e) {
    createError.value =
      e instanceof ApiError ? `${e.code}: ${e.message}` : t('Unable to create the shared space.')
  } finally {
    creating.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Shared spaces')"
      :description="t('Keep applications together and share them with your team.')"
    >
      <template #actions>
        <BaseButton variant="secondary" @click="showJoin = true"
          ><BaseIcon name="users" :size="16" />{{ t('Join a shared space') }}</BaseButton
        >
        <BaseButton @click="openCreate"
          ><BaseIcon name="plus" :size="17" />{{ t('New shared space') }}</BaseButton
        >
      </template>
    </BasePageHeader>

    <div v-if="workspaces.length" class="mb-5 flex flex-wrap items-center justify-between gap-4">
      <div class="flex items-center gap-2.5">
        <h2 class="text-sm font-semibold text-ink">{{ t('All shared spaces') }}</h2>
        <span
          v-if="!loading && !error"
          class="rounded-md bg-surface-3 px-2 py-0.5 text-[11px] font-semibold text-muted"
          >{{ workspaces.length }}</span
        >
      </div>
      <div class="relative w-full sm:w-64">
        <BaseIcon
          name="search"
          :size="16"
          class="pointer-events-none absolute left-3 top-3 text-muted"
        />
        <input
          v-model="query"
          type="search"
          :aria-label="t('Search shared spaces')"
          :placeholder="t('Search shared spaces…')"
          class="base-input h-10 w-full rounded-lg border border-line bg-surface-1 pl-9 pr-3 text-sm text-ink placeholder-muted"
        />
      </div>
    </div>
    <div v-if="loading" class="tile-grid">
      <BaseSkeleton
        v-for="item in 3"
        :key="item"
        :label="t('Loading shared spaces')"
        class="base-card p-6"
        :lines="4"
      />
    </div>
    <BaseFeedback v-else-if="error" tone="danger">
      {{ t(error) }}
      <template #actions>
        <BaseButton size="sm" variant="secondary" @click="load">{{ t('Try again') }}</BaseButton>
      </template>
    </BaseFeedback>
    <EmptyState
      v-else-if="workspaces.length === 0"
      icon="layers"
      :title="t('No shared spaces yet')"
      :hint="t('Create a space for your team or join one with an invitation.')"
    />
    <EmptyState v-else-if="filteredWorkspaces.length === 0" :title="t('No matching shared spaces')"
      ><BaseButton variant="ghost" size="sm" class="mt-3" @click="query = ''">{{
        t('Clear search')
      }}</BaseButton></EmptyState
    >
    <ul v-else class="tile-grid">
      <li v-for="ws in filteredWorkspaces" :key="ws.id" class="min-w-0">
        <RouterLink :to="`/workspaces/${ws.slug}`" class="workspace-tile group" :title="ws.slug">
          <div class="flex items-start gap-3">
            <span class="resource-icon"><BaseIcon name="layers" :size="20" /></span>
            <div class="min-w-0 flex-1">
              <h3 class="card-title">{{ ws.display_name }}</h3>
              <p class="text-sm text-muted">
                {{
                  t(ws.member_count === 1 ? '1 member' : '{count} members', {
                    count: ws.member_count ?? 0,
                  })
                }}
                <span aria-hidden="true">·</span>
                {{
                  t(ws.application_count === 1 ? '1 application' : '{count} applications', {
                    count: ws.application_count ?? 0,
                  })
                }}
              </p>
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <BaseTag
                v-if="ws.role"
                :tone="
                  ws.role === 'owner' ? 'success' : ws.role === 'editor' ? 'warning' : 'neutral'
                "
              >
                {{ workspaceRoleLabel(ws.role) }}
              </BaseTag>
              <BaseIcon
                name="chevron"
                :size="16"
                class="mt-1 text-muted transition group-hover:text-accent"
              />
            </div>
          </div>
          <div
            class="mt-auto flex items-center justify-between gap-3 border-t border-line pt-4 info-meta"
          >
            <span class="flex min-w-0 items-center gap-1.5 text-muted">
              <BaseIcon name="activity" :size="13" />
              <span class="min-w-0">{{
                ws.last_activity_at
                  ? t('Last activity: {time}', { time: formatDateTime(ws.last_activity_at) })
                  : t('No activity yet')
              }}</span>
            </span>
          </div>
        </RouterLink>
      </li>
    </ul>

    <JoinWorkspaceModal v-model="showJoin" />

    <BaseModal v-model="showCreate" :title="t('Create shared space')" :dismissible="!creating">
      <form class="grid gap-5" @submit.prevent="create">
        <BaseInput
          v-model="displayName"
          :label="t('Display name')"
          placeholder="Payments Prod"
          :disabled="creating"
          required
        />
        <details class="console-disclosure">
          <summary>
            <BaseIcon name="settings" :size="16" />{{ t('Customize space URL') }}
            <BaseIcon name="chevron" :size="14" class="disclosure-chevron" />
          </summary>
          <div class="disclosure-content">
            <BaseInput
              v-model="customSlug"
              :label="t('Slug')"
              :placeholder="suggestedSlug"
              :disabled="creating"
              :hint="t('1-64 chars, lowercase letters, digits and dashes')"
            />
          </div>
        </details>
        <BaseFeedback v-if="createError" tone="danger">{{ t(createError) }}</BaseFeedback>
        <div class="flex justify-end gap-2 pt-2">
          <BaseButton variant="secondary" :disabled="creating" @click="showCreate = false">{{
            t('Cancel')
          }}</BaseButton
          ><BaseButton type="submit" :loading="creating">{{ t('Create') }}</BaseButton>
        </div>
      </form>
    </BaseModal>
  </div>
</template>
