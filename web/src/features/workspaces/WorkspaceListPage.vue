<script setup lang="ts">
import { t, formatDateTime } from '../../lib/i18n'
import { computed, onMounted, ref } from 'vue'
import { api, ApiError, type Workspace } from '../../lib/api'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import EmptyState from '../../components/base/EmptyState.vue'

const workspaces = ref<Workspace[]>([])
const query = ref('')
const filteredWorkspaces = computed(() => {
  const term = query.value.trim().toLowerCase()
  return workspaces.value.filter((workspace) =>
    `${workspace.display_name} ${workspace.slug}`.toLowerCase().includes(term),
  )
})
const loading = ref(true)
const error = ref('')

const showCreate = ref(false)
const slug = ref('')
const displayName = ref('')
const creating = ref(false)
const createError = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    workspaces.value = await api.listWorkspaces()
  } catch (e) {
    error.value = e instanceof ApiError ? `${e.code}: ${e.message}` : 'failed to load workspaces'
  } finally {
    loading.value = false
  }
}

async function create() {
  if (creating.value) return
  createError.value = ''
  creating.value = true
  try {
    const ws = await api.createWorkspace(slug.value.trim(), displayName.value.trim())
    workspaces.value.push(ws)
    query.value = ''
    showCreate.value = false
    slug.value = ''
    displayName.value = ''
  } catch (e) {
    createError.value = e instanceof ApiError ? `${e.code}: ${e.message}` : 'create failed'
  } finally {
    creating.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Workspaces')"
      :description="t('A dedicated space for every agent, capability and connection.')"
      :eyebrow="t('Your control center')"
    >
      <template #actions
        ><BaseButton @click="showCreate = true"
          ><BaseIcon name="plus" :size="17" />{{ t('New workspace') }}</BaseButton
        ></template
      >
    </BasePageHeader>

    <section class="workspace-intro mb-8" :aria-label="t('Workspace isolation')">
      <div class="max-w-lg">
        <span
          class="mb-3 inline-flex items-center gap-1.5 rounded-full bg-accent-dim px-2.5 py-1 text-[10px] font-semibold text-accent"
          ><BaseIcon name="shield" :size="12" />{{ t('Scoped by design') }}</span
        >
        <h2 class="text-xl font-semibold tracking-tight text-ink">
          {{ t('Give your agents room to work.') }}
        </h2>
        <p class="mt-2 text-sm leading-relaxed text-muted">
          {{
            t(
              'Keep access, credentials and activity organized in isolated workspaces. You decide what each agent can do.',
            )
          }}
        </p>
      </div>
      <div class="access-diagram" aria-hidden="true">
        <span class="access-node"><BaseIcon name="layers" :size="23" /></span
        ><span class="access-line" /><span class="access-node central"
          ><BaseIcon name="shield" :size="32" /></span
        ><span class="access-line" /><span class="access-node"
          ><BaseIcon name="key" :size="23"
        /></span>
      </div>
    </section>

    <div class="mb-5 flex flex-wrap items-center justify-between gap-4">
      <div class="flex items-center gap-2.5">
        <h2 class="text-sm font-semibold text-ink">{{ t('All workspaces') }}</h2>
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
          :aria-label="t('Search workspaces')"
          :placeholder="t('Search workspaces…')"
          class="base-input h-10 w-full rounded-lg border border-line bg-surface-1 pl-9 pr-3 text-xs text-ink placeholder-muted"
        />
      </div>
    </div>
    <div v-if="loading" class="tile-grid">
      <BaseSkeleton
        v-for="item in 3"
        :key="item"
        :label="t('Loading workspaces')"
        class="base-card p-6"
        :lines="4"
      />
    </div>
    <div v-else-if="error" role="alert" class="base-card p-8 text-center">
      <p class="text-sm text-danger">{{ t(error) }}</p>
      <BaseButton variant="secondary" class="mt-4" @click="load"
        ><BaseIcon name="refresh" :size="16" />{{ t('Try again') }}</BaseButton
      >
    </div>
    <EmptyState
      v-else-if="workspaces.length === 0"
      class="!bg-surface-1 !py-16 border border-line"
      :title="t('No workspaces yet')"
      :hint="t('Create one to bind agents and grant capabilities.')"
    />
    <EmptyState
      v-else-if="filteredWorkspaces.length === 0"
      :title="t('No matching workspaces')"
      :hint="t('Try a different name or workspace slug.')"
      ><BaseButton variant="ghost" size="sm" class="mt-3" @click="query = ''">{{
        t('Clear search')
      }}</BaseButton></EmptyState
    >
    <ul v-else class="tile-grid">
      <li v-for="(ws, index) in filteredWorkspaces" :key="ws.id" class="min-w-0">
        <RouterLink
          :to="`/workspaces/${ws.slug}`"
          class="workspace-tile group"
          :title="ws.slug"
        >
          <div class="flex items-start justify-between">
            <span
              class="grid h-11 w-11 place-items-center rounded-xl text-accent"
              :class="index % 2 ? 'bg-surface-2' : 'bg-accent-dim'"
              ><BaseIcon name="layers" :size="23"
            /></span>
            <div class="flex items-center gap-2">
              <BaseTag
                v-if="ws.role"
                :tone="
                  ws.role === 'owner' ? 'success' : ws.role === 'editor' ? 'warning' : 'neutral'
                "
              >
                {{ t(ws.role) }}
              </BaseTag>
              <BaseIcon
                name="chevron"
                :size="16"
                class="mt-1 text-muted transition group-hover:text-accent"
              />
            </div>
          </div>
          <div class="min-w-0">
            <h3 class="break-words text-base font-semibold tracking-tight text-ink">
              {{ ws.display_name }}
            </h3>
            <!-- A generated slug says nothing about a workspace; counts and the
                 freshest audit event do. -->
            <p class="mt-1.5 text-[11px] text-muted">
              {{ t('{count} members', { count: ws.member_count ?? 0 }) }}
              <span aria-hidden="true">·</span>
              {{ t('{count} applications', { count: ws.application_count ?? 0 }) }}
            </p>
          </div>
          <div
            class="mt-auto flex items-center justify-between gap-3 border-t border-line pt-4 text-[11px]"
          >
            <span class="flex min-w-0 items-center gap-1.5 text-muted">
              <BaseIcon name="activity" :size="13" />
              <span class="truncate">{{
                ws.last_activity_at
                  ? t('Last activity: {time}', { time: formatDateTime(ws.last_activity_at) })
                  : t('No activity yet')
              }}</span>
            </span>
            <span class="shrink-0 font-semibold text-accent"
              >{{ t('Manage') }} <span aria-hidden="true">↗</span></span
            >
          </div>
        </RouterLink>
      </li>
    </ul>
    <p class="mt-6 flex items-center gap-2 text-xs leading-relaxed text-muted">
      <BaseIcon name="lock" :size="13" />{{
        t('Credentials stay behind the gateway, scoped to each workspace.')
      }}
    </p>

    <BaseModal
      v-model="showCreate"
      :title="t('Create workspace')"
      :description="t('Give your agents an isolated space with its own access policies.')"
    >
      <form class="grid gap-5" @submit.prevent="create">
        <BaseInput
          v-model="slug"
          :label="t('Slug')"
          placeholder="payments-prod"
          :hint="t('1-64 chars, lowercase letters, digits and dashes')"
          required
        />
        <BaseInput
          v-model="displayName"
          :label="t('Display name')"
          placeholder="Payments Prod"
          required
        />
        <p v-if="createError" role="alert" class="text-xs text-danger">{{ t(createError) }}</p>
        <div class="flex justify-end gap-2 pt-2">
          <BaseButton variant="ghost" @click="showCreate = false">{{ t('Cancel') }}</BaseButton
          ><BaseButton type="submit" :loading="creating">{{ t('Create') }}</BaseButton>
        </div>
      </form>
    </BaseModal>
  </div>
</template>
