<script setup lang="ts">
import { workspaceRoleLabel } from '../../lib/workspace-role'
import { t, formatDateTime } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import { computed, ref, watch } from 'vue'
import { api, describeApiError, type JoinPreview, type WorkspaceDiscovery } from '../../lib/api'
import { refreshWorkspaces } from '../../app/workspace'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import EmptyState from '../../components/base/EmptyState.vue'

const props = defineProps<{ modelValue: boolean }>()
const emit = defineEmits<{
  (e: 'update:modelValue', value: boolean): void
  (e: 'joined', slug: string): void
}>()

const open = computed({
  get: () => props.modelValue,
  set: (value: boolean) => emit('update:modelValue', value),
})

const tab = ref<'code' | 'search'>('code')
const code = ref('')
const preview = ref<JoinPreview>()
const previewCode = ref('')
const looking = ref(false)
const joining = ref(false)
const error = ref('')
const pendingNotice = ref('')

const search = ref('')
const workspaces = ref<WorkspaceDiscovery[]>([])
const loading = ref(false)
const busy = ref('')

const limitReached = computed(
  () =>
    !!preview.value &&
    preview.value.member_limit > 0 &&
    preview.value.member_count >= preview.value.member_limit,
)

watch(open, (value) => {
  if (!value) return
  tab.value = 'code'
  code.value = ''
  preview.value = undefined
  previewCode.value = ''
  looking.value = false
  joining.value = false
  error.value = ''
  pendingNotice.value = ''
  search.value = ''
  workspaces.value = []
})

watch(tab, (value) => {
  error.value = ''
  if (value === 'search' && workspaces.value.length === 0) void loadDiscovery()
})

let searchTimer: ReturnType<typeof setTimeout> | undefined
function onSearch() {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(loadDiscovery, 250)
}

async function loadDiscovery() {
  loading.value = true
  error.value = ''
  try {
    workspaces.value = await api.discoverWorkspaces(search.value)
  } catch (e) {
    error.value = describeApiError(e, 'Failed to load shared workspaces')
  } finally {
    loading.value = false
  }
}

async function lookup() {
  const value = code.value.trim().toLowerCase()
  if (!value || looking.value) return
  looking.value = true
  error.value = ''
  try {
    preview.value = await api.joinPreview(value)
    previewCode.value = value
  } catch (e) {
    preview.value = undefined
    error.value = describeApiError(e, 'This invitation code is invalid or has expired.')
  } finally {
    looking.value = false
  }
}

function backToCode() {
  preview.value = undefined
  previewCode.value = ''
  error.value = ''
}

async function afterJoin(status: 'member' | 'pending', name: string, slug: string) {
  await refreshWorkspaces()
  emit('joined', slug)
  if (status === 'pending') {
    pendingNotice.value = t(
      'Request sent to {name}. The owner must approve it before you can use the workspace.',
      { name },
    )
    preview.value = undefined
    code.value = ''
    return
  }
  open.value = false
}

async function joinPreviewed() {
  if (!preview.value || joining.value) return
  joining.value = true
  error.value = ''
  try {
    const result = await api.joinWorkspace(preview.value.workspace_slug, previewCode.value)
    await afterJoin(result.status, preview.value.display_name, preview.value.workspace_slug)
  } catch (e) {
    error.value = describeApiError(e, 'Could not join this workspace')
  } finally {
    joining.value = false
  }
}

async function joinFromList(item: WorkspaceDiscovery) {
  if (busy.value || item.requested) return
  busy.value = item.slug
  error.value = ''
  try {
    const result = await api.joinWorkspace(item.slug)
    await afterJoin(result.status, item.display_name, item.slug)
  } catch (e) {
    error.value = describeApiError(e, 'Could not join this workspace')
  } finally {
    busy.value = ''
  }
}
</script>

<template>
  <BaseModal v-model="open" size="lg" close-icon :title="t('Join a shared workspace')">
    <div class="space-y-5">
      <p v-if="error" role="alert" class="rounded-md bg-danger/10 p-3 text-xs text-danger">
        {{ t(error) }}
      </p>

      <div v-if="pendingNotice" class="space-y-3 py-2">
        <div class="flex items-start gap-3">
          <span class="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-ok/10 text-ok">
            <BaseIcon name="check" :size="17" />
          </span>
          <div>
            <h3 class="text-sm font-semibold text-ink">{{ t('Request sent') }}</h3>
            <p class="mt-1 text-xs leading-relaxed text-muted">{{ pendingNotice }}</p>
          </div>
        </div>
      </div>

      <template v-else>
        <div role="tablist" class="flex gap-2" :aria-label="t('Join a shared workspace')">
          <button
            type="button"
            role="tab"
            :aria-selected="tab === 'code'"
            class="rounded-lg px-4 py-2 text-sm font-medium transition"
            :class="
              tab === 'code'
                ? 'bg-accent-dim text-accent'
                : 'bg-surface-2 text-muted hover:text-ink'
            "
            @click="tab = 'code'"
          >
            {{ t('Enter invite code') }}
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="tab === 'search'"
            class="rounded-lg px-4 py-2 text-sm font-medium transition"
            :class="
              tab === 'search'
                ? 'bg-accent-dim text-accent'
                : 'bg-surface-2 text-muted hover:text-ink'
            "
            @click="tab = 'search'"
          >
            {{ t('Search workspaces') }}
          </button>
        </div>

        <section v-if="tab === 'code'" class="space-y-4">
          <template v-if="preview">
            <button
              type="button"
              class="inline-flex items-center gap-1 text-xs text-muted transition hover:text-ink"
              @click="backToCode"
            >
              <BaseIcon name="chevron" :size="13" class="rotate-180" />{{ t('Back') }}
            </button>
            <div class="rounded-lg border border-line bg-surface-1 p-4">
              <h3 class="break-words text-lg font-semibold text-ink">
                {{ preview.display_name }}
              </h3>
              <p class="mt-1 text-xs text-muted">
                {{ t('{count} members', { count: preview.member_count }) }}
                <span aria-hidden="true">·</span>
                {{ t('You join as {role}', { role: workspaceRoleLabel(preview.role) }) }}
              </p>
              <p v-if="preview.expires_at" class="mt-1 text-xs text-muted">
                {{ t('Link expires: {time}', { time: formatDateTime(preview.expires_at) }) }}
              </p>
              <p v-if="limitReached" class="mt-3 text-xs font-medium text-danger">
                {{ t('This workspace has reached its member limit.') }}
              </p>
            </div>
          </template>

          <template v-else>
            <BaseInput
              v-model="code"
              :label="t('Invite code')"
              :aria-label="t('Invite code')"
              :placeholder="t('Enter an invite code')"
              autocomplete="off"
              @keyup.enter="lookup"
            />
          </template>
        </section>

        <section v-else class="space-y-4">
          <div class="relative">
            <BaseIcon
              name="search"
              :size="16"
              class="pointer-events-none absolute left-3 top-3 text-muted"
            />
            <input
              v-model="search"
              type="search"
              :aria-label="t('Search shared workspaces')"
              :placeholder="t('Search by shared space name or ID')"
              class="base-input h-10 w-full rounded-lg border border-line bg-surface-1 pl-9 pr-3 text-sm text-ink placeholder-muted"
              @input="onSearch"
            />
          </div>

          <p v-if="loading" class="py-6 text-center text-xs text-muted">
            {{ t('Loading…') }}
          </p>
          <EmptyState
            v-else-if="workspaces.length === 0"
            :title="t('No shared workspaces found')"
          />
          <ul v-else class="divide-y divide-line rounded-lg border border-line bg-surface-1">
            <li
              v-for="workspace in workspaces"
              :key="workspace.slug"
              class="flex flex-wrap items-center justify-between gap-3 p-3"
            >
              <div class="min-w-0">
                <p class="truncate text-sm font-medium text-ink">{{ workspace.display_name }}</p>
                <p v-if="workspace.description" class="truncate text-[11px] text-muted">
                  {{ workspace.description }}
                </p>
                <p class="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-muted">
                  <span class="font-mono" :title="workspace.id">{{ shortId(workspace.id) }}</span>
                  <span aria-hidden="true">·</span>
                  <span>{{ t('{count} members', { count: workspace.member_count }) }}</span>
                  <BaseTag v-if="workspace.require_approval" tone="neutral">{{
                    t('Approval required')
                  }}</BaseTag>
                </p>
              </div>
              <BaseButton v-if="workspace.joined" size="sm" variant="secondary" disabled>{{
                t('Already joined')
              }}</BaseButton>
              <BaseButton v-else-if="workspace.requested" size="sm" variant="secondary" disabled>{{
                t('Requested')
              }}</BaseButton>
              <BaseButton
                v-else
                size="sm"
                :loading="busy === workspace.slug"
                @click="joinFromList(workspace)"
                >{{ workspace.require_approval ? t('Request to join') : t('Join') }}</BaseButton
              >
            </li>
          </ul>
        </section>
      </template>
    </div>

    <template #footer>
      <template v-if="pendingNotice">
        <BaseButton @click="open = false">{{ t('Close') }}</BaseButton>
      </template>
      <template v-else-if="tab === 'search'">
        <BaseButton variant="ghost" @click="open = false">{{ t('Cancel') }}</BaseButton>
      </template>
      <template v-else-if="preview">
        <BaseButton variant="ghost" @click="open = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton :loading="joining" :disabled="limitReached" @click="joinPreviewed">
          {{ preview.require_approval ? t('Request to join') : t('Join workspace') }}
        </BaseButton>
      </template>
      <template v-else>
        <BaseButton variant="ghost" @click="open = false">{{ t('Cancel') }}</BaseButton>
        <BaseButton :disabled="!code.trim()" :loading="looking" @click="lookup">{{
          t('View')
        }}</BaseButton>
      </template>
    </template>
  </BaseModal>
</template>
