<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type ApplicationShare,
  type ApplicationSummary,
  type Workspace,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'

const props = defineProps<{
  workspace: Workspace
  application: ApplicationSummary
}>()
const open = defineModel<boolean>({ default: false })
const emit = defineEmits<{ changed: [] }>()

const shares = ref<ApplicationShare[]>([])
const targets = ref<Workspace[]>([])
const selectedTarget = ref('')
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const autoTotpConfirmOpen = ref(false)
const pendingTargetSlug = ref('')

const pendingTargetName = computed(
  () =>
    targets.value.find((workspace) => workspace.slug === pendingTargetSlug.value)?.display_name ||
    pendingTargetSlug.value,
)

const targetOptions = computed(() =>
  targets.value
    .filter(
      (workspace) =>
        workspace.slug !== props.workspace.slug &&
        (workspace.role === 'owner' || workspace.role === 'editor') &&
        !shares.value.some((share) => share.workspace_id === workspace.id),
    )
    .map((workspace) => ({
      value: workspace.slug,
      label: workspace.display_name,
      description: shortId(workspace.id),
    })),
)
const workspaceNames = computed(
  () => new Map(targets.value.map((workspace) => [workspace.id, workspace.display_name])),
)
function workspaceName(id: string): string {
  return workspaceNames.value.get(id) || id
}
function workspaceSlug(id: string): string {
  return targets.value.find((workspace) => workspace.id === id)?.slug || ''
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [current, spaces] = await Promise.all([
      api.listApplicationShares(props.workspace.slug, props.application.id),
      api.listWorkspaces(),
    ])
    shares.value = current
    targets.value = spaces
  } catch (cause) {
    error.value =
      cause instanceof ApiError ? cause.message : t('Failed to load application shares.')
  } finally {
    loading.value = false
  }
}

watch(
  [open, () => props.application.id, () => props.workspace.slug],
  ([value]) => {
    if (!value) {
      autoTotpConfirmOpen.value = false
      pendingTargetSlug.value = ''
      return
    }
    selectedTarget.value = ''
    void load()
  },
  { immediate: true },
)

function isAutoTotpShareConfirmationError(cause: unknown): boolean {
  if (!(cause instanceof ApiError) || cause.status !== 409) return false
  const details = cause.details as { reason?: string } | undefined
  return details?.reason === 'auto_totp_share_confirmation_required'
}

async function share(confirmedAutoTotp = false) {
  const targetSlug = confirmedAutoTotp ? pendingTargetSlug.value : selectedTarget.value
  if (!targetSlug) {
    error.value = t('Choose a shared space.')
    return
  }
  busy.value = true
  error.value = ''
  try {
    await api.createApplicationShare(targetSlug, props.application.id, {
      confirm_auto_totp_share: confirmedAutoTotp || undefined,
    })
    autoTotpConfirmOpen.value = false
    pendingTargetSlug.value = ''
    selectedTarget.value = ''
    await load()
    emit('changed')
  } catch (cause) {
    if (!confirmedAutoTotp && isAutoTotpShareConfirmationError(cause)) {
      pendingTargetSlug.value = targetSlug
      autoTotpConfirmOpen.value = true
      return
    }
    error.value = cause instanceof ApiError ? cause.message : t('Failed to share the application.')
  } finally {
    busy.value = false
  }
}

async function unshare(share: ApplicationShare) {
  const slug = workspaceSlug(share.workspace_id)
  if (!slug) {
    error.value = t('This shared space is no longer available.')
    return
  }
  busy.value = true
  error.value = ''
  try {
    await api.deleteApplicationShare(slug, props.application.id, share.id)
    await load()
    emit('changed')
  } catch (cause) {
    error.value =
      cause instanceof ApiError ? cause.message : t('Failed to remove the application share.')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BaseModal v-model="open" :title="t('Share application')" size="2xl" close-icon>
    <div class="space-y-5">
      <div class="rounded-lg border border-line bg-surface-2 px-4 py-3">
        <p class="break-words text-sm font-semibold text-ink">{{ application.name }}</p>
        <p class="mt-1 text-xs text-muted">
          {{ t('Space members can use this application. Editors can update its configuration.') }}
        </p>
      </div>

      <p v-if="error" role="alert" class="rounded-lg bg-danger/10 p-3 text-sm text-danger">
        {{ error }}
      </p>
      <p v-if="loading" class="text-sm text-muted">{{ t('Loading…') }}</p>

      <section v-else class="space-y-3">
        <h3 class="text-sm font-medium text-ink">{{ t('Shared with') }}</h3>
        <p v-if="!shares.length" class="text-xs text-muted">{{ t('Not shared yet.') }}</p>
        <ul v-else class="divide-y divide-line rounded-lg border border-line">
          <li
            v-for="share in shares"
            :key="share.id"
            class="flex flex-wrap items-center justify-between gap-2 px-4 py-3"
          >
            <div class="min-w-0">
              <p class="truncate text-sm text-ink">{{ workspaceName(share.workspace_id) }}</p>
            </div>
            <BaseButton
              size="sm"
              variant="ghost"
              :disabled="busy || !workspaceSlug(share.workspace_id)"
              @click="unshare(share)"
              >{{ t('Remove') }}</BaseButton
            >
          </li>
        </ul>
      </section>

      <section class="space-y-3 rounded-lg border border-line p-4">
        <h3 class="text-sm font-medium text-ink">{{ t('Share with another space') }}</h3>
        <BaseSelect
          v-model="selectedTarget"
          :label="t('Shared space')"
          :options="targetOptions"
          :placeholder="t('Choose a shared space')"
        />
        <p v-if="!targetOptions.length" class="text-xs text-muted">
          {{ t('You need to be an owner or editor in another shared space.') }}
        </p>
        <div class="flex justify-end">
          <BaseButton :loading="busy" :disabled="!targetOptions.length" @click="share(false)">{{
            t('Share')
          }}</BaseButton>
        </div>
      </section>
    </div>
  </BaseModal>

  <BaseModal
    v-if="autoTotpConfirmOpen"
    v-model="autoTotpConfirmOpen"
    :title="t('Confirm automatic TOTP sharing')"
    :dismissible="!busy"
  >
    <div class="space-y-4">
      <p class="rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm text-ink">
        {{
          t(
            '"{app}" uses automatic TOTP verification. Sharing it allows members of "{space}" to open SSH sessions where the gateway automatically submits your TOTP codes on their behalf.',
            { app: application.name, space: pendingTargetName },
          )
        }}
      </p>
      <p class="text-xs text-muted">
        {{
          t(
            'Your TOTP setup key and current-code viewer remain restricted to you. Removing the share or disabling the credential revokes member access immediately.',
          )
        }}
      </p>
      <div class="flex justify-end gap-2 pt-1">
        <BaseButton
          type="button"
          variant="ghost"
          :disabled="busy"
          @click="autoTotpConfirmOpen = false"
        >
          {{ t('Cancel') }}
        </BaseButton>
        <BaseButton
          type="button"
          variant="danger"
          data-confirm-auto-totp-share
          :loading="busy"
          @click="share(true)"
        >
          {{ t('Confirm & share') }}
        </BaseButton>
      </div>
    </div>
  </BaseModal>
</template>
