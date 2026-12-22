<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  currentWorkspace,
  personalWorkspace,
  refreshWorkspaces,
  workspaceState,
} from '../../app/workspace'
import { api, ApiError, type Installation, type DeviceRuntimeSession } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { clientLabel } from '../../lib/audit-display'
import { t, formatDateTime } from '../../lib/i18n'
import { shortId } from '../../lib/principal'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import DeviceCard from './DeviceCard.vue'

const router = useRouter()
const deviceWorkspace = computed(() =>
  authState.mode === 'local' ? personalWorkspace.value : currentWorkspace.value,
)
const devices = ref<Installation[]>([]),
  sessions = ref<DeviceRuntimeSession[]>([]),
  memberNames = ref<Record<string, string>>({})
const quickPairCode = ref('')
const loading = ref(false),
  busy = ref(false),
  error = ref(''),
  listError = ref(''),
  revokeError = ref(''),
  notice = ref('')
const editing = ref<Installation>(),
  revoking = ref<Installation>()
const detailOpen = computed({
  get: () => Boolean(editing.value),
  set: (value) => {
    if (!value) {
      editing.value = undefined
      detailGeneration++
    }
  },
})
const revokeOpen = computed({
  get: () => Boolean(revoking.value),
  set: (value) => {
    if (!value) revoking.value = undefined
  },
})
let generation = 0,
  detailGeneration = 0
const deviceGroups = computed(() => {
  const active: Installation[] = []
  const history: Installation[] = []
  const now = Date.now() / 1000
  for (const device of devices.value) {
    if (device.status === 'revoked' || (device.expires_at !== null && device.expires_at <= now)) {
      history.push(device)
    } else {
      active.push(device)
    }
  }
  return { active, history }
})
function canRevoke(device: Installation) {
  return authState.mode !== 'local' || device.owner_user_id === authState.user?.subject
}
const time = (value: number | null) =>
  value === null ? t('Never') : formatDateTime(new Date(value * 1000).toISOString())

function submitQuickPair() {
  const cleaned = quickPairCode.value.trim().toUpperCase()
  if (!cleaned) {
    void router.push('/device')
    return
  }
  quickPairCode.value = ''
  void router.push({ path: '/device', hash: `#code=${cleaned}` })
}

async function load() {
  const workspace = deviceWorkspace.value,
    version = ++generation
  listError.value = ''
  if (!workspace) {
    loading.value = false
    return
  }
  loading.value = true
  try {
    const [value, members] = await Promise.all([
      api.listInstallations(workspace.slug),
      // A missing roster should not hide the device list itself.
      api.listWorkspaceMembers(workspace.slug).catch(() => []),
    ])
    if (version !== generation) return
    devices.value = value
    memberNames.value = Object.fromEntries(members.map((m) => [m.user.id, m.user.display_name]))
  } catch (cause) {
    if (version === generation)
      listError.value = cause instanceof ApiError ? cause.message : 'Unable to load devices.'
  } finally {
    if (version === generation) loading.value = false
  }
}
watch(
  deviceWorkspace,
  () => {
    detailGeneration++
    editing.value = undefined
    revoking.value = undefined
    sessions.value = []
    devices.value = []
    error.value = ''
    revokeError.value = ''
    busy.value = false
    notice.value = ''
    void load()
  },
  { immediate: true, flush: 'sync' },
)
onBeforeUnmount(() => {
  generation++
  detailGeneration++
})
async function manage(device: Installation) {
  if (busy.value) return
  const workspace = deviceWorkspace.value
  if (!workspace) return
  const version = ++detailGeneration
  editing.value = undefined
  busy.value = true
  error.value = ''
  try {
    const runs = await api.listInstallationSessions(workspace.slug, device.id)
    if (version !== detailGeneration) return
    sessions.value = runs
    editing.value = device
  } catch (cause) {
    if (version === detailGeneration)
      error.value = cause instanceof ApiError ? cause.message : 'Unable to load device access.'
  } finally {
    if (version === detailGeneration) busy.value = false
  }
}
async function revoke() {
  const device = revoking.value,
    workspace = deviceWorkspace.value
  if (!device || !workspace || busy.value) return
  const version = generation
  busy.value = true
  revokeError.value = ''
  try {
    const updated = await api.revokeInstallation(workspace.slug, device.id)
    if (version !== generation) return
    devices.value = devices.value.map((d) => (d.id === updated.id ? updated : d))
    revoking.value = undefined
    notice.value = 'Device revoked. Existing tokens can no longer access resources.'
  } catch (cause) {
    if (version === generation)
      revokeError.value =
        cause instanceof ApiError ? cause.message : 'Unable to revoke this device.'
  } finally {
    if (version === generation) busy.value = false
  }
}
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Devices')"
      :description="t('Review registered devices and their recent Agent sessions.')"
    >
      <template #actions>
        <BaseButton
          v-if="deviceWorkspace"
          variant="secondary"
          :disabled="busy"
          :loading="loading"
          @click="load"
        >
          <BaseIcon name="refresh" :size="16" />{{ t('Refresh') }}
        </BaseButton>
        <RouterLink to="/device" v-if="deviceWorkspace" class="console-action-link">
          <BaseIcon name="key" :size="16" />{{ t('Enter a pairing code') }}
        </RouterLink>
      </template>
    </BasePageHeader>

    <!-- Inline Quick-Pair Bar when devices exist (saves a full page hop) -->
    <form
      v-if="deviceWorkspace && devices.length && !loading"
      class="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface-1 px-5 py-3.5"
      @submit.prevent="submitQuickPair"
    >
      <div class="min-w-0">
        <p class="text-sm font-semibold text-ink">{{ t('Quick-approve a pairing request') }}</p>
        <p class="mt-0.5 text-xs text-muted">
          {{ t('Paste the 8-character pairing code shown in your Agent terminal.') }}
        </p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <input
          v-model="quickPairCode"
          type="text"
          maxlength="16"
          autocomplete="off"
          placeholder="ABCD-1234"
          :aria-label="t('Pairing code')"
          class="base-input h-9 w-36 rounded-lg border border-line bg-surface-2 px-3 font-mono text-sm tracking-wider"
        />
        <BaseButton type="submit" size="sm" :disabled="!quickPairCode.trim()">
          {{ t('Review request') }}
        </BaseButton>
      </div>
    </form>

    <BaseFeedback v-if="notice" class="mb-4">{{ t(notice) }}</BaseFeedback>
    <BaseFeedback v-if="error || listError || workspaceState.error" class="mb-4" tone="danger">
      {{ t(error || listError || workspaceState.error) }}
      <template v-if="listError || workspaceState.error" #actions>
        <BaseButton
          size="sm"
          variant="secondary"
          @click="workspaceState.error ? refreshWorkspaces() : load()"
          >{{ t('Try again') }}</BaseButton
        >
      </template>
    </BaseFeedback>
    <BaseSkeleton
      v-if="loading || workspaceState.loading"
      :lines="4"
      class="base-card max-w-2xl p-6"
      :label="t('Loading devices')"
    />
    <EmptyState
      v-else-if="!devices.length && !listError && !workspaceState.error"
      icon="shield"
      :title="t(deviceWorkspace ? 'No registered devices yet' : 'No shared spaces yet')"
      :hint="
        deviceWorkspace
          ? t('Copy the connection configuration, then approve the device request in your browser.')
          : undefined
      "
    >
      <RouterLink
        v-if="deviceWorkspace"
        to="/agents"
        class="console-action-link console-action-link--primary mt-2"
      >
        <BaseIcon name="terminal" :size="16" />{{ t('MCP configuration') }}
      </RouterLink>
    </EmptyState>
    <template v-if="!loading && !workspaceState.loading">
      <div v-if="deviceGroups.active.length" class="card-grid">
        <DeviceCard
          v-for="device in deviceGroups.active"
          :key="device.id"
          :device="device"
          :member-names="memberNames"
          :busy="busy"
          :can-revoke="canRevoke(device)"
          @details="manage(device)"
          @revoke="revoking = device"
        />
      </div>
      <EmptyState
        v-else-if="deviceGroups.history.length && !listError && !workspaceState.error"
        icon="shield"
        :title="t('No active devices')"
      />
      <details v-if="deviceGroups.history.length" class="console-disclosure mt-5 bg-surface-1">
        <summary>
          {{ t('Registration history ({count})', { count: deviceGroups.history.length }) }}
          <BaseIcon name="chevron" :size="14" class="disclosure-chevron" />
        </summary>
        <div class="disclosure-content">
          <div class="card-grid">
            <DeviceCard
              v-for="device in deviceGroups.history"
              :key="device.id"
              :device="device"
              :member-names="memberNames"
              :busy="busy"
              historical
              @details="manage(device)"
            />
          </div>
        </div>
      </details>
    </template>
    <BaseModal
      v-model="detailOpen"
      variant="drawer"
      :title="editing?.device_name || t('Device details')"
      :scroll-body="false"
    >
      <template v-if="editing"
        ><p v-if="error" role="alert" class="mb-4 shrink-0 text-sm text-danger">
          {{ t(error) }}
        </p>
        <p class="text-sm text-muted">
          {{
            t(
              authState.mode === 'local'
                ? 'This device can use your personal applications and the applications shared with your account.'
                : 'This device can use the applications in this space.',
            )
          }}
        </p>
        <section class="mt-5 flex min-h-0 flex-col">
          <h3 class="mb-3 shrink-0 text-sm font-semibold">{{ t('Agent sessions') }}</h3>
          <p v-if="!sessions.length" class="shrink-0 text-xs text-muted">
            {{ t('No Agent sessions yet') }}
          </p>
          <ul class="min-h-0 divide-y divide-line overflow-y-auto overscroll-contain pr-1.5">
            <li v-for="run in sessions" :key="run.id" class="py-3 text-xs">
              <strong>{{ clientLabel(run.client_type) || run.client_type }}</strong
              ><span class="float-right tabular-nums text-muted"
                >{{ t(run.ended_at === null ? 'Last activity' : 'Ended') }}
                {{ time(run.ended_at || run.last_seen_at) }}</span
              >
              <p class="mt-1 font-mono text-muted" :title="run.id">{{ shortId(run.id) }}</p>
            </li>
          </ul>
        </section></template
      >
      <template #footer
        ><BaseButton variant="secondary" :disabled="busy" @click="detailOpen = false">{{
          t('Close')
        }}</BaseButton></template
      >
    </BaseModal>
    <BaseModal
      v-model="revokeOpen"
      :title="t('Revoke this device?')"
      :dismissible="!busy"
      :description="
        t(
          'This immediately blocks existing tokens and future calls from this device. A new login requires explicit approval.',
        )
      "
    >
      <p class="text-sm font-semibold">{{ revoking?.device_name }}</p>
      <BaseFeedback v-if="revokeError" tone="danger" class="mt-4">{{
        t(revokeError)
      }}</BaseFeedback>
      <template #footer
        ><BaseButton variant="secondary" :disabled="busy" @click="revokeOpen = false">{{
          t('Cancel')
        }}</BaseButton
        ><BaseButton variant="danger" :loading="busy" @click="revoke">{{
          t('Revoke device')
        }}</BaseButton></template
      ></BaseModal
    >
  </div>
</template>
