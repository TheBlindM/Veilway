<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { currentWorkspace, workspaceState } from '../../app/workspace'
import {
  api,
  ApiError,
  type Installation,
  type ApplicationSummary,
  type DeviceRuntimeSession,
} from '../../lib/api'
import { t, formatDateTime } from '../../lib/i18n'
import { principalLabel, shortId } from '../../lib/principal'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseModal from '../../components/base/BaseModal.vue'
const route = useRoute()
const devices = ref<Installation[]>([]),
  applications = ref<ApplicationSummary[]>([]),
  sessions = ref<DeviceRuntimeSession[]>([]),
  memberNames = ref<Record<string, string>>({})
const loading = ref(false),
  busy = ref(false),
  error = ref(''),
  notice = ref('')
const editing = ref<Installation>(),
  revoking = ref<Installation>(),
  selection = ref<string[]>([])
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
function expired(device: Installation) {
  return device.expires_at !== null && device.expires_at * 1000 <= Date.now()
}
function available(app: ApplicationSummary) {
  return (
    app.policy.enabled &&
    (app.type_id !== 'ssh' ||
      (app.console_state?.phase === 'ready' && app.console_state.check_status === 'passed'))
  )
}
function checkable(app: ApplicationSummary) {
  return (
    app.type_id !== 'ssh' ||
    (app.console_state?.phase === 'ready' && app.console_state.check_status === 'passed')
  )
}
const time = (value: number | null) =>
  value === null ? t('Never') : formatDateTime(new Date(value * 1000).toISOString())
async function load() {
  const workspace = currentWorkspace.value,
    version = ++generation
  devices.value = []
  error.value = ''
  if (!workspace) return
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
      error.value = cause instanceof ApiError ? cause.message : 'Unable to load devices.'
  } finally {
    if (version === generation) loading.value = false
  }
}
watch(
  currentWorkspace,
  () => {
    detailGeneration++
    editing.value = undefined
    revoking.value = undefined
    selection.value = []
    sessions.value = []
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
  const workspace = currentWorkspace.value
  if (!workspace) return
  const version = ++detailGeneration
  editing.value = undefined
  busy.value = true
  error.value = ''
  try {
    const [apps, ssh, runs] = await Promise.all([
      api.listApplications(workspace.slug),
      api.listSshConsoleApplications(workspace.slug),
      api.listInstallationSessions(workspace.slug, device.id),
    ])
    if (version !== detailGeneration) return
    applications.value = apps.map((app) => ({
      ...app,
      console_state: ssh.find((s) => s.id === app.id)?.console_state,
    }))
    sessions.value = runs
    selection.value = [...device.application_ids]
    if (
      typeof route.query.application === 'string' &&
      applications.value.some((app) => app.id === route.query.application && available(app)) &&
      !selection.value.includes(route.query.application)
    )
      selection.value.push(route.query.application)
    editing.value = device
  } catch (cause) {
    if (version === detailGeneration)
      error.value = cause instanceof ApiError ? cause.message : 'Unable to load device access.'
  } finally {
    if (version === detailGeneration) busy.value = false
  }
}
async function save() {
  const device = editing.value,
    workspace = currentWorkspace.value
  if (!device || !workspace || busy.value) return
  const version = detailGeneration
  busy.value = true
  error.value = ''
  try {
    const updated = await api.updateInstallationApplications(
      workspace.slug,
      device.id,
      device.version,
      [...selection.value],
    )
    if (version !== detailGeneration) return
    devices.value = devices.value.map((d) => (d.id === updated.id ? updated : d))
    editing.value = undefined
    notice.value = 'Device access saved. Its MCP configuration stays the same.'
  } catch (cause) {
    if (version === detailGeneration)
      error.value = cause instanceof ApiError ? cause.message : 'Unable to save device access.'
  } finally {
    if (version === detailGeneration) busy.value = false
  }
}
async function enable(app: ApplicationSummary) {
  const workspace = currentWorkspace.value
  if (!workspace || busy.value) return
  const version = detailGeneration
  busy.value = true
  error.value = ''
  try {
    await api.setApplicationPolicy(workspace.slug, app.id, { ...app.policy, enabled: true })
    if (version === detailGeneration) app.policy.enabled = true
  } catch (cause) {
    if (version === detailGeneration)
      error.value = cause instanceof ApiError ? cause.message : 'Unable to enable Agent operations.'
  } finally {
    if (version === detailGeneration) busy.value = false
  }
}
async function revoke() {
  const device = revoking.value,
    workspace = currentWorkspace.value
  if (!device || !workspace || busy.value) return
  const version = generation
  busy.value = true
  error.value = ''
  try {
    const updated = await api.revokeInstallation(workspace.slug, device.id)
    if (version !== generation) return
    devices.value = devices.value.map((d) => (d.id === updated.id ? updated : d))
    revoking.value = undefined
    notice.value = 'Device revoked. Existing tokens can no longer access resources.'
  } catch (cause) {
    if (version === generation)
      error.value = cause instanceof ApiError ? cause.message : 'Unable to revoke this device.'
  } finally {
    if (version === generation) busy.value = false
  }
}
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Devices')"
      :description="
        t('Each registered computer has an independent identity and application access.')
      "
      ><template #actions
        ><BaseButton variant="secondary" :disabled="busy" :loading="loading" @click="load">{{
          t('Refresh')
        }}</BaseButton
        ><RouterLink
          to="/agents"
          class="rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-on-accent"
          >{{ t('Connect Coding Agent') }}</RouterLink
        ></template
      ></BasePageHeader
    >
    <p v-if="error || workspaceState.error" role="alert" class="mb-4 text-sm text-danger">
      {{ t(error || workspaceState.error) }}
    </p>
    <p v-if="notice" role="status" class="mb-4 text-sm text-ok">{{ t(notice) }}</p>
    <p v-if="route.query.application" class="mb-4 text-sm text-muted">
      {{ t('Select a device to manage access to this application.') }}
    </p>
    <p v-if="loading" role="status">{{ t('Loading…') }}</p>
    <section
      v-else-if="!devices.length && !error && currentWorkspace"
      class="rounded-xl border border-line bg-surface-1 p-8"
    >
      <h2 class="font-semibold">{{ t('No registered devices yet') }}</h2>
      <p class="mt-2 text-sm text-muted">
        {{
          t('Copy the connection configuration, then approve the device request in your browser.')
        }}
      </p>
      <RouterLink to="/device" class="mt-5 inline-block text-sm text-accent">{{
        t('Enter a pairing code')
      }}</RouterLink>
    </section>
    <div class="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
      <article
        v-for="device in devices"
        :key="device.id"
        class="rounded-xl border border-line bg-surface-1 p-5"
      >
        <div class="flex justify-between gap-3">
          <div>
            <h2 class="font-semibold">{{ device.device_name }}</h2>
            <p class="mt-1 text-xs text-muted">{{ device.client_name }}</p>
          </div>
          <span
            class="text-xs"
            :class="device.status === 'revoked' || expired(device) ? 'text-danger' : 'text-ok'"
            >{{
              t(
                device.status === 'revoked'
                  ? 'Revoked'
                  : expired(device)
                    ? 'Expired'
                    : 'Registered',
              )
            }}</span
          >
        </div>
        <dl class="my-5 grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 text-xs">
          <dt class="text-muted">{{ t('Approved by') }}</dt>
          <dd class="truncate" :title="device.approved_by.subject">
            {{
              principalLabel(
                device.approved_by.issuer === 'veilway:bootstrap'
                  ? 'bootstrap'
                  : device.approved_by.subject,
                memberNames,
              )
            }}
          </dd>
          <dt class="text-muted">{{ t('Created') }}</dt>
          <dd>{{ time(device.created_at) }}</dd>
          <dt class="text-muted">{{ t('Last seen') }}</dt>
          <dd>{{ time(device.last_seen_at) }}</dd>
          <dt class="text-muted">{{ t('Access lifetime') }}</dt>
          <dd>{{ device.expires_at === null ? t('Until revoked') : time(device.expires_at) }}</dd>
          <dt class="text-muted">{{ t('Applications') }}</dt>
          <dd>{{ device.application_ids.length }}</dd>
        </dl>
        <p class="mb-4 flex items-center gap-1.5 text-[11px] text-muted">
          <span>{{ t('Device ID') }}</span>
          <code class="font-mono" :title="device.id">{{ shortId(device.id) }}</code>
        </p>
        <div class="flex gap-3">
          <BaseButton size="sm" variant="secondary" :disabled="busy" @click="manage(device)">{{
            t('Manage access')
          }}</BaseButton
          ><BaseButton
            v-if="device.status === 'active' && !expired(device)"
            size="sm"
            variant="ghost"
            :disabled="busy"
            @click="revoking = device"
            >{{ t('Revoke') }}</BaseButton
          >
        </div>
      </article>
    </div>
    <BaseModal v-model="detailOpen" :title="editing?.device_name || t('Manage access')" size="xl">
      <template v-if="editing"
        ><p v-if="error" role="alert" class="mb-4 text-sm text-danger">{{ t(error) }}</p>
        <p class="mb-4 text-xs text-muted">
          {{ t('Changes apply to later calls. No new MCP configuration is needed.') }}
        </p>
        <div class="space-y-2">
          <label
            v-for="app in applications"
            :key="app.id"
            class="flex items-center gap-3 rounded-lg border border-line p-3 text-sm"
            ><input
              v-model="selection"
              type="checkbox"
              :value="app.id"
              :disabled="
                busy ||
                editing.status !== 'active' ||
                expired(editing) ||
                (!available(app) && !selection.includes(app.id))
              "
            /><span class="flex-1"
              ><strong>{{ app.name }}</strong
              ><span class="mt-1 block text-xs text-muted">{{
                app.operations.join(' · ')
              }}</span></span
            ><BaseButton
              v-if="!app.policy.enabled && checkable(app)"
              size="sm"
              variant="secondary"
              :disabled="busy || editing.status !== 'active' || expired(editing)"
              @click.prevent="enable(app)"
              >{{ t('Enable Agent operations') }}</BaseButton
            ></label
          >
        </div>
        <section class="mt-6">
          <h3 class="mb-3 text-sm font-semibold">{{ t('Agent sessions') }}</h3>
          <p v-if="!sessions.length" class="text-xs text-muted">{{ t('No Agent sessions yet') }}</p>
          <ul class="divide-y divide-line">
            <li v-for="run in sessions" :key="run.id" class="py-3 text-xs">
              <strong>{{ run.client_type }}</strong
              ><span class="float-right text-muted"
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
        }}</BaseButton
        ><BaseButton
          v-if="editing?.status === 'active' && !expired(editing)"
          :loading="busy"
          @click="save"
          >{{ t('Save access') }}</BaseButton
        ></template
      >
    </BaseModal>
    <BaseModal
      v-model="revokeOpen"
      :title="t('Revoke this device?')"
      :description="
        t(
          'This immediately blocks existing tokens and future calls from this device. A new login requires explicit approval.',
        )
      "
      ><p class="text-sm">{{ revoking?.device_name }}</p>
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
