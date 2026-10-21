<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { workspaceState } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { api, ApiError, type ApplicationSummary, type DeviceEnrollment } from '../../lib/api'
import { t, formatDateTime } from '../../lib/i18n'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
const route = useRoute()
const code = ref(''),
  preview = ref<DeviceEnrollment>(),
  applications = ref<ApplicationSummary[]>([]),
  selected = ref<string[]>([]),
  ttl = ref('')
const busy = ref(false),
  error = ref(''),
  result = ref('')
let generation = 0
const canApprove = computed(
  () =>
    preview.value?.status === 'pending' &&
    selected.value.length > 0 &&
    !busy.value &&
    (!preview.value.requested_user_id ||
      preview.value.requested_user_id === authState.user?.subject),
)
const checked = computed(() =>
  applications.value.filter(
    (app) =>
      app.type_id !== 'ssh' ||
      (app.console_state?.phase === 'ready' && app.console_state?.check_status === 'passed'),
  ),
)
function clear() {
  generation++
  preview.value = undefined
  applications.value = []
  selected.value = []
  error.value = ''
  result.value = ''
  busy.value = false
  ttl.value = ''
}
watch(
  () => workspaceState.slug,
  (_, previous) => {
    if (previous) clear()
  },
)
onBeforeUnmount(() => {
  generation++
})
async function lookup() {
  if (busy.value) return
  clear()
  const version = generation
  busy.value = true
  try {
    const request = await api.lookupDeviceEnrollment(code.value.trim())
    if (version !== generation) return
    const [apps, ssh] = await Promise.all([
      api.listApplications(request.workspace_slug),
      api.listSshConsoleApplications(request.workspace_slug),
    ])
    if (version !== generation) return
    const ownWorkspace = workspaceState.workspaces.find((w) => w.slug === request.workspace_slug)
    const grants =
      authState.mode === 'local' && (request.reviewer_role ?? ownWorkspace?.role) !== 'owner'
        ? await api.listMemberApplications(request.workspace_slug, authState.user!.subject)
        : null
    const permitted = grants
      ? apps.filter((app) =>
          grants.some((grant) => grant.application_id === app.id && grant.operations.length > 0),
        )
      : apps
    applications.value = permitted.map((app) => ({
      ...app,
      console_state: ssh.find((s) => s.id === app.id)?.console_state,
    }))
    preview.value = request
  } catch (cause) {
    if (version === generation)
      error.value =
        cause instanceof ApiError ? cause.message : 'Unable to find this pairing request.'
  } finally {
    if (version === generation) busy.value = false
  }
}
async function decide(allow: boolean) {
  const request = preview.value
  if (!request || busy.value || (allow && !selected.value.length)) return
  const version = generation
  const ids = [...selected.value]
  busy.value = true
  error.value = ''
  try {
    const updated = allow
      ? await api.approveDeviceEnrollment(request.id, {
          expected_version: request.version,
          application_ids: ids,
          ...(ttl.value ? { ttl_days: Number(ttl.value) } : {}),
        })
      : await api.rejectDeviceEnrollment(request.id, request.version)
    if (version !== generation) return
    preview.value = updated
    result.value = allow
      ? 'Device approved. Return to your Coding Agent; it will finish registration automatically.'
      : 'Device request rejected.'
  } catch (cause) {
    if (version === generation)
      error.value =
        cause instanceof ApiError
          ? cause.message
          : 'Unable to update this device request. Review the pairing code again.'
  } finally {
    if (version === generation) busy.value = false
  }
}
async function enable(app: ApplicationSummary) {
  const request = preview.value
  if (!request || busy.value) return
  const version = generation
  busy.value = true
  error.value = ''
  try {
    await api.setApplicationPolicy(request.workspace_slug, app.id, { ...app.policy, enabled: true })
    if (version === generation) app.policy.enabled = true
  } catch (cause) {
    if (version === generation)
      error.value = cause instanceof ApiError ? cause.message : 'Unable to enable Agent operations.'
  } finally {
    if (version === generation) busy.value = false
  }
}
// Only the public pairing locator travels in the fragment; no device credential
// is sent to the browser. Loading it reviews the request, never approves it.
watch(
  () => route.hash,
  (hash) => {
    clear()
    code.value = /^#code=[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(hash) ? hash.slice(6) : ''
    if (code.value) void lookup()
  },
  { immediate: true },
)
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Device approval')"
      :description="
        t(
          'Approve only the device request you just started. Device names are supplied by the client.',
        )
      "
    />
    <section class="max-w-2xl rounded-xl border border-line bg-surface-1 p-6">
      <form class="flex flex-wrap items-end gap-3" @submit.prevent="lookup">
        <label class="flex-1 text-sm font-semibold"
          >{{ t('Pairing code')
          }}<input
            v-model="code"
            autocomplete="off"
            maxlength="16"
            placeholder="ABCD-1234"
            required
            :disabled="busy"
            class="mt-2 block w-full rounded-lg border border-line bg-surface-2 p-3 font-mono uppercase tracking-widest" /></label
        ><BaseButton type="submit" :loading="busy" :disabled="!code.trim()">{{
          t('Review request')
        }}</BaseButton>
      </form>
      <p v-if="error" role="alert" class="mt-4 text-sm text-danger">{{ t(error) }}</p>
      <p v-if="result" role="status" class="mt-5 rounded-lg bg-accent-dim p-4 text-sm">
        {{ t(result) }}
      </p>
      <template v-if="preview">
        <dl
          class="my-6 grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 border-y border-line py-5 text-sm"
        >
          <dt class="text-muted">{{ t('Workspace') }}</dt>
          <dd class="font-semibold">{{ preview.workspace_slug }}</dd>
          <dt class="text-muted">{{ t('Device') }}</dt>
          <dd>{{ preview.device_name }}</dd>
          <dt class="text-muted">{{ t('Coding Agent') }}</dt>
          <dd>{{ preview.client_name }}</dd>
          <dt class="text-muted">{{ t('Key fingerprint') }}</dt>
          <dd class="break-all font-mono text-xs">{{ preview.jkt }}</dd>
          <dt class="text-muted">{{ t('Expires') }}</dt>
          <dd>{{ formatDateTime(new Date(preview.expires_at * 1000).toISOString()) }}</dd>
        </dl>
        <template v-if="preview.status === 'pending'">
          <h2 class="mb-3 text-sm font-semibold">{{ t('Allow access to these applications') }}</h2>
          <p class="mb-4 text-xs text-muted">
            {{ t('Select the applications this device may use. Nothing is selected by default.') }}
          </p>
          <p v-if="!checked.length" class="text-sm text-muted">
            {{
              t('No checked applications are available. Save and check an SSH application first.')
            }}
          </p>
          <div class="space-y-2">
            <label
              v-for="app in checked"
              :key="app.id"
              class="flex items-center gap-3 rounded-lg border border-line p-3 text-sm"
              ><input
                v-model="selected"
                type="checkbox"
                :value="app.id"
                :disabled="busy || !app.policy.enabled"
              /><span
                ><strong>{{ app.name }}</strong
                ><span class="mt-1 block text-xs text-muted">{{
                  app.operations.join(' · ')
                }}</span></span
              ><BaseButton
                v-if="!app.policy.enabled"
                type="button"
                size="sm"
                variant="secondary"
                :disabled="busy"
                @click.prevent="enable(app)"
                >{{ t('Enable Agent operations') }}</BaseButton
              ></label
            >
          </div>
          <details class="my-5 text-sm">
            <summary class="cursor-pointer text-muted">{{ t('Advanced') }}</summary>
            <label class="mt-3 block"
              >{{ t('Access lifetime')
              }}<select
                v-model="ttl"
                :disabled="busy"
                class="ml-3 rounded border border-line bg-surface-1 p-2"
              >
                <option value="">{{ t('Until revoked') }}</option>
                <option value="1">{{ t('1 day') }}</option>
                <option value="7">{{ t('7 days') }}</option>
                <option value="30">{{ t('30 days') }}</option>
              </select></label
            >
          </details>
          <div class="flex gap-3">
            <BaseButton :disabled="!canApprove" :loading="busy" @click="decide(true)">{{
              t('Approve device')
            }}</BaseButton
            ><BaseButton variant="secondary" :disabled="busy" @click="decide(false)">{{
              t('Reject')
            }}</BaseButton>
          </div>
        </template>
        <p v-else-if="!result" class="text-sm text-muted">
          {{ t('This request has already been processed.') }}
        </p>
      </template>
    </section>
  </div>
</template>
