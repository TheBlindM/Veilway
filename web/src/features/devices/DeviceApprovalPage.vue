<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { workspaceState } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import { api, ApiError, type DeviceEnrollment } from '../../lib/api'
import { clientLabel } from '../../lib/audit-display'
import { t, formatDateTime } from '../../lib/i18n'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
const route = useRoute()
const code = ref(''),
  preview = ref<DeviceEnrollment>(),
  ttl = ref('')
const busy = ref(false),
  error = ref(''),
  result = ref('')
let generation = 0
function clear() {
  generation++
  preview.value = undefined
  error.value = ''
  result.value = ''
  busy.value = false
  ttl.value = ''
}
watch(
  () => (authState.mode === 'local' ? authState.user?.subject : workspaceState.slug),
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
  if (!request || busy.value) return
  const version = generation
  busy.value = true
  error.value = ''
  try {
    const updated = allow
      ? await api.approveDeviceEnrollment(request.id, {
          expected_version: request.version,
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
    >
      <template #actions>
        <RouterLink to="/devices" class="console-action-link">{{ t('Manage devices') }}</RouterLink>
      </template>
    </BasePageHeader>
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
      <BaseFeedback v-if="error" tone="danger" class="mt-4">{{ t(error) }}</BaseFeedback>
      <BaseFeedback
        v-if="result"
        :tone="preview?.status === 'rejected' ? 'warning' : 'success'"
        class="mt-5"
      >
        {{ t(result) }}
      </BaseFeedback>
      <template v-if="preview">
        <dl
          class="my-6 grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 border-y border-line py-5 text-sm"
        >
          <dt class="text-muted">{{ t(preview.requested_user_id ? 'Account' : 'Workspace') }}</dt>
          <dd class="font-semibold">
            {{ preview.requested_user_id ? authState.user?.display_name : preview.workspace_slug }}
          </dd>
          <dt class="text-muted">{{ t('Device') }}</dt>
          <dd>{{ preview.device_name }}</dd>
          <dt class="text-muted">{{ t('Coding Agent') }}</dt>
          <dd>{{ clientLabel(preview.client_name) || preview.client_name }}</dd>
          <dt class="text-muted">{{ t('Key fingerprint') }}</dt>
          <dd class="break-all font-mono text-xs">{{ preview.jkt }}</dd>
          <dt class="text-muted">{{ t('Expires') }}</dt>
          <dd>{{ formatDateTime(new Date(preview.expires_at * 1000).toISOString()) }}</dd>
        </dl>
        <template v-if="preview.status === 'pending'">
          <p class="mb-5 text-sm text-muted">
            {{
              t(
                preview.requested_user_id
                  ? 'This device can use your personal applications and the applications shared with your account.'
                  : 'This device can use the applications in this space.',
              )
            }}
          </p>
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
            <BaseButton :disabled="busy" :loading="busy" @click="decide(true)">{{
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
