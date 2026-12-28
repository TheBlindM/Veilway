<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import {
  api,
  type ApplicationDetail,
  type JumpSyncAction,
  type JumpSyncKind,
  type JumpSyncResponse,
  type JumpSyncState,
  type JumpSyncSite,
  type TotpMode,
} from '../../lib/api'
import { validAccessKeyId } from '../../lib/access-key'
import { formatDateTime, t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCheckbox from '../../components/base/BaseCheckbox.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import JumpSyncCredential from './JumpSyncCredential.vue'
import JumpSyncSchedule from './JumpSyncSchedule.vue'
import TotpFields from './TotpFields.vue'
import { defaultJumpOrigin, jumpOrigin, methodLabels, syncError } from './jump-sync'

const props = defineProps<{
  application: Pick<ApplicationDetail, 'id' | 'config' | 'config_version'>
  workspaceSlug: string
  state: JumpSyncState
  disabled: boolean
  ready: boolean
}>()
const emit = defineEmits<{ reload: [] }>()
const busy = defineModel<boolean>('busy', { required: true })
const open = ref(false)
const site = ref('')
const http = computed(() => site.value.trim().toLowerCase().startsWith('http://'))
const confirmed = ref(false)
const canRefresh = computed(
  () =>
    props.state.connected &&
    (!props.state.base_url || jumpOrigin(props.state.base_url).startsWith('https://')),
)
const automatic = ref(true)
const kind = ref<JumpSyncKind>('password')
const source = ref('direct')
const credentialId = ref('')
const totpMode = ref<TotpMode>('manual')
const totpCredentialId = ref('')
const needsTotp = computed(
  () => kind.value === 'password' && totpMode.value !== 'manual' && !totpCredentialId.value,
)
const saved = computed(() => source.value === 'vault')
const accessKey = computed(() => kind.value === 'access_key')
const schedule = ref(false)
const interval = ref(30)
const scheduled = computed(() => accessKey.value && saved.value && schedule.value)
const validInterval = computed(
  () => Number.isInteger(interval.value) && interval.value >= 5 && interval.value <= 1440,
)
const replacing = ref(false)
const stopped = ref(false)
const form = useId()
const secret = ref<HTMLInputElement>()
const keyId = ref<HTMLInputElement>()
const ca = ref<HTMLTextAreaElement>()
const error = ref('')
const sent = ref(false)
const challenge = ref<Extract<JumpSyncResponse, { challenge_id: string }>>()
const organizationId = ref('')
const method = ref('')
const pending = ref<JumpSyncAction['action']>()
const result = ref<Extract<JumpSyncResponse, { status: 'synced' | 'disconnected' }>>()
const controller = new AbortController()
const methods = computed(() =>
  challenge.value?.status === 'mfa'
    ? challenge.value.methods
        .filter((key) => methodLabels.has(key))
        .map((key) => ({ value: key, label: t(methodLabels.get(key)) }))
    : [],
)
const canSend = computed(() => method.value === 'sms' || method.value === 'email')
const confirmTotp = computed(
  () =>
    challenge.value?.status === 'mfa' &&
    challenge.value.confirm_totp &&
    method.value === 'otp' &&
    totpMode.value === 'confirm',
)
const secretLabel = computed(() =>
  t(
    challenge.value
      ? 'Verification code'
      : accessKey.value
        ? 'Access key Secret'
        : kind.value === 'password'
          ? 'JumpServer web password'
          : 'Personal Bearer token',
  ),
)
const submitLabel = computed(() => {
  switch (challenge.value?.status) {
    case 'organization':
      return t('Sync selected organization')
    case 'approval':
      return t('Check approval')
    case 'mfa':
      return t(confirmTotp.value ? 'Confirm and send TOTP' : 'Verify and sync')
    default:
      return t(scheduled.value ? 'Sync and schedule' : 'Sign in and sync')
  }
})
const progress = computed(() =>
  t(
    pending.value === 'unschedule'
      ? 'Stopping automatic sync…'
      : pending.value === 'disconnect'
        ? 'Disconnecting…'
        : pending.value === 'send_code'
          ? 'Sending code…'
          : 'Syncing assets from JumpServer…',
  ),
)

// Keep passwords, codes and tokens out of component models and emitted events.
function clearSecret() {
  if (secret.value) secret.value.value = ''
  if (keyId.value) keyId.value.value = ''
}
function resetTotp() {
  totpMode.value = 'manual'
  totpCredentialId.value = ''
}
watch(
  kind,
  (next) => {
    source.value = next === 'access_key' ? 'vault' : 'direct'
  },
  { flush: 'sync' },
)
watch(
  [kind, source],
  () => {
    credentialId.value = ''
    resetTotp()
    schedule.value = false
    error.value = ''
  },
  { flush: 'sync' },
)
watch([kind, source, site, method], () => {
  clearSecret()
  sent.value = false
})
watch(site, (next, previous) => {
  if (jumpOrigin(next) !== jumpOrigin(previous)) {
    credentialId.value = ''
    resetTotp()
  }
})
watch(
  [
    kind,
    source,
    site,
    scheduled,
    interval,
    credentialId,
    totpMode,
    totpCredentialId,
    () => props.state.schedule?.id,
  ],
  () => {
    confirmed.value = false
    replacing.value = false
    if (http.value && ca.value) ca.value.value = ''
  },
  { flush: 'sync' },
)
function reset() {
  resetTotp()
  confirmed.value = false
  replacing.value = false
  clearSecret()
  if (ca.value) ca.value.value = ''
  sent.value = false
  method.value = ''
  organizationId.value = ''
  challenge.value = undefined
}
function start(configure = false) {
  if (busy.value || props.disabled || !props.ready) return
  if (!configure && canRefresh.value) return run({ action: 'refresh' })
  reset()
  automatic.value = true
  const previous = configure ? props.state.schedule : undefined
  kind.value = configure ? 'access_key' : 'password'
  source.value = configure ? 'vault' : 'direct'
  credentialId.value = ''
  interval.value = previous?.interval_minutes ?? 30
  schedule.value = configure
  site.value =
    previous?.base_url ??
    (configure ? props.state.base_url : undefined) ??
    defaultJumpOrigin(props.application.config.host)
  error.value = ''
  result.value = undefined
  stopped.value = false
  open.value = true
}
defineExpose({ start })

function close() {
  if (busy.value) return
  const cancel = Boolean(challenge.value)
  reset()
  open.value = false
  site.value = ''
  error.value = ''
  if (cancel) void run({ action: 'disconnect' })
}
async function run(input: JumpSyncAction) {
  if (pending.value || busy.value || props.disabled) return
  const action = input.action
  busy.value = true
  pending.value = action
  error.value = ''
  sent.value = false
  result.value = undefined
  stopped.value = false
  try {
    const response = await api.syncJumpAssets(
      props.workspaceSlug,
      props.application.id,
      props.application.config_version,
      input,
      controller.signal,
    )
    if (controller.signal.aborted) return
    if ('challenge_id' in response) {
      organizationId.value = ''
      challenge.value = response
      open.value = true
      if (response.status === 'mfa') {
        if (response.confirm_totp && !method.value && response.methods.includes('otp'))
          method.value = 'otp'
        else if (!methods.value.some((item) => item.value === method.value))
          method.value = methods.value[0]?.value ?? ''
        sent.value = action === 'send_code'
      }
      return
    }
    reset()
    open.value = false
    if (action === 'unschedule') stopped.value = true
    else result.value = response
    emit('reload')
  } catch (cause) {
    if (controller.signal.aborted) return
    reset()
    error.value = syncError(cause)
    emit('reload')
  } finally {
    if (!controller.signal.aborted) {
      busy.value = false
      pending.value = undefined
    }
  }
}
function sendCode() {
  if (challenge.value?.status !== 'mfa' || !canSend.value) return
  clearSecret()
  void run({
    action: 'send_code',
    challenge_id: challenge.value.challenge_id,
    method: method.value,
  })
}
function submit() {
  if (pending.value || busy.value || props.disabled) return
  const current = challenge.value
  if (current?.status === 'approval')
    return run({ action: 'approval', challenge_id: current.challenge_id })
  if (current?.status === 'organization') {
    if (!current.organizations.some((org) => org.id === organizationId.value)) return
    return run({
      action: 'select_organization',
      challenge_id: current.challenge_id,
      organization_id: organizationId.value,
    })
  }
  if (current?.status === 'mfa' && confirmTotp.value)
    return run({ action: 'confirm_totp', challenge_id: current.challenge_id })
  if (!current && needsTotp.value) return
  const value = secret.value?.value ?? ''
  const access_key_id = keyId.value?.value.trim() ?? ''
  if (!value && (current || !saved.value)) return
  clearSecret()
  if (new TextEncoder().encode(value).length > (current ? 1024 : 4096)) {
    error.value = 'Invalid JumpServer sync request'
    return
  }
  if (current?.status === 'mfa') {
    if (!method.value || !value.trim()) return
    return run({
      action: 'verify',
      challenge_id: current.challenge_id,
      method: method.value,
      code: value.trim(),
    })
  }
  const base_url = jumpOrigin(site.value)
  if (!base_url) {
    error.value = 'Enter the JumpServer HTTP or HTTPS origin'
    return
  }
  if (http.value && !confirmed.value) {
    error.value = 'Confirm the risk before using HTTP on a trusted network'
    return
  }
  if (saved.value && !credentialId.value) return
  if (scheduled.value && (!validInterval.value || (props.state.schedule && !replacing.value)))
    return
  const ca_pem = http.value ? undefined : ca.value?.value.trim() || undefined
  if (
    ca_pem &&
    (new TextEncoder().encode(ca_pem).length > 65536 ||
      !ca_pem.startsWith('-----BEGIN CERTIFICATE-----') ||
      ca_pem.includes('PRIVATE KEY'))
  ) {
    error.value = 'Use a CA certificate in PEM format up to 64 KiB. Never paste a private key.'
    return
  }
  if (ca.value) ca.value.value = ''
  const config: JumpSyncSite = http.value
    ? { base_url, auto_refresh: false, allow_insecure_http: true }
    : { base_url, ca_pem, auto_refresh: !accessKey.value && automatic.value }
  site.value = base_url
  confirmed.value = false
  const secondFactor =
    kind.value === 'password' && totpMode.value !== 'manual'
      ? { totp: { mode: totpMode.value, credential_id: totpCredentialId.value } }
      : {}
  if (saved.value) {
    return run({
      action: 'credential',
      ...config,
      ...secondFactor,
      kind: kind.value,
      credential_id: credentialId.value,
      ...(scheduled.value
        ? {
            interval_minutes: interval.value,
            replace_schedule_id: props.state.schedule?.id,
            allow_insecure_schedule: http.value ? true : undefined,
          }
        : {}),
    })
  }
  if (accessKey.value) {
    if (!validAccessKeyId(access_key_id) || !value.trim()) {
      error.value = 'Enter the access key ID as a UUID and provide its Secret.'
      return
    }
    return run({
      action: 'access_key',
      base_url,
      ca_pem,
      allow_insecure_http: http.value ? true : undefined,
      access_key_id,
      access_key_secret: value.trim(),
    })
  }
  return run(
    kind.value === 'password'
      ? { action: 'login', ...config, ...secondFactor, password: value }
      : { action: 'token', ...config, token: value.trim().replace(/^Bearer\s+/i, '') },
  )
}
onMounted(() => {
  // Reloading the asset list after this POST must not trigger another sync.
  if (props.ready && canRefresh.value && props.state.auto_refresh && props.state.refresh_due)
    void run({ action: 'refresh' })
})
onBeforeUnmount(() => {
  controller.abort()
  reset()
  busy.value = false
})
</script>
<template>
  <div
    v-if="
      state.schedule ||
      state.connected ||
      state.last_synced_at ||
      (!open && (error || busy || result || stopped))
    "
    class="grid min-w-0 gap-3 text-xs"
  >
    <JumpSyncSchedule
      v-if="state.schedule"
      :schedule="state.schedule"
      :disabled="busy || disabled"
      :ready="ready"
      @configure="start(true)"
      @run="run({ action: 'run_scheduled', schedule_id: state.schedule.id })"
      @stop="run({ action: 'unschedule', schedule_id: state.schedule.id })"
    />
    <div
      v-if="state.connected || state.last_synced_at"
      class="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted [overflow-wrap:anywhere]"
    >
      <span
        v-if="state.connected"
        class="inline-flex min-w-0 items-center gap-2 font-medium text-ink"
      >
        <BaseIcon name="plug" class="text-ok" :size="15" />{{ state.base_url }}
      </span>
      <span v-if="state.last_synced_at">{{
        t('Last sync {time}', { time: formatDateTime(state.last_synced_at) })
      }}</span>
      <span v-if="state.organization">{{
        t('Organization · {name}', { name: state.organization.name })
      }}</span>
      <span v-if="canRefresh && state.auto_refresh">{{ t('Auto-refresh on entry') }}</span>
      <BaseButton
        v-if="canRefresh && !state.schedule"
        size="sm"
        variant="secondary"
        :disabled="busy || disabled || !ready"
        @click="start(true)"
        >{{ t('Set up automatic sync') }}</BaseButton
      >
      <BaseButton
        v-if="state.connected"
        size="sm"
        variant="ghost"
        :disabled="busy || disabled"
        @click="run({ action: 'disconnect' })"
        >{{ t('Disconnect sync') }}</BaseButton
      >
    </div>
    <template v-if="!open">
      <p v-if="busy" role="status" class="text-muted">{{ progress }}</p>
      <BaseFeedback v-else-if="error" tone="danger">{{ t(error) }}</BaseFeedback>
      <BaseFeedback v-else-if="stopped">
        {{ t('Automatic sync stopped. Your assets and credential are unchanged.') }}
        <template #actions>
          <BaseButton size="sm" variant="ghost" :aria-label="t('Close')" @click="stopped = false"
            ><BaseIcon name="close" :size="15"
          /></BaseButton>
        </template>
      </BaseFeedback>
      <BaseFeedback
        v-else-if="result"
        :tone="
          result.status === 'synced' && (!result.total || result.unavailable || result.skipped)
            ? 'warning'
            : 'success'
        "
      >
        <template v-if="result.status === 'disconnected'">{{
          t('JumpServer sync disconnected.')
        }}</template>
        <template v-else>
          <span
            v-if="result.organization && result.organization.id !== state.organization?.id"
            class="block"
          >
            {{ t('Organization · {name}', { name: result.organization.name }) }}
          </span>
          <span v-if="result.upstream_total != null">
            {{ t('JumpServer returned {count} assets.', { count: result.upstream_total }) }}
          </span>
          {{
            t(
              '{total} records synced. {added} added, {updated} updated, {unavailable} unavailable and {skipped} skipped.',
              {
                total: result.total,
                added: result.added,
                updated: result.updated,
                unavailable: result.unavailable,
                skipped: result.skipped,
              },
            )
          }}
          <span v-if="!result.total" class="mt-1 block">
            {{
              t('Check the organization and your asset permissions in the JumpServer workbench.')
            }}
          </span>
        </template>
        <template #actions
          ><BaseButton
            size="sm"
            variant="ghost"
            :aria-label="t('Close')"
            @click="result = undefined"
            ><BaseIcon name="close" :size="15" /></BaseButton
        ></template>
      </BaseFeedback>
    </template>
  </div>
  <BaseModal
    v-if="open"
    :model-value="true"
    :title="t('Sync from JumpServer')"
    size="xl"
    close-icon
    :dismissible="!busy"
    @update:model-value="close"
  >
    <form
      :id="form"
      class="grid min-w-0 grid-cols-1 gap-3 text-sm"
      autocomplete="off"
      @submit.prevent="submit"
    >
      <template v-if="!challenge">
        <BaseInput
          v-model="site"
          :label="t('JumpServer website')"
          placeholder="https://jump.example.com"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          required
          :disabled="busy"
          :hint="
            t(
              'Use the web port, without a path or SSH port 2222. Start with https:// whenever possible.',
            )
          "
        />
        <details v-if="!http" class="text-xs text-muted">
          <summary class="cursor-pointer hover:text-ink">
            {{ t('Private CA certificate (optional)') }}
          </summary>
          <textarea
            ref="ca"
            rows="4"
            class="base-input mt-2 w-full rounded-lg border border-line bg-surface-1 p-2 font-mono text-xs text-ink"
            :disabled="busy"
            autocomplete="off"
            spellcheck="false"
            placeholder="-----BEGIN CERTIFICATE-----"
            :aria-label="t('CA certificate (PEM)')"
          />
          <p>
            {{ t('Use a CA certificate in PEM format up to 64 KiB. Never paste a private key.') }}
          </p>
        </details>
        <div class="grid items-center gap-3 sm:grid-cols-2">
          <BaseInput
            :model-value="String(application.config.user)"
            readonly
            :label="t('JumpServer username')"
          />
          <BaseSelect
            v-model="kind"
            :disabled="busy"
            :label="t('Sign-in method')"
            :options="[
              { value: 'password', label: t('Web password') },
              { value: 'access_key', label: t('Access key') },
              { value: 'token', label: t('Bearer token') },
            ]"
          />
        </div>
        <BaseSegmented
          v-model="source"
          :label="t('Credential source')"
          :options="[
            { value: 'direct', label: t('Enter directly') },
            { value: 'vault', label: t('Reuse credential') },
          ]"
          :disabled="busy"
        />
        <JumpSyncCredential
          v-if="saved"
          v-model="credentialId"
          :slug="workspaceSlug"
          :kind="kind"
          :username="String(application.config.user)"
          :disabled="busy"
        />
        <p v-if="accessKey && !credentialId" class="text-xs text-muted">
          {{
            t(
              'Use the ID and Secret from JumpServer under Personal settings → Access keys. The Secret is shown only when you create the key.',
            )
          }}
        </p>
        <p v-else-if="kind === 'token'" class="text-xs text-muted">
          {{
            t(
              'Use a Bearer token from the JumpServer sign-in API. For an ID and Secret, select Access key.',
            )
          }}
        </p>
        <label v-if="!saved && accessKey" class="grid min-w-0 gap-1">
          <span class="field-label">{{ t('Access key ID') }}</span>
          <input
            ref="keyId"
            required
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
            :disabled="busy"
            class="base-input min-w-0 rounded-lg border border-line bg-surface-1 px-3 py-2.5 text-sm text-ink"
          />
        </label>
      </template>
      <template v-else>
        <p class="text-xs text-muted [overflow-wrap:anywhere]">
          {{ application.config.user }} · {{ site }}
        </p>
        <fieldset v-if="challenge.status === 'organization'" :disabled="busy" class="min-w-0">
          <legend class="field-label">{{ t('Workbench organization') }}</legend>
          <p class="mb-3 text-xs text-muted">
            {{ t('Choose the organization shown at the top left of your JumpServer workbench.') }}
          </p>
          <p v-if="scheduled" class="mb-3 text-xs font-medium">
            {{
              t('The gateway will sync only this organization every {minutes} min.', {
                minutes: interval,
              })
            }}
          </p>
          <div class="max-h-56 divide-y divide-line overflow-y-auto rounded-lg border border-line">
            <label
              v-for="org in challenge.organizations"
              :key="org.id"
              class="flex min-h-11 cursor-pointer items-center gap-3 px-3 py-2 hover:bg-surface-2 has-checked:bg-accent/10 has-checked:text-accent has-disabled:cursor-wait"
            >
              <input
                v-model="organizationId"
                type="radio"
                :name="form + '-organization'"
                :value="org.id"
                required
                class="size-4 shrink-0 accent-accent"
              />
              <bdi class="min-w-0 font-medium [overflow-wrap:anywhere]">{{ org.name }}</bdi>
            </label>
          </div>
        </fieldset>
        <p v-else-if="challenge.status === 'approval'" role="status">
          {{ t('Waiting for JumpServer sign-in approval. Check again after approval.') }}
        </p>
        <BaseSelect
          v-else-if="methods.length"
          v-model="method"
          :options="methods"
          :label="t('Verification method')"
          :disabled="busy"
        />
        <BaseFeedback v-else tone="warning">{{
          t('Unsupported JumpServer sign-in method. Use a personal Bearer token')
        }}</BaseFeedback>
      </template>
      <label
        v-if="
          (!challenge && !saved) || (challenge?.status === 'mfa' && methods.length && !confirmTotp)
        "
        :key="challenge ? method : kind"
        class="grid min-w-0 gap-1"
      >
        <span class="field-label">{{ secretLabel }}</span>
        <input
          ref="secret"
          required
          type="password"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          :disabled="busy"
          class="base-input min-w-0 rounded-lg border border-line bg-surface-1 px-3 py-2.5 text-sm text-ink"
        />
      </label>
      <TotpFields
        v-if="!challenge && kind === 'password'"
        v-model:mode="totpMode"
        v-model:credential-id="totpCredentialId"
        :workspace="workspaceSlug"
        :disabled="busy"
      />
      <p v-if="confirmTotp" class="text-sm">
        {{
          t(
            'Confirm to generate a code with the selected TOTP credential and send it to this site once.',
          )
        }}
      </p>
      <div v-if="challenge?.status === 'mfa' && canSend" class="flex flex-wrap items-center gap-2">
        <BaseButton variant="secondary" size="sm" :disabled="busy" @click="sendCode">{{
          t('Send code')
        }}</BaseButton>
        <span v-if="sent" role="status" class="text-xs text-muted">{{ t('Code sent.') }}</span>
      </div>
      <template v-if="!challenge && accessKey">
        <div v-if="saved" class="grid min-w-0 items-start gap-3 sm:grid-cols-[1fr_auto]">
          <BaseCheckbox
            v-model="schedule"
            :disabled="busy"
            :label="t('Sync automatically in the background')"
            :hint="t('The gateway uses this credential even after you close the page or sign out.')"
          />
          <BaseInput
            v-if="scheduled"
            v-model="interval"
            class="sm:w-40"
            type="number"
            min="5"
            max="1440"
            step="1"
            required
            :label="t('Interval (minutes)')"
            :disabled="busy"
            :hint="t('5 to 1,440 minutes')"
          />
        </div>
        <p v-else class="text-xs text-muted">
          {{
            t(
              'Direct entry syncs once. To schedule syncs, choose Reuse credential and select or create an access key.',
            )
          }}
        </p>
        <BaseCheckbox
          v-if="scheduled && state.schedule"
          v-model="replacing"
          required
          :disabled="busy"
          :label="
            t('Replace the automatic sync for {organization} after a successful sync.', {
              organization: state.schedule.organization.name,
            })
          "
        />
      </template>
      <div v-if="http" class="grid gap-2 rounded-lg border border-warn/30 bg-warn/5 p-3">
        <p role="alert" class="text-xs font-medium">
          {{
            t(
              accessKey
                ? 'The Secret stays on the gateway. Over HTTP, others can read or alter asset data and replay signed requests. Use a trusted private network only.'
                : 'HTTP sends passwords, verification codes and tokens in plain text. Use it only on a trusted private network.',
            )
          }}
        </p>
        <BaseCheckbox
          v-if="!challenge"
          v-model="confirmed"
          required
          :disabled="busy"
          :label="
            t(
              scheduled
                ? 'I accept this HTTP risk for this sync and all scheduled syncs.'
                : 'I accept the risk for this sign-in on a trusted network.',
            )
          "
          :hint="accessKey ? undefined : t('Sync once. No token is kept for automatic refresh.')"
        />
      </div>
      <template v-if="!challenge">
        <BaseCheckbox
          v-if="!http && !accessKey"
          v-model="automatic"
          :disabled="busy"
          :label="t('Refresh assets when I open this page')"
          :hint="
            t(
              'Keep a temporary token in this console session for up to 30 minutes. Refresh at most every 5 minutes. Turn off for a one-time sync.',
            )
          "
        />
        <p class="text-xs text-muted">
          {{
            t(
              'If you belong to multiple organizations, choose one after sign-in. New assets are personal until you grant Agent access.',
            )
          }}
        </p>
      </template>
      <p v-if="busy" role="status" class="text-xs text-muted">{{ progress }}</p>
      <BaseFeedback v-else-if="error" tone="danger">{{ t(error) }}</BaseFeedback>
    </form>
    <template #footer>
      <BaseButton variant="ghost" :disabled="busy" @click="close">{{ t('Cancel') }}</BaseButton>
      <BaseButton
        type="submit"
        :form="form"
        :disabled="
          disabled ||
          busy ||
          (!challenge && http && !confirmed) ||
          (!challenge && saved && !credentialId) ||
          (!challenge && needsTotp) ||
          (!challenge && scheduled && (!validInterval || (!!state.schedule && !replacing))) ||
          (challenge?.status === 'organization' && !organizationId) ||
          (challenge?.status === 'mfa' && !methods.length)
        "
        :loading="busy && pending !== 'send_code'"
        >{{ submitLabel }}</BaseButton
      >
    </template>
  </BaseModal>
</template>
