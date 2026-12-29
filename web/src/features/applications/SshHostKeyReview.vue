<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref } from 'vue'
import { api, ApiError, type ApplicationDetail } from '../../lib/api'
import { endpointAddress } from '../../lib/application-route'
import {
  connectionDiagnostic,
  failedCheckDiagnostic,
  type ConnectionDiagnostic,
} from '../../lib/connection-diagnostic'
import { t } from '../../lib/i18n'
import {
  isOpenSshFingerprint,
  rotatedHostKeyConfig,
  type HostKeyReview,
} from '../../lib/ssh-host-key-review'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import SshCheckDialog from '../ssh/SshCheckDialog.vue'
import { useSshCheck } from '../ssh/useSshCheck'

const props = defineProps<{ workspaceSlug: string; review: HostKeyReview }>()
const saving = defineModel<boolean>('saving', { required: true })
const open = defineModel<boolean>('open', { required: true })
const emit = defineEmits<{
  reviewed: [
    review: HostKeyReview,
    observed: string,
    saved: ApplicationDetail,
    issue: ConnectionDiagnostic | null,
  ]
}>()
const loading = ref(false)
const observed = ref('')
const verified = ref(false)
const error = ref('')
const panel = ref<HTMLElement>()
const trigger = ref<InstanceType<typeof BaseButton>>()
const { pending: pendingCheck, cancelCheck, checkConnection } = useSshCheck()
let generation = 0
onBeforeUnmount(() => {
  generation++
  cancelCheck()
})

async function inspect() {
  const version = ++generation
  const { endpoint, prefix, bindings } = props.review
  open.value = true
  loading.value = true
  observed.value = ''
  verified.value = false
  error.value = ''
  await nextTick()
  if (version !== generation) return
  panel.value?.focus()
  try {
    const response = await api.discoverApplicationSshHostKey(props.workspaceSlug, {
      ...endpoint,
      application_id: props.review.application.id,
      route: prefix,
      credential_bindings: bindings,
    })
    if (version !== generation) return
    if (!isOpenSshFingerprint(response.fingerprint)) {
      error.value = t('The gateway did not return a valid host key fingerprint.')
      return
    }
    observed.value = response.fingerprint
  } catch (cause) {
    if (version !== generation) return
    const issue = connectionDiagnostic(cause)
    error.value = `${issue.label} ${issue.advice}`
  } finally {
    if (version === generation) loading.value = false
  }
}

async function cancel() {
  generation++
  cancelCheck()
  open.value = false
  loading.value = false
  await nextTick()
  const button = trigger.value?.$el as HTMLButtonElement | undefined
  button?.focus()
}

async function apply() {
  if (saving.value || !verified.value || !isOpenSshFingerprint(observed.value)) return
  const review = props.review
  const fingerprint = observed.value
  if (fingerprint === review.savedFingerprint) return
  const slug = props.workspaceSlug
  const version = ++generation
  const { id, config_version } = review.application
  saving.value = true
  error.value = ''
  let result: [ApplicationDetail, ConnectionDiagnostic | null] | undefined
  try {
    const saved = await api.updateApplication(slug, id, {
      config: rotatedHostKeyConfig(review, fingerprint),
      expected_config_version: config_version,
    })
    if (version !== generation) return
    try {
      const checked = await checkConnection(slug, id, saved.config, saved.config_version)
      if (checked.config_version !== saved.config_version) {
        throw new ApiError(
          'CONFLICT',
          t('This application changed. Reopen it and check the fingerprint again.'),
          409,
        )
      }
      const issue =
        checked.connection_state?.state === 'connected'
          ? null
          : failedCheckDiagnostic(checked.connection_state)
      result = [checked, issue]
    } catch (cause) {
      result = [saved, connectionDiagnostic(cause)]
    }
  } catch (cause) {
    if (version !== generation) return
    error.value =
      cause instanceof ApiError && cause.status === 409
        ? t('This application changed. Reopen it and check the fingerprint again.')
        : cause instanceof ApiError
          ? cause.message
          : t('Could not update the saved fingerprint.')
  } finally {
    if (version === generation) saving.value = false
  }
  if (result && version === generation) {
    open.value = false
    emit('reviewed', review, fingerprint, ...result)
  }
}
</script>

<template>
  <BaseButton
    v-if="!open"
    ref="trigger"
    size="sm"
    variant="secondary"
    :disabled="saving"
    @click="inspect"
  >
    <BaseIcon name="shield" :size="15" />{{ t('Review host key change') }}
  </BaseButton>
  <section
    v-else
    ref="panel"
    tabindex="-1"
    class="grid min-w-0 gap-4 rounded-lg border border-line bg-surface-1 p-4 outline-none"
    :aria-label="t('Review host key change')"
  >
    <div class="flex items-start gap-3">
      <BaseIcon name="shield" :size="18" class="mt-0.5 text-warn" />
      <div class="min-w-0">
        <p class="text-sm font-semibold">
          {{ review.jump ? t('SSH jump {number}', { number: review.jump }) : t('SSH target host') }}
        </p>
        <code class="text-xs text-muted [overflow-wrap:anywhere]">{{
          endpointAddress(review.endpoint)
        }}</code>
      </div>
    </div>
    <p v-if="loading" role="status" class="text-sm text-muted">
      {{ t('Reading the host key through the saved route…') }}
    </p>
    <div v-if="observed" class="grid min-w-0 gap-2 sm:grid-cols-2">
      <div
        v-for="[label, fingerprint] in [
          [t('Saved fingerprint'), review.savedFingerprint],
          [t('Observed fingerprint'), observed],
        ]"
        :key="label"
        class="grid min-w-0 gap-2 rounded-md border border-line bg-surface-2 p-3"
      >
        <span class="text-xs font-medium text-muted">{{ label }}</span>
        <code class="text-sm [overflow-wrap:anywhere]">{{ fingerprint }}</code>
      </div>
    </div>
    <BaseFeedback v-if="error" tone="danger" :diagnostic="error" />
    <p
      v-if="observed && observed === review.savedFingerprint"
      role="status"
      class="text-sm text-muted"
    >
      {{ t('The fingerprints match. Close this review and retry the connection check.') }}
    </p>
    <label v-else-if="observed" class="flex items-start gap-2 text-sm leading-relaxed">
      <input
        v-model="verified"
        type="checkbox"
        class="mt-1 size-4 shrink-0 accent-accent"
        :disabled="saving"
      />
      <span>{{ t('I verified the observed fingerprint through a trusted source.') }}</span>
    </label>
    <div class="flex flex-wrap justify-end gap-2">
      <BaseButton variant="ghost" size="sm" :disabled="saving" @click="cancel">{{
        t('Cancel comparison')
      }}</BaseButton>
      <BaseButton v-if="error && !observed" variant="secondary" size="sm" @click="inspect">{{
        t('Try again')
      }}</BaseButton>
      <BaseButton
        v-if="observed && observed !== review.savedFingerprint"
        size="sm"
        :disabled="!verified"
        :loading="saving"
        @click="apply"
      >
        {{ t('Update fingerprint and retry') }}
      </BaseButton>
    </div>
  </section>
  <SshCheckDialog :pending="pendingCheck" @cancel="cancelCheck" />
</template>
