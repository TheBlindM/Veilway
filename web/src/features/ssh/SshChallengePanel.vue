<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError, type SshChallenge } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'

const props = defineProps<{ id: string; awaiting?: boolean }>()
const challenge = ref<SshChallenge>()
const answers = ref<string[]>([])
const error = ref('')
const submitting = ref(false)
const now = ref(Date.now())
const remaining = computed(() =>
  Math.max(0, Math.ceil((challenge.value?.expires_at ?? 0) - now.value / 1000)),
)
const clock = window.setInterval(() => {
  now.value = Date.now()
}, 1000)
const waiting = computed(
  () => challenge.value?.status === 'waiting' || challenge.value?.status === 'submitting',
)
const purpose = {
  connection: 'Agent connection',
  check: 'Connection check',
  menu: 'Personal terminal',
}
const result = {
  succeeded: 'SSH authentication succeeded.',
  failed: 'SSH authentication failed.',
  cancelled: 'SSH authentication cancelled.',
}
let generation = 0
let timer: number | undefined
// The SSH server controls all instructions and prompt labels. Never render them as markup.
function clean(value?: string) {
  return (value ?? '').replace(/[\p{Cc}\p{Cf}]/gu, (char) => (char === '\n' ? char : ' '))
}
function clear() {
  window.clearTimeout(timer)
  generation++
  answers.value = []
  challenge.value = undefined
  error.value = ''
  submitting.value = false
}
function schedule(version: number) {
  timer = window.setTimeout(() => void refresh(version), 1200)
}
async function refresh(version: number) {
  if (
    version !== generation ||
    document.hidden ||
    authState.mode !== 'local' ||
    !authState.authenticated
  )
    return
  try {
    if (!challenge.value && props.awaiting) {
      const { challenges } = await api.listSshChallenges()
      if (version !== generation) return
      if (!challenges.some((item) => item.id === props.id)) {
        schedule(version)
        return
      }
    }
    const data = await api.getSshChallenge(props.id)
    if (version !== generation) return
    if (data.id !== props.id) throw new Error()
    if (challenge.value?.round !== data.round || data.status !== 'waiting') {
      answers.value = (data.prompts ?? []).map(() => '')
      error.value = ''
    } else if (answers.value.length !== data.prompts?.length) {
      answers.value = (data.prompts ?? []).map(() => '')
    }
    challenge.value = data
    if (waiting.value && remaining.value > 0) schedule(version)
  } catch (cause) {
    if (version !== generation) return
    answers.value = []
    challenge.value = undefined
    error.value = t(
      cause instanceof ApiError && cause.status === 409
        ? 'Another browser is handling this request.'
        : 'Request unavailable or expired. Check your pending requests.',
    )
  }
}
watch(
  [() => props.id, () => authState.user?.subject],
  () => {
    clear()
    void refresh(generation)
  },
  { immediate: true },
)
watch(remaining, (seconds) => {
  if (!seconds) answers.value = []
})
function visibilityChanged() {
  now.value = Date.now()
  if (submitting.value || (challenge.value && !waiting.value)) return
  window.clearTimeout(timer)
  void refresh(++generation)
}
document.addEventListener('visibilitychange', visibilityChanged)
onBeforeUnmount(() => {
  document.removeEventListener('visibilitychange', visibilityChanged)
  clear()
  window.clearInterval(clock)
})
async function respond(reject: boolean) {
  const request = challenge.value
  if (!request || submitting.value || !remaining.value || !waiting.value) return
  if (!reject) {
    if (
      request.status !== 'waiting' ||
      !request.prompts?.length ||
      request.prompts.length !== answers.value.length
    )
      return
    if (
      !request.confirm_totp &&
      answers.value.some((answer) => new TextEncoder().encode(answer).length > 1024)
    ) {
      error.value = t('Each answer must fit within 1024 bytes.')
      return
    }
  }
  window.clearTimeout(timer)
  const version = ++generation
  submitting.value = true
  error.value = ''
  try {
    const response = reject
      ? api.rejectSshChallenge(request.id)
      : request.confirm_totp
        ? api.confirmSshTotp(request.id, request.round)
        : api.answerSshChallenge(request.id, request.round, answers.value)
    answers.value = []
    await response
  } catch {
    if (version === generation)
      error.value = t(
        'Could not confirm your response. Review the current round before trying again.',
      )
  } finally {
    if (version === generation) {
      await refresh(version)
      if (version === generation) submitting.value = false
    }
  }
}
</script>
<template>
  <section
    class="grid min-w-0 content-start gap-4 text-sm [overflow-wrap:anywhere]"
    aria-live="polite"
  >
    <BaseFeedback v-if="error" tone="danger">{{ error }}</BaseFeedback>
    <p v-if="!challenge && !error" role="status" class="text-muted">
      {{ t('Waiting for the SSH server…') }}
    </p>
    <template v-if="challenge">
      <header class="flex flex-wrap justify-between gap-2">
        <div class="min-w-0">
          <p class="mb-1 flex items-center gap-2 text-xs text-muted">
            <BaseIcon name="shield" :size="15" />{{ t(purpose[challenge.purpose]) }}
          </p>
          <h2 class="section-title">{{ clean(challenge.application_name) }}</h2>
        </div>
        <span v-if="waiting && remaining" aria-live="off" class="text-muted tabular-nums">{{
          t('{seconds}s remaining', { seconds: remaining })
        }}</span>
      </header>
      <dl
        class="grid grid-cols-[auto_1fr] gap-x-2 gap-y-2 sm:gap-x-4 border-y border-line py-3 text-xs"
      >
        <dt class="text-muted">{{ t('Target') }}</dt>
        <dd class="font-mono">
          {{ clean(challenge.user) }}@<wbr />{{ clean(challenge.host) }}:{{ challenge.port }}
        </dd>
        <dt class="text-muted">{{ t('Host key') }}</dt>
        <dd class="font-mono">{{ clean(challenge.host_key_sha256) }}</dd>
        <template v-if="challenge.asset_id">
          <template v-if="challenge.asset_name">
            <dt class="text-muted">{{ t('Asset name') }}</dt>
            <dd>{{ clean(challenge.asset_name) }}</dd>
          </template>
          <dt class="text-muted">{{ t('Asset account') }}</dt>
          <dd>{{ clean(challenge.account) }}</dd>
          <dt class="text-muted">{{ t('Asset UUID') }}</dt>
          <dd class="font-mono">{{ clean(challenge.asset_id) }}</dd>
        </template>
        <template v-if="challenge.device_id">
          <dt class="text-muted">{{ t('Device ID') }}</dt>
          <dd>
            <span v-if="challenge.device_name" class="block">{{
              clean(challenge.device_name)
            }}</span>
            <span class="font-mono">{{ clean(challenge.device_id) }}</span>
          </dd>
        </template>
        <template v-if="challenge.agent">
          <dt class="text-muted">{{ t('Reported client') }}</dt>
          <dd>{{ clean(challenge.agent) }}</dd>
        </template>
        <dt class="text-muted">{{ t('Request ID') }}</dt>
        <dd class="font-mono">{{ challenge.id }}</dd>
      </dl>
      <BaseFeedback
        v-if="challenge.status in result"
        :tone="challenge.status === 'succeeded' ? 'success' : 'danger'"
        >{{ t(result[challenge.status as keyof typeof result]) }}</BaseFeedback
      >
      <BaseFeedback v-else-if="!remaining" tone="warning">{{
        t('SSH verification expired. Start a new connection.')
      }}</BaseFeedback>
      <form
        v-else
        :key="challenge.round"
        autocomplete="off"
        class="grid gap-4"
        @submit.prevent="respond(false)"
      >
        <template v-if="challenge.status === 'waiting' && challenge.prompts?.length && !submitting">
          <div class="grid gap-2 border-l-2 border-accent bg-surface-2 p-3">
            <h3 class="font-semibold">
              {{ t('SSH server questions · Round {round}', { round: challenge.round }) }}
            </h3>
            <p v-if="challenge.name" class="whitespace-pre-wrap">{{ clean(challenge.name) }}</p>
            <p v-if="challenge.instructions" class="whitespace-pre-wrap">
              {{ clean(challenge.instructions) }}
            </p>
            <p v-if="challenge.confirm_totp" class="text-sm">
              {{
                t(
                  'Confirm to generate a code with the bound TOTP credential and send it to this SSH server once.',
                )
              }}
            </p>
            <template v-else>
              <label
                v-for="(prompt, i) in challenge.prompts"
                :key="i"
                v-show="prompt.text"
                class="grid gap-2"
              >
                <span class="whitespace-pre-wrap">{{
                  clean(prompt.text).trim() || t('Answer {number}', { number: i + 1 })
                }}</span>
                <input
                  v-if="prompt.text"
                  v-model="answers[i]"
                  class="base-input min-w-0 rounded-lg border border-line bg-surface-1 px-3 py-2.5"
                  type="password"
                  maxlength="1024"
                  autocomplete="off"
                  autocapitalize="off"
                  spellcheck="false"
                />
              </label>
            </template>
          </div>
          <p class="text-xs text-muted">
            {{
              t(
                'Only answer requests you started. Never enter your Veilway password, recovery codes or authenticator secret.',
              )
            }}
          </p>
        </template>
        <p v-else role="status" class="text-muted">{{ t('Waiting for the SSH server…') }}</p>
        <div class="flex flex-wrap justify-end gap-2">
          <BaseButton variant="danger" :disabled="submitting" @click="respond(true)">{{
            t('Reject and disconnect')
          }}</BaseButton>
          <BaseButton
            v-if="challenge.status === 'waiting' && challenge.prompts?.length"
            type="submit"
            :loading="submitting"
            >{{
              t(challenge.confirm_totp ? 'Confirm and send TOTP' : 'Submit answers')
            }}</BaseButton
          >
        </div>
      </form>
    </template>
  </section>
</template>
