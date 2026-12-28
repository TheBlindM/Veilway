<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api, type SshChallenge } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import SshChallengePanel from './SshChallengePanel.vue'

const route = useRoute()
const selected = computed(() =>
  route.hash
    .match(/^#connection=([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i)?.[1]
    ?.toLowerCase(),
)
const requests = ref<SshChallenge[]>([])
const seen = ref('')
const failed = ref(false)
const loaded = ref(false)
let generation = 0
let timer: number | undefined
function stop() {
  window.clearTimeout(timer)
  requests.value = []
  seen.value = ''
  generation++
}
async function load(version: number) {
  if (document.hidden || authState.mode !== 'local' || !authState.authenticated) return
  try {
    const { challenges } = await api.listSshChallenges()
    if (version !== generation) return
    requests.value = challenges
    failed.value = false
  } catch {
    if (version === generation) failed.value = true
  } finally {
    if (version === generation) {
      loaded.value = true
      timer = window.setTimeout(() => void load(version), 3000)
    }
  }
}
watch([selected, requests], () => {
  if (!selected.value) seen.value = ''
  else if (requests.value.some((item) => item.id === selected.value)) seen.value = selected.value
})
watch(
  () => authState.user?.subject,
  () => {
    stop()
    void load(generation)
  },
  { immediate: true },
)
function visibilityChanged() {
  window.clearTimeout(timer)
  void load(++generation)
}
document.addEventListener('visibilitychange', visibilityChanged)
onBeforeUnmount(() => {
  document.removeEventListener('visibilitychange', visibilityChanged)
  stop()
})
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('SSH verification')"
      :description="t('Review the device, host key and account before answering a server request.')"
    />
    <BaseFeedback v-if="authState.mode !== 'local'" tone="warning">{{
      t('SSH verification requires a local account.')
    }}</BaseFeedback>
    <div
      v-else
      class="grid max-w-5xl items-start overflow-hidden rounded-xl border border-line bg-surface-1 md:grid-cols-[minmax(14rem,1fr)_2fr]"
    >
      <nav
        class="h-full min-w-0 border-b border-line bg-surface-0 md:border-r md:border-b-0"
        :aria-label="t('Pending requests')"
      >
        <h2 class="border-b border-line px-4 py-3 text-sm font-semibold">
          {{ t('Pending requests') }}
        </h2>
        <BaseFeedback v-if="failed" tone="danger">{{
          t('Unable to refresh pending requests.')
        }}</BaseFeedback>
        <p v-else-if="!requests.length" class="p-4 text-sm text-muted">
          {{ t(loaded ? 'No pending requests.' : 'Loading…') }}
        </p>
        <RouterLink
          v-for="item in requests"
          :key="item.id"
          :to="{ hash: '#connection=' + item.id }"
          class="grid gap-1 border-b border-line p-4 text-sm hover:bg-surface-2"
          :class="selected === item.id ? 'bg-accent-dim text-accent' : ''"
        >
          <span class="truncate font-semibold">{{ item.application_name }}</span>
          <span class="truncate font-mono text-xs"
            >{{ item.host }} · {{ item.id.slice(0, 8) }}</span
          >
        </RouterLink>
      </nav>
      <div class="min-w-0 p-5 sm:p-7">
        <SshChallengePanel v-if="selected && selected === seen" :key="selected" :id="selected" />
        <p v-else-if="selected" class="text-sm text-muted">
          {{ t('Waiting for a matching request. If the connection has ended, start a new one.') }}
        </p>
        <p v-else class="max-w-prose text-sm text-muted">
          {{
            t(
              'Connect your SSH client, then select a pending request here. Opening a tunnel alone does not start verification.',
            )
          }}
        </p>
      </div>
    </div>
  </div>
</template>
