<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import { workspaceState } from '../../app/workspace'
import { streamLiveFeed } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import { experimentalApprovalApi, type PendingApprovalItem } from './api'

const items = ref<PendingApprovalItem[]>([])
const busyId = ref('')
const actionError = ref('')
const nowSec = ref(Math.floor(Date.now() / 1000))

let abortController: AbortController | null = null
let tickTimer: ReturnType<typeof setInterval> | null = null
let pollTimer: ReturnType<typeof setInterval> | null = null

const activeItems = computed(() => items.value.filter((item) => item.expires_at > nowSec.value))

async function refreshPending() {
  if (!authState.authenticated || !authState.experimentalApprovalEnabled) {
    items.value = []
    return
  }
  try {
    const res = await experimentalApprovalApi.listPending()
    items.value = Array.isArray(res.items) ? res.items : []
  } catch {
    // Silent background check so unrelated console navigation is unaffected.
  }
}

function connectSse() {
  abortController?.abort()
  abortController = null
  const slugs = workspaceState.workspaces.map((ws) => ws.slug)
  if (!authState.authenticated || !authState.experimentalApprovalEnabled || !slugs.length) {
    return
  }
  const controller = new AbortController()
  abortController = controller
  void streamLiveFeed({
    workspaces: slugs.slice(0, 32),
    signal: controller.signal,
    onActivity(event) {
      if (event.operation_kind?.startsWith('experimental_approval')) {
        void refreshPending()
      }
    },
  }).catch(() => {
    // Fallback periodic refresh keeps pending queue responsive if SSE disconnects.
  })
}

async function decide(id: string, decision: 'allow_once' | 'allow_10m' | 'deny') {
  if (busyId.value) return
  busyId.value = id
  actionError.value = ''
  try {
    await experimentalApprovalApi.decidePending(id, decision)
    items.value = items.value.filter((item) => item.id !== id)
  } catch (e) {
    actionError.value = e instanceof Error ? e.message : 'Approval decision failed.'
    void refreshPending()
  } finally {
    busyId.value = ''
  }
}

watch(
  () =>
    [
      authState.authenticated,
      authState.experimentalApprovalEnabled,
      workspaceState.workspaces.map((w) => w.slug).join(','),
    ] as const,
  () => {
    void refreshPending()
    connectSse()
  },
  { immediate: true },
)

onMounted(() => {
  tickTimer = setInterval(() => {
    nowSec.value = Math.floor(Date.now() / 1000)
  }, 1000)
  pollTimer = setInterval(() => {
    void refreshPending()
  }, 8000)
})

onBeforeUnmount(() => {
  abortController?.abort()
  if (tickTimer) clearInterval(tickTimer)
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <div
    v-if="activeItems.length"
    data-testid="pending-approval-banner"
    class="border-b border-line bg-surface-1 px-6 py-2.5 text-xs"
  >
    <div class="mx-auto grid max-w-[1308px] gap-2">
      <div
        v-for="item in activeItems"
        :key="item.id"
        class="flex flex-wrap items-center justify-between gap-3"
      >
        <div class="flex min-w-0 flex-wrap items-center gap-2">
          <span class="size-2 shrink-0 rounded-full bg-warn" aria-hidden="true" />
          <span class="font-semibold text-ink">{{ item.application_name }}</span>
          <BaseTag tone="neutral">{{ item.protocol }} · {{ item.operation_group }}</BaseTag>
          <code class="max-w-md truncate rounded bg-surface-2 px-1.5 py-0.5 font-mono text-ink">{{
            item.summary
          }}</code>
          <BaseTag v-if="item.ai_risk && item.ai_risk !== 'off'" tone="neutral">
            {{ t('AI risk: {risk}', { risk: item.ai_risk }) }}
          </BaseTag>
          <span class="text-muted">
            {{
              t('Expires in {seconds}s', {
                seconds: Math.max(0, item.expires_at - nowSec),
              })
            }}
          </span>
        </div>

        <div class="flex shrink-0 items-center gap-2">
          <BaseButton
            size="sm"
            data-testid="approve-once-btn"
            :loading="busyId === item.id"
            @click="decide(item.id, 'allow_once')"
          >
            {{ t('Allow once') }}
          </BaseButton>
          <BaseButton
            v-if="item.reusable"
            size="sm"
            variant="secondary"
            data-testid="approve-10m-btn"
            :disabled="Boolean(busyId)"
            @click="decide(item.id, 'allow_10m')"
          >
            {{ t('Allow 10m') }}
          </BaseButton>
          <BaseButton
            size="sm"
            variant="ghost"
            data-testid="deny-approval-btn"
            :disabled="Boolean(busyId)"
            @click="decide(item.id, 'deny')"
          >
            {{ t('Deny') }}
          </BaseButton>
        </div>
      </div>
      <p v-if="actionError" role="alert" class="text-xs text-danger">
        {{ t(actionError) }}
      </p>
    </div>
  </div>
</template>
