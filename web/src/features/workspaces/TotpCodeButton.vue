<script setup lang="ts">
import { ref, watch } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import { api, type CredentialSummary, type TotpCode } from '../../lib/api'
import { t } from '../../lib/i18n'

const props = defineProps<{ slug: string; credential: CredentialSummary }>()
const open = ref(false)
const current = ref<TotpCode>()
const remaining = ref(0)
const failed = ref(false)
const copied = ref(false)
const copyFailed = ref(false)

function secondsLeft(data: TotpCode) {
  return data.expires_at - Math.floor(Date.now() / 1000)
}

async function copy() {
  const data = current.value
  if (!data || secondsLeft(data) <= 0) return
  try {
    await navigator.clipboard.writeText(data.code)
    if (data === current.value) {
      copied.value = true
      copyFailed.value = false
    }
  } catch {
    if (data === current.value) copyFailed.value = true
  }
}

// Fetch only while the owner's dialog is open. Closing, changing scope or
// unmounting disposes both the current value and any outstanding request.
watch(
  open,
  (visible, _, onCleanup) => {
    if (!visible) return
    const controller = new AbortController()
    const hide = () => {
      if (document.hidden) open.value = false
    }
    async function refresh() {
      current.value = undefined
      copied.value = copyFailed.value = failed.value = false
      try {
        const value = await api.credentialTotp(props.slug, props.credential.id, controller.signal)
        if (controller.signal.aborted) return
        const seconds = secondsLeft(value)
        if (
          typeof value.code !== 'string' ||
          !/^([0-9]{6}|[0-9]{8})$/.test(value.code) ||
          !Number.isInteger(value.period) ||
          value.period < 15 ||
          value.period > 120 ||
          !Number.isInteger(seconds) ||
          seconds < 1 ||
          seconds > value.period
        ) {
          failed.value = true
          return
        }
        remaining.value = seconds
        current.value = value
      } catch {
        if (!controller.signal.aborted) failed.value = true
      }
    }
    document.addEventListener('visibilitychange', hide)
    const timer = window.setInterval(() => {
      if (!current.value) return
      remaining.value = secondsLeft(current.value)
      if (remaining.value <= 0) void refresh()
    }, 250)
    onCleanup(() => {
      controller.abort()
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', hide)
      current.value = undefined
    })
    void refresh()
  },
  { flush: 'sync' },
)
</script>

<template>
  <BaseButton variant="secondary" size="sm" @click="open = true">
    <BaseIcon name="shield" :size="14" />
    {{ t('Show code') }}
  </BaseButton>
  <BaseModal v-if="open" v-model="open" :title="t('Dynamic code (TOTP)')" size="sm">
    <div class="grid min-w-0 gap-4 text-center">
      <p class="break-words text-sm text-subtle-ink">{{ credential.name }}</p>
      <template v-if="current">
        <div class="flex flex-wrap items-center justify-center gap-3">
          <span class="select-all font-mono text-3xl font-semibold tracking-wider tabular-nums">{{
            current.code
          }}</span>
          <BaseButton size="sm" variant="secondary" @click="copy">
            <BaseIcon :name="copied ? 'check' : 'copy'" :size="14" />
            {{ t(copied ? 'Copied' : 'Copy code') }}
          </BaseButton>
        </div>
        <p v-if="copyFailed" role="alert" class="text-xs text-danger">
          {{ t('Select the code and copy it manually.') }}
        </p>
        <div class="h-1 overflow-hidden rounded-full bg-surface-2">
          <div
            class="h-full rounded-full"
            :class="remaining <= 5 ? 'bg-warn' : 'bg-accent'"
            :style="{ width: (remaining / current.period) * 100 + '%' }"
          ></div>
        </div>
        <span class="text-xs tabular-nums text-muted">{{
          t('New code in {seconds}s', { seconds: remaining })
        }}</span>
      </template>
      <p v-else-if="failed" role="alert" class="text-sm text-danger">
        {{
          t(
            'Could not get a current code. Check the credential and your device clock, then reopen this dialog.',
          )
        }}
      </p>
      <p v-else role="status" class="text-sm text-muted">{{ t('Loading…') }}</p>
    </div>
  </BaseModal>
</template>
