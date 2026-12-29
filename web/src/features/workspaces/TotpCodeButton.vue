<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError, type CurrentTotpCode } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'

const props = defineProps<{
  slug: string
  credentialId: string
}>()

const emit = defineEmits<{
  error: [message: string]
}>()

const current = ref<CurrentTotpCode | null>(null)
const loading = ref(false)
const copied = ref(false)
const nowMs = ref(Date.now())
let requestVersion = 0
let tickTimer: number | undefined
let autoHideTimer: number | undefined
let copyTimer: number | undefined

const remainingSeconds = computed(() => {
  if (!current.value) return 0
  return Math.max(0, Math.ceil(current.value.expires_at - nowMs.value / 1000))
})

function clearTimers() {
  if (tickTimer !== undefined) {
    window.clearInterval(tickTimer)
    tickTimer = undefined
  }
  if (autoHideTimer !== undefined) {
    window.clearTimeout(autoHideTimer)
    autoHideTimer = undefined
  }
  if (copyTimer !== undefined) {
    window.clearTimeout(copyTimer)
    copyTimer = undefined
  }
}

function hide() {
  requestVersion++
  clearTimers()
  current.value = null
  loading.value = false
  copied.value = false
}

async function fetchCode(isRollover = false) {
  if (loading.value && !isRollover) return
  const version = ++requestVersion
  loading.value = true
  try {
    const data = await api.getCredentialTotpCode(props.slug, props.credentialId)
    if (version !== requestVersion) return
    nowMs.value = Date.now()
    current.value = data
    if (tickTimer === undefined) {
      tickTimer = window.setInterval(() => {
        nowMs.value = Date.now()
        if (current.value && nowMs.value / 1000 >= current.value.expires_at) {
          void fetchCode(true)
        }
      }, 1000)
    }
    if (!isRollover) {
      if (autoHideTimer !== undefined) window.clearTimeout(autoHideTimer)
      autoHideTimer = window.setTimeout(hide, 60_000)
    }
  } catch (cause) {
    if (version !== requestVersion) return
    hide()
    emit(
      'error',
      cause instanceof ApiError ? cause.message : t('Unable to generate current TOTP code.'),
    )
  } finally {
    if (version === requestVersion) loading.value = false
  }
}

async function copyCode() {
  if (!current.value) return
  try {
    await navigator.clipboard.writeText(current.value.code)
    copied.value = true
    if (copyTimer !== undefined) window.clearTimeout(copyTimer)
    copyTimer = window.setTimeout(() => {
      copied.value = false
    }, 2000)
  } catch {
    copied.value = false
  }
}

watch(
  () => [props.slug, props.credentialId] as const,
  () => {
    hide()
  },
)

onBeforeUnmount(hide)
</script>

<template>
  <div
    v-if="current"
    class="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-2 px-2.5 py-1 text-xs"
  >
    <span
      data-totp-code
      class="font-mono text-sm font-semibold tracking-wider text-ink tabular-nums"
    >
      {{ current.code }}
    </span>
    <span class="text-muted tabular-nums">{{
      t('{seconds}s', { seconds: remainingSeconds })
    }}</span>
    <button
      type="button"
      data-totp-copy
      class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-medium text-accent hover:bg-accent-dim/60"
      :title="t('Copy current TOTP code')"
      @click="copyCode"
    >
      <BaseIcon :name="copied ? 'check' : 'copy'" :size="12" />
      <span v-if="copied">{{ t('Copied') }}</span>
    </button>
    <button
      type="button"
      data-totp-hide
      class="rounded px-1 py-0.5 text-muted hover:text-ink"
      :title="t('Hide code')"
      @click="hide"
    >
      <BaseIcon name="eye-off" :size="13" />
    </button>
  </div>
  <BaseButton
    v-else
    size="sm"
    variant="secondary"
    data-totp-reveal
    :loading="loading"
    @click="fetchCode(false)"
  >
    <BaseIcon name="eye" :size="14" />{{ t('Show code') }}
  </BaseButton>
</template>
