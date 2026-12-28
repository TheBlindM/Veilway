<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { type Frame, displayContent, joinBytes, hexDump } from './protocol-replay'

const props = defineProps<{
  stream: string
  frames: Frame[]
  columns?: Uint8Array
  execute?: boolean
  partial?: boolean
  canExport?: boolean
  exporting?: boolean
}>()

defineEmits<{ save: [] }>()
const labels: Record<string, string> = {
  mysql: 'Database response',
  postgres: 'Database response',
  pg_columns: 'Column metadata',
  redis: 'Redis reply',
  http_request: 'Request body',
  http_response: 'Response body',
  stdout: 'Standard output',
  stderr: 'Standard error',
  command: 'Command',
  sql: 'SQL',
}

const bytes = computed(() => joinBytes(props.frames))
const showHex = ref(false)
const page = ref(0)
const decoded = computed(() => {
  try {
    if (!bytes.value.length) return ''
    return displayContent(props.stream, bytes.value, props.columns, props.execute)
  } catch {
    return null
  }
})
const hex = computed(() => showHex.value || decoded.value === null)
const pageSize = computed(() => (hex.value ? 8192 : 65536))
const length = computed(() => (hex.value ? bytes.value.length : (decoded.value?.length ?? 0)))
const pages = computed(() => Math.ceil(length.value / pageSize.value))
const visible = computed(() => {
  const start = page.value * pageSize.value
  const end = start + pageSize.value
  if (hex.value) return hexDump(bytes.value.subarray(start, end))
  const text = decoded.value ?? ''
  const boundary = (n: number) => (n > 0 && /[\uDC00-\uDFFF]/.test(text.charAt(n)) ? n - 1 : n)
  return text.slice(boundary(start), boundary(end))
})
watch([bytes, hex], () => {
  page.value = 0
})

function download() {
  const url = URL.createObjectURL(new Blob([bytes.value], { type: 'application/octet-stream' }))
  const link = document.createElement('a')
  link.href = url
  link.download = props.stream + '.bin'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <section class="min-w-0">
    <div class="flex flex-wrap items-center justify-between gap-x-3 py-1">
      <h4 class="font-semibold text-ink">
        {{ t(labels[stream] ?? stream) }}
        <span class="ml-1 font-normal tabular-nums text-muted">{{
          formatBytes(bytes.length)
        }}</span>
      </h4>
      <div v-if="bytes.length" class="flex flex-wrap items-center gap-3">
        <button
          v-if="decoded !== null"
          type="button"
          class="text-muted hover:text-ink"
          :aria-pressed="showHex"
          @click="showHex = !showHex"
        >
          {{ showHex ? t('Decoded view') : t('Hex view') }}
        </button>
        <span v-else class="text-muted">{{ t('Raw bytes in hex') }}</span>
        <button type="button" class="text-accent hover:underline" @click="download">
          {{ t(partial ? 'Download visible segment' : 'Download original bytes') }}
        </button>
        <BaseButton
          v-if="canExport"
          variant="ghost"
          size="sm"
          :disabled="exporting"
          @click="$emit('save')"
          >{{ t('Save entire stream') }}</BaseButton
        >
      </div>
    </div>
    <pre
      v-if="bytes.length"
      tabindex="0"
      dir="ltr"
      class="max-h-72 overflow-auto rounded-md bg-surface-2 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all text-ink"
      :class="{ 'text-danger': stream === 'stderr' }"
      >{{ visible }}</pre>
    <p v-else class="text-muted">{{ t('Empty content') }}</p>
    <div v-if="pages > 1" class="mt-1 flex items-center justify-end gap-2 text-muted">
      <BaseButton size="sm" variant="ghost" :disabled="page === 0" @click="page--">{{
        t('Previous page')
      }}</BaseButton>
      {{ page + 1 }} / {{ pages }}
      <BaseButton size="sm" variant="ghost" :disabled="page + 1 >= pages" @click="page++">{{
        t('Next page')
      }}</BaseButton>
    </div>
  </section>
</template>
