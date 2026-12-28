<script setup lang="ts">
import { ref, watch, onBeforeUnmount } from 'vue'
import { api, type OperationReview } from '../../lib/api'
import { t } from '../../lib/i18n'
import { label, risks } from './operation-labels'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'

const props = defineProps<{ slugs: string[] }>()
type Entry = OperationReview & { slug: string }
const items = ref<Entry[]>([])
const now = ref(Date.now())
const busy = ref('')
const error = ref('')
let generation = 0
let disposed = false
let timer: ReturnType<typeof setTimeout>
const tick = setInterval(() => {
  now.value = Date.now()
}, 1000)
async function refresh() {
  if (disposed) return
  clearTimeout(timer)
  const version = ++generation
  const results = await Promise.allSettled(
    props.slugs.map(async (slug) =>
      (await api.listOperationReviews(slug)).map((row) => ({ ...row, slug })),
    ),
  )
  if (version !== generation) return
  items.value = results
    .flatMap((r) => (r.status === 'fulfilled' ? r.value : []))
    .sort((a, b) => a.expires_at - b.expires_at)
  if (results.some((r) => r.status === 'rejected'))
    error.value = t('Could not refresh pending approvals. Retrying…')
  else if (error.value === t('Could not refresh pending approvals. Retrying…')) error.value = ''
  timer = setTimeout(refresh, 4000)
}
watch(
  () => props.slugs.join(','),
  () => {
    items.value = []
    void refresh()
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  disposed = true
  generation++
  clearTimeout(timer)
  clearInterval(tick)
})
async function decide(entry: Entry, decision: 'once' | 'ten_minutes' | 'reject') {
  if (busy.value) return
  busy.value = entry.id
  error.value = ''
  try {
    await api.decideOperationReview(entry.slug, entry.id, decision)
  } catch {
    error.value = t('Decision not confirmed. Check the operation audit before retrying.')
  } finally {
    busy.value = ''
    await refresh()
  }
}
</script>
<template>
  <BaseFeedback v-if="error" tone="warning">{{ error }}</BaseFeedback>
  <section
    v-if="items.length"
    class="mb-4 divide-y divide-line rounded-xl border border-line bg-surface-1"
  >
    <h2 class="px-4 py-3 text-sm font-semibold">
      {{ t('Pending operation approvals') }} ({{ items.length }})
    </h2>
    <article v-for="item in items" :key="item.id" class="space-y-2 p-4">
      <div class="flex flex-wrap items-center gap-2 text-sm">
        <strong class="break-all">{{ item.application }}</strong>
        <span class="text-muted break-all">{{ item.target }} · v{{ item.revision }}</span>
        <BaseTag v-if="item.ai !== 'off'" tone="warning">AI · {{ label(risks, item.ai) }}</BaseTag>
        <span class="ml-auto text-xs tabular-nums text-muted">{{
          t('{seconds}s left', { seconds: Math.max(0, item.expires_at - Math.floor(now / 1000)) })
        }}</span>
      </div>
      <pre class="whitespace-pre-wrap break-all rounded-lg bg-surface-2 p-3 font-mono text-sm">{{
        item.command
      }}</pre>
      <div class="break-all text-xs text-muted">
        {{ t('Device') }} {{ item.device }} · {{ t('Connection ID') }} {{ item.session }}
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <span class="mr-auto text-xs text-muted">{{
          item.reusable === false
            ? t('Approval covers this request only.')
            : t('Temporary approval covers only this command on this connection.')
        }}</span>
        <BaseButton size="sm" variant="danger" :disabled="!!busy" @click="decide(item, 'reject')">{{
          t('Reject')
        }}</BaseButton>
        <BaseButton
          size="sm"
          variant="secondary"
          :disabled="!!busy"
          v-if="item.reusable !== false"
          @click="decide(item, 'ten_minutes')"
          >{{ t('Allow for 10 min') }}</BaseButton
        >
        <BaseButton size="sm" :disabled="!!busy" @click="decide(item, 'once')">{{
          t('Allow once')
        }}</BaseButton>
      </div>
    </article>
  </section>
</template>
