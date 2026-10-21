<script setup lang="ts">
import { ref, watch } from 'vue'
import { api, ApiError, type ExecutionLogContent } from '../../lib/api'
import { t, formatDateTime } from '../../lib/i18n'
const props = defineProps<{ slug: string; invocationId: string }>()
const content = ref<ExecutionLogContent | null>(null)
const loading = ref(false)
const error = ref('')
watch(
  () => [props.slug, props.invocationId],
  async (_, __, onCleanup) => {
    let active = true
    onCleanup(() => {
      active = false
    })
    content.value = null
    error.value = ''
    loading.value = true
    try {
      const res = await api.getExecutionLogContent(props.slug, props.invocationId)
      if (active) content.value = res.content
    } catch (cause) {
      if (active)
        error.value =
          cause instanceof ApiError && cause.status === 403
            ? 'The workspace owner has restricted access to execution content.'
            : 'Unable to load execution content.'
    } finally {
      if (active) loading.value = false
    }
  },
  { immediate: true },
)
</script>
<template>
  <section class="space-y-3" :aria-label="t('Execution content')">
    <h3 class="text-sm font-semibold text-ink">{{ t('Execution content') }}</h3>
    <p v-if="loading" role="status" class="text-muted">{{ t('Loading execution content…') }}</p>
    <p v-else-if="error" role="alert" class="text-danger">{{ t(error) }}</p>
    <template v-else-if="content">
      <p class="leading-relaxed text-muted">
        {{
          t('Sensitive fields are redacted. Output is the projected result returned to the Agent.')
        }}
      </p>
      <div
        v-for="part in [
          { label: 'Command / query input', body: content.input },
          { label: 'Execution output', body: content.output },
        ]"
        :key="part.label"
        class="overflow-hidden rounded-lg border border-line"
      >
        <div
          class="flex items-center justify-between gap-3 bg-surface-2 px-3 py-2 font-medium text-ink"
        >
          <h4>{{ t(part.label) }}</h4>
          <span v-if="part.body?.truncated" class="text-warning">{{ t('Truncated') }}</span>
        </div>
        <pre
          v-if="part.body"
          class="max-h-80 overflow-auto whitespace-pre-wrap break-all p-3 font-mono text-xs leading-relaxed text-ink"
          >{{ part.body.text }}</pre>
        <p v-else class="p-3 text-muted">{{ t('No output was captured for this execution.') }}</p>
      </div>
      <p class="text-muted">
        {{
          t('Content expires at {time}.', {
            time: formatDateTime(new Date(content.expires_at * 1000).toISOString()),
          })
        }}
      </p>
    </template>
    <p v-else class="rounded-lg bg-surface-2 p-3 leading-relaxed text-muted">
      {{
        t(
          'No execution content is available. It may predate logging, be disabled, or have expired.',
        )
      }}
    </p>
  </section>
</template>
