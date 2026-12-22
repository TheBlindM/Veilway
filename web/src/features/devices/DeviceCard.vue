<script setup lang="ts">
import { computed } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import type { Installation } from '../../lib/api'
import { clientLabel } from '../../lib/audit-display'
import { authState } from '../../lib/auth-session'
import { formatDateTime, t } from '../../lib/i18n'
import { principalLabel, shortId } from '../../lib/principal'

const props = defineProps<{
  device: Installation
  memberNames: Record<string, string>
  busy: boolean
  historical?: boolean
  canRevoke?: boolean
}>()
defineEmits<{
  details: []
  revoke: []
}>()

const hostClientLabels = computed(() => {
  const sources = props.device.recent_client_types?.length
    ? props.device.recent_client_types
    : [props.device.client_name]
  const seen = new Set<string>()
  const labels: string[] = []
  for (const item of sources) {
    const label = clientLabel(item) || item
    if (label && !seen.has(label)) {
      seen.add(label)
      labels.push(label)
    }
  }
  return labels
})

const time = (value: number | null) =>
  value === null ? t('Never') : formatDateTime(new Date(value * 1000).toISOString())
</script>

<template>
  <article class="rounded-xl border border-line bg-surface-1 p-5">
    <div class="flex justify-between gap-3">
      <div class="min-w-0">
        <h2 class="card-title">{{ device.device_name }}</h2>
        <div class="mt-1.5 flex flex-wrap items-center gap-1.5">
          <span
            v-for="label in hostClientLabels"
            :key="label"
            class="inline-flex items-center rounded-md border border-line bg-surface-2 px-2 py-0.5 text-xs font-medium text-muted"
          >
            {{ label }}
          </span>
        </div>
      </div>
      <BaseTag :tone="historical ? 'neutral' : 'success'">
        {{ t(device.status === 'revoked' ? 'Revoked' : historical ? 'Expired' : 'Registered') }}
      </BaseTag>
    </div>
    <dl class="my-5 grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 text-xs">
      <dt class="text-muted">{{ t('Approved by') }}</dt>
      <dd class="truncate" :title="device.approved_by.subject">
        {{ principalLabel(device.approved_by.subject, memberNames) }}
      </dd>
      <dt class="text-muted">{{ t('Created') }}</dt>
      <dd>{{ time(device.created_at) }}</dd>
      <dt class="text-muted">{{ t('Last seen') }}</dt>
      <dd>{{ time(device.last_seen_at) }}</dd>
      <dt class="text-muted">{{ t('Access lifetime') }}</dt>
      <dd>{{ device.expires_at === null ? t('Until revoked') : time(device.expires_at) }}</dd>
      <dt class="text-muted">{{ t('Applications') }}</dt>
      <dd>
        {{
          t(
            authState.mode === 'local'
              ? 'Applications available to this account'
              : 'All applications in this space',
          )
        }}
      </dd>
    </dl>
    <p class="mb-4 flex items-center gap-1.5 text-xs text-muted">
      <span>{{ t('Device ID') }}</span>
      <code class="font-mono" :title="device.id">{{ shortId(device.id) }}</code>
    </p>
    <div class="flex flex-wrap gap-3 border-t border-line pt-3">
      <BaseButton size="sm" variant="secondary" :disabled="busy" @click="$emit('details')">{{
        t('Device details')
      }}</BaseButton
      ><BaseButton
        v-if="canRevoke && !historical"
        size="sm"
        variant="ghost"
        :disabled="busy"
        @click="$emit('revoke')"
        >{{ t('Revoke') }}</BaseButton
      >
    </div>
  </article>
</template>
