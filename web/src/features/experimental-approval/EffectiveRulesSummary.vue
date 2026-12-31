<script setup lang="ts">
import { t } from '../../lib/i18n'
import type { EffectiveRules } from './api'

defineProps<{ effective: EffectiveRules; groupId?: string }>()
</script>

<template>
  <div data-effective-rules class="grid min-w-0 gap-2 text-xs">
    <ul v-if="effective.sources.length" class="grid gap-1">
      <li
        v-for="source in effective.sources"
        :key="source.group_id || 'application'"
        class="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-1"
      >
        <span class="break-all text-muted" :title="source.group_id || undefined">
          {{
            !source.group_id
              ? t('This application')
              : source.group_id === groupId
                ? t('This folder')
                : t('Inherited from {name}', { name: source.group_name || source.group_id })
          }}
        </span>
        <strong class="break-all font-medium"
          >{{ source.template_name }} · v{{ source.version }}</strong
        >
        <span class="text-muted">{{
          t(source.follow_latest ? 'Follow latest' : 'Pinned version')
        }}</span>
      </li>
    </ul>
    <dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">
      <dt class="text-muted">{{ t('Denied') }}</dt>
      <dd class="font-mono" :class="effective.rules.deny.length > 0 && 'text-danger'">
        {{ effective.rules.deny.join(', ') || '—' }}
      </dd>
      <dt class="text-muted">{{ t('Approval required') }}</dt>
      <dd class="font-mono">{{ effective.rules.approve.join(', ') || '—' }}</dd>
      <dt class="text-muted">{{ t('AI risk review') }}</dt>
      <dd>{{ t(effective.rules.ai ? 'Enabled' : 'Disabled') }}</dd>
    </dl>
  </div>
</template>
