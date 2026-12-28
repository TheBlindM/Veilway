<script setup lang="ts">
import type { JumpSyncSchedule } from '../../lib/api'
import { formatDateTime, t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import { scheduleError } from './jump-sync'

defineProps<{ schedule: JumpSyncSchedule; disabled: boolean; ready: boolean }>()
defineEmits<{ run: []; stop: []; configure: [] }>()
</script>

<template>
  <section
    class="flex min-w-0 flex-wrap items-center justify-between gap-x-4 gap-y-2"
    :aria-label="t('Automatic sync')"
  >
    <div class="grid min-w-0 gap-1.5 text-muted [overflow-wrap:anywhere]">
      <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span class="inline-flex items-center gap-1.5 font-medium text-ink">
          <BaseIcon
            name="refresh"
            :class="schedule.paused || schedule.last_error ? 'text-warn' : 'text-ok'"
            :size="15"
          />
          {{
            schedule.paused
              ? t('Automatic sync paused')
              : t('Sync every {minutes} min', { minutes: schedule.interval_minutes })
          }}
        </span>
        <bdi>{{ schedule.organization.name }}</bdi>
        <bdi>{{ schedule.base_url }}</bdi>
        <span class="inline-flex min-w-0 items-center gap-1">
          <BaseIcon name="key" :size="14" /><bdi>{{ schedule.credential_name }}</bdi>
        </span>
      </div>
      <div class="flex flex-wrap gap-x-3 gap-y-1 tabular-nums">
        <span>{{ t('Last sync {time}', { time: formatDateTime(schedule.last_synced_at) }) }}</span>
        <span v-if="!schedule.paused">{{
          t('Next sync {time}', { time: formatDateTime(schedule.next_run_at) })
        }}</span>
      </div>
      <p v-if="schedule.last_error" role="status" class="text-warn">
        {{ t(scheduleError(schedule.last_error)) }}
      </p>
    </div>
    <div class="flex flex-wrap items-center gap-1">
      <BaseButton
        v-if="schedule.last_error !== 'configuration'"
        size="sm"
        variant="secondary"
        :disabled="disabled || !ready"
        @click="$emit('run')"
      >
        {{ t(schedule.paused ? 'Sync and resume' : 'Sync now') }}
      </BaseButton>
      <BaseButton
        size="sm"
        variant="ghost"
        :disabled="disabled || !ready"
        @click="$emit('configure')"
      >
        {{ t('Set up again') }}
      </BaseButton>
      <BaseButton size="sm" variant="ghost" :disabled="disabled" @click="$emit('stop')">
        {{ t('Stop automatic sync') }}
      </BaseButton>
    </div>
  </section>
</template>
