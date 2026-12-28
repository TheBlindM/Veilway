<script setup lang="ts">
import { t } from '../../lib/i18n'
import { choices, groups, rank, type Rules, type Family } from '../../lib/permissions'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
const rules = defineModel<Rules>({ required: true })
defineProps<{ family: Family; base?: Rules; readonly?: boolean }>()
function set(g: string, n: number) {
  const r = rules.value
  r.deny = r.deny.filter((x) => x !== g)
  r.approve = r.approve.filter((x) => x !== g)
  if (n) r[n === 2 ? 'deny' : 'approve'].push(g)
}
</script>
<template>
  <div class="divide-y divide-line text-sm">
    <div
      v-for="([label, sample], g) in groups[family]"
      :key="g"
      class="flex flex-wrap items-center justify-between gap-2 py-3"
    >
      <div>
        <div class="font-medium">{{ t(label) }}</div>
        <div class="text-xs text-muted">{{ t(sample) }}</div>
      </div>
      <span v-if="readonly" class="text-xs font-medium">{{ t(choices[rank(rules, g)]) }}</span>
      <div
        v-else
        class="inline-flex rounded-lg border border-line bg-surface-0 p-1"
        role="group"
        :aria-label="t(label)"
      >
        <button
          type="button"
          v-for="(choice, i) in choices"
          :key="choice"
          :aria-pressed="rank(rules, g) === i"
          :disabled="!!base && i !== 0 && i < rank(base, g)"
          class="rounded-md px-2 py-1 text-xs disabled:opacity-40"
          :class="
            rank(rules, g) === i ? 'bg-surface-1 shadow-sm font-semibold text-ink' : 'text-muted'
          "
          @click="set(g, i)"
        >
          {{ t(base && i === 0 ? 'Inherit' : choice) }}
        </button>
      </div>
    </div>
    <div class="pt-3">
      <BaseSwitch
        v-model="rules.ai"
        :disabled="readonly"
        :label="t('AI risk review')"
        :hint="
          t(
            'Only operation groups and counts go to the model. Unavailable or uncertain results require manual approval.',
          )
        "
      />
    </div>
  </div>
</template>
