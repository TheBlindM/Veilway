<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import { isSql, restrictedPolicy, type AccessDraft } from '../../lib/access-policy'
import {
  effective,
  differences,
  type Binding,
  empty,
  merge,
  title,
  type Family,
  type Template,
  groups,
  rank,
  choices,
} from '../../lib/permissions'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import RuleEditor from './RuleEditor.vue'
const draft = defineModel<AccessDraft>({ required: true })
const props = defineProps<{ slug: string; database: string; jump: boolean; original?: unknown }>()
const family = computed<Family | undefined>(() => {
  const d = draft.value
  if (isSql(d.kind)) return 'sql'
  if (d.kind === 'redis_query_only') return 'redis'
  if (d.kind === 'http_routes') return 'http'
  if (d.ssh.exec === 'controlled') return 'shell'
  if (d.ssh.exec === 'fixed') return 'fixed'
  return undefined
})
const versions = ref<Template[]>([])
const failed = ref(false)
watch(
  () => props.slug,
  async (slug) => {
    versions.value = []
    failed.value = false
    if (!slug) return
    try {
      const data = await api.permissionTemplates(slug)
      if (props.slug === slug) versions.value = data.templates || []
    } catch {
      failed.value = true
    }
  },
  { immediate: true },
)
const binding = computed(() => draft.value.binding)
const selected = computed(() =>
  versions.value.find((v) => v.id === binding.value?.id && v.version === binding.value.version),
)
const key = (v: Template) => v.id + ':' + v.version
const options = computed(() => [
  { value: 'local', label: t('Independent rules') },
  ...versions.value
    .filter((v) => v.family === family.value)
    .map((v) => ({ value: key(v), label: title(v) + ' · v' + v.version })),
])
function change(value: string) {
  const v = versions.value.find((item) => key(item) === value)
  if (!family.value) return
  const overrides =
    selected.value && selected.value.family !== family.value
      ? empty()
      : binding.value?.overrides || empty()
  if (!v) {
    if (binding.value?.id && !selected.value) return
    draft.value.binding = {
      id: '',
      version: 0,
      follow: false,
      overrides: merge(family.value, selected.value?.rules, overrides),
    }
  } else
    draft.value.binding = {
      id: v.id,
      version: v.version,
      follow: versions.value.find((x) => x.id === v.id) === v,
      overrides,
    }
}
const incompatible = computed(
  () => !!(binding.value?.id && selected.value && selected.value.family !== family.value),
)
const scope = computed(() => {
  try {
    return restrictedPolicy(draft.value, props.database, props.jump)
  } catch {
    return undefined
  }
})
function resolve(b?: Binding) {
  const f = family.value || 'sql'
  const v = versions.value.find((x) => x.id === b?.id && x.version === b.version)
  if (scope.value) return effective({ scope: scope.value, family: f, binding: b ?? null }, v)
  return merge(f, v?.rules, b?.overrides)
}
const result = computed(() => resolve(binding.value))
const changes = computed(() =>
  differences(family.value || 'sql', resolve(props.original as Binding | undefined), result.value),
)
</script>
<template>
  <div v-if="family" class="space-y-3 rounded-xl border border-line p-3">
    <BaseSelect
      :label="t('Permission template')"
      :model-value="selected ? key(selected) : 'local'"
      :options="options"
      @update:model-value="change"
    />
    <p v-if="failed" class="text-xs text-danger">{{ t('Could not load templates.') }}</p>
    <BaseSwitch
      v-if="binding?.id && selected"
      v-model="binding.follow"
      :disabled="versions.find((v) => v.id === binding?.id) !== selected"
      :label="t('Follow latest version')"
    />
    <p class="text-xs text-muted">
      {{ t('Application limits always apply. Detaching keeps the current rules.') }}
    </p>
    <p v-if="incompatible" class="text-xs text-danger">
      {{ t('Select a compatible template for the new command mode.') }}
    </p>
    <template v-else-if="binding && (!binding.id || selected)">
      <p class="font-medium text-xs">{{ t(scope ? 'Effective permissions' : 'Template rules') }}</p>
      <div class="flex flex-wrap gap-2 text-xs">
        <span class="rounded bg-surface-2 px-2 py-1" v-for="([name], g) in groups[family]" :key="g"
          >{{ t(name) }} · {{ t(choices[rank(result, g)]) }}</span
        ><span v-if="result.ai">AI</span>
      </div>
      <div
        v-for="c in changes"
        :key="c.text"
        class="text-xs"
        :class="c.wider ? 'text-danger' : 'text-muted'"
      >
        {{ t(c.wider ? 'Expanded' : 'Restricted') }} · {{ c.text }}
      </div>
      <details>
        <summary class="cursor-pointer text-sm font-medium">
          {{ t(binding.id ? 'Additional restrictions' : 'Independent rules') }}
        </summary>
        <RuleEditor v-model="binding.overrides" :family="family" :base="selected?.rules" />
      </details>
    </template>
    <button type="button" v-else-if="!binding" class="text-sm text-accent" @click="change('local')">
      {{ t('Configure operation groups') }}
    </button>
  </div>
</template>
