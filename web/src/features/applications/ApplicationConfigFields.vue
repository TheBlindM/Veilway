<script setup lang="ts">
import { computed } from 'vue'
import type { ApplicationFieldSchema } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'

type FieldEntry = { name: string; field: ApplicationFieldSchema }

const props = withDefaults(
  defineProps<{
    fields: Array<FieldEntry>
    draft: Record<string, string | boolean>
    jsonFields: Record<string, string>
    requiredFields: Set<string>
    layout?: 'grid' | 'list'
  }>(),
  { layout: 'grid' },
)
const emit = defineEmits<{
  field: [name: string, value: string | boolean]
  json: [name: string, value: string]
}>()

const overrides: Record<string, string> = {
  user: 'Remote user',
  tls: 'Use TLS',
  host_key_sha256: 'Host key sha256',
  key_prefix: 'Key prefix',
}
const label = (name: string, field: ApplicationFieldSchema) => {
  const spaced = name.replace(/[_-]+/g, ' ')
  return t(field.title || overrides[name] || spaced.charAt(0).toUpperCase() + spaced.slice(1))
}
const hint = (name: string, field: ApplicationFieldSchema) => {
  if (name === 'tls') return undefined
  return field.description ? t(field.description) : undefined
}
const authLabels: Record<string, string> = {
  none: 'No authentication',
  bearer: 'Bearer',
  header: 'Custom header',
  query: 'Query parameter',
  basic: 'Basic',
}
function optionLabel(name: string, value: unknown) {
  const key = String(value)
  return t(name === 'authentication' && Object.hasOwn(authLabels, key) ? authLabels[key] : key)
}

/** Pair Host + Port into a single proportional row (like Tabby's connection bar). */
const hostPortPair = computed(() => {
  if (props.layout !== 'grid') return null
  const host = props.fields.find((item) => item.name === 'host')
  const port = props.fields.find((item) => item.name === 'port')
  if (!host || !port) return null
  return { host, port }
})
const remainingFields = computed(() => {
  if (!hostPortPair.value) return props.fields
  return props.fields.filter((item) => item.name !== 'host' && item.name !== 'port')
})

const FULL_WIDTH_FIELDS = new Set([
  'description',
  'tls_ca_pem',
  'rsa_public_key_pem',
  'allowed_methods',
  'allowed_headers',
])
function isFullWidth(name: string, field: ApplicationFieldSchema) {
  return (
    FULL_WIDTH_FIELDS.has(name) ||
    field.type === 'boolean' ||
    field.type === 'array' ||
    field.type === 'object'
  )
}
</script>

<template>
  <div v-if="layout === 'list'" class="divide-y divide-line">
    <div v-for="{ name, field } in fields" :key="name" class="py-3 first:pt-0 last:pb-0">
      <BaseSwitch
        v-if="field.type === 'boolean'"
        align="between"
        :model-value="Boolean(draft[name])"
        :label="label(name, field)"
        :hint="hint(name, field)"
        @update:model-value="emit('field', name, $event)"
      />
      <BaseInput
        v-else
        :data-config-field="name"
        :model-value="String(draft[name] ?? '')"
        :label="label(name, field)"
        :hint="hint(name, field)"
        :type="field.type === 'number' || field.type === 'integer' ? 'number' : 'text'"
        :min="field.minimum"
        :max="field.maximum"
        :step="field.type === 'number' ? 'any' : undefined"
        :placeholder="field['x-veilway-placeholder']"
        :required="requiredFields.has(name)"
        @update:model-value="emit('field', name, String($event ?? ''))"
      />
    </div>
  </div>
  <div v-else class="grid gap-4">
    <div v-if="hostPortPair" class="grid gap-3 sm:grid-cols-[minmax(0,1fr)_7.5rem]">
      <BaseInput
        data-config-field="host"
        :model-value="String(draft.host ?? '')"
        :label="label('host', hostPortPair.host.field)"
        :hint="hint('host', hostPortPair.host.field)"
        :placeholder="hostPortPair.host.field['x-veilway-placeholder']"
        :required="requiredFields.has('host')"
        @update:model-value="emit('field', 'host', String($event ?? ''))"
      />
      <BaseInput
        data-config-field="port"
        :model-value="String(draft.port ?? '')"
        :label="label('port', hostPortPair.port.field)"
        :hint="hint('port', hostPortPair.port.field)"
        type="number"
        :min="hostPortPair.port.field.minimum"
        :max="hostPortPair.port.field.maximum"
        :placeholder="
          hostPortPair.port.field['x-veilway-placeholder'] ||
          (typeof hostPortPair.port.field.default === 'number'
            ? String(hostPortPair.port.field.default)
            : undefined)
        "
        :required="requiredFields.has('port')"
        @update:model-value="emit('field', 'port', String($event ?? ''))"
      />
    </div>
    <div v-if="remainingFields.length" class="grid gap-4 sm:grid-cols-2">
      <template v-for="{ name, field } in remainingFields" :key="name">
        <div v-if="field.type === 'boolean'" class="sm:col-span-2">
          <BaseSwitch
            :model-value="Boolean(draft[name])"
            :label="label(name, field)"
            :hint="hint(name, field)"
            @update:model-value="emit('field', name, $event)"
          />
        </div>
        <BaseSelect
          v-else-if="field.enum"
          :class="{ 'sm:col-span-2': isFullWidth(name, field) }"
          :model-value="String(draft[name] ?? '')"
          :label="label(name, field)"
          :hint="hint(name, field)"
          :options="
            field.enum.map((value) => ({ value: String(value), label: optionLabel(name, value) }))
          "
          :required="requiredFields.has(name)"
          @update:model-value="emit('field', name, String($event ?? ''))"
        />
        <BaseTextarea
          v-else-if="field.type === 'array' || field.type === 'object'"
          class="sm:col-span-2"
          :model-value="jsonFields[name] || ''"
          :label="label(name, field)"
          @update:model-value="emit('json', name, String($event ?? ''))"
        />
        <BaseTextarea
          v-else-if="name === 'tls_ca_pem' || name === 'rsa_public_key_pem'"
          class="sm:col-span-2"
          :model-value="String(draft[name] ?? '')"
          :label="label(name, field)"
          :hint="hint(name, field)"
          :required="requiredFields.has(name)"
          @update:model-value="emit('field', name, String($event ?? ''))"
        />
        <BaseInput
          v-else
          :class="{ 'sm:col-span-2': isFullWidth(name, field) }"
          :data-config-field="name"
          :model-value="String(draft[name] ?? '')"
          :label="label(name, field)"
          :hint="hint(name, field)"
          :type="field.type === 'number' || field.type === 'integer' ? 'number' : 'text'"
          :min="field.minimum"
          :max="field.maximum"
          :step="field.type === 'number' ? 'any' : undefined"
          :placeholder="
            field['x-veilway-placeholder'] ||
            (name === 'port' && typeof field.default === 'number'
              ? String(field.default)
              : undefined)
          "
          :required="requiredFields.has(name)"
          @update:model-value="emit('field', name, String($event ?? ''))"
        />
      </template>
    </div>
  </div>
</template>
