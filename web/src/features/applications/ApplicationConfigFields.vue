<script setup lang="ts">
import type { ApplicationFieldSchema } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
defineProps<{
  fields: Array<{ name: string; field: ApplicationFieldSchema }>
  draft: Record<string, string | boolean>
  jsonFields: Record<string, string>
  requiredFields: Set<string>
}>()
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
</script>
<template>
  <div class="grid gap-4 sm:grid-cols-2">
    <template v-for="{ name, field } in fields" :key="name">
      <BaseSwitch
        v-if="field.type === 'boolean'"
        :model-value="Boolean(draft[name])"
        :label="label(name, field)"
        :hint="field.description ? t(field.description) : undefined"
        @update:model-value="emit('field', name, $event)"
      />
      <BaseSelect
        v-else-if="field.enum"
        :model-value="String(draft[name] ?? '')"
        :label="label(name, field)"
        :hint="field.description ? t(field.description) : undefined"
        :options="
          field.enum.map((value) => ({ value: String(value), label: optionLabel(name, value) }))
        "
        :required="requiredFields.has(name)"
        @update:model-value="emit('field', name, String($event ?? ''))"
      />
      <BaseTextarea
        v-else-if="field.type === 'array' || field.type === 'object'"
        :model-value="jsonFields[name] || ''"
        :label="label(name, field)"
        @update:model-value="emit('json', name, String($event ?? ''))"
      />
      <BaseTextarea
        v-else-if="name === 'tls_ca_pem' || name === 'rsa_public_key_pem'"
        :model-value="String(draft[name] ?? '')"
        :label="label(name, field)"
        :hint="field.description ? t(field.description) : undefined"
        :required="requiredFields.has(name)"
        @update:model-value="emit('field', name, String($event ?? ''))"
      />
      <BaseInput
        v-else
        :data-config-field="name"
        :model-value="String(draft[name] ?? '')"
        :label="label(name, field)"
        :hint="field.description ? t(field.description) : undefined"
        :type="field.type === 'number' || field.type === 'integer' ? 'number' : 'text'"
        :min="field.minimum"
        :max="field.maximum"
        :step="field.type === 'number' ? 'any' : undefined"
        :placeholder="
          field['x-veilway-placeholder'] ||
          (name === 'port' && typeof field.default === 'number' ? String(field.default) : undefined)
        "
        :required="requiredFields.has(name)"
        @update:model-value="emit('field', name, String($event ?? ''))"
      />
    </template>
  </div>
</template>
