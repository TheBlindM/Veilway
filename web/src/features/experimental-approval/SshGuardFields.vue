<script setup lang="ts">
import { ref, watch } from 'vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import { t } from '../../lib/i18n'
import { defaultSshGuard, type SshGuardPolicy } from './api'

const policy = defineModel<SshGuardPolicy>({ required: true })
const commands = ref('')
const services = ref('')

function parse(raw: string, separator: string) {
  return raw
    .split(separator)
    .map((item) => item.trim())
    .filter(Boolean)
}

// Preserve separators while typing. Command arguments can themselves contain commas.
watch(
  policy,
  (next) => {
    if (JSON.stringify(parse(commands.value, '\n')) !== JSON.stringify(next.commands ?? [])) {
      commands.value = next.commands?.join('\n') ?? ''
    }
    if (
      JSON.stringify(parse(services.value, ',')) !== JSON.stringify(next.controlled?.services ?? [])
    ) {
      services.value = next.controlled?.services?.join(', ') ?? ''
    }
  },
  { immediate: true },
)

function switchMode(mode: string) {
  if (policy.value.mode !== mode) {
    policy.value = mode === 'fixed' ? { mode, commands: [] } : defaultSshGuard()
  }
}
function setCommands(value: string) {
  commands.value = value
  policy.value = { ...policy.value, commands: parse(value, '\n') }
}
function setServices(value: string | number | null) {
  if (!policy.value.controlled) return
  services.value = String(value ?? '')
  policy.value = {
    ...policy.value,
    controlled: { ...policy.value.controlled, services: parse(services.value, ',') },
  }
}
function setPreset(value: string) {
  if (!policy.value.controlled) return
  policy.value = {
    ...policy.value,
    controlled: {
      ...policy.value.controlled,
      template: value === 'operations' ? 'operations' : 'diagnostic',
    },
  }
}
</script>

<template>
  <BaseSelect
    :model-value="policy.mode"
    data-ssh-guard-mode
    :label="t('SSH guard mode')"
    :options="[
      { value: 'controlled', label: t('Controlled interactive shell') },
      { value: 'fixed', label: t('Fixed exec command allowlist') },
    ]"
    @update:model-value="switchMode"
  />
  <BaseTextarea
    v-if="policy.mode === 'fixed'"
    :model-value="commands"
    :label="t('Allowed fixed commands (one per line)')"
    data-fixed-commands
    :rows="3"
    required
    :placeholder="'uptime\ndf -h'"
    @update:model-value="setCommands"
  />
  <div v-else-if="policy.controlled" class="grid gap-3 sm:grid-cols-2">
    <BaseSelect
      :model-value="policy.controlled.template"
      :label="t('Shell preset')"
      :options="[
        { value: 'diagnostic', label: t('Read-only diagnostics') },
        { value: 'operations', label: t('Service operations (restart requires approval)') },
      ]"
      @update:model-value="setPreset"
    />
    <BaseInput
      :model-value="services"
      :label="t('Allowed systemd services (comma-separated)')"
      placeholder="orders.service, nginx.service"
      @update:model-value="setServices"
    />
  </div>
</template>
