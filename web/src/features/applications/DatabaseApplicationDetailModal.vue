<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, ApiError, type MysqlTarget, type RedisTarget, type Workspace } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'

const props = defineProps<{
  workspace: Workspace
  kind: 'mysql' | 'redis'
  target: MysqlTarget | RedisTarget | null
}>()
const open = defineModel<boolean>({ default: false })
const emit = defineEmits<{ changed: [] }>()

const enabled = ref(false)
const busy = ref(false)
const confirmDelete = ref(false)
const error = ref('')

const title = computed(() => props.target?.name || (props.kind === 'mysql' ? 'MySQL' : 'Redis'))
const endpoint = computed(() =>
  props.target ? `${props.target.connection.endpoint.host}:${props.target.connection.endpoint.port}` : '',
)
const detail = computed(() => {
  if (!props.target) return ''
  if (props.kind === 'mysql') {
    return `${(props.target as MysqlTarget).connection.database} · ${props.target.credential_ref}`
  }
  return `${(props.target as RedisTarget).connection.key_prefix} · ${props.target.credential_ref}`
})

watch(open, (value) => {
  if (!value || !props.target) return
  enabled.value = props.target.policy.enabled
  confirmDelete.value = false
  error.value = ''
  busy.value = false
})

async function togglePolicy() {
  if (!props.target) return
  busy.value = true
  error.value = ''
  try {
    await api.setApplicationPolicy(props.workspace.slug, props.target.id, {
      enabled: !enabled.value,
      max_duration_seconds: props.target.policy.max_duration_seconds,
    })
    enabled.value = !enabled.value
    emit('changed')
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('Failed to update application.')
  } finally {
    busy.value = false
  }
}

async function remove() {
  if (!props.target) return
  if (!confirmDelete.value) {
    confirmDelete.value = true
    return
  }
  busy.value = true
  error.value = ''
  try {
    if (props.kind === 'mysql') {
      await api.deleteMysqlTarget(props.workspace.slug, props.target.id)
    } else {
      await api.deleteRedisTarget(props.workspace.slug, props.target.id)
    }
    open.value = false
    emit('changed')
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('Failed to delete application.')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BaseModal v-model="open" :title="title" size="xl">
    <div v-if="target" class="grid gap-5">
      <p class="text-xs uppercase tracking-wider text-muted">
        {{ kind === 'mysql' ? 'MySQL' : 'Redis' }}
      </p>
      <p class="break-all font-mono text-sm">{{ endpoint }}</p>
      <p class="text-sm text-muted">{{ detail }}</p>
      <div class="rounded-lg border border-line p-4">
        <BaseSwitch
          :model-value="enabled"
          :disabled="busy"
          :label="t('Agent access')"
          :hint="
            enabled
              ? t('Authorized devices may invoke this application.')
              : t('The application is hidden from agents until enabled.')
          "
          @update:model-value="togglePolicy"
        />
      </div>
      <p v-if="error" role="alert" class="rounded-lg bg-danger/10 p-3 text-sm text-danger">
        {{ error }}
      </p>
      <div class="flex justify-between gap-3">
        <BaseButton variant="danger" :loading="busy" @click="remove">
          {{ confirmDelete ? t('Confirm delete') : t('Delete application') }}
        </BaseButton>
        <BaseButton variant="secondary" @click="open = false">{{ t('Close') }}</BaseButton>
      </div>
    </div>
  </BaseModal>
</template>
