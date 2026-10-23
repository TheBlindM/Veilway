<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type ConnectionRoute,
  type CredentialSummary,
  type Workspace,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import ConnectionRouteEditor from '../../components/domain/ConnectionRouteEditor.vue'

const props = defineProps<{
  workspace: Workspace
  kind: 'mysql' | 'redis'
}>()
const open = defineModel<boolean>({ default: false })
const emit = defineEmits<{ saved: [] }>()

const name = ref('')
const host = ref('')
const port = ref(3306)
const database = ref('')
const keyPrefix = ref('veilway:')
const redisDatabase = ref(0)
const tls = ref(true)
const credentialRef = ref('')
const route = ref<ConnectionRoute>({ proxy: null, jump_hosts: [] })
const credentials = ref<CredentialSummary[]>([])
const busy = ref(false)
const error = ref('')
let generation = 0

const isMysql = computed(() => props.kind === 'mysql')
const title = computed(() => (isMysql.value ? t('New MySQL application') : t('New Redis application')))

watch(open, async (value) => {
  if (!value) return
  const version = ++generation
  name.value = ''
  host.value = ''
  port.value = isMysql.value ? 3306 : 6379
  database.value = isMysql.value ? 'ops' : ''
  keyPrefix.value = 'veilway:'
  redisDatabase.value = 0
  tls.value = true
  credentialRef.value = ''
  route.value = { proxy: null, jump_hosts: [] }
  error.value = ''
  busy.value = false
  try {
    const list = await api.listCredentials(props.workspace.slug)
    if (generation === version) credentials.value = list
  } catch {
    if (generation === version) credentials.value = []
  }
})

async function submit() {
  error.value = ''
  if (!name.value.trim() || !host.value.trim() || !credentialRef.value) {
    error.value = t('Name, host and credential are required.')
    return
  }
  busy.value = true
  try {
    const base = {
      name: name.value.trim(),
      credential_ref: credentialRef.value,
    }
    const endpoint = { host: host.value.trim(), port: Number(port.value) || (isMysql.value ? 3306 : 6379) }
    const created = isMysql.value
      ? await api.createMysqlTarget(props.workspace.slug, {
          ...base,
          connection: {
            protocol: 'mysql',
            endpoint,
            database: database.value.trim(),
            queries: {},
            tls: tls.value,
            route: route.value,
          },
        })
      : await api.createRedisTarget(props.workspace.slug, {
          ...base,
          connection: {
            protocol: 'redis',
            endpoint,
            key_prefix: keyPrefix.value.trim(),
            database: Number(redisDatabase.value) || 0,
            tls: tls.value,
            route: route.value,
          },
        })
    await api.setApplicationPolicy(props.workspace.slug, created.id, {
      enabled: true,
      max_duration_seconds: 30,
    })
    open.value = false
    emit('saved')
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('Failed to create application.')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BaseModal v-model="open" :title="title" size="2xl">
    <form class="grid gap-4" @submit.prevent="submit">
      <div class="grid gap-4 sm:grid-cols-2">
        <BaseInput v-model="name" :label="t('Application name')" required />
        <label class="grid gap-1.5 text-xs text-muted">
          {{ t('Credential') }}
          <select
            v-model="credentialRef"
            class="rounded-md border border-line bg-surface-1 px-3 py-2 text-ink"
            required
          >
            <option value="">{{ t('Select a stored credential') }}</option>
            <option v-for="credential in credentials" :key="credential.id" :value="credential.id">
              {{ credential.name }} · {{ credential.kind }}
            </option>
          </select>
        </label>
      </div>
      <p class="text-xs text-muted">
        {{
          t(
            'The credential is resolved by the gateway and must contain username:password (MySQL) or ACL user:password (Redis).',
          )
        }}
      </p>
      <div class="grid gap-4 sm:grid-cols-3">
        <BaseInput v-model="host" :label="t('Host')" required />
        <BaseInput v-model="port" type="number" :label="t('Port')" required />
        <BaseInput
          v-if="isMysql"
          v-model="database"
          :label="t('Database')"
          placeholder="ops"
          required
        />
        <BaseInput
          v-else
          v-model="keyPrefix"
          :label="t('Key prefix')"
          :hint="t('Must end with a colon, for example veilway:')"
          required
        />
      </div>
      <div v-if="!isMysql" class="grid gap-4 sm:grid-cols-3">
        <BaseInput v-model="redisDatabase" type="number" :label="t('Redis database index')" />
      </div>
      <BaseSwitch
        v-model="tls"
        :label="t('TLS to the database')"
        :hint="t('Verifies the upstream certificate; disable only for trusted plaintext links.')"
      />
      <ConnectionRouteEditor v-model="route" />
      <p v-if="error" role="alert" class="rounded-lg bg-danger/10 p-3 text-sm text-danger">
        {{ error }}
      </p>
      <div class="flex justify-end gap-3">
        <BaseButton type="button" variant="secondary" @click="open = false">{{
          t('Cancel')
        }}</BaseButton>
        <BaseButton type="submit" :loading="busy">{{ t('Create and enable') }}</BaseButton>
      </div>
    </form>
  </BaseModal>
</template>
