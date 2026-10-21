<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type ConnectionRoute,
  type CredentialSummary,
  type SshTarget,
  type Workspace,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import { authState } from '../../lib/auth-session'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import ConnectionRouteEditor from '../../components/domain/ConnectionRouteEditor.vue'

const props = defineProps<{
  workspace: Workspace
  target: SshTarget | null
}>()
const open = defineModel<boolean>({ default: false })
const emit = defineEmits<{ submitted: [] }>()

const host = ref(''),
  port = ref(22),
  user = ref(''),
  reference = ref(''),
  note = ref('')
const route = ref<ConnectionRoute>({ proxy: null, jump_hosts: [] })
const credentials = ref<CredentialSummary[]>([])
const loading = ref(false),
  busy = ref(false),
  error = ref('')
let generation = 0

const ownCredentials = computed(() =>
  credentials.value.filter(
    (credential) =>
      (credential.kind === 'password' || credential.kind === 'keypair') &&
      credential.material_owner_id === authState.user?.subject,
  ),
)
const credentialNames = computed(() =>
  Object.fromEntries(
    credentials.value.flatMap((credential) => [
      [credential.id, credential.name],
      [`cred_${credential.id}`, credential.name],
    ]),
  ),
)
const selected = computed(() =>
  ownCredentials.value.find(
    (credential) =>
      reference.value === credential.id || reference.value === `cred_${credential.id}`,
  ),
)
const authentication = computed(() => {
  if (props.target && reference.value === props.target.credential_ref)
    return props.target.authentication
  return selected.value?.kind === 'keypair' ? 'private_key' : 'password'
})
const currentIsOwn = computed(() =>
  ownCredentials.value.some(
    (credential) =>
      reference.value === credential.id || reference.value === `cred_${credential.id}`,
  ),
)

watch(
  open,
  async (value) => {
    const version = ++generation
    error.value = ''
    busy.value = false
    if (!value) return
    const target = props.target
    host.value = target?.host ?? ''
    port.value = target?.port ?? 22
    user.value = target?.user ?? ''
    reference.value = target?.credential_ref ?? ''
    note.value = ''
    route.value = target
      ? JSON.parse(JSON.stringify(target.connection_route))
      : { proxy: null, jump_hosts: [] }
    loading.value = true
    credentials.value = []
    try {
      const list = await api.listCredentials(props.workspace.slug)
      if (generation !== version) return
      credentials.value = list
    } catch (cause) {
      if (generation === version)
        error.value = cause instanceof ApiError ? cause.message : t('Unable to load credentials.')
    } finally {
      if (generation === version) loading.value = false
    }
  },
  { flush: 'sync' },
)
watch(
  () => props.workspace.slug,
  () => {
    generation++
    open.value = false
  },
  { flush: 'sync' },
)
onBeforeUnmount(() => {
  generation++
})

async function submit() {
  const target = props.target
  if (!target || busy.value || loading.value) return
  if (!host.value.trim() || !user.value.trim() || !reference.value.trim()) {
    error.value = t('Host, SSH account and credential are required.')
    return
  }
  busy.value = true
  error.value = ''
  try {
    await api.createSshConnectionProposal(props.workspace.slug, {
      target_id: target.id,
      proposed: {
        host: host.value.trim(),
        port: Number(port.value),
        user: user.value.trim(),
        credential_ref: reference.value.trim(),
        authentication: authentication.value,
        connection_route: route.value,
      },
      note: note.value.trim() || undefined,
    })
    emit('submitted')
    open.value = false
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('Unable to submit the change.')
  } finally {
    busy.value = false
  }
}
</script>
<template>
  <BaseModal v-model="open" :title="t('Propose connection change')" size="2xl"
    ><form id="ssh-connection-proposal-form" class="grid gap-5" @submit.prevent="submit">
      <p v-if="target" class="text-sm">
        {{ target.name }} · {{ target.user }}@{{ target.host }}:{{ target.port }}
      </p>
      <p class="rounded-lg bg-accent-dim p-3 text-sm">
        {{
          t(
            'The workspace owner must approve this change. The current connection stays active and existing Agents keep using it until approval.',
          )
        }}
      </p>
      <p role="note" class="rounded-lg bg-surface-2 p-3 text-xs text-muted">
        {{
          t(
            'Approval sends the selected credential to the proposed host and account. Only request hosts you trust.',
          )
        }}
      </p>
      <p v-if="error" role="alert" class="rounded-lg bg-danger/10 p-3 text-sm text-danger">
        {{ error }}
      </p>
      <div class="grid gap-4 sm:grid-cols-2">
        <BaseInput v-model="host" :label="t('Host')" required placeholder="dev.internal" />
        <BaseInput v-model="user" :label="t('SSH Account')" required />
      </div>
      <label class="grid gap-2 text-sm"
        ><span>{{ t('Credential') }}</span
        ><select
          v-model="reference"
          :disabled="loading || busy"
          class="base-input rounded-lg border border-line bg-surface-1 p-2"
          required
        >
          <option v-if="target && !currentIsOwn" :value="target.credential_ref">
            {{ t('Current credential') }} ·
            {{ credentialNames[target.credential_ref] || target.credential_ref }}
          </option>
          <option
            v-for="credential in ownCredentials"
            :key="credential.id"
            :value="`cred_${credential.id}`"
          >
            {{ credential.name }} ·
            {{ credential.kind === 'keypair' ? t('Private key') : t('Password') }}
          </option>
        </select></label
      >
      <p class="text-xs text-muted">
        {{
          t(
            'You can keep the current credential or use material you registered yourself. A new credential can be created in the credential library first.',
          )
        }}
      </p>
      <BaseTextarea
        v-model="note"
        :label="t('Reason for the change')"
        :rows="2"
        :hint="t('Shared with the owner when they review this request.')"
      />
      <details class="rounded-lg border border-line p-4">
        <summary class="cursor-pointer text-sm text-muted">{{ t('Advanced settings') }}</summary>
        <div class="mt-4 grid gap-4">
          <BaseInput
            v-model="port"
            type="number"
            :min="1"
            :max="65535"
            :label="t('Port')"
            required
          />
          <ConnectionRouteEditor v-model="route" />
        </div>
      </details>
    </form>
    <template #footer
      ><BaseButton variant="secondary" :disabled="busy" @click="open = false">{{
        t('Cancel')
      }}</BaseButton
      ><BaseButton
        type="submit"
        form="ssh-connection-proposal-form"
        :loading="busy"
        :disabled="loading"
        >{{ t('Submit for owner approval') }}</BaseButton
      ></template
    ></BaseModal
  >
</template>
