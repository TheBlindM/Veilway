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
import BaseModal from '../../components/base/BaseModal.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import { ownsWorkspace } from '../../app/workspace'
import { authState } from '../../lib/auth-session'
import BaseButton from '../../components/base/BaseButton.vue'
import ConnectionRouteEditor from '../../components/domain/ConnectionRouteEditor.vue'
const props = defineProps<{
  workspace: Workspace
  target?: SshTarget | null
  expectedVersion?: number
}>()
const open = defineModel<boolean>({ default: false })
const emit = defineEmits<{ saved: [target: SshTarget] }>()
const name = ref(''),
  host = ref(''),
  user = ref('developer'),
  description = ref('')
const port = ref(22),
  pin = ref('')
const route = ref<ConnectionRoute>({ proxy: null, jump_hosts: [] })
const credentials = ref<CredentialSummary[]>([])
const mode = ref('existing'),
  reference = ref(''),
  credentialName = ref('')
const kind = ref<'password' | 'keypair'>('keypair'),
  material = ref(''),
  passphrase = ref('')
const busy = ref(false),
  loading = ref(false),
  error = ref(''),
  notice = ref('')
let generation = 0
const options = computed(() =>
  credentials.value.filter(
    (c) =>
      (c.kind === 'password' || c.kind === 'keypair') &&
      (ownsWorkspace.value || c.material_owner_id === authState.user?.subject),
  ),
)
const editableConnection = computed(() => ownsWorkspace.value || !props.target)
const external = computed(
  () =>
    props.target?.credential_ref &&
    !options.value.some(
      (c) =>
        `cred_${c.id}` === props.target?.credential_ref || c.id === props.target?.credential_ref,
    ),
)
watch(
  open,
  async (value) => {
    const version = ++generation
    material.value = ''
    passphrase.value = ''
    error.value = ''
    notice.value = ''
    busy.value = false
    if (!value) return
    const target = props.target
    name.value = target?.name ?? ''
    description.value = target?.description ?? ''
    host.value = target?.host ?? ''
    user.value = target?.user ?? 'developer'
    port.value = target?.port ?? 22
    pin.value = target?.host_key_sha256 ?? ''
    route.value = target
      ? JSON.parse(JSON.stringify(target.connection_route))
      : { proxy: null, jump_hosts: [] }
    reference.value = target?.credential_ref ?? ''
    mode.value = 'existing'
    credentialName.value = ''
    loading.value = true
    credentials.value = []
    const slug = props.workspace.slug
    try {
      const list = await api.listCredentials(slug)
      if (generation !== version) return
      credentials.value = list
      if (!target && options.value.length) reference.value = `cred_${options.value[0].id}`
      if (!target && !options.value.length) mode.value = 'new'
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
    material.value = ''
    passphrase.value = ''
  },
  { flush: 'sync' },
)
onBeforeUnmount(() => {
  generation++
  material.value = ''
  passphrase.value = ''
})
async function save() {
  if (busy.value || loading.value) return
  const version = generation,
    workspace = props.workspace,
    previous = props.target
  busy.value = true
  error.value = ''
  notice.value = ''
  const current = () => version === generation
  try {
    let auth = previous?.authentication ?? 'private_key'
    if (mode.value === 'new') {
      const credential = await api.createCredential(workspace.slug, {
        name: credentialName.value.trim() || `${name.value.trim()}登录凭证`,
        kind: kind.value,
        data:
          kind.value === 'password'
            ? { password: material.value }
            : {
                private_key: material.value,
                ...(passphrase.value ? { passphrase: passphrase.value } : {}),
              },
      })
      if (!current()) return
      credentials.value.push(credential)
      reference.value = `cred_${credential.id}`
      mode.value = 'existing'
      material.value = ''
      passphrase.value = ''
      notice.value = t('Credential saved. It can be reused even if the application save fails.')
    }
    const selected = options.value.find(
      (c) => reference.value === c.id || reference.value === `cred_${c.id}`,
    )
    if (selected) auth = selected.kind === 'keypair' ? 'private_key' : 'password'
    if (!reference.value.trim()) {
      error.value = t('Choose or create a credential.')
      return
    }
    const input = {
      name: name.value.trim(),
      description: description.value.trim(),
      host: host.value.trim(),
      port: Number(port.value),
      user: user.value.trim(),
      credential_ref: reference.value.trim(),
      authentication: auth,
      connection_route: route.value,
      image_repo_allowlist: previous?.image_repo_allowlist ?? [],
    }
    const target = previous
      ? await api.updateSshTarget(workspace.slug, previous.name, {
          ...(editableConnection.value
            ? input
            : { name: input.name, description: input.description }),
          expected_version: props.expectedVersion,
        })
      : await api.createSshTarget(workspace.slug, {
          ...input,
          managed: true,
          host_key_sha256: pin.value.trim(),
        })
    if (!current()) return
    emit('saved', target)
    open.value = false
  } catch (cause) {
    if (current())
      error.value = cause instanceof ApiError ? cause.message : t('Failed to save application.')
  } finally {
    if (current()) busy.value = false
  }
}
</script>
<template>
  <BaseModal
    v-model="open"
    :title="target ? t('Edit application') : t('New SSH application')"
    size="2xl"
    ><form id="ssh-application-form" class="grid gap-5" @submit.prevent="save">
      <p class="text-xs text-muted">
        {{ workspace.display_name }} ·
        {{ t('Save the configuration, then verify the actual SSH connection.') }}
      </p>
      <p v-if="error" role="alert" class="rounded-lg bg-danger/10 p-3 text-sm text-danger">
        {{ error }}
      </p>
      <p v-if="notice" role="status" class="text-xs text-muted">{{ notice }}</p>
      <BaseInput v-model="name" :label="t('Application name')" required />
      <p v-if="!editableConnection" class="rounded-lg bg-surface-2 p-3 text-sm">
        {{
          t(
            'Protected connection changes require the workspace owner. You can edit the name and description.',
          )
        }}
      </p>
      <div v-if="editableConnection" class="grid gap-4 sm:grid-cols-2">
        <BaseInput
          v-model="host"
          :label="t('Host')"
          required
          placeholder="dev.internal"
        /><BaseInput v-model="user" :label="t('SSH Account')" required />
      </div>
      <fieldset v-if="editableConnection" class="grid gap-4 rounded-lg border border-line p-4">
        <legend class="px-2 text-sm font-semibold">{{ t('Credentials') }}</legend>
        <div class="flex gap-2">
          <BaseButton
            type="button"
            :variant="mode === 'existing' ? 'primary' : 'secondary'"
            @click="mode = 'existing'"
            >{{ t('Use existing credential') }}</BaseButton
          ><BaseButton
            type="button"
            :variant="mode === 'new' ? 'primary' : 'secondary'"
            @click="mode = 'new'"
            >{{ t('New credential') }}</BaseButton
          >
        </div>
        <label v-if="mode === 'existing'" class="grid gap-2 text-sm"
          ><span>{{ t('Credential') }}</span
          ><select
            v-model="reference"
            :disabled="loading || busy"
            class="base-input rounded-lg border border-line bg-surface-1 p-2"
            required
          >
            <option value="" disabled>{{ t('Choose a credential') }}</option>
            <option
              v-for="credential in options"
              :key="credential.id"
              :value="`cred_${credential.id}`"
            >
              {{ credential.name }} ·
              {{ credential.kind === 'keypair' ? t('Private key') : t('Password') }}
            </option>
            <option v-if="external && target" :value="target.credential_ref">
              {{ t('Configured external credential') }} · {{ target.credential_ref }}
            </option>
          </select></label
        ><template v-else
          ><BaseInput
            v-model="credentialName"
            :label="t('Credential name')"
            :placeholder="`${name || t('Application')}登录凭证`"
          /><label class="grid gap-2 text-sm"
            ><span>{{ t('Type') }}</span
            ><select
              v-model="kind"
              class="base-input rounded-lg border border-line bg-surface-1 p-2"
            >
              <option value="keypair">{{ t('Private key') }}</option>
              <option value="password">{{ t('Password') }}</option>
            </select></label
          ><BaseInput
            v-if="kind === 'password'"
            v-model="material"
            type="password"
            :label="t('Password')"
            autocomplete="new-password"
            required
          /><template v-else
            ><BaseTextarea
              v-model="material"
              :label="t('Private key')"
              :rows="5"
              required /><BaseInput
              v-model="passphrase"
              type="password"
              :label="t('Passphrase (optional)')"
              autocomplete="new-password"
          /></template>
          <p class="text-xs text-muted">
            {{ t('Saved credentials can be reused and rotated in the credential library.') }}
          </p></template
        >
      </fieldset>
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
          /><BaseInput v-model="description" :label="t('Description')" /><BaseInput
            v-if="!target"
            v-model="pin"
            :label="t('Known host fingerprint (optional)')"
            :hint="t('Leave blank to automatically record the first SSH host key.')"
          /><ConnectionRouteEditor v-if="editableConnection" v-model="route" />
        </div>
      </details>
    </form>
    <template #footer
      ><BaseButton variant="secondary" :disabled="busy" @click="open = false">{{
        t('Cancel')
      }}</BaseButton
      ><BaseButton type="submit" form="ssh-application-form" :loading="busy" :disabled="loading">{{
        t('Save and check')
      }}</BaseButton></template
    ></BaseModal
  >
</template>
