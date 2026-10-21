<script setup lang="ts">
import { t } from '../../lib/i18n'
import { ref, watch, onBeforeUnmount } from 'vue'
import {
  api,
  ApiError,
  type SshTarget,
  type AcrCredential,
  type ConnectionRoute,
  type SshAuthentication,
  type CredentialSummary,
} from '../../lib/api'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import ConnectionRouteEditor from '../../components/domain/ConnectionRouteEditor.vue'

const props = defineProps<{ slug: string; credentialRevision?: number }>()
const emit = defineEmits<{ error: [message: string]; changed: [] }>()

const targets = ref<SshTarget[]>([])
const creds = ref<AcrCredential[]>([])
const workspaceCreds = ref<CredentialSummary[]>([])
const selectedSavedCred = ref('')
const selectedSavedAcrCred = ref('')
const loading = ref(true)
let loadVersion = 0
onBeforeUnmount(() => {
  ++loadVersion
})

const showTargetForm = ref(false)
const showCredForm = ref(false)
const creating = ref(false)
const formError = ref('')

// SSH target form
const tName = ref('')
const tHost = ref('')
const tPort = ref(22)
const tUser = ref('')
const tCredRef = ref('')
const tAuthentication = ref<SshAuthentication>('password')
const tAllowlist = ref('')
const tPin = ref('')
const tRoute = ref<ConnectionRoute>({ proxy: null, jump_hosts: [] })
const editingTarget = ref('')

function normalizeRoute(route: ConnectionRoute): ConnectionRoute {
  return {
    proxy: route.proxy
      ? {
          ...route.proxy,
          endpoint: {
            host: route.proxy.endpoint.host.trim(),
            port: Number(route.proxy.endpoint.port),
          },
          credential_ref: route.proxy.credential_ref?.trim() || null,
        }
      : null,
    jump_hosts: route.jump_hosts.map((hop) => ({
      endpoint: {
        host: hop.endpoint.host.trim(),
        port: Number(hop.endpoint.port),
      },
      user: hop.user.trim(),
      credential_ref: hop.credential_ref.trim(),
      host_key_sha256: hop.host_key_sha256.trim(),
      authentication: hop.authentication ?? 'password',
    })),
  }
}

function onSelectSavedCred(id: string) {
  selectedSavedCred.value = id
  if (id) {
    tCredRef.value = `cred_${id}`
    const match = workspaceCreds.value.find((c) => c.id === id)
    if (match) {
      if (match.kind === 'password') tAuthentication.value = 'password'
      else if (match.kind === 'keypair') tAuthentication.value = 'private_key'
      else if (match.kind === 'certificate') tAuthentication.value = 'certificate'
    }
  }
}

function onSelectSavedAcrCred(id: string) {
  selectedSavedAcrCred.value = id
  if (id) {
    cCredRef.value = `cred_${id}`
  }
}

function toggleNewTarget() {
  editingTarget.value = ''
  selectedSavedCred.value = ''
  tName.value = ''
  tHost.value = ''
  tUser.value = ''
  tCredRef.value = ''
  tAllowlist.value = ''
  tPin.value = ''
  tPort.value = 22
  tAuthentication.value = 'password'
  tRoute.value = { proxy: null, jump_hosts: [] }
  formError.value = ''
  showTargetForm.value = !showTargetForm.value
}

function editConnection(target: SshTarget) {
  editingTarget.value = target.name
  tCredRef.value = target.credential_ref
  selectedSavedCred.value = target.credential_ref.startsWith('cred_')
    ? target.credential_ref.replace(/^cred_/, '')
    : ''
  tAuthentication.value = target.authentication
  tPin.value = target.host_key_sha256
  tRoute.value = JSON.parse(JSON.stringify(target.connection_route))
  formError.value = ''
  showTargetForm.value = true
}

async function deleteTarget(target: SshTarget) {
  if (!confirm(t('Are you sure you want to delete this target?'))) return
  try {
    await api.deleteSshTarget(props.slug, target.name)
    targets.value = targets.value.filter((t) => t.name !== target.name)
    emit('changed')
  } catch (e) {
    emit('error', e instanceof ApiError ? e.message : t('Failed to delete application.'))
  }
}

// ACR credential form
const cName = ref('default')
const cRegistry = ref('')
const cCredRef = ref('')

async function load() {
  const version = ++loadVersion
  const slug = props.slug
  targets.value = []
  creds.value = []
  workspaceCreds.value = []
  loading.value = true
  try {
    const [targetList, acrList, credList] = await Promise.all([
      api.listSshTargets(slug),
      api.listAcrCredentials(slug),
      api.listCredentials(slug),
    ])
    if (version !== loadVersion) return
    targets.value = targetList
    creds.value = acrList
    workspaceCreds.value = credList
  } catch (e) {
    if (version !== loadVersion) return
    emit('error', e instanceof ApiError ? e.message : 'failed to load deploy config')
  } finally {
    if (version === loadVersion) loading.value = false
  }
}

async function createTarget() {
  formError.value = ''
  creating.value = true
  try {
    if (editingTarget.value) {
      const updated = await api.updateSshConnection(props.slug, editingTarget.value, {
        host_key_sha256: tPin.value.trim(),
        connection_route: normalizeRoute(tRoute.value),
        authentication: tAuthentication.value,
        credential_ref: tCredRef.value.trim(),
      })
      targets.value = targets.value.map((t) => (t.name === updated.name ? updated : t))
      emit('changed')
      showTargetForm.value = false
      editingTarget.value = ''
      return
    }
    const t = await api.createSshTarget(props.slug, {
      name: tName.value.trim(),
      host: tHost.value.trim(),
      port: Number(tPort.value) || 22,
      user: tUser.value.trim(),
      credential_ref: tCredRef.value.trim(),
      authentication: tAuthentication.value,
      host_key_sha256: tPin.value.trim(),
      connection_route: normalizeRoute(tRoute.value),
      image_repo_allowlist: tAllowlist.value
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean),
    })
    targets.value.push(t)
    emit('changed')
    showTargetForm.value = false
    tName.value = ''
    tHost.value = ''
    tUser.value = ''
    tCredRef.value = ''
    tAllowlist.value = ''
  } catch (e) {
    formError.value = e instanceof ApiError ? `${e.code}: ${e.message}` : 'create failed'
  } finally {
    creating.value = false
  }
}

async function createCred() {
  formError.value = ''
  creating.value = true
  try {
    const c = await api.createAcrCredential(props.slug, {
      name: cName.value.trim(),
      registry: cRegistry.value.trim(),
      credential_ref: cCredRef.value.trim(),
    })
    creds.value.push(c)
    emit('changed')
    showCredForm.value = false
    cRegistry.value = ''
    cCredRef.value = ''
  } catch (e) {
    formError.value = e instanceof ApiError ? `${e.code}: ${e.message}` : 'create failed'
  } finally {
    creating.value = false
  }
}

watch(
  () => props.slug,
  () => {
    showTargetForm.value = false
    showCredForm.value = false
    editingTarget.value = ''
    tCredRef.value = ''
    cCredRef.value = ''
    selectedSavedCred.value = ''
    selectedSavedAcrCred.value = ''
    void load()
  },
  { immediate: true, flush: 'sync' },
)
watch(
  () => props.credentialRevision,
  async () => {
    const slug = props.slug
    try {
      const list = await api.listCredentials(slug)
      if (props.slug === slug) workspaceCreds.value = list
    } catch {
      if (props.slug === slug) workspaceCreds.value = []
    }
  },
)
</script>

<template>
  <BaseCard id="ssh-targets" :title="t('Deploy targets (image pull)')">
    <template #actions>
      <div class="flex gap-2">
        <BaseButton size="sm" variant="ghost" @click="showCredForm = !showCredForm">
          {{ showCredForm ? t('Cancel') : t('Registry credential') }}
        </BaseButton>
        <BaseButton size="sm" variant="ghost" @click="toggleNewTarget">
          {{ showTargetForm ? t('Cancel') : t('New target') }}
        </BaseButton>
      </div>
    </template>

    <p class="mb-4 text-xs leading-relaxed text-muted">
      {{ t('Agents call') }}
      <code class="rounded bg-surface-3 px-1 font-mono text-accent">deploy.image.pull</code>
      {{
        t(
          'with a target name and an allow-listed image. The SSH password or private key and registry',
        )
      }}
      <code class="rounded bg-surface-3 px-1 font-mono">username:password</code>
      {{
        t(
          "stay inside the gateway — agents never see them. Only credential references are saved here; secrets are resolved by the server's configured credential provider.",
        )
      }}
    </p>

    <div v-if="loading" class="py-6 text-center text-sm text-muted">{{ t('Loading…') }}</div>
    <EmptyState
      v-else-if="targets.length === 0 && !showTargetForm"
      :title="t('No SSH targets')"
      :hint="t('Register a host agents may pull images on, plus a repo allowlist.')"
    />

    <ul v-if="targets.length > 0" class="mb-4 divide-y divide-line">
      <li v-for="target in targets" :key="target.id" class="py-3">
        <div class="flex items-center justify-between">
          <code class="font-mono text-sm text-accent">{{ target.name }}</code>
          <span class="font-mono text-xs text-muted"
            >{{ target.user }}@{{ target.host }}:{{ target.port }}</span
          >
        </div>
        <p class="mt-0.5 text-[11px] text-muted">
          {{
            target.authentication === 'certificate'
              ? t('Certificate')
              : target.authentication === 'private_key'
                ? t('Private key')
                : t('Password')
          }}
          {{ t('· credential:') }} <code class="font-mono">{{ target.credential_ref }}</code>
        </p>
        <div class="mt-2 flex items-center justify-between gap-3">
          <p
            class="break-all font-mono text-[11px]"
            :class="target.host_key_sha256 ? 'text-muted' : 'text-warn'"
          >
            {{ target.host_key_sha256 || t('Host key missing — connections blocked') }}
            · {{ target.connection_route.proxy?.protocol || t('No proxy') }} ·
            {{ target.connection_route.jump_hosts.length }} {{ t('SSH jumps') }}
          </p>
          <div class="flex items-center gap-2">
            <BaseButton size="sm" variant="ghost" @click="editConnection(target)">{{
              t('Edit connection')
            }}</BaseButton>
            <BaseButton
              size="sm"
              variant="ghost"
              class="text-danger hover:text-danger"
              @click="deleteTarget(target)"
            >
              {{ t('Delete') }}
            </BaseButton>
          </div>
        </div>
        <div v-if="target.image_repo_allowlist.length" class="mt-1 flex flex-wrap gap-1">
          <span
            v-for="p in target.image_repo_allowlist"
            :key="p"
            class="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[10px] text-muted"
          >
            {{ p }}*
          </span>
        </div>
      </li>
    </ul>

    <div v-if="creds.length > 0" class="mb-4">
      <p class="mb-1.5 text-xs font-medium text-muted">{{ t('Registry credentials') }}</p>
      <ul class="divide-y divide-line">
        <li v-for="c in creds" :key="c.id" class="py-2 text-xs">
          <code class="font-mono text-accent">{{ c.name }}</code>
          <span class="mx-2 text-muted">→</span>
          <code class="font-mono text-muted">{{ c.registry }}</code>
          <span class="ml-2 text-muted">({{ c.credential_ref }})</span>
        </li>
      </ul>
    </div>

    <form
      v-if="showTargetForm"
      class="mb-3 grid gap-4 rounded-md border border-line bg-surface-2 p-4"
      @submit.prevent="createTarget"
    >
      <p v-if="editingTarget" class="text-sm text-muted">
        {{ t('Edit connection:') }} {{ editingTarget }}
      </p>
      <div v-if="!editingTarget" class="grid gap-4 sm:grid-cols-2">
        <BaseInput v-model="tName" :label="t('Target name')" placeholder="prod-gpu-1" required />
        <BaseInput v-model="tHost" :label="t('Host')" placeholder="10.0.0.5" required />
      </div>
      <div v-if="!editingTarget" class="grid gap-4 sm:grid-cols-2">
        <BaseInput v-model="tPort" :label="t('Port')" type="number" />
        <BaseInput v-model="tUser" :label="t('SSH user')" placeholder="deploy" required />
      </div>
      <div v-if="workspaceCreds.length" class="rounded-md border border-line bg-surface-1 p-3">
        <label class="grid gap-1.5 text-xs text-muted">
          {{ t('Choose from workspace credentials') }}
          <select
            :value="selectedSavedCred"
            class="rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-ink"
            @change="onSelectSavedCred(($event.target as HTMLSelectElement).value)"
          >
            <option value="">
              {{ t('-- Select a stored credential or enter custom below --') }}
            </option>
            <option
              v-for="c in workspaceCreds.filter(
                (c) => c.kind === 'password' || c.kind === 'keypair',
              )"
              :key="c.id"
              :value="c.id"
            >
              {{ c.name }} ({{ c.kind }}) — cred_{{ c.id }}
            </option>
          </select>
        </label>
      </div>
      <div class="grid gap-4 sm:grid-cols-2">
        <label class="grid gap-1.5 text-xs text-muted">
          {{ t('SSH authentication') }}
          <select
            v-model="tAuthentication"
            class="rounded-md border border-line bg-surface-1 px-3 py-2 text-ink"
          >
            <option value="password">{{ t('Password') }}</option>
            <option value="private_key">{{ t('Private key') }}</option>
            <option value="certificate">{{ t('OpenSSH certificate') }}</option>
          </select>
        </label>
        <BaseInput
          v-model="tCredRef"
          :label="t('SSH credential ref')"
          placeholder="ssh-prod-gpu-1"
          :hint="
            tAuthentication === 'certificate'
              ? t('Stored certificate bundle with matching key and pinned CA; reference only.')
              : tAuthentication === 'private_key'
                ? t(
                    'Reference to a private key or encrypted OpenSSH key bundle; never paste keys or passphrases here.',
                  )
                : t('Reference to a stored password; never paste the password here.')
          "
          required
        />
      </div>
      <BaseInput
        v-model="tPin"
        :label="t('Target host key fingerprint')"
        placeholder="SHA256:…"
        :hint="t('Required; verify using a trusted source before saving.')"
        required
      />
      <ConnectionRouteEditor v-model="tRoute" />
      <label v-if="!editingTarget" class="block">
        <span class="mb-1.5 block text-xs font-medium text-muted">
          {{ t('Image repo allowlist') }}
          <span class="text-muted">{{ t('(one prefix per line)') }}</span>
        </span>
        <textarea
          v-model="tAllowlist"
          rows="3"
          placeholder="registry.cn-hangzhou.aliyuncs.com/alg"
          class="w-full rounded-md border border-line bg-surface-1 px-3 py-2 font-mono text-xs text-ink focus:border-accent focus:outline-none"
        />
      </label>
      <div class="flex items-center gap-3">
        <BaseButton type="submit" :loading="creating">{{
          editingTarget ? t('Save connection') : t('Create target')
        }}</BaseButton>
        <span v-if="formError" class="text-xs text-danger">{{ t(formError) }}</span>
      </div>
    </form>

    <form
      v-if="showCredForm"
      class="grid gap-4 rounded-md border border-line bg-surface-2 p-4"
      @submit.prevent="createCred"
    >
      <div
        v-if="workspaceCreds.length"
        class="col-span-full rounded-md border border-line bg-surface-1 p-3"
      >
        <label class="grid gap-1.5 text-xs text-muted">
          {{ t('Choose from workspace credentials') }}
          <select
            :value="selectedSavedAcrCred"
            class="rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-ink"
            @change="onSelectSavedAcrCred(($event.target as HTMLSelectElement).value)"
          >
            <option value="">
              {{ t('-- Select a stored credential or enter custom below --') }}
            </option>
            <option v-for="c in workspaceCreds" :key="c.id" :value="c.id">
              {{ c.name }} ({{ c.kind }}) — cred_{{ c.id }}
            </option>
          </select>
        </label>
      </div>
      <div class="grid gap-4 sm:grid-cols-3">
        <BaseInput v-model="cName" :label="t('Name')" placeholder="default" required />
        <BaseInput
          v-model="cRegistry"
          :label="t('Registry')"
          placeholder="registry.internal:5000"
          :hint="t('Hostname or IPv4, optional port; no URL scheme or path.')"
          required
        />
        <BaseInput
          v-model="cCredRef"
          :label="t('Credential ref')"
          placeholder="acr-personal"
          :hint="t('env holds user:pass')"
          required
        />
      </div>
      <div class="flex items-center gap-3">
        <BaseButton type="submit" :loading="creating">{{ t('Create credential') }}</BaseButton>
        <span v-if="formError" class="text-xs text-danger">{{ t(formError) }}</span>
      </div>
    </form>
  </BaseCard>
</template>
