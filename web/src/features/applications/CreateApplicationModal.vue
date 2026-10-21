<script setup lang="ts">
import { computed, ref, watch, onBeforeUnmount } from 'vue'
import {
  api,
  ApiError,
  type ConnectionRoute,
  type CredentialSummary,
  type SshAuthentication,
  type SshTarget,
  type Workspace,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSelect, { type SelectOption } from '../../components/base/BaseSelect.vue'

const props = defineProps<{
  workspaces: Workspace[]
  defaultWorkspaceId?: string
  targetToEdit?: SshTarget | null
  targetWorkspace?: Workspace | null
}>()

const open = defineModel<boolean>({ default: false })
const emit = defineEmits<{
  created: [target: SshTarget, workspace: Workspace]
  updated: [target: SshTarget, workspace: Workspace]
}>()

const isEditMode = computed(() => !!props.targetToEdit)

type SupportedAppType = 'ssh' | 'mysql' | 'redis' | 'http'
type ConnectMode = 'direct' | 'http' | 'socket' | 'jumphost'
type AuthTab = 'password' | 'private_key' | 'vault'

const appType = ref<SupportedAppType>('ssh')
const selectedWorkspaceId = ref('')
const workspaceCreds = ref<CredentialSummary[]>([])
const loadingCreds = ref(false)

// Main target configuration
const name = ref('')
const description = ref('')
const host = ref('')
const port = ref(22)
const user = ref('root')
const hostKeySha256 = ref('')

// Connection Route mode (Direct, Http, Socket, JumpHost)
const connectMode = ref<ConnectMode>('direct')

// Proxy fields (for http & socket)
const proxyHost = ref('')
const proxyPort = ref(8080)
const proxyCredRef = ref('')

// JumpHost fields
const jumpHost = ref('')
const jumpPort = ref(22)
const jumpUser = ref('root')
const jumpAuth = ref<SshAuthentication>('password')
const jumpCredRef = ref('')
const jumpPin = ref('')

// Authentication mode and credentials
const authTab = ref<AuthTab>('password')
const passwordPlain = ref('')
const privateKeyPlain = ref('')
const selectedCredId = ref('')
const manualCredRef = ref('')

const submitting = ref(false)
let submissionVersion = 0
onBeforeUnmount(() => {
  ++submissionVersion
  passwordPlain.value = ''
  privateKeyPlain.value = ''
})
watch(
  selectedWorkspaceId,
  () => {
    ++submissionVersion
    passwordPlain.value = ''
    privateKeyPlain.value = ''
    submitting.value = false
  },
  { flush: 'sync' },
)
const formError = ref('')

const selectedWorkspace = computed(() =>
  props.workspaces.find((w) => w.id === selectedWorkspaceId.value),
)

// Target name validation: UTF-8 friendly, supports Chinese, 1-64 chars, no control chars or '/'
const isNameInvalid = computed(() => {
  const trimmed = name.value.trim()
  if (!trimmed) return false
  if (trimmed.length > 64) return true
  return /[\0\r\n\t/]/.test(trimmed)
})

function getSafeCredentialSlug(prefix: string) {
  const ascii = prefix
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 24)
  return ascii || 'app'
}

// Options for Workspace BaseSelect
const workspaceOptions = computed<SelectOption[]>(() =>
  props.workspaces.map((ws) => ({
    value: ws.id,
    label: ws.display_name,
    description: ws.slug,
  })),
)

// Options for Connection Mode BaseSelect
const connectModeOptions = computed<SelectOption[]>(() => [
  { value: 'direct', label: t('Direct'), description: t('Direct TCP connection') },
  { value: 'http', label: 'Http', description: t('HTTP CONNECT proxy') },
  { value: 'socket', label: 'Socket', description: t('SOCKS5 proxy') },
  { value: 'jumphost', label: 'JumpHost', description: t('SSH jump host / bastion') },
])

// Filtered Vault Credential options
const vaultCredOptions = computed<SelectOption[]>(() => {
  const list: SelectOption[] = [
    {
      value: '',
      label: t('Custom / manual credential reference'),
      description: t('Manual key ref or environment secret'),
    },
  ]
  for (const cred of workspaceCreds.value) {
    list.push({
      value: cred.id,
      label: cred.name,
      tag: cred.kind,
      description: cred.kind === 'keypair' ? 'SSH Keypair' : cred.kind,
    })
  }
  return list
})

// Application types specification
const appTypes = [
  {
    key: 'ssh' as const,
    name: 'SSH',
    title: t('SSH Host'),
    description: t('Linux server / container shell execution'),
    status: t('Ready'),
    ready: true,
    colorClass: 'border-accent bg-accent/10 text-accent',
    iconText: '>_',
  },
  {
    key: 'mysql' as const,
    name: 'MySQL',
    title: t('MySQL Database'),
    description: t('Relational database with parameterized queries'),
    status: t('Roadmap'),
    ready: false,
    colorClass: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600',
    iconText: 'DB',
  },
  {
    key: 'redis' as const,
    name: 'Redis',
    title: t('Redis Cache'),
    description: t('Key-value cache and message queue access'),
    status: t('Roadmap'),
    ready: false,
    colorClass: 'border-rose-500/40 bg-rose-500/10 text-rose-600',
    iconText: 'KV',
  },
  {
    key: 'http' as const,
    name: 'HTTP API',
    title: t('HTTP API'),
    description: t('Internal microservices and web endpoints'),
    status: t('Roadmap'),
    ready: false,
    colorClass: 'border-purple-500/40 bg-purple-500/10 text-purple-600',
    iconText: 'API',
  },
]

// Reset or initialize state when opening modal
watch(
  open,
  (isOpen) => {
    ++submissionVersion
    passwordPlain.value = ''
    privateKeyPlain.value = ''
    submitting.value = false
    if (isOpen) {
      formError.value = ''
      appType.value = 'ssh'
      name.value = ''
      description.value = ''
      host.value = ''
      port.value = 22
      user.value = 'root'
      connectMode.value = 'direct'
      proxyHost.value = ''
      proxyPort.value = 8080
      proxyCredRef.value = ''
      jumpHost.value = ''
      jumpPort.value = 22
      jumpUser.value = 'root'
      jumpAuth.value = 'password'
      jumpCredRef.value = ''
      jumpPin.value = ''
      authTab.value = 'password'
      passwordPlain.value = ''
      privateKeyPlain.value = ''
      manualCredRef.value = ''
      hostKeySha256.value = ''
      selectedCredId.value = ''

      if (props.targetToEdit) {
        name.value = props.targetToEdit.name
        description.value = props.targetToEdit.description || ''
        host.value = props.targetToEdit.host
        port.value = props.targetToEdit.port
        user.value = props.targetToEdit.user
        hostKeySha256.value = props.targetToEdit.host_key_sha256
        selectedWorkspaceId.value =
          props.targetWorkspace?.id ||
          props.defaultWorkspaceId ||
          (props.workspaces.length > 0 ? props.workspaces[0].id : '')

        const route = props.targetToEdit.connection_route
        if (route?.proxy) {
          connectMode.value = route.proxy.protocol === 'http_connect' ? 'http' : 'socket'
          proxyHost.value = route.proxy.endpoint.host
          proxyPort.value = route.proxy.endpoint.port
          proxyCredRef.value = route.proxy.credential_ref || ''
        } else if (route?.jump_hosts?.length) {
          connectMode.value = 'jumphost'
          jumpHost.value = route.jump_hosts[0].endpoint.host
          jumpPort.value = route.jump_hosts[0].endpoint.port
          jumpUser.value = route.jump_hosts[0].user
          jumpAuth.value = route.jump_hosts[0].authentication
          jumpCredRef.value = route.jump_hosts[0].credential_ref
          jumpPin.value = route.jump_hosts[0].host_key_sha256
        } else {
          connectMode.value = 'direct'
        }

        if (props.targetToEdit.credential_ref.startsWith('cred_')) {
          authTab.value = 'vault'
          selectedCredId.value = props.targetToEdit.credential_ref.replace(/^cred_/, '')
        } else if (props.targetToEdit.authentication === 'private_key') {
          authTab.value = 'vault'
          manualCredRef.value = props.targetToEdit.credential_ref
        } else {
          authTab.value = 'password'
          manualCredRef.value = props.targetToEdit.credential_ref
        }
      } else {
        if (
          props.defaultWorkspaceId &&
          props.workspaces.some((w) => w.id === props.defaultWorkspaceId)
        ) {
          selectedWorkspaceId.value = props.defaultWorkspaceId
        } else if (props.workspaces.length > 0) {
          selectedWorkspaceId.value = props.workspaces[0].id
        } else {
          selectedWorkspaceId.value = ''
        }
      }
    }
  },
  { immediate: true },
)

// Fetch credentials for selected workspace
watch(
  selectedWorkspace,
  async (ws) => {
    if (!ws) {
      workspaceCreds.value = []
      selectedCredId.value = ''
      return
    }
    const slug = ws.slug
    workspaceCreds.value = []
    selectedCredId.value = ''
    loadingCreds.value = true
    try {
      const list = await api.listCredentials(slug)
      if (selectedWorkspace.value?.slug !== slug) return
      workspaceCreds.value = list.filter((c) => c.kind === 'keypair' || c.kind === 'password')
      if (isEditMode.value && props.targetToEdit) {
        if (props.targetToEdit.credential_ref.startsWith('cred_')) {
          const credId = props.targetToEdit.credential_ref.replace(/^cred_/, '')
          if (workspaceCreds.value.some((c) => c.id === credId)) {
            selectedCredId.value = credId
            authTab.value = 'vault'
          }
        }
      } else {
        if (workspaceCreds.value.length > 0) {
          selectedCredId.value = workspaceCreds.value[0].id
          authTab.value = 'vault'
        } else {
          selectedCredId.value = ''
          authTab.value = 'password'
        }
      }
    } catch {
      if (selectedWorkspace.value?.slug === slug) workspaceCreds.value = []
    } finally {
      if (selectedWorkspace.value?.slug === slug) loadingCreds.value = false
    }
  },
  { immediate: true },
)

function onConnectModeChange(mode: string) {
  if (mode === 'http') proxyPort.value = 8080
  else if (mode === 'socket') proxyPort.value = 1080
}

async function submit() {
  if (submitting.value) return
  const version = ++submissionVersion
  const workspace = selectedWorkspace.value
  const current = () =>
    version === submissionVersion && open.value && selectedWorkspace.value?.id === workspace?.id
  formError.value = ''
  if (appType.value !== 'ssh') {
    formError.value = t(
      'The official {type} plugin is currently in development per docs/50 specifications. Please select SSH for running live applications in this release.',
      { type: appType.value.toUpperCase() },
    )
    return
  }

  if (!workspace) {
    formError.value = t('Please select a workspace.')
    return
  }
  const cleanName = name.value.trim()
  if (!cleanName) {
    formError.value = t('Application name is required.')
    return
  }
  if (cleanName.length > 64 || /[\0\r\n\t/]/.test(cleanName)) {
    formError.value = t(
      'Application name must be 1-64 characters and cannot contain control characters or "/".',
    )
    return
  }
  const cleanHost = host.value.trim()
  if (!cleanHost) {
    formError.value = t('Host is required.')
    return
  }
  const cleanUser = user.value.trim()
  if (!cleanUser) {
    formError.value = t('User account is required.')
    return
  }

  submitting.value = true
  try {
    let finalAuth: SshAuthentication = 'password'
    let finalCredRef = ''

    if (authTab.value === 'vault') {
      if (selectedCredId.value) {
        finalCredRef = `cred_${selectedCredId.value}`
        const match = workspaceCreds.value.find((c) => c.id === selectedCredId.value)
        if (match?.kind === 'keypair') finalAuth = 'private_key'
        else if (match?.kind === 'certificate') finalAuth = 'certificate'
        else finalAuth = 'password'
      } else if (manualCredRef.value.trim()) {
        finalCredRef = manualCredRef.value.trim()
        finalAuth =
          isEditMode.value && props.targetToEdit ? props.targetToEdit.authentication : 'private_key'
      } else if (isEditMode.value && props.targetToEdit) {
        finalCredRef = props.targetToEdit.credential_ref
        finalAuth = props.targetToEdit.authentication
      } else {
        formError.value = t('Please select or enter a credential reference.')
        submitting.value = false
        return
      }
    } else if (authTab.value === 'password') {
      finalAuth = 'password'
      if (passwordPlain.value) {
        const safePrefix = getSafeCredentialSlug(cleanName)
        const credName = `${safePrefix}-password-${crypto.randomUUID().slice(0, 8)}`
        const createdCred = await api.createCredential(workspace.slug, {
          name: credName,
          kind: 'password',
          data: { password: passwordPlain.value },
        })
        if (!current()) return
        finalCredRef = `cred_${createdCred.id}`
      } else if (isEditMode.value && props.targetToEdit) {
        finalCredRef = props.targetToEdit.credential_ref
      } else if (selectedCredId.value) {
        finalCredRef = `cred_${selectedCredId.value}`
      } else if (manualCredRef.value.trim()) {
        finalCredRef = manualCredRef.value.trim()
      } else {
        formError.value = t('Password or credential reference is required.')
        submitting.value = false
        return
      }
    } else if (authTab.value === 'private_key') {
      finalAuth = 'private_key'
      if (privateKeyPlain.value.trim()) {
        const safePrefix = getSafeCredentialSlug(cleanName)
        const credName = `${safePrefix}-key-${crypto.randomUUID().slice(0, 8)}`
        const createdCred = await api.createCredential(workspace.slug, {
          name: credName,
          kind: 'keypair',
          data: { private_key: privateKeyPlain.value.trim() },
        })
        if (!current()) return
        finalCredRef = `cred_${createdCred.id}`
      } else if (isEditMode.value && props.targetToEdit) {
        finalCredRef = props.targetToEdit.credential_ref
      } else if (selectedCredId.value) {
        finalCredRef = `cred_${selectedCredId.value}`
      } else if (manualCredRef.value.trim()) {
        finalCredRef = manualCredRef.value.trim()
      } else {
        formError.value = t('Private key or credential reference is required.')
        submitting.value = false
        return
      }
    }

    // Build ConnectionRoute based on connectMode
    let route: ConnectionRoute = { proxy: null, jump_hosts: [] }
    if (connectMode.value === 'http') {
      if (!proxyHost.value.trim()) {
        formError.value = t('Proxy host is required.')
        submitting.value = false
        return
      }
      route = {
        proxy: {
          protocol: 'http_connect',
          endpoint: { host: proxyHost.value.trim(), port: Number(proxyPort.value) || 8080 },
          credential_ref: proxyCredRef.value.trim() || null,
        },
        jump_hosts: [],
      }
    } else if (connectMode.value === 'socket') {
      if (!proxyHost.value.trim()) {
        formError.value = t('Proxy host is required.')
        submitting.value = false
        return
      }
      route = {
        proxy: {
          protocol: 'socks5',
          endpoint: { host: proxyHost.value.trim(), port: Number(proxyPort.value) || 1080 },
          credential_ref: proxyCredRef.value.trim() || null,
        },
        jump_hosts: [],
      }
    } else if (connectMode.value === 'jumphost') {
      if (!jumpHost.value.trim() || !jumpUser.value.trim()) {
        formError.value = t('JumpHost host and user account are required.')
        submitting.value = false
        return
      }
      route = {
        proxy: null,
        jump_hosts: [
          {
            endpoint: { host: jumpHost.value.trim(), port: Number(jumpPort.value) || 22 },
            user: jumpUser.value.trim(),
            credential_ref: jumpCredRef.value.trim() || finalCredRef,
            authentication: jumpAuth.value,
            host_key_sha256:
              jumpPin.value.trim() || 'SHA256:0000000000000000000000000000000000000000000',
          },
        ],
      }
    }

    const finalFingerprint =
      hostKeySha256.value.trim() || 'SHA256:0000000000000000000000000000000000000000000'

    if (isEditMode.value && props.targetToEdit) {
      const updated = await api.updateSshTarget(workspace.slug, props.targetToEdit.name, {
        name: cleanName,
        description: description.value.trim() || undefined,
        host: cleanHost,
        port: Number(port.value) || 22,
        user: cleanUser,
        authentication: finalAuth,
        credential_ref: finalCredRef,
        host_key_sha256: finalFingerprint,
        image_repo_allowlist: props.targetToEdit.image_repo_allowlist || [],
        connection_route: route,
      })
      if (!current()) return
      emit('updated', updated, workspace)
      open.value = false
      return
    }

    const created = await api.createSshTarget(workspace.slug, {
      name: cleanName,
      description: description.value.trim() || undefined,
      host: cleanHost,
      port: Number(port.value) || 22,
      user: cleanUser,
      authentication: finalAuth,
      credential_ref: finalCredRef,
      host_key_sha256: finalFingerprint,
      image_repo_allowlist: [],
      connection_route: route,
    })

    if (!current()) return
    try {
      await api.setApplicationPolicy(workspace.slug, created.id, {
        enabled: true,
        max_duration_seconds: 30,
      })
    } catch {
      // non-blocking
    }

    if (!current()) return
    emit('created', created, workspace)
    open.value = false
  } catch (cause) {
    if (!current()) return
    formError.value =
      cause instanceof ApiError
        ? `${cause.code}: ${cause.message}`
        : t('Failed to create application.')
  } finally {
    if (current()) submitting.value = false
  }
}
</script>

<template>
  <BaseModal
    v-model="open"
    :title="isEditMode ? t('Edit application') : t('Add application')"
    :description="
      isEditMode
        ? t('Update configuration for this application.')
        : t('Configure a live application and assign it to a workspace.')
    "
    size="2xl"
  >
    <form class="grid gap-6 text-sm" @submit.prevent="submit">
      <div
        v-if="formError"
        role="alert"
        class="rounded-xl border border-danger/30 bg-danger/10 p-3.5 text-xs text-danger"
      >
        {{ formError }}
      </div>

      <!-- SECTION 1: Application Profile (Type, Workspace, Name) -->
      <section class="grid gap-4">
        <div>
          <label class="mb-2 block text-xs font-semibold uppercase tracking-wider text-muted">
            {{ t('Application type') }}
          </label>
          <div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <button
              v-for="item in appTypes"
              :key="item.key"
              type="button"
              class="group relative flex cursor-pointer flex-col justify-between rounded-xl border p-3 text-left transition"
              :class="[
                appType === item.key
                  ? 'border-accent bg-accent/5 ring-2 ring-accent/20 shadow-sm'
                  : 'border-line bg-surface-1 hover:border-muted/50 hover:bg-surface-2/40',
              ]"
              @click="appType = item.key"
            >
              <div class="flex items-center justify-between gap-1.5">
                <span
                  class="grid h-7 w-7 place-items-center rounded-lg font-mono text-xs font-bold transition"
                  :class="item.colorClass"
                >
                  {{ item.iconText }}
                </span>
                <span
                  class="rounded-full px-1.5 py-0.5 text-[9px] font-semibold"
                  :class="[item.ready ? 'bg-accent/15 text-accent' : 'bg-surface-2 text-muted']"
                >
                  {{ item.status }}
                </span>
              </div>
              <div class="mt-2">
                <p class="text-xs font-semibold text-ink">{{ item.title }}</p>
                <p class="mt-0.5 text-[10px] leading-tight text-muted line-clamp-2">
                  {{ item.description }}
                </p>
              </div>
            </button>
          </div>
        </div>

        <!-- Roadmap Notice when non-SSH selected -->
        <div
          v-if="appType !== 'ssh'"
          class="rounded-xl border border-line bg-surface-2/60 p-4 text-xs leading-relaxed text-muted"
        >
          <div class="flex items-start gap-3">
            <span
              class="mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded-md bg-accent/10 font-mono text-xs font-bold text-accent"
            >
              ℹ
            </span>
            <div>
              <p class="font-semibold text-ink">
                {{ t('Plugin development in progress') }}
              </p>
              <p class="mt-1">
                {{
                  t(
                    'The official {type} plugin is currently in development per docs/50 specifications. Please select SSH for running live applications in this release.',
                    { type: appType.toUpperCase() },
                  )
                }}
              </p>
              <BaseButton variant="secondary" size="sm" class="mt-3" @click="appType = 'ssh'">
                {{ t('Back to SSH') }}
              </BaseButton>
            </div>
          </div>
        </div>

        <!-- Two-column: Workspace & Name -->
        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <BaseSelect
            id="create-app-workspace"
            v-model="selectedWorkspaceId"
            :label="t('Workspace')"
            :options="workspaceOptions"
            :placeholder="t('Select a workspace')"
            :disabled="isEditMode"
            :hint="
              isEditMode
                ? t('Workspace cannot be changed when editing an existing application.')
                : undefined
            "
            required
          />
          <div>
            <BaseInput
              id="create-app-name"
              v-model="name"
              :label="t('Application identifier (name)')"
              placeholder="e.g. aihis 独立部署小机器-2, gpu-node-02"
              :error="
                isNameInvalid
                  ? t('Must be 1-64 characters and cannot contain control characters or /')
                  : undefined
              "
              :hint="
                !isNameInvalid
                  ? t('Supports Chinese, English, numbers, hyphens, and spaces.')
                  : undefined
              "
              required
            />
          </div>
        </div>

        <div>
          <BaseInput
            id="create-app-description"
            v-model="description"
            :label="t('Application description')"
            placeholder="e.g. 用于生产环境业务部署及健康检查的独立节点"
            :hint="t('Optional notes or purpose description for this application.')"
          />
        </div>
      </section>

      <!-- SECTION 2: Connection & Route (for SSH) -->
      <section
        v-if="appType === 'ssh'"
        class="grid gap-4 rounded-xl border border-line bg-surface-2/20 p-4"
      >
        <h3 class="text-xs font-semibold uppercase tracking-wider text-muted">
          {{ t('Connection & network') }}
        </h3>

        <!-- 4-Column Compact Route Row: Connect Mode (9.5rem) + Host (flex-1) + Port (5.5rem) + SSH User (7.5rem) -->
        <div class="grid grid-cols-1 items-end gap-3 sm:grid-cols-[9.5rem_1fr_5.5rem_7.5rem]">
          <BaseSelect
            id="create-app-connect-mode"
            v-model="connectMode"
            :label="t('Connection')"
            :options="connectModeOptions"
            @change="onConnectModeChange"
          />
          <BaseInput
            id="create-app-host"
            v-model="host"
            :label="t('Host')"
            placeholder="192.168.110.81"
            required
          />
          <BaseInput
            id="create-app-port"
            v-model="port"
            type="number"
            :label="t('Port')"
            placeholder="22"
            required
          />
          <BaseInput
            id="create-app-user"
            v-model="user"
            :label="t('SSH Account')"
            placeholder="root"
            required
          />
        </div>

        <!-- Outbound Proxy Nested Panel (Http / Socket) -->
        <transition
          enter-active-class="transition duration-150 ease-out"
          enter-from-class="transform -translate-y-2 opacity-0"
          enter-to-class="transform translate-y-0 opacity-100"
        >
          <div
            v-if="connectMode === 'http' || connectMode === 'socket'"
            class="grid gap-3 rounded-lg border border-line bg-surface-1 p-3.5 text-xs"
          >
            <div class="flex items-center justify-between">
              <span class="font-semibold text-ink">
                {{ connectMode === 'http' ? t('HTTP CONNECT proxy') : t('SOCKS5 proxy') }}
              </span>
              <span class="rounded bg-accent/10 px-2 py-0.5 text-[10px] font-medium text-accent">
                {{ connectMode.toUpperCase() }}
              </span>
            </div>
            <div class="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_6rem]">
              <BaseInput
                id="create-app-proxy-host"
                v-model="proxyHost"
                :label="t('Proxy host')"
                placeholder="proxy.internal or 10.0.0.1"
                required
              />
              <BaseInput
                id="create-app-proxy-port"
                v-model="proxyPort"
                type="number"
                :label="t('Proxy port')"
                placeholder="8080"
                required
              />
            </div>
            <BaseInput
              id="create-app-proxy-cred"
              v-model="proxyCredRef"
              :label="t('Proxy credential (optional)')"
              placeholder="e.g. user:password or cred_ref"
              :hint="t('Stored secret for proxy authorization.')"
            />
          </div>
        </transition>

        <!-- JumpHost Bastion Nested Panel -->
        <transition
          enter-active-class="transition duration-150 ease-out"
          enter-from-class="transform -translate-y-2 opacity-0"
          enter-to-class="transform translate-y-0 opacity-100"
        >
          <div
            v-if="connectMode === 'jumphost'"
            class="grid gap-3 rounded-lg border border-line bg-surface-1 p-3.5 text-xs"
          >
            <div class="flex items-center justify-between">
              <span class="font-semibold text-ink">
                {{ t('SSH jump host / bastion') }}
              </span>
              <span class="rounded bg-accent/10 px-2 py-0.5 text-[10px] font-medium text-accent">
                JumpHost
              </span>
            </div>
            <div class="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_6rem]">
              <BaseInput
                id="create-app-jump-host"
                v-model="jumpHost"
                :label="t('Jump host')"
                placeholder="bastion.example.com"
                required
              />
              <BaseInput
                id="create-app-jump-port"
                v-model="jumpPort"
                type="number"
                :label="t('Jump port')"
                placeholder="22"
                required
              />
            </div>
            <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <BaseInput
                id="create-app-jump-user"
                v-model="jumpUser"
                :label="t('Jump user')"
                placeholder="root or jumpuser"
                required
              />
              <BaseInput
                id="create-app-jump-cred"
                v-model="jumpCredRef"
                :label="t('Jump credential ref')"
                placeholder="cred_... or leave blank"
                :hint="t('Will reuse main credential if omitted.')"
              />
            </div>
          </div>
        </transition>
      </section>

      <!-- SECTION 3: Authentication & Credentials (for SSH) -->
      <section
        v-if="appType === 'ssh'"
        class="grid gap-4 rounded-xl border border-line bg-surface-2/20 p-4"
      >
        <h3 class="text-xs font-semibold uppercase tracking-wider text-muted">
          {{ t('Authentication & credentials') }}
        </h3>

        <!-- 3-Tab Segmented Control -->
        <div class="grid grid-cols-3 gap-2">
          <button
            type="button"
            class="flex items-center justify-center rounded-lg border py-2 text-xs font-semibold transition"
            :class="
              authTab === 'password'
                ? 'border-accent bg-accent text-on-accent shadow-sm'
                : 'border-line bg-surface-1 text-muted hover:border-muted/50'
            "
            @click="authTab = 'password'"
          >
            {{ t('Password') }}
          </button>
          <button
            type="button"
            class="flex items-center justify-center rounded-lg border py-2 text-xs font-semibold transition"
            :class="
              authTab === 'private_key'
                ? 'border-accent bg-accent text-on-accent shadow-sm'
                : 'border-line bg-surface-1 text-muted hover:border-muted/50'
            "
            @click="authTab = 'private_key'"
          >
            {{ t('Private key') }}
          </button>
          <button
            type="button"
            class="flex items-center justify-center rounded-lg border py-2 text-xs font-semibold transition"
            :class="
              authTab === 'vault'
                ? 'border-accent bg-accent text-on-accent shadow-sm'
                : 'border-line bg-surface-1 text-muted hover:border-muted/50'
            "
            @click="authTab = 'vault'"
          >
            {{ t('Vault credential') }}
          </button>
        </div>

        <!-- Password mode -->
        <div v-if="authTab === 'password'" class="grid gap-3">
          <BaseInput
            id="create-app-password"
            v-model="passwordPlain"
            type="password"
            :label="t('Password')"
            :placeholder="isEditMode ? t('Leave blank to keep existing password') : '••••••••••••'"
            :hint="
              isEditMode ? t('Leave blank if you do not want to change the password.') : undefined
            "
            :required="!isEditMode"
          />
          <div class="flex items-center gap-2 rounded-lg bg-surface-1 p-2.5 text-xs text-muted">
            <span>🔒</span>
            <span>{{ t('Encrypted via AES-256-GCM. Never exposed in plaintext to agents.') }}</span>
          </div>
        </div>

        <!-- Private Key textarea mode -->
        <div v-else-if="authTab === 'private_key'" class="grid gap-2">
          <label for="create-app-private-key" class="block text-xs font-semibold text-ink">
            {{ t('Private key') }}
          </label>
          <textarea
            id="create-app-private-key"
            v-model="privateKeyPlain"
            rows="3"
            :placeholder="
              isEditMode
                ? t('Leave blank to keep existing private key')
                : '-----BEGIN OPENSSH PRIVATE KEY-----\n...'
            "
            class="base-input w-full resize-y rounded-lg border border-line bg-surface-1 p-3 font-mono text-xs text-ink placeholder-muted transition focus:border-accent focus:ring-2 focus:ring-accent/20"
          />
          <p class="text-xs text-muted">
            {{
              isEditMode
                ? t('Leave blank if you do not want to change the private key.')
                : t('Private key material is encrypted in the gateway credential vault.')
            }}
          </p>
        </div>

        <!-- Vault mode -->
        <div v-else-if="authTab === 'vault'" class="grid gap-3">
          <BaseSelect
            id="create-app-cred-select"
            v-model="selectedCredId"
            :label="t('Choose saved credential from Vault')"
            :options="vaultCredOptions"
          />
          <!-- Manual credential fallback in vault mode -->
          <div v-if="!selectedCredId" class="pt-1">
            <BaseInput
              id="create-app-manual-cred"
              v-model="manualCredRef"
              :label="t('Credential reference')"
              placeholder="e.g. SSH_KEY_REF or cred_..."
              :hint="t('Reference to the vault credential or gateway secret.')"
            />
          </div>
        </div>
      </section>

      <!-- SECTION 4: Advanced Security (Foldable Host Key Fingerprint) -->
      <section v-if="appType === 'ssh'">
        <details class="group rounded-xl border border-line bg-surface-1 p-3.5 text-xs">
          <summary
            class="flex cursor-pointer items-center justify-between font-semibold text-muted transition hover:text-ink"
          >
            <span>⚙️ {{ t('Advanced security settings') }} ({{ t('Host key fingerprint') }})</span>
            <span class="text-[11px] text-muted group-open:rotate-180 transition-transform">▼</span>
          </summary>
          <div class="mt-3.5 border-t border-line pt-3.5">
            <BaseInput
              id="create-app-fingerprint"
              v-model="hostKeySha256"
              :label="t('Host key fingerprint (SHA-256)')"
              placeholder="SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
              :hint="t('Leave blank to use unpinned placeholder in development.')"
            />
          </div>
        </details>
      </section>
    </form>

    <template #footer>
      <div class="flex justify-end gap-2.5">
        <BaseButton variant="secondary" :disabled="submitting" @click="open = false">
          {{ t('Cancel') }}
        </BaseButton>
        <BaseButton
          v-if="appType === 'ssh'"
          variant="primary"
          :loading="submitting"
          @click="submit"
        >
          {{ isEditMode ? t('Save changes') : t('Create application') }}
        </BaseButton>
        <BaseButton v-else variant="secondary" @click="appType = 'ssh'">
          {{ t('Back to SSH') }}
        </BaseButton>
      </div>
    </template>
  </BaseModal>
</template>
