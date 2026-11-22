<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref, useId, watch } from 'vue'
import {
  api,
  ApiError,
  type ApplicationCredentialSlot,
  type ApplicationDetail,
  type ApplicationFieldSchema,
  type ApplicationPolicy,
  type ApplicationTypeView,
  type ConnectionRoute,
  type CredentialSummary,
  type CredentialKind,
  type Workspace,
} from '../../lib/api'
import { t } from '../../lib/i18n'
import {
  connectionDiagnostic,
  failedCheckDiagnostic,
  type ConnectionDiagnostic,
} from '../../lib/connection-diagnostic'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import ApplicationConfigFields from './ApplicationConfigFields.vue'
import type { ApplicationSaveOutcome } from './useApplications'
import { parseHttpBaseUrl, formatHttpBaseUrl } from '../../lib/http-base-url'
import ConnectionRouteEditor from '../../components/domain/ConnectionRouteEditor.vue'
import CredentialEditorModal from '../workspaces/CredentialEditorModal.vue'
import { personalWorkspace } from '../../app/workspace'
import SshRouteReuse from './SshRouteReuse.vue'
import SshHostKeyReview from './SshHostKeyReview.vue'
import { truncateApplicationName, type ApplicationTemplate } from '../../lib/application-copy'
import { parseSshAuthority, parseSshConfigSnippet, type SshAuthority } from '../../lib/ssh-input'
import {
  isOpenSshFingerprint,
  planHostKeyReview,
  type HostKeyReview,
} from '../../lib/ssh-host-key-review'

/**
 * Create or edit an application using its type declaration.
 *
 * The selected type is owned by the caller: the create page picks it with a
 * type picker and mounts this form per type, while the edit modal derives it
 * from the application being edited. Everything below the picker lives here so
 * both entry points submit exactly the same payload.
 */
const props = defineProps<{
  workspace: Workspace
  type: ApplicationTypeView
  editing?: ApplicationDetail | null
  prefill?: ApplicationTemplate | null
  actionsTarget?: HTMLElement | null
}>()
const emit = defineEmits<{
  saved: [outcome: ApplicationSaveOutcome, applicationId: string]
  cancel: []
  changed: []
}>()

const name = ref('')
const nameEdited = ref(false)
const sshImportOpen = ref(false)
const sshSnippet = ref('')
const sshAlias = ref('')
const sshImport = computed(() => {
  if (!sshSnippet.value.trim()) return { entries: [], error: '' }
  try {
    return { entries: parseSshConfigSnippet(sshSnippet.value), error: '' }
  } catch (cause) {
    return { entries: [], error: cause instanceof Error ? cause.message : '' }
  }
})
const selectedSshEntry = computed(
  () =>
    sshImport.value.entries.find(({ alias }) => alias === sshAlias.value) ??
    sshImport.value.entries[0],
)
const draft = reactive<Record<string, string | boolean>>({})
const jsonFields = reactive<Record<string, string>>({})
const credentials = ref<CredentialSummary[]>([])
const credentialsLoading = ref(false)
const credentialsError = ref('')
const credentialSlot = ref<ApplicationCredentialSlot | null>(null)
const credentialEditorOpen = ref(false)
const credentialNotice = ref('')
const advancedOpen = ref(false)
const credentialRefs = reactive<Record<string, string>>({})
const enabled = ref(true)
const httpUrl = ref('')
const persisted = ref<ApplicationDetail | null>(null)
const maxDuration = ref(30)
const saveAsDraft = ref(false)
const busy = defineModel<boolean>('busy', { default: false })
const formId = useId()
const feedback = ref<HTMLElement>()
const checkingConnection = ref(false)
const discoveringHostKey = ref(false)
const error = ref('')
const connectionIssue = ref<ConnectionDiagnostic | null>(null)
const issueFromSavedCheck = ref(false)
const hostKeyUpdated = ref(false)
const reviewingHostKey = ref(false)
const hostKeyReview = computed(() => {
  const saved = persisted.value ?? props.editing
  if (
    !issueFromSavedCheck.value ||
    connectionIssue.value?.stage !== 'host_key' ||
    !saved ||
    personalWorkspace.value?.slug !== props.workspace.slug
  )
    return null
  return planHostKeyReview(saved, connectionIssue.value.jump)
})
const savedOutcome = ref<ApplicationSaveOutcome>('draft')
const formElement = ref<HTMLFormElement>()
const issueElement = ref<HTMLElement>()
watch(connectionIssue, async (issue) => {
  if (issue) {
    await nextTick()
    issueElement.value?.scrollIntoView?.({ block: 'nearest' })
  }
})
watch(error, async (message) => {
  if (message) {
    await nextTick()
    feedback.value?.scrollIntoView?.({ block: 'nearest' })
  }
})
let generation = 0
let formGeneration = 0
let initializing = false

const selectedType = computed(() => props.type)
const isHttp = computed(() => props.type.type_id === 'http-tunnel')
const isPlainHttp = computed(() => isHttp.value && /^http:\/\//i.test(httpUrl.value.trim()))
const isMysql = computed(() => props.type.type_id === 'mysql-tunnel')
const isSsh = computed(() => props.type.type_id === 'ssh-tunnel')
const maxDurationLimit = computed(() => (isSsh.value ? 28_800 : 120))
const ADVANCED_FIELDS = new Set([
  'description',
  'tls_ca_pem',
  'rsa_public_key_pem',
  'connect_timeout_seconds',
  'idle_timeout_seconds',
  'session_timeout_seconds',
  'max_connections',
  'allowed_methods',
  'allowed_headers',
  'max_request_bytes',
  'max_response_bytes',
  'max_output_bytes',
])
const HTTP_ADDRESS_FIELDS = new Set(['scheme', 'host', 'port', 'allowed_path_prefix'])
const schema = computed<ApplicationFieldSchema | null>(
  () => selectedType.value?.declaration.config_schema ?? null,
)
const requiredFields = computed(() => new Set(schema.value?.required ?? []))
const defaultPort = computed(() => schema.value?.properties?.port?.default)
const formRequiredFields = computed(() => {
  const fields = new Set(requiredFields.value)
  if (typeof defaultPort.value === 'number') fields.delete('port')
  return fields
})
const orderedFields = computed(() => {
  const fields = schema.value?.properties ?? {}
  const order = selectedType.value?.declaration.ui.field_order ?? []
  const names = [
    ...order.filter((name) => Object.hasOwn(fields, name)),
    ...Object.keys(fields).filter((name) => !order.includes(name)),
  ]
  return names.map((name) => ({ name, field: fields[name] }))
})
/** Route slots are driven by the connection-method editor, not by hand. */
const ROUTE_SLOT = /^route_(proxy|proxy_ca|jump_\d+)$/
const routeSlots = computed(() => selectedType.value?.declaration.credential_slots ?? [])
const routeSupport = computed(
  () =>
    Boolean(schema.value?.properties?.route) &&
    routeSlots.value.some((slot) => ROUTE_SLOT.test(slot.alias)),
)
function showConfigField(name: string): boolean {
  if (name === 'tls_ca_pem') return !isPlainHttp.value && draft.tls !== false
  if (isMysql.value && name === 'rsa_public_key_pem') return draft.tls === false
  return true
}
/** Fields and slots rendered by the dedicated connection block. */
const genericFields = computed(() =>
  orderedFields.value.filter(
    (item) =>
      showConfigField(item.name) &&
      !(routeSupport.value && item.name === 'route') &&
      !(isSsh.value && ['host_key_sha256', 'authentication'].includes(item.name)) &&
      !(isHttp.value && HTTP_ADDRESS_FIELDS.has(item.name)),
  ),
)
const genericSlots = computed(() =>
  routeSlots.value.filter(
    (slot) =>
      !(routeSupport.value && ROUTE_SLOT.test(slot.alias)) &&
      !(isPlainHttp.value && slot.alias === 'tls_client'),
  ),
)
function isAdvancedField(name: string) {
  return ADVANCED_FIELDS.has(name) && !requiredFields.value.has(name)
}
const connectionFields = computed(() =>
  genericFields.value.filter(
    ({ name }) =>
      !isAdvancedField(name) &&
      (!isHttp.value ||
        name !== 'injection_name' ||
        ['header', 'query'].includes(String(draft.authentication))),
  ),
)
const advancedFields = computed(() =>
  genericFields.value.filter(({ name }) => isAdvancedField(name)),
)
function isAdvancedSlot(slot: ApplicationCredentialSlot) {
  return isHttp.value && slot.alias === 'tls_client' && !slot.required
}
const connectionSlots = computed(() =>
  genericSlots.value.filter(
    (slot) =>
      !isAdvancedSlot(slot) &&
      (!isHttp.value ||
        slot.alias !== 'primary' ||
        (!!draft.authentication && draft.authentication !== 'none') ||
        !!credentialRefs[slot.alias]),
  ),
)
const advancedSlots = computed(() => genericSlots.value.filter(isAdvancedSlot))
const supportsProxy = computed(() => routeSlots.value.some((slot) => slot.alias === 'route_proxy'))
const configuredJumpChain = computed(() =>
  routeSlots.value.some((slot) => slot.alias === 'route_jump_0'),
)
const canReuseSsh = computed(
  () => configuredJumpChain.value && personalWorkspace.value?.slug === props.workspace.slug,
)
const sshRouteReuse = ref<InstanceType<typeof SshRouteReuse>>()
async function revealSshReuse() {
  const contextVersion = formGeneration
  advancedOpen.value = true
  await nextTick()
  if (contextVersion !== formGeneration) return
  await sshRouteReuse.value?.reveal()
}
const routeMode = ref('direct')
const route = ref<ConnectionRoute>({ proxy: null, jump_hosts: [] })
const portValue = computed(() => draft.port || defaultPort.value)
const routeTarget = computed(() => {
  if (isHttp.value) {
    try {
      const { host, port } = parseHttpBaseUrl(httpUrl.value)
      return { host, port }
    } catch {
      return null
    }
  }
  return draft.host ? { host: String(draft.host), port: Number(portValue.value) } : null
})
const sshHost = computed(() => String(draft.host ?? '').trim())
watch([sshHost, portValue, () => draft.user], ([host, port, user]) => {
  if (!isSsh.value || props.editing || props.prefill || nameEdited.value) return
  if (host) {
    const displayHost = host.includes(':') ? `[${host}]` : host
    name.value = truncateApplicationName(
      `${user ? `${user}@` : ''}${displayHost}${Number(port) !== 22 ? `:${port}` : ''}`,
    )
  } else {
    name.value = ''
  }
})

function prefillSshAddress(address: SshAuthority) {
  draft.host = address.host
  if (address.user !== undefined) draft.user = address.user
  if (address.port !== undefined) draft.port = String(address.port)
}

function pasteSshAddress(event: ClipboardEvent) {
  if (
    !isSsh.value ||
    !(event.target instanceof HTMLInputElement) ||
    event.target.dataset.configField !== 'host'
  )
    return
  const value = event.clipboardData?.getData('text').trim()
  if (
    !value ||
    !(
      value.includes('@') ||
      value.includes('[') ||
      /^ssh:\/\//i.test(value) ||
      /^[^:]+:\d+$/.test(value)
    )
  )
    return
  event.preventDefault()
  try {
    prefillSshAddress(parseSshAuthority(value))
    error.value = ''
  } catch (cause) {
    if (cause instanceof Error) error.value = t(cause.message)
  }
}

function importSshEntry() {
  const entry = selectedSshEntry.value
  if (!entry) return
  prefillSshAddress({
    ...entry.target,
    user: entry.target.user ?? '',
    port: entry.target.port ?? 22,
  })
  route.value = {
    proxy: null,
    jump_hosts: entry.jumps.map(({ host, port, user }) => ({
      endpoint: { host, port: port ?? 22 },
      user: user ?? '',
      authentication: 'private_key',
      credential_ref: '',
      host_key_sha256: '',
    })),
  }
  routeMode.value = entry.jumps.length ? 'chain' : 'direct'
  if (entry.jumps.length) advancedOpen.value = true
  sshImportOpen.value = false
}

watch(sshImportOpen, (open) => {
  if (!open) {
    sshAlias.value = ''
    sshSnippet.value = ''
  }
})
const manualHostKey = computed(() => String(draft.host_key_sha256 ?? '').trim())
watch(
  () => isSsh.value && JSON.stringify([sshHost.value.toLowerCase(), Number(portValue.value)]),
  () => {
    if (initializing) return
    draft.host_key_sha256 = ''
  },
  { flush: 'sync' },
)

const jumpEndpoints = new WeakMap<object, string>()
const jumpKeys = new WeakMap<object, number>()
let nextJumpKey = 0
function jumpKey(hop: ConnectionRoute['jump_hosts'][number]) {
  let key = jumpKeys.get(hop)
  if (key === undefined) {
    key = ++nextJumpKey
    jumpKeys.set(hop, key)
  }
  return key
}
watch(
  () => route.value.jump_hosts.map((hop) => [hop, hop.endpoint.host, hop.endpoint.port]),
  () => {
    for (const hop of route.value.jump_hosts) {
      const identity = JSON.stringify([hop.endpoint.host.trim().toLowerCase(), hop.endpoint.port])
      const previous = jumpEndpoints.get(hop)
      if (!initializing && previous && previous !== identity) hop.host_key_sha256 = ''
      jumpEndpoints.set(hop, identity)
    }
  },
  { flush: 'sync' },
)

function closeForm() {
  if (persisted.value) emit('saved', savedOutcome.value, persisted.value.id)
  else emit('cancel')
}

function hostKeyReviewed(
  review: HostKeyReview,
  fingerprint: string,
  saved: ApplicationDetail,
  issue: ConnectionDiagnostic | null,
) {
  const sameEndpoint = (host: string, port: number) =>
    host.trim() === review.endpoint.host && port === review.endpoint.port
  if (review.jump === undefined) {
    if (
      manualHostKey.value === review.savedFingerprint &&
      sameEndpoint(sshHost.value, Number(portValue.value))
    ) {
      draft.host_key_sha256 = fingerprint
    }
  } else {
    const hop = route.value.jump_hosts[review.jump - 1]
    if (
      hop?.host_key_sha256 === review.savedFingerprint &&
      sameEndpoint(hop.endpoint.host, hop.endpoint.port)
    ) {
      hop.host_key_sha256 = fingerprint
    }
  }
  persisted.value = saved
  savedOutcome.value = issue ? 'check-failed' : 'connected'
  connectionIssue.value = issue
  issueFromSavedCheck.value = !!issue
  hostKeyUpdated.value = true
  emit('changed')
}
async function fixConnection() {
  const issue = connectionIssue.value
  if (issue?.jump || issue?.stage === 'proxy' || issue?.stage === 'host_key')
    advancedOpen.value = true
  await nextTick()
  const jumpField =
    issue?.stage === 'authentication'
      ? '[data-jump-user]'
      : issue?.stage === 'host_key'
        ? '[data-jump-host-key]'
        : 'input'
  const selector = issue?.jump
    ? `[data-ssh-jump="${issue.jump}"] ${jumpField}`
    : issue?.stage === 'proxy'
      ? '[data-proxy-url]'
      : issue?.stage === 'host_key'
        ? '[data-host-key]'
        : issue?.stage === 'authentication'
          ? '[data-config-field="user"]'
          : '[data-config-field="host"]'
  const input = formElement.value?.querySelector<HTMLElement>(selector)
  input?.scrollIntoView?.({ block: 'center' })
  input?.focus()
}

const submitLabel = computed(() => {
  if (discoveringHostKey.value) return 'Getting host key fingerprint…'
  if (checkingConnection.value) return 'Checking connection…'
  if (busy.value) return 'Saving…'
  return saveAsDraft.value
    ? 'Save draft'
    : persisted.value
      ? 'Save and retry connection'
      : 'Save and connect'
})
const routeModeOptions = computed(() => [
  { value: 'direct', label: t('Direct') },
  ...(supportsProxy.value ? [{ value: 'proxy', label: t('Outbound proxy') }] : []),
  ...(configuredJumpChain.value ? [{ value: 'chain', label: t('SSH jump chain') }] : []),
])
function setRouteMode(mode: string) {
  routeMode.value = mode
  if (mode === 'proxy' && !route.value.proxy) route.value.proxy = { url: '' }
}
function applyRoute(value: unknown) {
  if (typeof value !== 'string' || value.trim() === '') return
  try {
    const parsed = JSON.parse(value) as {
      proxy?: ConnectionRoute['proxy']
      jump_hosts?: ConnectionRoute['jump_hosts']
    }
    if (configuredJumpChain.value && parsed.jump_hosts?.length) {
      route.value = { proxy: parsed.proxy ?? null, jump_hosts: parsed.jump_hosts }
      routeMode.value = 'chain'
    } else if (supportsProxy.value && parsed.proxy) {
      route.value.proxy = parsed.proxy
      routeMode.value = 'proxy'
    }
  } catch {
    // Leave the default connection mode when saved configuration cannot be read.
  }
}
function routeBindings(): Record<string, string> {
  const bindings: Record<string, string> = {}
  if (!['proxy', 'chain'].includes(routeMode.value)) return bindings
  if (routeMode.value === 'chain') {
    for (const [index, hop] of route.value.jump_hosts.entries()) {
      if (hop.credential_ref) bindings[`route_jump_${index}`] = hop.credential_ref
    }
  }
  const proxy = route.value.proxy
  if (proxy?.credential_ref) {
    bindings.route_proxy = proxy.credential_ref
  }
  if (proxy?.tls_ca_ref && routeSlots.value.some((slot) => slot.alias === 'route_proxy_ca')) {
    bindings.route_proxy_ca = proxy.tls_ca_ref
  }
  return bindings
}
function addJump() {
  if (route.value.jump_hosts.length >= 4) return
  route.value.jump_hosts.push({
    endpoint: { host: '', port: 22 },
    user: '',
    credential_ref: '',
    authentication: 'private_key',
    host_key_sha256: '',
  })
}

function routeProblem(): string | null {
  if (
    routeMode.value === 'chain' &&
    (!route.value.jump_hosts.length ||
      route.value.jump_hosts.some(
        (hop) =>
          !hop.endpoint.host.trim() ||
          !hop.user.trim() ||
          (!isSsh.value && !hop.host_key_sha256.trim()) ||
          !hop.credential_ref,
      ))
  )
    return t(
      isSsh.value
        ? 'Fill in the host, username and credential for each SSH jump.'
        : 'Fill in the endpoint, login, credential and host key for each SSH jump.',
    )
  if (routeMode.value === 'chain' && route.value.proxy && !route.value.proxy.url.trim())
    return t('Proxy URL is required.')
  if (routeMode.value === 'proxy' && !route.value.proxy?.url.trim()) {
    return t('Proxy URL is required.')
  }
  return null
}

const fieldHint = (value: string | undefined) => (value ? t(value) : undefined)
function slotOptions(slot: ApplicationCredentialSlot) {
  const reference = credentialRefs[slot.alias]
  const options = credentials.value
    .filter(
      (credential) =>
        (credential.enabled && slot.accepted_kinds.includes(credential.kind)) ||
        credential.id === reference,
    )
    .map((credential) => ({
      value: credential.id,
      label: `${credential.name} · ${t(credential.kind)}`,
      disabled: !credential.enabled,
    }))
  if (reference && !options.some((option) => option.value === reference)) {
    options.unshift({ value: reference, label: t('Configured credential'), disabled: false })
  }
  return options
}
function createCredential(slot: ApplicationCredentialSlot) {
  credentialSlot.value = slot
  credentialEditorOpen.value = true
}
function bindCreatedCredential(credential: CredentialSummary) {
  const slot = credentialSlot.value
  if (!slot || !slot.accepted_kinds.includes(credential.kind)) return
  generation++
  credentialsLoading.value = false
  credentialsError.value = ''
  credentials.value = [
    ...credentials.value.filter((entry) => entry.id !== credential.id),
    credential,
  ]
  credentialRefs[slot.alias] = credential.id
  credentialNotice.value = t('Credential "{name}" created and selected.', { name: credential.name })
}
function clearDraftState() {
  for (const key of Object.keys(draft)) delete draft[key]
  for (const key of Object.keys(jsonFields)) delete jsonFields[key]
  for (const key of Object.keys(credentialRefs)) delete credentialRefs[key]
  credentialEditorOpen.value = false
  credentialSlot.value = null
  credentialNotice.value = ''
  enabled.value = true
  persisted.value = null
  httpUrl.value = ''
  maxDuration.value = 30
  saveAsDraft.value = false
  advancedOpen.value = false
  checkingConnection.value = false
  discoveringHostKey.value = false
  error.value = ''
  connectionIssue.value = null
  issueFromSavedCheck.value = false
  hostKeyUpdated.value = false
  reviewingHostKey.value = false
  savedOutcome.value = 'draft'
  busy.value = false
  routeMode.value = 'direct'
  route.value = { proxy: null, jump_hosts: [] }
}
function applyDefaults() {
  for (const key of Object.keys(draft)) delete draft[key]
  for (const { name: fieldName, field } of orderedFields.value) {
    if (field.default !== undefined && field.default !== null) {
      draft[fieldName] = typeof field.default === 'boolean' ? field.default : String(field.default)
    } else if (field.type === 'boolean') {
      draft[fieldName] = false
    } else if (field.enum?.length) {
      // A required enum without a declared default still needs a concrete
      // choice; its first value is the documented default of the type.
      draft[fieldName] = requiredFields.value.has(fieldName) ? String(field.enum[0]) : ''
    } else {
      draft[fieldName] = ''
    }
    if (field.type === 'array' || field.type === 'object') {
      jsonFields[fieldName] = field.default === undefined ? '' : JSON.stringify(field.default)
    }
  }
}
/** Hydrate the form from the application being edited. */
function applyEditing(editing: ApplicationTemplate) {
  name.value = editing.name
  for (const { name: fieldName, field } of orderedFields.value) {
    const value = editing.config[fieldName]
    if (field.type === 'array' || field.type === 'object') {
      jsonFields[fieldName] = value === undefined || value === null ? '' : JSON.stringify(value)
      draft[fieldName] = ''
    } else if (typeof value === 'boolean') {
      draft[fieldName] = value
    } else if (value === undefined || value === null) {
      draft[fieldName] = field.type === 'boolean' ? field.default === true : ''
    } else {
      draft[fieldName] = String(value)
    }
  }
  for (const [alias, binding] of Object.entries(editing.credential_bindings)) {
    // Stored references are `cred_<uuid>` while the select lists credential
    // ids; normalizing here keeps an already-bound slot visibly selected.
    credentialRefs[alias] = binding.credential_ref.replace(/^cred_/, '')
  }
  if (routeSupport.value) applyRoute(editing.config.route)
  enabled.value = editing.policy.enabled
  maxDuration.value = editing.policy.max_duration_seconds
  saveAsDraft.value = false
}
function initialize() {
  formGeneration++
  initializing = true
  nameEdited.value = false
  sshImportOpen.value = false
  name.value = ''
  clearDraftState()
  if (props.editing) {
    applyEditing(props.editing)
    const { connection_state, config_version } = props.editing
    if (
      isSsh.value &&
      connection_state?.state === 'failed' &&
      connection_state.checked_config_version === config_version
    ) {
      connectionIssue.value = failedCheckDiagnostic(connection_state)
      issueFromSavedCheck.value = true
    }
  } else if (props.prefill) applyEditing(props.prefill)
  else applyDefaults()
  if (isHttp.value) {
    const source = props.editing ?? props.prefill
    httpUrl.value = source ? formatHttpBaseUrl(source.config) : ''
  }
  initializing = false
}

async function loadCredentials() {
  const version = ++generation
  credentialsLoading.value = true
  credentialsError.value = ''
  try {
    const list = await api.listCredentials(props.workspace.slug)
    if (generation === version) credentials.value = list
  } catch (cause) {
    if (generation === version)
      credentialsError.value =
        cause instanceof ApiError ? cause.message : t('Unable to load credentials.')
  } finally {
    if (generation === version) credentialsLoading.value = false
  }
}

watch(
  () =>
    [
      props.workspace.slug,
      props.type.type_id,
      props.type.declaration.config_schema_version,
      props.editing,
      props.prefill,
    ] as const,
  () => {
    initialize()
    credentials.value = []
    if (genericSlots.value.length || routeSupport.value) void loadCredentials()
    else {
      generation++
      credentialsLoading.value = false
      credentialsError.value = ''
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  generation++
  formGeneration++
})

function buildConfig(): Record<string, unknown> {
  const config: Record<string, unknown> = {}
  for (const { name: fieldName, field } of orderedFields.value) {
    if (!showConfigField(fieldName) || (routeSupport.value && fieldName === 'route')) continue
    if (field.type === 'array' || field.type === 'object') {
      const raw = jsonFields[fieldName]?.trim()
      if (!raw && !requiredFields.value.has(fieldName)) continue
      try {
        config[fieldName] = JSON.parse(raw || (field.type === 'array' ? '[]' : '{}'))
      } catch {
        throw new Error(t('{field} must be valid JSON.', { field: field.title || fieldName }))
      }
      continue
    }
    const value = fieldName === 'port' ? portValue.value : draft[fieldName]
    if (field.type === 'boolean') {
      config[fieldName] = Boolean(value)
    } else if (field.type === 'number' || field.type === 'integer') {
      if (value === '' || value === undefined) continue
      const numeric = Number(value)
      if (!Number.isFinite(numeric)) {
        throw new Error(t('{field} must be a number.', { field: field.title || fieldName }))
      }
      config[fieldName] = field.type === 'integer' ? Math.trunc(numeric) : numeric
    } else if (typeof value === 'string' && value !== '') {
      config[fieldName] = fieldName === 'host' ? value.trim() : value
    }
  }
  if (routeSupport.value) {
    config.route = ''
    if (routeMode.value === 'proxy')
      config.route = JSON.stringify({ proxy: route.value.proxy, jump_hosts: [] })
    if (routeMode.value === 'chain')
      config.route = JSON.stringify({
        ...route.value,
        jump_hosts: route.value.jump_hosts.map((hop) => ({
          ...hop,
          endpoint: { host: hop.endpoint.host.trim(), port: hop.endpoint.port },
          user: hop.user.trim(),
          host_key_sha256: hop.host_key_sha256.trim(),
        })),
      })
  }
  return config
}

function setManualHostKey(value: string | number | null) {
  draft.host_key_sha256 = String(value ?? '')
}

async function submit() {
  if (busy.value || reviewingHostKey.value) return
  error.value = ''
  connectionIssue.value = null
  issueFromSavedCheck.value = false
  hostKeyUpdated.value = false
  const selected = selectedType.value
  if (!name.value.trim()) {
    error.value = t('Application name is required.')
    return
  }
  const routeError = routeProblem()
  if (routeError) {
    advancedOpen.value = true
    error.value = routeError
    return
  }
  let config: Record<string, unknown>
  try {
    if (isHttp.value) {
      const address = parseHttpBaseUrl(httpUrl.value)
      Object.assign(draft, { ...address, port: String(address.port) })
    }
    config = buildConfig()
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : t('Invalid configuration.')
    return
  }
  const bindings: Record<string, string> = {}
  for (const slot of genericSlots.value) {
    const reference = credentialRefs[slot.alias]
    if (!reference) {
      if (slot.required && !saveAsDraft.value && !props.editing) {
        error.value = t('Bind every required credential slot or save a draft.')
        return
      }
      continue
    }
    // Store the canonical `cred_<uuid>` reference.
    bindings[slot.alias] = reference.startsWith('cred_') ? reference : `cred_${reference}`
  }
  // The connection method decides which route credentials are bound; stale
  // bindings from a previous route are dropped instead of lingering.
  for (const [alias, reference] of Object.entries(routeBindings())) {
    bindings[alias] = reference
  }
  if (isSsh.value) {
    const fingerprint = manualHostKey.value
    if (fingerprint && !isOpenSshFingerprint(fingerprint)) {
      advancedOpen.value = true
      error.value = t('Enter a valid OpenSSH SHA256 fingerprint.')
      return
    }
    if (fingerprint) config.host_key_sha256 = fingerprint
    const port = Number(config.port)
    if (!sshHost.value || !Number.isInteger(port) || port < 1 || port > 65535) {
      error.value = t('Enter a valid SSH host and port.')
      return
    }
    const credential = credentials.value.find((c) => c.id === credentialRefs.primary)
    if (credential?.kind === 'password') config.authentication = 'password'
    if (credential?.kind === 'keypair') config.authentication = 'private_key'
  }
  const policy: ApplicationPolicy = {
    enabled: enabled.value,
    max_duration_seconds: Math.min(
      maxDurationLimit.value,
      Math.max(1, Number(maxDuration.value) || 30),
    ),
  }
  const version = formGeneration
  const slug = props.workspace.slug
  let phase: 'discovery' | 'save' = 'save'
  busy.value = true
  try {
    if (
      isSsh.value &&
      (!manualHostKey.value ||
        (routeMode.value === 'chain' &&
          route.value.jump_hosts.some((hop) => !hop.host_key_sha256.trim())))
    ) {
      phase = 'discovery'
      discoveringHostKey.value = true
      const discovered = await api.discoverApplicationSshHostKey(slug, {
        host: String(config.host),
        port: Number(config.port),
        ...(routeMode.value !== 'direct' && {
          route: JSON.parse(String(config.route)),
          credential_bindings: routeBindings(),
          host_key_sha256: manualHostKey.value || undefined,
        }),
      })
      const { fingerprint } = discovered
      if (version !== formGeneration) return
      if (!isOpenSshFingerprint(fingerprint)) {
        error.value = t('Enter a valid OpenSSH SHA256 fingerprint.')
        return
      }
      // Pin this result before retrying a failed save. A later connection may
      // only use this identity until the administrator edits the endpoint/pin.
      if (discovered.route && routeMode.value !== 'direct') {
        route.value = discovered.route
        config.route = JSON.stringify(discovered.route)
      }
      draft.host_key_sha256 = fingerprint
      config.host_key_sha256 = fingerprint
      discoveringHostKey.value = false
    }
    phase = 'save'
    const editing = persisted.value || props.editing
    let saved: ApplicationDetail
    if (editing) {
      saved = await api.updateApplication(slug, editing.id, {
        name: name.value.trim(),
        config,
        credential_bindings: bindings,
        policy,
        expected_config_version: editing.config_version,
      })
    } else {
      saved = await api.createApplication(slug, {
        name: name.value.trim(),
        type_id: selected.type_id,
        config,
        credential_bindings: bindings,
        policy,
        save_as_draft: saveAsDraft.value,
      })
    }
    if (version !== formGeneration) return
    persisted.value = saved
    const outcome: ApplicationSaveOutcome = saveAsDraft.value ? 'draft' : 'connected'
    savedOutcome.value = saveAsDraft.value ? 'draft' : 'check-failed'
    if (
      !saveAsDraft.value &&
      (saved.connection_state.state !== 'connected' ||
        saved.connection_state.checked_config_version !== saved.config_version)
    ) {
      checkingConnection.value = true
      try {
        const checked = await api.checkApplication(slug, saved.id)
        if (version !== formGeneration) return
        const check = checked.connection_state
        if (check?.state !== 'connected' || check.checked_config_version !== saved.config_version) {
          const matchesSavedCheck =
            check?.state === 'failed' && check.checked_config_version === saved.config_version
          connectionIssue.value = failedCheckDiagnostic(matchesSavedCheck ? check : undefined)
          issueFromSavedCheck.value = matchesSavedCheck
          emit('changed')
          return
        }
      } catch (cause) {
        if (version !== formGeneration) return
        connectionIssue.value = connectionDiagnostic(cause)
        issueFromSavedCheck.value = true
        emit('changed')
        return
      }
    }
    savedOutcome.value = outcome
    if (version === formGeneration) emit('saved', outcome, saved.id)
  } catch (cause) {
    if (version === formGeneration) {
      if (phase === 'discovery') connectionIssue.value = connectionDiagnostic(cause)
      else
        error.value = cause instanceof ApiError ? cause.message : t('Failed to save application.')
    }
  } finally {
    if (version === formGeneration) {
      busy.value = false
      checkingConnection.value = false
      discoveringHostKey.value = false
    }
  }
}
</script>

<template>
  <form
    :id="formId"
    ref="formElement"
    class="grid gap-4"
    @submit.prevent="submit()"
    @paste="pasteSshAddress"
  >
    <p v-if="selectedType?.declaration.description" class="section-description !mt-0">
      {{ t(selectedType.declaration.description) }}
    </p>
    <fieldset :disabled="busy || reviewingHostKey" class="grid min-w-0 gap-4">
      <BaseInput
        :model-value="name"
        :label="t('Application name')"
        required
        @update:model-value="
          (value) => {
            nameEdited = true
            name = String(value ?? '')
          }
        "
      />
      <BaseButton
        v-if="isSsh"
        variant="secondary"
        class="justify-self-start"
        @click="sshImportOpen = true"
      >
        {{ t('Import SSH config snippet') }}
      </BaseButton>
      <BaseInput
        v-if="isHttp"
        v-model="httpUrl"
        :label="t('API base URL')"
        inputmode="url"
        autocapitalize="off"
        spellcheck="false"
        placeholder="https://api.example.com/v1"
        :hint="
          t(
            'Use an approved upstream URL. Requests from the local port must include its path prefix.',
          )
        "
        required
      />
      <ApplicationConfigFields
        v-if="connectionFields.length"
        :fields="connectionFields"
        :draft="draft"
        :json-fields="jsonFields"
        :required-fields="formRequiredFields"
        @field="(key, value) => (draft[key] = value)"
        @json="(key, value) => (jsonFields[key] = value)"
      />
      <BaseFeedback v-if="credentialsError" tone="danger" :diagnostic="credentialsError">
        <template #actions>
          <BaseButton size="sm" variant="secondary" @click="loadCredentials">{{
            t('Try again')
          }}</BaseButton>
        </template>
      </BaseFeedback>
      <div v-if="connectionSlots.length" class="grid min-w-0 gap-3">
        <BaseSkeleton v-if="credentialsLoading" :lines="2" :label="t('Loading credentials')" />
        <BaseSelect
          v-for="slot in connectionSlots"
          v-else
          :key="slot.alias"
          :model-value="credentialRefs[slot.alias] ?? ''"
          :label="t(slot.display_name || slot.alias)"
          :hint="
            fieldHint(slot.description) ||
            (!slotOptions(slot).length && !credentialsError
              ? t('No matching credentials in this scope.')
              : undefined)
          "
          :options="slotOptions(slot)"
          searchable
          :required="slot.required && !saveAsDraft"
          @update:model-value="credentialRefs[slot.alias] = $event"
        >
          <template #empty="{ close }">
            <BaseButton
              size="sm"
              variant="ghost"
              @click="
                () => {
                  close()
                  createCredential(slot)
                }
              "
            >
              {{ t('New credential') }}
            </BaseButton>
          </template>
          <template #label-action>
            <button
              type="button"
              class="text-xs font-medium text-accent hover:underline"
              @click="createCredential(slot)"
            >
              {{ t('New credential') }}
            </button>
          </template>
        </BaseSelect>
      </div>

      <p v-if="credentialNotice" role="status" class="text-xs text-success">
        {{ credentialNotice }}
      </p>
      <p v-if="isSsh && !manualHostKey" class="text-xs leading-relaxed text-muted">
        {{
          t(
            'Missing host keys are recorded through the selected route on first save. Every later connection must match; Agents do not need to confirm again.',
          )
        }}
      </p>
      <button
        v-if="canReuseSsh"
        type="button"
        data-reuse-ssh-shortcut
        class="flex min-h-8 w-fit items-center gap-1.5 text-xs font-medium text-accent hover:underline"
        :aria-controls="`${formId}-connection-method`"
        :aria-expanded="advancedOpen"
        @click="revealSshReuse"
      >
        <BaseIcon name="layers" :size="14" />{{ t('Connect through an existing SSH application') }}
      </button>
      <details
        class="console-disclosure"
        :open="advancedOpen"
        @toggle="advancedOpen = ($event.currentTarget as HTMLDetailsElement).open"
      >
        <summary>
          <BaseIcon name="settings" :size="16" />
          {{ t('Advanced settings') }}
          <BaseIcon name="chevron" :size="14" class="disclosure-chevron" />
        </summary>
        <div class="disclosure-content grid gap-5">
          <fieldset
            v-if="routeSupport"
            :id="`${formId}-connection-method`"
            class="grid gap-3 rounded-md border border-line p-3"
            data-testid="connection-method"
          >
            <legend class="px-1 text-xs font-medium text-muted">
              {{ t('Connection method') }}
            </legend>
            <BaseSelect
              :model-value="routeMode"
              :label="t('How the gateway reaches this application')"
              :options="routeModeOptions"
              @update:model-value="setRouteMode(String($event ?? 'direct'))"
            />
            <p v-if="routeMode === 'direct'" class="text-xs text-muted">
              {{ t('No proxy or jump host is used.') }}
            </p>
            <SshRouteReuse
              v-if="canReuseSsh"
              :key="type.type_id"
              ref="sshRouteReuse"
              :workspace-slug="workspace.slug"
              :exclude-id="persisted?.id || editing?.id"
              :credentials="credentials"
              :target="routeTarget"
              :replaces-route="routeMode !== 'direct'"
              @apply="
                (value) => {
                  route = value
                  routeMode = 'chain'
                }
              "
            />
            <ConnectionRouteEditor
              v-if="routeMode === 'proxy'"
              v-model="route"
              :credentials="credentials"
              proxy-selected
            />
            <div v-else-if="routeMode === 'chain'" class="grid gap-3">
              <ConnectionRouteEditor v-model="route" :credentials="credentials" />
              <fieldset
                v-for="(hop, index) in route.jump_hosts"
                :key="jumpKey(hop)"
                :data-ssh-jump="index + 1"
                class="grid gap-2 rounded-md border border-line p-3 sm:grid-cols-2"
              >
                <legend>{{ t('SSH jump') }} {{ index + 1 }}</legend>
                <BaseInput v-model="hop.endpoint.host" :label="t('Host')" required />
                <BaseInput
                  :model-value="String(hop.endpoint.port)"
                  type="number"
                  :label="t('Port')"
                  min="1"
                  max="65535"
                  @update:model-value="hop.endpoint.port = Number($event)"
                />
                <BaseInput data-jump-user v-model="hop.user" :label="t('Username')" required />
                <BaseInput
                  v-model="hop.host_key_sha256"
                  data-jump-host-key
                  :label="t('Host key fingerprint')"
                  :hint="
                    isSsh ? t('Leave blank to record this jump host on first save.') : undefined
                  "
                  placeholder="SHA256:…"
                />
                <BaseSelect
                  v-model="hop.authentication"
                  :label="t('Authentication')"
                  :options="[
                    { value: 'password', label: t('Password') },
                    { value: 'private_key', label: t('Private key') },
                    { value: 'certificate', label: t('Certificate') },
                  ]"
                />
                <BaseSelect
                  v-model="hop.credential_ref"
                  :label="t('Credential')"
                  :options="
                    credentials
                      .filter(
                        (credential) =>
                          credential.kind ===
                          (hop.authentication === 'private_key' ? 'keypair' : hop.authentication),
                      )
                      .map((credential) => ({
                        value: `cred_${credential.id}`,
                        label: credential.name,
                        disabled: !credential.enabled,
                      }))
                  "
                />
                <SshRouteReuse
                  v-if="canReuseSsh"
                  class="sm:col-span-2"
                  :workspace-slug="workspace.slug"
                  :exclude-id="persisted?.id || editing?.id"
                  :credentials="credentials"
                  :target="routeTarget"
                  :replaces-route="false"
                  single-jump
                  @apply="
                    (value) => {
                      if (value.jump_hosts[0]) route.jump_hosts[index] = value.jump_hosts[0]
                    }
                  "
                />
                <BaseButton
                  type="button"
                  size="sm"
                  variant="ghost"
                  @click="route.jump_hosts.splice(index, 1)"
                  >{{ t('Remove') }}</BaseButton
                >
              </fieldset>
              <BaseButton
                type="button"
                variant="secondary"
                :disabled="route.jump_hosts.length >= 4"
                @click="addJump"
                >{{ t('Add SSH jump') }}</BaseButton
              >
            </div>
          </fieldset>

          <BaseInput
            v-if="isSsh"
            data-host-key
            :model-value="manualHostKey"
            :label="t('SSH host key SHA256 fingerprint')"
            :hint="
              t(
                'Leave blank to record the host key through the selected route on first save. Later connections must match. You can also enter a verified fingerprint.',
              )
            "
            placeholder="SHA256:…"
            autocapitalize="off"
            spellcheck="false"
            @update:model-value="setManualHostKey"
          />

          <ApplicationConfigFields
            v-if="advancedFields.length"
            :fields="advancedFields"
            :draft="draft"
            :json-fields="jsonFields"
            :required-fields="requiredFields"
            @field="(key, value) => (draft[key] = value)"
            @json="(key, value) => (jsonFields[key] = value)"
          />
          <BaseSelect
            v-for="slot in advancedSlots"
            :key="slot.alias"
            :model-value="credentialRefs[slot.alias] ?? ''"
            :label="t(slot.display_name || slot.alias)"
            :hint="fieldHint(slot.description)"
            :options="slotOptions(slot)"
            searchable
            :disabled="credentialsLoading"
            @update:model-value="credentialRefs[slot.alias] = $event"
          >
            <template #label-action>
              <button
                type="button"
                class="text-xs font-medium text-accent hover:underline"
                @click="createCredential(slot)"
              >
                {{ t('New credential') }}
              </button>
            </template>
          </BaseSelect>
          <BaseInput
            v-model="maxDuration"
            :label="t('Execution time limit (seconds)')"
            type="number"
            min="1"
            :max="maxDurationLimit"
          />
          <BaseSwitch
            v-if="editing || prefill"
            v-model="enabled"
            :label="t('Enable this application')"
          />
          <BaseSwitch
            v-else
            v-model="saveAsDraft"
            :label="t('Save as draft')"
            :hint="t('A draft may omit required credentials and cannot be executed.')"
          />
        </div>
      </details>
    </fieldset>
    <BaseFeedback v-if="hostKeyUpdated" :tone="connectionIssue ? 'warning' : 'success'">
      {{
        t(
          connectionIssue
            ? 'Fingerprint updated. The connection check still failed.'
            : 'Fingerprint updated and connection verified.',
        )
      }}
    </BaseFeedback>
    <div v-if="connectionIssue" ref="issueElement" class="grid gap-2">
      <BaseFeedback tone="danger" :diagnostic="connectionIssue.technical">
        <div class="grid gap-1">
          <p v-if="persisted" class="font-semibold">
            {{ t('Application saved. The connection check failed.') }}
          </p>
          <p>{{ connectionIssue.label }}</p>
          <p class="text-xs font-normal">{{ connectionIssue.advice }}</p>
        </div>
        <template #details>
          <p class="mt-1 [overflow-wrap:anywhere]">{{ connectionIssue.technical }}</p>
          <p v-if="connectionIssue.requestId" class="mt-1 text-xs [overflow-wrap:anywhere]">
            {{ t('Request ID') }} · {{ connectionIssue.requestId }}
          </p>
        </template>
        <template #actions>
          <BaseButton
            v-if="!reviewingHostKey"
            type="button"
            size="sm"
            variant="secondary"
            :disabled="busy"
            class="w-full sm:w-auto"
            @click="fixConnection"
            >{{ t('Edit connection settings') }}</BaseButton
          >
        </template>
      </BaseFeedback>
      <SshHostKeyReview
        v-if="hostKeyReview"
        :key="`${workspace.slug}:${hostKeyReview.application.id}:${hostKeyReview.application.config_version}:${hostKeyReview.jump ?? 'target'}`"
        v-model:open="reviewingHostKey"
        v-model:saving="busy"
        :review="hostKeyReview"
        :workspace-slug="workspace.slug"
        @reviewed="hostKeyReviewed"
      />
    </div>
    <div v-if="error" ref="feedback">
      <BaseFeedback tone="danger" :diagnostic="error" />
    </div>
    <Teleport v-if="!reviewingHostKey" :to="actionsTarget || 'body'" :disabled="!actionsTarget">
      <div
        class="flex w-full flex-wrap items-center justify-end gap-3"
        :class="{ 'border-t border-line pt-4': !actionsTarget }"
      >
        <BaseButton type="button" variant="secondary" :disabled="busy" @click="closeForm">
          {{ t(persisted ? 'Back to applications' : 'Cancel') }}
        </BaseButton>
        <BaseButton
          type="submit"
          :form="formId"
          :loading="busy"
          :disabled="credentialsLoading && !!connectionSlots.length"
        >
          {{ t(submitLabel) }}
        </BaseButton>
      </div>
    </Teleport>
  </form>
  <BaseModal
    v-if="isSsh && sshImportOpen"
    v-model="sshImportOpen"
    :title="t('Import SSH config snippet')"
    size="lg"
  >
    <div class="grid gap-3">
      <BaseTextarea v-model="sshSnippet" :label="t('Pasted SSH config')" :rows="7" />
      <BaseFeedback v-if="sshImport.error" tone="danger">{{ t(sshImport.error) }}</BaseFeedback>
      <BaseSelect
        v-if="selectedSshEntry"
        :model-value="selectedSshEntry.alias"
        :options="
          sshImport.entries.map((entry) => ({
            value: entry.alias,
            label: `${entry.alias} · ${entry.target.host}`,
          }))
        "
        :label="t('SSH Host alias')"
        @update:model-value="sshAlias = $event"
      />
      <BaseButton :disabled="!selectedSshEntry" @click="importSshEntry">{{
        t('Use SSH settings')
      }}</BaseButton>
    </div>
  </BaseModal>
  <CredentialEditorModal
    v-if="credentialSlot"
    v-model="credentialEditorOpen"
    :slug="workspace.slug"
    :accepted-kinds="(credentialSlot?.accepted_kinds as CredentialKind[]) ?? []"
    :initial-name="name.trim() ? t('{name} login', { name: name.trim() }) : ''"
    :initial-username="String(draft.user ?? draft.username ?? '')"
    submit-label="Create and select"
    @saved="bindCreatedCredential"
  />
</template>
