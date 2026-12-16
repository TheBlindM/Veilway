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
import BaseSegmented from '../../components/base/BaseSegmented.vue'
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
 * Fields are organized into focused Tabby-inspired horizontal tabs
 * (General, Routing, protocol Capabilities, Advanced) so common setups stay
 * scannable on a single screen while routing, forwarding, trust, and limits
 * each have a clear home.
 */
type FormTab = 'general' | 'routing' | 'capabilities' | 'advanced'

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
const activeTab = ref<FormTab>('general')
const errorTab = ref<FormTab | null>(null)
const tablistRef = ref<HTMLElement>()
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

/**
 * Positive grouping prevents newly added protocol switches or limits from
 * accidentally flooding the default General tab.
 */
const CAPABILITY_FIELDS = new Set([
  'stream_exec_output',
  'allow_tcp_forwarding',
  'allow_remote_tcp_forwarding',
  'allow_streamlocal_forwarding',
  'allow_agent_forwarding',
  'allow_x11_forwarding',
  'allowed_methods',
  'allowed_headers',
  'max_request_bytes',
  'max_response_bytes',
])
const TRUST_FIELDS = new Set(['tls_ca_pem', 'rsa_public_key_pem'])
const LIMIT_FIELDS = new Set([
  'connect_timeout_seconds',
  'idle_timeout_seconds',
  'session_timeout_seconds',
  'max_connections',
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

function fieldBucket(
  fieldName: string,
  field: ApplicationFieldSchema,
): 'general' | 'capabilities' | 'trust' | 'limits' {
  if (requiredFields.value.has(fieldName)) return 'general'
  if (CAPABILITY_FIELDS.has(fieldName) || (isSsh.value && field.type === 'boolean'))
    return 'capabilities'
  if (TRUST_FIELDS.has(fieldName)) return 'trust'
  if (LIMIT_FIELDS.has(fieldName)) return 'limits'
  return 'general'
}

const connectionFields = computed(() =>
  genericFields.value.filter(
    ({ name, field }) =>
      fieldBucket(name, field) === 'general' &&
      (!isHttp.value ||
        name !== 'injection_name' ||
        ['header', 'query'].includes(String(draft.authentication))),
  ),
)
const capabilityFields = computed(() =>
  genericFields.value.filter(({ name, field }) => fieldBucket(name, field) === 'capabilities'),
)
const trustFields = computed(() =>
  genericFields.value.filter(({ name, field }) => fieldBucket(name, field) === 'trust'),
)
const limitFields = computed(() =>
  genericFields.value.filter(({ name, field }) => fieldBucket(name, field) === 'limits'),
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
const hasTrustSection = computed(
  () => isSsh.value || trustFields.value.length > 0 || advancedSlots.value.length > 0,
)

const supportsProxy = computed(() => routeSlots.value.some((slot) => slot.alias === 'route_proxy'))
const configuredJumpChain = computed(() =>
  routeSlots.value.some((slot) => slot.alias === 'route_jump_0'),
)
const canReuseSsh = computed(
  () => configuredJumpChain.value && personalWorkspace.value?.slug === props.workspace.slug,
)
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

const routeSummaryText = computed(() => {
  if (routeMode.value === 'proxy') return t('Outbound proxy')
  if (routeMode.value === 'chain') {
    const count = route.value.jump_hosts.length
    if (!count) return t('SSH jump chain')
    return count === 1 ? t('1 jump') : t('{count} jumps', { count })
  }
  return t('Direct')
})

function hasFieldModification(entries: Array<{ name: string; field: ApplicationFieldSchema }>) {
  return entries.some(({ name: fieldName, field }) => {
    const value = draft[fieldName]
    if (field.type === 'boolean') return Boolean(value) !== Boolean(field.default)
    if (field.default !== undefined && field.default !== null)
      return String(value ?? '') !== String(field.default)
    return String(value ?? '').trim() !== ''
  })
}

const manualHostKey = computed(() => String(draft.host_key_sha256 ?? '').trim())

const formTabs = computed(() => {
  const tabs: Array<{ id: FormTab; label: string; summary?: string; modified?: boolean }> = [
    { id: 'general', label: t('General') },
  ]
  if (routeSupport.value) {
    tabs.push({
      id: 'routing',
      label: t('Routing'),
      summary: routeMode.value !== 'direct' ? routeSummaryText.value : undefined,
      modified: routeMode.value !== 'direct',
    })
  }
  if (capabilityFields.value.length) {
    tabs.push({
      id: 'capabilities',
      label: t(isSsh.value ? 'Forwarding & output' : 'Access limits'),
      modified: hasFieldModification(capabilityFields.value),
    })
  }
  tabs.push({
    id: 'advanced',
    label: t('Advanced'),
    modified:
      (!props.editing && manualHostKey.value !== '') ||
      hasFieldModification(trustFields.value) ||
      hasFieldModification(limitFields.value) ||
      advancedSlots.value.some((slot) => Boolean(credentialRefs[slot.alias])) ||
      Number(maxDuration.value) !== 30,
  })
  return tabs
})

watch(formTabs, (tabs) => {
  if (!tabs.some((tab) => tab.id === activeTab.value)) activeTab.value = 'general'
})

function tabId(tab: FormTab) {
  return `${formId}-tab-${tab}`
}
function panelId(tab: FormTab) {
  return `${formId}-panel-${tab}`
}
function focusTab(index: number) {
  tablistRef.value?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[index]?.focus()
}
function onFormTabKeydown(event: KeyboardEvent) {
  const tabs = formTabs.value
  const currentIndex = tabs.findIndex((tab) => tab.id === activeTab.value)
  if (currentIndex < 0) return
  let next: number
  switch (event.key) {
    case 'ArrowRight':
      next = (currentIndex + 1) % tabs.length
      break
    case 'ArrowLeft':
      next = (currentIndex - 1 + tabs.length) % tabs.length
      break
    case 'Home':
      next = 0
      break
    case 'End':
      next = tabs.length - 1
      break
    default:
      return
  }
  event.preventDefault()
  const target = tabs[next]
  if (!target) return
  activeTab.value = target.id
  void nextTick(() => focusTab(next))
}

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
    errorTab.value = null
  } catch (cause) {
    if (cause instanceof Error) {
      error.value = t(cause.message)
      errorTab.value = 'general'
    }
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
  if (entry.jumps.length && routeSupport.value) activeTab.value = 'routing'
  sshImportOpen.value = false
}

watch(sshImportOpen, (open) => {
  if (!open) {
    sshAlias.value = ''
    sshSnippet.value = ''
  }
})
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
function targetTabForIssue(issue: ConnectionDiagnostic | null): FormTab {
  if (issue?.jump || issue?.stage === 'proxy') return 'routing'
  if (issue?.stage === 'host_key') return 'advanced'
  return 'general'
}
const issueTargetTab = computed(() => targetTabForIssue(connectionIssue.value))
async function fixConnection() {
  const issue = connectionIssue.value
  activeTab.value = targetTabForIssue(issue)
  errorTab.value = activeTab.value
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
  return persisted.value ? 'Save and retry connection' : 'Save and connect'
})
const routeModeOptions = computed(() => [
  { value: 'direct', label: t('Direct') },
  ...(supportsProxy.value ? [{ value: 'proxy', label: t('Outbound proxy') }] : []),
  ...(configuredJumpChain.value ? [{ value: 'chain', label: t('SSH jump chain') }] : []),
])
function setRouteMode(mode: string) {
  const proxy = route.value.proxy
  if (
    routeMode.value === 'proxy' &&
    mode !== 'proxy' &&
    proxy &&
    !proxy.url.trim() &&
    !proxy.credential_ref &&
    !proxy.tls_ca_ref
  ) {
    route.value.proxy = null
  }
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
  activeTab.value = 'general'
  errorTab.value = null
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

async function failOnTab(tab: FormTab, message: string, focusSelector?: string) {
  activeTab.value = tab
  errorTab.value = tab
  error.value = message
  if (focusSelector) {
    await nextTick()
    formElement.value?.querySelector<HTMLElement>(focusSelector)?.focus()
  }
}

async function submit(asDraft = false) {
  if (busy.value || reviewingHostKey.value) return
  saveAsDraft.value = asDraft
  credentialNotice.value = ''
  error.value = ''
  errorTab.value = null
  connectionIssue.value = null
  issueFromSavedCheck.value = false
  hostKeyUpdated.value = false
  const selected = selectedType.value
  if (!name.value.trim()) {
    await failOnTab('general', t('Application name is required.'), '[data-application-name]')
    return
  }
  if (isHttp.value && !httpUrl.value.trim()) {
    await failOnTab('general', t('{field} is required.', { field: t('API base URL') }))
    return
  }
  const routeError = routeProblem()
  if (routeError) {
    await failOnTab('routing', routeError)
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
    const message = cause instanceof Error ? cause.message : t('Invalid configuration.')
    await failOnTab(isHttp.value ? 'general' : activeTab.value, message)
    return
  }
  const bindings: Record<string, string> = {}
  for (const slot of genericSlots.value) {
    const reference = credentialRefs[slot.alias]
    if (!reference) {
      if (slot.required && !saveAsDraft.value && !props.editing) {
        await failOnTab('general', t('Bind every required credential slot or save a draft.'))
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
      await failOnTab('advanced', t('Enter a valid OpenSSH SHA256 fingerprint.'), '[data-host-key]')
      return
    }
    if (fingerprint) config.host_key_sha256 = fingerprint
    const port = Number(config.port)
    if (!sshHost.value || !Number.isInteger(port) || port < 1 || port > 65535) {
      await failOnTab(
        'general',
        t('Enter a valid SSH host and port.'),
        '[data-config-field="host"]',
      )
      return
    }
    const credential = credentials.value.find((c) => c.id === credentialRefs.primary)
    if (credential?.kind === 'password') config.authentication = 'password'
    if (credential?.kind === 'keypair') config.authentication = 'private_key'
    if (credential?.kind === 'certificate' || credential?.kind === 'ssh_ca')
      config.authentication = 'certificate'
  } else {
    for (const { name: fieldName, field } of connectionFields.value) {
      if (!formRequiredFields.value.has(fieldName)) continue
      const value = config[fieldName]
      if (value === undefined || value === null || value === '') {
        await failOnTab(
          'general',
          t('{field} is required.', { field: t(field.title || fieldName) }),
          `[data-config-field="${fieldName}"]`,
        )
        return
      }
    }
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
    novalidate
    class="grid gap-4"
    @submit.prevent="submit(false)"
    @paste="pasteSshAddress"
  >
    <div
      ref="tablistRef"
      role="tablist"
      :aria-label="t('Application settings sections')"
      data-testid="application-form-tabs"
      class="form-tabs"
      @keydown="onFormTabKeydown"
    >
      <button
        v-for="tab in formTabs"
        :id="tabId(tab.id)"
        :key="tab.id"
        type="button"
        role="tab"
        :data-form-tab="tab.id"
        :aria-selected="activeTab === tab.id"
        :aria-controls="panelId(tab.id)"
        :tabindex="activeTab === tab.id ? 0 : -1"
        class="form-tab"
        :class="{ 'is-active': activeTab === tab.id }"
        @click="activeTab = tab.id"
      >
        <span>{{ tab.label }}</span>
        <span v-if="tab.summary" class="form-tab-summary">{{ tab.summary }}</span>
        <span
          v-else-if="errorTab === tab.id"
          class="form-tab-dot form-tab-dot--danger"
          aria-hidden="true"
        />
        <span
          v-else-if="tab.modified && activeTab !== tab.id"
          class="form-tab-dot"
          aria-hidden="true"
        />
      </button>
    </div>

    <fieldset :disabled="busy || reviewingHostKey" class="min-w-0">
      <!-- Tab 1: General -->
      <div
        v-show="activeTab === 'general'"
        :id="panelId('general')"
        role="tabpanel"
        :aria-labelledby="tabId('general')"
        :hidden="activeTab !== 'general'"
        class="form-tab-panel grid content-start gap-4"
      >
        <BaseInput
          :id="`${formId}-name`"
          data-application-name
          :label="t('Application name')"
          :model-value="name"
          required
          @update:model-value="
            (value) => {
              nameEdited = true
              name = String(value ?? '')
            }
          "
        >
          <template v-if="isSsh" #label-action>
            <button
              type="button"
              class="text-xs font-medium text-accent transition-colors hover:underline"
              @click="sshImportOpen = true"
            >
              {{ t('Import SSH config snippet') }}
            </button>
          </template>
        </BaseInput>

        <BaseInput
          v-if="isHttp"
          v-model="httpUrl"
          :label="t('API base URL')"
          inputmode="url"
          autocapitalize="off"
          spellcheck="false"
          placeholder="https://api.example.com/v1"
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

        <p v-if="credentialNotice" role="status" class="text-xs text-ok">
          {{ credentialNotice }}
        </p>

        <div
          v-if="routeSupport"
          class="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3 text-sm"
        >
          <span class="text-muted">
            {{ t('Connection method') }}:
            <strong class="font-medium text-ink">{{ routeSummaryText }}</strong>
          </span>
          <button
            type="button"
            class="text-xs font-medium text-accent transition-colors hover:underline"
            @click="activeTab = 'routing'"
          >
            {{ t('Configure routing') }}
          </button>
        </div>
      </div>

      <!-- Tab 2: Routing -->
      <div
        v-if="routeSupport"
        v-show="activeTab === 'routing'"
        :id="panelId('routing')"
        role="tabpanel"
        :aria-labelledby="tabId('routing')"
        :hidden="activeTab !== 'routing'"
        class="form-tab-panel grid content-start gap-4"
        data-testid="connection-method"
      >
        <BaseSegmented
          :model-value="routeMode"
          :label="t('Connection method')"
          :options="routeModeOptions"
          @update:model-value="setRouteMode"
        />

        <ConnectionRouteEditor
          v-if="routeMode === 'proxy'"
          v-model="route"
          :credentials="credentials"
          proxy-selected
        />

        <div v-else-if="routeMode === 'chain'" class="grid gap-4">
          <SshRouteReuse
            v-if="canReuseSsh && activeTab === 'routing'"
            :key="type.type_id"
            :workspace-slug="workspace.slug"
            :exclude-id="persisted?.id || editing?.id"
            :credentials="credentials"
            :target="routeTarget"
            :replaces-route="!!route.proxy || route.jump_hosts.length > 0"
            @apply="route = $event"
          />
          <ConnectionRouteEditor
            v-if="route.proxy || route.jump_hosts.length"
            v-model="route"
            :credentials="credentials"
          />
          <div
            v-for="(hop, index) in route.jump_hosts"
            :key="jumpKey(hop)"
            :data-ssh-jump="index + 1"
            class="grid gap-3 border-t border-line pt-4 first:border-t-0 first:pt-0"
          >
            <div class="flex items-center justify-between gap-2">
              <h3 class="text-sm font-semibold text-ink">{{ t('SSH jump') }} {{ index + 1 }}</h3>
              <BaseButton
                type="button"
                size="sm"
                variant="ghost"
                @click="route.jump_hosts.splice(index, 1)"
                >{{ t('Remove') }}</BaseButton
              >
            </div>
            <div class="grid gap-3 sm:grid-cols-[minmax(0,1fr)_6.5rem]">
              <BaseInput v-model="hop.endpoint.host" :label="t('Host')" required />
              <BaseInput
                :model-value="String(hop.endpoint.port)"
                type="number"
                :label="t('Port')"
                min="1"
                max="65535"
                @update:model-value="hop.endpoint.port = Number($event)"
              />
            </div>
            <div class="grid gap-3 sm:grid-cols-2">
              <BaseInput data-jump-user v-model="hop.user" :label="t('Username')" required />
              <BaseInput
                v-model="hop.host_key_sha256"
                data-jump-host-key
                :label="t('Host key fingerprint')"
                :hint="isSsh ? t('Leave blank to record on first save.') : undefined"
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
                    .filter((credential) =>
                      hop.authentication === 'private_key'
                        ? credential.kind === 'keypair'
                        : hop.authentication === 'certificate'
                          ? credential.kind === 'certificate' || credential.kind === 'ssh_ca'
                          : credential.kind === hop.authentication,
                    )
                    .map((credential) => ({
                      value: `cred_${credential.id}`,
                      label: credential.name,
                      disabled: !credential.enabled,
                    }))
                "
              />
            </div>
          </div>
          <BaseButton
            type="button"
            variant="secondary"
            class="justify-self-start"
            :disabled="route.jump_hosts.length >= 4"
            @click="addJump"
            ><BaseIcon name="plus" :size="15" />{{ t('Add SSH jump') }}</BaseButton
          >
        </div>
      </div>

      <!-- Tab 3: Protocol Capabilities (SSH forwarding & output / HTTP access limits) -->
      <div
        v-if="capabilityFields.length"
        v-show="activeTab === 'capabilities'"
        :id="panelId('capabilities')"
        role="tabpanel"
        :aria-labelledby="tabId('capabilities')"
        :hidden="activeTab !== 'capabilities'"
        class="form-tab-panel grid content-start gap-4"
      >
        <ApplicationConfigFields
          :fields="capabilityFields"
          :draft="draft"
          :json-fields="jsonFields"
          :required-fields="requiredFields"
          :layout="isSsh ? 'list' : 'grid'"
          @field="(key, value) => (draft[key] = value)"
          @json="(key, value) => (jsonFields[key] = value)"
        />
      </div>

      <!-- Tab 4: Advanced (Trust & TLS, Timeouts & Limits, Availability) -->
      <div
        v-show="activeTab === 'advanced'"
        :id="panelId('advanced')"
        role="tabpanel"
        :aria-labelledby="tabId('advanced')"
        :hidden="activeTab !== 'advanced'"
        class="form-tab-panel grid content-start gap-6"
      >
        <section v-if="hasTrustSection" class="grid gap-4">
          <h3 class="text-sm font-semibold text-ink">{{ t('Security & trust') }}</h3>
          <BaseInput
            v-if="isSsh"
            data-host-key
            :model-value="manualHostKey"
            :label="t('SSH host key SHA256 fingerprint')"
            :hint="t('Leave blank to record on first save.')"
            placeholder="SHA256:…"
            autocapitalize="off"
            spellcheck="false"
            @update:model-value="setManualHostKey"
          />
          <ApplicationConfigFields
            v-if="trustFields.length"
            :fields="trustFields"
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
        </section>

        <section class="grid gap-4" :class="{ 'border-t border-line pt-5': hasTrustSection }">
          <h3 class="text-sm font-semibold text-ink">{{ t('Timeouts & limits') }}</h3>
          <ApplicationConfigFields
            v-if="limitFields.length"
            :fields="limitFields"
            :draft="draft"
            :json-fields="jsonFields"
            :required-fields="requiredFields"
            @field="(key, value) => (draft[key] = value)"
            @json="(key, value) => (jsonFields[key] = value)"
          />
          <BaseInput
            v-model="maxDuration"
            :label="
              t(isSsh ? 'SSH command time limit (seconds)' : 'Execution time limit (seconds)')
            "
            type="number"
            min="1"
            :max="maxDurationLimit"
          />
        </section>

        <section v-if="editing || prefill" class="grid gap-3 border-t border-line pt-5">
          <h3 class="text-sm font-semibold text-ink">{{ t('Availability') }}</h3>
          <BaseSwitch v-model="enabled" align="between" :label="t('Enable this application')" />
        </section>
      </div>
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
        <template v-if="!reviewingHostKey && issueTargetTab !== activeTab" #actions>
          <BaseButton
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
        class="flex w-full flex-wrap items-center justify-end gap-2.5"
        :class="{ 'border-t border-line pt-4': !actionsTarget }"
      >
        <BaseButton
          v-if="!editing && !persisted"
          type="button"
          variant="ghost"
          class="mr-auto"
          :disabled="busy || reviewingHostKey"
          :loading="busy && saveAsDraft"
          :title="t('A draft may omit required credentials and cannot be executed.')"
          @click="submit(true)"
        >
          {{ t('Save draft') }}
        </BaseButton>
        <BaseButton type="button" variant="secondary" :disabled="busy" @click="closeForm">
          {{ t(persisted ? 'Back to applications' : 'Cancel') }}
        </BaseButton>
        <BaseButton
          type="submit"
          :form="formId"
          :loading="busy && !saveAsDraft"
          :disabled="busy || (credentialsLoading && !!connectionSlots.length)"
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

<style scoped>
.form-tabs {
  display: flex;
  align-items: center;
  gap: 20px;
  overflow-x: auto;
  border-bottom: 1px solid var(--color-line);
  scrollbar-width: none;
}
.form-tabs::-webkit-scrollbar {
  display: none;
}
.form-tab {
  position: relative;
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  gap: 6px;
  min-height: 38px;
  padding: 8px 0;
  color: var(--color-muted);
  font-size: var(--type-label);
  font-weight: 500;
  white-space: nowrap;
  transition: color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.form-tab::after {
  position: absolute;
  inset-inline: 0;
  bottom: 0;
  height: 2px;
  border-radius: 2px 2px 0 0;
  background: transparent;
  content: '';
  transition: background-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.form-tab:hover {
  color: var(--color-ink);
}
.form-tab.is-active {
  color: var(--color-accent);
  font-weight: 600;
}
.form-tab.is-active::after {
  background: var(--color-accent);
}
.form-tab-summary {
  font-size: var(--type-caption);
  font-weight: 500;
  color: var(--color-muted);
  font-variant-numeric: tabular-nums;
}
.form-tab.is-active .form-tab-summary {
  color: var(--color-accent);
}
.form-tab-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--color-accent);
}
.form-tab-dot--danger {
  background: var(--color-danger);
}
.form-tab-panel {
  min-height: 17.5rem;
}
@media (max-width: 639px) {
  .form-tabs {
    gap: 14px;
  }
  .form-tab-panel {
    min-height: 14rem;
  }
}
</style>
