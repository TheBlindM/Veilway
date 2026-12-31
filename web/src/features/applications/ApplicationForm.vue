<script setup lang="ts">
import {
  computed,
  defineAsyncComponent,
  nextTick,
  onBeforeUnmount,
  reactive,
  ref,
  useId,
  watch,
} from 'vue'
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
  type InlineCredentialData,
  type Workspace,
} from '../../lib/api'
import {
  createInlineSlotState,
  isTlsProxyUrl,
  resolveInlineSlotSubmission,
  suggestPromotedCredentialName,
  type InlineSlotContext,
  type InlineSlotState,
} from '../../lib/inline-credential'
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
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import ApplicationConfigFields from './ApplicationConfigFields.vue'
import HttpAuthConfigSection from './HttpAuthConfigSection.vue'
import InlineCredentialField from './InlineCredentialField.vue'
import type { ApplicationSaveOutcome } from './useApplications'
import { parseHttpBaseUrl, formatHttpBaseUrl } from '../../lib/http-base-url'
import {
  PRESET_DEFAULT_BASE_URLS,
  createRequestSigningFormState,
  createTokenExchangeFormState,
  getRequestSigningPreset,
  getTokenExchangePreset,
  hydrateRequestSigningFormState,
  hydrateTokenExchangeFormState,
  inferHttpAuthFromUrl,
  serializeRequestSigningConfig,
  serializeTokenExchangeConfig,
  validateRequestSigningEndpoint,
  type RequestSigningFormState,
  type TokenExchangeFormState,
  type TokenExchangePresetId,
} from '../../lib/http-auth-presets'
import ConnectionRouteEditor from '../../components/domain/ConnectionRouteEditor.vue'
import CredentialEditorModal from '../workspaces/CredentialEditorModal.vue'
import { personalWorkspace } from '../../app/workspace'
import SshRouteReuse from './SshRouteReuse.vue'
import SshHostKeyReview from './SshHostKeyReview.vue'
import SshCheckDialog from '../ssh/SshCheckDialog.vue'
import { isInteractiveSshConfig, useSshCheck } from '../ssh/useSshCheck'
import { truncateApplicationName, type ApplicationTemplate } from '../../lib/application-copy'
import { parseSshAuthority, parseSshConfigSnippet, type SshAuthority } from '../../lib/ssh-input'
import {
  isOpenSshFingerprint,
  planHostKeyReview,
  type HostKeyReview,
} from '../../lib/ssh-host-key-review'
import { authState } from '../../lib/auth-session'
import type { ExperimentalApprovalConfig } from '../experimental-approval/api'

const ApplicationGuardSection = defineAsyncComponent(
  () => import('../experimental-approval/ApplicationGuardSection.vue'),
)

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
  groupId?: string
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
const credentialJumpIndex = ref<number | null>(null)
const credentialEditorOpen = ref(false)
const credentialNotice = ref('')
const activeTab = ref<FormTab>('general')
const errorTab = ref<FormTab | null>(null)
const tablistRef = ref<HTMLElement>()
const credentialRefs = reactive<Record<string, string>>({})
const inlineSlots = reactive<Record<string, InlineSlotState>>({})
const jumpInlineSlots = reactive<Record<number, InlineSlotState>>({})
const enabled = ref(true)
const httpUrl = ref('')
const httpAuthManuallyChosen = ref(false)
const signingFieldsManuallyEdited = ref(false)
const lastInferredHost = ref('')
const tokenExchangeState = ref<TokenExchangeFormState>(createTokenExchangeFormState())
const tokenExchangeCustomOpen = ref(false)
const requestSigningState = ref<RequestSigningFormState>(createRequestSigningFormState())
const requestSigningCustomOpen = ref(false)
const feishuBotSigningSuggested = ref(false)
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
const sshReuseTouched = ref(false)
const autoTotpUpdateConfirmOpen = ref(false)
const { pending: pendingSshCheck, cancelCheck: cancelSshCheck, checkConnection } = useSshCheck()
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
const maxDurationLimit = computed(() => (isSsh.value ? 28_800 : isHttp.value ? 600 : 120))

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
  'allow_sftp',
  'allowed_methods',
  'allowed_headers',
  'max_request_bytes',
  'max_response_bytes',
])
const TRUST_FIELDS = new Set(['tls_ca_pem', 'rsa_public_key_pem'])
const SSH_INTERACTIVE_FIELDS = new Set([
  'totp_mode',
  'totp_prompt_pattern',
  'interactive_auth',
  'interactive_timeout_seconds',
])
const LIMIT_FIELDS = new Set([
  'connect_timeout_seconds',
  'idle_timeout_seconds',
  'session_timeout_seconds',
  'max_connections',
  'max_output_bytes',
])
const HTTP_ADDRESS_FIELDS = new Set([
  'scheme',
  'host',
  'port',
  'allowed_path_prefix',
  'authentication',
  'injection_name',
  'healthcheck_path',
  'token_exchange',
  'request_signing',
])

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
const hasActiveTotpBinding = computed(() => {
  if (!isSsh.value) return false
  const s = inlineSlots.totp
  if (!s) return Boolean(credentialRefs.totp)
  if (s.mode === 'reusable') return Boolean(credentialRefs.totp)
  return Boolean(s.totpSecret.trim() || (s.savedInlineRef && !s.replacing))
})

function showConfigField(name: string): boolean {
  if (name === 'tls_ca_pem') return !isPlainHttp.value && draft.tls !== false
  if (isMysql.value && name === 'rsa_public_key_pem') return draft.tls === false
  if (isSsh.value && name === 'totp_mode') return hasActiveTotpBinding.value
  if (isSsh.value && name === 'totp_prompt_pattern')
    return hasActiveTotpBinding.value && draft.totp_mode !== 'manual'
  if (isSsh.value && name === 'interactive_timeout_seconds')
    return isInteractiveSshConfig(draft, hasActiveTotpBinding.value)
  return true
}
/** Fields and slots rendered by the dedicated connection block. */
const genericFields = computed(() =>
  orderedFields.value.filter(
    (item) =>
      item.name !== 'experimental_approval' &&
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
      !(isSsh.value && SSH_INTERACTIVE_FIELDS.has(name)) &&
      (!isHttp.value ||
        name !== 'injection_name' ||
        ['header', 'query'].includes(String(draft.authentication))),
  ),
)
const sshInteractiveFields = computed(() =>
  isSsh.value ? genericFields.value.filter(({ name }) => SSH_INTERACTIVE_FIELDS.has(name)) : [],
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
function isSlotRequired(slot: ApplicationCredentialSlot) {
  if (isHttp.value && slot.alias === 'primary') {
    return Boolean(draft.authentication && draft.authentication !== 'none')
  }
  return Boolean(slot.required)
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
const proxySlotDef = computed<ApplicationCredentialSlot | null>(() => {
  const slot = routeSlots.value.find((item) => item.alias === 'route_proxy')
  if (!slot) return null
  return { ...slot, display_name: slot.display_name || 'Proxy credential' }
})
const proxyCaSlotDef = computed<ApplicationCredentialSlot | null>(() => {
  const slot = routeSlots.value.find((item) => item.alias === 'route_proxy_ca')
  if (!slot) return null
  return { ...slot, display_name: slot.display_name || 'Proxy private CA' }
})
const configuredJumpChain = computed(() =>
  routeSlots.value.some((slot) => slot.alias === 'route_jump_0'),
)
const canReuseSsh = computed(
  () => configuredJumpChain.value && personalWorkspace.value?.slug === props.workspace.slug,
)
const routeMode = ref('direct')
const route = ref<ConnectionRoute>({ proxy: null, jump_hosts: [] })
const experimentalApproval = ref<ExperimentalApprovalConfig | null>(null)
const showExperimentalGuard = computed(
  () => authState.experimentalApprovalEnabled || Boolean(experimentalApproval.value?.enabled),
)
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
  if (routeMode.value === 'proxy') return t('HTTP / SOCKS proxy')
  if (routeMode.value === 'chain') {
    const count = route.value.jump_hosts.length
    if (!count) return t('SSH jump chain')
    return count === 1 ? t('1 jump') : t('{count} jumps', { count })
  }
  return t('Direct')
})

const routingTabSummary = computed(() => {
  if (routeMode.value === 'proxy') return t('Proxy')
  if (routeMode.value === 'chain') return routeSummaryText.value
  return undefined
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
      summary: routingTabSummary.value,
      modified: routeMode.value !== 'direct',
    })
  }
  if (capabilityFields.value.length || showExperimentalGuard.value) {
    tabs.push({
      id: 'capabilities',
      label: t(
        isSsh.value
          ? 'Forwarding & output'
          : capabilityFields.value.length
            ? 'Access limits'
            : 'Operation guard',
      ),
      modified:
        hasFieldModification(capabilityFields.value) ||
        Boolean(experimentalApproval.value?.enabled),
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
  const importedHops: ConnectionRoute['jump_hosts'] = entry.jumps.map(({ host, port, user }) => ({
    endpoint: { host, port: port ?? 22 },
    user: user ?? '',
    authentication: 'password',
    credential_ref: '',
    host_key_sha256: '',
  }))
  route.value = {
    proxy: null,
    jump_hosts: importedHops,
  }
  delete inlineSlots.route_proxy
  delete inlineSlots.route_proxy_ca
  for (const [index, hop] of importedHops.entries()) {
    jumpInlineSlots[jumpKey(hop)] = createInlineSlotState(
      jumpSlotDef(index),
      jumpContext(hop),
      null,
      'password',
    )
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
  ...(supportsProxy.value ? [{ value: 'proxy', label: t('HTTP / SOCKS proxy') }] : []),
  ...(configuredJumpChain.value ? [{ value: 'chain', label: t('SSH jump chain') }] : []),
])
function setRouteMode(mode: string) {
  const proxy = route.value.proxy
  const proxyInline = inlineSlots.route_proxy
  const proxyCaInline = inlineSlots.route_proxy_ca
  const hasInlineProxyInput = Boolean(
    proxyInline?.username.trim() ||
    proxyInline?.password ||
    proxyInline?.savedInlineRef ||
    proxyCaInline?.token.trim() ||
    proxyCaInline?.savedInlineRef,
  )
  if (
    routeMode.value === 'proxy' &&
    mode !== 'proxy' &&
    proxy &&
    !proxy.url.trim() &&
    !proxy.credential_ref &&
    !proxy.tls_ca_ref &&
    !hasInlineProxyInput
  ) {
    route.value.proxy = null
  }
  routeMode.value = mode
  if (mode === 'proxy' && !route.value.proxy) route.value.proxy = { url: '' }
}
const httpAllowedAuthModes = computed<string[]>(() => {
  const enumVals = schema.value?.properties?.authentication?.enum
  return Array.isArray(enumVals) ? enumVals.map(String) : []
})

const httpRequiredCredentialKind = computed<'password' | 'token' | 'access_key' | undefined>(() => {
  if (!isHttp.value) return undefined
  const mode = String(draft.authentication ?? '')
  if (mode === 'basic') return 'password'
  if (mode === 'token_exchange') return 'access_key'
  if (mode === 'request_signing') {
    return getRequestSigningPreset(requestSigningState.value.preset).credentialKind
  }
  if (mode && mode !== 'none') return 'token'
  return undefined
})

const httpAccessKeyLabels = computed(() => {
  if (!isHttp.value) return undefined
  const mode = String(draft.authentication ?? '')
  if (mode === 'token_exchange') {
    return getTokenExchangePreset(tokenExchangeState.value.preset).labels
  }
  if (mode === 'request_signing') {
    return getRequestSigningPreset(requestSigningState.value.preset).labels
  }
  return undefined
})

const parsedUpstreamHost = computed(() => {
  if (!isHttp.value || !httpUrl.value.trim()) return ''
  try {
    return parseHttpBaseUrl(httpUrl.value).host
  } catch {
    return ''
  }
})

watch(httpUrl, (nextUrl) => {
  if (!isHttp.value || initializing) return
  if (!httpAllowedAuthModes.value.includes('request_signing')) return
  const inferred = inferHttpAuthFromUrl(nextUrl)
  feishuBotSigningSuggested.value = Boolean(inferred?.suggestSigningPrompt)
  if (!inferred) return
  if (inferred.allowedMethods && !String(draft.allowed_methods ?? '').trim()) {
    draft.allowed_methods = inferred.allowedMethods
  }
  const nextHost = parsedUpstreamHost.value.toLowerCase()
  const hostChanged = Boolean(nextHost) && nextHost !== lastInferredHost.value
  const userChoseOtherCategory =
    httpAuthManuallyChosen.value && draft.authentication !== 'request_signing'
  if (!userChoseOtherCategory && (hostChanged || !signingFieldsManuallyEdited.value)) {
    lastInferredHost.value = nextHost
    signingFieldsManuallyEdited.value = false
    requestSigningState.value = inferred.signing
    if (inferred.authentication) {
      draft.authentication = inferred.authentication
    }
  }
})

function onTokenExchangePresetSelected(presetId: TokenExchangePresetId) {
  const meta = getTokenExchangePreset(presetId)
  const trimmed = httpUrl.value.trim()
  if (
    meta.defaultBaseUrl &&
    (!trimmed || PRESET_DEFAULT_BASE_URLS.has(trimmed.replace(/\/+$/, '')))
  ) {
    httpUrl.value = meta.defaultBaseUrl
  }
}

function slotContext(slot: ApplicationCredentialSlot): InlineSlotContext {
  return {
    typeId: props.type.type_id,
    httpAuthentication: isHttp.value ? String(draft.authentication ?? '') : undefined,
    httpRequiredKind:
      isHttp.value && slot.alias === 'primary' ? httpRequiredCredentialKind.value : undefined,
    accessKeyLabels:
      isHttp.value && slot.alias === 'primary' ? httpAccessKeyLabels.value : undefined,
    externalUsername:
      isSsh.value && slot.alias === 'primary' ? String(draft.user ?? '') : undefined,
  }
}

function slotState(slot: ApplicationCredentialSlot): InlineSlotState {
  if (!inlineSlots[slot.alias]) {
    inlineSlots[slot.alias] = createInlineSlotState(slot, slotContext(slot))
  }
  return inlineSlots[slot.alias]!
}

function proxySlotState(
  slot: ApplicationCredentialSlot,
  existing?: { credential_ref: string; kind?: string | null; inline?: boolean } | null,
): InlineSlotState {
  if (!inlineSlots[slot.alias]) {
    inlineSlots[slot.alias] = createInlineSlotState(
      slot,
      { typeId: slot.alias === 'route_proxy_ca' ? 'proxy_ca' : 'proxy' },
      existing,
    )
  }
  return inlineSlots[slot.alias]!
}

function hydrateProxyInlineStates(
  proxy: ConnectionRoute['proxy'] | undefined,
  sourceBindings?: ApplicationTemplate['credential_bindings'],
) {
  if (proxySlotDef.value) {
    const bound =
      sourceBindings?.route_proxy ??
      (proxy?.credential_ref
        ? { credential_ref: proxy.credential_ref, kind: 'password', inline: false }
        : null)
    inlineSlots.route_proxy = createInlineSlotState(proxySlotDef.value, { typeId: 'proxy' }, bound)
  }
  if (proxyCaSlotDef.value) {
    const bound =
      sourceBindings?.route_proxy_ca ??
      (proxy?.tls_ca_ref
        ? { credential_ref: proxy.tls_ca_ref, kind: 'certificate', inline: false }
        : null)
    inlineSlots.route_proxy_ca = createInlineSlotState(
      proxyCaSlotDef.value,
      { typeId: 'proxy_ca' },
      bound,
    )
  }
}

function jumpSlotDef(index: number): ApplicationCredentialSlot {
  return (
    routeSlots.value.find((slot) => slot.alias === `route_jump_${index}`) ?? {
      alias: `route_jump_${index}`,
      accepted_kinds: ['password', 'keypair', 'certificate', 'ssh_ca'],
      required: true,
      display_name: t('SSH jump credential'),
    }
  )
}

function jumpContext(hop: ConnectionRoute['jump_hosts'][number]): InlineSlotContext {
  return {
    typeId: 'ssh-tunnel',
    externalUsername: hop.user,
  }
}

function jumpSlotState(hop: ConnectionRoute['jump_hosts'][number], index: number): InlineSlotState {
  const key = jumpKey(hop)
  if (!jumpInlineSlots[key]) {
    const existing = hop.credential_ref
      ? {
          credential_ref: hop.credential_ref,
          kind: hop.authentication === 'private_key' ? 'keypair' : hop.authentication,
          inline: false,
        }
      : null
    jumpInlineSlots[key] = createInlineSlotState(
      jumpSlotDef(index),
      jumpContext(hop),
      existing,
      'password',
    )
  }
  return jumpInlineSlots[key]!
}

function applyRoute(value: unknown, sourceBindings?: ApplicationTemplate['credential_bindings']) {
  if (typeof value !== 'string' || value.trim() === '') return
  try {
    const parsed = JSON.parse(value) as {
      proxy?: ConnectionRoute['proxy']
      jump_hosts?: ConnectionRoute['jump_hosts']
    }
    if (configuredJumpChain.value && parsed.jump_hosts?.length) {
      route.value = { proxy: parsed.proxy ?? null, jump_hosts: parsed.jump_hosts }
      routeMode.value = 'chain'
      hydrateProxyInlineStates(route.value.proxy, sourceBindings)
      for (const [index, hop] of route.value.jump_hosts.entries()) {
        const alias = `route_jump_${index}`
        const bound =
          sourceBindings?.[alias] ??
          (hop.credential_ref
            ? {
                credential_ref: hop.credential_ref,
                kind: hop.authentication === 'private_key' ? 'keypair' : hop.authentication,
                inline: false,
              }
            : null)
        jumpInlineSlots[jumpKey(hop)] = createInlineSlotState(
          jumpSlotDef(index),
          jumpContext(hop),
          bound,
          hop.authentication === 'private_key' ? 'keypair' : 'password',
        )
      }
    } else if (supportsProxy.value && parsed.proxy) {
      route.value.proxy = parsed.proxy
      routeMode.value = 'proxy'
      hydrateProxyInlineStates(route.value.proxy, sourceBindings)
    }
  } catch {
    // Leave the default connection mode when saved configuration cannot be read.
  }
}

function applyReusedSshRoute(reused: ConnectionRoute) {
  route.value = reused
  hydrateProxyInlineStates(reused.proxy)
  for (const [index, hop] of route.value.jump_hosts.entries()) {
    jumpInlineSlots[jumpKey(hop)] = createInlineSlotState(
      jumpSlotDef(index),
      jumpContext(hop),
      hop.credential_ref
        ? {
            credential_ref: hop.credential_ref,
            kind: hop.authentication === 'private_key' ? 'keypair' : hop.authentication,
            inline: false,
          }
        : null,
      hop.authentication === 'private_key' ? 'keypair' : 'password',
    )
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
  if (
    proxy?.tls_ca_ref &&
    isTlsProxyUrl(proxy.url) &&
    routeSlots.value.some((slot) => slot.alias === 'route_proxy_ca')
  ) {
    bindings.route_proxy_ca = proxy.tls_ca_ref
  }
  return bindings
}
function addJump() {
  if (route.value.jump_hosts.length >= 4) return
  const index = route.value.jump_hosts.length
  const slot = jumpSlotDef(index)
  const defaultKind = slot.accepted_kinds.includes('password') ? 'password' : 'keypair'
  const hop: ConnectionRoute['jump_hosts'][number] = {
    endpoint: { host: '', port: 22 },
    user: '',
    credential_ref: '',
    authentication: defaultKind === 'keypair' ? 'private_key' : 'password',
    host_key_sha256: '',
  }
  route.value.jump_hosts.push(hop)
  jumpInlineSlots[jumpKey(hop)] = createInlineSlotState(slot, jumpContext(hop), null, defaultKind)
}

function routeProblem(): string | null {
  if (
    routeMode.value === 'chain' &&
    (!route.value.jump_hosts.length ||
      route.value.jump_hosts.some(
        (hop) =>
          !hop.endpoint.host.trim() ||
          !hop.user.trim() ||
          (!isSsh.value && !hop.host_key_sha256.trim()),
      ))
  )
    return t(
      isSsh.value
        ? 'Fill in the host, username and credential for each SSH jump.'
        : 'Fill in the endpoint, login, credential and host key for each SSH jump.',
    )
  if (routeMode.value === 'chain') {
    for (const [index, hop] of route.value.jump_hosts.entries()) {
      const state = jumpSlotState(hop, index)
      const resolved = resolveInlineSlotSubmission(
        state,
        { ...jumpSlotDef(index), required: true },
        jumpContext(hop),
        { allowEmpty: saveAsDraft.value },
      )
      if (
        resolved.kind === 'reusable' &&
        !hop.credential_ref &&
        (!saveAsDraft.value || Boolean(state.savedInlineRef))
      ) {
        return t(
          isSsh.value
            ? 'Fill in the host, username and credential for each SSH jump.'
            : 'Fill in the endpoint, login, credential and host key for each SSH jump.',
        )
      }
      if (resolved.kind === 'error') {
        return t(resolved.message)
      }
    }
  }
  if (routeMode.value === 'chain' && route.value.proxy && !route.value.proxy.url.trim())
    return t('Proxy URL is required.')
  if (routeMode.value === 'proxy' && !route.value.proxy?.url.trim()) {
    return t('Proxy URL is required.')
  }
  if (['proxy', 'chain'].includes(routeMode.value) && route.value.proxy && proxySlotDef.value) {
    const resolvedProxy = resolveInlineSlotSubmission(
      proxySlotState(proxySlotDef.value),
      proxySlotDef.value,
      { typeId: 'proxy' },
      { allowEmpty: saveAsDraft.value },
    )
    if (resolvedProxy.kind === 'error') return t(resolvedProxy.message)
  }
  if (
    ['proxy', 'chain'].includes(routeMode.value) &&
    route.value.proxy &&
    proxyCaSlotDef.value &&
    isTlsProxyUrl(route.value.proxy.url)
  ) {
    const resolvedProxyCa = resolveInlineSlotSubmission(
      proxySlotState(proxyCaSlotDef.value),
      proxyCaSlotDef.value,
      { typeId: 'proxy_ca' },
      { allowEmpty: saveAsDraft.value },
    )
    if (resolvedProxyCa.kind === 'error') return t(resolvedProxyCa.message)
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
function createCredential(slot: ApplicationCredentialSlot, jumpIndex?: number) {
  credentialSlot.value = slot
  credentialJumpIndex.value = jumpIndex ?? null
  credentialEditorOpen.value = true
}
function rememberPromotedCredentials(promotedList: CredentialSummary[]) {
  if (!promotedList.length) return
  generation++
  credentialsLoading.value = false
  credentialsError.value = ''
  const ids = new Set(promotedList.map((item) => item.id))
  credentials.value = [...credentials.value.filter((entry) => !ids.has(entry.id)), ...promotedList]
  const last = promotedList[promotedList.length - 1]!
  credentialNotice.value = t('Credential "{name}" created and selected.', { name: last.name })
}
function bindCreatedCredential(credential: CredentialSummary) {
  const slot = credentialSlot.value
  const jumpIdx = credentialJumpIndex.value
  if (!slot || !slot.accepted_kinds.includes(credential.kind)) return
  rememberPromotedCredentials([credential])
  if (jumpIdx !== null) {
    const hop = route.value.jump_hosts[jumpIdx]
    if (hop) {
      hop.credential_ref = `cred_${credential.id}`
      hop.authentication =
        credential.kind === 'keypair'
          ? 'private_key'
          : credential.kind === 'certificate' || credential.kind === 'ssh_ca'
            ? 'certificate'
            : 'password'
      const state = jumpSlotState(hop, jumpIdx)
      state.mode = 'reusable'
    }
    credentialJumpIndex.value = null
    return
  }
  if (slot.alias === 'route_proxy' && route.value.proxy) {
    route.value.proxy.credential_ref = `cred_${credential.id}`
    proxySlotState(slot).mode = 'reusable'
    return
  }
  if (slot.alias === 'route_proxy_ca' && route.value.proxy) {
    route.value.proxy.tls_ca_ref = `cred_${credential.id}`
    proxySlotState(slot).mode = 'reusable'
    return
  }
  credentialRefs[slot.alias] = credential.id
  if (inlineSlots[slot.alias]) inlineSlots[slot.alias]!.mode = 'reusable'
}
function syncSavedInlineBindings(saved: ApplicationDetail) {
  for (const slot of genericSlots.value) {
    const bound = saved.credential_bindings[slot.alias]
    if (bound?.inline && bound.credential_ref) {
      const state = slotState(slot)
      state.mode = 'inline'
      state.savedInlineRef = bound.credential_ref
      state.savedInlineKind = String(bound.kind || state.inlineKind)
      state.replacing = false
      state.username = ''
      state.password = ''
      state.privateKey = ''
      state.passphrase = ''
      state.token = ''
      state.accessKeyId = ''
      state.secretAccessKey = ''
      state.sessionToken = ''
      state.totpSecret = ''
      state.totpAlgorithm = 'SHA1'
      state.totpDigits = 6
      state.totpPeriod = 30
      credentialRefs[slot.alias] = ''
    }
  }
  if (routeMode.value === 'chain') {
    for (const [index, hop] of route.value.jump_hosts.entries()) {
      const bound = saved.credential_bindings[`route_jump_${index}`]
      if (bound?.inline && bound.credential_ref) {
        hop.credential_ref = bound.credential_ref
        const state = jumpSlotState(hop, index)
        state.mode = 'inline'
        state.savedInlineRef = bound.credential_ref
        state.savedInlineKind = String(bound.kind || state.inlineKind)
        state.replacing = false
        state.username = ''
        state.password = ''
        state.privateKey = ''
        state.passphrase = ''
        state.token = ''
      }
    }
  }
  if (['proxy', 'chain'].includes(routeMode.value) && route.value.proxy) {
    if (proxySlotDef.value) {
      const bound = saved.credential_bindings.route_proxy
      const state = proxySlotState(proxySlotDef.value)
      if (bound?.inline && bound.credential_ref) {
        route.value.proxy.credential_ref = bound.credential_ref
        state.mode = 'inline'
        state.savedInlineRef = bound.credential_ref
        state.savedInlineKind = String(bound.kind || state.inlineKind)
        state.replacing = false
        state.username = ''
        state.password = ''
        state.privateKey = ''
        state.passphrase = ''
        state.token = ''
      } else if (!bound && state.savedInlineRef) {
        state.savedInlineRef = ''
        state.savedInlineKind = ''
        state.replacing = false
      }
    }
    if (proxyCaSlotDef.value) {
      const bound = saved.credential_bindings.route_proxy_ca
      const state = proxySlotState(proxyCaSlotDef.value)
      if (bound?.inline && bound.credential_ref) {
        route.value.proxy.tls_ca_ref = bound.credential_ref
        state.mode = 'inline'
        state.savedInlineRef = bound.credential_ref
        state.savedInlineKind = String(bound.kind || state.inlineKind)
        state.replacing = false
        state.username = ''
        state.password = ''
        state.privateKey = ''
        state.passphrase = ''
        state.token = ''
      } else if (!bound && state.savedInlineRef) {
        state.savedInlineRef = ''
        state.savedInlineKind = ''
        state.replacing = false
      }
    }
  }
}
function clearDraftState() {
  for (const key of Object.keys(draft)) delete draft[key]
  for (const key of Object.keys(jsonFields)) delete jsonFields[key]
  for (const key of Object.keys(credentialRefs)) delete credentialRefs[key]
  for (const key of Object.keys(inlineSlots)) delete inlineSlots[key]
  for (const key of Object.keys(jumpInlineSlots)) delete jumpInlineSlots[Number(key)]
  credentialEditorOpen.value = false
  credentialSlot.value = null
  credentialJumpIndex.value = null
  credentialNotice.value = ''
  enabled.value = true
  persisted.value = null
  httpUrl.value = ''
  httpAuthManuallyChosen.value = false
  signingFieldsManuallyEdited.value = false
  lastInferredHost.value = ''
  tokenExchangeState.value = createTokenExchangeFormState()
  tokenExchangeCustomOpen.value = false
  requestSigningState.value = createRequestSigningFormState()
  requestSigningCustomOpen.value = false
  feishuBotSigningSuggested.value = false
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
  sshReuseTouched.value = false
  autoTotpUpdateConfirmOpen.value = false
  savedOutcome.value = 'draft'
  busy.value = false
  routeMode.value = 'direct'
  route.value = { proxy: null, jump_hosts: [] }
  experimentalApproval.value = null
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
      if (isSsh.value && fieldName === 'ssh_reuse') {
        sshReuseTouched.value =
          value !==
          isInteractiveSshConfig(editing.config, Boolean(editing.credential_bindings?.totp))
      }
    } else if (value === undefined || value === null) {
      if (isSsh.value && fieldName === 'ssh_reuse') {
        draft[fieldName] = isInteractiveSshConfig(
          editing.config,
          Boolean(editing.credential_bindings?.totp),
        )
      } else {
        draft[fieldName] = field.type === 'boolean' ? field.default === true : ''
      }
    } else {
      draft[fieldName] = String(value)
    }
  }
  for (const [alias, binding] of Object.entries(editing.credential_bindings)) {
    if (binding.inline) continue
    // Stored references are `cred_<uuid>` while the select lists credential
    // ids; normalizing here keeps an already-bound slot visibly selected.
    credentialRefs[alias] = binding.credential_ref.replace(/^cred_/, '')
  }
  if (isHttp.value) {
    httpAuthManuallyChosen.value = Boolean(
      editing.config.authentication && editing.config.authentication !== 'none',
    )
    signingFieldsManuallyEdited.value = Boolean(editing.config.request_signing)
    lastInferredHost.value =
      typeof editing.config.host === 'string' ? editing.config.host.trim().toLowerCase() : ''
  }
  if (isHttp.value && editing.config.token_exchange) {
    const hydrated = hydrateTokenExchangeFormState(editing.config.token_exchange)
    tokenExchangeState.value = hydrated.state
    tokenExchangeCustomOpen.value = hydrated.hasCustomOverrides
  }
  if (isHttp.value && editing.config.request_signing) {
    const hydrated = hydrateRequestSigningFormState(
      editing.config.request_signing,
      typeof editing.config.host === 'string' ? editing.config.host : undefined,
    )
    requestSigningState.value = hydrated.state
    requestSigningCustomOpen.value = hydrated.hasCustomOverrides
  }
  for (const slot of genericSlots.value) {
    inlineSlots[slot.alias] = createInlineSlotState(
      slot,
      slotContext(slot),
      editing.credential_bindings[slot.alias] ?? null,
    )
  }
  if (routeSupport.value) applyRoute(editing.config.route, editing.credential_bindings)
  const rawExp = editing.config.experimental_approval
  experimentalApproval.value =
    rawExp && typeof rawExp === 'object' && !Array.isArray(rawExp)
      ? (JSON.parse(JSON.stringify(rawExp)) as ExperimentalApprovalConfig)
      : null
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
  else {
    applyDefaults()
    for (const slot of genericSlots.value) {
      inlineSlots[slot.alias] = createInlineSlotState(slot, slotContext(slot), null)
    }
  }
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
  cancelSshCheck()
})

function setDraftField(key: string, value: string | boolean) {
  if (key === 'ssh_reuse') sshReuseTouched.value = true
  draft[key] = value
  if (
    isSsh.value &&
    (key === 'interactive_auth' || key === 'totp_mode') &&
    !sshReuseTouched.value
  ) {
    draft.ssh_reuse = isInteractiveSshConfig(draft, hasActiveTotpBinding.value)
  }
}

watch(hasActiveTotpBinding, (bound) => {
  if (!isSsh.value || initializing) return
  if (bound && !draft.totp_mode) {
    draft.totp_mode = 'auto'
  }
  if (!sshReuseTouched.value) {
    draft.ssh_reuse = isInteractiveSshConfig(draft, bound)
  }
})

function buildConfig(): Record<string, unknown> {
  const config: Record<string, unknown> = {}
  for (const { name: fieldName, field } of orderedFields.value) {
    if (
      fieldName === 'experimental_approval' ||
      (isHttp.value && (fieldName === 'token_exchange' || fieldName === 'request_signing')) ||
      !showConfigField(fieldName) ||
      (routeSupport.value && fieldName === 'route')
    )
      continue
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
  if (experimentalApproval.value !== null) {
    config.experimental_approval = JSON.parse(JSON.stringify(experimentalApproval.value))
  }
  if (isHttp.value) {
    const authMode = String(draft.authentication || 'none')
    config.authentication = authMode
    if (['header', 'query'].includes(authMode) && String(draft.injection_name ?? '').trim()) {
      config.injection_name = String(draft.injection_name).trim()
    } else {
      delete config.injection_name
    }
    if (authMode === 'token_exchange') {
      config.token_exchange = serializeTokenExchangeConfig(
        tokenExchangeState.value,
        typeof config.host === 'string' ? config.host : undefined,
        typeof config.port === 'number' ? config.port : undefined,
      )
    } else {
      delete config.token_exchange
    }
    if (authMode === 'request_signing') {
      const signingProblem = validateRequestSigningEndpoint(
        requestSigningState.value,
        typeof config.host === 'string' ? config.host : '',
      )
      if (signingProblem) {
        throw new Error(t(signingProblem))
      }
      config.request_signing = serializeRequestSigningConfig(requestSigningState.value)
    } else {
      delete config.request_signing
    }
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

async function submit(asDraft = false, confirmedAutoTotpShare = false) {
  if (busy.value || reviewingHostKey.value) return
  autoTotpUpdateConfirmOpen.value = false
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
  const routeInlineCredentials: Record<string, InlineCredentialData> = {}
  if (routeMode.value === 'chain') {
    for (const [index, hop] of route.value.jump_hosts.entries()) {
      const jState = jumpSlotState(hop, index)
      const resolved = resolveInlineSlotSubmission(
        jState,
        { ...jumpSlotDef(index), required: true },
        jumpContext(hop),
        { allowEmpty: saveAsDraft.value },
      )
      if (resolved.kind === 'error') {
        await failOnTab('routing', t(resolved.message))
        return
      }
      if (resolved.kind === 'inline') {
        hop.authentication = resolved.credentialKind === 'keypair' ? 'private_key' : 'password'
        hop.credential_ref = ''
        routeInlineCredentials[`route_jump_${index}`] = resolved.data
      } else if (resolved.kind === 'keep-saved') {
        hop.authentication =
          resolved.savedKind === 'keypair'
            ? 'private_key'
            : resolved.savedKind === 'certificate' || resolved.savedKind === 'ssh_ca'
              ? 'certificate'
              : 'password'
        hop.credential_ref = resolved.credentialRef
      }
    }
  }
  if (['proxy', 'chain'].includes(routeMode.value) && route.value.proxy) {
    if (proxySlotDef.value) {
      const resolvedProxy = resolveInlineSlotSubmission(
        proxySlotState(proxySlotDef.value),
        proxySlotDef.value,
        { typeId: 'proxy' },
        { allowEmpty: saveAsDraft.value },
      )
      if (resolvedProxy.kind === 'error') {
        await failOnTab('routing', t(resolvedProxy.message))
        return
      }
      if (resolvedProxy.kind === 'inline') {
        route.value.proxy.credential_ref = null
        routeInlineCredentials.route_proxy = resolvedProxy.data
      } else if (resolvedProxy.kind === 'keep-saved') {
        route.value.proxy.credential_ref = resolvedProxy.credentialRef
      } else if (resolvedProxy.kind === 'empty') {
        route.value.proxy.credential_ref = null
      }
    }
    if (!isTlsProxyUrl(route.value.proxy.url)) {
      route.value.proxy.tls_ca_ref = null
    } else if (proxyCaSlotDef.value) {
      const resolvedProxyCa = resolveInlineSlotSubmission(
        proxySlotState(proxyCaSlotDef.value),
        proxyCaSlotDef.value,
        { typeId: 'proxy_ca' },
        { allowEmpty: saveAsDraft.value },
      )
      if (resolvedProxyCa.kind === 'error') {
        await failOnTab('routing', t(resolvedProxyCa.message))
        return
      }
      if (resolvedProxyCa.kind === 'inline') {
        route.value.proxy.tls_ca_ref = null
        routeInlineCredentials.route_proxy_ca = resolvedProxyCa.data
      } else if (resolvedProxyCa.kind === 'keep-saved') {
        route.value.proxy.tls_ca_ref = resolvedProxyCa.credentialRef
      } else if (resolvedProxyCa.kind === 'empty') {
        route.value.proxy.tls_ca_ref = null
      }
    }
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
  const inlineCredentials: Record<string, InlineCredentialData> = { ...routeInlineCredentials }
  let primaryResolvedKind: string | undefined
  for (const slot of genericSlots.value) {
    if (
      isHttp.value &&
      slot.alias === 'primary' &&
      (!draft.authentication || draft.authentication === 'none') &&
      !credentialRefs[slot.alias]
    ) {
      continue
    }
    const effectiveRequired = isSlotRequired(slot)
    const sState = slotState(slot)
    const resolved = resolveInlineSlotSubmission(
      sState,
      { ...slot, required: effectiveRequired },
      slotContext(slot),
      {
        allowEmpty: saveAsDraft.value,
      },
    )
    if (resolved.kind === 'error') {
      await failOnTab(isAdvancedSlot(slot) ? 'advanced' : 'general', t(resolved.message))
      return
    }
    if (resolved.kind === 'inline') {
      inlineCredentials[slot.alias] = resolved.data
      if (slot.alias === 'primary') primaryResolvedKind = resolved.credentialKind
      continue
    }
    if (resolved.kind === 'keep-saved') {
      bindings[slot.alias] = resolved.credentialRef
      if (slot.alias === 'primary') primaryResolvedKind = resolved.savedKind
      continue
    }
    if (resolved.kind === 'empty') {
      continue
    }
    const reference = credentialRefs[slot.alias]
    if (!reference) {
      if (
        effectiveRequired &&
        ((!saveAsDraft.value && !props.editing) || Boolean(sState.savedInlineRef))
      ) {
        await failOnTab(
          isAdvancedSlot(slot) ? 'advanced' : 'general',
          t('Bind every required credential slot or save a draft.'),
        )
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
    const effectiveKind =
      primaryResolvedKind ?? credentials.value.find((c) => c.id === credentialRefs.primary)?.kind
    if (effectiveKind === 'password') config.authentication = 'password'
    if (effectiveKind === 'keypair') config.authentication = 'private_key'
    if (effectiveKind === 'certificate' || effectiveKind === 'ssh_ca')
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
      const existingAppId = (persisted.value || props.editing)?.id
      const savedRouteBindings = routeBindings()
      const discovered = await api.discoverApplicationSshHostKey(slug, {
        host: String(config.host),
        port: Number(config.port),
        ...(routeMode.value !== 'direct' && {
          ...(existingAppId && Object.keys(savedRouteBindings).length
            ? { application_id: existingAppId }
            : {}),
          route: JSON.parse(String(config.route)),
          credential_bindings: savedRouteBindings,
          ...(Object.keys(routeInlineCredentials).length
            ? { inline_credentials: routeInlineCredentials }
            : {}),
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
        for (const [index, discoveredHop] of discovered.route.jump_hosts.entries()) {
          const hop = route.value.jump_hosts[index]
          if (hop) hop.host_key_sha256 = discoveredHop.host_key_sha256
        }
        config.route = buildConfig().route
      }
      draft.host_key_sha256 = fingerprint
      config.host_key_sha256 = fingerprint
      discoveringHostKey.value = false
    }
    phase = 'save'
    const editing = persisted.value || props.editing
    const hasInlinePayload = Object.keys(inlineCredentials).length > 0
    let saved: ApplicationDetail
    if (editing) {
      saved = await api.updateApplication(slug, editing.id, {
        name: name.value.trim(),
        config,
        credential_bindings: bindings,
        ...(hasInlinePayload ? { inline_credentials: inlineCredentials } : {}),
        policy,
        expected_config_version: editing.config_version,
        ...(confirmedAutoTotpShare ? { confirm_auto_totp_share: true } : {}),
      })
    } else {
      saved = await api.createApplication(slug, {
        ...(props.groupId ? { group_id: props.groupId } : {}),
        name: name.value.trim(),
        type_id: selected.type_id,
        config,
        credential_bindings: bindings,
        ...(hasInlinePayload ? { inline_credentials: inlineCredentials } : {}),
        policy,
        save_as_draft: saveAsDraft.value,
      })
    }
    if (version !== formGeneration) return
    persisted.value = saved
    if (saved.credential_bindings) syncSavedInlineBindings(saved)
    const outcome: ApplicationSaveOutcome = saveAsDraft.value ? 'draft' : 'connected'
    savedOutcome.value = saveAsDraft.value ? 'draft' : 'check-failed'
    if (
      !saveAsDraft.value &&
      (saved.connection_state.state !== 'connected' ||
        saved.connection_state.checked_config_version !== saved.config_version)
    ) {
      checkingConnection.value = true
      try {
        const checked = await checkConnection(
          slug,
          saved.id,
          config,
          saved.config_version,
          Boolean(saved.credential_bindings?.totp),
        )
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
      else if (
        !confirmedAutoTotpShare &&
        cause instanceof ApiError &&
        cause.status === 409 &&
        (cause.details as { reason?: string } | undefined)?.reason ===
          'auto_totp_share_confirmation_required'
      ) {
        autoTotpUpdateConfirmOpen.value = true
      } else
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
        <span v-if="tab.summary" class="form-tab-summary">· {{ tab.summary }}</span>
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

        <HttpAuthConfigSection
          v-if="isHttp"
          :authentication="String(draft.authentication || 'none')"
          :injection-name="String(draft.injection_name || '')"
          :healthcheck-path="String(draft.healthcheck_path || '')"
          :allowed-modes="httpAllowedAuthModes"
          :upstream-host="parsedUpstreamHost"
          :token-exchange="tokenExchangeState"
          :request-signing="requestSigningState"
          :initial-custom-expanded="tokenExchangeCustomOpen"
          :initial-signing-expanded="requestSigningCustomOpen"
          :feishu-bot-signing-suggested="feishuBotSigningSuggested"
          @update:authentication="
            (val) => {
              httpAuthManuallyChosen = true
              setDraftField('authentication', val)
            }
          "
          @update:injection-name="setDraftField('injection_name', $event)"
          @update:healthcheck-path="setDraftField('healthcheck_path', $event)"
          @update:token-exchange="tokenExchangeState = $event"
          @update:request-signing="
            (val) => {
              signingFieldsManuallyEdited = true
              requestSigningState = val
            }
          "
          @signing-preset-selected="signingFieldsManuallyEdited = true"
          @preset-selected="onTokenExchangePresetSelected"
        />

        <ApplicationConfigFields
          v-if="connectionFields.length"
          :fields="connectionFields"
          :draft="draft"
          :json-fields="jsonFields"
          :required-fields="formRequiredFields"
          @field="setDraftField"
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
          <InlineCredentialField
            v-for="slot in connectionSlots"
            :key="slot.alias"
            :model-value="slotState(slot)"
            :workspace-slug="workspace.slug"
            :slot-def="slot"
            :context="slotContext(slot)"
            :credentials="credentials"
            :credentials-loading="credentialsLoading"
            :credentials-error="Boolean(credentialsError)"
            :reusable-id="credentialRefs[slot.alias] ?? ''"
            :suggested-name="
              suggestPromotedCredentialName({
                applicationName: name,
                host: routeTarget?.host,
                username: isSsh ? String(draft.user ?? '') : slotState(slot).username,
                role: slot.alias === 'totp' ? 'totp' : undefined,
              })
            "
            :required="isSlotRequired(slot) && !saveAsDraft"
            @update:model-value="inlineSlots[slot.alias] = $event"
            @update:reusable-id="credentialRefs[slot.alias] = $event"
            @new-credential="createCredential(slot)"
            @promoted="rememberPromotedCredentials([$event])"
          />
        </div>

        <p v-if="credentialNotice" role="status" class="text-xs text-ok">
          {{ credentialNotice }}
        </p>

        <ApplicationConfigFields
          v-if="sshInteractiveFields.length"
          :fields="sshInteractiveFields"
          :draft="draft"
          :json-fields="jsonFields"
          :required-fields="formRequiredFields"
          @field="setDraftField"
          @json="(key, value) => (jsonFields[key] = value)"
        />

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
          :workspace-slug="workspace.slug"
          :application-name="name"
          :credentials="credentials"
          :credentials-loading="credentialsLoading"
          :credentials-error="Boolean(credentialsError)"
          :proxy-slot="proxySlotDef"
          :proxy-ca-slot="proxyCaSlotDef"
          :proxy-inline-state="proxySlotDef ? proxySlotState(proxySlotDef) : undefined"
          :proxy-ca-inline-state="proxyCaSlotDef ? proxySlotState(proxyCaSlotDef) : undefined"
          proxy-selected
          @update:proxy-inline-state="inlineSlots.route_proxy = $event"
          @update:proxy-ca-inline-state="inlineSlots.route_proxy_ca = $event"
          @new-credential="createCredential($event)"
          @promoted="rememberPromotedCredentials([$event])"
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
            @apply="applyReusedSshRoute"
            @promoted="rememberPromotedCredentials"
          />
          <ConnectionRouteEditor
            v-if="route.proxy || route.jump_hosts.length"
            v-model="route"
            :workspace-slug="workspace.slug"
            :application-name="name"
            :credentials="credentials"
            :credentials-loading="credentialsLoading"
            :credentials-error="Boolean(credentialsError)"
            :proxy-slot="proxySlotDef"
            :proxy-ca-slot="proxyCaSlotDef"
            :proxy-inline-state="proxySlotDef ? proxySlotState(proxySlotDef) : undefined"
            :proxy-ca-inline-state="proxyCaSlotDef ? proxySlotState(proxyCaSlotDef) : undefined"
            @update:proxy-inline-state="inlineSlots.route_proxy = $event"
            @update:proxy-ca-inline-state="inlineSlots.route_proxy_ca = $event"
            @new-credential="createCredential($event)"
            @promoted="rememberPromotedCredentials([$event])"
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
            </div>
            <InlineCredentialField
              :model-value="jumpSlotState(hop, index)"
              :workspace-slug="workspace.slug"
              :slot-def="jumpSlotDef(index)"
              :context="jumpContext(hop)"
              :credentials="credentials"
              :credentials-loading="credentialsLoading"
              :credentials-error="Boolean(credentialsError)"
              :reusable-id="hop.credential_ref.replace(/^cred_/, '')"
              :reusable-authentication="hop.authentication"
              :suggested-name="
                suggestPromotedCredentialName({
                  applicationName: name,
                  host: hop.endpoint.host,
                  username: hop.user,
                  jumpIndex: index,
                })
              "
              :required="!saveAsDraft"
              @update:model-value="jumpInlineSlots[jumpKey(hop)] = $event"
              @update:reusable-id="hop.credential_ref = $event ? `cred_${$event}` : ''"
              @update:reusable-authentication="hop.authentication = $event"
              @new-credential="createCredential(jumpSlotDef(index), index)"
              @promoted="rememberPromotedCredentials([$event])"
            />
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

      <!-- Tab 3: Protocol Capabilities (SSH forwarding & output / HTTP access limits / experimental guard) -->
      <div
        v-if="capabilityFields.length || showExperimentalGuard"
        v-show="activeTab === 'capabilities'"
        :id="panelId('capabilities')"
        role="tabpanel"
        :aria-labelledby="tabId('capabilities')"
        :hidden="activeTab !== 'capabilities'"
        class="form-tab-panel grid content-start gap-4"
      >
        <ApplicationConfigFields
          v-if="capabilityFields.length"
          :fields="capabilityFields"
          :draft="draft"
          :json-fields="jsonFields"
          :required-fields="requiredFields"
          :layout="isSsh ? 'list' : 'grid'"
          @field="setDraftField"
          @json="(key, value) => (jsonFields[key] = value)"
        />
        <ApplicationGuardSection
          v-if="showExperimentalGuard"
          v-model="experimentalApproval"
          :type-id="type.type_id"
          :workspace-slug="workspace.slug"
          :application-id="editing?.id ?? persisted?.id"
          :database-hint="
            typeof draft.database === 'string' && draft.database.trim()
              ? draft.database.trim()
              : undefined
          "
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
          :disabled="
            busy ||
            (credentialsLoading &&
              connectionSlots.some((slot) => slotState(slot).mode === 'reusable'))
          "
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
    :accepted-kinds="
      isHttp && credentialSlot?.alias === 'primary' && httpRequiredCredentialKind
        ? [httpRequiredCredentialKind]
        : ((credentialSlot?.accepted_kinds as CredentialKind[]) ?? [])
    "
    :initial-name="
      credentialJumpIndex !== null
        ? suggestPromotedCredentialName({
            applicationName: name,
            host: route.jump_hosts[credentialJumpIndex]?.endpoint.host,
            username: route.jump_hosts[credentialJumpIndex]?.user,
            jumpIndex: credentialJumpIndex,
          })
        : name.trim()
          ? t('{name} login', { name: name.trim() })
          : ''
    "
    :initial-username="
      credentialJumpIndex !== null
        ? String(route.jump_hosts[credentialJumpIndex]?.user ?? '')
        : String(draft.user ?? draft.username ?? '')
    "
    submit-label="Create and select"
    @saved="bindCreatedCredential"
  />
  <SshCheckDialog :pending="pendingSshCheck" @cancel="cancelSshCheck" />
  <BaseModal
    v-if="autoTotpUpdateConfirmOpen"
    v-model="autoTotpUpdateConfirmOpen"
    :title="t('Confirm automatic TOTP on shared application')"
    :dismissible="!busy"
  >
    <div class="space-y-4">
      <p class="rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm text-ink">
        {{
          t(
            'This SSH application is already shared with one or more Shared Spaces. Enabling automatic TOTP lets members of those spaces open SSH sessions where the gateway automatically submits your TOTP codes on their behalf.',
          )
        }}
      </p>
      <p class="text-xs text-muted">
        {{
          t(
            'Your TOTP setup key and current-code viewer remain restricted to you. Removing the share or disabling the credential revokes member access immediately.',
          )
        }}
      </p>
      <div class="flex justify-end gap-2 pt-1">
        <BaseButton
          type="button"
          variant="ghost"
          :disabled="busy"
          @click="autoTotpUpdateConfirmOpen = false"
        >
          {{ t('Cancel') }}
        </BaseButton>
        <BaseButton
          type="button"
          variant="danger"
          data-confirm-auto-totp-update
          :loading="busy"
          @click="submit(saveAsDraft, true)"
        >
          {{ t('Confirm & save') }}
        </BaseButton>
      </div>
    </div>
  </BaseModal>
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
