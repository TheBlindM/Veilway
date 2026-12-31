<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type ApplicationGroupSummary,
  type CreateResourceSyncSourceInput,
  type CredentialKind,
  type CredentialSummary,
  type ResourceFolderMapping,
  type ResourceSyncAuthInput,
  type ResourceSyncErrorCode,
  type ResourceSyncFolders,
  type ResourceSyncOrganization,
  type ResourceSyncPreview,
  type ResourceSyncProviderKind,
  type ResourceSyncRunResult,
  type ResourceSyncSource,
  type UpdateResourceSyncSourceInput,
  type Workspace,
} from '../../lib/api'
import { formatDateTime, t } from '../../lib/i18n'
import { parseTotpMaterial, type TotpAlgorithm, type TotpDigits } from '../../lib/credential-totp'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSelect, { type SelectOption } from '../../components/base/BaseSelect.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import EmptyState from '../../components/base/EmptyState.vue'
import CredentialEditorModal from '../workspaces/CredentialEditorModal.vue'
import CredentialFileInput from '../workspaces/CredentialFileInput.vue'
import TotpMaterialFields from '../workspaces/TotpMaterialFields.vue'
import ResourceFolderMappings from './ResourceFolderMappings.vue'

const open = defineModel<boolean>({ default: false })
const props = defineProps<{ workspace: Workspace }>()
const emit = defineEmits<{
  'sources-changed': [count: number]
  synced: []
}>()

const view = ref<'list' | 'form'>('list')
const sources = ref<ResourceSyncSource[]>([])
const credentials = ref<CredentialSummary[]>([])
const loading = ref(false)
const loadError = ref('')
const notice = ref('')
const resumingId = ref('')

// Wizard Form State
const editingSource = ref<ResourceSyncSource | null>(null)
const saving = ref(false)
const pendingSyncAfterSave = ref(false)
const advancedOpen = ref(false)
const gatewayHostManuallyEdited = ref(false)
const formError = ref('')
const showInsecureHttpConfirm = ref(false)
const formProvider = ref<ResourceSyncProviderKind>('jumpserver')
const formName = ref('')
const formApiBaseUrl = ref('')
const formAllowInsecureHttp = ref(false)
const formTlsCaPem = ref('')
const formGatewayHost = ref('')
const formGatewayPort = ref<number | string>(2222)
const formGatewayHostKey = ref('')
const formSshCredentialId = ref('')
const formTotpCredentialId = ref('')
const formAccessKeyCredentialId = ref('')
const formOrganizationId = ref('')
const formOrganizationName = ref('')
const formRootGroupName = ref('')
const mapBeforeFirstSync = ref(false)
const formDefaultEnabled = ref(false)
const formScheduleEnabled = ref(false)
const formScheduleInterval = ref<number | string>(60)
const discoveredFormOrgs = ref<ResourceSyncOrganization[]>([])
const discoveringFormOrgs = ref(false)

// Reusable Scope Credential Creation Drafts
const credFileScope = ref(0)
const sshCredMode = ref<'create' | 'existing'>('create')
const newSshKind = ref<'password' | 'keypair'>('password')
const newSshName = ref('')
const newSshPassword = ref('')
const newSshPrivateKey = ref('')
const newSshPassphrase = ref('')

const accessKeyCredMode = ref<'none' | 'create' | 'existing'>('none')
const newAccessKeyName = ref('')
const newAccessKeyId = ref('')
const newSecretAccessKey = ref('')

const totpCredMode = ref<'none' | 'create' | 'existing'>('none')
const newTotpName = ref('')
const newTotpSecret = ref('')
const newTotpAlgorithm = ref<TotpAlgorithm>('SHA1')
const newTotpDigits = ref<TotpDigits>(6)
const newTotpPeriod = ref(30)

// Full SSH Credential Editor Modal (for Certificate / Vault SSH CA)
const showCredentialModal = ref(false)
const sshModalKinds: CredentialKind[] = ['password', 'keypair', 'certificate', 'ssh_ca']

// Manual Sync Dialog State
const showSyncModal = ref(false)
const syncTarget = ref<ResourceSyncSource | null>(null)
const syncAuthMode = ref<'access_key' | 'web_password' | 'bearer_token'>('web_password')
const syncAccessKeyCredentialId = ref('')
const syncWebUsername = ref('')
const syncWebPassword = ref('')
const syncBearerToken = ref('')
const syncMfaRequired = ref(false)
const syncUseBoundTotp = ref(false)
const syncOtpCode = ref('')
const syncOrganizations = ref<ResourceSyncOrganization[]>([])
const syncSelectedOrgId = ref('')
const syncBusy = ref(false)
const syncDiscoveringOrgs = ref(false)
const syncError = ref('')
const syncResult = ref<ResourceSyncRunResult | null>(null)
const mapFolders = ref(false)
const syncFolders = ref<ResourceSyncFolders | null>(null)
const syncGroups = ref<ApplicationGroupSummary[]>([])
const syncMappings = ref<ResourceFolderMapping[]>([])
const syncPreview = ref<ResourceSyncPreview | null>(null)
const syncAction = computed(() => {
  if (!mapFolders.value) return t('Run sync')
  if (!syncFolders.value) return t('Load folders')
  if (!syncPreview.value) return t('Preview changes')
  if (!syncMappings.value.length) return t('Sync all authorized hosts')
  return t('Save mappings & sync')
})

watch(syncMappings, () => {
  syncPreview.value = null
  syncError.value = ''
})

watch(mapBeforeFirstSync, (enabled) => {
  if (enabled) formScheduleEnabled.value = false
})

// Delete Dialog State
const showDeleteModal = ref(false)
const deleteTarget = ref<ResourceSyncSource | null>(null)
const deleteMode = ref<'detach' | 'delete_applications'>('detach')
const deleteBusy = ref(false)
const deleteError = ref('')

let loadGeneration = 0
let saveGeneration = 0
let syncGeneration = 0
let deleteGeneration = 0

const modalTitle = computed(() => {
  if (view.value === 'form') {
    return t(editingSource.value ? 'Edit sync source' : 'New sync source')
  }
  return t('Resource sync sources')
})

const isHttpUrl = computed(() => /^http:\/\//i.test(formApiBaseUrl.value.trim()))

const credentialsById = computed(
  () => new Map(credentials.value.map((cred) => [cred.id, cred] as const)),
)

function buildCredentialOptions(
  kinds: CredentialKind[],
  currentId: string,
  emptyOption?: SelectOption,
): SelectOption[] {
  const matching = credentials.value.filter(
    (cred) => kinds.includes(cred.kind) && (cred.enabled || cred.id === currentId),
  )
  const opts: SelectOption[] = emptyOption ? [emptyOption] : []
  for (const cred of matching) {
    opts.push({
      value: cred.id,
      label: cred.enabled ? cred.name : `${cred.name} (${t('Disabled')})`,
      tag: cred.kind,
    })
  }
  return opts
}

const sshCredentialOptions = computed(() =>
  buildCredentialOptions(
    ['password', 'keypair', 'certificate', 'ssh_ca'],
    formSshCredentialId.value,
  ),
)

const totpCredentialOptions = computed(() =>
  buildCredentialOptions(['totp'], formTotpCredentialId.value),
)

const accessKeyCredentialOptions = computed(() =>
  buildCredentialOptions(['access_key'], formAccessKeyCredentialId.value),
)

const syncAccessKeyOptions = computed(() =>
  buildCredentialOptions(['access_key'], syncAccessKeyCredentialId.value),
)

const syncAuthModeOptions = computed(() => {
  const hasAccessKey =
    Boolean(syncTarget.value?.access_key_credential_id) || syncAccessKeyOptions.value.length > 0
  return [
    {
      value: 'access_key',
      label: t('Access key'),
      disabled: !hasAccessKey,
    },
    { value: 'web_password', label: t('Web password') },
    { value: 'bearer_token', label: t('Bearer token') },
  ]
})

const hasEffectiveAccessKey = computed(() =>
  accessKeyCredMode.value === 'create'
    ? Boolean(newAccessKeyId.value.trim() && newSecretAccessKey.value.trim())
    : accessKeyCredMode.value === 'existing'
      ? Boolean(formAccessKeyCredentialId.value)
      : false,
)

const advancedSummaryBadges = computed(() => {
  const badges: string[] = []
  if (hasEffectiveAccessKey.value && formScheduleEnabled.value) {
    badges.push(t('Every {minutes} min', { minutes: Number(formScheduleInterval.value) || 60 }))
  } else if (
    !formScheduleEnabled.value &&
    Boolean(editingSource.value?.schedule_interval_minutes || editingSource.value?.last_error_code)
  ) {
    badges.push(t('Schedule paused'))
  }
  if (
    totpCredMode.value === 'create'
      ? Boolean(newTotpSecret.value.trim())
      : totpCredMode.value === 'existing'
        ? Boolean(formTotpCredentialId.value)
        : false
  ) {
    badges.push('TOTP')
  }
  if (formRootGroupName.value.trim()) {
    badges.push(`${t('Root folder:')} ${formRootGroupName.value.trim()}`)
  }
  if (formOrganizationName.value.trim() || formOrganizationId.value.trim()) {
    badges.push(formOrganizationName.value.trim() || formOrganizationId.value.trim())
  }
  if (!isHttpUrl.value && formTlsCaPem.value.trim()) {
    badges.push(t('Private CA'))
  }
  if (formGatewayHostKey.value.trim()) {
    badges.push(t('Pinned host key'))
  }
  if (formDefaultEnabled.value) {
    badges.push(t('Auto-enable hosts'))
  }
  return badges
})

function extractHostnameFromUrl(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`
  try {
    const parsed = new URL(candidate)
    return parsed.hostname.replace(/^\[|\]$/g, '')
  } catch {
    return ''
  }
}

function onGatewayHostUpdate(next: string | number | null) {
  const text = String(next ?? '')
  formGatewayHost.value = text
  gatewayHostManuallyEdited.value = text.trim().length > 0
}

watch(isHttpUrl, (http) => {
  if (!http) {
    formAllowInsecureHttp.value = false
  }
})

watch(formApiBaseUrl, (nextUrl) => {
  if (editingSource.value || gatewayHostManuallyEdited.value) return
  formGatewayHost.value = extractHostnameFromUrl(nextUrl)
})

watch(hasEffectiveAccessKey, (next) => {
  if (!next) {
    formScheduleEnabled.value = false
  }
})

function shortHostKey(fingerprint: string): string {
  if (!fingerprint) return t('Unpinned')
  return fingerprint.length > 22 ? `${fingerprint.slice(0, 22)}…` : fingerprint
}

function providerLabel(kind: ResourceSyncProviderKind): string {
  switch (kind) {
    case 'jumpserver':
      return t('JumpServer')
  }
}

function errorCodeLabel(code?: ResourceSyncErrorCode | null): string {
  switch (code) {
    case 'auth_failed':
      return t('Authentication failed')
    case 'mfa_required':
      return t('MFA verification required')
    case 'org_forbidden':
      return t('Organization access denied')
    case 'credential_disabled':
      return t('Bound credential disabled')
    case 'config_changed':
      return t('Gateway configuration changed')
    case 'upstream_unreachable':
      return t('Upstream unreachable')
    case 'protocol_error':
      return t('Upstream protocol error')
    case 'limit_exceeded':
      return t('Resource limit exceeded')
    default:
      return t('Sync error')
  }
}

function scheduleStatusLabel(source: ResourceSyncSource): string {
  if (source.sync_in_progress) return t('Syncing…')
  if (source.schedule_enabled) {
    return t('Every {minutes} min', { minutes: source.schedule_interval_minutes ?? 60 })
  }
  if (source.last_error_code) {
    return t('Paused: {reason}', { reason: errorCodeLabel(source.last_error_code) })
  }
  return t('Manual only')
}

function scheduleStatusTone(
  source: ResourceSyncSource,
): 'neutral' | 'success' | 'warning' | 'danger' {
  if (source.sync_in_progress) return 'neutral'
  if (source.schedule_enabled) return 'success'
  if (source.last_error_code) return 'warning'
  return 'neutral'
}

function canResumeSchedule(source: ResourceSyncSource): boolean {
  if (source.schedule_enabled || !source.access_key_credential_id) return false
  const bound = credentialsById.value.get(source.access_key_credential_id)
  if (bound && !bound.enabled) return false
  return Boolean(source.last_error_code || source.schedule_interval_minutes)
}

async function load() {
  if (!open.value) return
  const version = ++loadGeneration
  const slug = props.workspace.slug
  loading.value = true
  loadError.value = ''
  try {
    const [sourceList, credList] = await Promise.all([
      api.listResourceSyncSources(slug),
      api.listCredentials(slug).catch(() => [] as CredentialSummary[]),
    ])
    if (version !== loadGeneration) return
    sources.value = sourceList
    credentials.value = credList
    emit('sources-changed', sourceList.length)
  } catch (e) {
    if (version !== loadGeneration) return
    loadError.value = e instanceof ApiError ? e.message : t('Failed to load resource sync sources.')
  } finally {
    if (version === loadGeneration) loading.value = false
  }
}

function clearNewCredentialDrafts() {
  ++credFileScope.value
  newSshName.value = ''
  newSshPassword.value = ''
  newSshPrivateKey.value = ''
  newSshPassphrase.value = ''
  newAccessKeyName.value = ''
  newAccessKeyId.value = ''
  newSecretAccessKey.value = ''
  newTotpName.value = ''
  newTotpSecret.value = ''
  newTotpAlgorithm.value = 'SHA1'
  newTotpDigits.value = 6
  newTotpPeriod.value = 30
}

function setAccessKeyMode(mode: 'none' | 'create' | 'existing') {
  accessKeyCredMode.value = mode
  if (mode === 'none') {
    formAccessKeyCredentialId.value = ''
  }
}

function setTotpMode(mode: 'none' | 'create' | 'existing') {
  totpCredMode.value = mode
  if (mode === 'none') {
    formTotpCredentialId.value = ''
  }
}

function resetWizardForm() {
  editingSource.value = null
  pendingSyncAfterSave.value = false
  advancedOpen.value = false
  gatewayHostManuallyEdited.value = false
  formError.value = ''
  showInsecureHttpConfirm.value = false
  formProvider.value = 'jumpserver'
  formName.value = ''
  formApiBaseUrl.value = ''
  formAllowInsecureHttp.value = false
  formTlsCaPem.value = ''
  formGatewayHost.value = ''
  formGatewayPort.value = 2222
  formGatewayHostKey.value = ''
  formSshCredentialId.value = ''
  formTotpCredentialId.value = ''
  formAccessKeyCredentialId.value = ''
  formOrganizationId.value = ''
  formOrganizationName.value = ''
  formRootGroupName.value = ''
  mapBeforeFirstSync.value = false
  formDefaultEnabled.value = false
  formScheduleEnabled.value = false
  formScheduleInterval.value = 60
  discoveredFormOrgs.value = []
  discoveringFormOrgs.value = false
  clearNewCredentialDrafts()
  sshCredMode.value = 'create'
  newSshKind.value = 'password'
  accessKeyCredMode.value = 'none'
  totpCredMode.value = 'none'
}

function openCreateForm() {
  notice.value = ''
  resetWizardForm()
  view.value = 'form'
}

function openEditForm(source: ResourceSyncSource) {
  notice.value = ''
  resetWizardForm()
  editingSource.value = source
  gatewayHostManuallyEdited.value = true
  sshCredMode.value = 'existing'
  accessKeyCredMode.value = source.access_key_credential_id ? 'existing' : 'none'
  totpCredMode.value = source.totp_credential_id ? 'existing' : 'none'
  formProvider.value = source.provider_kind
  formName.value = source.name
  formApiBaseUrl.value = source.api_base_url
  formAllowInsecureHttp.value = source.allow_insecure_http
  formTlsCaPem.value = source.tls_ca_pem ?? ''
  formGatewayHost.value = source.gateway_host
  formGatewayPort.value = source.gateway_port
  formGatewayHostKey.value = source.gateway_host_key_sha256
  formSshCredentialId.value = source.ssh_credential_id
  formTotpCredentialId.value = source.totp_credential_id ?? ''
  formAccessKeyCredentialId.value = source.access_key_credential_id ?? ''
  formOrganizationId.value = source.organization_id ?? ''
  formOrganizationName.value = source.organization_name ?? ''
  formRootGroupName.value = source.root_group_name ?? ''
  formDefaultEnabled.value = source.default_enabled
  formScheduleEnabled.value = source.schedule_enabled
  formScheduleInterval.value = source.schedule_interval_minutes ?? 60
  advancedOpen.value = Boolean(
    source.schedule_enabled ||
    source.schedule_interval_minutes ||
    source.last_error_code ||
    source.totp_credential_id ||
    source.root_group_name ||
    source.organization_id ||
    source.organization_name ||
    source.tls_ca_pem ||
    source.default_enabled,
  )
  view.value = 'form'
}

function cancelForm() {
  showInsecureHttpConfirm.value = false
  pendingSyncAfterSave.value = false
  clearNewCredentialDrafts()
  view.value = 'list'
}

function openSshCredentialModal() {
  showCredentialModal.value = true
}

function handleQuickCredentialCreated(created: CredentialSummary) {
  credentials.value = [...credentials.value.filter((c) => c.id !== created.id), created]
  sshCredMode.value = 'existing'
  formSshCredentialId.value = created.id
}

function uniqueCredentialName(explicitName: string, fallbackBase: string): string {
  const trimmed = explicitName.trim()
  if (trimmed) return trimmed.slice(0, 80)
  const base = fallbackBase.trim().slice(0, 72) || 'JumpServer'
  const existingNames = new Set(credentials.value.map((c) => c.name.trim().toLowerCase()))
  if (!existingNames.has(base.toLowerCase())) return base
  for (let suffix = 2; suffix < 100; suffix++) {
    const candidate = `${base} (${suffix})`
    if (!existingNames.has(candidate.toLowerCase())) return candidate
  }
  return `${base} (${Date.now().toString(36)})`
}

async function discoverOrganizationsInForm() {
  if (!editingSource.value || !formAccessKeyCredentialId.value || discoveringFormOrgs.value) return
  discoveringFormOrgs.value = true
  formError.value = ''
  try {
    const orgs = await api.discoverResourceSyncOrganizations(
      props.workspace.slug,
      editingSource.value.id,
      { mode: 'access_key', credential_id: formAccessKeyCredentialId.value },
    )
    discoveredFormOrgs.value = orgs
    if (orgs.length > 0 && !formOrganizationId.value) {
      formOrganizationId.value = orgs[0]!.id
      formOrganizationName.value = orgs[0]!.name
    }
  } catch (e) {
    formError.value = e instanceof ApiError ? e.message : t('Failed to fetch organizations.')
  } finally {
    discoveringFormOrgs.value = false
  }
}

function selectDiscoveredFormOrg(org: ResourceSyncOrganization) {
  formOrganizationId.value = org.id
  formOrganizationName.value = org.name
}

watch(
  () => [formGatewayHost.value.trim().toLowerCase(), Number(formGatewayPort.value)] as const,
  ([host, port]) => {
    const editing = editingSource.value
    if (!editing) return
    if (
      (host !== editing.gateway_host.trim().toLowerCase() || port !== editing.gateway_port) &&
      formGatewayHostKey.value === editing.gateway_host_key_sha256
    ) {
      formGatewayHostKey.value = ''
    }
  },
)

function extractErrorReason(error: unknown): {
  reason?: string
  organizations?: ResourceSyncOrganization[]
  continuationToken?: string
} {
  if (!(error instanceof ApiError) || !error.details || typeof error.details !== 'object') {
    return {}
  }
  const details = error.details as Record<string, unknown>
  const reason =
    typeof details.reason === 'string'
      ? details.reason
      : typeof details.code === 'string'
        ? details.code
        : undefined
  const organizations = Array.isArray(details.organizations)
    ? (details.organizations as ResourceSyncOrganization[])
    : undefined
  const continuationToken =
    typeof details.continuation_token === 'string' && details.continuation_token.trim()
      ? details.continuation_token.trim()
      : undefined
  return { reason, organizations, continuationToken }
}

async function submitSourceForm(confirmInsecureHttp = false, syncAfterSave = false) {
  if (saving.value) return
  formError.value = ''

  const name = formName.value.trim()
  if (!name) {
    formError.value = t('Source name is required.')
    return
  }
  const apiBaseUrl = formApiBaseUrl.value.trim()
  if (!apiBaseUrl) {
    formError.value = t('Web API URL is required.')
    return
  }
  const gatewayHost = formGatewayHost.value.trim()
  const portNum = Number(formGatewayPort.value)
  if (!gatewayHost || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    formError.value = t('Enter a valid SSH gateway host and port.')
    return
  }

  // Validate SSH credential (existing vs new reusable credential)
  if (sshCredMode.value === 'create') {
    if (newSshKind.value === 'password' && !newSshPassword.value) {
      formError.value = t('Password is required.')
      return
    }
    if (newSshKind.value === 'keypair' && !newSshPrivateKey.value.trim()) {
      formError.value = t('Private key is required.')
      return
    }
  } else if (!formSshCredentialId.value) {
    formError.value = t('Select an SSH login credential.')
    return
  }

  // Validate optional new reusable Access Key credential
  const shouldCreateAccessKey =
    accessKeyCredMode.value === 'create' &&
    Boolean(newAccessKeyId.value.trim() || newSecretAccessKey.value.trim())
  if (
    accessKeyCredMode.value === 'create' &&
    (Boolean(newAccessKeyId.value.trim()) !== Boolean(newSecretAccessKey.value.trim()) ||
      (!shouldCreateAccessKey && formScheduleEnabled.value))
  ) {
    formError.value = t('Access key ID and secret access key are required.')
    return
  }

  // Validate optional new reusable TOTP credential
  let parsedNewTotp: ReturnType<typeof parseTotpMaterial> | null = null
  if (totpCredMode.value === 'create' && newTotpSecret.value.trim()) {
    try {
      parsedNewTotp = parseTotpMaterial({
        raw: newTotpSecret.value,
        algorithm: newTotpAlgorithm.value,
        digits: newTotpDigits.value,
        period: newTotpPeriod.value,
      })
    } catch (cause) {
      formError.value =
        cause instanceof Error ? t(cause.message) : t('TOTP secret must be valid Base32.')
      return
    }
  }

  const willHaveAccessKey =
    accessKeyCredMode.value === 'create'
      ? shouldCreateAccessKey
      : accessKeyCredMode.value === 'existing'
        ? Boolean(formAccessKeyCredentialId.value)
        : false
  const scheduleActive = Boolean(willHaveAccessKey && formScheduleEnabled.value)
  const intervalNum = Number(formScheduleInterval.value)
  if (scheduleActive && (!Number.isInteger(intervalNum) || intervalNum < 5 || intervalNum > 1440)) {
    formError.value = t('Schedule interval must be between 5 and 1440 minutes.')
    return
  }

  pendingSyncAfterSave.value = syncAfterSave
  const version = ++saveGeneration
  const slug = props.workspace.slug
  saving.value = true
  try {
    // Materialize any new credential drafts as reusable scope Credentials first.
    // Once created, switch that slot to 'existing' so a subsequent 409 HTTP
    // confirmation retry reuses the created ID without duplicating credentials.
    if (sshCredMode.value === 'create') {
      const sshData =
        newSshKind.value === 'password'
          ? {
              type: 'password',
              password: newSshPassword.value,
            }
          : {
              type: 'keypair',
              private_key: newSshPrivateKey.value.trim(),
              ...(newSshPassphrase.value ? { passphrase: newSshPassphrase.value } : {}),
            }
      const createdSsh = await api.createCredential(slug, {
        name: uniqueCredentialName(newSshName.value, `${name} · SSH`),
        kind: newSshKind.value,
        data: sshData,
      })
      if (version !== saveGeneration) return
      credentials.value = [...credentials.value.filter((c) => c.id !== createdSsh.id), createdSsh]
      formSshCredentialId.value = createdSsh.id
      newSshName.value = ''
      newSshPassword.value = ''
      newSshPrivateKey.value = ''
      newSshPassphrase.value = ''
      sshCredMode.value = 'existing'
    }

    if (shouldCreateAccessKey) {
      const createdAk = await api.createCredential(slug, {
        name: uniqueCredentialName(newAccessKeyName.value, `${name} · Access Key`),
        kind: 'access_key',
        data: {
          type: 'access_key',
          access_key_id: newAccessKeyId.value.trim(),
          secret_access_key: newSecretAccessKey.value.trim(),
        },
      })
      if (version !== saveGeneration) return
      credentials.value = [...credentials.value.filter((c) => c.id !== createdAk.id), createdAk]
      formAccessKeyCredentialId.value = createdAk.id
      newAccessKeyName.value = ''
      newAccessKeyId.value = ''
      newSecretAccessKey.value = ''
      accessKeyCredMode.value = 'existing'
    } else if (accessKeyCredMode.value !== 'existing') {
      formAccessKeyCredentialId.value = ''
    }

    if (parsedNewTotp) {
      const createdTotp = await api.createCredential(slug, {
        name: uniqueCredentialName(newTotpName.value, `${name} · TOTP`),
        kind: 'totp',
        data: {
          type: 'totp',
          secret: parsedNewTotp.secret,
          algorithm: parsedNewTotp.algorithm,
          digits: parsedNewTotp.digits,
          period: parsedNewTotp.period,
        },
      })
      if (version !== saveGeneration) return
      credentials.value = [...credentials.value.filter((c) => c.id !== createdTotp.id), createdTotp]
      formTotpCredentialId.value = createdTotp.id
      newTotpName.value = ''
      newTotpSecret.value = ''
      totpCredMode.value = 'existing'
    } else if (totpCredMode.value !== 'existing') {
      formTotpCredentialId.value = ''
    }

    const effectiveScheduleActive = Boolean(
      formAccessKeyCredentialId.value && formScheduleEnabled.value && !mapBeforeFirstSync.value,
    )
    const editing = editingSource.value
    let saved: ResourceSyncSource
    if (editing) {
      const updatePayload: UpdateResourceSyncSourceInput = {
        name,
        api_base_url: apiBaseUrl,
        allow_insecure_http: confirmInsecureHttp
          ? true
          : isHttpUrl.value
            ? formAllowInsecureHttp.value
            : false,
        ...(confirmInsecureHttp ? { confirm_insecure_http_risk: true } : {}),
        tls_ca_pem: formTlsCaPem.value.trim() || null,
        gateway_host: gatewayHost,
        gateway_port: portNum,
        gateway_host_key_sha256: formGatewayHostKey.value.trim() || null,
        ssh_credential_id: formSshCredentialId.value,
        totp_credential_id: formTotpCredentialId.value || null,
        access_key_credential_id: formAccessKeyCredentialId.value || null,
        organization_id: formOrganizationId.value.trim() || null,
        organization_name: formOrganizationName.value.trim() || null,
        root_group_name: formRootGroupName.value.trim() || null,
        default_enabled: formDefaultEnabled.value,
        schedule_enabled: effectiveScheduleActive,
        schedule_interval_minutes: effectiveScheduleActive ? intervalNum : null,
      }
      saved = await api.updateResourceSyncSource(slug, editing.id, updatePayload)
    } else {
      const createPayload: CreateResourceSyncSourceInput = {
        name,
        provider_kind: formProvider.value,
        api_base_url: apiBaseUrl,
        allow_insecure_http: confirmInsecureHttp
          ? true
          : isHttpUrl.value
            ? formAllowInsecureHttp.value
            : false,
        ...(confirmInsecureHttp ? { confirm_insecure_http_risk: true } : {}),
        ...(formTlsCaPem.value.trim() ? { tls_ca_pem: formTlsCaPem.value.trim() } : {}),
        gateway_host: gatewayHost,
        gateway_port: portNum,
        ...(formGatewayHostKey.value.trim()
          ? { gateway_host_key_sha256: formGatewayHostKey.value.trim() }
          : {}),
        ssh_credential_id: formSshCredentialId.value,
        ...(formTotpCredentialId.value ? { totp_credential_id: formTotpCredentialId.value } : {}),
        ...(formAccessKeyCredentialId.value
          ? { access_key_credential_id: formAccessKeyCredentialId.value }
          : {}),
        ...(formOrganizationId.value.trim()
          ? { organization_id: formOrganizationId.value.trim() }
          : {}),
        ...(formOrganizationName.value.trim()
          ? { organization_name: formOrganizationName.value.trim() }
          : {}),
        ...(formRootGroupName.value.trim()
          ? { root_group_name: formRootGroupName.value.trim() }
          : {}),
        default_enabled: formDefaultEnabled.value,
        schedule_enabled: effectiveScheduleActive,
        ...(effectiveScheduleActive ? { schedule_interval_minutes: intervalNum } : {}),
      }
      saved = await api.createResourceSyncSource(slug, createPayload)
    }

    if (version !== saveGeneration) return
    const runImmediateSync = !editing && pendingSyncAfterSave.value
    pendingSyncAfterSave.value = false
    showInsecureHttpConfirm.value = false
    clearNewCredentialDrafts()
    if (editing) {
      sources.value = sources.value.map((s) => (s.id === saved.id ? saved : s))
      notice.value = t('Sync source "{name}" updated.', { name: saved.name })
    } else {
      sources.value = [...sources.value, saved]
      notice.value = t('Sync source "{name}" created.', { name: saved.name })
    }
    emit('sources-changed', sources.value.length)
    view.value = 'list'
    if (runImmediateSync) {
      openSyncModal(saved, mapBeforeFirstSync.value)
      if (saved.access_key_credential_id) {
        void handleRunSync()
      }
    }
  } catch (e) {
    if (version !== saveGeneration) return
    const { reason } = extractErrorReason(e)
    if (
      e instanceof ApiError &&
      e.status === 409 &&
      reason === 'insecure_http_risk_confirmation_required'
    ) {
      formAllowInsecureHttp.value = true
      showInsecureHttpConfirm.value = true
      return
    }
    formError.value = e instanceof ApiError ? e.message : t('Failed to save sync source.')
  } finally {
    if (version === saveGeneration) saving.value = false
  }
}

async function confirmInsecureHttpAndSave() {
  await submitSourceForm(true, pendingSyncAfterSave.value)
}

async function resumeSchedule(source: ResourceSyncSource) {
  if (resumingId.value) return
  resumingId.value = source.id
  loadError.value = ''
  notice.value = ''
  try {
    const updated = await api.updateResourceSyncSource(props.workspace.slug, source.id, {
      schedule_enabled: true,
      schedule_interval_minutes: source.schedule_interval_minutes ?? 60,
    })
    sources.value = sources.value.map((s) => (s.id === updated.id ? updated : s))
    notice.value = t('Scheduled sync resumed for "{name}".', { name: updated.name })
  } catch (e) {
    loadError.value = e instanceof ApiError ? e.message : t('Failed to resume scheduled sync.')
  } finally {
    resumingId.value = ''
  }
}

function clearSyncTransientSecrets() {
  syncWebPassword.value = ''
  syncBearerToken.value = ''
  syncOtpCode.value = ''
  syncContinuationToken.value = ''
}

function openSyncModal(source: ResourceSyncSource, mapping = false) {
  ++syncGeneration
  mapFolders.value = mapping
  syncFolders.value = null
  syncGroups.value = []
  syncMappings.value = source.folder_mappings?.length
    ? source.folder_mappings.map((m) => ({ ...m }))
    : [{ source_node_id: '', destination_group_id: null }]
  syncPreview.value = null
  syncTarget.value = source
  syncResult.value = null
  syncError.value = ''
  syncBusy.value = false
  syncDiscoveringOrgs.value = false
  syncMfaRequired.value = false
  syncUseBoundTotp.value = false
  syncOrganizations.value = []
  syncSelectedOrgId.value = source.organization_id ?? ''
  syncWebUsername.value = ''
  clearSyncTransientSecrets()
  if (source.access_key_credential_id) {
    syncAuthMode.value = 'access_key'
    syncAccessKeyCredentialId.value = source.access_key_credential_id
  } else {
    syncAuthMode.value = 'web_password'
    syncAccessKeyCredentialId.value = syncAccessKeyOptions.value[0]?.value ?? ''
  }
  showSyncModal.value = true
}

const syncContinuationToken = ref('')

function buildSyncAuth(): ResourceSyncAuthInput | null {
  syncError.value = ''
  if (syncContinuationToken.value) {
    return { mode: 'continuation', token: syncContinuationToken.value }
  }
  if (syncAuthMode.value === 'access_key') {
    const credId = syncAccessKeyCredentialId.value || syncTarget.value?.access_key_credential_id
    return credId ? { mode: 'access_key', credential_id: credId } : { mode: 'access_key' }
  }
  if (syncAuthMode.value === 'bearer_token') {
    const token = syncBearerToken.value.trim()
    if (!token) {
      syncError.value = t('Bearer token is required.')
      return null
    }
    return { mode: 'bearer_token', token }
  }
  const username = syncWebUsername.value.trim()
  const password = syncWebPassword.value
  if (!username || !password) {
    syncError.value = t('Username and password are required.')
    return null
  }
  if (syncMfaRequired.value) {
    if (syncUseBoundTotp.value && syncTarget.value?.totp_credential_id) {
      return {
        mode: 'web_password',
        username,
        password,
        use_bound_totp: true,
      }
    }
    const otp = syncOtpCode.value.trim()
    if (!otp) {
      syncError.value = t('Enter the one-time password (OTP) code.')
      return null
    }
    return {
      mode: 'web_password',
      username,
      password,
      otp_code: otp,
    }
  }
  return {
    mode: 'web_password',
    username,
    password,
  }
}

function handleSyncInteractiveChallenge(e: unknown): boolean {
  if (!(e instanceof ApiError)) return false
  const { reason, organizations, continuationToken } = extractErrorReason(e)
  if (
    e.status === 409 &&
    (reason === 'upstream_mfa_required' ||
      reason === 'mfa_required' ||
      e.code === 'MFA_REQUIRED' ||
      e.code === 'UPSTREAM_MFA_REQUIRED')
  ) {
    syncContinuationToken.value = ''
    syncMfaRequired.value = true
    syncError.value = t('Upstream MFA verification is required to continue.')
    return true
  }
  if (
    e.status === 409 &&
    (reason === 'organization_selection_required' ||
      e.code === 'ORGANIZATION_SELECTION_REQUIRED' ||
      (organizations && organizations.length > 0))
  ) {
    if (continuationToken) {
      clearSyncTransientSecrets()
      syncContinuationToken.value = continuationToken
    }
    const list = organizations ?? []
    syncOrganizations.value = list
    if (list.length > 0 && !list.some((o) => o.id === syncSelectedOrgId.value)) {
      syncSelectedOrgId.value = list[0]!.id
    }
    syncError.value = t('Select an organization to sync.')
    return true
  }
  return false
}

async function handleDiscoverSyncOrganizations() {
  const target = syncTarget.value
  if (!target || syncBusy.value || syncDiscoveringOrgs.value) return
  const auth = buildSyncAuth()
  if (!auth) return
  const version = ++syncGeneration
  syncDiscoveringOrgs.value = true
  try {
    const orgs = await api.discoverResourceSyncOrganizations(props.workspace.slug, target.id, auth)
    if (version !== syncGeneration) return
    syncOrganizations.value = orgs
    if (orgs.length > 0 && !orgs.some((o) => o.id === syncSelectedOrgId.value)) {
      syncSelectedOrgId.value = orgs[0]!.id
    }
  } catch (e) {
    if (version !== syncGeneration) return
    if (!handleSyncInteractiveChallenge(e)) {
      syncError.value = e instanceof ApiError ? e.message : t('Failed to fetch organizations.')
    }
  } finally {
    if (version === syncGeneration) syncDiscoveringOrgs.value = false
  }
}

async function handleRunSync() {
  const target = syncTarget.value
  if (!target || syncBusy.value || syncDiscoveringOrgs.value) return
  if (mapFolders.value && syncFolders.value) {
    const visible = new Set(syncFolders.value.folders.map((f) => f.id))
    const destinations = new Set(syncGroups.value.map((g) => g.id))
    if (syncMappings.value.some((m) => !visible.has(m.source_node_id))) {
      syncError.value = t('Select a source folder for each mapping.')
      return
    }
    if (
      syncMappings.value.some(
        (m) => m.destination_group_id && !destinations.has(m.destination_group_id),
      )
    ) {
      syncError.value = t('Choose a new destination.')
      return
    }
  }
  const auth = buildSyncAuth()
  if (!auth) return
  const version = ++syncGeneration
  const slug = props.workspace.slug
  syncBusy.value = true
  try {
    const selectedOrg = syncOrganizations.value.find((o) => o.id === syncSelectedOrgId.value)
    syncContinuationToken.value = ''
    if (mapFolders.value) {
      const input = { auth, organization_id: syncSelectedOrgId.value || undefined }
      if (!syncFolders.value) {
        const [{ continuation_token, ...catalog }, groups] = await Promise.all([
          api.listResourceSyncFolders(slug, target.id, input),
          api.listApplicationGroups(slug),
        ])
        if (version !== syncGeneration) return
        syncGroups.value = groups
        syncSelectedOrgId.value = catalog.organization.id
        syncFolders.value = catalog
        if (continuation_token) {
          clearSyncTransientSecrets()
          syncContinuationToken.value = continuation_token
        }
        return
      }
      if (!syncPreview.value) {
        const { continuation_token, ...preview } = await api.previewResourceSync(slug, target.id, {
          ...input,
          folder_mappings: syncMappings.value,
        })
        if (version !== syncGeneration) return
        syncPreview.value = preview
        syncContinuationToken.value = continuation_token ?? ''
        return
      }
    }
    const result = await api.runResourceSync(slug, target.id, {
      auth,
      ...(mapFolders.value ? { folder_mappings: syncMappings.value } : {}),
      ...(selectedOrg
        ? { organization_id: selectedOrg.id, organization_name: selectedOrg.name }
        : syncSelectedOrgId.value
          ? { organization_id: syncSelectedOrgId.value }
          : {}),
    })
    if (version !== syncGeneration) return
    clearSyncTransientSecrets()
    syncFolders.value = null
    syncPreview.value = null
    syncResult.value = result
    sources.value = sources.value.map((s) => (s.id === result.source.id ? result.source : s))
    emit('synced')
  } catch (e) {
    if (version !== syncGeneration) return
    const challenged = handleSyncInteractiveChallenge(e)
    if (mapFolders.value && (auth.mode === 'continuation' || challenged)) {
      // A continuation is single-use, even on failure. Keep the draft for reauthentication.
      syncFolders.value = null
      syncPreview.value = null
      if (!challenged) syncMfaRequired.value = false
    }
    if (!challenged) {
      syncError.value = e instanceof ApiError ? e.message : t('Resource sync failed.')
      if (mapFolders.value && auth.mode === 'continuation') {
        syncError.value = t('{reason} Sign in again to continue with your selection.', {
          reason: t(syncError.value),
        })
      }
    }
  } finally {
    if (version === syncGeneration) syncBusy.value = false
  }
}

function openDeleteModal(source: ResourceSyncSource) {
  ++deleteGeneration
  deleteTarget.value = source
  deleteMode.value = 'detach'
  deleteError.value = ''
  deleteBusy.value = false
  showDeleteModal.value = true
}

async function handleConfirmDelete() {
  const target = deleteTarget.value
  if (!target || deleteBusy.value) return
  const version = ++deleteGeneration
  const mode = deleteMode.value
  deleteBusy.value = true
  deleteError.value = ''
  try {
    await api.deleteResourceSyncSource(props.workspace.slug, target.id, mode)
    if (version !== deleteGeneration) return
    sources.value = sources.value.filter((s) => s.id !== target.id)
    showDeleteModal.value = false
    deleteTarget.value = null
    notice.value =
      mode === 'delete_applications'
        ? t('Sync source "{name}" and its synced applications were deleted.', { name: target.name })
        : t('Sync source "{name}" detached. Applications were kept as standalone resources.', {
            name: target.name,
          })
    emit('sources-changed', sources.value.length)
    emit('synced')
  } catch (e) {
    if (version !== deleteGeneration) return
    deleteError.value = e instanceof ApiError ? e.message : t('Failed to delete sync source.')
  } finally {
    if (version === deleteGeneration) deleteBusy.value = false
  }
}

watch(
  () => [open.value, props.workspace.slug] as const,
  ([isOpen]) => {
    ++loadGeneration
    ++saveGeneration
    ++syncGeneration
    ++deleteGeneration
    view.value = 'list'
    pendingSyncAfterSave.value = false
    showInsecureHttpConfirm.value = false
    showSyncModal.value = false
    syncFolders.value = null
    syncPreview.value = null
    syncTarget.value = null
    clearSyncTransientSecrets()
    clearNewCredentialDrafts()
    showDeleteModal.value = false
    deleteTarget.value = null
    notice.value = ''
    if (isOpen) {
      void load()
    }
  },
  { immediate: true },
)

watch(showSyncModal, (isOpen) => {
  if (!isOpen) {
    ++syncGeneration
    clearSyncTransientSecrets()
    syncFolders.value = null
    syncPreview.value = null
    syncTarget.value = null
    syncResult.value = null
  }
})

onBeforeUnmount(() => {
  ++loadGeneration
  ++saveGeneration
  ++syncGeneration
  ++deleteGeneration
  clearSyncTransientSecrets()
  clearNewCredentialDrafts()
})
</script>

<template>
  <BaseModal
    v-model="open"
    :title="modalTitle"
    :description="
      view === 'list'
        ? t(
            'Synchronize authorized hosts from external directories into flat SSH applications and multi-level folders.',
          )
        : undefined
    "
    size="3xl"
    :dismissible="!saving && !syncBusy && !deleteBusy"
  >
    <!-- LIST VIEW -->
    <template v-if="view === 'list'">
      <div class="space-y-4">
        <BaseFeedback v-if="notice" tone="success">{{ notice }}</BaseFeedback>
        <BaseFeedback v-if="loadError" tone="danger" :diagnostic="loadError">
          <template #actions>
            <BaseButton size="sm" variant="secondary" @click="load">{{
              t('Try again')
            }}</BaseButton>
          </template>
        </BaseFeedback>

        <div v-if="sources.length > 0" class="flex items-center justify-between gap-3">
          <p class="text-xs font-medium text-muted">
            {{
              t(sources.length === 1 ? '1 sync source' : '{count} sync sources', {
                count: sources.length,
              })
            }}
          </p>
          <BaseButton size="sm" data-new-sync-source @click="openCreateForm">
            <BaseIcon name="plus" :size="15" />{{ t('New sync source') }}
          </BaseButton>
        </div>

        <div v-if="loading && !sources.length" class="space-y-3">
          <BaseSkeleton
            v-for="i in 2"
            :key="i"
            class="rounded-xl border border-line p-4"
            :lines="2"
            :label="t('Loading resource sync sources…')"
          />
        </div>

        <EmptyState
          v-else-if="!sources.length && !loadError"
          icon="refresh"
          :title="t('No resource sync sources')"
          :hint="
            t(
              'Connect JumpServer to materialize authorized hosts as flat SSH applications with multi-level folders.',
            )
          "
        >
          <BaseButton class="mt-2" data-new-sync-source @click="openCreateForm">
            <BaseIcon name="plus" :size="16" />{{ t('New sync source') }}
          </BaseButton>
        </EmptyState>

        <ul v-else-if="sources.length" class="space-y-3">
          <li
            v-for="source in sources"
            :key="source.id"
            :data-sync-source-row="source.id"
            class="rounded-xl border border-line bg-surface-1 p-4 transition-colors hover:border-line-strong"
          >
            <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
              <div class="min-w-0 flex-1 space-y-1.5">
                <div class="flex flex-wrap items-center gap-2">
                  <h3 class="text-sm font-semibold text-ink">{{ source.name }}</h3>
                  <span
                    class="inline-flex items-center rounded-md border border-line bg-surface-2 px-2 py-0.5 text-xs font-medium text-subtle-ink"
                  >
                    {{ providerLabel(source.provider_kind) }}
                  </span>
                  <BaseTag data-schedule-status dot :tone="scheduleStatusTone(source)">
                    {{ scheduleStatusLabel(source) }}
                  </BaseTag>
                </div>

                <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
                  <span class="font-mono text-ink">{{ source.api_base_url }}</span>
                  <span
                    v-if="source.allow_insecure_http"
                    class="rounded border border-warn/40 bg-warn/10 px-1.5 py-0.5 text-[11px] font-medium text-warn"
                  >
                    HTTP
                  </span>
                  <span aria-hidden="true">·</span>
                  <span class="font-mono">
                    {{ source.gateway_host }}:{{ source.gateway_port }}
                  </span>
                  <span
                    v-if="source.gateway_host_key_sha256"
                    class="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px]"
                    :title="source.gateway_host_key_sha256"
                  >
                    {{ shortHostKey(source.gateway_host_key_sha256) }}
                  </span>
                </div>

                <div
                  class="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs tabular-nums text-muted"
                >
                  <span>
                    {{ t('Organization:') }}
                    <strong class="font-medium text-ink">{{
                      source.organization_name || source.organization_id || t('Default')
                    }}</strong>
                  </span>
                  <template v-if="source.folder_mappings?.length">
                    <span aria-hidden="true">·</span>
                    <span>{{
                      t('{count} folder mappings', { count: source.folder_mappings.length })
                    }}</span>
                  </template>
                  <template v-else-if="source.root_group_name">
                    <span aria-hidden="true">·</span>
                    <span>
                      {{ t('Root folder:') }}
                      <strong class="font-medium text-ink">{{ source.root_group_name }}</strong>
                    </span>
                  </template>
                  <span aria-hidden="true">·</span>
                  <span>
                    {{ t('{count} synced', { count: source.synced_application_count }) }}
                  </span>
                  <BaseTag v-if="source.unavailable_application_count > 0" tone="danger">
                    {{ t('{count} unavailable', { count: source.unavailable_application_count }) }}
                  </BaseTag>
                </div>

                <div
                  class="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs tabular-nums text-muted"
                >
                  <span>
                    {{ t('Last synced:') }}
                    {{ source.last_synced_at ? formatDateTime(source.last_synced_at) : t('Never') }}
                  </span>
                  <template v-if="source.schedule_enabled && source.next_run_at">
                    <span aria-hidden="true">·</span>
                    <span> {{ t('Next sync:') }} {{ formatDateTime(source.next_run_at) }} </span>
                  </template>
                </div>
              </div>

              <div class="flex shrink-0 flex-wrap items-center gap-1.5">
                <BaseButton
                  size="sm"
                  variant="primary"
                  data-sync-now
                  :disabled="source.sync_in_progress"
                  @click="openSyncModal(source)"
                >
                  <BaseIcon name="refresh" :size="14" />{{ t('Sync now') }}
                </BaseButton>
                <BaseButton
                  size="sm"
                  variant="secondary"
                  data-map-folders
                  :disabled="source.sync_in_progress"
                  @click="openSyncModal(source, true)"
                >
                  <BaseIcon name="folder" :size="14" />{{ t('Map folders') }}
                </BaseButton>
                <BaseButton
                  v-if="canResumeSchedule(source)"
                  size="sm"
                  variant="secondary"
                  data-resume-schedule
                  :loading="resumingId === source.id"
                  @click="resumeSchedule(source)"
                >
                  {{ t('Resume schedule') }}
                </BaseButton>
                <BaseButton
                  size="sm"
                  variant="secondary"
                  data-edit-sync-source
                  @click="openEditForm(source)"
                >
                  {{ t('Edit') }}
                </BaseButton>
                <BaseButton
                  size="sm"
                  variant="ghost"
                  data-delete-sync-source
                  class="hover:!bg-danger/10 hover:!text-danger"
                  @click="openDeleteModal(source)"
                >
                  {{ t('Delete') }}
                </BaseButton>
              </div>
            </div>

            <BaseFeedback
              v-if="source.last_error_code || source.last_error_message"
              data-sync-source-error
              class="mt-3"
              tone="warning"
            >
              <span>{{ errorCodeLabel(source.last_error_code) }}</span>
              <span v-if="source.last_error_message" class="font-normal">
                — {{ t(source.last_error_message) }}
              </span>
            </BaseFeedback>
          </li>
        </ul>
      </div>
    </template>

    <!-- CREATE / EDIT WIZARD FORM -->
    <template v-else>
      <form data-sync-source-form @submit.prevent="submitSourceForm(false, !editingSource)">
        <fieldset :disabled="saving" class="grid min-w-0 gap-5">
          <!-- Provider badge strip (no half-row single-option segmented bar) -->
          <div class="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
            <span class="inline-flex items-center gap-2">
              <span
                data-sync-provider
                class="inline-flex items-center rounded-md border border-line bg-surface-2 px-2 py-0.5 font-semibold text-ink"
              >
                {{ providerLabel(formProvider) }}
              </span>
              <span>{{
                t('Materializes authorized hosts as flat SSH applications and folder trees.')
              }}</span>
            </span>
          </div>

          <!-- Row 1: Source Name + Web API URL -->
          <div class="grid gap-4 sm:grid-cols-2">
            <BaseInput
              v-model="formName"
              data-sync-name
              :label="t('Source name')"
              :placeholder="t('For example, JumpServer Prod')"
              :maxlength="80"
              required
            />
            <BaseInput
              v-model="formApiBaseUrl"
              data-sync-api-url
              :label="t('Web API URL')"
              placeholder="https://jms.example.com"
              required
            />
          </div>

          <label
            v-if="isHttpUrl"
            class="flex items-start gap-2.5 rounded-lg border border-warn/35 bg-warn/8 p-3 text-xs text-ink"
          >
            <input
              v-model="formAllowInsecureHttp"
              data-allow-insecure-http
              type="checkbox"
              class="mt-0.5"
            />
            <span>
              <strong class="font-semibold">{{ t('Allow plain HTTP on private network') }}</strong>
              <span class="mt-0.5 block text-muted">
                {{
                  t(
                    'Plain HTTP transmits API tokens and asset metadata without TLS encryption. Only private IPv4, CGNAT, or IPv6 ULA addresses are permitted.',
                  )
                }}
              </span>
            </span>
          </label>

          <!-- Row 2: KoKo SSH Gateway (auto-derived host + default port 2222) -->
          <div class="rounded-xl border border-line bg-surface-2/30 p-4 space-y-3">
            <div class="flex flex-wrap items-baseline justify-between gap-2">
              <p class="text-xs font-semibold text-ink">
                {{ t('KoKo SSH gateway') }}
              </p>
              <span class="text-xs text-muted">
                {{ t('Verified once on save to pin host key fingerprint') }}
              </span>
            </div>
            <div class="grid gap-3 sm:grid-cols-[minmax(0,1fr)_9.5rem]">
              <BaseInput
                :model-value="formGatewayHost"
                data-sync-gateway-host
                :label="t('SSH gateway host')"
                placeholder="koko.example.com"
                required
                @update:model-value="onGatewayHostUpdate"
              />
              <BaseInput
                v-model="formGatewayPort"
                data-sync-gateway-port
                type="number"
                min="1"
                max="65535"
                :label="t('SSH gateway port')"
                placeholder="2222"
                required
              />
            </div>
          </div>

          <!-- Row 3: SSH Login Credential (matches application InlineCredentialField pattern) -->
          <div data-sync-ssh-credential class="grid min-w-0 gap-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="min-w-0">
                <span class="text-xs font-medium text-muted">
                  {{ t('SSH login credential')
                  }}<span class="ml-0.5 text-danger" aria-hidden="true">*</span>
                </span>
                <p class="mt-0.5 text-xs text-muted">
                  {{
                    t(
                      'Used to sign in to the JumpServer KoKo gateway (shared by all synced hosts).',
                    )
                  }}
                </p>
              </div>
              <div
                role="group"
                :aria-label="t('SSH login credential')"
                class="inline-flex shrink-0 rounded-md border border-line bg-surface-0 p-0.5 text-xs"
              >
                <button
                  type="button"
                  data-toggle-inline-ssh
                  :aria-pressed="sshCredMode === 'create'"
                  class="rounded px-2.5 py-1 transition-colors"
                  :class="
                    sshCredMode === 'create'
                      ? 'bg-surface-1 font-medium text-accent shadow-xs'
                      : 'text-muted hover:text-ink'
                  "
                  @click="sshCredMode = 'create'"
                >
                  {{ t('Enter directly') }}
                </button>
                <button
                  type="button"
                  data-toggle-existing-ssh
                  :aria-pressed="sshCredMode === 'existing'"
                  class="rounded px-2.5 py-1 transition-colors"
                  :class="
                    sshCredMode === 'existing'
                      ? 'bg-surface-1 font-medium text-accent shadow-xs'
                      : 'text-muted hover:text-ink'
                  "
                  @click="sshCredMode = 'existing'"
                >
                  {{ t('Reuse credential') }}
                </button>
              </div>
            </div>

            <div
              v-if="sshCredMode === 'create'"
              data-inline-ssh-card
              class="grid min-w-0 gap-3 rounded-lg border border-line bg-surface-1 p-3"
            >
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div
                  role="group"
                  :aria-label="t('Authentication')"
                  class="inline-flex rounded-md border border-line bg-surface-0 p-0.5 text-xs"
                >
                  <button
                    type="button"
                    data-inline-ssh-kind="password"
                    :aria-pressed="newSshKind === 'password'"
                    class="rounded px-2.5 py-1 transition-colors"
                    :class="
                      newSshKind === 'password'
                        ? 'bg-surface-1 font-medium text-accent shadow-xs'
                        : 'text-muted hover:text-ink'
                    "
                    @click="newSshKind = 'password'"
                  >
                    {{ t('Password') }}
                  </button>
                  <button
                    type="button"
                    data-inline-ssh-kind="keypair"
                    :aria-pressed="newSshKind === 'keypair'"
                    class="rounded px-2.5 py-1 transition-colors"
                    :class="
                      newSshKind === 'keypair'
                        ? 'bg-surface-1 font-medium text-accent shadow-xs'
                        : 'text-muted hover:text-ink'
                    "
                    @click="newSshKind = 'keypair'"
                  >
                    {{ t('Private key') }}
                  </button>
                </div>
                <button
                  type="button"
                  data-new-ssh-credential
                  class="text-xs font-medium text-muted hover:text-ink hover:underline"
                  @click="openSshCredentialModal"
                >
                  {{ t('More types…') }}
                </button>
              </div>

              <template v-if="newSshKind === 'password'">
                <BaseInput
                  v-model="newSshPassword"
                  data-inline-ssh-password
                  :label="t('Password')"
                  type="password"
                  autocomplete="new-password"
                  placeholder="••••••••••••"
                  :hint="t('Supports Vault references: secret://backend/mount/path#field')"
                  required
                />
              </template>

              <template v-else>
                <BaseTextarea
                  v-model="newSshPrivateKey"
                  data-inline-ssh-private-key
                  :label="t('Private key')"
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  :rows="3"
                  required
                >
                  <template #label-action>
                    <CredentialFileInput
                      :key="credFileScope"
                      class="-my-1"
                      :label="t('Load private key from file')"
                      private-key
                      @loaded="newSshPrivateKey = $event"
                    />
                  </template>
                </BaseTextarea>
                <BaseInput
                  v-model="newSshPassphrase"
                  data-inline-ssh-passphrase
                  :label="t('Passphrase (optional)')"
                  type="password"
                  autocomplete="new-password"
                  :placeholder="t('Key passphrase if encrypted')"
                />
              </template>

              <BaseInput
                v-model="newSshName"
                data-inline-ssh-name
                :label="t('Save as credential name (optional)')"
                :placeholder="`${formName.trim() || 'JumpServer'} · SSH`"
                :maxlength="80"
              />
            </div>

            <div v-else class="grid min-w-0 gap-2">
              <BaseSelect
                v-model="formSshCredentialId"
                :aria-label="t('SSH login credential')"
                :options="sshCredentialOptions"
                :placeholder="t('Select credential')"
                required
              />
            </div>
          </div>

          <!-- Row 4: Optional Access Key Credential (Web API sync) -->
          <div data-sync-access-key-credential class="grid min-w-0 gap-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="min-w-0">
                <span class="text-xs font-medium text-muted">
                  {{ t('Access key credential (optional)') }}
                </span>
                <p class="mt-0.5 text-xs text-muted">
                  {{
                    t(
                      'Used to call the JumpServer Web API for one-click & scheduled sync. Leave unbound to enter Web credentials on manual sync.',
                    )
                  }}
                </p>
              </div>
              <div
                role="group"
                :aria-label="t('Access key credential (optional)')"
                class="inline-flex shrink-0 rounded-md border border-line bg-surface-0 p-0.5 text-xs"
              >
                <button
                  type="button"
                  data-toggle-none-access-key
                  :aria-pressed="accessKeyCredMode === 'none'"
                  class="rounded px-2.5 py-1 transition-colors"
                  :class="
                    accessKeyCredMode === 'none'
                      ? 'bg-surface-1 font-medium text-accent shadow-xs'
                      : 'text-muted hover:text-ink'
                  "
                  @click="setAccessKeyMode('none')"
                >
                  {{ t('Unbound') }}
                </button>
                <button
                  type="button"
                  data-toggle-inline-access-key
                  :aria-pressed="accessKeyCredMode === 'create'"
                  class="rounded px-2.5 py-1 transition-colors"
                  :class="
                    accessKeyCredMode === 'create'
                      ? 'bg-surface-1 font-medium text-accent shadow-xs'
                      : 'text-muted hover:text-ink'
                  "
                  @click="setAccessKeyMode('create')"
                >
                  {{ t('Enter directly') }}
                </button>
                <button
                  type="button"
                  data-toggle-existing-access-key
                  :aria-pressed="accessKeyCredMode === 'existing'"
                  class="rounded px-2.5 py-1 transition-colors"
                  :class="
                    accessKeyCredMode === 'existing'
                      ? 'bg-surface-1 font-medium text-accent shadow-xs'
                      : 'text-muted hover:text-ink'
                  "
                  @click="setAccessKeyMode('existing')"
                >
                  {{ t('Reuse credential') }}
                </button>
              </div>
            </div>

            <div
              v-if="accessKeyCredMode === 'create'"
              data-inline-access-key-card
              class="grid min-w-0 gap-3 rounded-lg border border-line bg-surface-1 p-3"
            >
              <div class="grid gap-3 sm:grid-cols-2">
                <BaseInput
                  v-model="newAccessKeyId"
                  data-inline-ak-id
                  :label="t('Access Key ID')"
                  placeholder="AKIA..."
                  autocomplete="off"
                />
                <BaseInput
                  v-model="newSecretAccessKey"
                  data-inline-ak-secret
                  :label="t('Secret Access Key')"
                  type="password"
                  autocomplete="new-password"
                  placeholder="••••••••••••"
                  :hint="t('Supports Vault references: secret://backend/mount/path#field')"
                />
              </div>
              <BaseInput
                v-model="newAccessKeyName"
                data-inline-ak-name
                :label="t('Save as credential name (optional)')"
                :placeholder="`${formName.trim() || 'JumpServer'} · Access Key`"
                :maxlength="80"
              />
            </div>

            <div v-else-if="accessKeyCredMode === 'existing'" class="grid min-w-0 gap-2">
              <BaseSelect
                v-model="formAccessKeyCredentialId"
                :aria-label="t('Access key credential (optional)')"
                :options="accessKeyCredentialOptions"
                :placeholder="t('Select credential')"
              />
            </div>
          </div>

          <BaseSwitch
            v-if="!editingSource"
            v-model="mapBeforeFirstSync"
            data-map-before-sync
            :label="t('Choose folders before the first sync')"
            :hint="
              t(
                'Save the source, then map selected folders to Veilway. You can turn on scheduled sync after mapping.',
              )
            "
          />

          <!-- Default-Collapsed Bottom Disclosure: Advanced & Schedule Settings -->
          <details
            :open="advancedOpen"
            data-sync-advanced
            class="console-disclosure"
            @toggle="advancedOpen = ($event.target as HTMLDetailsElement).open"
          >
            <summary class="text-xs">
              <span>{{ t('Advanced & schedule settings') }}</span>
              <span
                v-if="!advancedOpen && advancedSummaryBadges.length > 0"
                class="flex flex-wrap items-center gap-1.5 font-normal"
              >
                <span
                  v-for="badge in advancedSummaryBadges"
                  :key="badge"
                  class="rounded-md border border-line bg-surface-2 px-1.5 py-0.5 text-[11px] text-subtle-ink"
                >
                  {{ badge }}
                </span>
              </span>
              <BaseIcon name="chevron" :size="15" class="disclosure-chevron" />
            </summary>

            <div class="disclosure-content grid min-w-0 gap-4">
              <!-- Folder root -->
              <BaseInput
                v-if="!mapBeforeFirstSync && !editingSource?.folder_mappings?.length"
                v-model="formRootGroupName"
                data-sync-root-group
                :label="t('Root folder name (optional)')"
                :placeholder="t('For example, JumpServer Prod')"
                :maxlength="64"
              />

              <!-- Optional TOTP credential -->
              <div data-sync-totp-credential class="grid min-w-0 gap-2.5">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="min-w-0">
                    <span class="text-xs font-medium text-muted">
                      {{ t('TOTP credential (optional)') }}
                    </span>
                    <p class="mt-0.5 text-xs text-muted">
                      {{ t('Used for automatic MFA during JumpServer sync and KoKo SSH login.') }}
                    </p>
                  </div>
                  <div
                    role="group"
                    :aria-label="t('TOTP credential (optional)')"
                    class="inline-flex shrink-0 rounded-md border border-line bg-surface-0 p-0.5 text-xs"
                  >
                    <button
                      type="button"
                      data-toggle-none-totp
                      :aria-pressed="totpCredMode === 'none'"
                      class="rounded px-2.5 py-1 transition-colors"
                      :class="
                        totpCredMode === 'none'
                          ? 'bg-surface-1 font-medium text-accent shadow-xs'
                          : 'text-muted hover:text-ink'
                      "
                      @click="setTotpMode('none')"
                    >
                      {{ t('Unbound') }}
                    </button>
                    <button
                      type="button"
                      data-toggle-inline-totp
                      :aria-pressed="totpCredMode === 'create'"
                      class="rounded px-2.5 py-1 transition-colors"
                      :class="
                        totpCredMode === 'create'
                          ? 'bg-surface-1 font-medium text-accent shadow-xs'
                          : 'text-muted hover:text-ink'
                      "
                      @click="setTotpMode('create')"
                    >
                      {{ t('Enter directly') }}
                    </button>
                    <button
                      type="button"
                      data-toggle-existing-totp
                      :aria-pressed="totpCredMode === 'existing'"
                      class="rounded px-2.5 py-1 transition-colors"
                      :class="
                        totpCredMode === 'existing'
                          ? 'bg-surface-1 font-medium text-accent shadow-xs'
                          : 'text-muted hover:text-ink'
                      "
                      @click="setTotpMode('existing')"
                    >
                      {{ t('Reuse credential') }}
                    </button>
                  </div>
                </div>

                <div
                  v-if="totpCredMode === 'create'"
                  data-inline-totp-card
                  class="grid min-w-0 gap-3 rounded-lg border border-line bg-surface-1 p-3"
                >
                  <TotpMaterialFields
                    v-model:secret="newTotpSecret"
                    v-model:algorithm="newTotpAlgorithm"
                    v-model:digits="newTotpDigits"
                    v-model:period="newTotpPeriod"
                  />
                  <BaseInput
                    v-model="newTotpName"
                    data-inline-totp-name
                    :label="t('Save as credential name (optional)')"
                    :placeholder="`${formName.trim() || 'JumpServer'} · TOTP`"
                    :maxlength="80"
                  />
                </div>

                <div v-else-if="totpCredMode === 'existing'" class="grid min-w-0 gap-2">
                  <BaseSelect
                    v-model="formTotpCredentialId"
                    :aria-label="t('TOTP credential (optional)')"
                    :options="totpCredentialOptions"
                    :placeholder="t('Select credential')"
                  />
                </div>
              </div>

              <!-- Organization ID / Name -->
              <div class="grid gap-4 sm:grid-cols-2">
                <BaseInput
                  v-model="formOrganizationId"
                  data-sync-organization-id
                  :label="t('Organization ID (optional)')"
                  placeholder="00000000-0000-0000-0000-000000000002"
                >
                  <template v-if="editingSource && formAccessKeyCredentialId" #label-action>
                    <button
                      type="button"
                      data-discover-organizations
                      class="text-xs font-medium text-accent hover:underline"
                      :disabled="discoveringFormOrgs"
                      @click="discoverOrganizationsInForm"
                    >
                      {{ t(discoveringFormOrgs ? 'Fetching…' : 'Fetch organizations') }}
                    </button>
                  </template>
                </BaseInput>
                <BaseInput
                  v-model="formOrganizationName"
                  data-sync-organization-name
                  :label="t('Organization name (optional)')"
                  :placeholder="t('Default')"
                />
              </div>

              <div
                v-if="discoveredFormOrgs.length > 0"
                class="flex flex-wrap items-center gap-1.5 rounded-lg border border-line bg-surface-2 p-2.5"
              >
                <span class="text-xs text-muted">{{ t('Discovered organizations:') }}</span>
                <button
                  v-for="org in discoveredFormOrgs"
                  :key="org.id"
                  type="button"
                  class="rounded-md border px-2 py-0.5 text-xs font-medium transition"
                  :class="
                    formOrganizationId === org.id
                      ? 'border-accent bg-accent-dim text-accent'
                      : 'border-line bg-surface-1 text-ink hover:bg-surface-2'
                  "
                  @click="selectDiscoveredFormOrg(org)"
                >
                  {{ org.name }}
                </button>
              </div>

              <!-- Gateway Host Key Pin & Optional TLS Private CA -->
              <BaseInput
                v-model="formGatewayHostKey"
                data-sync-gateway-host-key
                :label="t('Gateway SSH host key SHA256 (optional)')"
                placeholder="SHA256:..."
                :hint="
                  t(
                    'Leave blank to verify the gateway once and pin its host key fingerprint on save.',
                  )
                "
              />

              <BaseTextarea
                v-if="!isHttpUrl"
                v-model="formTlsCaPem"
                data-sync-tls-ca
                :label="t('Private CA certificate PEM (optional)')"
                placeholder="-----BEGIN CERTIFICATE-----"
                :rows="2"
                :hint="t('Leave blank to trust standard system root CAs.')"
              />

              <!-- Default Enable & Scheduled Background Sync -->
              <div class="rounded-xl border border-line bg-surface-2/30 p-3.5 space-y-3">
                <BaseSwitch
                  v-model="formDefaultEnabled"
                  data-sync-default-enabled
                  :label="t('Enable newly discovered applications by default')"
                  :hint="
                    t(
                      'Recommended off: new synced hosts start paused so you can review and enable folders selectively before Agents see them.',
                    )
                  "
                />

                <div class="border-t border-line pt-3 space-y-3">
                  <BaseSwitch
                    v-model="formScheduleEnabled"
                    data-sync-schedule-enabled
                    :disabled="!hasEffectiveAccessKey || mapBeforeFirstSync"
                    :label="t('Enable scheduled background sync')"
                    :hint="
                      mapBeforeFirstSync
                        ? t('Finish mapping folders before enabling scheduled sync.')
                        : hasEffectiveAccessKey
                          ? t(
                              'Periodically synchronizes applications using the bound Access Key credential.',
                            )
                          : t(
                              'Bind an Access Key credential above to enable background scheduled sync.',
                            )
                    "
                  />
                  <BaseInput
                    v-if="formScheduleEnabled && hasEffectiveAccessKey"
                    v-model="formScheduleInterval"
                    data-sync-schedule-interval
                    type="number"
                    min="5"
                    max="1440"
                    :label="t('Sync interval (minutes, 5–1440)')"
                    required
                  />
                </div>
              </div>
            </div>
          </details>

          <p v-if="formError" role="alert" class="text-xs text-danger">{{ t(formError) }}</p>

          <div class="flex flex-wrap items-center justify-end gap-2 pt-1">
            <BaseButton type="button" variant="ghost" data-cancel-sync-form @click="cancelForm">
              {{ t('Cancel') }}
            </BaseButton>
            <template v-if="editingSource">
              <BaseButton type="submit" variant="primary" data-save-sync-source :loading="saving">
                {{ t('Save changes') }}
              </BaseButton>
            </template>
            <template v-else>
              <BaseButton
                type="button"
                variant="secondary"
                data-save-sync-source
                data-save-only-sync-source
                :loading="saving && !pendingSyncAfterSave"
                @click="submitSourceForm(false, false)"
              >
                {{ t('Save only') }}
              </BaseButton>
              <BaseButton
                type="submit"
                variant="primary"
                data-save-and-sync-source
                :loading="saving && pendingSyncAfterSave"
              >
                <BaseIcon :name="mapBeforeFirstSync ? 'folder' : 'refresh'" :size="14" />{{
                  t(mapBeforeFirstSync ? 'Create & map folders' : 'Create & sync now')
                }}
              </BaseButton>
            </template>
          </div>
        </fieldset>
      </form>
    </template>
  </BaseModal>

  <!-- HTTP PLAINTEXT RISK CONFIRMATION DIALOG -->
  <BaseModal
    v-if="showInsecureHttpConfirm"
    v-model="showInsecureHttpConfirm"
    :title="t('Confirm plain HTTP sync risk')"
    size="md"
    :dismissible="!saving"
  >
    <div class="space-y-3">
      <p class="text-sm text-ink">
        {{
          t(
            'This sync source connects to "{url}" over unencrypted HTTP. Authentication tokens, signatures, and host inventory metadata can be intercepted on the network path.',
            { url: formApiBaseUrl.trim() },
          )
        }}
      </p>
      <p class="text-xs text-muted">
        {{
          t(
            'Proceed only on an isolated private network where HTTPS cannot be enabled on the upstream server.',
          )
        }}
      </p>
      <div class="flex justify-end gap-2 pt-2">
        <BaseButton
          type="button"
          variant="ghost"
          :disabled="saving"
          @click="showInsecureHttpConfirm = false"
        >
          {{ t('Cancel') }}
        </BaseButton>
        <BaseButton
          type="button"
          variant="danger"
          data-confirm-insecure-http
          :loading="saving"
          @click="confirmInsecureHttpAndSave"
        >
          {{ t('Confirm risk & save') }}
        </BaseButton>
      </div>
    </div>
  </BaseModal>

  <!-- QUICK CREDENTIAL EDITOR DIALOG -->
  <CredentialEditorModal
    v-if="showCredentialModal"
    v-model="showCredentialModal"
    :slug="workspace.slug"
    :accepted-kinds="sshModalKinds"
    submit-label="Create and select"
    @saved="handleQuickCredentialCreated"
  />

  <!-- MANUAL SYNC DIALOG -->
  <BaseModal
    v-if="syncTarget && showSyncModal"
    v-model="showSyncModal"
    :title="
      mapFolders && !syncResult
        ? t('Map folders for {name}', { name: syncTarget.name })
        : t('Sync {name}', { name: syncTarget.name })
    "
    :size="mapFolders ? '2xl' : 'lg'"
    :dismissible="!syncBusy"
  >
    <div v-if="syncResult" data-sync-run-result class="space-y-4">
      <BaseFeedback tone="success">
        {{ t('Resource synchronization completed.') }}
      </BaseFeedback>

      <div class="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
        <div class="rounded-lg border border-line bg-surface-2/60 p-3">
          <p class="text-xs text-muted">{{ t('New applications') }}</p>
          <p data-sync-created-count class="mt-0.5 text-lg font-semibold tabular-nums text-ink">
            {{ syncResult.created_count }}
          </p>
        </div>
        <div class="rounded-lg border border-line bg-surface-2/60 p-3">
          <p class="text-xs text-muted">{{ t('Updated applications') }}</p>
          <p data-sync-updated-count class="mt-0.5 text-lg font-semibold tabular-nums text-ink">
            {{ syncResult.updated_count }}
          </p>
        </div>
        <div class="rounded-lg border border-line bg-surface-2/60 p-3">
          <p class="text-xs text-muted">{{ t('Unchanged') }}</p>
          <p data-sync-unchanged-count class="mt-0.5 text-lg font-semibold tabular-nums text-ink">
            {{ syncResult.unchanged_count }}
          </p>
        </div>
        <div class="rounded-lg border border-line bg-surface-2/60 p-3">
          <p class="text-xs text-muted">{{ t('Deactivated') }}</p>
          <p
            data-sync-deactivated-count
            class="mt-0.5 text-lg font-semibold tabular-nums"
            :class="syncResult.deactivated_count > 0 ? 'text-warn' : 'text-ink'"
          >
            {{ syncResult.deactivated_count }}
          </p>
        </div>
        <div class="rounded-lg border border-line bg-surface-2/60 p-3">
          <p class="text-xs text-muted">{{ t('Restored') }}</p>
          <p data-sync-restored-count class="mt-0.5 text-lg font-semibold tabular-nums text-ink">
            {{ syncResult.restored_count }}
          </p>
        </div>
        <div class="rounded-lg border border-line bg-surface-2/60 p-3">
          <p class="text-xs text-muted">{{ t('Folders created') }}</p>
          <p
            data-sync-groups-created-count
            class="mt-0.5 text-lg font-semibold tabular-nums text-ink"
          >
            {{ syncResult.groups_created_count }}
          </p>
        </div>
      </div>

      <p v-if="syncResult.out_of_scope_count" class="text-xs text-warn">
        {{
          t('{count} applications paused outside the selected folders.', {
            count: syncResult.out_of_scope_count,
          })
        }}
      </p>
      <p
        v-if="syncResult.created_count > 0 && !syncResult.source.default_enabled"
        class="rounded-lg border border-line bg-surface-2 p-3 text-xs text-muted"
      >
        {{
          t(
            'Newly discovered applications start paused. Enable them individually or by folder in the Applications list.',
          )
        }}
      </p>

      <div class="flex justify-end pt-1">
        <BaseButton variant="primary" data-sync-done @click="showSyncModal = false">
          {{ t('Done') }}
        </BaseButton>
      </div>
    </div>

    <form v-else data-run-sync-form @submit.prevent="handleRunSync">
      <fieldset :disabled="syncBusy || syncDiscoveringOrgs" class="grid min-w-0 gap-4">
        <ResourceFolderMappings
          v-if="mapFolders && syncFolders"
          v-model="syncMappings"
          :catalog="syncFolders"
          :groups="syncGroups"
          :preview="syncPreview"
        />
        <template v-else>
          <p v-if="!mapFolders && syncTarget.folder_mappings?.length" class="text-xs text-muted">
            {{
              t('This sync uses {count} saved folder mappings.', {
                count: syncTarget.folder_mappings.length,
              })
            }}
          </p>
          <template v-if="!syncContinuationToken">
            <BaseSegmented
              v-model="syncAuthMode"
              :label="t('Upstream authentication')"
              :options="syncAuthModeOptions"
            />

            <template v-if="syncAuthMode === 'access_key'">
              <BaseSelect
                v-if="syncAccessKeyOptions.length > 1 || !syncTarget.access_key_credential_id"
                v-model="syncAccessKeyCredentialId"
                :label="t('Access key credential')"
                :aria-label="t('Access key credential')"
                :options="syncAccessKeyOptions"
              />
              <p class="rounded-lg border border-line bg-surface-2 p-3 text-xs text-muted">
                {{
                  t(
                    'Signs upstream API requests in the gateway using your saved Access Key credential.',
                  )
                }}
              </p>
            </template>

            <template v-else-if="syncAuthMode === 'web_password'">
              <div class="grid gap-3 sm:grid-cols-2">
                <BaseInput
                  v-model="syncWebUsername"
                  data-sync-web-username
                  :label="t('Username')"
                  placeholder="admin"
                  required
                />
                <BaseInput
                  v-model="syncWebPassword"
                  data-sync-web-password
                  :label="t('Password')"
                  type="password"
                  placeholder="••••••••••••"
                  required
                />
              </div>

              <div
                v-if="syncMfaRequired"
                data-sync-mfa-section
                class="space-y-3 rounded-lg border border-warn/35 bg-warn/8 p-3"
              >
                <p class="text-xs font-medium text-ink">
                  {{
                    t(
                      'Upstream requires MFA verification. Enter a one-time password or use your bound TOTP credential.',
                    )
                  }}
                </p>
                <label
                  v-if="syncTarget.totp_credential_id"
                  class="flex items-center gap-2 text-sm text-ink"
                >
                  <input v-model="syncUseBoundTotp" data-sync-use-bound-totp type="checkbox" />
                  {{ t('Use bound TOTP credential') }}
                </label>
                <BaseInput
                  v-if="!syncUseBoundTotp"
                  v-model="syncOtpCode"
                  data-sync-otp-code
                  :label="t('One-time password (OTP)')"
                  placeholder="123456"
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  required
                />
              </div>

              <p class="text-xs text-muted">
                {{
                  t(
                    'Used once for this synchronization run only. Passwords, OTP codes, and session cookies are never stored.',
                  )
                }}
              </p>
            </template>

            <template v-else-if="syncAuthMode === 'bearer_token'">
              <BaseInput
                v-model="syncBearerToken"
                data-sync-bearer-token
                :label="t('Bearer token')"
                type="password"
                placeholder="eyJ..."
                :hint="t('Used once for this synchronization run only and never persisted.')"
                required
              />
            </template>
          </template>

          <div
            v-if="syncOrganizations.length > 0"
            data-sync-org-picker
            class="space-y-2 rounded-xl border border-line bg-surface-2/40 p-3"
          >
            <p class="text-xs font-semibold text-ink">{{ t('Select organization') }}</p>
            <div class="grid gap-1.5">
              <label
                v-for="org in syncOrganizations"
                :key="org.id"
                :data-sync-org-option="org.id"
                class="flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition"
                :class="
                  syncSelectedOrgId === org.id
                    ? 'border-accent bg-accent-dim/40 font-semibold text-ink'
                    : 'border-line bg-surface-1 text-ink hover:bg-surface-2'
                "
              >
                <span class="flex items-center gap-2">
                  <input
                    v-model="syncSelectedOrgId"
                    type="radio"
                    name="sync-organization"
                    :value="org.id"
                  />
                  <span>{{ org.name }}</span>
                </span>
                <code class="font-mono text-[11px] text-muted">{{ org.id }}</code>
              </label>
            </div>
          </div>
        </template>

        <p v-if="syncError" role="alert" class="text-xs text-danger">{{ t(syncError) }}</p>

        <div class="flex flex-wrap items-center justify-between gap-2 pt-1">
          <BaseButton
            v-if="!syncFolders && !syncContinuationToken"
            type="button"
            size="sm"
            variant="ghost"
            data-fetch-sync-organizations
            :loading="syncDiscoveringOrgs"
            @click="handleDiscoverSyncOrganizations"
          >
            {{ t('Fetch organizations') }}
          </BaseButton>
          <div class="ml-auto flex flex-wrap items-center justify-end gap-2">
            <BaseButton type="button" variant="ghost" @click="showSyncModal = false">
              {{ t('Cancel') }}
            </BaseButton>
            <BaseButton type="submit" variant="primary" data-run-sync-submit :loading="syncBusy">
              {{ syncAction }}
            </BaseButton>
          </div>
        </div>
      </fieldset>
    </form>
  </BaseModal>

  <!-- DELETE TWO-CHOICE CONFIRMATION DIALOG -->
  <BaseModal
    v-if="deleteTarget && showDeleteModal"
    v-model="showDeleteModal"
    :title="t('Delete sync source: {name}', { name: deleteTarget.name })"
    size="md"
    :dismissible="!deleteBusy"
  >
    <div class="space-y-3">
      <p class="text-sm text-ink">
        {{ t('Choose how to handle applications synchronized from this source:') }}
      </p>

      <div class="grid gap-2.5">
        <label
          data-delete-mode="detach"
          class="flex cursor-pointer items-start gap-2.5 rounded-xl border p-3 text-xs transition"
          :class="
            deleteMode === 'detach'
              ? 'border-accent bg-accent-dim/30'
              : 'border-line bg-surface-1 hover:bg-surface-2'
          "
        >
          <input
            v-model="deleteMode"
            type="radio"
            name="delete-sync-mode"
            value="detach"
            class="mt-0.5"
          />
          <span>
            <strong class="block text-sm font-semibold text-ink">{{
              t('Detach and keep applications')
            }}</strong>
            <span class="mt-0.5 block text-muted">
              {{
                t(
                  'Removes only the sync source. All {count} synced SSH applications, folders, and shared space grants remain as standalone applications.',
                  { count: deleteTarget.synced_application_count },
                )
              }}
            </span>
          </span>
        </label>

        <label
          data-delete-mode="delete_applications"
          class="flex cursor-pointer items-start gap-2.5 rounded-xl border p-3 text-xs transition"
          :class="
            deleteMode === 'delete_applications'
              ? 'border-danger bg-danger/10'
              : 'border-line bg-surface-1 hover:bg-surface-2'
          "
        >
          <input
            v-model="deleteMode"
            type="radio"
            name="delete-sync-mode"
            value="delete_applications"
            class="mt-0.5"
          />
          <span>
            <strong class="block text-sm font-semibold text-danger">{{
              t('Delete source and synced applications')
            }}</strong>
            <span class="mt-0.5 block text-muted">
              {{
                t(
                  'Permanently deletes this sync source and all {count} synced applications, revokes their shares, and disconnects active sessions immediately.',
                  { count: deleteTarget.synced_application_count },
                )
              }}
            </span>
          </span>
        </label>
      </div>

      <p v-if="deleteError" role="alert" class="text-xs text-danger">{{ t(deleteError) }}</p>

      <div class="flex justify-end gap-2 pt-2">
        <BaseButton
          type="button"
          variant="ghost"
          :disabled="deleteBusy"
          @click="showDeleteModal = false"
        >
          {{ t('Cancel') }}
        </BaseButton>
        <BaseButton
          type="button"
          :variant="deleteMode === 'delete_applications' ? 'danger' : 'primary'"
          data-confirm-delete-sync-source
          :loading="deleteBusy"
          @click="handleConfirmDelete"
        >
          {{
            t(
              deleteMode === 'delete_applications'
                ? 'Delete source and applications'
                : 'Detach and delete source',
            )
          }}
        </BaseButton>
      </div>
    </div>
  </BaseModal>
</template>
