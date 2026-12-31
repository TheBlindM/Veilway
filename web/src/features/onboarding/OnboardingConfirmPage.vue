<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCheckbox from '../../components/base/BaseCheckbox.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSelect, { type SelectOption } from '../../components/base/BaseSelect.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import ApplicationIcon from '../applications/ApplicationIcon.vue'
import {
  api,
  ApiError,
  describeApiError,
  type CommitCredentialOverride,
  type CommitOnboardingItemInput,
  type OnboardingBatchDetailResponse,
  type OnboardingBatchRecord,
  type OnboardingStagedCredentialSummary,
  type OnboardingStagedItem,
} from '../../lib/api'
import { clientLabel } from '../../lib/audit-display'
import { formatDateTime, t } from '../../lib/i18n'

const CUSTOM_GROUP_VALUE = '__veilway_custom_group__'

const props = defineProps<{ id: string }>()
const router = useRouter()

const loading = ref(false)
const submitting = ref(false)
const error = ref('')
const detail = ref<OnboardingBatchDetailResponse | null>(null)
const committedBatch = ref<OnboardingBatchRecord | null>(null)
const filterTab = ref<'all' | 'selected' | 'skipped'>('all')
const skippedExpanded = ref(false)
const nowEpochSeconds = ref(Math.floor(Date.now() / 1000))

let clockTimer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  clockTimer = setInterval(() => {
    nowEpochSeconds.value = Math.floor(Date.now() / 1000)
  }, 15_000)
})
onBeforeUnmount(() => {
  if (clockTimer) clearInterval(clockTimer)
})

interface ItemFormState {
  decision: 'import' | 'skip' | 'update_existing'
  name: string
  groupSelect: string
  customGroupMode: boolean
  customGroupName: string
  editEndpoint: boolean
  host: string
  port: number
  user: string
  credentialChoice: string
  manualKind: 'password' | 'keypair'
  manualPassword: string
  manualPrivateKey: string
  manualPassphrase: string
  clearLoopbackProxy: boolean
  customProxyUrl: string
}

interface CredFormState {
  name: string
  forceReusable: boolean
  passphrase: string
}

const itemForms = reactive<Record<string, ItemFormState>>({})
const credForms = reactive<Record<string, CredFormState>>({})

const activeBatch = computed(() => committedBatch.value ?? detail.value?.batch ?? null)

const effectiveStatus = computed(() => {
  const b = activeBatch.value
  if (!b) return null
  if (b.status === 'pending' && nowEpochSeconds.value >= b.expires_at) {
    return 'expired'
  }
  return b.status
})

const remainingMinutes = computed(() => {
  if (!activeBatch.value) return 0
  return Math.max(0, Math.ceil((activeBatch.value.expires_at - nowEpochSeconds.value) / 60))
})

watch(effectiveStatus, (next, prev) => {
  if (prev === 'pending' && next === 'expired') {
    error.value = ''
    window.dispatchEvent(new CustomEvent('veilway:onboarding-updated'))
  }
})

const credByTag = computed(() => {
  const map = new Map<string, OnboardingStagedCredentialSummary>()
  for (const c of detail.value?.batch.credentials ?? []) {
    map.set(c.cred_tag, c)
  }
  return map
})

const defaultSshKeys = computed(() =>
  (detail.value?.batch.credentials ?? []).filter((c) => c.is_default_ssh_key && c.has_secret),
)

const knownGroupNames = computed(() => {
  const names = new Set<string>()
  for (const g of detail.value?.groups ?? []) {
    const label = (g.path || g.name).trim()
    if (label) names.add(label)
  }
  for (const item of detail.value?.batch.items ?? []) {
    if (item.suggested_group?.trim()) names.add(item.suggested_group.trim())
    if (item.source_group?.trim()) names.add(item.source_group.trim())
  }
  for (const f of Object.values(itemForms)) {
    if (f.customGroupName.trim()) names.add(f.customGroupName.trim())
  }
  return [...names].sort((a, b) => a.localeCompare(b))
})

const groupSelectOptions = computed<SelectOption[]>(() => [
  { value: '', label: t('Ungrouped') },
  ...knownGroupNames.value.map((name) => ({ value: name, label: name })),
  { value: CUSTOM_GROUP_VALUE, label: `+ ${t('New group…')}` },
])

function effectiveGroupName(form: ItemFormState): string {
  return form.customGroupMode ? form.customGroupName.trim() : form.groupSelect.trim()
}

function onGroupSelectChange(itemId: string, val: string) {
  const form = itemForms[itemId]
  if (!form) return
  if (val === CUSTOM_GROUP_VALUE) {
    form.customGroupMode = true
    form.groupSelect = ''
  } else {
    form.customGroupMode = false
    form.groupSelect = val
  }
}

const selectedItems = computed(() =>
  (detail.value?.batch.items ?? []).filter((i) => itemForms[i.item_id]?.decision !== 'skip'),
)

const skippedItems = computed(() =>
  (detail.value?.batch.items ?? []).filter((i) => itemForms[i.item_id]?.decision === 'skip'),
)

const terminalDisplayItems = computed(() => {
  const items = activeBatch.value?.items ?? []
  const conflicts = detail.value?.existing_conflicts ?? {}
  return [...items].sort(
    (a, b) => Number(Boolean(conflicts[a.item_id])) - Number(Boolean(conflicts[b.item_id])),
  )
})

const skippedPreviewNames = computed(() => {
  const names = skippedItems.value.slice(0, 3).map((item) => {
    const conflict = detail.value?.existing_conflicts[item.item_id]
    return conflict?.application_name || item.suggested_name || item.source_name
  })
  return names.join('、')
})

const activeTagCounts = computed(() => {
  const counts: Record<string, number> = {}
  const b = detail.value?.batch
  if (!b) return counts
  for (const item of b.items) {
    const f = itemForms[item.item_id]
    if (!f || f.decision === 'skip') continue
    if (f.credentialChoice.startsWith('staged:')) {
      const tag = f.credentialChoice.slice(7)
      counts[tag] = (counts[tag] ?? 0) + 1
    }
    if (!f.clearLoopbackProxy && item.proxy?.cred_tag) {
      counts[item.proxy.cred_tag] = (counts[item.proxy.cred_tag] ?? 0) + 1
    }
    for (const hop of item.jump_hosts ?? []) {
      if (hop.cred_tag) counts[hop.cred_tag] = (counts[hop.cred_tag] ?? 0) + 1
    }
  }
  return counts
})

const highlightedCredentials = computed(() => {
  const b = detail.value?.batch
  if (!b) return []
  return b.credentials.filter((c) => {
    const count = activeTagCounts.value[c.cred_tag] ?? 0
    return count > 0 && (count >= 2 || c.source_named || c.needs_passphrase)
  })
})

function sourceBadgeLabel(source: string): string {
  switch (source) {
    case 'tshell':
      return 'T-Shell'
    case 'termius':
      return 'Termius'
    case 'openssh':
      return 'OpenSSH'
    case 'tabby':
      return 'Tabby'
    case 'finalshell':
      return 'FinalShell'
    case 'windterm':
      return 'WindTerm'
    default:
      return source
  }
}

function decisionOptionsFor(item: OnboardingStagedItem): SelectOption[] {
  const conflict = detail.value?.existing_conflicts[item.item_id]
  if (conflict) {
    return [
      { value: 'skip', label: t('Already exists · Skip') },
      { value: 'update_existing', label: t('Update existing credential') },
      { value: 'import', label: t('Import as new copy') },
    ]
  }
  return [
    { value: 'import', label: t('Confirm & import') },
    { value: 'skip', label: t('Skip') },
  ]
}

function credentialOptionsFor(item: OnboardingStagedItem): SelectOption[] {
  const options: SelectOption[] = []
  const seenTags = new Set<string>()
  if (item.cred_tag) {
    const c = credByTag.value.get(item.cred_tag)
    if (c?.has_secret) {
      seenTags.add(c.cred_tag)
      const kindTag = c.kind === 'keypair' ? t('Private key') : t('Password')
      options.push({
        value: `staged:${c.cred_tag}`,
        label: c.label
          ? `${t('Staged credential')} · ${c.label}`
          : `${t('Staged credential')} · ${kindTag}`,
        tag: kindTag,
      })
    }
  }
  for (const dk of defaultSshKeys.value) {
    if (seenTags.has(dk.cred_tag)) continue
    seenTags.add(dk.cred_tag)
    options.push({
      value: `staged:${dk.cred_tag}`,
      label: `${t('Local default key')} · ${dk.label || dk.cred_tag}`,
      tag: t('Private key'),
    })
  }
  for (const rc of detail.value?.reusable_credentials ?? []) {
    options.push({
      value: `existing:cred_${rc.id}`,
      label: rc.name,
      tag: t('Existing credential'),
      description: rc.kind === 'keypair' ? t('SSH Keypair') : t('SSH Password'),
    })
  }
  options.push({
    value: 'manual',
    label: t('Enter secret manually…'),
  })
  return options
}

const manualKindOptions = computed(() => [
  { value: 'password', label: t('Password') },
  { value: 'keypair', label: t('Private key (PEM)') },
])

function initForms(res: OnboardingBatchDetailResponse) {
  for (const key of Object.keys(itemForms)) delete itemForms[key]
  for (const key of Object.keys(credForms)) delete credForms[key]

  for (const cred of res.batch.credentials) {
    credForms[cred.cred_tag] = {
      name: cred.suggested_name || cred.label || '',
      forceReusable: cred.source_named,
      passphrase: '',
    }
  }

  let activeInitial = 0
  let skippedInitial = 0
  for (const item of res.batch.items) {
    const conflict = res.existing_conflicts[item.item_id]
    const stagedCred = item.cred_tag
      ? res.batch.credentials.find((c) => c.cred_tag === item.cred_tag)
      : undefined
    const hasStagedSecret = Boolean(stagedCred?.has_secret)
    const hasLoopbackWarn = Boolean(item.route_warnings?.includes('loopback_proxy'))
    const initialGroup = (item.suggested_group || item.source_group || '').trim()
    const decision = conflict ? 'skip' : 'import'
    if (decision === 'skip') skippedInitial++
    else activeInitial++

    itemForms[item.item_id] = {
      decision,
      name: item.suggested_name || item.source_name || item.host,
      groupSelect: initialGroup,
      customGroupMode: false,
      customGroupName: '',
      editEndpoint: false,
      host: item.host,
      port: item.port,
      user: item.user,
      credentialChoice: item.cred_tag && hasStagedSecret ? `staged:${item.cred_tag}` : 'manual',
      manualKind: item.authentication === 'private_key' ? 'keypair' : 'password',
      manualPassword: '',
      manualPrivateKey: '',
      manualPassphrase: '',
      clearLoopbackProxy: hasLoopbackWarn,
      customProxyUrl: item.proxy?.url || '',
    }
  }

  filterTab.value = 'all'
  skippedExpanded.value = activeInitial === 0 || skippedInitial <= 3
}

async function loadBatch() {
  loading.value = true
  error.value = ''
  committedBatch.value = null
  try {
    const res = await api.getOnboardingBatch(props.id)
    detail.value = res
    if (res.batch.status === 'committed') {
      committedBatch.value = res.batch
    } else {
      initForms(res)
    }
  } catch (cause) {
    error.value = describeApiError(cause, 'Unable to load this onboarding batch.')
  } finally {
    loading.value = false
  }
}

watch(
  () => props.id,
  () => void loadBatch(),
  { immediate: true },
)

function selectAllNew() {
  if (!detail.value) return
  for (const item of detail.value.batch.items) {
    const conflict = detail.value.existing_conflicts[item.item_id]
    if (itemForms[item.item_id]) {
      itemForms[item.item_id]!.decision = conflict ? 'skip' : 'import'
    }
  }
}

function skipAll() {
  if (!detail.value) return
  for (const item of detail.value.batch.items) {
    if (itemForms[item.item_id]) itemForms[item.item_id]!.decision = 'skip'
  }
  skippedExpanded.value = true
}

async function confirmBatch() {
  if (!detail.value || submitting.value) return
  submitting.value = true
  error.value = ''
  try {
    const items: CommitOnboardingItemInput[] = detail.value.batch.items.map((item) => {
      const f = itemForms[item.item_id]!
      const groupName = effectiveGroupName(f)
      const group = detail.value?.groups.find((g) => (g.path || g.name) === groupName)
      const entry: CommitOnboardingItemInput = {
        item_id: item.item_id,
        decision: f.decision,
        name: f.name.trim() || item.suggested_name,
        ...(group ? { group_id: group.id } : { group_name: groupName }),
        host: f.host.trim() || item.host,
        port: Number(f.port) || item.port,
        user: f.user.trim() || item.user,
      }
      if (item.proxy) {
        if (f.clearLoopbackProxy) {
          entry.proxy_url = ''
        } else if (f.customProxyUrl.trim() !== item.proxy.url) {
          entry.proxy_url = f.customProxyUrl.trim()
        }
      }
      if (f.credentialChoice.startsWith('staged:')) {
        entry.credential_mode = 'staged'
        entry.cred_tag = f.credentialChoice.slice(7)
      } else if (f.credentialChoice.startsWith('existing:')) {
        entry.credential_mode = 'existing'
        entry.existing_credential_ref = f.credentialChoice.slice(9)
      } else {
        entry.credential_mode = 'manual'
        if (f.manualKind === 'password' && f.manualPassword) {
          entry.authentication = 'password'
          entry.manual_credential = {
            type: 'password',
            username: f.user.trim() || item.user,
            password: f.manualPassword,
          }
        } else if (f.manualKind === 'keypair' && f.manualPrivateKey.trim()) {
          entry.authentication = 'private_key'
          entry.manual_credential = {
            type: 'keypair',
            private_key: f.manualPrivateKey.trim() + '\n',
            ...(f.manualPassphrase ? { passphrase: f.manualPassphrase } : {}),
          }
        }
      }
      return entry
    })

    const credentials: Record<string, CommitCredentialOverride> = {}
    for (const [tag, cf] of Object.entries(credForms)) {
      const ov: CommitCredentialOverride = {}
      if (cf.name.trim()) ov.name = cf.name.trim()
      if (cf.forceReusable) ov.force_reusable = true
      if (cf.passphrase) ov.passphrase = cf.passphrase
      if (Object.keys(ov).length > 0) credentials[tag] = ov
    }

    const updated = await api.commitOnboardingBatch(props.id, { items, credentials })
    detail.value.batch = updated
    committedBatch.value = updated
    window.dispatchEvent(new CustomEvent('veilway:onboarding-updated'))
  } catch (cause) {
    if (cause instanceof ApiError && cause.status === 409) {
      await loadBatch()
      window.dispatchEvent(new CustomEvent('veilway:onboarding-updated'))
      if (effectiveStatus.value !== 'pending') return
    }
    error.value = describeApiError(cause, 'Unable to confirm this onboarding batch.')
  } finally {
    submitting.value = false
  }
}

async function discardBatch() {
  if (!detail.value || submitting.value) return
  submitting.value = true
  error.value = ''
  try {
    const updated = await api.discardOnboardingBatch(props.id)
    detail.value.batch = updated
    window.dispatchEvent(new CustomEvent('veilway:onboarding-updated'))
  } catch (cause) {
    if (cause instanceof ApiError && cause.status === 409) {
      await loadBatch()
      window.dispatchEvent(new CustomEvent('veilway:onboarding-updated'))
      if (effectiveStatus.value !== 'pending') return
    }
    error.value = describeApiError(cause, 'Unable to discard this onboarding batch.')
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <div class="page-container max-w-5xl pb-24">
    <BasePageHeader
      :title="t('SSH onboarding confirmation')"
      :description="
        t(
          'Review candidate SSH servers staged from your paired device. Secrets are encrypted in the gateway and never exposed to your Coding Agent.',
        )
      "
    >
      <template #actions>
        <RouterLink to="/applications" class="console-action-link">
          {{ t('Go to Applications') }}
        </RouterLink>
      </template>
    </BasePageHeader>

    <p v-if="loading" class="text-sm text-muted">{{ t('Loading onboarding batch…') }}</p>
    <BaseFeedback v-if="error" tone="danger" class="mb-5">{{ t(error) }}</BaseFeedback>

    <template v-if="activeBatch">
      <!-- Compact Architectural Provenance Strip -->
      <section
        class="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface-1 px-4 py-3 shadow-[var(--shadow-card)]"
      >
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
          <span class="inline-flex items-center gap-1.5 font-semibold text-ink">
            <BaseIcon name="monitor" :size="15" class="text-muted" />
            {{ activeBatch.device_name }}
          </span>
          <span class="text-line-strong" aria-hidden="true">/</span>
          <span class="inline-flex items-center gap-1.5 text-subtle-ink">
            <BaseIcon name="terminal" :size="15" class="text-muted" />
            {{ clientLabel(activeBatch.client_type) || activeBatch.client_type }}
          </span>
          <span class="text-line-strong" aria-hidden="true">/</span>
          <span class="inline-flex items-center gap-1.5 text-subtle-ink">
            <BaseIcon name="lock" :size="14" class="text-muted" />
            {{ t('Personal scope') }}
          </span>
        </div>

        <div class="flex items-center gap-2 text-xs">
          <template v-if="effectiveStatus === 'pending'">
            <BaseTag :tone="remainingMinutes <= 5 ? 'warning' : 'neutral'">
              {{ t('Expires in {minutes} min', { minutes: remainingMinutes }) }}
            </BaseTag>
            <span class="hidden text-muted sm:inline">
              · {{ formatDateTime(new Date(activeBatch.expires_at * 1000).toISOString()) }}
            </span>
          </template>
          <BaseTag v-else-if="effectiveStatus === 'committed'" tone="success">
            {{ t('Confirmed') }}
          </BaseTag>
          <template v-else-if="effectiveStatus === 'expired'">
            <BaseTag tone="warning">
              {{ t('Expired') }}
            </BaseTag>
            <span class="hidden text-muted sm:inline">
              · {{ formatDateTime(new Date(activeBatch.expires_at * 1000).toISOString()) }}
            </span>
          </template>
          <BaseTag v-else tone="warning">
            {{ t('Discarded') }}
          </BaseTag>
        </div>
      </section>

      <!-- Terminal state: Committed outcomes -->
      <section
        v-if="effectiveStatus === 'committed'"
        class="rounded-xl border border-line bg-surface-1 p-6 shadow-[var(--shadow-card)]"
      >
        <BaseFeedback tone="success" class="mb-5">
          {{
            t(
              'Onboarding batch confirmed. Verified servers are active; unreachable or host-key mismatched servers were saved as Application Drafts.',
            )
          }}
        </BaseFeedback>

        <div class="divide-y divide-line rounded-xl border border-line bg-surface-1">
          <div v-for="outcome in activeBatch.outcomes" :key="outcome.item_id" class="p-4 text-sm">
            <div class="flex flex-wrap items-center justify-between gap-3">
              <div class="flex min-w-0 items-center gap-3">
                <ApplicationIcon type-id="ssh-tunnel" compact />
                <span class="truncate font-semibold text-ink">{{ outcome.name }}</span>
              </div>

              <BaseTag
                v-if="outcome.action === 'created_active' || outcome.action === 'updated_active'"
                tone="success"
              >
                {{ t('Active') }}
                <template v-if="outcome.host_key_status === 'verified_known_hosts'">
                  · {{ t('Verified via local known_hosts') }}
                </template>
              </BaseTag>
              <BaseTag v-else-if="outcome.host_key_status === 'mismatch_blocked'" tone="danger">
                {{ t('Draft · Host key mismatch blocked') }}
              </BaseTag>
              <BaseTag v-else-if="outcome.action === 'skipped'" tone="neutral" :dot="false">
                {{ t('Skipped') }}
              </BaseTag>
              <BaseTag v-else tone="warning">
                {{ t('Saved as Application Draft') }}
              </BaseTag>
            </div>

            <!-- Side-by-side host key mismatch alert -->
            <div
              v-if="outcome.host_key_status === 'mismatch_blocked'"
              class="mt-3 rounded-lg border border-danger/35 bg-danger/5 p-3.5 text-xs"
            >
              <p class="font-semibold text-danger">
                {{
                  t(
                    'Server presented a different host key than your local known_hosts. Agent access remains disabled until you verify and update host trust.',
                  )
                }}
              </p>
              <div class="mt-2 grid gap-1 font-mono">
                <div>
                  <span class="text-muted">{{ t('Local known_hosts:') }}</span>
                  <span class="ml-2 break-all text-danger">{{
                    (outcome.expected_fingerprints || []).join(', ')
                  }}</span>
                </div>
                <div v-if="outcome.observed_fingerprint">
                  <span class="text-muted">{{ t('Gateway observed:') }}</span>
                  <span class="ml-2 break-all text-ink">{{ outcome.observed_fingerprint }}</span>
                </div>
              </div>
            </div>

            <p v-else-if="outcome.message" class="mt-1.5 pl-9 text-xs text-muted">
              {{ outcome.message }}
            </p>
          </div>
        </div>

        <div class="mt-6 flex gap-3">
          <BaseButton @click="router.push('/applications')">{{
            t('View Applications')
          }}</BaseButton>
        </div>
      </section>

      <!-- Terminal state: Discarded or Expired -->
      <section
        v-else-if="effectiveStatus === 'discarded' || effectiveStatus === 'expired'"
        class="rounded-xl border border-line bg-surface-1 p-6 shadow-[var(--shadow-card)]"
      >
        <BaseFeedback tone="warning">
          {{
            t(
              effectiveStatus === 'discarded'
                ? 'This onboarding batch was discarded and its temporary secrets were erased.'
                : 'This onboarding batch expired after 30 minutes and its temporary encrypted secrets were automatically erased. Ask your Coding Agent to stage SSH onboarding again for a fresh confirmation link.',
            )
          }}
        </BaseFeedback>

        <div v-if="terminalDisplayItems.length > 0" class="mt-5">
          <h2 class="mb-2.5 text-xs font-semibold text-subtle-ink">
            {{
              t('Candidate servers in this batch ({count})', { count: terminalDisplayItems.length })
            }}
          </h2>
          <div class="divide-y divide-line rounded-xl border border-line bg-surface-0">
            <div
              v-for="item in terminalDisplayItems"
              :key="item.item_id"
              class="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
            >
              <div class="flex min-w-0 flex-1 items-center gap-3">
                <ApplicationIcon type-id="ssh-tunnel" compact class="opacity-75" />
                <div class="flex min-w-0 flex-wrap items-center gap-2">
                  <span class="truncate font-medium text-ink">
                    {{ item.suggested_name || item.source_name }}
                  </span>
                  <span
                    class="rounded border border-line bg-surface-1 px-1.5 py-0.5 text-xs text-muted"
                  >
                    {{ sourceBadgeLabel(item.source) }}
                  </span>
                  <code class="truncate font-mono text-xs text-muted">
                    {{ item.user }}@{{ item.host }}:{{ item.port }}
                  </code>
                </div>
              </div>
              <BaseTag v-if="detail?.existing_conflicts[item.item_id]" tone="neutral" :dot="false">
                {{ t('Already exists · Skip') }}
              </BaseTag>
            </div>
          </div>
        </div>

        <div class="mt-5 flex gap-3">
          <BaseButton variant="secondary" @click="router.push('/applications')">
            {{ t('Go to Applications') }}
          </BaseButton>
        </div>
      </section>

      <!-- Interactive Confirmation Form (Pending) -->
      <template v-else-if="detail">
        <!-- Shared / passphrase-needing credentials card -->
        <section
          v-if="highlightedCredentials.length"
          class="mb-6 rounded-xl border border-line bg-surface-1 p-5 shadow-[var(--shadow-card)]"
        >
          <div class="flex items-center gap-2">
            <BaseIcon name="key" :size="16" class="text-muted" />
            <h2 class="text-sm font-semibold text-ink">
              {{ t('Shared & encrypted credentials in this batch') }}
            </h2>
          </div>
          <p class="mt-1 text-xs text-muted">
            {{
              t(
                'Credentials shared across multiple hosts or jump hops are saved as reusable Credentials; single-host secrets stay inline.',
              )
            }}
          </p>
          <div class="mt-4 grid gap-3">
            <div
              v-for="cred in highlightedCredentials"
              :key="cred.cred_tag"
              class="grid gap-4 rounded-lg border border-line bg-surface-0 p-4 sm:grid-cols-2"
            >
              <div>
                <div class="mb-2 flex items-center gap-2 text-xs font-semibold text-ink">
                  <span>{{ cred.kind === 'keypair' ? t('SSH Keypair') : t('SSH Password') }}</span>
                  <span
                    class="rounded-md border border-line bg-surface-1 px-2 py-0.5 font-normal text-muted"
                  >
                    {{
                      t('Used by {count} slots', {
                        count: activeTagCounts[cred.cred_tag] || 1,
                      })
                    }}
                  </span>
                </div>
                <BaseInput
                  v-if="(activeTagCounts[cred.cred_tag] || 0) >= 2 || cred.source_named"
                  v-model="credForms[cred.cred_tag]!.name"
                  :label="t('Reusable credential name')"
                  maxlength="80"
                  :placeholder="t('e.g. Corporate SSH Key')"
                />
              </div>
              <div v-if="cred.needs_passphrase">
                <BaseInput
                  v-model="credForms[cred.cred_tag]!.passphrase"
                  type="password"
                  revealable
                  autocomplete="off"
                  :label="t('Encrypted private key passphrase required')"
                  :placeholder="t('Enter key passphrase once for all linked hosts')"
                />
              </div>
            </div>
          </div>
        </section>

        <!-- Filter Tabs & Bulk Action Toolbar -->
        <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div
            class="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-2/70 p-1"
            role="tablist"
            :aria-label="t('Filter candidate servers')"
          >
            <button
              type="button"
              role="tab"
              :aria-selected="filterTab === 'all'"
              class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition"
              :class="
                filterTab === 'all'
                  ? 'bg-surface-1 text-ink shadow-xs'
                  : 'text-muted hover:text-ink'
              "
              @click="filterTab = 'all'"
            >
              <span>{{ t('All') }}</span>
              <span
                class="rounded-full px-1.5 py-0.5 font-mono text-[11px] leading-none"
                :class="
                  filterTab === 'all' ? 'bg-surface-2 text-ink' : 'bg-surface-1/80 text-muted'
                "
                >{{ detail.batch.items.length }}</span
              >
            </button>
            <button
              type="button"
              role="tab"
              :aria-selected="filterTab === 'selected'"
              class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition"
              :class="
                filterTab === 'selected'
                  ? 'bg-surface-1 text-ink shadow-xs'
                  : 'text-muted hover:text-ink'
              "
              @click="filterTab = 'selected'"
            >
              <span>{{ t('To import') }}</span>
              <span
                class="rounded-full px-1.5 py-0.5 font-mono text-[11px] leading-none"
                :class="
                  filterTab === 'selected' ? 'bg-surface-2 text-ink' : 'bg-surface-1/80 text-muted'
                "
                >{{ selectedItems.length }}</span
              >
            </button>
            <button
              v-if="skippedItems.length > 0"
              type="button"
              role="tab"
              :aria-selected="filterTab === 'skipped'"
              class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition"
              :class="
                filterTab === 'skipped'
                  ? 'bg-surface-1 text-ink shadow-xs'
                  : 'text-muted hover:text-ink'
              "
              @click="filterTab = 'skipped'"
            >
              <span>{{ t('Skipped') }}</span>
              <span
                class="rounded-full px-1.5 py-0.5 font-mono text-[11px] leading-none"
                :class="
                  filterTab === 'skipped' ? 'bg-surface-2 text-ink' : 'bg-surface-1/80 text-muted'
                "
                >{{ skippedItems.length }}</span
              >
            </button>
          </div>

          <div class="flex items-center gap-2">
            <BaseButton variant="secondary" size="sm" :disabled="submitting" @click="selectAllNew">
              {{ t('Select all new') }}
            </BaseButton>
            <BaseButton variant="ghost" size="sm" :disabled="submitting" @click="skipAll">
              {{ t('Skip all') }}
            </BaseButton>
          </div>
        </div>

        <!-- Primary Section: Selected / Active Candidates (Always promoted to top!) -->
        <div v-if="filterTab !== 'skipped' && selectedItems.length > 0" class="grid gap-3.5">
          <article
            v-for="item in selectedItems"
            :key="item.item_id"
            class="rounded-xl border border-line bg-surface-1 p-5 shadow-[var(--shadow-card)] transition-colors hover:border-line-strong"
          >
            <!-- Card Header -->
            <div class="flex flex-wrap items-start justify-between gap-4">
              <div class="flex min-w-0 flex-1 items-start gap-3.5">
                <ApplicationIcon type-id="ssh-tunnel" />
                <div class="min-w-0 flex-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <h3 class="truncate text-sm font-semibold text-ink">
                      {{ itemForms[item.item_id]?.name || item.suggested_name }}
                    </h3>
                    <span
                      class="rounded-md border border-line bg-surface-2 px-2 py-0.5 text-xs font-medium text-subtle-ink"
                    >
                      {{ sourceBadgeLabel(item.source) }}
                    </span>
                    <BaseTag v-if="item.known_host_fingerprints?.length" tone="success">
                      {{ t('Local known_hosts pin') }}
                    </BaseTag>
                    <span
                      v-if="item.jump_hosts?.length"
                      class="rounded-md border border-line bg-surface-0 px-2 py-0.5 text-xs text-muted"
                    >
                      {{ t('{count} SSH jump(s)', { count: item.jump_hosts.length }) }}
                    </span>
                  </div>

                  <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
                    <code class="font-mono text-xs text-muted">
                      {{ itemForms[item.item_id]?.user }}@{{ itemForms[item.item_id]?.host }}:{{
                        itemForms[item.item_id]?.port
                      }}
                    </code>
                    <button
                      type="button"
                      class="inline-flex items-center gap-1 text-xs font-medium text-accent transition hover:text-accent-hover"
                      @click="
                        itemForms[item.item_id]!.editEndpoint =
                          !itemForms[item.item_id]!.editEndpoint
                      "
                    >
                      <BaseIcon name="settings" :size="13" />
                      {{
                        itemForms[item.item_id]?.editEndpoint
                          ? t('Hide connection endpoint')
                          : t('Edit host / port / user')
                      }}
                    </button>
                  </div>

                  <p
                    v-if="detail.existing_conflicts[item.item_id]"
                    class="mt-1.5 text-xs text-warn"
                  >
                    {{
                      t('Matches existing application "{name}" in your Personal scope.', {
                        name: detail.existing_conflicts[item.item_id]!.application_name,
                      })
                    }}
                  </p>
                </div>
              </div>

              <div class="w-44 shrink-0">
                <BaseSelect
                  v-model="itemForms[item.item_id]!.decision"
                  compact
                  :disabled="submitting"
                  :aria-label="t('Action for {name}', { name: item.suggested_name })"
                  :options="decisionOptionsFor(item)"
                />
              </div>
            </div>

            <!-- Inline Endpoint Editor (Expanded on click) -->
            <div
              v-if="itemForms[item.item_id]?.editEndpoint"
              class="mt-4 grid gap-3 rounded-lg border border-line bg-surface-0 p-3.5 sm:grid-cols-3"
            >
              <BaseInput
                v-model="itemForms[item.item_id]!.host"
                :label="t('Host')"
                :disabled="submitting"
                placeholder="192.168.1.10"
              />
              <BaseInput
                v-model="itemForms[item.item_id]!.port"
                type="number"
                min="1"
                max="65535"
                :label="t('Port')"
                :disabled="submitting"
              />
              <BaseInput
                v-model="itemForms[item.item_id]!.user"
                :label="t('SSH user')"
                :disabled="submitting"
                placeholder="root"
              />
            </div>

            <!-- Main 3-Column Configuration Grid (Design System BaseInput + BaseSelect) -->
            <div class="mt-4 grid gap-4 border-t border-line pt-4 sm:grid-cols-3">
              <BaseInput
                v-model="itemForms[item.item_id]!.name"
                :label="t('Application name')"
                maxlength="80"
                :disabled="submitting || itemForms[item.item_id]!.decision === 'update_existing'"
              />

              <!-- Group Selector (Clean BaseSelect + optional inline New Group input — zero browser datalist arrow!) -->
              <div v-if="!itemForms[item.item_id]!.customGroupMode" class="min-w-0">
                <BaseSelect
                  :model-value="itemForms[item.item_id]!.groupSelect"
                  :label="t('Group (optional)')"
                  :options="groupSelectOptions"
                  :disabled="submitting"
                  :searchable="knownGroupNames.length > 5"
                  @update:model-value="(val) => onGroupSelectChange(item.item_id, val)"
                />
              </div>
              <div v-else class="min-w-0">
                <BaseInput
                  v-model="itemForms[item.item_id]!.customGroupName"
                  :label="t('New group name')"
                  maxlength="256"
                  :disabled="submitting"
                  :placeholder="t('Enter group name')"
                >
                  <template #label-action>
                    <button
                      type="button"
                      class="text-xs font-medium text-accent hover:text-accent-hover"
                      @click="itemForms[item.item_id]!.customGroupMode = false"
                    >
                      {{ t('Choose existing') }}
                    </button>
                  </template>
                </BaseInput>
              </div>

              <BaseSelect
                v-model="itemForms[item.item_id]!.credentialChoice"
                :label="t('Login credential')"
                :options="credentialOptionsFor(item)"
                :disabled="submitting"
                hide-trigger-tag
              />
            </div>

            <!-- Manual Secret Fallback Panel -->
            <div
              v-if="itemForms[item.item_id]!.credentialChoice === 'manual'"
              class="mt-4 grid gap-3 rounded-lg border border-line bg-surface-0 p-4"
            >
              <div class="flex flex-wrap items-end justify-between gap-3">
                <BaseSegmented
                  v-model="itemForms[item.item_id]!.manualKind"
                  :label="t('Authentication type')"
                  :options="manualKindOptions"
                  :disabled="submitting"
                />
                <span class="text-xs text-muted">
                  {{ t('Leave blank to save as an Application Draft.') }}
                </span>
              </div>
              <div v-if="itemForms[item.item_id]!.manualKind === 'password'">
                <BaseInput
                  v-model="itemForms[item.item_id]!.manualPassword"
                  type="password"
                  revealable
                  autocomplete="off"
                  :label="t('SSH Password')"
                  :placeholder="t('Enter SSH password')"
                />
              </div>
              <div v-else class="grid gap-3">
                <BaseTextarea
                  v-model="itemForms[item.item_id]!.manualPrivateKey"
                  :rows="3"
                  :label="t('Private key (PEM)')"
                  :placeholder="t('Paste OpenSSH or PEM private key')"
                />
                <BaseInput
                  v-model="itemForms[item.item_id]!.manualPassphrase"
                  type="password"
                  revealable
                  autocomplete="off"
                  :label="t('Private key passphrase (optional)')"
                />
              </div>
            </div>

            <!-- Route warnings (Loopback proxy / ProxyCommand) -->
            <div
              v-if="item.route_warnings?.includes('loopback_proxy') && item.proxy"
              class="mt-4 rounded-lg border border-warn/35 bg-warn/5 p-3.5 text-xs"
            >
              <p class="font-semibold text-warn">
                {{
                  t(
                    'Local loopback proxy detected ({url}). A containerized or remote gateway cannot dial your laptop loopback address.',
                    { url: item.proxy.url },
                  )
                }}
              </p>
              <div class="mt-2.5 grid gap-2.5">
                <BaseCheckbox
                  v-model="itemForms[item.item_id]!.clearLoopbackProxy"
                  :label="t('Strip local proxy and connect directly from gateway')"
                />
                <BaseInput
                  v-if="!itemForms[item.item_id]!.clearLoopbackProxy"
                  v-model="itemForms[item.item_id]!.customProxyUrl"
                  :label="t('Gateway-reachable proxy URL')"
                  placeholder="socks5://proxy.internal:1080"
                />
              </div>
            </div>

            <div
              v-if="item.route_warnings?.includes('unsupported_proxy_command')"
              class="mt-4 rounded-lg border border-warn/35 bg-warn/5 p-3 text-xs text-warn"
            >
              {{
                item.proxy_command_hint ||
                t(
                  'Source config uses an unsupported local ProxyCommand; gateway will dial target directly.',
                )
              }}
            </div>

            <div
              v-if="item.route_warnings?.includes('hardware_key_unexportable')"
              class="mt-4 rounded-lg border border-warn/35 bg-warn/5 p-3 text-xs text-warn"
            >
              {{
                t(
                  'Source host uses a hardware or biometric SSH key (Touch ID / Windows Hello / FIDO2) whose private key cannot be exported. Bind a Veilway credential above or save as an Application Draft.',
                )
              }}
            </div>
          </article>
        </div>

        <!-- Empty state when user filtered to "To import" and 0 items are selected -->
        <div
          v-else-if="filterTab === 'selected' && selectedItems.length === 0"
          class="rounded-xl border border-line bg-surface-1 p-8 text-center shadow-[var(--shadow-card)]"
        >
          <p class="text-sm font-semibold text-ink">
            {{ t('No SSH servers currently selected for import') }}
          </p>
          <p class="mt-1 text-xs text-muted">
            {{
              t(
                'Switch to the Skipped tab to select servers to import or update existing credentials.',
              )
            }}
          </p>
        </div>

        <!-- Secondary Section: Compact Skipped / Already-Existing Hosts -->
        <section
          v-if="filterTab !== 'selected' && skippedItems.length > 0"
          :class="filterTab === 'all' && selectedItems.length > 0 ? 'mt-5' : ''"
          class="rounded-xl border border-line bg-surface-1 shadow-[var(--shadow-card)]"
        >
          <button
            v-if="filterTab === 'all'"
            type="button"
            class="flex w-full items-center justify-between gap-3 px-4 py-3.5 text-left transition hover:bg-surface-2/50"
            :class="skippedExpanded ? 'border-b border-line rounded-t-xl' : 'rounded-xl'"
            :aria-expanded="skippedExpanded"
            @click="skippedExpanded = !skippedExpanded"
          >
            <div class="flex min-w-0 flex-wrap items-center gap-2 text-xs">
              <BaseIcon
                name="chevron"
                :size="15"
                class="text-muted transition-transform duration-150"
                :class="skippedExpanded ? 'rotate-90' : ''"
              />
              <span class="font-semibold text-subtle-ink">
                {{ t('Skipped {count} servers', { count: skippedItems.length }) }}
              </span>
              <span v-if="!skippedExpanded && skippedPreviewNames" class="truncate text-muted">
                · {{ skippedPreviewNames }}{{ skippedItems.length > 3 ? ` ${t('and more')}` : '' }}
              </span>
            </div>
            <span class="shrink-0 text-xs font-medium text-accent">
              {{ skippedExpanded ? t('Collapse') : t('Expand to review') }}
            </span>
          </button>

          <div v-if="filterTab === 'skipped' || skippedExpanded" class="divide-y divide-line">
            <div
              v-for="item in skippedItems"
              :key="item.item_id"
              class="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
            >
              <div class="flex min-w-0 flex-1 items-center gap-3">
                <ApplicationIcon type-id="ssh-tunnel" compact class="opacity-75" />
                <div class="min-w-0 flex-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="truncate font-medium text-subtle-ink">
                      {{ item.suggested_name || item.source_name }}
                    </span>
                    <span
                      class="rounded border border-line bg-surface-2 px-1.5 py-0.5 text-xs text-muted"
                    >
                      {{ sourceBadgeLabel(item.source) }}
                    </span>
                    <code class="truncate font-mono text-xs text-muted">
                      {{ item.user }}@{{ item.host }}:{{ item.port }}
                    </code>
                  </div>
                  <p
                    v-if="detail.existing_conflicts[item.item_id]"
                    class="mt-0.5 text-xs text-muted"
                  >
                    {{
                      t('Matches existing application "{name}" in your Personal scope.', {
                        name: detail.existing_conflicts[item.item_id]!.application_name,
                      })
                    }}
                  </p>
                </div>
              </div>

              <div class="w-44 shrink-0">
                <BaseSelect
                  v-model="itemForms[item.item_id]!.decision"
                  compact
                  :disabled="submitting"
                  :aria-label="t('Action for {name}', { name: item.suggested_name })"
                  :options="decisionOptionsFor(item)"
                />
              </div>
            </div>
          </div>
        </section>

        <!-- Clean Frosted Sticky Action Bar -->
        <div
          class="sticky bottom-3 z-20 mt-6 flex flex-col gap-3 rounded-xl border border-line-strong bg-surface-1/95 px-5 py-3.5 shadow-[0_8px_24px_rgb(0_0_0/8%)] backdrop-blur-md sm:flex-row sm:items-center sm:justify-between sm:gap-4"
        >
          <div class="flex min-w-0 flex-1 items-center gap-2 text-xs leading-relaxed text-muted">
            <BaseIcon name="shield" :size="15" class="shrink-0 text-ok" />
            <span>
              {{
                t(
                  'SFTP and port/Agent/X11 forwarding remain off by default. Gateway verifies connectivity in parallel on confirm.',
                )
              }}
            </span>
          </div>
          <div class="flex shrink-0 items-center justify-end gap-2.5">
            <BaseButton variant="secondary" :disabled="submitting" @click="discardBatch">
              {{ t('Discard batch') }}
            </BaseButton>
            <BaseButton
              :loading="submitting"
              :disabled="submitting || selectedItems.length === 0"
              @click="confirmBatch"
            >
              {{ t('Confirm & verify ({count})', { count: selectedItems.length }) }}
            </BaseButton>
          </div>
        </div>
      </template>
    </template>
  </div>
</template>
