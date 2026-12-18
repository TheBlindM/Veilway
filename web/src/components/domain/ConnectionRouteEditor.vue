<script setup lang="ts">
import { computed } from 'vue'
import { t } from '../../lib/i18n'
import type { ApplicationCredentialSlot, ConnectionRoute, CredentialSummary } from '../../lib/api'
import { safeProxyAddress } from '../../lib/application-route'
import {
  extractProxyUrlCredentials,
  isTlsProxyUrl,
  suggestPromotedCredentialName,
  type InlineSlotState,
} from '../../lib/inline-credential'
import BaseInput from '../base/BaseInput.vue'
import BaseSelect from '../base/BaseSelect.vue'
import BaseSwitch from '../base/BaseSwitch.vue'
import InlineCredentialField from '../../features/applications/InlineCredentialField.vue'

const props = defineProps<{
  workspaceSlug?: string
  applicationName?: string
  credentials?: CredentialSummary[]
  credentialsLoading?: boolean
  credentialsError?: boolean
  proxySelected?: boolean
  proxySlot?: ApplicationCredentialSlot | null
  proxyCaSlot?: ApplicationCredentialSlot | null
  proxyInlineState?: InlineSlotState
  proxyCaInlineState?: InlineSlotState
}>()

const emit = defineEmits<{
  'update:proxyInlineState': [state: InlineSlotState]
  'update:proxyCaInlineState': [state: InlineSlotState]
  newCredential: [slot: ApplicationCredentialSlot]
  promoted: [credential: CredentialSummary]
}>()

const route = defineModel<ConnectionRoute>({ required: true })

const legacyCredentialOptions = computed(() => [
  { value: '', label: t('Not bound') },
  ...(props.credentials ?? []).map((credential) => ({
    value: `cred_${credential.id}`,
    label: `${credential.name} · ${t(credential.kind)}`,
  })),
])

const useProxy = computed({
  get: () => route.value.proxy !== null,
  set: (enabled: boolean) => {
    route.value = {
      ...route.value,
      proxy: enabled ? (route.value.proxy ?? { url: '' }) : null,
    }
  },
})

const proxyHint = computed(() => t('Supports http://, https://, socks5://, socks5s://'))

const proxyHostLabel = computed(() => {
  const safe = route.value.proxy?.url ? safeProxyAddress(route.value.proxy.url) : null
  return safe ? safe.replace(/^[a-zA-Z0-9+.-]+:\/\//, '') : undefined
})

const showProxyCa = computed(() => {
  if (!props.proxyCaSlot) return false
  const url = route.value.proxy?.url?.trim() ?? ''
  if (url) return isTlsProxyUrl(url)
  return Boolean(route.value.proxy?.tls_ca_ref || props.proxyCaInlineState?.savedInlineRef)
})

function setProxyReference(field: 'credential_ref' | 'tls_ca_ref', value: string | null) {
  if (!route.value.proxy) return
  const clean = value?.trim().replace(/^cred_/, '') || ''
  route.value.proxy[field] = clean ? `cred_${clean}` : null
}

function applyExtractedUrlCredentials(raw: string): boolean {
  const extracted = extractProxyUrlCredentials(raw)
  if (!extracted || !route.value.proxy) return false
  route.value.proxy.url = extracted.url
  if (props.proxyInlineState) {
    emit('update:proxyInlineState', {
      ...props.proxyInlineState,
      mode: 'inline',
      inlineKind: 'password',
      username: extracted.username,
      password: extracted.password,
      replacing: Boolean(props.proxyInlineState.savedInlineRef),
    })
  }
  return true
}

function onProxyUrlPaste(event: ClipboardEvent) {
  const pasted = event.clipboardData?.getData('text')?.trim()
  if (!pasted) return
  if (applyExtractedUrlCredentials(pasted)) {
    event.preventDefault()
  }
}

function onProxyUrlUpdate(value: string | number | null) {
  const next = String(value ?? '')
  if (applyExtractedUrlCredentials(next)) return
  if (route.value.proxy) route.value.proxy.url = next
}
</script>

<template>
  <BaseSwitch v-if="!proxySelected" v-model="useProxy" :label="t('HTTP / SOCKS proxy')" />
  <div v-if="route.proxy" class="grid gap-3">
    <BaseInput
      :model-value="route.proxy.url"
      data-proxy-url
      :label="t('Proxy URL')"
      :hint="proxyHint"
      placeholder="http://proxy.internal:8080"
      required
      @paste="onProxyUrlPaste"
      @update:model-value="onProxyUrlUpdate"
    />

    <template v-if="workspaceSlug && proxySlot && proxyInlineState">
      <InlineCredentialField
        :model-value="proxyInlineState"
        :workspace-slug="workspaceSlug"
        :slot-def="proxySlot"
        :context="{ typeId: 'proxy' }"
        :credentials="credentials ?? []"
        :credentials-loading="credentialsLoading"
        :credentials-error="credentialsError"
        :reusable-id="(route.proxy.credential_ref ?? '').replace(/^cred_/, '')"
        :suggested-name="
          suggestPromotedCredentialName({
            applicationName,
            host: proxyHostLabel,
            username: proxyInlineState.username,
            role: 'proxy',
          })
        "
        @update:model-value="emit('update:proxyInlineState', $event)"
        @update:reusable-id="setProxyReference('credential_ref', $event)"
        @new-credential="emit('newCredential', proxySlot)"
        @promoted="emit('promoted', $event)"
      />

      <InlineCredentialField
        v-if="showProxyCa && proxyCaSlot && proxyCaInlineState"
        :model-value="proxyCaInlineState"
        :workspace-slug="workspaceSlug"
        :slot-def="proxyCaSlot"
        :context="{ typeId: 'proxy_ca' }"
        :credentials="credentials ?? []"
        :credentials-loading="credentialsLoading"
        :credentials-error="credentialsError"
        :reusable-id="(route.proxy.tls_ca_ref ?? '').replace(/^cred_/, '')"
        :suggested-name="
          suggestPromotedCredentialName({
            applicationName,
            host: proxyHostLabel,
            role: 'proxy_ca',
          })
        "
        @update:model-value="emit('update:proxyCaInlineState', $event)"
        @update:reusable-id="setProxyReference('tls_ca_ref', $event)"
        @new-credential="emit('newCredential', proxyCaSlot)"
        @promoted="emit('promoted', $event)"
      />
    </template>

    <div v-else class="grid gap-3 sm:grid-cols-2">
      <BaseSelect
        v-if="credentials"
        :model-value="route.proxy.credential_ref ?? ''"
        :label="t('Proxy credential')"
        :hint="t('Format: user:password')"
        :options="legacyCredentialOptions"
        @update:model-value="setProxyReference('credential_ref', $event)"
      />
      <BaseInput
        v-else
        v-model="route.proxy.credential_ref"
        :label="t('Proxy credential ref')"
        :hint="t('Format: user:password')"
      />
      <BaseSelect
        v-if="credentials"
        :model-value="route.proxy.tls_ca_ref ?? ''"
        :label="t('Proxy TLS CA')"
        :options="legacyCredentialOptions"
        @update:model-value="setProxyReference('tls_ca_ref', $event)"
      />
      <BaseInput
        v-else
        :model-value="route.proxy.tls_ca_ref"
        :label="t('Proxy CA ref')"
        @update:model-value="setProxyReference('tls_ca_ref', String($event ?? ''))"
      />
    </div>
  </div>
</template>
