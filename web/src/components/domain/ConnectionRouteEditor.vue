<script setup lang="ts">
import { computed } from 'vue'
import { t } from '../../lib/i18n'
import type { ConnectionRoute } from '../../lib/api'
import BaseInput from '../base/BaseInput.vue'
import BaseSelect from '../base/BaseSelect.vue'
import BaseSwitch from '../base/BaseSwitch.vue'

const props = defineProps<{
  credentials?: Array<{ id: string; name: string; kind: string }>
  proxySelected?: boolean
}>()
const route = defineModel<ConnectionRoute>({ required: true })
const credentialOptions = computed(() => [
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
const proxyHint = computed(() =>
  t(
    'Scheme decides transport: http:// or socks5:// are plaintext, https:// or socks5s:// use TLS.',
  ),
)
function setProxyReference(field: 'credential_ref' | 'tls_ca_ref', value: string | null) {
  if (route.value.proxy) route.value.proxy[field] = value?.trim() || null
}
</script>

<template>
  <BaseSwitch
    v-if="!proxySelected"
    v-model="useProxy"
    :label="t('Outbound proxy')"
    :hint="proxyHint"
  />
  <div v-if="route.proxy" class="grid gap-3 sm:grid-cols-2">
    <BaseInput
      v-model="route.proxy.url"
      data-proxy-url
      :label="t('Proxy URL')"
      :hint="proxySelected ? proxyHint : undefined"
      placeholder="http://proxy.internal:8080"
      required
    />
    <BaseSelect
      v-if="credentials"
      :model-value="route.proxy.credential_ref ?? ''"
      :label="t('Proxy credential')"
      :hint="t('Optional; stored secret is user:password')"
      :options="credentialOptions"
      @update:model-value="setProxyReference('credential_ref', $event)"
    />
    <BaseInput
      v-else
      v-model="route.proxy.credential_ref"
      :label="t('Proxy credential ref')"
      :hint="t('Optional; stored secret is user:password')"
    />
    <BaseSelect
      v-if="credentials"
      :model-value="route.proxy.tls_ca_ref ?? ''"
      :label="t('Proxy TLS CA')"
      :hint="t('Optional private CA bundle for https:// or socks5s:// proxies.')"
      :options="credentialOptions"
      @update:model-value="setProxyReference('tls_ca_ref', $event)"
    />
    <BaseInput
      v-else
      :model-value="route.proxy.tls_ca_ref"
      :label="t('Proxy CA ref')"
      :hint="t('Optional private CA bundle for https:// or socks5s:// proxies.')"
      @update:model-value="setProxyReference('tls_ca_ref', String($event ?? ''))"
    />
  </div>
</template>
