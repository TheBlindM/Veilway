<script setup lang="ts">
import { t } from '../../lib/i18n'
import { computed } from 'vue'
import type { ConnectionRoute } from '../../lib/api'
import BaseInput from '../base/BaseInput.vue'
import BaseButton from '../base/BaseButton.vue'

const route = defineModel<ConnectionRoute>({ required: true })
const proxyMode = computed({
  get: () => route.value.proxy?.protocol ?? 'none',
  set: (mode: string) => {
    route.value = {
      ...route.value,
      proxy:
        mode === 'none'
          ? null
          : {
              protocol: mode as 'http_connect' | 'socks5',
              endpoint: route.value.proxy?.endpoint ?? {
                host: '',
                port: mode === 'socks5' ? 1080 : 8080,
              },
              credential_ref: route.value.proxy?.credential_ref ?? null,
            },
    }
  },
})
function addJump() {
  if (route.value.jump_hosts.length >= 4) return
  route.value.jump_hosts.push({
    endpoint: { host: '', port: 22 },
    user: '',
    credential_ref: '',
    authentication: 'password',
    host_key_sha256: '',
  })
}
function moveUp(index: number) {
  const hops = [...route.value.jump_hosts]
  ;[hops[index - 1], hops[index]] = [hops[index], hops[index - 1]]
  route.value = { ...route.value, jump_hosts: hops }
}
</script>

<template>
  <fieldset class="grid min-w-0 gap-4 rounded-md border border-line p-3">
    <legend class="px-1 text-xs font-medium text-muted">{{ t('Connection route') }}</legend>
    <p class="text-xs text-muted">
      {{
        t(
          'Gateway → optional proxy → ordered SSH jumps → target. Agents cannot override this route.',
        )
      }}
    </p>
    <label class="grid gap-1.5 text-xs text-muted">
      {{ t('Outbound proxy') }}
      <select
        v-model="proxyMode"
        class="rounded-md border border-line bg-surface-1 px-3 py-2 text-ink"
      >
        <option value="none">{{ t('No proxy') }}</option>
        <option value="http_connect">HTTP CONNECT</option>
        <option value="socks5">{{ t('SOCKS5 (proxy DNS)') }}</option>
      </select>
    </label>
    <div v-if="route.proxy" class="grid gap-3 sm:grid-cols-3">
      <BaseInput v-model="route.proxy.endpoint.host" :label="t('Proxy host')" required />
      <BaseInput
        v-model="route.proxy.endpoint.port"
        :label="t('Proxy port')"
        type="number"
        min="1"
        max="65535"
        required
      />
      <BaseInput
        v-model="route.proxy.credential_ref"
        :label="t('Proxy credential ref')"
        :hint="t('Optional; stored secret is user:password')"
      />
    </div>
    <div
      v-for="(hop, index) in route.jump_hosts"
      :key="index"
      class="grid gap-3 border-t border-line pt-3"
    >
      <div class="flex items-center justify-between">
        <span class="text-xs font-medium text-muted">{{ t('SSH jump') }} {{ index + 1 }}</span>
        <div class="flex gap-2">
          <BaseButton
            v-if="index > 0"
            type="button"
            variant="ghost"
            size="sm"
            @click="moveUp(index)"
            >{{ t('Move up') }}</BaseButton
          >
          <BaseButton
            type="button"
            variant="ghost"
            size="sm"
            @click="route.jump_hosts.splice(index, 1)"
            >{{ t('Remove') }}</BaseButton
          >
        </div>
      </div>
      <div class="grid gap-3 sm:grid-cols-2">
        <BaseInput v-model="hop.endpoint.host" :label="t('Jump host')" required />
        <BaseInput
          v-model="hop.endpoint.port"
          :label="t('Jump port')"
          type="number"
          min="1"
          max="65535"
          required
        />
        <BaseInput v-model="hop.user" :label="t('Jump user')" required />
        <BaseInput
          v-model="hop.credential_ref"
          :label="t('Jump credential ref')"
          :hint="
            hop.authentication === 'certificate'
              ? t('Stored certificate bundle with matching key and pinned CA; reference only.')
              : hop.authentication === 'private_key'
                ? t('Stored private key or encrypted OpenSSH key bundle; reference only.')
                : t('Reference to a stored password.')
          "
          required
        />
        <label class="grid gap-1.5 text-xs text-muted">
          {{ t('Jump authentication') }}
          <select
            v-model="hop.authentication"
            class="rounded-md border border-line bg-surface-1 px-3 py-2 text-ink"
          >
            <option value="password">{{ t('Password') }}</option>
            <option value="private_key">{{ t('Private key') }}</option>
            <option value="certificate">{{ t('OpenSSH certificate') }}</option>
          </select>
        </label>
      </div>
      <BaseInput
        v-model="hop.host_key_sha256"
        :label="t('Jump host key fingerprint')"
        placeholder="SHA256:…"
        required
      />
    </div>
    <BaseButton
      type="button"
      variant="ghost"
      size="sm"
      :disabled="route.jump_hosts.length >= 4"
      @click="addJump"
      >{{ t('Add SSH jump ({count}/4)', { count: route.jump_hosts.length }) }}</BaseButton
    >
    <p class="text-[11px] text-muted">
      {{
        t(
          'Verify all fingerprints through a trusted channel. Never paste passwords or private keys here. Proxy authentication is not encrypted on the gateway-to-proxy leg; use a trusted private network.',
        )
      }}
    </p>
  </fieldset>
</template>
