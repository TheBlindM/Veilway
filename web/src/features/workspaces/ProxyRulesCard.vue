<script setup lang="ts">
import { t } from '../../lib/i18n'
import { ref } from 'vue'
import { api, ApiError, type ProxyRule } from '../../lib/api'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import EmptyState from '../../components/base/EmptyState.vue'

const props = defineProps<{ slug: string }>()
const emit = defineEmits<{ error: [message: string] }>()

const rules = ref<ProxyRule[]>([])
const loading = ref(true)

const showForm = ref(false)
const creating = ref(false)
const formError = ref('')

// form state
const ruleSlug = ref('')
const upstream = ref('')
const methods = ref('GET')
const pathPrefix = ref('/')
const headers = ref('accept, content-type')
const credentialRef = ref('')
const injectionMode = ref('bearer')
const injectionName = ref('')
const timeoutMs = ref(10000)
const maxBytes = ref(1000000)

async function load() {
  loading.value = true
  try {
    rules.value = await api.listProxyRules(props.slug)
  } catch (e) {
    emit('error', e instanceof ApiError ? e.message : 'failed to load proxy rules')
  } finally {
    loading.value = false
  }
}

async function create() {
  formError.value = ''
  creating.value = true
  try {
    const rule = await api.createProxyRule(props.slug, {
      slug: ruleSlug.value.trim(),
      upstream_base_url: upstream.value.trim(),
      allowed_methods: methods.value
        .split(',')
        .map((m) => m.trim().toUpperCase())
        .filter(Boolean),
      allowed_path_prefix: pathPrefix.value.trim() || '/',
      allowed_headers: headers.value
        .split(',')
        .map((h) => h.trim().toLowerCase())
        .filter(Boolean),
      credential_ref: credentialRef.value.trim(),
      injection_mode: injectionMode.value,
      ...(injectionName.value.trim() ? { injection_name: injectionName.value.trim() } : {}),
      timeout_ms: Number(timeoutMs.value) || 10000,
      max_response_bytes: Number(maxBytes.value) || 1000000,
    })
    rules.value.push(rule)
    showForm.value = false
    ruleSlug.value = ''
    upstream.value = ''
    credentialRef.value = ''
  } catch (e) {
    formError.value = e instanceof ApiError ? `${e.code}: ${e.message}` : 'create failed'
  } finally {
    creating.value = false
  }
}

load()
</script>

<template>
  <BaseCard :title="t('Proxy rules')">
    <template #actions>
      <BaseButton size="sm" variant="ghost" @click="showForm = !showForm">
        {{ showForm ? t('Cancel') : t('New rule') }}
      </BaseButton>
    </template>

    <p class="mb-4 text-xs leading-relaxed text-muted">
      {{ t('Agents address rules as') }}
      <code class="rounded bg-surface-3 px-1 font-mono text-accent">/proxy/&lt;slug&gt;/…</code>
      {{ t('and need a') }}
      <code class="rounded bg-surface-3 px-1 font-mono text-accent">proxy.&lt;slug&gt;</code>
      {{
        t(
          'capability. The upstream credential is injected by the gateway — agents never pick a host and never see the secret. The credential itself is read from',
        )
      }}
      <code class="rounded bg-surface-3 px-1 font-mono">VEILWAY_SECRET__&lt;NAME&gt;</code>
      {{ t('on the server.') }}
    </p>

    <div v-if="loading" class="py-6 text-center text-sm text-muted">{{ t('Loading…') }}</div>
    <EmptyState
      v-else-if="rules.length === 0 && !showForm"
      :title="t('No proxy rules')"
      :hint="t('Define a fixed upstream with method, path and header allowlists.')"
    />

    <ul v-if="rules.length > 0" class="mb-4 divide-y divide-line">
      <li v-for="r in rules" :key="r.id" class="py-3">
        <div class="flex items-center justify-between">
          <code class="font-mono text-sm text-accent">proxy.{{ r.slug }}</code>
          <div class="flex gap-1">
            <span
              v-for="m in r.allowed_methods"
              :key="m"
              class="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[10px] text-muted"
            >
              {{ m }}
            </span>
          </div>
        </div>
        <p class="mt-1 font-mono text-xs text-muted">
          {{ r.upstream_base_url }}{{ r.allowed_path_prefix }}*
        </p>
        <p class="mt-0.5 text-[11px] text-muted">
          {{ t('credential:') }} <code class="font-mono">{{ r.credential_ref }}</code> ·
          {{ r.injection_mode }}
          <template v-if="r.allowed_headers.length">
            {{ t('· headers:') }} {{ r.allowed_headers.join(', ') }}
          </template>
        </p>
      </li>
    </ul>

    <form
      v-if="showForm"
      class="grid gap-4 rounded-md border border-line bg-surface-2 p-4"
      @submit.prevent="create"
    >
      <div class="grid gap-4 sm:grid-cols-2">
        <BaseInput
          v-model="ruleSlug"
          :label="t('Slug')"
          placeholder="github"
          :hint="t('agent calls /proxy/github/…')"
          required
        />
        <BaseInput
          v-model="upstream"
          :label="t('Upstream base URL')"
          placeholder="https://api.github.com"
          required
        />
      </div>
      <div class="grid gap-4 sm:grid-cols-2">
        <BaseInput
          v-model="methods"
          :label="t('Allowed methods')"
          :hint="t('comma-separated')"
          required
        />
        <BaseInput
          v-model="pathPrefix"
          :label="t('Allowed path prefix')"
          placeholder="/repos"
          required
        />
      </div>
      <BaseInput
        v-model="headers"
        :label="t('Forwarded headers')"
        :hint="t('comma-separated, lowercase; authorization/cookie are always stripped')"
      />
      <div class="grid gap-4 sm:grid-cols-3">
        <BaseInput
          v-model="credentialRef"
          :label="t('Credential ref')"
          placeholder="github"
          :hint="t('reads VEILWAY_SECRET__GITHUB')"
          required
        />
        <label class="block">
          <span class="mb-1.5 block text-xs font-medium text-muted">{{ t('Injection') }}</span>
          <select
            v-model="injectionMode"
            class="w-full rounded-md border border-line bg-surface-1 px-3 py-2 text-sm text-ink focus:border-accent focus:outline-none"
          >
            <option value="bearer">{{ t('Bearer token') }}</option>
            <option value="header">{{ t('Header') }}</option>
            <option value="query_param">{{ t('Query param') }}</option>
          </select>
        </label>
        <BaseInput
          v-if="injectionMode !== 'bearer'"
          v-model="injectionName"
          :label="t('Injection name')"
          placeholder="x-api-key"
        />
      </div>
      <div class="grid gap-4 sm:grid-cols-2">
        <BaseInput v-model="timeoutMs" :label="t('Timeout (ms)')" type="number" />
        <BaseInput v-model="maxBytes" :label="t('Max response bytes')" type="number" />
      </div>
      <div class="flex items-center gap-3">
        <BaseButton type="submit" :loading="creating">{{ t('Create rule') }}</BaseButton>
        <span v-if="formError" class="text-xs text-danger">{{ t(formError) }}</span>
      </div>
    </form>
  </BaseCard>
</template>
