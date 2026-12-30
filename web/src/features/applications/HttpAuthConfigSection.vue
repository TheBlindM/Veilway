<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import { t } from '../../lib/i18n'
import {
  REQUEST_SIGNING_PRESETS,
  TOKEN_EXCHANGE_PRESETS,
  categoryForHttpAuth,
  createRequestSigningFormState,
  createTokenExchangeFormState,
  getRequestSigningPreset,
  validateTosEndpointMismatch,
  type HttpAuthCategory,
  type RequestSigningFormState,
  type RequestSigningPresetId,
  type TokenExchangeFormState,
  type TokenExchangePresetId,
} from '../../lib/http-auth-presets'

const props = defineProps<{
  authentication: string
  injectionName: string
  healthcheckPath: string
  allowedModes: string[]
  upstreamHost: string
  tokenExchange: TokenExchangeFormState
  requestSigning: RequestSigningFormState
  initialCustomExpanded?: boolean
  initialSigningExpanded?: boolean
  feishuBotSigningSuggested?: boolean
}>()

const emit = defineEmits<{
  'update:authentication': [value: string]
  'update:injectionName': [value: string]
  'update:healthcheckPath': [value: string]
  'update:tokenExchange': [value: TokenExchangeFormState]
  'update:requestSigning': [value: RequestSigningFormState]
  presetSelected: [preset: TokenExchangePresetId]
  signingPresetSelected: [preset: RequestSigningPresetId]
}>()

const advancedOpen = ref(Boolean(props.initialCustomExpanded || props.healthcheckPath.trim()))
const signingAdvancedOpen = ref(
  Boolean(props.initialSigningExpanded || props.healthcheckPath.trim()),
)
const staticAdvancedOpen = ref(Boolean(props.healthcheckPath.trim()))

watch(
  () => props.initialCustomExpanded,
  (val) => {
    if (val) advancedOpen.value = true
  },
)
watch(
  () => props.initialSigningExpanded,
  (val) => {
    if (val) signingAdvancedOpen.value = true
  },
)

const supportsTokenExchange = computed(() => props.allowedModes.includes('token_exchange'))
const supportsRequestSigning = computed(() => props.allowedModes.includes('request_signing'))

const category = computed<HttpAuthCategory>(() => categoryForHttpAuth(props.authentication))

const categoryOptions = computed(() => {
  const opts: Array<{ value: HttpAuthCategory; label: string }> = [
    { value: 'none', label: t('No authentication') },
    { value: 'static', label: t('Static credential') },
  ]
  if (supportsTokenExchange.value) {
    opts.push({ value: 'token_exchange', label: t('Dynamic token exchange') })
  }
  if (supportsRequestSigning.value) {
    opts.push({ value: 'request_signing', label: t('Dynamic request signing') })
  }
  return opts
})

const staticModeOptions = computed(() => {
  const labels: Record<string, string> = {
    bearer: t('Bearer token'),
    header: t('Custom header'),
    query: t('Query parameter'),
    basic: t('HTTP Basic Auth'),
  }
  return ['bearer', 'header', 'query', 'basic']
    .filter((mode) => !props.allowedModes.length || props.allowedModes.includes(mode))
    .map((mode) => ({ value: mode, label: labels[mode] || mode }))
})

const presetOptions = computed(() =>
  TOKEN_EXCHANGE_PRESETS.map((preset) => ({
    value: preset.id,
    label: t(preset.label),
  })),
)

const signingPresetOptions = computed(() =>
  REQUEST_SIGNING_PRESETS.map((preset) => ({
    value: preset.id,
    label: t(preset.label),
  })),
)

const activeSigningMeta = computed(() => getRequestSigningPreset(props.requestSigning.preset))

const signingMismatchWarning = computed(() => {
  if (category.value !== 'request_signing' || !props.upstreamHost) return null
  const problem = validateTosEndpointMismatch(props.requestSigning, props.upstreamHost)
  return problem ? t(problem) : null
})

const detectedSigningSummary = computed(() => {
  if (props.requestSigning.dialect === 'hmac_sha256_header') {
    const hdr = props.requestSigning.signatureHeader.trim() || 'X-Hub-Signature-256'
    return `${t('Signature header name')}: ${hdr}`
  }
  const parts: string[] = []
  if (props.requestSigning.virtualHostedBucket) {
    parts.push(`${t('Bucket')}: ${props.requestSigning.virtualHostedBucket}`)
  }
  if (props.requestSigning.region) {
    parts.push(`${t('Region')}: ${props.requestSigning.region}`)
  }
  if (props.requestSigning.service) {
    parts.push(`${t('Service')}: ${props.requestSigning.service}`)
  }
  return parts.join(' · ')
})

const isCloudSigningDialect = computed(
  () =>
    props.requestSigning.dialect !== 'feishu_bot_sign' &&
    props.requestSigning.dialect !== 'hmac_sha256_header',
)

function enableFeishuBotSigning() {
  const fresh = createRequestSigningFormState('feishu_bot_webhook')
  emit('update:requestSigning', fresh)
  emit('update:authentication', 'request_signing')
  emit('signingPresetSelected', 'feishu_bot_webhook')
}

function selectCategory(next: string) {
  const cat = next as HttpAuthCategory
  if (cat === 'none') {
    emit('update:authentication', 'none')
  } else if (cat === 'static') {
    if (!['bearer', 'header', 'query', 'basic'].includes(props.authentication)) {
      const preferred = staticModeOptions.value[0]?.value ?? 'bearer'
      emit('update:authentication', preferred)
    }
  } else if (cat === 'token_exchange') {
    emit('update:authentication', 'token_exchange')
    emit('presetSelected', props.tokenExchange.preset)
    if (props.tokenExchange.preset === 'custom') advancedOpen.value = true
  } else if (cat === 'request_signing') {
    emit('update:authentication', 'request_signing')
    emit('signingPresetSelected', props.requestSigning.preset)
  }
}

function selectSigningPreset(next: string | number | null) {
  const presetId = String(next || 'volcengine_tos_native') as RequestSigningPresetId
  const fresh = createRequestSigningFormState(presetId)
  // Preserve already-inferred region / bucket when compatible
  if (props.requestSigning.region && !fresh.region) fresh.region = props.requestSigning.region
  if (fresh.dialect === 's3_sigv4' || fresh.dialect === 'volcengine_tos') {
    fresh.virtualHostedBucket = props.requestSigning.virtualHostedBucket
  }
  emit('update:requestSigning', fresh)
  emit('signingPresetSelected', presetId)
}

function patchRequestSigning<K extends keyof RequestSigningFormState>(
  key: K,
  value: RequestSigningFormState[K],
) {
  emit('update:requestSigning', {
    ...props.requestSigning,
    [key]: value,
  })
}

function selectPreset(next: string | number | null) {
  const presetId = String(next || 'feishu_internal') as TokenExchangePresetId
  const fresh = createTokenExchangeFormState(presetId)
  emit('update:tokenExchange', fresh)
  emit('presetSelected', presetId)
  if (presetId === 'custom') {
    advancedOpen.value = true
  }
}

function patchTokenExchange<K extends keyof TokenExchangeFormState>(
  key: K,
  value: TokenExchangeFormState[K],
) {
  emit('update:tokenExchange', {
    ...props.tokenExchange,
    [key]: value,
  })
}

function addExtraParam() {
  if (props.tokenExchange.extraParams.length >= 8) return
  patchTokenExchange('extraParams', [...props.tokenExchange.extraParams, { name: '', value: '' }])
}

function updateExtraParam(index: number, field: 'name' | 'value', val: string) {
  const next = props.tokenExchange.extraParams.map((item, idx) =>
    idx === index ? { ...item, [field]: val } : item,
  )
  patchTokenExchange('extraParams', next)
}

function removeExtraParam(index: number) {
  patchTokenExchange(
    'extraParams',
    props.tokenExchange.extraParams.filter((_, idx) => idx !== index),
  )
}
</script>

<template>
  <div class="grid min-w-0 gap-3" data-http-auth-section>
    <BaseSegmented
      v-if="supportsTokenExchange || supportsRequestSigning"
      :model-value="category"
      data-http-auth-category
      :label="t('HTTP authentication')"
      :options="categoryOptions"
      @update:model-value="selectCategory"
    />

    <div
      v-if="feishuBotSigningSuggested && category === 'none' && supportsRequestSigning"
      data-feishu-bot-signing-prompt
      class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-surface-1 px-3 py-2 text-xs"
    >
      <span class="text-muted">{{
        t('Feishu custom bot webhook detected. POST method is pre-selected.')
      }}</span>
      <button
        type="button"
        data-enable-feishu-bot-signing
        class="font-medium text-accent hover:underline"
        @click="enableFeishuBotSigning"
      >
        {{ t('Enable Feishu bot signature verification') }}
      </button>
    </div>

    <!-- Legacy / Static-only or Static Category -->
    <template v-if="!supportsTokenExchange && !supportsRequestSigning">
      <BaseSelect
        :model-value="authentication || 'none'"
        :label="t('HTTP authentication')"
        :options="[
          { value: 'none', label: 'none' },
          ...staticModeOptions.map((o) => ({ value: o.value, label: o.value })),
        ]"
        @update:model-value="emit('update:authentication', String($event ?? 'none'))"
      />
    </template>

    <div
      v-else-if="category === 'static'"
      class="grid min-w-0 gap-3"
      :class="['header', 'query'].includes(authentication) ? 'sm:grid-cols-2' : ''"
    >
      <BaseSelect
        :model-value="authentication"
        data-http-static-mode
        :label="t('Static injection method')"
        :options="staticModeOptions"
        @update:model-value="emit('update:authentication', String($event ?? 'bearer'))"
      />
      <BaseInput
        v-if="['header', 'query'].includes(authentication)"
        :model-value="injectionName"
        data-config-field="injection_name"
        :label="
          authentication === 'query' ? t('Query parameter name') : t('Authentication header name')
        "
        :placeholder="authentication === 'query' ? 'api_key' : 'X-API-Key'"
        :maxlength="128"
        required
        @update:model-value="emit('update:injectionName', String($event ?? ''))"
      />
      <details
        :open="staticAdvancedOpen"
        class="rounded-lg border border-line bg-surface-1 px-3 py-2 text-xs sm:col-span-2"
        @toggle="staticAdvancedOpen = ($event.target as HTMLDetailsElement).open"
      >
        <summary class="cursor-pointer select-none font-medium text-muted hover:text-ink">
          {{ t('Customize signing parameters') }}
        </summary>
        <div class="mt-3">
          <BaseInput
            :model-value="healthcheckPath"
            data-http-healthcheck-path
            :label="t('Read-only healthcheck path (optional)')"
            placeholder="/healthz"
            @update:model-value="emit('update:healthcheckPath', String($event ?? ''))"
          />
        </div>
      </details>
    </div>

    <BaseInput
      v-if="
        !supportsTokenExchange &&
        !supportsRequestSigning &&
        ['header', 'query'].includes(authentication)
      "
      :model-value="injectionName"
      data-config-field="injection_name"
      :label="t('Authentication header or query name')"
      :maxlength="128"
      required
      @update:model-value="emit('update:injectionName', String($event ?? ''))"
    />

    <!-- Dynamic Token Exchange Category -->
    <div v-if="category === 'token_exchange'" class="grid min-w-0 gap-3">
      <div
        class="grid min-w-0 gap-3"
        :class="tokenExchange.preset === 'oauth2_client_credentials' ? 'sm:grid-cols-2' : ''"
      >
        <BaseSelect
          :model-value="tokenExchange.preset"
          data-token-exchange-preset
          :label="t('Service preset')"
          :options="presetOptions"
          @update:model-value="selectPreset"
        />
        <BaseInput
          v-if="tokenExchange.preset === 'oauth2_client_credentials'"
          :model-value="tokenExchange.endpointInput"
          data-token-exchange-endpoint
          :label="t('Token endpoint URL or path')"
          placeholder="/oauth/token or https://sso.example.com/oauth/token"
          required
          @update:model-value="patchTokenExchange('endpointInput', String($event ?? ''))"
        />
      </div>

      <details
        :open="advancedOpen"
        data-token-exchange-advanced
        class="rounded-lg border border-line bg-surface-1 px-3 py-2 text-xs"
        @toggle="advancedOpen = ($event.target as HTMLDetailsElement).open"
      >
        <summary class="cursor-pointer select-none font-medium text-muted hover:text-ink">
          {{ t('Customize token exchange rules') }}
        </summary>
        <div class="mt-3 grid min-w-0 gap-3">
          <div class="grid min-w-0 gap-3 sm:grid-cols-[minmax(0,1fr)_8rem]">
            <BaseInput
              v-if="tokenExchange.preset !== 'oauth2_client_credentials'"
              :model-value="tokenExchange.endpointInput"
              data-token-exchange-endpoint
              :label="t('Token endpoint URL or path')"
              placeholder="/oauth/token or https://sso.example.com/oauth/token"
              required
              @update:model-value="patchTokenExchange('endpointInput', String($event ?? ''))"
            />
            <BaseSelect
              :model-value="tokenExchange.method"
              :label="t('HTTP method')"
              :options="[
                { value: 'POST', label: 'POST' },
                { value: 'GET', label: 'GET' },
              ]"
              @update:model-value="
                patchTokenExchange('method', String($event) === 'GET' ? 'GET' : 'POST')
              "
            />
          </div>

          <div class="grid min-w-0 gap-3 sm:grid-cols-3">
            <BaseSelect
              :model-value="tokenExchange.credentialEncoding"
              :label="t('Credential encoding')"
              :options="[
                { value: 'basic_auth', label: t('HTTP Basic Auth') },
                { value: 'form_body', label: t('Form body') },
                { value: 'json_body', label: t('JSON body') },
                { value: 'query_params', label: t('Query parameters') },
              ]"
              @update:model-value="
                patchTokenExchange(
                  'credentialEncoding',
                  String($event) as TokenExchangeFormState['credentialEncoding'],
                )
              "
            />
            <BaseInput
              v-if="tokenExchange.credentialEncoding !== 'basic_auth'"
              :model-value="tokenExchange.idField"
              :label="t('ID field name')"
              placeholder="client_id"
              @update:model-value="patchTokenExchange('idField', String($event ?? ''))"
            />
            <BaseInput
              v-if="tokenExchange.credentialEncoding !== 'basic_auth'"
              :model-value="tokenExchange.secretField"
              :label="t('Secret field name')"
              placeholder="client_secret"
              @update:model-value="patchTokenExchange('secretField', String($event ?? ''))"
            />
          </div>

          <div class="grid min-w-0 gap-3 sm:grid-cols-3">
            <BaseInput
              :model-value="tokenExchange.scope"
              :label="t('OAuth scope (optional)')"
              placeholder="read write"
              @update:model-value="patchTokenExchange('scope', String($event ?? ''))"
            />
            <BaseInput
              :model-value="tokenExchange.audience"
              :label="t('Audience (optional)')"
              placeholder="https://api.example.com"
              @update:model-value="patchTokenExchange('audience', String($event ?? ''))"
            />
            <BaseInput
              :model-value="tokenExchange.resource"
              data-token-exchange-resource
              :label="t('Resource (optional)')"
              placeholder="https://resource.example.com"
              @update:model-value="patchTokenExchange('resource', String($event ?? ''))"
            />
          </div>

          <div class="grid min-w-0 gap-2" data-token-exchange-extra-params>
            <div class="flex items-center justify-between">
              <span class="text-xs font-medium text-muted">{{
                t('Static extra parameters (optional)')
              }}</span>
              <BaseButton
                v-if="tokenExchange.extraParams.length < 8"
                type="button"
                size="sm"
                variant="secondary"
                data-add-extra-param
                @click="addExtraParam"
              >
                {{ t('Add parameter') }}
              </BaseButton>
            </div>
            <div
              v-for="(item, idx) in tokenExchange.extraParams"
              :key="idx"
              class="grid min-w-0 items-end gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]"
            >
              <BaseInput
                :model-value="item.name"
                :data-extra-param-name="idx"
                :label="t('Parameter name')"
                placeholder="tenant_id"
                @update:model-value="updateExtraParam(idx, 'name', String($event ?? ''))"
              />
              <BaseInput
                :model-value="item.value"
                :data-extra-param-value="idx"
                :label="t('Parameter value')"
                placeholder="prod"
                @update:model-value="updateExtraParam(idx, 'value', String($event ?? ''))"
              />
              <BaseButton
                type="button"
                size="sm"
                variant="secondary"
                @click="removeExtraParam(idx)"
              >
                {{ t('Remove') }}
              </BaseButton>
            </div>
          </div>

          <div class="grid min-w-0 gap-3 sm:grid-cols-3">
            <BaseInput
              :model-value="tokenExchange.tokenPointer"
              data-token-pointer
              :label="t('Token JSON Pointer')"
              placeholder="/access_token"
              required
              @update:model-value="patchTokenExchange('tokenPointer', String($event ?? ''))"
            />
            <BaseInput
              :model-value="tokenExchange.expiresInPointer"
              :label="t('TTL JSON Pointer (optional)')"
              placeholder="/expires_in"
              @update:model-value="patchTokenExchange('expiresInPointer', String($event ?? ''))"
            />
            <BaseInput
              :model-value="tokenExchange.defaultTtlSeconds"
              type="number"
              min="30"
              max="86400"
              :label="t('Fallback TTL (seconds)')"
              @update:model-value="
                patchTokenExchange('defaultTtlSeconds', String($event ?? '3600'))
              "
            />
          </div>

          <div class="grid min-w-0 gap-3 sm:grid-cols-2">
            <BaseInput
              :model-value="tokenExchange.successCodePointer"
              :label="t('Success code JSON Pointer (optional)')"
              placeholder="/code"
              @update:model-value="patchTokenExchange('successCodePointer', String($event ?? ''))"
            />
            <BaseInput
              v-if="tokenExchange.successCodePointer.trim()"
              :model-value="tokenExchange.successCodeValue"
              :label="t('Expected success value')"
              placeholder="0"
              @update:model-value="patchTokenExchange('successCodeValue', String($event ?? ''))"
            />
          </div>

          <div
            class="grid min-w-0 gap-3"
            :class="tokenExchange.injectionMode !== 'bearer' ? 'sm:grid-cols-2' : ''"
          >
            <BaseSelect
              :model-value="tokenExchange.injectionMode"
              :label="t('Downstream token injection')"
              :options="[
                { value: 'bearer', label: t('Bearer token') },
                { value: 'header', label: t('Custom header') },
                { value: 'query', label: t('Query parameter') },
              ]"
              @update:model-value="
                patchTokenExchange(
                  'injectionMode',
                  String($event) as TokenExchangeFormState['injectionMode'],
                )
              "
            />
            <BaseInput
              v-if="tokenExchange.injectionMode !== 'bearer'"
              :model-value="tokenExchange.injectionName"
              :label="
                tokenExchange.injectionMode === 'query'
                  ? t('Query parameter name')
                  : t('Header name')
              "
              placeholder="access_token"
              required
              @update:model-value="patchTokenExchange('injectionName', String($event ?? ''))"
            />
          </div>

          <BaseInput
            :model-value="healthcheckPath"
            data-http-healthcheck-path
            :label="t('Read-only healthcheck path (optional)')"
            placeholder="/healthz"
            @update:model-value="emit('update:healthcheckPath', String($event ?? ''))"
          />
        </div>
      </details>
    </div>

    <!-- Dynamic Request Signing Category -->
    <div v-if="category === 'request_signing'" class="grid min-w-0 gap-3">
      <BaseSelect
        :model-value="requestSigning.preset"
        data-request-signing-preset
        :label="t('Service preset')"
        :options="signingPresetOptions"
        @update:model-value="selectSigningPreset"
      />

      <p
        v-if="signingMismatchWarning"
        role="alert"
        data-signing-mismatch-warning
        class="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger"
      >
        {{ signingMismatchWarning }}
      </p>
      <p
        v-else-if="detectedSigningSummary"
        data-signing-detected-summary
        class="rounded-md border border-line bg-surface-1 px-3 py-2 text-xs text-muted"
      >
        {{ detectedSigningSummary }}
      </p>

      <!-- Surface ONLY missing required Region or Service inline so common URLs require 0 extra fields -->
      <div
        v-if="
          (activeSigningMeta.requiresRegion && !requestSigning.region.trim()) ||
          (activeSigningMeta.requiresService && !requestSigning.service.trim())
        "
        class="grid min-w-0 gap-3 sm:grid-cols-2"
      >
        <BaseInput
          v-if="activeSigningMeta.requiresRegion && !requestSigning.region.trim()"
          :model-value="requestSigning.region"
          data-signing-region-required
          :label="t('Region')"
          placeholder="cn-beijing / us-east-1"
          required
          @update:model-value="patchRequestSigning('region', String($event ?? ''))"
        />
        <BaseInput
          v-if="activeSigningMeta.requiresService && !requestSigning.service.trim()"
          :model-value="requestSigning.service"
          data-signing-service-required
          :label="t('Service name')"
          placeholder="volcSMS / hunyuan / iam"
          required
          @update:model-value="patchRequestSigning('service', String($event ?? ''))"
        />
      </div>

      <details
        v-if="requestSigning.dialect !== 'feishu_bot_sign'"
        :open="signingAdvancedOpen"
        data-request-signing-advanced
        class="rounded-lg border border-line bg-surface-1 px-3 py-2 text-xs"
        @toggle="signingAdvancedOpen = ($event.target as HTMLDetailsElement).open"
      >
        <summary class="cursor-pointer select-none font-medium text-muted hover:text-ink">
          {{ t('Customize signing parameters') }}
        </summary>
        <div v-if="isCloudSigningDialect" class="mt-3 grid min-w-0 gap-3 sm:grid-cols-2">
          <BaseInput
            :model-value="requestSigning.region"
            data-signing-region
            :label="activeSigningMeta.requiresRegion ? t('Region') : t('Default region (optional)')"
            placeholder="cn-beijing"
            @update:model-value="patchRequestSigning('region', String($event ?? ''))"
          />
          <BaseInput
            :model-value="requestSigning.service"
            data-signing-service
            :label="t('Service name')"
            placeholder="s3 / tos / volcSMS / hunyuan"
            @update:model-value="patchRequestSigning('service', String($event ?? ''))"
          />
          <BaseInput
            v-if="activeSigningMeta.supportsBucket"
            :model-value="requestSigning.virtualHostedBucket"
            data-signing-bucket
            :label="t('Bound bucket name (virtual-hosted)')"
            placeholder="my-bucket"
            @update:model-value="patchRequestSigning('virtualHostedBucket', String($event ?? ''))"
          />
          <BaseSelect
            v-if="activeSigningMeta.supportsUnsignedPayload"
            :model-value="requestSigning.payloadSigning"
            data-signing-payload-mode
            :label="t('Payload signing mode')"
            :options="[
              { value: 'unsigned_payload', label: t('Streaming UNSIGNED-PAYLOAD (HTTPS)') },
              { value: 'hashed', label: t('Buffered SHA-256 payload hash (<= 64 MiB)') },
            ]"
            @update:model-value="
              patchRequestSigning(
                'payloadSigning',
                String($event) === 'hashed' ? 'hashed' : 'unsigned_payload',
              )
            "
          />
          <BaseInput
            :model-value="healthcheckPath"
            data-http-healthcheck-path
            :label="t('Read-only healthcheck path (optional)')"
            placeholder="/healthz"
            @update:model-value="emit('update:healthcheckPath', String($event ?? ''))"
          />
        </div>
        <div
          v-else-if="requestSigning.dialect === 'hmac_sha256_header'"
          class="mt-3 grid min-w-0 gap-3 sm:grid-cols-2"
        >
          <BaseInput
            :model-value="requestSigning.signatureHeader"
            data-signing-signature-header
            :label="t('Signature header name')"
            placeholder="X-Hub-Signature-256"
            required
            @update:model-value="patchRequestSigning('signatureHeader', String($event ?? ''))"
          />
          <BaseInput
            :model-value="requestSigning.timestampHeader"
            data-signing-timestamp-header
            :label="t('Timestamp header name (optional)')"
            placeholder="X-Webhook-Timestamp"
            @update:model-value="patchRequestSigning('timestampHeader', String($event ?? ''))"
          />
          <BaseSelect
            :model-value="requestSigning.payloadTemplate"
            data-signing-payload-template
            :label="t('HMAC payload template')"
            :options="[
              { value: 'raw_body', label: t('Raw request body') },
              { value: 'timestamp_dot_body', label: '{timestamp}.{body}' },
              { value: 'timestamp_newline_body', label: '{timestamp}\\n{body}' },
            ]"
            @update:model-value="
              patchRequestSigning(
                'payloadTemplate',
                String($event) as RequestSigningFormState['payloadTemplate'],
              )
            "
          />
          <BaseSelect
            :model-value="requestSigning.outputEncoding"
            data-signing-output-encoding
            :label="t('Signature encoding')"
            :options="[
              { value: 'hex_lower', label: t('Lowercase hex') },
              { value: 'base64', label: t('Standard Base64') },
            ]"
            @update:model-value="
              patchRequestSigning(
                'outputEncoding',
                String($event) === 'base64' ? 'base64' : 'hex_lower',
              )
            "
          />
          <BaseInput
            :model-value="requestSigning.signaturePrefix"
            data-signing-signature-prefix
            :label="t('Signature prefix (optional)')"
            placeholder="sha256="
            @update:model-value="patchRequestSigning('signaturePrefix', String($event ?? ''))"
          />
          <BaseInput
            :model-value="healthcheckPath"
            data-http-healthcheck-path
            :label="t('Read-only healthcheck path (optional)')"
            placeholder="/healthz"
            @update:model-value="emit('update:healthcheckPath', String($event ?? ''))"
          />
        </div>
      </details>
    </div>
  </div>
</template>
