import type { AccessKeyFieldLabels } from './inline-credential'

export type HttpAuthCategory = 'none' | 'static' | 'token_exchange' | 'request_signing'

export type TokenExchangePresetId =
  'feishu_internal' | 'oauth2_client_credentials' | 'wecom_corp' | 'dingtalk_internal' | 'custom'

export interface TokenExchangeExtraParam {
  name: string
  value: string
}

export interface TokenExchangeFormState {
  preset: TokenExchangePresetId
  endpointInput: string
  method: 'POST' | 'GET'
  credentialEncoding: 'basic_auth' | 'form_body' | 'json_body' | 'query_params'
  idField: string
  secretField: string
  scope: string
  audience: string
  resource: string
  extraParams: TokenExchangeExtraParam[]
  tokenPointer: string
  expiresInPointer: string
  defaultTtlSeconds: string
  successCodePointer: string
  successCodeValue: string
  injectionMode: 'bearer' | 'header' | 'query'
  injectionName: string
}

export interface TokenExchangePresetMeta {
  id: TokenExchangePresetId
  label: string
  defaultBaseUrl: string
  defaultPath: string
  method: 'POST' | 'GET'
  credentialEncoding: TokenExchangeFormState['credentialEncoding']
  idField: string
  secretField: string
  tokenPointer: string
  expiresInPointer: string
  defaultTtlSeconds: number
  successCodePointer: string
  successCodeValue: string
  injectionMode: TokenExchangeFormState['injectionMode']
  injectionName: string
  labels: AccessKeyFieldLabels
}

export const TOKEN_EXCHANGE_PRESETS: readonly TokenExchangePresetMeta[] = [
  {
    id: 'feishu_internal',
    label: 'Feishu custom app',
    defaultBaseUrl: 'https://open.feishu.cn',
    defaultPath: '/open-apis/auth/v3/tenant_access_token/internal',
    method: 'POST',
    credentialEncoding: 'json_body',
    idField: 'app_id',
    secretField: 'app_secret',
    tokenPointer: '/tenant_access_token',
    expiresInPointer: '/expire',
    defaultTtlSeconds: 7200,
    successCodePointer: '/code',
    successCodeValue: '0',
    injectionMode: 'bearer',
    injectionName: '',
    labels: {
      idLabel: 'App ID',
      idPlaceholder: 'cli_a6...',
      secretLabel: 'App Secret',
      showSessionToken: false,
    },
  },
  {
    id: 'oauth2_client_credentials',
    label: 'Standard OAuth2 (Client Credentials)',
    defaultBaseUrl: '',
    defaultPath: '/oauth/token',
    method: 'POST',
    credentialEncoding: 'basic_auth',
    idField: 'client_id',
    secretField: 'client_secret',
    tokenPointer: '/access_token',
    expiresInPointer: '/expires_in',
    defaultTtlSeconds: 3600,
    successCodePointer: '',
    successCodeValue: '',
    injectionMode: 'bearer',
    injectionName: '',
    labels: {
      idLabel: 'Client ID',
      idPlaceholder: 'client-id',
      secretLabel: 'Client Secret',
      showSessionToken: false,
    },
  },
  {
    id: 'wecom_corp',
    label: 'WeCom internal app',
    defaultBaseUrl: 'https://qyapi.weixin.qq.com',
    defaultPath: '/cgi-bin/gettoken',
    method: 'GET',
    credentialEncoding: 'query_params',
    idField: 'corpid',
    secretField: 'corpsecret',
    tokenPointer: '/access_token',
    expiresInPointer: '/expires_in',
    defaultTtlSeconds: 7200,
    successCodePointer: '/errcode',
    successCodeValue: '0',
    injectionMode: 'query',
    injectionName: 'access_token',
    labels: {
      idLabel: 'CorpID',
      idPlaceholder: 'ww...',
      secretLabel: 'Secret',
      showSessionToken: false,
    },
  },
  {
    id: 'dingtalk_internal',
    label: 'DingTalk internal app',
    defaultBaseUrl: 'https://api.dingtalk.com',
    defaultPath: '/v1.0/oauth2/accessToken',
    method: 'POST',
    credentialEncoding: 'json_body',
    idField: 'appKey',
    secretField: 'appSecret',
    tokenPointer: '/accessToken',
    expiresInPointer: '/expireIn',
    defaultTtlSeconds: 7200,
    successCodePointer: '',
    successCodeValue: '',
    injectionMode: 'header',
    injectionName: 'x-acs-dingtalk-access-token',
    labels: {
      idLabel: 'AppKey',
      idPlaceholder: 'ding...',
      secretLabel: 'AppSecret',
      showSessionToken: false,
    },
  },
  {
    id: 'custom',
    label: 'Custom declarative rules',
    defaultBaseUrl: '',
    defaultPath: '',
    method: 'POST',
    credentialEncoding: 'json_body',
    idField: 'client_id',
    secretField: 'client_secret',
    tokenPointer: '/access_token',
    expiresInPointer: '/expires_in',
    defaultTtlSeconds: 3600,
    successCodePointer: '',
    successCodeValue: '',
    injectionMode: 'bearer',
    injectionName: '',
    labels: {
      idLabel: 'Client ID / App ID',
      idPlaceholder: 'app-id',
      secretLabel: 'Client Secret / App Secret',
      showSessionToken: false,
    },
  },
]

export const PRESET_DEFAULT_BASE_URLS = new Set(
  TOKEN_EXCHANGE_PRESETS.map((item) => item.defaultBaseUrl).filter(Boolean),
)

export function getTokenExchangePreset(id: string | undefined): TokenExchangePresetMeta {
  return TOKEN_EXCHANGE_PRESETS.find((item) => item.id === id) ?? TOKEN_EXCHANGE_PRESETS[0]!
}

export function createTokenExchangeFormState(
  presetId: TokenExchangePresetId = 'feishu_internal',
): TokenExchangeFormState {
  const meta = getTokenExchangePreset(presetId)
  return {
    preset: meta.id,
    endpointInput: meta.defaultPath,
    method: meta.method,
    credentialEncoding: meta.credentialEncoding,
    idField: meta.idField,
    secretField: meta.secretField,
    scope: '',
    audience: '',
    resource: '',
    extraParams: [],
    tokenPointer: meta.tokenPointer,
    expiresInPointer: meta.expiresInPointer,
    defaultTtlSeconds: String(meta.defaultTtlSeconds),
    successCodePointer: meta.successCodePointer,
    successCodeValue: meta.successCodeValue,
    injectionMode: meta.injectionMode,
    injectionName: meta.injectionName,
  }
}

export function hydrateTokenExchangeFormState(raw: unknown): {
  state: TokenExchangeFormState
  hasCustomOverrides: boolean
} {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { state: createTokenExchangeFormState('feishu_internal'), hasCustomOverrides: false }
  }
  const obj = raw as Record<string, unknown>
  const presetMeta = getTokenExchangePreset(
    typeof obj.preset === 'string' ? obj.preset : 'feishu_internal',
  )
  const base = createTokenExchangeFormState(presetMeta.id)
  const host = typeof obj.host === 'string' ? obj.host.trim() : ''
  const port = typeof obj.port === 'number' ? obj.port : 443
  const path =
    typeof obj.path === 'string' && obj.path.trim() ? obj.path.trim() : base.endpointInput
  const endpointInput = host
    ? `https://${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}${port !== 443 ? `:${port}` : ''}${path}`
    : path

  const state: TokenExchangeFormState = {
    preset: presetMeta.id,
    endpointInput,
    method: obj.method === 'GET' ? 'GET' : obj.method === 'POST' ? 'POST' : base.method,
    credentialEncoding:
      obj.credential_encoding === 'basic_auth' ||
      obj.credential_encoding === 'form_body' ||
      obj.credential_encoding === 'json_body' ||
      obj.credential_encoding === 'query_params'
        ? obj.credential_encoding
        : base.credentialEncoding,
    idField: typeof obj.id_field === 'string' && obj.id_field ? obj.id_field : base.idField,
    secretField:
      typeof obj.secret_field === 'string' && obj.secret_field
        ? obj.secret_field
        : base.secretField,
    scope: typeof obj.scope === 'string' ? obj.scope : '',
    audience: typeof obj.audience === 'string' ? obj.audience : '',
    resource: typeof obj.resource === 'string' ? obj.resource : '',
    extraParams: Array.isArray(obj.extra_params)
      ? obj.extra_params
          .filter(
            (item): item is Record<string, unknown> =>
              Boolean(item) && typeof item === 'object' && !Array.isArray(item),
          )
          .slice(0, 8)
          .map((item) => ({
            name: typeof item.name === 'string' ? item.name : '',
            value: typeof item.value === 'string' ? item.value : '',
          }))
      : [],
    tokenPointer:
      typeof obj.token_pointer === 'string' && obj.token_pointer
        ? obj.token_pointer
        : base.tokenPointer,
    expiresInPointer:
      typeof obj.expires_in_pointer === 'string' ? obj.expires_in_pointer : base.expiresInPointer,
    defaultTtlSeconds:
      typeof obj.default_ttl_seconds === 'number'
        ? String(obj.default_ttl_seconds)
        : base.defaultTtlSeconds,
    successCodePointer:
      typeof obj.success_code_pointer === 'string'
        ? obj.success_code_pointer
        : base.successCodePointer,
    successCodeValue:
      typeof obj.success_code_value === 'string' ? obj.success_code_value : base.successCodeValue,
    injectionMode:
      obj.injection_mode === 'header' ||
      obj.injection_mode === 'query' ||
      obj.injection_mode === 'bearer'
        ? obj.injection_mode
        : base.injectionMode,
    injectionName: typeof obj.injection_name === 'string' ? obj.injection_name : base.injectionName,
  }

  const hasCustomOverrides =
    state.preset === 'custom' ||
    state.method !== base.method ||
    state.credentialEncoding !== base.credentialEncoding ||
    state.idField !== base.idField ||
    state.secretField !== base.secretField ||
    Boolean(state.scope) ||
    Boolean(state.audience) ||
    Boolean(state.resource) ||
    state.extraParams.length > 0 ||
    state.tokenPointer !== base.tokenPointer ||
    state.expiresInPointer !== base.expiresInPointer ||
    state.defaultTtlSeconds !== base.defaultTtlSeconds ||
    state.successCodePointer !== base.successCodePointer ||
    state.injectionMode !== base.injectionMode ||
    state.injectionName !== base.injectionName ||
    (state.preset !== 'oauth2_client_credentials' && state.endpointInput !== base.endpointInput)

  return { state, hasCustomOverrides }
}

export function parseTokenEndpointInput(
  raw: string,
  primaryHost?: string,
  primaryPort?: number,
): { host?: string; port?: number; path: string } {
  const trimmed = raw.trim()
  if (!trimmed) {
    throw new Error('Enter a token endpoint path or HTTPS URL.')
  }
  if (/^http:\/\//i.test(trimmed)) {
    throw new Error('Token exchange endpoint requires HTTPS.')
  }
  if (/^https:\/\//i.test(trimmed)) {
    let url: URL
    try {
      url = new URL(trimmed)
    } catch {
      throw new Error('Enter a valid HTTPS token endpoint URL.')
    }
    if (url.username || url.password || trimmed.includes('?') || trimmed.includes('#')) {
      throw new Error('Token endpoint URL must not include credentials, query or fragment.')
    }
    const host = url.hostname.replace(/^\[|\]$/g, '')
    const port = Number(url.port || 443)
    const path = url.pathname || '/'
    if (/(^|\/)\.{1,2}(\/|$)|%(2e|2f|5c|00)/i.test(path)) {
      throw new Error('Token endpoint path must not contain path traversal.')
    }
    if (
      primaryHost &&
      host.toLowerCase() === primaryHost.toLowerCase() &&
      (primaryPort ?? 443) === port
    ) {
      return { path }
    }
    return { host, port, path }
  }
  if (
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.includes('?') ||
    trimmed.includes('#')
  ) {
    throw new Error('Token endpoint path must start with "/" without query parameters.')
  }
  if (/(^|\/)\.{1,2}(\/|$)|%(2e|2f|5c|00)/i.test(trimmed)) {
    throw new Error('Token endpoint path must not contain path traversal.')
  }
  return { path: trimmed }
}

export function serializeTokenExchangeConfig(
  state: TokenExchangeFormState,
  primaryHost?: string,
  primaryPort?: number,
): Record<string, unknown> {
  const meta = getTokenExchangePreset(state.preset)
  const rawEndpoint = state.endpointInput.trim() || meta.defaultPath
  const parsed = parseTokenEndpointInput(rawEndpoint, primaryHost, primaryPort)
  const out: Record<string, unknown> = {
    preset: state.preset,
    path: parsed.path,
    method: state.method,
    credential_encoding: state.credentialEncoding,
    token_pointer: state.tokenPointer.trim() || meta.tokenPointer,
    injection_mode: state.injectionMode,
  }
  if (parsed.host) {
    out.host = parsed.host
    out.port = parsed.port ?? 443
  }
  if (state.idField.trim()) out.id_field = state.idField.trim()
  if (state.secretField.trim()) out.secret_field = state.secretField.trim()
  if (state.scope.trim()) out.scope = state.scope.trim()
  if (state.audience.trim()) out.audience = state.audience.trim()
  if (state.resource.trim()) out.resource = state.resource.trim()
  const cleanedExtra = state.extraParams
    .map((item) => ({ name: item.name.trim(), value: item.value }))
    .filter((item) => item.name.length > 0)
    .slice(0, 8)
  if (cleanedExtra.length > 0) {
    out.extra_params = cleanedExtra
  }
  if (state.expiresInPointer.trim()) out.expires_in_pointer = state.expiresInPointer.trim()
  const ttl = Number(state.defaultTtlSeconds)
  if (Number.isInteger(ttl) && ttl >= 30 && ttl <= 86400) {
    out.default_ttl_seconds = ttl
  }
  if (state.successCodePointer.trim()) {
    out.success_code_pointer = state.successCodePointer.trim()
    out.success_code_value = state.successCodeValue.trim() || '0'
  }
  if (
    (state.injectionMode === 'header' || state.injectionMode === 'query') &&
    state.injectionName.trim()
  ) {
    out.injection_name = state.injectionName.trim()
  }
  return out
}

export function categoryForHttpAuth(mode: string | undefined): HttpAuthCategory {
  if (!mode || mode === 'none') return 'none'
  if (mode === 'token_exchange') return 'token_exchange'
  if (mode === 'request_signing') return 'request_signing'
  return 'static'
}

export type RequestSigningDialect =
  | 's3_sigv4'
  | 'volcengine_tos'
  | 'volcengine_v4'
  | 'tc3_hmac_sha256'
  | 'aws_sigv4'
  | 'hmac_sha256_header'
  | 'feishu_bot_sign'

export type RequestSigningPresetId =
  | 'volcengine_tos_native'
  | 'volcengine_tos_s3'
  | 'aws_s3'
  | 'volcengine_openapi'
  | 'tencent_tc3'
  | 'aws_sigv4'
  | 'feishu_bot_webhook'
  | 'hmac_webhook'

export interface RequestSigningFormState {
  preset: RequestSigningPresetId
  dialect: RequestSigningDialect
  region: string
  service: string
  payloadSigning: 'hashed' | 'unsigned_payload'
  virtualHostedBucket: string
  signatureHeader: string
  timestampHeader: string
  payloadTemplate: 'raw_body' | 'timestamp_dot_body' | 'timestamp_newline_body'
  outputEncoding: 'hex_lower' | 'base64'
  signaturePrefix: string
}

export interface RequestSigningPresetMeta {
  id: RequestSigningPresetId
  label: string
  dialect: RequestSigningDialect
  defaultService: string
  defaultRegion: string
  payloadSigning: 'hashed' | 'unsigned_payload'
  supportsUnsignedPayload: boolean
  supportsBucket: boolean
  requiresRegion: boolean
  requiresService: boolean
  credentialKind: 'access_key' | 'token'
  labels?: AccessKeyFieldLabels
}

export const REQUEST_SIGNING_PRESETS: readonly RequestSigningPresetMeta[] = [
  {
    id: 'volcengine_tos_native',
    label: 'Volcengine TOS (Native endpoint)',
    dialect: 'volcengine_tos',
    defaultService: 'tos',
    defaultRegion: '',
    payloadSigning: 'unsigned_payload',
    supportsUnsignedPayload: true,
    supportsBucket: true,
    requiresRegion: true,
    requiresService: false,
    credentialKind: 'access_key',
    labels: {
      idLabel: 'Access Key ID',
      idPlaceholder: 'AKLT...',
      secretLabel: 'Secret Access Key',
      showSessionToken: true,
    },
  },
  {
    id: 'volcengine_tos_s3',
    label: 'Volcengine TOS (S3-compatible endpoint)',
    dialect: 's3_sigv4',
    defaultService: 's3',
    defaultRegion: '',
    payloadSigning: 'unsigned_payload',
    supportsUnsignedPayload: true,
    supportsBucket: true,
    requiresRegion: true,
    requiresService: false,
    credentialKind: 'access_key',
    labels: {
      idLabel: 'Access Key ID',
      idPlaceholder: 'AKLT...',
      secretLabel: 'Secret Access Key',
      showSessionToken: true,
    },
  },
  {
    id: 'aws_s3',
    label: 'AWS S3 / S3-compatible storage',
    dialect: 's3_sigv4',
    defaultService: 's3',
    defaultRegion: '',
    payloadSigning: 'unsigned_payload',
    supportsUnsignedPayload: true,
    supportsBucket: true,
    requiresRegion: true,
    requiresService: false,
    credentialKind: 'access_key',
    labels: {
      idLabel: 'Access Key ID',
      idPlaceholder: 'AKIA...',
      secretLabel: 'Secret Access Key',
      showSessionToken: true,
    },
  },
  {
    id: 'volcengine_openapi',
    label: 'Volcengine OpenAPI V4',
    dialect: 'volcengine_v4',
    defaultService: '',
    defaultRegion: 'cn-north-1',
    payloadSigning: 'hashed',
    supportsUnsignedPayload: false,
    supportsBucket: false,
    requiresRegion: true,
    requiresService: true,
    credentialKind: 'access_key',
    labels: {
      idLabel: 'Access Key ID',
      idPlaceholder: 'AKLT...',
      secretLabel: 'Secret Access Key',
      showSessionToken: true,
    },
  },
  {
    id: 'tencent_tc3',
    label: 'Tencent Cloud API v3 (TC3)',
    dialect: 'tc3_hmac_sha256',
    defaultService: '',
    defaultRegion: '',
    payloadSigning: 'hashed',
    supportsUnsignedPayload: true,
    supportsBucket: false,
    requiresRegion: false,
    requiresService: true,
    credentialKind: 'access_key',
    labels: {
      idLabel: 'SecretId',
      idPlaceholder: 'AKID...',
      secretLabel: 'SecretKey',
      showSessionToken: true,
    },
  },
  {
    id: 'aws_sigv4',
    label: 'AWS Standard SigV4',
    dialect: 'aws_sigv4',
    defaultService: '',
    defaultRegion: '',
    payloadSigning: 'hashed',
    supportsUnsignedPayload: false,
    supportsBucket: false,
    requiresRegion: true,
    requiresService: true,
    credentialKind: 'access_key',
    labels: {
      idLabel: 'Access Key ID',
      idPlaceholder: 'AKIA...',
      secretLabel: 'Secret Access Key',
      showSessionToken: true,
    },
  },
  {
    id: 'feishu_bot_webhook',
    label: 'Feishu custom bot (signed webhook)',
    dialect: 'feishu_bot_sign',
    defaultService: '',
    defaultRegion: '',
    payloadSigning: 'hashed',
    supportsUnsignedPayload: false,
    supportsBucket: false,
    requiresRegion: false,
    requiresService: false,
    credentialKind: 'token',
  },
  {
    id: 'hmac_webhook',
    label: 'Generic Header HMAC webhook',
    dialect: 'hmac_sha256_header',
    defaultService: '',
    defaultRegion: '',
    payloadSigning: 'hashed',
    supportsUnsignedPayload: false,
    supportsBucket: false,
    requiresRegion: false,
    requiresService: false,
    credentialKind: 'token',
  },
]

export function getRequestSigningPreset(id: string | undefined): RequestSigningPresetMeta {
  return REQUEST_SIGNING_PRESETS.find((item) => item.id === id) ?? REQUEST_SIGNING_PRESETS[0]!
}

export interface VolcengineTosHostClassification {
  kind: 'tos_s3' | 'tos_native'
  bucket?: string
  region: string
}

export function classifyVolcengineTosHost(host: string): VolcengineTosHostClassification | null {
  const h = host.trim().toLowerCase()
  const tosS3Bucket = h.match(/^([a-z0-9][a-z0-9.-]*)\.tos-s3-([a-z0-9-]+)\.i?volces\.com$/)
  if (tosS3Bucket) {
    return { kind: 'tos_s3', bucket: tosS3Bucket[1]!, region: tosS3Bucket[2]! }
  }
  const tosS3Regional = h.match(/^tos-s3-([a-z0-9-]+)\.i?volces\.com$/)
  if (tosS3Regional) {
    return { kind: 'tos_s3', region: tosS3Regional[1]! }
  }
  const tosNativeBucket = h.match(/^([a-z0-9][a-z0-9.-]*)\.tos-([a-z0-9-]+)\.i?volces\.com$/)
  if (tosNativeBucket && !h.includes('.tos-s3-')) {
    return { kind: 'tos_native', bucket: tosNativeBucket[1]!, region: tosNativeBucket[2]! }
  }
  const tosNativeRegional = h.match(/^tos-([a-z0-9-]+)\.i?volces\.com$/)
  if (tosNativeRegional && !h.startsWith('tos-s3-')) {
    return { kind: 'tos_native', region: tosNativeRegional[1]! }
  }
  return null
}

export function createRequestSigningFormState(
  presetId: RequestSigningPresetId = 'volcengine_tos_native',
): RequestSigningFormState {
  const meta = getRequestSigningPreset(presetId)
  const isHmac = meta.dialect === 'hmac_sha256_header'
  return {
    preset: meta.id,
    dialect: meta.dialect,
    region: meta.defaultRegion,
    service: meta.defaultService,
    payloadSigning: meta.payloadSigning,
    virtualHostedBucket: '',
    signatureHeader: isHmac ? 'X-Hub-Signature-256' : '',
    timestampHeader: '',
    payloadTemplate: 'raw_body',
    outputEncoding: 'hex_lower',
    signaturePrefix: isHmac ? 'sha256=' : '',
  }
}

export function hydrateRequestSigningFormState(
  raw: unknown,
  host?: string,
): { state: RequestSigningFormState; hasCustomOverrides: boolean } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      state: createRequestSigningFormState('volcengine_tos_native'),
      hasCustomOverrides: false,
    }
  }
  const obj = raw as Record<string, unknown>
  const dialect = (
    typeof obj.dialect === 'string' ? obj.dialect : 's3_sigv4'
  ) as RequestSigningDialect
  const tosHost = host ? classifyVolcengineTosHost(host) : null
  let presetId: RequestSigningPresetId = 'aws_s3'
  if (dialect === 'volcengine_tos') presetId = 'volcengine_tos_native'
  else if (dialect === 's3_sigv4') {
    presetId = tosHost?.kind === 'tos_s3' ? 'volcengine_tos_s3' : 'aws_s3'
  } else if (dialect === 'volcengine_v4') presetId = 'volcengine_openapi'
  else if (dialect === 'tc3_hmac_sha256') presetId = 'tencent_tc3'
  else if (dialect === 'aws_sigv4') presetId = 'aws_sigv4'
  else if (dialect === 'feishu_bot_sign') presetId = 'feishu_bot_webhook'
  else if (dialect === 'hmac_sha256_header') presetId = 'hmac_webhook'

  const base = createRequestSigningFormState(presetId)
  const state: RequestSigningFormState = {
    preset: presetId,
    dialect,
    region: typeof obj.region === 'string' ? obj.region : base.region,
    service: typeof obj.service === 'string' ? obj.service : base.service,
    payloadSigning:
      obj.payload_signing === 'unsigned_payload'
        ? 'unsigned_payload'
        : obj.payload_signing === 'hashed'
          ? 'hashed'
          : base.payloadSigning,
    virtualHostedBucket:
      typeof obj.virtual_hosted_bucket === 'string' ? obj.virtual_hosted_bucket : '',
    signatureHeader:
      typeof obj.signature_header === 'string' ? obj.signature_header : base.signatureHeader,
    timestampHeader: typeof obj.timestamp_header === 'string' ? obj.timestamp_header : '',
    payloadTemplate:
      obj.payload_template === 'timestamp_dot_body' ||
      obj.payload_template === 'timestamp_newline_body' ||
      obj.payload_template === 'raw_body'
        ? obj.payload_template
        : base.payloadTemplate,
    outputEncoding:
      obj.output_encoding === 'base64' || obj.output_encoding === 'hex_lower'
        ? obj.output_encoding
        : base.outputEncoding,
    signaturePrefix:
      typeof obj.signature_prefix === 'string' ? obj.signature_prefix : base.signaturePrefix,
  }
  const hasCustomOverrides =
    state.payloadSigning !== base.payloadSigning ||
    (Boolean(base.service) && state.service !== base.service) ||
    (dialect === 'hmac_sha256_header' &&
      (state.signatureHeader !== base.signatureHeader ||
        Boolean(state.timestampHeader) ||
        state.payloadTemplate !== base.payloadTemplate ||
        state.outputEncoding !== base.outputEncoding ||
        state.signaturePrefix !== base.signaturePrefix))
  return { state, hasCustomOverrides }
}

export interface InferredUrlHttpAuth {
  authentication?: 'request_signing'
  signing: RequestSigningFormState
  allowedMethods?: string
  suggestSigningPrompt?: boolean
}

export function inferHttpAuthFromUrl(rawUrl: string): InferredUrlHttpAuth | null {
  const trimmed = rawUrl.trim()
  if (!/^https?:\/\//i.test(trimmed)) return null
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return null
  }
  const host = parsed.hostname.toLowerCase()

  // 1 & 2. Volcengine TOS (S3-compatible `tos-s3-*` vs Native `tos-*`)
  const tosMatch = classifyVolcengineTosHost(host)
  if (tosMatch) {
    const state = createRequestSigningFormState(
      tosMatch.kind === 'tos_s3' ? 'volcengine_tos_s3' : 'volcengine_tos_native',
    )
    if (tosMatch.bucket) state.virtualHostedBucket = tosMatch.bucket
    state.region = tosMatch.region
    return { authentication: 'request_signing', signing: state }
  }

  // 3. AWS S3 virtual-hosted or regional endpoint
  const awsS3Bucket = host.match(
    /^([a-z0-9][a-z0-9.-]*)\.s3[.-]([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$/,
  )
  if (awsS3Bucket && awsS3Bucket[2] !== 'accelerate') {
    const state = createRequestSigningFormState('aws_s3')
    state.virtualHostedBucket = awsS3Bucket[1]!
    state.region = awsS3Bucket[2]!
    return { authentication: 'request_signing', signing: state }
  }
  const awsS3Regional = host.match(/^s3[.-]([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$/)
  if (awsS3Regional) {
    const state = createRequestSigningFormState('aws_s3')
    state.region = awsS3Regional[1]!
    return { authentication: 'request_signing', signing: state }
  }

  // 4. Tencent Cloud API v3: <service>[.<region>].tencentcloudapi.com
  const tc3Match = host.match(/^([a-z0-9-]+)(?:\.([a-z0-9-]+))?\.tencentcloudapi\.com$/)
  if (tc3Match) {
    const state = createRequestSigningFormState('tencent_tc3')
    state.service = tc3Match[1]!
    if (tc3Match[2]) state.region = tc3Match[2]!
    return { authentication: 'request_signing', signing: state }
  }

  // 5. Known Volcengine OpenAPI V4 endpoints
  const VOLC_HOST_MAP: Record<string, { service: string; region: string }> = {
    'sms.volcengineapi.com': { service: 'volcSMS', region: 'cn-north-1' },
    'iam.volcengineapi.com': { service: 'iam', region: 'cn-north-1' },
    'billing.volcengineapi.com': { service: 'billing', region: 'cn-north-1' },
    'sts.volcengineapi.com': { service: 'sts', region: 'cn-north-1' },
    'open.volcengineapi.com': { service: '', region: 'cn-north-1' },
  }
  if (Object.hasOwn(VOLC_HOST_MAP, host)) {
    const mapped = VOLC_HOST_MAP[host]!
    const state = createRequestSigningFormState('volcengine_openapi')
    state.service = mapped.service
    state.region = mapped.region
    return { authentication: 'request_signing', signing: state }
  }
  const volcTls = host.match(/^tls-([a-z0-9-]+)\.i?volces\.com$/)
  if (volcTls) {
    const state = createRequestSigningFormState('volcengine_openapi')
    state.service = 'TLS'
    state.region = volcTls[1]!
    return { authentication: 'request_signing', signing: state }
  }

  // 6. Feishu / Lark custom bot webhook: open.(feishu.cn|larksuite.com)/open-apis/bot/v2/hook/...
  if (
    (host === 'open.feishu.cn' || host === 'open.larksuite.com') &&
    parsed.pathname.startsWith('/open-apis/bot/v2/hook/')
  ) {
    return {
      signing: createRequestSigningFormState('feishu_bot_webhook'),
      allowedMethods: 'POST',
      suggestSigningPrompt: true,
    }
  }

  return null
}

export function validateTosEndpointMismatch(
  state: RequestSigningFormState,
  host: string,
): string | null {
  const tos = classifyVolcengineTosHost(host)
  if (!tos) return null
  if (state.dialect === 'volcengine_tos' && tos.kind === 'tos_s3') {
    return 'Volcengine S3-compatible endpoint (tos-s3-*) requires the Volcengine TOS (S3-compatible) preset.'
  }
  if (state.dialect === 's3_sigv4' && tos.kind === 'tos_native') {
    return 'Volcengine native TOS endpoint (tos-*) requires the Volcengine TOS (Native) preset.'
  }
  return null
}

export function validateRequestSigningEndpoint(
  state: RequestSigningFormState,
  host: string,
): string | null {
  const mismatch = validateTosEndpointMismatch(state, host)
  if (mismatch) return mismatch
  if (state.dialect === 'hmac_sha256_header' && !state.signatureHeader.trim()) {
    return 'Signature header name is required.'
  }
  const meta = getRequestSigningPreset(state.preset)
  if (meta.requiresRegion && !state.region.trim()) {
    return 'Signing region is required.'
  }
  if (meta.requiresService && !state.service.trim()) {
    return 'Signing service name is required.'
  }
  return null
}

export function serializeRequestSigningConfig(
  state: RequestSigningFormState,
): Record<string, unknown> {
  if (state.dialect === 'feishu_bot_sign') {
    return { dialect: 'feishu_bot_sign' }
  }
  if (state.dialect === 'hmac_sha256_header') {
    const out: Record<string, unknown> = {
      dialect: 'hmac_sha256_header',
      signature_header: state.signatureHeader.trim(),
      payload_template: state.payloadTemplate,
      output_encoding: state.outputEncoding,
    }
    if (state.timestampHeader.trim()) out.timestamp_header = state.timestampHeader.trim()
    if (state.signaturePrefix) out.signature_prefix = state.signaturePrefix
    return out
  }
  const meta = getRequestSigningPreset(state.preset)
  const out: Record<string, unknown> = {
    dialect: state.dialect,
    payload_signing: meta.supportsUnsignedPayload ? state.payloadSigning : 'hashed',
  }
  if (state.region.trim()) out.region = state.region.trim()
  const svc = state.service.trim() || meta.defaultService
  if (svc) out.service = svc
  if (meta.supportsBucket && state.virtualHostedBucket.trim()) {
    out.virtual_hosted_bucket = state.virtualHostedBucket.trim()
  }
  return out
}
