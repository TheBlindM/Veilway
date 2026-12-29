import { captureAuthentication, expireAuthentication } from '../../lib/auth-session'
import { ApiError, type ApplicationDetail } from '../../lib/api'

export interface ExperimentalApprovalSettings {
  enabled: boolean
  ai_enabled: boolean
  endpoint_url: string
  model: string
  has_api_key: boolean
  include_redacted_summary: boolean
}

export interface UpdateExperimentalApprovalSettingsInput {
  enabled?: boolean
  ai_enabled?: boolean
  endpoint_url?: string
  model?: string
  api_key?: string
  clear_api_key?: boolean
  include_redacted_summary?: boolean
}

export interface AiConnectivityTestResult {
  ok: boolean
  verdict: string | null
  latency_ms: number
  circuit_open: boolean
  message: string
}

export interface QueryLimits {
  rows: number
  response_bytes: number
  timeout_ms: number
}

export interface SqlTableRule {
  name: string
  columns: string[]
}

export interface SqlGuardPolicy {
  database: string
  tables: SqlTableRule[]
  allow_catalog: boolean
  limits: QueryLimits
}

export interface RedisGuardPolicy {
  database: number
  key_prefixes: string[]
  commands: string[]
  limits: QueryLimits
}

export interface HttpRouteRule {
  method: string
  path: string
  query_fields: string[]
  request_fields: string[]
  response_fields: string[]
}

export interface HttpGuardPolicy {
  routes: HttpRouteRule[]
}

export interface ControlledShellPolicy {
  template: 'diagnostic' | 'operations' | 'custom'
  services: string[]
  allow_patterns: string[]
  deny: string[]
  approve: string[]
  ai: boolean
}

export interface SshGuardPolicy {
  mode: 'fixed' | 'controlled'
  commands: string[]
  controlled?: ControlledShellPolicy
}

export type GuardPolicy =
  | ({ kind: 'mysql_query_only' } & SqlGuardPolicy)
  | ({ kind: 'postgres_query_only' } & SqlGuardPolicy)
  | ({ kind: 'redis_query_only' } & RedisGuardPolicy)
  | ({ kind: 'http_routes' } & HttpGuardPolicy)
  | ({ kind: 'ssh_restricted' } & SshGuardPolicy)

export interface PermissionRules {
  deny: string[]
  approve: string[]
  ai: boolean
}

export interface TemplateBinding {
  template_id: string
  version: number
  follow_latest: boolean
}

export interface PermissionTemplate {
  id: string
  family: string
  name: string
  version: number
  builtin: boolean
  created_at?: string
  rules: PermissionRules
}

export interface ExperimentalApprovalConfig {
  enabled: boolean
  policy?: GuardPolicy
  rules: PermissionRules
  template_binding?: TemplateBinding | null
}

export interface PendingApprovalItem {
  id: string
  session_id: string
  workspace_id: string
  application_id: string
  application_name: string
  protocol: string
  operation_group: string
  summary: string
  ai_risk: string
  reusable: boolean
  initiator_subject: string
  device_id: string
  is_shared_space: boolean
  expires_at: number
}

export interface DeniedObjectView {
  kind: string
  name?: string
  table?: string
  command?: string
  key_prefix_miss?: string
  method?: string
  path?: string
  location?: string
  field?: string
}

export interface OperationAuditRecord {
  id: string
  workspace_id: string
  session_id: string
  sequence: number
  application_id: string
  application_name: string
  policy_revision: number
  protocol: string
  operation: string
  operation_group: string
  statement_kind?: string
  decision: 'allow' | 'deny'
  reason: string
  template_id?: string
  template_version?: number
  review?: {
    group?: string
    ai?: string
    decision?: string
    reviewer?: { issuer: string; subject: string }
  }
  actor_issuer?: string
  actor_subject?: string
  device_id?: string
  denied_object?: DeniedObjectView
  outcome: string
  row_count?: number | null
  byte_count?: number | null
  latency_ms?: number | null
  delivery_interrupted: boolean
  occurred_at: string
}

export const REDIS_READ_COMMANDS = [
  'GET',
  'MGET',
  'TYPE',
  'EXISTS',
  'HGET',
  'HMGET',
  'HGETALL',
  'HEXISTS',
  'HLEN',
  'TTL',
  'PTTL',
  'STRLEN',
  'LLEN',
  'SCARD',
  'ZCARD',
] as const

export function groupsForFamily(family: string): string[] {
  switch (family) {
    case 'sql':
      return ['select', 'catalog', 'prepared']
    case 'redis':
      return ['get', 'multi', 'hash', 'metadata']
    case 'http':
      return ['read', 'post', 'update', 'delete']
    case 'shell':
      return ['identity', 'system', 'storage', 'status', 'logs', 'restart']
    case 'fixed':
      return ['exec']
    default:
      return []
  }
}

export function familyForGuardPolicy(policy?: GuardPolicy): string {
  if (!policy) return 'sql'
  switch (policy.kind) {
    case 'mysql_query_only':
    case 'postgres_query_only':
      return 'sql'
    case 'redis_query_only':
      return 'redis'
    case 'http_routes':
      return 'http'
    case 'ssh_restricted':
      return policy.mode === 'controlled' ? 'shell' : 'fixed'
  }
}

export function defaultGuardPolicyForType(typeId: string, databaseHint = ''): GuardPolicy {
  const limits: QueryLimits = { rows: 100, response_bytes: 65536, timeout_ms: 5000 }
  switch (typeId) {
    case 'mysql-tunnel':
      return {
        kind: 'mysql_query_only',
        database: databaseHint || 'app_db',
        tables: [{ name: 'orders', columns: ['id', 'status'] }],
        allow_catalog: true,
        limits,
      }
    case 'postgres-tunnel':
      return {
        kind: 'postgres_query_only',
        database: databaseHint || 'app_db',
        tables: [{ name: 'orders', columns: ['id', 'status'] }],
        allow_catalog: true,
        limits,
      }
    case 'redis-tunnel':
      return {
        kind: 'redis_query_only',
        database: 0,
        key_prefixes: ['app:'],
        commands: ['GET', 'MGET', 'EXISTS'],
        limits,
      }
    case 'http-tunnel':
      return {
        kind: 'http_routes',
        routes: [
          {
            method: 'GET',
            path: '/v1/items',
            query_fields: ['limit'],
            request_fields: [],
            response_fields: [],
          },
        ],
      }
    case 'ssh-tunnel':
    default:
      return {
        kind: 'ssh_restricted',
        mode: 'controlled',
        commands: [],
        controlled: {
          template: 'diagnostic',
          services: [],
          allow_patterns: [],
          deny: [],
          approve: [],
          ai: false,
        },
      }
  }
}

async function approvalRequest<T>(method: string, path: string, body?: unknown): Promise<T> {
  const auth = captureAuthentication(method)
  const headers: Record<string, string> = { ...auth.headers }
  if (body !== undefined) headers['content-type'] = 'application/json'
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(15_000),
  })
  if (res.status === 401) {
    expireAuthentication(auth)
  }
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}))
    throw new ApiError(
      payload?.error?.code || 'INTERNAL',
      payload?.error?.message || `Request failed with status ${res.status}`,
      res.status,
      payload?.error?.request_id,
      payload?.error?.details,
    )
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export const experimentalApprovalApi = {
  getSettings(): Promise<ExperimentalApprovalSettings> {
    return approvalRequest('GET', '/api/v1/system-settings/experimental-approval')
  },
  updateSettings(
    input: UpdateExperimentalApprovalSettingsInput,
  ): Promise<ExperimentalApprovalSettings> {
    return approvalRequest('PUT', '/api/v1/system-settings/experimental-approval', input)
  },
  testAi(input: {
    endpoint_url?: string
    model?: string
    api_key?: string
  }): Promise<AiConnectivityTestResult> {
    return approvalRequest('POST', '/api/v1/system-settings/experimental-approval/test-ai', input)
  },
  listTemplates(): Promise<{ templates: PermissionTemplate[] }> {
    return approvalRequest('GET', '/api/v1/experimental/approval/templates')
  },
  publishTemplate(input: {
    template_id?: string
    name: string
    family: string
    rules: PermissionRules
  }): Promise<PermissionTemplate> {
    return approvalRequest('POST', '/api/v1/experimental/approval/templates', input)
  },
  updateApplicationTemplateBinding(
    slug: string,
    applicationId: string,
    input:
      | {
          action: 'bind'
          template_id: string
          version: number
          follow_latest: boolean
          expected_config_version?: number
        }
      | {
          action: 'unbind'
          expected_config_version?: number
        },
  ): Promise<ApplicationDetail> {
    return approvalRequest(
      'POST',
      `/api/v1/experimental/approval/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(applicationId)}/template`,
      input,
    )
  },
  listPending(): Promise<{ items: PendingApprovalItem[] }> {
    return approvalRequest('GET', '/api/v1/experimental/approval/pending')
  },
  decidePending(
    id: string,
    decision: 'allow_once' | 'allow_10m' | 'deny',
  ): Promise<{ accepted: boolean; id: string; decision: string }> {
    return approvalRequest(
      'POST',
      `/api/v1/experimental/approval/pending/${encodeURIComponent(id)}/decide`,
      { decision },
    )
  },
  listOperations(
    slug: string,
    params: {
      application_id?: string
      session_id?: string
      decision?: string
      protocol?: string
      limit?: number
      offset?: number
    } = {},
  ): Promise<{ operations: OperationAuditRecord[] }> {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') qs.set(k, String(v))
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return approvalRequest(
      'GET',
      `/api/v1/experimental/approval/workspaces/${encodeURIComponent(slug)}/operations${suffix}`,
    )
  },
}
