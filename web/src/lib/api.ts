// Authentication is discovered before protected routes load. Bootstrap tokens are
// tab-scoped; OIDC uses an HttpOnly cookie and an in-memory CSRF token.
import { captureAuthentication, expireAuthentication } from './auth-session'
export { clearToken, getToken, setAuthExpiredHandler, setToken } from './auth-session'

export class ApiError extends Error {
  constructor(
    public code: string,
    message: string,
    public status: number,
    public requestId?: string,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

export type WorkspaceRole = 'owner' | 'editor' | 'viewer'

export interface UserSummary {
  id: string
  email: string
  display_name: string
  active: boolean
  platform_admin: boolean
  created_at: number
}

export interface SystemSettings {
  allow_registration: boolean
}

export interface WorkspaceMember {
  workspace_id: string
  user: UserSummary
  role: WorkspaceRole
  active: boolean
  version: number
}

export interface WorkspaceInvitation {
  id: string
  workspace_id: string
  workspace_slug: string
  email: string
  role: WorkspaceRole
  invited_by: string
  status: string
  created_at: number
  expires_at: number
  accepted_by?: string | null
}

export interface Workspace {
  id: string
  slug: string
  display_name: string
  role?: WorkspaceRole | null
  member_count?: number
  application_count?: number
  last_activity_at?: string | null
}

export interface Capability {
  id: string
  revoked_at: string | null
  rate_limit_per_minute: number | null
  tool_patterns: string[]
  expires_at: string
}

export interface AuditContext {
  user_id: string | null
  user_name: string | null
  device_name: string | null
  runtime_session_id: string | null
  client_type: string | null
  application_id: string | null
  application_name: string | null
  operation: string | null
}
export interface ExecutionLogPolicy {
  enabled: boolean
  retention_days: number
  max_body_bytes: number
  minimum_role: 'owner' | 'editor' | 'viewer'
}
export interface ExecutionLogContent {
  input: { text: string; truncated: boolean }
  output: { text: string; truncated: boolean } | null
  redacted: boolean
  expires_at: number
}
export interface AuditEvent {
  capability_id?: string | null
  agent_id?: string
  context?: AuditContext | null
  id: string
  session_id: string
  tool_name: string
  contract_version: number | null
  decision_allow: boolean
  mcp_request_id: string | null
  status: 'success' | 'denied' | 'error'
  error_code: string | null
  connector_ref: string | null
  implementation: {
    kind: string
    id: string
    version: string
    artifact_digest: string | null
    signer_key_id: string | null
  } | null
  latency_ms: number
  bytes_in: number
  bytes_out: number
  occurred_at: string
}

export interface ProxyRule {
  id: string
  slug: string
  upstream_base_url: string
  allowed_methods: string[]
  allowed_path_prefix: string
  allowed_headers: string[]
  credential_ref: string
  injection_mode: string
  injection_name: string | null
  timeout_ms: number
  max_response_bytes: number
}

export interface CreateProxyRuleInput {
  slug: string
  upstream_base_url: string
  allowed_methods: string[]
  allowed_path_prefix: string
  allowed_headers: string[]
  credential_ref: string
  injection_mode: string
  injection_name?: string
  timeout_ms: number
  max_response_bytes: number
}

export interface NetworkEndpoint {
  host: string
  port: number
}

export type SshAuthentication = 'password' | 'private_key' | 'certificate'

export interface ConnectionRoute {
  proxy: {
    url: string
    tls_ca_ref?: string | null
    credential_ref?: string | null
  } | null
  jump_hosts: {
    endpoint: NetworkEndpoint
    user: string
    credential_ref: string
    authentication: SshAuthentication
    host_key_sha256: string
  }[]
}

export interface SshTarget {
  created_by?: string | null
  id: string
  name: string
  host: string
  port: number
  user: string
  credential_ref: string
  authentication: SshAuthentication
  image_repo_allowlist: string[]
  host_key_sha256: string
  connection_route: ConnectionRoute
  description?: string | null
}

export interface SshConsoleState {
  version: number
  phase: 'draft' | 'legacy' | 'ready' | 'review'
  check_status: 'never' | 'passed' | 'failed'
  fingerprint: string
  checked_at: number | null
  error: string | null
}
export interface SshConsoleApplication extends SshTarget {
  console_state: SshConsoleState
}
export interface SshConnectionChange {
  host: string
  port: number
  user: string
  credential_ref: string
  authentication: SshAuthentication
  connection_route: ConnectionRoute
}
export interface SshConnectionProposal {
  id: string
  workspace_id: string
  target_id: string
  target_name: string
  base: SshConnectionChange
  proposed: SshConnectionChange
  note?: string | null
  status: 'pending' | 'approved' | 'rejected' | 'cancelled'
  created_by: string
  created_at: number
  decided_by?: string | null
  decided_at?: number | null
  decision_note?: string | null
}
export interface ConfigurationEvent {
  id: string
  action: string
  outcome: string
  occurred_at: number
  subject: string | null
}

export interface ApplicationPolicy {
  enabled: boolean
  max_duration_seconds: number
}

export interface ApplicationSummary {
  console_state?: SshConsoleState
  id: string
  name: string
  type_id: string
  operations: string[]
  policy: ApplicationPolicy
}

export interface AgentRuntimeSettings {
  public_origin: string
  audience: string
  runtime_package_url: string
  runtime_version: string
  export_ready: boolean
}
export interface DeviceApprover {
  issuer: string
  subject: string
}
export interface Installation {
  id: string
  version: number
  workspace_id: string
  workspace_slug: string
  device_name: string
  client_name: string
  jkt: string
  status: 'active' | 'revoked'
  approved_by: DeviceApprover
  application_ids: string[]
  created_at: number
  last_seen_at: number | null
  expires_at: number | null
  revoked_at: number | null
}
export interface DeviceEnrollment {
  requested_user_id?: string | null
  owner_user_id?: string | null
  reviewer_role?: WorkspaceRole | null
  id: string
  workspace_id: string
  workspace_slug: string
  device_name: string
  client_name: string
  jkt: string
  status: 'pending' | 'approved' | 'rejected' | 'consumed'
  version: number
  created_at: number
  expires_at: number
  application_ids: string[]
}
export interface DeviceRuntimeSession {
  id: string
  client_type: string
  started_at: number
  last_seen_at: number
  ended_at: number | null
}

export interface RedisPluginConnection {
  protocol: 'redis'
  endpoint: NetworkEndpoint
  key_prefix: string
  database?: number
  tls?: boolean
  tls_ca_ref?: string | null
  tls_client_identity_ref?: string | null
  route?: ConnectionRoute
}

export interface MysqlReadQuery {
  view: string
  columns: string[]
  filters: Record<string, string>
  order_by?: Array<{ column: string; direction: 'asc' | 'desc' }>
  max_rows: number
}

export interface MysqlPluginConnection {
  protocol: 'mysql'
  endpoint: NetworkEndpoint
  database: string
  queries: Record<string, MysqlReadQuery>
  tls?: boolean
  tls_ca_ref?: string | null
  tls_client_identity_ref?: string | null
  route?: ConnectionRoute
}

export type PluginConnection = RedisPluginConnection | MysqlPluginConnection

export interface MysqlTarget {
  id: string
  name: string
  connection: MysqlPluginConnection
  credential_ref: string
  policy: ApplicationPolicy
}

export interface RedisTarget {
  id: string
  name: string
  connection: RedisPluginConnection
  credential_ref: string
  policy: ApplicationPolicy
}

export interface CreateMysqlTargetInput {
  name: string
  credential_ref: string
  connection: MysqlPluginConnection
}

export interface CreateRedisTargetInput {
  name: string
  credential_ref: string
  connection: RedisPluginConnection
}

export interface CreateSshTargetInput {
  managed?: boolean
  expected_version?: number
  name: string
  host: string
  port: number
  user: string
  credential_ref: string
  authentication?: SshAuthentication
  image_repo_allowlist: string[]
  host_key_sha256: string
  connection_route?: ConnectionRoute
  description?: string
}

export interface AcrCredential {
  id: string
  name: string
  registry: string
  credential_ref: string
}

export interface CreateAcrCredentialInput {
  name: string
  registry: string
  credential_ref: string
}

export type CredentialKind = 'password' | 'keypair' | 'token' | 'certificate'

export interface CredentialSummary {
  material_owner_id?: string | null
  id: string
  name: string
  kind: CredentialKind
  description: string | null
  referenced_count: number
  created_by: string
  created_at: string
  updated_at: string
}

export type CredentialData =
  | {
      type: 'password'
      username?: string
      password: string
    }
  | {
      type: 'keypair'
      private_key: string
      passphrase?: string
      public_key?: string
    }
  | {
      type: 'token'
      secret: string
    }
  | {
      type: 'certificate'
      client_cert: string
      private_key: string
      ca_cert?: string
    }

export interface CreateCredentialInput {
  name: string
  kind: CredentialKind
  description?: string
  data: Record<string, unknown>
}

export interface UpdateCredentialInput {
  name?: string
  description?: string
  data?: Record<string, unknown>
}

export type PluginLifecycle = 'installed' | 'enabled' | 'bound' | 'disabled'
export type PluginSurface = 'direct' | 'discovery'

export interface PluginPack {
  id: string
  surface: PluginSurface
  tools: string[]
}

export interface PluginPermissions {
  network_hosts: string[]
  network_path_prefixes?: string[]
  network_methods?: string[]
  credential_types: string[]
  broker_operations?: string[]
  max_concurrency: number | null
}

export type PluginSecurityStatus = 'unverified' | 'verified' | 'quarantined'

export interface PluginPackageProvenance {
  artifact_ref: string
  artifact_digest: string
  manifest_digest: string
  runtime_digest: string
  sbom_digest: string
  signer_key_id: string
  verified_at: string
}

export interface PluginSecurity {
  status: PluginSecurityStatus
  provenance?: PluginPackageProvenance
  quarantine_reason?: string
}

export interface PluginSummary {
  id: string
  version: string
  namespace: string
  display_name: string
  publisher: string
  lifecycle: PluginLifecycle
  permissions: PluginPermissions
  packs: PluginPack[]
  action_count: number
  security: PluginSecurity
}

export interface PluginCatalogEntry {
  id: string
  version: string
  namespace: string
  display_name: string
  publisher: string
  description: string
  categories: string[]
  artifact_digest: string
  permissions: PluginPermissions
  packs: PluginPack[]
  action_count: number
  installed: PluginSummary | null
}

export interface PluginHealth {
  status: 'healthy' | 'unhealthy' | 'starting' | 'stopped'
  detail: string | null
}

export interface PluginActionDiff {
  id: string
  old_contract_version: number
  new_contract_version: number
  schema_changed: boolean
  risk_changed: boolean
  side_effect_changed: boolean
  idempotency_changed: boolean
  resource_binding_changed: boolean
  connector_changed: boolean
}

export interface PluginPermissionDiff {
  field: string
  added: string[]
  removed: string[]
  old_max_concurrency: number | null
  new_max_concurrency: number | null
}

export interface PluginManifestDiff {
  from_version: string
  to_version: string
  added_actions: string[]
  removed_actions: string[]
  changed_actions: PluginActionDiff[]
  added_packs: string[]
  removed_packs: string[]
  changed_packs: string[]
  permission_changes: PluginPermissionDiff[]
}

export interface PluginUpgradePreview {
  plugin_id: string
  current_version: string
  candidate_version: string
  artifact_digest: string
  security: PluginSecurity
  diff: PluginManifestDiff
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const authentication = captureAuthentication(method)
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    redirect: 'error',
    headers: {
      'content-type': 'application/json',
      ...authentication.headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })

  if (!res.ok) {
    let code = 'INTERNAL'
    let message = `request failed with status ${res.status}`
    let requestId: string | undefined
    try {
      const err = await res.json()
      code = err?.error?.code ?? code
      message = err?.error?.message ?? message
      requestId = err?.error?.request_id
    } catch {
      // non-JSON error body; keep defaults
    }
    // A delayed request from an earlier sign-in must not expire its replacement.
    if (res.status === 401) expireAuthentication(authentication)
    throw new ApiError(code, message, res.status, requestId)
  }

  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export const api = {
  transferWorkspaceOwnership: (
    slug: string,
    target: string,
    ownerVersion: number,
    targetVersion: number,
  ) =>
    request<void>('POST', `/api/v1/workspaces/${encodeURIComponent(slug)}/ownership`, {
      target_user_id: target,
      owner_version: ownerVersion,
      target_version: targetVersion,
    }),
  listMemberApplications: (slug: string, user: string) =>
    request<
      {
        application_id: string
        name: string
        operations: string[]
        available_operations: string[]
      }[]
    >(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/members/${encodeURIComponent(user)}/applications`,
    ),
  grantMemberOperations: (slug: string, user: string, app: string, operations: string[]) =>
    request<void>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/members/${encodeURIComponent(user)}/applications/${encodeURIComponent(app)}`,
      { operations },
    ),
  listFilteredAuditEvents: (slug: string, filter: Record<string, string | number>) =>
    request<{ events: AuditEvent[] }>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/audit-events?${new URLSearchParams(Object.entries(filter).map(([key, value]) => [key, String(value)])).toString()}`,
    ),
  lookupWorkspaceInvitation: (token: string) =>
    request<WorkspaceInvitation>('POST', '/api/v1/auth/invitation', { invitation_token: token }),
  listWorkspaces: () => request<Workspace[]>('GET', '/api/v1/workspaces'),
  createWorkspace: (slug: string, displayName: string) =>
    request<Workspace>('POST', '/api/v1/workspaces', {
      slug,
      display_name: displayName,
    }),

  listCapabilities: (slug: string) =>
    request<Capability[]>('GET', `/api/v1/workspaces/${slug}/capabilities`),
  createCapability: (
    slug: string,
    input: {
      tool_patterns: string[]
      ttl_minutes: number
      rate_limit_per_minute: number | null
      agent_id?: string
      resource_constraints?: Record<string, string[]>
    },
  ) => request<Capability>('POST', `/api/v1/workspaces/${slug}/capabilities`, input),
  revokeCapability: (slug: string, id: string) =>
    request<void>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/capabilities/${encodeURIComponent(id)}/revoke`,
    ),

  listAuditEvents: (slug: string, limit = 50) =>
    request<{ events: AuditEvent[] }>(
      'GET',
      `/api/v1/workspaces/${slug}/audit-events?limit=${limit}`,
    ),

  getExecutionLogContent: (slug: string, id: string) =>
    request<{ content: ExecutionLogContent | null }>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/audit-events/${encodeURIComponent(id)}/content`,
    ),
  getExecutionLogPolicy: (slug: string) =>
    request<ExecutionLogPolicy>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/execution-log-policy`,
    ),
  updateExecutionLogPolicy: (slug: string, policy: ExecutionLogPolicy) =>
    request<ExecutionLogPolicy>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/execution-log-policy`,
      policy,
    ),

  listProxyRules: (slug: string) =>
    request<ProxyRule[]>('GET', `/api/v1/workspaces/${slug}/proxy-rules`),
  createProxyRule: (slug: string, input: CreateProxyRuleInput) =>
    request<ProxyRule>('POST', `/api/v1/workspaces/${slug}/proxy-rules`, input),

  listSshTargets: (slug: string) =>
    request<SshTarget[]>('GET', `/api/v1/workspaces/${slug}/ssh-targets`),
  listSshConsoleApplications: (slug: string) =>
    request<SshConsoleApplication[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-console`,
    ),
  listSshConnectionProposals: (slug: string, status?: SshConnectionProposal['status']) =>
    request<{ proposals: SshConnectionProposal[] }>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-connection-proposals${
        status ? `?status=${encodeURIComponent(status)}` : ''
      }`,
    ),
  createSshConnectionProposal: (
    slug: string,
    input: { target_id: string; proposed: SshConnectionChange; note?: string },
  ) =>
    request<{ proposal: SshConnectionProposal }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-connection-proposals`,
      input,
    ),
  approveSshConnectionProposal: (slug: string, id: string, note?: string) =>
    request<{
      proposal: SshConnectionProposal
      application: SshTarget
      console_state: SshConsoleState
    }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-connection-proposals/${encodeURIComponent(id)}/approve`,
      { note },
    ),
  rejectSshConnectionProposal: (slug: string, id: string, note?: string) =>
    request<{ proposal: SshConnectionProposal }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-connection-proposals/${encodeURIComponent(id)}/reject`,
      { note },
    ),
  cancelSshConnectionProposal: (slug: string, id: string, note?: string) =>
    request<{ proposal: SshConnectionProposal }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-connection-proposals/${encodeURIComponent(id)}/cancel`,
      { note },
    ),
  checkSshApplication: (
    slug: string,
    name: string,
    expected_version?: number,
    replace_host_trust = false,
  ) =>
    request<SshConsoleState>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-targets/${encodeURIComponent(name)}/check`,
      { expected_version, replace_host_trust },
    ),
  restoreSshAccess: (slug: string, name: string, expected_version: number) =>
    request<SshConsoleState>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-targets/${encodeURIComponent(name)}/restore-access`,
      { expected_version },
    ),
  listConfigurationEvents: (slug: string) =>
    request<{ events: ConfigurationEvent[] }>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/configuration-events`,
    ),
  listApplications: (slug: string) =>
    request<ApplicationSummary[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications`,
    ),
  listMysqlTargets: (slug: string) =>
    request<MysqlTarget[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/mysql-targets`,
    ),
  createMysqlTarget: (slug: string, input: CreateMysqlTargetInput) =>
    request<ApplicationSummary>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/mysql-targets`,
      input,
    ),
  deleteMysqlTarget: (slug: string, id: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/mysql-targets/${encodeURIComponent(id)}`,
    ),
  listRedisTargets: (slug: string) =>
    request<RedisTarget[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/redis-targets`,
    ),
  createRedisTarget: (slug: string, input: CreateRedisTargetInput) =>
    request<ApplicationSummary>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/redis-targets`,
      input,
    ),
  deleteRedisTarget: (slug: string, id: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/redis-targets/${encodeURIComponent(id)}`,
    ),
  setApplicationPolicy: (
    slug: string,
    id: string,
    policy: ApplicationPolicy,
  ) =>
    request<void>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/policy`,
      policy,
    ),
  getAgentRuntimeSettings: () =>
    request<AgentRuntimeSettings>('GET', '/api/v1/agent-runtime/settings'),
  lookupDeviceEnrollment: (user_code: string) =>
    request<DeviceEnrollment>('POST', '/api/v1/device-enrollments/lookup', { user_code }),
  approveDeviceEnrollment: (
    id: string,
    input: { expected_version: number; application_ids: string[]; ttl_days?: number },
  ) =>
    request<DeviceEnrollment>(
      'POST',
      `/api/v1/device-enrollments/${encodeURIComponent(id)}/approve`,
      input,
    ),
  rejectDeviceEnrollment: (id: string, expected_version: number) =>
    request<DeviceEnrollment>(
      'POST',
      `/api/v1/device-enrollments/${encodeURIComponent(id)}/reject`,
      { expected_version },
    ),
  listInstallations: (slug: string) =>
    request<Installation[]>('GET', `/api/v1/workspaces/${encodeURIComponent(slug)}/installations`),
  revokeInstallation: (slug: string, id: string) =>
    request<Installation>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/installations/${encodeURIComponent(id)}/revoke`,
      {},
    ),
  updateInstallationApplications: (
    slug: string,
    id: string,
    expected_version: number,
    application_ids: string[],
  ) =>
    request<Installation>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/installations/${encodeURIComponent(id)}/applications`,
      { expected_version, application_ids },
    ),
  listInstallationSessions: (slug: string, id: string) =>
    request<DeviceRuntimeSession[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/installations/${encodeURIComponent(id)}/sessions`,
    ),
  createSshTarget: (slug: string, input: CreateSshTargetInput) =>
    request<SshTarget>('POST', `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-targets`, input),
  getSshTarget: (slug: string, name: string) =>
    request<SshTarget>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-targets/${encodeURIComponent(name)}`,
    ),
  updateSshTarget: (slug: string, name: string, input: Partial<CreateSshTargetInput>) =>
    request<SshTarget>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-targets/${encodeURIComponent(name)}`,
      input,
    ),
  deleteSshTarget: (slug: string, name: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-targets/${encodeURIComponent(name)}`,
    ),
  updateSshConnection: (
    slug: string,
    name: string,
    input: {
      host_key_sha256: string
      connection_route: ConnectionRoute
      authentication?: SshAuthentication
      credential_ref?: string
    },
  ) =>
    request<SshTarget>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/ssh-targets/${encodeURIComponent(name)}/connection`,
      input,
    ),

  listAcrCredentials: (slug: string) =>
    request<AcrCredential[]>('GET', `/api/v1/workspaces/${slug}/acr-credentials`),
  createAcrCredential: (slug: string, input: CreateAcrCredentialInput) =>
    request<AcrCredential>('POST', `/api/v1/workspaces/${slug}/acr-credentials`, input),

  listCredentials: (slug: string) =>
    request<CredentialSummary[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials`,
    ),
  getCredential: (slug: string, id: string) =>
    request<CredentialSummary>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}`,
    ),
  createCredential: (slug: string, input: CreateCredentialInput) =>
    request<CredentialSummary>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials`,
      input,
    ),
  updateCredential: (slug: string, id: string, input: UpdateCredentialInput) =>
    request<CredentialSummary>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}`,
      input,
    ),
  deleteCredential: (slug: string, id: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}`,
    ),
  revealCredential: (slug: string, id: string) =>
    request<CredentialData>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}/reveal`,
      {},
    ),

  listPlugins: () => request<PluginSummary[]>('GET', '/api/v1/plugins'),
  listPluginCatalog: (query = '') =>
    request<PluginCatalogEntry[]>(
      'GET',
      `/api/v1/plugin-catalog${query.trim() ? `?q=${encodeURIComponent(query.trim())}` : ''}`,
    ),
  installCatalogPlugin: (pluginId: string, artifactDigest: string) =>
    request<PluginSummary>(
      'POST',
      `/api/v1/plugin-catalog/${encodeURIComponent(pluginId)}/install`,
      { artifact_digest: artifactDigest },
    ),
  installPlugin: (manifest: unknown) => request<PluginSummary>('POST', '/api/v1/plugins', manifest),
  admitPluginPackage: (pluginId: string, artifactDigest: string) =>
    request<PluginSummary>('POST', '/api/v1/plugins/packages/admit', {
      plugin_id: pluginId,
      artifact_digest: artifactDigest,
    }),
  previewPluginUpgrade: (pluginId: string, artifactDigest: string) =>
    request<PluginUpgradePreview>(
      'POST',
      `/api/v1/plugins/${encodeURIComponent(pluginId)}/upgrade/preview`,
      { artifact_digest: artifactDigest },
    ),
  upgradePlugin: (pluginId: string, artifactDigest: string, acknowledgeManifestChanges = false) =>
    request<PluginSummary>('POST', `/api/v1/plugins/${encodeURIComponent(pluginId)}/upgrade`, {
      artifact_digest: artifactDigest,
      acknowledge_manifest_changes: acknowledgeManifestChanges,
    }),
  rollbackPlugin: (pluginId: string) =>
    request<PluginSummary>('POST', `/api/v1/plugins/${encodeURIComponent(pluginId)}/rollback`, {}),
  enablePlugin: (pluginId: string) =>
    request<void>('POST', `/api/v1/plugins/${encodeURIComponent(pluginId)}/enable`, {}),
  disablePlugin: (pluginId: string) =>
    request<void>('POST', `/api/v1/plugins/${encodeURIComponent(pluginId)}/disable`, {}),
  pluginHealth: (pluginId: string) =>
    request<PluginHealth>('GET', `/api/v1/plugins/${encodeURIComponent(pluginId)}/health`),
  bindPlugin: (
    workspaceSlug: string,
    pluginId: string,
    packs: string[],
    credentialRefs: Record<string, string> = {},
    connections: Record<string, PluginConnection> = {},
  ) =>
    request<void>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(workspaceSlug)}/plugin-bindings/${encodeURIComponent(pluginId)}`,
      { packs, credential_refs: credentialRefs, connections },
    ),
  unbindPlugin: (workspaceSlug: string, pluginId: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(workspaceSlug)}/plugin-bindings/${encodeURIComponent(pluginId)}`,
    ),
  listWorkspaceMembers: (slug: string) =>
    request<WorkspaceMember[]>('GET', `/api/v1/workspaces/${encodeURIComponent(slug)}/members`),
  updateWorkspaceMember: (slug: string, userId: string, role: WorkspaceRole, version: number) =>
    request<WorkspaceMember>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/members/${encodeURIComponent(userId)}`,
      { role, version },
    ),
  removeWorkspaceMember: (slug: string, userId: string, version: number) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/members/${encodeURIComponent(userId)}`,
      { version },
    ),
  listWorkspaceInvitations: (slug: string) =>
    request<WorkspaceInvitation[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/invitations`,
    ),
  createWorkspaceInvitation: (slug: string, email: string, role: WorkspaceRole) =>
    request<{ invitation: WorkspaceInvitation; token: string }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/invitations`,
      { email, role },
    ),
  cancelWorkspaceInvitation: (slug: string, invitationId: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/invitations/${encodeURIComponent(invitationId)}`,
    ),
  acceptWorkspaceInvitation: (invitationToken: string) =>
    request<WorkspaceMember>('POST', '/api/v1/workspaces/invitations/accept', {
      invitation_token: invitationToken,
    }),
  listUsers: () => request<UserSummary[]>('GET', '/api/v1/users'),
  createUser: (data: {
    email: string
    display_name: string
    password: string
    platform_admin?: boolean
  }) => request<UserSummary>('POST', '/api/v1/users', data),
  updateUser: (
    id: string,
    data: { display_name?: string; active?: boolean; platform_admin?: boolean },
  ) => request<UserSummary>('PUT', `/api/v1/users/${encodeURIComponent(id)}`, data),
  resetUserPassword: (id: string, password: string) =>
    request<void>('POST', `/api/v1/users/${encodeURIComponent(id)}/password`, { password }),
  deleteUser: (id: string) => request<void>('DELETE', `/api/v1/users/${encodeURIComponent(id)}`),
  getSystemSettings: () => request<SystemSettings>('GET', '/api/v1/settings'),
  updateSystemSettings: (data: SystemSettings) =>
    request<SystemSettings>('PUT', '/api/v1/settings', data),
}
