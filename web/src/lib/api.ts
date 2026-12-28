// Authentication is discovered before protected routes load. Human sessions use
// an HttpOnly cookie and an in-memory CSRF token.
import { captureAuthentication, expireAuthentication } from './auth-session'
import type { RegistrationOptions } from './webauthn'
export {
  clearSession,
  establishLocalSession,
  establishOidcSession,
  setAuthExpiredHandler,
} from './auth-session'

export class ApiError extends Error {
  constructor(
    public code: string,
    message: string,
    public status: number,
    public requestId?: string,
    public details?: unknown,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

export type WorkspaceRole = 'owner' | 'editor' | 'member'

/**
 * Gateways older than the console answer new routes with a plain-text 404,
 * which would otherwise surface as "request failed with status 404".
 */
export function describeApiError(error: unknown, fallback: string): string {
  if (error instanceof ApiError) {
    if (error.code === 'INTERNAL' && error.status === 404)
      return 'This console is newer than the running gateway. Rebuild and restart the gateway, then refresh this page.'
    return error.message || fallback
  }
  return error instanceof Error ? error.message : fallback
}

export interface UserSummary {
  id: string
  username: string
  display_name: string
  active: boolean
  platform_admin: boolean
  created_at: number
}

export interface SystemSettings {
  allow_registration: boolean
}

export interface AccountPasskey {
  id: string
  name: string
  created_at: number
  last_used_at: number | null
}

export interface AccountSecurity {
  username: string
  display_name: string
  totp: {
    enabled: boolean
    confirmed_at: number | null
    recovery_codes_remaining: number
  }
  passkeys: AccountPasskey[]
  passkey_available: boolean
  passkey_unavailable_reason: string | null
  can_delete: boolean
  delete_blocked_reason: string | null
  delete_blockers?: {
    code: 'workspace_owner' | 'last_platform_admin'
    count?: number
    workspaces?: string[]
  }[]
}

export interface TotpSetup {
  secret: string
  otpauth_uri: string
}

export interface PasskeyRegistrationOptions {
  ceremony_id: string
  publicKey: RegistrationOptions
}

export interface WorkspaceMember {
  workspace_id: string
  user: UserSummary
  role: WorkspaceRole
  active: boolean
  version: number
  created_at: number
}

export interface WorkspaceProfile {
  id: string
  slug: string
  display_name: string
  description: string
  member_count: number
}

export interface WorkspaceJoinSettings {
  workspace_id: string
  invite_code: string | null
  invite_created_at: number | null
  invite_expires_at: number | null
  invite_role: WorkspaceRole
  link_ttl_seconds: number
  require_approval: boolean
  discoverable: boolean
  member_limit: number
  member_count: number
  version: number
}

export interface JoinPreview {
  workspace_slug: string
  display_name: string
  member_count: number
  member_limit: number
  require_approval: boolean
  role: WorkspaceRole
  expires_at: number | null
}

export interface JoinOutcome {
  status: 'member' | 'pending'
  workspace_slug: string
  role: WorkspaceRole
}

export interface WorkspaceJoinRequest {
  id: string
  workspace_id: string
  workspace_slug: string
  user: UserSummary
  role: WorkspaceRole
  source: 'code' | 'search'
  status: string
  created_at: number
}

export interface WorkspaceDiscovery {
  id: string
  slug: string
  display_name: string
  description: string
  member_count: number
  member_limit: number
  require_approval: boolean
  requested: boolean
  joined: boolean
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

export interface AuditContext {
  user_id: string | null
  user_name: string | null
  device_name: string | null
  runtime_session_id: string | null
  client_type: string | null
  application_id: string | null
  application_name: string | null
  application_type?: string | null
  operation: string | null
  connection?: NativeConnectionAuditContext | null
}

export interface NativeConnectionAuditContext {
  jumpserver_asset?: Pick<JumpAsset, 'id' | 'name' | 'account' | 'asset_id'>
  id: string
  config_version: number
  resource_owner_user_id: string
  source: ConnectionSource
  budget_scope?: 'gateway' | 'user' | 'device' | 'application'
  http_request?: {
    route_id: string
    authentication: string
    status: number | null
    outcome: string
  }
}
export interface ExecutionLogPolicy {
  enabled: boolean
  retention_days: number
  max_body_bytes: number
  minimum_role: 'owner' | 'editor' | 'member'
  record_protocol_activity?: boolean
  record_protocol_content?: boolean
  recording_quota_mib?: number
  record_terminal_output?: boolean
  backpressure_mode?: 'best_effort' | 'strict'
  max_summary_bytes?: number
}
export interface ExecutionLogContent {
  input: { text: string; truncated: boolean }
  output: { text: string; truncated: boolean } | null
  redacted: boolean
  expires_at: number
}
export interface SessionRecordingSummary {
  id: string
  session_id: string
  kind: 'activity' | 'terminal' | 'content'
  channel_label?: string | null
  format: string
  size_bytes: number
  item_count: number
  duration_ms: number
  started_at: string
  ended_at?: string | null
  expires_at: number
}
export type SessionActivityPayload =
  | { kind: 'protocol_operation'; operation: string; summary: string; truncated: boolean }
  | {
      kind: 'mysql_query'
      sql: string
      truncated: boolean
      database?: string | null
      status: string
      affected_rows?: number | null
      error_code?: number | null
      error_message?: string | null
      latency_ms?: number | null
    }
  | {
      kind: 'mysql_init_db'
      database: string
      status: string
      error_code?: number | null
      latency_ms?: number | null
    }
  | {
      kind: 'mysql_stmt_prepare'
      stmt_id?: number | null
      sql: string
      truncated: boolean
      status: string
      error_code?: number | null
      latency_ms?: number | null
    }
  | {
      kind: 'mysql_stmt_execute'
      stmt_id: number
      sql?: string | null
      truncated: boolean
      status: string
      affected_rows?: number | null
      error_code?: number | null
      error_message?: string | null
      latency_ms?: number | null
    }
  | { kind: 'mysql_stmt_close'; stmt_id: number }
  | { kind: 'mysql_reset_connection'; status: string; latency_ms?: number | null }
  | {
      kind: 'postgres_query'
      sql: string
      truncated: boolean
      status: string
      command_tag?: string | null
      error_code?: string | null
      error_message?: string | null
      latency_ms?: number | null
    }
  | { kind: 'postgres_parse'; statement_name: string; sql: string; truncated: boolean }
  | {
      kind: 'postgres_execute'
      portal_name: string
      statement_name?: string | null
      sql?: string | null
      truncated: boolean
      status: string
      command_tag?: string | null
      error_code?: string | null
      error_message?: string | null
      latency_ms?: number | null
    }
  | { kind: 'postgres_close'; target_kind: string; name: string }
  | {
      kind: 'redis_command'
      command: string
      key?: string | null
      arg_count: number
      preview: string
      redacted: boolean
      truncated: boolean
      status: string
      error_message?: string | null
      latency_ms?: number | null
    }
  | {
      kind: 'http_request'
      method: string
      path: string
      route_id: string
      authentication: string
      status?: number | null
      outcome: string
      bytes_in: number
      bytes_out: number
      latency_ms: number
    }
  | {
      kind: 'ssh_exec'
      channel_id: number
      command: string
      truncated: boolean
      pty: boolean
      exit_status?: number | null
      exit_signal?: string | null
      bytes_out: number
      latency_ms: number
    }
  | {
      kind: 'ssh_shell'
      channel_id: number
      recording_id?: string | null
      term: string
      cols: number
      rows: number
      exit_status?: number | null
      exit_signal?: string | null
      duration_ms: number
    }
  | {
      kind: 'ssh_subsystem'
      channel_id: number
      name: string
      outcome?: string | null
      exit_status?: number | null
      exit_signal?: string | null
      duration_ms: number
    }
  | { kind: 'ssh_forwarding'; direction: string; destination: string; outcome?: string | null }
  | { kind: 'observer_degraded'; reason: string }

export interface ActivityContent {
  cursor?: number
  id: string
  chunks: number
  bytes?: number
}

export interface ContentChunk {
  id: string
  index: number
  stream: string
  elapsed_ms: number
  data: string
}

export type DenialDetail = {
  source: 'application' | 'template' | 'override' | 'both' | 'review' | 'ai' | 'gateway' | 'unknown'
  template_name?: string
  template_version?: number
  builtin: boolean
  resource?:
    | { kind: 'column'; table: string; name: string }
    | { kind: 'database' | 'schema' | 'table'; name: string }
    | { kind: 'catalog' }
}

export type SessionActivityEvent = {
  content?: ActivityContent
  seq: number
  occurred_at_ms: number
  protocol: string
  audit?: {
    review?: { decision: string; ai?: string; reviewer?: string; group?: string; id?: string }
    operation_id: string
    operation: string
    outcome: string
    denial?: string
    denial_detail?: DenialDetail
    rows: number
    bytes: number
    latency_ms: number
  }
} & SessionActivityPayload

export interface SessionActivitiesPage {
  review_summary?: {
    commands: number
    denied: number
    approved: number
    escalated: number
    ai_denied: number
    unavailable: number
  }
  session_id: string
  total: number
  offset: number
  limit: number
  expires_at: number | null
  events: SessionActivityEvent[]
}

export type LiveFeedTone = 'ok' | 'blocked' | 'error'
export type LiveFeedSourceKind = 'protocol_activity' | 'connection' | 'audit_event'

export interface LiveFeedItem {
  id: string
  workspace_id: string
  workspace_slug?: string | null
  source_kind: LiveFeedSourceKind
  occurred_at_ms: number
  protocol: string
  operation_kind: string
  summary: string
  truncated: boolean
  tone: LiveFeedTone
  badge_label: string
  latency_ms?: number | null
  bytes_total?: number | null
  device_id?: string | null
  device_label?: string | null
  client_type?: string | null
  user_id?: string | null
  user_name?: string | null
  application_id?: string | null
  application_name?: string | null
  session_id?: string | null
  activity_seq?: number | null
  recording_id?: string | null
  audit_event_id?: string | null
}

export interface LiveFeedSnapshotResponse {
  items: LiveFeedItem[]
}

export type TerminalFrame =
  | { type: 'header'; cols: number; rows: number; term: string; timestamp: number }
  | { type: 'output'; t: number; stream: number; data: string }
  | { type: 'resize'; t: number; cols: number; rows: number }

export interface TerminalRecordingPayload {
  recording: SessionRecordingSummary
  frames: TerminalFrame[]
}

export interface ConnectionAuditRecord {
  context: AuditContext & {
    connection: NativeConnectionAuditContext
  }
  protocol?: string
  device_id: string
  started_at: string
  established_at: string | null
  ended_at: string | null
  close_reason: string | null
  duration_ms: number | null
  bytes_in: number | null
  bytes_out: number | null
  status: 'active' | 'closed' | 'failed' | 'end_unknown'
  activity_count?: number
  dropped_events?: number
  observer_degraded?: boolean
  has_recording?: boolean
  recording_bytes?: number
  recordings?: SessionRecordingSummary[]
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

export interface NetworkEndpoint {
  host: string
  port: number
}

export type SshAuthentication = 'password' | 'private_key' | 'certificate'

export interface SshChallenge {
  id: string
  purpose: 'connection' | 'check' | 'menu'
  application_id: string
  application_name: string
  connection_id: string
  device_id?: string
  device_name?: string
  agent?: string
  host: string
  port: number
  user: string
  host_key_sha256: string
  asset_id?: string
  asset_name?: string
  account?: string
  status: 'waiting' | 'submitting' | 'succeeded' | 'failed' | 'cancelled'
  round: number
  expires_at: number
  name?: string
  instructions?: string
  prompts?: Array<{ text: string; echo: boolean }>
  confirm_totp?: boolean
}

export interface JumpAssetInput {
  asset_id: string
  account: string
  name: string
  address: string
  group: string
}

export interface JumpAsset extends JumpAssetInput {
  id: string
  org_name?: string
  node_paths?: string[]
  agent_allowed: boolean
  favorite: boolean
  last_used_at?: number | null
  synced?: boolean
  unavailable?: boolean
}

export interface JumpOrganization {
  id: string
  name: string
}

export interface JumpSyncSchedule {
  id: string
  base_url: string
  organization: JumpOrganization
  credential_id: string
  credential_name: string
  interval_minutes: number
  last_synced_at: number
  next_run_at: number
  last_error?: string | null
  paused: boolean
}

export interface JumpSyncState {
  connected: boolean
  base_url?: string
  organization?: JumpOrganization
  auto_refresh?: boolean
  last_synced_at?: number
  refresh_due?: boolean
  schedule?: JumpSyncSchedule | null
}

export type JumpSyncSite =
  | { base_url: string; ca_pem?: string; auto_refresh: boolean; allow_insecure_http?: never }
  | { base_url: string; ca_pem?: never; auto_refresh: false; allow_insecure_http: true }

export type JumpSyncKind = 'password' | 'token' | 'access_key'
export type TotpMode = 'manual' | 'confirm' | 'auto'
type JumpSyncTotp = { mode: Exclude<TotpMode, 'manual'>; credential_id: string }

export type JumpSyncAction =
  | (JumpSyncSite & { action: 'login'; password: string; totp?: JumpSyncTotp })
  | (JumpSyncSite & { action: 'token'; token: string })
  | {
      action: 'access_key'
      base_url: string
      ca_pem?: string
      allow_insecure_http?: true
      access_key_id: string
      access_key_secret: string
    }
  | (JumpSyncSite & {
      action: 'credential'
      totp?: JumpSyncTotp
      credential_id: string
      kind: JumpSyncKind
      interval_minutes?: number
      replace_schedule_id?: string
      allow_insecure_schedule?: true
    })
  | { action: 'run_scheduled' | 'unschedule'; schedule_id: string }
  | { action: 'verify'; challenge_id: string; method: string; code: string }
  | { action: 'confirm_totp'; challenge_id: string }
  | { action: 'send_code'; challenge_id: string; method: string }
  | { action: 'approval'; challenge_id: string }
  | { action: 'select_organization'; challenge_id: string; organization_id: string }
  | { action: 'refresh' | 'disconnect' }

export type JumpSyncResponse =
  | { status: 'mfa'; challenge_id: string; methods: string[]; confirm_totp?: boolean }
  | { status: 'approval'; challenge_id: string }
  | { status: 'organization'; challenge_id: string; organizations: JumpOrganization[] }
  | {
      status: 'synced'
      organization?: JumpOrganization
      upstream_total?: number
      added: number
      updated: number
      unavailable: number
      skipped: number
      total: number
    }
  | { status: 'disconnected' }

export type JumpAssetChange = { agent_allowed: boolean } | { favorite: boolean } | { group: string }

export interface SshCheck {
  check_id: string
  status: 'pending' | 'succeeded' | 'failed' | 'cancelled'
  challenge_id?: string
  message?: string
}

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

export interface SqlTableAccess {
  name: string
  columns: string[]
}

export interface SqlReadPolicy {
  kind: 'mysql_query_only' | 'postgres_query_only'
  database: string
  tables: SqlTableAccess[]
  allow_catalog: boolean
  limits: { rows: number; response_bytes: number; timeout_ms: number }
}

export interface RedisReadPolicy {
  kind: 'redis_query_only'
  database: number
  key_prefixes: string[]
  commands: string[]
  limits: SqlReadPolicy['limits']
}

export interface HttpRoutePolicy {
  kind: 'http_routes'
  routes: { method: string; path: string; query: string[]; body_fields: string[] }[]
}

export interface SshAccessPolicy {
  kind: 'ssh_restricted'
  exec: 'fixed' | 'disabled' | 'any' | 'controlled'
  controlled?: {
    template: string
    services: string[]
    deny: string[]
    approve: string[]
    ai: boolean
  }
  commands: string[]
  allow_shell: boolean
  allow_pty: boolean
}

export type RestrictedPolicy = SqlReadPolicy | RedisReadPolicy | HttpRoutePolicy | SshAccessPolicy

export interface OperationReview {
  reusable?: boolean
  id: string
  session: string
  device: string
  application: string
  revision: number
  target: string
  command: string
  group: string
  ai: string
  expires_at: number
}
export interface OperationAudit {
  denial_detail?: DenialDetail
  id: string
  session_id: string
  sequence: number
  runtime_session_id: string | null
  application_id: string
  application_name: string
  user_id: string | null
  user_name: string | null
  device_id: string
  client_type: string | null
  template_id?: string
  template_version?: number
  review?: { decision: string; group?: string; reviewer?: string; ai?: string; id?: string }
  policy_revision: number
  protocol?: string
  operation: string
  statement_kind?: string | null
  decision: 'allow' | 'deny'
  reason: string
  outcome: string
  delivery_interrupted: boolean
  rows: number | null
  bytes: number | null
  latency_ms: number | null
  occurred_at: string
}

export type ConnectionSource =
  | { kind: 'personal'; workspace_id: string }
  | {
      kind: 'shared'
      share_id: string
      workspace_id: string
      workspace_slug: string
      workspace_name: string
    }

export interface ApplicationSummary {
  access_policy_kind?: RestrictedPolicy['kind'] | 'transparent' | 'invalid'
  interactive_auth?: 'if_requested' | 'require_input'
  jumpserver_mode?: 'direct' | 'menu' | 'inventory'
  connection_sources?: ConnectionSource[]
  id: string
  name: string
  type_id: string
  operations: string[]
  policy: ApplicationPolicy
  config_version?: number
  connection_state?: string
  /// Owner of the application; used to gate share controls.
  owner_user_id?: string
  owner_display_name?: string
  /// Group the application is organized into; absent when ungrouped.
  group_id?: string
  shared?: boolean
}

/// A workspace-scoped folder that organizes applications in the console.
export interface ApplicationGroupSummary {
  id: string
  name: string
  application_count: number
  created_at: string
  updated_at: string
}

/// Configuration fields supported by the application form.
export interface ApplicationFieldSchema {
  type: 'object' | 'string' | 'number' | 'integer' | 'boolean' | 'array'
  title?: string
  description?: string
  properties?: Record<string, ApplicationFieldSchema>
  required?: string[]
  additionalProperties?: boolean
  items?: ApplicationFieldSchema
  enum?: Array<string | number | boolean>
  default?: unknown
  minimum?: number
  maximum?: number
  minLength?: number
  maxLength?: number
  minItems?: number
  maxItems?: number
  pattern?: string
  format?: string
  'x-veilway-group'?: string
  'x-veilway-placeholder'?: string
  'x-veilway-unit'?: string
}

export interface ApplicationCredentialSlot {
  alias: string
  accepted_kinds: string[]
  required: boolean
  display_name?: string
  description?: string
}

export interface ApplicationNetworkSlot {
  alias: string
  transport: 'tcp'
  host_pointer: string
  port_pointer: string
}

export interface ApplicationTypeView {
  type_id: string
  display_name: string
  declaration: {
    id: string
    display_name: string
    description?: string
    config_schema_version: number
    config_schema: ApplicationFieldSchema
    credential_slots: ApplicationCredentialSlot[]
    network_slots: ApplicationNetworkSlot[]
    connection_check?: { action: string; timeout_ms: number }
    operations: Array<{
      id: string
      action: string
      contract_version: number
      title?: string
      description?: string
    }>
    ui: { icon?: string; field_order: string[] }
  }
}

export type ApplicationConnectionState =
  | { state: 'draft' }
  | {
      state: 'connected'
      checked_config_version: number
      checked_at: string
      latency_ms?: number
      message?: string
    }
  | {
      state: 'failed'
      checked_config_version: number
      checked_at: string
      message: string
      connection?: { stage: string; jump?: number }
    }
  | { state: 'migrated'; migrated_at: string; message?: string }
  | { state: 'unavailable'; since: string; reason: string }

export type InlineCredentialData =
  | { type: 'password'; username?: string; password: string }
  | { type: 'keypair'; private_key: string; passphrase?: string }
  | { type: 'token'; secret: string }

export interface ApplicationDetail {
  application_type?: ApplicationTypeView | null
  id: string
  name: string
  type_id: string
  config_schema_version: number
  config: Record<string, unknown>
  credential_bindings: Record<
    string,
    { credential_ref: string; kind?: string | null; inline?: boolean }
  >
  network_bindings: Record<string, { transport: 'tcp'; host: string; port: number }>
  operations: string[]
  policy: ApplicationPolicy
  config_version: number
  connection_state: ApplicationConnectionState
  legacy_kind?: string | null
  owner_user_id?: string | null
  created_at: string
  updated_at: string
}

export interface ApplicationShare {
  id: string
  application_id: string
  workspace_id: string
  shared_by_user_id: string
  created_at: string
  updated_at: string
}

export interface CreateApplicationInput {
  name: string
  type_id: string
  config: Record<string, unknown>
  credential_bindings: Record<string, string>
  inline_credentials?: Record<string, InlineCredentialData>
  policy?: ApplicationPolicy
  save_as_draft?: boolean
}

export interface UpdateApplicationInput {
  name?: string
  config?: Record<string, unknown>
  credential_bindings?: Record<string, string>
  inline_credentials?: Record<string, InlineCredentialData>
  policy?: ApplicationPolicy
  expected_config_version?: number
}

export interface AgentRuntimeSettings {
  public_origin: string
  audience: string
  runtime_package_url: string
  launcher_package_url?: string
  runtime_version: string
  export_ready: boolean
  ca_cert_pem?: string
  ca_cert_sha256?: string
  ca_cert_url?: string
}
export interface DeviceApprover {
  issuer: string
  subject: string
}
export interface Installation {
  owner_user_id?: string | null
  id: string
  version: number
  workspace_id: string
  workspace_slug: string
  device_name: string
  client_name: string
  recent_client_types?: string[]
  jkt: string
  status: 'active' | 'revoked'
  approved_by: DeviceApprover
  created_at: number
  last_seen_at: number | null
  expires_at: number | null
  revoked_at: number | null
}
export interface DeviceEnrollment {
  requested_user_id?: string | null
  owner_user_id?: string | null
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
}
export interface DeviceRuntimeSession {
  id: string
  client_type: string
  started_at: number
  last_seen_at: number
  ended_at: number | null
}

export type CredentialKind =
  'password' | 'keypair' | 'token' | 'access_key' | 'totp' | 'certificate' | 'ssh_ca'

export interface TotpCode {
  code: string
  expires_at: number
  period: number
}

export type SecretBackendType = 'vault' | 'openbao'

export type VaultAuthConfig =
  | {
      method: 'token'
      token?: string
    }
  | {
      method: 'approle'
      role_id: string
      secret_id?: string
      mount?: string
    }
  | {
      method: 'kubernetes'
      role: string
      mount?: string
    }

export interface SecretBackend {
  id: string
  name: string
  backend_type: SecretBackendType
  address: string
  namespace?: string | null
  auth: VaultAuthConfig
  ca_cert_pem?: string | null
  tls_skip_verify: boolean
  allowed_paths: string[]
  created_at: string
  updated_at: string
}

export interface SecretBackendSummary {
  id: string
  name: string
  backend_type: SecretBackendType
}

export interface SecretBackendInput {
  name: string
  backend_type: SecretBackendType
  address: string
  namespace?: string | null
  auth: VaultAuthConfig
  ca_cert_pem?: string | null
  tls_skip_verify?: boolean
  allowed_paths?: string[]
}

export interface SecretBackendHealth {
  healthy: boolean
  error?: string
}

export interface SecretRefTestResult {
  ok: boolean
  backend: string
  field: string
  non_empty: boolean
}

export interface CredentialSummary {
  material_owner_id?: string | null
  id: string
  name: string
  kind: CredentialKind
  description: string | null
  enabled: boolean
  referenced_count: number
  created_by: string
  created_at: string
  updated_at: string
}

export interface CredentialUsageApplication {
  id: string
  name: string
  type_id: string
  /// Shared spaces this application is currently shared into.
  shared_spaces?: string[]
}

export interface CredentialUsage {
  applications: CredentialUsageApplication[]
  other_reference_count: number
  total_references: number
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
      type: 'access_key'
      id: string
      secret: string
    }
  | {
      type: 'totp'
      secret: string
      algorithm: 'SHA1' | 'SHA256' | 'SHA512'
      digits: 6 | 8
      period: number
    }
  | {
      type: 'certificate'
      client_cert: string
      private_key: string
      ca_cert?: string
    }
  | {
      type: 'ssh_ca'
      backend: string
      mount?: string
      role: string
      ca_key_sha256?: string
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

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const authentication = captureAuthentication(method)
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    redirect: 'error',
    ...(signal ? { signal } : {}),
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
    let details: unknown
    try {
      const err = await res.json()
      code = err?.error?.code ?? code
      message = err?.error?.message ?? message
      requestId = err?.error?.request_id
      details = err?.error?.details
    } catch {
      // non-JSON error body; keep defaults
    }
    // A delayed request from an earlier sign-in must not expire its replacement.
    if (res.status === 401) expireAuthentication(authentication)
    throw new ApiError(code, message, res.status, requestId, details)
  }

  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

const challenges = '/api/v1/account/ssh-challenges'
const sshApplicationPath = (slug: string, id: string) =>
  `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}`

export const api = {
  listSshChallenges: () => request<{ challenges: SshChallenge[] }>('GET', challenges),
  getSshChallenge: (id: string) =>
    request<SshChallenge>('GET', `${challenges}/${encodeURIComponent(id)}`),
  answerSshChallenge: (id: string, round: number, answers: string[]) =>
    request<void>('POST', `${challenges}/${encodeURIComponent(id)}/answer`, { round, answers }),
  confirmSshTotp: (id: string, round: number) =>
    request<void>('POST', `${challenges}/${encodeURIComponent(id)}/answer`, {
      round,
      confirm_totp: true,
    }),
  rejectSshChallenge: (id: string) =>
    request<void>('POST', `${challenges}/${encodeURIComponent(id)}/reject`, {}),
  startSshCheck: (slug: string, id: string) =>
    request<SshCheck>('POST', `${sshApplicationPath(slug, id)}/ssh-checks`, {}),
  getSshCheck: (slug: string, id: string, checkId: string, signal: AbortSignal) =>
    request<SshCheck>(
      'GET',
      `${sshApplicationPath(slug, id)}/ssh-checks/${encodeURIComponent(checkId)}`,
      undefined,
      signal,
    ),
  cancelSshCheck: (slug: string, id: string, checkId: string) =>
    request<SshCheck>(
      'DELETE',
      `${sshApplicationPath(slug, id)}/ssh-checks/${encodeURIComponent(checkId)}`,
    ),
  startSshMenu: (slug: string, id: string, asset?: string) =>
    request<{ connection_id: string }>('POST', `${sshApplicationPath(slug, id)}/ssh-menu`, {
      asset,
    }),
  listJumpAssets: (slug: string, id: string) =>
    request<{ assets: JumpAsset[]; sync?: JumpSyncState }>(
      'GET',
      `${sshApplicationPath(slug, id)}/assets`,
    ),
  syncJumpAssets: (
    slug: string,
    id: string,
    version: number,
    action: JumpSyncAction,
    signal: AbortSignal,
  ) =>
    request<JumpSyncResponse>(
      'POST',
      `${sshApplicationPath(slug, id)}/assets/sync`,
      { ...action, config_version: version },
      signal,
    ),
  addJumpAssets: (slug: string, id: string, assets: JumpAssetInput[]) =>
    request<void>('POST', `${sshApplicationPath(slug, id)}/assets`, { assets }),
  updateJumpAssets: (slug: string, id: string, ids: string[], change: JumpAssetChange) =>
    request<void>('PATCH', `${sshApplicationPath(slug, id)}/assets`, { ids, ...change }),
  removeJumpAssets: (slug: string, id: string, ids: string[]) =>
    request<void>('DELETE', `${sshApplicationPath(slug, id)}/assets`, { ids }),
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
  permissionTemplates: (slug: string) =>
    request<import('./permissions').Catalog>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/permission-templates`,
    ),
  changePermissions: (slug: string, body: unknown) =>
    request<{ id?: string }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/permission-templates`,
      body,
    ),
  listOperationReviews: (slug: string) =>
    request<OperationReview[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/operation-reviews`,
    ),
  decideOperationReview: (slug: string, id: string, decision: 'once' | 'ten_minutes' | 'reject') =>
    request<{ accepted: boolean }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/operation-reviews/${encodeURIComponent(id)}`,
      { decision },
    ),
  listOperationAudits: (slug: string, filter: Record<string, string | number>) =>
    request<OperationAudit[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/operation-audits?${new URLSearchParams(Object.entries(filter).map(([key, value]) => [key, String(value)]))}`,
    ),
  listConnectionSessions: (slug: string, filter: Record<string, string | number>) =>
    request<ConnectionAuditRecord[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/connection-sessions?${new URLSearchParams(Object.entries(filter).map(([key, value]) => [key, String(value)]))}`,
    ),
  getConnectionSession: (slug: string, id: string) =>
    request<ConnectionAuditRecord>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/connection-sessions/${encodeURIComponent(id)}`,
    ),
  listConnectionSessionActivities: (
    slug: string,
    id: string,
    filter: { offset?: number; limit?: number } = {},
  ) =>
    request<SessionActivitiesPage>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/connection-sessions/${encodeURIComponent(id)}/activities?${new URLSearchParams(Object.entries(filter).map(([key, value]) => [key, String(value)]))}`,
    ),
  getActivityContent: (
    slug: string,
    session: string,
    id: string,
    cursor: number,
    signal: AbortSignal,
  ) =>
    request<{ chunks: ContentChunk[]; next: number | null }>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/connection-sessions/${encodeURIComponent(session)}/content/${encodeURIComponent(id)}?cursor=${cursor}`,
      undefined,
      signal,
    ),
  getTerminalRecording: (slug: string, sessionId: string, recordingId: string) =>
    request<TerminalRecordingPayload>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/connection-sessions/${encodeURIComponent(sessionId)}/recordings/${encodeURIComponent(recordingId)}`,
    ),
  terminalRecordingCastUrl: (slug: string, sessionId: string, recordingId: string) =>
    `/api/v1/workspaces/${encodeURIComponent(slug)}/connection-sessions/${encodeURIComponent(sessionId)}/recordings/${encodeURIComponent(recordingId)}/cast`,
  getLiveFeed: (params: { workspaces: string[]; since?: number; limit?: number }) => {
    const query = new URLSearchParams()
    query.set('workspaces', params.workspaces.join(','))
    if (params.since !== undefined) query.set('since', String(params.since))
    if (params.limit !== undefined) query.set('limit', String(params.limit))
    return request<LiveFeedSnapshotResponse>('GET', `/api/v1/live-feed?${query.toString()}`)
  },
  listFilteredAuditEvents: (slug: string, filter: Record<string, string | number>) =>
    request<{ events: AuditEvent[]; total: number }>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/audit-events?${new URLSearchParams(Object.entries(filter).map(([key, value]) => [key, String(value)])).toString()}`,
    ),
  listWorkspaces: () => request<Workspace[]>('GET', '/api/v1/workspaces'),
  createWorkspace: (displayName: string) =>
    request<Workspace>('POST', '/api/v1/workspaces', {
      display_name: displayName,
    }),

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

  listConfigurationEvents: (slug: string, limit = 20, offset = 0) =>
    request<{ events: ConfigurationEvent[]; total: number }>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/configuration-events?limit=${limit}&offset=${offset}`,
    ),
  listApplications: (slug: string) =>
    request<ApplicationSummary[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications`,
    ),
  measureApplicationLatencies: (slug: string, ids: string[], signal: AbortSignal) =>
    request<Record<string, number | null>>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/latencies`,
      { ids },
      signal,
    ),
  listApplicationGroups: (slug: string) =>
    request<ApplicationGroupSummary[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/application-groups`,
    ),
  createApplicationGroup: (slug: string, name: string) =>
    request<ApplicationGroupSummary>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/application-groups`,
      { name },
    ),
  renameApplicationGroup: (slug: string, id: string, name: string) =>
    request<ApplicationGroupSummary>(
      'PATCH',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/application-groups/${encodeURIComponent(id)}`,
      { name },
    ),
  deleteApplicationGroup: (slug: string, id: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/application-groups/${encodeURIComponent(id)}`,
    ),
  setApplicationGroup: (slug: string, id: string, groupId: string | null) =>
    request<void>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/group`,
      { group_id: groupId },
    ),
  setApplicationPolicy: (slug: string, id: string, policy: ApplicationPolicy) =>
    request<void>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/policy`,
      policy,
    ),
  listApplicationTypes: () => request<ApplicationTypeView[]>('GET', '/api/v1/application-types'),
  getApplicationType: (typeId: string) =>
    request<ApplicationTypeView>('GET', `/api/v1/application-types/${encodeURIComponent(typeId)}`),
  discoverApplicationSshHostKey: (
    slug: string,
    endpoint: NetworkEndpoint & {
      application_id?: string
      route?: ConnectionRoute
      credential_bindings?: Record<string, string>
      inline_credentials?: Record<string, InlineCredentialData>
      host_key_sha256?: string
    },
  ) =>
    request<{ fingerprint: string; route?: ConnectionRoute }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/ssh-host-key`,
      endpoint,
    ),
  getSqlCatalog: (slug: string, id: string, expected_config_version: number) =>
    request<{ tables: SqlTableAccess[] }>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/access-policy/catalog`,
      { expected_config_version },
    ),
  getApplication: (slug: string, id: string) =>
    request<ApplicationDetail>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}`,
    ),
  createApplication: (slug: string, input: CreateApplicationInput) =>
    request<ApplicationDetail>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications`,
      input,
    ),
  updateApplication: (slug: string, id: string, input: UpdateApplicationInput) =>
    request<ApplicationDetail>(
      'PATCH',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}`,
      input,
    ),
  deleteApplication: (slug: string, id: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}`,
    ),
  listApplicationShares: (slug: string, id: string) =>
    request<ApplicationShare[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/shares`,
    ),
  createApplicationShare: (slug: string, id: string) =>
    request<ApplicationShare>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/shares`,
      {},
    ),
  deleteApplicationShare: (slug: string, id: string, shareId: string) =>
    request<void>(
      'DELETE',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/shares/${encodeURIComponent(shareId)}`,
    ),
  checkApplication: (slug: string, id: string) =>
    request<ApplicationDetail>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/applications/${encodeURIComponent(id)}/check`,
      {},
    ),
  getAgentRuntimeSettings: () =>
    request<AgentRuntimeSettings>('GET', '/api/v1/agent-runtime/settings'),
  lookupDeviceEnrollment: (user_code: string) =>
    request<DeviceEnrollment>('POST', '/api/v1/device-enrollments/lookup', { user_code }),
  approveDeviceEnrollment: (id: string, input: { expected_version: number; ttl_days?: number }) =>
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
  listInstallationSessions: (slug: string, id: string) =>
    request<DeviceRuntimeSession[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/installations/${encodeURIComponent(id)}/sessions`,
    ),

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
  credentialTotp: (slug: string, id: string, signal: AbortSignal) =>
    request<TotpCode>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}/totp`,
      undefined,
      signal,
    ),
  credentialUsage: (slug: string, id: string) =>
    request<CredentialUsage>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}/usage`,
    ),
  setCredentialEnabled: (slug: string, id: string, enabled: boolean) =>
    request<CredentialSummary>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}/${enabled ? 'enable' : 'disable'}`,
    ),
  promoteCredential: (slug: string, id: string, input: { name: string; description?: string }) =>
    request<CredentialSummary>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/credentials/${encodeURIComponent(id)}/promote`,
      input,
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
  getWorkspaceProfile: (slug: string) =>
    request<WorkspaceProfile>('GET', `/api/v1/workspaces/${encodeURIComponent(slug)}/profile`),
  updateWorkspaceProfile: (slug: string, data: { display_name: string; description: string }) =>
    request<WorkspaceProfile>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/profile`,
      data,
    ),
  getJoinSettings: (slug: string) =>
    request<WorkspaceJoinSettings>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/join-settings`,
    ),
  updateJoinSettings: (
    slug: string,
    data: {
      require_approval: boolean
      discoverable: boolean
      member_limit: number
      link_ttl_seconds: number
      invite_role: WorkspaceRole
      version: number
    },
  ) =>
    request<WorkspaceJoinSettings>(
      'PUT',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/join-settings`,
      data,
    ),
  rotateInviteCode: (slug: string) =>
    request<WorkspaceJoinSettings>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/invite-code`,
    ),
  joinWorkspace: (slug: string, code?: string) =>
    request<JoinOutcome>('POST', `/api/v1/workspaces/${encodeURIComponent(slug)}/join`, {
      code: code ?? null,
    }),
  listJoinRequests: (slug: string) =>
    request<WorkspaceJoinRequest[]>(
      'GET',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/join-requests`,
    ),
  approveJoinRequest: (slug: string, id: string) =>
    request<void>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/join-requests/${encodeURIComponent(id)}/approve`,
    ),
  rejectJoinRequest: (slug: string, id: string) =>
    request<void>(
      'POST',
      `/api/v1/workspaces/${encodeURIComponent(slug)}/join-requests/${encodeURIComponent(id)}/reject`,
    ),
  discoverWorkspaces: (query = '') =>
    request<WorkspaceDiscovery[]>(
      'GET',
      `/api/v1/workspace-discovery${query.trim() ? `?q=${encodeURIComponent(query.trim())}` : ''}`,
    ),
  joinPreview: (code: string) =>
    request<JoinPreview>('POST', '/api/v1/auth/join-preview', { code }),
  listUsers: () => request<UserSummary[]>('GET', '/api/v1/users'),
  createUser: (data: {
    username: string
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
  getAccountSecurity: () => request<AccountSecurity>('GET', '/api/v1/account/security'),
  changePassword: (current: string, next: string, code?: string) =>
    request<void>('POST', '/api/v1/account/password', {
      current_password: current,
      new_password: next,
      ...(code ? { code } : {}),
    }),
  setupTotp: (password: string) =>
    request<TotpSetup>('POST', '/api/v1/account/totp/setup', { password }),
  enableTotp: (code: string) =>
    request<{ recovery_codes: string[] }>('POST', '/api/v1/account/totp/enable', { code }),
  disableTotp: (password: string, code?: string) =>
    request<void>('POST', '/api/v1/account/totp/disable', { password, code }),
  regenerateRecoveryCodes: (password: string, code: string) =>
    request<{ recovery_codes: string[] }>('POST', '/api/v1/account/totp/recovery-codes', {
      password,
      code,
    }),
  beginPasskeyRegistration: (password: string, code?: string) =>
    request<PasskeyRegistrationOptions>('POST', '/api/v1/account/passkeys/options', {
      password,
      ...(code ? { code } : {}),
    }),
  finishPasskeyRegistration: (ceremony_id: string, name: string, response: unknown) =>
    request<AccountPasskey>('POST', '/api/v1/account/passkeys', {
      ceremony_id,
      name,
      response,
    }),
  deletePasskey: (id: string, password: string, code?: string) =>
    request<void>('DELETE', `/api/v1/account/passkeys/${encodeURIComponent(id)}`, {
      password,
      ...(code ? { code } : {}),
    }),
  deleteAccount: (password: string, code?: string) =>
    request<void>('DELETE', '/api/v1/account', { password, ...(code ? { code } : {}) }),
  getSystemSettings: () => request<SystemSettings>('GET', '/api/v1/settings'),
  updateSystemSettings: (data: SystemSettings) =>
    request<SystemSettings>('PUT', '/api/v1/settings', data),
  listSecretBackends: () => request<SecretBackend[]>('GET', '/api/v1/secret-backends'),
  listSecretBackendSummaries: () =>
    request<SecretBackendSummary[]>('GET', '/api/v1/secret-backends/summary'),
  getSecretBackend: (id: string) =>
    request<SecretBackend>('GET', `/api/v1/secret-backends/${encodeURIComponent(id)}`),
  createSecretBackend: (input: SecretBackendInput) =>
    request<SecretBackend>('POST', '/api/v1/secret-backends', input),
  updateSecretBackend: (id: string, input: SecretBackendInput) =>
    request<SecretBackend>('PUT', `/api/v1/secret-backends/${encodeURIComponent(id)}`, input),
  deleteSecretBackend: (id: string) =>
    request<void>('DELETE', `/api/v1/secret-backends/${encodeURIComponent(id)}`),
  checkSecretBackend: (id: string) =>
    request<SecretBackendHealth>(
      'POST',
      `/api/v1/secret-backends/${encodeURIComponent(id)}/check`,
      {},
    ),
  testResolveSecretRef: (reference: string) =>
    request<SecretRefTestResult>('POST', '/api/v1/secret-backends/test-resolve', { reference }),
  listPendingOnboardingBatches: () =>
    request<OnboardingBatchSummary[]>('GET', '/api/v1/onboarding/batches'),
  getOnboardingBatch: (id: string) =>
    request<OnboardingBatchDetailResponse>(
      'GET',
      `/api/v1/onboarding/batches/${encodeURIComponent(id)}`,
    ),
  commitOnboardingBatch: (id: string, body: CommitOnboardingBatchRequest) =>
    request<OnboardingBatchRecord>(
      'POST',
      `/api/v1/onboarding/batches/${encodeURIComponent(id)}/commit`,
      body,
    ),
  discardOnboardingBatch: (id: string) =>
    request<OnboardingBatchRecord>(
      'POST',
      `/api/v1/onboarding/batches/${encodeURIComponent(id)}/discard`,
      {},
    ),
}

export type OnboardingBatchStatus = 'pending' | 'committing' | 'committed' | 'discarded' | 'expired'

export type OnboardingRouteWarning = 'loopback_proxy' | 'unsupported_proxy_command'

export interface OnboardingBatchSummary {
  id: string
  workspace_id: string
  user_id: string
  installation_id: string
  device_name: string
  client_type: string
  status: OnboardingBatchStatus
  item_count: number
  created_at: number
  expires_at: number
}

export interface OnboardingStagedCredentialSummary {
  cred_tag: string
  kind: 'password' | 'keypair'
  suggested_name?: string
  source_named: boolean
  is_default_ssh_key: boolean
  label?: string
  has_secret: boolean
  needs_passphrase: boolean
}

export interface OnboardingStagedProxy {
  url: string
  cred_tag?: string
}

export interface OnboardingStagedJumpHop {
  host: string
  port: number
  user: string
  authentication: 'password' | 'private_key'
  cred_tag?: string
  known_host_fingerprints?: string[]
}

export interface OnboardingStagedItem {
  item_id: string
  source: string
  source_name: string
  source_group?: string
  suggested_name: string
  suggested_group?: string
  description?: string
  host: string
  port: number
  user: string
  authentication: 'password' | 'private_key'
  cred_tag?: string
  auth_inferred?: string
  known_host_fingerprints?: string[]
  proxy?: OnboardingStagedProxy
  jump_hosts?: OnboardingStagedJumpHop[]
  route_warnings?: OnboardingRouteWarning[]
  proxy_command_hint?: string
}

export interface OnboardingExistingMatch {
  application_id: string
  application_name: string
}

export interface OnboardingItemOutcome {
  item_id: string
  name: string
  action: 'created_active' | 'created_draft' | 'updated_active' | 'updated_draft' | 'skipped'
  application_id?: string
  host_key_status?: 'verified_known_hosts' | 'tofu_pinned' | 'mismatch_blocked' | 'discovery_failed'
  observed_fingerprint?: string
  expected_fingerprints?: string[]
  error_stage?: string
  message?: string
}

export interface OnboardingBatchRecord {
  id: string
  workspace_id: string
  user_id: string
  installation_id: string
  device_name: string
  client_type: string
  status: OnboardingBatchStatus
  items: OnboardingStagedItem[]
  credentials: OnboardingStagedCredentialSummary[]
  outcomes: OnboardingItemOutcome[]
  created_at: number
  expires_at: number
  decided_at: number | null
}

export interface OnboardingBatchDetailResponse {
  batch: OnboardingBatchRecord
  personal_workspace_slug: string
  existing_conflicts: Record<string, OnboardingExistingMatch>
  groups: ApplicationGroupSummary[]
  reusable_credentials: CredentialSummary[]
}

export type OnboardingManualCredentialData =
  | { type: 'password'; username?: string; password: string }
  | { type: 'keypair'; private_key: string; passphrase?: string; public_key?: string }

export interface CommitCredentialOverride {
  name?: string
  force_reusable?: boolean
  passphrase?: string
  manual_data?: OnboardingManualCredentialData
}

export interface CommitOnboardingItemInput {
  item_id: string
  decision: 'import' | 'skip' | 'update_existing'
  name?: string
  group_name?: string
  host?: string
  port?: number
  user?: string
  authentication?: 'password' | 'private_key'
  credential_mode?: 'staged' | 'existing' | 'manual'
  cred_tag?: string
  existing_credential_ref?: string
  manual_credential?: OnboardingManualCredentialData
  proxy_url?: string
}

export interface CommitOnboardingBatchRequest {
  items: CommitOnboardingItemInput[]
  credentials?: Record<string, CommitCredentialOverride>
}

export interface LiveFeedStreamOptions {
  workspaces: string[]
  signal: AbortSignal
  onActivity: (item: LiveFeedItem) => void
  onLagged?: (skipped: number) => void
}

export async function streamLiveFeed(options: LiveFeedStreamOptions): Promise<void> {
  if (!options.workspaces.length || options.signal.aborted) return
  const query = new URLSearchParams({ workspaces: options.workspaces.join(',') })
  const authentication = captureAuthentication('GET')
  const res = await fetch(`/api/v1/live-feed/stream?${query.toString()}`, {
    method: 'GET',
    credentials: 'same-origin',
    redirect: 'error',
    signal: options.signal,
    headers: {
      accept: 'text/event-stream',
      ...authentication.headers,
    },
  })
  if (!res.ok) {
    if (res.status === 401) expireAuthentication(authentication)
    throw new ApiError('INTERNAL', `live feed stream failed with status ${res.status}`, res.status)
  }
  if (!res.body) return

  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  let currentEvent = 'message'
  let dataLines: string[] = []

  const dispatchFrame = () => {
    if (!dataLines.length) {
      currentEvent = 'message'
      return
    }
    const payload = dataLines.join('\n')
    const eventName = currentEvent
    currentEvent = 'message'
    dataLines = []
    try {
      const parsed = JSON.parse(payload)
      if (eventName === 'activity' && parsed && typeof parsed.id === 'string') {
        options.onActivity(parsed as LiveFeedItem)
      } else if (eventName === 'lagged' && typeof parsed?.skipped === 'number') {
        options.onLagged?.(parsed.skipped)
      }
    } catch {
      // Ignore malformed frames
    }
  }

  try {
    while (!options.signal.aborted) {
      const { value, done } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      let newlineIdx = buffer.indexOf('\n')
      while (newlineIdx !== -1) {
        const rawLine = buffer.slice(0, newlineIdx)
        buffer = buffer.slice(newlineIdx + 1)
        const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
        if (line === '') {
          dispatchFrame()
        } else if (!line.startsWith(':')) {
          const colon = line.indexOf(':')
          const field = colon === -1 ? line : line.slice(0, colon)
          let val = colon === -1 ? '' : line.slice(colon + 1)
          if (val.startsWith(' ')) val = val.slice(1)
          if (field === 'event') currentEvent = val
          else if (field === 'data') dataLines.push(val)
        }
        newlineIdx = buffer.indexOf('\n')
      }
    }
  } finally {
    reader.releaseLock()
  }
}
