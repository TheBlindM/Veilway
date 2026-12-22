import { t } from './i18n'

const CLIENT_NAMES: Record<string, string> = {
  codex: 'Codex',
  workbuddy: 'WorkBuddy',
  'workbuddy-ai': 'WorkBuddy AI',
  codebuddy: 'CodeBuddy',
  antigravity: 'Antigravity',
  zcode: 'Zcode',
  'dsh-desktop': 'DSH Desktop',
  'claude-code': 'Claude Code',
  'claude-desktop': 'Claude Desktop',
  cursor: 'Cursor',
  windsurf: 'Windsurf',
  'veilway-cli': 'Veilway CLI',
  mcp: 'MCP',
}

const OPERATION_KEYS: Record<string, string> = {
  'ssh.exec': 'Execute SSH command',
  'ssh.connect': 'Connect to SSH',
  'http.connect': 'Connect to HTTP API',
  'mysql.connect': 'Connect to MySQL',
  'postgres.connect': 'Connect to PostgreSQL',
  'redis.connect': 'Connect to Redis',
  'redis.exec': 'Run Redis command',
  'mysql.exec': 'Run MySQL statement',
  'redis.get': 'Read Redis key',
  'mysql.read': 'Query MySQL',
  'applications.list': 'List applications',
  'applications.describe': 'View application details',
  describe: 'View application details',
  'applications.invoke': 'Invoke application',
  connection: 'Native connection',
}

const APPLICATION_TYPE_KEYS: Record<string, string> = {
  ssh: 'SSH Host',
  'ssh-tunnel': 'SSH Host',
  mysql: 'MySQL Database',
  'mysql-tunnel': 'MySQL Database',
  postgres: 'PostgreSQL Database',
  postgresql: 'PostgreSQL Database',
  'postgres-tunnel': 'PostgreSQL Database',
  redis: 'Redis Cache',
  'redis-tunnel': 'Redis Cache',
  http: 'HTTP API',
  'http-tunnel': 'HTTP API',
}

const CONNECTOR_KEYS: Record<string, string> = {
  applications: 'Built-in application catalog',
  ssh: 'SSH connector',
  'ssh-tunnel': 'SSH connector',
  mysql: 'MySQL connector',
  'mysql-tunnel': 'MySQL connector',
  postgres: 'PostgreSQL connector',
  postgresql: 'PostgreSQL connector',
  'postgres-tunnel': 'PostgreSQL connector',
  redis: 'Redis connector',
  'redis-tunnel': 'Redis connector',
  http: 'HTTP connector',
  'http-tunnel': 'HTTP connector',
}

export function clientLabel(value?: string | null): string {
  if (!value) return ''
  return CLIENT_NAMES[value] || CLIENT_NAMES[value.toLowerCase()] || value
}

export function operationNameLabel(operation?: string | null): string {
  if (!operation) return ''
  const key = OPERATION_KEYS[operation]
  return key ? t(key) : operation
}

export function operationWithCode(operation?: string | null): string {
  if (!operation) return ''
  const label = operationNameLabel(operation)
  return label !== operation ? `${label} (${operation})` : operation
}

export function applicationTypeLabel(typeId?: string | null): string {
  if (!typeId) return ''
  const key = APPLICATION_TYPE_KEYS[typeId]
  return key ? t(key) : typeId
}

export function connectorLabel(connectorRef?: string | null): string {
  if (!connectorRef) return ''
  const key = CONNECTOR_KEYS[connectorRef]
  return key ? t(key) : ''
}

export function isDiscoveryTool(toolName?: string | null): boolean {
  return toolName === 'applications.list' || toolName === 'applications.describe'
}
