// THROWAWAY: local examples only. No API, SSH connection, or persistent storage.
export interface DemoCredential {
  id: string
  workspace: string
  name: string
  kind: 'password' | 'keypair' | 'token' | 'certificate'
  revision: number
}
export interface DemoSshApplication {
  id: string
  workspace: string
  name: string
  host: string
  port: number
  user: string
  credential: string
  status: 'draft' | 'ready' | 'review'
  check: 'never' | 'checking' | 'passed' | 'failed'
  fingerprint: string
  error: string
}
export interface DemoAgent {
  id: string
  workspace: string
  name: string
  apps: string[]
  status: 'pending' | 'active' | 'revoked'
  expires: string | null
}
export const statusLabels = { draft: '草稿', ready: '可用', review: '待复核' }
export const kindLabels = {
  password: '密码',
  keypair: 'SSH 私钥',
  token: 'Token',
  certificate: '证书',
}
export function examples() {
  const credentials: DemoCredential[] = [
    { id: 'key-dev', workspace: 'dev', name: '开发集群共用密钥', kind: 'keypair', revision: 1 },
    { id: 'password-dev', workspace: 'dev', name: '测试机登录密码', kind: 'password', revision: 1 },
    { id: 'token-dev', workspace: 'dev', name: '构建服务 Token', kind: 'token', revision: 1 },
    { id: 'key-prod', workspace: 'prod', name: '生产运维密钥', kind: 'keypair', revision: 1 },
  ]
  const applications: DemoSshApplication[] = [
    {
      id: 'dev-1',
      workspace: 'dev',
      name: '开发服务器',
      host: 'dev.internal',
      port: 22,
      user: 'developer',
      credential: 'key-dev',
      status: 'ready',
      check: 'passed',
      fingerprint: 'SHA256:DEMO-development-host',
      error: '',
    },
    {
      id: 'dev-2',
      workspace: 'dev',
      name: '构建节点',
      host: 'build.internal',
      port: 22,
      user: 'builder',
      credential: 'key-dev',
      status: 'ready',
      check: 'passed',
      fingerprint: 'SHA256:DEMO-build-host',
      error: '',
    },
    {
      id: 'dev-3',
      workspace: 'dev',
      name: '待配置测试机',
      host: 'test.internal',
      port: 22,
      user: 'ubuntu',
      credential: 'password-dev',
      status: 'draft',
      check: 'failed',
      fingerprint: '',
      error: '地址不可达。检查主机地址、端口和网络后重试。',
    },
    {
      id: 'prod-1',
      workspace: 'prod',
      name: '生产运维服务器',
      host: 'prod.internal',
      port: 22,
      user: 'ops',
      credential: 'key-prod',
      status: 'ready',
      check: 'passed',
      fingerprint: 'SHA256:DEMO-production-host',
      error: '',
    },
  ]
  const agents: DemoAgent[] = [
    {
      id: 'agent-dev',
      workspace: 'dev',
      name: '我的开发 Agent',
      apps: ['dev-1'],
      status: 'active',
      expires: null,
    },
    {
      id: 'agent-prod',
      workspace: 'prod',
      name: '运维 Agent',
      apps: ['prod-1'],
      status: 'active',
      expires: null,
    },
  ]
  return { credentials, applications, agents }
}
