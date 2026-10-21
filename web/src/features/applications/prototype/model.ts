// THROWAWAY UI PROTOTYPE — in-memory examples, never real applications or credentials.
export type ApplicationKind = 'ssh' | 'mysql' | 'redis'
export type ConnectionState = 'unchecked' | 'connected' | 'failed'
export interface PrototypeApplication {
  id: string
  kind: ApplicationKind
  name: string
  host: string
  port: number
  user: string
  credential: string
  authentication: string
  database: string
  scope: string
  operations: string[]
  timeout: number
  tls: boolean
  jump: string
  enabled: boolean
  connection: ConnectionState
  agentConnected: boolean
}
export const applicationTypes = {
  ssh: {
    title: 'SSH',
    label: '服务器',
    mark: '>_',
    port: 22,
    description: '执行命令，完成开发与运维任务。',
  },
  mysql: {
    title: 'MySQL',
    label: '数据库',
    mark: 'my',
    port: 3306,
    description: '查看结构，在授权范围内查询和写入。',
  },
  redis: {
    title: 'Redis',
    label: '缓存',
    mark: 'rd',
    port: 6379,
    description: '访问指定键空间，使用允许的操作。',
  },
} as const
export const operationOptions: Record<
  ApplicationKind,
  { value: string; title: string; hint: string }[]
> = {
  ssh: [{ value: 'execute', title: '执行命令', hint: '使用所选远端账号的实际权限。' }],
  mysql: [
    { value: 'read', title: '读取数据与查看结构', hint: '查询允许的库表与视图。' },
    { value: 'write', title: '写入数据', hint: '新增、更新和删除数据。' },
    { value: 'schema', title: '修改表结构', hint: '与数据写入分开选择。' },
  ],
  redis: [
    { value: 'read', title: '读取数据', hint: '读取指定键范围内的数据。' },
    { value: 'write', title: '写入数据', hint: '在指定键范围内写入、删除和设置过期。' },
  ],
}
export function permissions(app: PrototypeApplication): string {
  return (
    operationOptions[app.kind]
      .filter((item) => app.operations.includes(item.value))
      .map((item) => item.title)
      .join(' · ') || '尚未允许任何操作'
  )
}
export function connectionLabel(app: PrototypeApplication): string {
  return app.connection === 'connected'
    ? '检测通过'
    : app.connection === 'failed'
      ? '连接失败'
      : '待检测'
}
export function blankApplication(kind: ApplicationKind = 'ssh'): PrototypeApplication {
  return {
    id: '',
    kind,
    name: '',
    host: '',
    port: applicationTypes[kind].port,
    user: '',
    credential: 'demo-credential',
    authentication: kind === 'ssh' ? 'private_key' : 'password',
    database: kind === 'redis' ? '0' : '',
    scope: '',
    operations: [kind === 'ssh' ? 'execute' : 'read'],
    timeout: 60,
    tls: true,
    jump: '',
    enabled: true,
    connection: 'unchecked',
    agentConnected: false,
  }
}
export function exampleApplications(): PrototypeApplication[] {
  return [
    {
      ...blankApplication('ssh'),
      id: 'demo-ssh',
      name: '开发服务器',
      host: 'dev.internal',
      user: 'developer',
      connection: 'connected',
      agentConnected: true,
    },
    {
      ...blankApplication('mysql'),
      id: 'demo-mysql',
      name: '订单开发库',
      host: 'mysql.internal',
      user: 'orders_dev',
      database: 'orders',
      scope: 'orders, order_items',
      operations: ['read', 'write'],
      connection: 'connected',
    },
    {
      ...blankApplication('redis'),
      id: 'demo-redis',
      name: '预览环境缓存',
      host: 'redis.internal',
      user: 'preview',
      scope: 'preview:*',
      enabled: false,
    },
  ]
}
