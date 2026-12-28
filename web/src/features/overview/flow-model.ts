import type {
  ApplicationSummary,
  AuditEvent,
  ConnectionAuditRecord,
  Installation,
} from '../../lib/api'
import { formatCompactBytes } from '../../lib/format'
import { clientLabel } from '../../lib/audit-display'

export { formatCompactBytes }

export type FlowTone = 'active' | 'warning' | 'danger' | 'idle'

export interface FlowDeviceNode {
  id: string
  label: string
  clientLabel: string
  registered: boolean
  lastSeenAt: number | null
  trafficCount: number
  errorCount: number
  deniedCount: number
  bytesTotal: number
  tone: FlowTone
  connectedServiceIds: string[]
}

export interface FlowServiceNode {
  id: string
  label: string
  typeId: string
  shared: boolean
  enabled: boolean
  connectionState: 'connected' | 'failed' | 'draft' | 'unknown'
  latencyMs: number | null | undefined
  trafficCount: number
  errorCount: number
  bytesTotal: number
  tone: FlowTone
  connectedDeviceIds: string[]
  connectionCommand: string
}

export interface FlowPairMetric {
  deviceId: string
  serviceId: string
  count: number
  errorCount: number
  bytesTotal: number
  lastAt: number
}

export interface OverviewActivityItem {
  id: string
  kind: 'connection' | 'execution'
  deviceId: string | null
  deviceLabel: string
  clientLabel: string
  serviceId: string | null
  serviceLabel: string
  operation: string
  status: string
  isError: boolean
  isDenied: boolean
  occurredAt: string
  timestamp: number
  latencyMs: number | null
  bytesTotal: number
  scopeLabel?: string
}

export interface FlowTimeBucket {
  index: number
  startMs: number
  endMs: number
  allowedCount: number
  issueCount: number
}

export interface GatewayFlowModel {
  devices: FlowDeviceNode[]
  allDevicesCount: number
  overflowDevices: number
  overflowDevicesTraffic: number
  services: FlowServiceNode[]
  allServicesCount: number
  overflowServices: number
  overflowServicesTraffic: number
  overflowServicesFailed: number
  pairs: FlowPairMetric[]
  recentActivity: OverviewActivityItem[]
  buckets: FlowTimeBucket[]
  summary: {
    activeDevices: number
    activeTrafficDevices: number
    totalApplications: number
    healthyApplications: number
    failedApplications: number
    totalTraffic: number
    errorTraffic: number
    deniedTraffic: number
    bytesTotal: number
    peakBucket: number
    hasTraffic: boolean
  }
}

export const MAX_VISIBLE_NODES = 5
export const HISTOGRAM_BUCKET_COUNT = 24

export function formatClientName(value?: string | null): string {
  return clientLabel(value)
}

function connectionCommandFor(app: ApplicationSummary): string {
  if (app.jumpserver_mode && app.jumpserver_mode !== 'direct') return ''
  const source = app.connection_sources?.[0]
  if (!source) return ''
  const args = source.kind === 'shared' ? ` --share ${source.share_id}` : ''
  return `veilway tunnel ${app.id}${args}`
}

function normalizeConnectionState(
  app: ApplicationSummary,
): 'connected' | 'failed' | 'draft' | 'unknown' {
  const state = app.connection_state
  if (state === 'connected') return 'connected'
  if (state === 'failed') return 'failed'
  if (state === 'draft') return 'draft'
  return 'unknown'
}

function deriveDeviceTone(trafficCount: number, errorCount: number, deniedCount: number): FlowTone {
  if (trafficCount === 0) return 'idle'
  if (deniedCount >= trafficCount) return 'danger'
  if (deniedCount > 0 || errorCount > 0) return 'warning'
  return 'active'
}

function deriveServiceTone(
  trafficCount: number,
  errorCount: number,
  isUnhealthy: boolean,
): FlowTone {
  if (isUnhealthy) return 'danger'
  if (trafficCount === 0) return 'idle'
  if (errorCount > 0) return 'warning'
  return 'active'
}

function parseTimestampMs(value?: string | number | null): number {
  if (typeof value === 'number') return value > 1e12 ? value : value * 1000
  if (typeof value === 'string' && value) {
    const parsed = Date.parse(value)
    if (!Number.isNaN(parsed)) return parsed
  }
  return 0
}

export function buildGatewayFlowModel(input: {
  installations: Installation[]
  applications: ApplicationSummary[]
  sessions: Array<ConnectionAuditRecord & { scopeLabel?: string }>
  events: Array<AuditEvent & { scopeLabel?: string }>
  latencies: Record<string, number | null>
  windowSeconds?: number
  nowMs?: number
}): GatewayFlowModel {
  const nowMs = input.nowMs ?? Date.now()
  const nowSec = nowMs / 1000
  const windowMs = (input.windowSeconds ?? 86_400) * 1000

  const activeInstallations = input.installations.filter(
    (item) => item.status !== 'revoked' && (item.expires_at === null || item.expires_at > nowSec),
  )

  const deviceMap = new Map<string, FlowDeviceNode>()
  const deviceByName = new Map<string, string>()

  const formatDeviceClients = (inst: Installation): string => {
    const sources = inst.recent_client_types?.length ? inst.recent_client_types : [inst.client_name]
    const seen = new Set<string>()
    for (const raw of sources) {
      const label = formatClientName(raw) || raw
      if (label) seen.add(label)
    }
    return Array.from(seen).join(' · ')
  }

  for (const inst of activeInstallations) {
    const resolvedClients = formatDeviceClients(inst)
    const existing = deviceMap.get(inst.id)
    if (existing) {
      if (
        inst.last_seen_at !== null &&
        (existing.lastSeenAt === null || inst.last_seen_at > existing.lastSeenAt)
      ) {
        existing.lastSeenAt = inst.last_seen_at
      }
      if (
        (!existing.clientLabel || existing.clientLabel === 'MCP') &&
        resolvedClients &&
        resolvedClients !== 'MCP'
      ) {
        existing.clientLabel = resolvedClients
      }
      continue
    }
    deviceMap.set(inst.id, {
      id: inst.id,
      label: inst.device_name,
      clientLabel: resolvedClients,
      registered: true,
      lastSeenAt: inst.last_seen_at,
      trafficCount: 0,
      errorCount: 0,
      deniedCount: 0,
      bytesTotal: 0,
      tone: 'idle',
      connectedServiceIds: [],
    })
    if (inst.device_name && !deviceByName.has(inst.device_name)) {
      deviceByName.set(inst.device_name, inst.id)
    }
  }
  const registeredDeviceCount = deviceMap.size

  const uniqueApplications = new Map<string, ApplicationSummary>()
  for (const app of input.applications) {
    const existing = uniqueApplications.get(app.id)
    if (!existing || (existing.shared && !app.shared)) {
      uniqueApplications.set(app.id, app)
    }
  }

  const serviceMap = new Map<string, FlowServiceNode>()
  let healthyApplications = 0
  let failedApplications = 0

  for (const app of uniqueApplications.values()) {
    const connState = normalizeConnectionState(app)
    const liveLatency = input.latencies[app.id]
    const unreachable = liveLatency === null
    if (connState === 'connected' && !unreachable) healthyApplications += 1
    if (connState === 'failed' || unreachable) failedApplications += 1

    serviceMap.set(app.id, {
      id: app.id,
      label: app.name,
      typeId: app.type_id,
      shared: Boolean(app.shared),
      enabled: app.policy.enabled,
      connectionState: connState,
      latencyMs: liveLatency,
      trafficCount: 0,
      errorCount: 0,
      bytesTotal: 0,
      tone: 'idle',
      connectedDeviceIds: [],
      connectionCommand: connectionCommandFor(app),
    })
  }

  const pairMap = new Map<string, FlowPairMetric>()
  const recentActivity: OverviewActivityItem[] = []

  function ensureDevice(
    rawId: string | undefined | null,
    rawName: string | undefined | null,
    rawClient: string | undefined | null,
    tsMs: number,
  ): string | null {
    if (rawId && deviceMap.has(rawId)) {
      const existing = deviceMap.get(rawId)!
      const incomingLabel = formatClientName(rawClient)
      if (
        (!existing.clientLabel || existing.clientLabel === 'MCP') &&
        incomingLabel &&
        incomingLabel !== 'MCP'
      ) {
        existing.clientLabel = incomingLabel
      }
      return rawId
    }
    if (!rawId && rawName && deviceByName.has(rawName)) return deviceByName.get(rawName)!
    const key = rawId || (rawName ? `name:${rawName}` : '')
    if (!key) return null
    if (!deviceMap.has(key)) {
      deviceMap.set(key, {
        id: key,
        label: rawName || `Agent ${key.slice(-8)}`,
        clientLabel: formatClientName(rawClient),
        registered: false,
        lastSeenAt: tsMs ? Math.floor(tsMs / 1000) : null,
        trafficCount: 0,
        errorCount: 0,
        deniedCount: 0,
        bytesTotal: 0,
        tone: 'idle',
        connectedServiceIds: [],
      })
      if (!rawId && rawName) deviceByName.set(rawName, key)
    }
    return key
  }

  function ensureService(
    rawId: string | undefined | null,
    rawName: string | undefined | null,
    rawType: string | undefined | null,
  ): string | null {
    if (!rawId) return null
    if (!serviceMap.has(rawId)) {
      serviceMap.set(rawId, {
        id: rawId,
        label: rawName || rawId,
        typeId: rawType || 'unknown',
        shared: false,
        enabled: true,
        connectionState: 'unknown',
        latencyMs: undefined,
        trafficCount: 0,
        errorCount: 0,
        bytesTotal: 0,
        tone: 'idle',
        connectedDeviceIds: [],
        connectionCommand: '',
      })
    }
    return rawId
  }

  function recordTraffic(params: {
    deviceId: string | null
    serviceId: string | null
    isError: boolean
    isDenied: boolean
    bytes: number
    tsMs: number
  }) {
    const { deviceId, serviceId, isError, isDenied, bytes, tsMs } = params
    if (deviceId) {
      const node = deviceMap.get(deviceId)
      if (node) {
        node.trafficCount += 1
        if (isError) node.errorCount += 1
        if (isDenied) node.deniedCount += 1
        node.bytesTotal += bytes
        const sec = Math.floor(tsMs / 1000)
        if (sec > 0 && (node.lastSeenAt === null || sec > node.lastSeenAt)) {
          node.lastSeenAt = sec
        }
        if (serviceId && !node.connectedServiceIds.includes(serviceId)) {
          node.connectedServiceIds.push(serviceId)
        }
      }
    }
    if (serviceId) {
      const node = serviceMap.get(serviceId)
      if (node) {
        node.trafficCount += 1
        if (isError) node.errorCount += 1
        node.bytesTotal += bytes
        if (deviceId && !node.connectedDeviceIds.includes(deviceId)) {
          node.connectedDeviceIds.push(deviceId)
        }
      }
    }
    if (deviceId && serviceId) {
      const key = `${deviceId}::${serviceId}`
      const existing = pairMap.get(key)
      if (existing) {
        existing.count += 1
        if (isError) existing.errorCount += 1
        existing.bytesTotal += bytes
        if (tsMs > existing.lastAt) existing.lastAt = tsMs
      } else {
        pairMap.set(key, {
          deviceId,
          serviceId,
          count: 1,
          errorCount: isError ? 1 : 0,
          bytesTotal: bytes,
          lastAt: tsMs,
        })
      }
    }
  }

  let totalTraffic = 0
  let errorTraffic = 0
  let deniedTraffic = 0
  let bytesTotal = 0

  const seenSessionIds = new Set<string>()
  for (const session of input.sessions) {
    const sessionConnId = session.context.connection.id
    if (seenSessionIds.has(sessionConnId)) continue
    seenSessionIds.add(sessionConnId)
    const tsMs = parseTimestampMs(session.started_at)
    const bytes = (session.bytes_in ?? 0) + (session.bytes_out ?? 0)
    const isError = session.status === 'failed'
    const deviceId = ensureDevice(
      session.device_id,
      session.context.device_name,
      session.context.client_type,
      tsMs,
    )
    const serviceId = ensureService(
      session.context.application_id,
      session.context.application_name,
      session.context.application_type,
    )
    totalTraffic += 1
    if (isError) errorTraffic += 1
    bytesTotal += bytes
    recordTraffic({ deviceId, serviceId, isError, isDenied: false, bytes, tsMs })

    recentActivity.push({
      id: `conn:${session.context.connection.id}`,
      kind: 'connection',
      deviceId,
      deviceLabel:
        (deviceId ? deviceMap.get(deviceId)?.label : null) ||
        session.context.device_name ||
        session.device_id,
      clientLabel: formatClientName(session.context.client_type),
      serviceId,
      serviceLabel:
        (serviceId ? serviceMap.get(serviceId)?.label : null) ||
        session.context.application_name ||
        session.context.application_id ||
        '',
      operation: session.context.operation || 'connection',
      status: session.status,
      isError,
      isDenied: false,
      occurredAt: session.started_at,
      timestamp: tsMs,
      latencyMs: session.duration_ms,
      bytesTotal: bytes,
      ...(session.scopeLabel !== undefined ? { scopeLabel: session.scopeLabel } : {}),
    })
  }

  // Deduplicate connection-level audit events when already represented in sessions.
  const seenEventIds = new Set<string>()

  for (const event of input.events) {
    if (seenEventIds.has(event.id)) continue
    seenEventIds.add(event.id)
    const connId = event.context?.connection?.id
    if (connId && seenSessionIds.has(connId)) continue

    const tsMs = parseTimestampMs(event.occurred_at)
    const bytes = (event.bytes_in ?? 0) + (event.bytes_out ?? 0)
    const isDenied = !event.decision_allow || event.status === 'denied'
    const isError = event.status !== 'success' || isDenied
    const deviceId = ensureDevice(
      event.agent_id,
      event.context?.device_name,
      event.context?.client_type,
      tsMs,
    )
    const serviceId = ensureService(
      event.context?.application_id,
      event.context?.application_name,
      event.context?.application_type,
    )
    // Read-only MCP catalog queries (such as applications.list) have no target
    // application. Excluding successful unbound discovery keeps Device -> Veilway -> Service
    // counts conserved 1:1 while still surfacing any denied or failed requests.
    if (!serviceId && !isError && !isDenied) continue
    totalTraffic += 1
    if (isError) errorTraffic += 1
    if (isDenied) deniedTraffic += 1
    bytesTotal += bytes
    recordTraffic({ deviceId, serviceId, isError, isDenied, bytes, tsMs })

    recentActivity.push({
      id: `exec:${event.id}`,
      kind: 'execution',
      deviceId,
      deviceLabel:
        (deviceId ? deviceMap.get(deviceId)?.label : null) ||
        event.context?.device_name ||
        (event.agent_id ? `Agent ${event.agent_id.slice(-8)}` : ''),
      clientLabel: formatClientName(event.context?.client_type),
      serviceId,
      serviceLabel:
        (serviceId ? serviceMap.get(serviceId)?.label : null) ||
        event.context?.application_name ||
        event.context?.application_id ||
        '',
      operation: event.context?.operation || event.tool_name,
      status: event.status,
      isError,
      isDenied,
      occurredAt: event.occurred_at,
      timestamp: tsMs,
      latencyMs: event.latency_ms,
      bytesTotal: bytes,
      ...(event.scopeLabel !== undefined ? { scopeLabel: event.scopeLabel } : {}),
    })
  }

  for (const node of deviceMap.values()) {
    node.tone = deriveDeviceTone(node.trafficCount, node.errorCount, node.deniedCount)
  }
  for (const node of serviceMap.values()) {
    const unhealthy = node.connectionState === 'failed' || node.latencyMs === null
    node.tone = deriveServiceTone(node.trafficCount, node.errorCount, unhealthy)
  }

  const sortedDevices = [...deviceMap.values()].sort(
    (a, b) =>
      b.trafficCount - a.trafficCount ||
      (b.lastSeenAt ?? 0) - (a.lastSeenAt ?? 0) ||
      a.label.localeCompare(b.label),
  )
  const sortedServices = [...serviceMap.values()].sort(
    (a, b) =>
      b.trafficCount - a.trafficCount ||
      Number(b.tone === 'danger') - Number(a.tone === 'danger') ||
      a.label.localeCompare(b.label),
  )

  recentActivity.sort((a, b) => b.timestamp - a.timestamp)

  // Compute 24 time-slice buckets grounded strictly in real recorded events.
  const latestTs = recentActivity[0]?.timestamp
  const anchorEnd =
    latestTs && latestTs > nowMs - windowMs * 4 ? Math.max(nowMs, latestTs) : latestTs || nowMs
  const windowStart = anchorEnd - windowMs
  const stepMs = windowMs / HISTOGRAM_BUCKET_COUNT
  const buckets: FlowTimeBucket[] = Array.from({ length: HISTOGRAM_BUCKET_COUNT }, (_, index) => ({
    index,
    startMs: Math.round(windowStart + index * stepMs),
    endMs: Math.round(windowStart + (index + 1) * stepMs),
    allowedCount: 0,
    issueCount: 0,
  }))

  for (const item of recentActivity) {
    if (!item.timestamp) continue
    const rawIdx = Math.floor((item.timestamp - windowStart) / stepMs)
    const clampedIdx = Math.max(0, Math.min(HISTOGRAM_BUCKET_COUNT - 1, rawIdx))
    if (item.isError) buckets[clampedIdx].issueCount += 1
    else buckets[clampedIdx].allowedCount += 1
  }

  const peakBucket = buckets.reduce(
    (max, bucket) => Math.max(max, bucket.allowedCount + bucket.issueCount),
    0,
  )
  const activeTrafficDevices = sortedDevices.filter((device) => device.trafficCount > 0).length

  const visibleDevices = sortedDevices.slice(0, MAX_VISIBLE_NODES)
  const hiddenDevices = sortedDevices.slice(MAX_VISIBLE_NODES)
  const visibleServices = sortedServices.slice(0, MAX_VISIBLE_NODES)
  const hiddenServices = sortedServices.slice(MAX_VISIBLE_NODES)

  return {
    devices: visibleDevices,
    allDevicesCount: sortedDevices.length,
    overflowDevices: hiddenDevices.length,
    overflowDevicesTraffic: hiddenDevices.reduce((sum, item) => sum + item.trafficCount, 0),
    services: visibleServices,
    allServicesCount: sortedServices.length,
    overflowServices: hiddenServices.length,
    overflowServicesTraffic: hiddenServices.reduce((sum, item) => sum + item.trafficCount, 0),
    overflowServicesFailed: hiddenServices.filter((item) => item.tone === 'danger').length,
    pairs: [...pairMap.values()],
    recentActivity,
    buckets,
    summary: {
      activeDevices: registeredDeviceCount,
      activeTrafficDevices,
      totalApplications: uniqueApplications.size,
      healthyApplications,
      failedApplications,
      totalTraffic,
      errorTraffic,
      deniedTraffic,
      bytesTotal,
      peakBucket,
      hasTraffic: totalTraffic > 0,
    },
  }
}
