import type { ApplicationGroupSummary, ApplicationSummary } from '../../lib/api'

export interface EndpointParts {
  prefix: string
  address: string
  copyValue: string
  full: string
}

export interface ApplicationRow {
  id: string
  name: string
  summary: ApplicationSummary
  upstream: string
  endpoint: EndpointParts | null
  search: string
}

export interface GroupNode {
  id: string
  parentId: string | null
  name: string
  path: string
  depth: number
  group: ApplicationGroupSummary
  childrenIds: string[]
  subtreeIds: Set<string>
  maxDescendantOffset: number
}

export interface FolderHealthSummary {
  totalCount: number
  directCount: number
  childFolderCount: number
  failedCount: number
  healthyCount: number
  pausedCount: number
  allHealthy: boolean
}
