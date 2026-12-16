<script setup lang="ts">
import { computed, ref } from 'vue'
import { formatDateTime, t } from '../../lib/i18n'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BrandMark from '../../components/base/BrandMark.vue'
import ApplicationIcon from '../applications/ApplicationIcon.vue'
import {
  formatCompactBytes,
  type FlowDeviceNode,
  type FlowPairMetric,
  type FlowServiceNode,
  type FlowTimeBucket,
  type FlowTone,
  type GatewayFlowModel,
} from './flow-model'

export type FlowSelection = { kind: 'device'; id: string } | { kind: 'service'; id: string } | null

const props = defineProps<{
  model: GatewayFlowModel
  windowLabel: string
  windowId?: '1h' | '24h' | '7d'
  copiedServiceId?: string
}>()
const emit = defineEmits<{
  filterIssues: []
  copyCommand: [id: string, command: string]
  selectWindow: [windowId: '1h' | '24h' | '7d']
}>()
const selection = defineModel<FlowSelection>('selection', { default: null })
const hovered = ref<FlowSelection>(null)
const hoveredBucketText = ref('')

const CHANNEL_W = 96
const ROW_HEIGHT = 58
const ROW_GAP = 10
const PAD_Y = 14
const PIN_SPACING = 20

const isColdStart = computed(
  () => props.model.devices.length === 0 && props.model.services.length === 0,
)

const leftRowCount = computed(() =>
  Math.max(1, props.model.devices.length + (props.model.overflowDevices > 0 ? 1 : 0)),
)
const rightRowCount = computed(() =>
  Math.max(1, props.model.services.length + (props.model.overflowServices > 0 ? 1 : 0)),
)
const canvasHeight = computed(() => {
  if (isColdStart.value) return 180
  const rows = Math.max(leftRowCount.value, rightRowCount.value)
  return Math.max(244, PAD_Y * 2 + rows * ROW_HEIGHT + Math.max(0, rows - 1) * ROW_GAP)
})
const centerY = computed(() => canvasHeight.value / 2)

function rowCenterY(index: number, total: number): number {
  const stackHeight = total * ROW_HEIGHT + Math.max(0, total - 1) * ROW_GAP
  const startY = (canvasHeight.value - stackHeight) / 2
  return startY + index * (ROW_HEIGHT + ROW_GAP) + ROW_HEIGHT / 2
}

/** Distributed machined pin-ports along the Veilway chassis bulkheads (zero wire tangling). */
function pinPortY(index: number, total: number): number {
  return centerY.value + (index - (total - 1) / 2) * PIN_SPACING
}

function leftCurve(index: number, isBlocked = false): string {
  const y1 = rowCenterY(index, leftRowCount.value)
  const y2 = pinPortY(index, leftRowCount.value)
  const targetX = isBlocked ? CHANNEL_W - 11 : CHANNEL_W
  return `M 0 ${y1} C 46 ${y1}, 44 ${y2}, ${targetX} ${y2}`
}

function rightCurve(index: number): string {
  const y1 = pinPortY(index, rightRowCount.value)
  const y2 = rowCenterY(index, rightRowCount.value)
  return `M 0 ${y1} C 50 ${y1}, 48 ${y2}, ${CHANNEL_W} ${y2}`
}

function isDeviceBlocked(device: FlowDeviceNode): boolean {
  return device.trafficCount > 0 && device.deniedCount >= device.trafficCount
}

function hasPartialDenial(device: FlowDeviceNode): boolean {
  return device.deniedCount > 0 && device.deniedCount < device.trafficCount
}

function deniedPillWidth(count: number): number {
  const digits = String(count).length
  return Math.max(40, digits * 8 + 26)
}

const pairLookup = computed(() => {
  const map = new Map<string, FlowPairMetric>()
  for (const pair of props.model.pairs) {
    map.set(`${pair.deviceId}::${pair.serviceId}`, pair)
  }
  return map
})

const activeFocus = computed<FlowSelection>(() => hovered.value ?? selection.value)

const focusedDevice = computed(() =>
  activeFocus.value?.kind === 'device'
    ? (props.model.devices.find((d) => d.id === activeFocus.value?.id) ?? null)
    : null,
)
const focusedService = computed(() =>
  activeFocus.value?.kind === 'service'
    ? (props.model.services.find((s) => s.id === activeFocus.value?.id) ?? null)
    : null,
)

function isDeviceHighlighted(device: FlowDeviceNode): boolean {
  if (!activeFocus.value) return true
  if (activeFocus.value.kind === 'device') return activeFocus.value.id === device.id
  return focusedService.value?.connectedDeviceIds.includes(device.id) ?? false
}

function isServiceHighlighted(service: FlowServiceNode): boolean {
  if (!activeFocus.value) return true
  if (activeFocus.value.kind === 'service') return activeFocus.value.id === service.id
  return focusedDevice.value?.connectedServiceIds.includes(service.id) ?? false
}

function rightPairCount(serviceId: string): number {
  if (!focusedDevice.value) return 0
  return pairLookup.value.get(`${focusedDevice.value.id}::${serviceId}`)?.count ?? 0
}

function leftPairCount(deviceId: string): number {
  if (!focusedService.value) return 0
  return pairLookup.value.get(`${deviceId}::${focusedService.value.id}`)?.count ?? 0
}

function pillWidth(count: number): number {
  const digits = String(count).length
  return Math.max(30, digits * 8 + 16)
}

function strokeWidth(count: number, maxCount: number): number {
  if (count <= 0) return 1.35
  if (maxCount <= 1) return 1.9
  return Number((1.65 + (count / maxCount) * 0.95).toFixed(2))
}

const maxDeviceTraffic = computed(() =>
  Math.max(1, ...props.model.devices.map((d) => d.trafficCount)),
)
const maxServiceTraffic = computed(() =>
  Math.max(1, ...props.model.services.map((s) => s.trafficCount)),
)

function toneStroke(tone: FlowTone): string {
  if (tone === 'danger') return 'var(--color-danger)'
  if (tone === 'warning') return 'var(--color-warn)'
  if (tone === 'active') return 'var(--color-wire-active)'
  return 'var(--color-wire-idle)'
}

function toneDotClass(tone: FlowTone): string {
  if (tone === 'danger') return 'bg-danger'
  if (tone === 'warning') return 'bg-warn'
  if (tone === 'active') return 'bg-[var(--color-ok-dot)]'
  return 'bg-line-strong'
}

function toggleSelection(next: NonNullable<FlowSelection>) {
  if (selection.value?.kind === next.kind && selection.value.id === next.id) {
    selection.value = null
  } else {
    selection.value = next
  }
}

function serviceLatencyText(service: FlowServiceNode): string {
  if (typeof service.latencyMs === 'number' && Number.isFinite(service.latencyMs)) {
    return `${service.latencyMs} ms`
  }
  if (service.latencyMs === null) return t('Unreachable')
  if (service.connectionState === 'failed') return t('Check failed')
  if (service.connectionState === 'draft') return t('Draft')
  if (service.connectionState === 'connected') return t('Connected')
  return service.typeId
}

function serviceLatencyClass(service: FlowServiceNode): string {
  if (service.latencyMs === null || service.connectionState === 'failed') return 'text-danger'
  if (typeof service.latencyMs === 'number' && Number.isFinite(service.latencyMs)) {
    if (service.latencyMs < 50) return 'text-ok'
    if (service.latencyMs <= 100) return 'text-[var(--color-subtle-ink)]'
    if (service.latencyMs < 250) return 'text-warn'
    return 'text-danger'
  }
  if (service.connectionState === 'connected') return 'text-ok'
  return 'text-muted'
}

function deviceSubtitle(device: FlowDeviceNode): string {
  const parts: string[] = []
  if (device.clientLabel) parts.push(device.clientLabel)
  if (device.trafficCount > 0) {
    parts.push(t('{count} events', { count: device.trafficCount }))
  } else {
    parts.push(t('No recent traffic'))
  }
  return parts.join(' · ')
}

const selectedLabel = computed(() => {
  if (!selection.value) return ''
  if (selection.value.kind === 'device') {
    return props.model.devices.find((d) => d.id === selection.value?.id)?.label ?? ''
  }
  return props.model.services.find((s) => s.id === selection.value?.id)?.label ?? ''
})

const maxBucketCount = computed(() =>
  Math.max(1, ...props.model.buckets.map((b) => b.allowedCount + b.issueCount)),
)

const hasHistogramIssues = computed(() =>
  props.model.buckets.some((bucket) => bucket.issueCount > 0),
)

const totalHistogramIssues = computed(() =>
  props.model.buckets.reduce((sum, bucket) => sum + bucket.issueCount, 0),
)

const isConcentratedInLatestBucket = computed(() => {
  if (props.windowId === '1h' || props.model.summary.totalTraffic <= 0) return false
  const nonEmpty = props.model.buckets.filter((b) => b.allowedCount + b.issueCount > 0)
  if (nonEmpty.length === 0 || nonEmpty.length > 2) return false
  return nonEmpty[0].index >= props.model.buckets.length - 2
})

function isPeakBucket(bucket: FlowTimeBucket): boolean {
  const total = bucket.allowedCount + bucket.issueCount
  return (
    props.model.summary.peakBucket > 0 &&
    total === props.model.summary.peakBucket &&
    bucket.issueCount === 0
  )
}

function bucketHeights(bucket: FlowTimeBucket): { ok: number; issue: number } {
  const total = bucket.allowedCount + bucket.issueCount
  if (total <= 0) return { ok: 0, issue: 0 }
  const totalPx = Math.max(4, Math.round((total / maxBucketCount.value) * 44))
  if (bucket.issueCount <= 0) return { ok: totalPx, issue: 0 }
  if (bucket.allowedCount <= 0) return { ok: 0, issue: Math.max(5, totalPx) }
  const issuePx = Math.max(
    4,
    Math.min(totalPx - 3, Math.round((bucket.issueCount / total) * totalPx)),
  )
  return { ok: Math.max(3, totalPx - issuePx), issue: issuePx }
}

function formatBucketTip(bucket: FlowTimeBucket): string {
  const total = bucket.allowedCount + bucket.issueCount
  const stamp = formatDateTime(new Date(bucket.startMs).toISOString())
  if (total === 0) return `${stamp} · 0`
  const parts = [stamp, t('{count} events', { count: total })]
  if (bucket.issueCount > 0) {
    parts.push(`${bucket.issueCount} ${t('Issue or denied')}`)
  }
  return parts.join(' · ')
}

const axisLabels = computed(() => {
  if (props.windowId === '1h') return ['-60m', '-45m', '-30m', '-15m', t('Now')]
  if (props.windowId === '7d') return ['-7d', '-5d', '-3d', '-1d', t('Now')]
  return ['-24h', '-18h', '-12h', '-6h', t('Now')]
})
</script>

<template>
  <section class="flow-window" :aria-label="t('Gateway data flow')">
    <slot name="telemetry" />

    <header class="flow-window-header">
      <div class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
        <h2 class="sr-only">{{ t('Data flow') }}</h2>
        <span class="text-xs text-muted">
          <template v-if="selectedLabel">
            <strong class="font-semibold text-ink">{{
              t('Focusing: {name}', { name: selectedLabel })
            }}</strong>
          </template>
          <template v-else> {{ t('Devices → Veilway → Services') }} · {{ windowLabel }} </template>
        </span>
        <button
          v-if="selection"
          type="button"
          class="text-xs font-semibold text-accent transition-colors hover:underline"
          @click="selection = null"
        >
          {{ t('Show all') }}
        </button>
      </div>
      <div class="flow-legend" aria-hidden="true">
        <span class="flow-legend-item">
          <span class="size-2 rounded-full bg-[var(--color-ok-dot)]" />
          {{ t('Active flow') }}
        </span>
        <span v-if="model.summary.deniedTraffic > 0" class="flow-legend-item">
          <span class="flow-legend-stop" />
          {{ t('Stopped at veil') }}
        </span>
        <span class="flow-legend-item">
          <span class="flow-legend-dash" />
          {{ t('Idle') }}
        </span>
      </div>
    </header>

    <!-- Desktop 3-plane 1:1 optical routing stage -->
    <div class="flow-stage-desktop" :style="{ '--flow-height': `${canvasHeight}px` }">
      <!-- Column 1: Agent Devices & Runtimes -->
      <div class="flow-column" :aria-label="t('Devices')">
        <template v-if="model.devices.length">
          <button
            v-for="device in model.devices"
            :key="device.id"
            type="button"
            data-flow-device
            class="flow-node flow-node--left"
            :class="{
              'is-selected': selection?.kind === 'device' && selection.id === device.id,
              'is-dimmed': !isDeviceHighlighted(device),
            }"
            :aria-pressed="selection?.kind === 'device' && selection.id === device.id"
            @mouseenter="hovered = { kind: 'device', id: device.id }"
            @mouseleave="hovered = null"
            @focus="hovered = { kind: 'device', id: device.id }"
            @blur="hovered = null"
            @click="toggleSelection({ kind: 'device', id: device.id })"
          >
            <span class="flow-node-icon">
              <BaseIcon name="monitor" :size="15" />
            </span>
            <span class="min-w-0 flex-1 text-left">
              <span class="block truncate text-sm font-semibold text-ink">{{ device.label }}</span>
              <span class="block truncate text-xs tabular-nums text-muted">{{
                deviceSubtitle(device)
              }}</span>
            </span>
            <span class="flow-port" :class="toneDotClass(device.tone)" aria-hidden="true" />
          </button>
          <RouterLink
            v-if="model.overflowDevices > 0"
            to="/devices"
            class="flow-node flow-node--overflow"
          >
            <span class="min-w-0 truncate text-xs font-medium text-muted tabular-nums">
              {{ t('+{count} more devices', { count: model.overflowDevices }) }}
              <template v-if="model.overflowDevicesTraffic > 0">
                · {{ t('{count} events', { count: model.overflowDevicesTraffic }) }}
              </template>
            </span>
            <BaseIcon name="chevron" :size="14" class="shrink-0 text-muted" />
          </RouterLink>
        </template>
        <RouterLink v-else to="/agents" class="flow-node flow-node--guide">
          <span class="flow-node-icon">
            <BaseIcon name="plus" :size="15" />
          </span>
          <span class="min-w-0 flex-1 text-left">
            <span class="block truncate text-sm font-semibold text-ink">{{
              t('Connect a device')
            }}</span>
            <span class="block truncate text-xs text-muted">{{
              t('Copy MCP setup to pair your Agent')
            }}</span>
          </span>
        </RouterLink>
      </div>

      <!-- Column 2: Left 96px 1:1 Undistorted SVG Conduit Bus -->
      <svg class="flow-channel" :viewBox="`0 0 ${CHANNEL_W} ${canvasHeight}`" aria-hidden="true">
        <template v-if="model.devices.length">
          <g
            v-for="(device, index) in model.devices"
            :key="device.id"
            class="flow-edge"
            :class="{
              'is-dimmed': !isDeviceHighlighted(device),
              'is-traced': Boolean(activeFocus && isDeviceHighlighted(device)),
              'is-alert': isDeviceBlocked(device),
            }"
          >
            <path
              class="flow-edge-base"
              :d="leftCurve(index, isDeviceBlocked(device))"
              fill="none"
              :stroke="isDeviceBlocked(device) ? 'var(--color-danger)' : toneStroke(device.tone)"
              :stroke-width="
                isDeviceBlocked(device) ? 2.1 : strokeWidth(device.trafficCount, maxDeviceTraffic)
              "
              :stroke-dasharray="device.trafficCount > 0 ? undefined : '4 4'"
              :opacity="isDeviceBlocked(device) ? 0.78 : device.trafficCount > 0 ? 0.68 : 0.78"
            />
            <path
              v-if="device.trafficCount > 0"
              :d="leftCurve(index, isDeviceBlocked(device))"
              fill="none"
              pathLength="100"
              :stroke="isDeviceBlocked(device) ? 'var(--color-danger)' : toneStroke(device.tone)"
              :stroke-width="strokeWidth(device.trafficCount, maxDeviceTraffic) + 0.55"
              stroke-linecap="butt"
              class="flow-pulse"
              :style="{
                animationDuration: isDeviceBlocked(device)
                  ? '1.45s'
                  : `${Math.max(1.75, 2.8 - Math.min(1.0, device.trafficCount * 0.08))}s`,
                animationDelay: `${(index % 4) * -0.45}s`,
              }"
            />
            <!-- Perpendicular Rose Boundary Arrest Plate (┫) when all calls from this device are denied -->
            <template v-if="isDeviceBlocked(device)">
              <line
                :x1="CHANNEL_W - 11"
                :y1="pinPortY(index, leftRowCount) - 8"
                :x2="CHANNEL_W - 11"
                :y2="pinPortY(index, leftRowCount) + 8"
                stroke="var(--color-danger)"
                stroke-width="2.75"
                stroke-linecap="round"
              />
              <circle
                :cx="CHANNEL_W"
                :cy="pinPortY(index, leftRowCount)"
                r="2.6"
                fill="var(--color-surface-1)"
                stroke="var(--color-line-strong)"
                stroke-width="1.5"
              />
            </template>
            <circle
              v-else
              :cx="CHANNEL_W"
              :cy="pinPortY(index, leftRowCount)"
              r="2.75"
              fill="var(--color-surface-1)"
              :stroke="
                device.trafficCount > 0 ? toneStroke(device.tone) : 'var(--color-line-strong)'
              "
              stroke-width="1.5"
            />
            <!-- Compact Partial-Denial Pill when device has both allowed traffic and blocked calls -->
            <g
              v-if="hasPartialDenial(device) && leftPairCount(device.id) === 0"
              class="flow-pair-badge"
              :transform="`translate(${CHANNEL_W / 2}, ${(rowCenterY(index, leftRowCount) + pinPortY(index, leftRowCount)) / 2})`"
            >
              <rect
                :x="-deniedPillWidth(device.deniedCount) / 2"
                y="-10"
                :width="deniedPillWidth(device.deniedCount)"
                height="20"
                rx="5"
                fill="var(--color-surface-1)"
                stroke="var(--color-danger)"
                stroke-width="1"
              />
              <line
                :x1="-deniedPillWidth(device.deniedCount) / 2 + 7"
                y1="0"
                :x2="-deniedPillWidth(device.deniedCount) / 2 + 13"
                y2="0"
                stroke="var(--color-danger)"
                stroke-width="1.5"
              />
              <line
                :x1="-deniedPillWidth(device.deniedCount) / 2 + 13"
                y1="-4"
                :x2="-deniedPillWidth(device.deniedCount) / 2 + 13"
                y2="4"
                stroke="var(--color-danger)"
                stroke-width="1.5"
                stroke-linecap="round"
              />
              <text
                x="5"
                y="4"
                text-anchor="middle"
                fill="var(--color-danger)"
                font-size="12"
                font-weight="600"
                font-family="var(--font-mono)"
              >
                {{ device.deniedCount }}
              </text>
            </g>
            <!-- Floating Per-Pair Call Volume Pill when a service is focused -->
            <g
              v-if="leftPairCount(device.id) > 0"
              class="flow-pair-badge"
              :transform="`translate(${CHANNEL_W / 2}, ${(rowCenterY(index, leftRowCount) + pinPortY(index, leftRowCount)) / 2})`"
            >
              <rect
                :x="-pillWidth(leftPairCount(device.id)) / 2"
                y="-11"
                :width="pillWidth(leftPairCount(device.id))"
                height="22"
                rx="6"
                fill="var(--color-monolith-bg)"
                stroke="var(--color-monolith-line)"
                stroke-width="1"
              />
              <text
                x="0"
                y="4.5"
                text-anchor="middle"
                fill="var(--color-monolith-ink)"
                font-size="13"
                font-weight="600"
                font-family="var(--font-mono)"
              >
                {{ leftPairCount(device.id) }}
              </text>
            </g>
          </g>
          <path
            v-if="model.overflowDevices > 0"
            :d="leftCurve(model.devices.length, false)"
            fill="none"
            stroke="var(--color-line-strong)"
            stroke-width="1.25"
            stroke-dasharray="4 4"
            opacity="0.65"
          />
        </template>
        <path
          v-else
          :d="`M 0 ${centerY} L ${CHANNEL_W} ${centerY}`"
          fill="none"
          stroke="var(--color-line-strong)"
          stroke-width="1.5"
          stroke-dasharray="5 5"
        />
      </svg>

      <!-- Column 3: Crisp Light-Surface Architectural Veilway Isolation Vault -->
      <div class="flow-hub-slot">
        <button
          type="button"
          data-flow-gateway
          class="flow-monolith"
          :class="{
            'is-cold': isColdStart,
            'has-denials': model.summary.deniedTraffic > 0,
          }"
          :title="selection ? t('Reset flow filter') : undefined"
          @click="selection = null"
        >
          <BrandMark size="sm" />
          <span class="mt-2 block text-base font-bold tracking-tight text-[var(--color-vault-ink)]">
            Veilway
          </span>
          <span
            class="mt-0.5 block text-xs font-semibold tabular-nums text-[var(--color-vault-muted)]"
          >
            <template v-if="model.summary.totalTraffic > 0">
              {{ t('{count} events', { count: model.summary.totalTraffic }) }}
              <template v-if="model.summary.bytesTotal > 0">
                · {{ formatCompactBytes(model.summary.bytesTotal) }}
              </template>
            </template>
            <template v-else-if="isColdStart">
              {{ t('Ready to connect') }}
            </template>
            <template v-else>
              {{ t('Standby') }}
            </template>
          </span>
          <span
            v-if="model.summary.deniedTraffic > 0 || model.summary.errorTraffic > 0"
            class="mt-1 inline-flex items-center gap-1 text-xs font-semibold tabular-nums"
            :class="model.summary.deniedTraffic > 0 ? 'text-danger' : 'text-warn'"
          >
            <span
              class="size-1.5 rounded-full"
              :class="model.summary.deniedTraffic > 0 ? 'bg-danger' : 'bg-warn'"
              aria-hidden="true"
            />
            <template v-if="model.summary.deniedTraffic > 0">
              {{ t('{count} blocked', { count: model.summary.deniedTraffic }) }}
            </template>
            <template v-else>
              {{ t('{count} issues', { count: model.summary.errorTraffic }) }}
            </template>
          </span>
          <span class="flow-monolith-foot">
            <BaseIcon name="lock" :size="12" />
            <span>{{ t('Secrets isolated') }}</span>
          </span>
        </button>
      </div>

      <!-- Column 4: Right 96px 1:1 Undistorted SVG Conduit Bus -->
      <svg class="flow-channel" :viewBox="`0 0 ${CHANNEL_W} ${canvasHeight}`" aria-hidden="true">
        <template v-if="model.services.length">
          <g
            v-for="(service, index) in model.services"
            :key="service.id"
            class="flow-edge"
            :class="{
              'is-dimmed': !isServiceHighlighted(service),
              'is-traced': Boolean(activeFocus && isServiceHighlighted(service)),
              'is-alert': service.tone === 'danger',
            }"
          >
            <path
              class="flow-edge-base"
              :d="rightCurve(index)"
              fill="none"
              :stroke="toneStroke(service.tone)"
              :stroke-width="strokeWidth(service.trafficCount, maxServiceTraffic)"
              :stroke-dasharray="
                service.tone === 'danger' || service.trafficCount === 0 ? '5 4' : undefined
              "
              :opacity="service.tone === 'danger' ? 0.84 : service.trafficCount > 0 ? 0.68 : 0.78"
            />
            <path
              v-if="
                service.trafficCount > 0 &&
                service.connectionState !== 'failed' &&
                service.latencyMs !== null
              "
              :d="rightCurve(index)"
              fill="none"
              pathLength="100"
              :stroke="toneStroke(service.tone)"
              :stroke-width="strokeWidth(service.trafficCount, maxServiceTraffic) + 0.55"
              stroke-linecap="butt"
              class="flow-pulse"
              :style="{
                animationDuration: `${Math.max(1.75, 2.8 - Math.min(1.0, service.trafficCount * 0.08))}s`,
                animationDelay: `${((index + 2) % 4) * -0.45}s`,
              }"
            />
            <circle
              cx="0"
              :cy="pinPortY(index, rightRowCount)"
              r="2.75"
              fill="var(--color-surface-1)"
              :stroke="
                service.tone === 'danger'
                  ? 'var(--color-danger)'
                  : service.tone === 'warning'
                    ? 'var(--color-warn)'
                    : service.trafficCount > 0
                      ? 'var(--color-wire-active)'
                      : 'var(--color-line-strong)'
              "
              stroke-width="1.5"
            />
            <!-- Floating Per-Pair Call Volume Pill when a device is focused -->
            <g
              v-if="rightPairCount(service.id) > 0"
              class="flow-pair-badge"
              :transform="`translate(${CHANNEL_W / 2}, ${(pinPortY(index, rightRowCount) + rowCenterY(index, rightRowCount)) / 2})`"
            >
              <rect
                :x="-pillWidth(rightPairCount(service.id)) / 2"
                y="-11"
                :width="pillWidth(rightPairCount(service.id))"
                height="22"
                rx="6"
                fill="var(--color-monolith-bg)"
                stroke="var(--color-monolith-line)"
                stroke-width="1"
              />
              <text
                x="0"
                y="4.5"
                text-anchor="middle"
                fill="var(--color-monolith-ink)"
                font-size="13"
                font-weight="600"
                font-family="var(--font-mono)"
              >
                {{ rightPairCount(service.id) }}
              </text>
            </g>
          </g>
          <path
            v-if="model.overflowServices > 0"
            :d="rightCurve(model.services.length)"
            fill="none"
            stroke="var(--color-line-strong)"
            stroke-width="1.25"
            stroke-dasharray="4 4"
            opacity="0.65"
          />
        </template>
        <path
          v-else
          :d="`M 0 ${centerY} L ${CHANNEL_W} ${centerY}`"
          fill="none"
          stroke="var(--color-line-strong)"
          stroke-width="1.5"
          stroke-dasharray="5 5"
        />
      </svg>

      <!-- Column 5: Upstream Services with Threshold-Colored Latency & Inline Quick Tunnel Copy -->
      <div class="flow-column" :aria-label="t('Applications')">
        <template v-if="model.services.length">
          <div
            v-for="service in model.services"
            :key="service.id"
            class="flow-node flow-node--service"
            :class="{
              'is-selected': selection?.kind === 'service' && selection.id === service.id,
              'is-dimmed': !isServiceHighlighted(service),
            }"
            @mouseenter="hovered = { kind: 'service', id: service.id }"
            @mouseleave="hovered = null"
          >
            <button
              type="button"
              data-flow-service
              class="flow-node-main"
              :aria-pressed="selection?.kind === 'service' && selection.id === service.id"
              @focus="hovered = { kind: 'service', id: service.id }"
              @blur="hovered = null"
              @click="toggleSelection({ kind: 'service', id: service.id })"
            >
              <span class="flow-port" :class="toneDotClass(service.tone)" aria-hidden="true" />
              <ApplicationIcon :type-id="service.typeId" compact />
              <span class="min-w-0 flex-1 text-left">
                <span class="block truncate text-sm font-semibold text-ink">{{
                  service.label
                }}</span>
                <span class="mt-0.5 flex items-center gap-1.5 truncate text-xs tabular-nums">
                  <span class="font-semibold" :class="serviceLatencyClass(service)">
                    {{ serviceLatencyText(service) }}
                  </span>
                  <span v-if="service.trafficCount > 0" class="text-muted">
                    · {{ t('{count} events', { count: service.trafficCount }) }}
                  </span>
                  <span
                    v-if="service.tone === 'warning' && service.errorCount > 0"
                    class="font-medium text-warn"
                  >
                    · {{ t('{count} issues', { count: service.errorCount }) }}
                  </span>
                </span>
              </span>
            </button>
            <button
              v-if="service.connectionCommand"
              type="button"
              class="flow-copy-btn"
              :class="{ 'is-copied': copiedServiceId === service.id }"
              :aria-label="
                copiedServiceId === service.id
                  ? t('Copied')
                  : `${t('Copy command')}: ${service.label}`
              "
              :title="
                copiedServiceId === service.id
                  ? t('Copied')
                  : `${t('Copy command')}: ${service.connectionCommand}`
              "
              @click.stop="emit('copyCommand', service.id, service.connectionCommand)"
            >
              <BaseIcon :name="copiedServiceId === service.id ? 'check' : 'copy'" :size="14" />
            </button>
          </div>
          <RouterLink
            v-if="model.overflowServices > 0"
            to="/applications"
            class="flow-node flow-node--overflow"
          >
            <span
              class="flex min-w-0 items-center gap-1.5 truncate text-xs font-medium text-muted tabular-nums"
            >
              <span>{{ t('+{count} more applications', { count: model.overflowServices }) }}</span>
              <span v-if="model.overflowServicesTraffic > 0">
                · {{ t('{count} events', { count: model.overflowServicesTraffic }) }}
              </span>
              <span v-if="model.overflowServicesFailed > 0" class="font-semibold text-danger">
                · {{ t('{count} failed', { count: model.overflowServicesFailed }) }}
              </span>
            </span>
            <BaseIcon name="chevron" :size="14" class="shrink-0 text-muted" />
          </RouterLink>
        </template>
        <RouterLink v-else to="/applications/new" class="flow-node flow-node--guide">
          <span class="flow-node-icon">
            <BaseIcon name="plus" :size="15" />
          </span>
          <span class="min-w-0 flex-1 text-left">
            <span class="block truncate text-sm font-semibold text-ink">{{
              t('Add an application')
            }}</span>
            <span class="block truncate text-xs text-muted">{{
              t('Connect SSH, database, or HTTP services')
            }}</span>
          </span>
        </RouterLink>
      </div>
    </div>

    <!-- Mobile vertical 3-tier schematic with full status parity -->
    <div class="flow-stage-mobile">
      <div class="grid gap-2">
        <p class="text-xs font-semibold text-muted">{{ t('Devices') }}</p>
        <template v-if="model.devices.length">
          <button
            v-for="device in model.devices"
            :key="device.id"
            type="button"
            class="flow-node"
            :class="{
              'is-selected': selection?.kind === 'device' && selection.id === device.id,
              'is-dimmed': !isDeviceHighlighted(device),
            }"
            @click="toggleSelection({ kind: 'device', id: device.id })"
          >
            <span class="flow-node-icon"><BaseIcon name="monitor" :size="15" /></span>
            <span class="min-w-0 flex-1 text-left">
              <span class="block truncate text-sm font-semibold text-ink">{{ device.label }}</span>
              <span class="block truncate text-xs tabular-nums text-muted">{{
                deviceSubtitle(device)
              }}</span>
            </span>
            <span class="flow-port" :class="toneDotClass(device.tone)" aria-hidden="true" />
          </button>
        </template>
        <RouterLink v-else to="/agents" class="flow-node flow-node--guide">
          <span class="flow-node-icon"><BaseIcon name="plus" :size="15" /></span>
          <span class="text-sm font-semibold text-ink">{{ t('Connect a device') }}</span>
        </RouterLink>
      </div>

      <div class="flow-mobile-bridge">
        <span class="flow-mobile-line" aria-hidden="true" />
        <button type="button" class="flow-mobile-monolith" @click="selection = null">
          <BrandMark size="sm" />
          <span class="text-sm font-bold text-[var(--color-vault-ink)]">Veilway</span>
          <span class="text-xs font-medium tabular-nums text-[var(--color-vault-muted)]">
            {{
              model.summary.totalTraffic > 0
                ? t('{count} events', { count: model.summary.totalTraffic })
                : t('Secrets isolated')
            }}
          </span>
        </button>
        <span class="flow-mobile-line" aria-hidden="true" />
      </div>

      <div class="grid gap-2">
        <p class="text-xs font-semibold text-muted">{{ t('Applications') }}</p>
        <template v-if="model.services.length">
          <div
            v-for="service in model.services"
            :key="service.id"
            class="flow-node flow-node--service"
            :class="{
              'is-selected': selection?.kind === 'service' && selection.id === service.id,
              'is-dimmed': !isServiceHighlighted(service),
            }"
          >
            <button
              type="button"
              class="flow-node-main"
              @click="toggleSelection({ kind: 'service', id: service.id })"
            >
              <span class="flow-port" :class="toneDotClass(service.tone)" aria-hidden="true" />
              <ApplicationIcon :type-id="service.typeId" compact />
              <span class="min-w-0 flex-1 text-left">
                <span class="block truncate text-sm font-semibold text-ink">{{
                  service.label
                }}</span>
                <span class="mt-0.5 flex items-center gap-1.5 truncate text-xs tabular-nums">
                  <span class="font-semibold" :class="serviceLatencyClass(service)">
                    {{ serviceLatencyText(service) }}
                  </span>
                  <span v-if="service.trafficCount > 0" class="text-muted">
                    · {{ t('{count} events', { count: service.trafficCount }) }}
                  </span>
                </span>
              </span>
            </button>
            <button
              v-if="service.connectionCommand"
              type="button"
              class="flow-copy-btn"
              :class="{ 'is-copied': copiedServiceId === service.id }"
              :aria-label="
                copiedServiceId === service.id
                  ? t('Copied')
                  : `${t('Copy command')}: ${service.label}`
              "
              :title="
                copiedServiceId === service.id
                  ? t('Copied')
                  : `${t('Copy command')}: ${service.connectionCommand}`
              "
              @click.stop="emit('copyCommand', service.id, service.connectionCommand)"
            >
              <BaseIcon :name="copiedServiceId === service.id ? 'check' : 'copy'" :size="14" />
            </button>
          </div>
        </template>
        <RouterLink v-else to="/applications/new" class="flow-node flow-node--guide">
          <span class="flow-node-icon"><BaseIcon name="plus" :size="15" /></span>
          <span class="text-sm font-semibold text-ink">{{ t('Add an application') }}</span>
        </RouterLink>
      </div>
    </div>

    <!-- Docked High-Dynamic-Range 24-Bucket Time Activity Histogram -->
    <div v-if="!isColdStart" class="flow-histogram" @mouseleave="hoveredBucketText = ''">
      <div class="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
        <span class="inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5 tabular-nums">
          <span>{{ t('Traffic distribution') }}</span>
          <template v-if="model.summary.peakBucket > 0">
            <span aria-hidden="true">·</span>
            <strong class="font-semibold text-ink">
              {{ t('Peak {count} / slice', { count: model.summary.peakBucket }) }}
            </strong>
          </template>
        </span>
        <span class="inline-flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
          <template v-if="hoveredBucketText">
            <span class="text-ink">{{ hoveredBucketText }}</span>
          </template>
          <template v-else>
            <button
              v-if="hasHistogramIssues"
              type="button"
              class="inline-flex items-center gap-1.5 font-medium text-danger transition-opacity hover:opacity-80"
              @click="emit('filterIssues')"
            >
              <span class="size-1.5 rounded-full bg-danger" aria-hidden="true" />
              <span>{{
                t('{count} issues · Click red cap to filter', { count: totalHistogramIssues })
              }}</span>
            </button>
            <span v-else>{{ t('Hover bars to inspect time-slice volume') }}</span>
            <button
              v-if="isConcentratedInLatestBucket"
              type="button"
              class="flow-hist-zoom-btn"
              @click="emit('selectWindow', '1h')"
            >
              {{ t('Zoom to 1h') }}
            </button>
          </template>
        </span>
      </div>
      <div class="flow-histogram-bars">
        <button
          v-for="bucket in model.buckets"
          :key="bucket.index"
          type="button"
          class="flow-hist-bucket"
          :aria-label="formatBucketTip(bucket)"
          @mouseenter="hoveredBucketText = formatBucketTip(bucket)"
          @focus="hoveredBucketText = formatBucketTip(bucket)"
          @click="bucket.issueCount > 0 && emit('filterIssues')"
        >
          <template v-if="bucket.allowedCount + bucket.issueCount > 0">
            <span
              v-if="bucket.issueCount > 0"
              class="flow-hist-issue"
              :style="{ height: `${bucketHeights(bucket).issue}px` }"
            />
            <span
              v-if="bucket.allowedCount > 0"
              class="flow-hist-ok"
              :class="{ 'is-peak': isPeakBucket(bucket) }"
              :style="{ height: `${bucketHeights(bucket).ok}px` }"
            />
          </template>
          <span v-else class="flow-hist-empty" />
        </button>
      </div>
      <div class="mt-1.5 flex justify-between text-xs tabular-nums text-muted" aria-hidden="true">
        <span v-for="tick in axisLabels" :key="tick">{{ tick }}</span>
      </div>
    </div>

    <slot name="inspector" />
  </section>
</template>

<style scoped>
.flow-window {
  border: 1px solid var(--color-line);
  border-radius: 12px;
  background: var(--color-surface-1);
  overflow: hidden;
  box-shadow: var(--shadow-card);
}
.flow-window-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  padding: 10px 20px;
  border-bottom: 1px solid var(--color-line);
}
.flow-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  font-size: var(--type-caption);
  color: var(--color-muted);
}
.flow-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.flow-legend-stop {
  position: relative;
  display: inline-block;
  width: 11px;
  height: 2px;
  background: var(--color-danger);
}
.flow-legend-stop::after {
  content: '';
  position: absolute;
  right: 0;
  top: -4px;
  width: 2px;
  height: 10px;
  background: var(--color-danger);
}
.flow-legend-dash {
  width: 14px;
  border-top: 1.5px dashed var(--color-muted);
  opacity: 0.75;
}
.flow-stage-desktop {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1fr) 96px 168px 96px minmax(0, 1fr);
  align-items: center;
  min-height: var(--flow-height);
  padding: 12px 20px;
  background-color: var(--color-surface-0);
  background-image: radial-gradient(
    circle,
    color-mix(in srgb, var(--color-ink) 8%, transparent) 1px,
    transparent 1px
  );
  background-size: 20px 20px;
}
.flow-stage-desktop::before {
  content: '';
  position: absolute;
  left: 50%;
  top: 0;
  bottom: 0;
  width: 1px;
  transform: translateX(-0.5px);
  background: linear-gradient(to bottom, transparent, var(--color-line-strong), transparent);
  pointer-events: none;
}
.flow-column {
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 10px;
  height: var(--flow-height);
  min-width: 0;
  z-index: 1;
}
.flow-channel {
  display: block;
  width: 96px;
  height: var(--flow-height);
  overflow: visible;
  pointer-events: none;
  z-index: 3;
}
.flow-edge {
  transition: opacity 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.flow-edge.is-dimmed {
  opacity: 0.14;
}
.flow-edge.is-traced .flow-edge-base {
  stroke: var(--color-accent);
  stroke-width: 2.25;
  opacity: 0.85;
}
.flow-edge.is-traced .flow-pulse {
  stroke: var(--color-accent);
}
.flow-edge.is-alert.is-traced .flow-edge-base,
.flow-edge.is-alert.is-traced .flow-pulse {
  stroke: var(--color-danger);
}
.flow-pulse {
  stroke-dasharray: 6 44;
  animation: flow-dash 2.2s linear infinite;
}
.flow-pair-badge {
  pointer-events: none;
}
.flow-node {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 58px;
  width: 100%;
  min-width: 0;
  padding: 8px 12px;
  border: 1px solid var(--color-line);
  border-radius: 9px;
  background: var(--color-surface-1);
  transition:
    border-color 150ms cubic-bezier(0.22, 1, 0.36, 1),
    background-color 150ms cubic-bezier(0.22, 1, 0.36, 1),
    opacity 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.flow-node--service {
  padding: 0 8px 0 0;
  gap: 6px;
}
.flow-node-main {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: 1;
  min-width: 0;
  height: 100%;
  padding: 8px 4px 8px 12px;
  border: 0;
  background: transparent;
  text-align: left;
  border-radius: 8px;
}
.flow-node:hover {
  border-color: var(--color-accent);
}
.flow-node.is-selected {
  border-color: var(--color-accent);
  background: var(--color-accent-dim);
}
.flow-node.is-dimmed {
  opacity: 0.28;
}
.flow-node--guide {
  border-style: dashed;
  background: var(--color-surface-1);
}
.flow-node--overflow {
  justify-content: space-between;
  border-style: dashed;
  background: var(--color-surface-2);
}
.flow-node-icon {
  display: grid;
  width: 32px;
  height: 32px;
  flex-shrink: 0;
  place-items: center;
  border-radius: 7px;
  border: 1px solid var(--color-line);
  background: var(--color-surface-2);
  color: var(--color-ink);
}
.flow-port {
  width: 7px;
  height: 7px;
  flex-shrink: 0;
  border-radius: 50%;
}
.flow-copy-btn {
  display: inline-grid;
  place-items: center;
  flex-shrink: 0;
  width: 30px;
  height: 30px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--color-muted);
  opacity: 0.65;
  transition:
    opacity 140ms cubic-bezier(0.22, 1, 0.36, 1),
    border-color 140ms cubic-bezier(0.22, 1, 0.36, 1),
    background-color 140ms cubic-bezier(0.22, 1, 0.36, 1),
    color 140ms cubic-bezier(0.22, 1, 0.36, 1);
}
.flow-node:hover .flow-copy-btn,
.flow-copy-btn:hover,
.flow-copy-btn:focus-visible {
  opacity: 1;
  border-color: var(--color-line);
  background: var(--color-surface-2);
  color: var(--color-ink);
}
.flow-copy-btn:hover {
  border-color: var(--color-line-strong);
  background: var(--color-surface-1);
}
.flow-copy-btn.is-copied {
  opacity: 1;
  border-color: var(--color-ok);
  background: color-mix(in srgb, var(--color-ok) 12%, var(--color-surface-1));
  color: var(--color-ok);
}
.flow-hub-slot {
  display: flex;
  align-items: center;
  justify-content: center;
  height: var(--flow-height);
  z-index: 2;
}
.flow-monolith {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  width: 100%;
  min-height: 132px;
  padding: 14px 16px 11px;
  border: 1.5px solid var(--color-vault-border);
  border-radius: 12px;
  background: var(--color-vault-bg);
  color: var(--color-vault-ink);
  box-shadow: 0 4px 14px -8px rgb(0 0 0 / 12%);
  text-align: center;
  transition: border-color 160ms cubic-bezier(0.22, 1, 0.36, 1);
}
.flow-monolith::before,
.flow-monolith::after {
  content: '';
  position: absolute;
  top: 18px;
  bottom: 18px;
  width: 2.5px;
  border-radius: 999px;
  background: var(--color-line-strong);
  opacity: 0.7;
  pointer-events: none;
  transition:
    background-color 160ms ease,
    opacity 160ms ease;
}
.flow-monolith::before {
  left: 5px;
}
.flow-monolith::after {
  right: 5px;
}
.flow-monolith.has-denials::before {
  background: var(--color-danger);
  opacity: 0.9;
}
.flow-monolith.is-cold {
  min-height: 120px;
  padding: 12px;
}
.flow-monolith:hover {
  border-color: var(--color-accent);
}
.flow-monolith-foot {
  margin-top: 9px;
  padding-top: 8px;
  width: 100%;
  border-top: 1px solid var(--color-line);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  font-size: var(--type-caption);
  color: var(--color-muted);
}
.flow-histogram {
  padding: 11px 20px 12px;
  border-top: 1px solid var(--color-line);
  background: var(--color-surface-1);
}
.flow-histogram-bars {
  position: relative;
  display: grid;
  grid-template-columns: repeat(24, minmax(0, 1fr));
  align-items: end;
  gap: 4px;
  height: 48px;
  border-bottom: 1px solid var(--color-line);
}
.flow-histogram-bars::before {
  content: '';
  position: absolute;
  left: 0;
  right: 0;
  top: 50%;
  border-top: 1px dashed color-mix(in srgb, var(--color-line-strong) 38%, transparent);
  pointer-events: none;
}
.flow-hist-zoom-btn {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 5px;
  border: 1px solid var(--color-line);
  background: var(--color-surface-2);
  color: var(--color-ink);
  font-size: var(--type-caption);
  font-weight: 500;
  transition:
    border-color 140ms ease,
    background-color 140ms ease;
}
.flow-hist-zoom-btn:hover {
  border-color: var(--color-line-strong);
  background: var(--color-surface-1);
}
.flow-hist-bucket {
  position: relative;
  z-index: 1;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  height: 100%;
  padding: 0;
  border: 0;
  background: transparent;
}
.flow-hist-bucket:hover .flow-hist-ok {
  background: var(--color-ink);
}
.flow-hist-bucket:hover .flow-hist-issue {
  opacity: 0.85;
}
.flow-hist-issue {
  width: 100%;
  margin-bottom: 1px;
  border-radius: 3px 3px 0 0;
  background: var(--color-danger);
}
.flow-hist-ok {
  width: 100%;
  border-radius: 3px 3px 0 0;
  background: var(--color-bar-rest);
  transition: background-color 140ms cubic-bezier(0.22, 1, 0.36, 1);
}
.flow-hist-ok.is-peak {
  background: var(--color-ink);
}
.flow-hist-empty {
  width: 100%;
  height: 2px;
  border-radius: 1px;
  background: color-mix(in srgb, var(--color-line-strong) 45%, transparent);
}
.flow-stage-mobile {
  display: none;
}
@keyframes flow-dash {
  from {
    stroke-dashoffset: 100;
  }
  to {
    stroke-dashoffset: 0;
  }
}
@media (max-width: 960px) {
  .flow-window-header {
    padding: 10px 16px;
  }
  .flow-stage-desktop {
    display: none;
  }
  .flow-stage-mobile {
    display: grid;
    gap: 10px;
    padding: 14px 16px;
    background-color: var(--color-surface-0);
  }
  .flow-mobile-bridge {
    display: flex;
    flex-direction: column;
    align-items: center;
  }
  .flow-mobile-line {
    width: 1.5px;
    height: 12px;
    background: var(--color-line-strong);
  }
  .flow-mobile-monolith {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 9px 15px;
    border: 1.5px solid var(--color-vault-border);
    border-radius: 10px;
    background: var(--color-vault-bg);
  }
  .flow-histogram {
    padding-inline: 16px;
  }
}
@media (prefers-reduced-motion: reduce) {
  .flow-pulse {
    display: none;
  }
}
</style>
