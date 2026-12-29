<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError, type TerminalFrame, type TerminalRecordingPayload } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSkeleton from '../../components/base/BaseSkeleton.vue'

const props = defineProps<{
  scope: string
  sessionId: string
  recordingId: string
}>()

const payload = ref<TerminalRecordingPayload | null>(null)
const loading = ref(false)
const error = ref('')
const playing = ref(false)
const speed = ref<1 | 2 | 4>(1)
const currentTime = ref(0)
const copied = ref(false)
const screenEl = ref<HTMLPreElement | null>(null)
const stickToBottom = ref(true)
const TERMINAL_WINDOW_LIMIT = 500
let pointerDraggingScrollbar = false
let rafId: number | null = null
let lastTick = 0
let loadGen = 0

const currentOffset = computed(() => payload.value?.offset ?? 0)
const currentLimit = computed(() => payload.value?.limit ?? TERMINAL_WINDOW_LIMIT)
const totalFrames = computed(() => payload.value?.total_frames ?? payload.value?.frames.length ?? 0)
const hasNextSegment = computed(
  () =>
    Boolean(payload.value?.has_more) ||
    currentOffset.value + (payload.value?.frames.length ?? 0) < totalFrames.value,
)

const segmentBounds = computed(() => {
  const frames = payload.value?.frames ?? []
  let minT = Number.POSITIVE_INFINITY
  let maxT = 0
  for (const frame of frames) {
    if (frame.type !== 'header') {
      if (frame.t < minT) minT = frame.t
      if (frame.t > maxT) maxT = frame.t
    }
  }
  const start = currentOffset.value === 0 || !Number.isFinite(minT) ? 0 : minT
  const fullDuration = (payload.value?.recording.duration_ms ?? 0) / 1000
  const rawEnd = hasNextSegment.value ? maxT : Math.max(maxT, fullDuration)
  const end = Math.max(rawEnd, start + 0.1)
  return { start, end }
})

const segmentStart = computed(() => segmentBounds.value.start)
const totalDuration = computed(() => segmentBounds.value.end)

const terminalSize = computed(() => {
  let cols = 80
  let rows = 24
  const hdr = payload.value?.header
  if (hdr && hdr.type === 'header') {
    cols = hdr.cols || 80
    rows = hdr.rows || 24
  }
  for (const frame of payload.value?.frames ?? []) {
    if (frame.type === 'header') {
      cols = frame.cols || 80
      rows = frame.rows || 24
    } else if (frame.type === 'resize' && frame.t <= currentTime.value) {
      cols = frame.cols || cols
      rows = frame.rows || rows
    }
  }
  return { cols, rows }
})
const showSegmentControls = computed(
  () => currentOffset.value > 0 || hasNextSegment.value || totalFrames.value > currentLimit.value,
)
const segmentRangeLabel = computed(() => {
  if (totalFrames.value === 0) return ''
  const start = currentOffset.value + 1
  const end = Math.min(
    currentOffset.value + Math.max(payload.value?.frames.length ?? 0, currentLimit.value),
    totalFrames.value,
  )
  return t('Frames {start}–{end} / {total}', {
    start: String(start),
    end: String(end),
    total: String(totalFrames.value),
  })
})

const VW_MARKER_LINE_RE = /^\s*__VW_(?:BOOT|PRB|UNL|END|DRN)_[0-9a-f]{0,16}(?::\d*)?(?:__)?\s*$/
const VW_PRB_LINE_RE = /^\s*__VW_PRB_[0-9a-f]{0,16}(?::\d*)?(?:__)?\s*$/
const VW_BOOT_SCROLLED_RE =
  /^<.*(?:HISTFILE=\/dev\/null|DEBIAN_FRONTEND=noninteractive|FRONTEND=noninteractive|TERM=xterm-256color \/bin\/sh).*$/
const VW_BOOT_INLINE_RE =
  /stty -echo 2>\/dev\/null; (?:exec env HISTFILE=\/dev\/null|trap ':' INT; PS1='').*$/

function filterVeilwayTtyLines(rawLines: string[]): string[] {
  const out: string[] = []
  for (let idx = 0; idx < rawLines.length; idx++) {
    let line = rawLines[idx] ?? ''

    if (VW_MARKER_LINE_RE.test(line)) {
      if (out.length > 0 && out[out.length - 1] === '') {
        out.pop()
      }
      continue
    }

    if (VW_BOOT_SCROLLED_RE.test(line)) {
      continue
    }

    if (VW_BOOT_INLINE_RE.test(line)) {
      line = line.replace(VW_BOOT_INLINE_RE, '').trimEnd()
      if (!line) continue
    }

    if (line.trim() === 'sudo: a password is required') {
      let lookahead = idx + 1
      while (lookahead < rawLines.length && (rawLines[lookahead] ?? '').trim() === '') {
        lookahead++
      }
      if (lookahead < rawLines.length && VW_PRB_LINE_RE.test(rawLines[lookahead] ?? '')) {
        continue
      }
    }

    out.push(line)
  }

  while (out.length > 1 && out[out.length - 1] === '') {
    out.pop()
  }
  return out.length ? out : ['']
}

/**
 * Render output frames up to `currentTime` with lightweight VT/ANSI handling
 * (\r, \n, \b, CSI cursor/clear sequences, stripping OSC/SGR/charset codes and
 * internal Veilway ssh-tty framing markers cleanly).
 */
function renderFrames(frames: TerminalFrame[], upToSeconds: number): string {
  const lines: string[] = ['']
  let row = 0
  let col = 0

  const ensureRow = (r: number) => {
    while (lines.length <= r) lines.push('')
  }

  const writeChar = (ch: string) => {
    ensureRow(row)
    const line = lines[row] ?? ''
    if (col >= line.length) {
      lines[row] = line + ' '.repeat(col - line.length) + ch
    } else {
      lines[row] = line.slice(0, col) + ch + line.slice(col + 1)
    }
    col += 1
  }

  const processChunk = (data: string) => {
    let i = 0
    while (i < data.length) {
      const code = data.charCodeAt(i)
      if (code === 0x1b) {
        // ESC sequence
        const next = data[i + 1]
        if (next === '[') {
          // CSI: ESC [ params final_byte (0x40..0x7E)
          let j = i + 2
          while (j < data.length && (data.charCodeAt(j) < 0x40 || data.charCodeAt(j) > 0x7e)) {
            j++
          }
          const params = data.slice(i + 2, j)
          const cmd = data[j] ?? ''
          if (cmd === 'K') {
            ensureRow(row)
            const mode = Number(params || '0')
            const cur = lines[row] ?? ''
            if (mode === 0) lines[row] = cur.slice(0, col)
            else if (mode === 1) lines[row] = ' '.repeat(Math.min(col, cur.length)) + cur.slice(col)
            else if (mode === 2) lines[row] = ''
          } else if (cmd === 'J') {
            const mode = Number(params || '0')
            if (mode === 2 || mode === 3) {
              lines.length = 0
              lines.push('')
              row = 0
              col = 0
            } else if (mode === 0) {
              ensureRow(row)
              lines[row] = (lines[row] ?? '').slice(0, col)
              lines.length = row + 1
            } else if (mode === 1) {
              ensureRow(row)
              for (let r = 0; r < row; r++) lines[r] = ''
              const cur = lines[row] ?? ''
              lines[row] = ' '.repeat(Math.min(col, cur.length)) + cur.slice(col)
            }
          } else if (cmd === 'H' || cmd === 'f') {
            const [rStr, cStr] = params.split(';')
            row = Math.max(0, (Number(rStr) || 1) - 1)
            col = Math.max(0, (Number(cStr) || 1) - 1)
            ensureRow(row)
          } else if (cmd === 'A') {
            row = Math.max(0, row - (Number(params) || 1))
          } else if (cmd === 'B') {
            row += Number(params) || 1
            ensureRow(row)
          } else if (cmd === 'G') {
            col = Math.max(0, (Number(params) || 1) - 1)
          } else if (cmd === 'D') {
            col = Math.max(0, col - (Number(params) || 1))
          } else if (cmd === 'C') {
            col += Number(params) || 1
          }
          i = j + 1
          continue
        }
        if (next === ']') {
          // OSC: ESC ] ... (BEL or ESC \)
          let j = i + 2
          while (j < data.length) {
            if (data.charCodeAt(j) === 0x07) {
              j += 1
              break
            }
            if (data.charCodeAt(j) === 0x1b && data[j + 1] === '\\') {
              j += 2
              break
            }
            j++
          }
          i = j
          continue
        }
        // Standard ECMA-48 ESC sequence with optional intermediate bytes (e.g. ESC ( B)
        let j = i + 1
        while (j < data.length && data.charCodeAt(j) >= 0x20 && data.charCodeAt(j) <= 0x2f) {
          j++
        }
        i = j + 1
        continue
      }
      if (code === 0x0d) {
        col = 0
      } else if (code === 0x0a) {
        row += 1
        col = 0
        ensureRow(row)
      } else if (code === 0x08) {
        col = Math.max(0, col - 1)
      } else if (code === 0x09) {
        const spaces = 8 - (col % 8)
        for (let s = 0; s < spaces; s++) writeChar(' ')
      } else if (code >= 0x20) {
        writeChar(data[i]!)
      }
      i += 1
    }
  }

  for (const frame of frames) {
    if (frame.type === 'output' && frame.t <= upToSeconds) {
      processChunk(frame.data)
    }
  }
  return filterVeilwayTtyLines(lines).join('\n')
}

const renderedScreen = computed(() => renderFrames(payload.value?.frames ?? [], currentTime.value))

const castUrl = computed(() =>
  api.terminalRecordingCastUrl(props.scope, props.sessionId, props.recordingId),
)

function scrollToBottom() {
  const el = screenEl.value
  if (!el) return
  el.scrollTop = el.scrollHeight
}

function followOutput() {
  stickToBottom.value = true
  scrollToBottom()
}

function onScreenWheel(event: WheelEvent) {
  if (event.deltaY < 0) {
    stickToBottom.value = false
  }
}

function onScreenPointerDown(event: PointerEvent) {
  const el = screenEl.value
  if (!el) return
  if (event.offsetX >= el.clientWidth) {
    pointerDraggingScrollbar = true
  }
}

function onScreenPointerUp() {
  pointerDraggingScrollbar = false
}

function onScreenScroll() {
  const el = screenEl.value
  if (!el) return
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 16
  if (atBottom) {
    stickToBottom.value = true
  } else if (pointerDraggingScrollbar) {
    stickToBottom.value = false
  }
}

function stopLoop() {
  playing.value = false
  if (rafId !== null) {
    cancelAnimationFrame(rafId)
    rafId = null
  }
}

function tick(now: number) {
  if (!playing.value) return
  const dt = Math.min((now - lastTick) / 1000, 0.25) * speed.value
  lastTick = now
  const next = currentTime.value + dt
  if (next >= totalDuration.value) {
    currentTime.value = totalDuration.value
    stopLoop()
    return
  }
  currentTime.value = next
  rafId = requestAnimationFrame(tick)
}

function togglePlay() {
  if (playing.value) {
    stopLoop()
    return
  }
  if (currentTime.value >= totalDuration.value || currentTime.value < segmentStart.value) {
    currentTime.value = segmentStart.value
  }
  stickToBottom.value = true
  playing.value = true
  lastTick = performance.now()
  rafId = requestAnimationFrame(tick)
}

function onScrub(event: Event) {
  const target = event.target as HTMLInputElement
  stickToBottom.value = true
  currentTime.value = Number(target.value)
}

function cycleSpeed() {
  speed.value = speed.value === 1 ? 2 : speed.value === 2 ? 4 : 1
}

function formatSeconds(sec: number): string {
  const whole = Math.max(0, Math.floor(sec))
  const m = Math.floor(whole / 60)
  const s = whole % 60
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

async function copyOutput() {
  try {
    await navigator.clipboard.writeText(renderedScreen.value)
    copied.value = true
    setTimeout(() => {
      copied.value = false
    }, 2000)
  } catch {
    copied.value = false
  }
}

async function load(offset = 0) {
  stopLoop()
  const gen = ++loadGen
  loading.value = true
  error.value = ''
  if (offset === 0) {
    payload.value = null
  }
  try {
    const data = await api.getTerminalRecording(
      props.scope,
      props.sessionId,
      props.recordingId,
      offset > 0 ? { offset, limit: TERMINAL_WINDOW_LIMIT } : undefined,
    )
    if (gen !== loadGen) return
    payload.value = data
    stickToBottom.value = true
    currentTime.value = totalDuration.value
    await nextTick()
    scrollToBottom()
  } catch (cause) {
    if (gen !== loadGen) return
    error.value =
      cause instanceof ApiError && cause.status === 403
        ? t('The workspace owner has restricted access to session recordings.')
        : cause instanceof ApiError
          ? cause.message
          : t('Unable to load terminal recording.')
  } finally {
    if (gen === loadGen) loading.value = false
  }
}

watch(
  () => [props.scope, props.sessionId, props.recordingId],
  () => {
    void load(0)
  },
  { immediate: true },
)

watch(
  renderedScreen,
  () => {
    if (stickToBottom.value) {
      scrollToBottom()
    }
  },
  { flush: 'post' },
)

onBeforeUnmount(stopLoop)
</script>

<template>
  <div class="space-y-3">
    <BaseFeedback v-if="error" tone="danger" :diagnostic="error" />
    <BaseSkeleton
      v-if="loading && !payload"
      class="py-4"
      :label="t('Loading terminal recording…')"
    />
    <template v-else-if="payload">
      <div
        class="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950 text-zinc-100 shadow-xs [color-scheme:dark]"
      >
        <div
          class="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/90 bg-zinc-900/90 px-3.5 py-2 text-xs"
        >
          <div class="flex flex-wrap items-center gap-2">
            <button
              type="button"
              class="inline-flex h-7 items-center rounded-md bg-zinc-100 px-2.5 text-xs font-medium text-zinc-950 transition-colors hover:bg-white"
              @click="togglePlay"
            >
              {{ playing ? t('Pause') : t('Play') }}
            </button>
            <button
              type="button"
              class="inline-flex h-7 items-center rounded-md border border-zinc-700/80 bg-zinc-800/80 px-2 font-mono text-xs text-zinc-200 tabular-nums transition-colors hover:bg-zinc-700/80"
              @click="cycleSpeed"
            >
              {{ speed }}x
            </button>
            <span class="font-mono text-zinc-300 tabular-nums">
              {{ formatSeconds(currentTime) }} / {{ formatSeconds(totalDuration) }}
            </span>
            <span class="rounded bg-zinc-800/90 px-1.5 py-0.5 font-mono text-zinc-400 tabular-nums">
              {{ terminalSize.cols }}×{{ terminalSize.rows }}
            </span>
          </div>
          <div class="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              class="inline-flex h-7 items-center rounded-md border border-zinc-700/80 bg-zinc-800/60 px-2.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800"
              @click="copyOutput"
            >
              {{ copied ? t('Copied') : t('Copy output') }}
            </button>
            <a
              :href="castUrl"
              download
              class="inline-flex h-7 items-center rounded-md border border-zinc-700/80 bg-zinc-800/60 px-2.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800"
            >
              {{ t('Download .cast') }}
            </a>
          </div>
        </div>

        <div
          v-if="showSegmentControls"
          class="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/80 bg-zinc-900/70 px-3.5 py-1.5 text-xs"
        >
          <span class="font-mono text-zinc-400 tabular-nums">{{ segmentRangeLabel }}</span>
          <div class="flex items-center gap-1.5">
            <button
              type="button"
              :disabled="loading || currentOffset === 0"
              class="inline-flex h-6 items-center rounded border border-zinc-700/80 bg-zinc-800/70 px-2 text-xs text-zinc-200 transition-colors hover:bg-zinc-700/80 disabled:cursor-not-allowed disabled:opacity-40"
              @click="load(Math.max(0, currentOffset - currentLimit))"
            >
              {{ t('Previous segment') }}
            </button>
            <button
              type="button"
              :disabled="loading || !hasNextSegment"
              class="inline-flex h-6 items-center rounded border border-zinc-700/80 bg-zinc-800/70 px-2 text-xs text-zinc-200 transition-colors hover:bg-zinc-700/80 disabled:cursor-not-allowed disabled:opacity-40"
              @click="load(payload.next_offset ?? currentOffset + currentLimit)"
            >
              {{ t('Next segment') }}
            </button>
          </div>
        </div>

        <div class="flex items-center border-b border-zinc-800/80 bg-zinc-900/50 px-3.5 py-1.5">
          <input
            type="range"
            :min="segmentStart"
            :max="totalDuration"
            step="0.05"
            :value="currentTime"
            :aria-label="t('Terminal playback position')"
            class="terminal-scrubber h-1.5 w-full cursor-pointer"
            @input="onScrub"
          />
        </div>

        <div class="relative">
          <pre
            ref="screenEl"
            class="max-h-[26rem] min-h-48 overflow-auto p-4 font-mono text-xs leading-[1.5] whitespace-pre text-zinc-100"
            @wheel.passive="onScreenWheel"
            @pointerdown="onScreenPointerDown"
            @pointerup="onScreenPointerUp"
            @pointercancel="onScreenPointerUp"
            @scroll.passive="onScreenScroll"
            >{{ renderedScreen || t('(No terminal output captured)') }}</pre>
          <button
            v-if="!stickToBottom"
            type="button"
            class="absolute right-4 bottom-3 inline-flex h-7 items-center gap-1 rounded-full border border-zinc-700 bg-zinc-900/95 px-3 text-xs font-medium text-zinc-100 shadow-md transition-colors hover:bg-zinc-800"
            @click="followOutput"
          >
            ↓ {{ t('Follow output') }}
          </button>
        </div>
      </div>

      <p class="text-xs text-muted">
        {{
          t(
            'Output-only recording. Client keystrokes and non-echoed passwords (such as sudo) are never captured.',
          )
        }}
      </p>
    </template>
  </div>
</template>

<style scoped>
.terminal-scrubber {
  accent-color: #fafafa;
}
</style>
