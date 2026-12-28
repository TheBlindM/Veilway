<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef } from 'vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import type { ActivityContent } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { joinBytes, readWindow, type Checkpoint, type Frame } from './protocol-replay'
import ReplayStream from './ReplayStream.vue'

const props = defineProps<{
  scope: string
  session: string
  content: ActivityContent
  kind?: string
  denied?: boolean
}>()

const expanded = ref(false)
const loading = ref(false)
const failed = ref(false)
const loaded = ref(0)
const frames = shallowRef<Frame[]>([])
const position = ref(0)
const checkpoints: (Checkpoint | undefined)[] = []
const current = ref(0)
const next = ref<Checkpoint>()
const partial = computed(() => current.value > 0 || !!next.value)
const exporting = ref(false)
const exportError = ref(false)
type Writable = {
  write(data: Uint8Array): Promise<void>
  close(): Promise<void>
  abort(): Promise<void>
}
const picker = (
  window as Window & {
    showSaveFilePicker?: (options: {
      suggestedName: string
    }) => Promise<{ createWritable(): Promise<Writable> }>
  }
).showSaveFilePicker
async function saveStream(stream: string) {
  if (!picker || exporting.value) return
  const signal = request!.signal
  exporting.value = true
  exportError.value = false
  let file: Writable | undefined
  try {
    const handle = await picker.call(window, { suggestedName: stream + '.bin' })
    file = await handle.createWritable()
    let cursor: Checkpoint | undefined
    do {
      signal.throwIfAborted()
      const part = await readWindow(props.scope, props.session, props.content, signal, cursor)
      for (const frame of part.frames) {
        signal.throwIfAborted()
        if (frame.stream === stream) await file.write(frame.bytes)
      }
      cursor = part.next
    } while (cursor)
    signal.throwIfAborted()
    await file.close()
  } catch (cause) {
    await file?.abort().catch(() => {})
    if (!signal.aborted && !(cause instanceof DOMException && cause.name === 'AbortError'))
      exportError.value = true
  } finally {
    exporting.value = false
  }
}
const playing = ref(false)
let request: AbortController | undefined
let timer: ReturnType<typeof setTimeout> | undefined

const streams = computed(() => {
  const result = new Map<string, Frame[]>()
  for (const frame of frames.value.slice(0, position.value)) {
    const list = result.get(frame.stream) ?? []
    list.push(frame)
    result.set(frame.stream, list)
  }
  return result
})
const columns = computed(() => {
  const data = streams.value.get('pg_columns')
  return data ? joinBytes(data) : undefined
})
const elapsed = computed(() => frames.value[position.value - 1]?.time ?? 0)
const title = computed(() => {
  if (!props.kind) return t('View full server stream')
  if (props.denied) return t('View recorded request')
  return t('View full content')
})

function pause() {
  playing.value = false
  clearTimeout(timer)
}

function play() {
  if (playing.value) return pause()
  if (position.value === frames.value.length) position.value = 1
  playing.value = true
  function advance() {
    if (position.value >= frames.value.length) return pause()
    const wait = frames.value[position.value].time - elapsed.value
    timer = setTimeout(
      () => {
        position.value++
        advance()
      },
      Math.max(0, wait),
    )
  }
  advance()
}

function showAll() {
  pause()
  position.value = frames.value.length
}

function close() {
  pause()
  request?.abort()
  frames.value = []
  expanded.value = false
  checkpoints.length = 0
  current.value = 0
  next.value = undefined
  exportError.value = false
}

async function open(index = current.value) {
  pause()
  request?.abort()
  expanded.value = true
  loading.value = true
  failed.value = false
  frames.value = []
  current.value = index
  loaded.value = checkpoints[index]?.total ?? 0
  const control = new AbortController()
  request = control
  try {
    const data = await readWindow(
      props.scope,
      props.session,
      props.content,
      control.signal,
      checkpoints[index],
    )
    if (control.signal.aborted) return
    frames.value = data.frames
    loaded.value = data.total
    next.value = data.next
    checkpoints[index + 1] = data.next
    position.value = data.frames.length
  } catch {
    if (!control.signal.aborted) failed.value = true
  } finally {
    if (!control.signal.aborted) loading.value = false
  }
}
onBeforeUnmount(close)
</script>

<template>
  <div class="min-w-0 text-xs">
    <button
      type="button"
      class="inline-flex items-center gap-1 py-1 font-semibold text-accent hover:underline"
      :aria-expanded="expanded"
      @click="expanded ? close() : open()"
    >
      <BaseIcon name="chevron" :size="14" :class="{ 'rotate-90': expanded }" />
      {{ expanded ? t('Collapse content') : title }}
    </button>
    <div v-if="expanded" class="mt-1 min-w-0 space-y-2 border-l-2 border-line pl-3">
      <p v-if="loading" role="status" class="text-muted">
        {{ t('Reading recording…') }} {{ formatBytes(loaded) }}
      </p>
      <div v-else-if="failed" role="alert" class="flex flex-wrap items-center gap-2 text-danger">
        {{
          t('Could not verify the complete recording. Check access, expiry and recording status.')
        }}
        <BaseButton size="sm" variant="secondary" @click="open()">{{ t('Retry') }}</BaseButton>
      </div>
      <template v-else>
        <div v-if="partial" class="flex flex-wrap items-center gap-2 text-muted">
          <BaseButton
            size="sm"
            variant="secondary"
            :disabled="!current || exporting"
            @click="open(current - 1)"
            >{{ t('Previous segment') }}</BaseButton
          >
          <span
            >{{ t('Segment {number}', { number: current + 1 }) }} · {{ formatBytes(loaded) }}
            {{ t('read so far') }}</span
          >
          <BaseButton
            size="sm"
            variant="secondary"
            :disabled="!next || exporting"
            @click="open(current + 1)"
            >{{ t('Next segment') }}</BaseButton
          >
          <p class="w-full">
            {{ t('Showing part of the recording. Split messages may appear as raw bytes.') }}
          </p>
        </div>
        <p v-if="exportError" role="alert">{{ t('Could not save the full stream.') }}</p>
        <div
          v-if="frames.length > 1"
          class="flex flex-wrap items-center gap-2 text-muted tabular-nums"
        >
          <BaseButton size="sm" variant="secondary" @click="play">{{
            playing ? t('Pause') : t('Play')
          }}</BaseButton>
          <input
            v-model.number="position"
            type="range"
            min="1"
            :max="frames.length"
            :aria-label="t('Recording frame')"
            class="min-w-20 flex-1 accent-accent"
            @input="pause"
          />
          <span>{{ position }} / {{ frames.length }} · {{ elapsed }} ms</span>
          <button
            v-if="position < frames.length"
            type="button"
            class="text-accent hover:underline"
            @click="showAll"
          >
            {{ t('Show all') }}
          </button>
        </div>
        <ReplayStream
          v-for="[stream, parts] in streams"
          :key="stream"
          :stream="stream"
          :frames="parts"
          :partial="partial"
          :can-export="partial && !!picker"
          :exporting="exporting"
          @save="saveStream(stream)"
          :columns="columns"
          :execute="kind ? kind === 'mysql_stmt_execute' : undefined"
        />
        <p v-if="denied" class="text-muted">
          {{ t('No upstream response. The gateway blocked the request.') }}
        </p>
      </template>
    </div>
  </div>
</template>
