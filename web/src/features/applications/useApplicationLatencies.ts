import { onBeforeUnmount, shallowRef, watch, type ComputedRef, type Ref } from 'vue'
import { api } from '../../lib/api'

const refreshInterval = 15_000
const batchSize = 32

export function useApplicationLatencies(
  workspace: ComputedRef<string | undefined>,
  targets: ComputedRef<{ id: string; version?: number }[]>,
  refreshTick?: Ref<number>,
) {
  const samples = shallowRef<Record<string, number | null>>({})
  let timer: ReturnType<typeof setTimeout> | undefined
  let active: AbortController | undefined

  function stop() {
    clearTimeout(timer)
    active?.abort()
    active = undefined
  }

  async function refresh() {
    const slug = workspace.value
    const ids = targets.value.map(({ id }) => id)
    if (!slug || !ids.length || document.hidden || active) return
    const controller = new AbortController()
    active = controller
    const next: Record<string, number | null> = {}
    try {
      for (let index = 0; index < ids.length; index += batchSize) {
        const batch = ids.slice(index, index + batchSize)
        Object.assign(next, await api.measureApplicationLatencies(slug, batch, controller.signal))
        if (controller.signal.aborted) return
      }
    } catch {
      // A failed poll leaves only samples obtained during this round.
    } finally {
      if (active === controller) {
        samples.value = next
        active = undefined
        timer = setTimeout(refresh, refreshInterval)
      }
    }
  }

  function visibilityChanged() {
    stop()
    if (!document.hidden) void refresh()
  }

  watch(
    [workspace, () => targets.value.map(({ id, version }) => `${id}:${version}`).join(',')],
    () => {
      stop()
      samples.value = {}
      void refresh()
    },
    { immediate: true },
  )
  if (refreshTick) {
    watch(refreshTick, () => {
      stop()
      void refresh()
    })
  }
  document.addEventListener('visibilitychange', visibilityChanged)
  onBeforeUnmount(() => {
    document.removeEventListener('visibilitychange', visibilityChanged)
    stop()
  })
  return samples
}
