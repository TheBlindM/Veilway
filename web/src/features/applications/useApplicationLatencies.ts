import { onBeforeUnmount, shallowRef, watch, type ComputedRef, type Ref } from 'vue'
import { api } from '../../lib/api'

const refreshInterval = 15_000
const batchSize = 32

export function useApplicationLatencies(
  workspace: ComputedRef<string | undefined>,
  targets: ComputedRef<{ id: string; version?: number; workspaceSlug?: string }[]>,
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
    const defaultSlug = workspace.value
    const byWorkspace = new Map<string, string[]>()
    for (const target of targets.value) {
      const slug = target.workspaceSlug ?? defaultSlug
      if (!slug) continue
      const bucket = byWorkspace.get(slug) ?? []
      if (!bucket.includes(target.id)) bucket.push(target.id)
      byWorkspace.set(slug, bucket)
    }
    if (!byWorkspace.size || document.hidden || active) return
    const controller = new AbortController()
    active = controller
    const next: Record<string, number | null> = {}
    try {
      for (const [slug, ids] of byWorkspace) {
        for (let index = 0; index < ids.length; index += batchSize) {
          const batch = ids.slice(index, index + batchSize)
          Object.assign(next, await api.measureApplicationLatencies(slug, batch, controller.signal))
          if (controller.signal.aborted) return
        }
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
    [
      workspace,
      () =>
        targets.value
          .map(({ id, version, workspaceSlug }) => `${workspaceSlug ?? ''}:${id}:${version}`)
          .join(','),
    ],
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
