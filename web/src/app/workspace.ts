import { computed, readonly, shallowReactive } from 'vue'
import { api, ApiError, type Workspace } from '../lib/api'
import { authState } from '../lib/auth-session'

const state = shallowReactive({
  workspaces: [] as Workspace[],
  slug: '',
  loading: false,
  error: '',
})
let generation = 0
let pending: Promise<void> | null = null
export const workspaceState = readonly(state)
export const currentWorkspace = computed(() => state.workspaces.find((w) => w.slug === state.slug))
export const canEditWorkspace = computed(
  () =>
    authState.mode !== 'local' || ['owner', 'editor'].includes(currentWorkspace.value?.role || ''),
)
export const ownsWorkspace = computed(
  () => authState.mode !== 'local' || currentWorkspace.value?.role === 'owner',
)
export function selectWorkspace(slug: string) {
  if (!state.workspaces.some((w) => w.slug === slug)) return
  state.slug = slug
  try {
    localStorage.setItem('veilway.current_workspace', slug)
  } catch {
    /* in-memory selection still works */
  }
}
export function clearWorkspaces() {
  generation++
  pending = null
  state.workspaces = []
  state.slug = ''
  state.error = ''
  state.loading = false
}
export function refreshWorkspaces(): Promise<void> {
  if (pending) return pending
  const version = ++generation
  state.loading = true
  state.error = ''
  const request = (async () => {
    try {
      const workspaces = await api.listWorkspaces()
      if (version !== generation) return
      let saved = ''
      try {
        saved = localStorage.getItem('veilway.current_workspace') || ''
      } catch {
        /* no saved scope */
      }
      state.workspaces = workspaces
      state.slug =
        workspaces.find((w) => w.slug === (state.slug || saved))?.slug ?? workspaces[0]?.slug ?? ''
    } catch (error) {
      if (version === generation)
        state.error = error instanceof ApiError ? error.message : 'Unable to load workspaces.'
    } finally {
      if (version === generation) {
        state.loading = false
        pending = null
      }
    }
  })()
  pending = request
  return request
}
