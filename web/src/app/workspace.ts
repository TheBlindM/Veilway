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
/**
 * The personal scope is not a user-facing shared space. Registered accounts
 * use the generated `ws-<userId>` workspace; legacy deployments fall back to
 * the oldest workspace so the console still has an internal owner scope.
 */
export const personalWorkspace = computed(
  () =>
    state.workspaces.find((workspace) => workspace.slug.startsWith('ws-')) ?? state.workspaces[0],
)
export function canEditScope(workspace: Workspace | undefined): boolean {
  return authState.mode !== 'local' || ['owner', 'editor'].includes(workspace?.role ?? '')
}
export function ownsScope(workspace: Workspace | undefined): boolean {
  return authState.mode !== 'local' || workspace?.role === 'owner'
}
export function rememberWorkspace(workspace: Workspace) {
  state.workspaces = [...state.workspaces.filter((entry) => entry.id !== workspace.id), workspace]
}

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
      const personal =
        workspaces.find((workspace) => workspace.slug.startsWith('ws-')) ?? workspaces[0]
      state.slug =
        workspaces.find((w) => w.slug === (state.slug || saved))?.slug ?? personal?.slug ?? ''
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
