import { computed, getCurrentInstance, readonly, ref, shallowReactive, watch } from 'vue'
import { api, ApiError, type Workspace } from '../lib/api'
import { authState } from '../lib/auth-session'
import { t } from '../lib/i18n'
import { shortId } from '../lib/principal'

export const ALL_SCOPES_VALUE = 'all'

export type WithScope<T> = T & {
  workspaceSlug: string
  scopeLabel?: string
}

export function hasDuplicateWorkspaceName(
  workspace: Pick<Workspace, 'display_name'>,
  workspaces: ReadonlyArray<Pick<Workspace, 'display_name'>>,
): boolean {
  const target = workspace.display_name.trim().toLowerCase()
  let matches = 0
  for (const item of workspaces) {
    if (item.display_name.trim().toLowerCase() === target && ++matches > 1) {
      return true
    }
  }
  return false
}

export function sharedSpaceDescription(
  workspace: Pick<Workspace, 'id' | 'display_name'>,
  workspaces: ReadonlyArray<Pick<Workspace, 'display_name'>>,
): string {
  const base = t('Shared space')
  return hasDuplicateWorkspaceName(workspace, workspaces)
    ? `${base} · ${shortId(workspace.id)}`
    : base
}

export function workspaceScopeLabel(
  workspace: Pick<Workspace, 'id' | 'slug' | 'display_name'>,
  workspaces: ReadonlyArray<Pick<Workspace, 'id' | 'slug' | 'display_name'>>,
  personalSlug?: string,
): string {
  if (personalSlug && workspace.slug === personalSlug) {
    return t('Personal')
  }
  const sharedSpaces = workspaces.filter((item) => item.slug !== personalSlug)
  return hasDuplicateWorkspaceName(workspace, sharedSpaces)
    ? `${workspace.display_name} · ${shortId(workspace.id)}`
    : workspace.display_name
}

export function resolveObservabilityScope(
  requestedSlug: string,
  workspaces: ReadonlyArray<Workspace>,
  personal: Workspace | undefined,
  fallback: Workspace | undefined,
): string {
  if (!workspaces.length) return ''
  if (requestedSlug === ALL_SCOPES_VALUE && workspaces.length > 1) {
    return ALL_SCOPES_VALUE
  }
  if (requestedSlug && workspaces.some((workspace) => workspace.slug === requestedSlug)) {
    return requestedSlug
  }
  if (workspaces.length > 1) {
    return ALL_SCOPES_VALUE
  }
  return ((authState.mode === 'local' ? personal : fallback) ?? workspaces[0])?.slug ?? ''
}

export function buildObservabilityScopeOptions(
  workspaces: ReadonlyArray<Workspace>,
  personal: Workspace | undefined,
  personalDescription: string,
  options?: { includeAll?: boolean },
) {
  const includeAll = options?.includeAll ?? true
  const sharedSpaces = workspaces.filter((workspace) => workspace.slug !== personal?.slug)
  return [
    ...(includeAll && workspaces.length > 1
      ? [
          {
            value: ALL_SCOPES_VALUE,
            label: t('All scopes'),
            description: t('Personal and shared spaces'),
          },
        ]
      : []),
    ...(personal
      ? [
          {
            value: personal.slug,
            label: t('Personal'),
            description: personalDescription,
          },
        ]
      : []),
    ...sharedSpaces.map((workspace) => ({
      value: workspace.slug,
      label: workspace.display_name,
      description: sharedSpaceDescription(workspace, sharedSpaces),
    })),
  ]
}

export function useObservabilityScope(personalDescription: () => string) {
  const instance = getCurrentInstance()
  const readRouteQuery = () =>
    (instance?.proxy as { $route?: { query?: Record<string, unknown> } } | null)?.$route?.query
  const initialQuery = readRouteQuery()
  const scopeSlug = ref(typeof initialQuery?.scope === 'string' ? initialQuery.scope : '')

  watch(
    () => readRouteQuery()?.scope,
    (nextScope, prevScope) => {
      if (nextScope === prevScope) return
      scopeSlug.value = typeof nextScope === 'string' ? nextScope : ''
    },
  )

  const activeScope = computed(() =>
    resolveObservabilityScope(
      scopeSlug.value,
      workspaceState.workspaces,
      personalWorkspace.value,
      currentWorkspace.value,
    ),
  )
  const isAllScopes = computed(
    () => activeScope.value === ALL_SCOPES_VALUE && workspaceState.workspaces.length > 1,
  )
  const activeWorkspace = computed(() =>
    isAllScopes.value
      ? undefined
      : (workspaceState.workspaces.find((workspace) => workspace.slug === activeScope.value) ??
        (authState.mode === 'local' ? personalWorkspace.value : currentWorkspace.value)),
  )
  const targetWorkspaces = computed(() =>
    isAllScopes.value
      ? [...workspaceState.workspaces]
      : activeWorkspace.value
        ? [activeWorkspace.value]
        : [],
  )
  const hasTargetScopes = computed(() => targetWorkspaces.value.length > 0)
  const scopeOptions = computed(() =>
    buildObservabilityScopeOptions(
      workspaceState.workspaces,
      personalWorkspace.value,
      personalDescription(),
    ),
  )

  return {
    initialQuery,
    scopeSlug,
    activeScope,
    isAllScopes,
    currentWorkspace: activeWorkspace,
    targetWorkspaces,
    hasTargetScopes,
    scopeOptions,
  }
}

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
