import { computed, readonly, ref } from 'vue'

export type ThemePreference = 'light' | 'dark' | 'system'
export const THEME_KEY = 'veilway.theme'
const preference = ref<ThemePreference>('system')
const systemDark = ref(false)
const resolved = computed(() =>
  preference.value === 'system' ? (systemDark.value ? 'dark' : 'light') : preference.value,
)
let media: MediaQueryList | undefined

function valid(value: unknown): value is ThemePreference {
  return value === 'light' || value === 'dark' || value === 'system'
}

function apply() {
  document.documentElement.dataset.theme = resolved.value
  document.documentElement.style.colorScheme = resolved.value
}

export function setTheme(value: ThemePreference) {
  if (!valid(value)) return
  preference.value = value
  try {
    localStorage.setItem(THEME_KEY, value)
  } catch {
    /* Preference still works without storage. */
  }
  apply()
}

export function initializeTheme() {
  if (media) return
  media = window.matchMedia('(prefers-color-scheme: dark)')
  systemDark.value = media.matches
  try {
    const saved = localStorage.getItem(THEME_KEY)
    preference.value = valid(saved) ? saved : 'system'
  } catch {
    preference.value = 'system'
  }
  media.addEventListener('change', (event) => {
    systemDark.value = event.matches
    apply()
  })
  window.addEventListener('storage', (event) => {
    if (event.key === THEME_KEY) {
      preference.value = valid(event.newValue) ? event.newValue : 'system'
      apply()
    }
  })
  apply()
}

export function useTheme() {
  return {
    preference: readonly(preference),
    resolved: readonly(resolved),
    setTheme,
  }
}
