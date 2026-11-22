import { readonly, ref } from 'vue'
import zhCN from '../locales/zh-CN.json'

export type Locale = 'en' | 'zh-CN'
export type Message = string | { key: string; values: Record<string, string | number> }
export const LOCALE_KEY = 'veilway.locale'
const locale = ref<Locale>('en')
let initialized = false

function valid(value: unknown): value is Locale {
  return value === 'en' || value === 'zh-CN'
}

function browserLocale(): Locale {
  return navigator.language.toLowerCase().startsWith('zh') ? 'zh-CN' : 'en'
}

function apply() {
  document.documentElement.lang = locale.value
  document.title = t('Veilway Console')
}

export function setLocale(value: Locale) {
  if (!valid(value)) return
  locale.value = value
  try {
    localStorage.setItem(LOCALE_KEY, value)
  } catch {
    // Language still changes for this page when browser storage is unavailable.
  }
  apply()
}

export function initializeLocale() {
  if (initialized) return
  initialized = true
  let saved: string | null = null
  try {
    saved = localStorage.getItem(LOCALE_KEY)
  } catch {
    // Use the browser language when storage cannot be read.
  }
  locale.value = valid(saved) ? saved : browserLocale()
  apply()
  window.addEventListener('storage', (event) => {
    if (event.key === LOCALE_KEY || event.key === null) {
      locale.value = valid(event.newValue) ? event.newValue : browserLocale()
      apply()
    }
  })
}

// English source messages are the keys and fallback. Business names, identifiers
// and unknown server diagnostics are never rewritten by a DOM translation pass.
export function t(message: Message | undefined, values?: Record<string, string | number>): string {
  if (!message) return ''
  const key = typeof message === 'string' ? message : message.key
  const parameters = typeof message === 'string' ? values : message.values
  const translated =
    locale.value === 'zh-CN' && Object.hasOwn(zhCN, key) ? zhCN[key as keyof typeof zhCN] : key
  return parameters
    ? translated.replace(/\{(\w+)\}/g, (match, name: string) =>
        Object.hasOwn(parameters, name) ? String(parameters[name]) : match,
      )
    : translated
}

export function localizeDiagnostic(message: string) {
  const label = t(message)
  if (
    locale.value === 'zh-CN' &&
    label === message &&
    /[a-z]/i.test(message) &&
    !/\p{Script=Han}/u.test(message)
  ) {
    return { label: t('Unknown error. Please try again.'), detail: message }
  }
  return { label, detail: '' }
}

export function formatDateTime(value: string | number): string {
  const date =
    typeof value === 'number' ? new Date(value < 1e11 ? value * 1000 : value) : new Date(value)
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(locale.value)
}

export function useLocale() {
  return { locale: readonly(locale), setLocale, t, formatDateTime }
}
