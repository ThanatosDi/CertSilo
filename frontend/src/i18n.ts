import { createI18n } from 'vue-i18n'

import en from './locales/en'
import zhTW from './locales/zh-TW'

export type Messages = typeof zhTW

/** Every message as a dotted path, e.g. ``common.save``. */
type Paths<T, Prefix extends string = ''> = {
  [K in keyof T & string]: T[K] extends string ? `${Prefix}${K}` : Paths<T[K], `${Prefix}${K}.`>
}[keyof T & string]
export type MessageKey = Paths<Messages>

export const LANGUAGES = [
  { value: 'zh-TW', label: '繁體中文' },
  { value: 'en', label: 'English' },
] as const
export type Language = (typeof LANGUAGES)[number]['value']

// The setting is only readable after login: remember it for the login page.
const STORAGE_KEY = 'certsilo.language'

function initialLanguage(): Language {
  const saved = localStorage.getItem(STORAGE_KEY)
  if (LANGUAGES.some((l) => l.value === saved)) return saved as Language
  return navigator.language.toLowerCase().startsWith('zh') ? 'zh-TW' : 'en'
}

export const i18n = createI18n({
  legacy: false,
  locale: initialLanguage(),
  fallbackLocale: 'zh-TW',
  messages: { 'zh-TW': zhTW, en },
})
document.documentElement.lang = i18n.global.locale.value

/** Translate. Reactive in templates and computed; the keys are type-checked. */
export const t = (key: MessageKey, values: Record<string, unknown> = {}): string =>
  i18n.global.t(key, values)

/** Translate a key built at runtime; undefined if there is no such message. */
export const tOptional = (key: string): string | undefined =>
  i18n.global.te(key, 'zh-TW') ? i18n.global.t(key) : undefined

export function setLanguage(language: Language) {
  i18n.global.locale.value = language
  document.documentElement.lang = language
  localStorage.setItem(STORAGE_KEY, language)
}
