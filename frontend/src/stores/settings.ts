import { defineStore } from 'pinia'
import { ref } from 'vue'

import { i18n, setLanguage } from '@/i18n'
import { api, type Schemas } from '@/lib/api'

export type GeneralSettings = Schemas['GeneralSettings']

export const useSettingsStore = defineStore('settings', () => {
  const general = ref<GeneralSettings>()

  function apply(value: GeneralSettings) {
    general.value = value
    setLanguage(value.language ?? 'zh-TW')
  }

  /** Never fails: without an answer, the last language and the browser time zone are used. */
  async function load() {
    try {
      const { data } = await api.GET('/api/settings/general')
      if (data) apply(data)
    } catch {
      // Network error: the next navigation tries again.
    }
  }

  /**
   * The API sends UTC; shown in the configured time zone (default: that of the browser).
   * ``using`` replaces the stored settings, for a preview.
   */
  function formatDateTime(
    value: string | Date | null | undefined,
    using: Pick<GeneralSettings, 'timezone' | 'time_format'> | undefined = general.value,
  ) {
    if (!value) return '—'
    const date = new Date(value)
    const format = (timeZone?: string) => {
      const part = (options: Intl.DateTimeFormatOptions) =>
        new Intl.DateTimeFormat(i18n.global.locale.value, { ...options, timeZone }).format(date)
      // Separately: with both in one format, hourCycle also changes how the date looks.
      const hourCycle = using?.time_format === '24h' ? 'h23' : 'h12'
      return `${part({ dateStyle: 'medium' })} ${part({ timeStyle: 'medium', hourCycle })}`
    }
    try {
      return format(using?.timezone ?? undefined)
    } catch {
      return `${format('UTC')} UTC` // this browser does not know the time zone
    }
  }

  /** A date without a time (``2027-01-31``): the same in every time zone. */
  function formatDate(value: string) {
    const options = { dateStyle: 'medium', timeZone: 'UTC' } as const
    return new Intl.DateTimeFormat(i18n.global.locale.value, options).format(new Date(value))
  }

  /** Days from today, in the configured time zone, until such a date; negative if it is past. */
  function daysUntil(value: string) {
    const today = (timeZone?: string) => {
      const options = { year: 'numeric', month: 'numeric', day: 'numeric', timeZone } as const
      const parts = new Intl.DateTimeFormat('en-US', options).formatToParts(new Date())
      const part = (type: string) => Number(parts.find((p) => p.type === type)?.value)
      return Date.UTC(part('year'), part('month') - 1, part('day'))
    }
    let from: number
    try {
      from = today(general.value?.timezone ?? undefined)
    } catch {
      from = today('UTC') // this browser does not know the time zone
    }
    return Math.round((Date.parse(value) - from) / 86_400_000)
  }

  return { general, apply, load, formatDateTime, formatDate, daysUntil }
})
