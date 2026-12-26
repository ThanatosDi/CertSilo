<script setup lang="ts">
import { useIntervalFn, useNow } from '@vueuse/core'
import { computed, onMounted, ref, watch } from 'vue'

import SearchCombobox from '@/components/SearchCombobox.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { type Language, LANGUAGES, type MessageKey, t } from '@/i18n'
import { api, errorMessage } from '@/lib/api'
import { type GeneralSettings, useSettingsStore } from '@/stores/settings'

type TimeFormat = NonNullable<GeneralSettings['time_format']>

/** Stands for null in the list. */
const AUTO = 'auto'

const TIME_FORMATS: { value: TimeFormat; label: MessageKey }[] = [
  { value: '12h', label: 'general.timeFormat12' },
  { value: '24h', label: 'general.timeFormat24' },
]

/** Same as in the API. */
const SESSION_DAYS = { min: 1, max: 30, default: 7 }

const settings = useSettingsStore()
const now = useNow({ scheduler: (update) => useIntervalFn(update, 1000) })

const form = ref({
  language: 'zh-TW' as Language,
  timezone: AUTO,
  time_format: '12h' as TimeFormat,
  session_max_days: SESSION_DAYS.default,
})
const loaded = ref(false)
const saving = ref(false)
const saved = ref(false)
const error = ref('')

const timezone = computed(() => (form.value.timezone === AUTO ? null : form.value.timezone))
const changed = computed(
  () =>
    form.value.language !== settings.general?.language ||
    timezone.value !== (settings.general?.timezone ?? null) ||
    form.value.time_format !== settings.general?.time_format ||
    form.value.session_max_days !== settings.general?.session_max_days,
)

/** Current offset, e.g. "GMT+8"; empty if this browser does not know the time zone. */
function offset(zone?: string) {
  try {
    return (
      new Intl.DateTimeFormat('en', { timeZone: zone, timeZoneName: 'shortOffset' })
        .formatToParts()
        .find((p) => p.type === 'timeZoneName')?.value ?? ''
    )
  } catch {
    return ''
  }
}

const zones = computed(() => {
  // Browsers leave out UTC; the stored one may come from another browser.
  const names = new Set(['UTC', ...Intl.supportedValuesOf('timeZone')])
  if (settings.general?.timezone) names.add(settings.general.timezone)
  return [...names].map((name) => ({
    value: name,
    label: name.replaceAll('_', ' '), // "new york" finds America/New_York
    hint: offset(name),
  }))
})
const timezoneOptions = computed(() => [
  { value: AUTO, label: t('general.timezoneAuto'), hint: offset() },
  ...zones.value,
])

const preview = computed(() => {
  const time = settings.formatDateTime(now.value, {
    timezone: timezone.value,
    time_format: form.value.time_format,
  })
  return t('general.preview', { time })
})

watch(form, () => (saved.value = false), { deep: true })

function reset() {
  const { language, timezone: zone, time_format, session_max_days } = settings.general!
  form.value = {
    language: language ?? 'zh-TW',
    timezone: zone ?? AUTO,
    time_format: time_format ?? '12h',
    session_max_days: session_max_days ?? SESSION_DAYS.default,
  }
}

async function save() {
  error.value = ''
  saving.value = true
  try {
    const { data, error: err } = await api.PUT('/api/settings/general', {
      body: { ...form.value, timezone: timezone.value },
    })
    if (!data) {
      error.value = errorMessage(err)
      return
    }
    settings.apply(data)
    saved.value = true
  } catch {
    error.value = t('common.offline')
  } finally {
    saving.value = false
  }
}

onMounted(async () => {
  // Someone else may have changed them since the page was opened.
  await settings.load()
  if (!settings.general) {
    error.value = t('common.offline')
    return
  }
  reset()
  loaded.value = true
})
</script>

<template>
  <div class="space-y-6">
    <div>
      <h2 class="text-lg font-semibold">{{ t('settings.general') }}</h2>
      <p class="text-sm text-muted-foreground">{{ t('general.description') }}</p>
    </div>

    <form class="max-w-md space-y-6" @submit.prevent="save">
      <template v-if="loaded">
        <div class="space-y-2">
          <Label for="general-language">{{ t('general.language') }}</Label>
          <Select v-model="form.language">
            <SelectTrigger id="general-language" class="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem v-for="l in LANGUAGES" :key="l.value" :value="l.value" :lang="l.value">
                {{ l.label }}
              </SelectItem>
            </SelectContent>
          </Select>
          <p class="text-xs text-muted-foreground">{{ t('general.languageHint') }}</p>
        </div>

        <div class="space-y-2">
          <Label for="general-timezone">{{ t('general.timezone') }}</Label>
          <SearchCombobox
            id="general-timezone"
            v-model="form.timezone"
            :options="timezoneOptions"
            :placeholder="t('general.timezoneSearch')"
            :toggle-label="t('general.timezoneShowAll')"
            :empty-text="t('general.timezoneNotFound')"
          />
          <p class="text-xs text-muted-foreground">
            {{ t('general.timezoneHint') }}
            <template v-if="!timezone">{{ t('general.timezoneAutoHint') }}</template>
          </p>
        </div>

        <div class="space-y-2">
          <Label for="general-time-format">{{ t('general.timeFormat') }}</Label>
          <Select v-model="form.time_format">
            <SelectTrigger id="general-time-format" class="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem v-for="f in TIME_FORMATS" :key="f.value" :value="f.value">
                {{ t(f.label) }}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>

        <p class="text-sm">{{ preview }}</p>

        <div class="space-y-2">
          <Label for="general-session-days">{{ t('general.sessionDays') }}</Label>
          <Input
            id="general-session-days"
            v-model.number="form.session_max_days"
            type="number"
            inputmode="numeric"
            required
            step="1"
            :min="SESSION_DAYS.min"
            :max="SESSION_DAYS.max"
            aria-describedby="general-session-days-hint"
          />
          <p id="general-session-days-hint" class="text-xs text-muted-foreground">
            {{ t('general.sessionDaysHint', { min: SESSION_DAYS.min, max: SESSION_DAYS.max }) }}
          </p>
        </div>
      </template>

      <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
      <div v-if="loaded" class="flex items-center gap-3">
        <Button type="submit" :disabled="saving || !changed">
          {{ saving ? t('common.saving') : t('common.save') }}
        </Button>
        <span v-if="saved" role="status" class="text-sm text-muted-foreground">
          ✓ {{ t('general.saved') }}
        </span>
      </div>
    </form>
  </div>
</template>
