<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'

import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { type MessageKey, t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { useSettingsStore } from '@/stores/settings'

type Channel = Schemas['NotificationChannelOut']
type Event = Channel['events'][number]

const EVENTS: { value: Event; label: MessageKey }[] = [
  { value: 'certificate.failed', label: 'notifications.eventFailed' },
  { value: 'certificate.issued', label: 'notifications.eventIssued' },
  { value: 'secret_manager.expiring', label: 'notifications.eventExpiring' },
  { value: 'deploy.stale', label: 'notifications.eventDeployStale' },
  { value: 'deploy.token_expiring', label: 'notifications.eventTokenExpiring' },
  { value: 'deploy.token_changed', label: 'notifications.eventTokenChanged' },
  { value: 'deploy.target_changed', label: 'notifications.eventTargetChanged' },
]
const EXAMPLES = [
  ['Discord', 'discord://webhook_id/webhook_token'],
  ['Slack', 'slack://token_a/token_b/token_c/#channel'],
  ['Telegram', 'tgram://bot_token/chat_id'],
  ['Email', 'mailtos://user:password@example.com?to=me@example.com'],
  ['ntfy', 'ntfys://ntfy.sh/topic'],
  ['Webhook', 'jsons://example.com/path'],
]

const { formatDateTime } = useSettingsStore()
const channels = ref<Channel[]>([])
const loadError = ref('')

async function load() {
  try {
    const { data, error: err } = await api.GET('/api/notification-channels')
    loadError.value = data ? '' : errorMessage(err)
    if (data) channels.value = data
  } catch {
    loadError.value = t('common.offline')
  }
}

const open = ref(false)
const saving = ref(false)
const error = ref('')
const emptyForm = () => ({
  name: '',
  url: '',
  // All but the frequent one.
  events: EVENTS.map((e) => e.value).filter((e) => e !== 'certificate.issued') as Event[],
  enabled: true,
})
const form = ref(emptyForm())
/** Set while editing an existing channel; undefined when creating one. */
const editing = ref<Channel>()

function openCreate() {
  editing.value = undefined
  form.value = emptyForm()
  error.value = ''
  open.value = true
}

function openEdit(channel: Channel) {
  editing.value = channel
  // The stored URL is never sent to the browser.
  form.value = {
    name: channel.name,
    url: '',
    events: [...channel.events],
    enabled: channel.enabled,
  }
  error.value = ''
  open.value = true
}

function update(channel: Channel) {
  // Only what changed, so the audit log lists just that.
  const { name, url, events, enabled } = form.value
  const body: Schemas['NotificationChannelUpdate'] = {}
  if (name !== channel.name) body.name = name
  if (url.trim()) body.url = url
  if ([...events].sort().join() !== [...channel.events].sort().join()) body.events = events
  if (enabled !== channel.enabled) body.enabled = enabled
  if (!Object.keys(body).length) return { error: undefined }
  return api.PATCH('/api/notification-channels/{channel_id}', {
    params: { path: { channel_id: channel.id } },
    body,
  })
}

async function save() {
  error.value = ''
  saving.value = true
  try {
    const { error: err } = editing.value
      ? await update(editing.value)
      : await api.POST('/api/notification-channels', { body: form.value })
    if (err) {
      error.value = errorMessage(err)
      return
    }
    open.value = false
    await load()
  } catch {
    error.value = t('common.offline')
  } finally {
    saving.value = false
  }
}

const testing = ref(false)
const testResult = ref<{ ok: boolean; message: string }>()
const canTest = computed(() => !!form.value.url.trim() || !!editing.value)
let testRun = 0

// A result only counts for the URL it was made with.
watch(
  () => [open.value, form.value.url],
  () => {
    testRun++
    testing.value = false
    testResult.value = undefined
  },
)

async function sendTest(body: Schemas['NotificationChannelTest']) {
  try {
    const { data, error: err } = await api.POST('/api/notification-channels/test', { body })
    if (!data) return { ok: false, message: errorMessage(err) }
    return data.ok
      ? { ok: true, message: t('notifications.testSent', { service: data.service }) }
      : { ok: false, message: data.error ?? '' }
  } catch {
    return { ok: false, message: t('common.offline') }
  }
}

async function testForm() {
  const run = ++testRun
  testing.value = true
  testResult.value = undefined
  const stored = !form.value.url.trim()
  const result = await sendTest({
    url: stored ? null : form.value.url,
    channel_id: editing.value?.id,
  })
  if (stored) void load()
  if (run !== testRun) return
  testing.value = false
  testResult.value = result
}

const testingId = ref('')

async function testChannel(channel: Channel) {
  testingId.value = channel.id
  await sendTest({ channel_id: channel.id })
  await load()
  testingId.value = ''
}

const deleteOpen = ref(false)
const deleteTarget = ref<Channel>()

function askRemove(channel: Channel) {
  deleteTarget.value = channel
  deleteOpen.value = true
}

async function remove() {
  const { error: err } = await api.DELETE('/api/notification-channels/{channel_id}', {
    params: { path: { channel_id: deleteTarget.value!.id } },
  })
  if (err) return errorMessage(err)
  await load()
}

function lastSent(channel: Channel) {
  if (!channel.last_sent_at) return '—'
  const status = channel.last_status === 'ok' ? t('common.success') : channel.last_status
  return `${formatDateTime(channel.last_sent_at)} ${status}`
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h2 class="text-lg font-semibold">{{ t('settings.notifications') }}</h2>
        <p class="text-sm text-muted-foreground">
          <i18n-t keypath="notifications.description" scope="global">
            <template #link>
              <a
                class="underline"
                href="https://github.com/caronc/apprise"
                target="_blank"
                rel="noopener noreferrer"
                >Apprise</a
              >
            </template>
          </i18n-t>
        </p>
      </div>
      <Dialog v-model:open="open">
        <Button @click="openCreate">{{ t('common.add') }}</Button>
        <DialogContent
          class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg"
          @pointer-down-outside.prevent
        >
          <DialogHeader>
            <DialogTitle>{{
              editing ? t('notifications.editTitle') : t('notifications.newTitle')
            }}</DialogTitle>
            <DialogDescription>
              {{
                editing
                  ? t('notifications.editDescription')
                  : t('notifications.newDescription')
              }}
            </DialogDescription>
          </DialogHeader>
          <form class="space-y-4" @submit.prevent="save">
            <div class="space-y-2">
              <Label for="nc-name">{{ t('common.name') }}</Label>
              <Input id="nc-name" v-model="form.name" maxlength="100" required />
            </div>
            <div class="space-y-2">
              <Label for="nc-url">Apprise URL</Label>
              <Input
                id="nc-url"
                v-model="form.url"
                type="password"
                autocomplete="new-password"
                class="font-mono text-xs"
                :placeholder="editing ? t('common.unchanged') : 'discord://webhook_id/webhook_token'"
                :required="!editing"
              />
              <details class="text-sm text-muted-foreground">
                <summary class="cursor-pointer">{{ t('notifications.examples') }}</summary>
                <dl class="mt-2 space-y-1">
                  <div v-for="[service, example] in EXAMPLES" :key="service" class="flex gap-2">
                    <dt class="w-20 shrink-0">{{ service }}</dt>
                    <dd class="font-mono text-xs leading-5 break-all">{{ example }}</dd>
                  </div>
                </dl>
                <a
                  class="mt-2 inline-block underline"
                  href="https://github.com/caronc/apprise/wiki"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {{ t('notifications.allServices') }}
                </a>
              </details>
            </div>
            <fieldset class="space-y-2">
              <legend class="mb-2 text-sm font-medium">{{ t('notifications.eventsLegend') }}</legend>
              <label
                v-for="event in EVENTS"
                :key="event.value"
                class="flex w-fit items-center gap-2 text-sm"
              >
                <input
                  v-model="form.events"
                  type="checkbox"
                  :value="event.value"
                  class="size-4 accent-primary"
                />
                {{ t(event.label) }}
              </label>
              <p v-if="!form.events.length" class="text-sm text-destructive">
                {{ t('notifications.selectEvent') }}
              </p>
            </fieldset>
            <div v-if="editing" class="space-y-2">
              <Label for="nc-enabled">{{ t('common.status') }}</Label>
              <Select
                :model-value="form.enabled ? 'on' : 'off'"
                @update:model-value="(v) => (form.enabled = v === 'on')"
              >
                <SelectTrigger id="nc-enabled" class="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="on">{{ t('common.enabled') }}</SelectItem>
                  <SelectItem value="off">{{ t('common.disabled') }}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
            <p
              v-if="testResult"
              role="status"
              class="text-sm break-words"
              :class="testResult.ok ? 'text-muted-foreground' : 'text-destructive'"
            >
              {{ testResult.ok ? '✓' : t('common.testFailed') }} {{ testResult.message }}
            </p>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                :disabled="testing || !canTest"
                @click="testForm"
              >
                {{ testing ? t('notifications.sending') : t('notifications.sendTest') }}
              </Button>
              <Button type="submit" :disabled="saving || !form.events.length">
                {{ saving ? t('common.saving') : t('common.save') }}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>

    <p v-if="loadError" role="alert" class="text-sm text-destructive">{{ loadError }}</p>
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{{ t('common.name') }}</TableHead>
          <TableHead>{{ t('notifications.service') }}</TableHead>
          <TableHead>{{ t('notifications.events') }}</TableHead>
          <TableHead>{{ t('common.status') }}</TableHead>
          <TableHead>{{ t('notifications.lastSent') }}</TableHead>
          <TableHead class="text-right">{{ t('common.actions') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="c in channels" :key="c.id">
          <TableCell class="font-medium">{{ c.name }}</TableCell>
          <TableCell>{{ c.service }}</TableCell>
          <TableCell class="space-x-1">
            <template v-for="event in EVENTS" :key="event.value">
              <Badge v-if="c.events.includes(event.value)" variant="outline">
                {{ t(event.label) }}
              </Badge>
            </template>
          </TableCell>
          <TableCell>
            <Badge :variant="c.enabled ? 'secondary' : 'outline'">
              {{ c.enabled ? t('common.enabled') : t('common.disabled') }}
            </Badge>
          </TableCell>
          <TableCell
            class="max-w-xs truncate text-sm"
            :class="
              c.last_status && c.last_status !== 'ok' ? 'text-destructive' : 'text-muted-foreground'
            "
            :title="lastSent(c)"
          >
            {{ lastSent(c) }}
          </TableCell>
          <TableCell class="space-x-2 text-right">
            <Button
              size="sm"
              variant="outline"
              :disabled="testingId === c.id"
              @click="testChannel(c)"
            >
              {{ testingId === c.id ? t('notifications.sending') : t('notifications.sendTest') }}
            </Button>
            <Button size="sm" variant="outline" @click="openEdit(c)">{{ t('common.edit') }}</Button>
            <Button size="sm" variant="destructive" @click="askRemove(c)">{{ t('common.delete') }}</Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!channels.length && !loadError">
          <TableCell colspan="6" class="text-center text-muted-foreground">
            {{ t('notifications.empty') }}
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="t('notifications.deleteTitle', { name: deleteTarget?.name })"
      :description="t('notifications.deleteDescription')"
      :action="remove"
    />
  </div>
</template>
