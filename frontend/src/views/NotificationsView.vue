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
import { api, errorMessage, type Schemas } from '@/lib/api'

type Channel = Schemas['NotificationChannelOut']
type Event = Channel['events'][number]

const EVENTS: { value: Event; label: string }[] = [
  { value: 'certificate.failed', label: '簽發 / 續期失敗' },
  { value: 'certificate.issued', label: '簽發 / 續期成功' },
]
const EXAMPLES = [
  ['Discord', 'discord://webhook_id/webhook_token'],
  ['Slack', 'slack://token_a/token_b/token_c/#channel'],
  ['Telegram', 'tgram://bot_token/chat_id'],
  ['Email', 'mailtos://user:password@example.com?to=me@example.com'],
  ['ntfy', 'ntfys://ntfy.sh/topic'],
  ['Webhook', 'jsons://example.com/path'],
]

const channels = ref<Channel[]>([])
const loadError = ref('')

async function load() {
  try {
    const { data, error: err } = await api.GET('/api/notification-channels')
    loadError.value = data ? '' : errorMessage(err)
    if (data) channels.value = data
  } catch {
    loadError.value = '無法連線到伺服器'
  }
}

const open = ref(false)
const saving = ref(false)
const error = ref('')
const emptyForm = () => ({
  name: '',
  url: '',
  events: ['certificate.failed'] as Event[],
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
    error.value = '無法連線到伺服器'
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
      ? { ok: true, message: `已透過 ${data.service} 送出測試通知，請確認有收到` }
      : { ok: false, message: data.error ?? '' }
  } catch {
    return { ok: false, message: '無法連線到伺服器' }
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
  const status = channel.last_status === 'ok' ? '成功' : channel.last_status
  return `${new Date(channel.last_sent_at).toLocaleString()} ${status}`
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h2 class="text-lg font-semibold">通知</h2>
        <p class="text-sm text-muted-foreground">
          憑證簽發 / 續期後，透過
          <a class="underline" href="https://github.com/caronc/apprise" target="_blank">Apprise</a>
          發送通知。內容包含憑證名稱、網域、到期日與錯誤原因。
        </p>
      </div>
      <Dialog v-model:open="open">
        <Button @click="openCreate">新增</Button>
        <DialogContent class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{{ editing ? '編輯' : '新增' }}通知管道</DialogTitle>
            <DialogDescription>
              {{
                editing
                  ? '已儲存的 URL 不會顯示，留空代表不變更。'
                  : 'URL 含有認證，會以 CERTSILO_ENCRYPTION_KEY 加密後保存。'
              }}
            </DialogDescription>
          </DialogHeader>
          <form class="space-y-4" @submit.prevent="save">
            <div class="space-y-2">
              <Label for="nc-name">名稱</Label>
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
                :placeholder="editing ? '不變更' : 'discord://webhook_id/webhook_token'"
                :required="!editing"
              />
              <details class="text-sm text-muted-foreground">
                <summary class="cursor-pointer">URL 格式範例</summary>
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
                >
                  所有支援的服務
                </a>
              </details>
            </div>
            <fieldset class="space-y-2">
              <legend class="mb-2 text-sm font-medium">通知事件</legend>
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
                {{ event.label }}
              </label>
              <p v-if="!form.events.length" class="text-sm text-destructive">至少選一項</p>
            </fieldset>
            <div v-if="editing" class="space-y-2">
              <Label for="nc-enabled">狀態</Label>
              <Select
                :model-value="form.enabled ? 'on' : 'off'"
                @update:model-value="(v) => (form.enabled = v === 'on')"
              >
                <SelectTrigger id="nc-enabled" class="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="on">啟用</SelectItem>
                  <SelectItem value="off">停用</SelectItem>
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
              {{ testResult.ok ? '✓' : '測試失敗：' }} {{ testResult.message }}
            </p>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                :disabled="testing || !canTest"
                @click="testForm"
              >
                {{ testing ? '發送中…' : '發送測試' }}
              </Button>
              <Button type="submit" :disabled="saving || !form.events.length">
                {{ saving ? '儲存中…' : '儲存' }}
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
          <TableHead>名稱</TableHead>
          <TableHead>服務</TableHead>
          <TableHead>事件</TableHead>
          <TableHead>狀態</TableHead>
          <TableHead>最近發送</TableHead>
          <TableHead class="text-right">操作</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="c in channels" :key="c.id">
          <TableCell class="font-medium">{{ c.name }}</TableCell>
          <TableCell>{{ c.service }}</TableCell>
          <TableCell class="space-x-1">
            <template v-for="event in EVENTS" :key="event.value">
              <Badge v-if="c.events.includes(event.value)" variant="outline">
                {{ event.label }}
              </Badge>
            </template>
          </TableCell>
          <TableCell>
            <Badge :variant="c.enabled ? 'secondary' : 'outline'">
              {{ c.enabled ? '啟用' : '停用' }}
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
              {{ testingId === c.id ? '發送中…' : '發送測試' }}
            </Button>
            <Button size="sm" variant="outline" @click="openEdit(c)">編輯</Button>
            <Button size="sm" variant="destructive" @click="askRemove(c)">刪除</Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!channels.length && !loadError">
          <TableCell colspan="6" class="text-center text-muted-foreground">
            尚未設定。簽發或續期失敗時不會收到通知。
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="`刪除通知管道「${deleteTarget?.name}」？`"
      description="刪除後不會再發送通知到這個管道。此動作無法復原。"
      :action="remove"
    />
  </div>
</template>
