<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'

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
import { Textarea } from '@/components/ui/textarea'
import { api, errorMessage, type Schemas } from '@/lib/api'

type JsonSchemaProp = { title?: string; format?: string; default?: unknown; description?: string }

const types = ref<Schemas['SecretManagerType'][]>([])
const managers = ref<Schemas['SecretManagerOut'][]>([])

const open = ref(false)
const error = ref('')
const saving = ref(false)
const emptyForm = () => ({
  name: '',
  type: '',
  enabled: true,
  credentials: {} as Record<string, string>,
})
const form = ref(emptyForm())
/** Set while editing an existing manager; undefined when creating one. */
const editing = ref<Schemas['SecretManagerOut']>()

const selectedType = computed(() => types.value.find((t) => t.type === form.value.type))
const credentialFields = computed(() => {
  const schema = selectedType.value?.credentials_schema as
    | { properties?: Record<string, JsonSchemaProp>; required?: string[] }
    | undefined
  return Object.entries(schema?.properties ?? {}).map(([key, prop]) => ({
    key,
    label: prop.title ?? key,
    secret: prop.format === 'password',
    multiline: key.endsWith('_json'),
    required: schema?.required?.includes(key) ?? false,
    placeholder: typeof prop.default === 'string' ? prop.default : '',
  }))
})

// Empty fields are left out: defaults apply to a new manager, stored settings are kept on edit.
const enteredCredentials = computed(() =>
  Object.fromEntries(Object.entries(form.value.credentials).filter(([, v]) => v !== '')),
)
const replacing = computed(() => Object.keys(enteredCredentials.value).length > 0)

function placeholder(field: { secret: boolean; placeholder: string }) {
  if (!editing.value) return field.placeholder
  return replacing.value && field.secret ? '' : '不變更'
}

function typeName(type: string) {
  return types.value.find((t) => t.type === type)?.display_name ?? type
}

async function load() {
  const [t, m] = await Promise.all([
    api.GET('/api/secret-managers/types'),
    api.GET('/api/secret-managers'),
  ])
  types.value = t.data ?? []
  managers.value = m.data ?? []
}

function onTypeChange(value: unknown) {
  form.value.type = String(value)
  form.value.credentials = {}
}

function openCreate() {
  editing.value = undefined
  form.value = emptyForm()
  error.value = ''
  open.value = true
}

function openEdit(manager: Schemas['SecretManagerOut']) {
  editing.value = manager
  // Stored credentials are never sent to the browser.
  form.value = { ...emptyForm(), name: manager.name, type: manager.type, enabled: manager.enabled }
  error.value = ''
  open.value = true
}

function update(manager: Schemas['SecretManagerOut']) {
  // Only what changed, so the audit log lists just that.
  const body: Schemas['SecretManagerUpdate'] = {}
  if (form.value.name !== manager.name) body.name = form.value.name
  if (form.value.enabled !== manager.enabled) body.enabled = form.value.enabled
  if (replacing.value) body.credentials = enteredCredentials.value
  if (!Object.keys(body).length) return { error: undefined }
  return api.PATCH('/api/secret-managers/{manager_id}', {
    params: { path: { manager_id: manager.id } },
    body,
  })
}

async function save() {
  error.value = ''
  saving.value = true
  try {
    const { error: err } = editing.value
      ? await update(editing.value)
      : await api.POST('/api/secret-managers', {
          body: {
            name: form.value.name,
            type: form.value.type,
            credentials: enteredCredentials.value,
          },
        })
    if (err) {
      error.value = errorMessage(err)
      return
    }
    open.value = false
    form.value = emptyForm()
    await load()
  } catch {
    error.value = '無法連線到伺服器'
  } finally {
    saving.value = false
  }
}

const testing = ref(false)
const testResult = ref<{ ok: boolean; message: string }>()
const canTest = computed(
  () =>
    !!form.value.type &&
    // Editing with nothing entered tests the stored credentials.
    ((!!editing.value && !replacing.value) ||
      credentialFields.value.every((f) => !f.required || enteredCredentials.value[f.key])),
)
let testRun = 0

// A result only counts for the exact input it was made with.
watch(
  () => [open.value, form.value.type, JSON.stringify(form.value.credentials)],
  () => {
    testRun++
    testing.value = false
    testResult.value = undefined
  },
)

async function testForm() {
  const run = ++testRun
  testing.value = true
  testResult.value = undefined
  const stored = !!editing.value && !replacing.value
  const subject = !editing.value ? '' : stored ? '已儲存的認證：' : '新輸入的認證：'
  let result: { ok: boolean; message: string }
  try {
    const { data, error: err } = await api.POST('/api/secret-managers/test', {
      body: {
        type: form.value.type,
        credentials: enteredCredentials.value,
        manager_id: editing.value?.id,
      },
    })
    if (!data) result = { ok: false, message: errorMessage(err) }
    else if (!data.ok) result = { ok: false, message: data.error ?? '' }
    else if (data.connected) result = { ok: true, message: '連線成功' }
    else result = { ok: true, message: '金鑰格式正確；此類型要到讀取 ref 時才會實際連線驗證' }
    result.message = subject + result.message
    // Testing the stored credentials also updates the status in the list.
    if (stored) void load()
  } catch {
    result = { ok: false, message: '無法連線到伺服器' }
  }
  if (run !== testRun) return
  testing.value = false
  testResult.value = result
}

async function test(id: string) {
  await api.POST('/api/secret-managers/{manager_id}/test', { params: { path: { manager_id: id } } })
  await load()
}

async function remove(id: string) {
  const { error: err } = await api.DELETE('/api/secret-managers/{manager_id}', {
    params: { path: { manager_id: id } },
  })
  if (err) alert(errorMessage(err))
  await load()
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h2 class="text-lg font-semibold">Secret Managers</h2>
        <p class="text-sm text-muted-foreground">
          外部金鑰管理服務。CertSilo 只讀取，DNS key 由你存在自己的 vault，這裡只記 ref。
        </p>
      </div>
      <Dialog v-model:open="open">
        <Button @click="openCreate">新增</Button>
        <DialogContent class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{{ editing ? '編輯' : '新增' }} Secret Manager</DialogTitle>
            <DialogDescription v-if="editing">
              已儲存的認證不會顯示，留空代表不變更。變更任何連線設定時，必須重新輸入密鑰。類型不能修改。
            </DialogDescription>
            <DialogDescription v-else>連線認證會以 CERTSILO_ENCRYPTION_KEY 加密後保存。</DialogDescription>
          </DialogHeader>
          <form class="space-y-4" @submit.prevent="save">
            <div class="space-y-2">
              <Label for="sm-name">名稱</Label>
              <Input id="sm-name" v-model="form.name" required />
            </div>
            <div class="space-y-2">
              <Label for="sm-type">類型</Label>
              <Select :model-value="form.type" :disabled="!!editing" @update:model-value="onTypeChange">
                <SelectTrigger id="sm-type" class="w-full"><SelectValue placeholder="選擇類型" /></SelectTrigger>
                <SelectContent>
                  <SelectItem
                    v-for="t in types"
                    :key="t.type"
                    :value="t.type"
                    :disabled="!t.available"
                  >
                    {{ t.display_name }}<span v-if="!t.available"> (未安裝)</span>
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div v-if="editing" class="space-y-2">
              <Label for="sm-enabled">狀態</Label>
              <Select
                :model-value="form.enabled ? 'on' : 'off'"
                @update:model-value="(v) => (form.enabled = v === 'on')"
              >
                <SelectTrigger id="sm-enabled" class="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="on">啟用</SelectItem>
                  <SelectItem value="off">停用</SelectItem>
                </SelectContent>
              </Select>
              <p v-if="!form.enabled" class="text-sm text-destructive">
                停用期間，使用它的 DNS Provider 無法讀取密鑰，相關憑證的簽發與續期會失敗。
              </p>
            </div>
            <div v-for="field in credentialFields" :key="field.key" class="space-y-2">
              <Label :for="`cred-${field.key}`">{{ field.label }}</Label>
              <Textarea
                v-if="field.multiline"
                :id="`cred-${field.key}`"
                v-model="form.credentials[field.key]"
                :required="field.required && (!editing || replacing)"
                :placeholder="placeholder(field)"
                rows="5"
                class="font-mono text-xs"
              />
              <Input
                v-else
                :id="`cred-${field.key}`"
                v-model="form.credentials[field.key]"
                :type="field.secret ? 'password' : 'text'"
                :required="field.required && (!editing || replacing)"
                :placeholder="placeholder(field)"
                :autocomplete="field.secret ? 'new-password' : 'off'"
              />
            </div>
            <p v-if="error" class="text-sm text-destructive">{{ error }}</p>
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
                {{ testing ? '測試中…' : '測試連線' }}
              </Button>
              <Button type="submit" :disabled="saving || !form.type">
                {{ saving ? '儲存中…' : '儲存' }}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>名稱</TableHead>
          <TableHead>類型</TableHead>
          <TableHead>狀態</TableHead>
          <TableHead>最近測試</TableHead>
          <TableHead class="text-right">操作</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="m in managers" :key="m.id">
          <TableCell class="font-medium">{{ m.name }}</TableCell>
          <TableCell>{{ typeName(m.type) }}</TableCell>
          <TableCell>
            <Badge :variant="m.enabled ? 'secondary' : 'outline'">
              {{ m.enabled ? '啟用' : '停用' }}
            </Badge>
          </TableCell>
          <TableCell class="max-w-xs truncate text-sm text-muted-foreground">
            {{ m.last_status ?? '—' }}
          </TableCell>
          <TableCell class="space-x-2 text-right">
            <Button size="sm" variant="outline" @click="test(m.id)">測試連線</Button>
            <Button size="sm" variant="outline" @click="openEdit(m)">編輯</Button>
            <Button size="sm" variant="destructive" @click="remove(m.id)">刪除</Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!managers.length">
          <TableCell colspan="5" class="text-center text-muted-foreground">
            尚未設定。未設定時 DNS key 一律以 Fernet 加密存在資料庫。
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>
  </div>
</template>
