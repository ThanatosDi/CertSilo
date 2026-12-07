<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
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
const form = ref({ name: '', type: '', credentials: {} as Record<string, string> })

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

async function create() {
  error.value = ''
  // Drop empty optional fields so backend defaults apply.
  const credentials = Object.fromEntries(
    Object.entries(form.value.credentials).filter(([, v]) => v !== ''),
  )
  const { error: err } = await api.POST('/api/secret-managers', {
    body: { name: form.value.name, type: form.value.type, credentials },
  })
  if (err) {
    error.value = errorMessage(err)
    return
  }
  open.value = false
  form.value = { name: '', type: '', credentials: {} }
  await load()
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
        <h1 class="text-2xl font-semibold">Secret Managers</h1>
        <p class="text-sm text-muted-foreground">
          外部金鑰管理服務。CertSilo 只讀取，DNS key 由你存在自己的 vault，這裡只記 ref。
        </p>
      </div>
      <Dialog v-model:open="open">
        <DialogTrigger as-child>
          <Button>新增</Button>
        </DialogTrigger>
        <DialogContent class="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>新增 Secret Manager</DialogTitle>
            <DialogDescription>連線認證會以 CERTSILO_ENCRYPTION_KEY 加密後保存。</DialogDescription>
          </DialogHeader>
          <form class="space-y-4" @submit.prevent="create">
            <div class="space-y-2">
              <Label for="sm-name">名稱</Label>
              <Input id="sm-name" v-model="form.name" required />
            </div>
            <div class="space-y-2">
              <Label>類型</Label>
              <Select :model-value="form.type" @update:model-value="onTypeChange">
                <SelectTrigger class="w-full"><SelectValue placeholder="選擇類型" /></SelectTrigger>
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
            <div v-for="field in credentialFields" :key="field.key" class="space-y-2">
              <Label :for="`cred-${field.key}`">{{ field.label }}</Label>
              <Textarea
                v-if="field.multiline"
                :id="`cred-${field.key}`"
                v-model="form.credentials[field.key]"
                :required="field.required"
                rows="5"
                class="font-mono text-xs"
              />
              <Input
                v-else
                :id="`cred-${field.key}`"
                v-model="form.credentials[field.key]"
                :type="field.secret ? 'password' : 'text'"
                :required="field.required"
                :placeholder="field.placeholder"
                autocomplete="off"
              />
            </div>
            <p v-if="error" class="text-sm text-destructive">{{ error }}</p>
            <DialogFooter>
              <Button type="submit" :disabled="!form.type">儲存</Button>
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
