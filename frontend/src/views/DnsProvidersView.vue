<script setup lang="ts">
import { PlusIcon, TrashIcon } from '@lucide/vue'
import { computed, nextTick, onMounted, ref } from 'vue'

import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import LegoEnvVarList from '@/components/LegoEnvVarList.vue'
import LegoProviderCombobox from '@/components/LegoProviderCombobox.vue'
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

const FERNET = 'fernet'

const providers = ref<Schemas['DnsProviderOut'][]>([])
const managers = ref<Schemas['SecretManagerOut'][]>([])
const types = ref<Schemas['SecretManagerType'][]>([])
const legoProviders = ref<Schemas['LegoProviderOut'][]>([])

const open = ref(false)
const error = ref('')
const saving = ref(false)
const emptyForm = () => ({
  name: '',
  lego_provider: '',
  storage: FERNET,
  fields: [{ env: '', value: '' }],
})
const form = ref(emptyForm())

const isFernet = computed(() => form.value.storage === FERNET)
const refExample = computed(() => {
  const manager = managers.value.find((m) => m.id === form.value.storage)
  return types.value.find((t) => t.type === manager?.type)?.ref_example ?? ''
})

const legoProvider = computed(() =>
  legoProviders.value.find((p) => p.code === form.value.lego_provider),
)
const usedEnvs = computed(() => form.value.fields.map((f) => f.env.trim()))

function onLegoProviderChange(code: string) {
  // Variables of the previous provider mean nothing to the new one; keep hand-typed ones.
  const old = legoProvider.value
  const stale = new Set([...(old?.credentials ?? []), ...(old?.options ?? [])].map((v) => v.name))
  form.value.lego_provider = code
  form.value.fields = form.value.fields.filter((f) => !stale.has(f.env.trim()))
  if (!form.value.fields.length) form.value.fields.push({ env: '', value: '' })

  const credentials = legoProvider.value?.credentials ?? []
  const [first] = form.value.fields
  if (credentials.length === 1 && form.value.fields.length === 1 && first && !first.env) {
    first.env = credentials[0]!.name
  }
}

async function addEnv(name: string) {
  let index = form.value.fields.findIndex((f) => !f.env.trim())
  if (index === -1) index = form.value.fields.push({ env: name, value: '' }) - 1
  else form.value.fields[index]!.env = name
  await nextTick()
  document.getElementById(`dns-value-${index}`)?.focus()
}

function storageName(id: string | null | undefined) {
  if (!id) return 'Fernet (DB)'
  return managers.value.find((m) => m.id === id)?.name ?? id
}

async function loadLegoProviders() {
  const { data } = await api.GET('/api/dns-providers/types')
  legoProviders.value = data ?? []
}

async function load() {
  const [p, m, t] = await Promise.all([
    api.GET('/api/dns-providers'),
    api.GET('/api/secret-managers'),
    api.GET('/api/secret-managers/types'),
  ])
  providers.value = p.data ?? []
  managers.value = m.data ?? []
  types.value = t.data ?? []
}

function onStorageChange(value: unknown) {
  form.value.storage = String(value)
  // Values and refs are different things; never carry one over as the other.
  form.value.fields = form.value.fields.map((f) => ({ env: f.env, value: '' }))
}

/** Set while editing an existing provider; undefined when creating one. */
const editing = ref<Schemas['DnsProviderOut']>()

function openCreate() {
  editing.value = undefined
  form.value = emptyForm()
  error.value = ''
  open.value = true
}

function openEdit(provider: Schemas['DnsProviderOut']) {
  editing.value = provider
  form.value = {
    name: provider.name,
    lego_provider: provider.lego_provider,
    storage: provider.secret_manager_id ?? FERNET,
    // Stored values are never sent to the browser; refs are not secret.
    fields: Object.entries(provider.fields).map(([env, f]) => ({ env, value: f.ref ?? '' })),
  }
  error.value = ''
  open.value = true
}

/** An existing field left blank keeps its stored value. */
function keepsValue(field: { env: string; value: string }) {
  return !field.value && !!editing.value && field.env.trim() in editing.value.fields
}

async function save() {
  error.value = ''
  saving.value = true
  const fields = form.value.fields.filter((f) => f.env.trim())
  try {
    const { error: err } = editing.value
      ? await api.PATCH('/api/dns-providers/{provider_id}', {
          params: { path: { provider_id: editing.value.id } },
          body: {
            name: form.value.name,
            fields: Object.fromEntries(
              fields.map((f) => [f.env.trim(), keepsValue(f) ? null : f.value]),
            ),
          },
        })
      : await api.POST('/api/dns-providers', {
          body: {
            name: form.value.name,
            lego_provider: form.value.lego_provider,
            secret_manager_id: isFernet.value ? null : form.value.storage,
            fields: Object.fromEntries(fields.map((f) => [f.env.trim(), f.value])),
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

const deleteOpen = ref(false)
const deleteTarget = ref<Schemas['DnsProviderOut']>()
/** Names of the certificates that use it; undefined while loading or if that failed. */
const affected = ref<string[]>()

async function askRemove(provider: Schemas['DnsProviderOut']) {
  deleteTarget.value = provider
  affected.value = undefined
  deleteOpen.value = true
  const { data } = await api.GET('/api/certificates')
  if (deleteTarget.value?.id !== provider.id) return
  affected.value = data?.filter((c) => c.dns_provider_id === provider.id).map((c) => c.name)
}

async function remove() {
  const { error: err } = await api.DELETE('/api/dns-providers/{provider_id}', {
    params: { path: { provider_id: deleteTarget.value!.id } },
  })
  if (err) return errorMessage(err)
  await load()
}

onMounted(() => Promise.all([load(), loadLegoProviders()]))
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-semibold">DNS Providers</h1>
        <p class="text-sm text-muted-foreground">
          lego 的 DNS-01 provider 與其認證。欄位名稱請對照
          <a class="underline" href="https://go-acme.github.io/lego/dns/" target="_blank">
            lego DNS 文件
          </a>
          的環境變數。
        </p>
      </div>
      <Dialog v-model:open="open">
        <Button @click="openCreate">新增</Button>
        <DialogContent class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>{{ editing ? '編輯' : '新增' }} DNS Provider</DialogTitle>
            <DialogDescription v-if="editing">
              已儲存的值不會顯示，留空代表不變更。DNS 提供者與儲存位置不能修改，需要時請另外新增。
            </DialogDescription>
            <DialogDescription v-else>
              選 Fernet：直接輸入值，加密後存在資料庫。選外部 Secret Manager：輸入 ref，儲存前會試讀一次。
            </DialogDescription>
          </DialogHeader>
          <form class="space-y-4" @submit.prevent="save">
            <div class="grid grid-cols-2 gap-4">
              <div class="space-y-2">
                <Label for="dns-name">名稱</Label>
                <Input id="dns-name" v-model="form.name" required />
              </div>
              <div class="space-y-2">
                <Label for="dns-lego">DNS 提供者</Label>
                <LegoProviderCombobox
                  v-if="legoProviders.length && !editing"
                  id="dns-lego"
                  :model-value="form.lego_provider"
                  :options="legoProviders"
                  @update:model-value="onLegoProviderChange"
                />
                <!-- Editing: read-only. List could not be loaded: the lego code can be typed. -->
                <Input
                  v-else
                  :disabled="!!editing"
                  id="dns-lego"
                  v-model="form.lego_provider"
                  placeholder="cloudflare"
                  required
                />
              </div>
            </div>
            <div class="space-y-2">
              <Label>Secret 儲存位置</Label>
              <Select
                :model-value="form.storage"
                :disabled="!!editing"
                @update:model-value="onStorageChange"
              >
                <SelectTrigger class="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="FERNET">Fernet（加密存於資料庫）</SelectItem>
                  <SelectItem
                    v-for="m in managers"
                    :key="m.id"
                    :value="m.id"
                    :disabled="!m.enabled"
                  >
                    {{ m.name }}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div class="space-y-2">
              <Label>欄位（環境變數 → {{ isFernet ? '值' : 'ref' }}）</Label>
              <div v-for="(field, i) in form.fields" :key="i" class="flex gap-2">
                <Input
                  v-model="field.env"
                  aria-label="環境變數名稱"
                  placeholder="CF_DNS_API_TOKEN"
                  class="w-2/5 font-mono text-xs"
                  required
                />
                <Input
                  :id="`dns-value-${i}`"
                  v-model="field.value"
                  :aria-label="`${field.env || '欄位'} 的${isFernet ? '值' : ' ref'}`"
                  :type="isFernet ? 'password' : 'text'"
                  :placeholder="keepsValue(field) ? '不變更' : isFernet ? '值' : refExample"
                  class="flex-1 font-mono text-xs"
                  autocomplete="off"
                  :required="!keepsValue(field)"
                />
                <Button
                  type="button"
                  size="icon"
                  variant="ghost"
                  aria-label="移除欄位"
                  :disabled="form.fields.length === 1"
                  @click="form.fields.splice(i, 1)"
                >
                  <TrashIcon class="size-4" />
                </Button>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                @click="form.fields.push({ env: '', value: '' })"
              >
                <PlusIcon class="size-4" /> 新增欄位
              </Button>
              <LegoEnvVarList
                v-if="legoProvider"
                :provider="legoProvider"
                :used="usedEnvs"
                @add="addEnv"
              />
            </div>
            <p v-if="error" class="text-sm text-destructive">{{ error }}</p>
            <DialogFooter>
              <Button type="submit" :disabled="saving || !form.lego_provider">{{ saving ? '驗證中…' : '儲存' }}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>名稱</TableHead>
          <TableHead>DNS 提供者</TableHead>
          <TableHead>Secret 儲存</TableHead>
          <TableHead>欄位</TableHead>
          <TableHead class="text-right">操作</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="p in providers" :key="p.id">
          <TableCell class="font-medium">{{ p.name }}</TableCell>
          <TableCell class="font-mono text-xs">{{ p.lego_provider }}</TableCell>
          <TableCell>{{ storageName(p.secret_manager_id) }}</TableCell>
          <TableCell class="space-x-1">
            <Badge v-for="(f, env) in p.fields" :key="env" variant="outline" :title="f.ref ?? ''">
              {{ env }}
            </Badge>
          </TableCell>
          <TableCell class="space-x-2 text-right">
            <Button size="sm" variant="outline" @click="openEdit(p)">編輯</Button>
            <Button size="sm" variant="destructive" @click="askRemove(p)">刪除</Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!providers.length">
          <TableCell colspan="5" class="text-center text-muted-foreground">尚未設定</TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="`刪除 DNS Provider「${deleteTarget?.name}」？`"
      description="刪除後，使用此 provider 的憑證將無法再續期，除非改選其他 provider；到期後就會失效。此動作無法復原。"
      :action="remove"
    >
      <div v-if="affected?.length" class="rounded-lg border border-destructive/40 p-3">
        <p class="font-medium text-destructive">{{ affected.length }} 張憑證將無法續期：</p>
        <ul class="mt-1 max-h-40 list-inside list-disc overflow-y-auto font-mono text-xs">
          <li v-for="name in affected" :key="name" class="break-all">{{ name }}</li>
        </ul>
      </div>
      <p v-else-if="affected" class="text-muted-foreground">目前沒有憑證使用它。</p>
    </ConfirmDeleteDialog>
  </div>
</template>
