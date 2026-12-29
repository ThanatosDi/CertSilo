<script setup lang="ts">
import { PlusIcon, TrashIcon } from '@lucide/vue'
import { computed, nextTick, onMounted, ref } from 'vue'

import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import LegoEnvVarList from '@/components/LegoEnvVarList.vue'
import SearchCombobox from '@/components/SearchCombobox.vue'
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
import { t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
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
const legoOptions = computed(() =>
  legoProviders.value.map((p) => ({ value: p.code, label: p.name, hint: p.code })),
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
  return managers.value.find((m) => m.id === id)?.name ?? 'Secret Manager'
}

async function loadLegoProviders() {
  const { data } = await api.GET('/api/dns-providers/types')
  legoProviders.value = data ?? []
}

async function load() {
  if (!auth.can('admin')) {
    providers.value = (await api.GET('/api/dns-providers')).data ?? []
    return
  }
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
    error.value = t('common.offline')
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
        <h1 class="text-2xl font-semibold">{{ t('nav.dnsProviders') }}</h1>
        <p class="text-sm text-muted-foreground">
          <i18n-t keypath="dns.description" scope="global">
            <template #link>
              <a
                class="underline"
                href="https://go-acme.github.io/lego/dns/"
                target="_blank"
                rel="noopener noreferrer"
                >{{ t('dns.legoDocs') }}</a
              >
            </template>
          </i18n-t>
        </p>
      </div>
      <Dialog v-model:open="open">
        <Button v-if="auth.can('admin')" @click="openCreate">{{ t('common.add') }}</Button>
        <DialogContent
          class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl"
          @pointer-down-outside.prevent
        >
          <DialogHeader>
            <DialogTitle>{{ editing ? t('dns.editTitle') : t('dns.newTitle') }}</DialogTitle>
            <DialogDescription v-if="editing">
              {{ t('dns.editDescription') }}
            </DialogDescription>
            <DialogDescription v-else>
              {{ t('dns.newDescription') }}
            </DialogDescription>
          </DialogHeader>
          <form class="space-y-4" @submit.prevent="save">
            <div class="grid grid-cols-2 gap-4">
              <div class="space-y-2">
                <Label for="dns-name">{{ t('common.name') }}</Label>
                <Input id="dns-name" v-model="form.name" required />
              </div>
              <div class="space-y-2">
                <Label for="dns-lego">{{ t('dns.provider') }}</Label>
                <SearchCombobox
                  v-if="legoProviders.length && !editing"
                  id="dns-lego"
                  :model-value="form.lego_provider"
                  :options="legoOptions"
                  :placeholder="t('dns.providerSearch')"
                  :toggle-label="t('dns.providerShowAll')"
                  :empty-text="t('dns.providerNotFound')"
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
              <Label>{{ t('dns.storage') }}</Label>
              <Select
                :model-value="form.storage"
                :disabled="!!editing"
                @update:model-value="onStorageChange"
              >
                <SelectTrigger class="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem :value="FERNET">{{ t('dns.storageFernet') }}</SelectItem>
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
              <Label>{{ isFernet ? t('dns.fieldValues') : t('dns.fieldRefs') }}</Label>
              <div v-for="(field, i) in form.fields" :key="i" class="flex gap-2">
                <Input
                  v-model="field.env"
                  :aria-label="t('dns.envName')"
                  placeholder="CF_DNS_API_TOKEN"
                  class="w-2/5 font-mono text-xs"
                  required
                />
                <Input
                  :id="`dns-value-${i}`"
                  v-model="field.value"
                  :aria-label="
                    t(isFernet ? 'dns.valueOf' : 'dns.refOf', { field: field.env || t('dns.field') })
                  "
                  :type="isFernet ? 'password' : 'text'"
                  :placeholder="
                    keepsValue(field)
                      ? t('common.unchanged')
                      : isFernet
                        ? t('dns.value')
                        : refExample
                  "
                  class="flex-1 font-mono text-xs"
                  autocomplete="off"
                  :required="!keepsValue(field)"
                />
                <Button
                  type="button"
                  size="icon"
                  variant="ghost"
                  :aria-label="t('dns.removeField')"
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
                <PlusIcon class="size-4" /> {{ t('dns.addField') }}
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
              <Button type="submit" :disabled="saving || !form.lego_provider">
                {{ saving ? t('dns.verifying') : t('common.save') }}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{{ t('common.name') }}</TableHead>
          <TableHead>{{ t('dns.provider') }}</TableHead>
          <TableHead>{{ t('dns.storageColumn') }}</TableHead>
          <TableHead>{{ t('dns.fields') }}</TableHead>
          <TableHead v-if="auth.can('admin')" class="text-right">{{ t('common.actions') }}</TableHead>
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
          <TableCell v-if="auth.can('admin')" class="space-x-2 text-right">
            <Button size="sm" variant="outline" @click="openEdit(p)">{{ t('common.edit') }}</Button>
            <Button size="sm" variant="destructive" @click="askRemove(p)">{{ t('common.delete') }}</Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!providers.length">
          <TableCell colspan="5" class="text-center text-muted-foreground">{{ t('common.notConfigured') }}</TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="t('dns.deleteTitle', { name: deleteTarget?.name })"
      :description="t('dns.deleteDescription')"
      :action="remove"
    >
      <div v-if="affected?.length" class="rounded-lg border border-destructive/40 p-3">
        <p class="font-medium text-destructive">{{ t('dns.affected', { count: affected.length }) }}</p>
        <ul class="mt-1 max-h-40 list-inside list-disc overflow-y-auto font-mono text-xs">
          <li v-for="name in affected" :key="name" class="break-all">{{ name }}</li>
        </ul>
      </div>
      <p v-else-if="affected" class="text-muted-foreground">{{ t('dns.notUsed') }}</p>
    </ConfirmDeleteDialog>
  </div>
</template>
