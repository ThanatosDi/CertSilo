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
import { t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { useSettingsStore } from '@/stores/settings'

type JsonSchemaProp = { title?: string; format?: string; default?: unknown; description?: string }

/** From this many days before the expiry date on, the list points it out. */
const EXPIRES_SOON_DAYS = 14

const { formatDate, daysUntil } = useSettingsStore()
const types = ref<Schemas['SecretManagerType'][]>([])
const managers = ref<Schemas['SecretManagerOut'][]>([])

const open = ref(false)
const error = ref('')
const saving = ref(false)
const emptyForm = () => ({
  name: '',
  type: '',
  enabled: true,
  expiresOn: '',
  credentials: {} as Record<string, string>,
})
const form = ref(emptyForm())
/** Set while editing an existing manager; undefined when creating one. */
const editing = ref<Schemas['SecretManagerOut']>()

const selectedType = computed(() => types.value.find((x) => x.type === form.value.type))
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

// The stored date belongs to the stored credentials.
watch(replacing, (now) => {
  if (!editing.value) return
  const stored = editing.value.expires_on ?? ''
  if (now && form.value.expiresOn === stored) form.value.expiresOn = ''
  else if (!now && !form.value.expiresOn) form.value.expiresOn = stored
})

function placeholder(field: { secret: boolean; placeholder: string }) {
  if (!editing.value) return field.placeholder
  return replacing.value && field.secret ? '' : t('common.unchanged')
}

function typeName(type: string) {
  return types.value.find((x) => x.type === type)?.display_name ?? type
}

async function load() {
  const [ts, m] = await Promise.all([
    api.GET('/api/secret-managers/types'),
    api.GET('/api/secret-managers'),
  ])
  types.value = ts.data ?? []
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
  form.value = {
    ...emptyForm(),
    name: manager.name,
    type: manager.type,
    enabled: manager.enabled,
    expiresOn: manager.expires_on ?? '',
  }
  error.value = ''
  open.value = true
}

function update(manager: Schemas['SecretManagerOut']) {
  // Only what changed, so the audit log lists just that.
  const body: Schemas['SecretManagerUpdate'] = {}
  if (form.value.name !== manager.name) body.name = form.value.name
  if (form.value.enabled !== manager.enabled) body.enabled = form.value.enabled
  if (replacing.value) body.credentials = enteredCredentials.value
  if (form.value.expiresOn !== (manager.expires_on ?? ''))
    body.expires_on = form.value.expiresOn || null
  // Replacing the credentials removes the date unless it is sent again.
  else if (replacing.value && form.value.expiresOn) body.expires_on = form.value.expiresOn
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
            expires_on: form.value.expiresOn || null,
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
    else if (data.connected) result = { ok: true, message: t('secretManagers.connected') }
    else result = { ok: true, message: t('secretManagers.formatOk') }
    if (editing.value) {
      const key = stored ? 'secretManagers.storedCredentials' : 'secretManagers.newCredentials'
      result.message = t(key, { result: result.message })
    }
    // Testing the stored credentials also updates the status in the list.
    if (stored) void load()
  } catch {
    result = { ok: false, message: t('common.offline') }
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
        <h2 class="text-lg font-semibold">{{ t('settings.secretManagers') }}</h2>
        <p class="text-sm text-muted-foreground">
          {{ t('secretManagers.description') }}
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
              editing ? t('secretManagers.editTitle') : t('secretManagers.newTitle')
            }}</DialogTitle>
            <DialogDescription v-if="editing">
              {{ t('secretManagers.editDescription') }}
            </DialogDescription>
            <DialogDescription v-else>{{ t('secretManagers.newDescription') }}</DialogDescription>
          </DialogHeader>
          <form class="space-y-4" @submit.prevent="save">
            <div class="space-y-2">
              <Label for="sm-name">{{ t('common.name') }}</Label>
              <Input id="sm-name" v-model="form.name" required />
            </div>
            <div class="space-y-2">
              <Label for="sm-type">{{ t('common.type') }}</Label>
              <Select :model-value="form.type" :disabled="!!editing" @update:model-value="onTypeChange">
                <SelectTrigger id="sm-type" class="w-full">
                  <SelectValue :placeholder="t('secretManagers.selectType')" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem
                    v-for="type in types"
                    :key="type.type"
                    :value="type.type"
                    :disabled="!type.available"
                  >
                    {{
                      type.available
                        ? type.display_name
                        : t('common.nameDetail', {
                            name: type.display_name,
                            detail: t('secretManagers.notInstalled'),
                          })
                    }}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div v-if="editing" class="space-y-2">
              <Label for="sm-enabled">{{ t('common.status') }}</Label>
              <Select
                :model-value="form.enabled ? 'on' : 'off'"
                @update:model-value="(v) => (form.enabled = v === 'on')"
              >
                <SelectTrigger id="sm-enabled" class="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="on">{{ t('common.enabled') }}</SelectItem>
                  <SelectItem value="off">{{ t('common.disabled') }}</SelectItem>
                </SelectContent>
              </Select>
              <p v-if="!form.enabled" class="text-sm text-destructive">
                {{ t('secretManagers.disabledHint') }}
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
            <div v-if="form.type" class="space-y-2">
              <Label for="sm-expires">{{ t('secretManagers.expiresOnOptional') }}</Label>
              <Input id="sm-expires" v-model="form.expiresOn" type="date" max="9999-12-31" />
              <p v-if="editing?.expires_on && replacing && !form.expiresOn" class="text-sm text-destructive">
                {{ t('secretManagers.expiryCleared') }}
              </p>
              <p class="text-sm text-muted-foreground">
                {{ t('secretManagers.expiryHint') }}
                <template v-if="form.type === 'proton_pass'">
                  {{ t('secretManagers.expiryHintProton') }}
                </template>
              </p>
            </div>
            <p v-if="error" class="text-sm text-destructive">{{ error }}</p>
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
                {{ testing ? t('secretManagers.testing') : t('secretManagers.test') }}
              </Button>
              <Button type="submit" :disabled="saving || !form.type">
                {{ saving ? t('common.saving') : t('common.save') }}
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
          <TableHead>{{ t('common.type') }}</TableHead>
          <TableHead>{{ t('common.status') }}</TableHead>
          <TableHead>{{ t('secretManagers.expiresOn') }}</TableHead>
          <TableHead>{{ t('secretManagers.lastTest') }}</TableHead>
          <TableHead class="text-right">{{ t('common.actions') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="m in managers" :key="m.id">
          <TableCell class="font-medium">{{ m.name }}</TableCell>
          <TableCell>{{ typeName(m.type) }}</TableCell>
          <TableCell>
            <Badge :variant="m.enabled ? 'secondary' : 'outline'">
              {{ m.enabled ? t('common.enabled') : t('common.disabled') }}
            </Badge>
          </TableCell>
          <TableCell class="space-x-2">
            <template v-if="m.expires_on">
              <span>{{ formatDate(m.expires_on) }}</span>
              <Badge v-if="daysUntil(m.expires_on) <= EXPIRES_SOON_DAYS" variant="destructive">
                {{
                  daysUntil(m.expires_on) < 0
                    ? t('secretManagers.expired')
                    : t('secretManagers.daysLeft', { days: daysUntil(m.expires_on) })
                }}
              </Badge>
            </template>
            <template v-else>—</template>
          </TableCell>
          <TableCell class="max-w-xs truncate text-sm text-muted-foreground">
            {{ m.last_status ?? '—' }}
          </TableCell>
          <TableCell class="space-x-2 text-right">
            <Button size="sm" variant="outline" @click="test(m.id)">{{ t('secretManagers.test') }}</Button>
            <Button size="sm" variant="outline" @click="openEdit(m)">{{ t('common.edit') }}</Button>
            <Button size="sm" variant="destructive" @click="remove(m.id)">{{ t('common.delete') }}</Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!managers.length">
          <TableCell colspan="6" class="text-center text-muted-foreground">
            {{ t('secretManagers.empty') }}
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>
  </div>
</template>
