<script setup lang="ts">
import { useClipboard } from '@vueuse/core'
import { computed, onMounted, onUnmounted, ref } from 'vue'

import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import ConfirmIdentityDialog from '@/components/ConfirmIdentityDialog.vue'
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
import { useSettingsStore } from '@/stores/settings'

/** Hosts to which CertSilo sends certificates over SSH. */
type Target = Schemas['DeployTargetOut']

const props = defineProps<{
  certificates: Schemas['CertificateOut'][]
  twoFactor: boolean
  guide: string
}>()

const stateVariant = {
  current: 'secondary',
  waiting: 'outline',
  outdated: 'destructive',
  disabled: 'outline',
} as const

const { formatDateTime } = useSettingsStore()
const targets = ref<Target[]>([])
const allowHosts = ref<string[]>([])
const loaded = ref(false)
const error = ref('')

const configured = computed(() => allowHosts.value.length > 0)
const canChange = computed(() => props.twoFactor && configured.value)

async function load() {
  try {
    const [list, settings] = await Promise.all([
      api.GET('/api/deploy-targets'),
      api.GET('/api/deploy-targets/settings'),
    ])
    error.value = list.data && settings.data ? '' : errorMessage(list.error ?? settings.error)
    targets.value = list.data ?? targets.value
    allowHosts.value = settings.data?.allow_hosts ?? allowHosts.value
    loaded.value ||= !!settings.data
  } catch {
    error.value = t('common.offline')
  }
}

function certificateName(target: Target) {
  return props.certificates.find((c) => c.id === target.certificate_id)?.name ?? '—'
}

const target = ref<Target>()
const formOpen = ref(false)
const emptyForm = {
  certificate: '',
  name: '',
  host: '',
  port: 22,
  username: 'certsilo-pull',
  hostKey: '',
}
const form = ref({ ...emptyForm })
const enabling = ref(false)

function ask(existing?: Target, enable = false) {
  target.value = existing
  enabling.value = enable
  form.value = existing
    ? {
        certificate: existing.certificate_id,
        name: existing.name,
        host: existing.host,
        port: existing.port,
        username: existing.username,
        hostKey: existing.host_key,
      }
    : { ...emptyForm }
  formOpen.value = true
}

async function submit(confirmation: Schemas['IdentityConfirmation']) {
  if (!target.value && !form.value.certificate) return t('deploy.chooseCertificate')
  const values = {
    name: form.value.name,
    host: form.value.host,
    port: Number(form.value.port),
    username: form.value.username,
    host_key: form.value.hostKey,
  }
  if (target.value) {
    const { error: err } = await api.PATCH('/api/deploy-targets/{target_id}', {
      params: { path: { target_id: target.value.id } },
      body: { ...confirmation, ...values, enable: enabling.value },
    })
    if (err) return errorMessage(err)
  } else {
    const { data, error: err } = await api.POST('/api/deploy-targets', {
      body: { ...confirmation, ...values, certificate_id: form.value.certificate },
    })
    if (!data) return errorMessage(err)
    showSetup(data)
  }
  await load()
}

const formTitle = computed(() => {
  if (!target.value) return t('deploySsh.createTitle')
  const name = target.value.name
  return enabling.value ? t('deploySsh.enableTitle', { name }) : t('deploy.editTitle', { name })
})

const setupOpen = ref(false)
function showSetup(shown: Target) {
  target.value = shown
  setupOpen.value = true
}
// legacy: the clipboard API is not available over plain HTTP.
const { copy, copied } = useClipboard({ legacy: true })

/** Ids of the targets that are being deployed. */
const running = ref(new Set<string>())
let unmounted = false
onUnmounted(() => (unmounted = true))

async function deploy({ id, last_run_at: before }: Target) {
  error.value = ''
  running.value.add(id)
  try {
    const { error: err } = await api.POST('/api/deploy-targets/{target_id}/sync', {
      params: { path: { target_id: id } },
    })
    if (err) {
      error.value = errorMessage(err)
      return
    }
    // It may have to wait for a free worker; the result also shows up later.
    for (let i = 0; i < 45 && !unmounted; i++) {
      await new Promise((resolve) => setTimeout(resolve, 2000))
      await load()
      const now = targets.value.find((other) => other.id === id)
      if (!now || now.last_run_at !== before) return
    }
  } catch {
    error.value = t('common.offline')
  } finally {
    running.value.delete(id)
  }
}

async function disable({ id }: Target) {
  try {
    const { error: err } = await api.POST('/api/deploy-targets/{target_id}/disable', {
      params: { path: { target_id: id } },
    })
    await load()
    if (err) error.value = errorMessage(err)
  } catch {
    error.value = t('common.offline')
  }
}

const deleteOpen = ref(false)
function askDelete(shown: Target) {
  target.value = shown
  deleteOpen.value = true
}

async function remove() {
  const { error: err } = await api.DELETE('/api/deploy-targets/{target_id}', {
    params: { path: { target_id: target.value!.id } },
  })
  if (err) return errorMessage(err)
  await load()
}

onMounted(load)
</script>

<template>
  <section class="space-y-4">
    <div class="flex items-center justify-between gap-4">
      <div>
        <h2 class="text-lg font-semibold">{{ t('deploySsh.title') }}</h2>
        <p class="text-sm text-muted-foreground">
          {{ t('deploySsh.description') }}
          <a
            :href="`${guide}#以-ssh-送到主機`"
            target="_blank"
            rel="noopener noreferrer"
            class="underline"
          >
            {{ t('deploy.guide') }}
          </a>
        </p>
      </div>
      <Button :disabled="!canChange" @click="ask()">{{ t('common.add') }}</Button>
    </div>
    <p v-if="loaded && !configured" class="text-sm">{{ t('deploySsh.notConfigured') }}</p>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{{ t('deploy.host') }}</TableHead>
          <TableHead>{{ t('nav.certificates') }}</TableHead>
          <TableHead>{{ t('common.status') }}</TableHead>
          <TableHead>{{ t('deploySsh.connection') }}</TableHead>
          <TableHead>{{ t('deploySsh.lastRun') }}</TableHead>
          <TableHead class="text-right">{{ t('common.actions') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="item in targets" :key="item.id">
          <TableCell class="font-medium">{{ item.name }}</TableCell>
          <TableCell>{{ certificateName(item) }}</TableCell>
          <TableCell class="max-w-72 min-w-56 whitespace-normal">
            <Badge :variant="stateVariant[item.state]" :title="t(`deploySsh.stateHints.${item.state}`)">
              {{ t(`deploySsh.states.${item.state}`) }}
            </Badge>
            <p v-if="item.last_error" class="mt-1 text-xs break-words text-destructive">
              {{ item.last_error }}
            </p>
          </TableCell>
          <TableCell class="font-mono text-xs">
            {{ item.username }}@{{ item.host }}:{{ item.port }}
          </TableCell>
          <TableCell>{{ formatDateTime(item.last_run_at) }}</TableCell>
          <TableCell class="space-x-2 text-right">
            <Button
              v-if="item.state !== 'disabled'"
              size="sm"
              variant="outline"
              :disabled="running.has(item.id)"
              @click="deploy(item)"
            >
              {{ running.has(item.id) ? t('deploySsh.deploying') : t('deploySsh.deploy') }}
            </Button>
            <Button size="sm" variant="outline" @click="showSetup(item)">
              {{ t('deploySsh.setup') }}
            </Button>
            <Button size="sm" variant="outline" :disabled="!canChange" @click="ask(item)">
              {{ t('common.edit') }}
            </Button>
            <Button
              v-if="item.state === 'disabled'"
              size="sm"
              variant="outline"
              :disabled="!canChange"
              @click="ask(item, true)"
            >
              {{ t('users.enableSubmit') }}
            </Button>
            <Button v-else size="sm" variant="outline" @click="disable(item)">
              {{ t('users.disableSubmit') }}
            </Button>
            <Button size="sm" variant="destructive" @click="askDelete(item)">
              {{ t('common.delete') }}
            </Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!targets.length">
          <TableCell colspan="6" class="text-center text-muted-foreground">
            {{ t('deploySsh.empty') }}
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <ConfirmIdentityDialog
      v-model:open="formOpen"
      :title="formTitle"
      :description="t('deploySsh.formDescription')"
      :submit-label="
        enabling ? t('users.enableSubmit') : target ? t('common.save') : t('common.add')
      "
      :password-label="t('users.ownPassword')"
      :action="submit"
    >
      <template v-if="!enabling">
        <div v-if="!target" class="space-y-2">
          <Label for="target-certificate">{{ t('nav.certificates') }}</Label>
          <Select v-model="form.certificate">
            <SelectTrigger id="target-certificate" class="w-full">
              <SelectValue :placeholder="t('deploy.chooseCertificate')" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem v-for="c in certificates" :key="c.id" :value="c.id">
                {{ c.name }}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div class="space-y-2">
          <Label for="target-name">{{ t('deploy.host') }}</Label>
          <Input
            id="target-name"
            v-model="form.name"
            autocomplete="off"
            maxlength="64"
            pattern="[A-Za-z0-9][A-Za-z0-9._\-]*"
            :title="t('deploy.nameHint')"
            placeholder="web-1"
            required
          />
        </div>
        <div class="flex gap-2">
          <div class="flex-1 space-y-2">
            <Label for="target-host">{{ t('deploySsh.address') }}</Label>
            <Input
              id="target-host"
              v-model="form.host"
              autocomplete="off"
              maxlength="253"
              placeholder="192.0.2.10"
              required
            />
          </div>
          <div class="w-24 space-y-2">
            <Label for="target-port">{{ t('deploySsh.port') }}</Label>
            <Input id="target-port" v-model="form.port" type="number" min="1" max="65535" required />
          </div>
        </div>
        <p class="text-sm text-muted-foreground">
          {{ t('deploySsh.allowed', { hosts: allowHosts.join(', ') }) }}
        </p>
        <div class="space-y-2">
          <Label for="target-user">{{ t('deploySsh.account') }}</Label>
          <Input
            id="target-user"
            v-model="form.username"
            autocomplete="off"
            maxlength="32"
            required
          />
        </div>
        <div class="space-y-2">
          <Label for="target-host-key">Host key</Label>
          <Input
            id="target-host-key"
            v-model="form.hostKey"
            autocomplete="off"
            class="font-mono text-xs"
            placeholder="ssh-ed25519 AAAA…"
            required
          />
          <p class="text-sm text-muted-foreground">{{ t('deploySsh.hostKeyHint') }}</p>
        </div>
      </template>
    </ConfirmIdentityDialog>

    <Dialog v-model:open="setupOpen">
      <DialogContent class="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{{ t('deploySsh.setupTitle', { name: target?.name }) }}</DialogTitle>
          <DialogDescription>{{ t('deploySsh.setupDescription') }}</DialogDescription>
        </DialogHeader>
        <code class="block rounded-md border p-3 text-xs break-all select-all">{{
          target?.authorized_keys
        }}</code>
        <p class="text-sm break-all text-muted-foreground">
          Host key: <span class="font-mono text-xs">{{ target?.host_key_fingerprint }}</span>
        </p>
        <p class="text-sm text-muted-foreground">{{ t('deploySsh.setupNext') }}</p>
        <DialogFooter>
          <Button variant="outline" @click="copy(target?.authorized_keys ?? '')">
            {{ copied ? t('twoFactor.copied') : t('twoFactor.copy') }}
          </Button>
          <Button @click="setupOpen = false">{{ t('common.close') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="t('deploySsh.deleteTitle', { name: target?.name })"
      :description="t('deploySsh.deleteDescription')"
      :action="remove"
    />
  </section>
</template>
