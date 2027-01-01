<script setup lang="ts">
import { useClipboard } from '@vueuse/core'
import { computed, onMounted, ref } from 'vue'

import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import ConfirmIdentityDialog from '@/components/ConfirmIdentityDialog.vue'
import DeployTargets from '@/components/DeployTargets.vue'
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
import { useSettingsStore } from '@/stores/settings'

type Token = Schemas['DeployTokenOut']

const GUIDE = 'https://github.com/ThanatosDi/CertSilo/blob/main/docs/deploy.md'
const KEEP = 'keep'
const NEVER = 'never'
const EXPIRY_DAYS = ['30', '90', '180', '365']

const stateVariant = {
  current: 'secondary',
  waiting: 'outline',
  outdated: 'destructive',
  expired: 'destructive',
  revoked: 'outline',
} as const

const auth = useAuthStore()
const { formatDateTime } = useSettingsStore()
const tokens = ref<Token[]>([])
const certificates = ref<Schemas['CertificateOut'][]>([])
const proxyConfigured = ref(true)
const showRevoked = ref(false)
const error = ref('')

const twoFactor = computed(() => auth.user?.two_factor_enabled ?? false)
const visible = computed(() =>
  tokens.value.filter((token) => showRevoked.value || token.state !== 'revoked'),
)

async function load() {
  try {
    const [list, certs, settings] = await Promise.all([
      api.GET('/api/deploy-tokens'),
      api.GET('/api/certificates'),
      api.GET('/api/deploy-tokens/settings'),
      auth.fetchMe(), // two-factor authentication may have been changed meanwhile
    ])
    error.value = list.data && certs.data ? '' : errorMessage(list.error ?? certs.error)
    tokens.value = list.data ?? tokens.value
    certificates.value = certs.data ?? certificates.value
    proxyConfigured.value = settings.data?.proxy_configured ?? true
  } catch {
    error.value = t('common.offline')
  }
}

function certificateName(token: Token) {
  if (!token.certificate_id) return t('deploy.certificateDeleted')
  return certificates.value.find((c) => c.id === token.certificate_id)?.name ?? '—'
}

const target = ref<Token>()
const formOpen = ref(false)
const form = ref({ certificate: '', name: '', cidrs: '', expiry: NEVER })

function ask(token?: Token) {
  target.value = token
  form.value = {
    certificate: token?.certificate_id ?? '',
    name: token?.name ?? '',
    cidrs: token?.allowed_cidrs.join(', ') ?? '',
    expiry: token ? KEEP : NEVER,
  }
  formOpen.value = true
}

function expiresAt() {
  const { expiry } = form.value
  if (expiry === KEEP) return undefined
  if (expiry === NEVER) return null
  return new Date(Date.now() + Number(expiry) * 86_400_000).toISOString()
}

const created = ref<Schemas['DeployTokenCreated']>()
const createdOpen = ref(false)

async function submit(confirmation: Schemas['IdentityConfirmation']) {
  if (!target.value && !form.value.certificate) return t('deploy.chooseCertificate')
  const body = {
    ...confirmation,
    name: form.value.name,
    allowed_cidrs: form.value.cidrs.split(/[\s,]+/).filter(Boolean),
    expires_at: expiresAt(), // undefined is not sent: keeps the current one
  }
  if (target.value) {
    const { error: err } = await api.PATCH('/api/deploy-tokens/{token_id}', {
      params: { path: { token_id: target.value.id } },
      body,
    })
    if (err) return errorMessage(err)
  } else {
    const { data, error: err } = await api.POST('/api/deploy-tokens', {
      body: { ...body, certificate_id: form.value.certificate },
    })
    if (!data) return errorMessage(err)
    created.value = data
    createdOpen.value = true
  }
  await load()
}

function closeCreated() {
  createdOpen.value = false
  created.value = undefined // do not keep the token in memory
}

// legacy: the clipboard API is not available over plain HTTP.
const { copy, copied } = useClipboard({ legacy: true })

const revokeOpen = ref(false)
function askRevoke(token: Token) {
  target.value = token
  revokeOpen.value = true
}

async function revoke() {
  const { error: err } = await api.POST('/api/deploy-tokens/{token_id}/revoke', {
    params: { path: { token_id: target.value!.id } },
  })
  if (err) return errorMessage(err)
  await load()
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <h1 class="text-2xl font-semibold">{{ t('nav.deploy') }}</h1>
    <p v-if="!twoFactor" class="text-sm">
      {{ t('deploy.twoFactorRequired') }}
      <RouterLink to="/account" class="underline">{{ t('nav.account') }}</RouterLink>
    </p>
    <div class="flex items-center justify-between gap-4">
      <div>
        <h2 class="text-lg font-semibold">{{ t('deploy.title') }}</h2>
        <p class="text-sm text-muted-foreground">
          {{ t('deploy.description') }}
          <a :href="GUIDE" target="_blank" rel="noopener noreferrer" class="underline">
            {{ t('deploy.guide') }}
          </a>
        </p>
      </div>
      <Button :disabled="!twoFactor" @click="ask()">{{ t('common.add') }}</Button>
    </div>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{{ t('deploy.host') }}</TableHead>
          <TableHead>{{ t('nav.certificates') }}</TableHead>
          <TableHead>{{ t('common.status') }}</TableHead>
          <TableHead>{{ t('deploy.allowedAddresses') }}</TableHead>
          <TableHead>{{ t('deploy.expiry') }}</TableHead>
          <TableHead>{{ t('deploy.lastSeen') }}</TableHead>
          <TableHead class="text-right">{{ t('common.actions') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="token in visible" :key="token.id">
          <TableCell class="font-medium">{{ token.name }}</TableCell>
          <TableCell>{{ certificateName(token) }}</TableCell>
          <TableCell>
            <Badge :variant="stateVariant[token.state]" :title="t(`deploy.stateHints.${token.state}`)">
              {{ t(`deploy.states.${token.state}`) }}
            </Badge>
          </TableCell>
          <TableCell class="max-w-60 font-mono text-xs whitespace-normal">
            {{ token.allowed_cidrs.join(', ') || t('deploy.anyAddress') }}
          </TableCell>
          <TableCell>
            {{ token.expires_at ? formatDateTime(token.expires_at) : t('deploy.never') }}
          </TableCell>
          <TableCell>{{ formatDateTime(token.last_seen_at) }}</TableCell>
          <TableCell class="space-x-2 text-right">
            <template v-if="token.state !== 'revoked'">
              <Button size="sm" variant="outline" :disabled="!twoFactor" @click="ask(token)">
                {{ t('common.edit') }}
              </Button>
              <Button size="sm" variant="destructive" @click="askRevoke(token)">
                {{ t('deploy.revoke') }}
              </Button>
            </template>
          </TableCell>
        </TableRow>
        <TableRow v-if="!visible.length">
          <TableCell colspan="7" class="text-center text-muted-foreground">
            {{ t('deploy.empty') }}
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>
    <label class="flex w-fit items-center gap-2 text-sm">
      <input v-model="showRevoked" type="checkbox" class="size-4 accent-primary" />
      {{ t('deploy.showRevoked') }}
    </label>

    <DeployTargets :certificates="certificates" :two-factor="twoFactor" :guide="GUIDE" />

    <ConfirmIdentityDialog
      v-model:open="formOpen"
      :title="target ? t('deploy.editTitle', { name: target.name }) : t('deploy.createTitle')"
      :description="target ? t('deploy.editDescription') : t('deploy.createDescription')"
      :submit-label="target ? t('common.save') : t('common.add')"
      :password-label="t('users.ownPassword')"
      :action="submit"
    >
      <div v-if="!target" class="space-y-2">
        <Label for="deploy-certificate">{{ t('nav.certificates') }}</Label>
        <Select v-model="form.certificate">
          <SelectTrigger id="deploy-certificate" class="w-full">
            <SelectValue :placeholder="t('deploy.chooseCertificate')" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem v-for="c in certificates" :key="c.id" :value="c.id">{{ c.name }}</SelectItem>
          </SelectContent>
        </Select>
      </div>
      <div class="space-y-2">
        <Label for="deploy-name">{{ t('deploy.host') }}</Label>
        <Input
          id="deploy-name"
          v-model="form.name"
          autocomplete="off"
          maxlength="64"
          pattern="[A-Za-z0-9][A-Za-z0-9._\-]*"
          :title="t('deploy.nameHint')"
          placeholder="web-1"
          required
        />
      </div>
      <div class="space-y-2">
        <Label for="deploy-cidrs">{{ t('deploy.allowedAddresses') }}</Label>
        <Input
          id="deploy-cidrs"
          v-model="form.cidrs"
          autocomplete="off"
          placeholder="192.0.2.10, 10.0.0.0/24"
        />
        <p class="text-sm text-muted-foreground">{{ t('deploy.allowedAddressesHint') }}</p>
        <p v-if="!proxyConfigured && form.cidrs.trim()" class="text-sm text-destructive">
          {{ t('deploy.proxyWarning') }}
        </p>
      </div>
      <div class="space-y-2">
        <Label for="deploy-expiry">{{ t('deploy.expiry') }}</Label>
        <Select v-model="form.expiry">
          <SelectTrigger id="deploy-expiry" class="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem v-if="target" :value="KEEP">{{ t('common.unchanged') }}</SelectItem>
            <SelectItem :value="NEVER">{{ t('deploy.never') }}</SelectItem>
            <SelectItem v-for="days in EXPIRY_DAYS" :key="days" :value="days">
              {{ t('deploy.inDays', { days }) }}
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
    </ConfirmIdentityDialog>

    <!-- Only closed with the button: the token cannot be shown again. -->
    <Dialog :open="createdOpen">
      <DialogContent
        class="sm:max-w-lg"
        :show-close-button="false"
        @pointer-down-outside.prevent
        @escape-key-down.prevent
      >
        <DialogHeader>
          <DialogTitle>{{ t('deploy.createdTitle', { name: created?.name }) }}</DialogTitle>
          <DialogDescription>{{ t('deploy.createdDescription') }}</DialogDescription>
        </DialogHeader>
        <code class="block rounded-md border p-3 text-sm break-all select-all">{{ created?.token }}</code>
        <p class="text-sm text-muted-foreground">
          {{ t('deploy.nextStep') }}
          <a :href="GUIDE" target="_blank" rel="noopener noreferrer" class="underline">
            {{ t('deploy.guide') }}
          </a>
        </p>
        <DialogFooter>
          <Button variant="outline" @click="copy(created?.token ?? '')">
            {{ copied ? t('twoFactor.copied') : t('twoFactor.copy') }}
          </Button>
          <Button @click="closeCreated">{{ t('twoFactor.codesSaved') }}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>

    <ConfirmDeleteDialog
      v-model:open="revokeOpen"
      :title="t('deploy.revokeTitle', { name: target?.name })"
      :description="t('deploy.revokeDescription')"
      :submit-label="t('deploy.revoke')"
      :action="revoke"
    />
  </div>
</template>
