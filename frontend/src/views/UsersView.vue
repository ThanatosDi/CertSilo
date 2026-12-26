<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import ConfirmIdentityDialog from '@/components/ConfirmIdentityDialog.vue'
import { Badge } from '@/components/ui/badge'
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
import { ROLES, type Role, useAuthStore } from '@/stores/auth'
import { useSettingsStore } from '@/stores/settings'

type User = Schemas['ManagedUserOut']
type Kind = 'create' | 'role' | 'password' | 'disable' | 'enable' | 'twoFactor' | 'passkeys'

const MIN_LENGTH = 12

const auth = useAuthStore()
const { formatDateTime } = useSettingsStore()
const users = ref<User[]>([])
const error = ref('')

async function load() {
  try {
    const { data, error: err } = await api.GET('/api/users')
    error.value = data ? '' : errorMessage(err)
    if (data) users.value = data
    return !!data
  } catch {
    error.value = t('common.offline')
    return false
  }
}

const isSelf = (user: User) => user.id === auth.user?.id
const ownTwoFactor = computed(() => users.value.find(isSelf)?.two_factor_enabled ?? false)

const open = ref(false)
const kind = ref<Kind>('create')
const target = ref<User>()
const emptyForm = () => ({ username: '', password: '', role: 'viewer' as Role })
const form = ref(emptyForm())

async function ask(next: Kind, user?: User) {
  // Again: the own two-factor authentication may have been changed meanwhile.
  if (!(await load())) return
  kind.value = next
  target.value = user
  form.value = { ...emptyForm(), role: user?.role ?? 'viewer' }
  open.value = true
}

const dialog = computed(() => ({
  title: t(`users.${kind.value}Title`, { name: target.value?.username }),
  description: t(`users.${kind.value}Description`),
  submitLabel: t(`users.${kind.value}Submit`),
  destructive: ['disable', 'twoFactor', 'passkeys'].includes(kind.value),
}))

function send(confirmation: Schemas['IdentityConfirmation']) {
  const { username, password, role } = form.value
  if (kind.value === 'create') {
    return api.POST('/api/users', {
      body: { ...confirmation, username: username.trim(), new_password: password, role },
    })
  }
  const params = { path: { user_id: target.value!.id } }
  switch (kind.value) {
    case 'role':
      return api.POST('/api/users/{user_id}/role', { params, body: { ...confirmation, role } })
    case 'password':
      return api.POST('/api/users/{user_id}/password', {
        params,
        body: { ...confirmation, new_password: password },
      })
    case 'twoFactor':
      return api.POST('/api/users/{user_id}/disable-two-factor', { params, body: confirmation })
    case 'passkeys':
      return api.POST('/api/users/{user_id}/delete-passkeys', { params, body: confirmation })
    default:
      return api.POST('/api/users/{user_id}/active', {
        params,
        body: { ...confirmation, active: kind.value === 'enable' },
      })
  }
}

async function submit(confirmation: Schemas['IdentityConfirmation']) {
  const { error: err } = await send(confirmation)
  if (err) return errorMessage(err)
  await load()
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h2 class="text-lg font-semibold">{{ t('settings.users') }}</h2>
        <p class="text-sm text-muted-foreground">{{ t('users.description') }}</p>
      </div>
      <Button @click="ask('create')">{{ t('common.add') }}</Button>
    </div>

    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{{ t('login.username') }}</TableHead>
          <TableHead>{{ t('users.role') }}</TableHead>
          <TableHead>{{ t('common.status') }}</TableHead>
          <TableHead>{{ t('twoFactor.title') }}</TableHead>
          <TableHead>Passkey</TableHead>
          <TableHead>{{ t('users.lastLogin') }}</TableHead>
          <TableHead class="text-right">{{ t('common.actions') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="u in users" :key="u.id">
          <TableCell class="font-medium">
            {{ u.username }}
            <span v-if="isSelf(u)" class="font-normal text-muted-foreground">{{ t('users.you') }}</span>
          </TableCell>
          <TableCell>{{ t(`users.roles.${u.role}`) }}</TableCell>
          <TableCell>
            <Badge :variant="u.is_active ? 'secondary' : 'outline'">
              {{ u.is_active ? t('common.enabled') : t('common.disabled') }}
            </Badge>
          </TableCell>
          <TableCell>
            {{ u.two_factor_enabled ? t('twoFactor.on') : t('twoFactor.off') }}
            <Button
              v-if="u.two_factor_enabled && !isSelf(u)"
              size="sm"
              variant="ghost"
              :aria-label="t('users.twoFactorTitle', { name: u.username })"
              @click="ask('twoFactor', u)"
            >
              {{ t('users.twoFactorSubmit') }}
            </Button>
          </TableCell>
          <TableCell>
            {{ u.passkey_count }}
            <Button
              v-if="u.passkey_count && !isSelf(u)"
              size="sm"
              variant="ghost"
              :aria-label="t('users.passkeysTitle', { name: u.username })"
              @click="ask('passkeys', u)"
            >
              {{ t('users.passkeysSubmit') }}
            </Button>
          </TableCell>
          <TableCell>{{ formatDateTime(u.last_login_at) }}</TableCell>
          <TableCell class="space-x-2 text-right">
            <Button v-if="isSelf(u)" size="sm" variant="outline" as-child>
              <RouterLink to="/account">{{ t('nav.account') }}</RouterLink>
            </Button>
            <template v-else>
              <Button size="sm" variant="outline" @click="ask('role', u)">
                {{ t('users.changeRole') }}
              </Button>
              <Button size="sm" variant="outline" @click="ask('password', u)">
                {{ t('users.passwordSubmit') }}
              </Button>
              <Button v-if="u.is_active" size="sm" variant="destructive" @click="ask('disable', u)">
                {{ t('users.disableSubmit') }}
              </Button>
              <Button v-else size="sm" variant="outline" @click="ask('enable', u)">
                {{ t('users.enableSubmit') }}
              </Button>
            </template>
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <ConfirmIdentityDialog
      v-model:open="open"
      :title="dialog.title"
      :description="dialog.description"
      :submit-label="dialog.submitLabel"
      :destructive="dialog.destructive"
      :code-required="ownTwoFactor"
      :password-label="t('users.ownPassword')"
      :action="submit"
    >
      <div v-if="kind === 'create'" class="space-y-2">
        <Label for="user-name">{{ t('login.username') }}</Label>
        <Input
          id="user-name"
          v-model="form.username"
          autocomplete="off"
          maxlength="100"
          pattern="[A-Za-z0-9][A-Za-z0-9._@+\-]*"
          :title="t('users.usernameHint')"
          required
        />
      </div>
      <div v-if="kind === 'create' || kind === 'role'" class="space-y-2">
        <Label for="user-role">{{ t('users.role') }}</Label>
        <Select v-model="form.role">
          <SelectTrigger id="user-role" class="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem v-for="role in ROLES" :key="role" :value="role">
              {{ t(`users.roles.${role}`) }}
            </SelectItem>
          </SelectContent>
        </Select>
        <p class="text-sm text-muted-foreground">{{ t(`users.roleHints.${form.role}`) }}</p>
      </div>
      <div v-if="kind === 'create' || kind === 'password'" class="space-y-2">
        <Label for="user-password">{{ t('password.new', { min: MIN_LENGTH }) }}</Label>
        <Input
          id="user-password"
          v-model="form.password"
          type="password"
          autocomplete="new-password"
          :minlength="MIN_LENGTH"
          maxlength="1024"
          required
        />
      </div>
      <p v-if="kind === 'password' && target?.passkey_count" class="text-sm text-muted-foreground">
        {{ t('users.passkeysRemain') }}
      </p>
    </ConfirmIdentityDialog>
  </div>
</template>
