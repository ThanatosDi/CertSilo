<script setup lang="ts">
import {
  browserSupportsWebAuthn,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
} from '@simplewebauthn/browser'
import { computed, nextTick, onMounted, ref } from 'vue'

import ConfirmIdentityDialog from '@/components/ConfirmIdentityDialog.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { passkeyError } from '@/lib/passkeys'
import { useSettingsStore } from '@/stores/settings'

const { formatDateTime } = useSettingsStore()

const passkeys = ref<Schemas['PasskeyOut'][] | null>(null)
const origin = ref<string | null>(null)
const twoFactor = ref(false)
const error = ref('')
const busy = ref(false)

const addOpen = ref(false)
const name = ref('')
let options: PublicKeyCredentialCreationOptionsJSON | null = null

const deleteOpen = ref(false)
const deleting = ref<Schemas['PasskeyOut'] | null>(null)

/** Why no passkey can be added here; empty if one can. */
const unavailable = computed(() => {
  if (!origin.value) return t('passkey.notConfigured')
  if (origin.value !== location.origin) return t('passkey.wrongOrigin', { origin: origin.value })
  return browserSupportsWebAuthn() ? '' : t('passkey.unsupported')
})

async function load() {
  try {
    const [list, config] = await Promise.all([
      api.GET('/api/auth/passkeys'),
      api.GET('/api/auth/passkeys/config'),
    ])
    if (!list.data || !config.data) {
      error.value = errorMessage(list.error ?? config.error)
      return
    }
    origin.value = config.data.origin
    passkeys.value = list.data
  } catch {
    error.value = t('common.offline')
  }
}

/** Two-factor authentication may have been changed on this page since the last time. */
async function openDialog(open: typeof addOpen) {
  error.value = ''
  const { data, error: err } = await api
    .GET('/api/auth/two-factor')
    .catch(() => ({ data: undefined, error: { detail: t('common.offline') } }))
  if (!data) {
    error.value = errorMessage(err)
    return
  }
  twoFactor.value = data.enabled
  open.value = true
}

function add() {
  name.value = ''
  return openDialog(addOpen)
}

function remove(passkey: Schemas['PasskeyOut']) {
  deleting.value = passkey
  return openDialog(deleteOpen)
}

async function confirmAdd(body: Schemas['IdentityConfirmation']) {
  const { data, error: err } = await api.POST('/api/auth/passkeys/options', { body })
  if (!data) return errorMessage(err)
  options = data as unknown as PublicKeyCredentialCreationOptionsJSON
}

/** After the dialog closed: it would block the prompt of a password manager extension. */
async function register() {
  if (!options) return
  busy.value = true
  await nextTick()
  try {
    const credential = await startRegistration({ optionsJSON: options })
    const { error: err } = await api.POST('/api/auth/passkeys', {
      body: { name: name.value, credential: { ...credential } },
    })
    if (err) error.value = errorMessage(err)
    else await load()
  } catch (e) {
    error.value = passkeyError(e)
  } finally {
    options = null
    busy.value = false
  }
}

async function confirmDelete(body: Schemas['IdentityConfirmation']) {
  if (!deleting.value) return
  const { error: err } = await api.POST('/api/auth/passkeys/{passkey_id}/delete', {
    params: { path: { passkey_id: deleting.value.id } },
    body,
  })
  if (err) return errorMessage(err)
  await load()
}

onMounted(load)
</script>

<template>
  <section class="space-y-4">
    <div>
      <h2 class="text-lg font-semibold">{{ t('passkey.title') }}</h2>
      <p class="text-sm text-muted-foreground">{{ t('passkey.description') }}</p>
    </div>

    <template v-if="passkeys">
      <ul v-if="passkeys.length" class="divide-y rounded-lg border">
        <li v-for="p in passkeys" :key="p.id" class="flex items-center gap-4 p-3">
          <div class="min-w-0 flex-1">
            <p class="truncate text-sm font-medium">{{ p.name }}</p>
            <p class="text-xs text-muted-foreground">
              {{ t('passkey.createdAt', { time: formatDateTime(p.created_at) }) }}<br />
              {{
                p.last_used_at
                  ? t('passkey.lastUsedAt', { time: formatDateTime(p.last_used_at) })
                  : t('passkey.neverUsed')
              }}
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            :disabled="busy"
            :aria-label="t('passkey.deleteNamed', { name: p.name })"
            @click="remove(p)"
          >
            {{ t('common.delete') }}
          </Button>
        </li>
      </ul>
      <p v-else class="text-sm text-muted-foreground">{{ t('passkey.none') }}</p>

      <p v-if="unavailable" class="text-sm text-muted-foreground">{{ unavailable }}</p>
      <Button v-else :disabled="busy" @click="add">
        {{ busy ? t('passkey.waiting') : t('passkey.add') }}
      </Button>
    </template>

    <p v-if="error" role="alert" class="text-sm break-words text-destructive">{{ error }}</p>

    <ConfirmIdentityDialog
      v-model:open="addOpen"
      :title="t('passkey.add')"
      :description="t('passkey.addDescription')"
      :submit-label="t('passkey.continue')"
      :code-required="twoFactor"
      :action="confirmAdd"
      @done="register"
    >
      <div class="space-y-2">
        <Label for="passkey-name">{{ t('passkey.name') }}</Label>
        <Input
          id="passkey-name"
          v-model="name"
          :placeholder="t('passkey.namePlaceholder')"
          autocomplete="off"
          maxlength="100"
          pattern=".*\S.*"
          required
        />
      </div>
    </ConfirmIdentityDialog>
    <ConfirmIdentityDialog
      v-model:open="deleteOpen"
      :title="t('passkey.deleteNamed', { name: deleting?.name ?? '' })"
      :description="t('passkey.deleteDescription')"
      :submit-label="t('common.delete')"
      :code-required="twoFactor"
      destructive
      :action="confirmDelete"
    />
  </section>
</template>
