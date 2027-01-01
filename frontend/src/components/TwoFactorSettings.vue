<script setup lang="ts">
import { onMounted, ref } from 'vue'

import ConfirmIdentityDialog from '@/components/ConfirmIdentityDialog.vue'
import QrCode from '@/components/QrCode.vue'
import RecoveryCodes from '@/components/RecoveryCodes.vue'
import TwoFactorCodeInput from '@/components/TwoFactorCodeInput.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'
import { useSettingsStore } from '@/stores/settings'

const { formatDateTime } = useSettingsStore()
const auth = useAuthStore()

const status = ref<Schemas['TwoFactorOut'] | null>(null)
const setup = ref<Schemas['TwoFactorSetupOut'] | null>(null)
const recoveryCodes = ref<string[] | null>(null)
const password = ref('')
const code = ref('')
const error = ref('')
const busy = ref(false)
const disableOpen = ref(false)
const replaceOpen = ref(false)

/** Runs a request that returns an error message or nothing. */
async function run(request: () => Promise<string | undefined>) {
  error.value = ''
  busy.value = true
  try {
    error.value = (await request()) ?? ''
  } catch {
    error.value = t('common.offline')
  } finally {
    busy.value = false
  }
}

async function load() {
  const { data, error: err } = await api.GET('/api/auth/two-factor')
  if (!data) return errorMessage(err)
  status.value = data
  // The form for changing the password asks for a code too.
  if (auth.user) auth.user.two_factor_enabled = data.enabled
}

const start = () =>
  run(async () => {
    const { data, error: err } = await api.POST('/api/auth/two-factor/setup', {
      body: { current_password: password.value },
    })
    password.value = ''
    if (!data) return errorMessage(err)
    setup.value = data
  })

const enable = () =>
  run(async () => {
    const { data, error: err } = await api.POST('/api/auth/two-factor/enable', {
      body: { code: code.value },
    })
    code.value = ''
    if (!data) return errorMessage(err)
    setup.value = null
    recoveryCodes.value = data.recovery_codes
    return load()
  })

function cancelSetup() {
  setup.value = null
  code.value = error.value = ''
}

async function disable(body: Schemas['TwoFactorConfirmation']) {
  const { error: err } = await api.POST('/api/auth/two-factor/disable', { body })
  if (err) return errorMessage(err)
  await run(load)
}

async function replaceCodes(body: Schemas['TwoFactorConfirmation']) {
  const { data, error: err } = await api.POST('/api/auth/two-factor/recovery-codes', { body })
  if (!data) return errorMessage(err)
  recoveryCodes.value = data.recovery_codes
  await run(load)
}

onMounted(() => run(load))
</script>

<template>
  <section class="space-y-4">
    <div>
      <h2 class="flex items-center gap-3 text-lg font-semibold">
        {{ t('twoFactor.title') }}
        <Badge v-if="status" :variant="status.enabled ? 'default' : 'outline'">
          {{ status.enabled ? t('twoFactor.on') : t('twoFactor.off') }}
        </Badge>
      </h2>
      <p class="text-sm text-muted-foreground">{{ t('twoFactor.description') }}</p>
    </div>

    <RecoveryCodes v-if="recoveryCodes" :codes="recoveryCodes" @done="recoveryCodes = null" />

    <template v-else-if="status?.enabled">
      <p class="text-sm">
        {{ t('twoFactor.enabledAt', { time: formatDateTime(status.enabled_at) }) }}
      </p>
      <p
        class="text-sm"
        :class="status.recovery_codes_left < 3 ? 'text-destructive' : 'text-muted-foreground'"
      >
        {{ t('twoFactor.codesLeft', { count: status.recovery_codes_left }) }}
      </p>
      <div class="flex flex-wrap gap-2">
        <Button variant="outline" @click="replaceOpen = true">
          {{ t('twoFactor.replaceCodes') }}
        </Button>
        <Button variant="destructive" @click="disableOpen = true">
          {{ t('twoFactor.disable') }}
        </Button>
      </div>
    </template>

    <template v-else-if="setup">
      <section class="space-y-3">
        <h3 class="font-semibold">{{ t('twoFactor.scanTitle') }}</h3>
        <p class="text-sm text-muted-foreground">{{ t('twoFactor.scanHint') }}</p>
        <QrCode :text="setup.uri" :label="t('twoFactor.qrCode')" class="size-56 border" />
        <p class="text-sm text-muted-foreground">{{ t('twoFactor.manual') }}</p>
        <code class="block font-mono text-sm break-all">
          {{ setup.secret.match(/.{1,4}/g)?.join(' ') }}
        </code>
      </section>
      <form class="max-w-sm space-y-3" @submit.prevent="enable">
        <TwoFactorCodeInput
          id="tfa-setup-code"
          v-model="code"
          :label="t('twoFactor.enterCode')"
        />
        <p class="text-xs text-muted-foreground">{{ t('twoFactor.signsOutOthers') }}</p>
        <div class="flex gap-2">
          <Button type="submit" :disabled="busy || code.length < 6">
            {{ t('twoFactor.enable') }}
          </Button>
          <Button type="button" variant="outline" :disabled="busy" @click="cancelSetup">
            {{ t('common.cancel') }}
          </Button>
        </div>
      </form>
    </template>

    <form v-else-if="status" class="max-w-sm space-y-3" @submit.prevent="start">
      <Label for="tfa-start-password">{{ t('twoFactor.confirmPassword') }}</Label>
      <Input
        id="tfa-start-password"
        v-model="password"
        type="password"
        autocomplete="current-password"
        required
      />
      <Button type="submit" :disabled="busy">{{ t('twoFactor.start') }}</Button>
    </form>

    <p v-if="error" role="alert" class="text-sm break-words text-destructive">{{ error }}</p>

    <ConfirmIdentityDialog
      v-model:open="disableOpen"
      :title="t('twoFactor.disable')"
      :description="t('twoFactor.disableDescription')"
      :submit-label="t('twoFactor.disable')"
      destructive
      :action="disable"
    />
    <ConfirmIdentityDialog
      v-model:open="replaceOpen"
      :title="t('twoFactor.replaceCodes')"
      :description="t('twoFactor.replaceDescription')"
      :submit-label="t('twoFactor.replaceCodes')"
      :action="replaceCodes"
    />
  </section>
</template>
