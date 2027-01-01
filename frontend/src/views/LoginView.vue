<script setup lang="ts">
import { KeyRound } from '@lucide/vue'
import { browserSupportsWebAuthn } from '@simplewebauthn/browser'
import { nextTick, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import TwoFactorCodeInput from '@/components/TwoFactorCodeInput.vue'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { api } from '@/lib/api'
import { passkeyError } from '@/lib/passkeys'
import { safeRedirect } from '@/router'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const username = ref('')
const password = ref('')
const code = ref('')
/** Second step: the password was correct. */
const codeRequired = ref(false)
const error = ref('')
const busy = ref(false)

async function submit() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const failure = await auth.login(username.value, password.value, code.value || undefined)
    if (!failure) {
      await router.replace(safeRedirect(route.query.redirect))
      return
    }
    error.value = failure.message
    code.value = ''
    if (failure.codeRequired) {
      codeRequired.value = true
      await nextTick()
      document.getElementById('code')?.focus()
    } else {
      back()
    }
  } catch {
    error.value = t('common.offline')
  } finally {
    busy.value = false
  }
}

/** Only where the browser would offer them: passkeys are bound to one origin. */
const passkeys = ref(false)
onMounted(async () => {
  if (!browserSupportsWebAuthn()) return
  const { data } = await api
    .GET('/api/auth/passkeys/config')
    .catch(() => ({ data: undefined }))
  passkeys.value = data?.origin === location.origin
})

async function usePasskey() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    error.value = (await auth.loginWithPasskey()) ?? ''
    if (!error.value) await router.replace(safeRedirect(route.query.redirect))
  } catch (e) {
    error.value = passkeyError(e)
  } finally {
    busy.value = false
  }
}

function back() {
  codeRequired.value = false
  password.value = code.value = ''
}
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-background p-4">
    <Card class="w-full max-w-sm">
      <CardHeader>
        <CardTitle class="text-xl">CertSilo</CardTitle>
        <CardDescription>{{ t('login.description') }}</CardDescription>
      </CardHeader>
      <CardContent>
        <form class="space-y-4" @submit.prevent="submit">
          <TwoFactorCodeInput
            v-if="codeRequired"
            id="code"
            v-model="code"
            :label="t('twoFactor.enterCode')"
            allow-recovery
            @complete="submit"
          />
          <div v-if="!codeRequired" class="space-y-2">
            <Label for="username">{{ t('login.username') }}</Label>
            <Input id="username" v-model="username" autocomplete="username" required autofocus />
          </div>
          <div v-if="!codeRequired" class="space-y-2">
            <Label for="password">{{ t('login.password') }}</Label>
            <Input
              id="password"
              v-model="password"
              type="password"
              autocomplete="current-password"
              required
            />
          </div>
          <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>
          <Button
            type="submit"
            class="w-full"
            :disabled="busy || (codeRequired && code.length < 6)"
          >
            {{ busy ? t('login.submitting') : t('login.submit') }}
          </Button>
          <Button
            v-if="passkeys && !codeRequired"
            type="button"
            variant="outline"
            class="w-full"
            :disabled="busy"
            @click="usePasskey"
          >
            <KeyRound />
            {{ t('login.passkey') }}
          </Button>
          <Button
            v-if="codeRequired"
            type="button"
            variant="ghost"
            class="w-full"
            :disabled="busy"
            @click="((error = ''), back())"
          >
            {{ t('login.back') }}
          </Button>
        </form>
        <p v-if="!codeRequired" class="mt-6 text-xs text-muted-foreground">
          <i18n-t keypath="login.noAccount" scope="global">
            <template #command>
              <code class="font-mono"
                >certsilo user create &lt;{{ t('login.usernameArgument') }}&gt;</code
              >
            </template>
          </i18n-t>
        </p>
      </CardContent>
    </Card>
  </div>
</template>
