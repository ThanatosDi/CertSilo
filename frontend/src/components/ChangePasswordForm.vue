<script setup lang="ts">
import { ref } from 'vue'

import TwoFactorCodeInput from '@/components/TwoFactorCodeInput.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { api, errorMessage } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'

const MIN_LENGTH = 12
const auth = useAuthStore()
const empty = () => ({ current: '', next: '', repeat: '', code: '' })
const form = ref(empty())
const error = ref('')
const done = ref(false)
const busy = ref(false)

async function submit() {
  error.value = ''
  done.value = false
  if (form.value.next !== form.value.repeat) {
    error.value = t('password.mismatch')
    return
  }
  busy.value = true
  try {
    const { error: err } = await api.POST('/api/auth/password', {
      body: {
        current_password: form.value.current,
        new_password: form.value.next,
        code: form.value.code || undefined,
      },
    })
    if (err) {
      error.value = errorMessage(err)
      if (error.value === 'two-factor code required' && auth.user) {
        // Turned on in another session since this page was opened: show the field.
        auth.user.two_factor_enabled = true
        error.value = t('twoFactor.enterCode')
      }
      return
    }
    form.value = empty()
    done.value = true
  } catch {
    error.value = t('common.offline')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section class="space-y-4">
    <div>
      <h2 class="text-lg font-semibold">{{ t('password.title') }}</h2>
      <p class="text-sm text-muted-foreground">{{ t('password.description') }}</p>
    </div>
    <form class="max-w-sm space-y-4" @submit.prevent="submit">
      <div class="space-y-2">
        <Label for="pw-current">{{ t('password.current') }}</Label>
        <Input
          id="pw-current"
          v-model="form.current"
          type="password"
          autocomplete="current-password"
          required
        />
      </div>
      <div class="space-y-2">
        <Label for="pw-new">{{ t('password.new', { min: MIN_LENGTH }) }}</Label>
        <Input
          id="pw-new"
          v-model="form.next"
          type="password"
          autocomplete="new-password"
          :minlength="MIN_LENGTH"
          required
        />
      </div>
      <div class="space-y-2">
        <Label for="pw-repeat">{{ t('password.repeat') }}</Label>
        <Input
          id="pw-repeat"
          v-model="form.repeat"
          type="password"
          autocomplete="new-password"
          :minlength="MIN_LENGTH"
          required
        />
      </div>
      <TwoFactorCodeInput
        v-if="auth.user?.two_factor_enabled"
        id="pw-code"
        v-model="form.code"
        :label="t('twoFactor.enterCode')"
        allow-recovery
      />
      <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>
      <div class="flex items-center gap-3">
        <Button type="submit" :disabled="busy">{{ t('password.submit') }}</Button>
        <span v-if="done" role="status" class="text-sm text-muted-foreground">
          ✓ {{ t('password.done') }}
        </span>
      </div>
    </form>
  </section>
</template>
