<script setup lang="ts">
import { nextTick, ref } from 'vue'

import { Input } from '@/components/ui/input'
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'

const props = defineProps<{
  id: string
  label: string
  /** Offer to enter a recovery code instead. */
  allowRecovery?: boolean
}>()
const code = defineModel<string>({ required: true })
/** All 6 digits were entered. */
const emit = defineEmits<{ complete: [] }>()

// Input methods for Chinese may produce full-width digits; the server accepts them too.
const DIGITS = '^[0-9０-９]+$'
// Proton Pass does not recognise the field as a one-time code without this name.
const OTP_NAME = 'otp'
const recovery = ref(false)

async function toggle() {
  recovery.value = !recovery.value
  code.value = ''
  await nextTick()
  document.getElementById(props.id)?.focus()
}
</script>

<template>
  <div class="space-y-2">
    <Label :for="id">{{ recovery ? t('twoFactor.recoveryCode') : label }}</Label>
    <Input
      v-if="recovery"
      :id="id"
      v-model="code"
      class="font-mono"
      autocomplete="off"
      maxlength="64"
      required
    />
    <InputOTP
      v-else
      :id="id"
      :name="OTP_NAME"
      v-model="code"
      :maxlength="6"
      :pattern="DIGITS"
      :paste-transformer="(text) => (text ?? '').replace(/[\s-]/g, '')"
      required
      @complete="emit('complete')"
    >
      <InputOTPGroup v-for="start in [0, 3]" :key="start">
        <InputOTPSlot v-for="i in 3" :key="i" :index="start + i - 1" class="size-10 text-base" />
      </InputOTPGroup>
    </InputOTP>
    <button
      v-if="allowRecovery"
      type="button"
      class="text-xs text-muted-foreground underline underline-offset-4 hover:text-foreground"
      @click="toggle"
    >
      {{ recovery ? t('twoFactor.useCode') : t('twoFactor.useRecoveryCode') }}
    </button>
  </div>
</template>
