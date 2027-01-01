<script setup lang="ts">
import { ref, watch } from 'vue'

import TwoFactorCodeInput from '@/components/TwoFactorCodeInput.vue'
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
import { t } from '@/i18n'

const props = withDefaults(
  defineProps<{
    title: string
    description: string
    submitLabel: string
    destructive?: boolean
    /** Ask for a two-factor code too. */
    codeRequired?: boolean
    passwordLabel?: string
    /** Returns an error message; undefined closes the dialog. */
    action: (body: { current_password: string; code: string }) => Promise<string | undefined>
  }>(),
  { codeRequired: true },
)
/** The action succeeded and the dialog is closed. */
const emit = defineEmits<{ done: [] }>()
const open = defineModel<boolean>('open', { required: true })

const password = ref('')
const code = ref('')
const error = ref('')
const busy = ref(false)

watch(open, () => {
  password.value = code.value = error.value = ''
})

async function submit() {
  error.value = ''
  busy.value = true
  try {
    const message = await props.action({ current_password: password.value, code: code.value })
    if (message) error.value = message
    else {
      open.value = false
      emit('done')
    }
  } catch {
    error.value = t('common.offline')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent
      class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-sm"
      @pointer-down-outside.prevent
    >
      <DialogHeader>
        <DialogTitle>{{ title }}</DialogTitle>
        <DialogDescription>{{ description }}</DialogDescription>
      </DialogHeader>
      <form class="space-y-4" @submit.prevent="submit">
        <slot />
        <div class="space-y-2">
          <Label for="tfa-password">{{ passwordLabel ?? t('password.current') }}</Label>
          <Input
            id="tfa-password"
            v-model="password"
            type="password"
            autocomplete="current-password"
            required
          />
        </div>
        <TwoFactorCodeInput
          v-if="codeRequired"
          id="tfa-code"
          v-model="code"
          :label="t('twoFactor.enterCode')"
          allow-recovery
        />
        <p v-if="error" role="alert" class="text-sm break-words text-destructive">{{ error }}</p>
        <DialogFooter>
          <Button type="button" variant="outline" :disabled="busy" @click="open = false">
            {{ t('common.cancel') }}
          </Button>
          <Button
            type="submit"
            :variant="destructive ? 'destructive' : 'default'"
            :disabled="busy || (codeRequired && code.length < 6)"
          >
            {{ submitLabel }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
