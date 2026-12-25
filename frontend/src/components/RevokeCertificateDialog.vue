<script setup lang="ts">
import { ref, watch } from 'vue'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'

type Reason = NonNullable<Schemas['CertificateRevoke']['reason']>

const REASONS = [
  { value: 'unspecified', label: 'certificates.reasonUnspecified' },
  { value: 'key_compromise', label: 'certificates.reasonKeyCompromise' },
  { value: 'superseded', label: 'certificates.reasonSuperseded' },
  { value: 'cessation_of_operation', label: 'certificates.reasonCessation' },
] as const satisfies { value: Reason; label: string }[]

const props = defineProps<{ certificate?: Schemas['CertificateOut'] }>()
const open = defineModel<boolean>('open', { required: true })
const emit = defineEmits<{ revoked: [] }>()

const reason = ref<Reason>('unspecified')
const revoking = ref(false)
const error = ref('')

watch(open, (isOpen) => {
  if (!isOpen) return
  reason.value = 'unspecified'
  error.value = ''
})

async function revoke() {
  if (!props.certificate) return
  error.value = ''
  revoking.value = true
  try {
    const { error: err } = await api.POST('/api/certificates/{cert_id}/revoke', {
      params: { path: { cert_id: props.certificate.id } },
      body: { reason: reason.value },
    })
    if (err) {
      error.value = errorMessage(err)
      return
    }
    open.value = false
    emit('revoked')
  } catch {
    error.value = t('common.offline')
  } finally {
    revoking.value = false
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent role="alertdialog" class="sm:max-w-md">
      <DialogHeader>
        <DialogTitle class="break-words">
          {{ t('certificates.revokeTitle', { name: certificate?.name }) }}
        </DialogTitle>
        <DialogDescription>{{ t('certificates.revokeDescription') }}</DialogDescription>
      </DialogHeader>
      <p class="text-sm text-muted-foreground">{{ t('certificates.revokeReplaceFirst') }}</p>
      <div class="space-y-2">
        <Label for="revoke-reason">{{ t('certificates.revokeReason') }}</Label>
        <Select v-model="reason">
          <SelectTrigger id="revoke-reason" class="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem v-for="r in REASONS" :key="r.value" :value="r.value">
              {{ t(r.label) }}
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
      <p v-if="error" role="alert" class="text-sm break-words text-destructive">{{ error }}</p>
      <DialogFooter>
        <Button variant="outline" :disabled="revoking" @click="open = false">
          {{ t('common.cancel') }}
        </Button>
        <Button variant="destructive" :disabled="revoking" @click="revoke">
          {{ revoking ? t('certificates.revoking') : t('certificates.revoke') }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
