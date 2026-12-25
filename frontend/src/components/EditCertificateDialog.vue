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

const props = defineProps<{ certificate?: Schemas['CertificateOut'] }>()
const open = defineModel<boolean>('open', { required: true })
const emit = defineEmits<{ saved: [] }>()

const dnsProviders = ref<Schemas['DnsProviderOut'][]>([])
const providerId = ref('')
const loading = ref(false)
const saving = ref(false)
const error = ref('')

watch(open, async (isOpen) => {
  if (!isOpen) return
  error.value = ''
  providerId.value = props.certificate?.dns_provider_id ?? ''
  loading.value = true
  try {
    const { data, error: err } = await api.GET('/api/dns-providers')
    if (data) dnsProviders.value = data
    else error.value = errorMessage(err)
  } catch {
    error.value = t('common.offline')
  } finally {
    loading.value = false
  }
})

async function save() {
  if (!props.certificate) return
  error.value = ''
  saving.value = true
  try {
    const { error: err } = await api.PATCH('/api/certificates/{cert_id}', {
      params: { path: { cert_id: props.certificate.id } },
      body: { dns_provider_id: providerId.value },
    })
    if (err) {
      error.value = errorMessage(err)
      return
    }
    open.value = false
    emit('saved')
  } catch {
    error.value = t('common.offline')
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="sm:max-w-md">
      <DialogHeader>
        <DialogTitle class="break-words">{{ t('certificates.editTitle', { name: certificate?.name }) }}</DialogTitle>
        <DialogDescription>
          {{ t('certificates.editDescription') }}
        </DialogDescription>
      </DialogHeader>
      <form class="space-y-4" @submit.prevent="save">
        <div class="space-y-2">
          <Label for="edit-cert-dns">DNS Provider</Label>
          <p v-if="!loading && !dnsProviders.length" class="text-sm text-muted-foreground">
            <i18n-t keypath="certificates.noProvider" scope="global">
              <template #link>
                <RouterLink class="underline" to="/dns-providers">
                  {{ t('nav.dnsProviders') }}
                </RouterLink>
              </template>
            </i18n-t>
          </p>
          <Select v-else v-model="providerId">
            <SelectTrigger id="edit-cert-dns" class="w-full">
              <SelectValue :placeholder="t('certificates.selectProvider')" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem v-for="p in dnsProviders" :key="p.id" :value="p.id">
                {{ t('common.nameDetail', { name: p.name, detail: p.lego_provider }) }}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
        <DialogFooter>
          <Button
            type="submit"
            :disabled="
              saving || loading || !providerId || providerId === certificate?.dns_provider_id
            "
          >
            {{ saving ? t('common.saving') : t('common.save') }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
