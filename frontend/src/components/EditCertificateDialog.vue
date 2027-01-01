<script setup lang="ts">
import { computed, ref, watch } from 'vue'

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
import { Textarea } from '@/components/ui/textarea'
import { t } from '@/i18n'
import { serverLabel } from '@/lib/acme'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { KEY_TYPES, parseDomains, type KeyType } from '@/lib/certificates'

const props = defineProps<{ certificate?: Schemas['CertificateOut'] }>()
const open = defineModel<boolean>('open', { required: true })
const emit = defineEmits<{ saved: [] }>()

const dnsProviders = ref<Schemas['DnsProviderOut'][]>([])
const accounts = ref<Schemas['AcmeAccountOut'][]>([])
const form = ref({ domains: '', keyType: 'EC384' as KeyType, accountId: '', providerId: '' })
const loading = ref(false)
const saving = ref(false)
const error = ref('')

const domains = computed(() => parseDomains(form.value.domains))
// Also shows a type that was set through the API and is not offered here.
const keyTypes = computed(() => {
  const current = props.certificate?.key_type as KeyType | undefined
  return !current || KEY_TYPES.some((k) => k.value === current)
    ? KEY_TYPES
    : [...KEY_TYPES, { value: current, label: current }]
})
const domainsChanged = computed(() => {
  const current = props.certificate?.domains ?? []
  return (
    domains.value.length !== current.length || domains.value.some((d) => !current.includes(d))
  )
})
const accountChanged = computed(
  () => form.value.accountId !== props.certificate?.acme_account_id,
)
const needsNewCertificate = computed(
  () =>
    domainsChanged.value ||
    accountChanged.value ||
    form.value.keyType !== props.certificate?.key_type,
)
const changed = computed(
  () =>
    needsNewCertificate.value || form.value.providerId !== (props.certificate?.dns_provider_id ?? ''),
)
const reissues = computed(
  () =>
    needsNewCertificate.value && !['draft', 'revoked'].includes(props.certificate?.status ?? ''),
)

watch(open, async (isOpen) => {
  if (!isOpen) return
  error.value = ''
  form.value = {
    domains: props.certificate?.domains.join('\n') ?? '',
    keyType: (props.certificate?.key_type ?? 'EC384') as KeyType,
    accountId: props.certificate?.acme_account_id ?? '',
    providerId: props.certificate?.dns_provider_id ?? '',
  }
  loading.value = true
  try {
    const [a, d] = await Promise.all([api.GET('/api/acme-accounts'), api.GET('/api/dns-providers')])
    if (!a.data || !d.data) {
      error.value = errorMessage(a.error ?? d.error)
      return
    }
    accounts.value = a.data
    dnsProviders.value = d.data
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
      body: {
        domains: domains.value,
        key_type: form.value.keyType,
        acme_account_id: form.value.accountId,
        dns_provider_id: form.value.providerId,
      },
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
    <DialogContent
      class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl"
      @pointer-down-outside.prevent
    >
      <DialogHeader>
        <DialogTitle class="break-words">{{ t('certificates.editTitle', { name: certificate?.name }) }}</DialogTitle>
        <DialogDescription>
          {{ t('certificates.editDescription') }}
        </DialogDescription>
      </DialogHeader>
      <form class="space-y-4" @submit.prevent="save">
        <div class="space-y-2">
          <Label for="edit-cert-domains">{{ t('certificates.domains') }}</Label>
          <Textarea
            id="edit-cert-domains"
            v-model="form.domains"
            rows="3"
            required
            class="font-mono text-xs"
            spellcheck="false"
          />
          <p class="text-xs text-muted-foreground">
            <i18n-t keypath="certificates.domainsHint" scope="global">
              <template #wildcard><code>*.example.com</code></template>
              <template #apex><code>example.com</code></template>
            </i18n-t>
          </p>
        </div>
        <div class="space-y-2">
          <Label for="edit-cert-key-type">{{ t('certificates.keyType') }}</Label>
          <Select v-model="form.keyType">
            <SelectTrigger id="edit-cert-key-type" class="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem v-for="k in keyTypes" :key="k.value" :value="k.value">
                {{ k.label }}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div class="space-y-2">
          <Label for="edit-cert-account">{{ t('acme.account') }}</Label>
          <Select v-model="form.accountId">
            <SelectTrigger id="edit-cert-account" class="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem v-for="a in accounts" :key="a.id" :value="a.id">
                {{ a.email }} · {{ serverLabel(a.server) }}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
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
          <Select v-else v-model="form.providerId">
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
        <div v-if="reissues" role="status" class="space-y-1 rounded-lg border p-3 text-sm">
          <p>{{ t('certificates.reissueNotice') }}</p>
          <p v-if="accountChanged">{{ t('certificates.accountPathNotice') }}</p>
        </div>
        <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
        <DialogFooter>
          <Button
            type="submit"
            :disabled="saving || loading || !form.providerId || !domains.length || !changed"
          >
            {{
              saving
                ? t('common.saving')
                : reissues
                  ? t('certificates.saveReissue')
                  : t('common.save')
            }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
