<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import AcmeAccountFields from '@/components/AcmeAccountFields.vue'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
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
import { accountBody, emptyAccountForm, serverLabel } from '@/lib/acme'
import { api, errorMessage, type Schemas } from '@/lib/api'

const emit = defineEmits<{ created: [] }>()

const NEW_ACCOUNT = 'new'

const KEY_TYPES: { value: Schemas['CertificateCreate']['key_type']; label: string }[] = [
  { value: 'EC384', label: 'EC P-384' },
  { value: 'EC256', label: 'EC P-256' },
  { value: 'RSA2048', label: 'RSA 2048' },
  { value: 'RSA3072', label: 'RSA 3072' },
  { value: 'RSA4096', label: 'RSA 4096' },
]

const open = ref(false)
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const accounts = ref<Schemas['AcmeAccountOut'][]>([])
const dnsProviders = ref<Schemas['DnsProviderOut'][]>([])

const emptyForm = () => ({
  domains: '',
  name: '',
  dns_provider_id: '',
  key_type: 'EC384' as Schemas['CertificateCreate']['key_type'],
  account_id: NEW_ACCOUNT,
  account: emptyAccountForm(),
})
const form = ref(emptyForm())

const domains = computed(() => form.value.domains.split(/[\s,]+/).filter(Boolean))
const defaultName = computed(() => (domains.value[0] ?? '').replace(/^\*\./, '').toLowerCase())
const isNewAccount = computed(() => form.value.account_id === NEW_ACCOUNT)

watch(open, async (isOpen) => {
  if (!isOpen) return
  form.value = emptyForm()
  error.value = ''
  loading.value = true
  try {
    const [a, d] = await Promise.all([api.GET('/api/acme-accounts'), api.GET('/api/dns-providers')])
    if (!a.data || !d.data) {
      error.value = errorMessage(a.error ?? d.error)
      return
    }
    accounts.value = a.data
    dnsProviders.value = d.data
    form.value.account_id = a.data[0]?.id ?? NEW_ACCOUNT
    if (d.data.length === 1) form.value.dns_provider_id = d.data[0]!.id
  } catch {
    error.value = t('common.offline')
  } finally {
    loading.value = false
  }
})

/** Creates the account; false if it failed. */
async function createAccount(): Promise<boolean> {
  const f = form.value
  const { data, error: err } = await api.POST('/api/acme-accounts', {
    body: accountBody(f.account),
  })
  if (!data) {
    error.value = t('certificates.accountError', { error: errorMessage(err) })
    return false
  }
  // Select it, so a retry after a certificate error does not create a second account.
  accounts.value.push(data)
  f.account_id = data.id
  f.account = emptyAccountForm()
  return true
}

// Set by the clicked submit button (Enter clicks the first one: the dry run).
const dryRun = ref(true)

async function create() {
  error.value = ''
  saving.value = true
  try {
    if (isNewAccount.value && !(await createAccount())) return
    const { error: err } = await api.POST('/api/certificates', {
      body: {
        name: form.value.name.trim() || defaultName.value,
        domains: domains.value,
        key_type: form.value.key_type,
        acme_account_id: form.value.account_id,
        dns_provider_id: form.value.dns_provider_id,
        dry_run: dryRun.value,
      },
    })
    if (err) {
      error.value = errorMessage(err)
      return
    }
    open.value = false
    emit('created')
  } catch {
    error.value = t('common.offline')
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogTrigger as-child>
      <Button>{{ t('common.add') }}</Button>
    </DialogTrigger>
    <DialogContent class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl">
      <DialogHeader>
        <DialogTitle>{{ t('certificates.newTitle') }}</DialogTitle>
        <DialogDescription>
          {{ t('certificates.newDescription') }}
        </DialogDescription>
      </DialogHeader>
      <form class="space-y-4" @submit.prevent="create">
        <div class="space-y-2">
          <Label for="cert-domains">{{ t('certificates.domains') }}</Label>
          <Textarea
            id="cert-domains"
            v-model="form.domains"
            rows="3"
            required
            :placeholder="'example.com\n*.example.com'"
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

        <div class="grid grid-cols-2 gap-4">
          <div class="space-y-2">
            <Label for="cert-name">{{ t('certificates.nameOptional') }}</Label>
            <Input
              id="cert-name"
              v-model="form.name"
              :placeholder="defaultName || t('certificates.defaultName')"
            />
          </div>
          <div class="space-y-2">
            <Label for="cert-key-type">{{ t('certificates.keyType') }}</Label>
            <Select v-model="form.key_type">
              <SelectTrigger id="cert-key-type" class="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem v-for="k in KEY_TYPES" :key="k.value" :value="k.value">
                  {{
                    k.value === 'EC384' ? t('certificates.keyTypeDefault', { type: k.label }) : k.label
                  }}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div class="space-y-2">
          <Label for="cert-dns">DNS Provider</Label>
          <p v-if="!loading && !dnsProviders.length" class="text-sm text-muted-foreground">
            <i18n-t keypath="certificates.noProvider" scope="global">
              <template #link>
                <RouterLink class="underline" to="/dns-providers">
                  {{ t('nav.dnsProviders') }}
                </RouterLink>
              </template>
            </i18n-t>
          </p>
          <Select v-else v-model="form.dns_provider_id">
            <SelectTrigger id="cert-dns" class="w-full">
              <SelectValue :placeholder="t('certificates.selectProvider')" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem v-for="p in dnsProviders" :key="p.id" :value="p.id">
                {{ t('common.nameDetail', { name: p.name, detail: p.lego_provider }) }}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div class="space-y-2">
          <Label for="cert-account">{{ t('acme.account') }}</Label>
          <Select v-model="form.account_id">
            <SelectTrigger id="cert-account" class="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem v-for="a in accounts" :key="a.id" :value="a.id">
                {{ a.email }} · {{ serverLabel(a.server) }}
              </SelectItem>
              <SelectItem :value="NEW_ACCOUNT">{{ t('certificates.newAccount') }}</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div v-if="isNewAccount" class="rounded-lg border p-3">
          <AcmeAccountFields v-model="form.account" />
        </div>

        <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
        <DialogFooter>
          <Button
            type="submit"
            variant="outline"
            :disabled="saving || loading || !form.dns_provider_id"
            @click="dryRun = true"
          >
            {{
              saving && dryRun ? t('certificates.creating') : t('certificates.createDryRun')
            }}
          </Button>
          <Button
            type="submit"
            :disabled="saving || loading || !form.dns_provider_id"
            @click="dryRun = false"
          >
            {{
              saving && !dryRun ? t('certificates.creating') : t('certificates.createIssue')
            }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
