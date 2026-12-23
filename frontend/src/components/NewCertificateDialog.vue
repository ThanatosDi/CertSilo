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
import { accountBody, emptyAccountForm, serverLabel } from '@/lib/acme'
import { api, errorMessage, type Schemas } from '@/lib/api'

const emit = defineEmits<{ created: [] }>()

const NEW_ACCOUNT = 'new'

const KEY_TYPES: { value: Schemas['CertificateCreate']['key_type']; label: string }[] = [
  { value: 'EC384', label: 'EC P-384（預設）' },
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
    error.value = '無法連線到伺服器'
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
    error.value = `ACME 帳號：${errorMessage(err)}`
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
    error.value = '無法連線到伺服器'
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogTrigger as-child>
      <Button>新增</Button>
    </DialogTrigger>
    <DialogContent class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl">
      <DialogHeader>
        <DialogTitle>新增憑證</DialogTitle>
        <DialogDescription>
          在背景以 DNS-01 驗證網域，通常需要數分鐘。「測試簽發」用 Let's Encrypt
          測試環境跑完整流程但不產生憑證，通過後再正式簽發。
        </DialogDescription>
      </DialogHeader>
      <form class="space-y-4" @submit.prevent="create">
        <div class="space-y-2">
          <Label for="cert-domains">網域</Label>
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
            每行一個，全部放在同一張憑證。<code>*.example.com</code> 不包含
            <code>example.com</code>，需要時兩個都填。
          </p>
        </div>

        <div class="grid grid-cols-2 gap-4">
          <div class="space-y-2">
            <Label for="cert-name">名稱（選填）</Label>
            <Input id="cert-name" v-model="form.name" :placeholder="defaultName || '預設為第一個網域'" />
          </div>
          <div class="space-y-2">
            <Label for="cert-key-type">金鑰類型</Label>
            <Select v-model="form.key_type">
              <SelectTrigger id="cert-key-type" class="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem v-for="k in KEY_TYPES" :key="k.value" :value="k.value">
                  {{ k.label }}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div class="space-y-2">
          <Label for="cert-dns">DNS Provider</Label>
          <p v-if="!loading && !dnsProviders.length" class="text-sm text-muted-foreground">
            尚未設定。請先到
            <RouterLink class="underline" to="/dns-providers">DNS Providers</RouterLink> 新增。
          </p>
          <Select v-else v-model="form.dns_provider_id">
            <SelectTrigger id="cert-dns" class="w-full">
              <SelectValue placeholder="選擇管理這些網域的 DNS Provider" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem v-for="p in dnsProviders" :key="p.id" :value="p.id">
                {{ p.name }}（{{ p.lego_provider }}）
              </SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div class="space-y-2">
          <Label for="cert-account">ACME 帳號</Label>
          <Select v-model="form.account_id">
            <SelectTrigger id="cert-account" class="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem v-for="a in accounts" :key="a.id" :value="a.id">
                {{ a.email }} · {{ serverLabel(a.server) }}
              </SelectItem>
              <SelectItem :value="NEW_ACCOUNT">新增帳號…</SelectItem>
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
            {{ saving && dryRun ? '建立中…' : '建立並測試簽發' }}
          </Button>
          <Button
            type="submit"
            :disabled="saving || loading || !form.dns_provider_id"
            @click="dryRun = false"
          >
            {{ saving && !dryRun ? '建立中…' : '建立並正式簽發' }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
