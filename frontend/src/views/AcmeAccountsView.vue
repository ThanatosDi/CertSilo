<script setup lang="ts">
import { onMounted, ref } from 'vue'

import AcmeAccountFields from '@/components/AcmeAccountFields.vue'
import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { t } from '@/i18n'
import { accountBody, emptyAccountForm, serverLabel } from '@/lib/acme'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const accounts = ref<Schemas['AcmeAccountOut'][]>([])
const certificates = ref<Schemas['CertificateOut'][]>([])
const loading = ref(true)
const loadError = ref('')

async function load() {
  loadError.value = ''
  try {
    const [a, c] = await Promise.all([api.GET('/api/acme-accounts'), api.GET('/api/certificates')])
    if (!a.data || !c.data) {
      loadError.value = errorMessage(a.error ?? c.error)
      return
    }
    accounts.value = a.data
    certificates.value = c.data
  } catch {
    loadError.value = t('common.offline')
  } finally {
    loading.value = false
  }
}

function usedBy(id: string) {
  return certificates.value.filter((c) => c.acme_account_id === id).map((c) => c.name)
}

const createOpen = ref(false)
const saving = ref(false)
const createError = ref('')
const form = ref(emptyAccountForm())

function openCreate() {
  form.value = emptyAccountForm()
  createError.value = ''
  createOpen.value = true
}

async function create() {
  createError.value = ''
  saving.value = true
  try {
    const { error } = await api.POST('/api/acme-accounts', { body: accountBody(form.value) })
    if (error) {
      createError.value = errorMessage(error)
      return
    }
    createOpen.value = false
    form.value = emptyAccountForm()
    await load()
  } catch {
    createError.value = t('common.offline')
  } finally {
    saving.value = false
  }
}

const deleteOpen = ref(false)
const target = ref<Schemas['AcmeAccountOut']>()

function askRemove(account: Schemas['AcmeAccountOut']) {
  target.value = account
  deleteOpen.value = true
}

async function remove() {
  const { error } = await api.DELETE('/api/acme-accounts/{account_id}', {
    params: { path: { account_id: target.value!.id } },
  })
  if (error) return errorMessage(error)
  await load()
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-semibold">{{ t('nav.acmeAccounts') }}</h1>
        <p class="text-sm text-muted-foreground">
          {{ t('acme.description') }}
        </p>
      </div>
      <Button v-if="auth.can('operator')" @click="openCreate">{{ t('common.add') }}</Button>
    </div>

    <p v-if="loadError" role="alert" class="text-sm text-destructive">{{ loadError }}</p>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Email</TableHead>
          <TableHead>{{ t('acme.ca') }}</TableHead>
          <TableHead>{{ t('acme.usedBy') }}</TableHead>
          <TableHead v-if="auth.can('operator')" class="text-right">{{ t('common.actions') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="a in accounts" :key="a.id">
          <TableCell class="font-medium">{{ a.email }}</TableCell>
          <TableCell class="break-all whitespace-normal">{{ serverLabel(a.server) }}</TableCell>
          <TableCell class="font-mono text-xs whitespace-normal">
            {{ usedBy(a.id).join(', ') || '—' }}
          </TableCell>
          <TableCell v-if="auth.can('operator')" class="text-right">
            <Button
              size="sm"
              variant="destructive"
              :disabled="usedBy(a.id).length > 0"
              @click="askRemove(a)"
            >
              {{ t('common.delete') }}
            </Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!accounts.length && !loadError">
          <TableCell colspan="4" class="text-center text-muted-foreground">
            {{ loading ? t('common.loading') : t('acme.empty') }}
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <Dialog v-model:open="createOpen">
      <DialogContent
        class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl"
        @pointer-down-outside.prevent
      >
        <DialogHeader>
          <DialogTitle>{{ t('acme.newTitle') }}</DialogTitle>
          <DialogDescription>{{ t('acme.newDescription') }}</DialogDescription>
        </DialogHeader>
        <form class="space-y-4" @submit.prevent="create">
          <AcmeAccountFields v-model="form" />
          <p v-if="createError" role="alert" class="text-sm text-destructive">{{ createError }}</p>
          <DialogFooter>
            <Button type="submit" :disabled="saving">{{ saving ? t('common.saving') : t('common.save') }}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>

    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="t('acme.deleteTitle', { email: target?.email })"
      :description="t('acme.deleteDescription')"
      :action="remove"
    />
  </div>
</template>
