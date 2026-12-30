<script setup lang="ts">
import { BanIcon, PencilIcon, TrashIcon } from '@lucide/vue'
import { onMounted, onUnmounted, ref } from 'vue'

import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import EditCertificateDialog from '@/components/EditCertificateDialog.vue'
import NewCertificateDialog from '@/components/NewCertificateDialog.vue'
import RevokeCertificateDialog from '@/components/RevokeCertificateDialog.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { t, tOptional } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'
import { useSettingsStore } from '@/stores/settings'

const auth = useAuthStore()
const { formatDateTime } = useSettingsStore()
const certificates = ref<Schemas['CertificateOut'][]>([])

const statusVariant = {
  draft: 'outline',
  valid: 'secondary',
  pending: 'outline',
  failed: 'destructive',
  revoked: 'outline',
} as const

function isRunning(c: Schemas['CertificateOut']) {
  return c.status === 'pending' || c.dry_run_status === 'pending'
}

const POLL_MS = 5000
let timer: ReturnType<typeof setTimeout> | undefined
let unmounted = false

async function load() {
  clearTimeout(timer)
  try {
    const { data } = await api.GET('/api/certificates')
    if (data) certificates.value = data
  } catch {
    // Network error: keep the current list; the next poll or reload tries again.
  }
  // Issuance runs in the background: refresh until nothing is pending.
  clearTimeout(timer)
  if (!unmounted && certificates.value.some(isRunning)) {
    timer = setTimeout(load, POLL_MS)
  }
}

async function renew(id: string) {
  const { error } = await api.POST('/api/certificates/{cert_id}/renew', {
    params: { path: { cert_id: id } },
  })
  if (error) alert(errorMessage(error))
  await load()
}

async function dryRun(id: string) {
  const { error } = await api.POST('/api/certificates/{cert_id}/dry-run', {
    params: { path: { cert_id: id } },
  })
  if (error) alert(errorMessage(error))
  await load()
}

const target = ref<Schemas['CertificateOut']>()
const editOpen = ref(false)
const deleteOpen = ref(false)
const revokeOpen = ref(false)

function edit(cert: Schemas['CertificateOut']) {
  target.value = cert
  editOpen.value = true
}

function askRevoke(cert: Schemas['CertificateOut']) {
  target.value = cert
  revokeOpen.value = true
}

function askRemove(cert: Schemas['CertificateOut']) {
  target.value = cert
  deleteOpen.value = true
}

async function remove() {
  const { error } = await api.DELETE('/api/certificates/{cert_id}', {
    params: { path: { cert_id: target.value!.id } },
  })
  if (error) return errorMessage(error)
  await load()
}

onMounted(load)
onUnmounted(() => {
  unmounted = true
  clearTimeout(timer)
})
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-semibold">{{ t('nav.certificates') }}</h1>
        <p class="text-sm text-muted-foreground">{{ t('certificates.description') }}</p>
      </div>
      <NewCertificateDialog v-if="auth.can('operator')" @created="load" />
    </div>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{{ t('common.name') }}</TableHead>
          <TableHead>{{ t('certificates.domains') }}</TableHead>
          <TableHead>{{ t('common.status') }}</TableHead>
          <TableHead>{{ t('certificates.expires') }}</TableHead>
          <TableHead>{{ t('nav.deploy') }}</TableHead>
          <TableHead v-if="auth.can('operator')" class="text-right">{{ t('common.actions') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="c in certificates" :key="c.id">
          <TableCell class="font-medium">{{ c.name }}</TableCell>
          <TableCell class="font-mono text-xs">{{ c.domains.join(', ') }}</TableCell>
          <TableCell>
            <Badge
              :variant="statusVariant[c.status as keyof typeof statusVariant] ?? 'outline'"
              :title="c.last_error ?? ''"
            >
              {{ tOptional(`certificates.statuses.${c.status}`) ?? c.status }}
            </Badge>
            <p
              v-if="c.last_error"
              class="mt-1 line-clamp-3 max-w-sm text-xs break-words whitespace-normal text-destructive"
              :title="c.last_error"
            >
              {{ c.last_error }}
            </p>
            <p
              v-if="!c.dns_provider_id"
              class="mt-1 max-w-sm text-xs whitespace-normal text-destructive"
            >
              {{ t('certificates.providerDeleted') }}
            </p>
            <div v-if="c.dry_run_status" class="mt-1 max-w-sm text-xs whitespace-normal">
              <span v-if="c.dry_run_status === 'pending'" class="text-muted-foreground">
                {{ t('certificates.dryRunPending') }}
              </span>
              <span v-else-if="c.dry_run_status === 'passed'" class="text-muted-foreground">
                {{ t('certificates.dryRunPassed', { time: formatDateTime(c.dry_run_at) }) }}
              </span>
              <p
                v-else
                class="line-clamp-3 break-words text-destructive"
                :title="c.dry_run_error ?? ''"
              >
                {{
                  t('certificates.dryRunFailed', {
                    time: formatDateTime(c.dry_run_at),
                    error: c.dry_run_error,
                  })
                }}
              </p>
            </div>
          </TableCell>
          <TableCell>{{ formatDateTime(c.not_after) }}</TableCell>
          <TableCell>
            {{
              c.deploy_total
                ? t('certificates.deployed', { current: c.deploy_current, total: c.deploy_total })
                : '—'
            }}
          </TableCell>
          <TableCell v-if="auth.can('operator')" class="space-x-2 text-right">
            <Button
              size="sm"
              variant="outline"
              :title="t('certificates.dryRunHint')"
              :disabled="!c.dns_provider_id || isRunning(c)"
              @click="dryRun(c.id)"
            >
              {{ t('certificates.dryRun') }}
            </Button>
            <Button
              size="sm"
              :variant="c.status === 'draft' || c.status === 'revoked' ? 'default' : 'outline'"
              :disabled="!c.dns_provider_id || isRunning(c)"
              @click="renew(c.id)"
            >
              {{
                c.status === 'draft'
                  ? t('certificates.issue')
                  : c.status === 'revoked'
                    ? t('certificates.reissue')
                    : t('certificates.renew')
              }}
            </Button>
            <Button
              size="icon-sm"
              variant="ghost"
              :title="t('common.edit')"
              :aria-label="t('common.editItem', { name: c.name })"
              @click="edit(c)"
            >
              <PencilIcon />
            </Button>
            <Button
              v-if="c.not_after"
              size="icon-sm"
              variant="ghost"
              :title="t('certificates.revoke')"
              :aria-label="t('certificates.revokeItem', { name: c.name })"
              :disabled="c.status === 'pending'"
              @click="askRevoke(c)"
            >
              <BanIcon />
            </Button>
            <Button
              size="icon-sm"
              variant="ghost"
              :title="t('common.delete')"
              class="text-destructive hover:text-destructive"
              :aria-label="t('common.deleteItem', { name: c.name })"
              @click="askRemove(c)"
            >
              <TrashIcon />
            </Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!certificates.length">
          <TableCell colspan="6" class="text-center text-muted-foreground">{{ t('certificates.empty') }}</TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <EditCertificateDialog v-model:open="editOpen" :certificate="target" @saved="load" />
    <RevokeCertificateDialog v-model:open="revokeOpen" :certificate="target" @revoked="load" />
    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="t('certificates.deleteTitle', { name: target?.name })"
      :description="t('certificates.deleteDescription')"
      :action="remove"
    >
      <p v-if="target?.not_after" class="text-muted-foreground">
        {{ t('certificates.notRevoked', { time: formatDateTime(target.not_after) }) }}
      </p>
    </ConfirmDeleteDialog>
  </div>
</template>
