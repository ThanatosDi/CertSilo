<script setup lang="ts">
import { PencilIcon, TrashIcon } from '@lucide/vue'
import { onMounted, onUnmounted, ref } from 'vue'

import ConfirmDeleteDialog from '@/components/ConfirmDeleteDialog.vue'
import EditCertificateDialog from '@/components/EditCertificateDialog.vue'
import NewCertificateDialog from '@/components/NewCertificateDialog.vue'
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
import { api, errorMessage, type Schemas } from '@/lib/api'

const certificates = ref<Schemas['CertificateOut'][]>([])

const statusVariant = {
  draft: 'outline',
  valid: 'secondary',
  pending: 'outline',
  failed: 'destructive',
} as const

const statusLabel: Record<string, string> = {
  draft: '未簽發',
  pending: '簽發中',
  valid: '有效',
  failed: '失敗',
}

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

function edit(cert: Schemas['CertificateOut']) {
  target.value = cert
  editOpen.value = true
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

function formatDate(value: string | null | undefined) {
  return value ? new Date(value).toLocaleString() : '—'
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
        <h1 class="text-2xl font-semibold">憑證</h1>
        <p class="text-sm text-muted-foreground">Celery Beat 每日掃描即將到期的憑證並自動續期。</p>
      </div>
      <NewCertificateDialog @created="load" />
    </div>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>名稱</TableHead>
          <TableHead>網域</TableHead>
          <TableHead>狀態</TableHead>
          <TableHead>到期</TableHead>
          <TableHead class="text-right">操作</TableHead>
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
              {{ statusLabel[c.status] ?? c.status }}
            </Badge>
            <p
              v-if="c.last_error"
              class="mt-1 line-clamp-3 max-w-sm text-xs break-words whitespace-normal text-destructive"
              :title="c.last_error"
            >
              {{ c.last_error }}
            </p>
            <p v-if="!c.dns_provider_id" class="mt-1 text-xs text-destructive">
              無法續期：DNS Provider 已刪除，請編輯憑證改選一個
            </p>
            <div v-if="c.dry_run_status" class="mt-1 max-w-sm text-xs whitespace-normal">
              <span v-if="c.dry_run_status === 'pending'" class="text-muted-foreground">
                測試簽發中…
              </span>
              <span v-else-if="c.dry_run_status === 'passed'" class="text-muted-foreground">
                ✓ 測試通過（{{ formatDate(c.dry_run_at) }}）
              </span>
              <p
                v-else
                class="line-clamp-3 break-words text-destructive"
                :title="c.dry_run_error ?? ''"
              >
                測試失敗（{{ formatDate(c.dry_run_at) }}）：{{ c.dry_run_error }}
              </p>
            </div>
          </TableCell>
          <TableCell>{{ formatDate(c.not_after) }}</TableCell>
          <TableCell class="space-x-2 text-right">
            <Button
              size="sm"
              variant="outline"
              title="用 Let's Encrypt 測試環境跑一次，不影響現有憑證"
              :disabled="!c.dns_provider_id || isRunning(c)"
              @click="dryRun(c.id)"
            >
              測試簽發
            </Button>
            <Button
              size="sm"
              :variant="c.status === 'draft' ? 'default' : 'outline'"
              :disabled="!c.dns_provider_id || isRunning(c)"
              @click="renew(c.id)"
            >
              {{ c.status === 'draft' ? '正式簽發' : '立即續期' }}
            </Button>
            <Button
              size="icon-sm"
              variant="ghost"
              title="編輯"
              :aria-label="`編輯 ${c.name}`"
              @click="edit(c)"
            >
              <PencilIcon />
            </Button>
            <Button
              size="icon-sm"
              variant="ghost"
              title="刪除"
              class="text-destructive hover:text-destructive"
              :aria-label="`刪除 ${c.name}`"
              @click="askRemove(c)"
            >
              <TrashIcon />
            </Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!certificates.length">
          <TableCell colspan="5" class="text-center text-muted-foreground">尚無憑證</TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <EditCertificateDialog v-model:open="editOpen" :certificate="target" @saved="load" />
    <ConfirmDeleteDialog
      v-model:open="deleteOpen"
      :title="`刪除憑證「${target?.name}」？`"
      description="會刪除 CertSilo 內的憑證與私鑰，並停止自動續期，無法復原。"
      :action="remove"
    >
      <p v-if="target?.not_after" class="text-muted-foreground">
        憑證不會被撤銷：已部署到其他主機的副本在 {{ formatDate(target.not_after) }} 前仍然有效。
      </p>
    </ConfirmDeleteDialog>
  </div>
</template>
