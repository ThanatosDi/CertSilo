<script setup lang="ts">
import { onMounted, ref } from 'vue'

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
import { api, type Schemas } from '@/lib/api'

const certificates = ref<Schemas['CertificateOut'][]>([])

const statusVariant = {
  valid: 'secondary',
  pending: 'outline',
  failed: 'destructive',
} as const

async function load() {
  certificates.value = (await api.GET('/api/certificates')).data ?? []
}

async function renew(id: string) {
  await api.POST('/api/certificates/{cert_id}/renew', { params: { path: { cert_id: id } } })
  await load()
}

function formatDate(value: string | null | undefined) {
  return value ? new Date(value).toLocaleString() : '—'
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div>
      <h1 class="text-2xl font-semibold">憑證</h1>
      <p class="text-sm text-muted-foreground">Celery Beat 每日掃描即將到期的憑證並自動續期。</p>
      <!-- TODO: 新增憑證表單（ACME account + DNS provider + domains） -->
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
              {{ c.status }}
            </Badge>
          </TableCell>
          <TableCell>{{ formatDate(c.not_after) }}</TableCell>
          <TableCell class="text-right">
            <Button size="sm" variant="outline" @click="renew(c.id)">立即續期</Button>
          </TableCell>
        </TableRow>
        <TableRow v-if="!certificates.length">
          <TableCell colspan="5" class="text-center text-muted-foreground">尚無憑證</TableCell>
        </TableRow>
      </TableBody>
    </Table>
  </div>
</template>
