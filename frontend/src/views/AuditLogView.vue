<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { api, type Schemas } from '@/lib/api'

const PAGE_SIZE = 50
const ALL = 'all'

const categories = [
  { value: ALL, label: '全部動作' },
  { value: 'auth.', label: '登入 / 帳號' },
  { value: 'certificate.', label: '憑證' },
  { value: 'acme_account.', label: 'ACME account' },
  { value: 'dns_provider.', label: 'DNS Provider' },
  { value: 'secret_manager.', label: 'Secret Manager' },
  { value: 'notification_channel.', label: '通知' },
  { value: 'user.', label: '使用者（CLI）' },
]

const actionLabels: Record<string, string> = {
  'auth.login': '登入',
  'auth.logout': '登出',
  'auth.password_change': '變更密碼',
  'certificate.create': '新增憑證',
  'certificate.update': '編輯憑證',
  'certificate.delete': '刪除憑證',
  'certificate.renew_request': '要求續期',
  'certificate.dry_run_request': '要求測試簽發',
  'certificate.dry_run': '測試簽發',
  'certificate.issue': '簽發 / 續期',
  'acme_account.create': '新增 ACME account',
  'acme_account.delete': '刪除 ACME 帳號',
  'dns_provider.create': '新增 DNS Provider',
  'dns_provider.update': '編輯 DNS Provider',
  'dns_provider.delete': '刪除 DNS Provider',
  'secret_manager.create': '新增 Secret Manager',
  'secret_manager.update': '修改 Secret Manager',
  'secret_manager.test': '測試 Secret Manager',
  'secret_manager.delete': '刪除 Secret Manager',
  'notification_channel.create': '新增通知管道',
  'notification_channel.update': '編輯通知管道',
  'notification_channel.test': '測試通知',
  'notification_channel.delete': '刪除通知管道',
  'audit.purge': '清理過期 Audit log',
  'user.create': '建立使用者',
  'user.set_password': '重設密碼',
  'user.disable': '停用使用者',
  'user.enable': '啟用使用者',
}

const items = ref<Schemas['AuditLogOut'][]>([])
const total = ref(0)
const page = ref(0)
const loading = ref(false)
const filters = ref({ action: ALL, result: ALL, actor: '' })

const pageCount = computed(() => Math.max(1, Math.ceil(total.value / PAGE_SIZE)))

async function load() {
  loading.value = true
  const { action, result, actor } = filters.value
  const { data } = await api.GET('/api/audit-logs', {
    params: {
      query: {
        limit: PAGE_SIZE,
        offset: page.value * PAGE_SIZE,
        action: action === ALL ? undefined : action,
        success: result === ALL ? undefined : result === 'ok',
        actor: actor.trim() || undefined,
      },
    },
  })
  items.value = data?.items ?? []
  total.value = data?.total ?? 0
  loading.value = false
}

function applyFilters() {
  page.value = 0
  load()
}

watch(() => [filters.value.action, filters.value.result], applyFilters)
watch(page, load)

function formatTime(value: string) {
  return new Date(value).toLocaleString()
}

function formatDetail(detail: Record<string, unknown>) {
  const entries = Object.entries(detail)
  if (!entries.length) return '—'
  return entries
    .map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`)
    .join(' · ')
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div>
      <h2 class="text-lg font-semibold">Audit log</h2>
      <p class="text-sm text-muted-foreground">
        登入、設定變更與憑證簽發的紀錄。不記錄任何密鑰或密碼內容。
      </p>
    </div>

    <form class="flex flex-wrap items-end gap-3" @submit.prevent="applyFilters">
      <Select v-model="filters.action">
        <SelectTrigger class="w-48"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem v-for="c in categories" :key="c.value" :value="c.value">
            {{ c.label }}
          </SelectItem>
        </SelectContent>
      </Select>
      <Select v-model="filters.result">
        <SelectTrigger class="w-32"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem :value="ALL">全部結果</SelectItem>
          <SelectItem value="ok">成功</SelectItem>
          <SelectItem value="failed">失敗</SelectItem>
        </SelectContent>
      </Select>
      <Input v-model="filters.actor" class="w-48" placeholder="操作者（Enter 套用）" />
      <span class="ml-auto text-sm text-muted-foreground">共 {{ total }} 筆</span>
    </form>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead class="w-44">時間</TableHead>
          <TableHead>操作者</TableHead>
          <TableHead>動作</TableHead>
          <TableHead>結果</TableHead>
          <TableHead>內容</TableHead>
          <TableHead>IP</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="row in items" :key="row.id">
          <TableCell class="whitespace-nowrap text-sm">{{ formatTime(row.created_at) }}</TableCell>
          <TableCell class="font-medium">{{ row.actor }}</TableCell>
          <TableCell>
            <span :title="row.action">{{ actionLabels[row.action] ?? row.action }}</span>
          </TableCell>
          <TableCell>
            <Badge :variant="row.success ? 'secondary' : 'destructive'">
              {{ row.success ? '成功' : '失敗' }}
            </Badge>
          </TableCell>
          <TableCell
            class="max-w-md truncate font-mono text-xs text-muted-foreground"
            :title="formatDetail(row.detail)"
          >
            {{ formatDetail(row.detail) }}
          </TableCell>
          <TableCell class="font-mono text-xs">{{ row.ip ?? '—' }}</TableCell>
        </TableRow>
        <TableRow v-if="!items.length && !loading">
          <TableCell colspan="6" class="text-center text-muted-foreground">沒有紀錄</TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <div v-if="pageCount > 1" class="flex items-center justify-end gap-2">
      <Button size="sm" variant="outline" :disabled="page === 0" @click="page--">上一頁</Button>
      <span class="text-sm text-muted-foreground">{{ page + 1 }} / {{ pageCount }}</span>
      <Button size="sm" variant="outline" :disabled="page + 1 >= pageCount" @click="page++">
        下一頁
      </Button>
    </div>
  </div>
</template>
