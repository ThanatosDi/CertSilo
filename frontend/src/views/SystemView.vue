<script setup lang="ts">
import { onMounted, ref } from 'vue'

import { Badge } from '@/components/ui/badge'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { api, errorMessage, type Schemas } from '@/lib/api'

const components = ref<Schemas['SystemComponent'][]>([])
const loading = ref(true)
const error = ref('')

const NOTES: Record<string, string> = {
  python: 'API 與 worker 的執行環境',
  uv: 'Python 套件管理',
  lego: '簽發與續期憑證',
  apprise: '發送通知',
  pass_cli: '選用。不含在 image 內，需自行 mount 進容器',
  gcp_secret_manager: 'Python SDK：google-cloud-secret-manager',
  onepassword: 'Python SDK：onepassword-sdk',
  bitwarden: 'Python SDK：bitwarden-sdk',
}

const STATUS = {
  ok: { label: '正常', variant: 'secondary' },
  missing: { label: '未安裝', variant: 'outline' },
  error: { label: '無法執行', variant: 'destructive' },
} as const

async function load() {
  try {
    const { data, error: err } = await api.GET('/api/system')
    if (data) components.value = data.components
    else error.value = errorMessage(err)
  } catch {
    error.value = '無法連線到伺服器'
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div>
      <h2 class="text-lg font-semibold">系統總覽</h2>
      <p class="text-sm text-muted-foreground">目前容器內執行環境與外部工具的版本。</p>
    </div>

    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>

    <Table v-else>
      <TableHeader>
        <TableRow>
          <TableHead>元件</TableHead>
          <TableHead>版本</TableHead>
          <TableHead>狀態</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="c in components" :key="c.id">
          <TableCell>
            <div class="font-medium">{{ c.name }}</div>
            <div class="text-xs text-muted-foreground">{{ NOTES[c.id] }}</div>
          </TableCell>
          <TableCell class="font-mono" :class="{ 'text-muted-foreground': !c.version }">
            {{ c.version ?? (c.status === 'missing' ? 'N/A' : '無法讀取') }}
          </TableCell>
          <TableCell>
            <Badge :variant="STATUS[c.status].variant">{{ STATUS[c.status].label }}</Badge>
          </TableCell>
        </TableRow>
        <TableRow v-if="loading">
          <TableCell colspan="3" class="text-center text-muted-foreground">載入中…</TableCell>
        </TableRow>
      </TableBody>
    </Table>
  </div>
</template>
