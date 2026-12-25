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
import { t, tOptional } from '@/i18n'
import { api, type Schemas } from '@/lib/api'
import { useSettingsStore } from '@/stores/settings'

const PAGE_SIZE = 50
const ALL = 'all'

const CATEGORIES = [
  'auth',
  'certificate',
  'acme_account',
  'dns_provider',
  'secret_manager',
  'notification_channel',
  'settings',
  'user',
] as const

const { formatDateTime } = useSettingsStore()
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
      <h2 class="text-lg font-semibold">{{ t('settings.auditLog') }}</h2>
      <p class="text-sm text-muted-foreground">
        {{ t('audit.description') }}
      </p>
    </div>

    <form class="flex flex-wrap items-end gap-3" @submit.prevent="applyFilters">
      <Select v-model="filters.action">
        <SelectTrigger class="w-48"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem :value="ALL">{{ t('audit.allActions') }}</SelectItem>
          <SelectItem v-for="c in CATEGORIES" :key="c" :value="`${c}.`">
            {{ t(`audit.categories.${c}`) }}
          </SelectItem>
        </SelectContent>
      </Select>
      <Select v-model="filters.result">
        <SelectTrigger class="w-36"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem :value="ALL">{{ t('audit.allResults') }}</SelectItem>
          <SelectItem value="ok">{{ t('common.success') }}</SelectItem>
          <SelectItem value="failed">{{ t('common.failed') }}</SelectItem>
        </SelectContent>
      </Select>
      <Input v-model="filters.actor" class="w-48" :placeholder="t('audit.actorPlaceholder')" />
      <span class="ml-auto text-sm text-muted-foreground">{{ t('audit.total', { count: total }) }}</span>
    </form>

    <Table>
      <TableHeader>
        <TableRow>
          <TableHead class="w-44">{{ t('audit.time') }}</TableHead>
          <TableHead>{{ t('audit.actor') }}</TableHead>
          <TableHead>{{ t('audit.action') }}</TableHead>
          <TableHead>{{ t('audit.result') }}</TableHead>
          <TableHead>{{ t('audit.detail') }}</TableHead>
          <TableHead>IP</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="row in items" :key="row.id">
          <TableCell class="whitespace-nowrap text-sm">{{ formatDateTime(row.created_at) }}</TableCell>
          <TableCell class="font-medium">{{ row.actor }}</TableCell>
          <TableCell>
            <span :title="row.action">{{ tOptional(`audit.actions.${row.action}`) ?? row.action }}</span>
          </TableCell>
          <TableCell>
            <Badge :variant="row.success ? 'secondary' : 'destructive'">
              {{ row.success ? t('common.success') : t('common.failed') }}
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
          <TableCell colspan="6" class="text-center text-muted-foreground">{{ t('audit.empty') }}</TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <div v-if="pageCount > 1" class="flex items-center justify-end gap-2">
      <Button size="sm" variant="outline" :disabled="page === 0" @click="page--">{{ t('audit.previous') }}</Button>
      <span class="text-sm text-muted-foreground">{{ page + 1 }} / {{ pageCount }}</span>
      <Button size="sm" variant="outline" :disabled="page + 1 >= pageCount" @click="page++">
        {{ t('audit.next') }}
      </Button>
    </div>
  </div>
</template>
