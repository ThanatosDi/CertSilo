<script setup lang="ts">
import { ChevronLeftIcon, ChevronRightIcon } from '@lucide/vue'
import { onMounted, ref, useTemplateRef, watch } from 'vue'

import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import {
  Pagination,
  PaginationContent,
  PaginationEllipsis,
  PaginationItem,
  PaginationNext,
  PaginationPrevious,
} from '@/components/ui/pagination'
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
  'deploy_token',
  'deploy_target',
  'settings',
  'user',
] as const

const { formatDateTime } = useSettingsStore()
const items = ref<Schemas['AuditLogOut'][]>([])
const total = ref(0)
const page = ref(1)
const loading = ref(false)
const table = useTemplateRef('table')
const filters = ref({ action: ALL, result: ALL, actor: '' })

let latest = 0

async function load() {
  const request = ++latest
  loading.value = true
  const { action, result, actor } = filters.value
  const { data } = await api.GET('/api/audit-logs', {
    params: {
      query: {
        limit: PAGE_SIZE,
        offset: (page.value - 1) * PAGE_SIZE,
        action: action === ALL ? undefined : action,
        success: result === ALL ? undefined : result === 'ok',
        actor: actor.trim() || undefined,
      },
    },
  })
  if (request !== latest) return // another page or filter was chosen meanwhile
  items.value = data?.items ?? []
  total.value = data?.total ?? 0
  loading.value = false
  table.value?.$el.scrollTo({ top: 0 })
}

function actionName(action: string) {
  // ``auth.login.password_ok`` cannot be below ``auth.login``, which is a text itself.
  const [group, ...rest] = action.split('.')
  return tOptional(`audit.actions.${group}.${rest.join('_')}`) ?? action
}

function applyFilters() {
  if (page.value === 1) load()
  else page.value = 1 // loads it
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
  <div class="flex h-0 min-h-96 grow flex-col gap-6">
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

    <Table
      ref="table"
      container-class="min-h-0 flex-1 overflow-auto rounded-lg border"
      tabindex="0"
      role="region"
      :aria-label="t('settings.auditLog')"
    >
      <TableHeader class="sticky top-0 z-10 bg-background shadow-[inset_0_-1px_0_var(--border)]">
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
            <span :title="row.action">{{ actionName(row.action) }}</span>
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

    <Pagination
      v-model:page="page"
      v-slot="{ page: current }"
      :total="total"
      :items-per-page="PAGE_SIZE"
      show-edges
      :aria-label="t('audit.pages')"
      class="justify-end"
    >
      <PaginationContent v-slot="{ items: pages }">
        <PaginationPrevious :aria-label="t('audit.previous')">
          <ChevronLeftIcon />
          {{ t('audit.previous') }}
        </PaginationPrevious>
        <template v-for="(p, i) in pages" :key="i">
          <PaginationItem
            v-if="p.type === 'page'"
            :value="p.value"
            :is-active="p.value === current"
            :aria-label="t('audit.page', { page: p.value })"
          >
            {{ p.value }}
          </PaginationItem>
          <PaginationEllipsis v-else aria-hidden="true" />
        </template>
        <PaginationNext :aria-label="t('audit.next')">
          {{ t('audit.next') }}
          <ChevronRightIcon />
        </PaginationNext>
      </PaginationContent>
    </Pagination>
  </div>
</template>
