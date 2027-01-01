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
import { t, tOptional } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'

const components = ref<Schemas['SystemComponent'][]>([])
const loading = ref(true)
const error = ref('')

const VARIANTS = {
  ok: 'secondary',
  missing: 'outline',
  error: 'destructive',
} as const

async function load() {
  try {
    const { data, error: err } = await api.GET('/api/system')
    if (data) components.value = data.components
    else error.value = errorMessage(err)
  } catch {
    error.value = t('common.offline')
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="space-y-6">
    <div>
      <h2 class="text-lg font-semibold">{{ t('settings.system') }}</h2>
      <p class="text-sm text-muted-foreground">{{ t('system.description') }}</p>
    </div>

    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>

    <Table v-else>
      <TableHeader>
        <TableRow>
          <TableHead>{{ t('system.component') }}</TableHead>
          <TableHead>{{ t('system.version') }}</TableHead>
          <TableHead>{{ t('common.status') }}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="c in components" :key="c.id">
          <TableCell>
            <div class="font-medium">{{ c.name }}</div>
            <div class="text-xs text-muted-foreground">{{ tOptional(`system.notes.${c.id}`) }}</div>
          </TableCell>
          <TableCell class="font-mono" :class="{ 'text-muted-foreground': !c.version }">
            {{ c.version ?? (c.status === 'missing' ? 'N/A' : t('system.unreadable')) }}
          </TableCell>
          <TableCell>
            <Badge :variant="VARIANTS[c.status]">{{ t(`system.statuses.${c.status}`) }}</Badge>
          </TableCell>
        </TableRow>
        <TableRow v-if="loading">
          <TableCell colspan="3" class="text-center text-muted-foreground">{{ t('common.loading') }}</TableCell>
        </TableRow>
      </TableBody>
    </Table>
  </div>
</template>
