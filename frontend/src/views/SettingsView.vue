<script setup lang="ts">
import { computed } from 'vue'

import { t } from '@/i18n'

const tabs = computed(() => [
  { to: '/settings/general', label: t('settings.general') },
  { to: '/settings/secret-managers', label: t('settings.secretManagers') },
  { to: '/settings/notifications', label: t('settings.notifications') },
  { to: '/settings/audit-logs', label: t('settings.auditLog') },
  { to: '/settings/system', label: t('settings.system') },
])
</script>

<template>
  <div class="space-y-6">
    <h1 class="text-2xl font-semibold">{{ t('nav.settings') }}</h1>
    <nav :aria-label="t('nav.settings')" class="flex gap-4 border-b">
      <RouterLink
        v-for="tab in tabs"
        :key="tab.to"
        :to="tab.to"
        class="-mb-px border-b-2 border-transparent px-1 pb-2 text-sm text-muted-foreground hover:text-foreground"
        active-class="border-primary! font-medium text-foreground!"
      >
        {{ tab.label }}
      </RouterLink>
    </nav>
    <RouterView />
  </div>
</template>
