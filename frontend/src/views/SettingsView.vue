<script setup lang="ts">
import { computed } from 'vue'

import { t } from '@/i18n'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()

const tabs = computed(() => [
  ...(auth.can('admin') ? adminTabs.value : []),
  { to: '/settings/system', label: t('settings.system') },
])
const adminTabs = computed(() => [
  { to: '/settings/general', label: t('settings.general') },
  { to: '/settings/users', label: t('settings.users') },
  { to: '/settings/secret-managers', label: t('settings.secretManagers') },
  { to: '/settings/notifications', label: t('settings.notifications') },
  { to: '/settings/audit-logs', label: t('settings.auditLog') },
])
</script>

<template>
  <!-- At least as high as the window, so that a page can fill the rest with `h-0 grow`. -->
  <div class="flex min-h-full flex-col gap-6">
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
