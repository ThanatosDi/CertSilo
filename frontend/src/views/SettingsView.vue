<script setup lang="ts">
const tabs = [
  { to: '/settings/secret-managers', label: 'Secret Managers' },
  { to: '/settings/notifications', label: '通知' },
  { to: '/settings/audit-logs', label: 'Audit log' },
  { to: '/settings/system', label: '系統總覽' },
]
</script>

<template>
  <div class="space-y-6">
    <h1 class="text-2xl font-semibold">系統設定</h1>
    <nav aria-label="系統設定" class="flex gap-4 border-b">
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
