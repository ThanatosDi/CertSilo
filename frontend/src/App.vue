<script setup lang="ts">
import { GlobeIcon, KeyRoundIcon, ShieldCheckIcon } from '@lucide/vue'

const nav = [
  { to: '/', label: '憑證', icon: ShieldCheckIcon },
  { to: '/dns-providers', label: 'DNS Providers', icon: GlobeIcon },
  { to: '/settings/secret-managers', label: 'Secret Managers', icon: KeyRoundIcon },
]
</script>

<template>
  <div class="flex min-h-screen bg-background text-foreground">
    <aside class="w-60 shrink-0 border-r bg-sidebar p-4">
      <div class="mb-6 px-2 text-lg font-semibold">CertSilo</div>
      <nav class="flex flex-col gap-1">
        <RouterLink
          v-for="item in nav"
          :key="item.to"
          :to="item.to"
          class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
          exact-active-class="bg-sidebar-accent text-sidebar-accent-foreground font-medium"
        >
          <component :is="item.icon" class="size-4" />
          {{ item.label }}
        </RouterLink>
      </nav>
    </aside>
    <main class="flex-1 p-8">
      <RouterView />
    </main>
  </div>
</template>
