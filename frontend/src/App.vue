<script setup lang="ts">
import {
  GlobeIcon,
  LockKeyholeIcon,
  LogOutIcon,
  SettingsIcon,
  ShieldCheckIcon,
  UserRoundKeyIcon,
} from '@lucide/vue'
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import ChangePasswordDialog from '@/components/ChangePasswordDialog.vue'
import { useAuthStore } from '@/stores/auth'

const nav = [
  { to: '/', label: '憑證', icon: ShieldCheckIcon },
  { to: '/dns-providers', label: 'DNS Providers', icon: GlobeIcon },
  { to: '/acme-accounts', label: 'ACME 帳號', icon: UserRoundKeyIcon },
  { to: '/settings', label: '系統設定', icon: SettingsIcon },
]

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const passwordOpen = ref(false)

async function logout() {
  await auth.logout()
  await router.push({ name: 'login' })
}
</script>

<template>
  <RouterView v-if="route.meta.public" />
  <div v-else class="flex min-h-screen bg-background text-foreground">
    <aside class="flex w-60 shrink-0 flex-col border-r bg-sidebar p-4">
      <div class="mb-6 px-2 text-lg font-semibold">CertSilo</div>
      <nav class="flex flex-col gap-1">
        <RouterLink
          v-for="item in nav"
          :key="item.to"
          :to="item.to"
          class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
          active-class="bg-sidebar-accent text-sidebar-accent-foreground font-medium"
        >
          <component :is="item.icon" class="size-4" />
          {{ item.label }}
        </RouterLink>
      </nav>

      <div v-if="auth.user" class="mt-auto space-y-1 border-t pt-4">
        <div class="truncate px-2 pb-1 text-xs text-muted-foreground">
          已登入：<span class="font-medium text-foreground">{{ auth.user.username }}</span>
        </div>
        <button
          type="button"
          class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
          @click="passwordOpen = true"
        >
          <LockKeyholeIcon class="size-4" />
          變更密碼
        </button>
        <button
          type="button"
          class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
          @click="logout"
        >
          <LogOutIcon class="size-4" />
          登出
        </button>
      </div>
    </aside>
    <main class="flex-1 p-8">
      <RouterView />
    </main>
    <ChangePasswordDialog v-model:open="passwordOpen" />
  </div>
</template>
