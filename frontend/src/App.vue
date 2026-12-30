<script setup lang="ts">
import {
  CircleUserRoundIcon,
  GlobeIcon,
  LogOutIcon,
  ServerIcon,
  SettingsIcon,
  ShieldCheckIcon,
  UserRoundKeyIcon,
} from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { t } from '@/i18n'
import { api } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()

const nav = computed(() => [
  { to: '/', label: t('nav.certificates'), icon: ShieldCheckIcon },
  { to: '/dns-providers', label: t('nav.dnsProviders'), icon: GlobeIcon },
  { to: '/acme-accounts', label: t('nav.acmeAccounts'), icon: UserRoundKeyIcon },
  ...(auth.can('admin') ? [{ to: '/deploy', label: t('nav.deploy'), icon: ServerIcon }] : []),
  { to: '/settings', label: t('nav.settings'), icon: SettingsIcon },
])

const route = useRoute()
const router = useRouter()

const version = ref<string | null>(null)
watch(
  () => !!auth.user,
  async (signedIn) => {
    if (!signedIn || version.value) return
    const { data } = await api.GET('/api/system/version')
    version.value = data?.version ?? null
  },
  { immediate: true },
)

async function logout() {
  await auth.logout()
  await router.push({ name: 'login' })
}
</script>

<template>
  <RouterView v-if="route.meta.public" />
  <div v-else class="flex h-dvh bg-background text-foreground">
    <aside class="flex w-60 shrink-0 flex-col overflow-y-auto border-r bg-sidebar p-4">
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

      <div
        v-if="version"
        class="mt-auto truncate px-2 pt-4 pb-2 text-center text-xs text-muted-foreground"
        :title="version"
      >
        {{ version }}
      </div>
      <div v-if="auth.user" class="space-y-1 border-t pt-4" :class="{ 'mt-auto': !version }">
        <div class="truncate px-2 pb-1 text-xs text-muted-foreground">
          {{ t('nav.signedInAs') }}<span class="font-medium text-foreground">{{ auth.user.username }}</span>
        </div>
        <RouterLink
          to="/account"
          class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
          active-class="bg-sidebar-accent text-sidebar-accent-foreground font-medium"
        >
          <CircleUserRoundIcon class="size-4" />
          {{ t('nav.account') }}
        </RouterLink>
        <button
          type="button"
          class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
          @click="logout"
        >
          <LogOutIcon class="size-4" />
          {{ t('nav.logout') }}
        </button>
      </div>
    </aside>
    <main class="min-w-0 flex-1 overflow-y-auto p-8">
      <RouterView />
    </main>
  </div>
</template>
