import { createRouter, createWebHistory } from 'vue-router'

import { onUnauthorized } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'
import { useSettingsStore } from '@/stores/settings'

declare module 'vue-router' {
  interface RouteMeta {
    /** Reachable without logging in. */
    public?: boolean
  }
}

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: () => import('@/views/LoginView.vue'),
      meta: { public: true },
    },
    { path: '/', name: 'certificates', component: () => import('@/views/CertificatesView.vue') },
    {
      path: '/dns-providers',
      name: 'dns-providers',
      component: () => import('@/views/DnsProvidersView.vue'),
    },
    {
      path: '/acme-accounts',
      name: 'acme-accounts',
      component: () => import('@/views/AcmeAccountsView.vue'),
    },
    {
      path: '/account/two-factor',
      name: 'two-factor',
      component: () => import('@/views/TwoFactorView.vue'),
    },
    {
      path: '/settings',
      component: () => import('@/views/SettingsView.vue'),
      redirect: { name: 'general-settings' },
      children: [
        {
          path: 'general',
          name: 'general-settings',
          component: () => import('@/views/GeneralSettingsView.vue'),
        },
        {
          path: 'secret-managers',
          name: 'secret-managers',
          component: () => import('@/views/SecretManagersView.vue'),
        },
        {
          path: 'notifications',
          name: 'notifications',
          component: () => import('@/views/NotificationsView.vue'),
        },
        {
          path: 'audit-logs',
          name: 'audit-logs',
          component: () => import('@/views/AuditLogView.vue'),
        },
        { path: 'system', name: 'system', component: () => import('@/views/SystemView.vue') },
      ],
    },
    // Former locations.
    { path: '/audit-logs', redirect: { name: 'audit-logs' } },
    { path: '/system', redirect: { name: 'system' } },
  ],
})

/** Only same-app paths, so ?redirect= cannot send the user to another site. */
export function safeRedirect(value: unknown): string {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//')
    ? value
    : '/'
}

router.beforeEach(async (to) => {
  const auth = useAuthStore()
  if (!auth.checked) await auth.fetchMe()

  if (to.meta.public) {
    // Already logged in: skip the login page.
    return to.name === 'login' && auth.user ? safeRedirect(to.query.redirect) : true
  }
  if (!auth.user) return { name: 'login', query: { redirect: to.fullPath } }
  // Before the first page is shown, so it does not change language or times afterwards.
  const settings = useSettingsStore()
  if (!settings.general) await settings.load()
  return true
})

// Session expired / revoked while the app is open: back to the login page.
onUnauthorized(() => {
  useAuthStore().clear()
  const current = router.currentRoute.value
  if (!current.meta.public) {
    router.push({ name: 'login', query: { redirect: current.fullPath } })
  }
})
