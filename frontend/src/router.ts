import { createRouter, createWebHistory } from 'vue-router'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'certificates', component: () => import('@/views/CertificatesView.vue') },
    {
      path: '/dns-providers',
      name: 'dns-providers',
      component: () => import('@/views/DnsProvidersView.vue'),
    },
    {
      path: '/settings/secret-managers',
      name: 'secret-managers',
      component: () => import('@/views/SecretManagersView.vue'),
    },
  ],
})
