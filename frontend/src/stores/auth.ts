import { defineStore } from 'pinia'
import { ref } from 'vue'

import { t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'

export const useAuthStore = defineStore('auth', () => {
  const user = ref<Schemas['UserOut'] | null>(null)
  // Whether /api/auth/me has been asked once since the page loaded.
  const checked = ref(false)

  async function fetchMe() {
    const { data } = await api.GET('/api/auth/me')
    user.value = data ?? null
    checked.value = true
    return user.value
  }

  /** Returns an error message, or null on success. */
  async function login(username: string, password: string): Promise<string | null> {
    const { data, error, response } = await api.POST('/api/auth/login', {
      body: { username, password },
    })
    if (error) {
      if (response.status === 401) return t('login.invalid')
      if (response.status === 429) return t('login.throttled')
      return errorMessage(error)
    }
    user.value = data
    checked.value = true
    return null
  }

  async function logout() {
    await api.POST('/api/auth/logout')
    clear()
  }

  /** Forget the user locally (session expired or logged out). */
  function clear() {
    user.value = null
    checked.value = true
  }

  return { user, checked, fetchMe, login, logout, clear }
})
