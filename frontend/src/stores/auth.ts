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

  /** Returns an error message, or null on success. ``codeRequired``: the password was correct. */
  async function login(
    username: string,
    password: string,
    code?: string,
  ): Promise<{ message: string; codeRequired?: boolean } | null> {
    const { data, error, response } = await api.POST('/api/auth/login', {
      body: { username, password, code },
    })
    if (error) {
      const message = errorMessage(error)
      if (message === 'two-factor code required') return { message: '', codeRequired: true }
      if (message === 'invalid two-factor code') {
        return { message: t('login.invalidCode'), codeRequired: true }
      }
      if (response.status === 401) return { message: t('login.invalid') }
      if (response.status === 429) return { message: t('login.throttled') }
      return { message }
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
