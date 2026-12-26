import {
  startAuthentication,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser'
import { defineStore } from 'pinia'
import { ref } from 'vue'

import { t } from '@/i18n'
import { api, errorMessage, type Schemas } from '@/lib/api'

export type Role = Schemas['Role']
/** Each one may do everything that the ones after it may. */
export const ROLES: Role[] = ['admin', 'operator', 'viewer']

export const useAuthStore = defineStore('auth', () => {
  const user = ref<Schemas['UserOut'] | null>(null)
  // Whether /api/auth/me has been asked once since the page loaded.
  const checked = ref(false)

  /** Whether to show something. The API decides again for every request. */
  function can(role: Role) {
    return !!user.value && ROLES.indexOf(user.value.role) <= ROLES.indexOf(role)
  }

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

  /** Returns an error message, or null on success. Throws if the browser prompt is cancelled. */
  async function loginWithPasskey(): Promise<string | null> {
    const options = await api.POST('/api/auth/passkeys/login/options')
    if (!options.data) return errorMessage(options.error)
    const credential = await startAuthentication({
      optionsJSON: options.data as unknown as PublicKeyCredentialRequestOptionsJSON,
    })
    const { data, response } = await api.POST('/api/auth/passkeys/login', {
      body: { credential: { ...credential } },
    })
    if (!data) return response.status === 429 ? t('login.throttled') : t('login.invalidPasskey')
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

  return { user, checked, can, fetchMe, login, loginWithPasskey, logout, clear }
})
