import createClient from 'openapi-fetch'

import { t } from '@/i18n'

import type { components, paths } from './api-schema'

// Types are generated from the backend: `pnpm gen:api` (backend must be running).
// Auth is an HttpOnly session cookie, sent automatically (same origin).
export const api = createClient<paths>({ baseUrl: '/' })

export type Schemas = components['schemas']

let unauthorizedHandler: (() => void) | null = null

/** Called when any API call (other than login / me) returns 401, e.g. the session expired. */
export function onUnauthorized(handler: () => void) {
  unauthorizedHandler = handler
}

const AUTH_PROBES = new Set(['/api/auth/login', '/api/auth/me', '/api/auth/passkeys/login'])

api.use({
  onResponse({ response, schemaPath }) {
    if (response.status === 401 && !AUTH_PROBES.has(schemaPath)) unauthorizedHandler?.()
  },
})

/** Turn a FastAPI error body into a readable message. */
export function errorMessage(error: unknown): string {
  const detail = (error as { detail?: unknown })?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail.map((d) => `${(d.loc ?? []).slice(1).join('.')}: ${d.msg}`).join('; ')
  }
  return t('common.requestFailed')
}
