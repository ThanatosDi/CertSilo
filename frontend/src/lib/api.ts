import createClient from 'openapi-fetch'

import type { components, paths } from './api-schema'

// Types are generated from the backend: `pnpm gen:api` (backend must be running).
export const api = createClient<paths>({ baseUrl: '/' })

export type Schemas = components['schemas']

/** Turn a FastAPI error body into a readable message. */
export function errorMessage(error: unknown): string {
  const detail = (error as { detail?: unknown })?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail.map((d) => `${(d.loc ?? []).slice(1).join('.')}: ${d.msg}`).join('; ')
  }
  return 'Request failed'
}
