import type { Schemas } from './api'

export type KeyType = Schemas['CertificateCreate']['key_type']

export const KEY_TYPES: { value: KeyType; label: string }[] = [
  { value: 'EC384', label: 'EC P-384' },
  { value: 'EC256', label: 'EC P-256' },
  { value: 'RSA2048', label: 'RSA 2048' },
  { value: 'RSA3072', label: 'RSA 3072' },
  { value: 'RSA4096', label: 'RSA 4096' },
]

/** Splits at whitespace and commas; lowercase and without duplicates, as the API stores them. */
export function parseDomains(text: string) {
  return [...new Set(text.toLowerCase().split(/[\s,]+/).filter(Boolean))]
}
