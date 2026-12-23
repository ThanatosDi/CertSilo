import type { Schemas } from './api'

export const CUSTOM_SERVER = 'custom'

/** lego --server shortcodes. */
export const SERVERS = [
  { value: 'letsencrypt', label: "Let's Encrypt" },
  { value: 'letsencrypt-staging', label: "Let's Encrypt（測試用，瀏覽器不信任）" },
  { value: 'zerossl', label: 'ZeroSSL' },
  { value: 'googletrust', label: 'Google Trust Services' },
  { value: 'sslcomecc', label: 'SSL.com（ECC）' },
  { value: 'sslcomrsa', label: 'SSL.com（RSA）' },
  { value: 'sectigo', label: 'Sectigo' },
  { value: 'digicert', label: 'DigiCert' },
  { value: 'globalsign', label: 'GlobalSign' },
  { value: 'actalis', label: 'Actalis' },
  { value: CUSTOM_SERVER, label: '自訂 ACME directory URL' },
]

export function serverLabel(server: string) {
  return SERVERS.find((s) => s.value === server)?.label ?? server
}

export const emptyAccountForm = () => ({
  email: '',
  server: 'letsencrypt',
  server_url: '',
  eab_kid: '',
  eab_hmac: '',
})
export type AccountForm = ReturnType<typeof emptyAccountForm>

/** Let's Encrypt has no External Account Binding; its fields are hidden. */
export function usesEab(server: string) {
  return !server.startsWith('letsencrypt')
}

export function accountBody(form: AccountForm): Schemas['AcmeAccountCreate'] {
  const eab = usesEab(form.server)
  return {
    email: form.email.trim(),
    server: form.server === CUSTOM_SERVER ? form.server_url.trim() : form.server,
    // Not sent when hidden, e.g. filled in before switching to Let's Encrypt.
    eab_kid: (eab && form.eab_kid.trim()) || null,
    eab_hmac: (eab && form.eab_hmac.trim()) || null,
  }
}
