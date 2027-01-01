import { t } from '@/i18n'

/** A readable message for what ``startRegistration`` / ``startAuthentication`` threw. */
export function passkeyError(error: unknown): string {
  if (!(error instanceof Error)) return t('passkey.failed')
  switch (error.name) {
    // Also when there is no passkey: browsers do not tell these apart, for privacy.
    case 'NotAllowedError':
    case 'AbortError':
      return t('passkey.cancelled')
    case 'InvalidStateError':
      return t('passkey.alreadyAdded')
    case 'TypeError': // fetch
      return t('common.offline')
    default:
      return t('passkey.failed')
  }
}
