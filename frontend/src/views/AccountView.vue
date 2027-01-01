<script setup lang="ts">
import ChangePasswordForm from '@/components/ChangePasswordForm.vue'
import PasskeySettings from '@/components/PasskeySettings.vue'
import TwoFactorSettings from '@/components/TwoFactorSettings.vue'
import { t } from '@/i18n'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
</script>

<template>
  <div class="max-w-2xl space-y-8">
    <div>
      <h1 class="text-2xl font-semibold">{{ t('nav.account') }}</h1>
      <p class="text-sm text-muted-foreground">
        {{ t('nav.signedInAs') }}<span class="font-medium text-foreground">{{ auth.user?.username }}</span>
      </p>
    </div>
    <ChangePasswordForm />
    <TwoFactorSettings class="border-t pt-8" />
    <PasskeySettings class="border-t pt-8" />
  </div>
</template>
