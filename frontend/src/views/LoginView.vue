<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { safeRedirect } from '@/router'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const username = ref('')
const password = ref('')
const error = ref('')
const busy = ref(false)

async function submit() {
  busy.value = true
  error.value = ''
  const message = await auth.login(username.value, password.value)
  busy.value = false
  if (message) {
    error.value = message
    password.value = ''
    return
  }
  await router.replace(safeRedirect(route.query.redirect))
}
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-background p-4">
    <Card class="w-full max-w-sm">
      <CardHeader>
        <CardTitle class="text-xl">CertSilo</CardTitle>
        <CardDescription>{{ t('login.description') }}</CardDescription>
      </CardHeader>
      <CardContent>
        <form class="space-y-4" @submit.prevent="submit">
          <div class="space-y-2">
            <Label for="username">{{ t('login.username') }}</Label>
            <Input id="username" v-model="username" autocomplete="username" required autofocus />
          </div>
          <div class="space-y-2">
            <Label for="password">{{ t('login.password') }}</Label>
            <Input
              id="password"
              v-model="password"
              type="password"
              autocomplete="current-password"
              required
            />
          </div>
          <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>
          <Button type="submit" class="w-full" :disabled="busy">
            {{ busy ? t('login.submitting') : t('login.submit') }}
          </Button>
        </form>
        <p class="mt-6 text-xs text-muted-foreground">
          <i18n-t keypath="login.noAccount" scope="global">
            <template #command>
              <code class="font-mono"
                >certsilo user create &lt;{{ t('login.usernameArgument') }}&gt;</code
              >
            </template>
          </i18n-t>
        </p>
      </CardContent>
    </Card>
  </div>
</template>
