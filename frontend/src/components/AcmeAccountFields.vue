<script setup lang="ts">
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { t } from '@/i18n'
import { type AccountForm, CUSTOM_SERVER, SERVERS, usesEab } from '@/lib/acme'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()

/** Edited in place. */
const form = defineModel<AccountForm>({ required: true })
</script>

<template>
  <div class="space-y-4">
    <div class="grid grid-cols-2 gap-4">
      <div class="space-y-2">
        <Label for="acme-email">Email</Label>
        <Input id="acme-email" v-model="form.email" type="email" required />
      </div>
      <div class="space-y-2">
        <Label for="acme-server">{{ t('acme.ca') }}</Label>
        <Select v-model="form.server">
          <SelectTrigger id="acme-server" class="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem v-for="s in SERVERS" :key="s.value" :value="s.value">
              {{ s.label }}
            </SelectItem>
            <SelectItem v-if="auth.can('admin')" :value="CUSTOM_SERVER">
              {{ t('acme.customServer') }}
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
    </div>
    <div v-if="form.server === CUSTOM_SERVER" class="space-y-2">
      <Label for="acme-url">ACME directory URL</Label>
      <Input
        id="acme-url"
        v-model="form.server_url"
        type="url"
        placeholder="https://ca.example.com/acme/directory"
        required
      />
    </div>
    <div v-if="usesEab(form.server)" class="space-y-2">
      <div class="grid grid-cols-2 gap-4">
        <div class="space-y-2">
          <Label for="acme-kid">EAB Key ID</Label>
          <Input
            id="acme-kid"
            v-model="form.eab_kid"
            autocomplete="off"
            :required="!!form.eab_hmac"
          />
        </div>
        <div class="space-y-2">
          <Label for="acme-hmac">EAB HMAC key</Label>
          <Input
            id="acme-hmac"
            v-model="form.eab_hmac"
            type="password"
            autocomplete="off"
            :required="!!form.eab_kid"
          />
        </div>
      </div>
      <p class="text-xs text-muted-foreground">
        {{ t('acme.eabHint') }}
      </p>
    </div>
    <p class="text-xs text-muted-foreground">
      {{ t('acme.termsHint') }}
    </p>
  </div>
</template>
