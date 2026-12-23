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
import { type AccountForm, CUSTOM_SERVER, SERVERS, usesEab } from '@/lib/acme'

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
        <Label for="acme-server">憑證機構（CA）</Label>
        <Select v-model="form.server">
          <SelectTrigger id="acme-server" class="w-full"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem v-for="s in SERVERS" :key="s.value" :value="s.value">
              {{ s.label }}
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
        CA 要求 External Account Binding 時才需要，從 CA 後台取得。HMAC key 加密後保存。
      </p>
    </div>
    <p class="text-xs text-muted-foreground">
      簽發即代表同意該 CA 的服務條款；測試簽發則是 Let's Encrypt 測試環境的條款。
    </p>
  </div>
</template>
