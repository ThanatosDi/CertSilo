<script setup lang="ts">
import { ref } from 'vue'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { api, errorMessage } from '@/lib/api'

const open = defineModel<boolean>('open', { required: true })

const MIN_LENGTH = 12
const empty = () => ({ current: '', next: '', repeat: '' })
const form = ref(empty())
const error = ref('')
const done = ref(false)

function reset() {
  form.value = empty()
  error.value = ''
  done.value = false
}

async function submit() {
  error.value = ''
  if (form.value.next !== form.value.repeat) {
    error.value = '兩次輸入的新密碼不一致'
    return
  }
  const { error: err } = await api.POST('/api/auth/password', {
    body: { current_password: form.value.current, new_password: form.value.next },
  })
  if (err) {
    error.value = errorMessage(err)
    return
  }
  form.value = empty()
  done.value = true
}
</script>

<template>
  <Dialog v-model:open="open" @update:open="(v) => v && reset()">
    <DialogContent class="sm:max-w-sm">
      <DialogHeader>
        <DialogTitle>變更密碼</DialogTitle>
        <DialogDescription>變更後，其他裝置上的登入會被登出。</DialogDescription>
      </DialogHeader>
      <p v-if="done" class="text-sm">密碼已更新。</p>
      <form v-else class="space-y-4" @submit.prevent="submit">
        <div class="space-y-2">
          <Label for="pw-current">目前密碼</Label>
          <Input
            id="pw-current"
            v-model="form.current"
            type="password"
            autocomplete="current-password"
            required
          />
        </div>
        <div class="space-y-2">
          <Label for="pw-new">新密碼（至少 {{ MIN_LENGTH }} 字元）</Label>
          <Input
            id="pw-new"
            v-model="form.next"
            type="password"
            autocomplete="new-password"
            :minlength="MIN_LENGTH"
            required
          />
        </div>
        <div class="space-y-2">
          <Label for="pw-repeat">再次輸入新密碼</Label>
          <Input
            id="pw-repeat"
            v-model="form.repeat"
            type="password"
            autocomplete="new-password"
            :minlength="MIN_LENGTH"
            required
          />
        </div>
        <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>
        <DialogFooter>
          <Button type="submit">更新密碼</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
