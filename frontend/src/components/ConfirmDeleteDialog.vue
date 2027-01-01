<script setup lang="ts">
import { ref, watch } from 'vue'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { t } from '@/i18n'

const props = defineProps<{
  title: string
  description: string
  submitLabel?: string
  /** Performs the deletion; returns an error message, or nothing on success. */
  action: () => Promise<string | undefined>
}>()
const open = defineModel<boolean>('open', { required: true })

const deleting = ref(false)
const error = ref('')

watch(open, () => (error.value = ''))

async function confirm() {
  error.value = ''
  deleting.value = true
  try {
    const message = await props.action()
    if (message) error.value = message
    else open.value = false
  } catch {
    error.value = t('common.offline')
  } finally {
    deleting.value = false
  }
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent role="alertdialog" class="sm:max-w-md">
      <DialogHeader>
        <DialogTitle class="break-words">{{ title }}</DialogTitle>
        <DialogDescription>{{ description }}</DialogDescription>
      </DialogHeader>
      <slot />
      <p v-if="error" role="alert" class="text-destructive">{{ error }}</p>
      <DialogFooter>
        <Button variant="outline" :disabled="deleting" @click="open = false">{{ t('common.cancel') }}</Button>
        <Button variant="destructive" :disabled="deleting" @click="confirm">
          {{ submitLabel ?? (deleting ? t('confirmDelete.submitting') : t('confirmDelete.submit')) }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
