<script setup lang="ts">
import { useClipboard } from '@vueuse/core'

import { Button } from '@/components/ui/button'
import { t } from '@/i18n'

const props = defineProps<{ codes: string[] }>()
const emit = defineEmits<{ done: [] }>()

// legacy: the clipboard API is not available over plain HTTP.
const { copy, copied } = useClipboard({ legacy: true })

function download() {
  const url = URL.createObjectURL(new Blob([props.codes.join('\n') + '\n'], { type: 'text/plain' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'certsilo-recovery-codes.txt'
  link.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <div class="space-y-4">
    <div>
      <h2 class="text-lg font-semibold">{{ t('twoFactor.recoveryCodes') }}</h2>
      <p class="text-sm text-muted-foreground">{{ t('twoFactor.recoveryCodesOnce') }}</p>
    </div>
    <ul class="grid gap-x-6 gap-y-2 rounded-md border p-4 font-mono text-sm sm:grid-cols-2">
      <li v-for="code in codes" :key="code">{{ code }}</li>
    </ul>
    <div class="flex flex-wrap gap-2">
      <Button variant="outline" @click="copy(codes.join('\n'))">
        {{ copied ? t('twoFactor.copied') : t('twoFactor.copy') }}
      </Button>
      <Button variant="outline" @click="download">{{ t('twoFactor.download') }}</Button>
      <Button @click="emit('done')">{{ t('twoFactor.codesSaved') }}</Button>
    </div>
  </div>
</template>
