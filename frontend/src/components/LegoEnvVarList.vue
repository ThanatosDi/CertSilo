<script setup lang="ts">
import { CheckIcon, PlusIcon } from '@lucide/vue'
import { computed } from 'vue'

import { t } from '@/i18n'
import type { Schemas } from '@/lib/api'

const props = defineProps<{
  provider: Schemas['LegoProviderOut']
  /** Env vars already in the form. */
  used: string[]
}>()
const emit = defineEmits<{ add: [name: string] }>()

const groups = computed(() =>
  [
    { title: t('dns.credentials'), vars: props.provider.credentials, collapsed: false },
    { title: t('dns.options'), vars: props.provider.options, collapsed: true },
  ].filter((g) => g.vars.length),
)
</script>

<template>
  <div class="space-y-2 rounded-lg border p-2 text-xs">
    <p class="px-1 text-muted-foreground">
      <i18n-t keypath="dns.envHint" scope="global">
        <template #provider>{{ provider.name }}</template>
        <template #link>
          <a
            class="underline"
            :href="`https://go-acme.github.io/lego/dns/${provider.code}/`"
            target="_blank"
            rel="noopener noreferrer"
            >{{ t('dns.envDocs') }}</a
          >
        </template>
      </i18n-t>
    </p>
    <div class="max-h-48 space-y-1 overflow-y-auto">
      <details v-for="g in groups" :key="provider.code + g.title" :open="!g.collapsed">
        <summary class="cursor-pointer px-1 py-0.5 font-medium">{{ g.title }}</summary>
        <button
          v-for="v in g.vars"
          :key="v.name"
          type="button"
          class="flex w-full items-start gap-2 rounded-md px-1 py-1 text-left hover:bg-accent focus-visible:bg-accent focus-visible:outline-none disabled:opacity-50"
          :disabled="used.includes(v.name)"
          @click="emit('add', v.name)"
        >
          <component
            :is="used.includes(v.name) ? CheckIcon : PlusIcon"
            class="mt-0.5 size-3 shrink-0"
          />
          <span class="min-w-0">
            <span class="font-mono break-all">{{ v.name }}</span>
            <span class="block break-words text-muted-foreground">{{ v.description }}</span>
          </span>
        </button>
      </details>
    </div>
  </div>
</template>
