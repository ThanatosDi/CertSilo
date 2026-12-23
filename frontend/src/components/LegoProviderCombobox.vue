<script setup lang="ts">
import { CheckIcon, ChevronDownIcon } from '@lucide/vue'
import {
  ComboboxAnchor,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxItemIndicator,
  ComboboxPortal,
  ComboboxRoot,
  ComboboxTrigger,
  ComboboxViewport,
} from 'reka-ui'

import type { Schemas } from '@/lib/api'

const props = defineProps<{ id?: string; options: Schemas['LegoProviderOut'][] }>()
/** lego provider code, e.g. "cloudflare". */
const model = defineModel<string>({ required: true })

function displayName(code: string) {
  return props.options.find((o) => o.code === code)?.name ?? code
}

function selectText(event: FocusEvent) {
  // Typing replaces the current choice instead of appending to its name.
  ;(event.target as HTMLInputElement).select()
}
</script>

<template>
  <ComboboxRoot v-model="model" open-on-click>
    <ComboboxAnchor
      class="flex h-8 w-full items-center rounded-lg border border-input transition-colors focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50 dark:bg-input/30"
    >
      <ComboboxInput
        :id="id"
        :display-value="displayName"
        placeholder="搜尋，例如 Cloudflare"
        class="h-full w-full min-w-0 bg-transparent pl-2.5 text-base outline-none placeholder:text-muted-foreground md:text-sm"
        @focus="selectText"
      />
      <ComboboxTrigger
        type="button"
        tabindex="-1"
        aria-label="顯示所有 DNS 提供者"
        class="flex h-full shrink-0 items-center px-2 text-muted-foreground outline-none"
      >
        <ChevronDownIcon class="size-4" />
      </ComboboxTrigger>
    </ComboboxAnchor>

    <ComboboxPortal>
      <ComboboxContent
        position="popper"
        align="start"
        :side-offset="4"
        class="z-50 w-(--reka-combobox-trigger-width) min-w-72 overflow-hidden rounded-lg bg-popover text-popover-foreground shadow-md ring-1 ring-foreground/10"
      >
        <ComboboxViewport class="max-h-72 overflow-y-auto p-1">
          <ComboboxEmpty class="py-4 text-center text-sm text-muted-foreground">
            找不到符合的 DNS 提供者
          </ComboboxEmpty>
          <ComboboxItem
            v-for="o in options"
            :key="o.code"
            :value="o.code"
            :text-value="`${o.name} ${o.code}`"
            class="flex w-full cursor-default items-center gap-2 rounded-md px-1.5 py-1 text-sm outline-hidden select-none data-[highlighted]:bg-accent data-[highlighted]:text-accent-foreground"
          >
            <span class="truncate">{{ o.name }}</span>
            <span class="ml-auto shrink-0 font-mono text-xs text-muted-foreground">{{ o.code }}</span>
            <span class="flex size-4 shrink-0 items-center justify-center">
              <ComboboxItemIndicator><CheckIcon class="size-4" /></ComboboxItemIndicator>
            </span>
          </ComboboxItem>
        </ComboboxViewport>
      </ComboboxContent>
    </ComboboxPortal>
  </ComboboxRoot>
</template>
