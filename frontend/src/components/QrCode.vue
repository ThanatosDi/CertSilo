<script setup lang="ts">
import { encode } from 'uqr'
import { computed } from 'vue'

/** Made in the browser: the text may be secret. */
const props = defineProps<{ text: string; label: string }>()

// Always black on white, with the empty border of 4 modules that the standard requires.
const qr = computed(() => {
  const { data, size } = encode(props.text, { ecc: 'M', border: 4 })
  const path = data
    .flatMap((row, y) => row.map((dark, x) => (dark ? `M${x} ${y}h1v1h-1z` : '')))
    .join('')
  return { size, path }
})
</script>

<template>
  <svg
    role="img"
    :aria-label="label"
    :viewBox="`0 0 ${qr.size} ${qr.size}`"
    shape-rendering="crispEdges"
    class="rounded-md"
  >
    <rect width="100%" height="100%" fill="#fff" />
    <path :d="qr.path" fill="#000" />
  </svg>
</template>
