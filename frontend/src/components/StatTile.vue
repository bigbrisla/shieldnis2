<script setup lang="ts">
import type { Component } from 'vue'

defineProps<{ label: string; value: number | string; icon: Component; hint?: string }>()
</script>

<template>
  <div class="rounded-lg bg-white p-4 ring-1 ring-slate-200">
    <div class="flex items-center gap-2 text-xs font-medium text-slate-500">
      <component :is="icon" class="h-4 w-4" aria-hidden="true" />
      {{ label }}
    </div>
    <p class="mt-1 text-2xl font-semibold tabular-nums text-slate-900">{{ value }}</p>
    <p v-if="hint" class="text-xs text-slate-500">{{ hint }}</p>
  </div>
</template>
