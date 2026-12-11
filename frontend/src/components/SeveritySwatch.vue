<script setup lang="ts">
import type { Severity } from '@/api/types'

defineProps<{ severity: Severity }>()

const COLORS: Record<Severity, string> = {
  critical: 'bg-status-critical',
  high: 'bg-status-serious',
  medium: 'bg-status-warning',
  low: 'bg-series',
  info: 'bg-slate-400',
}
</script>

<template>
  <span class="inline-block h-2.5 w-2.5 shrink-0 rounded-full" :class="COLORS[severity]" aria-hidden="true" />
</template>
