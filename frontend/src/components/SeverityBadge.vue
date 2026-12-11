<script setup lang="ts">
import { AlertOctagon, AlertTriangle, Info, ShieldAlert, ShieldCheck } from 'lucide-vue-next'
import { computed } from 'vue'
import type { Severity } from '@/api/types'
import { SEVERITY_LABELS } from '@/composables/format'

const props = defineProps<{ severity: Severity; count?: number }>()

// Severity colors are reserved status colors: always rendered with icon + text label.
const STYLES: Record<Severity, { cls: string; icon: typeof Info }> = {
  critical: { cls: 'bg-red-50 text-red-800 ring-red-200', icon: AlertOctagon },
  high: { cls: 'bg-orange-50 text-orange-800 ring-orange-200', icon: ShieldAlert },
  medium: { cls: 'bg-amber-50 text-amber-800 ring-amber-200', icon: AlertTriangle },
  low: { cls: 'bg-blue-50 text-blue-800 ring-blue-200', icon: ShieldCheck },
  info: { cls: 'bg-slate-100 text-slate-700 ring-slate-200', icon: Info },
}
const style = computed(() => STYLES[props.severity])
</script>

<template>
  <span
    class="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset"
    :class="style.cls"
  >
    <component :is="style.icon" class="h-3.5 w-3.5" aria-hidden="true" />
    {{ SEVERITY_LABELS[severity] }}<template v-if="count !== undefined">&nbsp;· {{ count }}</template>
  </span>
</template>
