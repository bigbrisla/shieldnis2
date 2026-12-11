<script setup lang="ts">
import { CircleAlert, CircleCheck, TriangleAlert } from 'lucide-vue-next'
import { computed } from 'vue'
import { scoreBand } from '@/composables/format'

const props = defineProps<{ score: number | null }>()

const CX = 100
const CY = 100
const R = 80
const GAP = 1 // score units left between band segments (surface gap)

const BANDS = [
  { from: 0, to: 50, color: '#dc3c3d' },
  { from: 50, to: 80, color: '#fbb315' },
  { from: 80, to: 100, color: '#0aac23' },
]

function point(value: number): [number, number] {
  const angle = Math.PI * (1 - value / 100)
  return [CX + R * Math.cos(angle), CY - R * Math.sin(angle)]
}

function arc(from: number, to: number): string {
  const [x1, y1] = point(from)
  const [x2, y2] = point(to)
  return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${R} ${R} 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`
}

const segments = computed(() =>
  BANDS.map((b, i) => {
    const from = b.from + (i === 0 ? 0 : GAP / 2)
    const to = b.to - (i === BANDS.length - 1 ? 0 : GAP / 2)
    const filledTo = props.score === null ? from : Math.min(Math.max(props.score, from), to)
    return { track: arc(from, to), fill: filledTo > from ? arc(from, filledTo) : null, color: b.color }
  }),
)

const marker = computed(() => (props.score === null ? null : point(Math.max(0.5, Math.min(99.5, props.score)))))
const band = computed(() => (props.score === null ? null : scoreBand(props.score)))
const BAND_STYLE = {
  red: { cls: 'bg-red-50 text-red-800 ring-red-200', icon: CircleAlert },
  amber: { cls: 'bg-amber-50 text-amber-800 ring-amber-200', icon: TriangleAlert },
  green: { cls: 'bg-green-50 text-green-800 ring-green-200', icon: CircleCheck },
} as const
</script>

<template>
  <div class="flex flex-col items-center">
    <svg
      viewBox="0 0 200 112"
      class="w-full max-w-[260px]"
      role="img"
      :aria-label="score === null ? 'Nessun punteggio disponibile' : `NIS2 Readiness Score ${score} su 100, ${band?.label}`"
    >
      <g fill="none" stroke-linecap="butt">
        <template v-for="(s, i) in segments" :key="i">
          <path :d="s.track" :stroke="s.color" stroke-opacity="0.18" stroke-width="14" />
          <path v-if="s.fill" :d="s.fill" :stroke="s.color" stroke-width="14" />
        </template>
      </g>
      <circle v-if="marker" :cx="marker[0]" :cy="marker[1]" r="7" fill="#fff" stroke="#0f172a" stroke-width="2" />
      <text x="100" y="92" text-anchor="middle" class="fill-slate-900" font-size="38" font-weight="700">
        {{ score ?? '—' }}
      </text>
      <text x="100" y="108" text-anchor="middle" class="fill-slate-500" font-size="10">su 100</text>
    </svg>
    <span
      v-if="band"
      class="mt-2 inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-sm font-medium ring-1 ring-inset"
      :class="BAND_STYLE[band.band].cls"
    >
      <component :is="BAND_STYLE[band.band].icon" class="h-4 w-4" aria-hidden="true" />
      {{ band.label }}
    </span>
    <span v-else class="mt-2 text-sm text-slate-500">Nessuna scansione completata</span>
  </div>
</template>
