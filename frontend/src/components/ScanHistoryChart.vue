<script setup lang="ts">
import {
  CategoryScale,
  Chart as ChartJS,
  type ChartData,
  type ChartOptions,
  Filler,
  LinearScale,
  LineElement,
  type Plugin,
  PointElement,
  Tooltip,
} from 'chart.js'
import { computed } from 'vue'
import { Line } from 'vue-chartjs'
import type { HistoryPoint } from '@/api/types'
import { formatDate, formatShortDate } from '@/composables/format'

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Filler)

const props = defineProps<{ history: HistoryPoint[] }>()
const emit = defineEmits<{ select: [scanId: string] }>()

const SERIES = '#257de0'

// Vertical crosshair at the hovered x position.
const crosshair: Plugin<'line'> = {
  id: 'crosshair',
  afterDatasetsDraw(chart) {
    const active = chart.tooltip?.getActiveElements()
    if (!active?.length) return
    const x = active[0]!.element.x
    const { top, bottom } = chart.chartArea
    const ctx = chart.ctx
    ctx.save()
    ctx.strokeStyle = '#94a3b8'
    ctx.lineWidth = 1
    ctx.setLineDash([3, 3])
    ctx.beginPath()
    ctx.moveTo(x, top)
    ctx.lineTo(x, bottom)
    ctx.stroke()
    ctx.restore()
  },
}

// Day labels; add the time when several scans fall on the same day.
const labels = computed(() => {
  const days = props.history.map((p) => formatShortDate(p.finished_at))
  return days.map((d, i) =>
    days.filter((x) => x === d).length > 1
      ? `${d} ${new Date(props.history[i]!.finished_at).toLocaleTimeString('it-IT', { hour: '2-digit', minute: '2-digit' })}`
      : d,
  )
})

const data = computed<ChartData<'line'>>(() => ({
  labels: labels.value,
  datasets: [
    {
      label: 'NIS2 Readiness Score',
      data: props.history.map((p) => p.score),
      borderColor: SERIES,
      backgroundColor: 'rgba(37, 125, 224, 0.08)',
      fill: true,
      borderWidth: 2,
      pointRadius: 4,
      pointHoverRadius: 6,
      pointHitRadius: 14,
      pointBackgroundColor: SERIES,
      pointBorderColor: '#ffffff',
      pointBorderWidth: 2,
      tension: 0.25,
    },
  ],
}))

const options = computed<ChartOptions<'line'>>(() => ({
  responsive: true,
  maintainAspectRatio: false,
  interaction: { mode: 'index', intersect: false },
  onClick: (_evt, elements) => {
    const idx = elements[0]?.index
    const point = idx === undefined ? undefined : props.history[idx]
    if (point) emit('select', point.scan_id)
  },
  onHover: (evt, elements) => {
    const target = evt.native?.target as HTMLElement | undefined
    if (target) target.style.cursor = elements.length ? 'pointer' : 'default'
  },
  plugins: {
    legend: { display: false },
    tooltip: {
      backgroundColor: '#0f172a',
      padding: 10,
      displayColors: false,
      callbacks: {
        title: (items) => {
          const p = props.history[items[0]?.dataIndex ?? -1]
          return p ? formatDate(p.finished_at) : ''
        },
        label: (item) => `Score: ${item.formattedValue}/100`,
        afterLabel: (item) => props.history[item.dataIndex]?.hostname ?? '',
      },
    },
  },
  scales: {
    y: {
      min: 0,
      max: 100,
      border: { display: false },
      ticks: { stepSize: 25, color: '#64748b', font: { size: 11 } },
      grid: { color: '#eef2f6' },
    },
    x: {
      border: { color: '#cbd5e1' },
      ticks: { color: '#64748b', font: { size: 11 }, maxRotation: 0, autoSkip: true },
      grid: { display: false },
    },
  },
}))
</script>

<template>
  <div class="relative h-56">
    <Line :data="data" :options="options" :plugins="[crosshair]" aria-label="Andamento del NIS2 Readiness Score" />
  </div>
</template>
