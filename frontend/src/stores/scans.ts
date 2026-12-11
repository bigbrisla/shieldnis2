import { defineStore } from 'pinia'
import { ref } from 'vue'
import { scanApi } from '@/api/endpoints'
import type { Scan } from '@/api/types'

const POLL_MS = 2000

export const useScanStore = defineStore('scans', () => {
  const active = ref<Scan | null>(null)
  let timer: ReturnType<typeof setTimeout> | null = null
  let onDone: ((scan: Scan) => void) | null = null

  function stop(): void {
    if (timer) clearTimeout(timer)
    timer = null
    active.value = null
  }

  async function poll(scanId: string): Promise<void> {
    try {
      const scan = await scanApi.get(scanId)
      if (active.value?.id !== scanId) return // org switched meanwhile
      active.value = scan
      if (scan.status === 'completed' || scan.status === 'failed') {
        timer = null
        onDone?.(scan)
        return
      }
    } catch {
      /* transient error: keep polling */
    }
    timer = setTimeout(() => void poll(scanId), POLL_MS)
  }

  function track(scan: Scan, done: (scan: Scan) => void): void {
    stop()
    active.value = scan
    onDone = done
    timer = setTimeout(() => void poll(scan.id), POLL_MS)
  }

  async function start(orgId: string, domainId: string, done: (scan: Scan) => void): Promise<void> {
    track(await scanApi.start(orgId, domainId), done)
  }

  /** Resume polling if the organization already has a scan in progress (e.g. after reload). */
  async function resume(orgId: string, done: (scan: Scan) => void): Promise<void> {
    const recent = await scanApi.list(orgId, 5)
    const running = recent.find((s) => s.status === 'queued' || s.status === 'running')
    if (running) track(running, done)
    else stop()
  }

  return { active, start, resume, stop }
})
