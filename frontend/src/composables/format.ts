import type { EntityType, ScanStatus, Severity } from '@/api/types'

const dateFmt = new Intl.DateTimeFormat('it-IT', { dateStyle: 'medium', timeStyle: 'short' })
const shortDateFmt = new Intl.DateTimeFormat('it-IT', { day: '2-digit', month: 'short' })

export const formatDate = (iso: string | null | undefined) => (iso ? dateFmt.format(new Date(iso)) : '—')
export const formatShortDate = (iso: string) => shortDateFmt.format(new Date(iso))

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critica',
  high: 'Alta',
  medium: 'Media',
  low: 'Bassa',
  info: 'Info',
}

export const STATUS_LABELS: Record<ScanStatus, string> = {
  queued: 'In coda',
  running: 'In esecuzione',
  completed: 'Completata',
  failed: 'Fallita',
}

export const ENTITY_LABELS: Record<EntityType, string> = {
  essential: 'Soggetto essenziale',
  important: 'Soggetto importante',
  out_of_scope: 'Fuori ambito NIS2',
}

export type Band = 'red' | 'amber' | 'green'

/** Mirrors backend services/scoring.py::score_band. */
export function scoreBand(score: number): { band: Band; label: string } {
  if (score < 50) return { band: 'red', label: 'Non conforme' }
  if (score < 80) return { band: 'amber', label: 'Parzialmente pronto' }
  return { band: 'green', label: 'Buona readiness' }
}
