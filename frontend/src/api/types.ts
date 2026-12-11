export type Role = 'msp_admin' | 'analyst' | 'client_readonly'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed'
export type EntityType = 'essential' | 'important' | 'out_of_scope'

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export interface TokenPair {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

export interface User {
  id: string
  email: string
  full_name: string
  role: Role
  partner_id: string
  organization_id: string | null
  is_active: boolean
  totp_enabled: boolean
  must_change_password: boolean
  last_login_at: string | null
  created_at: string
}

export interface UserCreate {
  email: string
  full_name: string
  role: Role
  organization_id: string | null
}

export type UserUpdate = Partial<Pick<User, 'full_name' | 'role' | 'organization_id' | 'is_active'>>

export interface UserWithTemporaryPassword {
  user: User
  temporary_password: string
}

export interface Organization {
  id: string
  name: string
  vat_number: string | null
  sector: string | null
  nis2_entity_type: EntityType
  created_at: string
}

export interface OrganizationCreate {
  name: string
  vat_number?: string | null
  sector?: string | null
  nis2_entity_type: EntityType
}

export interface Domain {
  id: string
  organization_id: string
  hostname: string
  verified: boolean
  verified_at: string | null
  verification_record: string
  created_at: string
}

export interface Scan {
  id: string
  organization_id: string
  domain_id: string
  hostname: string
  status: ScanStatus
  progress: number
  score: number | null
  severity_counts: Partial<Record<Severity, number>>
  error: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export interface Finding {
  id: string
  plugin: string
  check_id: string
  title: string
  severity: Severity
  nis2_article: string
  nis2_article_title: string
  business_impact: string
  remediation_steps: string[]
  evidence: Record<string, unknown>
  asset: string
}

export interface HistoryPoint {
  scan_id: string
  finished_at: string
  score: number
  hostname: string
}

export interface Dashboard {
  organization_id: string
  organization_name: string
  latest_scan: Scan | null
  history: HistoryPoint[]
  domains_total: number
  domains_verified: number
  subdomains_discovered: number
  open_ports: number
  findings_by_article: Record<string, number>
}
