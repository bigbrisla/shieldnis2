import { http } from './client'
import type {
  Dashboard,
  Domain,
  Finding,
  Organization,
  OrganizationCreate,
  Scan,
  Severity,
  TokenPair,
  User,
} from './types'

export const authApi = {
  login: (email: string, password: string, otp?: string) =>
    http.post<TokenPair>('/auth/login', { email, password, otp: otp || null }).then((r) => r.data),
  logout: (refresh_token: string) => http.post('/auth/logout', { refresh_token }),
  me: () => http.get<User>('/me').then((r) => r.data),
}

export const orgApi = {
  list: () => http.get<Organization[]>('/organizations').then((r) => r.data),
  create: (payload: OrganizationCreate) =>
    http.post<Organization>('/organizations', payload).then((r) => r.data),
  dashboard: (orgId: string) =>
    http.get<Dashboard>(`/organizations/${orgId}/dashboard`).then((r) => r.data),
  domains: (orgId: string) =>
    http.get<Domain[]>(`/organizations/${orgId}/domains`).then((r) => r.data),
  addDomain: (orgId: string, hostname: string) =>
    http.post<Domain>(`/organizations/${orgId}/domains`, { hostname }).then((r) => r.data),
  verifyDomain: (domainId: string) =>
    http
      .post<{ verified: boolean; expected_record: string }>(`/domains/${domainId}/verify`)
      .then((r) => r.data),
}

export interface FindingFilters {
  severity?: Severity[]
  article?: string
  q?: string
}

export const scanApi = {
  start: (orgId: string, domainId: string) =>
    http.post<Scan>(`/organizations/${orgId}/scans`, { domain_id: domainId }).then((r) => r.data),
  list: (orgId: string, limit = 30) =>
    http.get<Scan[]>(`/organizations/${orgId}/scans`, { params: { limit } }).then((r) => r.data),
  get: (scanId: string) => http.get<Scan>(`/scans/${scanId}`).then((r) => r.data),
  findings: (scanId: string, filters: FindingFilters = {}) =>
    http
      .get<Finding[]>(`/scans/${scanId}/findings`, {
        params: filters,
        paramsSerializer: { indexes: null },
      })
      .then((r) => r.data),
  async downloadReport(scanId: string): Promise<void> {
    const resp = await http.get<Blob>(`/scans/${scanId}/report.pdf`, { responseType: 'blob' })
    const disposition = String(resp.headers['content-disposition'] ?? '')
    const filename = /filename="([^"]+)"/.exec(disposition)?.[1] ?? 'shieldnis2-report.pdf'
    const url = URL.createObjectURL(resp.data)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  },
}
