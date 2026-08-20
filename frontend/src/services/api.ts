const API_URL = import.meta.env.VITE_API_URL ?? 'http://localhost:5000/api'

export interface User { id: number; name: string; email: string; role: 'UNIVERSITY' | 'STUDENT' | 'EMPLOYER'; institution: string | null }
export interface Certificate { certificateId: string; studentName: string; registerNumber: string; degree: string; department: string; institution: string; graduationYear: number; certificateHash: string; status: 'ACTIVE' | 'REVOKED'; issuedAt: string; revokedAt: string | null; revocationReason: string | null; verificationUrl: string; qrCode: string }
export interface Block { blockIndex: number; certificateId: string; transactionType: string; timestamp: string; certificateHash: string; previousHash: string; currentHash: string }
export interface Verification { status: 'VALID' | 'INVALID' | 'REVOKED' | 'NOT_FOUND'; message: string; certificate?: Certificate; storedHash?: string; calculatedHash?: string; blockchainMatched?: boolean; history?: Block[] }

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, { ...options, headers: { 'Content-Type': 'application/json', ...(options?.headers ?? {}) } })
  const body = await response.json() as { success: boolean; data: T; message: string }
  if (!response.ok || !body.success) throw new Error(body.message)
  return body.data
}
const authHeaders = () => ({ Authorization: `Bearer ${localStorage.getItem('certichain_token') ?? ''}` })
export const api = {
  login: (email: string, password: string) => request<{ token: string; user: User }>('/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),
  analytics: () => request<{ total: number; active: number; revoked: number; verifications: number; invalid: number }>('/analytics', { headers: authHeaders() }),
  certificates: () => request<Certificate[]>('/certificates', { headers: authHeaders() }),
  studentCertificates: () => request<Certificate[]>('/student/certificates', { headers: authHeaders() }),
  issue: (payload: Partial<Certificate>) => request<{ certificate: Certificate; block: Block }>('/certificates', { method: 'POST', headers: authHeaders(), body: JSON.stringify(payload) }),
  revoke: (id: string, reason: string) => request<{ certificateId: string; status: string; reason: string }>('/certificates/' + id + '/revoke', { method: 'PUT', headers: authHeaders(), body: JSON.stringify({ reason }) }),
  verify: (id: string) => request<Verification>('/verify/' + encodeURIComponent(id)),
  tamper: (id: string, degree = 'PhD') => request<Verification>('/verify/' + encodeURIComponent(id) + '/tamper', { method: 'POST', body: JSON.stringify({ degree }) }),
  blockchain: () => request<{ blocks: Block[]; valid: boolean }>('/blockchain', { headers: authHeaders() }),
}