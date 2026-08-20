import 'dotenv/config'
import express, { type NextFunction, type Request, type Response } from 'express'
import cors from 'cors'
import rateLimit from 'express-rate-limit'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'
import QRCode from 'qrcode'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { db, canonicalize, rowToCertificate, type CertificatePayload, type Role } from './database/db.js'
import { LocalBlockchainService } from './blockchain/LocalBlockchainService.js'

const app = express()
const blockchain = new LocalBlockchainService()
const secretPath = new URL('../data/.jwt-secret', import.meta.url)
const jwtSecret = process.env.JWT_SECRET ?? (existsSync(secretPath) ? readFileSync(secretPath, 'utf8') : (() => { const secret = randomBytes(32).toString('hex'); writeFileSync(secretPath, secret, { mode: 0o600 }); return secret })())
const port = Number(process.env.PORT ?? 5000)
app.use(cors({ origin: process.env.FRONTEND_URL ?? 'http://localhost:5173' }))
app.use(express.json())
app.use('/api/verify', rateLimit({ windowMs: 60_000, limit: 40, standardHeaders: true, legacyHeaders: false }))

type AuthRequest = Request & { user?: { id: number; role: Role; email: string } }
const auth = (roles?: Role[]) => (request: AuthRequest, response: Response, next: NextFunction): void => {
  const header = request.headers.authorization
  if (!header?.startsWith('Bearer ')) { response.status(401).json({ success: false, message: 'Authentication required' }); return }
  try {
    const user = jwt.verify(header.slice(7), jwtSecret) as AuthRequest['user']
    if (!user || (roles && !roles.includes(user.role))) { response.status(403).json({ success: false, message: 'You do not have access to this resource' }); return }
    request.user = user
    next()
  } catch { response.status(401).json({ success: false, message: 'Your login has expired' }) }
}
const ok = (data: unknown, message: string, response: Response): void => { response.json({ success: true, data, message }) }
const fail = (message: string, response: Response, status = 400): void => { response.status(status).json({ success: false, message }) }
const getCertificate = (certificateId: string) => db.prepare('SELECT * FROM certificates WHERE certificate_id = ?').get(certificateId) as Record<string, unknown> | undefined
const routeId = (request: Request): string => String(request.params.id)
const nextCertificateId = (): string => {
  const year = new Date().getFullYear()
  const row = db.prepare("SELECT COUNT(*) as count FROM certificates WHERE certificate_id LIKE ?").get(`CERT-${year}-%`) as { count: number }
  return `CERT-${year}-${String(row.count + 1).padStart(6, '0')}`
}
const publicCertificate = async (certificate: ReturnType<typeof rowToCertificate>) => ({ ...certificate, verificationUrl: `${process.env.FRONTEND_URL ?? 'http://localhost:5173'}/verify/${certificate.certificateId}`, qrCode: await QRCode.toDataURL(`${process.env.FRONTEND_URL ?? 'http://localhost:5173'}/verify/${certificate.certificateId}`) })

app.get('/api/health', (_request, response) => ok({ ledgerValid: blockchain.validateChain() }, 'CertiChain API is online', response))
app.post('/api/auth/login', (request, response) => {
  const { email, password } = request.body as { email?: string; password?: string }
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email) as Record<string, unknown> | undefined
  if (!user || !password || !bcrypt.compareSync(password, user.password as string)) { fail('Invalid email or password', response, 401); return }
  const safeUser = { id: user.id as number, name: user.name as string, email: user.email as string, role: user.role as Role, institution: user.institution as string | null }
  ok({ token: jwt.sign(safeUser, jwtSecret, { expiresIn: '8h' }), user: safeUser }, 'Welcome to CertiChain', response)
})

app.post('/api/certificates', auth(['UNIVERSITY']), async (request: AuthRequest, response: Response) => {
  const body = request.body as Partial<CertificatePayload>
  if (!body.studentName || !body.registerNumber || !body.degree || !body.department || !body.institution || !body.graduationYear) { fail('Please complete every certificate field', response); return }
  const certificateId = nextCertificateId()
  const payload: CertificatePayload = { certificateId, studentName: body.studentName.trim(), registerNumber: body.registerNumber.trim(), degree: body.degree.trim(), department: body.department.trim(), institution: body.institution.trim(), graduationYear: Number(body.graduationYear) }
  const hash = (await import('node:crypto')).createHash('sha256').update(canonicalize(payload)).digest('hex')
  const student = db.prepare("SELECT id FROM users WHERE role = 'STUDENT' AND name = ? LIMIT 1").get(payload.studentName) as { id: number } | undefined
  if (!student) { fail('No student account matches this student name', response); return }
  const issuedAt = new Date().toISOString()
  db.prepare(`INSERT INTO certificates (certificate_id, student_id, student_name, register_number, degree, department, institution, graduation_year, certificate_hash, status, issued_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)`).run(certificateId, student.id, payload.studentName, payload.registerNumber, payload.degree, payload.department, payload.institution, payload.graduationYear, hash, issuedAt)
  const block = blockchain.addCertificateTransaction(certificateId, hash, 'CERTIFICATE_ISSUED')
  ok({ certificate: await publicCertificate(rowToCertificate(getCertificate(certificateId)!)), block }, 'Certificate issued successfully', response)
})

app.get('/api/certificates', auth(['UNIVERSITY']), async (_request, response) => ok(await Promise.all((db.prepare('SELECT * FROM certificates ORDER BY issued_at DESC').all() as Record<string, unknown>[]).map((row) => publicCertificate(rowToCertificate(row)))), 'Certificates loaded', response))
app.get('/api/certificates/:id', auth(['UNIVERSITY', 'STUDENT']), async (request: AuthRequest, response) => {
  const certificateId = routeId(request)
  const row = getCertificate(certificateId)
  if (!row) { fail('Certificate not found', response, 404); return }
  if (request.user?.role === 'STUDENT' && row.student_id !== request.user.id) { fail('You can only view your own certificates', response, 403); return }
  ok({ certificate: await publicCertificate(rowToCertificate(row)), history: blockchain.getCertificateHistory(certificateId) }, 'Certificate loaded', response)
})
app.put('/api/certificates/:id/revoke', auth(['UNIVERSITY']), (request, response) => {
  const certificateId = routeId(request)
  const row = getCertificate(certificateId)
  if (!row) { fail('Certificate not found', response, 404); return }
  if (row.status === 'REVOKED') { fail('Certificate is already revoked', response); return }
  const reason = String((request.body as { reason?: string }).reason ?? 'Revoked by issuing institution').trim()
  const revokedAt = new Date().toISOString()
  db.prepare('UPDATE certificates SET status = ?, revoked_at = ?, revocation_reason = ? WHERE certificate_id = ?').run('REVOKED', revokedAt, reason, certificateId)
  const block = blockchain.addCertificateTransaction(certificateId, row.certificate_hash as string, 'CERTIFICATE_REVOKED')
  ok({ certificateId, status: 'REVOKED', revokedAt, reason, block }, 'Certificate revoked and recorded in the ledger', response)
})

const verify = async (certificateId: string, tamperedDegree?: string, verifierType = 'EMPLOYER') => {
  const row = getCertificate(certificateId)
  if (!row) return { status: 'NOT_FOUND', message: 'We could not find this certificate.' }
  const certificate = rowToCertificate(row)
  const payload = { certificateId: certificate.certificateId, studentName: certificate.studentName, registerNumber: certificate.registerNumber, degree: tamperedDegree ?? certificate.degree, department: certificate.department, institution: certificate.institution, graduationYear: certificate.graduationYear }
  const calculatedHash = (await import('node:crypto')).createHash('sha256').update(canonicalize(payload)).digest('hex')
  const hashMatched = calculatedHash === certificate.certificateHash
  const history = blockchain.getCertificateHistory(certificateId)
  const blockchainMatched = history.some((block) => block.transactionType === 'CERTIFICATE_ISSUED' && block.certificateHash === certificate.certificateHash)
  const chainValid = blockchain.validateChain()
  const status = !hashMatched || !blockchainMatched || !chainValid ? 'INVALID' : certificate.status === 'REVOKED' ? 'REVOKED' : 'VALID'
  db.prepare('INSERT INTO verification_logs (certificate_id, verifier_type, verified_at, result) VALUES (?, ?, ?, ?)').run(certificateId, verifierType, new Date().toISOString(), status)
  return { status, certificate, calculatedHash, storedHash: certificate.certificateHash, blockchainMatched: blockchainMatched && chainValid, history, message: status === 'VALID' ? 'Certificate verified successfully' : status === 'REVOKED' ? 'This certificate has been revoked' : 'Certificate hash mismatch detected' }
}
app.get('/api/verify/:id', async (request, response) => ok(await verify(request.params.id), 'Verification complete', response))
app.post('/api/verify/:id/tamper', async (request, response) => ok(await verify(request.params.id, String((request.body as { degree?: string }).degree ?? 'PhD')), 'Tampering simulation complete', response))
app.get('/api/blockchain', auth(['UNIVERSITY']), (_request, response) => ok({ blocks: blockchain.getChain(), valid: blockchain.validateChain() }, 'Ledger loaded', response))
app.get('/api/blockchain/validate', (_request, response) => ok({ valid: blockchain.validateChain() }, 'Ledger validation complete', response))
app.get('/api/blockchain/:id', auth(['UNIVERSITY']), (request, response) => ok(blockchain.getCertificateHistory(routeId(request)), 'Certificate history loaded', response))
app.get('/api/student/certificates', auth(['STUDENT']), async (request: AuthRequest, response) => ok(await Promise.all((db.prepare('SELECT * FROM certificates WHERE student_id = ? ORDER BY issued_at DESC').all(request.user?.id) as Record<string, unknown>[]).map((row) => publicCertificate(rowToCertificate(row)))), 'Your certificates loaded', response))
app.get('/api/verification-logs', auth(['UNIVERSITY', 'EMPLOYER']), (_request, response) => ok(db.prepare('SELECT * FROM verification_logs ORDER BY verified_at DESC LIMIT 20').all(), 'Verification history loaded', response))
app.get('/api/analytics', auth(['UNIVERSITY']), (_request, response) => ok({ total: (db.prepare('SELECT COUNT(*) as count FROM certificates').get() as { count: number }).count, active: (db.prepare("SELECT COUNT(*) as count FROM certificates WHERE status = 'ACTIVE'").get() as { count: number }).count, revoked: (db.prepare("SELECT COUNT(*) as count FROM certificates WHERE status = 'REVOKED'").get() as { count: number }).count, verifications: (db.prepare('SELECT COUNT(*) as count FROM verification_logs').get() as { count: number }).count, invalid: (db.prepare("SELECT COUNT(*) as count FROM verification_logs WHERE result = 'INVALID'").get() as { count: number }).count }, 'Analytics loaded', response))

app.use((_request, response) => fail('Endpoint not found', response, 404))
app.use((error: unknown, _request: Request, response: Response, _next: NextFunction) => { const message = error instanceof Error ? error.message : 'Unexpected server error'; fail(message, response, 500) })
app.listen(port, () => process.stdout.write(`CertiChain API listening on http://localhost:${port}\n`))