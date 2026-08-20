import bcrypt from 'bcryptjs'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import initSqlJs, { type Database as SqlDatabase, type SqlJsStatic, type SqlValue } from 'sql.js'

export type Role = 'UNIVERSITY' | 'STUDENT' | 'EMPLOYER'
export type CertificateStatus = 'ACTIVE' | 'REVOKED'

export interface CertificatePayload {
  certificateId: string
  studentName: string
  registerNumber: string
  degree: string
  department: string
  institution: string
  graduationYear: number
}

export interface Certificate extends CertificatePayload {
  id: number
  studentId: number
  certificateHash: string
  status: CertificateStatus
  issuedAt: string
  revokedAt: string | null
  revocationReason: string | null
}

export interface Block {
  id: number
  blockIndex: number
  certificateId: string
  transactionType: string
  timestamp: string
  certificateHash: string
  previousHash: string
  currentHash: string
}

export const canonicalize = (payload: CertificatePayload): string => JSON.stringify({
  certificateId: payload.certificateId,
  studentName: payload.studentName,
  registerNumber: payload.registerNumber,
  degree: payload.degree,
  department: payload.department,
  institution: payload.institution,
  graduationYear: payload.graduationYear,
})

export const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

class Statement {
  public constructor(private readonly database: SqlDatabase, private readonly sql: string, private readonly persist: () => void) {}

  public get(...parameters: unknown[]): Record<string, unknown> | undefined {
    const statement = this.database.prepare(this.sql)
    statement.bind(parameters as SqlValue[])
    const result = statement.step() ? statement.getAsObject() as Record<string, unknown> : undefined
    statement.free()
    return result
  }

  public all(...parameters: unknown[]): Record<string, unknown>[] {
    const statement = this.database.prepare(this.sql)
    statement.bind(parameters as SqlValue[])
    const rows: Record<string, unknown>[] = []
    while (statement.step()) rows.push(statement.getAsObject() as Record<string, unknown>)
    statement.free()
    return rows
  }

  public run(...parameters: unknown[]): void {
    const statement = this.database.prepare(this.sql)
    statement.run(parameters as SqlValue[])
    statement.free()
    this.persist()
  }
}

class SqliteCompat {
  public constructor(private readonly database: SqlDatabase, private readonly persist: () => void) {}
  public exec(sql: string): void { this.database.exec(sql); this.persist() }
  public prepare(sql: string): Statement { return new Statement(this.database, sql, this.persist) }
}

const databasePath = resolve(process.cwd(), 'data', 'certichain.sqlite')
mkdirSync(dirname(databasePath), { recursive: true })
const SQL: SqlJsStatic = await initSqlJs()
const rawDatabase = new SQL.Database(existsSync(databasePath) ? new Uint8Array(readFileSync(databasePath)) : undefined)
const persistDatabase = (): void => writeFileSync(databasePath, Buffer.from(rawDatabase.export()))
export const db = new SqliteCompat(rawDatabase, persistDatabase)
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL, role TEXT NOT NULL, institution TEXT, created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT, certificate_id TEXT NOT NULL UNIQUE, student_id INTEGER NOT NULL,
    student_name TEXT NOT NULL, register_number TEXT NOT NULL, degree TEXT NOT NULL, department TEXT NOT NULL,
    institution TEXT NOT NULL, graduation_year INTEGER NOT NULL, certificate_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE', issued_at TEXT NOT NULL, revoked_at TEXT, revocation_reason TEXT,
    FOREIGN KEY(student_id) REFERENCES users(id)
  );
  CREATE TABLE IF NOT EXISTS blockchain_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, block_index INTEGER NOT NULL UNIQUE, certificate_id TEXT NOT NULL,
    transaction_type TEXT NOT NULL, timestamp TEXT NOT NULL, certificate_hash TEXT NOT NULL,
    previous_hash TEXT NOT NULL, current_hash TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS verification_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, certificate_id TEXT, verifier_type TEXT NOT NULL,
    verified_at TEXT NOT NULL, result TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);
  CREATE INDEX IF NOT EXISTS idx_blocks_certificate ON blockchain_blocks(certificate_id);
  CREATE INDEX IF NOT EXISTS idx_logs_certificate ON verification_logs(certificate_id);
`)

const userCount = db.prepare('SELECT COUNT(*) as count FROM users').get() as { count: number }
if (userCount.count === 0) {
  const insertUser = db.prepare('INSERT INTO users (name, email, password, role, institution, created_at) VALUES (?, ?, ?, ?, ?, ?)')
  const now = new Date().toISOString()
  insertUser.run('ABC University', 'university@demo.com', bcrypt.hashSync('university123', 10), 'UNIVERSITY', 'ABC University', now)
  insertUser.run('Rahul Kumar', 'student@demo.com', bcrypt.hashSync('student123', 10), 'STUDENT', 'ABC University', now)
  insertUser.run('Priya Sharma', 'priya@demo.com', bcrypt.hashSync('student123', 10), 'STUDENT', 'ABC University', now)
  insertUser.run('Arun Kumar', 'arun@demo.com', bcrypt.hashSync('student123', 10), 'STUDENT', 'ABC University', now)
  insertUser.run('Demo Employer', 'employer@demo.com', bcrypt.hashSync('employer123', 10), 'EMPLOYER', null, now)

  const students = db.prepare("SELECT id, name FROM users WHERE role = 'STUDENT'").all() as { id: number; name: string }[]
  const studentId = (name: string): number => students.find((student) => student.name === name)!.id
  const seed = [
    { id: 'CERT-2026-000001', student: 'Rahul Kumar', register: '21CSE101', degree: 'B.Tech', department: 'Computer Science and Engineering', year: 2026, status: 'ACTIVE' },
    { id: 'CERT-2026-000002', student: 'Priya Sharma', register: '21ECE204', degree: 'B.Tech', department: 'Electronics and Communication', year: 2026, status: 'ACTIVE' },
    { id: 'CERT-2026-000003', student: 'Arun Kumar', register: '21MEC088', degree: 'B.Tech', department: 'Mechanical Engineering', year: 2025, status: 'ACTIVE' },
    { id: 'CERT-2026-000004', student: 'Rahul Kumar', register: '21CSE101-M', degree: 'B.Tech', department: 'Computer Science and Engineering', year: 2026, status: 'REVOKED' },
    { id: 'CERT-2026-000005', student: 'Priya Sharma', register: '21ECE204-M', degree: 'B.Sc', department: 'Data Science', year: 2026, status: 'ACTIVE' },
  ] as const
  let previousHash = '0000000000000000'
  let blockIndex = 0
  seed.forEach((item, index) => {
    const payload: CertificatePayload = { certificateId: item.id, studentName: item.student, registerNumber: item.register, degree: item.degree, department: item.department, institution: 'ABC University', graduationYear: item.year }
    const certificateHash = sha256(canonicalize(payload))
    const issuedAt = new Date(Date.now() - (seed.length - index) * 86_400_000).toISOString()
    const revokedAt = item.status === 'REVOKED' ? new Date().toISOString() : null
    db.prepare(`INSERT INTO certificates (certificate_id, student_id, student_name, register_number, degree, department, institution, graduation_year, certificate_hash, status, issued_at, revoked_at, revocation_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(item.id, studentId(item.student), item.student, item.register, item.degree, item.department, 'ABC University', item.year, certificateHash, item.status, issuedAt, revokedAt, revokedAt ? 'Certificate issued incorrectly' : null)
    const currentHash = sha256(`${blockIndex}${issuedAt}${item.id}CERTIFICATE_ISSUED${certificateHash}${previousHash}`)
    db.prepare(`INSERT INTO blockchain_blocks (block_index, certificate_id, transaction_type, timestamp, certificate_hash, previous_hash, current_hash) VALUES (?, ?, ?, ?, ?, ?, ?)`).run(blockIndex, item.id, 'CERTIFICATE_ISSUED', issuedAt, certificateHash, previousHash, currentHash)
    blockIndex += 1
    previousHash = currentHash
    if (item.status === 'REVOKED') {
      const revokeTimestamp = new Date().toISOString()
      const revokeHash = sha256(`${blockIndex}${revokeTimestamp}${item.id}CERTIFICATE_REVOKED${certificateHash}${previousHash}`)
      db.prepare(`INSERT INTO blockchain_blocks (block_index, certificate_id, transaction_type, timestamp, certificate_hash, previous_hash, current_hash) VALUES (?, ?, ?, ?, ?, ?, ?)`).run(blockIndex, item.id, 'CERTIFICATE_REVOKED', revokeTimestamp, certificateHash, previousHash, revokeHash)
      blockIndex += 1
      previousHash = revokeHash
    }
  })
}

export const rowToCertificate = (row: Record<string, unknown>): Certificate => ({
  id: row.id as number, certificateId: row.certificate_id as string, studentId: row.student_id as number,
  studentName: row.student_name as string, registerNumber: row.register_number as string,
  degree: row.degree as string, department: row.department as string, institution: row.institution as string,
  graduationYear: row.graduation_year as number, certificateHash: row.certificate_hash as string,
  status: row.status as CertificateStatus, issuedAt: row.issued_at as string,
  revokedAt: row.revoked_at as string | null, revocationReason: row.revocation_reason as string | null,
})

export const rowToBlock = (row: Record<string, unknown>): Block => ({
  id: row.id as number, blockIndex: row.block_index as number, certificateId: row.certificate_id as string,
  transactionType: row.transaction_type as string, timestamp: row.timestamp as string,
  certificateHash: row.certificate_hash as string, previousHash: row.previous_hash as string,
  currentHash: row.current_hash as string,
})