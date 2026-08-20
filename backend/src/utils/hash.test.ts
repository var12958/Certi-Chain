import { describe, expect, it } from 'vitest'
import { canonicalize, sha256, type CertificatePayload } from '../database/db.js'

const certificate: CertificatePayload = {
  certificateId: 'CERT-2026-TEST01',
  studentName: 'Rahul Kumar',
  registerNumber: '21CSE101',
  degree: 'B.Tech',
  department: 'Computer Science and Engineering',
  institution: 'ABC University',
  graduationYear: 2026,
}

describe('certificate fingerprinting', () => {
  it('generates the same SHA-256 hash for the same canonical payload', () => {
    expect(sha256(canonicalize(certificate))).toBe(sha256(canonicalize(certificate)))
  })

  it('changes when certificate data is modified', () => {
    const tampered = { ...certificate, degree: 'PhD' }
    expect(sha256(canonicalize(tampered))).not.toBe(sha256(canonicalize(certificate)))
  })
})