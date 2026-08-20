# CertiChain

**Issue Once. Verify Instantly. Trust Everywhere.**

CertiChain is a college-project MVP for decentralized academic credential verification. A university issues a credential, the backend creates a canonical payload and SHA-256 fingerprint, the fingerprint is recorded in a simulated append-only blockchain ledger, and the student or employer can verify it through a public URL or QR code.

## Architecture

```text
University -> Certificate data in SQLite -> SHA-256 fingerprint
                                      -> Local hash-linked ledger
Student QR / employer ID -> Public verification -> VALID / INVALID / REVOKED
```

Certificate data stays in SQLite. Blockchain blocks contain only the certificate ID, fingerprint, transaction type, timestamp, previous hash, and current hash. The current `LocalBlockchainService` implements a small `BlockchainService` interface so a future Hyperledger Fabric adapter can replace it without changing the certificate routes.

## Technology

- React, TypeScript, Vite, React Router, Lucide React
- Node.js, Express, TypeScript
- SQLite via `sql.js` with a persisted local `data/certichain.sqlite` file
- Node SHA-256, bcrypt password hashing, JWT authentication, QRCode generation

## Run locally

Use Node.js 20+ (the current implementation also works on Node 25).

```powershell
cd backend
npm install
npm run dev
```

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open [http://localhost:5173](http://localhost:5173). The API runs at `http://localhost:5000`.

To start the compiled backend, use `npm run build` then `npm start`. The frontend production bundle is built with `npm run build`.

## Demo accounts

| Role | Email | Password |
| --- | --- | --- |
| University | `university@demo.com` | `university123` |
| Student | `student@demo.com` | `student123` |
| Employer | `employer@demo.com` | `employer123` |

The first backend start seeds ABC University, Rahul Kumar, Priya Sharma, Arun Kumar, five certificates, and a revoked example. Delete `backend/data/certichain.sqlite` and restart to reseed a clean demo database.

## Demo flow

1. Sign in as University.
2. Issue Rahul Kumar's certificate from **Issue certificate**.
3. Open the generated verification link or scan its QR.
4. Confirm the green **CERTIFICATE VERIFIED** result.
5. Use **Simulate certificate tampering** to calculate a different hash without changing the ledger.
6. Revoke the certificate from the university record and verify it again.
7. Open **Blockchain ledger** to see issuance and revocation blocks linked by hashes.

## API

```text
POST /api/auth/login
POST /api/certificates
GET  /api/certificates
GET  /api/certificates/:id
PUT  /api/certificates/:id/revoke
GET  /api/verify/:certificateId
POST /api/verify/:certificateId/tamper
GET  /api/blockchain
GET  /api/blockchain/:certificateId
GET  /api/blockchain/validate
GET  /api/student/certificates
GET  /api/verification-logs
GET  /api/analytics
```

All responses use `{ success, data, message }`; errors use `{ success: false, message }`. University and student routes require a JWT bearer token. Verification is public and rate-limited.

## Local blockchain

The genesis predecessor is `0000000000000000`. Each subsequent block hashes its index, timestamp, certificate ID, transaction type, certificate fingerprint, and previous hash with SHA-256. `validateChain()` checks both the hash calculation and the link to the previous block. Revocation appends a `CERTIFICATE_REVOKED` transaction and never deletes the original issuance transaction.

## Limitations and future scope

This is a demonstration MVP: the ledger is simulated and local, SQLite is used for easy setup, and the tampering flow is deliberately a prototype simulation. It does not use real cryptocurrency, wallets, Hyperledger Fabric, IPFS, zero-knowledge proofs, or a scientifically validated AI fraud model. Future work can add a Hyperledger consortium, secure off-chain document storage, decentralized identity, selective disclosure/ZKPs, fraud scoring, and accreditation integrations.

## Docker

`docker-compose.yml` provides optional local containers for the two services. The normal npm workflow above is the simplest development path.