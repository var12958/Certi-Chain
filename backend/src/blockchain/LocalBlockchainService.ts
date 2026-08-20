import { db, sha256, rowToBlock, type Block } from '../database/db.js'

export interface BlockchainService {
  addCertificateTransaction(certificateId: string, certificateHash: string, transactionType: string): Block
  getCertificateHistory(certificateId: string): Block[]
  getChain(): Block[]
  validateChain(): boolean
}

export class LocalBlockchainService implements BlockchainService {
  addCertificateTransaction(certificateId: string, certificateHash: string, transactionType: string): Block {
    const latest = db.prepare('SELECT * FROM blockchain_blocks ORDER BY block_index DESC LIMIT 1').get() as Record<string, unknown> | undefined
    const blockIndex = latest ? (latest.block_index as number) + 1 : 0
    const previousHash = latest ? latest.current_hash as string : '0000000000000000'
    const timestamp = new Date().toISOString()
    const currentHash = sha256(`${blockIndex}${timestamp}${certificateId}${transactionType}${certificateHash}${previousHash}`)
    db.prepare(`INSERT INTO blockchain_blocks (block_index, certificate_id, transaction_type, timestamp, certificate_hash, previous_hash, current_hash) VALUES (?, ?, ?, ?, ?, ?, ?)`).run(blockIndex, certificateId, transactionType, timestamp, certificateHash, previousHash, currentHash)
    return rowToBlock(db.prepare('SELECT * FROM blockchain_blocks WHERE block_index = ?').get(blockIndex) as Record<string, unknown>)
  }

  getCertificateHistory(certificateId: string): Block[] {
    return (db.prepare('SELECT * FROM blockchain_blocks WHERE certificate_id = ? ORDER BY block_index').all(certificateId) as Record<string, unknown>[]).map(rowToBlock)
  }

  getChain(): Block[] {
    return (db.prepare('SELECT * FROM blockchain_blocks ORDER BY block_index').all() as Record<string, unknown>[]).map(rowToBlock)
  }

  validateChain(): boolean {
    return this.getChain().every((block, index, chain) => {
      const expectedPrevious = index === 0 ? '0000000000000000' : chain[index - 1].currentHash
      const expectedHash = sha256(`${block.blockIndex}${block.timestamp}${block.certificateId}${block.transactionType}${block.certificateHash}${block.previousHash}`)
      return block.previousHash === expectedPrevious && block.currentHash === expectedHash
    })
  }
}