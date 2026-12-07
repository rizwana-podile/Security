import { describe, it, expect } from 'vitest';
import { MerkleAuditEngine, type AuditRecord } from '../src/merkleAuditChain';

describe('MerkleAuditEngine canonical hashing and proof verification', () => {
  const engine = new MerkleAuditEngine();

  it('produces identical SHA-256 hashes regardless of metadata key insertion order', () => {
    const base: Omit<AuditRecord, 'metadata'> = {
      id: 'aud-1',
      timestamp: '2026-12-07T00:00:00.000Z',
      actor: 'soc@secureguard.io',
      action: 'ALERT_RESOLVE',
      target: 'ALT-0042',
      previousHash: 'GENESIS'
    };

    const h1 = engine.hashRecord({
      ...base,
      metadata: { severity: 'High', nested: { z: 2, a: 1 }, ignored: undefined }
    });
    const h2 = engine.hashRecord({
      ...base,
      metadata: { nested: { a: 1, z: 2 }, severity: 'High' }
    });

    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[a-f0-9]{64}$/);
  });

  it('builds Merkle roots and verifies valid inclusion proofs while rejecting tampered leaves and invalid indices', () => {
    const leaves = ['a', 'b', 'c', 'd', 'e'].map((tag) =>
      engine.hashRecord({
        id: tag,
        timestamp: '2026-12-07T00:00:00.000Z',
        actor: 'system',
        action: 'TEST',
        target: tag,
        metadata: { tag }
      })
    );

    const root = engine.buildMerkleRoot(leaves);
    leaves.forEach((leaf, idx) => {
      const proof = engine.generateMerkleProof(leaves, idx);
      expect(engine.verifyProof(leaf, proof, root, idx)).toBe(true);
    });

    const proofFor0 = engine.generateMerkleProof(leaves, 0);
    expect(engine.verifyProof(leaves[1], proofFor0, root, 0)).toBe(false);
    expect(engine.verifyProof(leaves[0], [], leaves[0], -1)).toBe(false);
    expect(engine.verifyProof(leaves[0], [], leaves[0], 1.5)).toBe(false);
    expect(engine.verifyProof('', [], root, 0)).toBe(false);
  });
});
