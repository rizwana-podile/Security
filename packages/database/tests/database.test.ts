import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, it, expect } from 'vitest';
import { InMemoryDatabase } from '../src/index';
import { paginateArray, generateAssetTag } from '@secureguard/utilities';

describe('@secureguard/database & pagination edge cases', () => {
  it('handles NaN, Infinity, and negative pagination bounds safely', () => {
    const items = [1, 2, 3, 4, 5];
    const resNaN = paginateArray(items, NaN, NaN);
    expect(resNaN.items).toEqual(items);
    expect(resNaN.pagination.page).toBe(1);
    expect(resNaN.pagination.limit).toBe(20);

    const resFloat = paginateArray(items, 1.9, 2.8);
    expect(resFloat.items).toEqual([1, 2]);
    expect(resFloat.pagination.totalPages).toBe(3);

    expect(generateAssetTag('', 7)).toBe('AST-GEN-0007');
    expect(generateAssetTag('Firewall', 42)).toBe('AST-FIR-0042');
  });

  it('prevents findByIdAndUpdate from mutating record id and persists atomically to disk', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-db-test-'));
    const storeFile = path.join(tmpDir, 'db-store.json');

    try {
      const database = new InMemoryDatabase();
      (database as any).storageFile = storeFile;

      const created = database.alerts.create({ title: 'Initial Alert', severity: 'High' });
      const updated = database.alerts.findByIdAndUpdate(created.id, {
        id: 'spoofed-id',
        title: 'Updated Alert'
      });

      expect(updated?.id).toBe(created.id);
      expect(updated?.title).toBe('Updated Alert');

      database.saveToDisk();
      expect(fs.existsSync(storeFile)).toBe(true);
      expect(fs.existsSync(`${storeFile}.tmp`)).toBe(false);

      const reloaded = new InMemoryDatabase();
      (reloaded as any).storageFile = storeFile;
      expect(reloaded.loadFromDisk()).toBe(true);
      expect(reloaded.alerts.findById(created.id)?.title).toBe('Updated Alert');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
