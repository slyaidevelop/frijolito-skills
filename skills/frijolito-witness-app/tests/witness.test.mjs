import test from 'node:test';
import assert from 'node:assert/strict';
import { stampOf, since, receiptBody, canonical } from '../template/functions/frijolitoWitness/witness.js';

test('stamps drop record contents', () => {
  const s = stampOf('Order', { id: 'o1', created_date: '2026-12-13T10:00:00Z', total: 99, email: 'x@y' });
  assert.deepEqual(Object.keys(s).sort(), ['created_by_id', 'created_date', 'entity', 'id', 'updated_date']);
});

test('canonical is key-order independent', () => assert.equal(canonical({ b: 1, a: 2 }), canonical({ a: 2, b: 1 })));

test('receipt body names records and hashes stamps', async () => {
  const st = since([stampOf('Order', { id: 'o1', created_date: '2026-12-13T10:00:00Z' })], '2026-12-13T09:00:00Z');
  const b = await receiptBody('My App', st);
  assert.equal(b.evidence_pointers[0].ref, 'base44:record/Order/o1');
  assert.match(b.document_hash, /^[0-9a-f]{64}$/);
});
