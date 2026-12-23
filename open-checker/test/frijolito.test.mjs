import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkFrijolito } from '../lib/frijolito.js';
const at = (p) => new URL(p, import.meta.url);
const json = (p) => JSON.parse(readFileSync(at(p), 'utf8'));
const testKeys = json('../../test-vectors/vectors/test-keys.json').issuer_keys;
const real = json('../../verify/frijolito-keys.json').issuer_keys;

for (const dir of ['../../test-vectors/vectors']) for (const f of readdirSync(at(dir))) {
  if (['test-keys.json', 'canonical-json.json'].includes(f)) continue;
  const v = json(`${dir}/${f}`);
  test(`${f}: ${v.expected.verdict} ${v.expected.reason ?? ''}`, () => {
    const r = checkFrijolito(v, testKeys);
    assert.equal(r.signature === 'verified', v.expected.verdict === 'VALID', r.code);
    assert.equal(r.code, v.expected.reason);
  });
}
test('the real December 22 receipt, with the published keys', () => {
  const r = checkFrijolito(json('../../test-vectors/live-receipt.json'), real);
  assert.equal(r.signature, 'verified'); assert.match(r.notes.join(), /daily record/);
});
test('junk never crashes it', () => { for (const x of [null, 1, [], {}, { bundle_version: 'frijolito-bundle/1', kind: 'fj1' }, { bundle_version: 'frijolito-bundle/1', kind: 'fj2', receipt: { body: { schema_version: '2.0' } } }]) assert.equal(checkFrijolito(x, real).signature, 'refused'); });
test("the Frijolito checker next door agrees on the real receipt", () => {
  const r = spawnSync(process.execPath, [at('../../verify/frijolito-verify.mjs').pathname, at('../../test-vectors/live-receipt.json').pathname, '--offline'], { encoding: 'utf8' });
  assert.equal(r.status, 0); assert.match(r.stdout, /VERIFIED: 12 checks passed/);
});
test('a real receipt wearing another number is refused here', () => {
  const x = json('../../test-vectors/live-receipt.json'); x.receipt.receipt_id = `FJ2-${'0'.repeat(64)}`;
  assert.equal(checkFrijolito(x, real).code, 'id_binding');
  const y = json('../../test-vectors/live-receipt.json'); delete y.receipt.pq_signature;
  assert.equal(checkFrijolito(y, real).code, 'signature_policy');
});
test('command line: Frijolito file, offline', () => {
  const r = spawnSync(process.execPath, [at('../bin/open-check.mjs').pathname, at('../../test-vectors/live-receipt.json').pathname, '--offline'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /SIGNED {3}frijolito\.app/);
  const d = mkdtempSync(join(tmpdir(), 'orc-')); writeFileSync(join(d, 'x.json'), '{"a":1,"a":2}');
  assert.equal(spawnSync(process.execPath, [at('../bin/open-check.mjs').pathname, join(d, 'x.json'), '--offline']).status, 2);
});
