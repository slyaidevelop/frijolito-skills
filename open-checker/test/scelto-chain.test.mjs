// Real files from another signer: Scelto's WooCommerce test store (test-vectors/store-chain).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
const at = (p) => new URL(p, import.meta.url).pathname; const dir = '../../test-vectors/store-chain';
const run = (f) => { const r = spawnSync(process.execPath, [at('../bin/open-check.mjs'), at(`${dir}/${f}`), '--keys', at(`${dir}/store-keys.json`), '--offline', '--json'], { encoding: 'utf8' }); return { status: r.status, out: r.stdout, err: r.stderr }; };
const text = (f) => { const r = spawnSync(process.execPath, [at('../bin/open-check.mjs'), at(`${dir}/${f}`), '--keys', at(`${dir}/store-keys.json`), '--offline'], { encoding: 'utf8' }); return r.stdout; };
const count = (s, re) => (s.match(re) || []).length;

for (const c of JSON.parse(readFileSync(at(`${dir}/jws/index.json`), 'utf8'))) test(`chain ${c.case}: every receipt verifies, linked by hash`, () => {
  const out = text(`jws/${c.file}`);
  assert.equal(count(out, /^SIGNED /gm), c.receipts, out); assert.equal(count(out, /^REFUSED /gm), 0);
  assert.doesNotMatch(out, /made up/); assert.equal(run(`jws/${c.file}`).status, 2);
});
for (const f of readdirSync(at(`${dir}/jws`)).filter((x) => x.startsWith('control-'))) test(`${f}: the bad receipt is refused`, () => { assert.equal(count(text(`jws/${f}`), /^REFUSED /gm), 1); });
test('the same receipts as files, and the ones that should fail', () => {
  for (const b of JSON.parse(readFileSync(at(`${dir}/bundles/index.json`), 'utf8'))) { const r = run(`bundles/${b.name}`); assert.equal(r.status === 0, b.expect === 'VERIFIED', `${b.name} ${r.status} ${r.out} ${r.err}`); }
});
