import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signer, keysOf, fp, T0 } from './sign.js';
const bin = new URL('../bin/open-check.mjs', import.meta.url).pathname; const ex = (f) => new URL(`../examples/${f}`, import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), 'orc-'));
const go = (...a) => spawnSync(process.execPath, [bin, ...a], { encoding: 'utf8', cwd: dir, timeout: 20000 });
const EX = ['--keys', ex('keys.json'), '--offline', '--expect', 'You=wallet.example', '--expect', 'Agent=agent.example', '--expect', 'Shop=shop.example', '--expect', 'Payment=pay.example', '--as-of', '2026-12-22T19:00:00Z'];

test('the examples answer as described', () => {
  for (const [f, code, re] of [['sale', 0, /they agree/], ['one-quiet', 2, /Not everyone has spoken/], ['one-disagrees', 1, /They disagree/], ['refund', 0, /Not counted: Shop, refund 48\.00 USD.*after the time/], ['edited', 1, /doesn't match/], ['lookalike', 2, /sh0p\.example is not shop\.example/]]) {
    const r = go(ex(`${f}.json`), ...EX); assert.equal(r.status, code, `${f}\n${r.stdout}${r.stderr}`); assert.match(r.stdout, re, f);
  }
});
test('a file dressed up as a receipt number is read as a file', () => {
  const name = `FJ2-${'0'.repeat(64)}`; const b = JSON.parse(readFileSync(new URL('../../test-vectors/live-receipt.json', import.meta.url), 'utf8')); b.receipt.receipt_id = name; writeFileSync(join(dir, name), JSON.stringify(b));
  const r = go(name, '--offline'); assert.equal(r.status, 1); assert.match(r.stdout, /REFUSED/); assert.doesNotMatch(r.stdout, /VERIFIED/);
});
test('a receipt number takes no other options, so none is silently ignored', () => assert.equal(go('FJ-20261212-011-f6b2c4234315', '--expect', 'Shop=shop.example').status, 2));
test('a tiny file can not hang or crash it', () => {
  for (const body of ['300000000', '-1', '9e15']) { writeFileSync(join(dir, 'b.json'), `{"jws":"eyJhbGciOiJFUzI1NiIsImtpZCI6ImEifQ..AAAA","body":${body}}`); const r = go('b.json', '--offline'); assert.match(r.stdout, /REFUSED/); assert.equal(r.status, 1); }
});
test('hidden characters never reach the screen, in text or JSON', async () => {
  const s = await signer('shop.example'); writeFileSync(join(dir, 'k.json'), JSON.stringify(keysOf(s)));
  writeFileSync(join(dir, 'r.jws'), await s.say('or\u202eder\u009b', T0, { facts: { item: '\u001b[2J' } }));
  for (const a of [[], ['--json']]) assert.doesNotMatch(go('r.jws', '--keys', 'k.json', '--offline', ...a).stdout, /[\u0080-\u009f\u202e\u001b]/);
});
test('strangers are not visited when you said who you expect', async () => {
  const e = await signer('evil.example'); writeFileSync(join(dir, 'e.jws'), await e.say('order', T0));
  const r = go('e.jws', '--expect', 'Shop=shop.example', '--json'); const j = JSON.parse(r.stdout); assert.deepEqual(j.visited, []); assert.equal(j.receipts[0].code, 'stranger');
});
test('an event can be named by its written fingerprint', async () => {
  const sale = JSON.parse(readFileSync(ex('sale.json'), 'utf8')).receipts; const r = go(ex('sale.json'), ...EX, '--event', await fp(sale[2])); assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(go(ex('sale.json'), ...EX, '--event', 'nope').status, 2);
});
